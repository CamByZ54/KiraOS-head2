#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_ios_sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/close_range.h>
#include <linux/filter.h>
#include <linux/fscrypt.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>

_Static_assert(sizeof(kira_ios_bpf_insn_t) == sizeof(struct sock_filter),
               "kira_ios_bpf_insn_t must match struct sock_filter size");
_Static_assert(_Alignof(kira_ios_bpf_insn_t) == _Alignof(struct sock_filter),
               "kira_ios_bpf_insn_t must match struct sock_filter alignment");
#endif

#define KIRA_IOS_CONTAINER_ENT_ALLOWED_MASK \
    (KIRA_IOS_CONTAINER_ENT_SANDBOX | KIRA_IOS_CONTAINER_ENT_NET_CLIENT | \
     KIRA_IOS_CONTAINER_ENT_METAL_GPU | KIRA_IOS_CONTAINER_ENT_KEYCHAIN)

/* Landlock ABI v1..v6 filesystem, network, and IPC scope masks */
#define KIRA_IOS_LL_FS_V1_MASK \
    (KIRA_IOS_LL_FS_EXECUTE | KIRA_IOS_LL_FS_WRITE_FILE | \
     KIRA_IOS_LL_FS_READ_FILE | KIRA_IOS_LL_FS_READ_DIR | \
     KIRA_IOS_LL_FS_REMOVE_DIR | KIRA_IOS_LL_FS_REMOVE_FILE | \
     KIRA_IOS_LL_FS_MAKE_CHAR | KIRA_IOS_LL_FS_MAKE_DIR | \
     KIRA_IOS_LL_FS_MAKE_REG | KIRA_IOS_LL_FS_MAKE_SOCK | \
     KIRA_IOS_LL_FS_MAKE_FIFO | KIRA_IOS_LL_FS_MAKE_BLOCK | \
     KIRA_IOS_LL_FS_MAKE_SYM)
#define KIRA_IOS_LL_FS_V2_MASK (KIRA_IOS_LL_FS_V1_MASK | KIRA_IOS_LL_FS_REFER)
#define KIRA_IOS_LL_FS_V3_MASK (KIRA_IOS_LL_FS_V2_MASK | KIRA_IOS_LL_FS_TRUNCATE)
#define KIRA_IOS_LL_FS_V5_MASK (KIRA_IOS_LL_FS_V3_MASK | KIRA_IOS_LL_FS_IOCTL_DEV)
#define KIRA_IOS_LL_NET_V4_MASK \
    (KIRA_IOS_LL_NET_BIND_TCP | KIRA_IOS_LL_NET_CONNECT_TCP)
#define KIRA_IOS_LL_SCOPE_V6_MASK \
    (KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL)

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

#ifndef LANDLOCK_RULE_PATH_BENEATH
#define LANDLOCK_RULE_PATH_BENEATH 1U
#endif

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

/* UAPI-compatible Landlock v6 structs (independent of host header age) */
typedef struct {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
} kira_ios_ll_ruleset_attr_t;

typedef struct __attribute__((packed)) {
    uint64_t allowed_access;
    int32_t  parent_fd;
} kira_ios_ll_path_beneath_attr_t;

/*
 * Synchronizes UserNS network namespace isolation with Landlock network allow mask.
 * requires:   p != NULL.
 * ensures:    KIRA_IOS_USERNS_UNSHARE_NET is set iff p->landlock_net_allow == 0.
 * terminates: O(1)
 * effects:    mutates p->userns_isolation.
 */
static void sync_net_namespace(kira_ios_sandbox_policy_t *p) {
    if (!p) {
        return;
    }
    if (p->landlock_net_allow == 0ULL) {
        p->userns_isolation |= KIRA_IOS_USERNS_UNSHARE_NET;
    } else {
        p->userns_isolation &= ~KIRA_IOS_USERNS_UNSHARE_NET;
    }
}

/*
 * Contract: kira_ios_sandbox_init_default
 * requires:   policy != NULL.
 * ensures:    *policy holds fail-closed defaults on KIRA_IOS_SB_OK.
 * terminates: O(1)
 * effects:    writes *policy.
 */
int kira_ios_sandbox_init_default(kira_ios_sandbox_policy_t *policy) {
    if (!policy) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memset(policy, 0, sizeof(*policy));

    policy->landlock_abi_version = KIRA_IOS_LANDLOCK_ABI_V6;
    policy->sandbox_enforced     = true;
    policy->landlock_fs_allow    = KIRA_IOS_LL_FS_EXECUTE | KIRA_IOS_LL_FS_READ_FILE;
    policy->landlock_fs_deny     = 0ULL;
    policy->landlock_net_allow   = 0ULL;
    policy->landlock_net_deny    = 0ULL;
    policy->landlock_ipc_scope   = KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL;
    policy->userns_isolation     = KIRA_IOS_USERNS_BASE_ISOLATION | KIRA_IOS_USERNS_UNSHARE_NET;
    policy->portal_cap_allow     = KIRA_IOS_PORTAL_NONE;
    policy->portal_cap_deny      = 0U;
    policy->entitlement_flags    = KIRA_IOS_ENT_APP_SANDBOX;
    policy->keychain_group_count = 0U;
    policy->app_group_count      = 0U;
    policy->default_dp_class     = (uint8_t)KIRA_IOS_DP_CLASS_C;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_parse_dp_class
 * requires:   protection_str != NULL, out_class != NULL, protection_str[0] != '\0'.
 * ensures:    *out_class set to matching DP class on KIRA_IOS_SB_OK.
 * terminates: O(|protection_str|)
 * effects:    writes *out_class on success.
 */
int kira_ios_sandbox_parse_dp_class(const char *protection_str,
                                    kira_ios_dp_class_t *out_class) {
    if (!protection_str || !out_class || protection_str[0] == '\0') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (strcmp(protection_str, "NSFileProtectionComplete") == 0) {
        *out_class = KIRA_IOS_DP_CLASS_A;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(protection_str, "NSFileProtectionCompleteUnlessOpen") == 0) {
        *out_class = KIRA_IOS_DP_CLASS_B;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(protection_str, "NSFileProtectionCompleteUntilFirstUserAuthentication") == 0) {
        *out_class = KIRA_IOS_DP_CLASS_C;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(protection_str, "NSFileProtectionNone") == 0) {
        *out_class = KIRA_IOS_DP_CLASS_D;
        return KIRA_IOS_SB_OK;
    }
    return KIRA_IOS_SB_ERR_UNKNOWN_KEY;
}

/*
 * Contract: kira_ios_sandbox_apply_data_protection
 * requires:   policy != NULL, protection_str != NULL.
 * ensures:    policy->default_dp_class updated and DATA_PROTECTION flag set on KIRA_IOS_SB_OK.
 * terminates: O(|protection_str|)
 * effects:    mutates *policy on success.
 */
int kira_ios_sandbox_apply_data_protection(kira_ios_sandbox_policy_t *policy,
                                           const char *protection_str) {
    kira_ios_dp_class_t cls = KIRA_IOS_DP_CLASS_C;
    int rc;

    if (!policy || !protection_str) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!policy->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    rc = kira_ios_sandbox_parse_dp_class(protection_str, &cls);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }
    policy->default_dp_class   = (uint8_t)cls;
    policy->entitlement_flags |= KIRA_IOS_ENT_DATA_PROTECTION;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_validate_app_group_id
 * requires:   none (NULL returns false).
 * ensures:    returns true iff group_id conforms to App Group syntax with no traversal.
 * terminates: O(min(|group_id|, 128))
 * effects:    none (pure).
 */
bool kira_ios_sandbox_validate_app_group_id(const char *group_id) {
    size_t len = 0u;
    const char *group_part = NULL;

    if (!group_id || group_id[0] == '\0') {
        return false;
    }

    for (; group_id[len] != '\0'; len++) {
        unsigned char c = (unsigned char)group_id[len];
        if (len >= 128u) {
            return false;
        }
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
        if (c == '.' && group_id[len + 1u] == '.') {
            return false;
        }
    }

    if (len < 7u || group_id[len - 1u] == '.') {
        return false;
    }

    /* Accept either "group.<id>" or "<10-char-TeamID>.group.<id>" */
    if (strncmp(group_id, "group.", 6u) == 0) {
        group_part = group_id + 6u;
    } else {
        const char *dot = strchr(group_id, '.');
        if (!dot || (size_t)(dot - group_id) != 10u) {
            return false;
        }
        for (size_t i = 0u; i < 10u; i++) {
            unsigned char c = (unsigned char)group_id[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
                return false;
            }
        }
        if (strncmp(dot + 1, "group.", 6u) != 0) {
            return false;
        }
        group_part = dot + 7;
    }

    return (group_part != NULL && group_part[0] != '\0' && group_part[0] != '.');
}

/*
 * Contract: kira_ios_sandbox_validate_keychain_group_id
 * requires:   none (NULL returns false).
 * ensures:    returns true iff group_id is a concrete TeamID-prefixed Keychain group.
 * terminates: O(min(|group_id|, 128))
 * effects:    none (pure).
 */
bool kira_ios_sandbox_validate_keychain_group_id(const char *group_id) {
    size_t len = 0u;
    const char *dot = NULL;
    const char *id_part = NULL;

    if (!group_id || group_id[0] == '\0') {
        return false;
    }

    for (; group_id[len] != '\0'; len++) {
        unsigned char c = (unsigned char)group_id[len];
        if (len >= 128u) {
            return false;
        }
        /* Reject wildcards ('*', '?'), slashes, percent, and control bytes */
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
        if (c == '.' && group_id[len + 1u] == '.') {
            return false;
        }
    }

    if (len < 12u || group_id[len - 1u] == '.') {
        return false;
    }

    /* Require concrete 10-character uppercase alphanumeric TeamID prefix */
    dot = strchr(group_id, '.');
    if (!dot || (size_t)(dot - group_id) != 10u) {
        return false;
    }
    for (size_t i = 0u; i < 10u; i++) {
        unsigned char c = (unsigned char)group_id[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
            return false;
        }
    }

    id_part = dot + 1;
    return (id_part[0] != '\0' && id_part[0] != '.');
}

/*
 * Contract: kira_ios_sandbox_apply_entitlement
 * requires:   policy != NULL, key != NULL, key[0] != '\0'.
 * ensures:    policy capability and deny/allow masks reflect entitlement or fail closed.
 * terminates: O(|key|)
 * effects:    mutates *policy.
 */
int kira_ios_sandbox_apply_entitlement(kira_ios_sandbox_policy_t *policy,
                                       const char *key,
                                       bool granted) {
    if (!policy || !key || key[0] == '\0') {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (strcmp(key, "com.apple.security.app-sandbox") == 0) {
        policy->sandbox_enforced = true;
        policy->landlock_abi_version = KIRA_IOS_LANDLOCK_ABI_V6;
        policy->landlock_ipc_scope |= (KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL);
        policy->userns_isolation |= KIRA_IOS_USERNS_BASE_ISOLATION;
        policy->entitlement_flags |= KIRA_IOS_ENT_APP_SANDBOX;
        if (!granted) {
            /* Fail-closed: Darwin/iOS bridge cannot disable App Sandbox */
            return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
        }
        return KIRA_IOS_SB_OK;
    }

    /* Fail closed if App Sandbox baseline has not been established */
    if (!policy->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }

    if (strcmp(key, "com.apple.security.network.client") == 0) {
        if (granted) {
            if ((policy->landlock_net_deny & KIRA_IOS_LL_NET_CONNECT_TCP) == 0ULL &&
                (policy->portal_cap_deny & KIRA_IOS_PORTAL_NET_CLIENT) == 0U) {
                policy->landlock_net_allow |= KIRA_IOS_LL_NET_CONNECT_TCP;
                policy->portal_cap_allow   |= KIRA_IOS_PORTAL_NET_CLIENT;
                policy->entitlement_flags  |= KIRA_IOS_ENT_NET_CLIENT;
            }
        } else {
            policy->landlock_net_deny  |= KIRA_IOS_LL_NET_CONNECT_TCP;
            policy->landlock_net_allow &= ~KIRA_IOS_LL_NET_CONNECT_TCP;
            policy->portal_cap_deny    |= KIRA_IOS_PORTAL_NET_CLIENT;
            policy->portal_cap_allow   &= ~KIRA_IOS_PORTAL_NET_CLIENT;
            policy->entitlement_flags  &= ~KIRA_IOS_ENT_NET_CLIENT;
        }
        sync_net_namespace(policy);
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.security.network.server") == 0) {
        if (granted) {
            if ((policy->landlock_net_deny & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL &&
                (policy->portal_cap_deny & KIRA_IOS_PORTAL_NET_SERVER) == 0U) {
                policy->landlock_net_allow |= KIRA_IOS_LL_NET_BIND_TCP;
                policy->portal_cap_allow   |= KIRA_IOS_PORTAL_NET_SERVER;
                policy->entitlement_flags  |= KIRA_IOS_ENT_NET_SERVER;
            }
        } else {
            policy->landlock_net_deny  |= KIRA_IOS_LL_NET_BIND_TCP;
            policy->landlock_net_allow &= ~KIRA_IOS_LL_NET_BIND_TCP;
            policy->portal_cap_deny    |= KIRA_IOS_PORTAL_NET_SERVER;
            policy->portal_cap_allow   &= ~KIRA_IOS_PORTAL_NET_SERVER;
            policy->entitlement_flags  &= ~KIRA_IOS_ENT_NET_SERVER;
        }
        sync_net_namespace(policy);
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.security.device.camera") == 0) {
        if (granted) {
            if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_CAMERA_FD) == 0U) {
                policy->portal_cap_allow  |= KIRA_IOS_PORTAL_CAMERA_FD;
                policy->entitlement_flags |= KIRA_IOS_ENT_DEVICE_CAMERA;
            }
        } else {
            policy->portal_cap_deny   |= KIRA_IOS_PORTAL_CAMERA_FD;
            policy->portal_cap_allow  &= ~KIRA_IOS_PORTAL_CAMERA_FD;
            policy->entitlement_flags &= ~KIRA_IOS_ENT_DEVICE_CAMERA;
        }
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.security.device.microphone") == 0) {
        if (granted) {
            if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_MIC_FD) == 0U) {
                policy->portal_cap_allow  |= KIRA_IOS_PORTAL_MIC_FD;
                policy->entitlement_flags |= KIRA_IOS_ENT_DEVICE_MICROPHONE;
            }
        } else {
            policy->portal_cap_deny   |= KIRA_IOS_PORTAL_MIC_FD;
            policy->portal_cap_allow  &= ~KIRA_IOS_PORTAL_MIC_FD;
            policy->entitlement_flags &= ~KIRA_IOS_ENT_DEVICE_MICROPHONE;
        }
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.security.files.user-selected.read-only") == 0) {
        uint64_t ro_bits = KIRA_IOS_LL_FS_READ_FILE | KIRA_IOS_LL_FS_READ_DIR;
        if (granted) {
            if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_FILES_RO_FD) == 0U) {
                policy->landlock_fs_allow |= (ro_bits & ~policy->landlock_fs_deny);
                policy->portal_cap_allow  |= KIRA_IOS_PORTAL_FILES_RO_FD;
                policy->entitlement_flags |= KIRA_IOS_ENT_FILES_USER_RO;
            }
        } else {
            policy->portal_cap_deny   |= KIRA_IOS_PORTAL_FILES_RO_FD;
            policy->portal_cap_allow  &= ~KIRA_IOS_PORTAL_FILES_RO_FD;
            policy->landlock_fs_deny  |= KIRA_IOS_LL_FS_READ_DIR;
            policy->landlock_fs_allow &= ~KIRA_IOS_LL_FS_READ_DIR;
            policy->entitlement_flags &= ~KIRA_IOS_ENT_FILES_USER_RO;
        }
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "keychain-access-groups") == 0) {
        if (granted) {
            if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_KEYCHAIN_FD) == 0U) {
                policy->portal_cap_allow  |= KIRA_IOS_PORTAL_KEYCHAIN_FD;
                policy->entitlement_flags |= KIRA_IOS_ENT_KEYCHAIN_GROUPS;
                if (policy->keychain_group_count < UINT32_MAX) {
                    policy->keychain_group_count++;
                }
            }
        } else {
            policy->portal_cap_deny   |= KIRA_IOS_PORTAL_KEYCHAIN_FD;
            policy->portal_cap_allow  &= ~KIRA_IOS_PORTAL_KEYCHAIN_FD;
            policy->entitlement_flags &= ~KIRA_IOS_ENT_KEYCHAIN_GROUPS;
            policy->keychain_group_count = 0U;
        }
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.security.application-groups") == 0) {
        if (granted) {
            if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_APP_GROUPS_FD) == 0U) {
                policy->portal_cap_allow  |= KIRA_IOS_PORTAL_APP_GROUPS_FD;
                policy->entitlement_flags |= KIRA_IOS_ENT_APP_GROUPS;
                if (policy->app_group_count < KIRA_IOS_MAX_APP_GROUPS) {
                    policy->app_group_count++;
                }
            }
        } else {
            policy->portal_cap_deny   |= KIRA_IOS_PORTAL_APP_GROUPS_FD;
            policy->portal_cap_allow  &= ~KIRA_IOS_PORTAL_APP_GROUPS_FD;
            policy->entitlement_flags &= ~KIRA_IOS_ENT_APP_GROUPS;
            policy->app_group_count    = 0U;
        }
        return KIRA_IOS_SB_OK;
    }

    if (strcmp(key, "com.apple.developer.default-data-protection") == 0) {
        if (granted) {
            policy->entitlement_flags |= KIRA_IOS_ENT_DATA_PROTECTION;
            if (policy->default_dp_class < (uint8_t)KIRA_IOS_DP_CLASS_A ||
                policy->default_dp_class > (uint8_t)KIRA_IOS_DP_CLASS_D) {
                policy->default_dp_class = (uint8_t)KIRA_IOS_DP_CLASS_C;
            }
        } else {
            policy->entitlement_flags &= ~KIRA_IOS_ENT_DATA_PROTECTION;
            policy->default_dp_class   = (uint8_t)KIRA_IOS_DP_CLASS_C;
        }
        return KIRA_IOS_SB_OK;
    }

    return KIRA_IOS_SB_ERR_UNKNOWN_KEY;
}

/*
 * Contract: kira_ios_sandbox_apply_entitlements
 * requires:   policy != NULL, (count == 0 || entries != NULL).
 * ensures:    all entries applied atomically on KIRA_IOS_SB_OK; *policy unchanged on error.
 * terminates: O(count * max|key|)
 * effects:    mutates *policy on success only.
 */
int kira_ios_sandbox_apply_entitlements(kira_ios_sandbox_policy_t *policy,
                                        const kira_ios_entitlement_kv_t *entries,
                                        size_t count) {
    kira_ios_sandbox_policy_t staged;
    size_t i;

    if (!policy || (!entries && count > 0U)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    staged = *policy;
    for (i = 0; i < count; i++) {
        int rc = kira_ios_sandbox_apply_entitlement(&staged, entries[i].key, entries[i].granted);
        if (rc != KIRA_IOS_SB_OK) {
            return rc;
        }
    }

    *policy = staged;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_verify_policy
 * requires:   policy != NULL.
 * ensures:    returns KIRA_IOS_SB_OK iff all fail-closed invariants hold.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_sandbox_verify_policy(const kira_ios_sandbox_policy_t *policy) {
    if (!policy) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!policy->sandbox_enforced ||
        (policy->entitlement_flags & KIRA_IOS_ENT_APP_SANDBOX) == 0U) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    if (policy->landlock_abi_version < KIRA_IOS_LANDLOCK_ABI_V5) {
        return KIRA_IOS_SB_ERR_UNSUPPORTED;
    }
    if ((policy->landlock_fs_allow & policy->landlock_fs_deny) != 0ULL ||
        (policy->landlock_net_allow & policy->landlock_net_deny) != 0ULL ||
        (policy->portal_cap_allow & policy->portal_cap_deny) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if ((policy->landlock_ipc_scope & KIRA_IOS_LL_SCOPE_V6_MASK) != KIRA_IOS_LL_SCOPE_V6_MASK ||
        (policy->userns_isolation & KIRA_IOS_USERNS_BASE_ISOLATION) != KIRA_IOS_USERNS_BASE_ISOLATION) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (policy->landlock_net_allow == 0ULL &&
        (policy->userns_isolation & KIRA_IOS_USERNS_UNSHARE_NET) == 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    /* Bidirectional entitlement-to-capability bitmask enforcement */
    bool ent_nc = (policy->entitlement_flags & KIRA_IOS_ENT_NET_CLIENT) != 0U;
    bool cap_nc = (policy->portal_cap_allow & KIRA_IOS_PORTAL_NET_CLIENT) != 0U &&
                  (policy->landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL;
    if (ent_nc != cap_nc) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    bool ent_ns = (policy->entitlement_flags & KIRA_IOS_ENT_NET_SERVER) != 0U;
    bool cap_ns = (policy->portal_cap_allow & KIRA_IOS_PORTAL_NET_SERVER) != 0U &&
                  (policy->landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) != 0ULL;
    if (ent_ns != cap_ns) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (((policy->entitlement_flags & KIRA_IOS_ENT_DEVICE_CAMERA) != 0U) !=
        ((policy->portal_cap_allow & KIRA_IOS_PORTAL_CAMERA_FD) != 0U)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (((policy->entitlement_flags & KIRA_IOS_ENT_DEVICE_MICROPHONE) != 0U) !=
        ((policy->portal_cap_allow & KIRA_IOS_PORTAL_MIC_FD) != 0U)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (((policy->entitlement_flags & KIRA_IOS_ENT_FILES_USER_RO) != 0U) !=
        ((policy->portal_cap_allow & KIRA_IOS_PORTAL_FILES_RO_FD) != 0U)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    bool ent_kc = (policy->entitlement_flags & KIRA_IOS_ENT_KEYCHAIN_GROUPS) != 0U;
    bool cap_kc = (policy->portal_cap_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) != 0U;
    if (ent_kc != cap_kc || (ent_kc && policy->keychain_group_count == 0U)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    bool ent_ag = (policy->entitlement_flags & KIRA_IOS_ENT_APP_GROUPS) != 0U;
    bool cap_ag = (policy->portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) != 0U;
    if (ent_ag != cap_ag ||
        (ent_ag && (policy->app_group_count == 0U || policy->app_group_count > KIRA_IOS_MAX_APP_GROUPS))) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (policy->default_dp_class < (uint8_t)KIRA_IOS_DP_CLASS_A ||
        policy->default_dp_class > (uint8_t)KIRA_IOS_DP_CLASS_D) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_intersect
 * requires:   a != NULL, b != NULL, out != NULL.
 * ensures:    *out satisfies deny-dominant intersection and kira_ios_sandbox_verify_policy.
 * terminates: O(1)
 * effects:    writes *out.
 */
int kira_ios_sandbox_intersect(const kira_ios_sandbox_policy_t *a,
                               const kira_ios_sandbox_policy_t *b,
                               kira_ios_sandbox_policy_t *out) {
    kira_ios_sandbox_policy_t res;

    if (!a || !b || !out) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    memset(&res, 0, sizeof(res));

    /* Highest required Landlock ABI and mandatory fail-closed sandbox baseline */
    res.landlock_abi_version = (a->landlock_abi_version >= b->landlock_abi_version)
                                   ? a->landlock_abi_version
                                   : b->landlock_abi_version;
    if (res.landlock_abi_version < KIRA_IOS_LANDLOCK_ABI_V6) {
        res.landlock_abi_version = KIRA_IOS_LANDLOCK_ABI_V6;
    }
    res.sandbox_enforced = true;

    /* Deny masks union: any explicit deny in either policy dominates */
    res.landlock_fs_deny  = a->landlock_fs_deny  | b->landlock_fs_deny;
    res.landlock_net_deny = a->landlock_net_deny | b->landlock_net_deny;
    res.portal_cap_deny   = a->portal_cap_deny   | b->portal_cap_deny;

    /* Allow masks intersect and strictly subtract unioned deny masks */
    res.landlock_fs_allow  = (a->landlock_fs_allow  & b->landlock_fs_allow)  & ~res.landlock_fs_deny;
    res.landlock_net_allow = (a->landlock_net_allow & b->landlock_net_allow) & ~res.landlock_net_deny;
    res.portal_cap_allow   = (a->portal_cap_allow   & b->portal_cap_allow)   & ~res.portal_cap_deny;

    /* Restriction & isolation masks union with mandatory baseline enforcement */
    res.landlock_ipc_scope = a->landlock_ipc_scope | b->landlock_ipc_scope |
                             KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL;
    res.userns_isolation   = a->userns_isolation | b->userns_isolation |
                             KIRA_IOS_USERNS_BASE_ISOLATION;
    if (res.landlock_net_allow == 0ULL) {
        res.userns_isolation |= KIRA_IOS_USERNS_UNSHARE_NET;
    }

    /* Reconcile effective entitlement flags with post-deny capability masks */
    res.entitlement_flags = (a->entitlement_flags & b->entitlement_flags) | KIRA_IOS_ENT_APP_SANDBOX;
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_NET_CLIENT) == 0U ||
        (res.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) == 0ULL) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_NET_CLIENT;
        res.portal_cap_allow  &= ~KIRA_IOS_PORTAL_NET_CLIENT;
        res.landlock_net_allow &= ~KIRA_IOS_LL_NET_CONNECT_TCP;
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_NET_SERVER) == 0U ||
        (res.landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_NET_SERVER;
        res.portal_cap_allow  &= ~KIRA_IOS_PORTAL_NET_SERVER;
        res.landlock_net_allow &= ~KIRA_IOS_LL_NET_BIND_TCP;
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_CAMERA_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_DEVICE_CAMERA;
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_MIC_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_DEVICE_MICROPHONE;
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_FILES_RO_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_FILES_USER_RO;
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_KEYCHAIN_GROUPS;
        res.keychain_group_count = 0U;
    } else {
        res.keychain_group_count = (a->keychain_group_count < b->keychain_group_count)
                                       ? a->keychain_group_count
                                       : b->keychain_group_count;
        if (res.keychain_group_count == 0U) {
            res.entitlement_flags &= ~KIRA_IOS_ENT_KEYCHAIN_GROUPS;
            res.portal_cap_allow  &= ~KIRA_IOS_PORTAL_KEYCHAIN_FD;
        }
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_APP_GROUPS;
        res.app_group_count = 0U;
    } else {
        res.app_group_count = (a->app_group_count < b->app_group_count)
                                  ? a->app_group_count
                                  : b->app_group_count;
        if (res.app_group_count == 0U) {
            res.entitlement_flags &= ~KIRA_IOS_ENT_APP_GROUPS;
            res.portal_cap_allow  &= ~KIRA_IOS_PORTAL_APP_GROUPS_FD;
        }
    }

    /* Stricter Data Protection class dominates (Class A=1 < Class D=4) */
    uint8_t dp_a = (a->default_dp_class >= (uint8_t)KIRA_IOS_DP_CLASS_A &&
                    a->default_dp_class <= (uint8_t)KIRA_IOS_DP_CLASS_D)
                       ? a->default_dp_class
                       : (uint8_t)KIRA_IOS_DP_CLASS_C;
    uint8_t dp_b = (b->default_dp_class >= (uint8_t)KIRA_IOS_DP_CLASS_A &&
                    b->default_dp_class <= (uint8_t)KIRA_IOS_DP_CLASS_D)
                       ? b->default_dp_class
                       : (uint8_t)KIRA_IOS_DP_CLASS_C;
    res.default_dp_class = (dp_a < dp_b) ? dp_a : dp_b;

    *out = res;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_score_anomaly
 * requires:   none.
 * ensures:    returns clamped INT8 anomaly score in [0, 127].
 * terminates: O(1)
 * effects:    none (pure).
 */
uint8_t kira_ios_sandbox_score_anomaly(uint32_t traversal_probes,
                                       uint32_t escape_probes,
                                       uint32_t denied_entitlements,
                                       uint32_t invalid_paths) {
    if (traversal_probes >= 4U || escape_probes >= 4U ||
        denied_entitlements >= 8U || invalid_paths >= 8U) {
        return 127U;
    }
    uint32_t s = traversal_probes * 32U + escape_probes * 32U +
                 denied_entitlements * 16U + invalid_paths * 16U;
    return (s > 127U) ? 127U : (uint8_t)s;
}

/*
 * Computes a 0-float INT8 quantized anomaly score in [0, 127].
 * requires:   none.
 * ensures:    returns clamped INT8 anomaly score in [0, 127].
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint8_t kira_ios_sandbox_int8_anomaly_score(uint32_t traversal_probes,
                                                   uint32_t escape_probes,
                                                   uint32_t denied_entitlements,
                                                   uint32_t invalid_paths) {
    return kira_ios_sandbox_score_anomaly(traversal_probes,
                                          escape_probes,
                                          denied_entitlements,
                                          invalid_paths);
}

/*
 * Contract: kira_ios_sandbox_selftest
 * requires:   none.
 * ensures:    returns 0 on pass, negative on failure.
 * terminates: bounded finite test suite.
 * effects:    stack-local tests only; no process-global mutation.
 */
int kira_ios_sandbox_selftest(void) {
    kira_ios_sandbox_policy_t app_req;
    kira_ios_sandbox_policy_t host_cap;
    kira_ios_sandbox_policy_t eff;
    kira_ios_sandbox_policy_t uninit_pol;
    kira_ios_dp_class_t dp = KIRA_IOS_DP_CLASS_D;
    uint64_t fs_h = 0ULL;
    uint64_t net_h = 0ULL;
    uint64_t scoped = 0ULL;

    if (kira_ios_sandbox_init_default(&app_req) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_init_default(&host_cap) != KIRA_IOS_SB_OK) {
        return -1;
    }

    /* App requests network client, camera, mic, files RO, keychain, app groups, DP */
    if (kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.app-sandbox", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.network.client", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.device.camera", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.device.microphone", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.files.user-selected.read-only", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "keychain-access-groups", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&app_req, "com.apple.security.application-groups", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_data_protection(&app_req, "NSFileProtectionComplete") != KIRA_IOS_SB_OK) {
        return -2;
    }

    /* Host policy allows network client & files RO, explicitly denies camera */
    if (kira_ios_sandbox_apply_entitlement(&host_cap, "com.apple.security.network.client", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&host_cap, "com.apple.security.files.user-selected.read-only", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&host_cap, "com.apple.security.device.camera", false) != KIRA_IOS_SB_OK) {
        return -3;
    }

    if (kira_ios_sandbox_intersect(&app_req, &host_cap, &eff) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_verify_policy(&app_req) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_verify_policy(&host_cap) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_verify_policy(&eff) != KIRA_IOS_SB_OK) {
        return -4;
    }

    /* Network client & files RO survive; camera (explicit deny), mic, keychain & app-groups stripped */
    if ((eff.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) == 0ULL ||
        (eff.portal_cap_allow & KIRA_IOS_PORTAL_FILES_RO_FD) == 0U) {
        return -5;
    }
    if ((eff.portal_cap_allow & (KIRA_IOS_PORTAL_CAMERA_FD | KIRA_IOS_PORTAL_MIC_FD |
                                 KIRA_IOS_PORTAL_KEYCHAIN_FD | KIRA_IOS_PORTAL_APP_GROUPS_FD)) != 0U) {
        return -6;
    }
    if ((eff.portal_cap_deny & KIRA_IOS_PORTAL_CAMERA_FD) == 0U ||
        eff.default_dp_class != (uint8_t)KIRA_IOS_DP_CLASS_A) {
        return -7;
    }

    /* Disabling app-sandbox, unknown keys, and uninitialized sandbox must fail closed */
    if (kira_ios_sandbox_apply_entitlement(&eff, "com.apple.security.app-sandbox", false) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED) {
        return -8;
    }
    if (kira_ios_sandbox_apply_entitlement(&eff, "com.apple.private.unlisted", true) != KIRA_IOS_SB_ERR_UNKNOWN_KEY) {
        return -9;
    }
    memset(&uninit_pol, 0, sizeof(uninit_pol));
    if (kira_ios_sandbox_apply_entitlement(&uninit_pol, "com.apple.security.network.client", true) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED) {
        return -16;
    }

    /* Batch apply must be atomic on error (no partial privilege grant) */
    kira_ios_sandbox_policy_t atomic_pol;
    if (kira_ios_sandbox_init_default(&atomic_pol) != KIRA_IOS_SB_OK) {
        return -10;
    }
    const kira_ios_entitlement_kv_t bad_batch[2] = {
        { "com.apple.security.network.client", true },
        { "com.apple.private.unlisted", true }
    };
    if (kira_ios_sandbox_apply_entitlements(&atomic_pol, bad_batch, 2U) != KIRA_IOS_SB_ERR_UNKNOWN_KEY ||
        (atomic_pol.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL) {
        return -11;
    }

    /* Data Protection parser, App Group ID, and Keychain Group ID validation */
    if (kira_ios_sandbox_parse_dp_class("NSFileProtectionCompleteUnlessOpen", &dp) != KIRA_IOS_SB_OK ||
        dp != KIRA_IOS_DP_CLASS_B ||
        kira_ios_sandbox_parse_dp_class("NSFileProtectionInvalid", &dp) != KIRA_IOS_SB_ERR_UNKNOWN_KEY) {
        return -12;
    }
    if (!kira_ios_sandbox_validate_app_group_id("group.com.kira.shared") ||
        !kira_ios_sandbox_validate_app_group_id("AB12CD34EF.group.com.kira.shared") ||
        kira_ios_sandbox_validate_app_group_id("group..escape") ||
        kira_ios_sandbox_validate_app_group_id("badprefix.com.kira")) {
        return -13;
    }
    if (!kira_ios_sandbox_validate_keychain_group_id("AB12CD34EF.com.kira.keychain") ||
        kira_ios_sandbox_validate_keychain_group_id("AB12CD34EF.*") ||
        kira_ios_sandbox_validate_keychain_group_id("com.kira.keychain") ||
        kira_ios_sandbox_validate_keychain_group_id("AB12CD34EF..escape") ||
        kira_ios_sandbox_validate_keychain_group_id(NULL)) {
        return -17;
    }

    /* Policy verifier must reject tampered capability/entitlement mismatches */
    kira_ios_sandbox_policy_t tampered = eff;
    tampered.entitlement_flags |= KIRA_IOS_ENT_DEVICE_CAMERA;
    if (kira_ios_sandbox_verify_policy(&tampered) == KIRA_IOS_SB_OK) {
        return -18;
    }

    /* Landlock ABI v5/v6 mask degradation checks */
    if (kira_ios_sandbox_build_landlock_ruleset(&eff, 6U, &fs_h, &net_h, &scoped) != KIRA_IOS_SB_OK ||
        (fs_h & KIRA_IOS_LL_FS_REFER) == 0ULL ||
        (fs_h & KIRA_IOS_LL_FS_IOCTL_DEV) == 0ULL ||
        (scoped & KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX) == 0ULL ||
        (scoped & KIRA_IOS_LL_SCOPE_SIGNAL) == 0ULL) {
        return -14;
    }
    if (kira_ios_sandbox_build_landlock_ruleset(&eff, 5U, &fs_h, &net_h, &scoped) != KIRA_IOS_SB_OK ||
        (fs_h & KIRA_IOS_LL_FS_IOCTL_DEV) == 0ULL ||
        scoped != 0ULL) {
        return -15;
    }
    if (kira_ios_sandbox_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_ios_sandbox_int8_anomaly_score(1U, 1U, 1U, 1U) == 0U ||
        kira_ios_sandbox_int8_anomaly_score(50U, 50U, 50U, 50U) != 127U ||
        kira_ios_sandbox_score_anomaly(0x08000000U, 0U, 0U, 0U) != 127U) {
        return -16;
    }

    return 0;
}

/* ============================================================================
 * iOS App Container & App Group Boundary Hardening
 * ============================================================================ */

/*
 * Converts an ASCII uppercase character to lowercase.
 * requires:   none.
 * ensures:    returns lowercase ASCII equivalent if c in ['A'..'Z'], else c.
 * terminates: O(1)
 * effects:    none (pure).
 */
static unsigned char ios_ascii_tolower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

/*
 * Case-insensitive equality check between a segment slice and a string literal.
 * requires:   seg != NULL, lit != NULL.
 * ensures:    returns true iff seg[0..seg_len) matches lit[0..lit_len) ignoring ASCII case.
 * terminates: O(lit_len)
 * effects:    none (pure).
 */
static bool ios_segment_eq_ci(const char *seg, size_t seg_len,
                              const char *lit, size_t lit_len) {
    if (!seg || !lit || seg_len != lit_len) {
        return false;
    }
    for (size_t i = 0u; i < lit_len; i++) {
        if (ios_ascii_tolower((unsigned char)seg[i]) !=
            ios_ascii_tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Scans a path for control bytes, traversal segments ('.', '..'), empty segments,
 * backslashes, and percent-encoded NUL/dot/slash bypasses (%00, %2e, %2f, %5c).
 * requires:   path != NULL.
 * ensures:    returns 0 and sets *out_len (if non-NULL) iff path is free of traversal/ctrl.
 * terminates: O(min(|path|, 4096))
 * effects:    writes *out_len if non-NULL.
 */
static int ios_path_has_ctrl_or_traversal(const char *path,
                                          bool reject_empty_segs,
                                          size_t *out_len) {
    size_t i = 0u;
    size_t seg_start = 0u;

    if (!path) {
        return -1;
    }

    for (;; i++) {
        if (i >= 4096u) {
            return -1;
        }
        unsigned char c = (unsigned char)path[i];
        if (c == '\0' || c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len > 255u ||
                (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1u] == '.') ||
                (seg_len == 1u && path[seg_start] == '.')) {
                return -1;
            }
            if (reject_empty_segs && seg_len == 0u) {
                return -1;
            }
            if (c == '\0') {
                break;
            }
            seg_start = i + 1u;
        } else if (c < 0x20u || c == 0x7fu || c == '\\') {
            return -1;
        } else if (c == '%' && (i + 2u) < 4096u &&
                   path[i + 1u] != '\0' && path[i + 2u] != '\0') {
            unsigned char h1 = ios_ascii_tolower((unsigned char)path[i + 1u]);
            unsigned char h2 = ios_ascii_tolower((unsigned char)path[i + 2u]);
            if (h1 == '0' || h1 == '1' ||
                (h1 == '2' && (h2 == '5' || h2 == 'e' || h2 == 'f')) ||
                (h1 == '5' && h2 == 'c') ||
                (h1 == '7' && h2 == 'f')) {
                /* Block percent-encoded control bytes, '%', '.', '/', and '\\' bypasses */
                return -1;
            }
        }
    }

    if (out_len) {
        *out_len = i;
    }
    return 0;
}

/*
 * Validates a single container identifier segment (ASCII alphanumeric start,
 * no '..', max 255 chars).
 * requires:   id != NULL.
 * ensures:    returns true iff id[0..len) is a safe single container identifier.
 * terminates: O(min(len, 255))
 * effects:    none (pure).
 */
static bool ios_is_valid_container_id(const char *id, size_t len) {
    if (!id || len == 0u || len > 255u) {
        return false;
    }
    /* First character must be ASCII alphanumeric (blocks dot-prefixed and leading-hyphen IDs) */
    unsigned char first = (unsigned char)id[0];
    if (!((first >= 'A' && first <= 'Z') ||
          (first >= 'a' && first <= 'z') ||
          (first >= '0' && first <= '9'))) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
        if (c == '.' && (i + 1u) < len && id[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Checks whether container_root matches an allowed iOS container or App Group base
 * with a single valid container/group identifier segment.
 * requires:   container_root != NULL.
 * ensures:    returns true iff container_root is confined to an allowed root prefix.
 * terminates: O(min(root_len, 255))
 * effects:    none (pure).
 */
static bool ios_is_allowed_container_root(const char *container_root, size_t root_len) {
    if (!container_root || root_len == 0u) {
        return false;
    }
    static const struct {
        char   prefix[49];
        size_t len;
        bool   is_app_group;
    } allowed_bases[] = {
        { "/var/mobile/Containers/Data/Application/",         40u, false },
        { "/private/var/mobile/Containers/Data/Application/", 48u, false },
        { "/var/mobile/Containers/Shared/AppGroup/",          39u, true  },
        { "/private/var/mobile/Containers/Shared/AppGroup/",  47u, true  },
        { "/var/kira/ios/containers/",                        25u, false },
        { "/var/kira/ios/app-groups/",                        25u, true  },
    };

    for (size_t i = 0u; i < (sizeof(allowed_bases) / sizeof(allowed_bases[0])); i++) {
        size_t plen = allowed_bases[i].len;
        if (root_len > plen && memcmp(container_root, allowed_bases[i].prefix, plen) == 0) {
            const char *id = container_root + plen;
            size_t id_len = root_len - plen;
            if (!ios_is_valid_container_id(id, id_len)) {
                return false;
            }
            if (allowed_bases[i].is_app_group) {
                return kira_ios_sandbox_validate_app_group_id(id);
            }
            return true;
        }
    }
    return false;
}

/*
 * Validates that rel_subpath is a safe relative path strictly inside
 * Documents/, Library/ (excluding Keychains), or tmp/.
 * requires:   none (NULL returns KIRA_IOS_SB_ERR_ARGS).
 * ensures:    returns KIRA_IOS_SB_OK and sets *out_len (if non-NULL) iff confined.
 * terminates: O(min(|rel_subpath|, 4096))
 * effects:    writes *out_len if non-NULL.
 */
static int ios_validate_rel_subpath(const char *rel_subpath, size_t *out_len) {
    size_t rel_len = 0u;
    size_t prefix_len = 0u;

    if (!rel_subpath || rel_subpath[0] == '\0' || rel_subpath[0] == '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (ios_path_has_ctrl_or_traversal(rel_subpath, true, &rel_len) != 0 || rel_len == 0u) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Enforce strict confinement to Documents/, Library/, or tmp/ */
    if (strncmp(rel_subpath, "Documents/", 10u) == 0) {
        prefix_len = 10u;
    } else if (strncmp(rel_subpath, "Library/", 8u) == 0) {
        prefix_len = 8u;
    } else if (strncmp(rel_subpath, "tmp/", 4u) == 0) {
        prefix_len = 4u;
    } else {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Must target an entry strictly inside the allowed container directory */
    if (rel_len <= prefix_len || rel_subpath[prefix_len] == '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Block direct filesystem access to Library/Keychains (must use Keychain portal) */
    if (prefix_len == 8u) {
        const char *next_seg = rel_subpath + 8u;
        size_t seg_len = 0u;
        while (next_seg[seg_len] != '\0' && next_seg[seg_len] != '/') {
            seg_len++;
        }
        if (ios_segment_eq_ci(next_seg, seg_len, "Keychains", 9u)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
    }

    if (out_len) {
        *out_len = rel_len;
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_container_canonicalize_root
 * requires:   raw_root != NULL, out_canon != NULL, out_cap > 0.
 * ensures:    out_canon holds canonical NUL-terminated root on KIRA_IOS_SB_OK.
 * terminates: O(min(|raw_root|, 4096))
 * effects:    writes out_canon[0..out_cap-1].
 */
int kira_ios_container_canonicalize_root(const char *raw_root,
                                         char *out_canon,
                                         size_t out_cap) {
    size_t tail_len = 0u;
    size_t raw_len = 0u;
    bool has_trailing_slash = false;
    bool prepend_private = false;
    size_t total_len = 0u;

    if (out_canon && out_cap > 0u) {
        out_canon[0] = '\0';
    }
    if (!raw_root || !out_canon || out_cap == 0u || raw_root[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    raw_len = strnlen(raw_root, 4096u);
    if (raw_len <= 1u || raw_len >= 4096u) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (raw_root[raw_len - 1u] == '/') {
        has_trailing_slash = true;
        raw_len--;
    }
    if (raw_len <= 1u) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Validate segments without allowing trailing or repeated slashes */
    if (ios_path_has_ctrl_or_traversal(raw_root + 1u, !has_trailing_slash, &tail_len) != 0) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (has_trailing_slash) {
        /* Re-verify there are no empty internal segments when trailing slash was stripped */
        for (size_t i = 0u; i + 1u < raw_len; i++) {
            if (raw_root[i] == '/' && raw_root[i + 1u] == '/') {
                return KIRA_IOS_SB_ERR_ARGS;
            }
        }
    }

    if (strncmp(raw_root, "/var/mobile/", 12u) == 0) {
        prepend_private = true;
    }

    total_len = raw_len + (prepend_private ? 8u : 0u);
    if (total_len + 1u > out_cap) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (prepend_private) {
        memcpy(out_canon, "/private", 8u);
        memcpy(out_canon + 8u, raw_root, raw_len);
    } else {
        memcpy(out_canon, raw_root, raw_len);
    }
    out_canon[total_len] = '\0';

    if (!ios_is_allowed_container_root(out_canon, total_len)) {
        out_canon[0] = '\0';
        return KIRA_IOS_SB_ERR_ARGS;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_container_validate_path
 * requires:   container_root != NULL, rel_subpath != NULL.
 * ensures:    returns KIRA_IOS_SB_OK iff container_root and rel_subpath are confined.
 * terminates: O(min(|container_root| + |rel_subpath|, 8192))
 * effects:    none (pure).
 */
int kira_ios_container_validate_path(const char *container_root,
                                     const char *rel_subpath) {
    size_t root_tail_len = 0u;
    size_t root_len = 0u;
    size_t rel_len = 0u;

    if (!container_root || container_root[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (ios_path_has_ctrl_or_traversal(container_root + 1u, true, &root_tail_len) != 0) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (ios_validate_rel_subpath(rel_subpath, &rel_len) != KIRA_IOS_SB_OK) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    root_len = root_tail_len + 1u;
    if (root_len <= 1u || (root_len + rel_len + 2u) > 4096u) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /*
     * Enforce strict App Sandbox / App Group container root confinement:
     * blocks host system paths, /private/var/mobile/Library/Keychains, and
     * cross-app container parent directories.
     */
    if (!ios_is_allowed_container_root(container_root, root_len)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_container_check_entitlement
 * requires:   pol != NULL, requested_ent != 0.
 * ensures:    returns KIRA_IOS_SB_OK iff permitted; negative error otherwise.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_container_check_entitlement(const kira_ios_container_policy_t *pol,
                                         uint32_t requested_ent) {
    uint32_t effective_granted;

    if (!pol || requested_ent == 0u) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Enforce mandatory App Sandbox baseline */
    if ((pol->granted_ents & KIRA_IOS_CONTAINER_ENT_SANDBOX) == 0u) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }

    /* Unconditionally deny privileged entitlement for unprivileged apps */
    if ((requested_ent & KIRA_IOS_CONTAINER_ENT_PRIVILEGED) != 0u) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    /* Fail closed on unknown/undefined entitlement bits */
    if ((requested_ent & ~KIRA_IOS_CONTAINER_ENT_ALLOWED_MASK) != 0u) {
        return KIRA_IOS_SB_ERR_UNKNOWN_KEY;
    }

    /* Restrict policy to known non-privileged bits and require full subset match */
    effective_granted = pol->granted_ents & KIRA_IOS_CONTAINER_ENT_ALLOWED_MASK;
    if ((effective_granted & requested_ent) != requested_ent) {
        return KIRA_IOS_SB_ERR_NOT_GRANTED;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Verifies via fstat() that fd refers to a directory.
 * requires:   none (fd < 0 returns false).
 * ensures:    returns true iff fstat(fd) succeeds and S_ISDIR(st.st_mode).
 * terminates: O(1) syscall.
 * effects:    none (kernel stat query).
 */
static bool ios_fd_is_directory(int fd) {
    struct stat st;
    if (fd < 0) {
        return false;
    }
    if (fstat(fd, &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

/*
 * Contract: kira_ios_container_open_root_dirfd
 * requires:   container_root != NULL.
 * ensures:    returns dirfd >= 0 on success, negative error code on failure.
 * terminates: O(min(|container_root|, 4096)) + open/fstat syscalls.
 * effects:    opens a directory file descriptor on success.
 */
int kira_ios_container_open_root_dirfd(const char *container_root) {
    size_t root_tail_len = 0u;
    size_t root_len = 0u;
    int fd;

    if (!container_root || container_root[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (ios_path_has_ctrl_or_traversal(container_root + 1u, true, &root_tail_len) != 0) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    root_len = root_tail_len + 1u;
    if (!ios_is_allowed_container_root(container_root, root_len)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    fd = open(container_root, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    if (!ios_fd_is_directory(fd)) {
        close(fd);
        return -ENOTDIR;
    }
    return fd;
}

/*
 * Contract: kira_ios_container_openat_confined
 * requires:   container_dirfd >= 0, rel_subpath != NULL.
 * ensures:    returns fd >= 0 strictly beneath container_dirfd, or negative -errno.
 * terminates: O(min(|rel_subpath|, 4096)) + fstat/openat2 syscalls.
 * effects:    opens a file descriptor beneath container_dirfd on success.
 */
int kira_ios_container_openat_confined(int container_dirfd,
                                       const char *rel_subpath,
                                       int flags) {
    if (container_dirfd < 0 || ios_validate_rel_subpath(rel_subpath, NULL) != KIRA_IOS_SB_OK) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if ((flags & O_PATH) != 0 || ((flags & O_DIRECTORY) != 0 && (flags & O_CREAT) != 0)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!ios_fd_is_directory(container_dirfd)) {
        return -ENOTDIR;
    }

#if defined(__linux__) && defined(SYS_openat2)
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC | O_NOFOLLOW);
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        how.mode = 0600U;
    } else {
        how.mode = 0U;
    }
    how.resolve = (uint64_t)(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);

    long rc = syscall(SYS_openat2, container_dirfd, rel_subpath, &how, sizeof(how));
    if (rc < 0L) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    return (int)rc;
#else
    (void)flags;
    /* Fail closed rather than downgrading to symlink-vulnerable openat() */
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_scrub_fds
 * requires:   none.
 * ensures:    FDs >= first_fd are closed or marked CLOEXEC on KIRA_IOS_SB_OK.
 * terminates: O(1) syscall.
 * effects:    modifies process FD table via close_range().
 */
int kira_ios_sandbox_scrub_fds(unsigned int first_fd, bool cloexec_only) {
#if defined(__linux__) && defined(SYS_close_range)
    unsigned int flags = cloexec_only ? CLOSE_RANGE_CLOEXEC : 0U;
    long rc = syscall(SYS_close_range, first_fd, ~0U, flags);
    if (rc < 0L) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    return KIRA_IOS_SB_OK;
#else
    (void)first_fd;
    (void)cloexec_only;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_probe_landlock_abi
 * requires:   none.
 * ensures:    returns ABI >= 1 or negative -errno.
 * terminates: O(1) syscall.
 * effects:    none (kernel query).
 */
int kira_ios_sandbox_probe_landlock_abi(void) {
#if defined(__linux__) && defined(SYS_landlock_create_ruleset)
    long abi = syscall(SYS_landlock_create_ruleset,
                       NULL,
                       (size_t)0U,
                       (uint32_t)LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0L) {
        int err = errno;
        return (err > 0) ? -err : -EOPNOTSUPP;
    }
    return (int)abi;
#else
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_build_landlock_ruleset
 * requires:   pol != NULL, kernel_abi > 0, out_fs_handled != NULL,
 *             out_net_handled != NULL, out_scoped != NULL.
 * ensures:    outputs populated for kernel_abi on KIRA_IOS_SB_OK.
 * terminates: O(1)
 * effects:    writes *out_fs_handled, *out_net_handled, *out_scoped.
 */
int kira_ios_sandbox_build_landlock_ruleset(const kira_ios_sandbox_policy_t *pol,
                                            uint32_t kernel_abi,
                                            uint64_t *out_fs_handled,
                                            uint64_t *out_net_handled,
                                            uint64_t *out_scoped) {
    uint64_t fs_mask = 0ULL;
    uint64_t net_mask = 0ULL;
    uint64_t scope_mask = 0ULL;

    if (!pol || !out_fs_handled || !out_net_handled || !out_scoped || kernel_abi == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    int verify_rc = kira_ios_sandbox_verify_policy(pol);
    if (verify_rc != KIRA_IOS_SB_OK) {
        return verify_rc;
    }

    if (kernel_abi >= 5U) {
        fs_mask = KIRA_IOS_LL_FS_V5_MASK;
    } else if (kernel_abi >= 3U) {
        fs_mask = KIRA_IOS_LL_FS_V3_MASK;
    } else if (kernel_abi >= 2U) {
        fs_mask = KIRA_IOS_LL_FS_V2_MASK;
    } else {
        fs_mask = KIRA_IOS_LL_FS_V1_MASK;
    }

    if (kernel_abi >= 4U) {
        net_mask = KIRA_IOS_LL_NET_V4_MASK;
    }

    if (kernel_abi >= 6U) {
        scope_mask = (pol->landlock_ipc_scope | KIRA_IOS_LL_SCOPE_V6_MASK) &
                     KIRA_IOS_LL_SCOPE_V6_MASK;
    }

    *out_fs_handled  = fs_mask;
    *out_net_handled = net_mask;
    *out_scoped      = scope_mask;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_enforce_landlock
 * requires:   pol != NULL, container_dirfd >= 0, group_count <= KIRA_IOS_MAX_APP_GROUPS,
 *             (group_count == 0 || app_group_dirfds != NULL).
 * ensures:    calling thread is Landlock-confined on KIRA_IOS_SB_OK.
 * terminates: O(group_count) + bounded Landlock/prctl/close_range syscalls.
 * effects:    restricts calling thread's Landlock/no_new_privs and FD CLOEXEC state.
 */
int kira_ios_sandbox_enforce_landlock(const kira_ios_sandbox_policy_t *pol,
                                      int container_dirfd,
                                      const int *app_group_dirfds,
                                      size_t group_count) {
    if (!pol || container_dirfd < 0 || group_count > KIRA_IOS_MAX_APP_GROUPS ||
        (!app_group_dirfds && group_count > 0U)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!pol->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    if (group_count > 0U &&
        ((pol->portal_cap_deny & KIRA_IOS_PORTAL_APP_GROUPS_FD) != 0U ||
         (pol->portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) == 0U ||
         (pol->entitlement_flags & KIRA_IOS_ENT_APP_GROUPS) == 0U ||
         group_count > pol->app_group_count)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (!ios_fd_is_directory(container_dirfd)) {
        return -ENOTDIR;
    }
    for (size_t i = 0U; i < group_count; i++) {
        if (!ios_fd_is_directory(app_group_dirfds[i])) {
            return -ENOTDIR;
        }
    }

#if defined(__linux__) && defined(SYS_landlock_create_ruleset) && \
    defined(SYS_landlock_add_rule) && defined(SYS_landlock_restrict_self)
    int abi = kira_ios_sandbox_probe_landlock_abi();
    if (abi < 0) {
        return abi;
    }
    if ((uint32_t)abi < KIRA_IOS_LANDLOCK_ABI_V5) {
        return KIRA_IOS_SB_ERR_UNSUPPORTED;
    }

    kira_ios_ll_ruleset_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    int rc = kira_ios_sandbox_build_landlock_ruleset(pol,
                                                     (uint32_t)abi,
                                                     &attr.handled_access_fs,
                                                     &attr.handled_access_net,
                                                     &attr.scoped);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }
    /* Restrict handled_access_net to denied/ungranted rights so permitted TCP
     * client/server entitlements are not blocked without per-port rules. */
    attr.handled_access_net &= ~(pol->landlock_net_allow & ~pol->landlock_net_deny);

    size_t attr_size = ((uint32_t)abi >= KIRA_IOS_LANDLOCK_ABI_V6)
                           ? sizeof(attr)
                           : offsetof(kira_ios_ll_ruleset_attr_t, scoped);

    long ruleset_fd = syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0U);
    if (ruleset_fd < 0L) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }

    uint64_t allowed_fs = (pol->landlock_fs_allow & ~pol->landlock_fs_deny) &
                          attr.handled_access_fs;
    if (allowed_fs != 0ULL) {
        kira_ios_ll_path_beneath_attr_t rule;
        memset(&rule, 0, sizeof(rule));
        rule.allowed_access = allowed_fs;
        rule.parent_fd      = (int32_t)container_dirfd;
        if (syscall(SYS_landlock_add_rule,
                    (int)ruleset_fd,
                    (uint32_t)LANDLOCK_RULE_PATH_BENEATH,
                    &rule,
                    0U) < 0L) {
            int err = errno;
            close((int)ruleset_fd);
            return (err > 0) ? -err : -EIO;
        }

        for (size_t i = 0U; i < group_count; i++) {
            rule.parent_fd = (int32_t)app_group_dirfds[i];
            if (syscall(SYS_landlock_add_rule,
                        (int)ruleset_fd,
                        (uint32_t)LANDLOCK_RULE_PATH_BENEATH,
                        &rule,
                        0U) < 0L) {
                int err = errno;
                close((int)ruleset_fd);
                return (err > 0) ? -err : -EIO;
            }
        }
    }

    /* Scrub ambient host FDs (>= 3) with CLOSE_RANGE_CLOEXEC before restricting */
    rc = kira_ios_sandbox_scrub_fds(3U, true);
    if (rc != KIRA_IOS_SB_OK) {
        close((int)ruleset_fd);
        return rc;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        int err = errno;
        close((int)ruleset_fd);
        return (err > 0) ? -err : -EPERM;
    }

    if (syscall(SYS_landlock_restrict_self, (int)ruleset_fd, 0U) < 0L) {
        int err = errno;
        close((int)ruleset_fd);
        return (err > 0) ? -err : -EIO;
    }

    close((int)ruleset_fd);
    return KIRA_IOS_SB_OK;
#else
    return -ENOSYS;
#endif
}

/* ============================================================================
 * 2 MiB+ MADV_HUGEPAGE Sandbox Rule & Container Path Set Arena
 * ============================================================================ */

/*
 * Contract: kira_ios_sandbox_arena_init
 * requires:   arena != NULL.
 * ensures:    arena->backing holds >= max(min_bytes, 2 MiB) MADV_HUGEPAGE memory
 *             partitioned into rules[] and paths[] on KIRA_IOS_SB_OK.
 * terminates: O(1)
 * effects:    allocates hugepage-backed memory into *arena.
 */
int kira_ios_sandbox_arena_init(kira_ios_sandbox_arena_t *arena, size_t min_bytes) {
    size_t req_bytes;
    size_t half_bytes;
    uintptr_t base_addr;
    uintptr_t path_addr;

    if (!arena) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    req_bytes = (min_bytes < KIRA_IOS_ARENA_MIN_BYTES)
                    ? KIRA_IOS_ARENA_MIN_BYTES
                    : kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (req_bytes == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (!kira_huge_alloc(req_bytes, true, &arena->backing) ||
        !kira_huge_truss_buf_valid(&arena->backing, req_bytes)) {
        kira_huge_free(&arena->backing);
        return KIRA_IOS_SB_ERR_NOMEM;
    }

    arena->arena_bytes = (uint64_t)((arena->backing.mapped_len > 0U)
                                        ? arena->backing.mapped_len
                                        : req_bytes);
    half_bytes = (size_t)(arena->arena_bytes / 2U);
    /* Align second partition to 16 bytes */
    half_bytes &= ~(size_t)15U;

    base_addr = (uintptr_t)arena->backing.ptr;
    path_addr = base_addr + half_bytes;

    arena->rules         = (kira_ios_arena_rule_t *)(void *)base_addr;
    arena->rule_count    = 0U;
    arena->rule_capacity = half_bytes / sizeof(kira_ios_arena_rule_t);
    arena->paths         = (kira_ios_arena_path_t *)(void *)path_addr;
    arena->path_count    = 0U;
    arena->path_capacity = ((size_t)arena->arena_bytes - half_bytes) / sizeof(kira_ios_arena_path_t);

    if (arena->rule_capacity == 0U || arena->path_capacity == 0U) {
        kira_huge_free(&arena->backing);
        memset(arena, 0, sizeof(*arena));
        return KIRA_IOS_SB_ERR_NOMEM;
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_arena_destroy
 * requires:   none (safe on NULL or already-destroyed arena).
 * ensures:    arena->backing.ptr == NULL, rule_count == 0, path_count == 0.
 * terminates: O(arena_bytes) for explicit_bzero + O(1) munmap/free.
 * effects:    zeroes and releases arena backing memory.
 */
void kira_ios_sandbox_arena_destroy(kira_ios_sandbox_arena_t *arena) {
    if (!arena) {
        return;
    }
    if (arena->backing.ptr != NULL && arena->arena_bytes > 0U) {
        explicit_bzero(arena->backing.ptr, (size_t)arena->arena_bytes);
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_ios_sandbox_arena_add_rule
 * requires:   arena != NULL, arena->rules != NULL, target != NULL.
 * ensures:    rule appended with allow_mask & ~deny_mask on KIRA_IOS_SB_OK.
 * terminates: O(min(|target|, KIRA_IOS_ARENA_TARGET_MAX))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_rule(kira_ios_sandbox_arena_t *arena,
                                    kira_ios_rule_kind_t kind,
                                    uint32_t flags,
                                    uint64_t allow_mask,
                                    uint64_t deny_mask,
                                    int32_t dirfd,
                                    kira_ios_dp_class_t dp_class,
                                    const char *target) {
    size_t tlen;
    kira_ios_arena_rule_t *slot;

    if (!arena || !arena->rules || !target || target[0] == '\0' ||
        kind <= KIRA_IOS_RULE_NONE || kind > KIRA_IOS_RULE_PORTAL_CAP) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (dp_class < KIRA_IOS_DP_CLASS_A || dp_class > KIRA_IOS_DP_CLASS_D) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (arena->rule_count >= arena->rule_capacity) {
        return KIRA_IOS_SB_ERR_FULL;
    }

    tlen = strnlen(target, KIRA_IOS_ARENA_TARGET_MAX);
    if (tlen >= KIRA_IOS_ARENA_TARGET_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    slot = &arena->rules[arena->rule_count];
    memset(slot, 0, sizeof(*slot));
    slot->kind       = (uint32_t)kind;
    slot->flags      = flags;
    slot->deny_mask  = deny_mask;
    slot->allow_mask = allow_mask & ~deny_mask;
    slot->dirfd      = dirfd;
    slot->dp_class   = (uint8_t)dp_class;
    memcpy(slot->target, target, tlen);
    slot->target[tlen] = '\0';

    arena->rule_count++;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_arena_add_container_path
 * requires:   arena != NULL, arena->paths != NULL, container_root != NULL.
 * ensures:    canonicalized root and validated subpath stored on KIRA_IOS_SB_OK.
 * terminates: O(min(|container_root| + |rel_subpath|, 4096))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_container_path(kira_ios_sandbox_arena_t *arena,
                                              const char *container_root,
                                              const char *rel_subpath,
                                              uint32_t flags,
                                              int32_t dirfd) {
    kira_ios_arena_path_t *slot;
    size_t slen = 0U;

    if (!arena || !arena->paths || !container_root) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (arena->path_count >= arena->path_capacity) {
        return KIRA_IOS_SB_ERR_FULL;
    }

    slot = &arena->paths[arena->path_count];
    memset(slot, 0, sizeof(*slot));

    if (kira_ios_container_canonicalize_root(container_root, slot->root, sizeof(slot->root)) != KIRA_IOS_SB_OK) {
        memset(slot, 0, sizeof(*slot));
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (rel_subpath != NULL) {
        if (ios_validate_rel_subpath(rel_subpath, &slen) != KIRA_IOS_SB_OK ||
            slen >= sizeof(slot->subpath)) {
            memset(slot, 0, sizeof(*slot));
            return KIRA_IOS_SB_ERR_ARGS;
        }
        memcpy(slot->subpath, rel_subpath, slen);
        slot->subpath[slen] = '\0';
    }

    slot->flags = flags;
    slot->dirfd = dirfd;
    arena->path_count++;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_arena_add_app_group
 * requires:   arena != NULL, policy != NULL, group_id != NULL, group_root != NULL.
 * ensures:    App Group entry recorded iff policy grants APP_GROUPS and syntax is valid.
 * terminates: O(min(|group_id| + |group_root|, 4096))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_app_group(kira_ios_sandbox_arena_t *arena,
                                         const kira_ios_sandbox_policy_t *policy,
                                         const char *group_id,
                                         const char *group_root,
                                         int32_t dirfd) {
    int rc;

    if (!arena || !policy || !group_id || !group_root) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!policy->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_APP_GROUPS_FD) != 0U ||
        (policy->portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) == 0U ||
        (policy->entitlement_flags & KIRA_IOS_ENT_APP_GROUPS) == 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (!kira_ios_sandbox_validate_app_group_id(group_id)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    rc = kira_ios_sandbox_arena_add_container_path(arena,
                                                   group_root,
                                                   NULL,
                                                   KIRA_IOS_PORTAL_APP_GROUPS_FD,
                                                   dirfd);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    rc = kira_ios_sandbox_arena_add_rule(arena,
                                         KIRA_IOS_RULE_APP_GROUP,
                                         KIRA_IOS_PORTAL_APP_GROUPS_FD,
                                         policy->landlock_fs_allow,
                                         policy->landlock_fs_deny,
                                         dirfd,
                                         (kira_ios_dp_class_t)policy->default_dp_class,
                                         group_id);
    if (rc != KIRA_IOS_SB_OK) {
        arena->path_count--;
        memset(&arena->paths[arena->path_count], 0, sizeof(arena->paths[0]));
        return rc;
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_arena_add_keychain_group
 * requires:   arena != NULL, policy != NULL, group_id != NULL.
 * ensures:    Keychain rule recorded iff policy grants KEYCHAIN_GROUPS and syntax is valid.
 * terminates: O(min(|group_id|, 128))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_keychain_group(kira_ios_sandbox_arena_t *arena,
                                              const kira_ios_sandbox_policy_t *policy,
                                              const char *group_id) {
    if (!arena || !policy || !group_id) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!policy->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    if ((policy->portal_cap_deny & KIRA_IOS_PORTAL_KEYCHAIN_FD) != 0U ||
        (policy->portal_cap_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) == 0U ||
        (policy->entitlement_flags & KIRA_IOS_ENT_KEYCHAIN_GROUPS) == 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (!kira_ios_sandbox_validate_keychain_group_id(group_id)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    return kira_ios_sandbox_arena_add_rule(arena,
                                           KIRA_IOS_RULE_KEYCHAIN,
                                           KIRA_IOS_PORTAL_KEYCHAIN_FD,
                                           (uint64_t)KIRA_IOS_PORTAL_KEYCHAIN_FD,
                                           (uint64_t)policy->portal_cap_deny,
                                           -1,
                                           (kira_ios_dp_class_t)policy->default_dp_class,
                                           group_id);
}

/* ============================================================================
 * 4-Class fscrypt v2 BFU/AFU Keybag State Machine (0 B .bss, 0 B .data)
 * ============================================================================ */

/*
 * Maps Data Protection class enum to keybag slot index [0..3].
 * requires:   none.
 * ensures:    returns slot index < 4 for valid Class A..D, else KIRA_IOS_VAULT_NUM_CLASSES.
 * terminates: O(1)
 * effects:    none (pure).
 */
static size_t ios_vault_slot_index(kira_ios_dp_class_t dp_class) {
    switch (dp_class) {
        case KIRA_IOS_DP_CLASS_A: return 0U;
        case KIRA_IOS_DP_CLASS_B: return 1U;
        case KIRA_IOS_DP_CLASS_C: return 2U;
        case KIRA_IOS_DP_CLASS_D: return 3U;
        default:                  return KIRA_IOS_VAULT_NUM_CLASSES;
    }
}

#ifdef __linux__
typedef union {
    struct fscrypt_add_key_arg arg;
    uint8_t                    bytes[sizeof(struct fscrypt_add_key_arg) + KIRA_IOS_VAULT_RAW_KEY_LEN];
} kira_ios_fscrypt_add_buf_t;

/*
 * Adds an fscrypt v2 key to the kernel keyring for container_dirfd and scrubs stack buffer.
 * requires:   slot != NULL, raw_key != NULL, raw_key_len == KIRA_IOS_VAULT_RAW_KEY_LEN,
 *             container_dirfd is a directory FD.
 * ensures:    slot->key_id populated on KIRA_IOS_VAULT_OK; stack buffer scrubbed via explicit_bzero.
 * terminates: O(1) ioctl + mlock/munlock.
 * effects:    updates kernel fscrypt keyring and slot->key_id.
 */
static int ios_vault_fscrypt_add_key(int container_dirfd,
                                     kira_ios_class_key_slot_t *slot,
                                     const uint8_t *raw_key,
                                     size_t raw_key_len) {
    kira_ios_fscrypt_add_buf_t buf;
    bool locked = false;
    int rc = KIRA_IOS_VAULT_OK;

    if (!slot || !raw_key || raw_key_len != KIRA_IOS_VAULT_RAW_KEY_LEN ||
        !ios_fd_is_directory(container_dirfd)) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    memset(&buf, 0, sizeof(buf));
    if (mlock(&buf, sizeof(buf)) == 0) {
        locked = true;
    }

    buf.arg.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    buf.arg.raw_size      = (uint32_t)KIRA_IOS_VAULT_RAW_KEY_LEN;
    memcpy(buf.bytes + sizeof(struct fscrypt_add_key_arg),
           raw_key,
           KIRA_IOS_VAULT_RAW_KEY_LEN);

    if (ioctl(container_dirfd, FS_IOC_ADD_ENCRYPTION_KEY, &buf.arg) != 0) {
        rc = KIRA_IOS_VAULT_ERR_IOCTL;
    } else {
        memcpy(slot->key_id,
               buf.arg.key_spec.u.identifier,
               KIRA_IOS_VAULT_KEY_ID_LEN);
    }

    explicit_bzero(&buf, sizeof(buf));
    if (locked) {
        (void)munlock(&buf, sizeof(buf));
    }
    return rc;
}

/*
 * Evicts an fscrypt v2 key from container_dirfd, failing closed on FILES_BUSY.
 * requires:   slot != NULL, container_dirfd is a directory FD.
 * ensures:    returns KIRA_IOS_VAULT_ERR_FILES_BUSY if open files still hold the key.
 * terminates: O(1) ioctl.
 * effects:    updates kernel fscrypt keyring and slot->evict_pending_busy.
 */
static int ios_vault_fscrypt_remove_key(int container_dirfd,
                                        kira_ios_class_key_slot_t *slot) {
    struct fscrypt_remove_key_arg rm;

    if (!slot || !ios_fd_is_directory(container_dirfd)) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    memset(&rm, 0, sizeof(rm));
    rm.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    memcpy(rm.key_spec.u.identifier, slot->key_id, KIRA_IOS_VAULT_KEY_ID_LEN);

    if (ioctl(container_dirfd, FS_IOC_REMOVE_ENCRYPTION_KEY, &rm) != 0) {
        explicit_bzero(&rm, sizeof(rm));
        return KIRA_IOS_VAULT_ERR_IOCTL;
    }

    uint32_t status = rm.removal_status_flags;
    explicit_bzero(&rm, sizeof(rm));

    if ((status & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY) != 0U) {
        slot->evict_pending_busy = true;
        return KIRA_IOS_VAULT_ERR_FILES_BUSY;
    }

    slot->evict_pending_busy = false;
    return KIRA_IOS_VAULT_OK;
}
#endif

/*
 * Contract: kira_ios_vault_init
 * requires:   kb != NULL.
 * ensures:    *kb zeroed and initialized in BFU with Class D loaded on KIRA_IOS_VAULT_OK.
 * terminates: O(1)
 * effects:    writes *kb.
 */
int kira_ios_vault_init(kira_ios_vault_keybag_t *kb,
                        bool tpm2_backed,
                        bool fscrypt_v2_ready) {
    if (!kb) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    explicit_bzero(kb, sizeof(*kb));
    kb->lock_state       = KIRA_IOS_LOCK_BFU;
    kb->tpm2_backed      = tpm2_backed;
    kb->fscrypt_v2_ready = fscrypt_v2_ready;
    kb->shredded         = false;
    kb->transition_seq   = 0U;

    kb->slots[0].dp_class = KIRA_IOS_DP_CLASS_A;
    kb->slots[1].dp_class = KIRA_IOS_DP_CLASS_B;
    kb->slots[2].dp_class = KIRA_IOS_DP_CLASS_C;
    kb->slots[3].dp_class = KIRA_IOS_DP_CLASS_D;

    /* Before First Unlock (BFU): only Class D is active */
    kb->slots[3].key_loaded = true;
    return KIRA_IOS_VAULT_OK;
}

/*
 * Contract: kira_ios_vault_transition_lock_state
 * requires:   kb != NULL.
 * ensures:    state and slot keys updated atomically or fail closed without stale state.
 * terminates: O(1)
 * effects:    mutates *kb and kernel fscrypt keyring when fscrypt_v2_ready.
 */
int kira_ios_vault_transition_lock_state(kira_ios_vault_keybag_t *kb,
                                         kira_ios_lock_state_t next_state,
                                         int container_dirfd,
                                         const uint8_t *raw_key_opt,
                                         size_t raw_key_len) {
    if (!kb) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }
    if (kb->shredded) {
        return KIRA_IOS_VAULT_ERR_SHREDDED;
    }
    if (next_state != KIRA_IOS_LOCK_BFU &&
        next_state != KIRA_IOS_LOCK_UNLOCKED &&
        next_state != KIRA_IOS_LOCK_AFU) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    /* Idempotent no-op when already in target state (and no pending busy eviction) */
    if (next_state == kb->lock_state && !kb->slots[0].evict_pending_busy) {
        return KIRA_IOS_VAULT_OK;
    }

    /* Cannot transition back to BFU (requires reboot or shred_all) or jump BFU -> AFU */
    if (next_state == KIRA_IOS_LOCK_BFU ||
        (kb->lock_state == KIRA_IOS_LOCK_BFU && next_state == KIRA_IOS_LOCK_AFU)) {
        return KIRA_IOS_VAULT_ERR_STATE;
    }

    if (kb->lock_state == KIRA_IOS_LOCK_BFU && next_state == KIRA_IOS_LOCK_UNLOCKED) {
        /* First unlock: load Classes A, B, C atomically */
        if (kb->fscrypt_v2_ready) {
            if (container_dirfd < 0) {
                return KIRA_IOS_VAULT_ERR_ARGS;
            }
#ifdef __linux__
            for (size_t i = 0U; i < 3U; i++) {
                int rc = ios_vault_fscrypt_add_key(container_dirfd,
                                                   &kb->slots[i],
                                                   raw_key_opt,
                                                   raw_key_len);
                if (rc != KIRA_IOS_VAULT_OK) {
                    for (size_t j = 0U; j < i; j++) {
                        (void)ios_vault_fscrypt_remove_key(container_dirfd, &kb->slots[j]);
                        explicit_bzero(kb->slots[j].key_id, sizeof(kb->slots[j].key_id));
                        kb->slots[j].evict_pending_busy = false;
                    }
                    return rc;
                }
            }
#else
            (void)raw_key_opt;
            (void)raw_key_len;
            return KIRA_IOS_VAULT_ERR_IOCTL;
#endif
        } else {
            (void)raw_key_opt;
            (void)raw_key_len;
        }
        kb->slots[0].key_loaded         = true;
        kb->slots[0].evict_pending_busy = false;
        kb->slots[1].key_loaded         = true;
        kb->slots[2].key_loaded         = true;
        kb->lock_state                  = KIRA_IOS_LOCK_UNLOCKED;
        kb->transition_seq++;
        return KIRA_IOS_VAULT_OK;
    }

    if (kb->lock_state == KIRA_IOS_LOCK_UNLOCKED && next_state == KIRA_IOS_LOCK_AFU) {
        /* Device lock: evict Class A fail-closed on FILES_BUSY */
        if (kb->fscrypt_v2_ready) {
            if (container_dirfd < 0) {
                return KIRA_IOS_VAULT_ERR_ARGS;
            }
#ifdef __linux__
            int rc = ios_vault_fscrypt_remove_key(container_dirfd, &kb->slots[0]);
            if (rc != KIRA_IOS_VAULT_OK) {
                /* Do NOT report Class A evicted when FILES_BUSY or ioctl error occurs */
                return rc;
            }
#else
            return KIRA_IOS_VAULT_ERR_IOCTL;
#endif
        }
        explicit_bzero(kb->slots[0].key_id, sizeof(kb->slots[0].key_id));
        explicit_bzero(kb->slots[0].sealed_blob, sizeof(kb->slots[0].sealed_blob));
        kb->slots[0].key_loaded         = false;
        kb->slots[0].evict_pending_busy = false;
        kb->lock_state                  = KIRA_IOS_LOCK_AFU;
        kb->transition_seq++;
        return KIRA_IOS_VAULT_OK;
    }

    if (kb->lock_state == KIRA_IOS_LOCK_AFU && next_state == KIRA_IOS_LOCK_UNLOCKED) {
        /* Subsequent unlock: reload Class A */
        if (kb->fscrypt_v2_ready) {
            if (container_dirfd < 0) {
                return KIRA_IOS_VAULT_ERR_ARGS;
            }
#ifdef __linux__
            int rc = ios_vault_fscrypt_add_key(container_dirfd,
                                               &kb->slots[0],
                                               raw_key_opt,
                                               raw_key_len);
            if (rc != KIRA_IOS_VAULT_OK) {
                return rc;
            }
#else
            return KIRA_IOS_VAULT_ERR_IOCTL;
#endif
        }
        kb->slots[0].key_loaded         = true;
        kb->slots[0].evict_pending_busy = false;
        kb->lock_state                  = KIRA_IOS_LOCK_UNLOCKED;
        kb->transition_seq++;
        return KIRA_IOS_VAULT_OK;
    }

    return KIRA_IOS_VAULT_ERR_STATE;
}

/*
 * Contract: kira_ios_vault_check_access
 * requires:   kb != NULL.
 * ensures:    returns KIRA_IOS_VAULT_OK iff access is permitted in kb->lock_state.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_vault_check_access(const kira_ios_vault_keybag_t *kb,
                                kira_ios_dp_class_t dp_class,
                                bool is_write,
                                bool is_already_open) {
    size_t idx;

    if (!kb) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }
    if (kb->shredded) {
        return KIRA_IOS_VAULT_ERR_SHREDDED;
    }
    if (kb->lock_state != KIRA_IOS_LOCK_BFU &&
        kb->lock_state != KIRA_IOS_LOCK_UNLOCKED &&
        kb->lock_state != KIRA_IOS_LOCK_AFU) {
        return KIRA_IOS_VAULT_ERR_STATE;
    }

    idx = ios_vault_slot_index(dp_class);
    if (idx >= KIRA_IOS_VAULT_NUM_CLASSES) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }
    if (!kb->slots[idx].key_loaded) {
        return KIRA_IOS_VAULT_ERR_DENIED;
    }

    switch (dp_class) {
        case KIRA_IOS_DP_CLASS_A:
            /* Class A: strictly UNLOCKED only; revoked in BFU & AFU even if open */
            if (kb->lock_state == KIRA_IOS_LOCK_UNLOCKED &&
                !kb->slots[0].evict_pending_busy) {
                return KIRA_IOS_VAULT_OK;
            }
            return KIRA_IOS_VAULT_ERR_DENIED;

        case KIRA_IOS_DP_CLASS_B:
            /* Class B: UNLOCKED, or already-open / locked-write dropbox in AFU; denied in BFU */
            if (kb->lock_state == KIRA_IOS_LOCK_UNLOCKED) {
                return KIRA_IOS_VAULT_OK;
            }
            if (kb->lock_state == KIRA_IOS_LOCK_AFU && (is_already_open || is_write)) {
                return KIRA_IOS_VAULT_OK;
            }
            return KIRA_IOS_VAULT_ERR_DENIED;

        case KIRA_IOS_DP_CLASS_C:
            /* Class C: UNLOCKED & AFU; denied in BFU */
            if (kb->lock_state == KIRA_IOS_LOCK_UNLOCKED ||
                kb->lock_state == KIRA_IOS_LOCK_AFU) {
                return KIRA_IOS_VAULT_OK;
            }
            return KIRA_IOS_VAULT_ERR_DENIED;

        case KIRA_IOS_DP_CLASS_D:
            /* Class D: available in all lock states until shredded */
            return KIRA_IOS_VAULT_OK;

        default:
            return KIRA_IOS_VAULT_ERR_ARGS;
    }
}

/*
 * Contract: kira_ios_vault_shred_all
 * requires:   kb != NULL.
 * ensures:    all 4 key slots zeroed, kb->shredded == true, kb->lock_state == BFU.
 * terminates: O(1)
 * effects:    zeroes *kb and evicts kernel fscrypt keys when fscrypt_v2_ready.
 */
int kira_ios_vault_shred_all(kira_ios_vault_keybag_t *kb, int container_dirfd) {
    int first_busy_rc = KIRA_IOS_VAULT_OK;

    if (!kb) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    for (size_t i = 0U; i < KIRA_IOS_VAULT_NUM_CLASSES; i++) {
        if (kb->fscrypt_v2_ready && kb->slots[i].key_loaded) {
            if (container_dirfd < 0) {
                if (first_busy_rc == KIRA_IOS_VAULT_OK) {
                    first_busy_rc = KIRA_IOS_VAULT_ERR_ARGS;
                }
            } else {
#ifdef __linux__
                int rc = ios_vault_fscrypt_remove_key(container_dirfd, &kb->slots[i]);
                if (rc != KIRA_IOS_VAULT_OK && first_busy_rc == KIRA_IOS_VAULT_OK) {
                    first_busy_rc = rc;
                }
#else
                if (first_busy_rc == KIRA_IOS_VAULT_OK) {
                    first_busy_rc = KIRA_IOS_VAULT_ERR_IOCTL;
                }
#endif
            }
        }
        explicit_bzero(kb->slots[i].key_id, sizeof(kb->slots[i].key_id));
        explicit_bzero(kb->slots[i].sealed_blob, sizeof(kb->slots[i].sealed_blob));
        kb->slots[i].key_loaded         = false;
        kb->slots[i].evict_pending_busy = false;
    }

    kb->lock_state = KIRA_IOS_LOCK_BFU;
    kb->shredded   = true;
    kb->transition_seq++;
    return first_busy_rc;
}

/*
 * Tests kernel-atomic openat2() symlink/traversal rejection in a temporary /tmp dir.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error code on failure.
 * terminates: O(1) bounded temp directory operations.
 * effects:    creates and removes temporary directory under /tmp.
 */
static int selftest_openat2_confinement(void) {
    char tmpl[] = "/tmp/kira_ios_sb_XXXXXX";
    char docs_dir[64];
    char ok_file[80];
    char link_file[80];
    int dirfd = -1;
    int fd = -1;
    int rc = KIRA_IOS_SB_OK;

    if (!mkdtemp(tmpl)) {
        return -20;
    }

    size_t tlen = strlen(tmpl);
    if (tlen + 24u >= sizeof(link_file)) {
        (void)rmdir(tmpl);
        return -21;
    }

    memcpy(docs_dir, tmpl, tlen);
    memcpy(docs_dir + tlen, "/Documents", 11u);
    memcpy(ok_file, docs_dir, tlen + 10u);
    memcpy(ok_file + tlen + 10u, "/ok.txt", 8u);
    memcpy(link_file, docs_dir, tlen + 10u);
    memcpy(link_file + tlen + 10u, "/sym.txt", 9u);

    if (mkdir(docs_dir, 0700) != 0) {
        (void)rmdir(tmpl);
        return -22;
    }

    fd = open(ok_file, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        rc = -23;
        goto cleanup;
    }
    close(fd);
    fd = -1;

    if (symlink("/etc/hostname", link_file) != 0) {
        rc = -24;
        goto cleanup;
    }

    dirfd = open(tmpl, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        rc = -25;
        goto cleanup;
    }

    /* Regular file inside Documents/ opens cleanly via openat2 */
    fd = kira_ios_container_openat_confined(dirfd, "Documents/ok.txt", O_RDONLY);
    if (fd < 0) {
        rc = -26;
        goto cleanup;
    }
    close(fd);
    fd = -1;

    /* Symlink inside Documents/ MUST fail closed in kernel (ELOOP) */
    fd = kira_ios_container_openat_confined(dirfd, "Documents/sym.txt", O_RDONLY);
    if (fd >= 0) {
        close(fd);
        rc = -27;
        goto cleanup;
    }

    /* Traversal, Keychains subpath, and O_PATH flag MUST fail closed */
    if (kira_ios_container_openat_confined(dirfd, "Documents/../etc/passwd", O_RDONLY) >= 0 ||
        kira_ios_container_openat_confined(dirfd, "Library/Keychains/db", O_RDONLY) >= 0 ||
        kira_ios_container_openat_confined(dirfd, "Documents/ok.txt", O_PATH) >= 0) {
        rc = -28;
        goto cleanup;
    }

cleanup:
    if (dirfd >= 0) {
        close(dirfd);
    }
    (void)unlink(link_file);
    (void)unlink(ok_file);
    (void)rmdir(docs_dir);
    (void)rmdir(tmpl);
    return rc;
}

/*
 * Tests the 4-class fscrypt v2 BFU/UNLOCKED/AFU keybag state machine.
 * requires:   none.
 * ensures:    returns KIRA_IOS_VAULT_OK on pass, negative error code on failure.
 * terminates: O(1)
 * effects:    stack-local tests only.
 */
static int selftest_vault_fsm(void) {
    kira_ios_vault_keybag_t kb;

    /* 1. BFU baseline: only Class D allowed */
    if (kira_ios_vault_init(&kb, false, false) != KIRA_IOS_VAULT_OK) {
        return -30;
    }
    if (kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_A, false, false) == KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_B, true, true) == KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_C, false, false) == KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_D, false, false) != KIRA_IOS_VAULT_OK) {
        return -31;
    }

    /* Invalid BFU -> AFU jump must fail closed */
    if (kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_AFU, -1, NULL, 0U) != KIRA_IOS_VAULT_ERR_STATE) {
        return -32;
    }

    /* 2. BFU -> UNLOCKED: Classes A, B, C, D all allowed */
    if (kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_UNLOCKED, -1, NULL, 0U) != KIRA_IOS_VAULT_OK) {
        return -33;
    }
    if (kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_A, false, false) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_B, false, false) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_C, false, false) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_D, false, false) != KIRA_IOS_VAULT_OK) {
        return -34;
    }

    /* 3. UNLOCKED -> AFU: Class A denied (even if open), Class B open/write-only, C & D allowed */
    memset(kb.slots[0].sealed_blob, 0xA5, sizeof(kb.slots[0].sealed_blob));
    if (kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_AFU, -1, NULL, 0U) != KIRA_IOS_VAULT_OK) {
        return -35;
    }
    if (kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_A, false, true) == KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_B, false, false) == KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_B, true, false) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_B, false, true) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_C, false, false) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_D, false, false) != KIRA_IOS_VAULT_OK) {
        return -36;
    }
    /* Verify Class A sealed_blob was zeroed on AFU transition */
    for (size_t i = 0U; i < sizeof(kb.slots[0].sealed_blob); i++) {
        if (kb.slots[0].sealed_blob[i] != 0U) {
            return -37;
        }
    }

    /* 4. AFU -> UNLOCKED restores Class A; AFU -> BFU rejected */
    if (kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_BFU, -1, NULL, 0U) != KIRA_IOS_VAULT_ERR_STATE ||
        kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_UNLOCKED, -1, NULL, 0U) != KIRA_IOS_VAULT_OK ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_A, false, false) != KIRA_IOS_VAULT_OK) {
        return -38;
    }

    /* 5. shred_all() zeroes all 4 slots and permanently blocks even Class D */
    memset(kb.slots[3].key_id, 0x5A, sizeof(kb.slots[3].key_id));
    if (kira_ios_vault_shred_all(&kb, -1) != KIRA_IOS_VAULT_OK ||
        !kb.shredded ||
        kira_ios_vault_check_access(&kb, KIRA_IOS_DP_CLASS_D, false, false) != KIRA_IOS_VAULT_ERR_SHREDDED ||
        kira_ios_vault_transition_lock_state(&kb, KIRA_IOS_LOCK_UNLOCKED, -1, NULL, 0U) != KIRA_IOS_VAULT_ERR_SHREDDED) {
        return -39;
    }
    for (size_t i = 0U; i < sizeof(kb.slots[3].key_id); i++) {
        if (kb.slots[3].key_id[i] != 0U) {
            return -40;
        }
    }

    return KIRA_IOS_VAULT_OK;
}

/*
 * Tests 2 MiB and >4 MiB MADV_HUGEPAGE sandbox rule & container path arenas.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error code on failure.
 * terminates: bounded finite arena allocation and rule/path insertion checks.
 * effects:    allocates and frees temporary hugepage arenas.
 */
static int selftest_hugepage_arena(void) {
    kira_ios_sandbox_arena_t arena;
    kira_ios_sandbox_policy_t pol;
    kira_ios_sandbox_policy_t no_groups_pol;
    char canon[256];

    if (kira_ios_sandbox_init_default(&pol) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_init_default(&no_groups_pol) != KIRA_IOS_SB_OK) {
        return -50;
    }
    if (kira_ios_sandbox_apply_entitlement(&pol, "com.apple.security.application-groups", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&pol, "keychain-access-groups", true) != KIRA_IOS_SB_OK) {
        return -51;
    }

    /* 1. Default 2 MiB MADV_HUGEPAGE arena */
    if (kira_ios_sandbox_arena_init(&arena, 0U) != KIRA_IOS_SB_OK) {
        return -52;
    }
    if (!kira_huge_truss_buf_valid(&arena.backing, KIRA_HUGEPAGE_SIZE) ||
        arena.arena_bytes < (uint64_t)KIRA_HUGEPAGE_SIZE ||
        arena.rule_capacity == 0U ||
        arena.path_capacity == 0U) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -53;
    }

    if (kira_ios_sandbox_arena_add_container_path(
            &arena,
            "/var/mobile/Containers/Data/Application/app-uuid-1/",
            "Documents/save.dat",
            KIRA_IOS_LL_FS_READ_FILE | KIRA_IOS_LL_FS_WRITE_FILE,
            -1) != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -54;
    }
    if (strcmp(arena.paths[0].root, "/private/var/mobile/Containers/Data/Application/app-uuid-1") != 0 ||
        strcmp(arena.paths[0].subpath, "Documents/save.dat") != 0) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -55;
    }

    if (kira_ios_sandbox_arena_add_app_group(
            &arena,
            &pol,
            "group.com.kira.shared",
            "/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared",
            -1) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_arena_add_keychain_group(
            &arena,
            &pol,
            "AB12CD34EF.com.kira.keychain") != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -56;
    }

    /* Ungranted App Group / Keychain Group and wildcard Keychain MUST fail closed */
    if (kira_ios_sandbox_arena_add_app_group(
            &arena,
            &no_groups_pol,
            "group.com.kira.shared",
            "/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared",
            -1) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_arena_add_keychain_group(
            &arena,
            &no_groups_pol,
            "AB12CD34EF.com.kira.keychain") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_arena_add_keychain_group(
            &arena,
            &pol,
            "AB12CD34EF.*") != KIRA_IOS_SB_ERR_ARGS) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -57;
    }

    kira_ios_sandbox_arena_destroy(&arena);
    if (arena.backing.ptr != NULL || arena.rule_count != 0U || arena.path_count != 0U) {
        return -58;
    }

    /* 2. Verify > 4 MiB (6 MiB) MADV_HUGEPAGE arena allocation (no 4 MiB cap) */
    if (kira_ios_sandbox_arena_init(&arena, 6U * 1024U * 1024U) != KIRA_IOS_SB_OK) {
        return -59;
    }
    if (!kira_huge_truss_buf_valid(&arena.backing, 6U * 1024U * 1024U) ||
        arena.arena_bytes < (uint64_t)(6U * 1024U * 1024U)) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -60;
    }
    kira_ios_sandbox_arena_destroy(&arena);

    /* 3. Verify root canonicalizer rejects percent-encoded traversal and bad AppGroup */
    if (kira_ios_container_canonicalize_root("/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared/",
                                             canon, sizeof(canon)) != KIRA_IOS_SB_OK ||
        strcmp(canon, "/private/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared") != 0 ||
        kira_ios_container_canonicalize_root("/var/mobile/Containers/Shared/AppGroup/not-a-group",
                                             canon, sizeof(canon)) == KIRA_IOS_SB_OK ||
        kira_ios_container_canonicalize_root("/var/mobile/Containers/Data/Application/%2e%2e",
                                             canon, sizeof(canon)) == KIRA_IOS_SB_OK) {
        return -61;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_container_selftest
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on PASS, negative on fail.
 * terminates: bounded finite test suite.
 * effects:    creates/removes temporary /tmp test dir and hugepage arena.
 */
int kira_ios_container_selftest(void) {
    const char *root = "/var/kira/ios/containers/app-selftest";
    const char *app_group_root = "/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared";
    const char *priv_group_root = "/private/var/mobile/Containers/Shared/AppGroup/group.com.kira.shared";
    kira_ios_container_policy_t pol;
    kira_ios_container_policy_t no_sb;
    kira_ios_container_policy_t priv_pol;
    kira_ios_sandbox_policy_t sb_pol;

    /* Valid container-confined and App Group-confined paths */
    if (kira_ios_container_validate_path(root, "Documents/save.dat") != KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Library/Caches/meta") != KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "tmp/work") != KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(app_group_root, "Library/Preferences/shared.plist") != KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(priv_group_root, "Documents/shared.db") != KIRA_IOS_SB_OK) {
        return -1;
    }

    /* Rejected traversal, dot, empty-segment, backslash, Keychains, cross-app, and control paths */
    if (kira_ios_container_validate_path(root, "../etc/passwd") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "/etc/shadow") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/../../escape") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/.") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/./save.dat") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents//save.dat") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/save.dat/") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents\\escape") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/bad%00nul") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/%2e%2e/escape") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/sub%2fescape") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "System/Library/Core") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Library/Keychains/keychain-2.db") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Library/keychains/db") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "Documents/\x07" "bell") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, "") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(root, NULL) == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path(NULL, "tmp/work") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("", "tmp/work") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/", "tmp/work") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("relative/root", "tmp/work") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/private/var/mobile/Library/Keychains", "Documents/k") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Library/Keychains", "Library/Caches/k") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Containers/Data/Application", "Documents/x") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Containers/Shared/AppGroup", "Documents/x") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Containers/Shared/AppGroup/invalid-id", "Documents/x") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Containers/Data/Application/app-a/Documents", "tmp/x") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/mobile/Containers/Data/Application/app-a/../app-b", "tmp/x") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/kira/ios/containers//app-selftest", "tmp/work") == KIRA_IOS_SB_OK ||
        kira_ios_container_validate_path("/var/kira/ios/containers/app-selftest/", "tmp/work") == KIRA_IOS_SB_OK) {
        return -2;
    }

    /* Standard sandboxed app policy */
    memset(&pol, 0, sizeof(pol));
    pol.granted_ents    = KIRA_IOS_CONTAINER_ENT_SANDBOX |
                          KIRA_IOS_CONTAINER_ENT_NET_CLIENT |
                          KIRA_IOS_CONTAINER_ENT_METAL_GPU;
    pol.max_open_fds    = 256u;
    pol.quota_bytes     = 256ULL * 1024ULL * 1024ULL;
    pol.strict_nofollow = 1u;

    if (kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_SANDBOX) != KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_NET_CLIENT) != KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_METAL_GPU) != KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_NET_CLIENT | KIRA_IOS_CONTAINER_ENT_METAL_GPU) != KIRA_IOS_SB_OK) {
        return -3;
    }

    /* Ungranted, unknown, and privileged entitlements must fail closed */
    if (kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_KEYCHAIN) == KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, KIRA_IOS_CONTAINER_ENT_PRIVILEGED) == KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, (1u << 10)) == KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&pol, 0u) == KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(NULL, KIRA_IOS_CONTAINER_ENT_SANDBOX) == KIRA_IOS_SB_OK) {
        return -4;
    }

    /* Missing mandatory SANDBOX baseline must fail closed even for granted bits */
    memset(&no_sb, 0, sizeof(no_sb));
    no_sb.granted_ents = KIRA_IOS_CONTAINER_ENT_NET_CLIENT | KIRA_IOS_CONTAINER_ENT_KEYCHAIN;
    if (kira_ios_container_check_entitlement(&no_sb, KIRA_IOS_CONTAINER_ENT_NET_CLIENT) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED) {
        return -5;
    }

    /* Privileged and unknown bits must remain denied even if set in granted_ents */
    memset(&priv_pol, 0, sizeof(priv_pol));
    priv_pol.granted_ents = KIRA_IOS_CONTAINER_ENT_SANDBOX | KIRA_IOS_CONTAINER_ENT_PRIVILEGED | (1u << 10);
    if (kira_ios_container_check_entitlement(&priv_pol, KIRA_IOS_CONTAINER_ENT_PRIVILEGED) == KIRA_IOS_SB_OK ||
        kira_ios_container_check_entitlement(&priv_pol, (1u << 10)) == KIRA_IOS_SB_OK) {
        return -6;
    }

    /* Landlock enforcement fail-closed argument checks (without mutating live test process) */
    if (kira_ios_sandbox_init_default(&sb_pol) != KIRA_IOS_SB_OK) {
        return -7;
    }
    if (kira_ios_sandbox_enforce_landlock(NULL, 0, NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        kira_ios_sandbox_enforce_landlock(&sb_pol, -1, NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        kira_ios_sandbox_enforce_landlock(&sb_pol, 0, NULL, KIRA_IOS_MAX_APP_GROUPS + 1U) != KIRA_IOS_SB_ERR_ARGS) {
        return -8;
    }
    sb_pol.sandbox_enforced = false;
    if (kira_ios_sandbox_enforce_landlock(&sb_pol, 0, NULL, 0U) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED) {
        return -9;
    }

    /* Kernel-atomic openat2() symlink-rejection & confinement selftest */
    int rc = selftest_openat2_confinement();
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    /* 4-class fscrypt v2 BFU/AFU keybag FSM selftest */
    rc = selftest_vault_fsm();
    if (rc != KIRA_IOS_VAULT_OK) {
        return rc;
    }

    /* 2 MiB+ MADV_HUGEPAGE arena & root canonicalization selftest */
    rc = selftest_hugepage_arena();
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    /* Seatbelt policy & 2 MiB HugePage seccomp-BPF selftest */
    rc = kira_ios_sandbox_seccomp_seatbelt_selftest();
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_guard_container_path
 * requires:   rel_path != NULL (NULL returns KIRA_IOS_SB_ERR_ARGS).
 * ensures:    returns KIRA_IOS_SB_OK iff subpath stays inside Documents/, Library/, or tmp/.
 * terminates: O(min(|rel_path|, 4096))
 * effects:    none (pure).
 */
int kira_ios_sandbox_guard_container_path(const char *rel_path) {
    if (!rel_path) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    return (ios_validate_rel_subpath(rel_path, NULL) == KIRA_IOS_SB_OK)
               ? KIRA_IOS_SB_OK
               : KIRA_IOS_SB_ERR_DENIED;
}

/*
 * Contract: kira_ios_sandbox_guard_entitlements
 * requires:   ent_key == NULL or ent_key[0] != '\0'.
 * ensures:    returns KIRA_IOS_SB_ERR_DENIED if any forbidden/unknown entitlement is present.
 * terminates: O(|ent_key|)
 * effects:    none (pure).
 */
int kira_ios_sandbox_guard_entitlements(uint32_t priv_flags,
                                        bool is_release_build,
                                        const char *ent_key) {
    const uint32_t always_denied = KIRA_IOS_PRIV_ENT_TASK_FOR_PID |
                                   KIRA_IOS_PRIV_ENT_PRIVATE_API |
                                   KIRA_IOS_PRIV_ENT_NO_SANDBOX;
    const uint32_t known_mask    = always_denied | KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW;

    if ((priv_flags & always_denied) != 0U || (priv_flags & ~known_mask) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (is_release_build && (priv_flags & KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (ent_key != NULL) {
        if (ent_key[0] == '\0') {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (strcmp(ent_key, "com.apple.security.app-sandbox") == 0 ||
            strcmp(ent_key, "com.apple.security.network.client") == 0 ||
            strcmp(ent_key, "com.apple.security.network.server") == 0 ||
            strcmp(ent_key, "com.apple.security.device.camera") == 0 ||
            strcmp(ent_key, "com.apple.security.device.microphone") == 0 ||
            strcmp(ent_key, "com.apple.security.files.user-selected.read-only") == 0 ||
            strcmp(ent_key, "keychain-access-groups") == 0 ||
            strcmp(ent_key, "com.apple.security.application-groups") == 0 ||
            strcmp(ent_key, "com.apple.developer.default-data-protection") == 0) {
            return KIRA_IOS_SB_OK;
        }
        if (!is_release_build &&
            (strcmp(ent_key, "get-task-allow") == 0 ||
             strcmp(ent_key, "com.apple.security.get-task-allow") == 0)) {
            return KIRA_IOS_SB_OK;
        }
        return KIRA_IOS_SB_ERR_DENIED;
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_policy_selftest
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative on failure.
 * terminates: O(1)
 * effects:    none.
 */
int kira_ios_sandbox_policy_selftest(void) {
    if (kira_ios_sandbox_guard_container_path("Documents/notes.txt") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_guard_container_path("Library/Caches/img.bin") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_guard_container_path("tmp/scratch.dat") != KIRA_IOS_SB_OK) {
        return -1;
    }
    if (kira_ios_sandbox_guard_container_path("Documents/../etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("Documents/%2e%2e/etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("Documents/%252e%252e/etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("../tmp/escape") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("/Documents/abs.txt") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("System/Library/Core") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("Library/Keychains/db") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path(NULL) != KIRA_IOS_SB_ERR_ARGS) {
        return -2;
    }
    if (kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_TASK_FOR_PID, false, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_PRIVATE_API, false, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NO_SANDBOX, false, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW, true, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements((1U << 15), false, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "task_for_pid-allow") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.private.security.no-sandbox") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.security.cs.allow-jit") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.rootless.storage.example") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.unknown.entitlement") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "get-task-allow") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.security.get-task-allow") != KIRA_IOS_SB_ERR_DENIED) {
        return -3;
    }
    if (kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_NONE, true, "com.apple.security.app-sandbox") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_guard_entitlements(KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW, false, "get-task-allow") != KIRA_IOS_SB_OK) {
        return -4;
    }
    return KIRA_IOS_SB_OK;
}

/* ============================================================================
 * Seatbelt Profile Mapping & Seccomp-BPF Syscall/Capability Filtering
 * ============================================================================ */

#ifdef __linux__
#if defined(__x86_64__)
#define KIRA_IOS_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define KIRA_IOS_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#define KIRA_IOS_AUDIT_ARCH 0U
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1U
#endif
#endif /* __linux__ */

/*
 * Contract: kira_ios_sandbox_parse_seatbelt_op
 * requires:   op_name != NULL, out_op != NULL, op_name[0] != '\0'.
 * ensures:    *out_op set to matching operation on KIRA_IOS_SB_OK.
 * terminates: O(|op_name|)
 * effects:    writes *out_op on success.
 */
int kira_ios_sandbox_parse_seatbelt_op(const char *op_name,
                                       kira_ios_seatbelt_op_t *out_op) {
    if (!op_name || !out_op || op_name[0] == '\0') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (strcmp(op_name, "file-read*") == 0 || strcmp(op_name, "file-read-data") == 0) {
        *out_op = KIRA_IOS_SB_OP_FILE_READ;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "file-write*") == 0 || strcmp(op_name, "file-write-data") == 0) {
        *out_op = KIRA_IOS_SB_OP_FILE_WRITE;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "process-exec*") == 0 || strcmp(op_name, "process-exec") == 0) {
        *out_op = KIRA_IOS_SB_OP_FILE_EXEC;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "network-outbound") == 0) {
        *out_op = KIRA_IOS_SB_OP_NET_OUTBOUND;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "network-inbound") == 0) {
        *out_op = KIRA_IOS_SB_OP_NET_INBOUND;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "mach-lookup") == 0) {
        *out_op = KIRA_IOS_SB_OP_IPC_MACH_LOOKUP;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "ipc-posix-shm") == 0) {
        *out_op = KIRA_IOS_SB_OP_IPC_POSIX_SHM;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "device-camera") == 0) {
        *out_op = KIRA_IOS_SB_OP_DEVICE_CAMERA;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "device-microphone") == 0) {
        *out_op = KIRA_IOS_SB_OP_DEVICE_MIC;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "keychain-read") == 0) {
        *out_op = KIRA_IOS_SB_OP_KEYCHAIN_READ;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "keychain-write") == 0) {
        *out_op = KIRA_IOS_SB_OP_KEYCHAIN_WRITE;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "process-fork") == 0) {
        *out_op = KIRA_IOS_SB_OP_PROCESS_FORK;
        return KIRA_IOS_SB_OK;
    }
    if (strcmp(op_name, "sysctl-read") == 0) {
        *out_op = KIRA_IOS_SB_OP_SYSCTL_READ;
        return KIRA_IOS_SB_OK;
    }
    return KIRA_IOS_SB_ERR_UNKNOWN_KEY;
}

/*
 * Helper: checks whether target_opt matches a registered arena rule for kind.
 * requires:   arena != NULL, target != NULL, out_allow != NULL, out_deny != NULL.
 * ensures:    sets *out_allow and *out_deny with deny-dominant aggregation.
 * terminates: O(arena->rule_count)
 * effects:    writes *out_allow, *out_deny.
 */
static void ios_arena_lookup_rule(const kira_ios_sandbox_arena_t *arena,
                                  kira_ios_rule_kind_t kind,
                                  const char *target,
                                  uint64_t *out_allow,
                                  uint64_t *out_deny,
                                  bool *out_found) {
    uint64_t allow_acc = 0ULL;
    uint64_t deny_acc = 0ULL;
    bool found = false;

    *out_allow = 0ULL;
    *out_deny = 0ULL;
    *out_found = false;
    if (!arena || !arena->rules || !target || target[0] == '\0') {
        return;
    }

    for (size_t i = 0U; i < arena->rule_count; i++) {
        const kira_ios_arena_rule_t *r = &arena->rules[i];
        if (r->kind == (uint32_t)kind && strcmp(r->target, target) == 0) {
            found = true;
            deny_acc |= r->deny_mask;
            allow_acc |= r->allow_mask;
        }
    }

    *out_allow = allow_acc & ~deny_acc;
    *out_deny = deny_acc;
    *out_found = found;
}

/*
 * Contract: kira_ios_sandbox_eval_seatbelt
 * requires:   policy != NULL, op != KIRA_IOS_SB_OP_NONE.
 * ensures:    returns KIRA_IOS_SB_OK iff permitted by policy and arena rules;
 *             returns negative error (fail-closed) otherwise.
 * terminates: O(arena_opt->rule_count + arena_opt->path_count)
 * effects:    none (read-only).
 */
int kira_ios_sandbox_eval_seatbelt(const kira_ios_sandbox_policy_t *policy,
                                   const kira_ios_sandbox_arena_t *arena_opt,
                                   kira_ios_seatbelt_op_t op,
                                   const char *target_opt) {
    int rc;

    if (!policy || op <= KIRA_IOS_SB_OP_NONE || op > KIRA_IOS_SB_OP_SYSCTL_READ) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    rc = kira_ios_sandbox_verify_policy(policy);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    switch (op) {
        case KIRA_IOS_SB_OP_FILE_READ:
        case KIRA_IOS_SB_OP_FILE_WRITE:
        case KIRA_IOS_SB_OP_FILE_EXEC: {
            uint64_t req_bit = (op == KIRA_IOS_SB_OP_FILE_READ)
                                   ? KIRA_IOS_LL_FS_READ_FILE
                                   : ((op == KIRA_IOS_SB_OP_FILE_WRITE)
                                          ? KIRA_IOS_LL_FS_WRITE_FILE
                                          : KIRA_IOS_LL_FS_EXECUTE);
            if ((policy->landlock_fs_deny & req_bit) != 0ULL) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            if (target_opt != NULL) {
                if (target_opt[0] == '\0') {
                    return KIRA_IOS_SB_ERR_ARGS;
                }
                if (target_opt[0] == '/') {
                    /* Absolute path must match a registered canonical container/App Group path */
                    bool path_ok = false;
                    if (arena_opt && arena_opt->paths) {
                        for (size_t i = 0U; i < arena_opt->path_count; i++) {
                            const kira_ios_arena_path_t *p = &arena_opt->paths[i];
                            size_t rlen = strnlen(p->root, sizeof(p->root));
                            if (rlen > 0U && strncmp(target_opt, p->root, rlen) == 0 &&
                                target_opt[rlen] == '/' &&
                                ios_validate_rel_subpath(target_opt + rlen + 1U, NULL) == KIRA_IOS_SB_OK) {
                                path_ok = true;
                                break;
                            }
                        }
                    }
                    if (!path_ok) {
                        return KIRA_IOS_SB_ERR_DENIED;
                    }
                } else if (ios_validate_rel_subpath(target_opt, NULL) != KIRA_IOS_SB_OK) {
                    return KIRA_IOS_SB_ERR_DENIED;
                }
            }
            if (arena_opt != NULL && target_opt != NULL) {
                uint64_t r_allow = 0ULL;
                uint64_t r_deny = 0ULL;
                bool found = false;
                ios_arena_lookup_rule(arena_opt, KIRA_IOS_RULE_FS_PATH, target_opt,
                                      &r_allow, &r_deny, &found);
                if (found) {
                    if ((r_deny & req_bit) != 0ULL) {
                        return KIRA_IOS_SB_ERR_DENIED;
                    }
                    if ((r_allow & req_bit) != 0ULL &&
                        (policy->landlock_fs_allow & req_bit) != 0ULL) {
                        return KIRA_IOS_SB_OK;
                    }
                    return KIRA_IOS_SB_ERR_DENIED;
                }
            }
            return ((policy->landlock_fs_allow & req_bit) != 0ULL)
                       ? KIRA_IOS_SB_OK
                       : KIRA_IOS_SB_ERR_DENIED;
        }

        case KIRA_IOS_SB_OP_NET_OUTBOUND:
            if ((policy->entitlement_flags & KIRA_IOS_ENT_NET_CLIENT) == 0U ||
                (policy->portal_cap_allow & KIRA_IOS_PORTAL_NET_CLIENT) == 0U ||
                (policy->portal_cap_deny & KIRA_IOS_PORTAL_NET_CLIENT) != 0U ||
                (policy->landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) == 0ULL ||
                (policy->landlock_net_deny & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL ||
                (policy->userns_isolation & KIRA_IOS_USERNS_UNSHARE_NET) != 0U) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            return KIRA_IOS_SB_OK;

        case KIRA_IOS_SB_OP_NET_INBOUND:
            if ((policy->entitlement_flags & KIRA_IOS_ENT_NET_SERVER) == 0U ||
                (policy->portal_cap_allow & KIRA_IOS_PORTAL_NET_SERVER) == 0U ||
                (policy->portal_cap_deny & KIRA_IOS_PORTAL_NET_SERVER) != 0U ||
                (policy->landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL ||
                (policy->landlock_net_deny & KIRA_IOS_LL_NET_BIND_TCP) != 0ULL ||
                (policy->userns_isolation & KIRA_IOS_USERNS_UNSHARE_NET) != 0U) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            return KIRA_IOS_SB_OK;

        case KIRA_IOS_SB_OP_IPC_MACH_LOOKUP:
        case KIRA_IOS_SB_OP_IPC_POSIX_SHM:
            /* Scoped IPC denies arbitrary cross-app Mach/SHM unless brokered via App Group */
            if (arena_opt != NULL && target_opt != NULL &&
                kira_ios_sandbox_validate_app_group_id(target_opt) &&
                (policy->entitlement_flags & KIRA_IOS_ENT_APP_GROUPS) != 0U &&
                (policy->portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) != 0U) {
                uint64_t r_allow = 0ULL;
                uint64_t r_deny = 0ULL;
                bool found = false;
                ios_arena_lookup_rule(arena_opt, KIRA_IOS_RULE_APP_GROUP, target_opt,
                                      &r_allow, &r_deny, &found);
                if (found && r_deny == 0ULL && r_allow != 0ULL) {
                    return KIRA_IOS_SB_OK;
                }
            }
            return KIRA_IOS_SB_ERR_DENIED;

        case KIRA_IOS_SB_OP_DEVICE_CAMERA:
            return ((policy->entitlement_flags & KIRA_IOS_ENT_DEVICE_CAMERA) != 0U &&
                    (policy->portal_cap_allow & KIRA_IOS_PORTAL_CAMERA_FD) != 0U &&
                    (policy->portal_cap_deny & KIRA_IOS_PORTAL_CAMERA_FD) == 0U)
                       ? KIRA_IOS_SB_OK
                       : KIRA_IOS_SB_ERR_DENIED;

        case KIRA_IOS_SB_OP_DEVICE_MIC:
            return ((policy->entitlement_flags & KIRA_IOS_ENT_DEVICE_MICROPHONE) != 0U &&
                    (policy->portal_cap_allow & KIRA_IOS_PORTAL_MIC_FD) != 0U &&
                    (policy->portal_cap_deny & KIRA_IOS_PORTAL_MIC_FD) == 0U)
                       ? KIRA_IOS_SB_OK
                       : KIRA_IOS_SB_ERR_DENIED;

        case KIRA_IOS_SB_OP_KEYCHAIN_READ:
        case KIRA_IOS_SB_OP_KEYCHAIN_WRITE:
            if ((policy->entitlement_flags & KIRA_IOS_ENT_KEYCHAIN_GROUPS) == 0U ||
                (policy->portal_cap_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) == 0U ||
                (policy->portal_cap_deny & KIRA_IOS_PORTAL_KEYCHAIN_FD) != 0U) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            if (target_opt == NULL) {
                return (arena_opt != NULL) ? KIRA_IOS_SB_ERR_DENIED : KIRA_IOS_SB_OK;
            }
            if (!kira_ios_sandbox_validate_keychain_group_id(target_opt)) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            if (arena_opt != NULL) {
                uint64_t r_allow = 0ULL;
                uint64_t r_deny = 0ULL;
                bool found = false;
                ios_arena_lookup_rule(arena_opt, KIRA_IOS_RULE_KEYCHAIN, target_opt,
                                      &r_allow, &r_deny, &found);
                if (!found || (r_deny & KIRA_IOS_PORTAL_KEYCHAIN_FD) != 0ULL ||
                    (r_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) == 0ULL) {
                    return KIRA_IOS_SB_ERR_DENIED;
                }
            }
            return KIRA_IOS_SB_OK;

        case KIRA_IOS_SB_OP_PROCESS_FORK:
            return KIRA_IOS_SB_ERR_DENIED;

        case KIRA_IOS_SB_OP_SYSCTL_READ:
            if (target_opt != NULL &&
                (strcmp(target_opt, "hw.ncpu") == 0 ||
                 strcmp(target_opt, "hw.memsize") == 0 ||
                 strcmp(target_opt, "kern.osversion") == 0)) {
                return KIRA_IOS_SB_OK;
            }
            return KIRA_IOS_SB_ERR_DENIED;

        default:
            return KIRA_IOS_SB_ERR_ARGS;
    }
}

/*
 * Helper: appends a single cBPF instruction to out_prog with bounds checking.
 * requires:   prog != NULL, prog->insns != NULL.
 * ensures:    instruction appended if capacity permits; returns KIRA_IOS_SB_ERR_FULL otherwise.
 * terminates: O(1)
 * effects:    mutates prog->insns[prog->insn_count] and prog->insn_count.
 */
static int ios_bpf_emit(kira_ios_seccomp_prog_t *prog,
                        uint16_t code,
                        uint8_t jt,
                        uint8_t jf,
                        uint32_t k) {
    if (!prog || !prog->insns || prog->insn_count >= prog->insn_capacity) {
        return KIRA_IOS_SB_ERR_FULL;
    }
    kira_ios_bpf_insn_t *ins = &prog->insns[prog->insn_count++];
    ins->code = code;
    ins->jt   = jt;
    ins->jf   = jf;
    ins->k    = k;
    return KIRA_IOS_SB_OK;
}

/*
 * Contract: kira_ios_sandbox_free_seccomp
 * requires:   none (safe on NULL or already-freed prog).
 * ensures:    prog->backing.ptr == NULL, prog->insns == NULL, insn_count == 0.
 * terminates: O(insn_count) + O(1) munmap/free.
 * effects:    zeroes and releases prog backing memory.
 */
void kira_ios_sandbox_free_seccomp(kira_ios_seccomp_prog_t *prog) {
    if (!prog) {
        return;
    }
    if (prog->backing.ptr != NULL && prog->backing.mapped_len > 0U) {
        explicit_bzero(prog->backing.ptr, prog->backing.mapped_len);
    }
    kira_huge_free(&prog->backing);
    memset(prog, 0, sizeof(*prog));
}

/*
 * Contract: kira_ios_sandbox_build_seccomp
 * requires:   pol != NULL, out_prog != NULL.
 * ensures:    out_prog->backing holds >= 2 MiB MADV_HUGEPAGE memory with valid
 *             cBPF instructions on KIRA_IOS_SB_OK; cleaned up on error.
 * terminates: O(1)
 * effects:    allocates HugePage-backed memory into *out_prog.
 */
int kira_ios_sandbox_build_seccomp(const kira_ios_sandbox_policy_t *pol,
                                   kira_ios_seccomp_prog_t *out_prog) {
#ifdef __linux__
    static const int32_t always_denied_syscalls[] = {
#ifdef __NR_ptrace
        __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
        __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
        __NR_process_vm_writev,
#endif
#ifdef __NR_kexec_load
        __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_init_module
        __NR_init_module,
#endif
#ifdef __NR_finit_module
        __NR_finit_module,
#endif
#ifdef __NR_delete_module
        __NR_delete_module,
#endif
#ifdef __NR_mount
        __NR_mount,
#endif
#ifdef __NR_umount2
        __NR_umount2,
#endif
#ifdef __NR_pivot_root
        __NR_pivot_root,
#endif
#ifdef __NR_chroot
        __NR_chroot,
#endif
#ifdef __NR_setns
        __NR_setns,
#endif
#ifdef __NR_unshare
        __NR_unshare,
#endif
#ifdef __NR_bpf
        __NR_bpf,
#endif
#ifdef __NR_perf_event_open
        __NR_perf_event_open,
#endif
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
#ifdef __NR_io_uring_setup
        __NR_io_uring_setup,
#endif
#ifdef __NR_open_by_handle_at
        __NR_open_by_handle_at,
#endif
#ifdef __NR_name_to_handle_at
        __NR_name_to_handle_at,
#endif
#ifdef __NR_personality
        __NR_personality,
#endif
#ifdef __NR_reboot
        __NR_reboot,
#endif
#ifdef __NR_swapon
        __NR_swapon,
#endif
#ifdef __NR_swapoff
        __NR_swapoff,
#endif
#ifdef __NR_acct
        __NR_acct,
#endif
#ifdef __NR_quotactl
        __NR_quotactl,
#endif
#ifdef __NR_kcmp
        __NR_kcmp,
#endif
#ifdef __NR_add_key
        __NR_add_key,
#endif
#ifdef __NR_request_key
        __NR_request_key,
#endif
#ifdef __NR_keyctl
        __NR_keyctl,
#endif
#ifdef __NR_fork
        __NR_fork,
#endif
#ifdef __NR_vfork
        __NR_vfork,
#endif
        -1
    };

    static const int32_t ipc_denied_syscalls[] = {
#ifdef __NR_shmget
        __NR_shmget,
#endif
#ifdef __NR_shmat
        __NR_shmat,
#endif
#ifdef __NR_shmdt
        __NR_shmdt,
#endif
#ifdef __NR_shmctl
        __NR_shmctl,
#endif
#ifdef __NR_msgget
        __NR_msgget,
#endif
#ifdef __NR_msgsnd
        __NR_msgsnd,
#endif
#ifdef __NR_msgrcv
        __NR_msgrcv,
#endif
#ifdef __NR_msgctl
        __NR_msgctl,
#endif
#ifdef __NR_semget
        __NR_semget,
#endif
#ifdef __NR_semop
        __NR_semop,
#endif
#ifdef __NR_semctl
        __NR_semctl,
#endif
#ifdef __NR_mq_open
        __NR_mq_open,
#endif
#ifdef __NR_mq_timedsend
        __NR_mq_timedsend,
#endif
#ifdef __NR_mq_timedreceive
        __NR_mq_timedreceive,
#endif
        -1
    };

    int rc;

    if (!pol || !out_prog) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    rc = kira_ios_sandbox_verify_policy(pol);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }
    if (KIRA_IOS_AUDIT_ARCH == 0U) {
        return KIRA_IOS_SB_ERR_UNSUPPORTED;
    }

    memset(out_prog, 0, sizeof(*out_prog));
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &out_prog->backing) ||
        !kira_huge_truss_buf_valid(&out_prog->backing, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&out_prog->backing);
        return KIRA_IOS_SB_ERR_NOMEM;
    }

    size_t cap_bytes = (out_prog->backing.mapped_len > 0U)
                           ? out_prog->backing.mapped_len
                           : KIRA_HUGEPAGE_SIZE;
    out_prog->insns         = (kira_ios_bpf_insn_t *)out_prog->backing.ptr;
    out_prog->insn_count    = 0U;
    out_prog->insn_capacity = cap_bytes / sizeof(kira_ios_bpf_insn_t);
    out_prog->arch          = (uint32_t)KIRA_IOS_AUDIT_ARCH;

    /* 1. Verify architecture (offsetof(struct seccomp_data, arch) == 4) */
    if (ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 4U) != KIRA_IOS_SB_OK ||
        ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 1U, 0U, out_prog->arch) != KIRA_IOS_SB_OK ||
        ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_KILL_PROCESS) != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_free_seccomp(out_prog);
        return KIRA_IOS_SB_ERR_FULL;
    }

    /* 2. Load syscall number (offsetof(struct seccomp_data, nr) == 0) */
    if (ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 0U) != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_free_seccomp(out_prog);
        return KIRA_IOS_SB_ERR_FULL;
    }

    /* 3. Unconditionally deny container-escape & fork syscalls with EPERM */
    for (size_t i = 0U; always_denied_syscalls[i] >= 0; i++) {
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U,
                         (uint32_t)always_denied_syscalls[i]) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U,
                         SECCOMP_RET_ERRNO | (uint32_t)EPERM) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    }

    /* 4. IPC isolation: block SysV IPC & POSIX mqueue when IPC scope/unshare active */
    if ((pol->landlock_ipc_scope & KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX) != 0ULL ||
        (pol->userns_isolation & KIRA_IOS_USERNS_UNSHARE_IPC) != 0U) {
        for (size_t i = 0U; ipc_denied_syscalls[i] >= 0; i++) {
            if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U,
                             (uint32_t)ipc_denied_syscalls[i]) != KIRA_IOS_SB_OK ||
                ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U,
                             SECCOMP_RET_ERRNO | (uint32_t)EPERM) != KIRA_IOS_SB_OK) {
                kira_ios_sandbox_free_seccomp(out_prog);
                return KIRA_IOS_SB_ERR_FULL;
            }
        }
    }

    /* 5. Server-socket syscalls denied unless NET_SERVER is granted */
    if ((pol->landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL) {
#ifdef __NR_listen
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U, (uint32_t)__NR_listen) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
#endif
#ifdef __NR_accept
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U, (uint32_t)__NR_accept) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
#endif
#ifdef __NR_accept4
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U, (uint32_t)__NR_accept4) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
#endif
    }

    /* 6. Filter socket(domain, ...) args[0] (offset 16 = offsetof(seccomp_data, args[0])) */
#ifdef __NR_socket
    bool any_net = (pol->landlock_net_allow & (KIRA_IOS_LL_NET_CONNECT_TCP | KIRA_IOS_LL_NET_BIND_TCP)) != 0ULL;
    if (!any_net) {
        /* No network entitlement: permit ONLY AF_UNIX (1); deny all others with EACCES */
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 3U, (uint32_t)__NR_socket) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 16U) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 1U, 0U, (uint32_t)AF_UNIX) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    } else {
        /* Network client/server granted: allow AF_UNIX, AF_INET, AF_INET6; deny raw/netlink */
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 5U, (uint32_t)__NR_socket) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 16U) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 3U, 0U, (uint32_t)AF_UNIX) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 2U, 0U, (uint32_t)AF_INET) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 1U, 0U, (uint32_t)AF_INET6) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    }
#endif

    /* 7. Default allow for container-confined syscalls */
    if (ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_free_seccomp(out_prog);
        return KIRA_IOS_SB_ERR_FULL;
    }

    return KIRA_IOS_SB_OK;
#else
    (void)pol;
    (void)out_prog;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_eval_seccomp
 * requires:   prog != NULL, prog->insns != NULL, prog->insn_count > 0, out_ret != NULL.
 * ensures:    *out_ret holds SECCOMP_RET_* verdict on KIRA_IOS_SB_OK.
 * terminates: O(prog->insn_count) (strictly forward-only jumps).
 * effects:    writes *out_ret on success.
 */
int kira_ios_sandbox_eval_seccomp(const kira_ios_seccomp_prog_t *prog,
                                  uint32_t arch,
                                  int32_t syscall_nr,
                                  const uint64_t args[6],
                                  uint32_t *out_ret) {
#ifdef __linux__
    struct seccomp_data data;
    uint32_t acc = 0U;
    size_t pc = 0U;

    if (!prog || !prog->insns || prog->insn_count == 0U || !out_ret) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    memset(&data, 0, sizeof(data));
    data.nr   = syscall_nr;
    data.arch = arch;
    if (args != NULL) {
        for (size_t i = 0U; i < 6U; i++) {
            data.args[i] = args[i];
        }
    }

    while (pc < prog->insn_count) {
        const kira_ios_bpf_insn_t *ins = &prog->insns[pc];
        if (ins->code == (BPF_LD | BPF_W | BPF_ABS)) {
            if ((size_t)ins->k + sizeof(uint32_t) > sizeof(data)) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            memcpy(&acc, ((const uint8_t *)&data) + ins->k, sizeof(acc));
            pc++;
        } else if (ins->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            size_t jump = (acc == ins->k) ? (size_t)ins->jt : (size_t)ins->jf;
            if (pc + 1U + jump >= prog->insn_count) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            pc += 1U + jump;
        } else if (ins->code == (BPF_RET | BPF_K)) {
            *out_ret = ins->k;
            return KIRA_IOS_SB_OK;
        } else {
            return KIRA_IOS_SB_ERR_UNSUPPORTED;
        }
    }
    return KIRA_IOS_SB_ERR_DENIED;
#else
    (void)prog;
    (void)arch;
    (void)syscall_nr;
    (void)args;
    (void)out_ret;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_install_seccomp
 * requires:   prog != NULL, prog->insns != NULL, prog->insn_count > 0.
 * ensures:    calling thread's syscalls are filtered by prog on KIRA_IOS_SB_OK.
 * terminates: O(1) syscalls.
 * effects:    mutates calling thread's no_new_privs and seccomp filter state.
 */
int kira_ios_sandbox_install_seccomp(const kira_ios_seccomp_prog_t *prog) {
#if defined(__linux__) && defined(SYS_seccomp)
    if (!prog || !prog->insns || prog->insn_count == 0U || prog->insn_count > 4096U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (KIRA_IOS_AUDIT_ARCH == 0U || prog->arch != (uint32_t)KIRA_IOS_AUDIT_ARCH) {
        return KIRA_IOS_SB_ERR_UNSUPPORTED;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        int err = errno;
        return (err > 0) ? -err : -EPERM;
    }

    struct sock_fprog fprog;
    memset(&fprog, 0, sizeof(fprog));
    fprog.len    = (unsigned short)prog->insn_count;
    fprog.filter = (struct sock_filter *)(void *)prog->insns;

    if (syscall(SYS_seccomp, (unsigned int)SECCOMP_SET_MODE_FILTER, 0U, &fprog) < 0L) {
        int err = errno;
        return (err > 0) ? -err : -EPERM;
    }
    return KIRA_IOS_SB_OK;
#else
    (void)prog;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_drop_ambient_privs
 * requires:   pol != NULL.
 * ensures:    calling thread has no_new_privs=1, dumpable=0, and bounding caps dropped
 *             on KIRA_IOS_SB_OK.
 * terminates: O(1) bounded prctl syscalls.
 * effects:    restricts calling thread's privilege/capability state.
 */
int kira_ios_sandbox_drop_ambient_privs(const kira_ios_sandbox_policy_t *pol) {
    if (!pol) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (!pol->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }

#ifdef __linux__
    if ((pol->userns_isolation & KIRA_IOS_USERNS_NO_NEW_PRIVS) != 0U) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
            int err = errno;
            return (err > 0) ? -err : -EPERM;
        }
    }
    if ((pol->userns_isolation & KIRA_IOS_USERNS_BASE_ISOLATION) != 0U) {
        if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
            int err = errno;
            return (err > 0) ? -err : -EPERM;
        }
    }
    if ((pol->userns_isolation & KIRA_IOS_USERNS_DROP_ALL_CAPS) != 0U) {
        /* Drop bounding set capabilities (0..40) ignoring EINVAL for unknown cap IDs */
        for (unsigned long cap = 0UL; cap <= 40UL; cap++) {
            if (prctl(PR_CAPBSET_DROP, cap, 0L, 0L, 0L) != 0 && errno != EINVAL && errno != EPERM) {
                int err = errno;
                return (err > 0) ? -err : -EPERM;
            }
        }
    }
    return KIRA_IOS_SB_OK;
#else
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_ios_sandbox_seccomp_seatbelt_selftest
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error code on failure.
 * terminates: bounded finite test suite.
 * effects:    allocates/frees temporary HugePage seccomp program; no process mutation.
 */
int kira_ios_sandbox_seccomp_seatbelt_selftest(void) {
    kira_ios_sandbox_policy_t no_net_pol;
    kira_ios_sandbox_policy_t net_client_pol;
    kira_ios_sandbox_arena_t arena;
    kira_ios_seatbelt_op_t op = KIRA_IOS_SB_OP_NONE;
    kira_ios_seccomp_prog_t prog;
    uint32_t ret = 0U;

    if (kira_ios_sandbox_init_default(&no_net_pol) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_init_default(&net_client_pol) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&net_client_pol, "com.apple.security.network.client", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&net_client_pol, "com.apple.security.application-groups", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&net_client_pol, "keychain-access-groups", true) != KIRA_IOS_SB_OK) {
        return -70;
    }

    if (kira_ios_sandbox_parse_seatbelt_op("file-read*", &op) != KIRA_IOS_SB_OK ||
        op != KIRA_IOS_SB_OP_FILE_READ ||
        kira_ios_sandbox_parse_seatbelt_op("network-outbound", &op) != KIRA_IOS_SB_OK ||
        op != KIRA_IOS_SB_OP_NET_OUTBOUND ||
        kira_ios_sandbox_parse_seatbelt_op("unknown-op", &op) != KIRA_IOS_SB_ERR_UNKNOWN_KEY) {
        return -71;
    }

    if (kira_ios_sandbox_arena_init(&arena, 0U) != KIRA_IOS_SB_OK) {
        return -72;
    }
    if (kira_ios_sandbox_arena_add_container_path(
            &arena,
            "/var/mobile/Containers/Data/Application/app-uuid-9",
            "Documents/config.plist",
            KIRA_IOS_LL_FS_READ_FILE,
            -1) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_arena_add_keychain_group(
            &arena,
            &net_client_pol,
            "AB12CD34EF.com.kira.keychain") != KIRA_IOS_SB_OK) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -73;
    }

    /* Seatbelt evaluation checks */
    if (kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_FILE_READ, "Documents/ok.txt") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_FILE_READ,
                                       "/private/var/mobile/Containers/Data/Application/app-uuid-9/Documents/config.plist") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_FILE_READ, "../etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_FILE_READ, "/etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_NET_OUTBOUND, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_eval_seatbelt(&net_client_pol, &arena, KIRA_IOS_SB_OP_NET_OUTBOUND, NULL) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_eval_seatbelt(&net_client_pol, &arena, KIRA_IOS_SB_OP_NET_INBOUND, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_eval_seatbelt(&no_net_pol, &arena, KIRA_IOS_SB_OP_PROCESS_FORK, NULL) != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_eval_seatbelt(&net_client_pol, &arena, KIRA_IOS_SB_OP_KEYCHAIN_READ, "AB12CD34EF.com.kira.keychain") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_eval_seatbelt(&net_client_pol, &arena, KIRA_IOS_SB_OP_KEYCHAIN_READ, "AB12CD34EF.com.other") != KIRA_IOS_SB_ERR_DENIED) {
        kira_ios_sandbox_arena_destroy(&arena);
        return -74;
    }
    kira_ios_sandbox_arena_destroy(&arena);

#ifdef __linux__
    /* Seccomp-BPF 2 MiB HugePage build & software verification */
    if (kira_ios_sandbox_build_seccomp(&no_net_pol, &prog) != KIRA_IOS_SB_OK) {
        return -75;
    }
    if (!kira_huge_truss_buf_valid(&prog.backing, KIRA_HUGEPAGE_SIZE) || prog.insn_count == 0U) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -76;
    }

    /* Wrong architecture -> KILL_PROCESS */
    if (kira_ios_sandbox_eval_seccomp(&prog, 0x12345678U, __NR_getpid, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -77;
    }
    /* Safe syscall -> ALLOW */
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_getpid, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != SECCOMP_RET_ALLOW) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -78;
    }
    /* Container-escape & SysV IPC syscalls -> EPERM */
#ifdef __NR_ptrace
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_ptrace, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EPERM)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -79;
    }
#endif
#ifdef __NR_shmget
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_shmget, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EPERM)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -80;
    }
#endif
#ifdef __NR_socket
    /* No-net policy: AF_UNIX allowed, AF_INET denied with EACCES */
    uint64_t unix_args[6] = { (uint64_t)AF_UNIX, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    uint64_t inet_args[6] = { (uint64_t)AF_INET, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_socket, unix_args, &ret) != KIRA_IOS_SB_OK ||
        ret != SECCOMP_RET_ALLOW ||
        kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_socket, inet_args, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EACCES)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -81;
    }
#endif
    kira_ios_sandbox_free_seccomp(&prog);

    /* Net-client policy: AF_INET allowed, AF_NETLINK denied, listen() denied */
    if (kira_ios_sandbox_build_seccomp(&net_client_pol, &prog) != KIRA_IOS_SB_OK) {
        return -82;
    }
#ifdef __NR_socket
    uint64_t inet2_args[6] = { (uint64_t)AF_INET, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    uint64_t nl_args[6]    = { (uint64_t)AF_NETLINK, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_socket, inet2_args, &ret) != KIRA_IOS_SB_OK ||
        ret != SECCOMP_RET_ALLOW ||
        kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_socket, nl_args, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EACCES)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -83;
    }
#endif
#ifdef __NR_listen
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, __NR_listen, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EACCES)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -84;
    }
#endif
    kira_ios_sandbox_free_seccomp(&prog);
#endif /* __linux__ */

    return KIRA_IOS_SB_OK;
}

/*
 * Backward-compatibility alias for kira_ios_container_selftest().
 * requires:   none.
 * ensures:    returns kira_ios_container_selftest().
 * terminates: bounded finite test suite.
 * effects:    delegates to kira_ios_container_selftest().
 */
int kira_w47_ios_container_selftest(void) {
    return kira_ios_container_selftest();
}
