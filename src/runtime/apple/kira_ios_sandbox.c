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

/* Bitmask of all defined iOS entitlement flags (unknown/reserved bits fail closed). */
#define KIRA_IOS_ENT_KNOWN_MASK \
    (KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_CLIENT | \
     KIRA_IOS_ENT_NET_SERVER | KIRA_IOS_ENT_DEVICE_CAMERA | \
     KIRA_IOS_ENT_DEVICE_MICROPHONE | KIRA_IOS_ENT_FILES_USER_RO | \
     KIRA_IOS_ENT_KEYCHAIN_GROUPS | KIRA_IOS_ENT_APP_GROUPS | \
     KIRA_IOS_ENT_DATA_PROTECTION)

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
    if ((policy->entitlement_flags & ~KIRA_IOS_ENT_KNOWN_MASK) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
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
    res.entitlement_flags = ((a->entitlement_flags & b->entitlement_flags) & KIRA_IOS_ENT_KNOWN_MASK) |
                            KIRA_IOS_ENT_APP_SANDBOX;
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

#define KIRA_IOS_CONTAIN_PATH_MAX   1024U
#define KIRA_IOS_CONTAIN_MAX_DEPTH  64U
#define KIRA_IOS_CONTAIN_SEG_MAX    255U

/*
 * Evaluates an iOS entitlement bitmask with fail-closed denial on unknown or
 * reserved bits and mandatory App Sandbox enforcement.
 * requires:   out_effective != NULL.
 * ensures:    On KIRA_IOS_SB_OK, *out_effective ==
 *             ((requested_mask & allowed_mask) & ~explicit_deny_mask) and
 *             (*out_effective & ~KIRA_IOS_ENT_KNOWN_MASK) == 0 and
 *             (*out_effective & KIRA_IOS_ENT_APP_SANDBOX) != 0.
 *             On error, *out_effective is set to 0 (if non-NULL).
 * terminates: O(1)
 * effects:    writes *out_effective.
 */
static int ios_eval_entitlement_bitmask(uint32_t requested_mask,
                                        uint32_t allowed_mask,
                                        uint32_t explicit_deny_mask,
                                        uint32_t *out_effective) {
    if (!out_effective) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    *out_effective = 0U;

    if (((requested_mask | allowed_mask | explicit_deny_mask) &
         ~KIRA_IOS_ENT_KNOWN_MASK) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if ((requested_mask & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (allowed_mask & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (explicit_deny_mask & KIRA_IOS_ENT_APP_SANDBOX) != 0U) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }

    *out_effective = (requested_mask & allowed_mask) & ~explicit_deny_mask;
    return KIRA_IOS_SB_OK;
}

/*
 * Helper: returns true iff byte is forbidden in container paths (ASCII control
 * characters, DEL, or backslash).
 * requires:   none.
 * ensures:    pure predicate on byte value.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool ios_is_forbidden_path_byte(unsigned char c) {
    return (c < 0x20U || c == 0x7FU || c == (unsigned char)'\\');
}

/*
 * Helper: returns true iff path[pos..] begins a percent-encoded control byte,
 * '%', '.', '/', or '\\' bypass sequence.
 * requires:   path != NULL.
 * ensures:    never reads past first NUL byte.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool ios_has_pct_bypass_at(const char *path, size_t pos) {
    unsigned char h1;
    unsigned char h2;

    if (path[pos] != '%' || path[pos + 1U] == '\0' || path[pos + 2U] == '\0') {
        return false;
    }
    h1 = (unsigned char)path[pos + 1U];
    h2 = (unsigned char)path[pos + 2U];
    if (h1 >= 'A' && h1 <= 'Z') {
        h1 = (unsigned char)(h1 + ('a' - 'A'));
    }
    if (h2 >= 'A' && h2 <= 'Z') {
        h2 = (unsigned char)(h2 + ('a' - 'A'));
    }
    return (h1 == '0' || h1 == '1' ||
            (h1 == '2' && (h2 == '5' || h2 == 'e' || h2 == 'f')) ||
            (h1 == '5' && h2 == 'c') ||
            (h1 == '7' && h2 == 'f'));
}

/*
 * Strict absolute path-prefix boundary matcher (prevents /app matching /app2).
 * requires:   prefix != NULL, path != NULL, prefix_len > 0, path_len > 0;
 *             caller has already validated canonicalization (no forbidden bytes/'//').
 * ensures:    returns true iff prefix and path are absolute, within
 *             KIRA_IOS_CONTAIN_PATH_MAX, and path equals prefix or begins with
 *             prefix followed immediately by '/'.
 * terminates: O(min(prefix_len, path_len))
 * effects:    none (pure).
 */
static bool ios_path_prefix_boundary_match(const char *prefix,
                                           size_t prefix_len,
                                           const char *path,
                                           size_t path_len) {
    if (!prefix || !path || prefix_len == 0U || path_len == 0U) {
        return false;
    }
    if (prefix[0] != '/' || path[0] != '/' ||
        prefix_len >= KIRA_IOS_CONTAIN_PATH_MAX ||
        path_len >= KIRA_IOS_CONTAIN_PATH_MAX) {
        return false;
    }
    if (path_len < prefix_len) {
        return false;
    }
    if (memcmp(path, prefix, prefix_len) != 0) {
        return false;
    }
    return (prefix_len == 1U || path_len == prefix_len || path[prefix_len] == '/');
}

/*
 * Enforces strict canonical iOS container path prefix containment with
 * bounded '..' normalization and control-character/encoding rejection.
 * Zero heap allocation; stack frame is bounded well below 64 KiB.
 * requires:   canon_prefix != NULL, candidate_path != NULL; if out_norm != NULL
 *             then out_cap > 0.
 * ensures:    Returns KIRA_IOS_SB_OK iff both paths are absolute, free of
 *             double slashes ('//'), control chars/backslashes/percent-bypasses
 *             (including %00/%2e/%2f/%5c), and the normalized candidate_path
 *             stays strictly at or beneath canon_prefix on a segment boundary.
 *             Writes NUL-terminated normalized path to out_norm when provided.
 * terminates: O(min(|canon_prefix| + |candidate_path|, 2 * KIRA_IOS_CONTAIN_PATH_MAX))
 * effects:    writes out_norm[0..out_cap-1] if non-NULL.
 */
static int ios_check_container_path_contained(const char *canon_prefix,
                                              const char *candidate_path,
                                              char *out_norm,
                                              size_t out_cap) {
    char   norm[KIRA_IOS_CONTAIN_PATH_MAX];
    size_t seg_pos[KIRA_IOS_CONTAIN_MAX_DEPTH];
    size_t prefix_len = 0U;
    size_t norm_len = 0U;
    size_t depth = 0U;
    size_t i = 0U;
    bool   boundary_ok = false;

    if (out_norm && out_cap > 0U) {
        out_norm[0] = '\0';
    }
    if (!canon_prefix || !candidate_path ||
        canon_prefix[0] != '/' || candidate_path[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (out_norm && out_cap == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Validate canonical prefix: no control chars, backslashes, or pct bypass */
    for (prefix_len = 0U; canon_prefix[prefix_len] != '\0'; prefix_len++) {
        unsigned char c = (unsigned char)canon_prefix[prefix_len];
        if (prefix_len + 1U >= KIRA_IOS_CONTAIN_PATH_MAX ||
            ios_is_forbidden_path_byte(c) ||
            ios_has_pct_bypass_at(canon_prefix, prefix_len)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (c == '/' && canon_prefix[prefix_len + 1U] == '/') {
            return KIRA_IOS_SB_ERR_ARGS;
        }
    }
    /* Strip single trailing slash from prefix unless prefix is "/" */
    while (prefix_len > 1U && canon_prefix[prefix_len - 1U] == '/') {
        prefix_len--;
    }

    /* Normalize candidate_path with bounded '..' segment popping */
    norm[0] = '/';
    norm_len = 1U;
    i = 1U;

    while (candidate_path[i] != '\0') {
        size_t seg_start;
        size_t seg_len;

        if (i >= KIRA_IOS_CONTAIN_PATH_MAX) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (candidate_path[i] == '/') {
            /* Fail closed on double slashes ('//') in candidate paths */
            return KIRA_IOS_SB_ERR_ARGS;
        }

        seg_start = i;
        while (candidate_path[i] != '\0' && candidate_path[i] != '/') {
            unsigned char c = (unsigned char)candidate_path[i];
            if (i >= KIRA_IOS_CONTAIN_PATH_MAX ||
                ios_is_forbidden_path_byte(c) ||
                ios_has_pct_bypass_at(candidate_path, i)) {
                return KIRA_IOS_SB_ERR_ARGS;
            }
            i++;
        }
        seg_len = i - seg_start;
        if (seg_len == 0U || seg_len > KIRA_IOS_CONTAIN_SEG_MAX) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (candidate_path[i] == '/') {
            i++;
            if (i >= KIRA_IOS_CONTAIN_PATH_MAX) {
                return KIRA_IOS_SB_ERR_ARGS;
            }
        }

        if (seg_len == 1U && candidate_path[seg_start] == '.') {
            continue;
        }
        if (seg_len == 2U &&
            candidate_path[seg_start] == '.' &&
            candidate_path[seg_start + 1U] == '.') {
            if (depth == 0U) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            depth--;
            norm_len = seg_pos[depth];
            if (norm_len == 0U) {
                norm[0] = '/';
                norm_len = 1U;
            }
            continue;
        }

        if (depth >= KIRA_IOS_CONTAIN_MAX_DEPTH) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (norm_len + (norm_len > 1U ? 1U : 0U) + seg_len + 1U >
            KIRA_IOS_CONTAIN_PATH_MAX) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        seg_pos[depth++] = norm_len;
        if (norm_len > 1U) {
            norm[norm_len++] = '/';
        }
        memcpy(norm + norm_len, candidate_path + seg_start, seg_len);
        norm_len += seg_len;
    }
    norm[norm_len] = '\0';

    /* Strict canonical prefix enforcement on a segment boundary */
    boundary_ok = ios_path_prefix_boundary_match(canon_prefix, prefix_len,
                                                 norm, norm_len);
    if (!boundary_ok) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (out_norm) {
        if (norm_len + 1U > out_cap) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        memcpy(out_norm, norm, norm_len + 1U);
    }
    return KIRA_IOS_SB_OK;
}

/*
 * 0-float INT8 LSM/sandbox policy risk score evaluator.
 * requires:   none (pol == NULL fails closed to 127).
 * ensures:    returns clamped integer risk score in [0, 127]; returns 127 on
 *             NULL/invalid policy, unknown entitlement bits, allow/deny overlap,
 *             or saturated violation counters.
 * terminates: O(1)
 * effects:    none (pure, 0 floating-point ops).
 */
static uint8_t ios_lsm_policy_risk_score(const kira_ios_sandbox_policy_t *pol,
                                         uint32_t unknown_ent_bits,
                                         uint32_t path_violations,
                                         uint32_t denied_ops) {
    uint32_t score = 0U;

    if (!pol || !pol->sandbox_enforced) {
        return 127U;
    }
    if ((pol->entitlement_flags & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (pol->entitlement_flags & ~KIRA_IOS_ENT_KNOWN_MASK) != 0U ||
        unknown_ent_bits != 0U) {
        return 127U;
    }
    if (pol->default_dp_class < (uint8_t)KIRA_IOS_DP_CLASS_A ||
        pol->default_dp_class > (uint8_t)KIRA_IOS_DP_CLASS_D) {
        return 127U;
    }
    if ((pol->landlock_fs_allow & pol->landlock_fs_deny) != 0ULL ||
        (pol->landlock_net_allow & pol->landlock_net_deny) != 0ULL ||
        (pol->portal_cap_allow & pol->portal_cap_deny) != 0U) {
        return 127U;
    }
    if (path_violations >= 4U || denied_ops >= 8U) {
        return 127U;
    }

    score = path_violations * 32U + denied_ops * 16U;
    if (pol->landlock_net_allow != 0ULL) {
        score += 16U;
    }
    if ((pol->portal_cap_allow & (KIRA_IOS_PORTAL_CAMERA_FD | KIRA_IOS_PORTAL_MIC_FD)) != 0U) {
        score += 16U;
    }
    if ((pol->landlock_ipc_scope & KIRA_IOS_LL_SCOPE_V6_MASK) != KIRA_IOS_LL_SCOPE_V6_MASK) {
        score += 16U;
    }
    if (pol->default_dp_class == (uint8_t)KIRA_IOS_DP_CLASS_D) {
        score += 8U;
    }
    return (score > 127U) ? 127U : (uint8_t)score;
}

/*
 * Contract: kira_ios_sandbox_selftest
 * requires:   none.
 * ensures:    returns 0 on pass, negative on failure.
 * terminates: bounded finite test suite.
 * effects:    stack-local tests only; no process-global mutation.
 */
static int ios_selftest_hardened_profile_table(void);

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

    /* Entitlement bitmask evaluation: deny-dominant & fail-closed on unknown/reserved bits */
    {
        uint32_t eff_mask = 0U;
        uint32_t req_mask = KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_CLIENT | KIRA_IOS_ENT_FILES_USER_RO;
        uint32_t allow_mask = KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_CLIENT | KIRA_IOS_ENT_FILES_USER_RO;
        uint32_t deny_mask = KIRA_IOS_ENT_NET_CLIENT;
        if (ios_eval_entitlement_bitmask(req_mask, allow_mask, deny_mask, &eff_mask) != KIRA_IOS_SB_OK ||
            eff_mask != (KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_FILES_USER_RO)) {
            return -19;
        }
        if (ios_eval_entitlement_bitmask(req_mask | (1U << 31), allow_mask, 0U, &eff_mask) != KIRA_IOS_SB_ERR_DENIED ||
            eff_mask != 0U ||
            ios_eval_entitlement_bitmask(req_mask, allow_mask | (1U << 15), 0U, &eff_mask) != KIRA_IOS_SB_ERR_DENIED ||
            ios_eval_entitlement_bitmask(req_mask, allow_mask, (1U << 20), &eff_mask) != KIRA_IOS_SB_ERR_DENIED ||
            ios_eval_entitlement_bitmask(KIRA_IOS_ENT_NET_CLIENT, allow_mask, 0U, &eff_mask) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED ||
            ios_eval_entitlement_bitmask(req_mask, allow_mask, KIRA_IOS_ENT_APP_SANDBOX, &eff_mask) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED ||
            ios_eval_entitlement_bitmask(req_mask, allow_mask, 0U, NULL) != KIRA_IOS_SB_ERR_ARGS) {
            return -19;
        }
    }

    /* Container path containment: canonical prefix, bounded '..', ctrl/percent rejection */
    {
        static const char k_prefix[] = "/private/var/mobile/Containers/Data/Application/app-1";
        char norm_buf[KIRA_IOS_CONTAIN_PATH_MAX];
        if (ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-1/Documents/sub/../a.txt",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_OK ||
            strcmp(norm_buf,
                   "/private/var/mobile/Containers/Data/Application/app-1/Documents/a.txt") != 0) {
            return -20;
        }
        if (ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-1/../app-2/Documents/a.txt",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_ERR_DENIED ||
            ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-10/Documents/a.txt",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_ERR_DENIED ||
            ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-1/Documents/bad\nfile",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_ERR_ARGS ||
            ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-1/Documents/%2e%2e/x",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_ERR_ARGS ||
            ios_check_container_path_contained(
                k_prefix,
                "/private/var/mobile/Containers/Data/Application/app-1/Documents\\x",
                norm_buf, sizeof(norm_buf)) != KIRA_IOS_SB_ERR_ARGS ||
            ios_check_container_path_contained(k_prefix, "Documents/a.txt", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
            ios_check_container_path_contained(NULL, k_prefix, NULL, 0U) != KIRA_IOS_SB_ERR_ARGS) {
            return -20;
        }
    }

    /* 0-float INT8 LSM/sandbox risk score: [0, 127] clamping and fail-closed 127 */
    {
        kira_ios_sandbox_policy_t base_pol;
        kira_ios_sandbox_policy_t bad_pol;
        if (kira_ios_sandbox_init_default(&base_pol) != KIRA_IOS_SB_OK) {
            return -21;
        }
        if (ios_lsm_policy_risk_score(&base_pol, 0U, 0U, 0U) != 0U ||
            ios_lsm_policy_risk_score(&eff, 0U, 0U, 1U) != 32U ||
            ios_lsm_policy_risk_score(&base_pol, 0U, 3U, 3U) != 127U ||
            ios_lsm_policy_risk_score(NULL, 0U, 0U, 0U) != 127U ||
            ios_lsm_policy_risk_score(&base_pol, 1U, 0U, 0U) != 127U ||
            ios_lsm_policy_risk_score(&base_pol, 0U, 4U, 0U) != 127U) {
            return -21;
        }
        bad_pol = base_pol;
        bad_pol.entitlement_flags |= (1U << 30);
        if (ios_lsm_policy_risk_score(&bad_pol, 0U, 0U, 0U) != 127U) {
            return -21;
        }
        bad_pol = base_pol;
        bad_pol.landlock_fs_allow |= KIRA_IOS_LL_FS_READ_FILE;
        bad_pol.landlock_fs_deny |= KIRA_IOS_LL_FS_READ_FILE;
        if (ios_lsm_policy_risk_score(&bad_pol, 0U, 0U, 0U) != 127U) {
            return -21;
        }
    }

    /* Strict path-prefix boundary matching (/app must not match /app2) and unknown entitlement bit denial */
    {
        kira_ios_sandbox_policy_t valid_pol;
        kira_ios_sandbox_policy_t unknown_bit_pol;
        static const char k_app[] = "/app";
        static const char k_app2[] = "/app2";
        static const char k_app2_sub[] = "/app2/Documents/a.txt";
        static const char k_app_sub[] = "/app/Documents/a.txt";

        if (ios_path_prefix_boundary_match(k_app, sizeof(k_app) - 1U,
                                           k_app2, sizeof(k_app2) - 1U) ||
            ios_path_prefix_boundary_match(k_app, sizeof(k_app) - 1U,
                                           k_app2_sub, sizeof(k_app2_sub) - 1U) ||
            !ios_path_prefix_boundary_match(k_app, sizeof(k_app) - 1U,
                                            k_app, sizeof(k_app) - 1U) ||
            !ios_path_prefix_boundary_match(k_app, sizeof(k_app) - 1U,
                                            k_app_sub, sizeof(k_app_sub) - 1U)) {
            return -22;
        }
        if (kira_ios_sandbox_init_default(&valid_pol) != KIRA_IOS_SB_OK ||
            kira_ios_sandbox_verify_policy(&valid_pol) != KIRA_IOS_SB_OK) {
            return -23;
        }
        unknown_bit_pol = valid_pol;
        unknown_bit_pol.entitlement_flags |= (1U << 30);
        if (kira_ios_sandbox_verify_policy(&unknown_bit_pol) != KIRA_IOS_SB_ERR_DENIED) {
            return -24;
        }
    }

    if (ios_selftest_hardened_profile_table() != KIRA_IOS_SB_OK) {
        return -25;
    }

    return 0;
}

/* Forward declaration for 2 MiB audit ring & deny-precedence selftest. */
static int ios_selftest_deny_and_audit_ring(void);
static int ios_selftest_rule_stage_and_risk(void);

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
        /* Reject double trailing slash and empty internal segments */
        if (raw_root[raw_len - 1u] == '/') {
            return KIRA_IOS_SB_ERR_ARGS;
        }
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
    if (root_len <= 1u || root_len >= 4096u ||
        !ios_is_allowed_container_root(container_root, root_len)) {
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
    int vrc = kira_ios_sandbox_verify_policy(pol);
    if (vrc != KIRA_IOS_SB_OK) {
        return vrc;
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
 * Validates that an arena's HugePage/heap backing, partition bounds, and
 * rule/path capacities are internally consistent and non-wrapping.
 * requires:   none (NULL returns false).
 * ensures:    returns true iff arena backing and rule/path tables are valid.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool ios_arena_is_valid(const kira_ios_sandbox_arena_t *arena) {
    uintptr_t base_addr;
    uintptr_t rules_addr;
    uintptr_t paths_addr;
    size_t bytes;

    if (!arena || arena->arena_bytes < (uint64_t)KIRA_IOS_ARENA_MIN_BYTES ||
        arena->arena_bytes > (uint64_t)SIZE_MAX) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&arena->backing, KIRA_IOS_ARENA_MIN_BYTES)) {
        return false;
    }
    if (arena->backing.mapped_len > 0U &&
        arena->arena_bytes != (uint64_t)arena->backing.mapped_len) {
        return false;
    }
    if (!arena->rules || !arena->paths ||
        arena->rule_capacity == 0U || arena->path_capacity == 0U ||
        arena->rule_count > arena->rule_capacity ||
        arena->path_count > arena->path_capacity) {
        return false;
    }

    bytes = (size_t)arena->arena_bytes;
    if (!kira_huge_truss_range_valid(arena->backing.ptr, bytes)) {
        return false;
    }
    if (arena->rule_capacity > (bytes / sizeof(kira_ios_arena_rule_t)) ||
        arena->path_capacity > (bytes / sizeof(kira_ios_arena_path_t))) {
        return false;
    }

    base_addr  = (uintptr_t)arena->backing.ptr;
    rules_addr = (uintptr_t)(const void *)arena->rules;
    paths_addr = (uintptr_t)(const void *)arena->paths;
    if (rules_addr < base_addr || paths_addr < base_addr) {
        return false;
    }
    size_t rules_bytes = arena->rule_capacity * sizeof(kira_ios_arena_rule_t);
    size_t paths_bytes = arena->path_capacity * sizeof(kira_ios_arena_path_t);
    if ((rules_addr - base_addr) > bytes - rules_bytes ||
        (paths_addr - base_addr) > bytes - paths_bytes) {
        return false;
    }
    if (rules_addr < paths_addr + paths_bytes &&
        paths_addr < rules_addr + rules_bytes) {
        return false;
    }

    return true;
}

/*
 * Contract: kira_ios_sandbox_arena_destroy
 * requires:   none (safe on NULL or already-destroyed arena).
 * ensures:    arena->backing.ptr == NULL, rule_count == 0, path_count == 0.
 * terminates: O(arena_bytes) for explicit_bzero + O(1) munmap/free.
 * effects:    zeroes and releases arena backing memory.
 */
void kira_ios_sandbox_arena_destroy(kira_ios_sandbox_arena_t *arena) {
    size_t zero_len = 0U;

    if (!arena) {
        return;
    }
    if (arena->backing.ptr != NULL) {
        if (arena->backing.mapped_len > 0U) {
            zero_len = arena->backing.mapped_len;
        } else if (arena->arena_bytes > 0U && arena->arena_bytes <= (uint64_t)SIZE_MAX) {
            zero_len = (size_t)arena->arena_bytes;
        }
        if (zero_len > 0U && kira_huge_truss_range_valid(arena->backing.ptr, zero_len)) {
            explicit_bzero(arena->backing.ptr, zero_len);
        }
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

    if (!ios_arena_is_valid(arena) || !target || target[0] == '\0' ||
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
    if (tlen == 0U || tlen >= KIRA_IOS_ARENA_TARGET_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    for (size_t i = 0U; i < tlen; i++) {
        unsigned char c = (unsigned char)target[i];
        if (ios_is_forbidden_path_byte(c) ||
            (kind == KIRA_IOS_RULE_FS_PATH && ios_has_pct_bypass_at(target, i))) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
    }
    if (kind == KIRA_IOS_RULE_FS_PATH) {
        const char *scan = (target[0] == '/') ? (target + 1U) : target;
        if (scan[0] == '\0' || ios_path_has_ctrl_or_traversal(scan, true, NULL) != 0) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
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

    if (!ios_arena_is_valid(arena) || !container_root) {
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

    /* Fail closed if group_root canonicalized to a non-App-Group root or mismatched ID */
    {
        const char *canon_root = arena->paths[arena->path_count - 1U].root;
        const char *root_id = NULL;
        if (strncmp(canon_root, "/private/var/mobile/Containers/Shared/AppGroup/", 47U) == 0) {
            root_id = canon_root + 47U;
        } else if (strncmp(canon_root, "/var/kira/ios/app-groups/", 25U) == 0) {
            root_id = canon_root + 25U;
        }
        if (!root_id || strcmp(root_id, group_id) != 0) {
            arena->path_count--;
            memset(&arena->paths[arena->path_count], 0, sizeof(arena->paths[0]));
            return KIRA_IOS_SB_ERR_ARGS;
        }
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

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} ios_vault_sha256_ctx_t;

/*
 * 32-bit right rotation.
 * requires:   none.
 * ensures:    returns x rotated right by (n & 31) bits without UB.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t ios_vault_rotr32(uint32_t x, uint32_t n) {
    n &= 31U;
    return (n == 0U) ? x : ((x >> n) | (x << (32U - n)));
}

/*
 * SHA-256 compression function over a 64-byte block.
 * requires:   ctx != NULL, block != NULL.
 * ensures:    ctx->state updated and local message schedule scrubbed.
 * terminates: O(1) (64 rounds).
 * effects:    mutates ctx->state.
 */
static void ios_vault_sha256_transform(ios_vault_sha256_ctx_t *ctx, const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t m[64];
    for (size_t i = 0U, j = 0U; i < 16U; i++, j += 4U) {
        m[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               (uint32_t)block[j + 3U];
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = ios_vault_rotr32(m[i - 15U], 7U) ^
                      ios_vault_rotr32(m[i - 15U], 18U) ^ (m[i - 15U] >> 3);
        uint32_t s1 = ios_vault_rotr32(m[i - 2U], 17U) ^
                      ios_vault_rotr32(m[i - 2U], 19U) ^ (m[i - 2U] >> 10);
        m[i] = m[i - 16U] + s0 + m[i - 7U] + s1;
    }
    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];
    for (size_t i = 0U; i < 64U; i++) {
        uint32_t s1 = ios_vault_rotr32(e, 6U) ^ ios_vault_rotr32(e, 11U) ^ ios_vault_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k[i] + m[i];
        uint32_t s0 = ios_vault_rotr32(a, 2U) ^ ios_vault_rotr32(a, 13U) ^ ios_vault_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
    explicit_bzero(m, sizeof(m));
}

/*
 * Initializes a SHA-256 context with standard FIPS 180-4 IV.
 * requires:   ctx != NULL.
 * ensures:    ctx initialized with datalen=0, bitlen=0, and SHA-256 IV.
 * terminates: O(1)
 * effects:    writes *ctx.
 */
static void ios_vault_sha256_init(ios_vault_sha256_ctx_t *ctx) {
    ctx->datalen = 0U;
    ctx->bitlen = 0ULL;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

/*
 * Feeds len bytes of data into a SHA-256 context.
 * requires:   ctx != NULL, (len == 0 || data != NULL).
 * ensures:    all bytes processed into ctx->data / ctx->state.
 * terminates: O(len)
 * effects:    mutates *ctx.
 */
static void ios_vault_sha256_update(ios_vault_sha256_ctx_t *ctx,
                                    const uint8_t *data,
                                    size_t len) {
    for (size_t i = 0U; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64U) {
            ios_vault_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0U;
        }
    }
}

/*
 * Finalizes SHA-256 digest and scrubs the context.
 * requires:   ctx != NULL, hash != NULL.
 * ensures:    hash[0..31] holds SHA-256 digest; *ctx scrubbed via explicit_bzero.
 * terminates: O(1)
 * effects:    writes hash[0..31] and zeroes *ctx.
 */
static void ios_vault_sha256_final(ios_vault_sha256_ctx_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56U) {
        ctx->data[i++] = 0x80U;
        while (i < 56U) {
            ctx->data[i++] = 0x00U;
        }
    } else {
        ctx->data[i++] = 0x80U;
        while (i < 64U) {
            ctx->data[i++] = 0x00U;
        }
        ios_vault_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56U);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    for (size_t j = 0U; j < 8U; j++) {
        ctx->data[63U - j] = (uint8_t)((ctx->bitlen >> (j * 8U)) & 0xFFU);
    }
    ios_vault_sha256_transform(ctx, ctx->data);
    for (size_t j = 0U; j < 8U; j++) {
        hash[j * 4U + 0U] = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        hash[j * 4U + 1U] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        hash[j * 4U + 2U] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        hash[j * 4U + 3U] = (uint8_t)(ctx->state[j] & 0xFFU);
    }
    explicit_bzero(ctx, sizeof(*ctx));
}

/*
 * Computes RFC 2104 HMAC-SHA256 and scrubs key-derived stack buffers.
 * requires:   key != NULL, msg != NULL, out_mac != NULL.
 * ensures:    out_mac[0..31] holds HMAC-SHA256(key, msg); stack pads scrubbed.
 * terminates: O(key_len + msg_len)
 * effects:    writes out_mac[0..31] and scrubs stack temporaries.
 */
static void ios_vault_hmac_sha256(const uint8_t *key,
                                  size_t key_len,
                                  const uint8_t *msg,
                                  size_t msg_len,
                                  uint8_t out_mac[32]) {
    uint8_t k_pad[64];
    uint8_t inner_hash[32];
    ios_vault_sha256_ctx_t ctx;

    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64U) {
        ios_vault_sha256_init(&ctx);
        ios_vault_sha256_update(&ctx, key, key_len);
        ios_vault_sha256_final(&ctx, k_pad);
    } else {
        memcpy(k_pad, key, key_len);
    }

    for (size_t i = 0U; i < 64U; i++) {
        k_pad[i] ^= 0x36U;
    }
    ios_vault_sha256_init(&ctx);
    ios_vault_sha256_update(&ctx, k_pad, 64U);
    ios_vault_sha256_update(&ctx, msg, msg_len);
    ios_vault_sha256_final(&ctx, inner_hash);

    for (size_t i = 0U; i < 64U; i++) {
        k_pad[i] ^= (0x36U ^ 0x5cU);
    }
    ios_vault_sha256_init(&ctx);
    ios_vault_sha256_update(&ctx, k_pad, 64U);
    ios_vault_sha256_update(&ctx, inner_hash, 32U);
    ios_vault_sha256_final(&ctx, out_mac);

    explicit_bzero(k_pad, sizeof(k_pad));
    explicit_bzero(inner_hash, sizeof(inner_hash));
}

/*
 * Derives a domain-separated 64-byte fscrypt v2 key for a specific Data Protection class.
 * requires:   master_key != NULL, master_len == KIRA_IOS_VAULT_RAW_KEY_LEN,
 *             dp_class in [CLASS_A..CLASS_D], out_key != NULL.
 * ensures:    out_key holds a 64-byte class-distinct key derived via RFC 2104 HMAC-SHA256.
 * terminates: O(1)
 * effects:    writes out_key[0..63] and scrubs stack temporaries.
 */
static int ios_vault_derive_class_key(const uint8_t *master_key,
                                      size_t master_len,
                                      kira_ios_dp_class_t dp_class,
                                      uint8_t out_key[KIRA_IOS_VAULT_RAW_KEY_LEN]) {
    static const char labels[4][25] = {
        "KiraOS-fscrypt-v2-ClassA",
        "KiraOS-fscrypt-v2-ClassB",
        "KiraOS-fscrypt-v2-ClassC",
        "KiraOS-fscrypt-v2-ClassD"
    };
    size_t idx = ios_vault_slot_index(dp_class);
    if (!master_key || master_len != KIRA_IOS_VAULT_RAW_KEY_LEN ||
        !out_key || idx >= 4U) {
        return KIRA_IOS_VAULT_ERR_ARGS;
    }

    const char *lbl = labels[idx];
    size_t lbl_len = strlen(lbl);
    uint8_t info1[48];
    uint8_t info2[80];
    uint8_t t1[32];

    memcpy(info1, lbl, lbl_len);
    info1[lbl_len] = (uint8_t)dp_class;
    info1[lbl_len + 1U] = 0x01U;
    ios_vault_hmac_sha256(master_key, master_len, info1, lbl_len + 2U, t1);
    memcpy(out_key, t1, 32U);

    memcpy(info2, t1, 32U);
    memcpy(info2 + 32U, lbl, lbl_len);
    info2[32U + lbl_len] = (uint8_t)dp_class;
    info2[32U + lbl_len + 1U] = 0x02U;
    ios_vault_hmac_sha256(master_key, master_len, info2, 32U + lbl_len + 2U, out_key + 32U);

    explicit_bzero(info1, sizeof(info1));
    explicit_bzero(info2, sizeof(info2));
    explicit_bzero(t1, sizeof(t1));
    return KIRA_IOS_VAULT_OK;
}
#endif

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
            uint8_t class_key[KIRA_IOS_VAULT_RAW_KEY_LEN] = {0};
            bool key_locked = (mlock(class_key, sizeof(class_key)) == 0);
            for (size_t i = 0U; i < 3U; i++) {
                int rc = ios_vault_derive_class_key(raw_key_opt,
                                                    raw_key_len,
                                                    kb->slots[i].dp_class,
                                                    class_key);
                if (rc == KIRA_IOS_VAULT_OK) {
                    rc = ios_vault_fscrypt_add_key(container_dirfd,
                                                   &kb->slots[i],
                                                   class_key,
                                                   sizeof(class_key));
                }
                explicit_bzero(class_key, sizeof(class_key));
                if (rc != KIRA_IOS_VAULT_OK) {
                    if (key_locked) {
                        (void)munlock(class_key, sizeof(class_key));
                    }
                    for (size_t j = 0U; j < i; j++) {
                        (void)ios_vault_fscrypt_remove_key(container_dirfd, &kb->slots[j]);
                        explicit_bzero(kb->slots[j].key_id, sizeof(kb->slots[j].key_id));
                        kb->slots[j].evict_pending_busy = false;
                    }
                    return rc;
                }
            }
            if (key_locked) {
                (void)munlock(class_key, sizeof(class_key));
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
        /* Subsequent unlock: reload Class A with domain-separated derived key */
        if (kb->fscrypt_v2_ready) {
            if (container_dirfd < 0) {
                return KIRA_IOS_VAULT_ERR_ARGS;
            }
#ifdef __linux__
            uint8_t class_key[KIRA_IOS_VAULT_RAW_KEY_LEN] = {0};
            bool key_locked = (mlock(class_key, sizeof(class_key)) == 0);
            int rc = ios_vault_derive_class_key(raw_key_opt,
                                                raw_key_len,
                                                kb->slots[0].dp_class,
                                                class_key);
            if (rc == KIRA_IOS_VAULT_OK) {
                rc = ios_vault_fscrypt_add_key(container_dirfd,
                                               &kb->slots[0],
                                               class_key,
                                               sizeof(class_key));
            }
            explicit_bzero(class_key, sizeof(class_key));
            if (key_locked) {
                (void)munlock(class_key, sizeof(class_key));
            }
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

    fd = open(ok_file, O_CREAT | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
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
    kira_ios_sandbox_arena_destroy(&arena);
    kira_ios_sandbox_arena_destroy(NULL);
    if (kira_ios_sandbox_arena_add_rule(&arena, KIRA_IOS_RULE_FS_PATH, 0U,
                                        KIRA_IOS_LL_FS_READ_FILE, 0ULL, -1,
                                        KIRA_IOS_DP_CLASS_C, "Documents/x") != KIRA_IOS_SB_ERR_ARGS ||
        kira_ios_sandbox_arena_add_container_path(&arena,
                                                  "/var/mobile/Containers/Data/Application/app-uuid-1",
                                                  "Documents/x", 0U, -1) != KIRA_IOS_SB_ERR_ARGS ||
        kira_ios_sandbox_eval_seatbelt(&pol, &arena, KIRA_IOS_SB_OP_FILE_READ, "Documents/x") != KIRA_IOS_SB_ERR_ARGS) {
        return -62;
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
 * requires:   arena != NULL, target != NULL, out_allow != NULL, out_deny != NULL,
 *             out_found != NULL.
 * ensures:    sets *out_allow and *out_deny with deny-dominant aggregation.
 * terminates: O(arena->rule_count)
 * effects:    writes *out_allow, *out_deny, *out_found.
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
    if (!ios_arena_is_valid(arena) || !target || target[0] == '\0') {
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
    if (arena_opt != NULL && !ios_arena_is_valid(arena_opt)) {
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
                            if (rlen > 0U && rlen < sizeof(p->root) &&
                                ios_is_allowed_container_root(p->root, rlen) &&
                                strncmp(target_opt, p->root, rlen) == 0 &&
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
    size_t zero_len = 0U;

    if (!prog) {
        return;
    }
    if (prog->backing.ptr != NULL) {
        if (prog->backing.mapped_len > 0U) {
            zero_len = prog->backing.mapped_len;
        } else if (prog->insn_capacity > 0U &&
                   prog->insn_capacity <= (SIZE_MAX / sizeof(kira_ios_bpf_insn_t))) {
            zero_len = prog->insn_capacity * sizeof(kira_ios_bpf_insn_t);
        }
        if (zero_len > 0U && kira_huge_truss_range_valid(prog->backing.ptr, zero_len)) {
            explicit_bzero(prog->backing.ptr, zero_len);
        }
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
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 4U, (uint32_t)__NR_socket) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 16U) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U, (uint32_t)AF_UNIX) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    } else {
        /* Network client/server granted: allow AF_UNIX, AF_INET, AF_INET6; deny raw/netlink */
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 6U, (uint32_t)__NR_socket) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_LD | BPF_W | BPF_ABS, 0U, 0U, 16U) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 2U, 0U, (uint32_t)AF_UNIX) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 1U, 0U, (uint32_t)AF_INET) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U, (uint32_t)AF_INET6) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ERRNO | (uint32_t)EACCES) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    }
#endif

    /* 7. Allowlist-first container-confined syscalls; deny everything else by default */
    static const int32_t base_allowed_syscalls[] = {
#ifdef __NR_read
        __NR_read,
#endif
#ifdef __NR_write
        __NR_write,
#endif
#ifdef __NR_openat
        __NR_openat,
#endif
#ifdef __NR_openat2
        __NR_openat2,
#endif
#ifdef __NR_close
        __NR_close,
#endif
#ifdef __NR_close_range
        __NR_close_range,
#endif
#ifdef __NR_fstat
        __NR_fstat,
#endif
#ifdef __NR_newfstatat
        __NR_newfstatat,
#endif
#ifdef __NR_statx
        __NR_statx,
#endif
#ifdef __NR_lseek
        __NR_lseek,
#endif
#ifdef __NR_mmap
        __NR_mmap,
#endif
#ifdef __NR_mprotect
        __NR_mprotect,
#endif
#ifdef __NR_munmap
        __NR_munmap,
#endif
#ifdef __NR_madvise
        __NR_madvise,
#endif
#ifdef __NR_brk
        __NR_brk,
#endif
#ifdef __NR_rt_sigaction
        __NR_rt_sigaction,
#endif
#ifdef __NR_rt_sigprocmask
        __NR_rt_sigprocmask,
#endif
#ifdef __NR_rt_sigreturn
        __NR_rt_sigreturn,
#endif
#ifdef __NR_ioctl
        __NR_ioctl,
#endif
#ifdef __NR_pread64
        __NR_pread64,
#endif
#ifdef __NR_pwrite64
        __NR_pwrite64,
#endif
#ifdef __NR_readv
        __NR_readv,
#endif
#ifdef __NR_writev
        __NR_writev,
#endif
#ifdef __NR_faccessat
        __NR_faccessat,
#endif
#ifdef __NR_faccessat2
        __NR_faccessat2,
#endif
#ifdef __NR_pipe2
        __NR_pipe2,
#endif
#ifdef __NR_dup
        __NR_dup,
#endif
#ifdef __NR_dup3
        __NR_dup3,
#endif
#ifdef __NR_fcntl
        __NR_fcntl,
#endif
#ifdef __NR_flock
        __NR_flock,
#endif
#ifdef __NR_fsync
        __NR_fsync,
#endif
#ifdef __NR_fdatasync
        __NR_fdatasync,
#endif
#ifdef __NR_ftruncate
        __NR_ftruncate,
#endif
#ifdef __NR_getdents64
        __NR_getdents64,
#endif
#ifdef __NR_getcwd
        __NR_getcwd,
#endif
#ifdef __NR_mkdirat
        __NR_mkdirat,
#endif
#ifdef __NR_unlinkat
        __NR_unlinkat,
#endif
#ifdef __NR_renameat2
        __NR_renameat2,
#endif
#ifdef __NR_readlinkat
        __NR_readlinkat,
#endif
#ifdef __NR_fchmodat
        __NR_fchmodat,
#endif
#ifdef __NR_clock_gettime
        __NR_clock_gettime,
#endif
#ifdef __NR_clock_nanosleep
        __NR_clock_nanosleep,
#endif
#ifdef __NR_nanosleep
        __NR_nanosleep,
#endif
#ifdef __NR_getpid
        __NR_getpid,
#endif
#ifdef __NR_gettid
        __NR_gettid,
#endif
#ifdef __NR_getuid
        __NR_getuid,
#endif
#ifdef __NR_geteuid
        __NR_geteuid,
#endif
#ifdef __NR_getgid
        __NR_getgid,
#endif
#ifdef __NR_getegid
        __NR_getegid,
#endif
#ifdef __NR_getppid
        __NR_getppid,
#endif
#ifdef __NR_getrandom
        __NR_getrandom,
#endif
#ifdef __NR_futex
        __NR_futex,
#endif
#ifdef __NR_futex_waitv
        __NR_futex_waitv,
#endif
#ifdef __NR_set_tid_address
        __NR_set_tid_address,
#endif
#ifdef __NR_set_robust_list
        __NR_set_robust_list,
#endif
#ifdef __NR_rseq
        __NR_rseq,
#endif
#ifdef __NR_epoll_create1
        __NR_epoll_create1,
#endif
#ifdef __NR_epoll_ctl
        __NR_epoll_ctl,
#endif
#ifdef __NR_epoll_pwait
        __NR_epoll_pwait,
#endif
#ifdef __NR_epoll_pwait2
        __NR_epoll_pwait2,
#endif
#ifdef __NR_ppoll
        __NR_ppoll,
#endif
#ifdef __NR_eventfd2
        __NR_eventfd2,
#endif
#ifdef __NR_memfd_create
        __NR_memfd_create,
#endif
#ifdef __NR_clone
        __NR_clone,
#endif
#ifdef __NR_clone3
        __NR_clone3,
#endif
#ifdef __NR_exit
        __NR_exit,
#endif
#ifdef __NR_exit_group
        __NR_exit_group,
#endif
#ifdef __NR_wait4
        __NR_wait4,
#endif
#ifdef __NR_waitid
        __NR_waitid,
#endif
#ifdef __NR_tgkill
        __NR_tgkill,
#endif
#ifdef __NR_prlimit64
        __NR_prlimit64,
#endif
#ifdef __NR_uname
        __NR_uname,
#endif
#ifdef __NR_sched_yield
        __NR_sched_yield,
#endif
#ifdef __NR_sched_getaffinity
        __NR_sched_getaffinity,
#endif
#ifdef __NR_sigaltstack
        __NR_sigaltstack,
#endif
#ifdef __NR_arch_prctl
        __NR_arch_prctl,
#endif
#ifdef __NR_prctl
        __NR_prctl,
#endif
#ifdef __NR_socketpair
        __NR_socketpair,
#endif
#ifdef __NR_sendmsg
        __NR_sendmsg,
#endif
#ifdef __NR_recvmsg
        __NR_recvmsg,
#endif
#ifdef __NR_getsockopt
        __NR_getsockopt,
#endif
#ifdef __NR_setsockopt
        __NR_setsockopt,
#endif
#ifdef __NR_shutdown
        __NR_shutdown,
#endif
        -1
    };

    static const int32_t net_client_allowed_syscalls[] = {
#ifdef __NR_connect
        __NR_connect,
#endif
#ifdef __NR_sendto
        __NR_sendto,
#endif
#ifdef __NR_recvfrom
        __NR_recvfrom,
#endif
#ifdef __NR_getsockname
        __NR_getsockname,
#endif
#ifdef __NR_getpeername
        __NR_getpeername,
#endif
        -1
    };

    static const int32_t net_server_allowed_syscalls[] = {
#ifdef __NR_bind
        __NR_bind,
#endif
#ifdef __NR_listen
        __NR_listen,
#endif
#ifdef __NR_accept
        __NR_accept,
#endif
#ifdef __NR_accept4
        __NR_accept4,
#endif
        -1
    };

    for (size_t i = 0U; base_allowed_syscalls[i] >= 0; i++) {
        if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U,
                         (uint32_t)base_allowed_syscalls[i]) != KIRA_IOS_SB_OK ||
            ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK) {
            kira_ios_sandbox_free_seccomp(out_prog);
            return KIRA_IOS_SB_ERR_FULL;
        }
    }

    bool allow_net = (pol->landlock_net_allow &
                      (KIRA_IOS_LL_NET_CONNECT_TCP | KIRA_IOS_LL_NET_BIND_TCP)) != 0ULL;
    if (allow_net) {
        for (size_t i = 0U; net_client_allowed_syscalls[i] >= 0; i++) {
            if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U,
                             (uint32_t)net_client_allowed_syscalls[i]) != KIRA_IOS_SB_OK ||
                ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK) {
                kira_ios_sandbox_free_seccomp(out_prog);
                return KIRA_IOS_SB_ERR_FULL;
            }
        }
    }
    if ((pol->landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) != 0ULL) {
        for (size_t i = 0U; net_server_allowed_syscalls[i] >= 0; i++) {
            if (ios_bpf_emit(out_prog, BPF_JMP | BPF_JEQ | BPF_K, 0U, 1U,
                             (uint32_t)net_server_allowed_syscalls[i]) != KIRA_IOS_SB_OK ||
                ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U, SECCOMP_RET_ALLOW) != KIRA_IOS_SB_OK) {
                kira_ios_sandbox_free_seccomp(out_prog);
                return KIRA_IOS_SB_ERR_FULL;
            }
        }
    }

    /* Fail-closed default: deny all unlisted syscalls with EPERM */
    if (ios_bpf_emit(out_prog, BPF_RET | BPF_K, 0U, 0U,
                     SECCOMP_RET_ERRNO | (uint32_t)EPERM) != KIRA_IOS_SB_OK) {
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
    if (prog->backing.ptr != NULL && prog->insn_count > prog->insn_capacity) {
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
            if ((size_t)ins->k > sizeof(data) - sizeof(uint32_t) ||
                ((size_t)ins->k & 3U) != 0U) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            memcpy(&acc, ((const uint8_t *)&data) + ins->k, sizeof(acc));
            pc++;
        } else if (ins->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            size_t jump = (acc == ins->k) ? (size_t)ins->jt : (size_t)ins->jf;
            if (jump >= prog->insn_count - pc - 1U) {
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
    if (prog->backing.ptr != NULL && prog->insn_count > prog->insn_capacity) {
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
    /* Allowlist-first default deny: unlisted syscall -> EPERM */
    if (kira_ios_sandbox_eval_seccomp(&prog, prog.arch, 0x7FFF0001, NULL, &ret) != KIRA_IOS_SB_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)EPERM)) {
        kira_ios_sandbox_free_seccomp(&prog);
        return -85;
    }
    kira_ios_sandbox_free_seccomp(&prog);

    /* Per-class fscrypt v2 key derivation produces distinct domain-separated keys */
    uint8_t master_key[KIRA_IOS_VAULT_RAW_KEY_LEN];
    uint8_t k_a[KIRA_IOS_VAULT_RAW_KEY_LEN];
    uint8_t k_b[KIRA_IOS_VAULT_RAW_KEY_LEN];
    uint8_t k_c[KIRA_IOS_VAULT_RAW_KEY_LEN];
    memset(master_key, 0x5AU, sizeof(master_key));
    if (ios_vault_derive_class_key(master_key, sizeof(master_key), KIRA_IOS_DP_CLASS_A, k_a) != KIRA_IOS_VAULT_OK ||
        ios_vault_derive_class_key(master_key, sizeof(master_key), KIRA_IOS_DP_CLASS_B, k_b) != KIRA_IOS_VAULT_OK ||
        ios_vault_derive_class_key(master_key, sizeof(master_key), KIRA_IOS_DP_CLASS_C, k_c) != KIRA_IOS_VAULT_OK ||
        memcmp(k_a, k_b, sizeof(k_a)) == 0 ||
        memcmp(k_a, k_c, sizeof(k_a)) == 0 ||
        memcmp(k_b, k_c, sizeof(k_b)) == 0 ||
        memcmp(k_a, master_key, sizeof(k_a)) == 0) {
        explicit_bzero(master_key, sizeof(master_key));
        explicit_bzero(k_a, sizeof(k_a));
        explicit_bzero(k_b, sizeof(k_b));
        explicit_bzero(k_c, sizeof(k_c));
        return -86;
    }
    explicit_bzero(master_key, sizeof(master_key));
    explicit_bzero(k_a, sizeof(k_a));
    explicit_bzero(k_b, sizeof(k_b));
    explicit_bzero(k_c, sizeof(k_c));
#endif /* __linux__ */

    if (ios_selftest_deny_and_audit_ring() != KIRA_IOS_SB_OK) {
        return -87;
    }

    if (ios_selftest_rule_stage_and_risk() != KIRA_IOS_SB_OK) {
        return -88;
    }

    return KIRA_IOS_SB_OK;
}

/* ============================================================================
 * 2 MiB HugePage CRC32C / FNV-1a Hash-Chained Audit Ring
 * ============================================================================ */

#define KIRA_IOS_AUDIT_FNV_BASIS  UINT64_C(0xCBF29CE484222325)
#define KIRA_IOS_AUDIT_FNV_PRIME  UINT64_C(0x00000100000001B3)
#define KIRA_IOS_AUDIT_CRC32C_POLY UINT32_C(0x82F63B78)

typedef struct {
    uint64_t seq;
    uint64_t prev_hash;
    uint64_t chain_hash;
    uint32_t op_code;
    int32_t  verdict;
    uint32_t ent_mask;
    uint32_t flags;
    uint32_t crc32c;
    uint32_t reserved;
} kira_ios_audit_entry_t;

typedef struct {
    kira_huge_buf_t         backing;
    kira_ios_audit_entry_t *entries;
    size_t                  capacity;
    size_t                  write_idx;
    size_t                  count;
    uint64_t                tail_hash;
    uint64_t                wrapped_base_hash;
} kira_ios_audit_ring_t;

/*
 * Updates a 64-bit FNV-1a digest over raw bytes (table-free, 0 B .data/.bss).
 * requires:   len == 0 || data != NULL.
 * ensures:    returns updated 64-bit FNV-1a hash value.
 * terminates: O(len)
 * effects:    none (pure).
 */
static uint64_t ios_audit_fnv1a_update(uint64_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t i;

    if (!p && len > 0U) {
        return h;
    }
    for (i = 0U; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= KIRA_IOS_AUDIT_FNV_PRIME;
    }
    return h;
}

/*
 * Updates a Castagnoli CRC32C checksum over raw bytes (bitwise, 0 B .data/.bss).
 * requires:   len == 0 || data != NULL.
 * ensures:    returns updated CRC32C state (inverted on input and output).
 * terminates: O(len)
 * effects:    none (pure).
 */
static uint32_t ios_audit_crc32c_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t state = ~crc;
    size_t i;

    if (!p && len > 0U) {
        return crc;
    }
    for (i = 0U; i < len; i++) {
        uint32_t b;
        state ^= (uint32_t)p[i];
        for (b = 0U; b < 8U; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(state & 1U);
            state = (state >> 1U) ^ (KIRA_IOS_AUDIT_CRC32C_POLY & mask);
        }
    }
    return ~state;
}

/*
 * Encodes a uint64_t in deterministic little-endian byte order.
 * requires:   out != NULL.
 * ensures:    out[0..7] holds LE encoding of v.
 * terminates: O(1)
 * effects:    writes out[0..7].
 */
static void ios_audit_put_le64(uint8_t out[8], uint64_t v) {
    size_t i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

/*
 * Encodes a uint32_t in deterministic little-endian byte order.
 * requires:   out != NULL.
 * ensures:    out[0..3] holds LE encoding of v.
 * terminates: O(1)
 * effects:    writes out[0..3].
 */
static void ios_audit_put_le32(uint8_t out[4], uint32_t v) {
    size_t i;
    for (i = 0U; i < 4U; i++) {
        out[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

/*
 * Computes deterministic FNV-1a-64 chain hash and CRC32C checksum for an
 * audit entry without depending on struct padding or host endianness.
 * requires:   e != NULL, out_chain_hash != NULL, out_crc32c != NULL.
 * ensures:    writes FNV-1a chain digest and CRC32C digest for *e.
 * terminates: O(1)
 * effects:    writes *out_chain_hash and *out_crc32c.
 */
static void ios_audit_compute_digests(const kira_ios_audit_entry_t *e,
                                      uint64_t *out_chain_hash,
                                      uint32_t *out_crc32c) {
    uint8_t buf[40];
    uint64_t ch;
    uint32_t crc;

    ios_audit_put_le64(buf + 0,  e->prev_hash);
    ios_audit_put_le64(buf + 8,  e->seq);
    ios_audit_put_le32(buf + 16, e->op_code);
    ios_audit_put_le32(buf + 20, (uint32_t)e->verdict);
    ios_audit_put_le32(buf + 24, e->ent_mask);
    ios_audit_put_le32(buf + 28, e->flags);

    ch = ios_audit_fnv1a_update(KIRA_IOS_AUDIT_FNV_BASIS, buf, 32U);
    ios_audit_put_le64(buf + 32, ch);
    crc = ios_audit_crc32c_update(0U, buf, 40U);

    *out_chain_hash = ch;
    *out_crc32c     = crc;
}

/*
 * Initializes a 2 MiB MADV_HUGEPAGE-backed hash-chained audit/proof ring buffer.
 * requires:   ring != NULL.
 * ensures:    On KIRA_IOS_SB_OK, ring->backing is valid (2 MiB-aligned via
 *             kira_huge_alloc_tier), ring->entries != NULL,
 *             ring->capacity > 0, and chain hashes seeded to FNV offset basis.
 *             On error, *ring is zeroed and no mapping leaks.
 * terminates: O(1)
 * effects:    allocates hugepage-backed memory into *ring.
 */
static int ios_audit_ring_init(kira_ios_audit_ring_t *ring, size_t min_bytes) {
    size_t req_bytes;

    if (!ring) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memset(ring, 0, sizeof(*ring));

    req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE)
                    ? KIRA_HUGEPAGE_SIZE
                    : kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (req_bytes == 0U || req_bytes < sizeof(kira_ios_audit_entry_t)) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &ring->backing) ||
        !kira_huge_truss_buf_valid(&ring->backing, req_bytes)) {
        kira_huge_free(&ring->backing);
        return KIRA_IOS_SB_ERR_FULL;
    }

    ring->entries           = (kira_ios_audit_entry_t *)ring->backing.ptr;
    ring->capacity          = req_bytes / sizeof(kira_ios_audit_entry_t);
    ring->write_idx         = 0U;
    ring->count             = 0U;
    ring->tail_hash         = KIRA_IOS_AUDIT_FNV_BASIS;
    ring->wrapped_base_hash = KIRA_IOS_AUDIT_FNV_BASIS;
    return KIRA_IOS_SB_OK;
}

/*
 * Appends a CRC32C/FNV-1a hash-chained audit record into the ring buffer,
 * advancing the chain anchor when overwriting the oldest entry on wrap.
 * requires:   ring != NULL, ring->entries != NULL, ring->capacity > 0.
 * ensures:    Writes entry at slot (prev write_idx % capacity) with valid
 *             prev_hash, chain_hash, and crc32c; advances write_idx and
 *             tail_hash; saturates count at capacity.
 * terminates: O(1)
 * effects:    mutates *ring and one slot in ring->entries.
 */
static int ios_audit_ring_record(kira_ios_audit_ring_t *ring,
                                 uint32_t op_code,
                                 int32_t verdict,
                                 uint32_t ent_mask,
                                 uint32_t flags) {
    size_t slot;
    kira_ios_audit_entry_t *e;
    uint64_t prev_h;
    uint64_t chain_h = 0U;
    uint32_t crc = 0U;

    if (!ring || !ring->entries || ring->capacity == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (ring->write_idx == SIZE_MAX) {
        return KIRA_IOS_SB_ERR_FULL;
    }
    slot = ring->write_idx % ring->capacity;
    e = &ring->entries[slot];
    if (ring->count == ring->capacity) {
        ring->wrapped_base_hash = e->chain_hash;
    }
    prev_h = ring->tail_hash;
    ring->write_idx++;

    e->seq        = (uint64_t)ring->write_idx;
    e->prev_hash  = prev_h;
    e->op_code    = op_code;
    e->verdict    = verdict;
    e->ent_mask   = ent_mask;
    e->flags      = flags;
    e->reserved   = 0U;
    ios_audit_compute_digests(e, &chain_h, &crc);
    e->chain_hash = chain_h;
    e->crc32c     = crc;

    ring->tail_hash = chain_h;
    if (ring->count < ring->capacity) {
        ring->count++;
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Verifies the integrity of all retained entries in the hash-chained audit
 * ring (FNV-1a chain links, CRC32C checksums, monotonic sequence numbers, and
 * tail hash agreement).
 * requires:   ring != NULL, ring->entries != NULL, ring->capacity > 0,
 *             ring->count <= ring->capacity.
 * ensures:    returns KIRA_IOS_SB_OK iff every retained entry matches its
 *             hash chain link, CRC32C checksum, and sequence invariant.
 * terminates: O(ring->count)
 * effects:    none (read-only).
 */
static int ios_audit_ring_verify_chain(const kira_ios_audit_ring_t *ring) {
    size_t start_idx;
    size_t i;
    uint64_t expected_prev;
    uint64_t expected_seq;

    if (!ring || !ring->entries || ring->capacity == 0U ||
        ring->count > ring->capacity) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (ring->count == 0U) {
        return (ring->tail_hash == KIRA_IOS_AUDIT_FNV_BASIS)
                   ? KIRA_IOS_SB_OK
                   : KIRA_IOS_SB_ERR_DENIED;
    }
    if (ring->count > ring->write_idx) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    start_idx = (ring->count == ring->capacity)
                    ? (ring->write_idx % ring->capacity)
                    : 0U;
    expected_prev = (ring->count == ring->capacity)
                        ? ring->wrapped_base_hash
                        : KIRA_IOS_AUDIT_FNV_BASIS;
    expected_seq = (uint64_t)ring->write_idx - (uint64_t)ring->count + 1U;

    for (i = 0U; i < ring->count; i++) {
        size_t idx = (start_idx + i) % ring->capacity;
        const kira_ios_audit_entry_t *e = &ring->entries[idx];
        uint64_t calc_chain = 0U;
        uint32_t calc_crc = 0U;

        if (e->seq != expected_seq || e->prev_hash != expected_prev ||
            e->reserved != 0U) {
            return KIRA_IOS_SB_ERR_DENIED;
        }
        ios_audit_compute_digests(e, &calc_chain, &calc_crc);
        if (e->chain_hash != calc_chain || e->crc32c != calc_crc) {
            return KIRA_IOS_SB_ERR_DENIED;
        }
        expected_prev = e->chain_hash;
        expected_seq++;
    }

    return (expected_prev == ring->tail_hash)
               ? KIRA_IOS_SB_OK
               : KIRA_IOS_SB_ERR_DENIED;
}

/*
 * Scrubs and releases hugepage backing memory for an audit/proof ring buffer.
 * requires:   none (NULL is a no-op).
 * ensures:    ring->backing.ptr == NULL, ring->entries == NULL, counts zeroed.
 * terminates: O(mapped_len) for explicit_bzero + O(1) munmap/free.
 * effects:    zeroes and frees ring->backing via kira_huge_free().
 */
static void ios_audit_ring_destroy(kira_ios_audit_ring_t *ring) {
    if (!ring) {
        return;
    }
    if (ring->backing.ptr != NULL && ring->capacity > 0U) {
        size_t bytes = (ring->backing.mapped_len > 0U)
                           ? ring->backing.mapped_len
                           : (ring->capacity * sizeof(kira_ios_audit_entry_t));
        if (kira_huge_truss_range_valid(ring->backing.ptr, bytes)) {
            explicit_bzero(ring->backing.ptr, bytes);
        }
    }
    kira_huge_free(&ring->backing);
    ring->entries           = NULL;
    ring->capacity          = 0U;
    ring->write_idx         = 0U;
    ring->count             = 0U;
    ring->tail_hash         = 0U;
    ring->wrapped_base_hash = 0U;
}

/*
 * Focused selftest verifying deny-overrides-allow entitlement/policy rules,
 * container-escape rejection ('..', '//', %00, %2e, control chars, backslash),
 * and 2 MiB hugepage CRC32C/FNV-1a hash-chained audit ring allocation,
 * verification, tamper detection, and cleanup.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error on failure;
 *             no hugepage mapping leaks on any return path.
 * terminates: O(1)
 * effects:    allocates and frees a temporary 2 MiB audit ring.
 */
static int ios_selftest_deny_and_audit_ring(void) {
    static const char k_root[] = "/private/var/mobile/Containers/Data/Application/app-audit";
    kira_ios_audit_ring_t ring;
    kira_ios_sandbox_policy_t pol_allow;
    kira_ios_sandbox_policy_t pol_deny;
    kira_ios_sandbox_policy_t pol_eff;
    uint32_t eff_mask = 0U;
    int32_t saved_verdict;
    uint64_t saved_hash;
    uint32_t saved_crc;
    uint64_t saved_seq;
    int rc;

    if (ios_audit_ring_init(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_IOS_SB_OK) {
        return -90;
    }
    if (!kira_huge_truss_buf_valid(&ring.backing, KIRA_HUGEPAGE_SIZE) ||
        ring.capacity < 1024U) {
        ios_audit_ring_destroy(&ring);
        return -91;
    }
    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_OK) {
        ios_audit_ring_destroy(&ring);
        return -91;
    }

    /* Deny-overrides-allow on entitlement bitmask */
    rc = ios_eval_entitlement_bitmask(
        KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_CLIENT | KIRA_IOS_ENT_DEVICE_CAMERA,
        KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_CLIENT | KIRA_IOS_ENT_DEVICE_CAMERA,
        KIRA_IOS_ENT_NET_CLIENT | KIRA_IOS_ENT_DEVICE_CAMERA,
        &eff_mask);
    (void)ios_audit_ring_record(&ring, 1U, rc, eff_mask, 0U);
    if (rc != KIRA_IOS_SB_OK || eff_mask != KIRA_IOS_ENT_APP_SANDBOX) {
        ios_audit_ring_destroy(&ring);
        return -92;
    }

    /* Ungranted entitlement is stripped */
    rc = ios_eval_entitlement_bitmask(
        KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_NET_SERVER,
        KIRA_IOS_ENT_APP_SANDBOX,
        0U,
        &eff_mask);
    if (rc != KIRA_IOS_SB_OK || eff_mask != KIRA_IOS_ENT_APP_SANDBOX) {
        ios_audit_ring_destroy(&ring);
        return -93;
    }

    /* Deny-precedence across policy intersection */
    if (kira_ios_sandbox_init_default(&pol_allow) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_init_default(&pol_deny) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&pol_allow, "com.apple.security.network.client", true) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_apply_entitlement(&pol_deny, "com.apple.security.network.client", false) != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_intersect(&pol_allow, &pol_deny, &pol_eff) != KIRA_IOS_SB_OK) {
        ios_audit_ring_destroy(&ring);
        return -94;
    }
    if ((pol_eff.entitlement_flags & KIRA_IOS_ENT_NET_CLIENT) != 0U ||
        (pol_eff.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL ||
        (pol_eff.landlock_net_deny & KIRA_IOS_LL_NET_CONNECT_TCP) == 0ULL) {
        ios_audit_ring_destroy(&ring);
        return -95;
    }

    /* Container-escape rejection: '..', '//', %00, %2e%2e, ctrl byte, backslash */
    if (ios_check_container_path_contained(
            k_root,
            "/private/var/mobile/Containers/Data/Application/app-audit/../other/Documents/a",
            NULL, 0U) != KIRA_IOS_SB_ERR_DENIED ||
        ios_check_container_path_contained(
            k_root,
            "/private/var/mobile/Containers/Data/Application/app-audit//Documents/a",
            NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_check_container_path_contained(
            k_root,
            "/private/var/mobile/Containers/Data/Application/app-audit/Documents/a%00.txt",
            NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_check_container_path_contained(
            k_root,
            "/private/var/mobile/Containers/Data/Application/app-audit/Documents/%2e%2e/x",
            NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_check_container_path_contained(
            k_root,
            "/private/var/mobile/Containers/Data/Application/app-audit/Documents/a\\b",
            NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        kira_ios_sandbox_guard_container_path("Documents//a.txt") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("Documents/../etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
        kira_ios_sandbox_guard_container_path("Library/Keychains/db") != KIRA_IOS_SB_ERR_DENIED) {
        ios_audit_ring_destroy(&ring);
        return -96;
    }

    (void)ios_audit_ring_record(&ring, 2U, KIRA_IOS_SB_ERR_DENIED, pol_eff.entitlement_flags, 1U);
    if (ring.count != 2U || ring.entries[0].seq != 1U ||
        ring.entries[1].verdict != KIRA_IOS_SB_ERR_DENIED ||
        ring.entries[1].prev_hash != ring.entries[0].chain_hash ||
        ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_OK) {
        ios_audit_ring_destroy(&ring);
        return -97;
    }

    /* Tamper detection: verdict, chain_hash, crc32c, and seq mutations fail closed */
    saved_verdict = ring.entries[0].verdict;
    ring.entries[0].verdict = KIRA_IOS_SB_ERR_DENIED;
    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_ERR_DENIED) {
        ios_audit_ring_destroy(&ring);
        return -99;
    }
    ring.entries[0].verdict = saved_verdict;

    saved_hash = ring.entries[0].chain_hash;
    ring.entries[0].chain_hash ^= 1ULL;
    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_ERR_DENIED) {
        ios_audit_ring_destroy(&ring);
        return -100;
    }
    ring.entries[0].chain_hash = saved_hash;

    saved_crc = ring.entries[1].crc32c;
    ring.entries[1].crc32c ^= 1U;
    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_ERR_DENIED) {
        ios_audit_ring_destroy(&ring);
        return -101;
    }
    ring.entries[1].crc32c = saved_crc;

    saved_seq = ring.entries[1].seq;
    ring.entries[1].seq = 99ULL;
    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_ERR_DENIED) {
        ios_audit_ring_destroy(&ring);
        return -102;
    }
    ring.entries[1].seq = saved_seq;

    if (ios_audit_ring_verify_chain(&ring) != KIRA_IOS_SB_OK) {
        ios_audit_ring_destroy(&ring);
        return -103;
    }

    ios_audit_ring_destroy(&ring);
    if (ring.backing.ptr != NULL || ring.entries != NULL || ring.count != 0U) {
        return -98;
    }
    return KIRA_IOS_SB_OK;
}

/* ============================================================================
 * Container Canonicalization, Fail-Closed Risk Scoring & HugePage Rule Staging
 * ============================================================================ */

#define KIRA_IOS_RULE_STAGE_INLINE_CAP  16U
#define KIRA_IOS_RULE_KEY_MAX           128U
#define KIRA_IOS_ENT_RISK_FAIL_CLOSED   127U
#define KIRA_IOS_ENT_RISK_MAX_ALLOWED   126U

typedef struct {
    char     key[KIRA_IOS_RULE_KEY_MAX];
    uint32_t ent_bit;
    uint8_t  granted;
    uint8_t  risk_weight;
    uint16_t flags;
} kira_ios_policy_rule_t;

typedef struct {
    kira_ios_policy_rule_t  inline_rules[KIRA_IOS_RULE_STAGE_INLINE_CAP];
    kira_ios_policy_rule_t *rules;
    size_t                  count;
    size_t                  capacity;
    kira_huge_buf_t         backing;
    bool                    using_huge;
} kira_ios_rule_stage_t;

/*
 * Canonicalizes a relative path under an absolute iOS container root, blocking
 * traversal ('..', '.'), double slashes ('//'), backslashes, ASCII control
 * bytes, and percent-encoded bypasses (%00/%2e/%2f/%5c). Enforces strict
 * segment-boundary prefix containment against container_root.
 * requires:   container_root != NULL, rel_path != NULL; if out_full != NULL
 *             then out_cap > 0.
 * ensures:    returns KIRA_IOS_SB_OK iff rel_path is non-empty, strictly
 *             relative, contains no forbidden/bypass sequences, and the joined
 *             path remains strictly beneath container_root on a segment
 *             boundary; writes NUL-terminated joined path to out_full when set.
 * terminates: O(min(|container_root| + |rel_path|, 2 * KIRA_IOS_CONTAIN_PATH_MAX))
 * effects:    writes out_full[0..out_cap-1] if non-NULL.
 */
static int ios_canonicalize_container_relpath(const char *container_root,
                                              const char *rel_path,
                                              char *out_full,
                                              size_t out_cap) {
    char   joined[KIRA_IOS_CONTAIN_PATH_MAX];
    size_t root_len = 0U;
    size_t rel_len = 0U;
    size_t pos = 0U;
    size_t seg_len = 0U;

    if (out_full && out_cap > 0U) {
        out_full[0] = '\0';
    }
    if (!container_root || !rel_path ||
        container_root[0] != '/' || rel_path[0] == '\0' || rel_path[0] == '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (out_full && out_cap == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    for (root_len = 0U; container_root[root_len] != '\0'; root_len++) {
        unsigned char c = (unsigned char)container_root[root_len];
        if (root_len + 1U >= KIRA_IOS_CONTAIN_PATH_MAX ||
            ios_is_forbidden_path_byte(c) ||
            ios_has_pct_bypass_at(container_root, root_len)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (c == '/' && container_root[root_len + 1U] == '/') {
            return KIRA_IOS_SB_ERR_ARGS;
        }
    }
    while (root_len > 1U && container_root[root_len - 1U] == '/') {
        root_len--;
    }

    while (rel_path[rel_len] != '\0') {
        unsigned char c = (unsigned char)rel_path[rel_len];
        if (rel_len + 1U >= KIRA_IOS_CONTAIN_PATH_MAX ||
            ios_is_forbidden_path_byte(c) ||
            ios_has_pct_bypass_at(rel_path, rel_len)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (c == '/') {
            if (seg_len == 0U) {
                return KIRA_IOS_SB_ERR_ARGS;
            }
            if ((seg_len == 1U && rel_path[rel_len - 1U] == '.') ||
                (seg_len == 2U && rel_path[rel_len - 2U] == '.' && rel_path[rel_len - 1U] == '.')) {
                return KIRA_IOS_SB_ERR_DENIED;
            }
            seg_len = 0U;
        } else {
            seg_len++;
            if (seg_len > KIRA_IOS_CONTAIN_SEG_MAX) {
                return KIRA_IOS_SB_ERR_ARGS;
            }
        }
        rel_len++;
    }
    if (seg_len == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if ((seg_len == 1U && rel_path[rel_len - 1U] == '.') ||
        (seg_len == 2U && rel_path[rel_len - 2U] == '.' && rel_path[rel_len - 1U] == '.')) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (root_len + 1U + rel_len >= KIRA_IOS_CONTAIN_PATH_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memcpy(joined, container_root, root_len);
    pos = root_len;
    if (root_len > 1U) {
        joined[pos++] = '/';
    }
    memcpy(joined + pos, rel_path, rel_len);
    pos += rel_len;
    joined[pos] = '\0';

    if (!ios_path_prefix_boundary_match(container_root, root_len, joined, pos)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (out_full) {
        if (pos + 1U > out_cap) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        memcpy(out_full, joined, pos + 1U);
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Scores an iOS entitlement key/value against the strict allowlist using
 * integer-only fail-closed risk scoring.
 * requires:   none (NULL or malformed key fails closed to 127).
 * ensures:    returns a score in [0, 126] iff key is allowlisted, free of
 *             control/whitespace bytes, and does not disable app-sandbox;
 *             returns 127 (fail-closed) otherwise.
 * terminates: O(min(|key|, KIRA_IOS_RULE_KEY_MAX))
 * effects:    none (pure).
 */
static uint8_t ios_eval_entitlement_risk_score(const char *key,
                                               bool granted,
                                               uint32_t *out_ent_bit) {
    size_t len = 0U;
    uint32_t bit = 0U;
    uint8_t weight = 0U;

    if (out_ent_bit) {
        *out_ent_bit = 0U;
    }
    if (!key || key[0] == '\0') {
        return KIRA_IOS_ENT_RISK_FAIL_CLOSED;
    }
    for (len = 0U; key[len] != '\0'; len++) {
        unsigned char c = (unsigned char)key[len];
        if (len + 1U >= KIRA_IOS_RULE_KEY_MAX || c <= 0x20U || c >= 0x7FU) {
            return KIRA_IOS_ENT_RISK_FAIL_CLOSED;
        }
    }

    if (strcmp(key, "com.apple.security.app-sandbox") == 0) {
        if (!granted) {
            return KIRA_IOS_ENT_RISK_FAIL_CLOSED;
        }
        bit = KIRA_IOS_ENT_APP_SANDBOX;
        weight = 0U;
    } else if (strcmp(key, "com.apple.security.network.client") == 0) {
        bit = KIRA_IOS_ENT_NET_CLIENT;
        weight = granted ? 24U : 0U;
    } else if (strcmp(key, "com.apple.security.network.server") == 0) {
        bit = KIRA_IOS_ENT_NET_SERVER;
        weight = granted ? 48U : 0U;
    } else if (strcmp(key, "com.apple.security.device.camera") == 0) {
        bit = KIRA_IOS_ENT_DEVICE_CAMERA;
        weight = granted ? 32U : 0U;
    } else if (strcmp(key, "com.apple.security.device.microphone") == 0) {
        bit = KIRA_IOS_ENT_DEVICE_MICROPHONE;
        weight = granted ? 32U : 0U;
    } else if (strcmp(key, "com.apple.security.files.user-selected.read-only") == 0) {
        bit = KIRA_IOS_ENT_FILES_USER_RO;
        weight = granted ? 16U : 0U;
    } else if (strcmp(key, "keychain-access-groups") == 0) {
        bit = KIRA_IOS_ENT_KEYCHAIN_GROUPS;
        weight = granted ? 40U : 0U;
    } else if (strcmp(key, "com.apple.security.application-groups") == 0) {
        bit = KIRA_IOS_ENT_APP_GROUPS;
        weight = granted ? 28U : 0U;
    } else if (strcmp(key, "com.apple.developer.default-data-protection") == 0) {
        bit = KIRA_IOS_ENT_DATA_PROTECTION;
        weight = granted ? 4U : 12U;
    } else {
        return KIRA_IOS_ENT_RISK_FAIL_CLOSED;
    }

    if (out_ent_bit) {
        *out_ent_bit = bit;
    }
    return (weight <= KIRA_IOS_ENT_RISK_MAX_ALLOWED)
               ? weight
               : KIRA_IOS_ENT_RISK_FAIL_CLOSED;
}

/*
 * Initializes a policy rule staging buffer using bounded inline storage first.
 * requires:   stage != NULL.
 * ensures:    stage->rules points to inline_rules, capacity ==
 *             KIRA_IOS_RULE_STAGE_INLINE_CAP, count == 0, using_huge == false.
 * terminates: O(1)
 * effects:    writes *stage.
 */
static int ios_rule_stage_init(kira_ios_rule_stage_t *stage) {
    if (!stage) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memset(stage, 0, sizeof(*stage));
    stage->rules    = stage->inline_rules;
    stage->capacity = KIRA_IOS_RULE_STAGE_INLINE_CAP;
    return KIRA_IOS_SB_OK;
}

/*
 * Releases any HugePage-backed memory owned by a rule staging buffer after
 * scrubbing sensitive rule metadata.
 * requires:   none (NULL is a no-op).
 * ensures:    stage->backing.ptr == NULL, stage->rules == NULL, count == 0.
 * terminates: O(bytes_owned) for explicit_bzero + O(1) munmap/free.
 * effects:    scrubs and frees *stage backing storage.
 */
static void ios_rule_stage_destroy(kira_ios_rule_stage_t *stage) {
    if (!stage) {
        return;
    }
    if (stage->using_huge && stage->backing.ptr != NULL) {
        size_t bytes = (stage->backing.mapped_len > 0U)
                           ? stage->backing.mapped_len
                           : (stage->capacity * sizeof(kira_ios_policy_rule_t));
        if (kira_huge_truss_range_valid(stage->backing.ptr, bytes)) {
            explicit_bzero(stage->backing.ptr, bytes);
        }
        kira_huge_free(&stage->backing);
    } else {
        explicit_bzero(stage->inline_rules, sizeof(stage->inline_rules));
    }
    stage->rules      = NULL;
    stage->count      = 0U;
    stage->capacity   = 0U;
    stage->using_huge = false;
}

/*
 * Appends a validated entitlement rule to the staging buffer, promoting from
 * inline stack storage to HugePage-backed memory via kira_huge_alloc_tier()
 * when growing beyond stack bounds (no 4 MiB cap; overflow-checked only).
 * requires:   stage != NULL, key != NULL, out_score != NULL (optional).
 * ensures:    fail-closed rejects any rule whose risk score is 127 without
 *             mutating *stage; on KIRA_IOS_SB_OK, rule is appended and
 *             stage->count increases by 1.
 * terminates: O(|key|) amortized, O(stage->count) on growth promotion.
 * effects:    mutates *stage; may allocate/free HugePage backing.
 */
static int ios_rule_stage_append(kira_ios_rule_stage_t *stage,
                                 const char *key,
                                 bool granted,
                                 uint8_t *out_score) {
    uint32_t ent_bit = 0U;
    uint8_t  score;
    size_t   key_len;
    kira_ios_policy_rule_t *dst;

    if (!stage || !stage->rules || !key) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    score = ios_eval_entitlement_risk_score(key, granted, &ent_bit);
    if (out_score) {
        *out_score = score;
    }
    if (score >= KIRA_IOS_ENT_RISK_FAIL_CLOSED) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (stage->count == stage->capacity) {
        size_t cur_bytes;
        size_t target_bytes;
        kira_huge_tier_t tier;
        kira_huge_buf_t next_buf;
        size_t next_cap;

        if (stage->capacity > SIZE_MAX / sizeof(kira_ios_policy_rule_t)) {
            return KIRA_IOS_SB_ERR_FULL;
        }
        cur_bytes = stage->capacity * sizeof(kira_ios_policy_rule_t);
        if (!stage->using_huge) {
            target_bytes = KIRA_MTHP_64K_SIZE;
        } else if (cur_bytes <= SIZE_MAX / 2U) {
            target_bytes = cur_bytes * 2U;
        } else {
            return KIRA_IOS_SB_ERR_FULL;
        }

        tier = kira_huge_select_tier(target_bytes);
        if (tier < KIRA_HUGE_TIER_64K) {
            tier = KIRA_HUGE_TIER_64K;
        }
        if (!kira_huge_alloc_tier(target_bytes, tier, true, &next_buf) ||
            !kira_huge_truss_buf_valid(&next_buf, target_bytes)) {
            kira_huge_free(&next_buf);
            return KIRA_IOS_SB_ERR_FULL;
        }

        next_cap = ((next_buf.mapped_len > 0U) ? next_buf.mapped_len : target_bytes) /
                   sizeof(kira_ios_policy_rule_t);
        if (next_cap <= stage->count) {
            kira_huge_free(&next_buf);
            return KIRA_IOS_SB_ERR_FULL;
        }

        memcpy(next_buf.ptr, stage->rules, stage->count * sizeof(kira_ios_policy_rule_t));
        if (stage->using_huge && stage->backing.ptr != NULL) {
            size_t old_bytes = (stage->backing.mapped_len > 0U)
                                   ? stage->backing.mapped_len
                                   : cur_bytes;
            if (kira_huge_truss_range_valid(stage->backing.ptr, old_bytes)) {
                explicit_bzero(stage->backing.ptr, old_bytes);
            }
            kira_huge_free(&stage->backing);
        } else {
            explicit_bzero(stage->inline_rules, sizeof(stage->inline_rules));
        }

        stage->backing    = next_buf;
        stage->rules      = (kira_ios_policy_rule_t *)next_buf.ptr;
        stage->capacity   = next_cap;
        stage->using_huge = true;
    }

    dst = &stage->rules[stage->count];
    key_len = strlen(key);
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->key, key, key_len + 1U);
    dst->ent_bit     = ent_bit;
    dst->granted     = granted ? 1U : 0U;
    dst->risk_weight = score;
    dst->flags       = 0U;
    stage->count++;
    return KIRA_IOS_SB_OK;
}

/*
 * Focused selftest for container-root canonicalization, fail-closed entitlement
 * risk scoring ([0..126]/127), and stack-to-HugePage policy rule staging.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error on failure;
 *             no HugePage allocation leaks on any path.
 * terminates: O(KIRA_IOS_RULE_STAGE_INLINE_CAP + 4)
 * effects:    allocates and destroys a temporary 64 KiB+ HugePage staging buf.
 */
static int ios_selftest_rule_stage_and_risk(void) {
    static const char k_root[] = "/private/var/mobile/Containers/Data/Application/app-stage";
    char norm[KIRA_IOS_CONTAIN_PATH_MAX];
    kira_ios_rule_stage_t stage;
    uint8_t score = 0U;
    size_t i;

    /* Valid relative path stays strictly beneath container root */
    if (ios_canonicalize_container_relpath(k_root, "Documents/data.db", norm, sizeof(norm)) != KIRA_IOS_SB_OK ||
        strcmp(norm, "/private/var/mobile/Containers/Data/Application/app-stage/Documents/data.db") != 0) {
        return -110;
    }

    /* Reject traversal, absolute, empty-segment, backslash, control, and pct-bypass */
    if (ios_canonicalize_container_relpath(k_root, "../other/x", NULL, 0U) != KIRA_IOS_SB_ERR_DENIED ||
        ios_canonicalize_container_relpath(k_root, "Documents/..", NULL, 0U) != KIRA_IOS_SB_ERR_DENIED ||
        ios_canonicalize_container_relpath(k_root, "/etc/passwd", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_canonicalize_container_relpath(k_root, "Documents//x", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_canonicalize_container_relpath(k_root, "Documents/a\\b", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_canonicalize_container_relpath(k_root, "Documents/a%2e%2e/x", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS ||
        ios_canonicalize_container_relpath(k_root, "Documents/a\tb", NULL, 0U) != KIRA_IOS_SB_ERR_ARGS) {
        return -111;
    }

    /* Fail-closed risk scoring bounds: [0..126] allowed, 127 reject */
    if (ios_eval_entitlement_risk_score("com.apple.security.app-sandbox", true, NULL) != 0U ||
        ios_eval_entitlement_risk_score("com.apple.security.app-sandbox", false, NULL) != KIRA_IOS_ENT_RISK_FAIL_CLOSED ||
        ios_eval_entitlement_risk_score("com.apple.security.network.server", true, NULL) > KIRA_IOS_ENT_RISK_MAX_ALLOWED ||
        ios_eval_entitlement_risk_score("com.apple.private.skip-sandbox", true, NULL) != KIRA_IOS_ENT_RISK_FAIL_CLOSED ||
        ios_eval_entitlement_risk_score("com.apple.security.network.client\n", true, NULL) != KIRA_IOS_ENT_RISK_FAIL_CLOSED) {
        return -112;
    }

    /* Inline staging promotes cleanly to HugePage-backed memory past inline cap */
    if (ios_rule_stage_init(&stage) != KIRA_IOS_SB_OK) {
        return -113;
    }
    if (ios_rule_stage_append(&stage, "com.apple.private.bad", true, &score) != KIRA_IOS_SB_ERR_DENIED ||
        score != KIRA_IOS_ENT_RISK_FAIL_CLOSED || stage.count != 0U) {
        ios_rule_stage_destroy(&stage);
        return -114;
    }
    for (i = 0U; i < KIRA_IOS_RULE_STAGE_INLINE_CAP + 4U; i++) {
        const char *k = (i == 0U) ? "com.apple.security.app-sandbox"
                                  : "com.apple.security.network.client";
        if (ios_rule_stage_append(&stage, k, true, &score) != KIRA_IOS_SB_OK ||
            score > KIRA_IOS_ENT_RISK_MAX_ALLOWED) {
            ios_rule_stage_destroy(&stage);
            return -115;
        }
    }
    if (!stage.using_huge || stage.count != KIRA_IOS_RULE_STAGE_INLINE_CAP + 4U ||
        !kira_huge_truss_buf_valid(&stage.backing, KIRA_MTHP_64K_SIZE)) {
        ios_rule_stage_destroy(&stage);
        return -116;
    }

    ios_rule_stage_destroy(&stage);
    if (stage.backing.ptr != NULL || stage.rules != NULL || stage.count != 0U) {
        return -117;
    }
    return KIRA_IOS_SB_OK;
}

/* ============================================================================
 * Hardened 2 MiB HugePage Sandbox Profile Table & Policy Evaluator
 * ============================================================================ */

#define KIRA_IOS_SB_RULE_PATH_MAX   244U
#define KIRA_IOS_SB_SCORE_MAX_OK    126
#define KIRA_IOS_SB_SCORE_FAIL      127

typedef enum {
    KIRA_IOS_PROF_OP_NONE       = 0U,
    KIRA_IOS_PROF_OP_FS_READ    = (1U << 0),
    KIRA_IOS_PROF_OP_FS_WRITE   = (1U << 1),
    KIRA_IOS_PROF_OP_FS_EXEC    = (1U << 2),
    KIRA_IOS_PROF_OP_NET_CLIENT = (1U << 3),
    KIRA_IOS_PROF_OP_NET_SERVER = (1U << 4),
    KIRA_IOS_PROF_OP_CAMERA     = (1U << 5),
    KIRA_IOS_PROF_OP_MIC        = (1U << 6),
    KIRA_IOS_PROF_OP_KEYCHAIN   = (1U << 7),
    KIRA_IOS_PROF_OP_APP_GROUP  = (1U << 8)
} kira_ios_prof_op_t;

typedef struct {
    uint32_t op_mask;
    uint32_t required_ent;
    uint8_t  allow;
    uint8_t  risk_weight;
    uint16_t path_len;
    char     path_prefix[KIRA_IOS_SB_RULE_PATH_MAX];
} kira_ios_sb_rule_entry_t;

typedef struct {
    kira_huge_buf_t           backing;
    kira_ios_sb_rule_entry_t *rules;
    size_t                    count;
    size_t                    capacity;
    size_t                    root_len;
    uint32_t                  host_ent_mask;
    uint32_t                  effective_ent_mask;
    uint32_t                  explicit_deny_mask;
    uint32_t                  anomaly_count;
    bool                      default_deny;
    char                      container_root[KIRA_IOS_CONTAIN_PATH_MAX];
} kira_ios_sb_profile_table_t;

/*
 * Canonicalizes a raw length-delimited path and confines it strictly inside
 * container_root. Rejects embedded NULs, '..' traversal escapes, '//' double
 * slashes, trailing symlink markers ('/', '@', "->"), backslashes, control
 * bytes, and percent-encoded bypass sequences.
 * requires:   container_root != NULL, root_len > 0, raw_path != NULL;
 *             if out_norm != NULL then out_cap > 0.
 * ensures:    On KIRA_IOS_SB_OK, raw_path has no embedded NULs, no '..',
 *             no '//', no trailing symlink marker, and the normalized path
 *             starts with container_root on a strict segment boundary.
 * terminates: O(min(root_len + raw_len, KIRA_IOS_CONTAIN_PATH_MAX))
 * effects:    writes out_norm[0..out_cap-1] when non-NULL.
 */
static int ios_sb_canonicalize_confined_path(const char *container_root,
                                             size_t root_len,
                                             const char *raw_path,
                                             size_t raw_len,
                                             char *out_norm,
                                             size_t out_cap) {
    char   buf[KIRA_IOS_CONTAIN_PATH_MAX];
    size_t i;
    size_t seg_len = 0U;

    if (out_norm && out_cap > 0U) {
        out_norm[0] = '\0';
    }
    if (!container_root || !raw_path || root_len == 0U || raw_len == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (root_len >= KIRA_IOS_CONTAIN_PATH_MAX || raw_len >= KIRA_IOS_CONTAIN_PATH_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (container_root[0] != '/' || raw_path[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (out_norm && out_cap == 0U) {
        return KIRA_IOS_SB_ERR_ARGS;
    }

    /* Reject trailing symlink markers ('/', '@', or "->") */
    if (raw_len > 1U && raw_path[raw_len - 1U] == '/') {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (raw_path[raw_len - 1U] == '@') {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (raw_len >= 2U && raw_path[raw_len - 2U] == '-' && raw_path[raw_len - 1U] == '>') {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    /* Copy into bounded buffer while checking for embedded NUL, '//', '..', bypasses */
    for (i = 0U; i < raw_len; i++) {
        unsigned char c = (unsigned char)raw_path[i];
        if (c == 0U) {
            return KIRA_IOS_SB_ERR_DENIED; /* embedded NUL */
        }
        if (ios_is_forbidden_path_byte(c)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (c == '%' && i + 2U < raw_len && ios_has_pct_bypass_at(raw_path, i)) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        if (c == '/') {
            if (i > 0U && seg_len == 0U) {
                return KIRA_IOS_SB_ERR_DENIED; /* '//' double slash */
            }
            if ((seg_len == 1U && raw_path[i - 1U] == '.') ||
                (seg_len == 2U && raw_path[i - 2U] == '.' && raw_path[i - 1U] == '.')) {
                return KIRA_IOS_SB_ERR_DENIED; /* '.' or '..' segment */
            }
            seg_len = 0U;
        } else {
            seg_len++;
            if (seg_len > KIRA_IOS_CONTAIN_SEG_MAX) {
                return KIRA_IOS_SB_ERR_ARGS;
            }
        }
        buf[i] = raw_path[i];
    }
    if ((seg_len == 1U && raw_path[raw_len - 1U] == '.') ||
        (seg_len == 2U && raw_path[raw_len - 2U] == '.' && raw_path[raw_len - 1U] == '.')) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    buf[raw_len] = '\0';

    /* Normalize trailing slash on root comparison copy only */
    while (root_len > 1U && container_root[root_len - 1U] == '/') {
        root_len--;
    }
    if (!ios_path_prefix_boundary_match(container_root, root_len, buf, raw_len)) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    if (out_norm) {
        if (raw_len + 1U > out_cap) {
            return KIRA_IOS_SB_ERR_ARGS;
        }
        memcpy(out_norm, buf, raw_len + 1U);
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Enforces strict entitlement masking against the host policy mask without
 * allowing privilege escalation beyond host_mask or disabling APP_SANDBOX.
 * requires:   out_effective != NULL.
 * ensures:    On KIRA_IOS_SB_OK, *out_effective ==
 *             ((requested_mask & host_mask) & ~explicit_deny_mask),
 *             no bit outside host_mask or KIRA_IOS_ENT_KNOWN_MASK is granted,
 *             and KIRA_IOS_ENT_APP_SANDBOX is set.
 *             On error, *out_effective == 0.
 * terminates: O(1)
 * effects:    writes *out_effective.
 */
static int ios_sb_mask_entitlements(uint32_t requested_mask,
                                    uint32_t host_mask,
                                    uint32_t explicit_deny_mask,
                                    uint32_t *out_effective) {
    if (!out_effective) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    *out_effective = 0U;

    /* Reject unknown or reserved entitlement bits fail-closed */
    if (((requested_mask | host_mask | explicit_deny_mask) &
         ~KIRA_IOS_ENT_KNOWN_MASK) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    /* Mandatory App Sandbox baseline cannot be absent or denied */
    if ((requested_mask & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (host_mask & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (explicit_deny_mask & KIRA_IOS_ENT_APP_SANDBOX) != 0U) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
    }
    /* Reject privilege escalation beyond host policy mask */
    if ((requested_mask & ~host_mask) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    *out_effective = (requested_mask & host_mask) & ~explicit_deny_mask;
    return KIRA_IOS_SB_OK;
}

/*
 * Computes a pure integer (0-float) fail-closed INT8 security score in [0, 127].
 * Lower scores represent tighter confinement; 127 signals fail-closed rejection.
 * requires:   none (NULL or malformed table fails closed to 127).
 * ensures:    returns int8_t in [0, 127]; returns 127 if table is NULL,
 *             default_deny is false, APP_SANDBOX is missing, unknown bits are
 *             present, effective mask exceeds host mask, or risk saturates.
 * terminates: O(1)
 * effects:    none (pure read-only).
 */
static int8_t ios_sb_security_score_int8(const kira_ios_sb_profile_table_t *table) {
    uint32_t score = 0U;
    uint32_t eff;

    if (!table || !table->rules || !table->default_deny) {
        return (int8_t)KIRA_IOS_SB_SCORE_FAIL;
    }
    eff = table->effective_ent_mask;
    if ((eff & KIRA_IOS_ENT_APP_SANDBOX) == 0U ||
        (eff & ~KIRA_IOS_ENT_KNOWN_MASK) != 0U ||
        (eff & ~table->host_ent_mask) != 0U ||
        (eff & table->explicit_deny_mask) != 0U) {
        return (int8_t)KIRA_IOS_SB_SCORE_FAIL;
    }
    if (table->anomaly_count >= 4U) {
        return (int8_t)KIRA_IOS_SB_SCORE_FAIL;
    }

    score += table->anomaly_count * 32U;
    if ((eff & KIRA_IOS_ENT_NET_CLIENT) != 0U) {
        score += 12U;
    }
    if ((eff & KIRA_IOS_ENT_NET_SERVER) != 0U) {
        score += 24U;
    }
    if ((eff & KIRA_IOS_ENT_DEVICE_CAMERA) != 0U) {
        score += 16U;
    }
    if ((eff & KIRA_IOS_ENT_DEVICE_MICROPHONE) != 0U) {
        score += 16U;
    }
    if ((eff & KIRA_IOS_ENT_FILES_USER_RO) != 0U) {
        score += 8U;
    }
    if ((eff & KIRA_IOS_ENT_KEYCHAIN_GROUPS) != 0U) {
        score += 20U;
    }
    if ((eff & KIRA_IOS_ENT_APP_GROUPS) != 0U) {
        score += 14U;
    }

    if (score >= (uint32_t)KIRA_IOS_SB_SCORE_FAIL) {
        return (int8_t)KIRA_IOS_SB_SCORE_FAIL;
    }
    return (int8_t)score;
}

/*
 * Initializes a hardened sandbox rule table backed by 2 MiB HugePage memory via
 * kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...) with no 4 MiB ceiling.
 * requires:   table != NULL, container_root != NULL, container_root[0] == '/'.
 * ensures:    On KIRA_IOS_SB_OK, table->default_deny == true, table->rules is
 *             HugePage-backed and valid, and effective_ent_mask is strictly
 *             masked beneath host_ent_mask.
 * terminates: O(min(|container_root|, KIRA_IOS_CONTAIN_PATH_MAX))
 * effects:    allocates 2 MiB+ backing buffer via kira_huge_alloc_tier;
 *             writes *table.
 */
static int ios_sb_profile_table_init(kira_ios_sb_profile_table_t *table,
                                     const char *container_root,
                                     size_t min_bytes,
                                     uint32_t requested_ent_mask,
                                     uint32_t host_ent_mask,
                                     uint32_t explicit_deny_mask) {
    size_t root_len;
    size_t alloc_bytes;
    uint32_t eff_mask = 0U;
    int rc;

    if (!table || !container_root || container_root[0] != '/') {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    memset(table, 0, sizeof(*table));

    root_len = strnlen(container_root, KIRA_IOS_CONTAIN_PATH_MAX);
    if (root_len == 0U || root_len >= KIRA_IOS_CONTAIN_PATH_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if (ios_sb_canonicalize_confined_path(container_root, root_len,
                                          container_root, root_len,
                                          table->container_root,
                                          sizeof(table->container_root)) != KIRA_IOS_SB_OK) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    table->root_len = strlen(table->container_root);

    rc = ios_sb_mask_entitlements(requested_ent_mask, host_ent_mask,
                                  explicit_deny_mask, &eff_mask);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }

    alloc_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &table->backing) ||
        !kira_huge_truss_buf_valid(&table->backing, alloc_bytes)) {
        kira_huge_free(&table->backing);
        return KIRA_IOS_SB_ERR_FULL;
    }

    table->rules              = (kira_ios_sb_rule_entry_t *)table->backing.ptr;
    table->capacity           = ((table->backing.mapped_len > 0U)
                                     ? table->backing.mapped_len
                                     : alloc_bytes) / sizeof(kira_ios_sb_rule_entry_t);
    table->count              = 0U;
    table->host_ent_mask      = host_ent_mask;
    table->effective_ent_mask = eff_mask;
    table->explicit_deny_mask = explicit_deny_mask;
    table->anomaly_count      = 0U;
    table->default_deny       = true;
    return KIRA_IOS_SB_OK;
}

/*
 * Scrubs and releases the 2 MiB HugePage backing owned by a sandbox rule table.
 * requires:   none (NULL is a no-op).
 * ensures:    table->backing.ptr == NULL, table->rules == NULL, count == 0.
 * terminates: O(bytes_owned)
 * effects:    zeroes and frees backing storage; clears *table.
 */
static void ios_sb_profile_table_destroy(kira_ios_sb_profile_table_t *table) {
    if (!table) {
        return;
    }
    if (table->backing.ptr != NULL) {
        size_t bytes = (table->backing.mapped_len > 0U)
                           ? table->backing.mapped_len
                           : (table->capacity * sizeof(kira_ios_sb_rule_entry_t));
        if (kira_huge_truss_range_valid(table->backing.ptr, bytes)) {
            explicit_bzero(table->backing.ptr, bytes);
        }
        kira_huge_free(&table->backing);
    }
    explicit_bzero(table, sizeof(*table));
}

/*
 * Appends a canonicalized rule entry to the hardened profile table, growing
 * HugePage backing dynamically without a 4 MiB cap (overflow-checked only).
 * requires:   table != NULL, table->rules != NULL, path_prefix != NULL.
 * ensures:    rejects path escapes outside container_root and entitlements not
 *             permitted by effective_ent_mask; appends entry on KIRA_IOS_SB_OK.
 * terminates: O(min(path_len, KIRA_IOS_SB_RULE_PATH_MAX)) amortized.
 * effects:    mutates *table; may reallocate HugePage backing on growth.
 */
static int ios_sb_profile_table_add_rule(kira_ios_sb_profile_table_t *table,
                                         uint32_t op_mask,
                                         uint32_t required_ent,
                                         bool allow,
                                         uint8_t risk_weight,
                                         const char *path_prefix,
                                         size_t path_len) {
    char norm[KIRA_IOS_CONTAIN_PATH_MAX];
    kira_ios_sb_rule_entry_t *dst;
    int rc;

    if (!table || !table->rules || !path_prefix || op_mask == 0U ||
        path_len == 0U || path_len >= KIRA_IOS_SB_RULE_PATH_MAX) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    if ((required_ent & ~KIRA_IOS_ENT_KNOWN_MASK) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }
    if (allow && (required_ent & ~table->effective_ent_mask) != 0U) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    rc = ios_sb_canonicalize_confined_path(table->container_root, table->root_len,
                                           path_prefix, path_len,
                                           norm, sizeof(norm));
    if (rc != KIRA_IOS_SB_OK) {
        if (table->anomaly_count < UINT32_MAX) {
            table->anomaly_count++;
        }
        return rc;
    }

    if (table->count == table->capacity) {
        size_t cur_bytes;
        size_t next_bytes;
        kira_huge_buf_t next_buf;
        size_t next_cap;

        if (table->capacity > SIZE_MAX / sizeof(kira_ios_sb_rule_entry_t)) {
            return KIRA_IOS_SB_ERR_FULL;
        }
        cur_bytes = table->capacity * sizeof(kira_ios_sb_rule_entry_t);
        if (cur_bytes > SIZE_MAX / 2U) {
            return KIRA_IOS_SB_ERR_FULL;
        }
        next_bytes = cur_bytes * 2U;
        if (next_bytes < KIRA_HUGEPAGE_SIZE) {
            next_bytes = KIRA_HUGEPAGE_SIZE;
        }
        if (!kira_huge_alloc_tier(next_bytes, KIRA_HUGE_TIER_2M, true, &next_buf) ||
            !kira_huge_truss_buf_valid(&next_buf, next_bytes)) {
            kira_huge_free(&next_buf);
            return KIRA_IOS_SB_ERR_FULL;
        }
        next_cap = ((next_buf.mapped_len > 0U) ? next_buf.mapped_len : next_bytes) /
                   sizeof(kira_ios_sb_rule_entry_t);
        if (next_cap <= table->count) {
            kira_huge_free(&next_buf);
            return KIRA_IOS_SB_ERR_FULL;
        }
        memcpy(next_buf.ptr, table->rules, table->count * sizeof(kira_ios_sb_rule_entry_t));
        explicit_bzero(table->backing.ptr,
                       (table->backing.mapped_len > 0U) ? table->backing.mapped_len : cur_bytes);
        kira_huge_free(&table->backing);
        table->backing  = next_buf;
        table->rules    = (kira_ios_sb_rule_entry_t *)next_buf.ptr;
        table->capacity = next_cap;
    }

    dst = &table->rules[table->count];
    memset(dst, 0, sizeof(*dst));
    dst->op_mask      = op_mask;
    dst->required_ent = required_ent;
    dst->allow        = allow ? 1U : 0U;
    dst->risk_weight  = risk_weight;
    dst->path_len     = (uint16_t)path_len;
    memcpy(dst->path_prefix, norm, path_len + 1U);
    table->count++;
    return KIRA_IOS_SB_OK;
}

/*
 * Evaluates a sandbox access request under default-deny, deny-overrides-allow,
 * strict container path confinement, and entitlement masking.
 * requires:   table != NULL, raw_path != NULL.
 * ensures:    returns KIRA_IOS_SB_OK iff path stays confined inside
 *             container_root, security score is < 127, no explicit deny rule
 *             matches, and at least one allow rule matches with all
 *             required_ent bits satisfied by effective_ent_mask.
 * terminates: O(table->count + raw_len)
 * effects:    increments table->anomaly_count on confinement escape attempts.
 */
static int ios_sb_profile_table_eval(kira_ios_sb_profile_table_t *table,
                                     kira_ios_prof_op_t op,
                                     const char *raw_path,
                                     size_t raw_len,
                                     int8_t *out_score) {
    char norm[KIRA_IOS_CONTAIN_PATH_MAX];
    bool matched_allow = false;
    size_t i;
    int8_t score;
    int rc;

    if (!table || !table->rules || !raw_path || op == KIRA_IOS_PROF_OP_NONE) {
        if (out_score) {
            *out_score = (int8_t)KIRA_IOS_SB_SCORE_FAIL;
        }
        return KIRA_IOS_SB_ERR_ARGS;
    }

    score = ios_sb_security_score_int8(table);
    if (out_score) {
        *out_score = score;
    }
    if (score >= (int8_t)KIRA_IOS_SB_SCORE_FAIL) {
        return KIRA_IOS_SB_ERR_DENIED;
    }

    rc = ios_sb_canonicalize_confined_path(table->container_root, table->root_len,
                                           raw_path, raw_len,
                                           norm, sizeof(norm));
    if (rc != KIRA_IOS_SB_OK) {
        if (table->anomaly_count < UINT32_MAX) {
            table->anomaly_count++;
        }
        if (out_score) {
            *out_score = ios_sb_security_score_int8(table);
        }
        return rc;
    }

    for (i = 0U; i < table->count; i++) {
        const kira_ios_sb_rule_entry_t *r = &table->rules[i];
        if ((r->op_mask & (uint32_t)op) == 0U) {
            continue;
        }
        if (!ios_path_prefix_boundary_match(r->path_prefix, (size_t)r->path_len,
                                            norm, raw_len)) {
            continue;
        }
        if (r->allow == 0U) {
            return KIRA_IOS_SB_ERR_DENIED; /* deny-overrides-allow */
        }
        if ((r->required_ent & ~table->effective_ent_mask) != 0U) {
            return KIRA_IOS_SB_ERR_DENIED;
        }
        matched_allow = true;
    }

    if (!matched_allow) {
        return KIRA_IOS_SB_ERR_DENIED; /* default-deny */
    }
    return KIRA_IOS_SB_OK;
}

/*
 * Focused selftest for the 2 MiB HugePage-backed sandbox profile table:
 * valid container access, '..' escape rejection, '//' & embedded NUL &
 * trailing symlink marker rejection, disallowed entitlement escalation reject,
 * default-deny ungranted op, and INT8 fail-closed security score guard.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error on failure;
 *             no HugePage allocation leaks on any path.
 * terminates: O(1) bounded rule entries.
 * effects:    allocates and frees a temporary 2 MiB HugePage rule table.
 */
static int ios_selftest_hardened_profile_table(void) {
    static const char k_root[]    = "/private/var/mobile/Containers/Data/Application/app-hard";
    static const char k_docs[]    = "/private/var/mobile/Containers/Data/Application/app-hard/Documents";
    static const char k_valid[]   = "/private/var/mobile/Containers/Data/Application/app-hard/Documents/state.db";
    static const char k_escape[]  = "/private/var/mobile/Containers/Data/Application/app-hard/Documents/../../etc/passwd";
    static const char k_dblsl[]   = "/private/var/mobile/Containers/Data/Application/app-hard//Documents/state.db";
    static const char k_sym[]     = "/private/var/mobile/Containers/Data/Application/app-hard/Documents/link@";
    static const char k_sym_arr[] = "/private/var/mobile/Containers/Data/Application/app-hard/Documents/link->";
    static const char k_nul[]     = "/private/var/mobile/Containers/Data/Application/app-hard/Documents/a\0b";
    kira_ios_sb_profile_table_t tbl;
    int8_t score = 0;
    uint32_t host_mask = KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_FILES_USER_RO;
    uint32_t req_mask  = KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_FILES_USER_RO;

    /* Disallowed entitlement escalation beyond host mask must fail closed */
    if (ios_sb_profile_table_init(&tbl, k_root, KIRA_HUGEPAGE_SIZE,
                                  req_mask | KIRA_IOS_ENT_DEVICE_CAMERA,
                                  host_mask, 0U) != KIRA_IOS_SB_ERR_DENIED) {
        return -120;
    }

    if (ios_sb_profile_table_init(&tbl, k_root, KIRA_HUGEPAGE_SIZE,
                                  req_mask, host_mask, 0U) != KIRA_IOS_SB_OK) {
        return -121;
    }
    if (!kira_huge_truss_buf_valid(&tbl.backing, KIRA_HUGEPAGE_SIZE)) {
        ios_sb_profile_table_destroy(&tbl);
        return -122;
    }

    /* Grant read access only to Documents/ under APP_SANDBOX + FILES_USER_RO */
    if (ios_sb_profile_table_add_rule(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                      KIRA_IOS_ENT_APP_SANDBOX | KIRA_IOS_ENT_FILES_USER_RO,
                                      true, 8U, k_docs, sizeof(k_docs) - 1U) != KIRA_IOS_SB_OK) {
        ios_sb_profile_table_destroy(&tbl);
        return -123;
    }

    /* Positive: valid container access succeeds with bounded INT8 score < 127 */
    if (ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_valid, sizeof(k_valid) - 1U, &score) != KIRA_IOS_SB_OK ||
        score < 0 || score >= (int8_t)KIRA_IOS_SB_SCORE_FAIL) {
        ios_sb_profile_table_destroy(&tbl);
        return -124;
    }

    /* Negative: default-deny ungranted op (FS_WRITE not granted) */
    if (ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_WRITE,
                                  k_valid, sizeof(k_valid) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED) {
        ios_sb_profile_table_destroy(&tbl);
        return -125;
    }

    /* Negative: '..', '//', embedded NUL, and trailing symlink marker escapes rejected */
    if (ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_escape, sizeof(k_escape) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED ||
        ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_dblsl, sizeof(k_dblsl) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED ||
        ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_nul, sizeof(k_nul) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED ||
        ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_sym, sizeof(k_sym) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED ||
        ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_sym_arr, sizeof(k_sym_arr) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED) {
        ios_sb_profile_table_destroy(&tbl);
        return -126;
    }

    /* INT8 guard fail-closed once anomaly threshold is reached (score == 127) */
    if (score != (int8_t)KIRA_IOS_SB_SCORE_FAIL ||
        ios_sb_profile_table_eval(&tbl, KIRA_IOS_PROF_OP_FS_READ,
                                  k_valid, sizeof(k_valid) - 1U, &score) != KIRA_IOS_SB_ERR_DENIED ||
        score != (int8_t)KIRA_IOS_SB_SCORE_FAIL) {
        ios_sb_profile_table_destroy(&tbl);
        return -127;
    }

    ios_sb_profile_table_destroy(&tbl);
    if (tbl.backing.ptr != NULL || tbl.rules != NULL || tbl.count != 0U) {
        return -128;
    }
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
