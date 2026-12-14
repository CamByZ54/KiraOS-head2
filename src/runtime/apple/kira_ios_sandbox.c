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
#include <linux/close_range.h>
#include <linux/fscrypt.h>
#include <linux/openat2.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

/*
 * Contract: kira_ios_sandbox_module
 *   requires:   non-NULL iOS container/entitlement profile.
 *   ensures:    enforces fail-closed iOS seatbelt-to-Landlock/seccomp mapping.
 *   terminates: bounded by entitlement rule count.
 *   effects:    writes sandbox plan struct only.
 */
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

static void sync_net_namespace(kira_ios_sandbox_policy_t *p) {
    if (p->landlock_net_allow == 0ULL) {
        p->userns_isolation |= KIRA_IOS_USERNS_UNSHARE_NET;
    } else {
        p->userns_isolation &= ~KIRA_IOS_USERNS_UNSHARE_NET;
    }
}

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

int kira_ios_sandbox_apply_data_protection(kira_ios_sandbox_policy_t *policy,
                                           const char *protection_str) {
    kira_ios_dp_class_t cls = KIRA_IOS_DP_CLASS_C;
    int rc;

    if (!policy || !protection_str) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    rc = kira_ios_sandbox_parse_dp_class(protection_str, &cls);
    if (rc != KIRA_IOS_SB_OK) {
        return rc;
    }
    policy->default_dp_class   = (uint8_t)cls;
    policy->entitlement_flags |= KIRA_IOS_ENT_DATA_PROTECTION;
    return KIRA_IOS_SB_OK;
}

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
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_NET_SERVER) == 0U ||
        (res.landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_NET_SERVER;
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
    }
    if ((res.portal_cap_allow & KIRA_IOS_PORTAL_APP_GROUPS_FD) == 0U) {
        res.entitlement_flags &= ~KIRA_IOS_ENT_APP_GROUPS;
        res.app_group_count = 0U;
    } else {
        res.app_group_count = (a->app_group_count < b->app_group_count)
                                  ? a->app_group_count
                                  : b->app_group_count;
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

int kira_ios_sandbox_selftest(void) {
    kira_ios_sandbox_policy_t app_req;
    kira_ios_sandbox_policy_t host_cap;
    kira_ios_sandbox_policy_t eff;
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

    if (kira_ios_sandbox_intersect(&app_req, &host_cap, &eff) != KIRA_IOS_SB_OK) {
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

    /* Disabling app-sandbox and unknown keys must fail closed */
    if (kira_ios_sandbox_apply_entitlement(&eff, "com.apple.security.app-sandbox", false) != KIRA_IOS_SB_ERR_SANDBOX_REQUIRED) {
        return -8;
    }
    if (kira_ios_sandbox_apply_entitlement(&eff, "com.apple.private.unlisted", true) != KIRA_IOS_SB_ERR_UNKNOWN_KEY) {
        return -9;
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

    /* Data Protection parser and App Group ID validation */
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

    return 0;
}

/* ============================================================================
 * iOS App Container & App Group Boundary Hardening
 * ============================================================================ */

static unsigned char ios_ascii_tolower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

static bool ios_segment_eq_ci(const char *seg, size_t seg_len,
                              const char *lit, size_t lit_len) {
    if (seg_len != lit_len) {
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

static int ios_path_has_ctrl_or_traversal(const char *path,
                                          bool reject_empty_segs,
                                          size_t *out_len) {
    size_t i = 0u;
    size_t seg_start = 0u;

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
                   path[i + 1u] == '0' && path[i + 2u] == '0') {
            /* Block percent-encoded NUL byte injection */
            return -1;
        }
    }

    if (out_len) {
        *out_len = i;
    }
    return 0;
}

static bool ios_is_valid_container_id(const char *id, size_t len) {
    if (len == 0u || len > 255u) {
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

static bool ios_is_allowed_container_root(const char *container_root, size_t root_len) {
    static const struct {
        char   prefix[49];
        size_t len;
    } allowed_bases[] = {
        { "/var/mobile/Containers/Data/Application/",         40u },
        { "/private/var/mobile/Containers/Data/Application/", 48u },
        { "/var/mobile/Containers/Shared/AppGroup/",          39u },
        { "/private/var/mobile/Containers/Shared/AppGroup/",  47u },
        { "/var/kira/ios/containers/",                        25u },
        { "/var/kira/ios/app-groups/",                        25u },
    };

    for (size_t i = 0u; i < (sizeof(allowed_bases) / sizeof(allowed_bases[0])); i++) {
        size_t plen = allowed_bases[i].len;
        if (root_len > plen && memcmp(container_root, allowed_bases[i].prefix, plen) == 0) {
            /* Enforce a single strict container/app-group identifier segment (no cross-app escape) */
            return ios_is_valid_container_id(container_root + plen, root_len - plen);
        }
    }
    return false;
}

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

int kira_ios_container_openat_confined(int container_dirfd,
                                       const char *rel_subpath,
                                       int flags) {
    if (container_dirfd < 0 || ios_validate_rel_subpath(rel_subpath, NULL) != KIRA_IOS_SB_OK) {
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
    if (!pol->sandbox_enforced) {
        return KIRA_IOS_SB_ERR_SANDBOX_REQUIRED;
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
 * 4-Class fscrypt v2 BFU/AFU Keybag State Machine (0 B .bss, 0 B .data)
 * ============================================================================ */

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
        /* Fail closed if openat2 failed unexpectedly on a Linux kernel supporting it */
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

    /* Traversal & Keychains subpath MUST fail closed */
    if (kira_ios_container_openat_confined(dirfd, "Documents/../etc/passwd", O_RDONLY) >= 0 ||
        kira_ios_container_openat_confined(dirfd, "Library/Keychains/db", O_RDONLY) >= 0) {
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

    return KIRA_IOS_SB_OK;
}

int kira_ios_sandbox_guard_container_path(const char *rel_path) {
    if (!rel_path) {
        return KIRA_IOS_SB_ERR_ARGS;
    }
    return (ios_validate_rel_subpath(rel_path, NULL) == KIRA_IOS_SB_OK)
               ? KIRA_IOS_SB_OK
               : KIRA_IOS_SB_ERR_DENIED;
}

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
        if (strcmp(ent_key, "task_for_pid-allow") == 0 ||
            strcmp(ent_key, "com.apple.system-task-ports") == 0 ||
            strcmp(ent_key, "platform-application") == 0 ||
            strncmp(ent_key, "com.apple.private.", 18U) == 0) {
            return KIRA_IOS_SB_ERR_DENIED;
        }
        if (is_release_build &&
            (strcmp(ent_key, "get-task-allow") == 0 ||
             strcmp(ent_key, "com.apple.security.get-task-allow") == 0)) {
            return KIRA_IOS_SB_ERR_DENIED;
        }
    }
    return KIRA_IOS_SB_OK;
}

int kira_ios_sandbox_policy_selftest(void) {
    if (kira_ios_sandbox_guard_container_path("Documents/notes.txt") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_guard_container_path("Library/Caches/img.bin") != KIRA_IOS_SB_OK ||
        kira_ios_sandbox_guard_container_path("tmp/scratch.dat") != KIRA_IOS_SB_OK) {
        return -1;
    }
    if (kira_ios_sandbox_guard_container_path("Documents/../etc/passwd") != KIRA_IOS_SB_ERR_DENIED ||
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

int kira_w47_ios_container_selftest(void) {
    return kira_ios_container_selftest();
}
