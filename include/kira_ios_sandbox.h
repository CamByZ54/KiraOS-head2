#ifndef KIRA_IOS_SANDBOX_H
#define KIRA_IOS_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room Darwin/iOS App Sandbox & DataClass Vault
 * Maps iOS entitlement keys into Landlock v5/v6 + UserNS + KiraPortalFD
 * capability bitmasks with strict deny-dominant intersection, kernel-atomic
 * openat2() container confinement, ambient FD scrubbing via close_range(),
 * and a 4-class fscrypt v2 BFU/AFU keybag state machine.
 * Pure C11, zero heap allocations, 0 B .bss, 0 B .data.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Sandbox status / error codes */
#define KIRA_IOS_SB_OK                    0
#define KIRA_IOS_SB_ERR_ARGS             -1
#define KIRA_IOS_SB_ERR_UNKNOWN_KEY      -2
#define KIRA_IOS_SB_ERR_SANDBOX_REQUIRED -3
#define KIRA_IOS_SB_ERR_DENIED           -4
#define KIRA_IOS_SB_ERR_NOT_GRANTED      -5
#define KIRA_IOS_SB_ERR_UNSUPPORTED      -6

/* DataClass Vault status / error codes */
#define KIRA_IOS_VAULT_OK                 0
#define KIRA_IOS_VAULT_ERR_ARGS          -1
#define KIRA_IOS_VAULT_ERR_DENIED        -10
#define KIRA_IOS_VAULT_ERR_STATE         -11
#define KIRA_IOS_VAULT_ERR_FILES_BUSY    -12
#define KIRA_IOS_VAULT_ERR_IOCTL         -13
#define KIRA_IOS_VAULT_ERR_SHREDDED      -14

/* Landlock ABI baselines */
#define KIRA_IOS_LANDLOCK_ABI_V5          5U
#define KIRA_IOS_LANDLOCK_ABI_V6          6U

/* Landlock v5/v6 Filesystem access rights (matching Linux <linux/landlock.h>) */
#define KIRA_IOS_LL_FS_EXECUTE            (1ULL << 0)
#define KIRA_IOS_LL_FS_WRITE_FILE         (1ULL << 1)
#define KIRA_IOS_LL_FS_READ_FILE          (1ULL << 2)
#define KIRA_IOS_LL_FS_READ_DIR           (1ULL << 3)
#define KIRA_IOS_LL_FS_REMOVE_DIR         (1ULL << 4)
#define KIRA_IOS_LL_FS_REMOVE_FILE        (1ULL << 5)
#define KIRA_IOS_LL_FS_MAKE_CHAR          (1ULL << 6)
#define KIRA_IOS_LL_FS_MAKE_DIR           (1ULL << 7)
#define KIRA_IOS_LL_FS_MAKE_REG           (1ULL << 8)
#define KIRA_IOS_LL_FS_MAKE_SOCK          (1ULL << 9)
#define KIRA_IOS_LL_FS_MAKE_FIFO          (1ULL << 10)
#define KIRA_IOS_LL_FS_MAKE_BLOCK         (1ULL << 11)
#define KIRA_IOS_LL_FS_MAKE_SYM           (1ULL << 12)
#define KIRA_IOS_LL_FS_REFER              (1ULL << 13)
#define KIRA_IOS_LL_FS_TRUNCATE           (1ULL << 14)
#define KIRA_IOS_LL_FS_IOCTL_DEV          (1ULL << 15)

/* Landlock Network access rights (ABI v4+) */
#define KIRA_IOS_LL_NET_BIND_TCP          (1ULL << 0)
#define KIRA_IOS_LL_NET_CONNECT_TCP       (1ULL << 1)

/* Landlock IPC scope restriction bits (ABI v6; 1 = restricted/scoped) */
#define KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX   (1ULL << 0)
#define KIRA_IOS_LL_SCOPE_SIGNAL          (1ULL << 1)

/* UserNS isolation flags (1 = isolated/hardened; intersection takes union) */
#define KIRA_IOS_USERNS_UNSHARE_USER      (1U << 0)
#define KIRA_IOS_USERNS_UNSHARE_MNT       (1U << 1)
#define KIRA_IOS_USERNS_UNSHARE_PID       (1U << 2)
#define KIRA_IOS_USERNS_UNSHARE_IPC       (1U << 3)
#define KIRA_IOS_USERNS_UNSHARE_NET       (1U << 4)
#define KIRA_IOS_USERNS_NO_NEW_PRIVS      (1U << 5)
#define KIRA_IOS_USERNS_DROP_ALL_CAPS     (1U << 6)

#define KIRA_IOS_USERNS_BASE_ISOLATION \
    (KIRA_IOS_USERNS_UNSHARE_USER | KIRA_IOS_USERNS_UNSHARE_MNT | \
     KIRA_IOS_USERNS_UNSHARE_PID  | KIRA_IOS_USERNS_UNSHARE_IPC | \
     KIRA_IOS_USERNS_NO_NEW_PRIVS | KIRA_IOS_USERNS_DROP_ALL_CAPS)

/* KiraPortalFD brokered capability bitmasks */
#define KIRA_IOS_PORTAL_NONE              0U
#define KIRA_IOS_PORTAL_NET_CLIENT        (1U << 0)
#define KIRA_IOS_PORTAL_NET_SERVER        (1U << 1)
#define KIRA_IOS_PORTAL_CAMERA_FD         (1U << 2)
#define KIRA_IOS_PORTAL_MIC_FD            (1U << 3)
#define KIRA_IOS_PORTAL_FILES_RO_FD       (1U << 4)
#define KIRA_IOS_PORTAL_KEYCHAIN_FD       (1U << 5)
#define KIRA_IOS_PORTAL_APP_GROUPS_FD     (1U << 6)

/* Mapped iOS entitlement bitflags */
#define KIRA_IOS_ENT_APP_SANDBOX          (1U << 0)
#define KIRA_IOS_ENT_NET_CLIENT           (1U << 1)
#define KIRA_IOS_ENT_NET_SERVER           (1U << 2)
#define KIRA_IOS_ENT_DEVICE_CAMERA        (1U << 3)
#define KIRA_IOS_ENT_DEVICE_MICROPHONE    (1U << 4)
#define KIRA_IOS_ENT_FILES_USER_RO        (1U << 5)
#define KIRA_IOS_ENT_KEYCHAIN_GROUPS      (1U << 6)
#define KIRA_IOS_ENT_APP_GROUPS           (1U << 7)
#define KIRA_IOS_ENT_DATA_PROTECTION      (1U << 8)

/* Maximum App Group dirfds bound to a single container ruleset */
#define KIRA_IOS_MAX_APP_GROUPS           8U

/* iOS Data Protection classes (Class A strictest .. Class D least strict) */
typedef enum {
    KIRA_IOS_DP_CLASS_A = 1, /* NSFileProtectionComplete */
    KIRA_IOS_DP_CLASS_B = 2, /* NSFileProtectionCompleteUnlessOpen */
    KIRA_IOS_DP_CLASS_C = 3, /* NSFileProtectionCompleteUntilFirstUserAuthentication */
    KIRA_IOS_DP_CLASS_D = 4  /* NSFileProtectionNone */
} kira_ios_dp_class_t;

/* Device lock state machine for BFU / UNLOCKED / AFU keybag enforcement */
typedef enum {
    KIRA_IOS_LOCK_BFU      = 0, /* Before First Unlock: only Class D active */
    KIRA_IOS_LOCK_UNLOCKED = 1, /* Unlocked: Classes A, B, C, D active */
    KIRA_IOS_LOCK_AFU      = 2  /* After First Unlock (locked): Class A evicted */
} kira_ios_lock_state_t;

typedef struct {
    const char *key;
    bool        granted;
} kira_ios_entitlement_kv_t;

typedef struct {
    uint8_t  landlock_abi_version;
    bool     sandbox_enforced;

    uint64_t landlock_fs_allow;
    uint64_t landlock_fs_deny;
    uint64_t landlock_net_allow;
    uint64_t landlock_net_deny;
    uint64_t landlock_ipc_scope;

    uint32_t userns_isolation;

    uint32_t portal_cap_allow;
    uint32_t portal_cap_deny;

    uint32_t entitlement_flags;
    uint32_t keychain_group_count;
    uint32_t app_group_count;
    uint8_t  default_dp_class;
} kira_ios_sandbox_policy_t;

/*
 * Initializes a strict fail-closed baseline iOS sandbox policy:
 * Landlock v6 IPC-scoped, full UserNS isolation (including UNSHARE_NET),
 * container-local read/exec baseline, Class C default data protection,
 * and zero network or device portal grants.
 */
int kira_ios_sandbox_init_default(kira_ios_sandbox_policy_t *policy);

/*
 * Maps a single iOS entitlement key into Landlock v5/v6 + UserNS + KiraPortalFD
 * capability bitmasks. Unknown keys fail closed (KIRA_IOS_SB_ERR_UNKNOWN_KEY).
 * Attempting to disable com.apple.security.app-sandbox fails closed
 * (KIRA_IOS_SB_ERR_SANDBOX_REQUIRED).
 */
int kira_ios_sandbox_apply_entitlement(kira_ios_sandbox_policy_t *policy,
                                       const char *key,
                                       bool granted);

/*
 * Applies a batch of iOS entitlement key-value entries to a policy atomically.
 * Stops and returns the first error encountered without mutating policy.
 */
int kira_ios_sandbox_apply_entitlements(kira_ios_sandbox_policy_t *policy,
                                        const kira_ios_entitlement_kv_t *entries,
                                        size_t count);

/*
 * Parses an Apple NSFileProtection* string into kira_ios_dp_class_t.
 */
int kira_ios_sandbox_parse_dp_class(const char *protection_str,
                                    kira_ios_dp_class_t *out_class);

/*
 * Applies com.apple.developer.default-data-protection value to policy.
 */
int kira_ios_sandbox_apply_data_protection(kira_ios_sandbox_policy_t *policy,
                                           const char *protection_str);

/*
 * Validates an iOS App Group identifier (group.<id> or <TEAMID>.group.<id>).
 */
bool kira_ios_sandbox_validate_app_group_id(const char *group_id);

/*
 * Computes the strict deny-dominant intersection of two sandbox policies:
 *   - deny masks union (a.deny | b.deny)
 *   - allow masks intersect and strip denies ((a.allow & b.allow) & ~out.deny)
 *   - restriction/isolation masks union (IPC scope, UserNS isolation, sandbox_enforced)
 *   - enforces KIRA_IOS_USERNS_UNSHARE_NET whenever all network rights are denied.
 */
int kira_ios_sandbox_intersect(const kira_ios_sandbox_policy_t *a,
                               const kira_ios_sandbox_policy_t *b,
                               kira_ios_sandbox_policy_t *out);

/*
 * Built-in self-test verifying entitlement mapping, deny-dominant intersection,
 * Landlock ABI mask degradation, and Data Protection class mapping.
 * Returns 0 on pass, negative on failure.
 */
int kira_ios_sandbox_selftest(void);

/* iOS App Sandbox container path-confinement & privileged entitlement guard */
#define KIRA_IOS_PRIV_ENT_NONE           0U
#define KIRA_IOS_PRIV_ENT_TASK_FOR_PID   (1U << 0)
#define KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW (1U << 1)
#define KIRA_IOS_PRIV_ENT_PRIVATE_API    (1U << 2)
#define KIRA_IOS_PRIV_ENT_NO_SANDBOX     (1U << 3)

int kira_ios_sandbox_guard_container_path(const char *rel_path);
int kira_ios_sandbox_guard_entitlements(uint32_t priv_flags,
                                        bool is_release_build,
                                        const char *ent_key);
int kira_ios_sandbox_policy_selftest(void);

/* ============================================================================
 * iOS App Container Confinement, Landlock v5/v6 & Ambient FD Scrubbing
 * ============================================================================ */

#define KIRA_IOS_CONTAINER_ENT_SANDBOX    (1u << 0)
#define KIRA_IOS_CONTAINER_ENT_NET_CLIENT (1u << 1)
#define KIRA_IOS_CONTAINER_ENT_METAL_GPU  (1u << 2)
#define KIRA_IOS_CONTAINER_ENT_KEYCHAIN   (1u << 3)
#define KIRA_IOS_CONTAINER_ENT_PRIVILEGED (1u << 31)

typedef struct kira_ios_container_policy {
    uint32_t granted_ents;
    uint32_t max_open_fds;
    uint64_t quota_bytes;
    uint8_t  strict_nofollow;
} kira_ios_container_policy_t;

/*
 * Validates that rel_subpath is non-empty, relative (no leading '/'),
 * contains no '..' traversal segments or control bytes, and stays strictly
 * inside Documents/, Library/, or tmp/ under an allowed container_root.
 * Returns 0 on valid path, negative on rejection.
 */
int kira_ios_container_validate_path(const char *container_root,
                                     const char *rel_subpath);

/*
 * Checks whether requested_ent is permitted under pol:
 *   - Enforces KIRA_IOS_CONTAINER_ENT_SANDBOX mandatory baseline
 *   - Unconditionally denies KIRA_IOS_CONTAINER_ENT_PRIVILEGED
 *   - Verifies requested_ent is a non-zero subset of pol->granted_ents.
 * Returns 0 if permitted, negative if denied.
 */
int kira_ios_container_check_entitlement(const kira_ios_container_policy_t *pol,
                                         uint32_t requested_ent);

/*
 * Opens a pinned O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC handle to
 * container_root after verifying it is an allowed container directory.
 * Returns fd >= 0 on success, negative error code on failure.
 */
int kira_ios_container_open_root_dirfd(const char *container_root);

/*
 * Kernel-atomic container subpath open using openat2() with
 * RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS and
 * O_CLOEXEC | O_NOFOLLOW. Fails closed (-ENOSYS) if openat2 is unavailable.
 * Returns fd >= 0 on success, negative error code on failure.
 */
int kira_ios_container_openat_confined(int container_dirfd,
                                       const char *rel_subpath,
                                       int flags);

/*
 * Scrubs ambient file descriptors starting at first_fd using close_range().
 * When cloexec_only is true, sets CLOSE_RANGE_CLOEXEC; otherwise closes FDs.
 * Returns 0 on success, negative -errno on failure.
 */
int kira_ios_sandbox_scrub_fds(unsigned int first_fd, bool cloexec_only);

/*
 * Probes the running kernel's Landlock ABI version via
 * LANDLOCK_CREATE_RULESET_VERSION. Returns ABI >= 1 or negative -errno.
 */
int kira_ios_sandbox_probe_landlock_abi(void);

/*
 * Computes ABI-degraded Landlock handled masks (FS, Net, IPC scope) for
 * kernel_abi (v1..v6+) without mutating process sandbox state.
 */
int kira_ios_sandbox_build_landlock_ruleset(const kira_ios_sandbox_policy_t *pol,
                                            uint32_t kernel_abi,
                                            uint64_t *out_fs_handled,
                                            uint64_t *out_net_handled,
                                            uint64_t *out_scoped);

/*
 * Enforces Landlock v5/v6 confinement on the current thread:
 *   1. Probes Landlock ABI (requires >= v5; fails closed otherwise)
 *   2. Creates ruleset and attaches PATH_BENEATH rules for container_dirfd
 *      and verified app_group_dirfds[]
 *   3. Scrubs ambient FDs >= 3 via close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)
 *   4. Sets PR_SET_NO_NEW_PRIVS and calls landlock_restrict_self().
 */
int kira_ios_sandbox_enforce_landlock(const kira_ios_sandbox_policy_t *pol,
                                      int container_dirfd,
                                      const int *app_group_dirfds,
                                      size_t group_count);

/*
 * Built-in container path, openat2 confinement, entitlement matrix, and
 * DataClass Vault BFU/AFU FSM self-test. Returns 0 on PASS, negative on fail.
 */
int kira_ios_container_selftest(void);

/* ============================================================================
 * 4-Class fscrypt v2 BFU/AFU Keybag State Machine (0 B .bss, 0 B .data)
 * ============================================================================ */

#define KIRA_IOS_VAULT_NUM_CLASSES      4U
#define KIRA_IOS_VAULT_KEY_ID_LEN      16U
#define KIRA_IOS_VAULT_SEALED_BLOB_LEN 64U
#define KIRA_IOS_VAULT_RAW_KEY_LEN     64U

typedef struct {
    kira_ios_dp_class_t dp_class;
    bool                key_loaded;
    bool                evict_pending_busy;
    uint8_t             key_id[KIRA_IOS_VAULT_KEY_ID_LEN];
    uint8_t             sealed_blob[KIRA_IOS_VAULT_SEALED_BLOB_LEN];
} kira_ios_class_key_slot_t;

typedef struct {
    kira_ios_lock_state_t     lock_state;
    bool                      tpm2_backed;
    bool                      fscrypt_v2_ready;
    bool                      shredded;
    uint32_t                  transition_seq;
    kira_ios_class_key_slot_t slots[KIRA_IOS_VAULT_NUM_CLASSES];
} kira_ios_vault_keybag_t;

/*
 * Initializes a caller-owned 4-class keybag in KIRA_IOS_LOCK_BFU state
 * with only Class D active.
 */
int kira_ios_vault_init(kira_ios_vault_keybag_t *kb,
                        bool tpm2_backed,
                        bool fscrypt_v2_ready);

/*
 * Transitions the keybag along BFU -> UNLOCKED <-> AFU:
 *   - Invokes FS_IOC_ADD_ENCRYPTION_KEY / FS_IOC_REMOVE_ENCRYPTION_KEY when
 *     fscrypt_v2_ready && container_dirfd >= 0
 *   - Scrubs temporary stack key buffers via explicit_bzero() on every path
 *   - Returns KIRA_IOS_VAULT_ERR_FILES_BUSY fail-closed if Class A eviction
 *     reports FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY.
 */
int kira_ios_vault_transition_lock_state(kira_ios_vault_keybag_t *kb,
                                         kira_ios_lock_state_t next_state,
                                         int container_dirfd,
                                         const uint8_t *raw_key_opt,
                                         size_t raw_key_len);

/*
 * Evaluates the Apple Class A-D access matrix for the current lock state.
 * Returns KIRA_IOS_VAULT_OK if permitted, negative error code otherwise.
 */
int kira_ios_vault_check_access(const kira_ios_vault_keybag_t *kb,
                                kira_ios_dp_class_t dp_class,
                                bool is_write,
                                bool is_already_open);

/*
 * Cryptographically shreds all 4 class key slots via explicit_bzero(),
 * evicts loaded kernel fscrypt keys if container_dirfd >= 0, and permanently
 * marks the keybag shredded (including Class D).
 */
int kira_ios_vault_shred_all(kira_ios_vault_keybag_t *kb, int container_dirfd);

/* Backward-compatibility aliases for existing callers */
#define KIRA_W47_IOS_ENT_SANDBOX             KIRA_IOS_CONTAINER_ENT_SANDBOX
#define KIRA_W47_IOS_ENT_NET_CLIENT          KIRA_IOS_CONTAINER_ENT_NET_CLIENT
#define KIRA_W47_IOS_ENT_METAL_GPU           KIRA_IOS_CONTAINER_ENT_METAL_GPU
#define KIRA_W47_IOS_ENT_KEYCHAIN            KIRA_IOS_CONTAINER_ENT_KEYCHAIN
#define KIRA_W47_IOS_ENT_PRIVILEGED          KIRA_IOS_CONTAINER_ENT_PRIVILEGED
typedef kira_ios_container_policy_t          kira_w47_ios_container_policy_t;
#define kira_w47_ios_validate_container_path kira_ios_container_validate_path
#define kira_w47_ios_check_entitlement       kira_ios_container_check_entitlement
int kira_w47_ios_container_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOS_SANDBOX_H */
