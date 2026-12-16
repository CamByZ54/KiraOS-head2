#ifndef KIRA_IOS_SANDBOX_H
#define KIRA_IOS_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS Clean-Room Darwin/iOS App Sandbox & DataClass Vault
 * Maps iOS entitlement keys into Landlock v5/v6 + UserNS + KiraPortalFD
 * capability bitmasks with strict deny-dominant intersection, kernel-atomic
 * openat2() container confinement, ambient FD scrubbing via close_range(),
 * 2 MiB MADV_HUGEPAGE rule/path arenas, and a 4-class fscrypt v2 BFU/AFU
 * keybag state machine.
 * Pure C11, 0 B .bss, 0 B .data, zero >= 64 KiB stack frames.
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
#define KIRA_IOS_SB_ERR_NOMEM            -7
#define KIRA_IOS_SB_ERR_FULL             -8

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

/* 2 MiB HugePage arena sizing and entry limits (no 4 MiB cap) */
#define KIRA_IOS_ARENA_MIN_BYTES          KIRA_HUGEPAGE_SIZE
#define KIRA_IOS_ARENA_TARGET_MAX         512U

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

/* HugePage-backed sandbox rule & container path arena types */
typedef enum {
    KIRA_IOS_RULE_NONE       = 0,
    KIRA_IOS_RULE_FS_PATH    = 1,
    KIRA_IOS_RULE_APP_GROUP  = 2,
    KIRA_IOS_RULE_KEYCHAIN   = 3,
    KIRA_IOS_RULE_NET_PORT   = 4,
    KIRA_IOS_RULE_PORTAL_CAP = 5
} kira_ios_rule_kind_t;

typedef struct {
    uint32_t kind;
    uint32_t flags;
    uint64_t allow_mask;
    uint64_t deny_mask;
    int32_t  dirfd;
    uint8_t  dp_class;
    uint8_t  reserved[3];
    char     target[KIRA_IOS_ARENA_TARGET_MAX];
} kira_ios_arena_rule_t;

typedef struct {
    uint32_t flags;
    int32_t  dirfd;
    char     root[KIRA_IOS_ARENA_TARGET_MAX];
    char     subpath[KIRA_IOS_ARENA_TARGET_MAX];
} kira_ios_arena_path_t;

typedef struct {
    kira_huge_buf_t        backing;
    kira_ios_arena_rule_t *rules;
    size_t                 rule_count;
    size_t                 rule_capacity;
    kira_ios_arena_path_t *paths;
    size_t                 path_count;
    size_t                 path_capacity;
    uint64_t               arena_bytes;
} kira_ios_sandbox_arena_t;

/*
 * Initializes a strict fail-closed baseline iOS sandbox policy:
 * Landlock v6 IPC-scoped, full UserNS isolation (including UNSHARE_NET),
 * container-local read/exec baseline, Class C default data protection,
 * and zero network or device portal grants.
 * requires:   policy != NULL.
 * ensures:    *policy holds fail-closed defaults on KIRA_IOS_SB_OK.
 * terminates: O(1)
 * effects:    writes *policy.
 */
int kira_ios_sandbox_init_default(kira_ios_sandbox_policy_t *policy);

/*
 * Maps a single iOS entitlement key into Landlock v5/v6 + UserNS + KiraPortalFD
 * capability bitmasks. Unknown keys fail closed (KIRA_IOS_SB_ERR_UNKNOWN_KEY).
 * Attempting to disable com.apple.security.app-sandbox fails closed
 * (KIRA_IOS_SB_ERR_SANDBOX_REQUIRED).
 * requires:   policy != NULL, key != NULL, key[0] != '\0'.
 * ensures:    policy capability and deny/allow masks reflect entitlement or fail closed.
 * terminates: O(|key|)
 * effects:    mutates *policy.
 */
int kira_ios_sandbox_apply_entitlement(kira_ios_sandbox_policy_t *policy,
                                       const char *key,
                                       bool granted);

/*
 * Applies a batch of iOS entitlement key-value entries to a policy atomically.
 * Stops and returns the first error encountered without mutating policy.
 * requires:   policy != NULL, (count == 0 || entries != NULL).
 * ensures:    all entries applied atomically on KIRA_IOS_SB_OK; *policy unchanged on error.
 * terminates: O(count * max|key|)
 * effects:    mutates *policy on success only.
 */
int kira_ios_sandbox_apply_entitlements(kira_ios_sandbox_policy_t *policy,
                                        const kira_ios_entitlement_kv_t *entries,
                                        size_t count);

/*
 * Parses an Apple NSFileProtection* string into kira_ios_dp_class_t.
 * requires:   protection_str != NULL, out_class != NULL, protection_str[0] != '\0'.
 * ensures:    *out_class set to matching DP class on KIRA_IOS_SB_OK.
 * terminates: O(|protection_str|)
 * effects:    writes *out_class on success.
 */
int kira_ios_sandbox_parse_dp_class(const char *protection_str,
                                    kira_ios_dp_class_t *out_class);

/*
 * Applies com.apple.developer.default-data-protection value to policy.
 * requires:   policy != NULL, protection_str != NULL.
 * ensures:    policy->default_dp_class updated and DATA_PROTECTION flag set on KIRA_IOS_SB_OK.
 * terminates: O(|protection_str|)
 * effects:    mutates *policy on success.
 */
int kira_ios_sandbox_apply_data_protection(kira_ios_sandbox_policy_t *policy,
                                           const char *protection_str);

/*
 * Validates an iOS App Group identifier (group.<id> or <TEAMID>.group.<id>).
 * requires:   none (NULL returns false).
 * ensures:    returns true iff group_id conforms to App Group syntax with no traversal.
 * terminates: O(min(|group_id|, 128))
 * effects:    none (pure).
 */
bool kira_ios_sandbox_validate_app_group_id(const char *group_id);

/*
 * Validates an iOS Keychain Access Group identifier (<10-char-TeamID>.<id>),
 * rejecting wildcards ('*', '?'), traversal segments, and control characters.
 * requires:   none (NULL returns false).
 * ensures:    returns true iff group_id is a concrete TeamID-prefixed Keychain group.
 * terminates: O(min(|group_id|, 128))
 * effects:    none (pure).
 */
bool kira_ios_sandbox_validate_keychain_group_id(const char *group_id);

/*
 * Verifies internal consistency of a sandbox policy's entitlement flags,
 * deny-dominant capability masks, Landlock ABI floor, and UserNS isolation.
 * requires:   policy != NULL.
 * ensures:    returns KIRA_IOS_SB_OK iff all fail-closed invariants hold.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_sandbox_verify_policy(const kira_ios_sandbox_policy_t *policy);

/*
 * Computes the strict deny-dominant intersection of two sandbox policies:
 *   - deny masks union (a.deny | b.deny)
 *   - allow masks intersect and strip denies ((a.allow & b.allow) & ~out.deny)
 *   - restriction/isolation masks union (IPC scope, UserNS isolation, sandbox_enforced)
 *   - enforces KIRA_IOS_USERNS_UNSHARE_NET whenever all network rights are denied.
 * requires:   a != NULL, b != NULL, out != NULL.
 * ensures:    *out satisfies deny-dominant intersection and kira_ios_sandbox_verify_policy.
 * terminates: O(1)
 * effects:    writes *out.
 */
int kira_ios_sandbox_intersect(const kira_ios_sandbox_policy_t *a,
                               const kira_ios_sandbox_policy_t *b,
                               kira_ios_sandbox_policy_t *out);

/*
 * Built-in self-test verifying entitlement mapping, deny-dominant intersection,
 * Landlock ABI mask degradation, Keychain/App Group validation, and policy invariants.
 * requires:   none.
 * ensures:    returns 0 on pass, negative on failure.
 * terminates: bounded finite test suite.
 * effects:    stack-local tests only; no process-global mutation.
 */
int kira_ios_sandbox_selftest(void);

/* iOS App Sandbox container path-confinement & privileged entitlement guard */
#define KIRA_IOS_PRIV_ENT_NONE           0U
#define KIRA_IOS_PRIV_ENT_TASK_FOR_PID   (1U << 0)
#define KIRA_IOS_PRIV_ENT_GET_TASK_ALLOW (1U << 1)
#define KIRA_IOS_PRIV_ENT_PRIVATE_API    (1U << 2)
#define KIRA_IOS_PRIV_ENT_NO_SANDBOX     (1U << 3)

/*
 * Guards a relative container subpath against traversal and reserved paths.
 * requires:   rel_path != NULL (NULL returns KIRA_IOS_SB_ERR_ARGS).
 * ensures:    returns KIRA_IOS_SB_OK iff subpath stays inside Documents/, Library/, or tmp/.
 * terminates: O(min(|rel_path|, 4096))
 * effects:    none (pure).
 */
int kira_ios_sandbox_guard_container_path(const char *rel_path);

/*
 * Guards privileged entitlements and release-build debug flags fail-closed.
 * requires:   ent_key == NULL or ent_key[0] != '\0'.
 * ensures:    returns KIRA_IOS_SB_ERR_DENIED if any forbidden/unknown entitlement is present.
 * terminates: O(|ent_key|)
 * effects:    none (pure).
 */
int kira_ios_sandbox_guard_entitlements(uint32_t priv_flags,
                                        bool is_release_build,
                                        const char *ent_key);

/*
 * Built-in self-test for container path and privileged entitlement guards.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative on failure.
 * terminates: O(1)
 * effects:    none.
 */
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
 * Canonicalizes a container or App Group root path:
 *   - Rejects traversal, control bytes, percent-encoded bypasses, and empty segments
 *   - Strips a single trailing '/' if present
 *   - Normalizes /var/mobile/... to /private/var/mobile/...
 *   - Verifies allowed base prefix and container/App Group ID syntax.
 * requires:   raw_root != NULL, out_canon != NULL, out_cap > 0.
 * ensures:    out_canon holds canonical NUL-terminated root on KIRA_IOS_SB_OK.
 * terminates: O(min(|raw_root|, 4096))
 * effects:    writes out_canon[0..out_cap-1].
 */
int kira_ios_container_canonicalize_root(const char *raw_root,
                                         char *out_canon,
                                         size_t out_cap);

/*
 * Validates that rel_subpath is non-empty, relative (no leading '/'),
 * contains no '..' traversal segments or control bytes, and stays strictly
 * inside Documents/, Library/, or tmp/ under an allowed container_root.
 * requires:   container_root != NULL, rel_subpath != NULL.
 * ensures:    returns KIRA_IOS_SB_OK iff container_root and rel_subpath are confined.
 * terminates: O(min(|container_root| + |rel_subpath|, 8192))
 * effects:    none (pure).
 */
int kira_ios_container_validate_path(const char *container_root,
                                     const char *rel_subpath);

/*
 * Checks whether requested_ent is permitted under pol:
 *   - Enforces KIRA_IOS_CONTAINER_ENT_SANDBOX mandatory baseline
 *   - Unconditionally denies KIRA_IOS_CONTAINER_ENT_PRIVILEGED
 *   - Verifies requested_ent is a non-zero subset of pol->granted_ents.
 * requires:   pol != NULL, requested_ent != 0.
 * ensures:    returns KIRA_IOS_SB_OK iff permitted; negative error otherwise.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_container_check_entitlement(const kira_ios_container_policy_t *pol,
                                         uint32_t requested_ent);

/*
 * Opens a pinned O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC handle to
 * container_root after verifying it is an allowed container directory.
 * requires:   container_root != NULL.
 * ensures:    returns dirfd >= 0 on success, negative error code on failure.
 * terminates: O(min(|container_root|, 4096)) + open/fstat syscalls.
 * effects:    opens a directory file descriptor on success.
 */
int kira_ios_container_open_root_dirfd(const char *container_root);

/*
 * Kernel-atomic container subpath open using openat2() with
 * RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS and
 * O_CLOEXEC | O_NOFOLLOW. Fails closed (-ENOSYS) if openat2 is unavailable.
 * requires:   container_dirfd >= 0, rel_subpath != NULL.
 * ensures:    returns fd >= 0 strictly beneath container_dirfd, or negative -errno.
 * terminates: O(min(|rel_subpath|, 4096)) + fstat/openat2 syscalls.
 * effects:    opens a file descriptor beneath container_dirfd on success.
 */
int kira_ios_container_openat_confined(int container_dirfd,
                                       const char *rel_subpath,
                                       int flags);

/*
 * Scrubs ambient file descriptors starting at first_fd using close_range().
 * When cloexec_only is true, sets CLOSE_RANGE_CLOEXEC; otherwise closes FDs.
 * requires:   none.
 * ensures:    FDs >= first_fd are closed or marked CLOEXEC on KIRA_IOS_SB_OK.
 * terminates: O(1) syscall.
 * effects:    modifies process FD table via close_range().
 */
int kira_ios_sandbox_scrub_fds(unsigned int first_fd, bool cloexec_only);

/*
 * Probes the running kernel's Landlock ABI version via
 * LANDLOCK_CREATE_RULESET_VERSION.
 * requires:   none.
 * ensures:    returns ABI >= 1 or negative -errno.
 * terminates: O(1) syscall.
 * effects:    none (kernel query).
 */
int kira_ios_sandbox_probe_landlock_abi(void);

/*
 * Computes ABI-degraded Landlock handled masks (FS, Net, IPC scope) for
 * kernel_abi (v1..v6+) without mutating process sandbox state.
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
                                            uint64_t *out_scoped);

/*
 * Enforces Landlock v5/v6 confinement on the current thread:
 *   1. Probes Landlock ABI (requires >= v5; fails closed otherwise)
 *   2. Creates ruleset and attaches PATH_BENEATH rules for container_dirfd
 *      and verified app_group_dirfds[]
 *   3. Scrubs ambient FDs >= 3 via close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)
 *   4. Sets PR_SET_NO_NEW_PRIVS and calls landlock_restrict_self().
 * requires:   pol != NULL, container_dirfd >= 0, group_count <= KIRA_IOS_MAX_APP_GROUPS,
 *             (group_count == 0 || app_group_dirfds != NULL).
 * ensures:    calling thread is Landlock-confined on KIRA_IOS_SB_OK.
 * terminates: O(group_count) + bounded Landlock/prctl/close_range syscalls.
 * effects:    restricts calling thread's Landlock/no_new_privs and FD CLOEXEC state.
 */
int kira_ios_sandbox_enforce_landlock(const kira_ios_sandbox_policy_t *pol,
                                      int container_dirfd,
                                      const int *app_group_dirfds,
                                      size_t group_count);

/*
 * Initializes a 2 MiB+ MADV_HUGEPAGE sandbox rule & container path arena
 * via kira_huge_alloc() with no 4 MiB cap and zero >= 64 KiB stack frames.
 * requires:   arena != NULL.
 * ensures:    arena->backing holds >= max(min_bytes, 2 MiB) MADV_HUGEPAGE memory
 *             partitioned into rules[] and paths[] on KIRA_IOS_SB_OK.
 * terminates: O(1)
 * effects:    allocates hugepage-backed memory into *arena.
 */
int kira_ios_sandbox_arena_init(kira_ios_sandbox_arena_t *arena, size_t min_bytes);

/*
 * Scrubs sensitive rule/path entries and frees the HugePage arena.
 * requires:   none (safe on NULL or already-destroyed arena).
 * ensures:    arena->backing.ptr == NULL, rule_count == 0, path_count == 0.
 * terminates: O(arena_bytes) for explicit_bzero + O(1) munmap/free.
 * effects:    zeroes and releases arena backing memory.
 */
void kira_ios_sandbox_arena_destroy(kira_ios_sandbox_arena_t *arena);

/*
 * Appends a sandbox rule entry into the HugePage-backed rule table.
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
                                    const char *target);

/*
 * Canonicalizes container_root, validates rel_subpath, and records the
 * confined path entry in the HugePage-backed container path set.
 * requires:   arena != NULL, arena->paths != NULL, container_root != NULL.
 * ensures:    canonicalized root and validated subpath stored on KIRA_IOS_SB_OK.
 * terminates: O(min(|container_root| + |rel_subpath|, 4096))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_container_path(kira_ios_sandbox_arena_t *arena,
                                              const char *container_root,
                                              const char *rel_subpath,
                                              uint32_t flags,
                                              int32_t dirfd);

/*
 * Validates App Group entitlement grant, group_id syntax, and canonicalizes
 * group_root, recording both a rule and path entry in the HugePage arena.
 * requires:   arena != NULL, policy != NULL, group_id != NULL, group_root != NULL.
 * ensures:    App Group entry recorded iff policy grants APP_GROUPS and syntax is valid.
 * terminates: O(min(|group_id| + |group_root|, 4096))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_app_group(kira_ios_sandbox_arena_t *arena,
                                         const kira_ios_sandbox_policy_t *policy,
                                         const char *group_id,
                                         const char *group_root,
                                         int32_t dirfd);

/*
 * Validates Keychain Access Group entitlement grant and TeamID-prefixed group_id,
 * recording a Keychain portal rule in the HugePage arena.
 * requires:   arena != NULL, policy != NULL, group_id != NULL.
 * ensures:    Keychain rule recorded iff policy grants KEYCHAIN_GROUPS and syntax is valid.
 * terminates: O(min(|group_id|, 128))
 * effects:    mutates *arena.
 */
int kira_ios_sandbox_arena_add_keychain_group(kira_ios_sandbox_arena_t *arena,
                                              const kira_ios_sandbox_policy_t *policy,
                                              const char *group_id);

/*
 * Built-in container path, openat2 confinement, entitlement matrix,
 * 2 MiB+ HugePage arena, and DataClass Vault BFU/AFU FSM self-test.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on PASS, negative on fail.
 * terminates: bounded finite test suite.
 * effects:    creates/removes temporary /tmp test dir and hugepage arena.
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
 * requires:   kb != NULL.
 * ensures:    *kb zeroed and initialized in BFU with Class D loaded on KIRA_IOS_VAULT_OK.
 * terminates: O(1)
 * effects:    writes *kb.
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
 * requires:   kb != NULL.
 * ensures:    state and slot keys updated atomically or fail closed without stale state.
 * terminates: O(1)
 * effects:    mutates *kb and kernel fscrypt keyring when fscrypt_v2_ready.
 */
int kira_ios_vault_transition_lock_state(kira_ios_vault_keybag_t *kb,
                                         kira_ios_lock_state_t next_state,
                                         int container_dirfd,
                                         const uint8_t *raw_key_opt,
                                         size_t raw_key_len);

/*
 * Evaluates the Apple Class A-D access matrix for the current lock state.
 * requires:   kb != NULL.
 * ensures:    returns KIRA_IOS_VAULT_OK iff access is permitted in kb->lock_state.
 * terminates: O(1)
 * effects:    none (read-only).
 */
int kira_ios_vault_check_access(const kira_ios_vault_keybag_t *kb,
                                kira_ios_dp_class_t dp_class,
                                bool is_write,
                                bool is_already_open);

/*
 * Cryptographically shreds all 4 class key slots via explicit_bzero(),
 * evicts loaded kernel fscrypt keys if container_dirfd >= 0, and permanently
 * marks the keybag shredded (including Class D).
 * requires:   kb != NULL.
 * ensures:    all 4 key slots zeroed, kb->shredded == true, kb->lock_state == BFU.
 * terminates: O(1)
 * effects:    zeroes *kb and evicts kernel fscrypt keys when fscrypt_v2_ready.
 */
int kira_ios_vault_shred_all(kira_ios_vault_keybag_t *kb, int container_dirfd);

/* ============================================================================
 * Seatbelt Profile Mapping & Seccomp-BPF Syscall/Capability Filtering
 * ============================================================================ */

/* Seatbelt / SBPL operation classes evaluated against iOS sandbox policy */
typedef enum {
    KIRA_IOS_SB_OP_NONE = 0,
    KIRA_IOS_SB_OP_FILE_READ,
    KIRA_IOS_SB_OP_FILE_WRITE,
    KIRA_IOS_SB_OP_FILE_EXEC,
    KIRA_IOS_SB_OP_NET_OUTBOUND,
    KIRA_IOS_SB_OP_NET_INBOUND,
    KIRA_IOS_SB_OP_IPC_MACH_LOOKUP,
    KIRA_IOS_SB_OP_IPC_POSIX_SHM,
    KIRA_IOS_SB_OP_DEVICE_CAMERA,
    KIRA_IOS_SB_OP_DEVICE_MIC,
    KIRA_IOS_SB_OP_KEYCHAIN_READ,
    KIRA_IOS_SB_OP_KEYCHAIN_WRITE,
    KIRA_IOS_SB_OP_PROCESS_FORK,
    KIRA_IOS_SB_OP_SYSCTL_READ
} kira_ios_seatbelt_op_t;

/* Portable ISO C11 cBPF instruction (layout-identical to Linux struct sock_filter) */
typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} kira_ios_bpf_insn_t;

/* 2 MiB MADV_HUGEPAGE-backed compiled seccomp-BPF program */
typedef struct {
    kira_huge_buf_t       backing;
    kira_ios_bpf_insn_t  *insns;
    size_t                insn_count;
    size_t                insn_capacity;
    uint32_t              arch;
} kira_ios_seccomp_prog_t;

/*
 * Parses a Seatbelt/SBPL operation name (e.g. "file-read*", "network-outbound",
 * "mach-lookup") into kira_ios_seatbelt_op_t.
 * requires:   op_name != NULL, out_op != NULL, op_name[0] != '\0'.
 * ensures:    *out_op set to matching operation on KIRA_IOS_SB_OK.
 * terminates: O(|op_name|)
 * effects:    writes *out_op on success.
 */
int kira_ios_sandbox_parse_seatbelt_op(const char *op_name,
                                       kira_ios_seatbelt_op_t *out_op);

/*
 * Evaluates a Seatbelt operation and optional target against policy and an
 * optional HugePage-backed rule/path arena using strict deny-dominance.
 * requires:   policy != NULL, op != KIRA_IOS_SB_OP_NONE.
 * ensures:    returns KIRA_IOS_SB_OK iff permitted by policy and arena rules;
 *             returns negative error (fail-closed) otherwise.
 * terminates: O(arena_opt->rule_count + arena_opt->path_count)
 * effects:    none (read-only).
 */
int kira_ios_sandbox_eval_seatbelt(const kira_ios_sandbox_policy_t *policy,
                                   const kira_ios_sandbox_arena_t *arena_opt,
                                   kira_ios_seatbelt_op_t op,
                                   const char *target_opt);

/*
 * Compiles policy into a 2 MiB MADV_HUGEPAGE-backed cBPF seccomp filter
 * enforcing architecture check, container-escape syscall denial, IPC isolation,
 * and network socket/bind/listen filtering.
 * requires:   pol != NULL, out_prog != NULL.
 * ensures:    out_prog->backing holds >= 2 MiB MADV_HUGEPAGE memory with valid
 *             cBPF instructions on KIRA_IOS_SB_OK; cleaned up on error.
 * terminates: O(1)
 * effects:    allocates HugePage-backed memory into *out_prog.
 */
int kira_ios_sandbox_build_seccomp(const kira_ios_sandbox_policy_t *pol,
                                   kira_ios_seccomp_prog_t *out_prog);

/*
 * Scrubs and frees a HugePage-backed seccomp-BPF program.
 * requires:   none (safe on NULL or already-freed prog).
 * ensures:    prog->backing.ptr == NULL, prog->insns == NULL, insn_count == 0.
 * terminates: O(insn_count) + O(1) munmap/free.
 * effects:    zeroes and releases prog backing memory.
 */
void kira_ios_sandbox_free_seccomp(kira_ios_seccomp_prog_t *prog);

/*
 * Evaluates a compiled seccomp-BPF program in software against (arch, syscall_nr, args)
 * without mutating process state.
 * requires:   prog != NULL, prog->insns != NULL, prog->insn_count > 0, out_ret != NULL.
 * ensures:    *out_ret holds SECCOMP_RET_* verdict on KIRA_IOS_SB_OK.
 * terminates: O(prog->insn_count) (strictly forward-only jumps).
 * effects:    writes *out_ret on success.
 */
int kira_ios_sandbox_eval_seccomp(const kira_ios_seccomp_prog_t *prog,
                                  uint32_t arch,
                                  int32_t syscall_nr,
                                  const uint64_t args[6],
                                  uint32_t *out_ret);

/*
 * Installs a compiled seccomp-BPF program on the calling thread via
 * PR_SET_NO_NEW_PRIVS and seccomp(SECCOMP_SET_MODE_FILTER).
 * requires:   prog != NULL, prog->insns != NULL, prog->insn_count > 0.
 * ensures:    calling thread's syscalls are filtered by prog on KIRA_IOS_SB_OK.
 * terminates: O(1) syscalls.
 * effects:    mutates calling thread's no_new_privs and seccomp filter state.
 */
int kira_ios_sandbox_install_seccomp(const kira_ios_seccomp_prog_t *prog);

/*
 * Drops ambient privileges on the calling thread: sets PR_SET_NO_NEW_PRIVS,
 * disables core dumps (PR_SET_DUMPABLE = 0) when UserNS isolation is active,
 * and drops bounding capabilities via PR_CAPBSET_DROP.
 * requires:   pol != NULL.
 * ensures:    calling thread has no_new_privs=1, dumpable=0, and bounding caps dropped
 *             on KIRA_IOS_SB_OK.
 * terminates: O(1) bounded prctl syscalls.
 * effects:    restricts calling thread's privilege/capability state.
 */
int kira_ios_sandbox_drop_ambient_privs(const kira_ios_sandbox_policy_t *pol);

/*
 * Computes a 0-float INT8 quantized anomaly score in [0, 127] with saturating
 * arithmetic (immune to uint32_t wraparound).
 * requires:   none.
 * ensures:    returns clamped INT8 anomaly score in [0, 127].
 * terminates: O(1)
 * effects:    none (pure).
 */
uint8_t kira_ios_sandbox_score_anomaly(uint32_t traversal_probes,
                                       uint32_t escape_probes,
                                       uint32_t denied_entitlements,
                                       uint32_t invalid_paths);

/*
 * Built-in self-test for Seatbelt policy evaluation, 2 MiB HugePage seccomp-BPF
 * compilation, software cBPF verification, and network/IPC/escape syscall filtering.
 * requires:   none.
 * ensures:    returns KIRA_IOS_SB_OK on pass, negative error code on failure.
 * terminates: bounded finite test suite.
 * effects:    allocates/frees temporary HugePage seccomp program; no process mutation.
 */
int kira_ios_sandbox_seccomp_seatbelt_selftest(void);

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_ios_sandbox_policy_t) < 65536U,
               "kira_ios_sandbox_policy_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_container_policy_t) < 65536U,
               "kira_ios_container_policy_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_arena_rule_t) < 65536U,
               "kira_ios_arena_rule_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_arena_path_t) < 65536U,
               "kira_ios_arena_path_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_sandbox_arena_t) < 65536U,
               "kira_ios_sandbox_arena_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_vault_keybag_t) < 65536U,
               "kira_ios_vault_keybag_t must remain under 64 KiB stack guard");
_Static_assert(sizeof(kira_ios_seccomp_prog_t) < 65536U,
               "kira_ios_seccomp_prog_t must remain under 64 KiB stack guard");
#endif

/* Backward-compatibility aliases for existing callers */
#define KIRA_W47_IOS_ENT_SANDBOX             KIRA_IOS_CONTAINER_ENT_SANDBOX
#define KIRA_W47_IOS_ENT_NET_CLIENT          KIRA_IOS_CONTAINER_ENT_NET_CLIENT
#define KIRA_W47_IOS_ENT_METAL_GPU           KIRA_IOS_CONTAINER_ENT_METAL_GPU
#define KIRA_W47_IOS_ENT_KEYCHAIN            KIRA_IOS_CONTAINER_ENT_KEYCHAIN
#define KIRA_W47_IOS_ENT_PRIVILEGED          KIRA_IOS_CONTAINER_ENT_PRIVILEGED
typedef kira_ios_container_policy_t          kira_w47_ios_container_policy_t;
#define kira_w47_ios_validate_container_path kira_ios_container_validate_path
#define kira_w47_ios_check_entitlement       kira_ios_container_check_entitlement
/*
 * Backward-compatibility alias for kira_ios_container_selftest().
 * requires:   none.
 * ensures:    returns kira_ios_container_selftest().
 * terminates: bounded finite test suite.
 * effects:    delegates to kira_ios_container_selftest().
 */
int kira_w47_ios_container_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOS_SANDBOX_H */
