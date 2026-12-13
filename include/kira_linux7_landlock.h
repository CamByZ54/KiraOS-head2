#ifndef KIRA_LINUX7_LANDLOCK_H
#define KIRA_LINUX7_LANDLOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Landlock ABI v1-v8 bounds and capacity limits (v7 audit, v8 TSYNC) */
#define KIRA_LL7_ABI_MIN        1U
#define KIRA_LL7_ABI_MAX        8U
#define KIRA_LL7_MAX_RULES      16U
#define KIRA_LL7_MAX_PATH_LEN   256U

/* Landlock ABI v6-v8 scoped IPC / FS / TCP / audit / TSYNC policy flags */
#define KIRA_LL_SCOPE_ABSTRACT_UNIX (1U << 0)
#define KIRA_LL_SCOPE_SIGNAL        (1U << 1)
#define KIRA_LL_FS_READ             (1U << 2)
#define KIRA_LL_FS_WRITE            (1U << 3)
#define KIRA_LL_NET_BIND_TCP        (1U << 4)
#define KIRA_LL_NET_CONNECT_TCP     (1U << 5)
#define KIRA_LL_FS_EXEC             (1U << 6)
#define KIRA_LL_FS_REFER            (1U << 7)
#define KIRA_LL_AUDIT_LOG           (1U << 8)
#define KIRA_LL_RESTRICT_TSYNC      (1U << 9)

#define KIRA_LL_ALL_FLAGS_MASK \
    (KIRA_LL_SCOPE_ABSTRACT_UNIX | KIRA_LL_SCOPE_SIGNAL | \
     KIRA_LL_FS_READ | KIRA_LL_FS_WRITE | \
     KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP | \
     KIRA_LL_FS_EXEC | KIRA_LL_FS_REFER | \
     KIRA_LL_AUDIT_LOG | KIRA_LL_RESTRICT_TSYNC)

/* mseal W^X VMA protection and seal flags */
#define KIRA_VMA_R      (1U << 0)
#define KIRA_VMA_W      (1U << 1)
#define KIRA_VMA_X      (1U << 2)
#define KIRA_VMA_SEALED (1U << 3)

#define KIRA_VMA_ALL_FLAGS_MASK \
    (KIRA_VMA_R | KIRA_VMA_W | KIRA_VMA_X | KIRA_VMA_SEALED)

/* sched_ext watchdog slice clamp bounds (microseconds) */
#define KIRA_SCX_SLICE_MIN_US   500U
#define KIRA_SCX_SLICE_MAX_US   20000U

/* Darwin VFS sandbox policy bounds and flags */
#define KIRA_DARWIN_VFS_ABI_MIN      6U
#define KIRA_DARWIN_VFS_ABI_MAX      8U
#define KIRA_DARWIN_VFS_MAX_RULES    16U
#define KIRA_DARWIN_VFS_MAX_PATH_LEN 192U
#define KIRA_DARWIN_VFS_TMPFS_MAX_MB 64U

#define KIRA_VFS_MNT_NOEXEC          (1U << 0)
#define KIRA_VFS_MNT_NOSUID          (1U << 1)
#define KIRA_VFS_MNT_NODEV           (1U << 2)
#define KIRA_VFS_MNT_RDONLY          (1U << 3)
#define KIRA_VFS_MNT_REQUIRED_MASK \
    (KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NOSUID | KIRA_VFS_MNT_NODEV)
#define KIRA_VFS_MNT_ALL_FLAGS_MASK \
    (KIRA_VFS_MNT_REQUIRED_MASK | KIRA_VFS_MNT_RDONLY)

#define KIRA_MEMFD_SEAL_SEAL         (1U << 0)
#define KIRA_MEMFD_SEAL_SHRINK       (1U << 1)
#define KIRA_MEMFD_SEAL_GROW         (1U << 2)
#define KIRA_MEMFD_SEAL_WRITE        (1U << 3)
#define KIRA_MEMFD_SEAL_REQUIRED_MASK \
    (KIRA_MEMFD_SEAL_SEAL | KIRA_MEMFD_SEAL_SHRINK | \
     KIRA_MEMFD_SEAL_GROW | KIRA_MEMFD_SEAL_WRITE)

typedef struct kira_ll7_path_rule {
    char path[KIRA_LL7_MAX_PATH_LEN];
    uint32_t access_mask;
} kira_ll7_path_rule_t;

typedef struct kira_ll7_ruleset {
    uint32_t abi_version;
    uint32_t scope_mask;
    uint32_t rule_count;
    kira_ll7_path_rule_t rules[KIRA_LL7_MAX_RULES];
} kira_ll7_ruleset_t;

typedef struct kira_ll7_enforce_result {
    int      kernel_abi;       /* Probed ABI (1..8+) or 0 if unavailable */
    int      kernel_errno;     /* 0 on enforce, else positive errno (e.g. ENOSYS) */
    uint32_t effective_scope;  /* Actually enforced KIRA_LL_* bits */
    bool     enforced;         /* True iff SYS_landlock_restrict_self succeeded */
    bool     tsync_applied;    /* True iff ABI v8 LANDLOCK_RESTRICT_SELF_TSYNC applied */
} kira_ll7_enforce_result_t;

typedef struct kira_darwin_vfs_rule {
    int32_t opath_fd;
    uint32_t access_mask;
    char path[KIRA_DARWIN_VFS_MAX_PATH_LEN];
} kira_darwin_vfs_rule_t;

typedef struct kira_darwin_vfs_ctx {
    uint32_t kernel_ll_abi;
    uint32_t active_flags;
    uint32_t rule_count;
    uint32_t mount_flags;
    uint32_t tmpfs_mb;
    uint32_t initialized;
    bool no_new_privs_set;
    bool audit_enabled;
    bool tsync_enabled;
    bool bundle_staged;
    bool security_taint_present;
    kira_darwin_vfs_rule_t rules[KIRA_DARWIN_VFS_MAX_RULES];
} kira_darwin_vfs_ctx_t;

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(kira_darwin_vfs_ctx_t) <= 4096U,
               "kira_darwin_vfs_ctx_t must fit within 4096 bytes");
#endif

/*
 * Initialize a Landlock ABI v1-v8 ruleset.
 * Fails closed (< 0) if rs is NULL, abi_version < 1 || abi_version > 8,
 * or scope_mask contains unrecognized bits.
 */
int kira_ll7_ruleset_init(kira_ll7_ruleset_t *rs, uint32_t abi_version, uint32_t scope_mask);

/*
 * Append a normalized absolute path rule to the ruleset.
 * Rejects NULL inputs, uninitialized rulesets, relative paths, ".." traversal
 * segments, overlong paths, invalid access masks, or overflow beyond
 * KIRA_LL7_MAX_RULES (16).
 */
int kira_ll7_add_path_rule(kira_ll7_ruleset_t *rs, const char *path, uint32_t access_mask);

/*
 * Probe the live Linux kernel Landlock ABI version via
 * SYS_landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION).
 * Returns ABI >= 1 on success, or negative errno (-ENOSYS / -EOPNOTSUPP / -EPERM).
 */
int kira_ll7_probe_kernel_abi(void);

/*
 * Enforce a validated Landlock ABI v1-v8 ruleset (plus optional ABI v4+ TCP
 * connect/bind port rules) on the current thread or process.
 *
 * Dual-mode enforcement contract:
 * - require_kernel == true (bare-metal production): fails closed with negative
 *   errno whenever kernel Landlock enforcement cannot be applied.
 * - require_kernel == false (container/degraded probe): returns 0 on
 *   ENOSYS/EOPNOTSUPP/EPERM while populating *out with enforced = false and
 *   kernel_errno > 0 so callers always receive explicit fallback telemetry.
 */
int kira_ll7_enforce_self(const kira_ll7_ruleset_t *rs,
                          const uint16_t *tcp_connect_ports, size_t connect_count,
                          const uint16_t *tcp_bind_ports, size_t bind_count,
                          bool require_kernel,
                          kira_ll7_enforce_result_t *out);

/*
 * Verify W^X and mseal VMA policy flags.
 * Fails closed (< 0) if both KIRA_VMA_W and KIRA_VMA_X are set,
 * if require_sealed is non-zero and KIRA_VMA_SEALED is absent,
 * or if unknown flag bits are set.
 */
int kira_ll7_check_wx_mseal(uint32_t prot_flags, int require_sealed);

/*
 * Clamp a sched_ext watchdog time slice strictly to [500, 20000] us.
 * Rejects NULL out_clamped_us or requested_us == 0.
 */
int kira_ll7_clamp_scx_slice_us(uint32_t requested_us, uint32_t *out_clamped_us);

/*
 * Verify a race-free pidfd target identity (PID + start-time ticks) to prevent
 * PID-reuse TOCTOU hazards in kira-init.
 */
int kira_ll7_pidfd_guard_verify(int pidfd,
                                int32_t expected_pid,
                                uint64_t expected_start_ticks,
                                int32_t observed_pid,
                                uint64_t observed_start_ticks);

/*
 * Initialize a caller-owned Darwin VFS sandbox context for Landlock ABI v6-v8.
 * Requires kernel_ll_abi in [6, 8] and no_new_privs_set == true.
 * Automatically enables KIRA_LL_AUDIT_LOG on ABI v7+ and
 * KIRA_LL_RESTRICT_TSYNC on ABI v8.
 */
int kira_darwin_vfs_init(kira_darwin_vfs_ctx_t *ctx,
                         uint32_t kernel_ll_abi,
                         bool no_new_privs_set);

/*
 * Add an O_PATH-pinned SBPL path rule to the Darwin VFS sandbox context.
 * Rejects invalid fds, symlinks, relative paths, ".." traversal segments,
 * or write+exec requests targeting shared /tmp or Downloads directories.
 * Automatically strips KIRA_LL_FS_EXEC | KIRA_LL_FS_REFER on any writable rule.
 */
int kira_darwin_vfs_add_sbpl_rule(kira_darwin_vfs_ctx_t *ctx,
                                  int opath_fd,
                                  const char *path,
                                  uint32_t access_mask,
                                  bool is_symlink);

/*
 * Stage an isolated application bundle mount with mandatory hardening flags.
 * Requires KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NOSUID | KIRA_VFS_MNT_NODEV,
 * tmpfs_mb in [1, 64], and verified security.kira.taint metadata.
 */
int kira_darwin_vfs_stage_bundle(kira_darwin_vfs_ctx_t *ctx,
                                 uint32_t mount_flags,
                                 uint32_t tmpfs_mb,
                                 bool has_security_taint);

/*
 * Enforce the fd-pinned, sealed-memfd quarantine execution gate.
 * Denies path-only requests (event_fd < 0), invalid sealed_memfd (< 0),
 * missing WRITE|SHRINK|GROW|SEAL memfd seals, or unverified taint status.
 */
int kira_darwin_vfs_quarantine_exec_gate(const kira_darwin_vfs_ctx_t *ctx,
                                         int event_fd,
                                         int sealed_memfd,
                                         uint32_t memfd_seals,
                                         bool taint_verified);

/*
 * Run built-in self-test suite for Kira Linux7 Landlock.
 * Returns 0 on PASS, negative error code on FAIL.
 */
int kira_linux7_landlock_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LINUX7_LANDLOCK_H */
