#ifndef KIRA_CGROUP_H
#define KIRA_CGROUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_CGROUP_DEFAULT_ROOT "/sys/fs/cgroup"
#define KIRA_CGROUP_PATH_MAX     256
#define KIRA_CGROUP_CTRL_BUF_MAX 256
#define KIRA_CGROUP_UNLIMITED    UINT64_MAX

/* Bitmask flags for Linux cgroup v2 controllers */
#define KIRA_CGROUP_CTRL_NONE    0U
#define KIRA_CGROUP_CTRL_CPU     (1U << 0)
#define KIRA_CGROUP_CTRL_CPUSET  (1U << 1)
#define KIRA_CGROUP_CTRL_MEMORY  (1U << 2)
#define KIRA_CGROUP_CTRL_IO      (1U << 3)
#define KIRA_CGROUP_CTRL_PIDS    (1U << 4)
#define KIRA_CGROUP_CTRL_HUGETLB (1U << 5)
#define KIRA_CGROUP_CTRL_RDMA    (1U << 6)
#define KIRA_CGROUP_CTRL_MISC    (1U << 7)

typedef enum {
    PROFILE_SANDBOX_APP = 0,
    PROFILE_GAME_HIGH = 1,
    PROFILE_SYSTEM_DAEMON = 2,
    PROFILE_COUNT = 3
} kira_quota_profile_id_t;

typedef struct {
    bool     available;
    bool     writable;
    uint32_t controllers;
    uint32_t subtree_controllers;
    char     root_path[KIRA_CGROUP_PATH_MAX];
    char     raw_controllers[KIRA_CGROUP_CTRL_BUF_MAX];
    uint64_t memory_current_bytes;
    uint64_t memory_max_bytes;
    bool     memory_max_unlimited;
    uint64_t pids_current;
    uint64_t pids_max;
    bool     pids_max_unlimited;
    uint64_t cpu_usage_usec;
    uint64_t cpu_quota_usec;
    uint64_t cpu_period_usec;
    bool     cpu_max_unlimited;
    uint32_t cpu_weight;
} kira_cgroup_info_t;

typedef struct {
    kira_quota_profile_id_t profile;
    const char             *name;
    uint64_t                memory_bytes;    /* RLIMIT_AS & memory.max */
    uint64_t                max_fds;         /* RLIMIT_NOFILE */
    uint64_t                max_procs;       /* RLIMIT_NPROC & pids.max */
    uint64_t                max_fsize_bytes; /* RLIMIT_FSIZE */
    uint32_t                cpu_weight;      /* cgroup v2 cpu.weight (1..10000) */
    uint64_t                cpu_quota_usec;  /* cgroup v2 cpu.max quota or KIRA_CGROUP_UNLIMITED */
    uint64_t                cpu_period_usec; /* cgroup v2 cpu.max period (e.g. 100000) */
} kira_quota_spec_t;

typedef struct {
    uint64_t as_soft;
    uint64_t as_hard;
    bool     as_unlimited;

    uint64_t nofile_soft;
    uint64_t nofile_hard;
    bool     nofile_unlimited;

    uint64_t nproc_soft;
    uint64_t nproc_hard;
    bool     nproc_unlimited;

    uint64_t fsize_soft;
    uint64_t fsize_hard;
    bool     fsize_unlimited;
} kira_rlimit_snapshot_t;

typedef struct {
    int                    rlimit_as_rc;
    int                    rlimit_nofile_rc;
    int                    rlimit_nproc_rc;
    int                    rlimit_fsize_rc;
    bool                   clamped_to_hard_limit;
    kira_rlimit_snapshot_t before;
    kira_rlimit_snapshot_t after;
} kira_quota_apply_result_t;

/* Parses a whitespace-delimited cgroup.controllers string into a bitmask. */
uint32_t kira_cgroup_parse_controllers(const char *text);

/* Probes a Linux cgroup v2 hierarchy at `root` (or KIRA_CGROUP_DEFAULT_ROOT if NULL).
 * Populates controller flags and live memory/cpu/pids metrics when present.
 * Returns 0 on success (cgroup.controllers found), -1 on error or missing root. */
int kira_cgroup_probe(const char *root, kira_cgroup_info_t *out);

/* Returns the human-readable name for a quota profile, or "unknown". */
const char *kira_cgroup_profile_name(kira_quota_profile_id_t profile);

/* Populates `out` with the resource quota specification for `profile`.
 * Returns 0 on success, -1 on invalid profile or NULL pointer. */
int kira_cgroup_get_profile(kira_quota_profile_id_t profile, kira_quota_spec_t *out);

/* Reads the calling process's current rlimits (AS, NOFILE, NPROC, FSIZE).
 * Returns 0 on success, -1 on error. */
int kira_cgroup_read_rlimits(kira_rlimit_snapshot_t *out);

/* Applies `spec` to the calling process using setrlimit(2).
 * Safely clamps requested soft/hard limits to the current hard limit when
 * running unprivileged. Returns 0 if all limits were applied, -1 on failure. */
int kira_cgroup_apply_rlimits(const kira_quota_spec_t *spec,
                              kira_quota_apply_result_t *out);

/* Convenience wrapper: looks up `profile` and applies its rlimits to self. */
int kira_cgroup_apply_profile(kira_quota_profile_id_t profile,
                              kira_quota_apply_result_t *out);

/* Verifies that `snap` satisfies `spec` (each finite limit in `spec` is
 * enforced as soft <= spec and hard <= spec, or clamped to an even tighter
 * existing hard limit). Returns 0 if satisfied, -1 otherwise. */
int kira_cgroup_verify_rlimits(const kira_quota_spec_t *spec,
                               const kira_rlimit_snapshot_t *snap);

/* Forks a child process, applies `profile` inside the child, verifies the
 * resulting rlimits with getrlimit(2), and returns the child's before/after
 * snapshot to the parent without altering the parent's own limits.
 * Returns 0 on verified success, -1 on failure. */
int kira_cgroup_verify_in_child(kira_quota_profile_id_t profile,
                                kira_quota_apply_result_t *out);

/* Creates a child cgroup directory `<root>/<group_name>` and writes its
 * cgroup v2 control files (`memory.max`, `pids.max`, `cpu.weight`, `cpu.max`).
 * Rejects path traversal in `group_name`. Returns 0 on success, -1 on error. */
int kira_cgroup_create_group(const char *root,
                             const char *group_name,
                             const kira_quota_spec_t *spec);

/* Writes `pid` to `<root>/<group_name>/cgroup.procs`.
 * Returns 0 on success, -1 on error. */
int kira_cgroup_attach_pid(const char *root,
                           const char *group_name,
                           int32_t pid);

/* Formats a compact human-readable summary of a probed cgroup hierarchy.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_cgroup_format_summary(const kira_cgroup_info_t *info,
                               char *buf,
                               size_t buf_size);

/* Z4 KiraAppFreeze (RFC-W25-T3):
 * Writes "1" to `cgroup.kill` under `dirfd` to atomically kill all tasks
 * in the cgroup. Returns 0 on success, -1 on error. */
int kira_cgroup_kill(int dirfd);

/* Reads member PIDs from `cgroup.procs` under `cg_dirfd` and inspects
 * `/proc/locks` for POSIX, FLOCK, or OFD locks held by any member PID.
 * Returns 1 if any member PID holds a lock, 0 if none, -1 on error. */
int kira_cgroup_has_proc_locks(int cg_dirfd);

/* Freezes (`freeze == true`) or thaws (`freeze == false`) the cgroup at `dirfd`.
 * When `freeze == true`, aborts with `-EBUSY` if `kira_cgroup_has_proc_locks`
 * reports an active lock. Otherwise writes "1"/"0" to `cgroup.freeze` and polls
 * `cgroup.events` (POLLPRI) until `frozen` matches or `timeout_ms` expires.
 * Returns 0 on success, `-EBUSY` on lock conflict, `-ETIMEDOUT` on timeout,
 * or negative errno / -1 on error. */
int kira_cgroup_freeze(int dirfd, bool freeze, uint32_t timeout_ms);

/* Writes decimal `bytes` to `memory.reclaim` under `dirfd`.
 * Returns 0 on success, -1 on error. */
int kira_cgroup_reclaim(int dirfd, uint64_t bytes);

#endif /* KIRA_CGROUP_H */
