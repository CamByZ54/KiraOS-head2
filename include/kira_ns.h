#ifndef KIRA_NS_H
#define KIRA_NS_H

#include "kira_hugepage.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define KIRA_NS_PATH_MAX       512
#define KIRA_NS_APP_ID_MAX     64
#define KIRA_NS_TARGET_MAX     64
#define KIRA_NS_MAX_SYMLINK_HOPS 16

/* Namespace type identifiers */
typedef enum {
    KIRA_NS_MNT  = 0,
    KIRA_NS_PID  = 1,
    KIRA_NS_NET  = 2,
    KIRA_NS_UTS  = 3,
    KIRA_NS_IPC  = 4,
    KIRA_NS_USER = 5,
    KIRA_NS_COUNT = 6
} kira_ns_type_t;

/* Bitmask flags for namespace isolation policies and diffing */
#define KIRA_NS_FLAG_MNT    (1U << KIRA_NS_MNT)
#define KIRA_NS_FLAG_PID    (1U << KIRA_NS_PID)
#define KIRA_NS_FLAG_NET    (1U << KIRA_NS_NET)
#define KIRA_NS_FLAG_UTS    (1U << KIRA_NS_UTS)
#define KIRA_NS_FLAG_IPC    (1U << KIRA_NS_IPC)
#define KIRA_NS_FLAG_USER   (1U << KIRA_NS_USER)
#define KIRA_NS_FLAG_CGROUP (1U << 6)

#define KIRA_NS_POLICY_STANDARD \
    (KIRA_NS_FLAG_MNT | KIRA_NS_FLAG_PID | KIRA_NS_FLAG_UTS | KIRA_NS_FLAG_IPC | KIRA_NS_FLAG_USER)

#define KIRA_NS_POLICY_STRICT \
    (KIRA_NS_POLICY_STANDARD | KIRA_NS_FLAG_NET)

#define KIRA_NS_POLICY_HARDENED \
    (KIRA_NS_POLICY_STRICT | KIRA_NS_FLAG_CGROUP)

/* Single Linux namespace entry (e.g., /proc/self/ns/mnt -> "mnt:[4026532219]") */
typedef struct {
    kira_ns_type_t type;
    bool           present;
    uint64_t       inode;
    char           target[KIRA_NS_TARGET_MAX];
} kira_ns_entry_t;

/* Snapshot of all 6 core namespaces for a process */
typedef struct {
    int32_t         pid;
    kira_ns_entry_t entries[KIRA_NS_COUNT];
    uint32_t        present_mask;
} kira_ns_snapshot_t;

/* Unprivileged user namespace availability report */
typedef struct {
    bool     has_unpriv_clone_sysctl;
    int32_t  unpriv_clone_val;         /* /proc/sys/kernel/unprivileged_userns_clone */
    bool     has_max_user_ns_sysctl;
    int64_t  max_user_namespaces;      /* /proc/sys/user/max_user_namespaces */
    bool     has_apparmor_restrict;
    int32_t  apparmor_restrict_val;    /* /proc/sys/kernel/apparmor_restrict_unprivileged_userns */
    bool     sysctl_allows_unpriv;     /* Derived from sysctl checks */
    bool     live_probe_attempted;
    bool     live_probe_succeeded;
    int32_t  live_probe_errno;
    uint64_t live_probe_new_inode;
    bool     available;                /* Final availability verdict */
} kira_ns_userns_status_t;

/* Per-app isolated sandbox jail descriptor */
typedef struct {
    char     app_id[KIRA_NS_APP_ID_MAX];
    char     base_dir[KIRA_NS_PATH_MAX];
    char     jail_dir[KIRA_NS_PATH_MAX];
    char     root_dir[KIRA_NS_PATH_MAX];
    char     data_dir[KIRA_NS_PATH_MAX];
    char     cache_dir[KIRA_NS_PATH_MAX];
    char     tmp_dir[KIRA_NS_PATH_MAX];
    char     run_dir[KIRA_NS_PATH_MAX];
    char     etc_dir[KIRA_NS_PATH_MAX];
    char     dev_dir[KIRA_NS_PATH_MAX];
    char     proc_dir[KIRA_NS_PATH_MAX];
    uint32_t policy_flags;
    uint32_t mapped_uid;
    uint32_t mapped_gid;
    bool     initialized;
} kira_ns_jail_t;

/* Returns the canonical procfs name for a namespace type ("mnt", "pid", etc.). */
const char *kira_ns_type_name(kira_ns_type_t type);

/* Parses a procfs namespace symlink target like "mnt:[4026532219]" into its
 * numeric inode. Returns 0 on success, -1 on invalid format. */
int kira_ns_parse_target_inode(const char *target,
                               const char *expected_prefix,
                               uint64_t *out_inode);

/* Inspects live /proc/self/ns/{mnt,pid,net,uts,ipc,user} inodes.
 * Returns 0 on success (at least one namespace read), -1 on error. */
int kira_ns_inspect_self(kira_ns_snapshot_t *out);

/* Inspects namespaces from a specific directory (e.g., "/proc/<pid>/ns" or a
 * synthetic test directory). pid is recorded in out->pid.
 * Returns 0 on success, -1 on error. */
int kira_ns_inspect_dir(const char *ns_dir, int32_t pid, kira_ns_snapshot_t *out);

/* Compares two namespace snapshots and returns a bitmask of KIRA_NS_FLAG_*
 * indicating which namespaces have different inodes (or presence). */
uint32_t kira_ns_diff(const kira_ns_snapshot_t *a, const kira_ns_snapshot_t *b);

/* Checks unprivileged user namespace availability via kernel sysctls under
 * /proc/sys and, if run_live_probe is true, performs an isolated fork() +
 * unshare(CLONE_NEWUSER) probe without mutating the caller process.
 * Returns 0 on success, -1 if out is NULL. */
int kira_ns_check_userns(kira_ns_userns_status_t *out, bool run_live_probe);

/* Checks unprivileged user namespace sysctls under a custom proc_sys_root
 * (for deterministic unit testing without live kernel probes).
 * Returns 0 on success, -1 on invalid arguments. */
int kira_ns_check_userns_from(const char *proc_sys_root,
                              kira_ns_userns_status_t *out);

/* Validates an app_id for sandbox jail creation.
 * Allowed: [A-Za-z0-9._-], length 1..(KIRA_NS_APP_ID_MAX-1), cannot start with '.',
 * cannot contain "..". Returns true if valid. */
bool kira_ns_validate_app_id(const char *app_id);

/* Creates an isolated per-app sandbox directory layout under base_dir:
 *   <base_dir>/<app_id>/
 *     manifest.env
 *     root/{data,cache,tmp,run,etc,dev,proc}
 * Returns 0 on success, -1 on error. */
int kira_ns_jail_create(const char *base_dir,
                        const char *app_id,
                        uint32_t policy_flags,
                        kira_ns_jail_t *out_jail);

/* Verifies that all required directories in a jail exist, are real directories
 * (not symlinks), and stay confined within jail->jail_dir.
 * Returns 0 if intact, -1 on any structural or confinement violation. */
int kira_ns_jail_verify(const kira_ns_jail_t *jail);

/* Resolves a virtual path inside the jail (relative or leading '/' treated as
 * relative to jail->root_dir) to a canonical host path strictly confined within
 * jail->root_dir. Rejects '..', symlink escapes, NUL/control characters, and
 * path truncation. Returns 0 on success, -1 if denied or invalid. */
int kira_ns_resolve_confined(const kira_ns_jail_t *jail,
                             const char *virtual_path,
                             char *out_host_path,
                             size_t out_size);

/* Opens a virtual path confined inside jail->root_dir component-by-component
 * with O_NOFOLLOW | O_CLOEXEC to prevent symlink races and traversal escapes.
 * Returns open fd (>= 0) on success, or -errno (< 0) on failure. */
int kira_ns_open_confined_nofollow(const kira_ns_jail_t *jail,
                                   const char *virtual_path,
                                   int open_flags,
                                   mode_t mode);

/* Checks whether a host path (existing or non-existing, resolving symlinks
 * along existing prefixes) lies strictly within jail_root (or equals it).
 * Returns true if confined, false otherwise. */
bool kira_ns_is_path_confined(const char *jail_root,
                              const char *candidate_host_path);

/* Recursively removes an app jail directory tree without following symlinks.
 * Returns 0 on success, -1 on error. */
int kira_ns_jail_destroy(kira_ns_jail_t *jail);

/* Formats a Linux /proc/<pid>/uid_map or gid_map mapping line:
 * "<inside_id> <outside_id> <length>\n".
 * Rejects length == 0 or uint32_t overflow (inside_id + length / outside_id + length).
 * Returns number of bytes written (excluding NUL), or -1 on error. */
int kira_ns_format_id_map(uint32_t inside_id,
                          uint32_t outside_id,
                          uint32_t length,
                          char *out_buf,
                          size_t out_size);

/* Formats a compact human-readable summary of a namespace snapshot.
 * Returns bytes written (excluding NUL), or -1 on error. */
int kira_ns_format_summary(const kira_ns_snapshot_t *snap,
                           char *out_buf,
                           size_t out_size);

/* Probes whether SYS_clone3 atomic cgroup placement (CLONE_INTO_CGROUP) is
 * available on the host kernel without spawning a child process.
 * Returns 1 if available, 0 if ENOSYS/EPERM/blocked. */
int kira_ns_probe_clone3_cgroup(void);

/* Spawns a child process via SYS_clone3 with optional atomic cgroup v2
 * placement (CLONE_INTO_CGROUP) and pidfd creation (CLONE_PIDFD).
 * When cg_fd >= 0, sets CLONE_INTO_CGROUP and args.cgroup = cg_fd.
 * When cg_fd == -1, spawns without CLONE_INTO_CGROUP.
 * Rejects cg_fd < -1, bad/non-directory cg_fd, or CSIGNAL bits in extra_flags.
 * Returns child PID (> 0) in parent, 0 in child, or -errno (< 0) on error. */
pid_t kira_ns_clone_into_cgroup(int cg_fd, uint64_t extra_flags, int *out_pidfd);


/* Fail-closed idmapped bind-mount request (beneath src_parent_dirfd) */
typedef struct {
    int         src_parent_dirfd;
    const char *src_relpath;
    int         dst_dirfd;
    int         target_pidfd;
    bool        read_only;
} kira_ns_idmap_req_t;

/* Performs a fail-closed idmapped bind-mount of src_relpath beneath
 * src_parent_dirfd onto dst_dirfd, mapped to target_pidfd's user namespace via
 * open_tree(OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC) + ioctl(PIDFD_GET_USER_NAMESPACE)
 * + mount_setattr(MOUNT_ATTR_IDMAP [| MOUNT_ATTR_RDONLY]) + move_mount().
 * Rejects NULL/negative fds/empty/absolute/'..' paths with -EINVAL or -EXDEV.
 * Degrades cleanly on EPERM/ENOSYS in unprivileged sandboxes with
 * *out_idmapped = false. Returns 0 on success, or -errno (< 0) on error. */
int kira_ns_mount_idmap_beneath(const kira_ns_idmap_req_t *req,
                                bool *out_idmapped);

/* Formats tmpfs mount options with noswap enforcement:
 *   "size=%zuM,mode=0700,nodev,nosuid,noexec,noswap"
 * Requires size_mb in [1, 4096]. Returns 0 on success, -EINVAL on invalid
 * arguments/bounds, or -ENOSPC if out_cap is too small. */
int kira_ns_format_tmpfs_noswap_opts(size_t size_mb,
                                     char *out_buf,
                                     size_t out_cap);

/* Runs idmap and tmpfs noswap self-tests covering fail-closed validation
 * rejections ('../', '/etc', negative dirfd) and hardening checks.
 * Returns 0 on success, -1 on failure. */
int kira_ns_w29_selftest(void);


/* Kira-MountArk kernel mount attach & tombstone swap flags */
#define KIRA_MOUNTARK_FLAG_NOSUID (1U << 0)
#define KIRA_MOUNTARK_FLAG_NODEV  (1U << 1)
#define KIRA_MOUNTARK_FLAG_NOEXEC (1U << 2)
#define KIRA_MOUNTARK_FLAG_RDONLY (1U << 3)

/* Validates a MountArk media slot name: strict [a-z0-9_-]{3,39},
 * rejecting '/', '.', '..', uppercase, whitespace, and control chars.
 * Returns 0 on valid name, or -EINVAL on rejection. */
int kira_ns_mountark_validate_slot_name(const char *slot_name);

/* Attaches a cloned detached mount tree (src_tree_fd) onto slot_name under
 * media_root_fd with locked nosuid/nodev/noexec (plus rdonly when requested
 * in locked_flags) via open_tree + mount_setattr + move_mount.
 * Degrades cleanly with -EPERM/-ENOSYS when unprivileged. */
int kira_ns_mountark_attach(int media_root_fd,
                            const char *slot_name,
                            uint32_t locked_flags,
                            int src_tree_fd);

/* Clones tombstone_tmpl_fd per eject via open_tree, attaches it beneath the
 * live mount at (target_dirfd, slot_name) via move_mount(MOVE_MOUNT_BENEATH),
 * and detaches the top mount via umount2(..., MNT_DETACH). */
int kira_ns_mountark_tombstone_swap(int tombstone_tmpl_fd,
                                    int target_dirfd,
                                    const char *slot_name);

/* Runs MountArk self-tests. Returns 0 on success, -1 on failure. */
int kira_ns_mountark_w30_selftest(void);


/* Namespace-escape risk findings bitmask (0-float INT8 scorer) */
#define KIRA_NS_RISK_NO_USERNS       (1U << 0)
#define KIRA_NS_RISK_NO_MNTNS        (1U << 1)
#define KIRA_NS_RISK_NO_PIDNS        (1U << 2)
#define KIRA_NS_RISK_NO_NETNS        (1U << 3)
#define KIRA_NS_RISK_NO_IPCNS        (1U << 4)
#define KIRA_NS_RISK_NO_UTSNS        (1U << 5)
#define KIRA_NS_RISK_NO_CGROUPNS     (1U << 6)
#define KIRA_NS_RISK_SETGROUPS_OPEN  (1U << 7)
#define KIRA_NS_RISK_IDMAP_UNSAFE    (1U << 8)
#define KIRA_NS_RISK_MOUNT_SHARED    (1U << 9)
#define KIRA_NS_RISK_NO_PIVOT_ROOT   (1U << 10)
#define KIRA_NS_RISK_NO_NO_NEW_PRIVS (1U << 11)
#define KIRA_NS_RISK_HOST_PROC_RW    (1U << 12)
#define KIRA_NS_RISK_CAPS_RETAINED   (1U << 13)

/* Hardening posture profile for 0-float INT8 namespace-escape risk scoring */
typedef struct {
    uint32_t isolated_ns_mask;       /* Bitmask of KIRA_NS_FLAG_* isolated */
    bool     setgroups_denied;       /* /proc/<pid>/setgroups == "deny" */
    bool     id_map_overflow_safe;   /* Non-root outside IDs & no u32 wrap */
    bool     mount_private_rec;      /* MS_REC | MS_PRIVATE applied */
    bool     pivot_root_active;      /* pivot_root + old_root MNT_DETACH */
    bool     seccomp_active;         /* Seccomp syscall filter active */
    bool     no_new_privs;           /* PR_SET_NO_NEW_PRIVS enabled */
    bool     host_proc_or_sys_rw;    /* Host /proc or /sys writable */
    uint8_t  cap_bounding_remaining; /* Remaining bounding caps (0..64) */
} kira_ns_risk_profile_t;

/* Unshares the caller into the requested KIRA_NS_FLAG_* namespaces
 * (user/mnt/pid/net/uts/ipc/cgroup). Rejects 0 or unknown bits with -EINVAL.
 * Returns 0 on success or -errno (< 0) on failure. */
int kira_ns_unshare_isolated(uint32_t ns_flags);

/* Writes /proc/<pid>/setgroups ("deny" first when deny_setgroups is true),
 * uid_map, and gid_map under proc_pid_dir (e.g. "/proc/self") with O_NOFOLLOW
 * and uint32_t overflow validation. Returns 0 on success or -errno (< 0). */
int kira_ns_write_id_maps_at(const char *proc_pid_dir,
                             uint32_t inside_uid,
                             uint32_t outside_uid,
                             uint32_t uid_len,
                             uint32_t inside_gid,
                             uint32_t outside_gid,
                             uint32_t gid_len,
                             bool deny_setgroups);

/* Hardens mount namespace isolation by remounting "/" as MS_REC | MS_PRIVATE,
 * bind-mounting new_root onto itself, and pivoting root via
 * pivot_root(".", put_old_rel) + umount2(put_old_rel, MNT_DETACH).
 * Uses O_NOFOLLOW + fchdir to prevent symlink races.
 * Rejects invalid/unsafe paths with -EINVAL or -EXDEV; returns -errno on failure. */
int kira_ns_harden_mount_ns(const char *new_root, const char *put_old_rel);

/* Configures UTS namespace hostname and optional domainname.
 * Returns 0 on success or -errno (< 0) on invalid input/failure. */
int kira_ns_setup_uts(const char *hostname, const char *domainname);

/* Brings up the loopback ("lo") interface in an isolated network namespace.
 * Returns 0 on success or -errno (< 0) on failure. */
int kira_ns_setup_net_loopback(void);

/* Mounts a private procfs instance at proc_mountpoint with MS_NOSUID|MS_NODEV|MS_NOEXEC.
 * Validates proc_mountpoint with O_NOFOLLOW. Returns 0 or -errno (< 0). */
int kira_ns_setup_pid_proc(const char *proc_mountpoint);

/* Configuration for full namespace isolation setup inside a sandboxed process. */
typedef struct {
    uint32_t    ns_flags;
    uint32_t    inside_uid;
    uint32_t    outside_uid;
    uint32_t    uid_len;
    uint32_t    inside_gid;
    uint32_t    outside_gid;
    uint32_t    gid_len;
    bool        deny_setgroups;
    const char *hostname;
    const char *domainname;
    const char *new_root;
    const char *put_old_rel;
    bool        bring_up_loopback;
    bool        mount_proc;
    bool        enable_no_new_privs;
} kira_ns_isolation_cfg_t;

/* Applies complete Linux namespace isolation (userns/id_map/setgroups, utsns,
 * netns loopback, mountns MS_REC|MS_PRIVATE + pivot_root, and NO_NEW_PRIVS).
 * Returns 0 on success or -errno (< 0) on failure. */
int kira_ns_setup_isolation(const kira_ns_isolation_cfg_t *cfg);

/* Parsed /proc/self/mountinfo entry stored inside 2 MiB MADV_HUGEPAGE arena. */
typedef struct {
    int32_t  mount_id;
    int32_t  parent_id;
    uint32_t dev_major;
    uint32_t dev_minor;
    char     mount_point[KIRA_NS_PATH_MAX];
    char     fs_type[64];
    bool     is_shared;
    bool     is_private;
    bool     is_slave;
    bool     is_unbindable;
    bool     is_read_only;
} kira_ns_mount_entry_t;

/* 2 MiB MADV_HUGEPAGE-backed mount table arena (unbounded capacity >= 2 MiB). */
typedef struct {
    kira_huge_buf_t        arena;
    kira_ns_mount_entry_t *entries;
    size_t                 capacity;
    size_t                 count;
    size_t                 shared_count;
    size_t                 private_count;
    bool                   initialized;
} kira_ns_mount_table_t;

/* 2 MiB MADV_HUGEPAGE-backed namespace snapshot arena (unbounded capacity >= 2 MiB). */
typedef struct {
    kira_huge_buf_t     arena;
    kira_ns_snapshot_t *snapshots;
    size_t              capacity;
    size_t              count;
    bool                initialized;
} kira_ns_snapshot_arena_t;

/* Allocates a mount table backed by a >= 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap).
 * Returns 0 on success or -errno (< 0) on invalid input/allocation failure. */
int kira_ns_mount_table_alloc(size_t min_entries, kira_ns_mount_table_t *out);

/* Parses mountinfo_path (e.g. "/proc/self/mountinfo") into table using bounded
 * line reads and O_NOFOLLOW. Returns 0 on success or -errno (< 0) on failure. */
int kira_ns_mount_table_parse(kira_ns_mount_table_t *table,
                              const char *mountinfo_path);

/* Releases a mount table's MADV_HUGEPAGE arena and resets metadata. */
void kira_ns_mount_table_free(kira_ns_mount_table_t *table);

/* Allocates a namespace snapshot arena backed by >= 2 MiB MADV_HUGEPAGE memory.
 * Returns 0 on success or -errno (< 0) on failure. */
int kira_ns_snapshot_arena_alloc(size_t min_snapshots,
                                 kira_ns_snapshot_arena_t *out);

/* Releases a namespace snapshot arena's MADV_HUGEPAGE backing. */
void kira_ns_snapshot_arena_free(kira_ns_snapshot_arena_t *arena);

/* Active Linux Security Module (LSM) bitmask flags */
#define KIRA_LSM_CAPABILITY (1U << 0)
#define KIRA_LSM_APPARMOR   (1U << 1)
#define KIRA_LSM_SELINUX    (1U << 2)
#define KIRA_LSM_YAMA       (1U << 3)
#define KIRA_LSM_LOCKDOWN   (1U << 4)
#define KIRA_LSM_LANDLOCK   (1U << 5)

/* 0-float INT8 LSM/namespace anomaly guard finding flags */
#define KIRA_NS_ANOMALY_NO_LSM          (1U << 0)
#define KIRA_NS_ANOMALY_NO_SANDBOX_LSM  (1U << 1)
#define KIRA_NS_ANOMALY_SECCOMP_OFF     (1U << 2)
#define KIRA_NS_ANOMALY_NO_NEW_PRIVS    (1U << 3)
#define KIRA_NS_ANOMALY_SHARED_MOUNT    (1U << 4)
#define KIRA_NS_ANOMALY_SETGROUPS_OPEN  (1U << 5)
#define KIRA_NS_ANOMALY_UNISOLATED_NS   (1U << 6)
#define KIRA_NS_ANOMALY_HOST_PROC_RW    (1U << 7)
#define KIRA_NS_ANOMALY_IDMAP_UNSAFE    (1U << 8)
#define KIRA_NS_ANOMALY_CAPS_RETAINED   (1U << 9)

typedef enum {
    KIRA_NS_GUARD_ALLOW = 0,
    KIRA_NS_GUARD_WARN  = 1,
    KIRA_NS_GUARD_DENY  = 2
} kira_ns_guard_verdict_t;

typedef struct {
    uint32_t active_lsm_mask;
    uint8_t  seccomp_mode;    /* 0 = disabled, 1 = strict, 2 = filter */
    bool     no_new_privs;
    bool     parsed_lsm;
    bool     parsed_status;
} kira_ns_lsm_status_t;

/* Probes active LSMs (e.g. "/sys/kernel/security/lsm") and process security
 * posture (e.g. "/proc/self/status") using O_NOFOLLOW. Returns 0 or -errno. */
int kira_ns_probe_lsm_status(const char *lsm_path,
                             const char *proc_status_path,
                             kira_ns_lsm_status_t *out);

/* Evaluates LSM, seccomp, namespace, and optional mount-table posture with
 * 0-float INT8 arithmetic. Returns KIRA_NS_GUARD_DENY on NULL inputs or when
 * score >= deny_threshold. */
kira_ns_guard_verdict_t kira_ns_lsm_anomaly_guard_i8(
    const kira_ns_lsm_status_t *lsm,
    const kira_ns_risk_profile_t *profile,
    const kira_ns_mount_table_t *mounts,
    int8_t deny_threshold,
    int8_t *out_anomaly_score,
    uint32_t *out_anomaly_mask);

/* Computes a 0-float INT8 namespace-escape risk score in [0, 100]
 * (0 = maximally hardened, 100 = unisolated). Returns -1 if profile is NULL. */
int8_t kira_ns_score_escape_risk_i8(const kira_ns_risk_profile_t *profile,
                                    uint32_t *out_findings_mask);

/* Convenience 0-float INT8 scorer comparing host_snap vs target_snap plus
 * cgroup/pivot/setgroups posture. Returns [0, 100] or -1 on NULL inputs. */
int8_t kira_ns_score_snapshot_risk_i8(const kira_ns_snapshot_t *host_snap,
                                      const kira_ns_snapshot_t *target_snap,
                                      bool cgroup_isolated,
                                      bool pivot_active,
                                      bool setgroups_denied);

/* Runs hardening self-tests (id_map overflow/setgroups ordering, mount/pivot
 * validation, 2 MiB MADV_HUGEPAGE arenas, UTS/NET/PID/IPC guards, and
 * 0-float INT8 LSM/namespace anomaly guard). Returns 0 on success, -1 on failure. */
int kira_ns_hardening_selftest(void);

#endif /* KIRA_NS_H */
