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

/* Returns the canonical procfs name for a namespace type ("mnt", "pid", etc.).
 *
 * Contract:
 *   requires:   Any kira_ns_type_t value.
 *   ensures:    Returns static NUL-terminated string ("unknown" if out of range).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup.
 */
const char *kira_ns_type_name(kira_ns_type_t type);

/* Parses a procfs namespace symlink target like "mnt:[4026532219]" into its
 * numeric inode. Returns 0 on success, -1 on invalid format.
 *
 * Contract:
 *   requires:   target/out_inode NULL-checked; expected_prefix == NULL || NUL-terminated.
 *   ensures:    Rejects overflow, trailing garbage, and prefix mismatch; writes *out_inode on 0.
 *   terminates: Always terminates in O(strlen(target)) time.
 *   effects:    Mutates *out_inode on 0.
 */
int kira_ns_parse_target_inode(const char *target,
                               const char *expected_prefix,
                               uint64_t *out_inode);

/* Inspects live /proc/self/ns/{mnt,pid,net,uts,ipc,user} inodes.
 * Returns 0 on success (at least one namespace read), -1 on error.
 *
 * Contract:
 *   requires:   out NULL-checked.
 *   ensures:    Populates *out from /proc/self/ns; returns 0 if >= 1 ns read, else -1.
 *   terminates: Always terminates in O(KIRA_NS_TYPE_COUNT) syscalls.
 *   effects:    Reads /proc/self/ns symlinks and writes *out.
 */
int kira_ns_inspect_self(kira_ns_snapshot_t *out);

/* Inspects namespaces from a specific directory (e.g., "/proc/<pid>/ns" or a
 * synthetic test directory). pid is recorded in out->pid.
 * Returns 0 on success, -1 on error.
 *
 * Contract:
 *   requires:   ns_dir/out NULL-checked.
 *   ensures:    Rejects control chars and '..' in ns_dir; parses inodes into *out.
 *   terminates: Always terminates in O(KIRA_NS_TYPE_COUNT) syscalls.
 *   effects:    Reads symlinks under ns_dir and writes *out.
 */
int kira_ns_inspect_dir(const char *ns_dir, int32_t pid, kira_ns_snapshot_t *out);

/* Compares two namespace snapshots and returns a bitmask of KIRA_NS_FLAG_*
 * indicating which namespaces have different inodes (or presence).
 *
 * Contract:
 *   requires:   a/b NULL-checked.
 *   ensures:    Returns KIRA_NS_FLAG_* bitmask of differing namespaces (0 if NULL).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only comparison.
 */
uint32_t kira_ns_diff(const kira_ns_snapshot_t *a, const kira_ns_snapshot_t *b);

/* Checks unprivileged user namespace availability via kernel sysctls under
 * /proc/sys and, if run_live_probe is true, performs an isolated fork() +
 * unshare(CLONE_NEWUSER) probe without mutating the caller process.
 * Returns 0 on success, -1 if out is NULL.
 *
 * Contract:
 *   requires:   out NULL-checked.
 *   ensures:    Populates *out from /proc/sys and optional forked probe; returns 0 or -1.
 *   terminates: Always terminates (bounded sysctl reads + waitpid on probe child).
 *   effects:    Reads /proc/sys; optionally forks/reaps probe child; writes *out.
 */
int kira_ns_check_userns(kira_ns_userns_status_t *out, bool run_live_probe);

/* Checks unprivileged user namespace sysctls under a custom proc_sys_root
 * (for deterministic unit testing without live kernel probes).
 * Returns 0 on success, -1 on invalid arguments.
 *
 * Contract:
 *   requires:   proc_sys_root/out NULL-checked.
 *   ensures:    Reads userns sysctl files under proc_sys_root into *out.
 *   terminates: Always terminates in O(1) bounded reads.
 *   effects:    Reads sysctl files under proc_sys_root and writes *out.
 */
int kira_ns_check_userns_from(const char *proc_sys_root,
                              kira_ns_userns_status_t *out);

/* Validates an app_id for sandbox jail creation.
 * Allowed: [A-Za-z0-9._-], length 1..(KIRA_NS_APP_ID_MAX-1), cannot start with '.',
 * cannot contain "..". Returns true if valid.
 *
 * Contract:
 *   requires:   app_id == NULL || NUL-terminated.
 *   ensures:    Returns true iff app_id satisfies strict sandbox identifier rules.
 *   terminates: Always terminates in O(KIRA_NS_APP_ID_MAX) time.
 *   effects:    Pure read-only validation.
 */
bool kira_ns_validate_app_id(const char *app_id);

/* Creates an isolated per-app sandbox directory layout under base_dir:
 *   <base_dir>/<app_id>/
 *     manifest.env
 *     root/{data,cache,tmp,run,etc,dev,proc}
 * Returns 0 on success, -1 on error.
 *
 * Contract:
 *   requires:   base_dir/app_id/out_jail NULL-checked.
 *   ensures:    Validates app_id and base_dir, creates non-symlink jail tree, writes *out_jail.
 *   terminates: Always terminates in O(1) directory/file creations.
 *   effects:    Creates directories/manifest.env on disk and mutates *out_jail.
 */
int kira_ns_jail_create(const char *base_dir,
                        const char *app_id,
                        uint32_t policy_flags,
                        kira_ns_jail_t *out_jail);

/* Verifies that all required directories in a jail exist, are real directories
 * (not symlinks), and stay confined within jail->jail_dir.
 * Returns 0 if intact, -1 on any structural or confinement violation.
 *
 * Contract:
 *   requires:   jail NULL-checked.
 *   ensures:    Returns 0 iff jail dirs exist, are non-symlink dirs, and stay confined.
 *   terminates: Always terminates in O(1) lstat checks.
 *   effects:    Read-only filesystem lstat/readlink syscalls.
 */
int kira_ns_jail_verify(const kira_ns_jail_t *jail);

/* Resolves a virtual path inside the jail (relative or leading '/' treated as
 * relative to jail->root_dir) to a canonical host path strictly confined within
 * jail->root_dir. Rejects '..', symlink escapes, NUL/control characters, and
 * path truncation. Returns 0 on success, -1 if denied or invalid.
 *
 * Contract:
 *   requires:   jail/virtual_path/out_host_path NULL-checked; out_size >= 2.
 *   ensures:    Rejects control chars, '..' above root, and symlink escapes; writes canonical path.
 *   terminates: Always terminates bounded by path length and symlink hop limit.
 *   effects:    Read-only lstat/readlink syscalls; writes out_host_path on 0.
 */
int kira_ns_resolve_confined(const kira_ns_jail_t *jail,
                             const char *virtual_path,
                             char *out_host_path,
                             size_t out_size);

/* Opens a virtual path confined inside jail->root_dir component-by-component
 * with O_NOFOLLOW | O_CLOEXEC to prevent symlink races and traversal escapes.
 * Returns open fd (>= 0) on success, or -errno (< 0) on failure.
 *
 * Contract:
 *   requires:   jail/virtual_path NULL-checked.
 *   ensures:    Walks path segments with openat(..., O_NOFOLLOW | O_CLOEXEC); returns fd or -errno.
 *   terminates: Always terminates bounded by path components.
 *   effects:    Opens file descriptor under jail->root_dir on success.
 */
int kira_ns_open_confined_nofollow(const kira_ns_jail_t *jail,
                                   const char *virtual_path,
                                   int open_flags,
                                   mode_t mode);

/* Checks whether a host path (existing or non-existing, resolving symlinks
 * along existing prefixes) lies strictly within jail_root (or equals it).
 * Returns true if confined, false otherwise.
 *
 * Contract:
 *   requires:   jail_root/candidate_host_path NULL-checked.
 *   ensures:    Returns true iff canonical candidate lies within canonical jail_root.
 *   terminates: Always terminates bounded by path length and symlink hop limit.
 *   effects:    Read-only lstat/readlink syscalls.
 */
bool kira_ns_is_path_confined(const char *jail_root,
                              const char *candidate_host_path);

/* Recursively removes an app jail directory tree without following symlinks.
 * Returns 0 on success, -1 on error.
 *
 * Contract:
 *   requires:   jail NULL-checked.
 *   ensures:    Unlinks jail tree without following symlinks and zeroes *jail on 0.
 *   terminates: Always terminates bounded by directory tree entries.
 *   effects:    Removes jail files/directories on disk and mutates *jail.
 */
int kira_ns_jail_destroy(kira_ns_jail_t *jail);

/* Formats a Linux /proc/<pid>/uid_map or gid_map mapping line:
 * "<inside_id> <outside_id> <length>\n".
 * Rejects length == 0 or uint32_t overflow (inside_id + length / outside_id + length).
 * Returns number of bytes written (excluding NUL), or -1 on error.
 *
 * Contract:
 *   requires:   out_buf NULL-checked; out_size > 0.
 *   ensures:    Rejects length == 0 or uint32_t wraparound; writes formatted line on >= 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates out_buf[0..out_size-1].
 */
int kira_ns_format_id_map(uint32_t inside_id,
                          uint32_t outside_id,
                          uint32_t length,
                          char *out_buf,
                          size_t out_size);

/* Formats a compact human-readable summary of a namespace snapshot.
 * Returns bytes written (excluding NUL), or -1 on error.
 *
 * Contract:
 *   requires:   snap/out_buf NULL-checked; out_size > 0.
 *   ensures:    Writes NUL-terminated summary into out_buf within out_size.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates out_buf[0..out_size-1].
 */
int kira_ns_format_summary(const kira_ns_snapshot_t *snap,
                           char *out_buf,
                           size_t out_size);

/* Probes whether SYS_clone3 atomic cgroup placement (CLONE_INTO_CGROUP) is
 * available on the host kernel without spawning a child process.
 * Returns 1 if available, 0 if ENOSYS/EPERM/blocked.
 *
 * Contract:
 *   requires:   true.
 *   ensures:    Returns 1 if clone3 CLONE_INTO_CGROUP is supported, else 0.
 *   terminates: Always terminates in O(1) syscall.
 *   effects:    Read-only clone3 probe (no child spawned).
 */
int kira_ns_probe_clone3_cgroup(void);

/* Spawns a child process via SYS_clone3 with optional atomic cgroup v2
 * placement (CLONE_INTO_CGROUP) and pidfd creation (CLONE_PIDFD).
 * When cg_fd >= 0, sets CLONE_INTO_CGROUP and args.cgroup = cg_fd.
 * When cg_fd == -1, spawns without CLONE_INTO_CGROUP.
 * Rejects cg_fd < -1, bad/non-directory cg_fd, or CSIGNAL bits in extra_flags.
 * Returns child PID (> 0) in parent, 0 in child, or -errno (< 0) on error.
 *
 * Contract:
 *   requires:   cg_fd >= -1; out_pidfd == NULL || writable.
 *   ensures:    Validates cg_fd and extra_flags before clone3; returns child PID, 0, or -errno.
 *   terminates: Always terminates in O(1) syscall.
 *   effects:    Spawns child process on success and optionally writes *out_pidfd.
 */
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
 * *out_idmapped = false. Returns 0 on success, or -errno (< 0) on error.
 *
 * Contract:
 *   requires:   req NULL-checked; out_idmapped == NULL || writable.
 *   ensures:    Rejects traversal/invalid fds fail-closed; sets *out_idmapped on completion.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Performs mount-API syscalls and mutates optional *out_idmapped.
 */
int kira_ns_mount_idmap_beneath(const kira_ns_idmap_req_t *req,
                                bool *out_idmapped);

/* Formats tmpfs mount options with noswap enforcement:
 *   "size=%zuM,mode=0700,nodev,nosuid,noexec,noswap"
 * Requires size_mb in [1, 4096]. Returns 0 on success, -EINVAL on invalid
 * arguments/bounds, or -ENOSPC if out_cap is too small.
 *
 * Contract:
 *   requires:   out_buf NULL-checked; size_mb in [1, 4096].
 *   ensures:    Writes NUL-terminated noswap tmpfs options on 0; else -EINVAL/-ENOSPC.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates out_buf[0..out_cap-1].
 */
int kira_ns_format_tmpfs_noswap_opts(size_t size_mb,
                                     char *out_buf,
                                     size_t out_cap);

/* Runs idmap and tmpfs noswap self-tests covering fail-closed validation
 * rejections ('../', '/etc', negative dirfd) and hardening checks.
 * Returns 0 on success, -1 on failure.
 *
 * Contract:
 *   requires:   true.
 *   ensures:    Returns 0 iff all idmap/tmpfs hardening self-tests pass.
 *   terminates: Always terminates in fixed finite steps.
 *   effects:    Runs in-process validation checks.
 */
int kira_ns_w29_selftest(void);


/* Kira-MountArk kernel mount attach & tombstone swap flags */
#define KIRA_MOUNTARK_FLAG_NOSUID (1U << 0)
#define KIRA_MOUNTARK_FLAG_NODEV  (1U << 1)
#define KIRA_MOUNTARK_FLAG_NOEXEC (1U << 2)
#define KIRA_MOUNTARK_FLAG_RDONLY (1U << 3)

/* Validates a MountArk media slot name: strict [a-z0-9_-]{3,39},
 * rejecting '/', '.', '..', uppercase, whitespace, and control chars.
 * Returns 0 on valid name, or -EINVAL on rejection.
 *
 * Contract:
 *   requires:   slot_name == NULL || NUL-terminated.
 *   ensures:    Returns 0 iff slot_name matches [a-z0-9_-]{3,39}; else -EINVAL.
 *   terminates: Always terminates in O(1) bounded time (<= 40 chars).
 *   effects:    Pure read-only validation.
 */
int kira_ns_mountark_validate_slot_name(const char *slot_name);

/* Attaches a cloned detached mount tree (src_tree_fd) onto slot_name under
 * media_root_fd with locked nosuid/nodev/noexec (plus rdonly when requested
 * in locked_flags) via open_tree + mount_setattr + move_mount.
 * Degrades cleanly with -EPERM/-ENOSYS when unprivileged.
 *
 * Contract:
 *   requires:   media_root_fd >= 0, src_tree_fd >= 0, valid slot_name.
 *   ensures:    Validates slot_name and flags before mount syscalls; returns 0 or -errno.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Performs open_tree/mount_setattr/move_mount syscalls.
 */
int kira_ns_mountark_attach(int media_root_fd,
                            const char *slot_name,
                            uint32_t locked_flags,
                            int src_tree_fd);

/* Clones tombstone_tmpl_fd per eject via open_tree, attaches it beneath the
 * live mount at (target_dirfd, slot_name) via move_mount(MOVE_MOUNT_BENEATH),
 * and detaches the top mount via umount2(..., MNT_DETACH).
 *
 * Contract:
 *   requires:   tombstone_tmpl_fd >= 0, target_dirfd >= 0, valid slot_name.
 *   ensures:    Validates slot_name and fds before mount swap; returns 0 or -errno.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Performs open_tree/move_mount/umount2 syscalls.
 */
int kira_ns_mountark_tombstone_swap(int tombstone_tmpl_fd,
                                    int target_dirfd,
                                    const char *slot_name);

/* Runs MountArk self-tests. Returns 0 on success, -1 on failure.
 *
 * Contract:
 *   requires:   true.
 *   ensures:    Returns 0 iff all MountArk validation checks pass.
 *   terminates: Always terminates in fixed finite steps.
 *   effects:    Runs in-process validation checks.
 */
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

/*
 * Contract: kira_ns_unshare_isolated
 *   requires:   ns_flags != 0 and contains only valid KIRA_NS_FLAG_* bits.
 *   ensures:    unshares requested Linux namespaces; returns 0 or -errno (< 0).
 *   terminates: always (O(1) syscall).
 *   effects:    disassociates caller from requested kernel namespaces on 0.
 */
int kira_ns_unshare_isolated(uint32_t ns_flags);

/*
 * Contract: kira_ns_write_id_maps_at
 *   requires:   proc_pid_dir != NULL && proc_pid_dir[0] == '/', uid_len > 0, gid_len > 0,
 *               no uint32_t overflow in inside/outside ID ranges.
 *   ensures:    writes "deny\n" to setgroups BEFORE gid_map when deny_setgroups is true;
 *               writes uid_map and gid_map via O_NOFOLLOW; returns 0 or -errno (< 0).
 *   terminates: always (O(1) bounded file writes).
 *   effects:    writes setgroups, uid_map, and gid_map under proc_pid_dir.
 */
int kira_ns_write_id_maps_at(const char *proc_pid_dir,
                             uint32_t inside_uid,
                             uint32_t outside_uid,
                             uint32_t uid_len,
                             uint32_t inside_gid,
                             uint32_t outside_gid,
                             uint32_t gid_len,
                             bool deny_setgroups);

/*
 * Contract: kira_ns_harden_mount_ns
 *   requires:   new_root != NULL (canonicalizes != "/"), put_old_rel != NULL (safe relpath, not ".").
 *   ensures:    remounts "/" MS_REC|MS_PRIVATE, bind-mounts new_root, validates put_old_rel via O_NOFOLLOW,
 *               pivots root, chdir("/"), and detaches old root via MNT_DETACH; returns 0 or -errno.
 *   terminates: always (bounded path walk + O(1) syscalls).
 *   effects:    mutates caller mount namespace and current working directory.
 */
int kira_ns_harden_mount_ns(const char *new_root, const char *put_old_rel);

/*
 * Contract: kira_ns_setup_uts
 *   requires:   hostname != NULL (valid 1..64 char UTS identifier); domainname == NULL or valid.
 *   ensures:    updates UTS hostname (and domainname if provided); returns 0 or -errno (< 0).
 *   terminates: always (O(1) syscalls).
 *   effects:    mutates caller UTS namespace hostname/domainname on 0.
 */
int kira_ns_setup_uts(const char *hostname, const char *domainname);

/*
 * Contract: kira_ns_setup_net_loopback
 *   requires:   caller is inside an isolated network namespace (CLONE_NEWNET).
 *   ensures:    brings up "lo" interface with IFF_UP|IFF_RUNNING; returns 0 or -errno (< 0).
 *   terminates: always (O(1) socket/ioctl syscalls).
 *   effects:    mutates "lo" interface flags in current network namespace.
 */
int kira_ns_setup_net_loopback(void);

/*
 * Contract: kira_ns_setup_pid_proc
 *   requires:   proc_mountpoint != NULL (abs, != "/", no "..", real directory via O_NOFOLLOW).
 *   ensures:    mounts private procfs with MS_NOSUID|MS_NODEV|MS_NOEXEC; returns 0 or -errno (< 0).
 *   terminates: always (O(1) syscalls).
 *   effects:    mounts procfs in caller mount namespace.
 */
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

/*
 * Contract: kira_ns_setup_isolation
 *   requires:   cfg != NULL, valid ns_flags, non-overflowing uid/gid maps, valid UTS/root paths.
 *   ensures:    validates all parameters fail-closed before unshare, then applies user/uts/net/mnt/proc
 *               isolation and PR_SET_NO_NEW_PRIVS; returns 0 or -errno (< 0).
 *   terminates: always (bounded O(1) syscalls).
 *   effects:    isolates caller process namespaces, mounts, hostname, and privileges on 0.
 */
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

/*
 * Contract: kira_ns_mount_table_alloc
 *   requires:   out != NULL && min_entries > 0.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier (no 4 MiB cap);
 *               sets out->initialized = true and out->capacity >= min_entries on 0; else -errno.
 *   terminates: always (O(1) mmap/madvise).
 *   effects:    allocates hugepage-advised virtual memory and writes *out.
 */
int kira_ns_mount_table_alloc(size_t min_entries, kira_ns_mount_table_t *out);

/*
 * Contract: kira_ns_mount_table_parse
 *   requires:   table != NULL && table->initialized && mountinfo_path != NULL && mountinfo_path[0] == '/'.
 *   ensures:    opens mountinfo_path with O_NOFOLLOW, verifies regular file, parses up to capacity
 *               with bounded stack (< 2 KiB); returns 0 or -errno (< 0).
 *   terminates: always (bounded by EOF or table->capacity).
 *   effects:    reads mountinfo_path and writes table->entries.
 */
int kira_ns_mount_table_parse(kira_ns_mount_table_t *table,
                              const char *mountinfo_path);

/*
 * Contract: kira_ns_mount_table_free
 *   requires:   table == NULL or valid pointer.
 *   ensures:    releases MADV_HUGEPAGE arena and zeroes table metadata.
 *   terminates: always (O(1)).
 *   effects:    unmaps/frees arena and resets *table.
 */
void kira_ns_mount_table_free(kira_ns_mount_table_t *table);

/*
 * Contract: kira_ns_snapshot_arena_alloc
 *   requires:   out != NULL && min_snapshots > 0.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE arena for snapshots (no 4 MiB cap); returns 0 or -errno.
 *   terminates: always (O(1)).
 *   effects:    allocates hugepage-advised virtual memory and writes *out.
 */
int kira_ns_snapshot_arena_alloc(size_t min_snapshots,
                                 kira_ns_snapshot_arena_t *out);

/*
 * Contract: kira_ns_snapshot_arena_free
 *   requires:   arena == NULL or valid pointer.
 *   ensures:    releases MADV_HUGEPAGE arena and zeroes metadata.
 *   terminates: always (O(1)).
 *   effects:    unmaps/frees arena and resets *arena.
 */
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

/*
 * Contract: kira_ns_probe_lsm_status
 *   requires:   lsm_path != NULL, proc_status_path != NULL, out != NULL (abs paths, no "..").
 *   ensures:    reads active LSMs and Seccomp/NoNewPrivs with O_NOFOLLOW; returns 0 or -errno (< 0).
 *   terminates: always (bounded line reads).
 *   effects:    reads lsm_path and proc_status_path; writes *out.
 */
int kira_ns_probe_lsm_status(const char *lsm_path,
                             const char *proc_status_path,
                             kira_ns_lsm_status_t *out);

/*
 * Contract: kira_ns_lsm_anomaly_guard_i8
 *   requires:   deny_threshold in [1, 100]; lsm != NULL && profile != NULL for ALLOW/WARN.
 *   ensures:    computes 0-float INT8 anomaly score in [0, 100]; fails closed with KIRA_NS_GUARD_DENY
 *               on NULL inputs, invalid threshold, or score >= deny_threshold.
 *   terminates: always (O(1) integer arithmetic).
 *   effects:    writes *out_anomaly_score and *out_anomaly_mask if non-NULL.
 */
kira_ns_guard_verdict_t kira_ns_lsm_anomaly_guard_i8(
    const kira_ns_lsm_status_t *lsm,
    const kira_ns_risk_profile_t *profile,
    const kira_ns_mount_table_t *mounts,
    int8_t deny_threshold,
    int8_t *out_anomaly_score,
    uint32_t *out_anomaly_mask);

/*
 * Contract: kira_ns_score_escape_risk_i8
 *   requires:   profile != NULL (or returns -1).
 *   ensures:    computes 0-float INT8 risk score in [0, 100] and sets *out_findings_mask if non-NULL.
 *   terminates: always (O(1)).
 *   effects:    writes *out_findings_mask if non-NULL.
 */
int8_t kira_ns_score_escape_risk_i8(const kira_ns_risk_profile_t *profile,
                                    uint32_t *out_findings_mask);

/*
 * Contract: kira_ns_score_snapshot_risk_i8
 *   requires:   host_snap != NULL && target_snap != NULL (or returns -1).
 *   ensures:    computes 0-float INT8 risk score in [0, 100] from namespace diff and posture flags.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
int8_t kira_ns_score_snapshot_risk_i8(const kira_ns_snapshot_t *host_snap,
                                      const kira_ns_snapshot_t *target_snap,
                                      bool cgroup_isolated,
                                      bool pivot_active,
                                      bool setgroups_denied);

/*
 * Contract: kira_ns_hardening_selftest
 *   requires:   true.
 *   ensures:    verifies id_map overflow/setgroups ordering, pivot_root/mount-table validation,
 *               2 MiB MADV_HUGEPAGE arenas, and 0-float INT8 LSM anomaly guard; returns 0 or -1.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates/removes temp test files in /tmp and allocates/frees 2 MiB MADV_HUGEPAGE arenas.
 */
int kira_ns_hardening_selftest(void);

#endif /* KIRA_NS_H */
