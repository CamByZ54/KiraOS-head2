#ifndef KIRA_FS_H
#define KIRA_FS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_FS_MAX_VOLUMES  64
#define KIRA_FS_DEV_MAX      256
#define KIRA_FS_PATH_MAX     1024
#define KIRA_FS_NAME_MAX     256
#define KIRA_FS_FSTYPE_MAX   64

#define KIRA_FS_OK             0
#define KIRA_FS_ERR_INVALID   -1
#define KIRA_FS_ERR_TRAVERSAL -2
#define KIRA_FS_ERR_OVERFLOW  -3
#define KIRA_FS_ERR_IO        -4
#define KIRA_FS_ERR_NOMEM     -5

#define KIRA_QUOTA_MIN_MB                   1u
#define KIRA_QUOTA_MAX_MB                   65536u
#define KIRA_QUOTA_MIN_INODES               64u
#define KIRA_QUOTA_MAX_INODES               1048576u
#define KIRA_QUOTA_DEFAULT_MIN_ROOT_FREE_PCT 5u

typedef enum {
    KIRA_FS_TYPE_UNKNOWN = 0,
    KIRA_FS_TYPE_DIR,
    KIRA_FS_TYPE_FILE,
    KIRA_FS_TYPE_SYMLINK,
    KIRA_FS_TYPE_FIFO,
    KIRA_FS_TYPE_SOCKET,
    KIRA_FS_TYPE_CHARDEV,
    KIRA_FS_TYPE_BLKDEV
} kira_fs_entry_type_t;

typedef struct {
    char     device[KIRA_FS_DEV_MAX];
    char     mountpoint[KIRA_FS_PATH_MAX];
    char     fstype[KIRA_FS_FSTYPE_MAX];
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t avail_bytes;
    uint64_t used_bytes;
    double   used_percent;
    bool     is_readonly;
    bool     is_pseudo;
    bool     stat_ok;
} kira_fs_volume_t;

typedef struct {
    kira_fs_volume_t volumes[KIRA_FS_MAX_VOLUMES];
    size_t           count;
    size_t           real_count;
    uint64_t         aggregate_total_bytes;
    uint64_t         aggregate_used_bytes;
    uint64_t         aggregate_free_bytes;
} kira_fs_volume_list_t;

typedef struct {
    char                 name[KIRA_FS_NAME_MAX];
    char                 full_path[KIRA_FS_PATH_MAX];
    kira_fs_entry_type_t type;
    bool                 is_dir;
    bool                 is_symlink;
    bool                 is_hidden;
    uint64_t             size_bytes;
    uint32_t             mode;
    int64_t              mtime_sec;
} kira_fs_entry_t;

typedef struct {
    char             dir_path[KIRA_FS_PATH_MAX];
    kira_fs_entry_t *entries;
    size_t           count;
    size_t           dir_count;
    size_t           file_count;
    uint64_t         total_size_bytes;
} kira_fs_dir_list_t;

typedef struct {
    uint32_t max_mb;
    uint32_t max_inodes;
    uint8_t  kernel_ge_6_4;
    uint8_t  min_root_free_pct;
} kira_quota_cfg_t;

/* Queries statvfs() for a single mountpoint and fills volume usage fields.
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_stat_volume(const char *mountpoint, kira_fs_volume_t *out);

/* Parses /proc/mounts and queries statvfs() for each mounted volume.
 * If include_pseudo is false, virtual/pseudo filesystems (proc, sysfs, etc.) are omitted.
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_scan_volumes(kira_fs_volume_list_t *out, bool include_pseudo);

/* Parses a custom mounts file (same format as /proc/mounts) and queries statvfs().
 * Useful for deterministic testing.
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_scan_volumes_from(const char *proc_mounts_path,
                              kira_fs_volume_list_t *out,
                              bool include_pseudo);

/* Safely normalizes input_path confined within root (which must be an absolute path).
 * Collapses redundant slashes and '.' segments, resolves '..' segments, and rejects
 * any attempt to traverse outside root (returning KIRA_FS_ERR_TRAVERSAL).
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_normalize_path(const char *root,
                           const char *input_path,
                           char *out_buf,
                           size_t out_cap);

/* Lists directory entries in dir_path using opendir/readdir/lstat/stat.
 * Entries are sorted with directories first, then case-insensitively by name.
 * Caller must release resources with kira_fs_dir_list_free().
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_list_dir(const char *dir_path,
                     bool include_hidden,
                     kira_fs_dir_list_t *out);

/* Normalizes input_path within root_dir and lists the resulting directory.
 * Caller must release resources with kira_fs_dir_list_free().
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_list_dir_rooted(const char *root_dir,
                            const char *input_path,
                            bool include_hidden,
                            kira_fs_dir_list_t *out);

/* Frees dynamically allocated entries inside a kira_fs_dir_list_t and resets it. */
void kira_fs_dir_list_free(kira_fs_dir_list_t *list);

/* Returns a short human-readable label for a kira_fs_entry_type_t value. */
const char *kira_fs_type_name(kira_fs_entry_type_t type);

/* Formats a byte count into a human-readable string (e.g., "12.4 GB").
 * Returns number of characters written (excluding NUL), or negative on error. */
int kira_fs_format_bytes(uint64_t bytes, char *buf, size_t buf_cap);

/* Formats POSIX permission bits (mode & 0777) into a 9-char string like "rwxr-xr-x".
 * Requires buf_cap >= 10. Returns 9 on success, or negative on error. */
int kira_fs_format_mode(uint32_t mode, char *buf, size_t buf_cap);

/* KiraQuotaCap (RFC-W23-T3 N23): validates tmpfs size/inode quota bounds,
 * formats zero-loopback tmpfs mount options ("size=%uM,nr_inodes=%u,mode=0700"
 * plus ",noswap" when kernel_ge_6_4 != 0), and optionally guards root_path
 * free-space percentage via statvfs().
 * Returns KIRA_FS_OK on success, or a negative KIRA_FS_ERR_* code on error. */
int kira_fs_enforce_quota(const kira_quota_cfg_t *cfg,
                          const char *root_path,
                          char *mount_opts_out,
                          size_t opts_cap,
                          int *out_root_ok);

/* Returns 1 only when protected_hardlinks == 1 and is_ext4_or_xfs == 1
 * (eligible for FS_XFLAG_PROJINHERIT quota enforcement), else 0. */
int kira_fs_check_projinherit_eligible(int protected_hardlinks,
                                       int is_ext4_or_xfs);

#endif
