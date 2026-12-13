/*
 * KiraOS v0.1.0-alpha — Crash-Consistent Atomic Storage Primitives
 * Clean-room C11 implementation (POSIX/Linux).
 */
#ifndef KIRA_FS_ATOMIC_H
#define KIRA_FS_ATOMIC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FS_SYNC_NOFOLLOW    (1U << 0)
#define KIRA_FS_WRITE_EXCL       (1U << 1)
#define KIRA_FS_CLONE_ALLOW_LINK (1U << 2)

#define KIRA_FS_METHOD_FICLONE   0
#define KIRA_FS_METHOD_HARDLINK  1
#define KIRA_FS_METHOD_COPY      2

int kira_fs_sync_fd(int fd);
int kira_fs_sync_dir(const char *dir_path, unsigned int flags);
int kira_fs_sync_parent_dir(const char *path, unsigned int flags);
int kira_fs_write_atomic(const char *dst_path, const void *data, size_t len,
                         mode_t mode, unsigned int flags);
int kira_fs_symlink_swap_atomic(const char *dir_path, const char *name,
                                const char *target, unsigned int flags);
int kira_fs_clone_or_copy_atomic(const char *src_path, const char *dst_path,
                                 mode_t mode, unsigned int flags, int *out_method);

/*
 * Atomically exchanges two existing filesystem entries using Linux
 * renameat2(..., RENAME_EXCHANGE), followed by parent directory fsync().
 * Rejects NULL/empty paths, '..' traversal components, and symlink targets/parents.
 * Returns 0 on success, or negative errno (e.g., -EINVAL, -ELOOP, -ENOENT,
 * -EXDEV, -ENOSYS) on failure (with errno also set).
 */
int kira_fs_atomic_exchange(const char *path_a, const char *path_b);

/*
 * RFC-W23-T1 N19 KiraTxConfig — 2-Barrier Atomic State Commit w/ External
 * Monotonic Epoch Floor.
 */
#define KIRA_TX_MAGIC       0x4B545831U /* "KTX1" */
#define KIRA_TX_MAX_PAYLOAD (1024U * 1024U)

typedef struct {
    uint32_t magic;
    uint32_t flags;
    uint64_t epoch_u64;
    uint32_t len;
    uint32_t crc32c_hdr;
    uint8_t  sha256[32];
    uint8_t  rsvd[8];
} kira_tx_hdr_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_tx_hdr_t) == 64, "kira_tx_hdr_t must be 64 bytes");
#else
static_assert(sizeof(kira_tx_hdr_t) == 64, "kira_tx_hdr_t must be 64 bytes");
#endif

uint32_t kira_tx_crc32c(const void *data, size_t len);
int kira_tx_commit(const char *target_path, const void *payload, size_t len,
                   uint64_t epoch_u64, uint64_t min_floor);
int kira_tx_load(const char *target_path, void *out_buf, size_t out_cap,
                 size_t *out_len, uint64_t min_floor, uint64_t *out_epoch);

/*
 * RFC-W30-T1 N71 Kira-ObjPin — Inode/Content-Pinned File Identity & Healing.
 */
#define KIRA_PIN_HAS_GEN        (1U << 0)
#define KIRA_PIN_HAS_BTIME      (1U << 1)
#define KIRA_PIN_HAS_MNTID      (1U << 2)
#define KIRA_PIN_HAS_FID        (1U << 3)
#define KIRA_PIN_POL_VERIFY_SHA (1U << 4)
#define KIRA_PIN_POL_HEAL_HASH  (1U << 5)

typedef struct {
    uint64_t dev_u64, mnt_id_u64, ino_u64, btime_ns, size_u64;
    uint32_t gen_u32, flags;
    uint64_t fid_hash64;
    uint8_t sha256[32];
    uint64_t pinned_at_ns;
} kira_objpin_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_objpin_t) == 96U, "kira_objpin_t == 96B");
#else
static_assert(sizeof(kira_objpin_t) == 96U, "kira_objpin_t == 96B");
#endif

int kira_objpin_capture_fd(int fd, kira_objpin_t *out);
int kira_objpin_verify_fd(int fd, const kira_objpin_t *pin, uint32_t policy);
int kira_objpin_open_pinned(int dirfd, const char *rel, const kira_objpin_t *pin,
                            int oflags, uint32_t pol);
int kira_objpin_heal_in_dir(int dirfd, const kira_objpin_t *pin,
                            uint32_t max_entries, char *out_name,
                            size_t out_cap, int *out_fd);
int kira_objpin_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FS_ATOMIC_H */
