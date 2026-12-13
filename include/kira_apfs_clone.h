/*
 * KiraOS v0.1.0-alpha — N165 Kira-APFSClone
 * Clean-Room macOS APFS clonefile(2) CoW, Sealed System Volume (SSV)
 * Merkle/Root Verifier, Firmlink RO/RW Resolver, and Linux
 * FICLONE/EROFS/composefs Immutable-Root & TOCTOU/Symlink Guard.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */
#ifndef KIRA_APFS_CLONE_H
#define KIRA_APFS_CLONE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Magic constants */
#define KIRA_SSV_MAGIC                0x4B535356U /* "KSSV" */
#define KIRA_FIRMLINK_MAGIC           0x4B46524DU /* "KFRM" */

/* Fixed bounded capacities (stack-safe, zero heap) */
#define KIRA_APFS_PATH_MAX            512U
#define KIRA_SSV_DIGEST_LEN           32U
#define KIRA_SSV_MAX_PROOF_DEPTH      32U
#define KIRA_SSV_MIN_BLOCK_SIZE       512U
#define KIRA_SSV_MAX_BLOCK_SIZE       65536U
#define KIRA_FIRMLINK_MAX_ENTRIES     16U
#define KIRA_FIRMLINK_PATH_MAX        128U

/* APFS clonefile(2) compatible + KiraOS hardened flags */
#define KIRA_CLONE_NOFOLLOW           (1U << 0) /* Do not follow final src symlink */
#define KIRA_CLONE_NOOWNERCOPY        (1U << 1) /* Do not copy UID/GID ownership */
#define KIRA_CLONE_ACL                (1U << 2) /* Preserve ACL policy flag */
#define KIRA_CLONE_NOFOLLOW_ANY       (1U << 3) /* Reject symlinks on ANY component */
#define KIRA_CLONE_FALLBACK_COPY      (1U << 4) /* Atomic copy fallback if no FICLONE */
#define KIRA_CLONE_IMMUTABLE_SRC      (1U << 5) /* Require verified SSV/RO source */
#define KIRA_CLONE_ALL_FLAGS          (KIRA_CLONE_NOFOLLOW |      \
                                       KIRA_CLONE_NOOWNERCOPY |   \
                                       KIRA_CLONE_ACL |           \
                                       KIRA_CLONE_NOFOLLOW_ANY |  \
                                       KIRA_CLONE_FALLBACK_COPY | \
                                       KIRA_CLONE_IMMUTABLE_SRC)

/* Clone execution method reported in kira_apfs_clone_result_t */
#define KIRA_APFS_METHOD_NONE         0U
#define KIRA_APFS_METHOD_FICLONE      1U /* Zero-copy CoW reflink (FICLONE) */
#define KIRA_APFS_METHOD_COPY         2U /* Bounded atomic copy fallback */

/* SSV seal flags */
#define KIRA_SSV_FLAG_SEALED          (1U << 0)
#define KIRA_SSV_FLAG_RO_ROOT         (1U << 1)
#define KIRA_SSV_FLAG_FSVERITY        (1U << 2)

/* Immutable mount verification flags */
#define KIRA_SSV_MNT_RDONLY           (1U << 0)
#define KIRA_SSV_MNT_RW               (1U << 1)
#define KIRA_SSV_MNT_UNSIGNED         (1U << 2)
#define KIRA_SSV_MNT_EROFS            (1U << 3)
#define KIRA_SSV_MNT_COMPOSEFS        (1U << 4)

/* Firmlink entry flags */
#define KIRA_FIRMLINK_ACTIVE          (1U << 0)
#define KIRA_FIRMLINK_ALLOW_WRITE     (1U << 1)
#define KIRA_FIRMLINK_CROSS_VOL       (1U << 2)

typedef enum {
    KIRA_APFS_OK                  =  0,
    KIRA_APFS_ERR_INVALID         = -1,
    KIRA_APFS_ERR_TRAVERSAL       = -2,
    KIRA_APFS_ERR_SYMLINK         = -3,
    KIRA_APFS_ERR_IS_DIR          = -4,
    KIRA_APFS_ERR_SPECIAL_FILE    = -5,
    KIRA_APFS_ERR_EXISTS          = -6,
    KIRA_APFS_ERR_NOT_FOUND       = -7,
    KIRA_APFS_ERR_UNSUPPORTED     = -8,
    KIRA_APFS_ERR_IO              = -9,
    KIRA_APFS_ERR_BAD_DIGEST_LEN  = -10,
    KIRA_APFS_ERR_DIGEST_MISMATCH = -11,
    KIRA_APFS_ERR_INVALID_SEAL    = -12,
    KIRA_APFS_ERR_RO_VOLUME       = -13,
    KIRA_APFS_ERR_NOT_IMMUTABLE   = -14,
    KIRA_APFS_ERR_TABLE_FULL      = -15,
    KIRA_APFS_ERR_PATH_TOO_LONG   = -16,
    KIRA_APFS_ERR_OUT_OF_ROOT     = -17
} kira_apfs_err_t;

typedef enum {
    KIRA_SSV_BACKEND_APFS_SSV       = 1,
    KIRA_SSV_BACKEND_EROFS_FSVERITY = 2,
    KIRA_SSV_BACKEND_COMPOSEFS      = 3
} kira_ssv_backend_t;

/* Clone operation result metadata */
typedef struct {
    uint32_t method;
    uint32_t flags_applied;
    uint64_t bytes_cloned;
    uint64_t src_dev;
    uint64_t src_ino;
    uint64_t dst_dev;
    uint64_t dst_ino;
    int32_t  sys_errno;
    uint8_t  cow_shared;
    uint8_t  reserved[3];
} kira_apfs_clone_result_t;

/* Sealed System Volume / EROFS / composefs root descriptor */
typedef struct {
    uint32_t magic;
    uint32_t backend;
    uint32_t flags;
    uint32_t digest_len;
    uint32_t block_size;
    uint32_t tree_depth;
    uint64_t volume_gen;
    uint8_t  root_digest[KIRA_SSV_DIGEST_LEN];
} kira_ssv_seal_t;

/* Single step in a Merkle inclusion proof */
typedef struct {
    uint8_t sibling[KIRA_SSV_DIGEST_LEN];
    uint8_t is_right_sibling;
    uint8_t reserved[3];
} kira_ssv_proof_step_t;

/* Bounded Merkle inclusion proof */
typedef struct {
    uint32_t              depth;
    kira_ssv_proof_step_t steps[KIRA_SSV_MAX_PROOF_DEPTH];
} kira_ssv_proof_t;

/* Single RO -> RW firmlink mapping entry */
typedef struct {
    char     ro_prefix[KIRA_FIRMLINK_PATH_MAX];
    char     rw_target[KIRA_FIRMLINK_PATH_MAX];
    uint32_t flags;
} kira_firmlink_entry_t;

/* Caller-owned firmlink volume mapping table */
typedef struct {
    uint32_t              magic;
    uint32_t              count;
    char                  ro_volume_root[KIRA_FIRMLINK_PATH_MAX];
    char                  rw_volume_root[KIRA_FIRMLINK_PATH_MAX];
    kira_firmlink_entry_t entries[KIRA_FIRMLINK_MAX_ENTRIES];
} kira_firmlink_table_t;

/* Resolved firmlink lookup output */
typedef struct {
    char     resolved_path[KIRA_APFS_PATH_MAX];
    int32_t  entry_index;
    uint8_t  is_writable;
    uint8_t  matched_firmlink;
    uint8_t  reserved[2];
} kira_firmlink_resolved_t;

/* Path & TOCTOU validation */
int kira_apfs_validate_path(const char *path, bool require_absolute);

/*
 * Clean-room APFS clonefile(2) CoW primitive backed by Linux FICLONE with
 * optional atomic copy fallback and strict TOCTOU/symlink/type guards.
 * Rejects directories, special files (FIFO/socket/char/block), '..' traversal,
 * and symlinks on any component when KIRA_CLONE_NOFOLLOW_ANY is set.
 */
int kira_apfs_clone_file(const char *src_path, const char *dst_path,
                         uint32_t flags, kira_apfs_clone_result_t *out_res);

/* SSV SHA-256 & domain-separated Merkle hashing primitives */
void kira_ssv_sha256(const uint8_t *data, size_t len,
                     uint8_t out_digest[KIRA_SSV_DIGEST_LEN]);
void kira_ssv_hash_leaf(const uint8_t *data, size_t len,
                        uint8_t out_digest[KIRA_SSV_DIGEST_LEN]);
void kira_ssv_hash_node(const uint8_t left[KIRA_SSV_DIGEST_LEN],
                        const uint8_t right[KIRA_SSV_DIGEST_LEN],
                        uint8_t out_digest[KIRA_SSV_DIGEST_LEN]);

/* Sealed System Volume (SSV) / EROFS / composefs root & Merkle verification */
int kira_ssv_seal_init(kira_ssv_seal_t *seal, kira_ssv_backend_t backend,
                       uint32_t block_size, uint64_t volume_gen,
                       const uint8_t *root_digest, size_t digest_len);
int kira_ssv_seal_validate(const kira_ssv_seal_t *seal);
int kira_ssv_verify_root_digest(const kira_ssv_seal_t *seal,
                                const uint8_t *expected_root,
                                size_t expected_len);
int kira_ssv_verify_merkle_proof(const kira_ssv_seal_t *seal,
                                 const uint8_t *leaf_data, size_t leaf_len,
                                 const kira_ssv_proof_t *proof);
int kira_ssv_verify_immutable_mount(const kira_ssv_seal_t *seal,
                                    const char *mount_root,
                                    const char *target_path,
                                    uint32_t mount_flags);

/* Firmlink RO/RW volume mapping resolver */
int kira_firmlink_table_init(kira_firmlink_table_t *tbl,
                             const char *ro_root, const char *rw_root);
int kira_firmlink_add(kira_firmlink_table_t *tbl,
                      const char *ro_prefix, const char *rw_target,
                      uint32_t flags);
int kira_firmlink_resolve(const kira_firmlink_table_t *tbl,
                          const char *logical_path, bool require_write,
                          kira_firmlink_resolved_t *out);

/* Built-in selftest (returns 0 on full pass, non-zero on failure) */
int kira_apfs_clone_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_APFS_CLONE_H */
