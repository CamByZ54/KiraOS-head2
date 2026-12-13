#ifndef KIRA_KV_H
#define KIRA_KV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Crash-Safe Append-Only WAL Key-Value Store
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Capabilities:
 *   - Embedded append-only Write-Ahead Log (WAL) key-value engine
 *   - Per-record IEEE 802.3 CRC32 verification covering header metadata & payload
 *   - Automatic truncated/corrupted tail detection, safe replay, and truncation
 *   - Atomic copy-fsync-rename-dirsync compaction eliminating dead records
 *   - Sanitized keys (rejecting control bytes < 0x20 and 0x7F) & binary values
 */

#define KIRA_KV_MAGIC           "KIRAKVW1"
#define KIRA_KV_MAGIC_LEN       8U
#define KIRA_KV_FORMAT_VERSION  1U
#define KIRA_KV_RECORD_MAGIC    0x4B565231U /* "KVR1" */
#define KIRA_KV_HEADER_SIZE     16U
#define KIRA_KV_REC_HEADER_SIZE 28U
#define KIRA_KV_MAX_KEY_LEN     (64U * 1024U)
#define KIRA_KV_MAX_VAL_LEN     (16U * 1024U * 1024U)
#define KIRA_KV_PATH_MAX        1024U

/* Status / error codes */
#define KIRA_KV_OK              0
#define KIRA_KV_ERR_ARGS       -1
#define KIRA_KV_ERR_NOMEM      -2
#define KIRA_KV_ERR_IO         -3
#define KIRA_KV_ERR_NOT_FOUND  -4
#define KIRA_KV_ERR_CORRUPT    -5
#define KIRA_KV_ERR_TOO_LARGE  -6
#define KIRA_KV_ERR_BUF_SMALL  -7

typedef struct kira_kv kira_kv_t;

typedef struct {
    bool   sync_on_write;   /* fsync WAL after every put/del (default: true) */
    size_t initial_buckets; /* Initial hash table buckets (0 = default 64)   */
} kira_kv_opts_t;

typedef struct {
    size_t   key_count;                 /* Live keys currently stored             */
    uint64_t wal_bytes;                 /* Current WAL file size in bytes         */
    uint64_t total_records;             /* Total WAL records since open/compact   */
    uint64_t live_records;              /* Records corresponding to live keys     */
    uint64_t dead_records;              /* Obsolete overwrites and tombstones     */
    uint64_t compactions;               /* Successful compactions this session    */
    uint64_t recovered_truncated_bytes; /* Corrupt/partial tail bytes discarded   */
    bool     tail_recovered;            /* True if open() recovered a bad tail    */
} kira_kv_stats_t;

/* Iteration callback: return 0 to continue, non-zero to stop early */
typedef int (*kira_kv_iter_fn)(const void *key, size_t key_len,
                               const void *val, size_t val_len,
                               void *user_ctx);

/* Default options */
kira_kv_opts_t kira_kv_default_opts(void);

/* Lifecycle */
int kira_kv_open(const char *path, const kira_kv_opts_t *opts, kira_kv_t **out_kv);
int kira_kv_close(kira_kv_t *kv);

/* Core binary key-value operations */
int  kira_kv_put(kira_kv_t *kv,
                 const void *key, size_t key_len,
                 const void *val, size_t val_len);

int  kira_kv_get(const kira_kv_t *kv,
                 const void *key, size_t key_len,
                 void *val_buf, size_t val_buf_cap,
                 size_t *out_val_len);

int  kira_kv_get_alloc(const kira_kv_t *kv,
                       const void *key, size_t key_len,
                       uint8_t **out_val, size_t *out_val_len);

int  kira_kv_del(kira_kv_t *kv, const void *key, size_t key_len);
bool kira_kv_exists(const kira_kv_t *kv, const void *key, size_t key_len);

/* Convenience C-string wrappers */
int kira_kv_put_str(kira_kv_t *kv, const char *key, const char *val);
int kira_kv_get_str(const kira_kv_t *kv, const char *key, char *buf, size_t buf_cap);
int kira_kv_del_str(kira_kv_t *kv, const char *key);

/* Maintenance, durability & inspection */
int    kira_kv_compact(kira_kv_t *kv);
bool   kira_kv_needs_compaction(const kira_kv_t *kv, size_t max_wal_bytes);
int    kira_kv_sync(kira_kv_t *kv);
int    kira_kv_stats(const kira_kv_t *kv, kira_kv_stats_t *out_stats);
size_t kira_kv_count(const kira_kv_t *kv);
int    kira_kv_foreach(const kira_kv_t *kv, kira_kv_iter_fn fn, void *user_ctx);

/* Utilities */
uint32_t    kira_kv_crc32(const void *data, size_t len);
const char *kira_kv_strerror(int err);

#endif /* KIRA_KV_H */
