#ifndef KIRA_BLK_CACHE_H
#define KIRA_BLK_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Sentinel index for empty intrusive list links and hash slots */
#define KIRA_BLK_IDX_NONE            UINT32_MAX

/* Default retry count before entering read-only quarantine on writeback error */
#define KIRA_BLK_DEFAULT_MAX_RETRIES 3U

/* Descriptor state flags */
#define KIRA_BLK_FLAG_VALID          (1U << 0)
#define KIRA_BLK_FLAG_DIRTY          (1U << 1)
#define KIRA_BLK_FLAG_IO_ERR         (1U << 2)
#define KIRA_BLK_FLAG_DROPBEHIND     (1U << 3)
#define KIRA_BLK_FLAG_CORRUPT        (1U << 4)

/* Request I/O hint and durability flags */
#define KIRA_BLK_IO_NONE             0U
#define KIRA_BLK_IO_BYPASS           (1U << 0)
#define KIRA_BLK_IO_DROPBEHIND       (1U << 1)
#define KIRA_BLK_ATOMIC_REQ          (1U << 2)

/* Device write callback flags */
#define KIRA_BLK_WFLAG_NONE          0U
#define KIRA_BLK_WFLAG_FUA           (1U << 0)
#define KIRA_BLK_WFLAG_ATOMIC        (1U << 1)

/* SLRU residency queue identifiers */
typedef enum kira_blk_queue {
    KIRA_BLK_Q_FREE      = 0,
    KIRA_BLK_Q_PROBATION = 1,
    KIRA_BLK_Q_HOT       = 2
} kira_blk_queue_t;

/* Write caching policy */
typedef enum kira_blk_mode {
    KIRA_BLK_MODE_WRITE_THROUGH = 0,
    KIRA_BLK_MODE_WRITE_BACK    = 1
} kira_blk_mode_t;

/* Ordering vs full media durability sync mode */
typedef enum kira_blk_sync_mode {
    KIRA_SYNC_BARRIER = 0,
    KIRA_SYNC_FULL    = 1
} kira_blk_sync_mode_t;

/* Open-addressed hash slot states */
typedef enum kira_blk_hash_state {
    KIRA_BLK_HASH_EMPTY     = 0,
    KIRA_BLK_HASH_OCCUPIED  = 1,
    KIRA_BLK_HASH_TOMBSTONE = 2
} kira_blk_hash_state_t;

/* Compact 48-byte block descriptor separated from aligned data frames */
typedef struct kira_blk_desc {
    uint64_t lba;
    uint64_t dirty_epoch;
    uint32_t crc32c;
    uint32_t prev_idx;
    uint32_t next_idx;
    uint32_t flags;
    uint32_t hash_slot;
    uint32_t access_count;
    uint16_t pin_count;
    uint16_t write_retries;
    uint8_t  queue;
    uint8_t  reserved[3];
} kira_blk_desc_t;

_Static_assert(sizeof(kira_blk_desc_t) == 48U, "kira_blk_desc_t must be 48 bytes");

/* Open-addressed hash table slot */
typedef struct kira_blk_hash_slot {
    uint64_t key_lba;
    uint32_t desc_idx;
    uint32_t state;
} kira_blk_hash_slot_t;

/* Backing block device operations */
typedef struct kira_blk_ops {
    void *ctx;
    int (*read_block)(void *ctx, uint64_t lba, void *buf, size_t bytes);
    int (*write_block)(void *ctx, uint64_t lba, const void *buf, size_t bytes,
                       uint32_t write_flags);
    int (*flush_device)(void *ctx);
    bool has_verified_flush;
    uint32_t awupf_blocks;
} kira_blk_ops_t;

/* Caller-supplied memory and tuning configuration */
typedef struct kira_blk_cache_cfg {
    kira_blk_desc_t *descs;
    uint32_t slot_count;
    kira_blk_hash_slot_t *hash_table;
    uint32_t hash_cap;
    uint8_t *frame_slab;
    size_t frame_slab_bytes;
    size_t block_bytes;
    uint32_t hot_cap;
    uint32_t max_write_retries;
    kira_blk_mode_t requested_mode;
    kira_blk_ops_t ops;
} kira_blk_cache_cfg_t;

/* Cache telemetry counters */
typedef struct kira_blk_cache_stats {
    uint64_t read_hits;
    uint64_t read_misses;
    uint64_t write_hits;
    uint64_t write_misses;
    uint64_t promotions;
    uint64_t demotions;
    uint64_t evictions;
    uint64_t writebacks;
    uint64_t bypass_ops;
    uint64_t dropbehind_ops;
    uint64_t barrier_syncs;
    uint64_t full_syncs;
    uint64_t device_flushes;
    uint64_t rehash_count;
    uint64_t crc_errors;
    uint64_t io_errors;
    uint64_t atomic_writes;
    uint64_t atomic_rejects;
} kira_blk_cache_stats_t;

/* Caller-owned epoch-ordered crash-safe SLRU block cache instance */
typedef struct kira_blk_cache {
    kira_blk_desc_t *descs;
    uint32_t slot_count;
    kira_blk_hash_slot_t *hash_table;
    uint32_t hash_cap;
    uint32_t hash_mask;
    uint32_t hash_occupied;
    uint32_t hash_tombstones;

    uint8_t *frame_slab;
    size_t frame_slab_bytes;
    size_t block_bytes;

    uint32_t free_head;
    uint32_t free_tail;
    uint32_t free_count;

    uint32_t prob_head;
    uint32_t prob_tail;
    uint32_t prob_count;

    uint32_t hot_head;
    uint32_t hot_tail;
    uint32_t hot_count;
    uint32_t hot_cap;

    uint32_t dirty_count;
    uint32_t dirty_high_wm;
    uint32_t pinned_slots;
    uint32_t pin_cap;
    uint32_t max_write_retries;

    uint64_t current_epoch;
    uint64_t flushed_epoch;
    uint64_t durable_epoch;

    kira_blk_mode_t mode;
    bool auto_downgraded_wt;
    bool read_only_quarantine;
    bool initialized;

    kira_blk_ops_t ops;
    kira_blk_cache_stats_t stats;
} kira_blk_cache_t;

/* Compute Castagnoli CRC32C checksum */
uint32_t kira_blk_crc32c(const void *data, size_t len);

/* Initialize a caller-owned block cache instance */
int kira_blk_cache_init(kira_blk_cache_t *cache, const kira_blk_cache_cfg_t *cfg);

/* Read a single block (supports KIRA_BLK_IO_BYPASS and KIRA_BLK_IO_DROPBEHIND) */
int kira_blk_cache_read(kira_blk_cache_t *cache, uint64_t lba, void *out_buf,
                        uint32_t io_flags);

/* Write a single block (supports BYPASS, DROPBEHIND, and KIRA_BLK_ATOMIC_REQ) */
int kira_blk_cache_write(kira_blk_cache_t *cache, uint64_t lba, const void *in_buf,
                         uint32_t io_flags);

/* Validate NVMe AWUPF alignment/power-of-two constraints and perform atomic multi-block write */
int kira_blk_cache_write_atomic(kira_blk_cache_t *cache, uint64_t start_lba,
                                uint32_t block_count, const void *in_buf,
                                uint32_t io_flags);

/* Flush dirty blocks according to ordering barrier or full media durability contract */
int kira_blk_cache_sync(kira_blk_cache_t *cache, kira_blk_sync_mode_t sync_mode);

/* Pin a resident block in memory (enforces pin cap of slot_count / 2) */
int kira_blk_cache_pin(kira_blk_cache_t *cache, uint64_t lba, void **out_frame);

/* Unpin a previously pinned block */
int kira_blk_cache_unpin(kira_blk_cache_t *cache, uint64_t lba);

/* Inspect descriptor metadata for a cached LBA (returns 0 if resident, -ENOENT otherwise) */
int kira_blk_cache_lookup_desc(const kira_blk_cache_t *cache, uint64_t lba,
                               kira_blk_desc_t *out_desc);

/* Copy current cache statistics */
int kira_blk_cache_get_stats(const kira_blk_cache_t *cache,
                             kira_blk_cache_stats_t *out_stats);

/* Self-contained verification suite (zero static .bss) */
int kira_blk_cache_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BLK_CACHE_H */
