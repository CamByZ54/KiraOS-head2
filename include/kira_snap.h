#ifndef KIRA_SNAP_H
#define KIRA_SNAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Incremental Backup, Directory Snapshot Diff Engine, and Kira-SnapVault
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Capabilities:
 *   - Recursive directory tree scanning into a lexicographically sorted
 *     snapshot manifest (relative path, size, mtime, 64-bit FNV-1a hash)
 *   - Linear-time O(N + M) two-pointer snapshot comparison producing
 *     ADDED, MODIFIED, DELETED, and UNCHANGED diff records with byte metrics
 *   - Atomic manifest serialization and validated loading with escaping for
 *     arbitrary POSIX filenames and 64-bit FNV-1a integrity verification
 *   - Kira-SnapVault caller-owned bounded copy-on-write snapshot ring,
 *     parent-chain integrity verification, pinned/WORM retention protection,
 *     watermark quota governor, write-quiesce watchdog, and atomic two-phase
 *     rollback planner (zero static .bss, zero heap allocations)
 */

#define KIRA_SNAP_MAGIC          "KIRA_SNAP_V1"
#define KIRA_SNAP_FORMAT_VERSION 1U
#define KIRA_SNAP_PATH_MAX       1024U
#define KIRA_SNAP_FNV1A_OFFSET   0xcbf29ce484222325ULL
#define KIRA_SNAP_FNV1A_PRIME    0x00000100000001b3ULL

/* Status / error codes */
#define KIRA_SNAP_OK              0
#define KIRA_SNAP_ERR_ARGS       -1
#define KIRA_SNAP_ERR_NOMEM      -2
#define KIRA_SNAP_ERR_IO         -3
#define KIRA_SNAP_ERR_PATH_LONG  -4
#define KIRA_SNAP_ERR_PARSE      -5
#define KIRA_SNAP_ERR_CORRUPT    -6
#define KIRA_SNAP_ERR_NOT_DIR    -7
#define KIRA_SNAP_ERR_FULL       -8
#define KIRA_SNAP_ERR_QUOTA      -9
#define KIRA_SNAP_ERR_NOT_FOUND  -10
#define KIRA_SNAP_ERR_PROTECTED  -11
#define KIRA_SNAP_ERR_STATE      -12
#define KIRA_SNAP_ERR_TIMEOUT    -13
#define KIRA_SNAP_ERR_CHAIN      -14

typedef enum {
    KIRA_SNAP_UNCHANGED = 0,
    KIRA_SNAP_ADDED     = 1,
    KIRA_SNAP_MODIFIED  = 2,
    KIRA_SNAP_DELETED   = 3
} kira_snap_status_t;

/* Bitmask describing which attributes changed between snapshots */
#define KIRA_SNAP_CHG_NONE  0x00U
#define KIRA_SNAP_CHG_SIZE  0x01U
#define KIRA_SNAP_CHG_HASH  0x02U
#define KIRA_SNAP_CHG_MTIME 0x04U

typedef struct {
    char     *rel_path; /* Normalized relative path using '/' separators */
    uint64_t  size;     /* Regular file size in bytes */
    int64_t   mtime;    /* Modification timestamp (Unix epoch seconds) */
    uint64_t  hash;     /* 64-bit FNV-1a content hash */
} kira_snap_entry_t;

typedef struct {
    uint32_t           format_version;
    int64_t            created_at;
    char               root_path[KIRA_SNAP_PATH_MAX];
    kira_snap_entry_t *entries;
    size_t             count;
    size_t             capacity;
    uint64_t           total_bytes;
} kira_snap_manifest_t;

typedef struct {
    char               *rel_path;
    kira_snap_status_t  status;
    uint32_t            change_flags;
    uint64_t            old_size;
    uint64_t            new_size;
    int64_t             old_mtime;
    int64_t             new_mtime;
    uint64_t            old_hash;
    uint64_t            new_hash;
} kira_snap_diff_entry_t;

typedef struct {
    kira_snap_diff_entry_t *entries;
    size_t                  count;
    size_t                  capacity;
    size_t                  added_count;
    size_t                  modified_count;
    size_t                  deleted_count;
    size_t                  unchanged_count;
    uint64_t                bytes_added;
    uint64_t                bytes_modified;
    uint64_t                bytes_deleted;
} kira_snap_diff_t;

/* Lifecycle management */
void kira_snap_manifest_init(kira_snap_manifest_t *manifest);
void kira_snap_manifest_free(kira_snap_manifest_t *manifest);
void kira_snap_diff_init(kira_snap_diff_t *diff);
void kira_snap_diff_free(kira_snap_diff_t *diff);

/* 64-bit FNV-1a content hashing */
uint64_t kira_snap_fnv1a_init(void);
uint64_t kira_snap_fnv1a_update(uint64_t hash, const void *data, size_t len);
uint64_t kira_snap_fnv1a_buffer(const void *data, size_t len);
int kira_snap_hash_file(const char *path, uint64_t *out_hash, uint64_t *out_size);

/* Directory scanning, lookup, and manifest integrity */
int kira_snap_scan(const char *root_dir, kira_snap_manifest_t *out_manifest);
const kira_snap_entry_t *kira_snap_find(const kira_snap_manifest_t *manifest,
                                        const char *rel_path);
uint64_t kira_snap_manifest_checksum(const kira_snap_manifest_t *manifest);

/* Snapshot comparison (produces ADDED/MODIFIED/DELETED/UNCHANGED records) */
int kira_snap_diff(const kira_snap_manifest_t *old_manifest,
                   const kira_snap_manifest_t *new_manifest,
                   kira_snap_diff_t *out_diff);

/* Atomic manifest serialization and validated loading */
int kira_snap_save(const kira_snap_manifest_t *manifest, const char *file_path);
int kira_snap_load(const char *file_path, kira_snap_manifest_t *out_manifest);

/* Human-readable string helpers */
const char *kira_snap_status_name(kira_snap_status_t status);
const char *kira_snap_strerror(int err);

/* ========================================================================= */
/* Kira-SnapVault: Atomic Copy-on-Write Snapshot Ring & Rollback Planner     */
/* ========================================================================= */

#define KIRA_SV_MAX_SNAPSHOTS    32U
#define KIRA_SV_LABEL_MAX        64U
#define KIRA_SV_BLOCK_SIZE       16384U
#define KIRA_SV_WARN_PCT_DEFAULT 75U
#define KIRA_SV_HARD_PCT_DEFAULT 90U
#define KIRA_SV_QUIESCE_MAX_MS   250U
#define KIRA_SV_WORM_HOURLY_MS   (24ULL * 3600ULL * 1000ULL)
#define KIRA_SV_WORM_UPDATE_MS   (7ULL * 24ULL * 3600ULL * 1000ULL)

/* Snapshot protection and classification flags */
#define KIRA_SV_FLAG_NONE        0x00U
#define KIRA_SV_FLAG_PINNED      0x01U /* Protected from eviction and normal delete */
#define KIRA_SV_FLAG_BOOT_GOOD   0x02U /* Known-good boot checkpoint (implies PINNED) */
#define KIRA_SV_FLAG_PRE_UPDATE  0x04U /* Pre-update snapshot */
#define KIRA_SV_FLAG_WORM_LOCKED 0x08U /* Monotonic-clock WORM retention lease active */

typedef enum {
    KIRA_SV_TX_IDLE      = 0,
    KIRA_SV_TX_PREPARED  = 1,
    KIRA_SV_TX_COMMITTED = 2,
    KIRA_SV_TX_ABORTED   = 3
} kira_snapvault_tx_state_t;

typedef enum {
    KIRA_SV_PRESSURE_OK       = 0,
    KIRA_SV_PRESSURE_WARN     = 1,
    KIRA_SV_PRESSURE_CRITICAL = 2
} kira_snapvault_pressure_t;

typedef struct {
    uint64_t diff_pool_budget_bytes; /* CoW diff-pool budget in bytes (> 0) */
    uint32_t warn_watermark_pct;     /* Soft thinning watermark (1..99, default 75) */
    uint32_t hard_watermark_pct;     /* Hard refusal watermark (warn..100, default 90) */
    uint32_t quiesce_timeout_ms;     /* Write-quiesce watchdog cap (default 250 ms) */
    bool     swap_exempt_quiesce;    /* Exempt swap from freeze barrier (default true) */
} kira_snapvault_config_t;

typedef struct {
    bool     in_use;
    uint64_t gen_id;                 /* Strictly monotonic generation ID (>= 1) */
    uint64_t parent_gen_id;          /* 0 for root snapshot, else parent gen_id */
    uint64_t created_mono_ms;        /* Monotonic creation timestamp (ms) */
    uint64_t worm_until_mono_ms;     /* Monotonic WORM lease expiry (0 if none) */
    uint64_t cow_bytes;              /* CoW diff-area bytes attributed to snapshot */
    uint64_t manifest_checksum;      /* Linked manifest checksum (FNV-1a) */
    uint64_t chain_digest;           /* Tamper-evident FNV-1a parent-chain digest */
    uint32_t flags;                  /* KIRA_SV_FLAG_* bitmask */
    char     label[KIRA_SV_LABEL_MAX];
} kira_snapvault_record_t;

typedef struct {
    uint64_t target_gen_id;
    uint64_t from_gen_id;
    uint64_t prepared_mono_ms;
    uint64_t reclaimable_cow_bytes;
    uint32_t snapshots_superseded;
    uint32_t target_superblock_slot; /* Dual-superblock flip target (0 or 1) */
    bool     chain_verified;
} kira_snapvault_rollback_plan_t;

typedef struct {
    uint32_t                  count;
    uint32_t                  pinned_count;
    uint32_t                  worm_active_count;
    uint64_t                  used_cow_bytes;
    uint64_t                  budget_bytes;
    uint32_t                  utilization_pct;
    kira_snapvault_pressure_t pressure;
    uint64_t                  active_gen_id;
    uint64_t                  next_gen_id;
    uint64_t                  superblock_epoch;
    uint32_t                  active_sb_slot;
    uint64_t                  pruned_total;
    uint64_t                  commits_total;
    uint64_t                  aborts_total;
    uint64_t                  quiesce_aborts_total;
} kira_snapvault_stats_t;

typedef struct {
    kira_snapvault_config_t        cfg;
    kira_snapvault_record_t        slots[KIRA_SV_MAX_SNAPSHOTS];
    uint32_t                       count;
    uint64_t                       next_gen_id;
    uint64_t                       active_gen_id;
    uint64_t                       used_cow_bytes;
    uint64_t                       superblock_epoch;
    uint32_t                       active_sb_slot;
    bool                           quiesce_active;
    uint64_t                       quiesce_start_mono_ms;
    kira_snapvault_tx_state_t      tx_state;
    kira_snapvault_tx_state_t      last_tx_result;
    kira_snapvault_rollback_plan_t pending_plan;
    uint64_t                       pruned_total;
    uint64_t                       commits_total;
    uint64_t                       aborts_total;
    uint64_t                       quiesce_aborts_total;
} kira_snapvault_t;

/* Configuration and initialization (caller-owned, zero heap, zero static .bss) */
void kira_snapvault_config_default(kira_snapvault_config_t *cfg,
                                   uint64_t volume_free_bytes);
int kira_snapvault_init(kira_snapvault_t *vault,
                        const kira_snapvault_config_t *cfg);

/* Snapshot creation, lookup, protection, deletion, and quota pruning */
int kira_snapvault_create(kira_snapvault_t *vault,
                          const char *label,
                          uint64_t manifest_checksum,
                          uint64_t cow_bytes,
                          uint32_t flags,
                          uint64_t now_mono_ms,
                          uint64_t worm_lease_ms,
                          uint64_t *out_gen_id);
const kira_snapvault_record_t *kira_snapvault_find(const kira_snapvault_t *vault,
                                                   uint64_t gen_id);
int kira_snapvault_set_pin(kira_snapvault_t *vault,
                           uint64_t gen_id,
                           bool pinned);
int kira_snapvault_delete(kira_snapvault_t *vault,
                          uint64_t gen_id,
                          uint64_t now_mono_ms,
                          bool physical_presence_override);
int kira_snapvault_prune(kira_snapvault_t *vault,
                         uint64_t now_mono_ms,
                         uint32_t *out_pruned);

/* Parent-chain cryptographic integrity verification */
int kira_snapvault_verify_chain(const kira_snapvault_t *vault);

/* Write-quiesce epoch watchdog (250 ms hard abort, swap-exempt barrier) */
int kira_snapvault_quiesce_begin(kira_snapvault_t *vault, uint64_t now_mono_ms);
int kira_snapvault_quiesce_check(kira_snapvault_t *vault, uint64_t now_mono_ms);
int kira_snapvault_quiesce_end(kira_snapvault_t *vault, uint64_t now_mono_ms);

/* Atomic two-phase rollback commit/abort state machine */
int kira_snapvault_rollback_prepare(kira_snapvault_t *vault,
                                    uint64_t target_gen_id,
                                    uint64_t now_mono_ms,
                                    kira_snapvault_rollback_plan_t *out_plan);
int kira_snapvault_rollback_commit(kira_snapvault_t *vault,
                                   uint64_t now_mono_ms);
int kira_snapvault_rollback_abort(kira_snapvault_t *vault,
                                  uint64_t now_mono_ms);

/* Telemetry and state-name helpers */
int kira_snapvault_stats(const kira_snapvault_t *vault,
                         uint64_t now_mono_ms,
                         kira_snapvault_stats_t *out_stats);
const char *kira_snapvault_tx_state_name(kira_snapvault_tx_state_t state);

#endif /* KIRA_SNAP_H */
