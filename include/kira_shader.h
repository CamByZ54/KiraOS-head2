#ifndef KIRA_SHADER_H
#define KIRA_SHADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#define KIRA_SHADER_INDEX_MAGIC     "KSHD"
#define KIRA_SHADER_INDEX_VERSION   1u
#define KIRA_SHADER_DEFAULT_CAP     256u
#define KIRA_SHADER_MAX_CAP         16384u
#define KIRA_SHADER_TAG_MAX         64u
#define KIRA_SHADER_LABEL_MAX       256u
#define KIRA_SHADER_REPLAY_MAX_BYTES (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define KIRA_SHADER_MAX_CACHE_BYTES  (2ULL * 1024ULL * 1024ULL * 1024ULL)

/* Graphics API origin for cached shader pipelines. */
typedef enum {
    KIRA_SHADER_API_VULKAN      = 0,
    KIRA_SHADER_API_DXVK_D3D9   = 1,
    KIRA_SHADER_API_DXVK_D3D11  = 2,
    KIRA_SHADER_API_VKD3D_D3D12 = 3,
    KIRA_SHADER_API_ANDROID_VK  = 4,
    KIRA_SHADER_API_METAL_VK    = 5,
    KIRA_SHADER_API_ZINK_GL     = 6
} kira_shader_api_t;

/* Shader stage bitmask flags. */
typedef enum {
    KIRA_SHADER_STAGE_VERTEX    = (1u << 0),
    KIRA_SHADER_STAGE_FRAGMENT  = (1u << 1),
    KIRA_SHADER_STAGE_COMPUTE   = (1u << 2),
    KIRA_SHADER_STAGE_GEOMETRY  = (1u << 3),
    KIRA_SHADER_STAGE_TESS_CTRL = (1u << 4),
    KIRA_SHADER_STAGE_TESS_EVAL = (1u << 5),
    KIRA_SHADER_STAGE_MESH      = (1u << 6)
} kira_shader_stage_t;

/* Composite cache key: 64-bit pipeline hash + GPU vendor/driver identity. */
typedef struct {
    uint64_t pipeline_hash;
    uint32_t vendor_id;
    uint32_t driver_version;
    char     driver_tag[KIRA_SHADER_TAG_MAX];
} kira_shader_key_t;

/* Cached shader pipeline metadata record. */
typedef struct {
    kira_shader_key_t key;
    kira_shader_api_t api;
    uint32_t          stage_mask;
    uint64_t          blob_offset;
    uint32_t          blob_size;
    uint32_t          blob_crc32;
    uint64_t          hit_count;
    uint64_t          last_access_seq;
    uint64_t          created_epoch;
    char              label[KIRA_SHADER_LABEL_MAX];
} kira_shader_entry_t;

/* Cache telemetry and occupancy statistics. */
typedef struct {
    uint64_t lookups;
    uint64_t hits;
    uint64_t misses;
    uint64_t inserts;
    uint64_t updates;
    uint64_t evictions;
    uint64_t invalidations;
    uint64_t total_blob_bytes;
    uint64_t max_bytes;
    size_t   count;
    size_t   capacity;
} kira_shader_stats_t;

/* Internal intrusive LRU pool node (opaque to callers). */
typedef struct kira_shader_node kira_shader_node_t;

/* O(1) hash-indexed LRU shader pipeline cache. */
typedef struct {
    kira_shader_node_t *nodes;
    int32_t            *buckets;
    kira_huge_buf_t     nodes_buf;
    kira_huge_buf_t     buckets_buf;
    size_t              bucket_count;
    size_t              tombstones;
    size_t              capacity;
    size_t              count;
    uint64_t            max_bytes;
    uint64_t            total_blob_bytes;
    int32_t             lru_head;    /* Most recently used node index, or -1 */
    int32_t             lru_tail;    /* Least recently used node index, or -1 */
    int32_t             free_head;   /* Free pool list head, or -1 */
    uint64_t            access_seq;
    kira_shader_stats_t stats;
    bool                initialized;
} kira_shader_cache_t;

/* Cgroup-capped shader replay policy (<= 2 GiB). */
typedef struct {
    uint64_t cgroup_memory_max;
    uint32_t worker_timeout_ms;
    uint8_t  max_workers;
    bool     prefer_gpl_dxvk;
} kira_shader_replay_policy_t;

/*
 * Contract: kira_shader_replay_policy_validate
 *   requires:   policy != NULL.
 *   ensures:    returns 0 iff memory <= 2 GiB, worker_timeout_ms in [1, 60000],
 *               and max_workers in [1, 16]; negative error code otherwise.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
int kira_shader_replay_policy_validate(const kira_shader_replay_policy_t *policy);

/*
 * Contract: kira_shader_cache_init
 *   requires:   cache != NULL; capacity <= KIRA_SHADER_MAX_CAP (0 uses default).
 *   ensures:    on 0, initializes open-addressed hash table and LRU pool with
 *               clamped max_bytes; returns negative on invalid args or OOM.
 *   terminates: always, in O(capacity + bucket_count) steps.
 *   effects:    allocates backing buffers via kira_huge_alloc and mutates *cache.
 */
int kira_shader_cache_init(kira_shader_cache_t *cache,
                           size_t capacity,
                           uint64_t max_bytes);

/*
 * Contract: kira_shader_cache_destroy
 *   requires:   none (safe on NULL or zeroed cache).
 *   ensures:    frees internal buffers via kira_huge_free and zeroes *cache.
 *   terminates: always (constant-time).
 *   effects:    frees backing memory and mutates *cache.
 */
void kira_shader_cache_destroy(kira_shader_cache_t *cache);

/*
 * Contract: kira_shader_cache_clear
 *   requires:   cache != NULL && cache->initialized (no-op otherwise).
 *   ensures:    removes all cached entries while preserving capacity and max_bytes.
 *   terminates: always, in O(capacity + bucket_count) steps.
 *   effects:    mutates *cache.
 */
void kira_shader_cache_clear(kira_shader_cache_t *cache);

/*
 * Contract: kira_shader_hash_fnv1a64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 64-bit FNV-1a hash of data[0..len-1] (offset basis on NULL).
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint64_t kira_shader_hash_fnv1a64(const void *data, size_t len);

/*
 * Contract: kira_shader_crc32
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns IEEE 802.3 CRC32 checksum of data[0..len-1] (0 on NULL).
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint32_t kira_shader_crc32(const void *data, size_t len);

/*
 * Contract: kira_shader_make_key
 *   requires:   out != NULL.
 *   ensures:    zeroes *out, sets hash/vendor/driver_version, and copies
 *               NUL-terminated driver_tag truncated to KIRA_SHADER_TAG_MAX - 1.
 *   terminates: always, in O(KIRA_SHADER_TAG_MAX) steps.
 *   effects:    writes *out.
 */
void kira_shader_make_key(kira_shader_key_t *out,
                          uint64_t pipeline_hash,
                          uint32_t vendor_id,
                          uint32_t driver_version,
                          const char *driver_tag);

/*
 * Contract: kira_shader_api_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated graphics API name.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_shader_api_str(kira_shader_api_t api);

/*
 * Contract: kira_shader_cache_put
 *   requires:   cache != NULL && cache->initialized && entry != NULL.
 *   ensures:    inserts or updates entry if blob_size <= max_bytes and driver_tag/api
 *               are valid, evicting LRU tail entries as needed without overflow;
 *               returns 0 on success, -1 on invalid args, -2 if over budget.
 *   terminates: always, bounded by cache->count evictions and bucket_count probes.
 *   effects:    mutates *cache nodes, buckets, LRU list, and stats.
 */
int kira_shader_cache_put(kira_shader_cache_t *cache,
                          const kira_shader_entry_t *entry);

/*
 * Contract: kira_shader_cache_get
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    returns 1 and promotes entry to MRU (writing *out if non-NULL) on hit,
 *               0 on miss, or -1 on invalid arguments.
 *   terminates: always, in at most cache->bucket_count probe steps.
 *   effects:    updates *cache stats, LRU order, and optional *out.
 */
int kira_shader_cache_get(kira_shader_cache_t *cache,
                          const kira_shader_key_t *key,
                          kira_shader_entry_t *out);

/*
 * Contract: kira_shader_cache_peek
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    returns 1 and copies entry to *out if found, 0 if absent, -1 on invalid args.
 *   terminates: always, in at most cache->bucket_count probe steps.
 *   effects:    writes *out on hit; does not mutate LRU order or stats.
 */
int kira_shader_cache_peek(const kira_shader_cache_t *cache,
                           const kira_shader_key_t *key,
                           kira_shader_entry_t *out);

/*
 * Contract: kira_shader_cache_remove
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    removes matching entry if present (returning 1), 0 if absent, -1 on invalid args.
 *   terminates: always, in at most cache->bucket_count probe steps.
 *   effects:    mutates cache buckets, LRU list, and invalidation counter on hit.
 */
int kira_shader_cache_remove(kira_shader_cache_t *cache,
                             const kira_shader_key_t *key);

/*
 * Contract: kira_shader_cache_invalidate_driver
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    removes all entries matching vendor_id/driver_tag; returns removed count.
 *   terminates: always, in O(cache->count) iterations.
 *   effects:    mutates cache buckets, LRU list, and invalidation counter.
 */
size_t kira_shader_cache_invalidate_driver(kira_shader_cache_t *cache,
                                           uint32_t vendor_id,
                                           const char *driver_tag);

/*
 * Contract: kira_shader_cache_get_stats
 *   requires:   cache != NULL && cache->initialized && out != NULL.
 *   ensures:    writes live entry/byte counts and hit/miss/eviction counters to *out.
 *   terminates: always (constant-time).
 *   effects:    writes *out.
 */
void kira_shader_cache_get_stats(const kira_shader_cache_t *cache,
                                 kira_shader_stats_t *out);

/*
 * Contract: kira_shader_cache_hit_rate
 *   requires:   cache != NULL && cache->initialized (returns 0.0 otherwise).
 *   ensures:    returns hits / lookups in [0.0, 1.0], or 0.0 if lookups == 0.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
double kira_shader_cache_hit_rate(const kira_shader_cache_t *cache);

/*
 * Contract: kira_shader_cache_save
 *   requires:   cache != NULL && cache->initialized && path is safe (no "..", '-', or ctrl chars).
 *   ensures:    rejects path traversal and symlinks (O_NOFOLLOW); writes CRC32-protected
 *               binary index atomically in MRU -> LRU order.
 *   terminates: always, in O(cache->count) steps.
 *   effects:    creates/renames index file at path; frees temporary buffer before return.
 */
int kira_shader_cache_save(const kira_shader_cache_t *cache, const char *path);

/*
 * Contract: kira_shader_cache_load
 *   requires:   cache != NULL && path is safe (no "..", '-', or ctrl chars).
 *   ensures:    opens path with O_NOFOLLOW, validates 64-byte header, exact file size,
 *               and CRC32 before staging; *cache is untouched on any error.
 *   terminates: always, in O(entry_cnt) steps.
 *   effects:    reads file at path and replaces *cache on 0.
 */
int kira_shader_cache_load(kira_shader_cache_t *cache, const char *path);

/*
 * Contract: kira_shader_validate_spirv_hdr
 *   requires:   buf != NULL with at least len readable bytes.
 *   ensures:    returns 0 iff len >= 20, len % 4 == 0, and LE magic == 0x07230203u;
 *               negative error code on NULL, truncated, unaligned, or bad magic.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
int kira_shader_validate_spirv_hdr(const uint8_t *buf, size_t len);

/*
 * Contract: kira_shader_bytes_to_evict
 *   requires:   none (any uint64_t arguments).
 *   ensures:    returns exact bytes to evict so current_bytes + incoming_bytes fits
 *               within clamped cap_bytes without uint64_t underflow or overflow.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
uint64_t kira_shader_bytes_to_evict(uint64_t current_bytes,
                                    uint64_t incoming_bytes,
                                    uint64_t cap_bytes);


/* ---------- Multi-API GPU ICD Policy & Merkle Shader Vault ---------- */

/* Per-capsule GPU ICD policy enforcing hardware acceleration and VRAM caps. */
typedef struct {
    uint32_t          capsule_id;
    kira_shader_api_t api_origin;
    uint32_t          vendor_id;
    uint32_t          driver_ver;
    bool              allow_software_fallback;
    uint32_t          max_vram_mb;
} kira_icd_policy_t;

/*
 * Contract: kira_shader_compute_vault_key
 *   requires:   out_key != NULL (32 writable bytes); api_origin is a valid shader API.
 *   ensures:    writes deterministic domain-separated SHA-256 vault key to out_key.
 *   terminates: always (fixed 48-byte SHA-256 compression).
 *   effects:    writes out_key[0..31] only.
 */
int kira_shader_compute_vault_key(uint32_t capsule_id,
                                  kira_shader_api_t api_origin,
                                  uint32_t vendor_id,
                                  uint32_t driver_ver,
                                  uint64_t spirv_hash,
                                  uint64_t pipeline_hash,
                                  uint8_t out_key[32]);

/*
 * Contract: kira_shader_icd_policy_check
 *   requires:   pol != NULL with valid api_origin.
 *   ensures:    returns 0 iff software fallback is permitted when is_software_icd is true
 *               and requested_vram_mb <= pol->max_vram_mb; negative errno otherwise.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
int kira_shader_icd_policy_check(const kira_icd_policy_t *pol,
                                 bool is_software_icd,
                                 uint32_t requested_vram_mb);

/*
 * Contract: kira_shader_w32_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff vault key isolation and ICD policy checks pass.
 *   terminates: always (fixed test sequence).
 *   effects:    none (stack-local only).
 */
int kira_shader_w32_selftest(void);

#endif /* KIRA_SHADER_H */
