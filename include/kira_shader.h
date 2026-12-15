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

/* Validates a shader replay policy against bounded cgroup/worker limits:
 * - policy != NULL
 * - 0 < cgroup_memory_max <= KIRA_SHADER_REPLAY_MAX_BYTES (2 GiB)
 * - 0 < worker_timeout_ms <= 60000U
 * - 0 < max_workers <= 16U
 * Returns 0 on success, negative error code on failure. */
int kira_shader_replay_policy_validate(const kira_shader_replay_policy_t *policy);

/* Initializes a shader pipeline cache with given entry capacity and
 * byte budget (max_bytes == 0 or > KIRA_SHADER_REPLAY_MAX_BYTES is clamped
 * to KIRA_SHADER_REPLAY_MAX_BYTES).
 * If capacity == 0, KIRA_SHADER_DEFAULT_CAP is used.
 * Returns 0 on success, negative error code on failure. */
int kira_shader_cache_init(kira_shader_cache_t *cache,
                           size_t capacity,
                           uint64_t max_bytes);

/* Releases all internal memory owned by the cache. Safe on zeroed structs. */
void kira_shader_cache_destroy(kira_shader_cache_t *cache);

/* Removes all cached entries while preserving capacity and budget settings. */
void kira_shader_cache_clear(kira_shader_cache_t *cache);

/* Computes a 64-bit FNV-1a hash suitable for pipeline state / SPIR-V keying. */
uint64_t kira_shader_hash_fnv1a64(const void *data, size_t len);

/* Computes standard IEEE 802.3 CRC32 checksum. */
uint32_t kira_shader_crc32(const void *data, size_t len);

/* Populates a normalized composite key (zero-padded driver_tag). */
void kira_shader_make_key(kira_shader_key_t *out,
                          uint64_t pipeline_hash,
                          uint32_t vendor_id,
                          uint32_t driver_version,
                          const char *driver_tag);

/* Returns canonical string label for a graphics API enum. */
const char *kira_shader_api_str(kira_shader_api_t api);

/* Inserts or updates a shader pipeline entry and promotes it to MRU.
 * Evicts LRU entries if capacity or max_bytes budget would be exceeded.
 * Returns 0 on success, -1 on invalid args, -2 if entry exceeds max_bytes. */
int kira_shader_cache_put(kira_shader_cache_t *cache,
                          const kira_shader_entry_t *entry);

/* Looks up a pipeline entry by composite key.
 * On hit: promotes entry to MRU, increments hit counters, copies to *out (if
 * non-NULL), and returns 1.
 * On miss: increments miss counter and returns 0.
 * Returns -1 on invalid arguments. */
int kira_shader_cache_get(kira_shader_cache_t *cache,
                          const kira_shader_key_t *key,
                          kira_shader_entry_t *out);

/* Read-only lookup that does not alter LRU order or hit/miss statistics.
 * Returns 1 if found, 0 if not found, -1 on invalid arguments. */
int kira_shader_cache_peek(const kira_shader_cache_t *cache,
                           const kira_shader_key_t *key,
                           kira_shader_entry_t *out);

/* Removes a single entry by composite key.
 * Returns 1 if removed, 0 if not found, -1 on invalid arguments. */
int kira_shader_cache_remove(kira_shader_cache_t *cache,
                             const kira_shader_key_t *key);

/* Invalidates all entries matching vendor_id (or any vendor if vendor_id == 0)
 * and driver_tag (or any tag if driver_tag == NULL).
 * Returns the number of entries removed. */
size_t kira_shader_cache_invalidate_driver(kira_shader_cache_t *cache,
                                           uint32_t vendor_id,
                                           const char *driver_tag);

/* Copies a snapshot of cache statistics into *out. */
void kira_shader_cache_get_stats(const kira_shader_cache_t *cache,
                                 kira_shader_stats_t *out);

/* Returns cache hit rate in [0.0, 1.0], or 0.0 if no lookups occurred. */
double kira_shader_cache_hit_rate(const kira_shader_cache_t *cache);

/* Persists the binary shader cache index to disk with CRC32 verification.
 * Entries are serialized in MRU -> LRU order.
 * Returns 0 on success, negative error code on failure. */
int kira_shader_cache_save(const kira_shader_cache_t *cache, const char *path);

/* Loads a binary shader cache index from disk, verifying magic, version, and
 * payload CRC32 before replacing the target cache contents.
 * Returns 0 on success, negative error code on failure (leaving cache intact). */
int kira_shader_cache_load(kira_shader_cache_t *cache, const char *path);

/* Validates a Vulkan SPIR-V binary header:
 * - buf != NULL
 * - len >= 20 (5 32-bit header words)
 * - len % 4 == 0 (32-bit word-aligned)
 * - little-endian SPIR-V magic 0x07230203
 * Returns 0 on success, negative error code on failure. */
int kira_shader_validate_spirv_hdr(const uint8_t *buf, size_t len);

/* Computes the overflow-safe number of bytes to evict so that
 * (current_bytes - evicted + incoming_bytes) <= effective_cap, where
 * effective_cap is cap_bytes clamped to KIRA_SHADER_MAX_CACHE_BYTES
 * (with cap_bytes == 0 defaulting to KIRA_SHADER_MAX_CACHE_BYTES). */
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

/* Computes a domain-separated 256-bit Merkle shader vault key so distinct
 * capsules or graphics API origins never collide in the shader cache.
 * Returns 0 on success, -EINVAL on invalid arguments. */
int kira_shader_compute_vault_key(uint32_t capsule_id,
                                  kira_shader_api_t api_origin,
                                  uint32_t vendor_id,
                                  uint32_t driver_ver,
                                  uint64_t spirv_hash,
                                  uint64_t pipeline_hash,
                                  uint8_t out_key[32]);

/* Enforces per-capsule GPU ICD policy:
 * - Rejects software ICDs (e.g. llvmpipe) with -EPERM when
 *   allow_software_fallback is false.
 * - Rejects requested_vram_mb > max_vram_mb with -ENOMEM.
 * Returns 0 on success, or negative errno (-EINVAL, -EPERM, -ENOMEM). */
int kira_shader_icd_policy_check(const kira_icd_policy_t *pol,
                                 bool is_software_icd,
                                 uint32_t requested_vram_mb);

/* Self-test verifying cross-capsule & cross-API vault key
 * isolation, software ICD rejection, and VRAM cap enforcement.
 * Returns 0 on success, negative error code on failure. */
int kira_shader_w32_selftest(void);

#endif /* KIRA_SHADER_H */
