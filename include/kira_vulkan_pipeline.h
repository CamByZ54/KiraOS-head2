/*
 * KiraOS v2.8.0 - Vulkan Pipeline Cache Binary Header & LRU Shader Pipeline Store
 *
 * Production-grade C11 subsystem for AAA gaming in KiraOS:
 *   - Standard 32-byte Khronos Vulkan Pipeline Cache binary header builder &
 *     validator (VK_PIPELINE_CACHE_HEADER_VERSION_ONE: headerSize == 32,
 *     headerVersion == 1, vendorID, deviceID, pipelineCacheUUID[16]) with
 *     GPU compatibility checking (kira_vkpipe_hdr_matches_gpu)
 *   - Bounded 2 MiB HugePage-slab-backed LRU Shader Pipeline Store with O(1) hash
 *     lookup, O(1) doubly-linked LRU promotion/eviction, strict byte-budget
 *     and entry-count caps, and hit/miss/eviction telemetry counters
 *   - Integrity-checked binary serialization & deserialization carrying the
 *     32-byte Khronos header followed by SHA-256 / HMAC-SHA256 verified blobs
 */

#ifndef KIRA_VULKAN_PIPELINE_H
#define KIRA_VULKAN_PIPELINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Khronos Vulkan Pipeline Cache Header constants (Spec: VkPipelineCacheHeaderVersionOne) */
#define KIRA_VKPIPE_HEADER_SIZE          32u
#define KIRA_VKPIPE_HEADER_VERSION_ONE   1u
#define KIRA_VKPIPE_UUID_SIZE            16u

/* KiraOS serialized store payload constants */
#define KIRA_VKPIPE_BLOB_MAGIC           0x4B565043u /* "KVPC" little-endian */
#define KIRA_VKPIPE_BLOB_FORMAT_VER      1u
#define KIRA_VKPIPE_PAYLOAD_HDR_SIZE     24u
#define KIRA_VKPIPE_RECORD_HDR_SIZE      24u

/* Default cache limits */
#define KIRA_VKPIPE_DEFAULT_MAX_ENTRIES  1024u
#define KIRA_VKPIPE_DEFAULT_MAX_BYTES    (64u * 1024u * 1024u)

/* FNV-1a 64-bit constants */
#define KIRA_VKPIPE_FNV1A64_OFFSET_BASIS 14695981039346656037ULL
#define KIRA_VKPIPE_FNV1A64_PRIME        1099511628211ULL

/* Vulkan shader stage bitmask flags (matching VkShaderStageFlagBits) */
#define KIRA_VKPIPE_STAGE_VERTEX         0x00000001u
#define KIRA_VKPIPE_STAGE_TESS_CTRL      0x00000002u
#define KIRA_VKPIPE_STAGE_TESS_EVAL      0x00000004u
#define KIRA_VKPIPE_STAGE_GEOMETRY       0x00000008u
#define KIRA_VKPIPE_STAGE_FRAGMENT       0x00000010u
#define KIRA_VKPIPE_STAGE_COMPUTE        0x00000020u
#define KIRA_VKPIPE_STAGE_TASK           0x00000040u
#define KIRA_VKPIPE_STAGE_MESH           0x00000080u
#define KIRA_VKPIPE_STAGE_RAYGEN         0x00000100u

/* Status codes */
typedef enum kira_vkpipe_status {
    KIRA_VKPIPE_OK                    =  0,
    KIRA_VKPIPE_ERR_INVALID_ARG       = -1,
    KIRA_VKPIPE_ERR_TRUNCATED         = -2,
    KIRA_VKPIPE_ERR_BAD_HEADER_SIZE   = -3,
    KIRA_VKPIPE_ERR_BAD_HEADER_VER    = -4,
    KIRA_VKPIPE_ERR_GPU_MISMATCH      = -5,
    KIRA_VKPIPE_ERR_NOT_FOUND         = -6,
    KIRA_VKPIPE_ERR_TOO_LARGE         = -7,
    KIRA_VKPIPE_ERR_NO_MEM            = -8,
    KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL  = -9,
    KIRA_VKPIPE_ERR_CORRUPT_DATA      = -10,
    KIRA_VKPIPE_ERR_CHECKSUM          = -11
} kira_vkpipe_status_t;

/* Parsed 32-byte Khronos VK_PIPELINE_CACHE_HEADER_VERSION_ONE */
typedef struct kira_vkpipe_header {
    uint32_t header_size;
    uint32_t header_version;
    uint32_t vendor_id;
    uint32_t device_id;
    uint8_t  pipeline_cache_uuid[KIRA_VKPIPE_UUID_SIZE];
} kira_vkpipe_header_t;

/* Runtime telemetry counters */
typedef struct kira_vkpipe_stats {
    uint64_t hits;
    uint64_t misses;
    uint64_t puts;
    uint64_t updates;
    uint64_t evictions;
    size_t   entry_count;
    size_t   max_entries;
    size_t   used_bytes;
    size_t   max_bytes;
} kira_vkpipe_stats_t;

/* Internal LRU + hash-chained pipeline entry */
typedef struct kira_vkpipe_entry {
    uint64_t                  key;
    uint32_t                  stage_mask;
    uint64_t                  blob_hash;
    uint8_t                  *blob;
    size_t                    blob_size;
    struct kira_vkpipe_entry *lru_prev;
    struct kira_vkpipe_entry *lru_next;
    struct kira_vkpipe_entry *hash_next;
} kira_vkpipe_entry_t;

struct kira_vkpipe_slab;

/* Bounded 2 MiB HugePage-slab-backed LRU Shader Pipeline Store */
typedef struct kira_vkpipe_cache {
    kira_vkpipe_header_t     header;
    kira_huge_buf_t          bucket_arena;
    kira_vkpipe_entry_t    **buckets;
    size_t                   bucket_count;
    struct kira_vkpipe_slab *slab_head;
    kira_vkpipe_entry_t     *lru_head; /* Most recently used */
    kira_vkpipe_entry_t     *lru_tail; /* Least recently used */
    size_t                   entry_count;
    size_t                   max_entries;
    size_t                   used_bytes;
    size_t                   max_bytes;
    uint64_t                 hits;
    uint64_t                 misses;
    uint64_t                 puts;
    uint64_t                 updates;
    uint64_t                 evictions;
} kira_vkpipe_cache_t;

/* 256-bit SHA-256 keyed pipeline slab entry */
typedef struct kira_vkpipe_slab_entry {
    uint8_t                         key_sha256[32];
    uint8_t                         blob_sha256[32];
    uint32_t                        stage_mask;
    uint8_t                        *blob;
    size_t                          blob_size;
    struct kira_vkpipe_slab_entry  *lru_prev;
    struct kira_vkpipe_slab_entry  *lru_next;
    struct kira_vkpipe_slab_entry  *hash_next;
} kira_vkpipe_slab_entry_t;

/* 256-bit SHA-256 / HMAC-SHA256 keyed 2 MiB HugePage slab store */
typedef struct kira_vkpipe_slab_store {
    kira_vkpipe_header_t       header;
    kira_huge_buf_t            bucket_arena;
    kira_vkpipe_slab_entry_t **buckets;
    size_t                     bucket_count;
    struct kira_vkpipe_slab   *slab_head;
    kira_vkpipe_slab_entry_t  *lru_head;
    kira_vkpipe_slab_entry_t  *lru_tail;
    size_t                     entry_count;
    size_t                     max_entries;
    size_t                     used_bytes;
    size_t                     max_bytes;
    uint64_t                   hits;
    uint64_t                   misses;
    uint64_t                   puts;
    uint64_t                   updates;
    uint64_t                   evictions;
} kira_vkpipe_slab_store_t;

/* Canonical runtime Vulkan pipeline state descriptor for deterministic PSO keying */
typedef struct kira_vkpipe_state_desc {
    uint32_t stage_mask;
    uint32_t topology;
    uint32_t raster_flags;
    uint32_t depth_stencil_flags;
    uint32_t blend_flags;
    uint32_t color_format;
    uint32_t depth_format;
    uint32_t sample_count;
    uint32_t push_constant_bytes;
    uint32_t reserved;
    uint64_t desc_layout_hash;
    uint64_t render_pass_hash;
    uint64_t spec_const_hash;
} kira_vkpipe_state_desc_t;

/* --------------------------------------------------------------------------
 * FNV-1a 64-bit Hashing Helpers
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_fnv1a64_update
 *   requires:   len == 0 || data != NULL.
 *   ensures:    returns updated 64-bit FNV-1a hash over data[0..len-1], or hash if data == NULL.
 *   terminates: always, in O(len) time.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_fnv1a64_update(uint64_t hash, const void *data, size_t len);

/*
 * Contract: kira_vkpipe_fnv1a64
 *   requires:   len == 0 || data != NULL.
 *   ensures:    returns 64-bit FNV-1a hash over data[0..len-1].
 *   terminates: always, in O(len) time.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_fnv1a64(const void *data, size_t len);

/*
 * Contract: kira_vkpipe_make_key
 *   requires:   shader_len == 0 || shader_bytes != NULL.
 *   ensures:    returns deterministic 64-bit pipeline key combining shader_bytes, stage_mask, and state_hash.
 *   terminates: always, in O(shader_len) time.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_make_key(const void *shader_bytes,
                              size_t shader_len,
                              uint32_t stage_mask,
                              uint64_t state_hash);

/* --------------------------------------------------------------------------
 * Standard 32-Byte Khronos Vulkan Pipeline Cache Header API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_hdr_build
 *   requires:   out_buf != NULL (32 writable bytes) && uuid != NULL (16 readable bytes).
 *   ensures:    writes valid 32-byte Khronos pipeline cache header v1 to out_buf on KIRA_VKPIPE_OK.
 *   terminates: always (constant-time).
 *   effects:    writes out_buf[0..31].
 */
kira_vkpipe_status_t kira_vkpipe_hdr_build(
    uint8_t out_buf[KIRA_VKPIPE_HEADER_SIZE],
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]);

/*
 * Contract: kira_vkpipe_hdr_parse
 *   requires:   buf != NULL && out_hdr != NULL.
 *   ensures:    returns KIRA_VKPIPE_ERR_TRUNCATED if buf_len < 32; validates header size/version/UUID
 *               and populates *out_hdr on KIRA_VKPIPE_OK.
 *   terminates: always (constant-time).
 *   effects:    writes *out_hdr.
 */
kira_vkpipe_status_t kira_vkpipe_hdr_parse(
    const uint8_t *buf,
    size_t buf_len,
    kira_vkpipe_header_t *out_hdr);

/*
 * Contract: kira_vkpipe_hdr_validate
 *   requires:   hdr != NULL.
 *   ensures:    returns KIRA_VKPIPE_OK iff header_size == 32, header_version == 1, vendor/device != 0,
 *               and uuid is non-zero.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
kira_vkpipe_status_t kira_vkpipe_hdr_validate(
    const kira_vkpipe_header_t *hdr);

/*
 * Contract: kira_vkpipe_hdr_matches_gpu
 *   requires:   hdr != NULL && uuid != NULL.
 *   ensures:    returns true iff hdr is valid and vendor_id, device_id, and uuid match exactly.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vkpipe_hdr_matches_gpu(
    const kira_vkpipe_header_t *hdr,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]);

/* --------------------------------------------------------------------------
 * Bounded LRU Shader Pipeline Cache API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_init
 *   requires:   cache != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes bounded LRU pipeline cache with Khronos header identity on KIRA_VKPIPE_OK;
 *               returns error without leaking memory on failure.
 *   terminates: always.
 *   effects:    allocates cache storage; writes *cache.
 */
kira_vkpipe_status_t kira_vkpipe_init(
    kira_vkpipe_cache_t *cache,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes);

/*
 * Contract: kira_vkpipe_destroy
 *   requires:   cache == NULL or valid cache struct.
 *   ensures:    zeros and frees all owned cache allocations and marks cache uninitialized.
 *   terminates: always.
 *   effects:    frees owned buffers; zeroes *cache.
 */
void kira_vkpipe_destroy(kira_vkpipe_cache_t *cache);

/*
 * Contract: kira_vkpipe_clear
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    evicts all entries while preserving capacity and GPU header identity.
 *   terminates: always, in O(cache->count) time.
 *   effects:    mutates *cache.
 */
void kira_vkpipe_clear(kira_vkpipe_cache_t *cache);

/*
 * Contract: kira_vkpipe_put
 *   requires:   cache != NULL && cache->initialized && blob != NULL && blob_size > 0 && stage_mask != 0.
 *   ensures:    inserts or updates entry with SHA-256 blob digest, evicting LRU entries as needed to
 *               stay within max_entries and max_bytes.
 *   terminates: always.
 *   effects:    mutates *cache; may allocate/free entry blob buffers.
 */
kira_vkpipe_status_t kira_vkpipe_put(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size);

/*
 * Contract: kira_vkpipe_get
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    on hit, verifies blob SHA-256, promotes entry to MRU, writes *out_size and *out_stage_mask,
 *               and copies up to out_cap bytes into out_buf (returning ERR_BUFFER_SMALL if out_cap < size).
 *   terminates: always.
 *   effects:    updates LRU order and hit/miss stats; writes out_buf, *out_size, *out_stage_mask.
 */
kira_vkpipe_status_t kira_vkpipe_get(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask);

/*
 * Contract: kira_vkpipe_contains
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    returns true iff key is present in cache without mutating LRU order or stats.
 *   terminates: always.
 *   effects:    none (pure).
 */
bool kira_vkpipe_contains(const kira_vkpipe_cache_t *cache, uint64_t key);

/*
 * Contract: kira_vkpipe_remove
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    removes key if present and returns true, or false if absent.
 *   terminates: always.
 *   effects:    mutates *cache and frees removed entry storage.
 */
bool kira_vkpipe_remove(kira_vkpipe_cache_t *cache, uint64_t key);

/*
 * Contract: kira_vkpipe_get_stats
 *   requires:   out_stats != NULL.
 *   ensures:    populates *out_stats from cache (zeroed if cache is NULL or uninitialized).
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats.
 */
void kira_vkpipe_get_stats(
    const kira_vkpipe_cache_t *cache,
    kira_vkpipe_stats_t *out_stats);

/* --------------------------------------------------------------------------
 * Binary Serialization & Deserialization (Khronos Header + Verified Blobs)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_serialized_size
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    returns exact serialized byte size (or 0 on overflow / invalid cache).
 *   terminates: always, in O(cache->count) time.
 *   effects:    none (pure).
 */
size_t kira_vkpipe_serialized_size(const kira_vkpipe_cache_t *cache);

/*
 * Contract: kira_vkpipe_serialize
 *   requires:   cache != NULL && cache->initialized && out_buf != NULL.
 *   ensures:    encodes Khronos 32B header, HMAC-SHA256-authenticated entry table, and per-blob SHA-256
 *               into out_buf[0..*out_written-1] on KIRA_VKPIPE_OK.
 *   terminates: always, in O(cache->count + total_bytes) time.
 *   effects:    writes out_buf and *out_written.
 */
kira_vkpipe_status_t kira_vkpipe_serialize(
    const kira_vkpipe_cache_t *cache,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written);

/*
 * Contract: kira_vkpipe_deserialize
 *   requires:   cache != NULL && cache->initialized && in_buf != NULL.
 *   ensures:    validates Khronos header, optional GPU match, HMAC-SHA256, per-blob SHA-256, duplicate
 *               keys, and exact trailing-byte consumption before inserting into cache.
 *   terminates: always, in O(in_len) time.
 *   effects:    mutates *cache and writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_deserialize(
    kira_vkpipe_cache_t *cache,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded);

/* --------------------------------------------------------------------------
 * Runtime State Hashing, Cache Merge & POSIX FD Persistence
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_blob_sha256
 *   requires:   out_digest != NULL (32 writable bytes) && (len == 0 || data != NULL).
 *   ensures:    writes SHA-256 digest of data[0..len-1] to out_digest.
 *   terminates: always, in O(len) time.
 *   effects:    writes out_digest[0..31].
 */
void kira_vkpipe_blob_sha256(const void *data,
                             size_t len,
                             uint8_t out_digest[32]);

/*
 * Contract: kira_vkpipe_make_key256
 *   requires:   out_key_sha256 != NULL (32 writable bytes) && (shader_len == 0 || shader_bytes != NULL).
 *   ensures:    writes domain-separated SHA-256 key over shader_bytes, stage_mask, and state_hash.
 *   terminates: always, in O(shader_len) time.
 *   effects:    writes out_key_sha256[0..31].
 */
void kira_vkpipe_make_key256(const void *shader_bytes,
                             size_t shader_len,
                             uint32_t stage_mask,
                             uint64_t state_hash,
                             uint8_t out_key_sha256[32]);

/*
 * Contract: kira_vkpipe_compute_hmac256
 *   requires:   out_hmac != NULL (32 writable bytes) && (key_len == 0 || key != NULL) &&
 *               (payload_len == 0 || payload != NULL).
 *   ensures:    writes HMAC-SHA256 tag to out_hmac.
 *   terminates: always, in O(key_len + payload_len) time.
 *   effects:    writes out_hmac[0..31].
 */
void kira_vkpipe_compute_hmac256(const uint8_t *key,
                                 size_t key_len,
                                 const uint8_t *payload,
                                 size_t payload_len,
                                 uint8_t out_hmac[32]);

/*
 * Contract: kira_vkpipe_hash_state
 *   requires:   desc != NULL && out_state_hash != NULL.
 *   ensures:    writes canonical 64-bit FNV-1a hash of *desc to *out_state_hash on KIRA_VKPIPE_OK.
 *   terminates: always (constant-time).
 *   effects:    writes *out_state_hash.
 */
kira_vkpipe_status_t kira_vkpipe_hash_state(
    const kira_vkpipe_state_desc_t *desc,
    uint64_t *out_state_hash);

/*
 * Contract: kira_vkpipe_cache_merge
 *   requires:   dst != NULL && dst->initialized && src != NULL && src->initialized.
 *   ensures:    merges verified entries from src into dst, enforcing require_gpu_match when set.
 *   terminates: always, in O(src->count) time.
 *   effects:    mutates *dst and writes *out_merged (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_cache_merge(
    kira_vkpipe_cache_t *dst,
    const kira_vkpipe_cache_t *src,
    bool require_gpu_match,
    size_t *out_merged);

/*
 * Contract: kira_vkpipe_save_fd
 *   requires:   cache != NULL && cache->initialized && fd >= 0.
 *   ensures:    validates regular file via fstat, serializes cache, and writes full payload to fd.
 *   terminates: always, bounded by serialized cache size.
 *   effects:    writes to fd and *out_written (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_save_fd(
    const kira_vkpipe_cache_t *cache,
    int fd,
    size_t *out_written);

/*
 * Contract: kira_vkpipe_load_fd
 *   requires:   cache != NULL && cache->initialized && fd >= 0.
 *   ensures:    validates regular file size via fstat (bounded by max_file_bytes if non-zero), reads
 *               full stream, and deserializes with HMAC/SHA-256 verification.
 *   terminates: always, bounded by file size.
 *   effects:    reads fd; mutates *cache; writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_load_fd(
    kira_vkpipe_cache_t *cache,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded);

/* --------------------------------------------------------------------------
 * 256-Bit SHA-256 / HMAC-SHA256 Keyed HugePage Slab Store API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_slab_init
 *   requires:   store != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes 256-bit keyed slab store on KIRA_VKPIPE_OK without leaking on error.
 *   terminates: always.
 *   effects:    allocates slab and hash table storage; writes *store.
 */
kira_vkpipe_status_t kira_vkpipe_slab_init(
    kira_vkpipe_slab_store_t *store,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes);

/*
 * Contract: kira_vkpipe_slab_destroy
 *   requires:   store == NULL or valid slab store.
 *   ensures:    frees owned slab and index allocations and zeroes *store.
 *   terminates: always.
 *   effects:    frees owned buffers; zeroes *store.
 */
void kira_vkpipe_slab_destroy(kira_vkpipe_slab_store_t *store);

/*
 * Contract: kira_vkpipe_slab_clear
 *   requires:   store != NULL && store->initialized.
 *   ensures:    resets all entries and slab usage while keeping capacity and GPU identity.
 *   terminates: always.
 *   effects:    mutates *store.
 */
void kira_vkpipe_slab_clear(kira_vkpipe_slab_store_t *store);

/*
 * Contract: kira_vkpipe_slab_put
 *   requires:   store != NULL && store->initialized && key_sha256 != NULL && blob != NULL &&
 *               blob_size > 0 && stage_mask != 0.
 *   ensures:    stores or updates entry keyed by 256-bit digest with SHA-256 blob integrity, evicting
 *               LRU entries as needed within max_entries and max_bytes.
 *   terminates: always.
 *   effects:    mutates *store.
 */
kira_vkpipe_status_t kira_vkpipe_slab_put(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32],
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size);

/*
 * Contract: kira_vkpipe_slab_get
 *   requires:   store != NULL && store->initialized && key_sha256 != NULL.
 *   ensures:    verifies blob SHA-256 on hit, promotes entry to MRU, and copies up to out_cap bytes
 *               into out_buf.
 *   terminates: always.
 *   effects:    updates LRU order and stats; writes out_buf, *out_size, *out_stage_mask.
 */
kira_vkpipe_status_t kira_vkpipe_slab_get(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32],
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask);

/*
 * Contract: kira_vkpipe_slab_contains
 *   requires:   store != NULL && store->initialized && key_sha256 != NULL.
 *   ensures:    returns true iff key_sha256 exists in store.
 *   terminates: always.
 *   effects:    none (pure).
 */
bool kira_vkpipe_slab_contains(
    const kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32]);

/*
 * Contract: kira_vkpipe_slab_remove
 *   requires:   store != NULL && store->initialized && key_sha256 != NULL.
 *   ensures:    removes entry matching key_sha256 if present and returns true, else false.
 *   terminates: always.
 *   effects:    mutates *store.
 */
bool kira_vkpipe_slab_remove(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32]);

/*
 * Contract: kira_vkpipe_slab_get_stats
 *   requires:   out_stats != NULL.
 *   ensures:    writes store statistics to *out_stats (zeroed if store is NULL/uninitialized).
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats.
 */
void kira_vkpipe_slab_get_stats(
    const kira_vkpipe_slab_store_t *store,
    kira_vkpipe_stats_t *out_stats);

/*
 * Contract: kira_vkpipe_slab_serialized_size
 *   requires:   store != NULL && store->initialized.
 *   ensures:    returns exact serialized byte size (or 0 on overflow / invalid store).
 *   terminates: always, in O(store->count) time.
 *   effects:    none (pure).
 */
size_t kira_vkpipe_slab_serialized_size(const kira_vkpipe_slab_store_t *store);

/*
 * Contract: kira_vkpipe_slab_serialize
 *   requires:   store != NULL && store->initialized && out_buf != NULL.
 *   ensures:    serializes slab store with Khronos header and HMAC-SHA256 into out_buf[0..*out_written-1].
 *   terminates: always, in O(store->count + total_bytes) time.
 *   effects:    writes out_buf and *out_written.
 */
kira_vkpipe_status_t kira_vkpipe_slab_serialize(
    const kira_vkpipe_slab_store_t *store,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written);

/*
 * Contract: kira_vkpipe_slab_deserialize
 *   requires:   store != NULL && store->initialized && in_buf != NULL.
 *   ensures:    validates header, GPU identity (if require_gpu_match), HMAC-SHA256, per-blob SHA-256,
 *               duplicate 256-bit keys, and exact length before populating store.
 *   terminates: always, in O(in_len) time.
 *   effects:    mutates *store and writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_deserialize(
    kira_vkpipe_slab_store_t *store,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded);

/*
 * Contract: kira_vkpipe_slab_merge
 *   requires:   dst != NULL && dst->initialized && src != NULL && src->initialized.
 *   ensures:    merges verified entries from src into dst, enforcing require_gpu_match when set.
 *   terminates: always, in O(src->count) time.
 *   effects:    mutates *dst and writes *out_merged (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_merge(
    kira_vkpipe_slab_store_t *dst,
    const kira_vkpipe_slab_store_t *src,
    bool require_gpu_match,
    size_t *out_merged);

/*
 * Contract: kira_vkpipe_slab_save_fd
 *   requires:   store != NULL && store->initialized && fd >= 0.
 *   ensures:    validates regular file via fstat and writes serialized slab store to fd.
 *   terminates: always, bounded by serialized size.
 *   effects:    writes to fd and *out_written (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_save_fd(
    const kira_vkpipe_slab_store_t *store,
    int fd,
    size_t *out_written);

/*
 * Contract: kira_vkpipe_slab_load_fd
 *   requires:   store != NULL && store->initialized && fd >= 0.
 *   ensures:    validates regular file via fstat (bounded by max_file_bytes if non-zero), reads
 *               full stream, and deserializes with HMAC/SHA-256 verification.
 *   terminates: always, bounded by file size.
 *   effects:    reads fd; mutates *store; writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_load_fd(
    kira_vkpipe_slab_store_t *store,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded);

/*
 * Contract: kira_vkpipe_slab_pressure_i8
 *   requires:   store == NULL or valid slab store.
 *   ensures:    returns saturation pressure in [0..127] (127 on NULL/uninitialized/corrupt state).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_slab_pressure_i8(const kira_vkpipe_slab_store_t *store);

/*
 * Contract: kira_vkpipe_cache_pressure_i8
 *   requires:   cache == NULL or valid cache.
 *   ensures:    returns saturation pressure in [0..127] (127 on NULL/uninitialized/corrupt state).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_cache_pressure_i8(const kira_vkpipe_cache_t *cache);

/*
 * Contract: kira_vkpipe_selftest_layer3
 *   requires:   none.
 *   ensures:    executes internal self-test of pipeline cache, HMAC, and slab store; returns KIRA_VKPIPE_OK on pass.
 *   terminates: always.
 *   effects:    allocates and frees temporary self-test buffers.
 */
kira_vkpipe_status_t kira_vkpipe_selftest_layer3(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VULKAN_PIPELINE_H */
