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

uint64_t kira_vkpipe_fnv1a64_update(uint64_t hash, const void *data, size_t len);
uint64_t kira_vkpipe_fnv1a64(const void *data, size_t len);
uint64_t kira_vkpipe_make_key(const void *shader_bytes,
                              size_t shader_len,
                              uint32_t stage_mask,
                              uint64_t state_hash);

/* --------------------------------------------------------------------------
 * Standard 32-Byte Khronos Vulkan Pipeline Cache Header API
 * -------------------------------------------------------------------------- */

kira_vkpipe_status_t kira_vkpipe_hdr_build(
    uint8_t out_buf[KIRA_VKPIPE_HEADER_SIZE],
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]);

kira_vkpipe_status_t kira_vkpipe_hdr_parse(
    const uint8_t *buf,
    size_t buf_len,
    kira_vkpipe_header_t *out_hdr);

kira_vkpipe_status_t kira_vkpipe_hdr_validate(
    const kira_vkpipe_header_t *hdr);

bool kira_vkpipe_hdr_matches_gpu(
    const kira_vkpipe_header_t *hdr,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]);

/* --------------------------------------------------------------------------
 * Bounded LRU Shader Pipeline Cache API
 * -------------------------------------------------------------------------- */

kira_vkpipe_status_t kira_vkpipe_init(
    kira_vkpipe_cache_t *cache,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes);

void kira_vkpipe_destroy(kira_vkpipe_cache_t *cache);
void kira_vkpipe_clear(kira_vkpipe_cache_t *cache);

kira_vkpipe_status_t kira_vkpipe_put(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size);

kira_vkpipe_status_t kira_vkpipe_get(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask);

bool kira_vkpipe_contains(const kira_vkpipe_cache_t *cache, uint64_t key);
bool kira_vkpipe_remove(kira_vkpipe_cache_t *cache, uint64_t key);

void kira_vkpipe_get_stats(
    const kira_vkpipe_cache_t *cache,
    kira_vkpipe_stats_t *out_stats);

/* --------------------------------------------------------------------------
 * Binary Serialization & Deserialization (Khronos Header + Verified Blobs)
 * -------------------------------------------------------------------------- */

size_t kira_vkpipe_serialized_size(const kira_vkpipe_cache_t *cache);

kira_vkpipe_status_t kira_vkpipe_serialize(
    const kira_vkpipe_cache_t *cache,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written);

kira_vkpipe_status_t kira_vkpipe_deserialize(
    kira_vkpipe_cache_t *cache,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded);

/* --------------------------------------------------------------------------
 * Runtime State Hashing, Cache Merge & POSIX FD Persistence
 * -------------------------------------------------------------------------- */

void kira_vkpipe_blob_sha256(const void *data,
                             size_t len,
                             uint8_t out_digest[32]);

void kira_vkpipe_make_key256(const void *shader_bytes,
                             size_t shader_len,
                             uint32_t stage_mask,
                             uint64_t state_hash,
                             uint8_t out_key_sha256[32]);

void kira_vkpipe_compute_hmac256(const uint8_t *key,
                                 size_t key_len,
                                 const uint8_t *payload,
                                 size_t payload_len,
                                 uint8_t out_hmac[32]);

kira_vkpipe_status_t kira_vkpipe_hash_state(
    const kira_vkpipe_state_desc_t *desc,
    uint64_t *out_state_hash);

kira_vkpipe_status_t kira_vkpipe_cache_merge(
    kira_vkpipe_cache_t *dst,
    const kira_vkpipe_cache_t *src,
    bool require_gpu_match,
    size_t *out_merged);

kira_vkpipe_status_t kira_vkpipe_save_fd(
    const kira_vkpipe_cache_t *cache,
    int fd,
    size_t *out_written);

kira_vkpipe_status_t kira_vkpipe_load_fd(
    kira_vkpipe_cache_t *cache,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded);

/* --------------------------------------------------------------------------
 * 256-Bit SHA-256 / HMAC-SHA256 Keyed HugePage Slab Store API
 * -------------------------------------------------------------------------- */

kira_vkpipe_status_t kira_vkpipe_slab_init(
    kira_vkpipe_slab_store_t *store,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes);

void kira_vkpipe_slab_destroy(kira_vkpipe_slab_store_t *store);
void kira_vkpipe_slab_clear(kira_vkpipe_slab_store_t *store);

kira_vkpipe_status_t kira_vkpipe_slab_put(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32],
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size);

kira_vkpipe_status_t kira_vkpipe_slab_get(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32],
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask);

bool kira_vkpipe_slab_contains(
    const kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32]);

bool kira_vkpipe_slab_remove(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[32]);

void kira_vkpipe_slab_get_stats(
    const kira_vkpipe_slab_store_t *store,
    kira_vkpipe_stats_t *out_stats);

size_t kira_vkpipe_slab_serialized_size(const kira_vkpipe_slab_store_t *store);

kira_vkpipe_status_t kira_vkpipe_slab_serialize(
    const kira_vkpipe_slab_store_t *store,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written);

kira_vkpipe_status_t kira_vkpipe_slab_deserialize(
    kira_vkpipe_slab_store_t *store,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded);

kira_vkpipe_status_t kira_vkpipe_slab_merge(
    kira_vkpipe_slab_store_t *dst,
    const kira_vkpipe_slab_store_t *src,
    bool require_gpu_match,
    size_t *out_merged);

kira_vkpipe_status_t kira_vkpipe_slab_save_fd(
    const kira_vkpipe_slab_store_t *store,
    int fd,
    size_t *out_written);

kira_vkpipe_status_t kira_vkpipe_slab_load_fd(
    kira_vkpipe_slab_store_t *store,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded);

int8_t kira_vkpipe_slab_pressure_i8(const kira_vkpipe_slab_store_t *store);
int8_t kira_vkpipe_cache_pressure_i8(const kira_vkpipe_cache_t *cache);
kira_vkpipe_status_t kira_vkpipe_selftest_layer3(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VULKAN_PIPELINE_H */
