/*
 * KiraOS - Vulkan Pipeline Cache Binary Header & LRU Shader Pipeline Store
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_vulkan_pipeline.h"
#include "kira_crypto.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Stage Validation & Overflow-Safe Bounds Helpers
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_STAGE_ALL_KNOWN ( \
    KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_TESS_CTRL | \
    KIRA_VKPIPE_STAGE_TESS_EVAL | KIRA_VKPIPE_STAGE_GEOMETRY | \
    KIRA_VKPIPE_STAGE_FRAGMENT | KIRA_VKPIPE_STAGE_COMPUTE | \
    KIRA_VKPIPE_STAGE_TASK | KIRA_VKPIPE_STAGE_MESH | \
    KIRA_VKPIPE_STAGE_RAYGEN)

/*
 * Contract: kira_vkpipe_stage_mask_valid
 *   requires:   none.
 *   ensures:    returns true iff stage_mask is non-zero, uses only known stage
 *               bits, and belongs to a single mutually-exclusive pipeline family.
 *   terminates: O(1) constant time.
 *   effects:    none (pure).
 */
static bool kira_vkpipe_stage_mask_valid(uint32_t stage_mask) {
    if (stage_mask == 0u || (stage_mask & ~KIRA_VKPIPE_STAGE_ALL_KNOWN) != 0u) {
        return false;
    }
    bool has_classic_gfx = (stage_mask & (KIRA_VKPIPE_STAGE_VERTEX |
                                          KIRA_VKPIPE_STAGE_TESS_CTRL |
                                          KIRA_VKPIPE_STAGE_TESS_EVAL |
                                          KIRA_VKPIPE_STAGE_GEOMETRY)) != 0u;
    bool has_mesh_gfx    = (stage_mask & (KIRA_VKPIPE_STAGE_TASK |
                                          KIRA_VKPIPE_STAGE_MESH)) != 0u;
    bool has_frag        = (stage_mask & KIRA_VKPIPE_STAGE_FRAGMENT) != 0u;
    bool has_any_gfx     = has_classic_gfx || has_mesh_gfx || has_frag;
    bool has_compute     = (stage_mask & KIRA_VKPIPE_STAGE_COMPUTE) != 0u;
    bool has_raygen      = (stage_mask & KIRA_VKPIPE_STAGE_RAYGEN) != 0u;

    /* Classic vertex stages and mesh shading stages are mutually exclusive */
    if (has_classic_gfx && has_mesh_gfx) {
        return false;
    }
    /* Graphics, compute, and ray-tracing pipelines cannot be mixed */
    int families = (has_any_gfx ? 1 : 0) + (has_compute ? 1 : 0) + (has_raygen ? 1 : 0);
    return families == 1;
}

/*
 * Contract: kira_vkpipe_range_valid
 *   requires:   none.
 *   ensures:    returns true iff [offset, offset + size) fits within [0, max_len]
 *               without unsigned wraparound.
 *   terminates: O(1) constant time.
 *   effects:    none (pure).
 */
static inline bool kira_vkpipe_range_valid(size_t offset, size_t size, size_t max_len) {
    return !(offset > max_len || size > max_len - offset);
}

/* --------------------------------------------------------------------------
 * Little-Endian Wire Encoding / Decoding Helpers
 * -------------------------------------------------------------------------- */

static void kira_vkpipe_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t kira_vkpipe_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void kira_vkpipe_write_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static uint64_t kira_vkpipe_read_le64(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/* --------------------------------------------------------------------------
 * Cryptographic Digest & Keying Helpers (SHA-256 / HMAC-SHA256)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_blob_digest64
 *   requires:   data != NULL || len == 0.
 *   ensures:    returns 64-bit little-endian prefix of FIPS 180-4 SHA-256(data, len).
 *   terminates: bounded by len.
 *   effects:    wipes temporary digest buffer on stack.
 */
static uint64_t kira_vkpipe_blob_digest64(const void *data, size_t len) {
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    const uint8_t *bytes = (const uint8_t *)data;
    if (bytes == NULL || len == 0u) {
        static const uint8_t empty_byte = 0u;
        kira_sha256(&empty_byte, 0u, digest);
    } else {
        kira_sha256(bytes, len, digest);
    }
    uint64_t tag = kira_vkpipe_read_le64(digest);
    kira_secure_zero(digest, sizeof(digest));
    return tag;
}

uint64_t kira_vkpipe_fnv1a64_update(uint64_t hash, const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    if (bytes == NULL || len == 0u) {
        return hash;
    }
    for (size_t i = 0u; i < len; ++i) {
        hash ^= (uint64_t)bytes[i];
        hash *= KIRA_VKPIPE_FNV1A64_PRIME;
    }
    return hash;
}

uint64_t kira_vkpipe_fnv1a64(const void *data, size_t len) {
    return kira_vkpipe_fnv1a64_update(KIRA_VKPIPE_FNV1A64_OFFSET_BASIS, data, len);
}

/*
 * Contract: kira_vkpipe_make_key
 *   requires:   shader_bytes != NULL || shader_len == 0.
 *   ensures:    returns deterministic 64-bit domain-separated SHA-256 key over
 *               stage_mask, state_hash, shader_len, and shader_bytes.
 *   terminates: bounded by shader_len.
 *   effects:    wipes temporary SHA-256 context and digest on stack.
 */
uint64_t kira_vkpipe_make_key(const void *shader_bytes,
                              size_t shader_len,
                              uint32_t stage_mask,
                              uint64_t state_hash) {
    static const uint8_t domain_tag[18] = "KIRA-VKPIPE-KEY-V1";
    uint8_t meta[20];
    kira_vkpipe_write_le32(meta + 0u, stage_mask);
    kira_vkpipe_write_le64(meta + 4u, state_hash);
    kira_vkpipe_write_le64(meta + 12u, (uint64_t)shader_len);

    kira_sha256_ctx_t ctx;
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    kira_sha256_update(&ctx, meta, sizeof(meta));
    if (shader_bytes != NULL && shader_len > 0u) {
        kira_sha256_update(&ctx, (const uint8_t *)shader_bytes, shader_len);
    }
    kira_sha256_final(&ctx, digest);

    uint64_t key = kira_vkpipe_read_le64(digest);
    kira_secure_zero(&ctx, sizeof(ctx));
    kira_secure_zero(digest, sizeof(digest));
    return key;
}

/* --------------------------------------------------------------------------
 * Standard 32-Byte Khronos Vulkan Pipeline Cache Header API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_hdr_build
 *   requires:   out_buf != NULL (32 bytes) && uuid != NULL (16 bytes).
 *   ensures:    encodes VK_PIPELINE_CACHE_HEADER_VERSION_ONE in little-endian.
 *   terminates: O(1) constant time.
 *   effects:    writes 32 bytes to out_buf.
 */
kira_vkpipe_status_t kira_vkpipe_hdr_build(
    uint8_t out_buf[KIRA_VKPIPE_HEADER_SIZE],
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]) {
    if (out_buf == NULL || uuid == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    kira_vkpipe_write_le32(out_buf + 0u, KIRA_VKPIPE_HEADER_SIZE);
    kira_vkpipe_write_le32(out_buf + 4u, KIRA_VKPIPE_HEADER_VERSION_ONE);
    kira_vkpipe_write_le32(out_buf + 8u, vendor_id);
    kira_vkpipe_write_le32(out_buf + 12u, device_id);
    memcpy(out_buf + 16u, uuid, KIRA_VKPIPE_UUID_SIZE);
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_hdr_validate
 *   requires:   hdr != NULL.
 *   ensures:    returns KIRA_VKPIPE_OK iff header_size == 32 and version == 1.
 *   terminates: O(1) constant time.
 *   effects:    none (pure).
 */
kira_vkpipe_status_t kira_vkpipe_hdr_validate(const kira_vkpipe_header_t *hdr) {
    if (hdr == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (hdr->header_size != KIRA_VKPIPE_HEADER_SIZE) {
        return KIRA_VKPIPE_ERR_BAD_HEADER_SIZE;
    }
    if (hdr->header_version != KIRA_VKPIPE_HEADER_VERSION_ONE) {
        return KIRA_VKPIPE_ERR_BAD_HEADER_VER;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_hdr_parse
 *   requires:   buf != NULL && out_hdr != NULL.
 *   ensures:    parses and validates 32-byte Khronos header into *out_hdr on OK.
 *   terminates: O(1) constant time.
 *   effects:    writes *out_hdr on KIRA_VKPIPE_OK.
 */
kira_vkpipe_status_t kira_vkpipe_hdr_parse(
    const uint8_t *buf,
    size_t buf_len,
    kira_vkpipe_header_t *out_hdr) {
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (buf_len < KIRA_VKPIPE_HEADER_SIZE) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    kira_vkpipe_header_t parsed;
    parsed.header_size    = kira_vkpipe_read_le32(buf + 0u);
    parsed.header_version = kira_vkpipe_read_le32(buf + 4u);
    parsed.vendor_id      = kira_vkpipe_read_le32(buf + 8u);
    parsed.device_id      = kira_vkpipe_read_le32(buf + 12u);
    memcpy(parsed.pipeline_cache_uuid, buf + 16u, KIRA_VKPIPE_UUID_SIZE);

    kira_vkpipe_status_t st = kira_vkpipe_hdr_validate(&parsed);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    *out_hdr = parsed;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_hdr_matches_gpu
 *   requires:   hdr != NULL && uuid != NULL.
 *   ensures:    returns true iff header is valid and vendor/device/UUID match.
 *   terminates: O(1) constant time.
 *   effects:    none (pure).
 */
bool kira_vkpipe_hdr_matches_gpu(
    const kira_vkpipe_header_t *hdr,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE]) {
    if (hdr == NULL || uuid == NULL) {
        return false;
    }
    if (kira_vkpipe_hdr_validate(hdr) != KIRA_VKPIPE_OK) {
        return false;
    }
    if (hdr->vendor_id != vendor_id || hdr->device_id != device_id) {
        return false;
    }
    return kira_ct_memcmp(hdr->pipeline_cache_uuid, uuid, KIRA_VKPIPE_UUID_SIZE) == 0;
}

/* --------------------------------------------------------------------------
 * Internal Hash Table & LRU Doubly-Linked List Helpers
 * -------------------------------------------------------------------------- */

static size_t kira_vkpipe_choose_buckets(size_t max_entries) {
    size_t target = 16u;
    size_t desired = (max_entries > (SIZE_MAX / 2u)) ? 65536u : (max_entries * 2u);
    if (desired > 65536u) {
        desired = 65536u;
    }
    while (target < desired && target < 65536u) {
        target <<= 1u;
    }
    return target;
}

static size_t kira_vkpipe_bucket_index(const kira_vkpipe_cache_t *cache, uint64_t key) {
    /* Mix upper and lower bits before masking with power-of-2 bucket count */
    uint64_t mixed = key ^ (key >> 33u);
    return (size_t)(mixed & (uint64_t)(cache->bucket_count - 1u));
}

static kira_vkpipe_entry_t *kira_vkpipe_find_entry(
    const kira_vkpipe_cache_t *cache,
    uint64_t key) {
    size_t idx = kira_vkpipe_bucket_index(cache, key);
    kira_vkpipe_entry_t *cur = cache->buckets[idx];
    while (cur != NULL) {
        if (cur->key == key) {
            return cur;
        }
        cur = cur->hash_next;
    }
    return NULL;
}

static void kira_vkpipe_lru_unlink(kira_vkpipe_cache_t *cache, kira_vkpipe_entry_t *e) {
    if (e->lru_prev != NULL) {
        e->lru_prev->lru_next = e->lru_next;
    } else {
        cache->lru_head = e->lru_next;
    }

    if (e->lru_next != NULL) {
        e->lru_next->lru_prev = e->lru_prev;
    } else {
        cache->lru_tail = e->lru_prev;
    }

    e->lru_prev = NULL;
    e->lru_next = NULL;
}

static void kira_vkpipe_lru_push_front(kira_vkpipe_cache_t *cache, kira_vkpipe_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = cache->lru_head;
    if (cache->lru_head != NULL) {
        cache->lru_head->lru_prev = e;
    } else {
        cache->lru_tail = e;
    }
    cache->lru_head = e;
}

static void kira_vkpipe_lru_promote(kira_vkpipe_cache_t *cache, kira_vkpipe_entry_t *e) {
    if (cache->lru_head == e) {
        return;
    }
    kira_vkpipe_lru_unlink(cache, e);
    kira_vkpipe_lru_push_front(cache, e);
}

static void kira_vkpipe_hash_unlink(kira_vkpipe_cache_t *cache, kira_vkpipe_entry_t *e) {
    size_t idx = kira_vkpipe_bucket_index(cache, e->key);
    kira_vkpipe_entry_t **pp = &cache->buckets[idx];
    while (*pp != NULL) {
        if (*pp == e) {
            *pp = e->hash_next;
            e->hash_next = NULL;
            return;
        }
        pp = &(*pp)->hash_next;
    }
}

static void kira_vkpipe_evict_tail(kira_vkpipe_cache_t *cache) {
    kira_vkpipe_entry_t *victim = cache->lru_tail;
    if (victim == NULL) {
        return;
    }
    kira_vkpipe_lru_unlink(cache, victim);
    kira_vkpipe_hash_unlink(cache, victim);

    cache->entry_count--;
    cache->used_bytes -= victim->blob_size;
    cache->evictions++;

    free(victim->blob);
    free(victim);
}

/* --------------------------------------------------------------------------
 * Bounded LRU Shader Pipeline Cache API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_init
 *   requires:   cache != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes empty bounded LRU cache and allocates hash buckets.
 *   terminates: bounded by bucket count (<= 65536).
 *   effects:    allocates bucket array and mutates *cache.
 */
kira_vkpipe_status_t kira_vkpipe_init(
    kira_vkpipe_cache_t *cache,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes) {
    if (cache == NULL || uuid == NULL || max_entries == 0u || max_bytes == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    memset(cache, 0, sizeof(*cache));
    cache->header.header_size    = KIRA_VKPIPE_HEADER_SIZE;
    cache->header.header_version = KIRA_VKPIPE_HEADER_VERSION_ONE;
    cache->header.vendor_id      = vendor_id;
    cache->header.device_id      = device_id;
    memcpy(cache->header.pipeline_cache_uuid, uuid, KIRA_VKPIPE_UUID_SIZE);

    size_t bcount = kira_vkpipe_choose_buckets(max_entries);
    cache->buckets = (kira_vkpipe_entry_t **)calloc(bcount, sizeof(kira_vkpipe_entry_t *));
    if (cache->buckets == NULL) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    cache->bucket_count = bcount;
    cache->max_entries  = max_entries;
    cache->max_bytes    = max_bytes;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_clear
 *   requires:   cache == NULL or valid initialized cache.
 *   ensures:    frees all entries and resets entry_count and used_bytes to 0.
 *   terminates: bounded by cache->entry_count.
 *   effects:    frees entry allocations and clears bucket table.
 */
void kira_vkpipe_clear(kira_vkpipe_cache_t *cache) {
    if (cache == NULL) {
        return;
    }

    kira_vkpipe_entry_t *cur = cache->lru_head;
    while (cur != NULL) {
        kira_vkpipe_entry_t *next = cur->lru_next;
        free(cur->blob);
        free(cur);
        cur = next;
    }

    if (cache->buckets != NULL && cache->bucket_count > 0u) {
        memset(cache->buckets, 0, cache->bucket_count * sizeof(kira_vkpipe_entry_t *));
    }

    cache->lru_head    = NULL;
    cache->lru_tail    = NULL;
    cache->entry_count = 0u;
    cache->used_bytes  = 0u;
}

/*
 * Contract: kira_vkpipe_destroy
 *   requires:   cache == NULL or valid initialized cache.
 *   ensures:    frees all entries and bucket table, then zeroes *cache.
 *   terminates: bounded by cache->entry_count.
 *   effects:    frees all heap memory owned by cache.
 */
void kira_vkpipe_destroy(kira_vkpipe_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    kira_vkpipe_clear(cache);
    free(cache->buckets);
    memset(cache, 0, sizeof(*cache));
}

/*
 * Contract: kira_vkpipe_put
 *   requires:   cache initialized, stage_mask valid, blob != NULL, 0 < blob_size <= max_bytes.
 *   ensures:    inserts or updates entry keyed by `key` with SHA-256 blob_hash,
 *               promoting to MRU and evicting LRU entries to maintain caps.
 *   terminates: bounded by entry_count evictions and blob_size copy/hash.
 *   effects:    allocates blob/entry, may evict older entries, updates stats.
 */
kira_vkpipe_status_t kira_vkpipe_put(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (!kira_vkpipe_stage_mask_valid(stage_mask)) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (blob_size == 0u || blob == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (blob_size > cache->max_bytes || blob_size > UINT32_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }

    uint8_t *copy = (uint8_t *)malloc(blob_size);
    if (copy == NULL) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    memcpy(copy, blob, blob_size);

    uint64_t hash = kira_vkpipe_blob_digest64(copy, blob_size);
    kira_vkpipe_entry_t *existing = kira_vkpipe_find_entry(cache, key);

    if (existing != NULL) {
        free(existing->blob);
        cache->used_bytes -= existing->blob_size;

        existing->blob       = copy;
        existing->blob_size  = blob_size;
        existing->stage_mask = stage_mask;
        existing->blob_hash  = hash;
        cache->updates++;

        kira_vkpipe_lru_promote(cache, existing);

        /* Evict oldest other entries using overflow-safe budget comparison */
        while (blob_size > cache->max_bytes - cache->used_bytes &&
               cache->lru_tail != existing) {
            kira_vkpipe_evict_tail(cache);
        }
        cache->used_bytes += blob_size;
        return KIRA_VKPIPE_OK;
    }

    kira_vkpipe_entry_t *entry = (kira_vkpipe_entry_t *)calloc(1u, sizeof(*entry));
    if (entry == NULL) {
        free(copy);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    entry->key        = key;
    entry->stage_mask = stage_mask;
    entry->blob_hash  = hash;
    entry->blob       = copy;
    entry->blob_size  = blob_size;

    /* Enforce entry-count and overflow-safe byte-budget caps via LRU eviction */
    while (cache->entry_count >= cache->max_entries ||
           blob_size > cache->max_bytes - cache->used_bytes) {
        if (cache->lru_tail == NULL) {
            break;
        }
        kira_vkpipe_evict_tail(cache);
    }

    size_t idx = kira_vkpipe_bucket_index(cache, key);
    entry->hash_next = cache->buckets[idx];
    cache->buckets[idx] = entry;

    kira_vkpipe_lru_push_front(cache, entry);
    cache->entry_count++;
    cache->used_bytes += blob_size;
    cache->puts++;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_get
 *   requires:   cache initialized.
 *   ensures:    copies entry blob to out_buf if found and out_cap >= blob_size,
 *               promoting entry to MRU; otherwise returns NOT_FOUND or BUFFER_TOO_SMALL.
 *   terminates: bounded by hash chain length and blob_size copy.
 *   effects:    promotes entry in LRU, increments hits or misses, writes out_buf/out_size/out_stage_mask.
 */
kira_vkpipe_status_t kira_vkpipe_get(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    kira_vkpipe_entry_t *entry = kira_vkpipe_find_entry(cache, key);
    if (entry == NULL) {
        cache->misses++;
        return KIRA_VKPIPE_ERR_NOT_FOUND;
    }

    if (out_size != NULL) {
        *out_size = entry->blob_size;
    }
    if (out_stage_mask != NULL) {
        *out_stage_mask = entry->stage_mask;
    }

    if (entry->blob_size > 0u && (out_buf == NULL || out_cap < entry->blob_size)) {
        return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
    }

    if (entry->blob_size > 0u) {
        memcpy(out_buf, entry->blob, entry->blob_size);
    }

    kira_vkpipe_lru_promote(cache, entry);
    cache->hits++;
    return KIRA_VKPIPE_OK;
}

bool kira_vkpipe_contains(const kira_vkpipe_cache_t *cache, uint64_t key) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u) {
        return false;
    }
    return kira_vkpipe_find_entry(cache, key) != NULL;
}

bool kira_vkpipe_remove(kira_vkpipe_cache_t *cache, uint64_t key) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u) {
        return false;
    }
    kira_vkpipe_entry_t *entry = kira_vkpipe_find_entry(cache, key);
    if (entry == NULL) {
        return false;
    }

    kira_vkpipe_lru_unlink(cache, entry);
    kira_vkpipe_hash_unlink(cache, entry);
    cache->entry_count--;
    cache->used_bytes -= entry->blob_size;

    free(entry->blob);
    free(entry);
    return true;
}

void kira_vkpipe_get_stats(
    const kira_vkpipe_cache_t *cache,
    kira_vkpipe_stats_t *out_stats) {
    if (cache == NULL || out_stats == NULL) {
        return;
    }
    out_stats->hits        = cache->hits;
    out_stats->misses      = cache->misses;
    out_stats->puts        = cache->puts;
    out_stats->updates     = cache->updates;
    out_stats->evictions   = cache->evictions;
    out_stats->entry_count = cache->entry_count;
    out_stats->max_entries = cache->max_entries;
    out_stats->used_bytes  = cache->used_bytes;
    out_stats->max_bytes   = cache->max_bytes;
}

/* --------------------------------------------------------------------------
 * Binary Serialization & Deserialization
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_serialized_size
 *   requires:   cache == NULL or valid initialized cache.
 *   ensures:    returns exact byte length needed for serialization, or 0 on
 *               NULL input or size_t overflow.
 *   terminates: bounded by cache->entry_count.
 *   effects:    none (pure).
 */
size_t kira_vkpipe_serialized_size(const kira_vkpipe_cache_t *cache) {
    if (cache == NULL) {
        return 0u;
    }
    size_t total = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    const kira_vkpipe_entry_t *cur = cache->lru_tail;
    while (cur != NULL) {
        if (cur->blob_size > SIZE_MAX - KIRA_VKPIPE_RECORD_HDR_SIZE) {
            return 0u;
        }
        size_t rec_len = KIRA_VKPIPE_RECORD_HDR_SIZE + cur->blob_size;
        if (rec_len > SIZE_MAX - total) {
            return 0u;
        }
        total += rec_len;
        cur = cur->lru_prev;
    }
    return total;
}

/*
 * Contract: kira_vkpipe_serialize
 *   requires:   cache initialized; out_buf != NULL && out_cap >= serialized_size(cache).
 *   ensures:    writes 32-byte Khronos header, 24-byte payload header with
 *               HMAC-SHA256 tag (keyed by the 32-byte Khronos header), and
 *               LRU-to-MRU records with SHA-256 blob tags.
 *   terminates: bounded by cache->entry_count and total serialized bytes.
 *   effects:    writes out_buf, updates *out_written if non-NULL, wipes MAC on stack.
 */
kira_vkpipe_status_t kira_vkpipe_serialize(
    const kira_vkpipe_cache_t *cache,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written) {
    if (cache == NULL || cache->buckets == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    if (cache->entry_count > UINT32_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    size_t needed = kira_vkpipe_serialized_size(cache);
    if (needed == 0u) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    if (out_written != NULL) {
        *out_written = needed;
    }
    if (out_buf == NULL || out_cap < needed) {
        return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
    }

    /* 1. Standard 32-byte Khronos VK_PIPELINE_CACHE_HEADER_VERSION_ONE */
    kira_vkpipe_status_t st = kira_vkpipe_hdr_build(
        out_buf,
        cache->header.vendor_id,
        cache->header.device_id,
        cache->header.pipeline_cache_uuid);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    /* 2. Serialize records from LRU tail to MRU head so deserialize restores LRU order */
    size_t records_offset = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    size_t pos = records_offset;

    const kira_vkpipe_entry_t *cur = cache->lru_tail;
    while (cur != NULL) {
        kira_vkpipe_write_le64(out_buf + pos + 0u, cur->key);
        kira_vkpipe_write_le32(out_buf + pos + 8u, cur->stage_mask);
        kira_vkpipe_write_le32(out_buf + pos + 12u, (uint32_t)cur->blob_size);
        kira_vkpipe_write_le64(out_buf + pos + 16u, cur->blob_hash);
        pos += KIRA_VKPIPE_RECORD_HDR_SIZE;
        if (cur->blob_size > 0u) {
            memcpy(out_buf + pos, cur->blob, cur->blob_size);
            pos += cur->blob_size;
        }
        cur = cur->lru_prev;
    }

    /* 3. Write 24-byte KiraOS store payload header with HMAC-SHA256 tag */
    uint8_t mac[KIRA_SHA256_DIGEST_SIZE];
    kira_hmac_sha256(
        out_buf,
        KIRA_VKPIPE_HEADER_SIZE,
        out_buf + records_offset,
        pos - records_offset,
        mac);
    uint64_t checksum = kira_vkpipe_read_le64(mac);
    kira_secure_zero(mac, sizeof(mac));

    uint8_t *phdr = out_buf + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER);
    kira_vkpipe_write_le32(phdr + 8u, (uint32_t)cache->entry_count);
    kira_vkpipe_write_le32(phdr + 12u, 0u);
    kira_vkpipe_write_le64(phdr + 16u, checksum);

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_deserialize
 *   requires:   cache initialized (max_entries > 0, max_bytes > 0) && in_buf != NULL.
 *   ensures:    fail-closed validation of 32-byte Khronos header, optional GPU match,
 *               24-byte payload header, whole-payload HMAC-SHA256 tag (constant-time),
 *               and all record bounds/stage_masks/SHA-256 blob hashes/key uniqueness
 *               using a 2 MiB MADV_HUGEPAGE staging arena when >= 2 MiB, before
 *               inserting validated entries into cache.
 *   terminates: bounded by in_len and entry_count.
 *   effects:    allocates/frees temporary staging arena, mutates cache on valid input,
 *               writes *out_loaded if non-NULL.
 */
kira_vkpipe_status_t kira_vkpipe_deserialize(
    kira_vkpipe_cache_t *cache,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u ||
        cache->max_entries == 0u || cache->max_bytes == 0u || in_buf == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    /* 1. Validate 32-byte Khronos header */
    kira_vkpipe_header_t hdr;
    kira_vkpipe_status_t st = kira_vkpipe_hdr_parse(in_buf, in_len, &hdr);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    if (require_gpu_match &&
        !kira_vkpipe_hdr_matches_gpu(
            &hdr,
            cache->header.vendor_id,
            cache->header.device_id,
            cache->header.pipeline_cache_uuid)) {
        return KIRA_VKPIPE_ERR_GPU_MISMATCH;
    }

    /* 2. Validate 24-byte KiraOS payload header */
    size_t min_len = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    if (in_len < min_len) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    const uint8_t *phdr = in_buf + KIRA_VKPIPE_HEADER_SIZE;
    uint32_t magic       = kira_vkpipe_read_le32(phdr + 0u);
    uint32_t format_ver  = kira_vkpipe_read_le32(phdr + 4u);
    uint32_t entry_count = kira_vkpipe_read_le32(phdr + 8u);
    uint32_t reserved    = kira_vkpipe_read_le32(phdr + 12u);

    if (magic != KIRA_VKPIPE_BLOB_MAGIC ||
        format_ver != KIRA_VKPIPE_BLOB_FORMAT_VER ||
        reserved != 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* 3. Verify whole-payload HMAC-SHA256 tag (constant-time) */
    size_t records_offset = min_len;
    size_t records_len    = in_len - records_offset;
    uint8_t actual_mac[KIRA_SHA256_DIGEST_SIZE];
    kira_hmac_sha256(
        in_buf,
        KIRA_VKPIPE_HEADER_SIZE,
        in_buf + records_offset,
        records_len,
        actual_mac);
    int mac_diff = kira_ct_memcmp(actual_mac, phdr + 16u, sizeof(uint64_t));
    kira_secure_zero(actual_mac, sizeof(actual_mac));
    if (mac_diff != 0) {
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    /* 4. Pre-validate all record bounds, stage masks, uniqueness & SHA-256 blob hashes */
    if ((uint64_t)entry_count > (uint64_t)records_len / KIRA_VKPIPE_RECORD_HDR_SIZE) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    size_t seen_cap = 0u;
    kira_huge_buf_t seen_arena = { NULL, 0u, false };
    uint64_t *seen_keys = NULL;
    uint8_t *seen_used = NULL;
    if (entry_count > 1u) {
        size_t ec = (size_t)entry_count;
        if (ec > (SIZE_MAX / 2u)) {
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        seen_cap = 16u;
        size_t want = ec * 2u;
        while (seen_cap < want && seen_cap <= (SIZE_MAX / 2u)) {
            seen_cap <<= 1u;
        }
        if (seen_cap < want ||
            seen_cap > SIZE_MAX / (sizeof(uint64_t) + sizeof(uint8_t))) {
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        size_t keys_bytes = seen_cap * sizeof(uint64_t);
        size_t total_arena_bytes = keys_bytes + seen_cap * sizeof(uint8_t);
        if (!kira_huge_alloc(total_arena_bytes, true, &seen_arena)) {
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        seen_keys = (uint64_t *)seen_arena.ptr;
        seen_used = (uint8_t *)seen_arena.ptr + keys_bytes;
    }

    size_t pos = records_offset;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_RECORD_HDR_SIZE, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        uint64_t key        = kira_vkpipe_read_le64(in_buf + pos + 0u);
        uint32_t stage_mask = kira_vkpipe_read_le32(in_buf + pos + 8u);
        uint32_t blob_size  = kira_vkpipe_read_le32(in_buf + pos + 12u);
        const uint8_t *expected_blob_tag = in_buf + pos + 16u;
        pos += KIRA_VKPIPE_RECORD_HDR_SIZE;

        if (!kira_vkpipe_stage_mask_valid(stage_mask) || blob_size == 0u) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (!kira_vkpipe_range_valid(pos, (size_t)blob_size, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        uint8_t blob_digest[KIRA_SHA256_DIGEST_SIZE];
        kira_sha256(in_buf + pos, (size_t)blob_size, blob_digest);
        int blob_diff = kira_ct_memcmp(blob_digest, expected_blob_tag, sizeof(uint64_t));
        kira_secure_zero(blob_digest, sizeof(blob_digest));
        if (blob_diff != 0) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_CHECKSUM;
        }

        if (seen_keys != NULL) {
            size_t slot = (size_t)((key ^ (key >> 33u)) & (uint64_t)(seen_cap - 1u));
            while (seen_used[slot]) {
                if (seen_keys[slot] == key) {
                    kira_huge_free(&seen_arena);
                    return KIRA_VKPIPE_ERR_CORRUPT_DATA;
                }
                slot = (slot + 1u) & (seen_cap - 1u);
            }
            seen_used[slot] = 1u;
            seen_keys[slot] = key;
        }
        pos += (size_t)blob_size;
    }

    kira_huge_free(&seen_arena);

    if (pos != in_len) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* 5. Load validated entries in order (LRU -> MRU) */
    pos = records_offset;
    size_t loaded = 0u;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        uint64_t key        = kira_vkpipe_read_le64(in_buf + pos + 0u);
        uint32_t stage_mask = kira_vkpipe_read_le32(in_buf + pos + 8u);
        uint32_t blob_size  = kira_vkpipe_read_le32(in_buf + pos + 12u);
        pos += KIRA_VKPIPE_RECORD_HDR_SIZE;

        const uint8_t *blob_ptr = (blob_size > 0u) ? (in_buf + pos) : NULL;
        kira_vkpipe_status_t put_st = kira_vkpipe_put(
            cache, key, stage_mask, blob_ptr, (size_t)blob_size);
        if (put_st == KIRA_VKPIPE_OK) {
            loaded++;
        } else if (put_st == KIRA_VKPIPE_ERR_TOO_LARGE) {
            /* Skip oversized entry if destination cache has a tighter byte cap */
        } else {
            return put_st;
        }
        pos += (size_t)blob_size;
    }

    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_VKPIPE_OK;
}
