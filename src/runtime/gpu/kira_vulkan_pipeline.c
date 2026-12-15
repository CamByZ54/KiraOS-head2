/*
 * KiraOS - Vulkan Pipeline Cache Binary Header, 256-bit SHA-256/HMAC-SHA256
 * Keyed Store & 2 MiB HugePage Slab Allocator
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_vulkan_pipeline.h"
#include "kira_crypto.h"
#include "kira_hugepage.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Layer-3 Format & 2 MiB HugePage Slab Constants
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_BLOB_FORMAT_VER_V2   2u
#define KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE  48u /* magic(4)+ver(4)+count(4)+res(4)+hmac_sha256(32) */
#define KIRA_VKPIPE_V2_RECORD_HDR_SIZE   72u /* key_sha256(32)+stage(4)+size(4)+blob_sha256(32) */
#define KIRA_VKPIPE_SLAB_ALIGN           16u

#define KIRA_VKPIPE_STAGE_ALL_KNOWN ( \
    KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_TESS_CTRL | \
    KIRA_VKPIPE_STAGE_TESS_EVAL | KIRA_VKPIPE_STAGE_GEOMETRY | \
    KIRA_VKPIPE_STAGE_FRAGMENT | KIRA_VKPIPE_STAGE_COMPUTE | \
    KIRA_VKPIPE_STAGE_TASK | KIRA_VKPIPE_STAGE_MESH | \
    KIRA_VKPIPE_STAGE_RAYGEN)

/* --------------------------------------------------------------------------
 * Stage Validation & Overflow-Safe Bounds Helpers
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_stage_mask_valid
 *   requires:   none.
 *   ensures:    returns true iff stage_mask is non-zero, uses only known stage
 *               bits, belongs to exactly one pipeline family (graphics,
 *               compute, or raygen), and does not mix classic and mesh stages.
 *   terminates: always (constant-time).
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

    if (has_classic_gfx && has_mesh_gfx) {
        return false;
    }
    int families = (has_any_gfx ? 1 : 0) + (has_compute ? 1 : 0) + (has_raygen ? 1 : 0);
    return families == 1;
}

/*
 * Contract: kira_vkpipe_range_valid
 *   requires:   none.
 *   ensures:    returns true iff offset + size <= max_len without integer overflow.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool kira_vkpipe_range_valid(size_t offset, size_t size, size_t max_len) {
    return !(offset > max_len || size > max_len - offset);
}

/* --------------------------------------------------------------------------
 * Little-Endian Wire Encoding / Decoding Helpers
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_write_le32
 *   requires:   p != NULL with at least 4 writable bytes.
 *   ensures:    encodes v in little-endian byte order at p[0..3].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..3].
 */
static void kira_vkpipe_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: kira_vkpipe_read_le32
 *   requires:   p != NULL with at least 4 readable bytes.
 *   ensures:    returns 32-bit unsigned value decoded in little-endian order.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint32_t kira_vkpipe_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: kira_vkpipe_write_le64
 *   requires:   p != NULL with at least 8 writable bytes.
 *   ensures:    encodes v in little-endian byte order at p[0..7].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..7].
 */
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

/*
 * Contract: kira_vkpipe_read_le64
 *   requires:   p != NULL with at least 8 readable bytes.
 *   ensures:    returns 64-bit unsigned value decoded in little-endian order.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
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
 * Full 256-Bit Cryptographic Digest & Keying Helpers (SHA-256 / HMAC-SHA256)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_blob_sha256
 *   requires:   out_digest != NULL (32 writable bytes); data != NULL when len > 0.
 *   ensures:    writes FIPS 180-4 SHA-256 digest of data[0..len-1] (or empty
 *               message when data == NULL or len == 0) to out_digest.
 *   terminates: always, in O(len) steps.
 *   effects:    writes out_digest[0..31].
 */
void kira_vkpipe_blob_sha256(const void *data,
                             size_t len,
                             uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_digest == NULL) {
        return;
    }
    const uint8_t *bytes = (const uint8_t *)data;
    if (bytes == NULL || len == 0u) {
        static const uint8_t empty_byte = 0u;
        kira_sha256(&empty_byte, 0u, out_digest);
    } else {
        kira_sha256(bytes, len, out_digest);
    }
}

/*
 * Contract: kira_vkpipe_make_key256
 *   requires:   out_key_sha256 != NULL (32 writable bytes);
 *               shader_bytes != NULL when shader_len > 0.
 *   ensures:    computes 256-bit domain-separated SHA-256 key over domain tag,
 *               stage_mask, state_hash, shader_len, and shader_bytes, and
 *               wipes temporary SHA-256 context state.
 *   terminates: always, in O(shader_len) steps.
 *   effects:    writes out_key_sha256[0..31].
 */
void kira_vkpipe_make_key256(const void *shader_bytes,
                             size_t shader_len,
                             uint32_t stage_mask,
                             uint64_t state_hash,
                             uint8_t out_key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_key_sha256 == NULL) {
        return;
    }
    static const uint8_t domain_tag[18] = "KIRA-VKPIPE-KEY-V2";
    uint8_t meta[20];
    kira_vkpipe_write_le32(meta + 0u, stage_mask);
    kira_vkpipe_write_le64(meta + 4u, state_hash);
    kira_vkpipe_write_le64(meta + 12u, (uint64_t)shader_len);

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    kira_sha256_update(&ctx, meta, sizeof(meta));
    if (shader_bytes != NULL && shader_len > 0u) {
        kira_sha256_update(&ctx, (const uint8_t *)shader_bytes, shader_len);
    }
    kira_sha256_final(&ctx, out_key_sha256);
    kira_secure_zero(&ctx, sizeof(ctx));
}

/*
 * Contract: kira_vkpipe_compute_hmac256
 *   requires:   out_hmac != NULL (32 writable bytes);
 *               key != NULL when key_len > 0; payload != NULL when payload_len > 0.
 *   ensures:    writes RFC 2104 HMAC-SHA256(key, payload) to out_hmac.
 *   terminates: always, in O(key_len + payload_len) steps.
 *   effects:    writes out_hmac[0..31].
 */
void kira_vkpipe_compute_hmac256(const uint8_t *key,
                                 size_t key_len,
                                 const uint8_t *payload,
                                 size_t payload_len,
                                 uint8_t out_hmac[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_hmac == NULL) {
        return;
    }
    static const uint8_t empty_byte = 0u;
    const uint8_t *k = (key != NULL && key_len > 0u) ? key : &empty_byte;
    const uint8_t *p = (payload != NULL && payload_len > 0u) ? payload : &empty_byte;
    kira_hmac_sha256(k, key_len, p, payload_len, out_hmac);
}

/*
 * Contract: kira_vkpipe_fnv1a64_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    continues 64-bit FNV-1a hash over len bytes.
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_fnv1a64_update(uint64_t hash, const void *data, size_t len) {
    if (data == NULL || len == 0u) {
        return hash;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = hash;
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

/*
 * Contract: kira_vkpipe_fnv1a64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 64-bit FNV-1a hash of data[0..len-1].
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_fnv1a64(const void *data, size_t len) {
    return kira_vkpipe_fnv1a64_update(UINT64_C(14695981039346656037), data, len);
}

/*
 * Contract: kira_vkpipe_make_key
 *   requires:   shader_bytes != NULL when shader_len > 0.
 *   ensures:    returns 64-bit domain-separated pipeline key derived from SHA-256.
 *   terminates: always, in O(shader_len) steps.
 *   effects:    none (pure).
 */
uint64_t kira_vkpipe_make_key(const void *shader_bytes,
                              size_t shader_len,
                              uint32_t stage_mask,
                              uint64_t state_hash) {
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_make_key256(shader_bytes, shader_len, stage_mask, state_hash, digest);
    uint64_t key = kira_vkpipe_read_le64(digest);
    kira_secure_zero(digest, sizeof(digest));
    return key;
}

/* --------------------------------------------------------------------------
 * Standard 32-Byte Khronos Vulkan Pipeline Cache Header API
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_hdr_build
 *   requires:   out_buf != NULL (32 writable bytes) && uuid != NULL.
 *   ensures:    writes canonical 32-byte Khronos pipeline cache header.
 *   terminates: always (constant-time).
 *   effects:    writes out_buf[0..31].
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
 *   ensures:    returns OK iff header_size == 32 and header_version == 1.
 *   terminates: always (constant-time).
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
 *   ensures:    validates buf_len >= 32 and parses/validates 32-byte Khronos header.
 *   terminates: always (constant-time).
 *   effects:    populates *out_hdr on OK; zeroes *out_hdr on error.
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
 *   ensures:    returns true iff hdr is valid and vendor/device/UUID match.
 *   terminates: always (constant-time).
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
 * Shared 2 MiB HugePage Slab Arena Helpers
 * -------------------------------------------------------------------------- */

typedef struct kira_vkpipe_slab {
    kira_huge_buf_t           arena;
    size_t                    capacity;
    size_t                    used;
    struct kira_vkpipe_slab  *next;
} kira_vkpipe_slab_t;

/*
 * Contract: kira_vkpipe_choose_buckets
 *   requires:   none.
 *   ensures:    returns power-of-two hash bucket count in [16, 65536].
 *   terminates: always (bounded by at most 12 shifts).
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_vkpipe_arena_alloc_bytes
 *   requires:   slab_head != NULL && size > 0.
 *   ensures:    returns 16-byte aligned pointer to at least size bytes inside a
 *               2 MiB HugePage slab (or NULL on overflow/OOM), allocating a new
 *               slab via kira_huge_alloc when existing slabs lack capacity.
 *   terminates: always, in O(slab_count) steps.
 *   effects:    may map a new 2 MiB HugePage slab and prepend to *slab_head.
 */
static void *kira_vkpipe_arena_alloc_bytes(kira_vkpipe_slab_t **slab_head, size_t size) {
    if (slab_head == NULL || size == 0u) {
        return NULL;
    }
    size_t aligned = kira_huge_align_up(size, KIRA_VKPIPE_SLAB_ALIGN);
    if (aligned == 0u) {
        return NULL;
    }

    kira_vkpipe_slab_t *cur = *slab_head;
    while (cur != NULL) {
        if (aligned <= cur->capacity - cur->used) {
            void *p = (uint8_t *)cur->arena.ptr + cur->used;
            cur->used += aligned;
            return p;
        }
        cur = cur->next;
    }

    size_t header_sz = kira_huge_align_up(sizeof(kira_vkpipe_slab_t), KIRA_VKPIPE_SLAB_ALIGN);
    if (header_sz == 0u || aligned > SIZE_MAX - header_sz) {
        return NULL;
    }
    size_t needed = (aligned > KIRA_HUGEPAGE_SIZE - header_sz)
                        ? (header_sz + aligned)
                        : KIRA_HUGEPAGE_SIZE;
    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc(needed, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, needed)) {
        kira_huge_free(&buf);
        return NULL;
    }

    kira_vkpipe_slab_t *slab = (kira_vkpipe_slab_t *)buf.ptr;
    slab->arena = buf;
    slab->capacity = (buf.mapped_len > 0u) ? buf.mapped_len : needed;
    slab->used = header_sz;
    slab->next = *slab_head;
    *slab_head = slab;

    if (aligned > slab->capacity - slab->used) {
        return NULL;
    }
    void *p = (uint8_t *)slab->arena.ptr + slab->used;
    slab->used += aligned;
    return p;
}

/*
 * Contract: kira_vkpipe_arena_trim_empty
 *   requires:   slab_head != NULL (caller guarantees zero live entries in arena).
 *   ensures:    unmaps all secondary slabs, resets primary slab bump cursor, and
 *               advises MADV_DONTNEED on unused pages of primary slab.
 *   terminates: always, in O(slab_count) steps.
 *   effects:    frees secondary HugePage slabs and updates *slab_head.
 */
static void kira_vkpipe_arena_trim_empty(kira_vkpipe_slab_t **slab_head) {
    if (slab_head == NULL || *slab_head == NULL) {
        return;
    }
    kira_vkpipe_slab_t *head = *slab_head;
    kira_vkpipe_slab_t *extra = head->next;
    while (extra != NULL) {
        kira_vkpipe_slab_t *next = extra->next;
        kira_huge_buf_t arena_copy = extra->arena;
        kira_huge_free(&arena_copy);
        extra = next;
    }
    head->next = NULL;
    size_t header_sz = kira_huge_align_up(sizeof(kira_vkpipe_slab_t), KIRA_VKPIPE_SLAB_ALIGN);
    head->used = header_sz;
#if defined(__unix__) || defined(__APPLE__)
    if (head->arena.mapped_len > 0u) {
        long psize = sysconf(_SC_PAGESIZE);
        size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
        if (header_sz <= page_bytes && head->arena.mapped_len > page_bytes) {
            (void)kira_huge_dontneed((uint8_t *)head->arena.ptr + page_bytes,
                                     head->arena.mapped_len - page_bytes);
        }
    }
#endif
}

/*
 * Contract: kira_vkpipe_arena_destroy
 *   requires:   slab_head != NULL.
 *   ensures:    releases every HugePage slab in *slab_head and sets *slab_head = NULL.
 *   terminates: always, in O(slab_count) steps.
 *   effects:    unmaps/frees all slabs and zeroes *slab_head.
 */
static void kira_vkpipe_arena_destroy(kira_vkpipe_slab_t **slab_head) {
    if (slab_head == NULL) {
        return;
    }
    kira_vkpipe_slab_t *cur = *slab_head;
    while (cur != NULL) {
        kira_vkpipe_slab_t *next = cur->next;
        kira_huge_buf_t arena_copy = cur->arena;
        kira_huge_free(&arena_copy);
        cur = next;
    }
    *slab_head = NULL;
}

/* --------------------------------------------------------------------------
 * 2 MiB HugePage Slab Store (Full 256-Bit key_sha256[32] / hmac_sha256[32])
 * -------------------------------------------------------------------------- */

typedef struct kira_vkpipe_slab_entry {
    uint8_t                         key_sha256[KIRA_SHA256_DIGEST_SIZE];
    uint8_t                         blob_sha256[KIRA_SHA256_DIGEST_SIZE];
    uint32_t                        stage_mask;
    uint8_t                        *blob;
    size_t                          blob_size;
    struct kira_vkpipe_slab_entry  *lru_prev;
    struct kira_vkpipe_slab_entry  *lru_next;
    struct kira_vkpipe_slab_entry  *hash_next;
} kira_vkpipe_slab_entry_t;

typedef struct kira_vkpipe_slab_store {
    kira_vkpipe_header_t       header;
    kira_huge_buf_t            bucket_arena;
    kira_vkpipe_slab_entry_t **buckets;
    size_t                     bucket_count;
    kira_vkpipe_slab_t        *slab_head;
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

/*
 * Contract: kira_vkpipe_slab_bucket_idx
 *   requires:   store != NULL && key_sha256 != NULL && store->bucket_count is pow2 > 0.
 *   ensures:    returns hash bucket index in [0, store->bucket_count - 1].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline size_t kira_vkpipe_slab_bucket_idx(const kira_vkpipe_slab_store_t *store,
                                                 const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    uint64_t lo = kira_vkpipe_read_le64(key_sha256);
    uint64_t mixed = lo ^ (lo >> 33u);
    return (size_t)(mixed & (uint64_t)(store->bucket_count - 1u));
}

/*
 * Contract: kira_vkpipe_slab_find
 *   requires:   store != NULL && store->buckets != NULL && key_sha256 != NULL.
 *   ensures:    returns matching slab entry for key_sha256 or NULL if absent.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    none (pure).
 */
static kira_vkpipe_slab_entry_t *kira_vkpipe_slab_find(
    const kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    uint64_t key_lo = kira_vkpipe_read_le64(key_sha256);
    size_t idx = kira_vkpipe_slab_bucket_idx(store, key_sha256);
    kira_vkpipe_slab_entry_t *cur = store->buckets[idx];
    while (cur != NULL) {
        if (kira_vkpipe_read_le64(cur->key_sha256) == key_lo &&
            memcmp(cur->key_sha256, key_sha256, KIRA_SHA256_DIGEST_SIZE) == 0) {
            return cur;
        }
        cur = cur->hash_next;
    }
    return NULL;
}

/*
 * Contract: kira_vkpipe_slab_lru_unlink
 *   requires:   store != NULL && e != NULL.
 *   ensures:    detaches e from store's doubly-linked LRU list.
 *   terminates: always (constant-time).
 *   effects:    updates store->lru_head, store->lru_tail, and neighbor links.
 */
static void kira_vkpipe_slab_lru_unlink(kira_vkpipe_slab_store_t *store,
                                        kira_vkpipe_slab_entry_t *e) {
    if (e->lru_prev != NULL) {
        e->lru_prev->lru_next = e->lru_next;
    } else {
        store->lru_head = e->lru_next;
    }
    if (e->lru_next != NULL) {
        e->lru_next->lru_prev = e->lru_prev;
    } else {
        store->lru_tail = e->lru_prev;
    }
    e->lru_prev = NULL;
    e->lru_next = NULL;
}

/*
 * Contract: kira_vkpipe_slab_lru_push_front
 *   requires:   store != NULL && e != NULL (e not currently in LRU list).
 *   ensures:    inserts e at store->lru_head (MRU position).
 *   terminates: always (constant-time).
 *   effects:    updates store->lru_head, store->lru_tail, and e's LRU links.
 */
static void kira_vkpipe_slab_lru_push_front(kira_vkpipe_slab_store_t *store,
                                            kira_vkpipe_slab_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = store->lru_head;
    if (store->lru_head != NULL) {
        store->lru_head->lru_prev = e;
    } else {
        store->lru_tail = e;
    }
    store->lru_head = e;
}

/*
 * Contract: kira_vkpipe_slab_lru_promote
 *   requires:   store != NULL && e != NULL (e present in store's LRU list).
 *   ensures:    moves e to store->lru_head (MRU position).
 *   terminates: always (constant-time).
 *   effects:    updates LRU list pointers.
 */
static void kira_vkpipe_slab_lru_promote(kira_vkpipe_slab_store_t *store,
                                         kira_vkpipe_slab_entry_t *e) {
    if (store->lru_head == e) {
        return;
    }
    kira_vkpipe_slab_lru_unlink(store, e);
    kira_vkpipe_slab_lru_push_front(store, e);
}

/*
 * Contract: kira_vkpipe_slab_hash_unlink
 *   requires:   store != NULL && store->buckets != NULL && e != NULL.
 *   ensures:    removes e from its hash bucket chain if present.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    updates bucket chain pointers and e->hash_next.
 */
static void kira_vkpipe_slab_hash_unlink(kira_vkpipe_slab_store_t *store,
                                         kira_vkpipe_slab_entry_t *e) {
    size_t idx = kira_vkpipe_slab_bucket_idx(store, e->key_sha256);
    kira_vkpipe_slab_entry_t **pp = &store->buckets[idx];
    while (*pp != NULL) {
        if (*pp == e) {
            *pp = e->hash_next;
            e->hash_next = NULL;
            return;
        }
        pp = &(*pp)->hash_next;
    }
}

/*
 * Contract: kira_vkpipe_slab_evict_tail
 *   requires:   store != NULL && store->buckets != NULL.
 *   ensures:    evicts LRU tail entry if non-NULL, updates entry_count,
 *               used_bytes, and evictions, and trims empty slabs when count == 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates store LRU, hash buckets, counters, and slab arena.
 */
static void kira_vkpipe_slab_evict_tail(kira_vkpipe_slab_store_t *store) {
    kira_vkpipe_slab_entry_t *victim = store->lru_tail;
    if (victim == NULL) {
        return;
    }
    kira_vkpipe_slab_lru_unlink(store, victim);
    kira_vkpipe_slab_hash_unlink(store, victim);
    store->entry_count--;
    store->used_bytes -= victim->blob_size;
    store->evictions++;
    if (store->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&store->slab_head);
    }
}

/*
 * Contract: kira_vkpipe_slab_init
 *   requires:   store != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes 256-bit keyed slab store with HugePage-backed bucket
 *               table and Khronos GPU header.
 *   terminates: always (constant-time).
 *   effects:    zeroes *store, allocates store->bucket_arena, sets limits.
 */
kira_vkpipe_status_t kira_vkpipe_slab_init(
    kira_vkpipe_slab_store_t *store,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t max_entries,
    size_t max_bytes) {
    if (store == NULL || uuid == NULL || max_entries == 0u || max_bytes == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    memset(store, 0, sizeof(*store));
    store->header.header_size = KIRA_VKPIPE_HEADER_SIZE;
    store->header.header_version = KIRA_VKPIPE_HEADER_VERSION_ONE;
    store->header.vendor_id = vendor_id;
    store->header.device_id = device_id;
    memcpy(store->header.pipeline_cache_uuid, uuid, KIRA_VKPIPE_UUID_SIZE);

    size_t bcount = kira_vkpipe_choose_buckets(max_entries);
    size_t bbytes = bcount * sizeof(kira_vkpipe_slab_entry_t *);
    if (!kira_huge_alloc_tier(bbytes, KIRA_HUGE_TIER_64K, true, &store->bucket_arena) ||
        !kira_huge_truss_buf_valid(&store->bucket_arena, bbytes)) {
        kira_huge_free(&store->bucket_arena);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    store->buckets = (kira_vkpipe_slab_entry_t **)store->bucket_arena.ptr;
    store->bucket_count = bcount;
    store->max_entries = max_entries;
    store->max_bytes = max_bytes;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_destroy
 *   requires:   none (NULL store is safely ignored).
 *   ensures:    releases all 2 MiB HugePage slabs, bucket arena, and zeroes *store.
 *   terminates: always, in O(slab_count) steps.
 *   effects:    frees HugePage allocations and zeroes *store.
 */
void kira_vkpipe_slab_destroy(kira_vkpipe_slab_store_t *store) {
    if (store == NULL) {
        return;
    }
    kira_vkpipe_arena_destroy(&store->slab_head);
    kira_huge_free(&store->bucket_arena);
    memset(store, 0, sizeof(*store));
}

/*
 * Contract: kira_vkpipe_slab_put
 *   requires:   store != NULL && key_sha256 != NULL && blob != NULL &&
 *               blob_size > 0 && valid stage_mask.
 *   ensures:    inserts or updates 256-bit keyed entry in HugePage slab store
 *               and evicts LRU tail entries to satisfy entry/byte budgets.
 *   terminates: always, in O(evictions + blob_size) steps.
 *   effects:    allocates from HugePage slabs and updates LRU, buckets, and stats.
 */
kira_vkpipe_status_t kira_vkpipe_slab_put(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE],
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size) {
    if (store == NULL || key_sha256 == NULL || store->buckets == NULL || store->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (!kira_vkpipe_stage_mask_valid(stage_mask) || blob == NULL || blob_size == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (blob_size > store->max_bytes || blob_size > UINT32_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }

    uint8_t *copy = (uint8_t *)kira_vkpipe_arena_alloc_bytes(&store->slab_head, blob_size);
    if (copy == NULL) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    memcpy(copy, blob, blob_size);

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_blob_sha256(copy, blob_size, digest);

    kira_vkpipe_slab_entry_t *existing = kira_vkpipe_slab_find(store, key_sha256);
    if (existing != NULL) {
        store->used_bytes = (store->used_bytes >= existing->blob_size)
                                ? (store->used_bytes - existing->blob_size)
                                : 0u;
        existing->blob = copy;
        existing->blob_size = blob_size;
        existing->stage_mask = stage_mask;
        memcpy(existing->blob_sha256, digest, KIRA_SHA256_DIGEST_SIZE);
        kira_secure_zero(digest, sizeof(digest));
        store->updates++;

        kira_vkpipe_slab_lru_promote(store, existing);
        while ((store->used_bytes > store->max_bytes ||
                blob_size > store->max_bytes - store->used_bytes) &&
               store->lru_tail != NULL &&
               store->lru_tail != existing) {
            kira_vkpipe_slab_evict_tail(store);
        }
        store->used_bytes += blob_size;
        return KIRA_VKPIPE_OK;
    }

    kira_vkpipe_slab_entry_t *entry = (kira_vkpipe_slab_entry_t *)kira_vkpipe_arena_alloc_bytes(
        &store->slab_head, sizeof(*entry));
    if (entry == NULL) {
        kira_secure_zero(digest, sizeof(digest));
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    memset(entry, 0, sizeof(*entry));
    memcpy(entry->key_sha256, key_sha256, KIRA_SHA256_DIGEST_SIZE);
    memcpy(entry->blob_sha256, digest, KIRA_SHA256_DIGEST_SIZE);
    kira_secure_zero(digest, sizeof(digest));
    entry->stage_mask = stage_mask;
    entry->blob = copy;
    entry->blob_size = blob_size;

    while (store->entry_count >= store->max_entries ||
           store->used_bytes > store->max_bytes ||
           blob_size > store->max_bytes - store->used_bytes) {
        if (store->lru_tail == NULL) {
            break;
        }
        kira_vkpipe_slab_evict_tail(store);
    }

    size_t idx = kira_vkpipe_slab_bucket_idx(store, key_sha256);
    entry->hash_next = store->buckets[idx];
    store->buckets[idx] = entry;
    kira_vkpipe_slab_lru_push_front(store, entry);
    store->entry_count++;
    store->used_bytes += blob_size;
    store->puts++;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_get
 *   requires:   store != NULL && key_sha256 != NULL && store->buckets != NULL.
 *   ensures:    copies matched blob to out_buf and promotes entry to MRU on hit;
 *               reports required size/stage even on ERR_BUFFER_TOO_SMALL.
 *   terminates: always, in O(bucket_chain + blob_size) steps.
 *   effects:    writes out_buf, *out_size, *out_stage_mask, and hit/miss stats.
 */
kira_vkpipe_status_t kira_vkpipe_slab_get(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE],
    void *out_buf,
    size_t out_cap,
    size_t *out_size,
    uint32_t *out_stage_mask) {
    if (store == NULL || key_sha256 == NULL || store->buckets == NULL || store->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    kira_vkpipe_slab_entry_t *entry = kira_vkpipe_slab_find(store, key_sha256);
    if (entry == NULL) {
        store->misses++;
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
    kira_vkpipe_slab_lru_promote(store, entry);
    store->hits++;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_serialized_size
 *   requires:   none (NULL store returns 0).
 *   ensures:    returns exact byte length needed to serialize store in V2 wire
 *               format, or 0 on NULL store or size_t overflow.
 *   terminates: always, in O(entry_count) steps.
 *   effects:    none (pure).
 */
size_t kira_vkpipe_slab_serialized_size(const kira_vkpipe_slab_store_t *store) {
    if (store == NULL) {
        return 0u;
    }
    size_t total = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    const kira_vkpipe_slab_entry_t *cur = store->lru_tail;
    while (cur != NULL) {
        if (cur->blob_size > SIZE_MAX - KIRA_VKPIPE_V2_RECORD_HDR_SIZE) {
            return 0u;
        }
        size_t rec_len = KIRA_VKPIPE_V2_RECORD_HDR_SIZE + cur->blob_size;
        if (rec_len > SIZE_MAX - total) {
            return 0u;
        }
        total += rec_len;
        cur = cur->lru_prev;
    }
    return total;
}

/*
 * Contract: kira_vkpipe_slab_serialize
 *   requires:   store != NULL && store->buckets != NULL.
 *   ensures:    serializes slab store with 32-byte Khronos header and HMAC-SHA256 tag.
 *   terminates: always, in O(entry_count + used_bytes) steps.
 *   effects:    writes out_buf and *out_written (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_serialize(
    const kira_vkpipe_slab_store_t *store,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written) {
    if (store == NULL || store->buckets == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (store->entry_count > UINT32_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    size_t needed = kira_vkpipe_slab_serialized_size(store);
    if (needed == 0u) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    if (out_written != NULL) {
        *out_written = needed;
    }
    if (out_buf == NULL || out_cap < needed) {
        return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
    }

    kira_vkpipe_status_t st = kira_vkpipe_hdr_build(
        out_buf,
        store->header.vendor_id,
        store->header.device_id,
        store->header.pipeline_cache_uuid);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    size_t records_offset = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    size_t pos = records_offset;
    const kira_vkpipe_slab_entry_t *cur = store->lru_tail;
    while (cur != NULL) {
        memcpy(out_buf + pos + 0u, cur->key_sha256, KIRA_SHA256_DIGEST_SIZE);
        kira_vkpipe_write_le32(out_buf + pos + 32u, cur->stage_mask);
        kira_vkpipe_write_le32(out_buf + pos + 36u, (uint32_t)cur->blob_size);
        memcpy(out_buf + pos + 40u, cur->blob_sha256, KIRA_SHA256_DIGEST_SIZE);
        pos += KIRA_VKPIPE_V2_RECORD_HDR_SIZE;
        if (cur->blob_size > 0u) {
            memcpy(out_buf + pos, cur->blob, cur->blob_size);
            pos += cur->blob_size;
        }
        cur = cur->lru_prev;
    }

    uint8_t hmac_sha256[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_compute_hmac256(
        out_buf,
        KIRA_VKPIPE_HEADER_SIZE,
        out_buf + records_offset,
        pos - records_offset,
        hmac_sha256);

    uint8_t *phdr = out_buf + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER_V2);
    kira_vkpipe_write_le32(phdr + 8u, (uint32_t)store->entry_count);
    kira_vkpipe_write_le32(phdr + 12u, 0u);
    memcpy(phdr + 16u, hmac_sha256, KIRA_SHA256_DIGEST_SIZE);
    kira_secure_zero(hmac_sha256, sizeof(hmac_sha256));

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_deserialize
 *   requires:   store != NULL && in_buf != NULL.
 *   ensures:    verifies header, GPU match (if requested), HMAC-SHA256, per-blob SHA-256,
 *               and duplicate keys before loading into slab store.
 *   terminates: always, in O(in_len) steps.
 *   effects:    populates store and writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_deserialize(
    kira_vkpipe_slab_store_t *store,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        store->max_entries == 0u || store->max_bytes == 0u || in_buf == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    kira_vkpipe_header_t hdr;
    kira_vkpipe_status_t st = kira_vkpipe_hdr_parse(in_buf, in_len, &hdr);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }
    if (require_gpu_match &&
        !kira_vkpipe_hdr_matches_gpu(
            &hdr,
            store->header.vendor_id,
            store->header.device_id,
            store->header.pipeline_cache_uuid)) {
        return KIRA_VKPIPE_ERR_GPU_MISMATCH;
    }

    size_t min_len = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    if (in_len < min_len) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    const uint8_t *phdr = in_buf + KIRA_VKPIPE_HEADER_SIZE;
    uint32_t magic       = kira_vkpipe_read_le32(phdr + 0u);
    uint32_t format_ver  = kira_vkpipe_read_le32(phdr + 4u);
    uint32_t entry_count = kira_vkpipe_read_le32(phdr + 8u);
    uint32_t reserved    = kira_vkpipe_read_le32(phdr + 12u);

    if (magic != KIRA_VKPIPE_BLOB_MAGIC ||
        format_ver != KIRA_VKPIPE_BLOB_FORMAT_VER_V2 ||
        reserved != 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    size_t records_offset = min_len;
    size_t records_len = in_len - records_offset;
    uint8_t actual_hmac[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_compute_hmac256(
        in_buf,
        KIRA_VKPIPE_HEADER_SIZE,
        in_buf + records_offset,
        records_len,
        actual_hmac);
    int mac_diff = kira_ct_memcmp(actual_hmac, phdr + 16u, KIRA_SHA256_DIGEST_SIZE);
    kira_secure_zero(actual_hmac, sizeof(actual_hmac));
    if (mac_diff != 0) {
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    if ((uint64_t)entry_count > (uint64_t)records_len / KIRA_VKPIPE_V2_RECORD_HDR_SIZE) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    size_t seen_cap = 0u;
    kira_huge_buf_t seen_arena = {0};
    uint8_t *seen_keys = NULL;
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
            seen_cap > SIZE_MAX / (KIRA_SHA256_DIGEST_SIZE + 1u)) {
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        size_t keys_bytes = seen_cap * KIRA_SHA256_DIGEST_SIZE;
        if (!kira_huge_alloc(keys_bytes + seen_cap, true, &seen_arena)) {
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        seen_keys = (uint8_t *)seen_arena.ptr;
        seen_used = seen_keys + keys_bytes;
    }

    size_t pos = records_offset;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V2_RECORD_HDR_SIZE, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        const uint8_t *key_sha256  = in_buf + pos + 0u;
        uint32_t stage_mask        = kira_vkpipe_read_le32(in_buf + pos + 32u);
        uint32_t blob_size         = kira_vkpipe_read_le32(in_buf + pos + 36u);
        const uint8_t *blob_sha256 = in_buf + pos + 40u;
        pos += KIRA_VKPIPE_V2_RECORD_HDR_SIZE;

        if (!kira_vkpipe_stage_mask_valid(stage_mask) || blob_size == 0u) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (!kira_vkpipe_range_valid(pos, (size_t)blob_size, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        uint8_t actual_blob[KIRA_SHA256_DIGEST_SIZE];
        kira_vkpipe_blob_sha256(in_buf + pos, (size_t)blob_size, actual_blob);
        int blob_diff = kira_ct_memcmp(actual_blob, blob_sha256, KIRA_SHA256_DIGEST_SIZE);
        kira_secure_zero(actual_blob, sizeof(actual_blob));
        if (blob_diff != 0) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_CHECKSUM;
        }

        if (seen_keys != NULL) {
            uint64_t lo = kira_vkpipe_read_le64(key_sha256);
            size_t slot = (size_t)((lo ^ (lo >> 33u)) & (uint64_t)(seen_cap - 1u));
            while (seen_used[slot]) {
                if (kira_ct_memcmp(seen_keys + slot * KIRA_SHA256_DIGEST_SIZE,
                                   key_sha256, KIRA_SHA256_DIGEST_SIZE) == 0) {
                    kira_huge_free(&seen_arena);
                    return KIRA_VKPIPE_ERR_CORRUPT_DATA;
                }
                slot = (slot + 1u) & (seen_cap - 1u);
            }
            seen_used[slot] = 1u;
            memcpy(seen_keys + slot * KIRA_SHA256_DIGEST_SIZE, key_sha256, KIRA_SHA256_DIGEST_SIZE);
        }
        pos += (size_t)blob_size;
    }

    kira_huge_free(&seen_arena);

    if (pos != in_len) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    pos = records_offset;
    size_t loaded = 0u;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        const uint8_t *key_sha256 = in_buf + pos + 0u;
        uint32_t stage_mask       = kira_vkpipe_read_le32(in_buf + pos + 32u);
        uint32_t blob_size        = kira_vkpipe_read_le32(in_buf + pos + 36u);
        pos += KIRA_VKPIPE_V2_RECORD_HDR_SIZE;

        kira_vkpipe_status_t put_st = kira_vkpipe_slab_put(
            store, key_sha256, stage_mask, in_buf + pos, (size_t)blob_size);
        if (put_st == KIRA_VKPIPE_OK) {
            loaded++;
        } else if (put_st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            return put_st;
        }
        pos += (size_t)blob_size;
    }

    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_VKPIPE_OK;
}

/* --------------------------------------------------------------------------
 * Header-Declared LRU Cache API (2 MiB HugePage Slab-Backed)
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_bucket_index
 *   requires:   cache != NULL && cache->bucket_count is pow2 > 0.
 *   ensures:    returns hash bucket index in [0, cache->bucket_count - 1].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static size_t kira_vkpipe_bucket_index(const kira_vkpipe_cache_t *cache, uint64_t key) {
    uint64_t mixed = key ^ (key >> 33u);
    return (size_t)(mixed & (uint64_t)(cache->bucket_count - 1u));
}

/*
 * Contract: kira_vkpipe_find_entry
 *   requires:   cache != NULL && cache->buckets != NULL && cache->bucket_count > 0.
 *   ensures:    returns entry with matching key or NULL if absent.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    none (pure).
 */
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

/*
 * Contract: kira_vkpipe_lru_unlink
 *   requires:   cache != NULL && e != NULL.
 *   ensures:    detaches e from cache's doubly-linked LRU list.
 *   terminates: always (constant-time).
 *   effects:    updates cache->lru_head, cache->lru_tail, and neighbor links.
 */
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

/*
 * Contract: kira_vkpipe_lru_push_front
 *   requires:   cache != NULL && e != NULL (e not currently in LRU list).
 *   ensures:    inserts e at cache->lru_head (MRU position).
 *   terminates: always (constant-time).
 *   effects:    updates cache->lru_head, cache->lru_tail, and e's LRU links.
 */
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

/*
 * Contract: kira_vkpipe_lru_promote
 *   requires:   cache != NULL && e != NULL (e present in cache's LRU list).
 *   ensures:    moves e to cache->lru_head (MRU position).
 *   terminates: always (constant-time).
 *   effects:    updates LRU list pointers.
 */
static void kira_vkpipe_lru_promote(kira_vkpipe_cache_t *cache, kira_vkpipe_entry_t *e) {
    if (cache->lru_head == e) {
        return;
    }
    kira_vkpipe_lru_unlink(cache, e);
    kira_vkpipe_lru_push_front(cache, e);
}

/*
 * Contract: kira_vkpipe_hash_unlink
 *   requires:   cache != NULL && cache->buckets != NULL && e != NULL.
 *   ensures:    removes e from its hash bucket chain if present.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    updates bucket chain pointers and e->hash_next.
 */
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

/*
 * Contract: kira_vkpipe_evict_tail
 *   requires:   cache != NULL && cache->buckets != NULL.
 *   ensures:    evicts LRU tail entry if non-NULL, updates entry_count,
 *               used_bytes, and evictions, and trims empty slabs when count == 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates cache LRU, hash buckets, counters, and HugePage slabs.
 */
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

    if (cache->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&cache->slab_head);
    }
}

/*
 * Contract: kira_vkpipe_init
 *   requires:   cache != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes pipeline cache with HugePage-backed bucket table
 *               and GPU header.
 *   terminates: always (constant-time).
 *   effects:    allocates cache->bucket_arena and initializes *cache.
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
    size_t bbytes = bcount * sizeof(kira_vkpipe_entry_t *);
    if (!kira_huge_alloc_tier(bbytes, KIRA_HUGE_TIER_64K, true, &cache->bucket_arena) ||
        !kira_huge_truss_buf_valid(&cache->bucket_arena, bbytes)) {
        kira_huge_free(&cache->bucket_arena);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    cache->buckets      = (kira_vkpipe_entry_t **)cache->bucket_arena.ptr;
    cache->bucket_count = bcount;
    cache->slab_head    = NULL;
    cache->max_entries  = max_entries;
    cache->max_bytes    = max_bytes;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_clear
 *   requires:   none (NULL cache is safely ignored).
 *   ensures:    removes all entries, clears hash buckets, resets entry_count and
 *               used_bytes to 0, and trims HugePage slabs while preserving header.
 *   terminates: always, in O(bucket_count + slab_count) steps.
 *   effects:    zeroes bucket table, resets LRU/counters, trims HugePage slabs.
 */
void kira_vkpipe_clear(kira_vkpipe_cache_t *cache) {
    if (cache == NULL) {
        return;
    }

    if (cache->buckets != NULL && cache->bucket_count > 0u) {
        memset(cache->buckets, 0, cache->bucket_count * sizeof(kira_vkpipe_entry_t *));
    }

    cache->lru_head    = NULL;
    cache->lru_tail    = NULL;
    cache->entry_count = 0u;
    cache->used_bytes  = 0u;
    kira_vkpipe_arena_trim_empty(&cache->slab_head);
}

/*
 * Contract: kira_vkpipe_destroy
 *   requires:   none (NULL cache is safely ignored).
 *   ensures:    releases all 2 MiB HugePage slabs, bucket arena, and zeroes *cache.
 *   terminates: always, in O(slab_count) steps.
 *   effects:    frees HugePage allocations and zeroes *cache.
 */
void kira_vkpipe_destroy(kira_vkpipe_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    kira_vkpipe_arena_destroy(&cache->slab_head);
    kira_huge_free(&cache->bucket_arena);
    memset(cache, 0, sizeof(*cache));
}

/*
 * Contract: kira_vkpipe_put
 *   requires:   cache != NULL && blob != NULL && blob_size > 0 && valid stage_mask.
 *   ensures:    inserts/updates entry in 2 MiB HugePage slab and evicts LRU
 *               entries to satisfy budget without underflow.
 *   terminates: always, in O(evictions + blob_size) steps.
 *   effects:    allocates from HugePage slabs and updates cache LRU and stats.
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

    uint8_t *copy = (uint8_t *)kira_vkpipe_arena_alloc_bytes(&cache->slab_head, blob_size);
    if (copy == NULL) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    memcpy(copy, blob, blob_size);

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_blob_sha256(copy, blob_size, digest);
    uint64_t hash = kira_vkpipe_read_le64(digest);
    kira_secure_zero(digest, sizeof(digest));

    kira_vkpipe_entry_t *existing = kira_vkpipe_find_entry(cache, key);
    if (existing != NULL) {
        cache->used_bytes = (cache->used_bytes >= existing->blob_size)
                                ? (cache->used_bytes - existing->blob_size)
                                : 0u;

        existing->blob       = copy;
        existing->blob_size  = blob_size;
        existing->stage_mask = stage_mask;
        existing->blob_hash  = hash;
        cache->updates++;

        kira_vkpipe_lru_promote(cache, existing);

        while ((cache->used_bytes > cache->max_bytes ||
                blob_size > cache->max_bytes - cache->used_bytes) &&
               cache->lru_tail != NULL &&
               cache->lru_tail != existing) {
            kira_vkpipe_evict_tail(cache);
        }
        cache->used_bytes += blob_size;
        return KIRA_VKPIPE_OK;
    }

    kira_vkpipe_entry_t *entry = (kira_vkpipe_entry_t *)kira_vkpipe_arena_alloc_bytes(
        &cache->slab_head, sizeof(*entry));
    if (entry == NULL) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    memset(entry, 0, sizeof(*entry));

    entry->key        = key;
    entry->stage_mask = stage_mask;
    entry->blob_hash  = hash;
    entry->blob       = copy;
    entry->blob_size  = blob_size;

    while (cache->entry_count >= cache->max_entries ||
           cache->used_bytes > cache->max_bytes ||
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
 *   requires:   cache != NULL && cache->buckets != NULL.
 *   ensures:    copies cached blob to out_buf and promotes entry to MRU on hit.
 *   terminates: always, in O(bucket_chain + blob_size) steps.
 *   effects:    writes out_buf, *out_size, *out_stage_mask, and updates hit/miss stats.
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

/*
 * Contract: kira_vkpipe_contains
 *   requires:   none (returns false if cache is NULL or uninitialized).
 *   ensures:    returns true iff key is present in cache without mutating LRU/stats.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    none (pure).
 */
bool kira_vkpipe_contains(const kira_vkpipe_cache_t *cache, uint64_t key) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u) {
        return false;
    }
    return kira_vkpipe_find_entry(cache, key) != NULL;
}

/*
 * Contract: kira_vkpipe_remove
 *   requires:   none (returns false if cache is NULL or uninitialized).
 *   ensures:    removes entry matching key if present, decrements entry_count and
 *               used_bytes, and trims empty slabs when entry_count reaches 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates cache LRU, hash buckets, counters, and HugePage slabs.
 */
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

    if (cache->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&cache->slab_head);
    }
    return true;
}

/*
 * Contract: kira_vkpipe_get_stats
 *   requires:   none (NULL cache or NULL out_stats is safely ignored).
 *   ensures:    copies snapshot of cache telemetry counters and capacity limits
 *               into *out_stats.
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats when both pointers are non-NULL.
 */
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

/*
 * Contract: kira_vkpipe_serialized_size
 *   requires:   none (NULL cache returns 0).
 *   ensures:    returns exact byte length needed to serialize cache, or 0 on
 *               NULL cache or size_t overflow.
 *   terminates: always, in O(entry_count) steps.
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
 *   requires:   cache != NULL && cache->buckets != NULL.
 *   ensures:    serializes cache entries with 32-byte Khronos header and HMAC-SHA256 tag.
 *   terminates: always, in O(entry_count + used_bytes) steps.
 *   effects:    writes out_buf and *out_written (if non-NULL).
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

    kira_vkpipe_status_t st = kira_vkpipe_hdr_build(
        out_buf,
        cache->header.vendor_id,
        cache->header.device_id,
        cache->header.pipeline_cache_uuid);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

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

    uint8_t mac[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_compute_hmac256(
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
 *   requires:   cache != NULL && in_buf != NULL.
 *   ensures:    verifies header, GPU match (if requested), HMAC-SHA256, per-blob SHA-256,
 *               and duplicate keys before loading into cache.
 *   terminates: always, in O(in_len) steps.
 *   effects:    populates cache and writes *out_loaded (if non-NULL).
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

    size_t records_offset = min_len;
    size_t records_len    = in_len - records_offset;
    uint8_t actual_mac[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_compute_hmac256(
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

    if ((uint64_t)entry_count > (uint64_t)records_len / KIRA_VKPIPE_RECORD_HDR_SIZE) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    size_t seen_cap = 0u;
    kira_huge_buf_t seen_arena = {0};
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
        kira_vkpipe_blob_sha256(in_buf + pos, (size_t)blob_size, blob_digest);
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
        } else if (put_st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            return put_st;
        }
        pos += (size_t)blob_size;
    }

    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_VKPIPE_OK;
}

/* --------------------------------------------------------------------------
 * 0-Float INT8 Cache Pressure & Anomaly Guards
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_slab_pressure_i8
 *   requires:   none (fail-closed 127 on NULL or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_vkpipe_slab_pressure_i8(const kira_vkpipe_slab_store_t *store) {
    if (store == NULL || store->max_entries == 0u || store->max_bytes == 0u ||
        store->entry_count > store->max_entries ||
        store->used_bytes > store->max_bytes) {
        return 127;
    }
    uint64_t byte_q7 = (store->used_bytes <= (UINT64_MAX / 95u))
                           ? ((store->used_bytes * 95u) / store->max_bytes)
                           : 95u;
    uint64_t ent_q7 = (store->entry_count <= (UINT64_MAX / 32u))
                          ? ((store->entry_count * 32u) / store->max_entries)
                          : 32u;
    uint64_t total = byte_q7 + ent_q7;
    return (total > 127u) ? (int8_t)127 : (int8_t)total;
}

/*
 * Contract: kira_vkpipe_cache_pressure_i8
 *   requires:   none (fail-closed 127 on NULL or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_vkpipe_cache_pressure_i8(const kira_vkpipe_cache_t *cache) {
    if (cache == NULL || cache->max_entries == 0u || cache->max_bytes == 0u ||
        cache->entry_count > cache->max_entries ||
        cache->used_bytes > cache->max_bytes) {
        return 127;
    }
    uint64_t byte_q7 = (cache->used_bytes <= (UINT64_MAX / 95u))
                           ? ((cache->used_bytes * 95u) / cache->max_bytes)
                           : 95u;
    uint64_t ent_q7 = (cache->entry_count <= (UINT64_MAX / 32u))
                          ? ((cache->entry_count * 32u) / cache->max_entries)
                          : 32u;
    uint64_t total = byte_q7 + ent_q7;
    return (total > 127u) ? (int8_t)127 : (int8_t)total;
}

/* --------------------------------------------------------------------------
 * Built-in Layer-3 Selftest
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_selftest_layer3
 *   requires:   none.
 *   ensures:    exercises 2 MiB HugePage slab init/put/get/serialize/deserialize
 *               and 256-bit HMAC tamper rejection, returning KIRA_VKPIPE_OK on pass.
 *   terminates: always (bounded fixed test vectors).
 *   effects:    allocates and destroys temporary HugePage slab stores.
 */
kira_vkpipe_status_t kira_vkpipe_selftest_layer3(void) {
    static const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE] = {
        0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u,
        0x90u, 0xA0u, 0xB0u, 0xC0u, 0xD0u, 0xE0u, 0xF0u, 0x01u
    };
    kira_vkpipe_slab_store_t store;
    if (kira_vkpipe_slab_init(&store, 0x10DEu, 0x2684u, uuid, 8u, 1024u) != KIRA_VKPIPE_OK) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    uint8_t k1[KIRA_SHA256_DIGEST_SIZE];
    uint8_t k2[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_make_key256("vs_main", 7u, KIRA_VKPIPE_STAGE_VERTEX, 0x1111ULL, k1);
    kira_vkpipe_make_key256("cs_main", 7u, KIRA_VKPIPE_STAGE_COMPUTE, 0x2222ULL, k2);

    const uint8_t b1[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const uint8_t b2[12] = { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8 };

    if (kira_vkpipe_slab_put(&store, k1, KIRA_VKPIPE_STAGE_VERTEX, b1, sizeof(b1)) != KIRA_VKPIPE_OK ||
        kira_vkpipe_slab_put(&store, k2, KIRA_VKPIPE_STAGE_COMPUTE, b2, sizeof(b2)) != KIRA_VKPIPE_OK) {
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    uint8_t out_b[32];
    size_t out_sz = 0u;
    uint32_t out_stage = 0u;
    if (kira_vkpipe_slab_get(&store, k1, out_b, sizeof(out_b), &out_sz, &out_stage) != KIRA_VKPIPE_OK ||
        out_sz != sizeof(b1) ||
        out_stage != KIRA_VKPIPE_STAGE_VERTEX ||
        kira_ct_memcmp(out_b, b1, sizeof(b1)) != 0) {
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    size_t ser_sz = kira_vkpipe_slab_serialized_size(&store);
    uint8_t ser_buf[512];
    if (ser_sz == 0u || ser_sz > sizeof(ser_buf)) {
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
    }
    size_t written = 0u;
    if (kira_vkpipe_slab_serialize(&store, ser_buf, sizeof(ser_buf), &written) != KIRA_VKPIPE_OK) {
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    kira_vkpipe_slab_store_t dst;
    if (kira_vkpipe_slab_init(&dst, 0x10DEu, 0x2684u, uuid, 8u, 1024u) != KIRA_VKPIPE_OK) {
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t loaded = 0u;
    if (kira_vkpipe_slab_deserialize(&dst, ser_buf, written, true, &loaded) != KIRA_VKPIPE_OK ||
        loaded != 2u) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Tamper last byte of serialized payload and verify full 256-bit HMAC rejection */
    ser_buf[written - 1u] ^= 0xFFu;
    if (kira_vkpipe_slab_deserialize(&dst, ser_buf, written, true, &loaded) != KIRA_VKPIPE_ERR_CHECKSUM) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    if (kira_vkpipe_slab_pressure_i8(NULL) != 127 ||
        kira_vkpipe_cache_pressure_i8(NULL) != 127 ||
        kira_vkpipe_slab_pressure_i8(&store) >= 64) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    kira_vkpipe_slab_destroy(&dst);
    kira_vkpipe_slab_destroy(&store);
    return KIRA_VKPIPE_OK;
}
