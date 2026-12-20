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

#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#if defined(__unix__) || defined(__APPLE__)
#include <sys/stat.h>
#include <unistd.h>
#endif

_Static_assert(KIRA_SHA256_DIGEST_SIZE == 32u, "SHA-256 digest must be 32 bytes");
_Static_assert(sizeof(kira_vkpipe_header_t) < 1024u, "header struct must remain small");
_Static_assert(sizeof(kira_vkpipe_stats_t) < 1024u, "stats struct must remain small");
_Static_assert(sizeof(kira_vkpipe_state_desc_t) < 1024u, "state desc struct must remain small");
_Static_assert(sizeof(kira_vkpipe_cache_t) < 1024u, "cache struct must remain small");
_Static_assert(sizeof(kira_vkpipe_slab_store_t) < 1024u, "slab store struct must remain small");

/* --------------------------------------------------------------------------
 * Layer-3 Format & 2 MiB HugePage Slab Constants
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_BLOB_FORMAT_VER_V2   2u
#define KIRA_VKPIPE_V1_PAYLOAD_HDR_SIZE  48u /* magic(4)+ver(4)+count(4)+res(4)+hmac_sha256(32) */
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

/* Process-ephemeral CSPRNG root key state (0=uninit, 1=init, 2=ready, 3=failed) */
static atomic_int g_vkpipe_root_state = 0;
static uint8_t    g_vkpipe_ephemeral_root[KIRA_SHA256_DIGEST_SIZE];

/*
 * Contract: kira_vkpipe_wipe
 *   requires:   len == 0 || ptr != NULL.
 *   ensures:    zeroes ptr[0..len-1] using explicit_bzero/volatile wipe and
 *               kira_secure_zero so the compiler cannot elide dead stores.
 *   terminates: always, in O(len) steps.
 *   effects:    writes ptr[0..len-1].
 */
static void kira_vkpipe_wipe(void *ptr, size_t len) {
    if (ptr == NULL || len == 0u) {
        return;
    }
#if defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(ptr, len);
#else
    volatile uint8_t *vp = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        vp[i] = 0u;
    }
#endif
    kira_secure_zero(ptr, len);
}

/*
 * Contract: kira_vkpipe_csprng_fill
 *   requires:   out != NULL && len > 0.
 *   ensures:    fills out[0..len-1] with OS CSPRNG bytes via getrandom(2)
 *               (retrying EINTR) and returns true, or zeroes out[0..len-1] and
 *               returns false (fail-closed) on invalid args or CSPRNG failure.
 *   terminates: always (bounded by OS CSPRNG read).
 *   effects:    writes out[0..len-1].
 */
static bool kira_vkpipe_csprng_fill(uint8_t *out, size_t len) {
    if (out == NULL || len == 0u) {
        return false;
    }
#if defined(__linux__)
    size_t off = 0u;
    while (off < len) {
        ssize_t n = getrandom(out + off, len - off, 0u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_vkpipe_wipe(out, len);
            return false;
        }
        if (n == 0) {
            kira_vkpipe_wipe(out, len);
            return false;
        }
        off += (size_t)n;
    }
    return true;
#else
    kira_vkpipe_wipe(out, len);
    return false;
#endif
}

/*
 * Contract: kira_vkpipe_get_ephemeral_root
 *   requires:   out_root != NULL (32 writable bytes).
 *   ensures:    lazily seeds a process-ephemeral 256-bit root key from
 *               getrandom(2) on first use, copies it to out_root, and returns
 *               true; on CSPRNG failure, zeroes out_root and returns false.
 *   terminates: always (bounded CSPRNG read).
 *   effects:    may initialize g_vkpipe_ephemeral_root; writes out_root[0..31].
 */
static bool kira_vkpipe_get_ephemeral_root(
    uint8_t out_root[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_root == NULL) {
        return false;
    }
    for (;;) {
        int st = atomic_load_explicit(&g_vkpipe_root_state, memory_order_acquire);
        if (st == 2) {
            memcpy(out_root, g_vkpipe_ephemeral_root, KIRA_SHA256_DIGEST_SIZE);
            return true;
        }
        if (st == 3) {
            kira_vkpipe_wipe(out_root, KIRA_SHA256_DIGEST_SIZE);
            return false;
        }
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_vkpipe_root_state, &expected, 1,
                memory_order_acq_rel, memory_order_acquire)) {
            uint8_t seed[KIRA_SHA256_DIGEST_SIZE];
            if (kira_vkpipe_csprng_fill(seed, sizeof(seed))) {
                memcpy(g_vkpipe_ephemeral_root, seed, sizeof(seed));
                kira_vkpipe_wipe(seed, sizeof(seed));
                atomic_store_explicit(&g_vkpipe_root_state, 2, memory_order_release);
                memcpy(out_root, g_vkpipe_ephemeral_root, KIRA_SHA256_DIGEST_SIZE);
                return true;
            }
            kira_vkpipe_wipe(seed, sizeof(seed));
            kira_vkpipe_wipe(g_vkpipe_ephemeral_root, sizeof(g_vkpipe_ephemeral_root));
            atomic_store_explicit(&g_vkpipe_root_state, 3, memory_order_release);
            kira_vkpipe_wipe(out_root, KIRA_SHA256_DIGEST_SIZE);
            return false;
        }
    }
}

/*
 * Contract: kira_vkpipe_derive_hmac_key
 *   requires:   out_key != NULL (32 writable bytes);
 *               if caller_key != NULL, caller_key_len > 0.
 *   ensures:    derives a 256-bit domain-separated HMAC-SHA256 key from
 *               caller_key[0..caller_key_len-1] when provided, or from the
 *               process-ephemeral CSPRNG root key (getrandom(2)) when
 *               caller_key == NULL; fails closed (zeroes out_key and returns
 *               false) on invalid arguments or CSPRNG failure.
 *   terminates: always (bounded CSPRNG read + constant-time SHA-256).
 *   effects:    writes out_key[0..31] and wipes temporary key/SHA-256 state.
 */
static bool kira_vkpipe_derive_hmac_key(
    uint32_t format_ver,
    const uint8_t *caller_key,
    size_t caller_key_len,
    uint8_t out_key[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_key == NULL) {
        return false;
    }
    if (caller_key != NULL && caller_key_len == 0u) {
        kira_vkpipe_wipe(out_key, KIRA_SHA256_DIGEST_SIZE);
        return false;
    }

    static const uint8_t domain_tag[24] = "KIRA-VKPIPE-HMAC-KEY-V2";
    uint8_t ver_le[4];
    kira_vkpipe_write_le32(ver_le, format_ver);

    uint8_t ephemeral_root[KIRA_SHA256_DIGEST_SIZE];
    const uint8_t *root_ptr = caller_key;
    size_t root_len = caller_key_len;
    if (root_ptr == NULL) {
        if (!kira_vkpipe_get_ephemeral_root(ephemeral_root)) {
            kira_vkpipe_wipe(ver_le, sizeof(ver_le));
            kira_vkpipe_wipe(out_key, KIRA_SHA256_DIGEST_SIZE);
            return false;
        }
        root_ptr = ephemeral_root;
        root_len = sizeof(ephemeral_root);
    }

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    kira_sha256_update(&ctx, root_ptr, root_len);
    kira_sha256_update(&ctx, ver_le, sizeof(ver_le));
    kira_sha256_final(&ctx, out_key);

    kira_vkpipe_wipe(&ctx, sizeof(ctx));
    kira_vkpipe_wipe(ver_le, sizeof(ver_le));
    kira_vkpipe_wipe(ephemeral_root, sizeof(ephemeral_root));
    return true;
}

/*
 * Contract: kira_vkpipe_auth_tag_hmac256
 *   requires:   khronos_hdr != NULL (32B) && payload_meta != NULL (16B) &&
 *               out_mac != NULL (32B) && (records_len == 0 || records != NULL).
 *   ensures:    computes full 256-bit RFC 2104 HMAC-SHA256 tag over domain tag,
 *               khronos_hdr[0..31], payload_meta[0..15], and records[0..records_len-1]
 *               using a caller-supplied or CSPRNG-derived key, and wipes all
 *               sensitive stack state; fails closed (zeroes out_mac and returns
 *               false) on key-derivation or argument error.
 *   terminates: always, in O(records_len) steps.
 *   effects:    writes out_mac[0..31].
 */
static bool kira_vkpipe_auth_tag_hmac256(
    uint32_t format_ver,
    const uint8_t *caller_key,
    size_t caller_key_len,
    const uint8_t khronos_hdr[KIRA_VKPIPE_HEADER_SIZE],
    const uint8_t payload_meta[16],
    const uint8_t *records,
    size_t records_len,
    uint8_t out_mac[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_mac == NULL) {
        return false;
    }
    if (khronos_hdr == NULL || payload_meta == NULL ||
        (records_len > 0u && records == NULL)) {
        kira_vkpipe_wipe(out_mac, KIRA_SHA256_DIGEST_SIZE);
        return false;
    }
    static const uint8_t aad_domain[20] = "KIRA-VKPIPE-TAG-V2";
    uint8_t key[KIRA_SHA256_DIGEST_SIZE];
    uint8_t ipad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t opad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t inner_digest[KIRA_SHA256_DIGEST_SIZE];

    if (!kira_vkpipe_derive_hmac_key(format_ver, caller_key, caller_key_len, key)) {
        kira_vkpipe_wipe(key, sizeof(key));
        kira_vkpipe_wipe(out_mac, KIRA_SHA256_DIGEST_SIZE);
        return false;
    }
    memset(ipad, 0x36u, sizeof(ipad));
    memset(opad, 0x5Cu, sizeof(opad));
    for (size_t i = 0u; i < KIRA_SHA256_DIGEST_SIZE; ++i) {
        ipad[i] = (uint8_t)(key[i] ^ 0x36u);
        opad[i] = (uint8_t)(key[i] ^ 0x5Cu);
    }

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, ipad, sizeof(ipad));
    kira_sha256_update(&ctx, aad_domain, sizeof(aad_domain));
    kira_sha256_update(&ctx, khronos_hdr, KIRA_VKPIPE_HEADER_SIZE);
    kira_sha256_update(&ctx, payload_meta, 16u);
    if (records != NULL && records_len > 0u) {
        kira_sha256_update(&ctx, records, records_len);
    }
    kira_sha256_final(&ctx, inner_digest);

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, opad, sizeof(opad));
    kira_sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    kira_sha256_final(&ctx, out_mac);

    kira_vkpipe_wipe(&ctx, sizeof(ctx));
    kira_vkpipe_wipe(key, sizeof(key));
    kira_vkpipe_wipe(ipad, sizeof(ipad));
    kira_vkpipe_wipe(opad, sizeof(opad));
    kira_vkpipe_wipe(inner_digest, sizeof(inner_digest));
    return true;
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
    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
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
    size_t                    live_bytes;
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
 *               2 MiB HugePage slab (or NULL on overflow/OOM), increments the
 *               owning slab's live_bytes by aligned size, and allocates a new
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
        if (cur->used <= cur->capacity && aligned <= cur->capacity - cur->used) {
            void *p = (uint8_t *)cur->arena.ptr + cur->used;
            cur->used += aligned;
            cur->live_bytes += aligned;
            return p;
        }
        cur = cur->next;
    }

    size_t header_sz = kira_huge_align_up(sizeof(kira_vkpipe_slab_t), KIRA_VKPIPE_SLAB_ALIGN);
    if (header_sz == 0u || header_sz > KIRA_HUGEPAGE_SIZE || aligned > SIZE_MAX - header_sz) {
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
    slab->live_bytes = 0u;
    slab->next = *slab_head;
    *slab_head = slab;

    if (aligned > slab->capacity - slab->used) {
        return NULL;
    }
    void *p = (uint8_t *)slab->arena.ptr + slab->used;
    slab->used += aligned;
    slab->live_bytes += aligned;
    return p;
}

/*
 * Contract: kira_vkpipe_arena_release_bytes
 *   requires:   slab_head != NULL.
 *   ensures:    locates the slab owning ptr, decrements its live_bytes by the
 *               16-byte aligned allocation size (clamped at 0), and reclaims
 *               the slab via kira_huge_free when live_bytes reaches 0 (retaining
 *               at most one <= 2 MiB primary slab reset with MADV_DONTNEED).
 *   terminates: always, in O(slab_count) steps.
 *   effects:    updates slab->live_bytes and may unmap empty 2 MiB slabs.
 */
static void kira_vkpipe_arena_release_bytes(
    kira_vkpipe_slab_t **slab_head,
    const void *ptr,
    size_t size) {
    if (slab_head == NULL || ptr == NULL || size == 0u) {
        return;
    }
    size_t aligned = kira_huge_align_up(size, KIRA_VKPIPE_SLAB_ALIGN);
    if (aligned == 0u) {
        return;
    }
    uintptr_t addr = (uintptr_t)ptr;
    kira_vkpipe_slab_t **pp = slab_head;
    while (*pp != NULL) {
        kira_vkpipe_slab_t *s = *pp;
        uintptr_t base = (uintptr_t)s->arena.ptr;
        if (s->arena.ptr != NULL && addr >= base &&
            (size_t)(addr - base) < s->capacity) {
            if (s->live_bytes >= aligned) {
                s->live_bytes -= aligned;
            } else {
                s->live_bytes = 0u;
            }
            if (s->live_bytes == 0u) {
                bool is_sole_slab = (s == *slab_head && s->next == NULL);
                if (!is_sole_slab || s->capacity > KIRA_HUGEPAGE_SIZE) {
                    *pp = s->next;
                    kira_huge_buf_t arena_copy = s->arena;
                    kira_huge_free(&arena_copy);
                } else {
                    size_t header_sz = kira_huge_align_up(
                        sizeof(kira_vkpipe_slab_t), KIRA_VKPIPE_SLAB_ALIGN);
                    s->used = header_sz;
#if defined(__unix__) || defined(__APPLE__)
                    if (s->arena.mapped_len > 0u) {
                        long psize = sysconf(_SC_PAGESIZE);
                        size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
                        if (header_sz <= page_bytes && s->arena.mapped_len > page_bytes) {
                            (void)kira_huge_dontneed((uint8_t *)s->arena.ptr + page_bytes,
                                                     s->arena.mapped_len - page_bytes);
                        }
                    }
#endif
                }
            }
            return;
        }
        pp = &s->next;
    }
}

/*
 * Contract: kira_vkpipe_arena_trim_empty
 *   requires:   slab_head != NULL (caller guarantees zero live entries in arena).
 *   ensures:    unmaps all secondary slabs, resets primary slab bump cursor and
 *               live_bytes, and advises MADV_DONTNEED on unused pages.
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
    head->live_bytes = 0u;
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
 *               used_bytes, and evictions, releases victim slab bytes, and
 *               reclaims empty 2 MiB slabs when live_bytes == 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates store LRU, hash buckets, counters, and slab arena.
 */
static void kira_vkpipe_slab_evict_tail(kira_vkpipe_slab_store_t *store) {
    kira_vkpipe_slab_entry_t *victim = store->lru_tail;
    if (victim == NULL) {
        return;
    }
    uint8_t *victim_blob = victim->blob;
    size_t victim_blob_size = victim->blob_size;

    kira_vkpipe_slab_lru_unlink(store, victim);
    kira_vkpipe_slab_hash_unlink(store, victim);
    if (store->entry_count > 0u) {
        store->entry_count--;
    }
    if (store->used_bytes >= victim_blob_size) {
        store->used_bytes -= victim_blob_size;
    } else {
        store->used_bytes = 0u;
    }
    store->evictions++;
    kira_vkpipe_arena_release_bytes(&store->slab_head, victim_blob, victim_blob_size);
    kira_vkpipe_arena_release_bytes(&store->slab_head, victim, sizeof(*victim));
    if (store->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&store->slab_head);
    }
}

/*
 * Contract: kira_vkpipe_slab_init
 *   requires:   store != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes 256-bit keyed slab store with 2 MiB HugePage-tiered
 *               bucket table and Khronos GPU header.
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
    if (bcount > SIZE_MAX / sizeof(kira_vkpipe_slab_entry_t *)) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t bbytes = bcount * sizeof(kira_vkpipe_slab_entry_t *);
    if (!kira_huge_alloc_tier(bbytes, KIRA_HUGE_TIER_2M, true, &store->bucket_arena) ||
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
 * Contract: kira_vkpipe_slab_clear
 *   requires:   none (NULL store is safely ignored).
 *   ensures:    removes all entries, zeroes hash buckets, resets entry_count and
 *               used_bytes to 0, and trims HugePage slabs while preserving header.
 *   terminates: always, in O(bucket_count + slab_count) steps.
 *   effects:    zeroes bucket table, resets LRU/counters, trims HugePage slabs.
 */
void kira_vkpipe_slab_clear(kira_vkpipe_slab_store_t *store) {
    if (store == NULL) {
        return;
    }
    if (store->buckets != NULL && store->bucket_count > 0u) {
        memset(store->buckets, 0, store->bucket_count * sizeof(kira_vkpipe_slab_entry_t *));
    }
    store->lru_head = NULL;
    store->lru_tail = NULL;
    store->entry_count = 0u;
    store->used_bytes = 0u;
    kira_vkpipe_arena_trim_empty(&store->slab_head);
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
 * Contract: kira_vkpipe_slab_contains
 *   requires:   none (returns false if store is NULL/uninitialized or key_sha256 is NULL).
 *   ensures:    returns true iff key_sha256 is present in store without mutating LRU/stats.
 *   terminates: always, in O(bucket_chain) steps.
 *   effects:    none (pure).
 */
bool kira_vkpipe_slab_contains(
    const kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    if (store == NULL || key_sha256 == NULL || store->buckets == NULL || store->bucket_count == 0u) {
        return false;
    }
    return kira_vkpipe_slab_find(store, key_sha256) != NULL;
}

/*
 * Contract: kira_vkpipe_slab_remove
 *   requires:   none (returns false if store is NULL/uninitialized or key_sha256 is NULL).
 *   ensures:    removes entry matching key_sha256 if present, decrements entry_count
 *               and used_bytes without underflow, releases slab bytes, and
 *               reclaims empty 2 MiB slabs when live_bytes == 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates store LRU, hash buckets, counters, and HugePage slabs.
 */
bool kira_vkpipe_slab_remove(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    if (store == NULL || key_sha256 == NULL || store->buckets == NULL || store->bucket_count == 0u) {
        return false;
    }
    kira_vkpipe_slab_entry_t *entry = kira_vkpipe_slab_find(store, key_sha256);
    if (entry == NULL) {
        return false;
    }
    uint8_t *entry_blob = entry->blob;
    size_t entry_blob_size = entry->blob_size;

    kira_vkpipe_slab_lru_unlink(store, entry);
    kira_vkpipe_slab_hash_unlink(store, entry);
    if (store->entry_count > 0u) {
        store->entry_count--;
    }
    if (store->used_bytes >= entry_blob_size) {
        store->used_bytes -= entry_blob_size;
    } else {
        store->used_bytes = 0u;
    }
    kira_vkpipe_arena_release_bytes(&store->slab_head, entry_blob, entry_blob_size);
    kira_vkpipe_arena_release_bytes(&store->slab_head, entry, sizeof(*entry));
    if (store->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&store->slab_head);
    }
    return true;
}

/*
 * Contract: kira_vkpipe_slab_get_stats
 *   requires:   none (NULL store or NULL out_stats is safely ignored).
 *   ensures:    copies snapshot of slab store telemetry counters and limits to *out_stats.
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats when both pointers are non-NULL.
 */
void kira_vkpipe_slab_get_stats(
    const kira_vkpipe_slab_store_t *store,
    kira_vkpipe_stats_t *out_stats) {
    if (store == NULL || out_stats == NULL) {
        return;
    }
    out_stats->hits        = store->hits;
    out_stats->misses      = store->misses;
    out_stats->puts        = store->puts;
    out_stats->updates     = store->updates;
    out_stats->evictions   = store->evictions;
    out_stats->entry_count = store->entry_count;
    out_stats->max_entries = store->max_entries;
    out_stats->used_bytes  = store->used_bytes;
    out_stats->max_bytes   = store->max_bytes;
}

/*
 * Contract: kira_vkpipe_slab_put
 *   requires:   store != NULL && key_sha256 != NULL && blob != NULL &&
 *               blob_size > 0 && valid stage_mask.
 *   ensures:    inserts or updates 256-bit keyed entry in HugePage slab store,
 *               releases replaced/failed slab bytes, and evicts LRU tail entries
 *               to satisfy entry/byte budgets.
 *   terminates: always, in O(evictions + blob_size) steps.
 *   effects:    allocates from HugePage slabs and updates LRU, buckets, and stats.
 */
kira_vkpipe_status_t kira_vkpipe_slab_put(
    kira_vkpipe_slab_store_t *store,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE],
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size) {
    if (store == NULL || key_sha256 == NULL || store->buckets == NULL ||
        store->bucket_count == 0u || store->max_entries == 0u || store->max_bytes == 0u) {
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
        uint8_t *old_blob = existing->blob;
        size_t old_size = existing->blob_size;
        store->used_bytes = (store->used_bytes >= old_size)
                                ? (store->used_bytes - old_size)
                                : 0u;
        existing->blob = copy;
        existing->blob_size = blob_size;
        existing->stage_mask = stage_mask;
        memcpy(existing->blob_sha256, digest, KIRA_SHA256_DIGEST_SIZE);
        kira_secure_zero(digest, sizeof(digest));
        kira_vkpipe_arena_release_bytes(&store->slab_head, old_blob, old_size);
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
        kira_vkpipe_arena_release_bytes(&store->slab_head, copy, blob_size);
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
    if (out_size != NULL) {
        *out_size = 0u;
    }
    if (out_stage_mask != NULL) {
        *out_stage_mask = 0u;
    }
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
    if (out_written != NULL) {
        *out_written = 0u;
    }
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
    if (out_buf == NULL || out_cap < needed) {
        if (out_written != NULL) {
            *out_written = needed;
        }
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
        if (cur->blob_size > UINT32_MAX ||
            !kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V2_RECORD_HDR_SIZE, out_cap) ||
            !kira_vkpipe_range_valid(pos + KIRA_VKPIPE_V2_RECORD_HDR_SIZE, cur->blob_size, out_cap)) {
            return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
        }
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

    uint8_t *phdr = out_buf + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER_V2);
    kira_vkpipe_write_le32(phdr + 8u, (uint32_t)store->entry_count);
    kira_vkpipe_write_le32(phdr + 12u, 0u);

    uint8_t hmac_sha256[KIRA_SHA256_DIGEST_SIZE];
    if (!kira_vkpipe_auth_tag_hmac256(
            KIRA_VKPIPE_BLOB_FORMAT_VER_V2,
            NULL,
            0u,
            out_buf,
            phdr,
            out_buf + records_offset,
            pos - records_offset,
            hmac_sha256)) {
        kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    memcpy(phdr + 16u, hmac_sha256, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_deserialize
 *   requires:   store != NULL && in_buf != NULL.
 *   ensures:    verifies header, GPU match (if requested), domain-separated keyed
 *               256-bit HMAC-SHA256 (constant-time), overflow-safe entry_count
 *               and record bounds, valid stage_mask, non-zero blob_size,
 *               per-blob SHA-256, and duplicate keys before loading into slab store.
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
    if (!kira_vkpipe_auth_tag_hmac256(
            KIRA_VKPIPE_BLOB_FORMAT_VER_V2,
            NULL,
            0u,
            in_buf,
            phdr,
            in_buf + records_offset,
            records_len,
            actual_hmac)) {
        kira_vkpipe_wipe(actual_hmac, sizeof(actual_hmac));
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }
    int mac_diff = kira_ct_memcmp(actual_hmac, phdr + 16u, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(actual_hmac, sizeof(actual_hmac));
    if (mac_diff != 0) {
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    if ((uint64_t)entry_count > (uint64_t)records_len / (KIRA_VKPIPE_V2_RECORD_HDR_SIZE + 1u)) {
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
        if (!kira_huge_alloc(keys_bytes + seen_cap, true, &seen_arena) ||
            !kira_huge_truss_buf_valid(&seen_arena, keys_bytes + seen_cap)) {
            kira_huge_free(&seen_arena);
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
 *               used_bytes, and evictions, releases victim slab bytes, and
 *               reclaims empty 2 MiB slabs when live_bytes == 0.
 *   terminates: always, in O(bucket_chain + slab_count) steps.
 *   effects:    mutates cache LRU, hash buckets, counters, and HugePage slabs.
 */
static void kira_vkpipe_evict_tail(kira_vkpipe_cache_t *cache) {
    kira_vkpipe_entry_t *victim = cache->lru_tail;
    if (victim == NULL) {
        return;
    }
    uint8_t *victim_blob = victim->blob;
    size_t victim_blob_size = victim->blob_size;

    kira_vkpipe_lru_unlink(cache, victim);
    kira_vkpipe_hash_unlink(cache, victim);

    if (cache->entry_count > 0u) {
        cache->entry_count--;
    }
    if (cache->used_bytes >= victim_blob_size) {
        cache->used_bytes -= victim_blob_size;
    } else {
        cache->used_bytes = 0u;
    }
    cache->evictions++;
    kira_vkpipe_arena_release_bytes(&cache->slab_head, victim_blob, victim_blob_size);
    kira_vkpipe_arena_release_bytes(&cache->slab_head, victim, sizeof(*victim));

    if (cache->entry_count == 0u) {
        kira_vkpipe_arena_trim_empty(&cache->slab_head);
    }
}

/*
 * Contract: kira_vkpipe_init
 *   requires:   cache != NULL && uuid != NULL && max_entries > 0 && max_bytes > 0.
 *   ensures:    initializes pipeline cache with 2 MiB HugePage-tiered bucket
 *               table and GPU header.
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
    if (bcount > SIZE_MAX / sizeof(kira_vkpipe_entry_t *)) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t bbytes = bcount * sizeof(kira_vkpipe_entry_t *);
    if (!kira_huge_alloc_tier(bbytes, KIRA_HUGE_TIER_2M, true, &cache->bucket_arena) ||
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
 *   ensures:    inserts/updates entry in 2 MiB HugePage slab, releases replaced
 *               or failed slab bytes, and evicts LRU entries to satisfy budget
 *               without underflow.
 *   terminates: always, in O(evictions + blob_size) steps.
 *   effects:    allocates from HugePage slabs and updates cache LRU and stats.
 */
kira_vkpipe_status_t kira_vkpipe_put(
    kira_vkpipe_cache_t *cache,
    uint64_t key,
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u ||
        cache->max_entries == 0u || cache->max_bytes == 0u) {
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
        uint8_t *old_blob = existing->blob;
        size_t old_size = existing->blob_size;
        cache->used_bytes = (cache->used_bytes >= old_size)
                                ? (cache->used_bytes - old_size)
                                : 0u;

        existing->blob       = copy;
        existing->blob_size  = blob_size;
        existing->stage_mask = stage_mask;
        existing->blob_hash  = hash;
        kira_vkpipe_arena_release_bytes(&cache->slab_head, old_blob, old_size);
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
        kira_vkpipe_arena_release_bytes(&cache->slab_head, copy, blob_size);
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
    if (out_size != NULL) {
        *out_size = 0u;
    }
    if (out_stage_mask != NULL) {
        *out_stage_mask = 0u;
    }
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
 *               used_bytes, releases slab bytes, and reclaims empty 2 MiB slabs
 *               when live_bytes == 0.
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
    uint8_t *entry_blob = entry->blob;
    size_t entry_blob_size = entry->blob_size;

    kira_vkpipe_lru_unlink(cache, entry);
    kira_vkpipe_hash_unlink(cache, entry);
    if (cache->entry_count > 0u) {
        cache->entry_count--;
    }
    if (cache->used_bytes >= entry_blob_size) {
        cache->used_bytes -= entry_blob_size;
    } else {
        cache->used_bytes = 0u;
    }
    kira_vkpipe_arena_release_bytes(&cache->slab_head, entry_blob, entry_blob_size);
    kira_vkpipe_arena_release_bytes(&cache->slab_head, entry, sizeof(*entry));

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
    size_t total = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V1_PAYLOAD_HDR_SIZE;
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
 *   ensures:    serializes cache entries with 32-byte Khronos header, 48-byte
 *               payload header, and full 256-bit domain-separated keyed HMAC-SHA256.
 *   terminates: always, in O(entry_count + used_bytes) steps.
 *   effects:    writes out_buf and *out_written (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_serialize(
    const kira_vkpipe_cache_t *cache,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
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
    if (out_buf == NULL || out_cap < needed) {
        if (out_written != NULL) {
            *out_written = needed;
        }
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

    size_t records_offset = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V1_PAYLOAD_HDR_SIZE;
    size_t pos = records_offset;

    const kira_vkpipe_entry_t *cur = cache->lru_tail;
    while (cur != NULL) {
        if (cur->blob_size > UINT32_MAX ||
            !kira_vkpipe_range_valid(pos, KIRA_VKPIPE_RECORD_HDR_SIZE, out_cap) ||
            !kira_vkpipe_range_valid(pos + KIRA_VKPIPE_RECORD_HDR_SIZE, cur->blob_size, out_cap)) {
            return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
        }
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

    uint8_t *phdr = out_buf + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER);
    kira_vkpipe_write_le32(phdr + 8u, (uint32_t)cache->entry_count);
    kira_vkpipe_write_le32(phdr + 12u, 0u);

    uint8_t hmac_sha256[KIRA_SHA256_DIGEST_SIZE];
    if (!kira_vkpipe_auth_tag_hmac256(
            KIRA_VKPIPE_BLOB_FORMAT_VER,
            NULL,
            0u,
            out_buf,
            phdr,
            out_buf + records_offset,
            pos - records_offset,
            hmac_sha256)) {
        kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    memcpy(phdr + 16u, hmac_sha256, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_deserialize
 *   requires:   cache != NULL && in_buf != NULL.
 *   ensures:    verifies header, GPU match (if requested), full 256-bit
 *               domain-separated keyed HMAC-SHA256 (constant-time),
 *               overflow-safe entry_count and record bounds, valid stage_mask,
 *               non-zero blob_size, per-blob digest, and duplicate keys before
 *               loading into cache.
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

    size_t min_len = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V1_PAYLOAD_HDR_SIZE;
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
    if (!kira_vkpipe_auth_tag_hmac256(
            KIRA_VKPIPE_BLOB_FORMAT_VER,
            NULL,
            0u,
            in_buf,
            phdr,
            in_buf + records_offset,
            records_len,
            actual_mac)) {
        kira_vkpipe_wipe(actual_mac, sizeof(actual_mac));
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }
    int mac_diff = kira_ct_memcmp(actual_mac, phdr + 16u, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(actual_mac, sizeof(actual_mac));
    if (mac_diff != 0) {
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    if ((uint64_t)entry_count > (uint64_t)records_len / (KIRA_VKPIPE_RECORD_HDR_SIZE + 1u)) {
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
        if (!kira_huge_alloc(total_arena_bytes, true, &seen_arena) ||
            !kira_huge_truss_buf_valid(&seen_arena, total_arena_bytes)) {
            kira_huge_free(&seen_arena);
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
 *   requires:   none (fail-closed 127 on NULL, uninitialized, or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_slab_pressure_i8(const kira_vkpipe_slab_store_t *store) {
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        store->max_entries == 0u || store->max_bytes == 0u ||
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
 *   requires:   none (fail-closed 127 on NULL, uninitialized, or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_cache_pressure_i8(const kira_vkpipe_cache_t *cache) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u ||
        cache->max_entries == 0u || cache->max_bytes == 0u ||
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
 * Runtime State Hashing, Cache Merge & POSIX FD Persistence
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_hash_state
 *   requires:   desc != NULL && out_state_hash != NULL.
 *   ensures:    validates desc->stage_mask, desc->reserved == 0, and
 *               desc->sample_count (0 or power of two <= 64), computes
 *               domain-separated SHA-256-derived 64-bit state hash, and writes
 *               *out_state_hash (zeroing *out_state_hash on error).
 *   terminates: always (constant-time).
 *   effects:    writes *out_state_hash and wipes temporary SHA-256 state.
 */
kira_vkpipe_status_t kira_vkpipe_hash_state(
    const kira_vkpipe_state_desc_t *desc,
    uint64_t *out_state_hash) {
    if (out_state_hash != NULL) {
        *out_state_hash = 0u;
    }
    if (desc == NULL || out_state_hash == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (!kira_vkpipe_stage_mask_valid(desc->stage_mask) || desc->reserved != 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (desc->sample_count != 0u &&
        (desc->sample_count > 64u || !kira_huge_truss_is_pow2(desc->sample_count))) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    static const uint8_t domain_tag[20] = "KIRA-VKPIPE-STATE-V1";
    uint8_t wire[64];
    kira_vkpipe_write_le32(wire + 0u, desc->stage_mask);
    kira_vkpipe_write_le32(wire + 4u, desc->topology);
    kira_vkpipe_write_le32(wire + 8u, desc->raster_flags);
    kira_vkpipe_write_le32(wire + 12u, desc->depth_stencil_flags);
    kira_vkpipe_write_le32(wire + 16u, desc->blend_flags);
    kira_vkpipe_write_le32(wire + 20u, desc->color_format);
    kira_vkpipe_write_le32(wire + 24u, desc->depth_format);
    kira_vkpipe_write_le32(wire + 28u, desc->sample_count);
    kira_vkpipe_write_le32(wire + 32u, desc->push_constant_bytes);
    kira_vkpipe_write_le32(wire + 36u, desc->reserved);
    kira_vkpipe_write_le64(wire + 40u, desc->desc_layout_hash);
    kira_vkpipe_write_le64(wire + 48u, desc->render_pass_hash);
    kira_vkpipe_write_le64(wire + 56u, desc->spec_const_hash);

    kira_sha256_ctx_t ctx;
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    kira_sha256_update(&ctx, wire, sizeof(wire));
    kira_sha256_final(&ctx, digest);
    *out_state_hash = kira_vkpipe_read_le64(digest);
    kira_secure_zero(&ctx, sizeof(ctx));
    kira_secure_zero(digest, sizeof(digest));
    kira_secure_zero(wire, sizeof(wire));
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_cache_merge
 *   requires:   dst != NULL && src != NULL && dst != src (both initialized).
 *   ensures:    checks GPU compatibility if require_gpu_match, then inserts all
 *               src entries fitting dst->max_bytes from LRU to MRU into dst.
 *   terminates: always, in O(src->entry_count * (evictions + blob_size)) steps.
 *   effects:    mutates dst entries/LRU/slabs and writes *out_merged (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_cache_merge(
    kira_vkpipe_cache_t *dst,
    const kira_vkpipe_cache_t *src,
    bool require_gpu_match,
    size_t *out_merged) {
    if (out_merged != NULL) {
        *out_merged = 0u;
    }
    if (dst == NULL || src == NULL || dst == src ||
        dst->buckets == NULL || dst->bucket_count == 0u ||
        src->buckets == NULL || src->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (require_gpu_match &&
        !kira_vkpipe_hdr_matches_gpu(
            &src->header,
            dst->header.vendor_id,
            dst->header.device_id,
            dst->header.pipeline_cache_uuid)) {
        return KIRA_VKPIPE_ERR_GPU_MISMATCH;
    }

    size_t merged = 0u;
    const kira_vkpipe_entry_t *cur = src->lru_tail;
    while (cur != NULL) {
        kira_vkpipe_status_t st = kira_vkpipe_put(
            dst, cur->key, cur->stage_mask, cur->blob, cur->blob_size);
        if (st == KIRA_VKPIPE_OK) {
            merged++;
        } else if (st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            return st;
        }
        cur = cur->lru_prev;
    }
    if (out_merged != NULL) {
        *out_merged = merged;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_merge
 *   requires:   dst != NULL && src != NULL && dst != src (both initialized).
 *   ensures:    checks GPU compatibility if require_gpu_match, then inserts all
 *               src 256-bit keyed entries fitting dst->max_bytes into dst.
 *   terminates: always, in O(src->entry_count * (evictions + blob_size)) steps.
 *   effects:    mutates dst entries/LRU/slabs and writes *out_merged (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_merge(
    kira_vkpipe_slab_store_t *dst,
    const kira_vkpipe_slab_store_t *src,
    bool require_gpu_match,
    size_t *out_merged) {
    if (out_merged != NULL) {
        *out_merged = 0u;
    }
    if (dst == NULL || src == NULL || dst == src ||
        dst->buckets == NULL || dst->bucket_count == 0u ||
        src->buckets == NULL || src->bucket_count == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (require_gpu_match &&
        !kira_vkpipe_hdr_matches_gpu(
            &src->header,
            dst->header.vendor_id,
            dst->header.device_id,
            dst->header.pipeline_cache_uuid)) {
        return KIRA_VKPIPE_ERR_GPU_MISMATCH;
    }

    size_t merged = 0u;
    const kira_vkpipe_slab_entry_t *cur = src->lru_tail;
    while (cur != NULL) {
        kira_vkpipe_status_t st = kira_vkpipe_slab_put(
            dst, cur->key_sha256, cur->stage_mask, cur->blob, cur->blob_size);
        if (st == KIRA_VKPIPE_OK) {
            merged++;
        } else if (st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            return st;
        }
        cur = cur->lru_prev;
    }
    if (out_merged != NULL) {
        *out_merged = merged;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_write_all_fd
 *   requires:   fd >= 0 && buf != NULL when len > 0.
 *   ensures:    writes all len bytes to fd, retrying on EINTR and failing closed
 *               on zero-byte write or non-EINTR error.
 *   terminates: always on non-blocking/regular FD or bounded by total bytes written.
 *   effects:    writes len bytes to file descriptor fd.
 */
static kira_vkpipe_status_t kira_vkpipe_write_all_fd(int fd, const uint8_t *buf, size_t len) {
#if defined(__unix__) || defined(__APPLE__)
    if (fd < 0 || (len > 0u && buf == NULL)) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (n == 0) {
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        off += (size_t)n;
    }
    return KIRA_VKPIPE_OK;
#else
    (void)fd;
    (void)buf;
    (void)len;
    return KIRA_VKPIPE_ERR_INVALID_ARG;
#endif
}

/*
 * Contract: kira_vkpipe_read_bounded_fd
 *   requires:   fd >= 0 && max_file_bytes > 0 && out_buf != NULL && out_len != NULL.
 *   ensures:    reads entire regular file up to max_file_bytes into a 2 MiB
 *               HugePage-tiered buffer, failing closed if size exceeds
 *               max_file_bytes or on read error.
 *   terminates: always, in O(file_size) steps.
 *   effects:    allocates *out_buf via kira_huge_alloc and writes *out_len.
 */
static kira_vkpipe_status_t kira_vkpipe_read_bounded_fd(
    int fd,
    size_t max_file_bytes,
    kira_huge_buf_t *out_buf,
    size_t *out_len) {
#if defined(__unix__) || defined(__APPLE__)
    if (out_buf != NULL) {
        memset(out_buf, 0, sizeof(*out_buf));
    }
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (fd < 0 || max_file_bytes == 0u || out_buf == NULL || out_len == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    if (fsz == 0u) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }
    if (fsz > (uint64_t)max_file_bytes || fsz > SIZE_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }

    size_t target_len = (size_t)fsz;
    if (!kira_huge_alloc(target_len, false, out_buf) ||
        !kira_huge_truss_buf_valid(out_buf, target_len)) {
        kira_huge_free(out_buf);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    uint8_t *dst = (uint8_t *)out_buf->ptr;
    size_t off = 0u;
    while (off < target_len) {
        ssize_t n = read(fd, dst + off, target_len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(out_buf);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (n == 0) {
            kira_huge_free(out_buf);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        off += (size_t)n;
    }
    *out_len = off;
    return KIRA_VKPIPE_OK;
#else
    (void)fd;
    (void)max_file_bytes;
    (void)out_buf;
    (void)out_len;
    return KIRA_VKPIPE_ERR_INVALID_ARG;
#endif
}

/*
 * Contract: kira_vkpipe_save_fd
 *   requires:   cache != NULL && cache->buckets != NULL && fd >= 0.
 *   ensures:    serializes cache into a 2 MiB HugePage-backed buffer and
 *               writes the complete HMAC-authenticated payload to fd.
 *   terminates: always, in O(entry_count + used_bytes) steps.
 *   effects:    allocates temporary HugePage IO buffer, writes fd, sets *out_written.
 */
kira_vkpipe_status_t kira_vkpipe_save_fd(
    const kira_vkpipe_cache_t *cache,
    int fd,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
    if (cache == NULL || cache->buckets == NULL || fd < 0) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t needed = kira_vkpipe_serialized_size(cache);
    if (needed == 0u) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    kira_huge_buf_t io_buf = { 0 };
    if (!kira_huge_alloc(needed, false, &io_buf) ||
        !kira_huge_truss_buf_valid(&io_buf, needed)) {
        kira_huge_free(&io_buf);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t written = 0u;
    kira_vkpipe_status_t st = kira_vkpipe_serialize(
        cache, (uint8_t *)io_buf.ptr, needed, &written);
    if (st == KIRA_VKPIPE_OK) {
        st = kira_vkpipe_write_all_fd(fd, (const uint8_t *)io_buf.ptr, written);
    }
    kira_huge_free(&io_buf);
    if (st == KIRA_VKPIPE_OK && out_written != NULL) {
        *out_written = written;
    }
    return st;
}

/*
 * Contract: kira_vkpipe_load_fd
 *   requires:   cache != NULL && cache->buckets != NULL && fd >= 0 && max_file_bytes > 0.
 *   ensures:    reads bounded file from fd into HugePage buffer and verifies
 *               header, GPU match (if requested), HMAC-SHA256, and per-blob digests.
 *   terminates: always, in O(file_size) steps.
 *   effects:    reads fd, populates cache, and writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_load_fd(
    kira_vkpipe_cache_t *cache,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u ||
        fd < 0 || max_file_bytes == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    kira_huge_buf_t io_buf = { 0 };
    size_t io_len = 0u;
    kira_vkpipe_status_t st = kira_vkpipe_read_bounded_fd(
        fd, max_file_bytes, &io_buf, &io_len);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }
    st = kira_vkpipe_deserialize(
        cache, (const uint8_t *)io_buf.ptr, io_len, require_gpu_match, out_loaded);
    kira_huge_free(&io_buf);
    return st;
}

/*
 * Contract: kira_vkpipe_slab_save_fd
 *   requires:   store != NULL && store->buckets != NULL && fd >= 0.
 *   ensures:    serializes 256-bit keyed slab store into a 2 MiB HugePage-backed
 *               buffer and writes complete HMAC-SHA256 payload to fd.
 *   terminates: always, in O(entry_count + used_bytes) steps.
 *   effects:    allocates temporary HugePage IO buffer, writes fd, sets *out_written.
 */
kira_vkpipe_status_t kira_vkpipe_slab_save_fd(
    const kira_vkpipe_slab_store_t *store,
    int fd,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
    if (store == NULL || store->buckets == NULL || fd < 0) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t needed = kira_vkpipe_slab_serialized_size(store);
    if (needed == 0u) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    kira_huge_buf_t io_buf = { 0 };
    if (!kira_huge_alloc(needed, false, &io_buf) ||
        !kira_huge_truss_buf_valid(&io_buf, needed)) {
        kira_huge_free(&io_buf);
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t written = 0u;
    kira_vkpipe_status_t st = kira_vkpipe_slab_serialize(
        store, (uint8_t *)io_buf.ptr, needed, &written);
    if (st == KIRA_VKPIPE_OK) {
        st = kira_vkpipe_write_all_fd(fd, (const uint8_t *)io_buf.ptr, written);
    }
    kira_huge_free(&io_buf);
    if (st == KIRA_VKPIPE_OK && out_written != NULL) {
        *out_written = written;
    }
    return st;
}

/*
 * Contract: kira_vkpipe_slab_load_fd
 *   requires:   store != NULL && store->buckets != NULL && fd >= 0 && max_file_bytes > 0.
 *   ensures:    reads bounded file from fd into HugePage buffer and verifies
 *               header, GPU match (if requested), HMAC-SHA256, and per-blob SHA-256.
 *   terminates: always, in O(file_size) steps.
 *   effects:    reads fd, populates store, and writes *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_load_fd(
    kira_vkpipe_slab_store_t *store,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        fd < 0 || max_file_bytes == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    kira_huge_buf_t io_buf = { 0 };
    size_t io_len = 0u;
    kira_vkpipe_status_t st = kira_vkpipe_read_bounded_fd(
        fd, max_file_bytes, &io_buf, &io_len);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }
    st = kira_vkpipe_slab_deserialize(
        store, (const uint8_t *)io_buf.ptr, io_len, require_gpu_match, out_loaded);
    kira_huge_free(&io_buf);
    return st;
}

/* --------------------------------------------------------------------------
 * Unbounded uint64_t Pipeline Record Stream Contract Check
 * -------------------------------------------------------------------------- */

typedef struct kira_vkpipe_stream_rec {
    uint64_t entry_id;
    uint64_t offset;
    uint64_t len;
    uint32_t stage_mask;
    uint32_t reserved;
} kira_vkpipe_stream_rec_t;

/*
 * Contract: kira_vkpipe_stream_check_i8
 *   requires:   records != NULL when count > 0; out_tag != NULL optional.
 *   ensures:    verifies every record satisfies offset <= payload_bytes,
 *               len <= payload_bytes - offset, len <= payload_bytes - covered
 *               (overflow-free cumulative bound), len > 0, valid stage_mask,
 *               reserved == 0, and strictly monotonic entry_id (no 4 MiB cap);
 *               computes endian-safe FNV-1a-64 stream tag over little-endian
 *               encoded metadata fields and returns 0-float INT8 guard score
 *               in [0, 126] on valid stream or fail-closed 127 on violation.
 *   terminates: always, in O(count) steps.
 *   effects:    writes *out_tag when non-NULL.
 */
static int8_t kira_vkpipe_stream_check_i8(
    const kira_vkpipe_stream_rec_t *records,
    size_t count,
    uint64_t payload_bytes,
    uint64_t *out_tag) {
    if (out_tag != NULL) {
        *out_tag = 0u;
    }
    if (count > 0u && records == NULL) {
        return 127;
    }

    uint64_t hash = UINT64_C(14695981039346656037);
    uint64_t prev_id = 0u;
    uint64_t covered = 0u;
    uint8_t wire[32];

    for (size_t i = 0u; i < count; ++i) {
        const kira_vkpipe_stream_rec_t *r = &records[i];
        if (r->len == 0u ||
            r->reserved != 0u ||
            !kira_vkpipe_stage_mask_valid(r->stage_mask) ||
            r->offset > payload_bytes ||
            r->len > payload_bytes - r->offset) {
            return 127;
        }
        if (i > 0u && r->entry_id <= prev_id) {
            return 127;
        }
        if (r->len > payload_bytes - covered) {
            return 127;
        }
        prev_id = r->entry_id;
        covered += r->len;

        kira_vkpipe_write_le64(wire + 0u, r->entry_id);
        kira_vkpipe_write_le64(wire + 8u, r->offset);
        kira_vkpipe_write_le64(wire + 16u, r->len);
        kira_vkpipe_write_le32(wire + 24u, r->stage_mask);
        kira_vkpipe_write_le32(wire + 28u, r->reserved);
        hash = kira_vkpipe_fnv1a64_update(hash, wire, sizeof(wire));
    }

    if (out_tag != NULL) {
        *out_tag = hash;
    }
    if (payload_bytes == 0u) {
        return 0;
    }
    uint64_t cov_q7 = (covered <= (UINT64_MAX / 126u))
                          ? ((covered * 126u) / payload_bytes)
                          : (covered / (payload_bytes / 126u + 1u));
    return (cov_q7 > 126u) ? (int8_t)126 : (int8_t)cov_q7;
}

/* --------------------------------------------------------------------------
 * Built-in Layer-3 Selftest
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_selftest_layer3
 *   requires:   none.
 *   ensures:    exercises 2 MiB HugePage slab init/put/get/serialize/deserialize,
 *               runtime state hashing, slab merge/remove, 256-bit HMAC tamper
 *               rejection, and deterministic malformed-descriptor replay vectors
 *               (truncated/overflowing counts, invalid state flags/reserved/samples),
 *               returning KIRA_VKPIPE_OK on pass.
 *   terminates: always (bounded fixed test vectors).
 *   effects:    allocates and destroys temporary HugePage slab stores.
 */
kira_vkpipe_status_t kira_vkpipe_selftest_layer3(void) {
    static const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE] = {
        0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u,
        0x90u, 0xA0u, 0xB0u, 0xC0u, 0xD0u, 0xE0u, 0xF0u, 0x01u
    };
    kira_vkpipe_state_desc_t state_desc;
    memset(&state_desc, 0, sizeof(state_desc));
    state_desc.stage_mask = KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_FRAGMENT;
    state_desc.sample_count = 4u;
    state_desc.desc_layout_hash = 0x1111ULL;
    uint64_t state_hash = 0u;
    if (kira_vkpipe_hash_state(&state_desc, &state_hash) != KIRA_VKPIPE_OK || state_hash == 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    kira_vkpipe_slab_store_t store;
    if (kira_vkpipe_slab_init(&store, 0x10DEu, 0x2684u, uuid, 8u, 1024u) != KIRA_VKPIPE_OK) {
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    uint8_t k1[KIRA_SHA256_DIGEST_SIZE];
    uint8_t k2[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_make_key256("vs_main", 7u, KIRA_VKPIPE_STAGE_VERTEX, state_hash, k1);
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

    if (!kira_vkpipe_slab_contains(&dst, k1) || !kira_vkpipe_slab_remove(&dst, k1) ||
        kira_vkpipe_slab_contains(&dst, k1)) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    size_t merged = 0u;
    if (kira_vkpipe_slab_merge(&dst, &store, true, &merged) != KIRA_VKPIPE_OK || merged != 2u) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    if (kira_vkpipe_slab_pressure_i8(NULL) != 127 ||
        kira_vkpipe_cache_pressure_i8(NULL) != 127 ||
        kira_vkpipe_slab_pressure_i8(&store) >= 64) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    const uint64_t large_payload = UINT64_C(8) * 1024u * 1024u * 1024u;
    const kira_vkpipe_stream_rec_t ok_stream[2] = {
        { 10u, 0u, UINT64_C(16) * 1024u * 1024u, KIRA_VKPIPE_STAGE_VERTEX, 0u },
        { 25u, UINT64_C(4) * 1024u * 1024u * 1024u, UINT64_C(64) * 1024u * 1024u,
          KIRA_VKPIPE_STAGE_COMPUTE, 0u }
    };
    const kira_vkpipe_stream_rec_t bad_order[2] = {
        { 20u, 0u, 64u, KIRA_VKPIPE_STAGE_VERTEX, 0u },
        { 20u, 64u, 64u, KIRA_VKPIPE_STAGE_COMPUTE, 0u }
    };
    const kira_vkpipe_stream_rec_t bad_wrap[1] = {
        { 1u, UINT64_MAX - 4u, 8u, KIRA_VKPIPE_STAGE_VERTEX, 0u }
    };
    uint64_t stream_tag = 0u;
    if (kira_vkpipe_stream_check_i8(ok_stream, 2u, large_payload, &stream_tag) == 127 ||
        stream_tag == 0u ||
        kira_vkpipe_stream_check_i8(bad_order, 2u, large_payload, NULL) != 127 ||
        kira_vkpipe_stream_check_i8(bad_wrap, 1u, UINT64_MAX, NULL) != 127) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Deterministic malformed-descriptor replay vectors: truncated & overflowing counts */
    ser_buf[written - 1u] ^= 0xFFu;
    if (kira_vkpipe_slab_deserialize(&dst, ser_buf, KIRA_VKPIPE_HEADER_SIZE - 1u, true, &loaded) !=
            KIRA_VKPIPE_ERR_TRUNCATED ||
        kira_vkpipe_slab_deserialize(&dst, ser_buf, KIRA_VKPIPE_HEADER_SIZE + 4u, true, &loaded) !=
            KIRA_VKPIPE_ERR_TRUNCATED) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    const size_t records_off = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    const size_t records_len = written - records_off;
    const uint32_t bad_counts[2] = {
        0xFFFFFFFFu,
        (uint32_t)(records_len / (KIRA_VKPIPE_V2_RECORD_HDR_SIZE + 1u)) + 1u
    };
    uint8_t *phdr = ser_buf + KIRA_VKPIPE_HEADER_SIZE;
    for (size_t i = 0u; i < 2u; ++i) {
        uint32_t count_val = (bad_counts[i] == 0u) ? 0xFFFFFFFFu : bad_counts[i];
        kira_vkpipe_write_le32(phdr + 8u, count_val);
        if (!kira_vkpipe_auth_tag_hmac256(
                KIRA_VKPIPE_BLOB_FORMAT_VER_V2,
                NULL,
                0u,
                ser_buf,
                phdr,
                ser_buf + records_off,
                records_len,
                phdr + 16u)) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CHECKSUM;
        }
        if (kira_vkpipe_slab_deserialize(&dst, ser_buf, written, true, &loaded) !=
            KIRA_VKPIPE_ERR_TRUNCATED) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    /* Deterministic malformed-descriptor replay vectors: invalid state flags & fields */
    const uint32_t bad_stages[4] = {
        0u,
        0x80000000u,
        KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_MESH,
        KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_COMPUTE
    };
    for (size_t i = 0u; i < 4u; ++i) {
        kira_vkpipe_state_desc_t bad_state = state_desc;
        uint64_t bad_hash = 0xDEADBEEFULL;
        bad_state.stage_mask = bad_stages[i];
        if (kira_vkpipe_hash_state(&bad_state, &bad_hash) != KIRA_VKPIPE_ERR_INVALID_ARG ||
            bad_hash != 0u) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }
    const uint32_t bad_samples[2] = { 3u, 128u };
    for (size_t i = 0u; i < 2u; ++i) {
        kira_vkpipe_state_desc_t bad_state = state_desc;
        uint64_t bad_hash = 0xDEADBEEFULL;
        bad_state.sample_count = bad_samples[i];
        if (kira_vkpipe_hash_state(&bad_state, &bad_hash) != KIRA_VKPIPE_ERR_INVALID_ARG ||
            bad_hash != 0u) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }
    {
        kira_vkpipe_state_desc_t bad_res = state_desc;
        uint64_t bad_hash = 0xDEADBEEFULL;
        bad_res.reserved = 1u;
        if (kira_vkpipe_hash_state(&bad_res, &bad_hash) != KIRA_VKPIPE_ERR_INVALID_ARG ||
            bad_hash != 0u) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    const kira_vkpipe_stream_rec_t bad_stream_flags[3] = {
        { 1u, 0u, 0u, KIRA_VKPIPE_STAGE_VERTEX, 0u },
        { 2u, 0u, 16u, KIRA_VKPIPE_STAGE_VERTEX, 1u },
        { 3u, 0u, 16u, 0x80000000u, 0u }
    };
    const kira_vkpipe_stream_rec_t bad_cum_overflow[2] = {
        { 1u, 0u, 64u, KIRA_VKPIPE_STAGE_VERTEX, 0u },
        { 2u, 0u, 64u, KIRA_VKPIPE_STAGE_COMPUTE, 0u }
    };
    if (kira_vkpipe_stream_check_i8(NULL, 1u, 64u, NULL) != 127 ||
        kira_vkpipe_stream_check_i8(&bad_stream_flags[0], 1u, 64u, NULL) != 127 ||
        kira_vkpipe_stream_check_i8(&bad_stream_flags[1], 1u, 64u, NULL) != 127 ||
        kira_vkpipe_stream_check_i8(&bad_stream_flags[2], 1u, 64u, NULL) != 127 ||
        kira_vkpipe_stream_check_i8(bad_cum_overflow, 2u, 96u, NULL) != 127) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    kira_vkpipe_slab_destroy(&dst);
    kira_vkpipe_slab_destroy(&store);
    return KIRA_VKPIPE_OK;
}
