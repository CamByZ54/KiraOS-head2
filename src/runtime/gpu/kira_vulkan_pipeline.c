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
#include <stdio.h>
#include <string.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifndef KIRA_VKPIPE_ERR_EPOCH_MISMATCH
#define KIRA_VKPIPE_ERR_EPOCH_MISMATCH ((kira_vkpipe_status_t)-12)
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
#define KIRA_VKPIPE_BLOB_FORMAT_VER_V3   3u
#define KIRA_VKPIPE_V1_PAYLOAD_HDR_SIZE  48u /* magic(4)+ver(4)+count(4)+res(4)+hmac_sha256(32) */
#define KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE  48u /* magic(4)+ver(4)+count(4)+res(4)+hmac_sha256(32) */
#define KIRA_VKPIPE_V2_RECORD_HDR_SIZE   72u /* key_sha256(32)+stage(4)+size(4)+blob_sha256(32) */
#define KIRA_VKPIPE_V3_PAYLOAD_HDR_SIZE  56u /* magic(4)+ver(4)+count(4)+res(4)+epoch(8)+hmac_sha256(32) */
#define KIRA_VKPIPE_V3_RECORD_HDR_SIZE   80u /* key_sha256(32)+stage(4)+res(4)+size64(8)+blob_sha256(32) */
#define KIRA_VKPIPE_V3_MIN_KEY_LEN       32u
#define KIRA_VKPIPE_SLAB_ALIGN           16u

typedef struct kira_vkpipe_key_ctx {
    const uint8_t *key;
    size_t key_len;
    uint64_t driver_epoch;
} kira_vkpipe_key_ctx_t;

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
 * Process-ephemeral CSPRNG root key state (36 B .bss on LP64: 4 B atomic_int
 * state machine + 32 B immutable-after-publish root key).
 * State transitions: 0 (uninit) -> 1 (initializing) -> 2 (ready) | 3 (failed).
 * Synchronized via release-acquire ordering; states 2 and 3 are terminal for
 * the process lifetime so concurrent readers never observe torn or freed data.
 */
static atomic_int g_vkpipe_root_state = 0;
static uint8_t    g_vkpipe_ephemeral_root[KIRA_SHA256_DIGEST_SIZE];
_Static_assert(sizeof(g_vkpipe_ephemeral_root) == 32u,
               "ephemeral root key must be exactly 32 bytes");
_Static_assert(sizeof(g_vkpipe_root_state) == sizeof(int),
               "root init state must remain a single atomic int");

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

#define KIRA_VKPIPE_ROOT_INIT_MAX_RETRIES 1000000u

/*
 * Contract: kira_vkpipe_get_ephemeral_root
 *   requires:   out_root != NULL (32 writable bytes).
 *   ensures:    lazily seeds a process-ephemeral 256-bit root key from
 *               getrandom(2) on first use, copies it to out_root, and returns
 *               true; on CSPRNG failure or retry-cap exhaustion, zeroes
 *               out_root and returns false (fail-closed).
 *   terminates: always (at most KIRA_VKPIPE_ROOT_INIT_MAX_RETRIES iterations).
 *   effects:    may initialize g_vkpipe_ephemeral_root; writes out_root[0..31].
 */
static bool kira_vkpipe_get_ephemeral_root(
    uint8_t out_root[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_root == NULL) {
        return false;
    }
    for (uint32_t attempt = 0u; attempt < KIRA_VKPIPE_ROOT_INIT_MAX_RETRIES; ++attempt) {
        int st = atomic_load_explicit(&g_vkpipe_root_state, memory_order_acquire);
        if (st == 2) {
            memcpy(out_root, g_vkpipe_ephemeral_root, KIRA_SHA256_DIGEST_SIZE);
            return true;
        }
        if (st == 3) {
            kira_vkpipe_wipe(out_root, KIRA_SHA256_DIGEST_SIZE);
            return false;
        }
        if (st != 0) {
            continue;
        }
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_vkpipe_root_state, &expected, 1,
                memory_order_acq_rel, memory_order_acquire)) {
            uint8_t seed[KIRA_SHA256_DIGEST_SIZE];
            if (kira_vkpipe_csprng_fill(seed, sizeof(seed))) {
                memcpy(g_vkpipe_ephemeral_root, seed, sizeof(seed));
                atomic_store_explicit(&g_vkpipe_root_state, 2, memory_order_release);
                memcpy(out_root, seed, KIRA_SHA256_DIGEST_SIZE);
                kira_vkpipe_wipe(seed, sizeof(seed));
                return true;
            }
            kira_vkpipe_wipe(seed, sizeof(seed));
            kira_vkpipe_wipe(g_vkpipe_ephemeral_root, sizeof(g_vkpipe_ephemeral_root));
            atomic_store_explicit(&g_vkpipe_root_state, 3, memory_order_release);
            kira_vkpipe_wipe(out_root, KIRA_SHA256_DIGEST_SIZE);
            return false;
        }
    }
    kira_vkpipe_wipe(out_root, KIRA_SHA256_DIGEST_SIZE);
    return false;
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
 * Contract: kira_vkpipe_auth_tag_hmac256_v3
 *   requires:   key_ctx != NULL && key_ctx->key != NULL &&
 *               key_ctx->key_len >= KIRA_VKPIPE_V3_MIN_KEY_LEN &&
 *               khronos_hdr != NULL (32B) && payload_meta != NULL (24B) &&
 *               out_mac != NULL (32B) && (records_len == 0 || records != NULL).
 *   ensures:    derives a 256-bit key bound to key_ctx->key, format version 3,
 *               and key_ctx->driver_epoch (never falling back to an ephemeral
 *               root key), computes full 256-bit RFC 2104 HMAC-SHA256 with
 *               domain tag "KIRA-VKPIPE-TAG-V3" over khronos_hdr[0..31],
 *               payload_meta[0..23], and records[0..records_len-1], and wipes
 *               all sensitive stack temporaries (stack < 1 KiB). Fails closed
 *               (zeroes out_mac and returns false) on invalid arguments.
 *   terminates: always, in O(key_len + records_len) steps.
 *   effects:    writes out_mac[0..31].
 */
static bool kira_vkpipe_auth_tag_hmac256_v3(
    const kira_vkpipe_key_ctx_t *key_ctx,
    const uint8_t khronos_hdr[KIRA_VKPIPE_HEADER_SIZE],
    const uint8_t payload_meta[24],
    const uint8_t *records,
    size_t records_len,
    uint8_t out_mac[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_mac == NULL) {
        return false;
    }
    if (key_ctx == NULL || key_ctx->key == NULL ||
        key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN ||
        khronos_hdr == NULL || payload_meta == NULL ||
        (records_len > 0u && records == NULL)) {
        kira_vkpipe_wipe(out_mac, KIRA_SHA256_DIGEST_SIZE);
        return false;
    }

    static const uint8_t key_domain[24] = "KIRA-VKPIPE-HMAC-KEY-V3";
    static const uint8_t aad_domain[19] = "KIRA-VKPIPE-TAG-V3";
    uint8_t ver_le[4];
    uint8_t epoch_le[8];
    uint8_t key[KIRA_SHA256_DIGEST_SIZE];
    uint8_t ipad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t opad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t inner_digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_ctx_t ctx;

    kira_vkpipe_write_le32(ver_le, KIRA_VKPIPE_BLOB_FORMAT_VER_V3);
    kira_vkpipe_write_le64(epoch_le, key_ctx->driver_epoch);

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, key_domain, sizeof(key_domain));
    kira_sha256_update(&ctx, key_ctx->key, key_ctx->key_len);
    kira_sha256_update(&ctx, ver_le, sizeof(ver_le));
    kira_sha256_update(&ctx, epoch_le, sizeof(epoch_le));
    kira_sha256_final(&ctx, key);

    memset(ipad, 0x36u, sizeof(ipad));
    memset(opad, 0x5Cu, sizeof(opad));
    for (size_t i = 0u; i < KIRA_SHA256_DIGEST_SIZE; ++i) {
        ipad[i] = (uint8_t)(key[i] ^ 0x36u);
        opad[i] = (uint8_t)(key[i] ^ 0x5Cu);
    }

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, ipad, sizeof(ipad));
    kira_sha256_update(&ctx, aad_domain, sizeof(aad_domain));
    kira_sha256_update(&ctx, khronos_hdr, KIRA_VKPIPE_HEADER_SIZE);
    kira_sha256_update(&ctx, payload_meta, 24u);
    if (records != NULL && records_len > 0u) {
        kira_sha256_update(&ctx, records, records_len);
    }
    kira_sha256_final(&ctx, inner_digest);

    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, opad, sizeof(opad));
    kira_sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    kira_sha256_final(&ctx, out_mac);

    kira_vkpipe_wipe(&ctx, sizeof(ctx));
    kira_vkpipe_wipe(ver_le, sizeof(ver_le));
    kira_vkpipe_wipe(epoch_le, sizeof(epoch_le));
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
 * Shared 2 MiB HugePage Slab Arena Helpers (32B Self-Validating Block Headers)
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_BLK_MAGIC_LIVE  0x4B56504Cu /* "KVPL" */
#define KIRA_VKPIPE_BLK_MAGIC_FREE  0x4B565046u /* "KVPF" */
#define KIRA_VKPIPE_BLK_ALIGN       32u
#define KIRA_VKPIPE_MIN_BLK_SIZE    64u
#define KIRA_VKPIPE_FREE_CLASSES    16u
#define KIRA_VKPIPE_POOL_TAG_SEED   0xA5C35A3Cu

typedef struct kira_vkpipe_free_node {
    struct kira_vkpipe_free_node *prev;
    struct kira_vkpipe_free_node *next;
} kira_vkpipe_free_node_t;

_Static_assert(sizeof(kira_vkpipe_free_node_t) <= (KIRA_VKPIPE_MIN_BLK_SIZE - 32u),
               "kira_vkpipe_free_node_t must fit inside minimum block payload");

struct kira_vkpipe_slab;

typedef struct kira_vkpipe_blk_hdr {
    struct kira_vkpipe_slab *owner;
    uint64_t                 block_sz;
    uint64_t                 prev_sz;
    uint32_t                 magic;
    uint32_t                 pool_tag;
} kira_vkpipe_blk_hdr_t;

_Static_assert(sizeof(kira_vkpipe_blk_hdr_t) == 32u,
               "kira_vkpipe_blk_hdr_t must be exactly 32 bytes");

typedef struct kira_vkpipe_slab {
    kira_huge_buf_t           arena;
    size_t                    capacity;
    size_t                    used;
    size_t                    live_bytes;
    uint32_t                  pool_tag;
    uint32_t                  corrupt;
    kira_vkpipe_free_node_t  *free_lists[KIRA_VKPIPE_FREE_CLASSES];
    struct kira_vkpipe_slab  *next;
} kira_vkpipe_slab_t;

/*
 * Contract: kira_vkpipe_slab_header_sz
 *   requires:   none.
 *   ensures:    returns 32-byte aligned size of kira_vkpipe_slab_t.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static size_t kira_vkpipe_slab_header_sz(void) {
    return kira_huge_align_up(sizeof(kira_vkpipe_slab_t), KIRA_VKPIPE_BLK_ALIGN);
}

/*
 * Contract: kira_vkpipe_make_pool_tag
 *   requires:   slab != NULL.
 *   ensures:    returns a deterministic non-zero 32-bit pool tag derived from
 *               the slab base address.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint32_t kira_vkpipe_make_pool_tag(const kira_vkpipe_slab_t *slab) {
    uint64_t v = (uint64_t)(uintptr_t)slab;
    v ^= v >> 32u;
    uint32_t tag = (uint32_t)v ^ KIRA_VKPIPE_POOL_TAG_SEED;
    return (tag == 0u) ? KIRA_VKPIPE_POOL_TAG_SEED : tag;
}

/*
 * Contract: kira_vkpipe_free_class
 *   requires:   block_sz >= KIRA_VKPIPE_MIN_BLK_SIZE.
 *   ensures:    returns segregated free-list class index in [0, 15].
 *   terminates: always (bounded by at most 15 shifts).
 *   effects:    none (pure).
 */
static size_t kira_vkpipe_free_class(size_t block_sz) {
    size_t cls = 0u;
    size_t bound = KIRA_VKPIPE_MIN_BLK_SIZE * 2u;
    while (cls + 1u < KIRA_VKPIPE_FREE_CLASSES && block_sz >= bound) {
        cls++;
        if (bound > (SIZE_MAX / 2u)) {
            break;
        }
        bound <<= 1u;
    }
    return cls;
}

/*
 * Contract: kira_vkpipe_freelist_push
 *   requires:   slab != NULL && blk != NULL && blk->magic == KVPF.
 *   ensures:    inserts blk at the head of slab->free_lists[class(block_sz)].
 *   terminates: always (O(1)).
 *   effects:    mutates slab->free_lists and blk's embedded free node.
 */
static void kira_vkpipe_freelist_push(
    kira_vkpipe_slab_t *slab,
    kira_vkpipe_blk_hdr_t *blk) {
    size_t cls = kira_vkpipe_free_class((size_t)blk->block_sz);
    kira_vkpipe_free_node_t *node = (kira_vkpipe_free_node_t *)(blk + 1);
    node->prev = NULL;
    node->next = slab->free_lists[cls];
    if (slab->free_lists[cls] != NULL) {
        slab->free_lists[cls]->prev = node;
    }
    slab->free_lists[cls] = node;
}

/*
 * Contract: kira_vkpipe_freelist_remove
 *   requires:   slab != NULL && blk != NULL && blk->magic == KVPF.
 *   ensures:    unlinks blk from slab->free_lists[class(block_sz)].
 *   terminates: always (O(1)).
 *   effects:    mutates slab->free_lists and neighboring free nodes.
 */
static void kira_vkpipe_freelist_remove(
    kira_vkpipe_slab_t *slab,
    kira_vkpipe_blk_hdr_t *blk) {
    size_t cls = kira_vkpipe_free_class((size_t)blk->block_sz);
    kira_vkpipe_free_node_t *node = (kira_vkpipe_free_node_t *)(blk + 1);
    if (node->prev != NULL) {
        node->prev->next = node->next;
    } else if (slab->free_lists[cls] == node) {
        slab->free_lists[cls] = node->next;
    }
    if (node->next != NULL) {
        node->next->prev = node->prev;
    }
    node->prev = NULL;
    node->next = NULL;
}

/*
 * Contract: kira_vkpipe_slab_reset_free
 *   requires:   slab != NULL && slab->capacity >= header_sz + KIRA_VKPIPE_MIN_BLK_SIZE.
 *   ensures:    clears free lists and initializes one free block spanning
 *               [header_sz, usable_end) with prev_sz == 0 and valid pool_tag.
 *   terminates: always (O(1)).
 *   effects:    mutates slab metadata and writes the initial free block header.
 */
static void kira_vkpipe_slab_reset_free(kira_vkpipe_slab_t *slab) {
    size_t header_sz = kira_vkpipe_slab_header_sz();
    size_t usable_end = slab->capacity & ~(size_t)(KIRA_VKPIPE_BLK_ALIGN - 1u);
    memset(slab->free_lists, 0, sizeof(slab->free_lists));
    slab->live_bytes = 0u;
    slab->used = header_sz;
    slab->corrupt = 0u;
    if (usable_end <= header_sz || usable_end - header_sz < KIRA_VKPIPE_MIN_BLK_SIZE) {
        slab->corrupt = 1u;
        return;
    }
    slab->capacity = usable_end;
    kira_vkpipe_blk_hdr_t *blk =
        (kira_vkpipe_blk_hdr_t *)((uint8_t *)slab->arena.ptr + header_sz);
    blk->owner = slab;
    blk->block_sz = (uint64_t)(usable_end - header_sz);
    blk->prev_sz = 0u;
    blk->magic = KIRA_VKPIPE_BLK_MAGIC_FREE;
    blk->pool_tag = slab->pool_tag;
    kira_vkpipe_freelist_push(slab, blk);
}

/*
 * Contract: kira_vkpipe_blk_hdr_valid
 *   requires:   slab != NULL && blk != NULL.
 *   ensures:    returns true iff blk lies within [header_sz, capacity), is
 *               32-byte aligned, has matching owner and pool_tag, valid magic
 *               (KVPL or KVPF), and in-bounds 32-byte aligned block_sz.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static bool kira_vkpipe_blk_hdr_valid(
    const kira_vkpipe_slab_t *slab,
    const kira_vkpipe_blk_hdr_t *blk) {
    if (slab == NULL || blk == NULL || slab->arena.ptr == NULL) {
        return false;
    }
    size_t header_sz = kira_vkpipe_slab_header_sz();
    uintptr_t base = (uintptr_t)slab->arena.ptr;
    uintptr_t baddr = (uintptr_t)blk;
    if (baddr < base || (size_t)(baddr - base) < header_sz) {
        return false;
    }
    size_t off = (size_t)(baddr - base);
    if ((off & (KIRA_VKPIPE_BLK_ALIGN - 1u)) != 0u ||
        off > slab->capacity ||
        (slab->capacity - off) < sizeof(kira_vkpipe_blk_hdr_t)) {
        return false;
    }
    if (blk->owner != slab || blk->pool_tag != slab->pool_tag) {
        return false;
    }
    if (blk->magic != KIRA_VKPIPE_BLK_MAGIC_LIVE &&
        blk->magic != KIRA_VKPIPE_BLK_MAGIC_FREE) {
        return false;
    }
    if (blk->block_sz < KIRA_VKPIPE_MIN_BLK_SIZE ||
        (blk->block_sz & (KIRA_VKPIPE_BLK_ALIGN - 1u)) != 0u ||
        blk->block_sz > (uint64_t)(slab->capacity - off)) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_vkpipe_slab_try_alloc
 *   requires:   slab != NULL && req_blk >= KIRA_VKPIPE_MIN_BLK_SIZE and is a
 *               multiple of 32.
 *   ensures:    returns 32-byte aligned payload pointer from the smallest
 *               suitable segregated free-list block (splitting remainder if
 *               >= KIRA_VKPIPE_MIN_BLK_SIZE), marks KVPL, increments
 *               slab->live_bytes by final block_sz; or returns NULL if no block
 *               fits or slab is corrupt.
 *   terminates: always (bounded by free-list classes and free blocks).
 *   effects:    updates free lists, block headers, and slab->live_bytes.
 */
static void *kira_vkpipe_slab_try_alloc(kira_vkpipe_slab_t *slab, size_t req_blk) {
    if (slab == NULL || slab->corrupt != 0u || slab->arena.ptr == NULL) {
        return NULL;
    }
    size_t start_cls = kira_vkpipe_free_class(req_blk);
    size_t header_sz = kira_vkpipe_slab_header_sz();
    size_t max_steps = (slab->capacity >= header_sz)
                           ? ((slab->capacity - header_sz) / KIRA_VKPIPE_MIN_BLK_SIZE + 1u)
                           : 0u;

    for (size_t cls = start_cls; cls < KIRA_VKPIPE_FREE_CLASSES; ++cls) {
        kira_vkpipe_free_node_t *node = slab->free_lists[cls];
        size_t steps = 0u;
        while (node != NULL) {
            if (++steps > max_steps) {
                slab->corrupt = 1u;
                return NULL;
            }
            kira_vkpipe_blk_hdr_t *blk = ((kira_vkpipe_blk_hdr_t *)node) - 1;
            if (!kira_vkpipe_blk_hdr_valid(slab, blk) ||
                blk->magic != KIRA_VKPIPE_BLK_MAGIC_FREE) {
                slab->corrupt = 1u;
                return NULL;
            }
            if (blk->block_sz >= (uint64_t)req_blk) {
                kira_vkpipe_freelist_remove(slab, blk);
                size_t total_sz = (size_t)blk->block_sz;
                size_t rem_sz = total_sz - req_blk;
                if (rem_sz >= KIRA_VKPIPE_MIN_BLK_SIZE) {
                    blk->block_sz = (uint64_t)req_blk;
                    kira_vkpipe_blk_hdr_t *rem =
                        (kira_vkpipe_blk_hdr_t *)((uint8_t *)blk + req_blk);
                    rem->owner = slab;
                    rem->block_sz = (uint64_t)rem_sz;
                    rem->prev_sz = (uint64_t)req_blk;
                    rem->magic = KIRA_VKPIPE_BLK_MAGIC_FREE;
                    rem->pool_tag = slab->pool_tag;
                    size_t next_off =
                        (size_t)((uintptr_t)rem - (uintptr_t)slab->arena.ptr) + rem_sz;
                    if (next_off < slab->capacity) {
                        kira_vkpipe_blk_hdr_t *next_blk =
                            (kira_vkpipe_blk_hdr_t *)((uint8_t *)slab->arena.ptr + next_off);
                        if (!kira_vkpipe_blk_hdr_valid(slab, next_blk)) {
                            slab->corrupt = 1u;
                            return NULL;
                        }
                        next_blk->prev_sz = (uint64_t)rem_sz;
                    }
                    kira_vkpipe_freelist_push(slab, rem);
                }
                blk->magic = KIRA_VKPIPE_BLK_MAGIC_LIVE;
                blk->owner = slab;
                blk->pool_tag = slab->pool_tag;
                if (slab->live_bytes > SIZE_MAX - (size_t)blk->block_sz) {
                    slab->corrupt = 1u;
                    return NULL;
                }
                slab->live_bytes += (size_t)blk->block_sz;
                size_t blk_end =
                    (size_t)((uintptr_t)blk - (uintptr_t)slab->arena.ptr) +
                    (size_t)blk->block_sz;
                if (blk_end > slab->used) {
                    slab->used = blk_end;
                }
                return (void *)(blk + 1);
            }
            node = node->next;
        }
    }
    return NULL;
}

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
 *   ensures:    returns 32-byte (hence 16-byte) aligned pointer to at least
 *               size bytes backed by a self-validating 32B kira_vkpipe_blk_hdr_t
 *               inside a 2 MiB MADV_HUGEPAGE slab (or dedicated >2 MiB slab
 *               with no 4 MiB cap), or NULL on overflow/OOM. Reuses coalesced
 *               free holes via 16 segregated free-list classes before mapping a
 *               new slab.
 *   terminates: always, in O(slab_count) plus free-list scan steps.
 *   effects:    may map a new HugePage slab and prepend to *slab_head.
 */
static void *kira_vkpipe_arena_alloc_bytes(kira_vkpipe_slab_t **slab_head, size_t size) {
    if (slab_head == NULL || size == 0u) {
        return NULL;
    }
    size_t aligned_payload = kira_huge_align_up(size, KIRA_VKPIPE_BLK_ALIGN);
    if (aligned_payload == 0u) {
        return NULL;
    }
    if (aligned_payload < (KIRA_VKPIPE_MIN_BLK_SIZE - sizeof(kira_vkpipe_blk_hdr_t))) {
        aligned_payload = KIRA_VKPIPE_MIN_BLK_SIZE - sizeof(kira_vkpipe_blk_hdr_t);
    }
    if (aligned_payload > SIZE_MAX - sizeof(kira_vkpipe_blk_hdr_t)) {
        return NULL;
    }
    size_t req_blk = sizeof(kira_vkpipe_blk_hdr_t) + aligned_payload;

    kira_vkpipe_slab_t *cur = *slab_head;
    while (cur != NULL) {
        if (cur->corrupt == 0u) {
            void *p = kira_vkpipe_slab_try_alloc(cur, req_blk);
            if (p != NULL) {
                return p;
            }
        }
        cur = cur->next;
    }

    size_t header_sz = kira_vkpipe_slab_header_sz();
    if (header_sz == 0u || header_sz > KIRA_HUGEPAGE_SIZE || req_blk > SIZE_MAX - header_sz) {
        return NULL;
    }
    /* No 4 MiB cap: dedicated slab sized to fit any >2 MiB block. */
    size_t needed = (req_blk > KIRA_HUGEPAGE_SIZE - header_sz)
                        ? (header_sz + req_blk)
                        : KIRA_HUGEPAGE_SIZE;
    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc(needed, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, needed) ||
        !kira_huge_truss_is_aligned(buf.ptr, KIRA_VKPIPE_BLK_ALIGN)) {
        kira_huge_free(&buf);
        return NULL;
    }

    kira_vkpipe_slab_t *slab = (kira_vkpipe_slab_t *)buf.ptr;
    slab->arena = buf;
    slab->capacity = (buf.mapped_len > 0u) ? buf.mapped_len : needed;
    slab->pool_tag = kira_vkpipe_make_pool_tag(slab);
    slab->next = NULL;
    kira_vkpipe_slab_reset_free(slab);
    if (slab->corrupt != 0u) {
        kira_huge_buf_t arena_copy = slab->arena;
        kira_huge_free(&arena_copy);
        return NULL;
    }

    slab->next = *slab_head;
    *slab_head = slab;
    return kira_vkpipe_slab_try_alloc(slab, req_blk);
}

/*
 * Contract: kira_vkpipe_arena_release_bytes
 *   requires:   slab_head != NULL.
 *   ensures:    performs O(1) lookup via the 32-byte block header's owner
 *               back-pointer, validates magic (KVPL), pool_tag, live_bytes, and
 *               adjacent neighbor prev_sz/block_sz links fail-closed (no silent
 *               live_bytes underflow clamp), coalesces adjacent free blocks,
 *               returns the merged block to the segregated free list, and
 *               reclaims empty slabs (retaining at most one <= 2 MiB primary
 *               slab reset with MADV_DONTNEED).
 *   terminates: always (O(1) on non-empty slab; O(slab_count) only to unlink an
 *               empty slab).
 *   effects:    updates block headers, free lists, slab->live_bytes,
 *               slab->corrupt on invariant violation, and may unmap empty slabs.
 */
static void kira_vkpipe_arena_release_bytes(
    kira_vkpipe_slab_t **slab_head,
    const void *ptr,
    size_t size) {
    if (slab_head == NULL || ptr == NULL) {
        return;
    }
    uintptr_t paddr = (uintptr_t)ptr;
    if (paddr < sizeof(kira_vkpipe_blk_hdr_t) ||
        (paddr & (KIRA_VKPIPE_BLK_ALIGN - 1u)) != 0u) {
        return;
    }
    kira_vkpipe_blk_hdr_t *blk = ((kira_vkpipe_blk_hdr_t *)ptr) - 1;
    kira_vkpipe_slab_t *s = blk->owner;
    if (s == NULL || s->arena.ptr == NULL) {
        return;
    }
    /* Fail-closed double-free / bad-magic / bad-pool-tag / bounds check. */
    if (!kira_vkpipe_blk_hdr_valid(s, blk) ||
        blk->magic != KIRA_VKPIPE_BLK_MAGIC_LIVE) {
        s->corrupt = 1u;
        return;
    }
    size_t blk_sz = (size_t)blk->block_sz;
    if (size > 0u && size > blk_sz - sizeof(kira_vkpipe_blk_hdr_t)) {
        s->corrupt = 1u;
        return;
    }
    /* Fail-closed live_bytes check: never silently clamp underflow. */
    if (s->live_bytes < blk_sz) {
        s->corrupt = 1u;
        return;
    }

    size_t header_sz = kira_vkpipe_slab_header_sz();
    size_t off = (size_t)((uintptr_t)blk - (uintptr_t)s->arena.ptr);

    /* Fail-closed predecessor neighbor cross-check. */
    kira_vkpipe_blk_hdr_t *prev_blk = NULL;
    if (blk->prev_sz > 0u) {
        if (blk->prev_sz < KIRA_VKPIPE_MIN_BLK_SIZE ||
            (blk->prev_sz & (KIRA_VKPIPE_BLK_ALIGN - 1u)) != 0u ||
            blk->prev_sz > (uint64_t)(off - header_sz)) {
            s->corrupt = 1u;
            return;
        }
        size_t psz = (size_t)blk->prev_sz;
        prev_blk = (kira_vkpipe_blk_hdr_t *)((uint8_t *)blk - psz);
        if (!kira_vkpipe_blk_hdr_valid(s, prev_blk) ||
            (size_t)prev_blk->block_sz != psz) {
            s->corrupt = 1u;
            return;
        }
    } else if (off != header_sz) {
        s->corrupt = 1u;
        return;
    }

    /* Fail-closed successor neighbor cross-check. */
    kira_vkpipe_blk_hdr_t *next_blk = NULL;
    size_t next_off = off + blk_sz;
    if (next_off < s->capacity) {
        next_blk = (kira_vkpipe_blk_hdr_t *)((uint8_t *)s->arena.ptr + next_off);
        if (!kira_vkpipe_blk_hdr_valid(s, next_blk) ||
            (size_t)next_blk->prev_sz != blk_sz) {
            s->corrupt = 1u;
            return;
        }
    }

    s->live_bytes -= blk_sz;
    blk->magic = KIRA_VKPIPE_BLK_MAGIC_FREE;

    /* Coalesce with free successor first. */
    if (next_blk != NULL && next_blk->magic == KIRA_VKPIPE_BLK_MAGIC_FREE) {
        if (next_blk->block_sz > (uint64_t)(s->capacity - off) - blk->block_sz) {
            s->corrupt = 1u;
            return;
        }
        kira_vkpipe_freelist_remove(s, next_blk);
        blk->block_sz += next_blk->block_sz;
        size_t after_off = off + (size_t)blk->block_sz;
        if (after_off < s->capacity) {
            kira_vkpipe_blk_hdr_t *after_blk =
                (kira_vkpipe_blk_hdr_t *)((uint8_t *)s->arena.ptr + after_off);
            if (!kira_vkpipe_blk_hdr_valid(s, after_blk)) {
                s->corrupt = 1u;
                return;
            }
            after_blk->prev_sz = blk->block_sz;
        }
    }

    /* Coalesce with free predecessor. */
    if (prev_blk != NULL && prev_blk->magic == KIRA_VKPIPE_BLK_MAGIC_FREE) {
        size_t p_off = (size_t)((uintptr_t)prev_blk - (uintptr_t)s->arena.ptr);
        if (blk->block_sz > (uint64_t)(s->capacity - p_off) - prev_blk->block_sz) {
            s->corrupt = 1u;
            return;
        }
        kira_vkpipe_freelist_remove(s, prev_blk);
        prev_blk->block_sz += blk->block_sz;
        blk = prev_blk;
        size_t after_off = p_off + (size_t)blk->block_sz;
        if (after_off < s->capacity) {
            kira_vkpipe_blk_hdr_t *after_blk =
                (kira_vkpipe_blk_hdr_t *)((uint8_t *)s->arena.ptr + after_off);
            if (!kira_vkpipe_blk_hdr_valid(s, after_blk)) {
                s->corrupt = 1u;
                return;
            }
            after_blk->prev_sz = blk->block_sz;
        }
    }

    kira_vkpipe_freelist_push(s, blk);

    if (s->live_bytes == 0u && s->corrupt == 0u) {
        bool is_sole_slab = (s == *slab_head && s->next == NULL);
        if (!is_sole_slab || s->capacity > KIRA_HUGEPAGE_SIZE) {
            kira_vkpipe_slab_t **pp = slab_head;
            while (*pp != NULL && *pp != s) {
                pp = &(*pp)->next;
            }
            if (*pp == s) {
                *pp = s->next;
                kira_huge_buf_t arena_copy = s->arena;
                kira_huge_free(&arena_copy);
            }
        } else {
            kira_vkpipe_slab_reset_free(s);
#if defined(__unix__) || defined(__APPLE__)
            if (s->arena.mapped_len > 0u) {
                long psize = sysconf(_SC_PAGESIZE);
                size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
                size_t advise_off = header_sz + sizeof(kira_vkpipe_blk_hdr_t) +
                                    sizeof(kira_vkpipe_free_node_t);
                advise_off = kira_huge_align_up(advise_off, page_bytes);
                if (advise_off > 0u && s->arena.mapped_len > advise_off) {
                    (void)kira_huge_dontneed((uint8_t *)s->arena.ptr + advise_off,
                                             s->arena.mapped_len - advise_off);
                }
            }
#endif
        }
    }
}

/*
 * Contract: kira_vkpipe_arena_trim_empty
 *   requires:   slab_head != NULL (caller guarantees zero live entries in arena).
 *   ensures:    unmaps all secondary slabs, resets primary slab free list and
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
    kira_vkpipe_slab_reset_free(head);
#if defined(__unix__) || defined(__APPLE__)
    if (head->arena.mapped_len > 0u) {
        long psize = sysconf(_SC_PAGESIZE);
        size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
        size_t header_sz = kira_vkpipe_slab_header_sz();
        size_t advise_off = header_sz + sizeof(kira_vkpipe_blk_hdr_t) +
                            sizeof(kira_vkpipe_free_node_t);
        advise_off = kira_huge_align_up(advise_off, page_bytes);
        if (advise_off > 0u && head->arena.mapped_len > advise_off) {
            (void)kira_huge_dontneed((uint8_t *)head->arena.ptr + advise_off,
                                     head->arena.mapped_len - advise_off);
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

/*
 * Contract: kira_vkpipe_slab_list_healthy
 *   requires:   head == NULL or points to a slab list allocated by
 *               kira_vkpipe_arena_alloc_bytes.
 *   ensures:    returns true iff the slab list is acyclic and every slab has
 *               corrupt == 0, non-zero header-covering capacity, used and
 *               live_bytes <= capacity, matching pool_tag, and a valid
 *               kira_huge_truss_buf_valid backing arena.
 *   terminates: always, in O(slab_count) steps via Floyd cycle detection.
 *   effects:    none (pure).
 */
static bool kira_vkpipe_slab_list_healthy(const kira_vkpipe_slab_t *head) {
    const size_t header_sz = kira_vkpipe_slab_header_sz();
    if (header_sz == 0u) {
        return false;
    }
    const kira_vkpipe_slab_t *slow = head;
    const kira_vkpipe_slab_t *fast = head;
    while (slow != NULL) {
        if (slow->corrupt != 0u ||
            slow->capacity < header_sz ||
            slow->used > slow->capacity ||
            slow->live_bytes > slow->capacity ||
            slow->arena.ptr == NULL ||
            !kira_huge_truss_buf_valid(&slow->arena, slow->capacity) ||
            !kira_huge_truss_is_aligned(slow->arena.ptr, KIRA_VKPIPE_BLK_ALIGN) ||
            slow->pool_tag != kira_vkpipe_make_pool_tag(slow)) {
            return false;
        }
        if (fast != NULL && fast->next != NULL) {
            fast = fast->next->next;
            if (fast == slow->next && fast != NULL) {
                return false;
            }
        }
        slow = slow->next;
    }
    return true;
}

/*
 * Contract: kira_vkpipe_slab_health_i8
 *   requires:   none.
 *   ensures:    returns deterministic 0-float INT8 health score in [0, 126]
 *               reflecting live utilization across all slabs when every slab
 *               header, block magic (KVPL/KVPF), pool_tag, prev_sz/block_sz
 *               neighbor link, live_bytes sum, and segregated free-list entry
 *               passes validation without uint64_t overflow; returns 127 on any
 *               corruption, overflow, or invariant violation.
 *   terminates: always (bounded by total block count across slabs).
 *   effects:    none (pure read-only verification).
 */
static int8_t kira_vkpipe_slab_health_i8(const kira_vkpipe_slab_t *slab_head) {
    if (slab_head == NULL) {
        return 0;
    }
    size_t header_sz = kira_vkpipe_slab_header_sz();
    uint64_t total_live = 0u;
    uint64_t total_usable = 0u;

    for (const kira_vkpipe_slab_t *s = slab_head; s != NULL; s = s->next) {
        if (s->corrupt != 0u || s->arena.ptr == NULL ||
            s->capacity < header_sz + KIRA_VKPIPE_MIN_BLK_SIZE) {
            return 127;
        }
        size_t off = header_sz;
        uint64_t expected_prev = 0u;
        uint64_t sum_live = 0u;
        size_t free_blocks = 0u;
        size_t max_blocks = (s->capacity - header_sz) / KIRA_VKPIPE_MIN_BLK_SIZE + 1u;
        size_t seen_blocks = 0u;

        while (off < s->capacity) {
            if (++seen_blocks > max_blocks) {
                return 127;
            }
            const kira_vkpipe_blk_hdr_t *blk =
                (const kira_vkpipe_blk_hdr_t *)((const uint8_t *)s->arena.ptr + off);
            if (!kira_vkpipe_blk_hdr_valid(s, blk) || blk->prev_sz != expected_prev) {
                return 127;
            }
            if (blk->magic == KIRA_VKPIPE_BLK_MAGIC_LIVE) {
                sum_live += blk->block_sz;
            } else {
                free_blocks++;
            }
            expected_prev = blk->block_sz;
            off += (size_t)blk->block_sz;
        }
        if (off != s->capacity || sum_live != (uint64_t)s->live_bytes) {
            return 127;
        }

        size_t listed_free = 0u;
        for (size_t cls = 0u; cls < KIRA_VKPIPE_FREE_CLASSES; ++cls) {
            const kira_vkpipe_free_node_t *node = s->free_lists[cls];
            const kira_vkpipe_free_node_t *prev = NULL;
            size_t steps = 0u;
            while (node != NULL) {
                if (++steps > max_blocks) {
                    return 127;
                }
                const kira_vkpipe_blk_hdr_t *blk =
                    ((const kira_vkpipe_blk_hdr_t *)node) - 1;
                if (!kira_vkpipe_blk_hdr_valid(s, blk) ||
                    blk->magic != KIRA_VKPIPE_BLK_MAGIC_FREE ||
                    kira_vkpipe_free_class((size_t)blk->block_sz) != cls ||
                    node->prev != prev) {
                    return 127;
                }
                listed_free++;
                prev = node;
                node = node->next;
            }
        }
        if (listed_free != free_blocks) {
            return 127;
        }

        uint64_t slab_usable = (uint64_t)(s->capacity - header_sz);
        if (sum_live > UINT64_MAX - total_live ||
            slab_usable > UINT64_MAX - total_usable) {
            return 127;
        }
        total_live += sum_live;
        total_usable += slab_usable;
    }

    if (total_usable == 0u) {
        return 127;
    }
    uint64_t q7 = (total_live <= (UINT64_MAX / 126u))
                      ? ((total_live * 126u) / total_usable)
                      : 126u;
    return (q7 > 126u) ? (int8_t)126 : (int8_t)q7;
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
 *   ensures:    initializes 256-bit keyed slab store with mTHP/HugePage-tiered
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
        memset(store, 0, sizeof(*store));
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t bbytes = bcount * sizeof(kira_vkpipe_slab_entry_t *);
    kira_huge_tier_t btier = kira_huge_select_tier(bbytes);
    if (!kira_huge_alloc_tier(bbytes, btier, true, &store->bucket_arena) ||
        !kira_huge_truss_buf_valid(&store->bucket_arena, bbytes)) {
        kira_huge_free(&store->bucket_arena);
        memset(store, 0, sizeof(*store));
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
 *   requires:   none (NULL out_stats is safely ignored).
 *   ensures:    copies snapshot of slab store telemetry counters and limits to
 *               *out_stats, or zeroes *out_stats when store is NULL or
 *               uninitialized (buckets == NULL).
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats when non-NULL.
 */
void kira_vkpipe_slab_get_stats(
    const kira_vkpipe_slab_store_t *store,
    kira_vkpipe_stats_t *out_stats) {
    if (out_stats == NULL) {
        return;
    }
    if (store == NULL || store->buckets == NULL) {
        memset(out_stats, 0, sizeof(*out_stats));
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
    if (entry->blob_size > 0u && entry->blob == NULL) {
        if (out_size != NULL) {
            *out_size = 0u;
        }
        if (out_stage_mask != NULL) {
            *out_stage_mask = 0u;
        }
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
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
        if (cur->blob_size > 0u && cur->blob == NULL) {
            kira_vkpipe_wipe(out_buf, pos);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (cur->blob_size > UINT32_MAX ||
            !kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V2_RECORD_HDR_SIZE, out_cap) ||
            !kira_vkpipe_range_valid(pos + KIRA_VKPIPE_V2_RECORD_HDR_SIZE, cur->blob_size, out_cap)) {
            kira_vkpipe_wipe(out_buf, pos);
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
        kira_vkpipe_wipe(out_buf, pos);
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
 * Contract: kira_vkpipe_slab_deserialize_impl
 *   requires:   store != NULL && in_buf != NULL; fail_after_n == UINT32_MAX
 *               for normal operation (else forces KIRA_VKPIPE_ERR_NO_MEM after
 *               fail_after_n staged entries for selftest verification).
 *   ensures:    verifies header, GPU match (if requested), domain-separated keyed
 *               256-bit HMAC-SHA256 (constant-time), overflow-safe entry_count
 *               and record bounds, valid stage_mask, non-zero blob_size,
 *               per-blob SHA-256, and duplicate keys; populates a staging
 *               kira_vkpipe_slab_store_t on 2 MiB HugePage slabs (stack < 1 KiB,
 *               no 4 MiB cap), validates kira_huge_truss_buf_valid and the
 *               entry-count/byte invariants, and commits by swapping header,
 *               bucket, and slab pointers atomically on success. On any error,
 *               destroys staging and leaves *store bitwise unchanged.
 *   terminates: always, in O(in_len) steps.
 *   effects:    on KIRA_VKPIPE_OK replaces *store with staging, destroys the
 *               prior store allocations, and writes *out_loaded (if non-NULL);
 *               on error leaves *store untouched and *out_loaded == 0.
 */
static kira_vkpipe_status_t kira_vkpipe_slab_deserialize_impl(
    kira_vkpipe_slab_store_t *store,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded,
    uint32_t fail_after_n) {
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

    /* Phase 1: Stage entries in an isolated 2 MiB HugePage-backed store. */
    kira_vkpipe_slab_store_t staging;
    st = kira_vkpipe_slab_init(
        &staging,
        store->header.vendor_id,
        store->header.device_id,
        store->header.pipeline_cache_uuid,
        store->max_entries,
        store->max_bytes);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    pos = records_offset;
    size_t loaded = 0u;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        if (fail_after_n != UINT32_MAX && i == fail_after_n) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V2_RECORD_HDR_SIZE, in_len)) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        const uint8_t *key_sha256 = in_buf + pos + 0u;
        uint32_t stage_mask       = kira_vkpipe_read_le32(in_buf + pos + 32u);
        uint32_t blob_size        = kira_vkpipe_read_le32(in_buf + pos + 36u);
        pos += KIRA_VKPIPE_V2_RECORD_HDR_SIZE;
        if (!kira_vkpipe_range_valid(pos, (size_t)blob_size, in_len)) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        kira_vkpipe_status_t put_st = kira_vkpipe_slab_put(
            &staging, key_sha256, stage_mask, in_buf + pos, (size_t)blob_size);
        if (put_st == KIRA_VKPIPE_OK) {
            loaded++;
        } else if (put_st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            kira_vkpipe_slab_destroy(&staging);
            return put_st;
        }
        pos += (size_t)blob_size;
    }

    if (pos != in_len ||
        staging.buckets == NULL ||
        staging.bucket_count == 0u ||
        staging.bucket_count > SIZE_MAX / sizeof(kira_vkpipe_slab_entry_t *)) {
        kira_vkpipe_slab_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    size_t staging_bbytes = staging.bucket_count * sizeof(kira_vkpipe_slab_entry_t *);
    if (!kira_huge_truss_buf_valid(&staging.bucket_arena, staging_bbytes) ||
        !kira_vkpipe_slab_list_healthy(staging.slab_head) ||
        kira_vkpipe_slab_health_i8(staging.slab_head) >= 127 ||
        staging.entry_count > staging.max_entries ||
        staging.entry_count > loaded ||
        staging.used_bytes > staging.max_bytes) {
        kira_vkpipe_slab_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Phase 2: Atomic commit swap; prior store is freed only after swap. */
    kira_vkpipe_slab_store_t old_store = *store;
    *store = staging;
    kira_vkpipe_slab_destroy(&old_store);

    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_deserialize
 *   requires:   store != NULL && in_buf != NULL.
 *   ensures:    transactionally deserializes a verified v2 slab image via a
 *               2-phase staging commit on 2 MiB HugePage slabs (stack < 1 KiB,
 *               no 4 MiB cap), checking kira_huge_truss_buf_valid and entry
 *               count/byte invariants before swapping header/bucket/slab
 *               pointers. On any error, *store stays bitwise unchanged.
 *   terminates: always, in O(in_len) steps.
 *   effects:    commits staging into *store and writes *out_loaded (if non-NULL)
 *               on KIRA_VKPIPE_OK; leaves *store untouched on failure.
 */
kira_vkpipe_status_t kira_vkpipe_slab_deserialize(
    kira_vkpipe_slab_store_t *store,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded) {
    return kira_vkpipe_slab_deserialize_impl(
        store, in_buf, in_len, require_gpu_match, out_loaded, UINT32_MAX);
}

/*
 * Contract: kira_vkpipe_slab_serialized_size_v3
 *   requires:   none (NULL store returns 0).
 *   ensures:    returns exact byte length needed to serialize store in V3 wire
 *               format (32B Khronos header + 56B payload header + 80B record
 *               headers with 64-bit blob_size), or 0 on NULL or size_t overflow.
 *   terminates: always, in O(entry_count) steps.
 *   effects:    none (pure).
 */
static size_t kira_vkpipe_slab_serialized_size_v3(const kira_vkpipe_slab_store_t *store) {
    if (store == NULL) {
        return 0u;
    }
    size_t total = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V3_PAYLOAD_HDR_SIZE;
    const kira_vkpipe_slab_entry_t *cur = store->lru_tail;
    while (cur != NULL) {
        if (cur->blob_size > SIZE_MAX - KIRA_VKPIPE_V3_RECORD_HDR_SIZE) {
            return 0u;
        }
        size_t rec_len = KIRA_VKPIPE_V3_RECORD_HDR_SIZE + cur->blob_size;
        if (rec_len > SIZE_MAX - total) {
            return 0u;
        }
        total += rec_len;
        cur = cur->lru_prev;
    }
    return total;
}

/*
 * Contract: kira_vkpipe_slab_serialize_v3
 *   requires:   store != NULL && store->buckets != NULL && key_ctx != NULL &&
 *               key_ctx->key != NULL && key_ctx->key_len >= KIRA_VKPIPE_V3_MIN_KEY_LEN.
 *   ensures:    fails closed (KIRA_VKPIPE_ERR_CORRUPT_DATA) if slab health
 *               guard score >= 127; serializes slab store in V3 format with
 *               32B Khronos header, 56B payload header (binding driver_epoch),
 *               80B record headers with 64-bit blob_size (no UINT32_MAX or
 *               4 MiB cap), and domain-separated HMAC-SHA256
 *               ("KIRA-VKPIPE-TAG-V3") using the caller-supplied persistent
 *               key; wipes HMAC stack temporaries before return (stack < 1 KiB).
 *   terminates: always, in O(entry_count + used_bytes + key_len) steps.
 *   effects:    writes out_buf and *out_written (if non-NULL); wipes out_buf
 *               on error after partial writes.
 */
kira_vkpipe_status_t kira_vkpipe_slab_serialize_v3(
    const kira_vkpipe_slab_store_t *store,
    const kira_vkpipe_key_ctx_t *key_ctx,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
    if (store == NULL || store->buckets == NULL ||
        key_ctx == NULL || key_ctx->key == NULL ||
        key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (kira_vkpipe_slab_health_i8(store->slab_head) >= 127) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    if (store->entry_count > UINT32_MAX) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    size_t needed = kira_vkpipe_slab_serialized_size_v3(store);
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

    size_t records_offset = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V3_PAYLOAD_HDR_SIZE;
    size_t pos = records_offset;
    const kira_vkpipe_slab_entry_t *cur = store->lru_tail;
    while (cur != NULL) {
        if (cur->blob_size > 0u && cur->blob == NULL) {
            kira_vkpipe_wipe(out_buf, pos);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V3_RECORD_HDR_SIZE, out_cap) ||
            !kira_vkpipe_range_valid(pos + KIRA_VKPIPE_V3_RECORD_HDR_SIZE, cur->blob_size, out_cap)) {
            kira_vkpipe_wipe(out_buf, pos);
            return KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_buf + pos + 0u, cur->key_sha256, KIRA_SHA256_DIGEST_SIZE);
        kira_vkpipe_write_le32(out_buf + pos + 32u, cur->stage_mask);
        kira_vkpipe_write_le32(out_buf + pos + 36u, 0u);
        kira_vkpipe_write_le64(out_buf + pos + 40u, (uint64_t)cur->blob_size);
        memcpy(out_buf + pos + 48u, cur->blob_sha256, KIRA_SHA256_DIGEST_SIZE);
        pos += KIRA_VKPIPE_V3_RECORD_HDR_SIZE;
        if (cur->blob_size > 0u) {
            memcpy(out_buf + pos, cur->blob, cur->blob_size);
            pos += cur->blob_size;
        }
        cur = cur->lru_prev;
    }

    uint8_t *phdr = out_buf + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER_V3);
    kira_vkpipe_write_le32(phdr + 8u, (uint32_t)store->entry_count);
    kira_vkpipe_write_le32(phdr + 12u, 0u);
    kira_vkpipe_write_le64(phdr + 16u, key_ctx->driver_epoch);

    uint8_t hmac_sha256[KIRA_SHA256_DIGEST_SIZE];
    if (!kira_vkpipe_auth_tag_hmac256_v3(
            key_ctx,
            out_buf,
            phdr,
            out_buf + records_offset,
            pos - records_offset,
            hmac_sha256)) {
        kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));
        kira_vkpipe_wipe(out_buf, pos);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    memcpy(phdr + 24u, hmac_sha256, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(hmac_sha256, sizeof(hmac_sha256));

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_slab_deserialize_v3
 *   requires:   store != NULL && store->buckets != NULL && key_ctx != NULL &&
 *               key_ctx->key != NULL && key_ctx->key_len >= KIRA_VKPIPE_V3_MIN_KEY_LEN &&
 *               in_buf != NULL.
 *   ensures:    strictly requires V3 format (rejects V1/V2 downgrade), verifies
 *               Khronos header, optional GPU match, driver_epoch equality,
 *               domain-separated HMAC-SHA256 ("KIRA-VKPIPE-TAG-V3") with the
 *               caller-supplied persistent key (constant-time), overflow-checked
 *               80B record headers with 64-bit blob_size (no 4 MiB cap), valid
 *               stage_mask, reserved == 0, per-blob SHA-256, and duplicate-key
 *               rejection; commits via atomic 2-phase HugePage staging swap
 *               with stack < 1 KiB and wipes all key/HMAC stack temporaries.
 *               On any error, destroys staging and leaves *store unchanged.
 *   terminates: always, in O(key_len + in_len) steps.
 *   effects:    on KIRA_VKPIPE_OK replaces *store with staging, destroys prior
 *               allocations, and writes *out_loaded (if non-NULL); on error
 *               leaves *store untouched and *out_loaded == 0.
 */
kira_vkpipe_status_t kira_vkpipe_slab_deserialize_v3(
    kira_vkpipe_slab_store_t *store,
    const kira_vkpipe_key_ctx_t *key_ctx,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        store->max_entries == 0u || store->max_bytes == 0u ||
        key_ctx == NULL || key_ctx->key == NULL ||
        key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN ||
        in_buf == NULL) {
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

    size_t min_len = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_V3_PAYLOAD_HDR_SIZE;
    if (in_len < min_len) {
        return KIRA_VKPIPE_ERR_TRUNCATED;
    }

    const uint8_t *phdr = in_buf + KIRA_VKPIPE_HEADER_SIZE;
    uint32_t magic        = kira_vkpipe_read_le32(phdr + 0u);
    uint32_t format_ver   = kira_vkpipe_read_le32(phdr + 4u);
    uint32_t entry_count  = kira_vkpipe_read_le32(phdr + 8u);
    uint32_t reserved     = kira_vkpipe_read_le32(phdr + 12u);
    uint64_t driver_epoch = kira_vkpipe_read_le64(phdr + 16u);

    if (magic != KIRA_VKPIPE_BLOB_MAGIC ||
        format_ver != KIRA_VKPIPE_BLOB_FORMAT_VER_V3 ||
        reserved != 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    if (driver_epoch != key_ctx->driver_epoch) {
        return KIRA_VKPIPE_ERR_EPOCH_MISMATCH;
    }

    size_t records_offset = min_len;
    size_t records_len = in_len - records_offset;
    uint8_t actual_hmac[KIRA_SHA256_DIGEST_SIZE];
    if (!kira_vkpipe_auth_tag_hmac256_v3(
            key_ctx,
            in_buf,
            phdr,
            in_buf + records_offset,
            records_len,
            actual_hmac)) {
        kira_vkpipe_wipe(actual_hmac, sizeof(actual_hmac));
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }
    int mac_diff = kira_ct_memcmp(actual_hmac, phdr + 24u, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_wipe(actual_hmac, sizeof(actual_hmac));
    if (mac_diff != 0) {
        return KIRA_VKPIPE_ERR_CHECKSUM;
    }

    if ((uint64_t)entry_count > (uint64_t)records_len / (KIRA_VKPIPE_V3_RECORD_HDR_SIZE + 1u)) {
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
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V3_RECORD_HDR_SIZE, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        const uint8_t *key_sha256  = in_buf + pos + 0u;
        uint32_t stage_mask        = kira_vkpipe_read_le32(in_buf + pos + 32u);
        uint32_t rec_reserved      = kira_vkpipe_read_le32(in_buf + pos + 36u);
        uint64_t blob_size64       = kira_vkpipe_read_le64(in_buf + pos + 40u);
        const uint8_t *blob_sha256 = in_buf + pos + 48u;
        pos += KIRA_VKPIPE_V3_RECORD_HDR_SIZE;

        if (!kira_vkpipe_stage_mask_valid(stage_mask) ||
            rec_reserved != 0u ||
            blob_size64 == 0u ||
            blob_size64 > (uint64_t)SIZE_MAX) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        size_t blob_size = (size_t)blob_size64;
        if (!kira_vkpipe_range_valid(pos, blob_size, in_len)) {
            kira_huge_free(&seen_arena);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        uint8_t actual_blob[KIRA_SHA256_DIGEST_SIZE];
        kira_vkpipe_blob_sha256(in_buf + pos, blob_size, actual_blob);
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
        pos += blob_size;
    }

    kira_huge_free(&seen_arena);

    if (pos != in_len) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Phase 1: Stage entries in an isolated 2 MiB HugePage-backed store. */
    kira_vkpipe_slab_store_t staging;
    st = kira_vkpipe_slab_init(
        &staging,
        store->header.vendor_id,
        store->header.device_id,
        store->header.pipeline_cache_uuid,
        store->max_entries,
        store->max_bytes);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    pos = records_offset;
    size_t loaded = 0u;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_V3_RECORD_HDR_SIZE, in_len)) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        const uint8_t *key_sha256 = in_buf + pos + 0u;
        uint32_t stage_mask       = kira_vkpipe_read_le32(in_buf + pos + 32u);
        uint64_t blob_size64      = kira_vkpipe_read_le64(in_buf + pos + 40u);
        pos += KIRA_VKPIPE_V3_RECORD_HDR_SIZE;
        if (blob_size64 == 0u || blob_size64 > (uint64_t)SIZE_MAX) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        size_t blob_size = (size_t)blob_size64;
        if (!kira_vkpipe_range_valid(pos, blob_size, in_len)) {
            kira_vkpipe_slab_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        kira_vkpipe_status_t put_st = kira_vkpipe_slab_put(
            &staging, key_sha256, stage_mask, in_buf + pos, blob_size);
        if (put_st == KIRA_VKPIPE_OK) {
            loaded++;
        } else if (put_st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            kira_vkpipe_slab_destroy(&staging);
            return put_st;
        }
        pos += blob_size;
    }

    if (pos != in_len ||
        staging.buckets == NULL ||
        staging.bucket_count == 0u ||
        staging.bucket_count > SIZE_MAX / sizeof(kira_vkpipe_slab_entry_t *)) {
        kira_vkpipe_slab_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    size_t staging_bbytes = staging.bucket_count * sizeof(kira_vkpipe_slab_entry_t *);
    if (!kira_huge_truss_buf_valid(&staging.bucket_arena, staging_bbytes) ||
        !kira_vkpipe_slab_list_healthy(staging.slab_head) ||
        kira_vkpipe_slab_health_i8(staging.slab_head) >= 127 ||
        staging.entry_count > staging.max_entries ||
        staging.entry_count > loaded ||
        staging.used_bytes > staging.max_bytes) {
        kira_vkpipe_slab_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Phase 2: Atomic commit swap; prior store is freed only after swap. */
    kira_vkpipe_slab_store_t old_store = *store;
    *store = staging;
    kira_vkpipe_slab_destroy(&old_store);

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
 *   ensures:    initializes pipeline cache with mTHP/HugePage-tiered bucket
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
        memset(cache, 0, sizeof(*cache));
        return KIRA_VKPIPE_ERR_NO_MEM;
    }
    size_t bbytes = bcount * sizeof(kira_vkpipe_entry_t *);
    kira_huge_tier_t btier = kira_huge_select_tier(bbytes);
    if (!kira_huge_alloc_tier(bbytes, btier, true, &cache->bucket_arena) ||
        !kira_huge_truss_buf_valid(&cache->bucket_arena, bbytes)) {
        kira_huge_free(&cache->bucket_arena);
        memset(cache, 0, sizeof(*cache));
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

    if (entry->blob_size > 0u && entry->blob == NULL) {
        if (out_size != NULL) {
            *out_size = 0u;
        }
        if (out_stage_mask != NULL) {
            *out_stage_mask = 0u;
        }
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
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
 *   requires:   none (NULL out_stats is safely ignored).
 *   ensures:    copies snapshot of cache telemetry counters and capacity limits
 *               into *out_stats, or zeroes *out_stats when cache is NULL or
 *               uninitialized (buckets == NULL).
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats when non-NULL.
 */
void kira_vkpipe_get_stats(
    const kira_vkpipe_cache_t *cache,
    kira_vkpipe_stats_t *out_stats) {
    if (out_stats == NULL) {
        return;
    }
    if (cache == NULL || cache->buckets == NULL) {
        memset(out_stats, 0, sizeof(*out_stats));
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
        if (cur->blob_size > 0u && cur->blob == NULL) {
            kira_vkpipe_wipe(out_buf, pos);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        if (cur->blob_size > UINT32_MAX ||
            !kira_vkpipe_range_valid(pos, KIRA_VKPIPE_RECORD_HDR_SIZE, out_cap) ||
            !kira_vkpipe_range_valid(pos + KIRA_VKPIPE_RECORD_HDR_SIZE, cur->blob_size, out_cap)) {
            kira_vkpipe_wipe(out_buf, pos);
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
        kira_vkpipe_wipe(out_buf, pos);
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
 *               non-zero blob_size, per-blob digest, and duplicate keys;
 *               populates an isolated staging cache on 2 MiB HugePage slabs
 *               (no 4 MiB cap), validates kira_huge_truss_buf_valid and
 *               entry-count/byte invariants, and swaps atomically on success.
 *               On any error, destroys staging and leaves *cache bitwise
 *               unchanged with *out_loaded == 0.
 *   terminates: always, in O(in_len) steps.
 *   effects:    on KIRA_VKPIPE_OK replaces *cache with staging, destroys prior
 *               cache allocations, and writes *out_loaded (if non-NULL); on
 *               error leaves *cache untouched.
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

    /* Phase 1: Stage entries in an isolated 2 MiB HugePage-backed cache. */
    kira_vkpipe_cache_t staging;
    st = kira_vkpipe_init(
        &staging,
        cache->header.vendor_id,
        cache->header.device_id,
        cache->header.pipeline_cache_uuid,
        cache->max_entries,
        cache->max_bytes);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    pos = records_offset;
    size_t loaded = 0u;
    for (uint32_t i = 0u; i < entry_count; ++i) {
        if (!kira_vkpipe_range_valid(pos, KIRA_VKPIPE_RECORD_HDR_SIZE, in_len)) {
            kira_vkpipe_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }
        uint64_t key        = kira_vkpipe_read_le64(in_buf + pos + 0u);
        uint32_t stage_mask = kira_vkpipe_read_le32(in_buf + pos + 8u);
        uint32_t blob_size  = kira_vkpipe_read_le32(in_buf + pos + 12u);
        pos += KIRA_VKPIPE_RECORD_HDR_SIZE;
        if (!kira_vkpipe_range_valid(pos, (size_t)blob_size, in_len)) {
            kira_vkpipe_destroy(&staging);
            return KIRA_VKPIPE_ERR_TRUNCATED;
        }

        const uint8_t *blob_ptr = (blob_size > 0u) ? (in_buf + pos) : NULL;
        kira_vkpipe_status_t put_st = kira_vkpipe_put(
            &staging, key, stage_mask, blob_ptr, (size_t)blob_size);
        if (put_st == KIRA_VKPIPE_OK) {
            loaded++;
        } else if (put_st != KIRA_VKPIPE_ERR_TOO_LARGE) {
            kira_vkpipe_destroy(&staging);
            return put_st;
        }
        pos += (size_t)blob_size;
    }

    if (pos != in_len ||
        staging.buckets == NULL ||
        staging.bucket_count == 0u ||
        staging.bucket_count > SIZE_MAX / sizeof(kira_vkpipe_entry_t *)) {
        kira_vkpipe_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    size_t staging_bbytes = staging.bucket_count * sizeof(kira_vkpipe_entry_t *);
    if (!kira_huge_truss_buf_valid(&staging.bucket_arena, staging_bbytes) ||
        !kira_vkpipe_slab_list_healthy(staging.slab_head) ||
        kira_vkpipe_slab_health_i8(staging.slab_head) >= 127 ||
        staging.entry_count > staging.max_entries ||
        staging.entry_count > loaded ||
        staging.used_bytes > staging.max_bytes) {
        kira_vkpipe_destroy(&staging);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Phase 2: Atomic commit swap; prior cache is freed only after swap. */
    kira_vkpipe_cache_t old_cache = *cache;
    *cache = staging;
    kira_vkpipe_destroy(&old_cache);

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
 *   requires:   none (fail-closed 127 on NULL, uninitialized, corrupt slab, or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always, in O(slab_count) steps.
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_slab_pressure_i8(const kira_vkpipe_slab_store_t *store) {
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        store->max_entries == 0u || store->max_bytes == 0u ||
        store->entry_count > store->max_entries ||
        store->used_bytes > store->max_bytes) {
        return 127;
    }
    for (const kira_vkpipe_slab_t *s = store->slab_head; s != NULL; s = s->next) {
        if (s->corrupt != 0u || s->arena.ptr == NULL) {
            return 127;
        }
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
 *   requires:   none (fail-closed 127 on NULL, uninitialized, corrupt slab, or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always, in O(slab_count) steps.
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_cache_pressure_i8(const kira_vkpipe_cache_t *cache) {
    if (cache == NULL || cache->buckets == NULL || cache->bucket_count == 0u ||
        cache->max_entries == 0u || cache->max_bytes == 0u ||
        cache->entry_count > cache->max_entries ||
        cache->used_bytes > cache->max_bytes) {
        return 127;
    }
    for (const kira_vkpipe_slab_t *s = cache->slab_head; s != NULL; s = s->next) {
        if (s->corrupt != 0u || s->arena.ptr == NULL) {
            return 127;
        }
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
 * Study 158 Layer-3: V3 FD Persistence, Atomic Flush & Sharded Epoch Table
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_SHARD_EPOCH_SLOTS 2u
#define KIRA_VKPIPE_SHARD_MAX_COUNT   1024u
#define KIRA_VKPIPE_PATH_MAX_LEN      1024u

typedef struct kira_vkpipe_shard {
    kira_vkpipe_slab_store_t slots[KIRA_VKPIPE_SHARD_EPOCH_SLOTS];
    uint64_t                 slot_epoch[KIRA_VKPIPE_SHARD_EPOCH_SLOTS];
    atomic_uint              active_slot;
    uint32_t                 rollback_valid;
    uint32_t                 corrupt;
} kira_vkpipe_shard_t;

typedef struct kira_vkpipe_shard_table {
    kira_vkpipe_header_t  header;
    kira_huge_buf_t       shard_arena;
    kira_vkpipe_shard_t  *shards;
    size_t                shard_count;
    size_t                shard_mask;
    size_t                max_entries_shard;
    size_t                max_bytes_shard;
    uint64_t              driver_epoch;
    uint32_t              initialized;
} kira_vkpipe_shard_table_t;

_Static_assert(sizeof(kira_vkpipe_shard_table_t) < 1024u,
               "shard table handle must remain small");

/*
 * Contract: kira_vkpipe_slab_save_fd_v3
 *   requires:   store != NULL && store->buckets != NULL && key_ctx != NULL &&
 *               key_ctx->key != NULL && key_ctx->key_len >= KIRA_VKPIPE_V3_MIN_KEY_LEN &&
 *               fd >= 0.
 *   ensures:    serializes slab store in V3 format into a HugePage-tiered buffer
 *               (no 4 MiB cap), writes the full authenticated payload to fd, and
 *               wipes the temporary IO buffer before freeing.
 *   terminates: always, in O(entry_count + used_bytes + key_len) steps.
 *   effects:    writes fd and *out_written (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_save_fd_v3(
    const kira_vkpipe_slab_store_t *store,
    const kira_vkpipe_key_ctx_t *key_ctx,
    int fd,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
    if (store == NULL || store->buckets == NULL ||
        key_ctx == NULL || key_ctx->key == NULL ||
        key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN || fd < 0) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t needed = kira_vkpipe_slab_serialized_size_v3(store);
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
    kira_vkpipe_status_t st = kira_vkpipe_slab_serialize_v3(
        store, key_ctx, (uint8_t *)io_buf.ptr, needed, &written);
    if (st == KIRA_VKPIPE_OK) {
        st = kira_vkpipe_write_all_fd(fd, (const uint8_t *)io_buf.ptr, written);
    }
    kira_vkpipe_wipe(io_buf.ptr, needed);
    kira_huge_free(&io_buf);
    if (st == KIRA_VKPIPE_OK && out_written != NULL) {
        *out_written = written;
    }
    return st;
}

/*
 * Contract: kira_vkpipe_slab_load_fd_v3
 *   requires:   store != NULL && store->buckets != NULL && key_ctx != NULL &&
 *               key_ctx->key != NULL && key_ctx->key_len >= KIRA_VKPIPE_V3_MIN_KEY_LEN &&
 *               fd >= 0 && max_file_bytes > 0.
 *   ensures:    reads bounded regular file from fd into a HugePage-tiered buffer,
 *               strictly validates V3 format, driver_epoch (returning
 *               KIRA_VKPIPE_ERR_EPOCH_MISMATCH on mismatch), HMAC-SHA256, and
 *               per-blob SHA-256, then wipes and frees the IO buffer.
 *   terminates: always, in O(file_size + key_len) steps.
 *   effects:    reads fd; replaces *store on OK; sets *out_loaded (if non-NULL).
 */
kira_vkpipe_status_t kira_vkpipe_slab_load_fd_v3(
    kira_vkpipe_slab_store_t *store,
    const kira_vkpipe_key_ctx_t *key_ctx,
    int fd,
    size_t max_file_bytes,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (store == NULL || store->buckets == NULL || store->bucket_count == 0u ||
        key_ctx == NULL || key_ctx->key == NULL ||
        key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN ||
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
    st = kira_vkpipe_slab_deserialize_v3(
        store, key_ctx, (const uint8_t *)io_buf.ptr, io_len,
        require_gpu_match, out_loaded);
    kira_vkpipe_wipe(io_buf.ptr, io_len);
    kira_huge_free(&io_buf);
    return st;
}

/*
 * Contract: kira_vkpipe_is_safe_dir_path
 *   requires:   none.
 *   ensures:    returns true iff path is non-NULL, non-empty, does not start with '-',
 *               contains no ASCII control characters, and contains no ".." segment.
 *   terminates: always, in O(strlen(path)) steps.
 *   effects:    none (pure).
 */
static bool kira_vkpipe_is_safe_dir_path(const char *path) {
    if (path == NULL || path[0] == '\0' || path[0] == '-') {
        return false;
    }
    for (size_t i = 0u; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) {
            return false;
        }
        if (c == '.' && path[i + 1u] == '.') {
            bool at_start = (i == 0u || path[i - 1u] == '/' || path[i - 1u] == '\\');
            char next = path[i + 2u];
            bool at_end = (next == '\0' || next == '/' || next == '\\');
            if (at_start && at_end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: kira_vkpipe_is_safe_file_name
 *   requires:   none.
 *   ensures:    returns true iff name is non-NULL, non-empty, not "." or "..",
 *               and contains no '/', '\\', or ASCII control characters.
 *   terminates: always, in O(strlen(name)) steps.
 *   effects:    none (pure).
 */
static bool kira_vkpipe_is_safe_file_name(const char *name) {
    if (name == NULL || name[0] == '\0' ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (size_t i = 0u; name[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20u || c == 0x7fu || c == '/' || c == '\\') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_vkpipe_atomic_write_v3
 *   requires:   store != NULL && store->buckets != NULL && key_ctx != NULL &&
 *               kira_vkpipe_is_safe_dir_path(dir_path) &&
 *               kira_vkpipe_is_safe_file_name(file_name).
 *   ensures:    rejects path traversal (".." segment), leading '-' on dir_path,
 *               separators/control chars in file_name, and non-regular/symlink
 *               existing targets; persists V3 cache atomically via temp file write,
 *               fdatasync(2), close(2), rename(2), and parent directory fsync(2).
 *               Removes temp file on any failure so the target path is never left torn.
 *   terminates: always, bounded by serialized cache size.
 *   effects:    creates/replaces dir_path/file_name on disk; writes *out_written.
 */
kira_vkpipe_status_t kira_vkpipe_atomic_write_v3(
    const kira_vkpipe_slab_store_t *store,
    const kira_vkpipe_key_ctx_t *key_ctx,
    const char *dir_path,
    const char *file_name,
    size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0u;
    }
#if defined(__unix__) || defined(__APPLE__)
    if (store == NULL || store->buckets == NULL || key_ctx == NULL ||
        key_ctx->key == NULL || key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN ||
        !kira_vkpipe_is_safe_dir_path(dir_path) ||
        !kira_vkpipe_is_safe_file_name(file_name)) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    char final_path[KIRA_VKPIPE_PATH_MAX_LEN];
    char tmp_path[KIRA_VKPIPE_PATH_MAX_LEN];
    uint8_t nonce[8];
    if (!kira_vkpipe_csprng_fill(nonce, sizeof(nonce))) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint64_t nonce_u64 = kira_vkpipe_read_le64(nonce);
    kira_vkpipe_wipe(nonce, sizeof(nonce));

    int final_n = snprintf(final_path, sizeof(final_path), "%s/%s",
                           dir_path, file_name);
    int tmp_n = snprintf(tmp_path, sizeof(tmp_path), "%s/.%s.tmp.%016llx",
                         dir_path, file_name, (unsigned long long)nonce_u64);
    if (final_n <= 0 || (size_t)final_n >= sizeof(final_path) ||
        tmp_n <= 0 || (size_t)tmp_n >= sizeof(tmp_path)) {
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }

    struct stat dst_st;
    if (lstat(final_path, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode) || !S_ISREG(dst_st.st_mode)) {
            return KIRA_VKPIPE_ERR_INVALID_ARG;
        }
    } else if (errno != ENOENT) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    int open_flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
    int tmp_fd = open(tmp_path, open_flags, 0600);
    if (tmp_fd < 0) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    size_t written = 0u;
    kira_vkpipe_status_t st = kira_vkpipe_slab_save_fd_v3(
        store, key_ctx, tmp_fd, &written);
    if (st == KIRA_VKPIPE_OK) {
#if defined(__linux__)
        int sync_rc = fdatasync(tmp_fd);
#else
        int sync_rc = fsync(tmp_fd);
#endif
        if (sync_rc != 0) {
            st = KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }
    if (close(tmp_fd) != 0 && st == KIRA_VKPIPE_OK) {
        st = KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    if (st != KIRA_VKPIPE_OK) {
        (void)unlink(tmp_path);
        return st;
    }

    if (rename(tmp_path, final_path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    int dir_flags = O_RDONLY;
#ifdef O_DIRECTORY
    dir_flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    dir_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    dir_flags |= O_CLOEXEC;
#endif
    int dir_fd = open(dir_path, dir_flags);
    if (dir_fd < 0) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    int dir_sync_rc = fsync(dir_fd);
    (void)close(dir_fd);
    if (dir_sync_rc != 0) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    if (out_written != NULL) {
        *out_written = written;
    }
    return KIRA_VKPIPE_OK;
#else
    (void)store;
    (void)key_ctx;
    (void)dir_path;
    (void)file_name;
    return KIRA_VKPIPE_ERR_INVALID_ARG;
#endif
}

/*
 * Contract: kira_vkpipe_shard_route
 *   requires:   table != NULL && table->initialized != 0 && key_sha256 != NULL.
 *   ensures:    returns shard index in [0, table->shard_count - 1] via
 *               key_sha256[0..7] & shard_mask.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
size_t kira_vkpipe_shard_route(
    const kira_vkpipe_shard_table_t *table,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE]) {
    if (table == NULL || table->initialized == 0u ||
        table->shard_count == 0u || key_sha256 == NULL) {
        return 0u;
    }
    return (size_t)(kira_vkpipe_read_le64(key_sha256) & (uint64_t)table->shard_mask);
}

/*
 * Contract: kira_vkpipe_shard_table_destroy
 *   requires:   table == NULL or initialized/partially initialized shard table.
 *   ensures:    destroys both epoch slots of every shard, frees shard_arena,
 *               and zeroes *table.
 *   terminates: always, in O(shard_count) steps.
 *   effects:    frees owned allocations; zeroes *table.
 */
void kira_vkpipe_shard_table_destroy(kira_vkpipe_shard_table_t *table) {
    if (table == NULL) {
        return;
    }
    if (table->shards != NULL) {
        for (size_t i = 0u; i < table->shard_count; ++i) {
            for (uint32_t s = 0u; s < KIRA_VKPIPE_SHARD_EPOCH_SLOTS; ++s) {
                kira_vkpipe_slab_destroy(&table->shards[i].slots[s]);
            }
        }
    }
    kira_huge_free(&table->shard_arena);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: kira_vkpipe_shard_table_init
 *   requires:   table != NULL && uuid != NULL && shard_count is a power of 2 in
 *               [1, KIRA_VKPIPE_SHARD_MAX_COUNT] && max_entries_per_shard > 0 &&
 *               max_bytes_per_shard > 0.
 *   ensures:    allocates HugePage-tiered shard array with 2 epoch slots per
 *               shard (initializing slot 0 active and retaining slot 1 for
 *               atomic swap/rollback). Cleans up completely on failure.
 *   terminates: always, in O(shard_count) steps.
 *   effects:    allocates shard table storage; writes *table.
 */
kira_vkpipe_status_t kira_vkpipe_shard_table_init(
    kira_vkpipe_shard_table_t *table,
    uint32_t vendor_id,
    uint32_t device_id,
    const uint8_t uuid[KIRA_VKPIPE_UUID_SIZE],
    size_t shard_count,
    size_t max_entries_per_shard,
    size_t max_bytes_per_shard,
    uint64_t driver_epoch) {
    if (table == NULL || uuid == NULL ||
        shard_count == 0u || shard_count > KIRA_VKPIPE_SHARD_MAX_COUNT ||
        !kira_huge_truss_is_pow2(shard_count) ||
        max_entries_per_shard == 0u || max_bytes_per_shard == 0u) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }

    uint8_t hdr_bytes[KIRA_VKPIPE_HEADER_SIZE];
    kira_vkpipe_status_t st = kira_vkpipe_hdr_build(
        hdr_bytes, vendor_id, device_id, uuid);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }

    memset(table, 0, sizeof(*table));
    st = kira_vkpipe_hdr_parse(hdr_bytes, sizeof(hdr_bytes), &table->header);
    if (st != KIRA_VKPIPE_OK) {
        memset(table, 0, sizeof(*table));
        return st;
    }

    if (shard_count > SIZE_MAX / sizeof(kira_vkpipe_shard_t)) {
        memset(table, 0, sizeof(*table));
        return KIRA_VKPIPE_ERR_TOO_LARGE;
    }
    size_t arena_bytes = shard_count * sizeof(kira_vkpipe_shard_t);
    if (!kira_huge_alloc_tier(arena_bytes, KIRA_HUGE_TIER_64K, true,
                              &table->shard_arena) ||
        !kira_huge_truss_buf_valid(&table->shard_arena, arena_bytes)) {
        kira_huge_free(&table->shard_arena);
        memset(table, 0, sizeof(*table));
        return KIRA_VKPIPE_ERR_NO_MEM;
    }

    table->shards = (kira_vkpipe_shard_t *)table->shard_arena.ptr;
    table->shard_count = shard_count;
    table->shard_mask = shard_count - 1u;
    table->max_entries_shard = max_entries_per_shard;
    table->max_bytes_shard = max_bytes_per_shard;
    table->driver_epoch = driver_epoch;

    for (size_t i = 0u; i < shard_count; ++i) {
        kira_vkpipe_shard_t *sh = &table->shards[i];
        memset(sh, 0, sizeof(*sh));
        st = kira_vkpipe_slab_init(
            &sh->slots[0], vendor_id, device_id, uuid,
            max_entries_per_shard, max_bytes_per_shard);
        if (st != KIRA_VKPIPE_OK) {
            kira_vkpipe_shard_table_destroy(table);
            return st;
        }
        sh->slot_epoch[0] = driver_epoch;
        sh->slot_epoch[1] = 0u;
        atomic_init(&sh->active_slot, 0u);
        sh->rollback_valid = 0u;
        sh->corrupt = 0u;
    }

    table->initialized = 1u;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_shard_put
 *   requires:   table != NULL && table->initialized != 0 && key_sha256 != NULL &&
 *               blob != NULL && blob_size > 0 && stage_mask != 0.
 *   ensures:    routes key_sha256 to its power-of-2 shard and inserts into the
 *               shard's active epoch slot; fails closed on corrupt shard.
 *   terminates: always.
 *   effects:    mutates active epoch slot of the routed shard.
 */
kira_vkpipe_status_t kira_vkpipe_shard_put(
    kira_vkpipe_shard_table_t *table,
    const uint8_t key_sha256[KIRA_SHA256_DIGEST_SIZE],
    uint32_t stage_mask,
    const void *blob,
    size_t blob_size) {
    if (table == NULL || table->initialized == 0u ||
        table->shards == NULL || key_sha256 == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t idx = kira_vkpipe_shard_route(table, key_sha256);
    kira_vkpipe_shard_t *sh = &table->shards[idx];
    if (sh->corrupt != 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint32_t slot = atomic_load_explicit(&sh->active_slot, memory_order_acquire);
    if (slot >= KIRA_VKPIPE_SHARD_EPOCH_SLOTS) {
        sh->corrupt = 1u;
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    return kira_vkpipe_slab_put(&sh->slots[slot], key_sha256, stage_mask,
                                blob, blob_size);
}

/*
 * Contract: kira_vkpipe_shard_get
 *   requires:   table != NULL && table->initialized != 0 && key_sha256 != NULL.
 *   ensures:    routes key_sha256 to its shard, acquire-loads the active epoch
 *               slot, and retrieves the verified blob; fails closed on corrupt shard.
 *   terminates: always.
 *   effects:    updates LRU stats on active slot; writes out_buf/out_size/out_stage_mask.
 */
kira_vkpipe_status_t kira_vkpipe_shard_get(
    kira_vkpipe_shard_table_t *table,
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
    if (table == NULL || table->initialized == 0u ||
        table->shards == NULL || key_sha256 == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    size_t idx = kira_vkpipe_shard_route(table, key_sha256);
    kira_vkpipe_shard_t *sh = &table->shards[idx];
    if (sh->corrupt != 0u) {
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint32_t slot = atomic_load_explicit(&sh->active_slot, memory_order_acquire);
    if (slot >= KIRA_VKPIPE_SHARD_EPOCH_SLOTS) {
        sh->corrupt = 1u;
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    return kira_vkpipe_slab_get(&sh->slots[slot], key_sha256,
                                out_buf, out_cap, out_size, out_stage_mask);
}

/*
 * Contract: kira_vkpipe_shard_swap_v3
 *   requires:   table != NULL && table->initialized != 0 &&
 *               shard_idx < table->shard_count && key_ctx != NULL &&
 *               in_buf != NULL.
 *   ensures:    checks driver_epoch equality (returning KIRA_VKPIPE_ERR_EPOCH_MISMATCH
 *               on mismatch), deserializes V3 payload into the inactive epoch
 *               slot while keeping the prior active slot intact as the retained
 *               rollback slot, verifies slab health guard score < 127, then
 *               publishes next_slot with release ordering. Leaves active slot
 *               untouched on any failure.
 *   terminates: always, in O(in_len + key_len) steps.
 *   effects:    mutates inactive slot, updates active_slot and rollback_valid.
 */
kira_vkpipe_status_t kira_vkpipe_shard_swap_v3(
    kira_vkpipe_shard_table_t *table,
    size_t shard_idx,
    const kira_vkpipe_key_ctx_t *key_ctx,
    const uint8_t *in_buf,
    size_t in_len,
    bool require_gpu_match,
    size_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0u;
    }
    if (table == NULL || table->initialized == 0u || table->shards == NULL ||
        shard_idx >= table->shard_count || key_ctx == NULL ||
        key_ctx->key == NULL || key_ctx->key_len < KIRA_VKPIPE_V3_MIN_KEY_LEN ||
        in_buf == NULL) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    if (key_ctx->driver_epoch != table->driver_epoch) {
        return KIRA_VKPIPE_ERR_EPOCH_MISMATCH;
    }

    kira_vkpipe_shard_t *sh = &table->shards[shard_idx];
    uint32_t cur_slot = atomic_load_explicit(&sh->active_slot, memory_order_acquire);
    if (cur_slot >= KIRA_VKPIPE_SHARD_EPOCH_SLOTS) {
        sh->corrupt = 1u;
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint32_t next_slot = cur_slot ^ 1u;

    kira_vkpipe_status_t st = KIRA_VKPIPE_OK;
    if (sh->slots[next_slot].buckets == NULL) {
        st = kira_vkpipe_slab_init(
            &sh->slots[next_slot],
            table->header.vendor_id,
            table->header.device_id,
            table->header.pipeline_cache_uuid,
            table->max_entries_shard,
            table->max_bytes_shard);
        if (st != KIRA_VKPIPE_OK) {
            return st;
        }
    }

    st = kira_vkpipe_slab_deserialize_v3(
        &sh->slots[next_slot], key_ctx, in_buf, in_len,
        require_gpu_match, out_loaded);
    if (st != KIRA_VKPIPE_OK) {
        return st;
    }
    if (kira_vkpipe_slab_health_i8(sh->slots[next_slot].slab_head) >= 127) {
        sh->corrupt = 1u;
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    sh->slot_epoch[next_slot] = key_ctx->driver_epoch;
    sh->rollback_valid = 1u;
    sh->corrupt = 0u;
    atomic_store_explicit(&sh->active_slot, next_slot, memory_order_release);
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_shard_rollback
 *   requires:   table != NULL && table->initialized != 0 &&
 *               shard_idx < table->shard_count.
 *   ensures:    when rollback_valid != 0, atomically switches active_slot back
 *               to the retained rollback epoch slot with release ordering and
 *               clears rollback_valid.
 *   terminates: always (constant-time).
 *   effects:    atomically updates shard active_slot.
 */
kira_vkpipe_status_t kira_vkpipe_shard_rollback(
    kira_vkpipe_shard_table_t *table,
    size_t shard_idx) {
    if (table == NULL || table->initialized == 0u || table->shards == NULL ||
        shard_idx >= table->shard_count) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    kira_vkpipe_shard_t *sh = &table->shards[shard_idx];
    if (sh->rollback_valid == 0u) {
        return KIRA_VKPIPE_ERR_NOT_FOUND;
    }
    uint32_t cur_slot = atomic_load_explicit(&sh->active_slot, memory_order_acquire);
    if (cur_slot >= KIRA_VKPIPE_SHARD_EPOCH_SLOTS) {
        sh->corrupt = 1u;
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }
    uint32_t prev_slot = cur_slot ^ 1u;
    if (sh->slots[prev_slot].buckets == NULL) {
        return KIRA_VKPIPE_ERR_NOT_FOUND;
    }
    atomic_store_explicit(&sh->active_slot, prev_slot, memory_order_release);
    sh->rollback_valid = 0u;
    sh->corrupt = 0u;
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_shard_pressure_i8
 *   requires:   table == NULL or initialized shard table.
 *   ensures:    returns max 0-float INT8 saturation pressure across all shards
 *               in [0..126], or 127 (fail-closed) on NULL/uninitialized/corrupt.
 *   terminates: always, in O(shard_count) steps.
 *   effects:    none (pure).
 */
int8_t kira_vkpipe_shard_pressure_i8(const kira_vkpipe_shard_table_t *table) {
    if (table == NULL || table->initialized == 0u ||
        table->shards == NULL || table->shard_count == 0u) {
        return 127;
    }
    int8_t max_p = 0;
    for (size_t i = 0u; i < table->shard_count; ++i) {
        const kira_vkpipe_shard_t *sh = &table->shards[i];
        if (sh->corrupt != 0u) {
            return 127;
        }
        uint32_t slot = atomic_load_explicit(&sh->active_slot, memory_order_acquire);
        if (slot >= KIRA_VKPIPE_SHARD_EPOCH_SLOTS) {
            return 127;
        }
        int8_t p = kira_vkpipe_slab_pressure_i8(&sh->slots[slot]);
        if (p >= 127) {
            return 127;
        }
        if (p > max_p) {
            max_p = p;
        }
    }
    return max_p;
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
 * Per-Queue Atomic Stage/Access Masks, 0-Float INT8 Transition Cost Guard
 * & Hash-Chained SHA-256 Contract Digest Ring
 * -------------------------------------------------------------------------- */

#define KIRA_VKPIPE_QUEUE_COUNT       3u /* 0=graphics, 1=compute, 2=raygen */
#define KIRA_VKPIPE_DIGEST_RING_CAP   64u
#define KIRA_VKPIPE_DIGEST_RING_MASK  (KIRA_VKPIPE_DIGEST_RING_CAP - 1u)

typedef struct {
    _Atomic uint64_t stage_mask[KIRA_VKPIPE_QUEUE_COUNT];
    _Atomic uint64_t transition_count[KIRA_VKPIPE_QUEUE_COUNT];
} kira_vkpipe_queue_masks_t;

typedef struct {
    uint64_t seq;
    uint64_t state_hash;
    uint64_t blob_bytes;
    uint32_t queue_id;
    uint32_t stage_mask;
    int8_t   cost_i8;
    uint8_t  valid;
    uint8_t  reserved[6];
    uint8_t  prev_digest[KIRA_SHA256_DIGEST_SIZE];
    uint8_t  digest[KIRA_SHA256_DIGEST_SIZE];
} kira_vkpipe_digest_entry_t;

typedef struct {
    kira_vkpipe_digest_entry_t entries[KIRA_VKPIPE_DIGEST_RING_CAP];
    uint64_t                   next_seq;
    uint32_t                   write_idx;
    uint32_t                   valid_count;
    uint8_t                    last_digest[KIRA_SHA256_DIGEST_SIZE];
} kira_vkpipe_digest_ring_t;

_Static_assert(sizeof(kira_vkpipe_digest_ring_t) < 16384u,
               "kira_vkpipe_digest_ring_t must stay < 16 KiB for safe stack frames");

/*
 * Contract: kira_vkpipe_stage_queue_id
 *   requires:   none.
 *   ensures:    maps a valid stage_mask to pipeline family index in [0, 2],
 *               or returns UINT32_MAX fail-closed on invalid/mixed stage_mask.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint32_t kira_vkpipe_stage_queue_id(uint32_t stage_mask) {
    if (!kira_vkpipe_stage_mask_valid(stage_mask)) {
        return UINT32_MAX;
    }
    if ((stage_mask & KIRA_VKPIPE_STAGE_COMPUTE) != 0u) {
        return 1u;
    }
    if ((stage_mask & KIRA_VKPIPE_STAGE_RAYGEN) != 0u) {
        return 2u;
    }
    return 0u;
}

/*
 * Contract: kira_vkpipe_queue_masks_init
 *   requires:   qm != NULL (no-op if NULL).
 *   ensures:    atomically zeroes per-family stage masks and transition counters.
 *   terminates: always (O(KIRA_VKPIPE_QUEUE_COUNT)).
 *   effects:    mutates *qm via release stores.
 */
static void kira_vkpipe_queue_masks_init(kira_vkpipe_queue_masks_t *qm) {
    if (qm == NULL) {
        return;
    }
    for (uint32_t q = 0u; q < KIRA_VKPIPE_QUEUE_COUNT; ++q) {
        atomic_store_explicit(&qm->stage_mask[q], 0ULL, memory_order_release);
        atomic_store_explicit(&qm->transition_count[q], 0ULL, memory_order_release);
    }
}

/*
 * Contract: kira_vkpipe_queue_masks_record
 *   requires:   qm != NULL and stage_mask valid for a single pipeline family.
 *   ensures:    lock-free atomic OR of stage_mask and increment of transition_count
 *               into the matching family slot; returns false fail-closed otherwise.
 *   terminates: always (O(1) lock-free atomics).
 *   effects:    atomically updates qm->stage_mask[q] and qm->transition_count[q].
 */
static bool kira_vkpipe_queue_masks_record(kira_vkpipe_queue_masks_t *qm,
                                           uint32_t stage_mask) {
    if (qm == NULL) {
        return false;
    }
    const uint32_t q = kira_vkpipe_stage_queue_id(stage_mask);
    if (q >= KIRA_VKPIPE_QUEUE_COUNT) {
        return false;
    }
    (void)atomic_fetch_or_explicit(&qm->stage_mask[q], (uint64_t)stage_mask,
                                   memory_order_acq_rel);
    (void)atomic_fetch_add_explicit(&qm->transition_count[q], 1ULL,
                                    memory_order_acq_rel);
    return true;
}

/*
 * Contract: kira_vkpipe_queue_masks_snapshot
 *   requires:   qm != NULL && queue_id < KIRA_VKPIPE_QUEUE_COUNT.
 *   ensures:    reads per-family stage_mask and transition_count via acquire loads.
 *   terminates: always (O(1) lock-free atomics).
 *   effects:    writes non-NULL output pointers.
 */
static bool kira_vkpipe_queue_masks_snapshot(const kira_vkpipe_queue_masks_t *qm,
                                             uint32_t queue_id,
                                             uint64_t *out_stage_mask,
                                             uint64_t *out_count) {
    if (qm == NULL || queue_id >= KIRA_VKPIPE_QUEUE_COUNT) {
        return false;
    }
    if (out_stage_mask != NULL) {
        *out_stage_mask = atomic_load_explicit(&qm->stage_mask[queue_id],
                                               memory_order_acquire);
    }
    if (out_count != NULL) {
        *out_count = atomic_load_explicit(&qm->transition_count[queue_id],
                                          memory_order_acquire);
    }
    return true;
}

/*
 * Contract: kira_vkpipe_transition_cost_i8
 *   requires:   none (fail-closed 127 on invalid stage_mask or missing required blob).
 *   ensures:    computes deterministic 0-float INT8 pipeline transition cost in [0, 126]
 *               reflecting stage family, cross-family switch, and blob size tiers
 *               (no 4 MiB cap); returns 127 exclusively on validation failure.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t kira_vkpipe_transition_cost_i8(uint32_t stage_mask,
                                             uint64_t blob_bytes,
                                             bool cross_family) {
    if (!kira_vkpipe_stage_mask_valid(stage_mask) || blob_bytes == 0u) {
        return 127;
    }
    uint32_t cost = 10u;
    if (cross_family) {
        cost += 34u;
    }
    if ((stage_mask & KIRA_VKPIPE_STAGE_RAYGEN) != 0u) {
        cost += 28u;
    } else if ((stage_mask & (KIRA_VKPIPE_STAGE_TASK | KIRA_VKPIPE_STAGE_MESH)) != 0u) {
        cost += 20u;
    } else if ((stage_mask & KIRA_VKPIPE_STAGE_COMPUTE) != 0u) {
        cost += 12u;
    }
    if (blob_bytes >= (uint64_t)64u * 1024u * 1024u) {
        cost += 32u;
    } else if (blob_bytes >= (uint64_t)2u * 1024u * 1024u) {
        cost += 18u;
    } else if (blob_bytes >= (uint64_t)64u * 1024u) {
        cost += 8u;
    }
    return (cost > 126u) ? (int8_t)126 : (int8_t)cost;
}

/*
 * Contract: kira_vkpipe_digest_entry_hash
 *   requires:   entry != NULL && out_digest != NULL (32 writable bytes).
 *   ensures:    computes domain-separated FIPS 180-4 SHA-256 digest over entry's
 *               prev_digest and little-endian metadata fields, wiping SHA-256 ctx.
 *   terminates: always (constant-time).
 *   effects:    writes out_digest[0..31].
 */
static void kira_vkpipe_digest_entry_hash(const kira_vkpipe_digest_entry_t *entry,
                                          uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]) {
    static const uint8_t domain_tag[20] = "KIRA-VKPIPE-PROOF-V1";
    uint8_t wire[36];
    kira_vkpipe_write_le64(wire + 0u, entry->seq);
    kira_vkpipe_write_le64(wire + 8u, entry->state_hash);
    kira_vkpipe_write_le64(wire + 16u, entry->blob_bytes);
    kira_vkpipe_write_le32(wire + 24u, entry->queue_id);
    kira_vkpipe_write_le32(wire + 28u, entry->stage_mask);
    wire[32] = (uint8_t)entry->cost_i8;
    wire[33] = entry->valid;
    wire[34] = 0u;
    wire[35] = 0u;

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    kira_sha256_update(&ctx, entry->prev_digest, KIRA_SHA256_DIGEST_SIZE);
    kira_sha256_update(&ctx, wire, sizeof(wire));
    kira_sha256_final(&ctx, out_digest);
    kira_secure_zero(&ctx, sizeof(ctx));
}

/*
 * Contract: kira_vkpipe_digest_ring_init
 *   requires:   ring != NULL (no-op if NULL).
 *   ensures:    zero-initializes contract digest ring and sets next_seq = 1.
 *   terminates: always (O(sizeof(*ring))).
 *   effects:    zeroes *ring and sets next_seq = 1.
 */
static void kira_vkpipe_digest_ring_init(kira_vkpipe_digest_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    memset(ring, 0, sizeof(*ring));
    ring->next_seq = 1ULL;
}

/*
 * Contract: kira_vkpipe_digest_ring_push
 *   requires:   ring != NULL, valid stage_mask, cost_i8 in [0, 126].
 *   ensures:    appends a hash-chained SHA-256 pipeline transition proof record
 *               to the power-of-2 ring, wrapping cleanly and advancing next_seq.
 *   terminates: always (O(1)).
 *   effects:    mutates ring->entries[write_idx], last_digest, write_idx, valid_count, next_seq.
 */
static kira_vkpipe_status_t kira_vkpipe_digest_ring_push(
    kira_vkpipe_digest_ring_t *ring,
    uint32_t stage_mask,
    uint64_t state_hash,
    uint64_t blob_bytes,
    int8_t cost_i8) {
    if (ring == NULL || cost_i8 < 0 || cost_i8 >= 127 ||
        ring->next_seq == 0ULL || ring->next_seq == UINT64_MAX) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    const uint32_t qid = kira_vkpipe_stage_queue_id(stage_mask);
    if (qid >= KIRA_VKPIPE_QUEUE_COUNT) {
        return KIRA_VKPIPE_ERR_INVALID_ARG;
    }
    const uint32_t slot = ring->write_idx & KIRA_VKPIPE_DIGEST_RING_MASK;
    kira_vkpipe_digest_entry_t *e = &ring->entries[slot];
    memset(e, 0, sizeof(*e));
    e->seq = ring->next_seq++;
    e->state_hash = state_hash;
    e->blob_bytes = blob_bytes;
    e->queue_id = qid;
    e->stage_mask = stage_mask;
    e->cost_i8 = cost_i8;
    e->valid = 1u;
    memcpy(e->prev_digest, ring->last_digest, KIRA_SHA256_DIGEST_SIZE);
    kira_vkpipe_digest_entry_hash(e, e->digest);
    memcpy(ring->last_digest, e->digest, KIRA_SHA256_DIGEST_SIZE);

    ring->write_idx = (slot + 1u) & KIRA_VKPIPE_DIGEST_RING_MASK;
    if (ring->valid_count < KIRA_VKPIPE_DIGEST_RING_CAP) {
        ring->valid_count++;
    }
    return KIRA_VKPIPE_OK;
}

/*
 * Contract: kira_vkpipe_digest_ring_verify
 *   requires:   none (fail-closed false on NULL or corrupted metadata).
 *   ensures:    verifies strictly monotonic non-zero seq without wraparound,
 *               contiguous prev_digest chaining, and constant-time SHA-256
 *               equality across all valid entries and ring->last_digest.
 *   terminates: always (bounded by KIRA_VKPIPE_DIGEST_RING_CAP).
 *   effects:    none (pure).
 */
static bool kira_vkpipe_digest_ring_verify(const kira_vkpipe_digest_ring_t *ring) {
    if (ring == NULL || ring->valid_count > KIRA_VKPIPE_DIGEST_RING_CAP ||
        ring->write_idx >= KIRA_VKPIPE_DIGEST_RING_CAP) {
        return false;
    }
    if (ring->valid_count == 0u) {
        return ring->next_seq == 1ULL;
    }
    const uint32_t start = (ring->write_idx + KIRA_VKPIPE_DIGEST_RING_CAP -
                            ring->valid_count) & KIRA_VKPIPE_DIGEST_RING_MASK;
    uint8_t computed[KIRA_SHA256_DIGEST_SIZE];
    uint64_t prev_seq = 0ULL;

    for (uint32_t i = 0u; i < ring->valid_count; ++i) {
        const uint32_t idx = (start + i) & KIRA_VKPIPE_DIGEST_RING_MASK;
        const kira_vkpipe_digest_entry_t *e = &ring->entries[idx];
        if (e->valid != 1u || e->seq == 0ULL || e->cost_i8 < 0 || e->cost_i8 >= 127 ||
            e->queue_id >= KIRA_VKPIPE_QUEUE_COUNT ||
            kira_vkpipe_stage_queue_id(e->stage_mask) != e->queue_id) {
            kira_secure_zero(computed, sizeof(computed));
            return false;
        }
        if (i > 0u) {
            if (prev_seq == UINT64_MAX || e->seq != prev_seq + 1ULL) {
                kira_secure_zero(computed, sizeof(computed));
                return false;
            }
            const uint32_t prev_idx = (idx + KIRA_VKPIPE_DIGEST_RING_CAP - 1u) &
                                      KIRA_VKPIPE_DIGEST_RING_MASK;
            if (kira_ct_memcmp(e->prev_digest, ring->entries[prev_idx].digest,
                               KIRA_SHA256_DIGEST_SIZE) != 0) {
                kira_secure_zero(computed, sizeof(computed));
                return false;
            }
        }
        kira_vkpipe_digest_entry_hash(e, computed);
        if (kira_ct_memcmp(computed, e->digest, KIRA_SHA256_DIGEST_SIZE) != 0) {
            kira_secure_zero(computed, sizeof(computed));
            return false;
        }
        prev_seq = e->seq;
    }
    kira_secure_zero(computed, sizeof(computed));
    if (prev_seq == UINT64_MAX || ring->next_seq != prev_seq + 1ULL) {
        return false;
    }
    const uint32_t last_idx = (ring->write_idx + KIRA_VKPIPE_DIGEST_RING_CAP - 1u) &
                              KIRA_VKPIPE_DIGEST_RING_MASK;
    return kira_ct_memcmp(ring->entries[last_idx].digest,
                          ring->last_digest, KIRA_SHA256_DIGEST_SIZE) == 0;
}

/* --------------------------------------------------------------------------
 * Deterministic Bounded Replay / Fuzz Record Validation Helper
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_vkpipe_replay_fuzz_records
 *   requires:   dst != NULL (initialized slab store).
 *   ensures:    replays deterministic bounded corrupted pipeline cache header,
 *               record-size overflow/truncation, >4 MiB range-check (no 4 MiB
 *               cap), and HMAC-bitflip vectors against dst; returns true iff
 *               every malformed vector fails closed and valid >4 MiB range
 *               checks succeed.
 *   terminates: always (bounded fixed vector table, zero unbounded loops).
 *   effects:    reads/validates against dst without mutating caller data on
 *               rejected deserialization paths.
 */
static bool kira_vkpipe_replay_fuzz_records(kira_vkpipe_slab_store_t *dst) {
    if (dst == NULL) {
        return false;
    }

    const size_t min_frame = KIRA_VKPIPE_HEADER_SIZE +
                             KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    const size_t buf_cap = min_frame + KIRA_VKPIPE_V2_RECORD_HDR_SIZE + 8u;
    uint8_t frame[KIRA_VKPIPE_HEADER_SIZE +
                  KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE +
                  KIRA_VKPIPE_V2_RECORD_HDR_SIZE + 8u];
    memset(frame, 0, sizeof(frame));

    if (kira_vkpipe_hdr_build(frame,
                              dst->header.vendor_id,
                              dst->header.device_id,
                              dst->header.pipeline_cache_uuid) != KIRA_VKPIPE_OK) {
        return false;
    }

    /* Base V2 payload header: magic, ver, count=1, reserved=0. */
    uint8_t *phdr = frame + KIRA_VKPIPE_HEADER_SIZE;
    kira_vkpipe_write_le32(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    kira_vkpipe_write_le32(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER_V2);
    kira_vkpipe_write_le32(phdr + 8u, 1u);
    kira_vkpipe_write_le32(phdr + 12u, 0u);

    /* Base V2 record header: key(32), stage(4), size(4), blob_sha256(32). */
    uint8_t *rhdr = phdr + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
    kira_vkpipe_write_le32(rhdr + 32u, KIRA_VKPIPE_STAGE_VERTEX);
    kira_vkpipe_write_le32(rhdr + 36u, 8u);

    size_t loaded = 0u;
    kira_vkpipe_header_t parsed_hdr;

    /* 1. Truncated Khronos header, NULL input, and invalid header size/version
     *    must fail closed. */
    if (kira_vkpipe_hdr_parse(frame, KIRA_VKPIPE_HEADER_SIZE - 1u, &parsed_hdr) !=
            KIRA_VKPIPE_ERR_TRUNCATED ||
        kira_vkpipe_hdr_parse(NULL, KIRA_VKPIPE_HEADER_SIZE, &parsed_hdr) !=
            KIRA_VKPIPE_ERR_INVALID_ARG) {
        return false;
    }

    uint8_t bad_hdr[KIRA_VKPIPE_HEADER_SIZE];
    memcpy(bad_hdr, frame, sizeof(bad_hdr));
    kira_vkpipe_write_le32(bad_hdr + 0u, KIRA_VKPIPE_HEADER_SIZE + 4u);
    if (kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed_hdr) !=
        KIRA_VKPIPE_ERR_BAD_HEADER_SIZE) {
        return false;
    }
    memcpy(bad_hdr, frame, sizeof(bad_hdr));
    kira_vkpipe_write_le32(bad_hdr + 4u, KIRA_VKPIPE_HEADER_VERSION_ONE + 1u);
    if (kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed_hdr) !=
        KIRA_VKPIPE_ERR_BAD_HEADER_VER) {
        return false;
    }

    /* 2. Deterministic replay/fuzz mutations of magic, version, count, reserved,
     *    record size, truncation, stage mask, and HMAC tag bytes. */
    uint8_t work[sizeof(frame)];
    for (uint32_t v = 0u; v < 11u; ++v) {
        memcpy(work, frame, sizeof(frame));
        uint8_t *wp = work + KIRA_VKPIPE_HEADER_SIZE;
        uint8_t *wr = wp + KIRA_VKPIPE_V2_PAYLOAD_HDR_SIZE;
        size_t test_len = buf_cap;
        loaded = 99u;
        switch (v) {
            case 0u:
                kira_vkpipe_write_le32(wp + 0u, KIRA_VKPIPE_BLOB_MAGIC ^ 0xFFu);
                break;
            case 1u:
                kira_vkpipe_write_le32(wp + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER_V2 + 99u);
                break;
            case 2u:
                kira_vkpipe_write_le32(wp + 8u, UINT32_MAX);
                break;
            case 3u:
                kira_vkpipe_write_le32(wp + 12u, 1u);
                break;
            case 4u:
                test_len = min_frame + KIRA_VKPIPE_V2_RECORD_HDR_SIZE - 1u;
                break;
            case 5u:
                kira_vkpipe_write_le32(wr + 36u, UINT32_MAX);
                break;
            case 6u:
                kira_vkpipe_write_le32(wr + 36u, (uint32_t)(6u * 1024u * 1024u));
                break;
            case 7u:
                wp[16u] ^= 0xA5u;
                break;
            case 8u:
                test_len = min_frame - 1u;
                break;
            case 9u:
                kira_vkpipe_write_le32(
                    wr + 32u,
                    KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_MESH);
                break;
            case 10u:
            default:
                kira_vkpipe_write_le32(wr + 32u, 0u);
                break;
        }
        if (kira_vkpipe_slab_deserialize(dst, work, test_len, true, &loaded) ==
                KIRA_VKPIPE_OK ||
            loaded != 0u) {
            return false;
        }
    }

    /* 3. Stage-family validation must reject zero, unknown, and mixed families. */
    if (!kira_vkpipe_stage_mask_valid(KIRA_VKPIPE_STAGE_VERTEX |
                                      KIRA_VKPIPE_STAGE_FRAGMENT) ||
        !kira_vkpipe_stage_mask_valid(KIRA_VKPIPE_STAGE_COMPUTE) ||
        kira_vkpipe_stage_mask_valid(0u) ||
        kira_vkpipe_stage_mask_valid(UINT32_C(1) << 31) ||
        kira_vkpipe_stage_mask_valid(KIRA_VKPIPE_STAGE_VERTEX |
                                     KIRA_VKPIPE_STAGE_MESH) ||
        kira_vkpipe_stage_mask_valid(KIRA_VKPIPE_STAGE_VERTEX |
                                     KIRA_VKPIPE_STAGE_COMPUTE)) {
        return false;
    }

    /* 4. Overflow-safe range and 2 MiB HugePage arena bound validation must
     *    allow >4 MiB records (no 4 MiB cap) and reject wraparound or invalid
     *    buffer descriptors. */
    const size_t six_mib = 6u * 1024u * 1024u;
    kira_huge_buf_t empty_buf = { 0 };
    if (!kira_vkpipe_range_valid(min_frame, six_mib, min_frame + six_mib) ||
        kira_vkpipe_range_valid(min_frame, six_mib, min_frame + six_mib - 1u) ||
        kira_vkpipe_range_valid(SIZE_MAX - 15u, 32u, SIZE_MAX) ||
        kira_huge_align_up(SIZE_MAX, KIRA_HUGEPAGE_SIZE) != 0u ||
        kira_huge_truss_buf_valid(&empty_buf, KIRA_HUGEPAGE_SIZE)) {
        return false;
    }

    return true;
}

/* --------------------------------------------------------------------------
 * Relocation Stream & SHA-256 Integrity Verification (0-float INT8 LSM Gate)
 * -------------------------------------------------------------------------- */

#define KIRA_VK_RELOC_BLOCK_HDR_SIZE 8u /* VirtualAddress(4) + SizeOfBlock(4) */

typedef struct kira_reloc_proof {
    uint8_t  img_sha256[KIRA_SHA256_DIGEST_SIZE];
    uint8_t  reloc_sha256[KIRA_SHA256_DIGEST_SIZE];
    uint64_t img_len;
    uint64_t reloc_len;
    uint64_t block_count;
    uint64_t entry_count;
    int8_t   lsm_score_i8;
    uint8_t  verified;
    uint8_t  reserved[6];
} kira_reloc_proof_t;

/*
 * Contract: kira_vk_verify_reloc_stream
 *   requires:   img != NULL && img_len > 0 && reloc != NULL &&
 *               expected_sha256 != NULL && out_proof != NULL.
 *   ensures:    never bypasses integrity checking on zero checksums; verifies
 *               SizeOfBlock >= 8 and SizeOfBlock <= remaining before every
 *               subtraction with 64-bit bounds checks and no artificial 4 MiB
 *               cap; validates full SHA-256 of img against expected_sha256 in
 *               constant time; enforces 0-float INT8 LSM guard with
 *               lsm_threshold_i8 in [0..126] (127 or negative fails closed);
 *               writes replayable kira_reloc_proof_t and returns 0 on pass or
 *               a negative errno-style status on failure.
 *   terminates: always, in O(img_len + reloc_len) steps.
 *   effects:    writes *out_proof; zeroes *out_proof on failure.
 */
int kira_vk_verify_reloc_stream(const uint8_t *img,
                                size_t img_len,
                                const uint8_t *reloc,
                                size_t reloc_len,
                                const uint8_t expected_sha256[32],
                                int8_t lsm_threshold_i8,
                                kira_reloc_proof_t *out_proof) {
    if (out_proof != NULL) {
        memset(out_proof, 0, sizeof(*out_proof));
        out_proof->lsm_score_i8 = 127;
    }
    if (img == NULL || img_len == 0u || reloc == NULL ||
        expected_sha256 == NULL || out_proof == NULL) {
        return -EINVAL;
    }

    /* Fail-closed 0-float INT8 LSM threshold check: valid domain is [0..126]. */
    if (lsm_threshold_i8 < 0 || lsm_threshold_i8 >= 127) {
        return -EPERM;
    }

    /* Always verify full SHA-256 against expected_sha256 (no zero-sum bypass). */
    uint8_t img_digest[KIRA_SHA256_DIGEST_SIZE];
    uint8_t reloc_digest[KIRA_SHA256_DIGEST_SIZE];
    kira_vkpipe_blob_sha256(img, img_len, img_digest);
    if (kira_ct_memcmp(img_digest, expected_sha256, KIRA_SHA256_DIGEST_SIZE) != 0) {
        kira_vkpipe_wipe(img_digest, sizeof(img_digest));
        return -EBADMSG;
    }

    /* Parse relocation stream with strict underflow-safe block framing. */
    size_t offset = 0u;
    size_t remaining = reloc_len;
    uint64_t block_count = 0u;
    uint64_t entry_count = 0u;
    uint64_t img_len64 = (uint64_t)img_len;

    while (remaining > 0u) {
        if (remaining < KIRA_VK_RELOC_BLOCK_HDR_SIZE) {
            kira_vkpipe_wipe(img_digest, sizeof(img_digest));
            return -EBADMSG;
        }
        uint32_t page_rva = kira_vkpipe_read_le32(reloc + offset + 0u);
        uint32_t size_of_block = kira_vkpipe_read_le32(reloc + offset + 4u);

        if (size_of_block < KIRA_VK_RELOC_BLOCK_HDR_SIZE ||
            (size_t)size_of_block > remaining) {
            kira_vkpipe_wipe(img_digest, sizeof(img_digest));
            return -EBADMSG;
        }
        size_t payload_bytes = (size_t)size_of_block - KIRA_VK_RELOC_BLOCK_HDR_SIZE;
        if ((payload_bytes & 1u) != 0u) {
            kira_vkpipe_wipe(img_digest, sizeof(img_digest));
            return -EBADMSG;
        }

        size_t n_entries = payload_bytes / 2u;
        const uint8_t *entries = reloc + offset + KIRA_VK_RELOC_BLOCK_HDR_SIZE;
        for (size_t i = 0u; i < n_entries; ++i) {
            uint16_t raw = (uint16_t)((uint16_t)entries[i * 2u] |
                                      ((uint16_t)entries[i * 2u + 1u] << 8));
            uint16_t rtype = (uint16_t)(raw >> 12);
            uint16_t roff = (uint16_t)(raw & 0x0FFFu);
            if (rtype != 0u) {
                uint64_t rva64 = (uint64_t)page_rva;
                uint64_t off64 = (uint64_t)roff;
                if (rva64 > img_len64 || off64 >= (img_len64 - rva64)) {
                    kira_vkpipe_wipe(img_digest, sizeof(img_digest));
                    return -ERANGE;
                }
                if (entry_count < UINT64_MAX) {
                    entry_count += 1u;
                } else {
                    kira_vkpipe_wipe(img_digest, sizeof(img_digest));
                    return -EOVERFLOW;
                }
            }
        }

        if (block_count < UINT64_MAX) {
            block_count += 1u;
        } else {
            kira_vkpipe_wipe(img_digest, sizeof(img_digest));
            return -EOVERFLOW;
        }

        remaining -= (size_t)size_of_block;
        offset += (size_t)size_of_block;
    }

    /* 0-float INT8 Q7 relocation-density guard in [0..126]. */
    uint64_t scaled = (entry_count <= (UINT64_MAX / 126u))
                          ? ((entry_count * 126u) / img_len64)
                          : 126u;
    int8_t score_i8 = (scaled > 126u) ? (int8_t)126 : (int8_t)scaled;
    if (score_i8 > lsm_threshold_i8) {
        kira_vkpipe_wipe(img_digest, sizeof(img_digest));
        return -EPERM;
    }

    kira_vkpipe_blob_sha256(reloc, reloc_len, reloc_digest);
    memcpy(out_proof->img_sha256, img_digest, KIRA_SHA256_DIGEST_SIZE);
    memcpy(out_proof->reloc_sha256, reloc_digest, KIRA_SHA256_DIGEST_SIZE);
    out_proof->img_len = img_len64;
    out_proof->reloc_len = (uint64_t)reloc_len;
    out_proof->block_count = block_count;
    out_proof->entry_count = entry_count;
    out_proof->lsm_score_i8 = score_i8;
    out_proof->verified = 1u;
    memset(out_proof->reserved, 0, sizeof(out_proof->reserved));

    kira_vkpipe_wipe(img_digest, sizeof(img_digest));
    kira_vkpipe_wipe(reloc_digest, sizeof(reloc_digest));
    return 0;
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
 *               plus bounded record header/size/HMAC replay fuzz checks,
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
        loaded != 2u ||
        !kira_vkpipe_slab_contains(&dst, k1) ||
        !kira_vkpipe_slab_contains(&dst, k2)) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* Force mid-loop staging failure and verify prior store stays bitwise unchanged */
    kira_vkpipe_slab_store_t dst_before = dst;
    loaded = 99u;
    if (kira_vkpipe_slab_deserialize_impl(&dst, ser_buf, written, true, &loaded, 1u) !=
            KIRA_VKPIPE_ERR_NO_MEM ||
        loaded != 0u ||
        memcmp(&dst, &dst_before, sizeof(dst)) != 0 ||
        !kira_vkpipe_slab_contains(&dst, k1)) {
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

    /* Lane 7 arena checks: health, hole reuse, coalesce A/C/B, double-free,
     * corrupt prev_sz/pool_tag fail-closed, and 6 MiB dedicated slab. */
    if (kira_vkpipe_slab_health_i8(store.slab_head) == 127 ||
        kira_vkpipe_slab_health_i8(dst.slab_head) == 127) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* 1. Hole reuse: pin 1 block, churn alloc/free stays in 1 slab. */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        void *p_pin = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *p_hole = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        if (p_pin == NULL || p_hole == NULL || l7 == NULL || l7->next != NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        kira_vkpipe_arena_release_bytes(&l7, p_hole, 4096u);
        for (size_t i = 0u; i < 64u; ++i) {
            void *p = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
            if (p == NULL || l7 == NULL || l7->next != NULL) {
                kira_vkpipe_arena_destroy(&l7);
                kira_vkpipe_slab_destroy(&dst);
                kira_vkpipe_slab_destroy(&store);
                return KIRA_VKPIPE_ERR_CORRUPT_DATA;
            }
            kira_vkpipe_arena_release_bytes(&l7, p, 4096u);
        }
        if (kira_vkpipe_slab_health_i8(l7) == 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        kira_vkpipe_arena_release_bytes(&l7, p_pin, 4096u);
        kira_vkpipe_arena_destroy(&l7);
    }

    /* 2. Coalesce A/C/B: free A, free C, then free B merges into A+B+C hole. */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        void *pa = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *pb = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *pc = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *pd = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        if (pa == NULL || pb == NULL || pc == NULL || pd == NULL ||
            l7 == NULL || l7->next != NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        kira_vkpipe_arena_release_bytes(&l7, pa, 4096u);
        kira_vkpipe_arena_release_bytes(&l7, pc, 4096u);
        kira_vkpipe_arena_release_bytes(&l7, pb, 4096u);
        if (kira_vkpipe_slab_health_i8(l7) == 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        void *pmerged = kira_vkpipe_arena_alloc_bytes(&l7, 12288u);
        if (pmerged != pa || l7->next != NULL ||
            kira_vkpipe_slab_health_i8(l7) == 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        kira_vkpipe_arena_release_bytes(&l7, pmerged, 12288u);
        kira_vkpipe_arena_release_bytes(&l7, pd, 4096u);
        kira_vkpipe_arena_destroy(&l7);
    }

    /* 3. Double-free fail-closed: live_bytes unchanged and health == 127. */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        void *p_pin = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *p_df = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        if (p_pin == NULL || p_df == NULL || l7 == NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        kira_vkpipe_arena_release_bytes(&l7, p_df, 4096u);
        size_t live_after_first = l7->live_bytes;
        kira_vkpipe_arena_release_bytes(&l7, p_df, 4096u);
        if (l7->live_bytes != live_after_first ||
            kira_vkpipe_slab_health_i8(l7) != 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        kira_vkpipe_arena_destroy(&l7);
    }

    /* 4a. Corrupt prev_sz fail-closed + health == 127. */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        void *p1 = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *p2 = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        if (p1 == NULL || p2 == NULL || l7 == NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        size_t live_before = l7->live_bytes;
        kira_vkpipe_blk_hdr_t *h2 = ((kira_vkpipe_blk_hdr_t *)p2) - 1;
        h2->prev_sz ^= 32u;
        kira_vkpipe_arena_release_bytes(&l7, p2, 4096u);
        if (l7->live_bytes != live_before ||
            l7->corrupt == 0u ||
            kira_vkpipe_slab_health_i8(l7) != 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        kira_vkpipe_arena_destroy(&l7);
    }

    /* 4b. Corrupt pool_tag fail-closed + health == 127. */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        void *p1 = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        void *p2 = kira_vkpipe_arena_alloc_bytes(&l7, 4096u);
        if (p1 == NULL || p2 == NULL || l7 == NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        size_t live_before = l7->live_bytes;
        kira_vkpipe_blk_hdr_t *h2 = ((kira_vkpipe_blk_hdr_t *)p2) - 1;
        h2->pool_tag ^= 0x5A5A5A5Au;
        kira_vkpipe_arena_release_bytes(&l7, p2, 4096u);
        if (l7->live_bytes != live_before ||
            l7->corrupt == 0u ||
            kira_vkpipe_slab_health_i8(l7) != 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
        kira_vkpipe_arena_destroy(&l7);
    }

    /* 5. 6 MiB block alloc/release via dedicated >2 MiB slab (no 4 MiB cap). */
    {
        kira_vkpipe_slab_t *l7 = NULL;
        const size_t six_mib = 6u * 1024u * 1024u;
        void *p_big = kira_vkpipe_arena_alloc_bytes(&l7, six_mib);
        if (p_big == NULL || l7 == NULL ||
            l7->capacity <= KIRA_HUGEPAGE_SIZE ||
            kira_vkpipe_slab_health_i8(l7) == 127) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        kira_vkpipe_arena_release_bytes(&l7, p_big, six_mib);
        if (l7 != NULL) {
            kira_vkpipe_arena_destroy(&l7);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    /* 6. Per-family atomic stage masks, 0-float INT8 transition cost guard,
     *    and hash-chained SHA-256 contract digest ring. */
    {
        kira_vkpipe_queue_masks_t qm;
        kira_vkpipe_queue_masks_init(&qm);
        uint64_t gs = 0u, gc = 0u, cs = 0u, cc = 0u, rs = 0u, rc = 0u;
        if (!kira_vkpipe_queue_masks_record(&qm, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_FRAGMENT) ||
            !kira_vkpipe_queue_masks_record(&qm, KIRA_VKPIPE_STAGE_COMPUTE) ||
            kira_vkpipe_queue_masks_record(&qm, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_COMPUTE) ||
            !kira_vkpipe_queue_masks_snapshot(&qm, 0u, &gs, &gc) ||
            !kira_vkpipe_queue_masks_snapshot(&qm, 1u, &cs, &cc) ||
            !kira_vkpipe_queue_masks_snapshot(&qm, 2u, &rs, &rc) ||
            gc != 1u || cc != 1u || rc != 0u || rs != 0u ||
            (gs & KIRA_VKPIPE_STAGE_VERTEX) == 0u ||
            (cs & KIRA_VKPIPE_STAGE_COMPUTE) == 0u) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }

        const int8_t c_small = kira_vkpipe_transition_cost_i8(KIRA_VKPIPE_STAGE_VERTEX, 4096u, false);
        const int8_t c_big   = kira_vkpipe_transition_cost_i8(KIRA_VKPIPE_STAGE_COMPUTE,
                                                              (uint64_t)8u * 1024u * 1024u, true);
        if (kira_vkpipe_transition_cost_i8(0u, 4096u, false) != 127 ||
            kira_vkpipe_transition_cost_i8(KIRA_VKPIPE_STAGE_VERTEX, 0u, false) != 127 ||
            c_small < 0 || c_big >= 127 || c_small >= c_big) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }

        kira_huge_buf_t ring_buf = { 0 };
        if (!kira_huge_alloc(sizeof(kira_vkpipe_digest_ring_t), true, &ring_buf) ||
            !kira_huge_truss_buf_valid(&ring_buf, sizeof(kira_vkpipe_digest_ring_t))) {
            kira_huge_free(&ring_buf);
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }
        kira_vkpipe_digest_ring_t *ring = (kira_vkpipe_digest_ring_t *)ring_buf.ptr;
        kira_vkpipe_digest_ring_init(ring);
        for (uint32_t i = 0u; i < KIRA_VKPIPE_DIGEST_RING_CAP + 5u; ++i) {
            const uint32_t sm = (i & 1u) ? KIRA_VKPIPE_STAGE_COMPUTE : KIRA_VKPIPE_STAGE_VERTEX;
            const int8_t c = kira_vkpipe_transition_cost_i8(sm, 4096u + (uint64_t)i * 64u, (i & 2u) != 0u);
            if (kira_vkpipe_digest_ring_push(ring, sm, state_hash + i, 4096u + (uint64_t)i * 64u, c) !=
                KIRA_VKPIPE_OK) {
                kira_huge_free(&ring_buf);
                kira_vkpipe_slab_destroy(&dst);
                kira_vkpipe_slab_destroy(&store);
                return KIRA_VKPIPE_ERR_CORRUPT_DATA;
            }
        }
        bool ring_ok = (ring->valid_count == KIRA_VKPIPE_DIGEST_RING_CAP &&
                        kira_vkpipe_digest_ring_verify(ring));
        if (ring_ok) {
            ring->entries[2].cost_i8 ^= 1;
            ring_ok = !kira_vkpipe_digest_ring_verify(ring);
            ring->entries[2].cost_i8 ^= 1;
            if (ring_ok) {
                ring_ok = kira_vkpipe_digest_ring_verify(ring);
            }
        }
        if (ring_ok) {
            uint64_t saved_next = ring->next_seq;
            ring->next_seq = UINT64_MAX;
            ring_ok = (kira_vkpipe_digest_ring_push(
                           ring, KIRA_VKPIPE_STAGE_VERTEX, state_hash, 4096u, 10) ==
                       KIRA_VKPIPE_ERR_INVALID_ARG);
            ring->next_seq = saved_next;
        }
        if (ring_ok) {
            uint8_t bad_hdr[KIRA_VKPIPE_HEADER_SIZE] = { 0 };
            kira_vkpipe_header_t parsed_hdr;
            kira_vkpipe_write_le32(bad_hdr + 0u, KIRA_VKPIPE_HEADER_SIZE - 4u);
            kira_vkpipe_write_le32(bad_hdr + 4u, KIRA_VKPIPE_HEADER_VERSION_ONE);
            ring_ok = (kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed_hdr) ==
                       KIRA_VKPIPE_ERR_BAD_HEADER_SIZE);
            kira_vkpipe_write_le32(bad_hdr + 0u, KIRA_VKPIPE_HEADER_SIZE);
            kira_vkpipe_write_le32(bad_hdr + 4u, KIRA_VKPIPE_HEADER_VERSION_ONE + 1u);
            if (ring_ok) {
                ring_ok = (kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed_hdr) ==
                           KIRA_VKPIPE_ERR_BAD_HEADER_VER);
            }
            if (ring_ok) {
                ring_ok = (kira_vkpipe_slab_deserialize(&dst, NULL, written, true, &loaded) ==
                           KIRA_VKPIPE_ERR_INVALID_ARG);
            }
        }
        kira_huge_free(&ring_buf);
        if (!ring_ok) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    /* 7. Deterministic bounded replay/fuzz record header, size, >4 MiB range,
     *    and HMAC boundary checks. */
    if (!kira_vkpipe_replay_fuzz_records(&dst)) {
        kira_vkpipe_slab_destroy(&dst);
        kira_vkpipe_slab_destroy(&store);
        return KIRA_VKPIPE_ERR_CORRUPT_DATA;
    }

    /* 8. V3 persistent-key round-trip, wrong-key, wrong-driver_epoch, and
     *    V2/V3 downgrade rejection checks. */
    {
        uint8_t persist_key[KIRA_VKPIPE_V3_MIN_KEY_LEN];
        uint8_t wrong_key[KIRA_VKPIPE_V3_MIN_KEY_LEN];
        for (size_t i = 0u; i < sizeof(persist_key); ++i) {
            persist_key[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 13u));
            wrong_key[i]   = persist_key[i];
        }
        wrong_key[0] ^= 0x01u;

        const uint64_t epoch = UINT64_C(0x0000000200010007);
        const kira_vkpipe_key_ctx_t kctx = {
            .key = persist_key,
            .key_len = sizeof(persist_key),
            .driver_epoch = epoch
        };
        const kira_vkpipe_key_ctx_t kctx_bad_key = {
            .key = wrong_key,
            .key_len = sizeof(wrong_key),
            .driver_epoch = epoch
        };
        const kira_vkpipe_key_ctx_t kctx_bad_epoch = {
            .key = persist_key,
            .key_len = sizeof(persist_key),
            .driver_epoch = epoch + 1u
        };
        const kira_vkpipe_key_ctx_t kctx_short = {
            .key = persist_key,
            .key_len = KIRA_VKPIPE_V3_MIN_KEY_LEN - 1u,
            .driver_epoch = epoch
        };
        const kira_vkpipe_key_ctx_t kctx_null_key = {
            .key = NULL,
            .key_len = KIRA_VKPIPE_V3_MIN_KEY_LEN,
            .driver_epoch = epoch
        };

        size_t v3_need = kira_vkpipe_slab_serialized_size_v3(&store);
        size_t v2_need = kira_vkpipe_slab_serialized_size(&store);
        size_t buf_need = (v3_need > v2_need) ? v3_need : v2_need;
        kira_huge_buf_t v3_buf = { 0 };
        kira_huge_buf_t v2_buf = { 0 };
        if (v3_need == 0u || v2_need == 0u ||
            !kira_huge_alloc(buf_need, true, &v3_buf) ||
            !kira_huge_truss_buf_valid(&v3_buf, buf_need) ||
            !kira_huge_alloc(v2_need, true, &v2_buf) ||
            !kira_huge_truss_buf_valid(&v2_buf, v2_need)) {
            kira_huge_free(&v3_buf);
            kira_huge_free(&v2_buf);
            kira_vkpipe_wipe(persist_key, sizeof(persist_key));
            kira_vkpipe_wipe(wrong_key, sizeof(wrong_key));
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_NO_MEM;
        }

        size_t v3_written = 0u;
        size_t v2_written = 0u;
        size_t v3_loaded = 0u;
        size_t dst_entries_before = dst.entry_count;
        size_t dst_bytes_before = dst.used_bytes;
        bool v3_ok = kira_vkpipe_slab_list_healthy(store.slab_head);
        if (v3_ok && store.slab_head != NULL) {
            uint32_t saved_corrupt = store.slab_head->corrupt;
            store.slab_head->corrupt = 1u;
            v3_ok = !kira_vkpipe_slab_list_healthy(store.slab_head);
            store.slab_head->corrupt = saved_corrupt;
        }

        /* Reject NULL/short key on serialize and deserialize (no ephemeral fallback). */
        v3_ok = v3_ok && (kira_vkpipe_slab_serialize_v3(&store, NULL, (uint8_t *)v3_buf.ptr, buf_need, &v3_written) == KIRA_VKPIPE_ERR_INVALID_ARG);
        v3_ok = v3_ok && (kira_vkpipe_slab_serialize_v3(&store, &kctx_null_key, (uint8_t *)v3_buf.ptr, buf_need, &v3_written) == KIRA_VKPIPE_ERR_INVALID_ARG);
        v3_ok = v3_ok && (kira_vkpipe_slab_serialize_v3(&store, &kctx_short, (uint8_t *)v3_buf.ptr, buf_need, &v3_written) == KIRA_VKPIPE_ERR_INVALID_ARG);

        /* Valid V3 serialize + round-trip deserialize. */
        v3_ok = v3_ok && (kira_vkpipe_slab_serialize_v3(&store, &kctx, (uint8_t *)v3_buf.ptr, buf_need, &v3_written) == KIRA_VKPIPE_OK);
        v3_ok = v3_ok && (v3_written == v3_need);

        if (v3_ok) {
            v3_ok = (kira_vkpipe_slab_deserialize_v3(&dst, NULL, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_INVALID_ARG);
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx_null_key, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_INVALID_ARG);
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx_short, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_INVALID_ARG);
            /* Wrong-key and wrong-driver_epoch rejections. */
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx_bad_key, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_CHECKSUM);
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx_bad_epoch, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_EPOCH_MISMATCH);
            /* V3 -> V2 downgrade rejection. */
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize(&dst, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_CORRUPT_DATA);
            /* V2 -> V3 downgrade rejection. */
            v3_ok = v3_ok && (kira_vkpipe_slab_serialize(&store, (uint8_t *)v2_buf.ptr, v2_need, &v2_written) == KIRA_VKPIPE_OK);
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx, (const uint8_t *)v2_buf.ptr, v2_written, true, &v3_loaded) == KIRA_VKPIPE_ERR_CORRUPT_DATA);
            /* Verify failed V3/V2 attempts left dst unchanged before valid commit. */
            v3_ok = v3_ok && (dst.entry_count == dst_entries_before) && (dst.used_bytes == dst_bytes_before);
            /* Valid round-trip commit. */
            v3_ok = v3_ok && (kira_vkpipe_slab_deserialize_v3(&dst, &kctx, (const uint8_t *)v3_buf.ptr, v3_written, true, &v3_loaded) == KIRA_VKPIPE_OK);
            v3_ok = v3_ok && (v3_loaded == store.entry_count);
            v3_ok = v3_ok && kira_vkpipe_slab_list_healthy(dst.slab_head);

            /* 9. Sharded epoch table: power-of-2 guard, swap, epoch mismatch, rollback, INT8 pressure. */
            kira_vkpipe_shard_table_t stbl;
            memset(&stbl, 0, sizeof(stbl));
            v3_ok = v3_ok && (kira_vkpipe_shard_table_init(
                &stbl, store.header.vendor_id, store.header.device_id,
                store.header.pipeline_cache_uuid, 3u, 8u, 65536u, epoch) == KIRA_VKPIPE_ERR_INVALID_ARG);
            if (v3_ok && kira_vkpipe_shard_table_init(
                    &stbl, store.header.vendor_id, store.header.device_id,
                    store.header.pipeline_cache_uuid, 4u, 8u, 65536u, epoch) == KIRA_VKPIPE_OK) {
                uint8_t s_key[KIRA_SHA256_DIGEST_SIZE];
                uint8_t s_blob[4] = { 0x11u, 0x22u, 0x33u, 0x44u };
                uint8_t s_out[4] = { 0u };
                size_t s_out_sz = 0u;
                uint32_t s_stage = 0u;
                size_t s_loaded = 0u;
                kira_vkpipe_make_key256("shard", 5u, KIRA_VKPIPE_STAGE_COMPUTE, 1u, s_key);
                size_t s_idx = kira_vkpipe_shard_route(&stbl, s_key);

                v3_ok = v3_ok && (kira_vkpipe_shard_put(&stbl, s_key, KIRA_VKPIPE_STAGE_COMPUTE, s_blob, sizeof(s_blob)) == KIRA_VKPIPE_OK);
                v3_ok = v3_ok && (kira_vkpipe_shard_get(&stbl, s_key, s_out, sizeof(s_out), &s_out_sz, &s_stage) == KIRA_VKPIPE_OK);
                v3_ok = v3_ok && (s_out_sz == sizeof(s_blob)) && (memcmp(s_out, s_blob, sizeof(s_blob)) == 0);
                v3_ok = v3_ok && (kira_vkpipe_shard_swap_v3(&stbl, s_idx, &kctx_bad_epoch, (const uint8_t *)v3_buf.ptr, v3_written, true, &s_loaded) == KIRA_VKPIPE_ERR_EPOCH_MISMATCH);
                v3_ok = v3_ok && (kira_vkpipe_shard_swap_v3(&stbl, s_idx, &kctx, (const uint8_t *)v3_buf.ptr, v3_written, true, &s_loaded) == KIRA_VKPIPE_OK);
                v3_ok = v3_ok && (kira_vkpipe_shard_rollback(&stbl, s_idx) == KIRA_VKPIPE_OK);
                v3_ok = v3_ok && (kira_vkpipe_shard_get(&stbl, s_key, s_out, sizeof(s_out), &s_out_sz, &s_stage) == KIRA_VKPIPE_OK);
                v3_ok = v3_ok && (kira_vkpipe_shard_pressure_i8(&stbl) < 127);
                kira_vkpipe_shard_table_destroy(&stbl);
            } else {
                v3_ok = false;
            }
        }

        kira_huge_free(&v3_buf);
        kira_huge_free(&v2_buf);
        kira_vkpipe_wipe(persist_key, sizeof(persist_key));
        kira_vkpipe_wipe(wrong_key, sizeof(wrong_key));
        if (!v3_ok) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    /* 10. Relocation stream verifier: SHA-256 (no zero-sum bypass),
     *     underflow-safe block framing, OOB RVA rejection, and INT8 LSM gate. */
    {
        uint8_t img[64];
        for (size_t i = 0u; i < sizeof(img); ++i) {
            img[i] = (uint8_t)(0x3Cu + i);
        }
        uint8_t expected[KIRA_SHA256_DIGEST_SIZE];
        uint8_t zero_sha[KIRA_SHA256_DIGEST_SIZE];
        memset(zero_sha, 0, sizeof(zero_sha));
        kira_vkpipe_blob_sha256(img, sizeof(img), expected);

        /* Valid 12-byte block: VirtualAddress=0, SizeOfBlock=12, 1 DIR64 + 1 padding entry. */
        uint8_t reloc_ok[12];
        kira_vkpipe_write_le32(reloc_ok + 0u, 0u);
        kira_vkpipe_write_le32(reloc_ok + 4u, 12u);
        reloc_ok[8]  = 0x10u; /* type=10 (DIR64), off=0x10 */
        reloc_ok[9]  = 0xA0u;
        reloc_ok[10] = 0x00u; /* type=0 (ABSOLUTE padding) */
        reloc_ok[11] = 0x00u;

        /* Malformed blocks: SizeOfBlock < 8 and SizeOfBlock > remaining. */
        uint8_t reloc_short_blk[8];
        kira_vkpipe_write_le32(reloc_short_blk + 0u, 0u);
        kira_vkpipe_write_le32(reloc_short_blk + 4u, 4u);

        uint8_t reloc_over_blk[8];
        kira_vkpipe_write_le32(reloc_over_blk + 0u, 0u);
        kira_vkpipe_write_le32(reloc_over_blk + 4u, 16u);

        /* Out-of-bounds RVA entry (page_rva=64 >= img_len=64). */
        uint8_t reloc_oob[10];
        kira_vkpipe_write_le32(reloc_oob + 0u, 64u);
        kira_vkpipe_write_le32(reloc_oob + 4u, 10u);
        reloc_oob[8] = 0x00u;
        reloc_oob[9] = 0xA0u;

        kira_reloc_proof_t pf;
        bool reloc_pass =
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_ok, sizeof(reloc_ok),
                                         expected, 64, &pf) == 0) &&
            (pf.verified == 1u) && (pf.block_count == 1u) && (pf.entry_count == 1u) &&
            (pf.lsm_score_i8 >= 0 && pf.lsm_score_i8 < 127) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_ok, sizeof(reloc_ok),
                                         zero_sha, 64, &pf) < 0) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_short_blk, sizeof(reloc_short_blk),
                                         expected, 64, &pf) < 0) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_over_blk, sizeof(reloc_over_blk),
                                         expected, 64, &pf) < 0) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_oob, sizeof(reloc_oob),
                                         expected, 64, &pf) < 0) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_ok, sizeof(reloc_ok),
                                         expected, 127, &pf) < 0) &&
            (kira_vk_verify_reloc_stream(img, sizeof(img), reloc_ok, sizeof(reloc_ok),
                                         expected, -1, &pf) < 0);

        if (!reloc_pass) {
            kira_vkpipe_slab_destroy(&dst);
            kira_vkpipe_slab_destroy(&store);
            return KIRA_VKPIPE_ERR_CORRUPT_DATA;
        }
    }

    kira_vkpipe_slab_destroy(&dst);
    kira_vkpipe_slab_destroy(&store);
    return KIRA_VKPIPE_OK;
}
