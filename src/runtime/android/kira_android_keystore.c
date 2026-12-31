#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kira_android_keystore.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

/*
 * Contract: kira_android_keystore_module
 *   requires:   non-NULL key alias/blob pointers and bounded lengths.
 *   ensures:    fail-closed key isolation with zero plaintext leakage on error.
 *   terminates: bounded slot scan.
 *   effects:    updates keystore or hugepage vault state only.
 */

/* ============================================================================
 * Volatile zeroization barrier (explicit_bzero + volatile + C11 fence)
 * ============================================================================ */

/*
 * Non-elidable zeroization of sensitive memory via explicit_bzero + volatile barrier.
 * requires:   buf != NULL implies [buf, buf + len) is writable.
 * ensures:    every byte in [buf, buf + len) is set to 0 when buf != NULL && len > 0.
 * terminates: O(len)
 * effects:    writes zeros to [buf, buf + len).
 */
void kira_aks_memzero(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(buf, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)buf;
    size_t n = len;
    while (n-- > 0U) {
        *p++ = 0U;
    }
#endif
    /* Volatile read-back barrier + C11 signal fence to defeat dead-store elimination */
    volatile const unsigned char *vp = (volatile const unsigned char *)buf;
    (void)*vp;
    atomic_signal_fence(memory_order_seq_cst);
}

/*
 * Alias for kira_aks_memzero: non-elidable zeroization of sensitive memory.
 * requires:   buf != NULL implies [buf, buf + len) is writable.
 * ensures:    every byte in [buf, buf + len) is set to 0 when buf != NULL && len > 0.
 * terminates: O(len)
 * effects:    writes zeros to [buf, buf + len).
 */
void kira_aks_zeroize(void *buf, size_t len) {
    kira_aks_memzero(buf, len);
}

/* ============================================================================
 * Internal pure-C11 SHA-256 (FIPS 180-4) and RFC 2104 HMAC-SHA256 for
 * hardware-bound key blob digests, sealed keystreams, and KeyMint chains.
 * ============================================================================ */

#define AKS_SHA256_BLOCK_LEN 64U

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[AKS_SHA256_BLOCK_LEN];
    size_t   datalen;
} aks_sha256_ctx_t;

typedef struct {
    aks_sha256_ctx_t inner;
    uint8_t          opad[AKS_SHA256_BLOCK_LEN];
} aks_hmac_sha256_ctx_t;

typedef struct {
    kira_aks_key_entry_t   *keys;
    size_t                  key_capacity;
    size_t                 *key_count;
    kira_aks_audit_entry_t *audit_log;
    size_t                  audit_capacity;
    size_t                 *audit_count;
    size_t                 *audit_head;
    uint64_t               *audit_seq;
    uint64_t               *next_handle;
    uint32_t               *boot_generation;
    uint32_t               *anti_rollback_epoch;
    bool                    deterministic_seed;
    bool                   *device_locked;
    kira_aks_boot_state_t  *verified_boot_state;
    bool                   *boot_device_locked;
    uint32_t               *os_version;
    uint32_t               *os_patchlevel;
    uint8_t                *root_attest_key;
    uint64_t               *auth_allow_count;
    uint64_t               *auth_deny_count;
} aks_store_view_t;

_Static_assert(sizeof(aks_sha256_ctx_t)      < 65536U, "aks_sha256_ctx_t >= 64 KiB");
_Static_assert(sizeof(aks_hmac_sha256_ctx_t) < 65536U, "aks_hmac_sha256_ctx_t >= 64 KiB");
_Static_assert(sizeof(aks_store_view_t)      < 65536U, "aks_store_view_t >= 64 KiB");
_Static_assert(KIRA_AKS_MAX_SEALED_KEY_LEN   >= (2U * KIRA_AKS_DIGEST_LEN),
               "KIRA_AKS_MAX_SEALED_KEY_LEN too small for 2-block HMAC seal");

static const uint32_t aks_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

/*
 * Rotate 32-bit unsigned integer right by n bits.
 * requires:   0 < n < 32
 * ensures:    returns (x >> n) | (x << (32 - n)).
 * terminates: O(1)
 * effects:    none (pure).
 */
static inline uint32_t aks_rotr32(uint32_t x, uint32_t n) {
    uint32_t shift = n & 31U;
    if (shift == 0U) {
        return x;
    }
    return (x >> shift) | (x << (32U - shift));
}

/*
 * Process one 64-byte SHA-256 compression block and zeroize message schedule.
 * requires:   ctx != NULL, block != NULL (64 readable bytes).
 * ensures:    ctx->state updated per FIPS 180-4 and local schedule w zeroized.
 * terminates: O(1) (64 fixed rounds)
 * effects:    mutates ctx->state.
 */
static void aks_sha256_transform(aks_sha256_ctx_t *ctx, const uint8_t block[64]) {
    if (ctx == NULL || block == NULL) {
        return;
    }
    uint32_t w[64];
    for (size_t i = 0; i < 16U; ++i) {
        w[i] = ((uint32_t)block[i * 4U] << 24) |
               ((uint32_t)block[i * 4U + 1U] << 16) |
               ((uint32_t)block[i * 4U + 2U] << 8) |
               ((uint32_t)block[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = aks_rotr32(w[i - 15U], 7U) ^ aks_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = aks_rotr32(w[i - 2U], 17U) ^ aks_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64U; ++i) {
        uint32_t S1 = aks_rotr32(e, 6U) ^ aks_rotr32(e, 11U) ^ aks_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + aks_sha256_k[i] + w[i];
        uint32_t S0 = aks_rotr32(a, 2U) ^ aks_rotr32(a, 13U) ^ aks_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    kira_aks_zeroize(w, sizeof(w));
}

/*
 * Initialize SHA-256 context with FIPS 180-4 IV.
 * requires:   ctx != NULL.
 * ensures:    ctx->datalen == 0, ctx->bitlen == 0, ctx->state set to standard IV.
 * terminates: O(1)
 * effects:    writes *ctx.
 */
static void aks_sha256_init(aks_sha256_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->datalen = 0U;
    ctx->bitlen = 0U;
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

/*
 * Feed len bytes into SHA-256 context.
 * requires:   ctx != NULL, len > 0 implies data != NULL.
 * ensures:    all bytes processed into ctx->data / ctx->state.
 * terminates: O(len)
 * effects:    mutates *ctx.
 */
static void aks_sha256_update(aks_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || (len > 0U && data == NULL)) {
        return;
    }
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == AKS_SHA256_BLOCK_LEN) {
            aks_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512U;
            ctx->datalen = 0U;
        }
    }
}

/*
 * Feed big-endian uint32_t into SHA-256 context.
 * requires:   ctx != NULL.
 * ensures:    4-byte big-endian encoding of v hashed into *ctx.
 * terminates: O(1)
 * effects:    mutates *ctx.
 */
static void aks_sha256_update_u32(aks_sha256_ctx_t *ctx, uint32_t v) {
    if (ctx == NULL) {
        return;
    }
    uint8_t b[4] = {
        (uint8_t)((v >> 24) & 0xFFU),
        (uint8_t)((v >> 16) & 0xFFU),
        (uint8_t)((v >> 8) & 0xFFU),
        (uint8_t)(v & 0xFFU)
    };
    aks_sha256_update(ctx, b, sizeof(b));
}

/*
 * Feed big-endian uint64_t into SHA-256 context.
 * requires:   ctx != NULL.
 * ensures:    8-byte big-endian encoding of v hashed into *ctx.
 * terminates: O(1)
 * effects:    mutates *ctx.
 */
static void aks_sha256_update_u64(aks_sha256_ctx_t *ctx, uint64_t v) {
    if (ctx == NULL) {
        return;
    }
    uint8_t b[8] = {
        (uint8_t)((v >> 56) & 0xFFU),
        (uint8_t)((v >> 48) & 0xFFU),
        (uint8_t)((v >> 40) & 0xFFU),
        (uint8_t)((v >> 32) & 0xFFU),
        (uint8_t)((v >> 24) & 0xFFU),
        (uint8_t)((v >> 16) & 0xFFU),
        (uint8_t)((v >> 8) & 0xFFU),
        (uint8_t)(v & 0xFFU)
    };
    aks_sha256_update(ctx, b, sizeof(b));
}

/*
 * Finalize SHA-256 digest, write 32-byte hash, and zeroize context.
 * requires:   ctx != NULL, hash != NULL (32 writable bytes).
 * ensures:    hash holds final SHA-256 digest and *ctx is zeroized.
 * terminates: O(1)
 * effects:    writes hash[0..31] and zeroizes *ctx.
 */
static void aks_sha256_final(aks_sha256_ctx_t *ctx, uint8_t hash[KIRA_AKS_DIGEST_LEN]) {
    if (ctx == NULL || hash == NULL) {
        if (ctx != NULL) {
            kira_aks_zeroize(ctx, sizeof(*ctx));
        }
        return;
    }
    size_t i = ctx->datalen;
    if (i >= AKS_SHA256_BLOCK_LEN) {
        i = 0U;
    }
    ctx->bitlen += (uint64_t)i * 8U;

    ctx->data[i++] = 0x80U;
    if (i > 56U) {
        while (i < AKS_SHA256_BLOCK_LEN) {
            ctx->data[i++] = 0x00U;
        }
        aks_sha256_transform(ctx, ctx->data);
        i = 0U;
    }
    while (i < 56U) {
        ctx->data[i++] = 0x00U;
    }

    for (size_t j = 0; j < 8U; ++j) {
        ctx->data[63U - j] = (uint8_t)((ctx->bitlen >> (j * 8U)) & 0xFFU);
    }
    aks_sha256_transform(ctx, ctx->data);

    for (size_t j = 0; j < 8U; ++j) {
        hash[j * 4U]      = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        hash[j * 4U + 1U] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        hash[j * 4U + 2U] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        hash[j * 4U + 3U] = (uint8_t)(ctx->state[j] & 0xFFU);
    }

    kira_aks_zeroize(ctx, sizeof(*ctx));
}

/*
 * Initialize RFC 2104 HMAC-SHA256 context and zeroize temporary key blocks.
 * requires:   hctx != NULL, key_len > 0 implies key != NULL.
 * ensures:    inner and opad initialized; temporary key buffers zeroized.
 * terminates: O(key_len + 64)
 * effects:    writes *hctx.
 */
static void aks_hmac_sha256_init(aks_hmac_sha256_ctx_t *hctx,
                                 const uint8_t *key,
                                 size_t key_len) {
    if (hctx == NULL || (key_len > 0U && key == NULL)) {
        return;
    }
    uint8_t k_block[AKS_SHA256_BLOCK_LEN];
    uint8_t ipad[AKS_SHA256_BLOCK_LEN];
    memset(k_block, 0, sizeof(k_block));

    if (key_len > AKS_SHA256_BLOCK_LEN) {
        aks_sha256_ctx_t kctx;
        aks_sha256_init(&kctx);
        aks_sha256_update(&kctx, key, key_len);
        aks_sha256_final(&kctx, k_block);
    } else if (key_len > 0U) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0U; i < AKS_SHA256_BLOCK_LEN; ++i) {
        ipad[i]       = (uint8_t)(k_block[i] ^ 0x36U);
        hctx->opad[i] = (uint8_t)(k_block[i] ^ 0x5CU);
    }

    aks_sha256_init(&hctx->inner);
    aks_sha256_update(&hctx->inner, ipad, AKS_SHA256_BLOCK_LEN);

    kira_aks_zeroize(k_block, sizeof(k_block));
    kira_aks_zeroize(ipad, sizeof(ipad));
}

/*
 * Feed len bytes into HMAC-SHA256 inner state.
 * requires:   hctx != NULL, len > 0 implies data != NULL.
 * ensures:    data appended to inner SHA-256 stream.
 * terminates: O(len)
 * effects:    mutates hctx->inner.
 */
static void aks_hmac_sha256_update(aks_hmac_sha256_ctx_t *hctx,
                                   const uint8_t *data,
                                   size_t len) {
    if (hctx == NULL || (len > 0U && data == NULL)) {
        return;
    }
    aks_sha256_update(&hctx->inner, data, len);
}

/*
 * Feed big-endian uint32_t into HMAC-SHA256 inner state.
 * requires:   hctx != NULL.
 * ensures:    4-byte big-endian v appended to inner SHA-256 stream.
 * terminates: O(1)
 * effects:    mutates hctx->inner.
 */
static void aks_hmac_sha256_update_u32(aks_hmac_sha256_ctx_t *hctx, uint32_t v) {
    if (hctx == NULL) {
        return;
    }
    aks_sha256_update_u32(&hctx->inner, v);
}

/*
 * Feed big-endian uint64_t into HMAC-SHA256 inner state.
 * requires:   hctx != NULL.
 * ensures:    8-byte big-endian v appended to inner SHA-256 stream.
 * terminates: O(1)
 * effects:    mutates hctx->inner.
 */
static void aks_hmac_sha256_update_u64(aks_hmac_sha256_ctx_t *hctx, uint64_t v) {
    if (hctx == NULL) {
        return;
    }
    aks_sha256_update_u64(&hctx->inner, v);
}

/*
 * Finalize HMAC-SHA256 tag and zeroize intermediate digest and context.
 * requires:   hctx != NULL, out != NULL (32 writable bytes).
 * ensures:    out holds 32-byte MAC and *hctx is zeroized.
 * terminates: O(1)
 * effects:    writes out[0..31] and zeroizes *hctx.
 */
static void aks_hmac_sha256_final(aks_hmac_sha256_ctx_t *hctx,
                                  uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    if (hctx == NULL || out == NULL) {
        if (hctx != NULL) {
            kira_aks_zeroize(hctx, sizeof(*hctx));
        }
        return;
    }
    uint8_t inner_digest[KIRA_AKS_DIGEST_LEN];
    aks_sha256_final(&hctx->inner, inner_digest);

    aks_sha256_ctx_t outer;
    aks_sha256_init(&outer);
    aks_sha256_update(&outer, hctx->opad, AKS_SHA256_BLOCK_LEN);
    aks_sha256_update(&outer, inner_digest, KIRA_AKS_DIGEST_LEN);
    aks_sha256_final(&outer, out);

    kira_aks_zeroize(inner_digest, sizeof(inner_digest));
    kira_aks_zeroize(hctx, sizeof(*hctx));
}

/*
 * Constant-time byte-array equality check (resistant to early-exit timing leaks).
 * requires:   a != NULL, b != NULL (when len > 0).
 * ensures:    returns true iff a[0..len-1] == b[0..len-1], scanning all len bytes.
 * terminates: O(len)
 * effects:    none (read-only).
 */
static bool aks_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0U) {
        return true;
    }
    if (a == NULL || b == NULL) {
        return false;
    }
    volatile uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0U;
}

/* ============================================================================
 * CSPRNG helper: getrandom(2) with /dev/urandom fallback
 * ============================================================================ */

/*
 * Fill buffer with OS CSPRNG bytes via getrandom(2) or /dev/urandom.
 * requires:   buf != NULL, len > 0 implies [buf, buf + len) writable.
 * ensures:    returns true iff all len bytes were filled from OS entropy.
 * terminates: bounded by OS read completion.
 * effects:    writes [buf, buf + len).
 */
static bool aks_fill_random(uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return len == 0U;
    }
    size_t offset = 0U;

#if defined(__linux__)
    while (offset < len) {
        ssize_t n = getrandom(buf + offset, len - offset, 0U);
        if (n > 0) {
            offset += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    if (offset == len) {
        return true;
    }
#endif

    int fd;
    do {
        int open_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
        open_flags |= O_NOFOLLOW;
#endif
        fd = open("/dev/urandom", open_flags);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        while (offset < len) {
            ssize_t n = read(fd, buf + offset, len - offset);
            if (n > 0) {
                offset += (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        (void)close(fd);
    }

    return offset == len;
}

/*
 * Provision a 32-byte root seed using OS CSPRNG with zero-.bss defensive fallback.
 * requires:   seed != NULL (32 writable bytes).
 * ensures:    seed populated with 32 entropy bytes.
 * terminates: bounded
 * effects:    writes seed[0..31].
 */
static void aks_provision_seed(const void *salt_ptr, uint8_t seed[KIRA_AKS_DIGEST_LEN]) {
    if (seed == NULL) {
        return;
    }
    if (!aks_fill_random(seed, KIRA_AKS_DIGEST_LEN)) {
        static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-FALLBACK";
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        aks_sha256_ctx_t ctx;
        aks_sha256_init(&ctx);
        aks_sha256_update(&ctx, domain, sizeof(domain) - 1U);
        aks_sha256_update_u64(&ctx, (uint64_t)(uintptr_t)salt_ptr);
        aks_sha256_update_u64(&ctx, (uint64_t)(uintptr_t)seed);
        aks_sha256_update_u64(&ctx, (uint64_t)getpid());
        aks_sha256_update_u64(&ctx, (uint64_t)ts.tv_sec);
        aks_sha256_update_u64(&ctx, (uint64_t)ts.tv_nsec);
        aks_sha256_final(&ctx, seed);
    }
}

/* ============================================================================
 * Internal validation & constant-scan lookup helpers
 * ============================================================================ */

/*
 * Validate key alias string (non-empty, printable ASCII, no path traversal, < KIRA_AKS_MAX_ALIAS_LEN).
 * requires:   none
 * ensures:    returns true iff alias is non-NULL, non-empty, printable, bounded,
 *             and free of '/', '\\', exact ".", and ".." sequences.
 * terminates: O(KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    none (read-only).
 */
static bool aks_valid_alias(const char *alias) {
    if (alias == NULL || alias[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    unsigned char prev = 0U;
    while (alias[len] != '\0') {
        unsigned char c = (unsigned char)alias[len];
        if (c < 0x20U || c >= 0x7FU || c == (unsigned char)'/' || c == (unsigned char)'\\') {
            return false;
        }
        if (c == (unsigned char)'.' && prev == (unsigned char)'.') {
            return false;
        }
        prev = c;
        len++;
        if (len >= KIRA_AKS_MAX_ALIAS_LEN) {
            return false;
        }
    }
    if (len == 1U && alias[0] == '.') {
        return false;
    }
    return true;
}

/*
 * Validate that purpose is a single power-of-two bit within KIRA_AKS_PURPOSE_ALL.
 * requires:   none
 * ensures:    returns true iff purpose has popcount == 1 and is within allowed mask.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool aks_valid_single_purpose(uint32_t purpose) {
    if (purpose == 0U || (purpose & ~KIRA_AKS_PURPOSE_ALL) != 0U) {
        return false;
    }
    return (purpose & (purpose - 1U)) == 0U;
}

/*
 * Validate KeyMint security level enum value.
 * requires:   none
 * ensures:    returns true iff level is SOFTWARE, TRUSTED_ENVIRONMENT, or STRONGBOX.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool aks_valid_security_level(kira_aks_security_level_t level) {
    return level == KIRA_AKS_SEC_SOFTWARE ||
           level == KIRA_AKS_SEC_TRUSTED_ENVIRONMENT ||
           level == KIRA_AKS_SEC_STRONGBOX;
}

/*
 * Validate KeyMint algorithm enum value.
 * requires:   none
 * ensures:    returns true iff alg is AES, EC, RSA, or HMAC.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool aks_valid_algorithm(kira_aks_algorithm_t alg) {
    return alg == KIRA_AKS_ALG_AES ||
           alg == KIRA_AKS_ALG_EC ||
           alg == KIRA_AKS_ALG_RSA ||
           alg == KIRA_AKS_ALG_HMAC;
}

/*
 * Validate Verified Boot state enum value.
 * requires:   none
 * ensures:    returns true iff state is a defined kira_aks_boot_state_t.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool aks_valid_boot_state(kira_aks_boot_state_t state) {
    return state == KIRA_AKS_BOOT_VERIFIED ||
           state == KIRA_AKS_BOOT_SELF_SIGNED ||
           state == KIRA_AKS_BOOT_UNVERIFIED ||
           state == KIRA_AKS_BOOT_FAILED;
}

/*
 * Validate Keystore2 KeyDescriptor domain enum value.
 * requires:   none
 * ensures:    returns true iff domain is a defined kira_aks_key_domain_t.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool aks_valid_domain(kira_aks_key_domain_t domain) {
    return domain == KIRA_AKS_DOMAIN_APP ||
           domain == KIRA_AKS_DOMAIN_GRANT ||
           domain == KIRA_AKS_DOMAIN_SELINUX ||
           domain == KIRA_AKS_DOMAIN_KEY_ID;
}

/*
 * Validate key authorization attributes and active/expiration window ordering.
 * requires:   none
 * ensures:    returns true iff attrs != NULL and all fields satisfy KeyMint invariants.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static bool aks_valid_attrs(const kira_aks_auth_attrs_t *attrs) {
    if (attrs == NULL) {
        return false;
    }
    if (attrs->purpose_mask == 0U || (attrs->purpose_mask & ~KIRA_AKS_PURPOSE_ALL) != 0U) {
        return false;
    }
    if (!aks_valid_security_level(attrs->security_level)) {
        return false;
    }
    if (!aks_valid_algorithm(attrs->algorithm)) {
        return false;
    }
    if (attrs->active_not_before_sec > 0U &&
        attrs->origination_expire_sec > 0U &&
        attrs->active_not_before_sec > attrs->origination_expire_sec) {
        return false;
    }
    return true;
}

/*
 * Compute sealed key material length (in bytes) from KeyMint algorithm & key_size_bits.
 * requires:   attrs != NULL.
 * ensures:    returns bounded length in [16, KIRA_AKS_MAX_SEALED_KEY_LEN].
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint16_t aks_sealed_key_len_for_attrs(const kira_aks_auth_attrs_t *attrs) {
    if (attrs == NULL || attrs->key_size_bits == 0U) {
        return 32U;
    }
    size_t bytes = ((size_t)attrs->key_size_bits + 7U) / 8U;
    if (bytes < 16U) {
        bytes = 16U;
    }
    if (bytes > KIRA_AKS_MAX_SEALED_KEY_LEN) {
        bytes = KIRA_AKS_MAX_SEALED_KEY_LEN;
    }
    return (uint16_t)bytes;
}

/*
 * Build a non-owning view over a fixed kira_aks_store_t.
 * requires:   store != NULL.
 * ensures:    returns aks_store_view_t bound to *store.
 * terminates: O(1)
 * effects:    none (pure).
 */
static aks_store_view_t aks_view_from_store(kira_aks_store_t *store) {
    aks_store_view_t v;
    memset(&v, 0, sizeof(v));
    if (store == NULL) {
        return v;
    }
    v.keys = store->keys;
    v.key_capacity = KIRA_AKS_MAX_KEYS;
    v.key_count = &store->key_count;
    v.audit_log = NULL;
    v.audit_capacity = 0U;
    v.audit_count = NULL;
    v.audit_head = NULL;
    v.audit_seq = NULL;
    v.next_handle = &store->next_handle;
    v.boot_generation = &store->boot_generation;
    v.anti_rollback_epoch = &store->anti_rollback_epoch;
    v.deterministic_seed = store->deterministic_seed;
    v.device_locked = &store->device_locked;
    v.verified_boot_state = &store->verified_boot_state;
    v.boot_device_locked = &store->boot_device_locked;
    v.os_version = &store->os_version;
    v.os_patchlevel = &store->os_patchlevel;
    v.root_attest_key = store->root_attest_key;
    v.auth_allow_count = &store->auth_allow_count;
    v.auth_deny_count = &store->auth_deny_count;
    return v;
}

/*
 * Build a non-owning view over a 2 MiB hugepage-backed kira_aks_vault_t.
 * requires:   vault != NULL.
 * ensures:    returns aks_store_view_t bound to *vault.
 * terminates: O(1)
 * effects:    none (pure).
 */
static aks_store_view_t aks_view_from_vault(kira_aks_vault_t *vault) {
    aks_store_view_t v;
    memset(&v, 0, sizeof(v));
    if (vault == NULL) {
        return v;
    }
    v.keys = vault->keys;
    v.key_capacity = vault->key_capacity;
    v.key_count = &vault->key_count;
    v.audit_log = vault->audit_log;
    v.audit_capacity = vault->audit_capacity;
    v.audit_count = &vault->audit_count;
    v.audit_head = &vault->audit_head;
    v.audit_seq = &vault->audit_seq;
    v.next_handle = &vault->next_handle;
    v.boot_generation = &vault->boot_generation;
    v.anti_rollback_epoch = &vault->anti_rollback_epoch;
    v.deterministic_seed = vault->deterministic_seed;
    v.device_locked = &vault->device_locked;
    v.verified_boot_state = &vault->verified_boot_state;
    v.boot_device_locked = &vault->boot_device_locked;
    v.os_version = &vault->os_version;
    v.os_patchlevel = &vault->os_patchlevel;
    v.root_attest_key = vault->root_attest_key;
    v.auth_allow_count = &vault->auth_allow_count;
    v.auth_deny_count = &vault->auth_deny_count;
    return v;
}

/*
 * Append an audit event into the hugepage-backed circular audit ring when present.
 * requires:   view != NULL.
 * ensures:    if view->audit_log != NULL && view->audit_capacity > 0, records entry.
 * terminates: O(1)
 * effects:    updates view->audit_log ring buffer and counters.
 */
static void aks_view_record_audit(aks_store_view_t *view,
                                  uint64_t timestamp_sec,
                                  kira_aks_audit_op_t op,
                                  kira_aks_key_domain_t domain,
                                  uint32_t uid,
                                  int64_t namespace_id,
                                  uint64_t key_handle,
                                  bool allowed,
                                  kira_aks_deny_reason_t deny_reason) {
    if (view == NULL || view->audit_log == NULL || view->audit_capacity == 0U ||
        view->audit_count == NULL || view->audit_head == NULL || view->audit_seq == NULL) {
        return;
    }
    size_t idx = *view->audit_head % view->audit_capacity;
    kira_aks_audit_entry_t *e = &view->audit_log[idx];
    if (*view->audit_seq < UINT64_MAX) {
        (*view->audit_seq)++;
    }
    e->seq = *view->audit_seq;
    e->timestamp_sec = timestamp_sec;
    e->op = op;
    e->domain = domain;
    e->uid = uid;
    e->namespace_id = namespace_id;
    e->key_handle = key_handle;
    e->epoch = (view->anti_rollback_epoch != NULL) ? *view->anti_rollback_epoch : 0U;
    e->allowed = allowed;
    e->deny_reason = deny_reason;

    *view->audit_head = (idx + 1U) % view->audit_capacity;
    if (*view->audit_count < view->audit_capacity) {
        (*view->audit_count)++;
    }
}

/*
 * Branchless constant-time equality check for two bounded alias buffers.
 * requires:   a != NULL, b != NULL (both readable for KIRA_AKS_MAX_ALIAS_LEN bytes).
 * ensures:    returns true iff both buffers are NUL-terminated within
 *             KIRA_AKS_MAX_ALIAS_LEN and match identically up to the first NUL byte.
 * terminates: O(KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    none (read-only).
 */
static bool aks_consttime_alias_eq(const char a[KIRA_AKS_MAX_ALIAS_LEN],
                                   const char b[KIRA_AKS_MAX_ALIAS_LEN]) {
    if (a == NULL || b == NULL) {
        return false;
    }
    volatile uint8_t diff = 0U;
    uint8_t a_ended = 0U;
    uint8_t b_ended = 0U;
    for (size_t i = 0U; i < KIRA_AKS_MAX_ALIAS_LEN; ++i) {
        uint8_t ca = (uint8_t)a[i];
        uint8_t cb = (uint8_t)b[i];
        a_ended = (uint8_t)(a_ended | (uint8_t)((((uint32_t)ca - 1U) >> 31) & 1U));
        b_ended = (uint8_t)(b_ended | (uint8_t)((((uint32_t)cb - 1U) >> 31) & 1U));
        uint8_t both_active = (uint8_t)((1U - a_ended) & (1U - b_ended));
        uint8_t mismatch_end = (uint8_t)(a_ended ^ b_ended);
        uint8_t active_mask = (uint8_t)(0U - both_active);
        diff = (uint8_t)(diff | (uint8_t)((ca ^ cb) & active_mask) | mismatch_end);
    }
    return (diff == 0U) && (a_ended == 1U) && (b_ended == 1U);
}

/*
 * Copy a caller alias into a zero-padded fixed KIRA_AKS_MAX_ALIAS_LEN buffer.
 * requires:   alias != NULL, out != NULL (writable for KIRA_AKS_MAX_ALIAS_LEN bytes).
 * ensures:    returns true iff alias is NUL-terminated within KIRA_AKS_MAX_ALIAS_LEN;
 *             out holds the alias bytes followed by NUL padding.
 * terminates: O(KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    writes out[0..KIRA_AKS_MAX_ALIAS_LEN-1].
 */
static bool aks_copy_query_alias(const char *alias, char out[KIRA_AKS_MAX_ALIAS_LEN]) {
    if (alias == NULL || out == NULL) {
        return false;
    }
    memset(out, 0, KIRA_AKS_MAX_ALIAS_LEN);
    for (size_t i = 0U; i < KIRA_AKS_MAX_ALIAS_LEN; ++i) {
        out[i] = alias[i];
        if (alias[i] == '\0') {
            return true;
        }
    }
    out[KIRA_AKS_MAX_ALIAS_LEN - 1U] = '\0';
    return false;
}

/*
 * Constant-scan lookup of (domain, uid, namespace_id, alias) across all key_capacity slots.
 * requires:   keys != NULL (when key_capacity > 0), alias != NULL.
 * ensures:    returns slot index >= 0 iff matching tuple is in_use with NUL-terminated alias, else -1.
 * terminates: O(key_capacity * KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    none (read-only).
 */
static ssize_t aks_find_slot_ns(const kira_aks_key_entry_t *keys,
                                size_t key_capacity,
                                kira_aks_key_domain_t domain,
                                uint32_t uid,
                                int64_t namespace_id,
                                const char *alias) {
    if (keys == NULL || alias == NULL || key_capacity == 0U) {
        return -1;
    }
    char query[KIRA_AKS_MAX_ALIAS_LEN];
    if (!aks_copy_query_alias(alias, query)) {
        kira_aks_zeroize(query, sizeof(query));
        return -1;
    }
    ssize_t found = -1;
    for (size_t i = 0U; i < key_capacity; ++i) {
        bool alias_match = aks_consttime_alias_eq(keys[i].alias, query);
        if (keys[i].in_use &&
            keys[i].domain == domain &&
            keys[i].uid == uid &&
            keys[i].namespace_id == namespace_id &&
            alias_match) {
            if (found < 0) {
                found = (ssize_t)i;
            }
        }
    }
    kira_aks_zeroize(query, sizeof(query));
    return found;
}

/*
 * Constant-scan check whether alias exists under a different UID or namespace.
 * Sets *out_other_uid and *out_other_ns to distinguish UID vs namespace isolation violations.
 * requires:   keys != NULL (when key_capacity > 0), alias != NULL.
 * ensures:    outputs reflect whether alias exists under another UID or namespace.
 * terminates: O(key_capacity * KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    writes *out_other_uid and *out_other_ns when non-NULL.
 */
static void aks_alias_exists_other_scope(const kira_aks_key_entry_t *keys,
                                         size_t key_capacity,
                                         kira_aks_key_domain_t caller_domain,
                                         uint32_t caller_uid,
                                         int64_t caller_ns,
                                         const char *alias,
                                         bool *out_other_uid,
                                         bool *out_other_ns) {
    bool other_uid = false;
    bool other_ns = false;
    if (keys != NULL && alias != NULL) {
        char query[KIRA_AKS_MAX_ALIAS_LEN];
        if (aks_copy_query_alias(alias, query)) {
            for (size_t i = 0U; i < key_capacity; ++i) {
                bool alias_match = aks_consttime_alias_eq(keys[i].alias, query);
                if (keys[i].in_use && alias_match) {
                    if (keys[i].uid != caller_uid) {
                        other_uid = true;
                    } else if (keys[i].domain != caller_domain ||
                               keys[i].namespace_id != caller_ns) {
                        other_ns = true;
                    }
                }
            }
        }
        kira_aks_zeroize(query, sizeof(query));
    }
    if (out_other_uid != NULL) {
        *out_other_uid = other_uid;
    }
    if (out_other_ns != NULL) {
        *out_other_ns = other_ns;
    }
}

/*
 * Feed canonical encoding of kira_aks_auth_attrs_t into HMAC-SHA256 context.
 * requires:   hctx != NULL, attrs != NULL.
 * ensures:    all attribute fields hashed deterministically in big-endian order.
 * terminates: O(1)
 * effects:    mutates *hctx.
 */
static void aks_hmac_attrs(aks_hmac_sha256_ctx_t *hctx, const kira_aks_auth_attrs_t *attrs) {
    if (hctx == NULL || attrs == NULL) {
        return;
    }
    aks_hmac_sha256_update_u32(hctx, attrs->purpose_mask);
    aks_hmac_sha256_update_u32(hctx, (uint32_t)attrs->security_level);
    aks_hmac_sha256_update_u32(hctx, (uint32_t)attrs->algorithm);
    aks_hmac_sha256_update_u32(hctx, (uint32_t)attrs->key_size_bits);
    uint8_t flags = (uint8_t)((attrs->auth_required ? 1U : 0U) |
                              (attrs->unlocked_device_required ? 2U : 0U) |
                              (attrs->rollback_resistant ? 4U : 0U));
    aks_hmac_sha256_update(hctx, &flags, 1U);
    aks_hmac_sha256_update_u32(hctx, attrs->auth_timeout_sec);
    aks_hmac_sha256_update_u32(hctx, attrs->max_uses_per_boot);
    aks_hmac_sha256_update_u64(hctx, attrs->active_not_before_sec);
    aks_hmac_sha256_update_u64(hctx, attrs->origination_expire_sec);
}

/*
 * Hardware-seal freshly provisioned key material into entry->sealed_key_blob.
 * Uses root_attest_key + nonce + (domain, uid, namespace_id, handle) to derive
 * a two-block HMAC-SHA256 keystream XORed with CSPRNG key material.
 * requires:   root_attest_key != NULL, entry != NULL.
 * ensures:    entry->sealed_key_len <= KIRA_AKS_MAX_SEALED_KEY_LEN and plaintext zeroized.
 * terminates: O(1)
 * effects:    populates entry->sealed_key_len, sealed_key_nonce, sealed_key_blob.
 */
static void aks_seal_key_material(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                  bool deterministic,
                                  kira_aks_key_entry_t *entry) {
    if (root_attest_key == NULL || entry == NULL) {
        return;
    }
    static const uint8_t seal_domain[] = "KIRAOS-KEYMINT-SEAL-STREAM-V1";
    uint16_t klen = aks_sealed_key_len_for_attrs(&entry->attrs);
    entry->sealed_key_len = klen;

    if (deterministic || !aks_fill_random(entry->sealed_key_nonce, KIRA_AKS_NONCE_LEN)) {
        aks_hmac_sha256_ctx_t nctx;
        uint8_t nbuf[KIRA_AKS_DIGEST_LEN];
        aks_hmac_sha256_init(&nctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update(&nctx, seal_domain, sizeof(seal_domain) - 1U);
        aks_hmac_sha256_update_u32(&nctx, (uint32_t)entry->domain);
        aks_hmac_sha256_update_u32(&nctx, entry->uid);
        aks_hmac_sha256_update_u64(&nctx, (uint64_t)entry->namespace_id);
        aks_hmac_sha256_update_u64(&nctx, entry->key_handle);
        aks_hmac_sha256_update_u64(&nctx, entry->created_at_sec);
        aks_hmac_sha256_final(&nctx, nbuf);
        memcpy(entry->sealed_key_nonce, nbuf, KIRA_AKS_NONCE_LEN);
        kira_aks_zeroize(nbuf, sizeof(nbuf));
    }

    uint8_t plaintext_key[KIRA_AKS_MAX_SEALED_KEY_LEN];
    if (deterministic || !aks_fill_random(plaintext_key, klen)) {
        aks_hmac_sha256_ctx_t pctx;
        uint8_t d1[KIRA_AKS_DIGEST_LEN];
        uint8_t d2[KIRA_AKS_DIGEST_LEN];
        aks_hmac_sha256_init(&pctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update(&pctx, entry->sealed_key_nonce, KIRA_AKS_NONCE_LEN);
        aks_hmac_sha256_update_u64(&pctx, entry->key_handle);
        aks_hmac_sha256_final(&pctx, d1);
        aks_hmac_sha256_init(&pctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update(&pctx, d1, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update_u32(&pctx, entry->uid);
        aks_hmac_sha256_final(&pctx, d2);
        memcpy(plaintext_key, d1, KIRA_AKS_DIGEST_LEN);
        memcpy(plaintext_key + KIRA_AKS_DIGEST_LEN, d2, KIRA_AKS_DIGEST_LEN);
        kira_aks_zeroize(d1, sizeof(d1));
        kira_aks_zeroize(d2, sizeof(d2));
    }

    /* Generate 64-byte keystream from 2 HMAC-SHA256 blocks */
    uint8_t keystream[KIRA_AKS_MAX_SEALED_KEY_LEN];
    for (uint32_t blk = 0U; blk < 2U; ++blk) {
        aks_hmac_sha256_ctx_t sctx;
        aks_hmac_sha256_init(&sctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update(&sctx, seal_domain, sizeof(seal_domain) - 1U);
        aks_hmac_sha256_update_u32(&sctx, (uint32_t)entry->domain);
        aks_hmac_sha256_update_u32(&sctx, entry->uid);
        aks_hmac_sha256_update_u64(&sctx, (uint64_t)entry->namespace_id);
        aks_hmac_sha256_update_u64(&sctx, entry->key_handle);
        aks_hmac_sha256_update(&sctx, entry->sealed_key_nonce, KIRA_AKS_NONCE_LEN);
        aks_hmac_sha256_update_u32(&sctx, blk);
        aks_hmac_sha256_final(&sctx, keystream + (blk * KIRA_AKS_DIGEST_LEN));
    }

    for (size_t i = 0U; i < klen; ++i) {
        entry->sealed_key_blob[i] = (uint8_t)(plaintext_key[i] ^ keystream[i]);
    }

    kira_aks_zeroize(plaintext_key, sizeof(plaintext_key));
    kira_aks_zeroize(keystream, sizeof(keystream));
}

/*
 * Compute domain-separated HMAC-SHA256 key-blob integrity MAC for a slot.
 * requires:   root_attest_key != NULL, entry != NULL, out != NULL,
 *             entry->sealed_key_len <= KIRA_AKS_MAX_SEALED_KEY_LEN.
 * ensures:    out[0..31] holds MAC binding root_attest_key, domain, uid, namespace,
 *             handle, epoch, alias, attrs, and sealed_key_blob.
 * terminates: O(alias_len + sealed_key_len)
 * effects:    writes out[0..31].
 */
static void aks_compute_key_blob_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                        const kira_aks_key_entry_t *entry,
                                        uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    if (out == NULL) {
        return;
    }
    if (root_attest_key == NULL || entry == NULL) {
        kira_aks_zeroize(out, KIRA_AKS_DIGEST_LEN);
        return;
    }
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-BLOB-V2";
    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strnlen(entry->alias, KIRA_AKS_MAX_ALIAS_LEN);
    size_t sk_len = (entry->sealed_key_len <= KIRA_AKS_MAX_SEALED_KEY_LEN)
                        ? (size_t)entry->sealed_key_len
                        : 0U;

    aks_hmac_sha256_init(&hctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)entry->domain);
    aks_hmac_sha256_update_u32(&hctx, entry->uid);
    aks_hmac_sha256_update_u64(&hctx, (uint64_t)entry->namespace_id);
    aks_hmac_sha256_update_u64(&hctx, entry->key_handle);
    aks_hmac_sha256_update_u64(&hctx, entry->created_at_sec);
    aks_hmac_sha256_update_u32(&hctx, entry->created_epoch);
    aks_hmac_sha256_update_u32(&hctx, entry->min_allowed_epoch);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)alias_len);
    aks_hmac_sha256_update(&hctx, (const uint8_t *)entry->alias, alias_len);
    aks_hmac_attrs(&hctx, &entry->attrs);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)sk_len);
    aks_hmac_sha256_update(&hctx, entry->sealed_key_nonce, KIRA_AKS_NONCE_LEN);
    if (sk_len > 0U) {
        aks_hmac_sha256_update(&hctx, entry->sealed_key_blob, sk_len);
    }
    aks_hmac_sha256_final(&hctx, out);
}

/*
 * Verify key-blob MAC and structural bounds in constant time against root_attest_key.
 * requires:   root_attest_key != NULL, entry != NULL.
 * ensures:    returns true iff sealed_key_len is bounded and MAC matches entry->key_blob_digest.
 * terminates: O(alias_len + sealed_key_len)
 * effects:    none (zeroizes temporary digest).
 */
static bool aks_verify_key_blob_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                       const kira_aks_key_entry_t *entry) {
    if (root_attest_key == NULL || entry == NULL) {
        return false;
    }
    if (entry->key_handle == 0U ||
        entry->sealed_key_len == 0U ||
        entry->sealed_key_len > KIRA_AKS_MAX_SEALED_KEY_LEN ||
        !aks_valid_domain(entry->domain) ||
        !aks_valid_alias(entry->alias) ||
        !aks_valid_attrs(&entry->attrs)) {
        return false;
    }
    uint8_t expected[KIRA_AKS_DIGEST_LEN];
    aks_compute_key_blob_digest(root_attest_key, entry, expected);
    bool ok = aks_consttime_eq(expected, entry->key_blob_digest, KIRA_AKS_DIGEST_LEN);
    kira_aks_zeroize(expected, sizeof(expected));
    return ok;
}

/*
 * Compute MAC tag over an exported kira_aks_sealed_blob_t.
 * requires:   root_attest_key != NULL, blob != NULL, out != NULL,
 *             blob->sealed_key_len <= KIRA_AKS_MAX_SEALED_KEY_LEN.
 * ensures:    out[0..31] holds authenticated tag binding all blob fields.
 * terminates: O(alias_len + sealed_key_len)
 * effects:    writes out[0..31].
 */
static void aks_compute_sealed_blob_mac(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                        const kira_aks_sealed_blob_t *blob,
                                        uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    if (out == NULL) {
        return;
    }
    if (root_attest_key == NULL || blob == NULL) {
        kira_aks_zeroize(out, KIRA_AKS_DIGEST_LEN);
        return;
    }
    static const uint8_t domain[] = "KIRAOS-KEYMINT-EXPORTED-BLOB-V1";
    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strnlen(blob->alias, KIRA_AKS_MAX_ALIAS_LEN);
    size_t sk_len = (blob->sealed_key_len <= KIRA_AKS_MAX_SEALED_KEY_LEN)
                        ? (size_t)blob->sealed_key_len
                        : 0U;

    aks_hmac_sha256_init(&hctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, blob->magic);
    aks_hmac_sha256_update_u32(&hctx, blob->version);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)blob->domain);
    aks_hmac_sha256_update_u32(&hctx, blob->uid);
    aks_hmac_sha256_update_u64(&hctx, (uint64_t)blob->namespace_id);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)alias_len);
    aks_hmac_sha256_update(&hctx, (const uint8_t *)blob->alias, alias_len);
    aks_hmac_sha256_update_u64(&hctx, blob->key_handle);
    aks_hmac_sha256_update_u32(&hctx, blob->epoch);
    aks_hmac_sha256_update_u32(&hctx, blob->min_allowed_epoch);
    aks_hmac_attrs(&hctx, &blob->attrs);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)sk_len);
    aks_hmac_sha256_update(&hctx, blob->nonce, KIRA_AKS_NONCE_LEN);
    if (sk_len > 0U) {
        aks_hmac_sha256_update(&hctx, blob->sealed_key, sk_len);
    }
    aks_hmac_sha256_final(&hctx, out);
}

/*
 * Derive 2-tier hardware attestation leaf key from root_attest_key:
 *   Tier 1: boot_chain_key = HMAC(root, "KIRAOS-HW-BOOT-CHAIN-V2" || boot metadata || epoch)
 *   Tier 2: leaf_key       = HMAC(boot_chain_key, "KIRAOS-HW-LEAF-CHAIN-V2" || sec levels || domain || uid || ns || handle)
 * requires:   root_attest_key != NULL, attest != NULL, leaf_key_out != NULL.
 * ensures:    leaf_key_out holds derived 32-byte key; intermediate boot_chain_key zeroized.
 * terminates: O(1)
 * effects:    writes leaf_key_out[0..31].
 */
static void aks_derive_attest_chain_key(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                        const kira_aks_attestation_t *attest,
                                        uint8_t leaf_key_out[KIRA_AKS_DIGEST_LEN]) {
    if (leaf_key_out == NULL) {
        return;
    }
    if (root_attest_key == NULL || attest == NULL) {
        kira_aks_zeroize(leaf_key_out, KIRA_AKS_DIGEST_LEN);
        return;
    }
    static const uint8_t boot_domain[] = "KIRAOS-HW-BOOT-CHAIN-V2";
    static const uint8_t leaf_domain[] = "KIRAOS-HW-LEAF-CHAIN-V2";

    uint8_t boot_chain_key[KIRA_AKS_DIGEST_LEN];
    aks_hmac_sha256_ctx_t bctx;
    aks_hmac_sha256_init(&bctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&bctx, boot_domain, sizeof(boot_domain) - 1U);
    aks_hmac_sha256_update_u32(&bctx, (uint32_t)attest->verified_boot_state);
    uint8_t boot_locked = attest->boot_device_locked ? 1U : 0U;
    aks_hmac_sha256_update(&bctx, &boot_locked, 1U);
    aks_hmac_sha256_update_u32(&bctx, attest->os_version);
    aks_hmac_sha256_update_u32(&bctx, attest->os_patchlevel);
    aks_hmac_sha256_update_u32(&bctx, attest->boot_generation);
    aks_hmac_sha256_update_u32(&bctx, attest->anti_rollback_epoch);
    aks_hmac_sha256_final(&bctx, boot_chain_key);

    aks_hmac_sha256_ctx_t lctx;
    aks_hmac_sha256_init(&lctx, boot_chain_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&lctx, leaf_domain, sizeof(leaf_domain) - 1U);
    aks_hmac_sha256_update_u32(&lctx, (uint32_t)attest->keymint_security_level);
    aks_hmac_sha256_update_u32(&lctx, (uint32_t)attest->attestation_security_level);
    aks_hmac_sha256_update_u32(&lctx, (uint32_t)attest->domain);
    aks_hmac_sha256_update_u32(&lctx, attest->uid);
    aks_hmac_sha256_update_u64(&lctx, (uint64_t)attest->namespace_id);
    aks_hmac_sha256_update_u64(&lctx, attest->key_handle);
    aks_hmac_sha256_final(&lctx, leaf_key_out);

    kira_aks_zeroize(boot_chain_key, sizeof(boot_chain_key));
}

/*
 * Compute 2-tier hardware-chained HMAC-SHA256 attestation digest.
 * requires:   root_attest_key != NULL, attest != NULL, out != NULL,
 *             attest->challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    out[0..31] holds attestation MAC (or zeroized on invalid input); leaf key zeroized.
 * terminates: O(alias_len + challenge_len)
 * effects:    writes out[0..31].
 */
static void aks_compute_attestation_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                           const kira_aks_attestation_t *attest,
                                           uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    if (out == NULL) {
        return;
    }
    if (root_attest_key == NULL || attest == NULL ||
        attest->challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN) {
        kira_aks_zeroize(out, KIRA_AKS_DIGEST_LEN);
        return;
    }
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-ATTEST-V2";
    uint8_t leaf_key[KIRA_AKS_DIGEST_LEN];
    aks_derive_attest_chain_key(root_attest_key, attest, leaf_key);

    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strnlen(attest->alias, KIRA_AKS_MAX_ALIAS_LEN);

    aks_hmac_sha256_init(&hctx, leaf_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->domain);
    aks_hmac_sha256_update_u32(&hctx, attest->uid);
    aks_hmac_sha256_update_u64(&hctx, (uint64_t)attest->namespace_id);
    aks_hmac_sha256_update_u64(&hctx, attest->key_handle);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)alias_len);
    aks_hmac_sha256_update(&hctx, (const uint8_t *)attest->alias, alias_len);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->keymint_security_level);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->attestation_security_level);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->verified_boot_state);
    uint8_t locked = attest->boot_device_locked ? 1U : 0U;
    aks_hmac_sha256_update(&hctx, &locked, 1U);
    aks_hmac_sha256_update_u32(&hctx, attest->os_version);
    aks_hmac_sha256_update_u32(&hctx, attest->os_patchlevel);
    aks_hmac_sha256_update_u32(&hctx, attest->boot_generation);
    aks_hmac_sha256_update_u32(&hctx, attest->anti_rollback_epoch);
    aks_hmac_sha256_update_u64(&hctx, attest->issued_at_sec);
    aks_hmac_attrs(&hctx, &attest->attrs);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->challenge_len);
    if (attest->challenge_len > 0U) {
        aks_hmac_sha256_update(&hctx, attest->challenge, attest->challenge_len);
    }
    aks_hmac_sha256_final(&hctx, out);
    kira_aks_zeroize(leaf_key, sizeof(leaf_key));
}

/*
 * Parse canonical DER length field at buf[offset..len).
 * requires:   buf != NULL, offset < len, hdr_len_out != NULL, body_len_out != NULL.
 * ensures:    returns true iff DER length is canonical (minimal bytes, no 0x80 indefinite
 *             or 0xFF reserved) and hdr_len + body_len <= len - offset.
 * terminates: O(1)
 * effects:    writes *hdr_len_out and *body_len_out on success.
 */
static bool aks_parse_der_tlv_len(const uint8_t *buf,
                                  size_t len,
                                  size_t offset,
                                  size_t *hdr_len_out,
                                  size_t *body_len_out) {
    if (buf == NULL || hdr_len_out == NULL || body_len_out == NULL ||
        offset >= len || (len - offset) < 2U) {
        return false;
    }
    uint8_t tag = buf[offset];
    if (tag == 0x00U || (tag & 0x1FU) == 0x1FU) {
        return false; /* reject EOC/padding and unsupported high-tag-number form */
    }
    uint8_t l0 = buf[offset + 1U];
    size_t hdr_len = 2U;
    size_t body_len = 0U;
    if ((l0 & 0x80U) == 0U) {
        body_len = (size_t)l0;
    } else {
        uint8_t len_bytes = (uint8_t)(l0 & 0x7FU);
        if (len_bytes == 0U || len_bytes > 2U || (len - offset) < (2U + (size_t)len_bytes)) {
            return false;
        }
        hdr_len = 2U + (size_t)len_bytes;
        for (uint8_t i = 0U; i < len_bytes; ++i) {
            body_len = (body_len << 8) | (size_t)buf[offset + 2U + (size_t)i];
        }
        if (body_len < 128U || (len_bytes == 2U && body_len < 256U)) {
            return false; /* non-canonical DER length */
        }
    }
    if (body_len > (len - offset - hdr_len)) {
        return false;
    }
    *hdr_len_out = hdr_len;
    *body_len_out = body_len;
    return true;
}

/*
 * Validate bounds and inner TLV framing of a DER-encoded ASN.1 SEQUENCE buffer.
 * requires:   buf != NULL, len <= KIRA_AKS_MAX_CERT_LEN.
 * ensures:    returns true iff buf starts with SEQUENCE (0x30), outer canonical DER length
 *             matches len exactly, and inner TLVs partition the sequence body without overflow.
 * terminates: O(len)
 * effects:    none (read-only).
 */
static bool aks_validate_der_bounds(const uint8_t *buf, uint16_t len) {
    if (buf == NULL || len < 4U || len > KIRA_AKS_MAX_CERT_LEN) {
        return false;
    }
    if (buf[0] != 0x30U) {
        return false;
    }
    size_t hdr_len = 0U;
    size_t body_len = 0U;
    if (!aks_parse_der_tlv_len(buf, (size_t)len, 0U, &hdr_len, &body_len)) {
        return false;
    }
    if ((hdr_len + body_len) != (size_t)len || body_len < 2U) {
        return false;
    }
    size_t pos = hdr_len;
    while (pos < (size_t)len) {
        size_t inner_hdr = 0U;
        size_t inner_body = 0U;
        if (!aks_parse_der_tlv_len(buf, (size_t)len, pos, &inner_hdr, &inner_body)) {
            return false;
        }
        size_t rem = (size_t)len - pos;
        if (inner_hdr > rem || inner_body > (rem - inner_hdr)) {
            return false;
        }
        pos += inner_hdr + inner_body;
    }
    return pos == (size_t)len;
}

/*
 * Encode a deterministic, bounds-checked DER ASN.1 SEQUENCE certificate payload
 * for a given chain tier (0 = leaf, 1 = intermediate, 2 = hardware root).
 * requires:   attest != NULL, cert != NULL, root_attest_key != NULL, tier < 3.
 * ensures:    cert->der_len <= KIRA_AKS_MAX_CERT_LEN, valid DER framing, cert_mac set.
 * terminates: O(1)
 * effects:    writes *cert.
 */
static void aks_encode_der_cert_tier(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                     const kira_aks_attestation_t *attest,
                                     uint32_t tier,
                                     kira_aks_cert_entry_t *cert) {
    if (root_attest_key == NULL || attest == NULL || cert == NULL || tier >= 3U) {
        return;
    }
    memset(cert, 0, sizeof(*cert));

    /* Inner payload: tier(1) | domain(4) | uid(4) | ns(8) | handle(8) | epoch(4) | boot(4) | os(4) | patch(4) | digest(32) */
    uint8_t body[73];
    size_t pos = 0U;
    body[pos++] = (uint8_t)tier;
    body[pos++] = (uint8_t)(((uint32_t)attest->domain >> 24) & 0xFFU);
    body[pos++] = (uint8_t)(((uint32_t)attest->domain >> 16) & 0xFFU);
    body[pos++] = (uint8_t)(((uint32_t)attest->domain >> 8) & 0xFFU);
    body[pos++] = (uint8_t)((uint32_t)attest->domain & 0xFFU);
    body[pos++] = (uint8_t)((attest->uid >> 24) & 0xFFU);
    body[pos++] = (uint8_t)((attest->uid >> 16) & 0xFFU);
    body[pos++] = (uint8_t)((attest->uid >> 8) & 0xFFU);
    body[pos++] = (uint8_t)(attest->uid & 0xFFU);
    uint64_t ns = (uint64_t)attest->namespace_id;
    for (size_t i = 0U; i < 8U; ++i) {
        body[pos++] = (uint8_t)((ns >> ((7U - i) * 8U)) & 0xFFU);
    }
    for (size_t i = 0U; i < 8U; ++i) {
        body[pos++] = (uint8_t)((attest->key_handle >> ((7U - i) * 8U)) & 0xFFU);
    }
    body[pos++] = (uint8_t)((attest->anti_rollback_epoch >> 24) & 0xFFU);
    body[pos++] = (uint8_t)((attest->anti_rollback_epoch >> 16) & 0xFFU);
    body[pos++] = (uint8_t)((attest->anti_rollback_epoch >> 8) & 0xFFU);
    body[pos++] = (uint8_t)(attest->anti_rollback_epoch & 0xFFU);
    body[pos++] = (uint8_t)(((uint32_t)attest->verified_boot_state >> 24) & 0xFFU);
    body[pos++] = (uint8_t)(((uint32_t)attest->verified_boot_state >> 16) & 0xFFU);
    body[pos++] = (uint8_t)(((uint32_t)attest->verified_boot_state >> 8) & 0xFFU);
    body[pos++] = (uint8_t)((uint32_t)attest->verified_boot_state & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_version >> 24) & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_version >> 16) & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_version >> 8) & 0xFFU);
    body[pos++] = (uint8_t)(attest->os_version & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_patchlevel >> 24) & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_patchlevel >> 16) & 0xFFU);
    body[pos++] = (uint8_t)((attest->os_patchlevel >> 8) & 0xFFU);
    body[pos++] = (uint8_t)(attest->os_patchlevel & 0xFFU);
    memcpy(body + pos, attest->attestation_digest, KIRA_AKS_DIGEST_LEN);
    pos += KIRA_AKS_DIGEST_LEN;

    if (pos > 125U || (4U + pos) > KIRA_AKS_MAX_CERT_LEN) {
        kira_aks_memzero(body, sizeof(body));
        return;
    }

    /* Frame as ASN.1 DER SEQUENCE (0x30) + OCTET STRING (0x04) */
    size_t inner_tlv_len = 2U + pos; /* 0x04 <len> <pos bytes> */
    cert->der_bytes[0] = 0x30U;
    cert->der_bytes[1] = (uint8_t)inner_tlv_len;
    cert->der_bytes[2] = 0x04U;
    cert->der_bytes[3] = (uint8_t)pos;
    memcpy(&cert->der_bytes[4], body, pos);
    cert->der_len = (uint16_t)(4U + pos);
    kira_aks_memzero(body, sizeof(body));

    static const uint8_t cert_domain[] = "KIRAOS-KEYMINT-CERT-ENTRY-V1";
    aks_hmac_sha256_ctx_t cctx;
    aks_hmac_sha256_init(&cctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&cctx, cert_domain, sizeof(cert_domain) - 1U);
    aks_hmac_sha256_update_u32(&cctx, tier);
    aks_hmac_sha256_update_u32(&cctx, cert->der_len);
    aks_hmac_sha256_update(&cctx, cert->der_bytes, cert->der_len);
    aks_hmac_sha256_final(&cctx, cert->cert_mac);
}

/*
 * Compute top-level HMAC-SHA256 digest over a kira_aks_cert_chain_t.
 * requires:   root_attest_key != NULL, chain != NULL, out != NULL,
 *             chain->cert_count <= KIRA_AKS_MAX_CERT_CHAIN_DEPTH.
 * ensures:    out[0..31] holds MAC over chain header and all cert entries (or zeroized on error).
 * terminates: O(chain->cert_count)
 * effects:    writes out[0..31].
 */
static void aks_compute_cert_chain_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                          const kira_aks_cert_chain_t *chain,
                                          uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    if (out == NULL) {
        return;
    }
    if (root_attest_key == NULL || chain == NULL ||
        chain->cert_count > KIRA_AKS_MAX_CERT_CHAIN_DEPTH) {
        kira_aks_zeroize(out, KIRA_AKS_DIGEST_LEN);
        return;
    }
    static const uint8_t domain[] = "KIRAOS-KEYMINT-CERT-CHAIN-V1";
    aks_hmac_sha256_ctx_t hctx;
    aks_hmac_sha256_init(&hctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, chain->magic);
    aks_hmac_sha256_update_u32(&hctx, chain->uid);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)chain->domain);
    aks_hmac_sha256_update_u64(&hctx, (uint64_t)chain->namespace_id);
    aks_hmac_sha256_update_u64(&hctx, chain->key_handle);
    aks_hmac_sha256_update_u32(&hctx, chain->anti_rollback_epoch);
    aks_hmac_sha256_update_u32(&hctx, chain->cert_count);
    for (uint32_t i = 0U; i < chain->cert_count; ++i) {
        aks_hmac_sha256_update(&hctx, chain->certs[i].cert_mac, KIRA_AKS_DIGEST_LEN);
    }
    aks_hmac_sha256_final(&hctx, out);
}

/* ============================================================================
 * Shared view-based implementation for store & hugepage vault
 * ============================================================================ */

/*
 * Register a key in a store view scoped to (domain, uid, namespace_id, alias).
 * requires:   view != NULL, valid domain, valid alias, valid attrs.
 * ensures:    free slot populated with sealed key, MAC, and audit log entry.
 * terminates: O(view->key_capacity)
 * effects:    updates view->keys, *view->key_count, *view->next_handle, audit_log.
 */
static kira_aks_status_t aks_view_register_key_ns(aks_store_view_t *view,
                                                  kira_aks_key_domain_t domain,
                                                  uint32_t uid,
                                                  int64_t namespace_id,
                                                  const char *alias,
                                                  const kira_aks_auth_attrs_t *attrs,
                                                  uint64_t now_sec,
                                                  kira_aks_key_entry_t *out_entry) {
    if (out_entry != NULL) {
        kira_aks_zeroize(out_entry, sizeof(*out_entry));
    }
    if (view == NULL || view->keys == NULL || view->key_count == NULL ||
        view->next_handle == NULL || view->root_attest_key == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias) || !aks_valid_attrs(attrs)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (view->key_capacity == 0U || *view->key_count >= view->key_capacity) {
        return KIRA_AKS_ERR_FULL;
    }
    if (aks_find_slot_ns(view->keys, view->key_capacity, domain, uid, namespace_id, alias) >= 0) {
        return KIRA_AKS_ERR_EXISTS;
    }

    if (*view->next_handle == 0U) {
        *view->next_handle = 1U;
    }
    if (*view->next_handle == UINT64_MAX) {
        return KIRA_AKS_ERR_FULL;
    }

    ssize_t free_slot = -1;
    for (size_t i = 0U; i < view->key_capacity; ++i) {
        if (!view->keys[i].in_use && view->keys[i].slot_state == KIRA_AKS_SLOT_EMPTY) {
            free_slot = (ssize_t)i;
            break;
        }
    }
    if (free_slot < 0) {
        return KIRA_AKS_ERR_FULL;
    }

    kira_aks_key_entry_t *entry = &view->keys[(size_t)free_slot];
    kira_aks_zeroize(entry, sizeof(*entry));
    entry->in_use = true;
    entry->revoked = false;
    entry->slot_state = KIRA_AKS_SLOT_ACTIVE;
    entry->domain = domain;
    entry->uid = uid;
    entry->namespace_id = namespace_id;
    size_t alias_len = strnlen(alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    memcpy(entry->alias, alias, alias_len);
    entry->alias[alias_len] = '\0';
    entry->key_handle = (*view->next_handle)++;
    entry->created_at_sec = now_sec;
    uint32_t epoch = (view->anti_rollback_epoch != NULL) ? *view->anti_rollback_epoch : 1U;
    entry->created_epoch = epoch;
    entry->min_allowed_epoch = epoch;
    entry->attrs = *attrs;
    entry->remaining_uses_this_boot = attrs->max_uses_per_boot;
    entry->total_uses = 0U;
    entry->last_used_sec = 0U;

    aks_seal_key_material(view->root_attest_key, view->deterministic_seed, entry);
    aks_compute_key_blob_digest(view->root_attest_key, entry, entry->key_blob_digest);

    (*view->key_count)++;
    aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_REGISTER,
                          domain, uid, namespace_id, entry->key_handle,
                          true, KIRA_AKS_DENY_NONE);
    if (out_entry != NULL) {
        *out_entry = *entry;
    }
    return KIRA_AKS_OK;
}

/*
 * Fetch a key from a store view after verifying scope match and key-blob MAC.
 * requires:   view != NULL, valid domain, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(view->key_capacity)
 * effects:    writes *out_entry on success.
 */
static kira_aks_status_t aks_view_get_key_ns(const aks_store_view_t *view,
                                             kira_aks_key_domain_t domain,
                                             uint32_t uid,
                                             int64_t namespace_id,
                                             const char *alias,
                                             kira_aks_key_entry_t *out_entry) {
    if (out_entry != NULL) {
        kira_aks_zeroize(out_entry, sizeof(*out_entry));
    }
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias) || out_entry == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (entry->uid != uid || entry->domain != domain ||
        entry->namespace_id != namespace_id ||
        !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return KIRA_AKS_ERR_DENIED;
    }
    *out_entry = *entry;
    return KIRA_AKS_OK;
}

/*
 * Transition an ACTIVE slot to SUSPENDED in a store view.
 * requires:   view != NULL, valid domain, valid alias.
 * ensures:    ACTIVE -> SUSPENDED; REVOKED or non-ACTIVE returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(view->key_capacity)
 * effects:    mutates slot_state and audit_log.
 */
static kira_aks_status_t aks_view_suspend_key_ns(aks_store_view_t *view,
                                                 kira_aks_key_domain_t domain,
                                                 uint32_t uid,
                                                 int64_t namespace_id,
                                                 const char *alias) {
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (!aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_SUSPEND,
                              domain, uid, namespace_id, entry->key_handle,
                              false, KIRA_AKS_DENY_BLOB_TAMPERED);
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->revoked || entry->slot_state != KIRA_AKS_SLOT_ACTIVE) {
        return KIRA_AKS_ERR_BAD_STATE;
    }
    entry->slot_state = KIRA_AKS_SLOT_SUSPENDED;
    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_SUSPEND,
                          domain, uid, namespace_id, entry->key_handle,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Transition a SUSPENDED slot back to ACTIVE in a store view.
 * requires:   view != NULL, valid domain, valid alias.
 * ensures:    SUSPENDED -> ACTIVE; REVOKED or non-SUSPENDED returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(view->key_capacity)
 * effects:    mutates slot_state and audit_log.
 */
static kira_aks_status_t aks_view_resume_key_ns(aks_store_view_t *view,
                                                kira_aks_key_domain_t domain,
                                                uint32_t uid,
                                                int64_t namespace_id,
                                                const char *alias) {
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (!aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_RESUME,
                              domain, uid, namespace_id, entry->key_handle,
                              false, KIRA_AKS_DENY_BLOB_TAMPERED);
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->revoked || entry->slot_state != KIRA_AKS_SLOT_SUSPENDED) {
        return KIRA_AKS_ERR_BAD_STATE;
    }
    entry->slot_state = KIRA_AKS_SLOT_ACTIVE;
    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_RESUME,
                          domain, uid, namespace_id, entry->key_handle,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Permanently revoke a key in a store view.
 * requires:   view != NULL, valid domain, valid alias.
 * ensures:    matching slot marked REVOKED iff found.
 * terminates: O(view->key_capacity)
 * effects:    mutates slot revoked flag, slot_state, and audit_log.
 */
static kira_aks_status_t aks_view_revoke_key_ns(aks_store_view_t *view,
                                                kira_aks_key_domain_t domain,
                                                uint32_t uid,
                                                int64_t namespace_id,
                                                const char *alias) {
    if (view == NULL || view->keys == NULL || !aks_valid_domain(domain) || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    entry->revoked = true;
    entry->slot_state = KIRA_AKS_SLOT_REVOKED;
    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_REVOKE,
                          domain, uid, namespace_id, entry->key_handle,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Zeroize and delete a key in a store view.
 * requires:   view != NULL, valid domain, valid alias.
 * ensures:    matching slot zeroized, slot_state == EMPTY, and *view->key_count decremented.
 * terminates: O(view->key_capacity)
 * effects:    zeroizes slot, updates key_count and audit_log.
 */
static kira_aks_status_t aks_view_delete_key_ns(aks_store_view_t *view,
                                                kira_aks_key_domain_t domain,
                                                uint32_t uid,
                                                int64_t namespace_id,
                                                const char *alias) {
    if (view == NULL || view->keys == NULL || view->key_count == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    uint64_t handle = view->keys[(size_t)slot].key_handle;
    view->keys[(size_t)slot].slot_state = KIRA_AKS_SLOT_ZEROIZED;
    kira_aks_zeroize(&view->keys[(size_t)slot], sizeof(view->keys[(size_t)slot]));
    /* Zeroized memory has slot_state == KIRA_AKS_SLOT_EMPTY (0) and in_use == false */
    if (*view->key_count > 0U) {
        (*view->key_count)--;
    }
    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_DELETE,
                          domain, uid, namespace_id, handle,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Zeroize and delete all keys belonging to uid in a store view.
 * requires:   view != NULL.
 * ensures:    all slots with uid removed and zeroized; returns count removed.
 * terminates: O(view->key_capacity)
 * effects:    zeroizes matching slots and updates key_count.
 */
static size_t aks_view_delete_all_for_uid(aks_store_view_t *view, uint32_t uid) {
    if (view == NULL || view->keys == NULL || view->key_count == NULL) {
        return 0U;
    }
    size_t removed = 0U;
    for (size_t i = 0U; i < view->key_capacity; ++i) {
        if (view->keys[i].in_use && view->keys[i].uid == uid) {
            uint64_t handle = view->keys[i].key_handle;
            kira_aks_key_domain_t dom = view->keys[i].domain;
            int64_t ns = view->keys[i].namespace_id;
            view->keys[i].slot_state = KIRA_AKS_SLOT_ZEROIZED;
            kira_aks_zeroize(&view->keys[i], sizeof(view->keys[i]));
            removed++;
            if (*view->key_count > 0U) {
                (*view->key_count)--;
            }
            aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_DELETE,
                                  dom, uid, ns, handle, true, KIRA_AKS_DENY_NONE);
        }
    }
    return removed;
}

/*
 * Count active keys belonging to uid in a store view.
 * requires:   view != NULL.
 * ensures:    returns count of in-use slots matching uid.
 * terminates: O(view->key_capacity)
 * effects:    none (read-only).
 */
static size_t aks_view_count_for_uid(const aks_store_view_t *view, uint32_t uid) {
    if (view == NULL || view->keys == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < view->key_capacity; ++i) {
        if (view->keys[i].in_use && view->keys[i].uid == uid) {
            count++;
        }
    }
    return count;
}

/*
 * Advance anti-rollback epoch monotonically across a store view.
 * requires:   view != NULL, new_epoch >= *view->anti_rollback_epoch.
 * ensures:    updates *view->anti_rollback_epoch and rollback-resistant slot floors.
 * terminates: O(view->key_capacity)
 * effects:    updates epoch and rollback-resistant slots.
 */
static kira_aks_status_t aks_view_advance_epoch(aks_store_view_t *view, uint32_t new_epoch) {
    if (view == NULL || view->anti_rollback_epoch == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (new_epoch < *view->anti_rollback_epoch) {
        aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_EPOCH_STEP,
                              KIRA_AKS_DOMAIN_APP, 0U, 0, 0U,
                              false, KIRA_AKS_DENY_ROLLBACK_DETECTED);
        return KIRA_AKS_ERR_ROLLBACK;
    }
    *view->anti_rollback_epoch = new_epoch;
    if (view->keys != NULL && view->root_attest_key != NULL) {
        for (size_t i = 0U; i < view->key_capacity; ++i) {
            if (view->keys[i].in_use && view->keys[i].attrs.rollback_resistant) {
                if (!aks_verify_key_blob_digest(view->root_attest_key, &view->keys[i])) {
                    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_EPOCH_STEP,
                                          view->keys[i].domain, view->keys[i].uid,
                                          view->keys[i].namespace_id,
                                          view->keys[i].key_handle,
                                          false, KIRA_AKS_DENY_BLOB_TAMPERED);
                    continue;
                }
                if (view->keys[i].min_allowed_epoch < new_epoch) {
                    view->keys[i].min_allowed_epoch = new_epoch;
                    aks_compute_key_blob_digest(view->root_attest_key,
                                                &view->keys[i],
                                                view->keys[i].key_blob_digest);
                }
            }
        }
    }
    aks_view_record_audit(view, 0U, KIRA_AKS_AUDIT_EPOCH_STEP,
                          KIRA_AKS_DOMAIN_APP, 0U, 0, 0U,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Saturating increment for uint64_t audit/telemetry counters.
 * requires:   none (safe no-op if counter == NULL).
 * ensures:    *counter increases by 1 iff *counter < UINT64_MAX; never wraps.
 * terminates: O(1)
 * effects:    updates *counter when non-NULL and below UINT64_MAX.
 */
static inline void aks_sat_inc_u64(uint64_t *counter) {
    if (counter != NULL && *counter < UINT64_MAX) {
        (*counter)++;
    }
}

/*
 * Evaluate KeyMint policy on a store view, enforcing UID+namespace isolation,
 * key-blob MAC, lifecycle state, anti-rollback epoch, lock, purpose, time, auth, usage.
 * requires:   view != NULL, valid domain, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces all policy gates; updates usage/audit counters; writes *decision.
 * terminates: O(view->key_capacity)
 * effects:    mutates matching slot usage counters, audit counters, audit_log, and *decision.
 */
static kira_aks_status_t aks_view_authorize_op_ns(aks_store_view_t *view,
                                                  kira_aks_key_domain_t domain,
                                                  uint32_t uid,
                                                  int64_t namespace_id,
                                                  const char *alias,
                                                  uint32_t purpose,
                                                  uint64_t now_sec,
                                                  uint64_t last_user_auth_sec,
                                                  kira_aks_decision_t *decision) {
    if (decision != NULL) {
        memset(decision, 0, sizeof(*decision));
    }
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        view->auth_allow_count == NULL || view->auth_deny_count == NULL ||
        view->device_locked == NULL || !aks_valid_domain(domain) ||
        !aks_valid_alias(alias) || decision == NULL || !aks_valid_single_purpose(purpose)) {
        if (decision != NULL) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }

    /* 1. Strict (domain, uid, namespace_id, alias) isolation lookup */
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        bool other_uid = false;
        bool other_ns = false;
        aks_alias_exists_other_scope(view->keys, view->key_capacity,
                                     domain, uid, namespace_id, alias,
                                     &other_uid, &other_ns);
        decision->allowed = false;
        if (other_uid) {
            decision->reason = KIRA_AKS_DENY_UID_ISOLATION;
        } else if (other_ns) {
            decision->reason = KIRA_AKS_DENY_NAMESPACE_ISOLATION;
        } else {
            decision->reason = KIRA_AKS_DENY_KEY_NOT_FOUND;
        }
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, 0U,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];

    /* 2. Key-blob MAC integrity & UID/namespace defense-in-depth check */
    if (entry->uid != uid || entry->domain != domain ||
        entry->namespace_id != namespace_id ||
        !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_BLOB_TAMPERED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    decision->security_level = entry->attrs.security_level;
    decision->key_handle = entry->key_handle;
    decision->has_use_limit = (entry->attrs.max_uses_per_boot > 0U);
    decision->remaining_uses = entry->remaining_uses_this_boot;

    /* 3. Lifecycle state & revocation check */
    if (entry->revoked || entry->slot_state == KIRA_AKS_SLOT_REVOKED) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_KEY_REVOKED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->slot_state != KIRA_AKS_SLOT_ACTIVE) {
        decision->allowed = false;
        decision->reason = (entry->slot_state == KIRA_AKS_SLOT_SUSPENDED)
                               ? KIRA_AKS_DENY_KEY_SUSPENDED
                               : KIRA_AKS_DENY_BLOB_TAMPERED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    /* 4. Anti-rollback epoch check */
    uint32_t cur_epoch = (view->anti_rollback_epoch != NULL) ? *view->anti_rollback_epoch : 1U;
    if (cur_epoch < entry->min_allowed_epoch || cur_epoch < entry->created_epoch) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_ROLLBACK_DETECTED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    /* 5. Unlocked-device policy check */
    if (entry->attrs.unlocked_device_required && *view->device_locked) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_DEVICE_LOCKED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    /* 6. Purpose bitmask match */
    if ((entry->attrs.purpose_mask & purpose) != purpose) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_PURPOSE_MISMATCH;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    /* 7. Active & origination time-window checks */
    if (entry->attrs.active_not_before_sec > 0U &&
        now_sec < entry->attrs.active_not_before_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_NOT_YET_ACTIVE;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->attrs.origination_expire_sec > 0U &&
        now_sec > entry->attrs.origination_expire_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_EXPIRED;
        aks_sat_inc_u64(view->auth_deny_count);
        aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                              domain, uid, namespace_id, entry->key_handle,
                              false, decision->reason);
        return KIRA_AKS_ERR_DENIED;
    }

    /* 8. Biometric / PIN user authentication recency check */
    if (entry->attrs.auth_required) {
        if (last_user_auth_sec == 0U || last_user_auth_sec > now_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_REQUIRED;
            aks_sat_inc_u64(view->auth_deny_count);
            aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                                  domain, uid, namespace_id, entry->key_handle,
                                  false, decision->reason);
            return KIRA_AKS_ERR_DENIED;
        }
        uint64_t age = now_sec - last_user_auth_sec;
        decision->auth_age_sec = age;
        if (age > (uint64_t)entry->attrs.auth_timeout_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_EXPIRED;
            aks_sat_inc_u64(view->auth_deny_count);
            aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                                  domain, uid, namespace_id, entry->key_handle,
                                  false, decision->reason);
            return KIRA_AKS_ERR_DENIED;
        }
    } else if (last_user_auth_sec > 0U && last_user_auth_sec <= now_sec) {
        decision->auth_age_sec = now_sec - last_user_auth_sec;
    }

    /* 9. Monotonic per-boot usage limit check & atomic decrement */
    if (entry->attrs.max_uses_per_boot > 0U) {
        if (entry->remaining_uses_this_boot == 0U) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_MAX_USES_EXCEEDED;
            decision->remaining_uses = 0U;
            aks_sat_inc_u64(view->auth_deny_count);
            aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                                  domain, uid, namespace_id, entry->key_handle,
                                  false, decision->reason);
            return KIRA_AKS_ERR_DENIED;
        }
        entry->remaining_uses_this_boot--;
        decision->remaining_uses = entry->remaining_uses_this_boot;
    }

    if (entry->total_uses < UINT64_MAX) {
        entry->total_uses++;
    }
    entry->last_used_sec = now_sec;
    if (*view->auth_allow_count < UINT64_MAX) {
        (*view->auth_allow_count)++;
    }

    decision->allowed = true;
    decision->reason = KIRA_AKS_DENY_NONE;
    aks_view_record_audit(view, now_sec, KIRA_AKS_AUDIT_AUTHORIZE,
                          domain, uid, namespace_id, entry->key_handle,
                          true, KIRA_AKS_DENY_NONE);
    return KIRA_AKS_OK;
}

/*
 * Export a bounds-checked sealed key blob from a store view.
 * requires:   view != NULL, valid domain, valid alias, out_blob != NULL.
 * ensures:    verifies slot MAC, writes bounded *out_blob with HMAC tag.
 * terminates: O(view->key_capacity)
 * effects:    writes *out_blob.
 */
static kira_aks_status_t aks_view_export_key_blob(const aks_store_view_t *view,
                                                  kira_aks_key_domain_t domain,
                                                  uint32_t uid,
                                                  int64_t namespace_id,
                                                  const char *alias,
                                                  kira_aks_sealed_blob_t *out_blob) {
    if (out_blob != NULL) {
        kira_aks_zeroize(out_blob, sizeof(*out_blob));
    }
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias) || out_blob == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (!aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->revoked || entry->slot_state != KIRA_AKS_SLOT_ACTIVE ||
        entry->sealed_key_len == 0U ||
        entry->sealed_key_len > KIRA_AKS_MAX_SEALED_KEY_LEN) {
        return KIRA_AKS_ERR_DENIED;
    }

    memset(out_blob, 0, sizeof(*out_blob));
    out_blob->magic = KIRA_AKS_KEY_BLOB_MAGIC;
    out_blob->version = KIRA_AKS_KEY_BLOB_VERSION;
    out_blob->domain = entry->domain;
    out_blob->uid = entry->uid;
    out_blob->namespace_id = entry->namespace_id;
    size_t alias_len = strnlen(entry->alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    memcpy(out_blob->alias, entry->alias, alias_len);
    out_blob->alias[alias_len] = '\0';
    out_blob->key_handle = entry->key_handle;
    out_blob->epoch = (view->anti_rollback_epoch != NULL) ? *view->anti_rollback_epoch : entry->created_epoch;
    out_blob->min_allowed_epoch = entry->min_allowed_epoch;
    out_blob->attrs = entry->attrs;
    out_blob->sealed_key_len = entry->sealed_key_len;
    memcpy(out_blob->nonce, entry->sealed_key_nonce, KIRA_AKS_NONCE_LEN);
    memcpy(out_blob->sealed_key, entry->sealed_key_blob, entry->sealed_key_len);
    aks_compute_sealed_blob_mac(view->root_attest_key, out_blob, out_blob->mac);
    return KIRA_AKS_OK;
}

/*
 * Verify an exported sealed key blob against root_attest_key and current epoch.
 * requires:   root_attest_key != NULL, blob != NULL.
 * ensures:    returns KIRA_AKS_OK iff magic, version, bounds, epoch, and MAC match.
 * terminates: O(1)
 * effects:    none (zeroizes expected_mac).
 */
static kira_aks_status_t aks_verify_sealed_blob_with_key(
    const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
    uint32_t current_epoch,
    const kira_aks_sealed_blob_t *blob) {
    if (root_attest_key == NULL || blob == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (blob->magic != KIRA_AKS_KEY_BLOB_MAGIC ||
        blob->version != KIRA_AKS_KEY_BLOB_VERSION ||
        !aks_valid_domain(blob->domain) ||
        !aks_valid_alias(blob->alias) ||
        !aks_valid_attrs(&blob->attrs) ||
        blob->key_handle == 0U ||
        blob->sealed_key_len == 0U ||
        blob->sealed_key_len > KIRA_AKS_MAX_SEALED_KEY_LEN) {
        return KIRA_AKS_ERR_INVAL;
    }
    uint8_t expected_mac[KIRA_AKS_DIGEST_LEN];
    aks_compute_sealed_blob_mac(root_attest_key, blob, expected_mac);
    bool ok = aks_consttime_eq(expected_mac, blob->mac, KIRA_AKS_DIGEST_LEN);
    kira_aks_memzero(expected_mac, sizeof(expected_mac));
    if (!ok) {
        return KIRA_AKS_ERR_DENIED;
    }
    if (blob->epoch < blob->min_allowed_epoch ||
        current_epoch < blob->min_allowed_epoch ||
        (blob->attrs.rollback_resistant && blob->epoch < current_epoch)) {
        return KIRA_AKS_ERR_ROLLBACK;
    }
    return KIRA_AKS_OK;
}

/*
 * Generate a 2-tier hardware-chained attestation record from a store view.
 * requires:   view != NULL, valid domain, valid alias, out_attest != NULL,
 *             challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    verifies key-blob MAC and writes signed *out_attest.
 * terminates: O(view->key_capacity)
 * effects:    writes *out_attest.
 */
static kira_aks_status_t aks_view_generate_attestation_ns(const aks_store_view_t *view,
                                                          kira_aks_key_domain_t domain,
                                                          uint32_t uid,
                                                          int64_t namespace_id,
                                                          const char *alias,
                                                          const uint8_t *challenge,
                                                          size_t challenge_len,
                                                          uint64_t now_sec,
                                                          kira_aks_attestation_t *out_attest) {
    if (out_attest != NULL) {
        kira_aks_zeroize(out_attest, sizeof(*out_attest));
    }
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        view->verified_boot_state == NULL || view->boot_device_locked == NULL ||
        view->os_version == NULL || view->os_patchlevel == NULL ||
        view->boot_generation == NULL ||
        !aks_valid_domain(domain) || !aks_valid_alias(alias) || out_attest == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        (challenge_len > 0U && challenge == NULL)) {
        return KIRA_AKS_ERR_INVAL;
    }

    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }

    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (entry->uid != uid || entry->domain != domain ||
        entry->namespace_id != namespace_id ||
        !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (entry->revoked || entry->slot_state != KIRA_AKS_SLOT_ACTIVE) {
        return KIRA_AKS_ERR_DENIED;
    }

    memset(out_attest, 0, sizeof(*out_attest));
    out_attest->domain = entry->domain;
    out_attest->uid = entry->uid;
    out_attest->namespace_id = entry->namespace_id;
    size_t alias_len = strnlen(entry->alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    memcpy(out_attest->alias, entry->alias, alias_len);
    out_attest->alias[alias_len] = '\0';
    out_attest->key_handle = entry->key_handle;
    out_attest->keymint_security_level = entry->attrs.security_level;
    out_attest->attestation_security_level = entry->attrs.security_level;
    out_attest->verified_boot_state = *view->verified_boot_state;
    out_attest->boot_device_locked = *view->boot_device_locked;
    out_attest->os_version = *view->os_version;
    out_attest->os_patchlevel = *view->os_patchlevel;
    out_attest->boot_generation = *view->boot_generation;
    out_attest->anti_rollback_epoch = (view->anti_rollback_epoch != NULL)
                                          ? *view->anti_rollback_epoch
                                          : 1U;
    out_attest->issued_at_sec = now_sec;
    out_attest->attrs = entry->attrs;
    out_attest->challenge_len = challenge_len;
    if (challenge_len > 0U) {
        memcpy(out_attest->challenge, challenge, challenge_len);
    }

    aks_compute_attestation_digest(view->root_attest_key, out_attest, out_attest->attestation_digest);
    return KIRA_AKS_OK;
}

/*
 * Verify 2-tier hardware-chained attestation record against root_attest_key and policy.
 * requires:   root_attest_key != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, epoch, and policy checks pass.
 * terminates: O(1)
 * effects:    none (zeroizes expected_digest).
 */
static kira_aks_status_t aks_verify_attestation_with_key(
    const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
    const kira_aks_attestation_t *attest,
    const uint8_t *expected_challenge,
    size_t expected_challenge_len,
    const kira_aks_attest_policy_t *policy) {
    if (root_attest_key == NULL || attest == NULL || policy == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (expected_challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        (expected_challenge_len > 0U && expected_challenge == NULL)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (attest->challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        attest->key_handle == 0U ||
        !aks_valid_domain(attest->domain) ||
        !aks_valid_alias(attest->alias) ||
        !aks_valid_security_level(attest->keymint_security_level) ||
        !aks_valid_security_level(attest->attestation_security_level) ||
        !aks_valid_boot_state(attest->verified_boot_state) ||
        !aks_valid_attrs(&attest->attrs)) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 1. Verify hardware-bound 2-tier HMAC-SHA256 attestation digest */
    uint8_t expected_digest[KIRA_AKS_DIGEST_LEN];
    aks_compute_attestation_digest(root_attest_key, attest, expected_digest);
    bool digest_ok = aks_consttime_eq(expected_digest, attest->attestation_digest, KIRA_AKS_DIGEST_LEN);
    kira_aks_zeroize(expected_digest, sizeof(expected_digest));
    if (!digest_ok) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 2. Verify attestation challenge binding in constant time */
    if (attest->challenge_len != expected_challenge_len) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (expected_challenge_len > 0U &&
        !aks_consttime_eq(attest->challenge, expected_challenge, expected_challenge_len)) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 3. Verify KeyMint & attestation security level floor */
    if (attest->keymint_security_level < policy->min_security_level ||
        attest->attestation_security_level < policy->min_security_level) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 4. Verify Verified Boot, bootloader lock & anti-rollback policies */
    if (policy->require_verified_boot &&
        attest->verified_boot_state != KIRA_AKS_BOOT_VERIFIED) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (policy->require_boot_locked && !attest->boot_device_locked) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (policy->require_rollback_resistance && !attest->attrs.rollback_resistant) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (policy->min_epoch > 0U && attest->anti_rollback_epoch < policy->min_epoch) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 5. Verify OS version & security patchlevel floors */
    if (attest->os_version < policy->min_os_version ||
        attest->os_patchlevel < policy->min_os_patchlevel) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 6. Verify required key purposes */
    if ((attest->attrs.purpose_mask & policy->required_purpose_mask) !=
        policy->required_purpose_mask) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    return KIRA_AKS_OK;
}

/*
 * Build a 3-certificate DER-framed attestation chain from *attest.
 * requires:   root_attest_key != NULL, attest != NULL, out_chain != NULL.
 * ensures:    populates leaf, intermediate, and root DER certs with MACs.
 * terminates: O(1)
 * effects:    writes *out_chain.
 */
static kira_aks_status_t aks_build_cert_chain_with_key(
    const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
    const kira_aks_attestation_t *attest,
    kira_aks_cert_chain_t *out_chain) {
    if (out_chain != NULL) {
        kira_aks_zeroize(out_chain, sizeof(*out_chain));
    }
    if (root_attest_key == NULL || attest == NULL || out_chain == NULL ||
        attest->key_handle == 0U || !aks_valid_domain(attest->domain) ||
        !aks_valid_alias(attest->alias) || !aks_valid_attrs(&attest->attrs) ||
        attest->challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        !aks_valid_boot_state(attest->verified_boot_state)) {
        return KIRA_AKS_ERR_INVAL;
    }
    out_chain->magic = KIRA_AKS_CERT_BLOB_MAGIC;
    out_chain->uid = attest->uid;
    out_chain->domain = attest->domain;
    out_chain->namespace_id = attest->namespace_id;
    out_chain->key_handle = attest->key_handle;
    out_chain->anti_rollback_epoch = attest->anti_rollback_epoch;
    out_chain->cert_count = 3U;

    for (uint32_t tier = 0U; tier < 3U; ++tier) {
        aks_encode_der_cert_tier(root_attest_key, attest, tier, &out_chain->certs[tier]);
        if (out_chain->certs[tier].der_len == 0U ||
            !aks_validate_der_bounds(out_chain->certs[tier].der_bytes,
                                     out_chain->certs[tier].der_len)) {
            kira_aks_zeroize(out_chain, sizeof(*out_chain));
            return KIRA_AKS_ERR_ATTEST_FAIL;
        }
    }
    aks_compute_cert_chain_digest(root_attest_key, out_chain, out_chain->chain_digest);
    return KIRA_AKS_OK;
}

/*
 * Verify a DER-framed hardware attestation certificate chain.
 * requires:   root_attest_key != NULL, chain != NULL.
 * ensures:    returns KIRA_AKS_OK iff magic, depth, DER bounds, epoch, and all MACs pass.
 * terminates: O(KIRA_AKS_MAX_CERT_CHAIN_DEPTH)
 * effects:    none (zeroizes temporary MAC buffers).
 */
static kira_aks_status_t aks_verify_cert_chain_with_key(
    const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
    uint32_t min_epoch,
    const kira_aks_cert_chain_t *chain,
    uint32_t expected_uid,
    uint64_t expected_key_handle) {
    if (root_attest_key == NULL || chain == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (chain->magic != KIRA_AKS_CERT_BLOB_MAGIC ||
        chain->cert_count == 0U ||
        chain->cert_count > KIRA_AKS_MAX_CERT_CHAIN_DEPTH ||
        !aks_valid_domain(chain->domain) ||
        chain->uid != expected_uid ||
        chain->key_handle == 0U ||
        chain->key_handle != expected_key_handle) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    static const uint8_t cert_domain[] = "KIRAOS-KEYMINT-CERT-ENTRY-V1";
    bool have_ref_binding = false;
    uint32_t ref_boot_state = 0U;
    uint32_t ref_os_version = 0U;
    uint32_t ref_os_patchlevel = 0U;
    uint8_t ref_attest_digest[KIRA_AKS_DIGEST_LEN];
    memset(ref_attest_digest, 0, sizeof(ref_attest_digest));
    for (uint32_t tier = 0U; tier < chain->cert_count; ++tier) {
        const kira_aks_cert_entry_t *c = &chain->certs[tier];
        if (!aks_validate_der_bounds(c->der_bytes, c->der_len)) {
            kira_aks_memzero(ref_attest_digest, sizeof(ref_attest_digest));
            return KIRA_AKS_ERR_ATTEST_FAIL;
        }
        /* Defense-in-depth: cross-check embedded binding fields on canonical 77-byte DER certs */
        if (c->der_len == 77U && c->der_bytes[0] == 0x30U && c->der_bytes[1] == 75U &&
            c->der_bytes[2] == 0x04U && c->der_bytes[3] == 73U) {
            const uint8_t *b = &c->der_bytes[4];
            uint32_t c_tier = (uint32_t)b[0];
            uint32_t c_domain = ((uint32_t)b[1] << 24) | ((uint32_t)b[2] << 16) |
                                ((uint32_t)b[3] << 8) | (uint32_t)b[4];
            uint32_t c_uid = ((uint32_t)b[5] << 24) | ((uint32_t)b[6] << 16) |
                             ((uint32_t)b[7] << 8) | (uint32_t)b[8];
            uint64_t c_ns = 0U;
            uint64_t c_handle = 0U;
            for (size_t i = 0U; i < 8U; ++i) {
                c_ns = (c_ns << 8) | (uint64_t)b[9U + i];
                c_handle = (c_handle << 8) | (uint64_t)b[17U + i];
            }
            uint32_t c_epoch = ((uint32_t)b[25] << 24) | ((uint32_t)b[26] << 16) |
                               ((uint32_t)b[27] << 8) | (uint32_t)b[28];
            uint32_t c_boot_state = ((uint32_t)b[29] << 24) | ((uint32_t)b[30] << 16) |
                                    ((uint32_t)b[31] << 8) | (uint32_t)b[32];
            uint32_t c_os_version = ((uint32_t)b[33] << 24) | ((uint32_t)b[34] << 16) |
                                    ((uint32_t)b[35] << 8) | (uint32_t)b[36];
            uint32_t c_os_patchlevel = ((uint32_t)b[37] << 24) | ((uint32_t)b[38] << 16) |
                                       ((uint32_t)b[39] << 8) | (uint32_t)b[40];
            if (c_tier != tier ||
                c_domain != (uint32_t)chain->domain ||
                c_uid != chain->uid ||
                c_ns != (uint64_t)chain->namespace_id ||
                c_handle != chain->key_handle ||
                c_epoch != chain->anti_rollback_epoch ||
                !aks_valid_boot_state((kira_aks_boot_state_t)c_boot_state)) {
                kira_aks_memzero(ref_attest_digest, sizeof(ref_attest_digest));
                return KIRA_AKS_ERR_ATTEST_FAIL;
            }
            if (!have_ref_binding) {
                have_ref_binding = true;
                ref_boot_state = c_boot_state;
                ref_os_version = c_os_version;
                ref_os_patchlevel = c_os_patchlevel;
                memcpy(ref_attest_digest, &b[41], KIRA_AKS_DIGEST_LEN);
            } else if (c_boot_state != ref_boot_state ||
                       c_os_version != ref_os_version ||
                       c_os_patchlevel != ref_os_patchlevel ||
                       !aks_consttime_eq(&b[41], ref_attest_digest, KIRA_AKS_DIGEST_LEN)) {
                kira_aks_memzero(ref_attest_digest, sizeof(ref_attest_digest));
                return KIRA_AKS_ERR_ATTEST_FAIL;
            }
        }
        uint8_t expected_cert_mac[KIRA_AKS_DIGEST_LEN];
        aks_hmac_sha256_ctx_t cctx;
        aks_hmac_sha256_init(&cctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
        aks_hmac_sha256_update(&cctx, cert_domain, sizeof(cert_domain) - 1U);
        aks_hmac_sha256_update_u32(&cctx, tier);
        aks_hmac_sha256_update_u32(&cctx, c->der_len);
        aks_hmac_sha256_update(&cctx, c->der_bytes, c->der_len);
        aks_hmac_sha256_final(&cctx, expected_cert_mac);
        bool cert_ok = aks_consttime_eq(expected_cert_mac, c->cert_mac, KIRA_AKS_DIGEST_LEN);
        kira_aks_memzero(expected_cert_mac, sizeof(expected_cert_mac));
        if (!cert_ok) {
            kira_aks_memzero(ref_attest_digest, sizeof(ref_attest_digest));
            return KIRA_AKS_ERR_ATTEST_FAIL;
        }
    }
    kira_aks_memzero(ref_attest_digest, sizeof(ref_attest_digest));

    uint8_t expected_chain_mac[KIRA_AKS_DIGEST_LEN];
    aks_compute_cert_chain_digest(root_attest_key, chain, expected_chain_mac);
    bool chain_ok = aks_consttime_eq(expected_chain_mac, chain->chain_digest, KIRA_AKS_DIGEST_LEN);
    kira_aks_memzero(expected_chain_mac, sizeof(expected_chain_mac));
    if (!chain_ok) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (chain->anti_rollback_epoch < min_epoch) {
        return KIRA_AKS_ERR_ROLLBACK;
    }
    return KIRA_AKS_OK;
}

/* ============================================================================
 * Public API implementation: fixed store
 * ============================================================================ */

/*
 * Initialize keystore deterministically with a caller-supplied 32-byte root seed.
 * requires:   store != NULL, seed != NULL.
 * ensures:    returns KIRA_AKS_OK and initializes *store with seed, or KIRA_AKS_ERR_INVAL.
 * terminates: O(sizeof(*store))
 * effects:    writes *store.
 */
kira_aks_status_t kira_aks_store_init_with_seed(kira_aks_store_t *store,
                                                const uint8_t seed[KIRA_AKS_DIGEST_LEN]) {
    if (store == NULL || seed == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    kira_aks_zeroize(store, sizeof(*store));
    store->next_handle = 1U;
    store->boot_generation = 1U;
    store->anti_rollback_epoch = 1U;
    store->deterministic_seed = true;
    store->device_locked = false;
    store->verified_boot_state = KIRA_AKS_BOOT_VERIFIED;
    store->boot_device_locked = true;
    store->os_version = 100U;
    store->os_patchlevel = 202612U;
    memcpy(store->root_attest_key, seed, KIRA_AKS_DIGEST_LEN);
    return KIRA_AKS_OK;
}

/*
 * Initialize keystore with CSPRNG-derived root attestation key.
 * requires:   store != NULL (no-op if NULL).
 * ensures:    store is zeroized, platform defaults set, root_attest_key populated.
 * terminates: O(sizeof(*store))
 * effects:    reads OS entropy and initializes *store.
 */
void kira_aks_store_init(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    uint8_t random_seed[KIRA_AKS_DIGEST_LEN];
    aks_provision_seed(store, random_seed);
    if (kira_aks_store_init_with_seed(store, random_seed) == KIRA_AKS_OK) {
        store->deterministic_seed = false;
    }
    kira_aks_zeroize(random_seed, sizeof(random_seed));
}

/*
 * Securely wipe all key slots and root attestation key in *store.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    all bytes of *store are zeroized.
 * terminates: O(sizeof(*store))
 * effects:    zeroizes *store.
 */
void kira_aks_store_destroy(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    kira_aks_zeroize(store->root_attest_key, sizeof(store->root_attest_key));
    kira_aks_zeroize(store->keys, sizeof(store->keys));
    kira_aks_zeroize(store, sizeof(*store));
}

/*
 * Configure verified boot state, bootloader lock, OS version, and patchlevel.
 * Rejects OS version or patchlevel downgrade below current anti-rollback floor.
 * requires:   store != NULL, boot_state is a valid kira_aks_boot_state_t.
 * ensures:    returns KIRA_AKS_OK on update, KIRA_AKS_ERR_ROLLBACK on downgrade,
 *             or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates platform metadata fields in *store.
 */
kira_aks_status_t kira_aks_configure_platform(kira_aks_store_t *store,
                                              kira_aks_boot_state_t boot_state,
                                              bool boot_device_locked,
                                              uint32_t os_version,
                                              uint32_t os_patchlevel) {
    if (store == NULL || !aks_valid_boot_state(boot_state)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (os_version < store->os_version || os_patchlevel < store->os_patchlevel) {
        return KIRA_AKS_ERR_ROLLBACK;
    }
    store->verified_boot_state = boot_state;
    store->boot_device_locked = boot_device_locked;
    store->os_version = os_version;
    store->os_patchlevel = os_patchlevel;
    return KIRA_AKS_OK;
}

/*
 * Monotonically advance the anti-rollback security epoch on *store.
 * requires:   store != NULL, new_epoch >= store->anti_rollback_epoch.
 * ensures:    returns KIRA_AKS_OK with anti_rollback_epoch updated, or
 *             KIRA_AKS_ERR_ROLLBACK if new_epoch < store->anti_rollback_epoch.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates store->anti_rollback_epoch and rollback-resistant slot floors.
 */
kira_aks_status_t kira_aks_advance_epoch(kira_aks_store_t *store, uint32_t new_epoch) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_advance_epoch(&view, new_epoch);
}

/*
 * Update runtime screen/device lock state.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    store->device_locked == locked when store != NULL.
 * terminates: O(1)
 * effects:    updates store->device_locked.
 */
void kira_aks_set_device_locked(kira_aks_store_t *store, bool locked) {
    if (store == NULL) {
        return;
    }
    store->device_locked = locked;
}

/*
 * Simulate reboot: increment boot_generation and restore per-boot usage counters.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    boot_generation incremented (saturating at UINT32_MAX) and remaining_uses_this_boot reset for active slots.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates boot_generation and key slot counters in *store.
 */
void kira_aks_on_boot_reset(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    if (store->boot_generation < UINT32_MAX) {
        store->boot_generation++;
    }
    for (size_t i = 0U; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use) {
            store->keys[i].remaining_uses_this_boot = store->keys[i].attrs.max_uses_per_boot;
        }
    }
}

/*
 * Register a new hardware-backed key scoped to (uid, alias) with key-blob MAC.
 * requires:   store != NULL, valid alias, valid attrs.
 * ensures:    new slot initialized with sealed key material and HMAC-SHA256 MAC.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates *store and optionally *out_entry.
 */
kira_aks_status_t kira_aks_register_key(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        const kira_aks_auth_attrs_t *attrs,
                                        uint64_t now_sec,
                                        kira_aks_key_entry_t *out_entry) {
    return kira_aks_register_key_ns(store, KIRA_AKS_DOMAIN_APP, uid, 0,
                                    alias, attrs, now_sec, out_entry);
}

/*
 * Register a new hardware-backed key scoped to (domain, uid, namespace_id, alias).
 * requires:   store != NULL, valid domain, valid alias, valid attrs.
 * ensures:    new slot initialized with namespace isolation and sealed key material.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates *store and optionally *out_entry.
 */
kira_aks_status_t kira_aks_register_key_ns(kira_aks_store_t *store,
                                           kira_aks_key_domain_t domain,
                                           uint32_t uid,
                                           int64_t namespace_id,
                                           const char *alias,
                                           const kira_aks_auth_attrs_t *attrs,
                                           uint64_t now_sec,
                                           kira_aks_key_entry_t *out_entry) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_register_key_ns(&view, domain, uid, namespace_id,
                                    alias, attrs, now_sec, out_entry);
}

/*
 * Fetch a key entry scoped to (uid, alias) after verifying its key-blob MAC.
 * requires:   store != NULL, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_get_key(const kira_aks_store_t *store,
                                   uint32_t uid,
                                   const char *alias,
                                   kira_aks_key_entry_t *out_entry) {
    return kira_aks_get_key_ns(store, KIRA_AKS_DOMAIN_APP, uid, 0, alias, out_entry);
}

/*
 * Fetch a key entry scoped to (domain, uid, namespace_id, alias) after MAC check.
 * requires:   store != NULL, valid domain, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_get_key_ns(const kira_aks_store_t *store,
                                      kira_aks_key_domain_t domain,
                                      uint32_t uid,
                                      int64_t namespace_id,
                                      const char *alias,
                                      kira_aks_key_entry_t *out_entry) {
    if (store == NULL) {
        if (out_entry != NULL) {
            kira_aks_zeroize(out_entry, sizeof(*out_entry));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_get_key_ns(&view, domain, uid, namespace_id, alias, out_entry);
}

/*
 * Temporarily suspend an active key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    ACTIVE slot transitions to SUSPENDED; REVOKED returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    mutates slot_state on matching slot.
 */
kira_aks_status_t kira_aks_suspend_key(kira_aks_store_t *store,
                                       uint32_t uid,
                                       const char *alias) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_suspend_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Resume a suspended key scoped to (uid, alias) back to ACTIVE.
 * requires:   store != NULL, valid alias.
 * ensures:    SUSPENDED slot transitions to ACTIVE; REVOKED returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    mutates slot_state on matching slot.
 */
kira_aks_status_t kira_aks_resume_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_resume_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Permanently revoke a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    slot marked REVOKED iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    sets revoked = true and slot_state = KIRA_AKS_SLOT_REVOKED.
 */
kira_aks_status_t kira_aks_revoke_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_revoke_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Zeroize and delete a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    matching slot zeroized and key_count decremented iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    zeroizes matching slot and updates store->key_count.
 */
kira_aks_status_t kira_aks_delete_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_delete_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Zeroize and delete all keys belonging to uid.
 * requires:   none (returns 0 if store == NULL).
 * ensures:    all slots with slot.uid == uid zeroized; returns count removed.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    zeroizes matching slots and updates store->key_count.
 */
size_t kira_aks_delete_all_for_uid(kira_aks_store_t *store, uint32_t uid) {
    if (store == NULL) {
        return 0U;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_delete_all_for_uid(&view, uid);
}

/*
 * Count active keys belonging to uid.
 * requires:   none (returns 0 if store == NULL).
 * ensures:    returns exact count of in-use slots matching uid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    none (read-only).
 */
size_t kira_aks_count_for_uid(const kira_aks_store_t *store, uint32_t uid) {
    if (store == NULL) {
        return 0U;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_count_for_uid(&view, uid);
}

/*
 * Evaluate KeyMint authorization policy for (uid, alias, purpose) at now_sec.
 * requires:   store != NULL, valid alias, single-bit purpose, decision != NULL.
 * ensures:    verifies UID/namespace isolation, key-blob MAC, lifecycle state,
 *             anti-rollback epoch, lock state, purpose, time window, auth recency,
 *             and per-boot usage limit.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates usage/audit counters in *store and populates *decision.
 */
kira_aks_status_t kira_aks_authorize_op(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        uint32_t purpose,
                                        uint64_t now_sec,
                                        uint64_t last_user_auth_sec,
                                        kira_aks_decision_t *decision) {
    return kira_aks_authorize_op_ns(store, KIRA_AKS_DOMAIN_APP, uid, 0,
                                      alias, purpose, now_sec,
                                      last_user_auth_sec, decision);
}

/*
 * Evaluate KeyMint authorization policy for (domain, uid, namespace_id, alias, purpose).
 * requires:   store != NULL, valid domain, valid alias, single-bit purpose, decision != NULL.
 * ensures:    verifies UID+namespace isolation and all KeyMint policy gates.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates usage/audit counters in *store and populates *decision.
 */
kira_aks_status_t kira_aks_authorize_op_ns(kira_aks_store_t *store,
                                           kira_aks_key_domain_t domain,
                                           uint32_t uid,
                                           int64_t namespace_id,
                                           const char *alias,
                                           uint32_t purpose,
                                           uint64_t now_sec,
                                           uint64_t last_user_auth_sec,
                                           kira_aks_decision_t *decision) {
    if (store == NULL) {
        if (decision != NULL) {
            memset(decision, 0, sizeof(*decision));
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_authorize_op_ns(&view, domain, uid, namespace_id,
                                    alias, purpose, now_sec,
                                    last_user_auth_sec, decision);
}

/*
 * Export a bounds-checked hardware-sealed key blob for (uid, alias).
 * requires:   store != NULL, valid alias, out_blob != NULL.
 * ensures:    verifies slot MAC and exports bounded kira_aks_sealed_blob_t with HMAC tag.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_blob on success.
 */
kira_aks_status_t kira_aks_export_key_blob(const kira_aks_store_t *store,
                                           uint32_t uid,
                                           const char *alias,
                                           kira_aks_sealed_blob_t *out_blob) {
    if (store == NULL) {
        if (out_blob != NULL) {
            kira_aks_zeroize(out_blob, sizeof(*out_blob));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_export_key_blob(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias, out_blob);
}

/*
 * Verify a sealed key blob's magic, version, bounds, anti-rollback epoch, and MAC.
 * requires:   store != NULL, blob != NULL.
 * ensures:    returns KIRA_AKS_OK iff all structural bounds, epoch, and MAC checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_key_blob(const kira_aks_store_t *store,
                                           const kira_aks_sealed_blob_t *blob) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_sealed_blob_with_key(store->root_attest_key,
                                           store->anti_rollback_epoch,
                                           blob);
}

/*
 * Generate a hardware-bound 2-tier KeyMint attestation record for (uid, alias).
 * requires:   store != NULL, valid alias, out_attest != NULL,
 *             challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    verifies key-blob MAC and populates *out_attest with HMAC-SHA256 chain digest.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_attest.
 */
kira_aks_status_t kira_aks_generate_attestation(const kira_aks_store_t *store,
                                                uint32_t uid,
                                                const char *alias,
                                                const uint8_t *challenge,
                                                size_t challenge_len,
                                                uint64_t now_sec,
                                                kira_aks_attestation_t *out_attest) {
    if (store == NULL) {
        if (out_attest != NULL) {
            kira_aks_zeroize(out_attest, sizeof(*out_attest));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_generate_attestation_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0,
                                            alias, challenge, challenge_len,
                                            now_sec, out_attest);
}

/*
 * Verify a KeyMint attestation record's 2-tier MAC chain, challenge, epoch, and policy.
 * requires:   store != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, epoch, and policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_attestation(const kira_aks_store_t *store,
                                              const kira_aks_attestation_t *attest,
                                              const uint8_t *expected_challenge,
                                              size_t expected_challenge_len,
                                              const kira_aks_attest_policy_t *policy) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_attestation_with_key(store->root_attest_key,
                                           attest,
                                           expected_challenge,
                                           expected_challenge_len,
                                           policy);
}

/*
 * Build a bounds-checked, DER-framed hardware attestation certificate chain from *attest.
 * requires:   store != NULL, attest != NULL, out_chain != NULL.
 * ensures:    populates 3-cert chain (leaf, intermediate, hardware root) with MAC tags.
 * terminates: O(1)
 * effects:    writes *out_chain.
 */
kira_aks_status_t kira_aks_build_cert_chain(const kira_aks_store_t *store,
                                            const kira_aks_attestation_t *attest,
                                            kira_aks_cert_chain_t *out_chain) {
    if (store == NULL) {
        if (out_chain != NULL) {
            kira_aks_zeroize(out_chain, sizeof(*out_chain));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_build_cert_chain_with_key(store->root_attest_key, attest, out_chain);
}

/*
 * Verify a hardware attestation certificate chain's bounds, DER framing, MACs, and epoch.
 * requires:   store != NULL, chain != NULL.
 * ensures:    returns KIRA_AKS_OK iff depth, DER bounds, epoch, and all MACs validate.
 * terminates: O(KIRA_AKS_MAX_CERT_CHAIN_DEPTH)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_cert_chain(const kira_aks_store_t *store,
                                             const kira_aks_cert_chain_t *chain,
                                             uint32_t expected_uid,
                                             uint64_t expected_key_handle) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_cert_chain_with_key(store->root_attest_key,
                                          store->anti_rollback_epoch,
                                          chain,
                                          expected_uid,
                                          expected_key_handle);
}

/* ============================================================================
 * Public API implementation: 2 MiB MADV_HUGEPAGE Arena-Backed Vault
 * ============================================================================ */

/*
 * Initialize a 2 MiB MADV_HUGEPAGE vault deterministically with a 32-byte seed.
 * requires:   vault != NULL, seed != NULL.
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc and copies seed.
 * terminates: O(1) + arena allocation
 * effects:    maps anonymous hugepage arena and initializes *vault.
 */
kira_aks_status_t kira_aks_vault_init_with_seed(kira_aks_vault_t *vault,
                                                size_t min_key_capacity,
                                                size_t min_attest_capacity,
                                                const uint8_t seed[KIRA_AKS_DIGEST_LEN]) {
    if (vault == NULL || seed == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    kira_aks_zeroize(vault, sizeof(*vault));

    size_t key_cap = (min_key_capacity == 0U) ? KIRA_AKS_VAULT_DEFAULT_KEYS : min_key_capacity;
    size_t att_cap = (min_attest_capacity == 0U) ? KIRA_AKS_VAULT_DEFAULT_ATT : min_attest_capacity;
    size_t audit_cap = KIRA_AKS_VAULT_DEFAULT_AUDIT;

    if (key_cap > SIZE_MAX / sizeof(kira_aks_key_entry_t) ||
        att_cap > SIZE_MAX / sizeof(kira_aks_attestation_t) ||
        audit_cap > SIZE_MAX / sizeof(kira_aks_audit_entry_t)) {
        return KIRA_AKS_ERR_INVAL;
    }

    size_t keys_bytes = key_cap * sizeof(kira_aks_key_entry_t);
    size_t attest_bytes = att_cap * sizeof(kira_aks_attestation_t);
    size_t audit_bytes = audit_cap * sizeof(kira_aks_audit_entry_t);

    size_t attest_offset = kira_huge_align_up(keys_bytes, 64U);
    if (attest_offset == 0U || attest_offset > SIZE_MAX - attest_bytes) {
        return KIRA_AKS_ERR_INVAL;
    }
    size_t audit_offset = kira_huge_align_up(attest_offset + attest_bytes, 64U);
    if (audit_offset == 0U || audit_offset > SIZE_MAX - audit_bytes) {
        return KIRA_AKS_ERR_INVAL;
    }

    size_t total_bytes = audit_offset + audit_bytes;
    size_t arena_bytes = (total_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : total_bytes;

    if (!kira_huge_alloc(arena_bytes, true, &vault->arena)) {
        return KIRA_AKS_ERR_FULL;
    }
    if (!kira_huge_truss_buf_valid(&vault->arena, arena_bytes)) {
        size_t wipe_len = (vault->arena.mapped_len > 0U)
                              ? vault->arena.mapped_len
                              : arena_bytes;
        if (vault->arena.ptr != NULL && wipe_len > 0U &&
            kira_huge_truss_range_valid(vault->arena.ptr, wipe_len)) {
            kira_aks_zeroize(vault->arena.ptr, wipe_len);
        }
        kira_huge_free(&vault->arena);
        return KIRA_AKS_ERR_INVAL;
    }

    vault->arena_bytes = arena_bytes;
    vault->keys = (kira_aks_key_entry_t *)vault->arena.ptr;
    vault->key_capacity = key_cap;
    vault->key_count = 0U;
    vault->attestations = (kira_aks_attestation_t *)((uint8_t *)vault->arena.ptr + attest_offset);
    vault->attest_capacity = att_cap;
    vault->attest_count = 0U;
    vault->audit_log = (kira_aks_audit_entry_t *)((uint8_t *)vault->arena.ptr + audit_offset);
    vault->audit_capacity = audit_cap;
    vault->audit_count = 0U;
    vault->audit_head = 0U;
    vault->audit_seq = 0U;
    vault->next_handle = 1U;
    vault->boot_generation = 1U;
    vault->anti_rollback_epoch = 1U;
    vault->deterministic_seed = true;
    vault->device_locked = false;
    vault->verified_boot_state = KIRA_AKS_BOOT_VERIFIED;
    vault->boot_device_locked = true;
    vault->os_version = 100U;
    vault->os_patchlevel = 202612U;
    memcpy(vault->root_attest_key, seed, KIRA_AKS_DIGEST_LEN);
    return KIRA_AKS_OK;
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE vault with CSPRNG root key.
 * requires:   vault != NULL.
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc and seeds key.
 * terminates: O(1) + arena allocation
 * effects:    maps anonymous hugepage arena and initializes *vault.
 */
kira_aks_status_t kira_aks_vault_init(kira_aks_vault_t *vault,
                                      size_t min_key_capacity,
                                      size_t min_attest_capacity) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    uint8_t random_seed[KIRA_AKS_DIGEST_LEN];
    aks_provision_seed(vault, random_seed);
    kira_aks_status_t st = kira_aks_vault_init_with_seed(
        vault, min_key_capacity, min_attest_capacity, random_seed);
    if (st == KIRA_AKS_OK) {
        vault->deterministic_seed = false;
    }
    kira_aks_zeroize(random_seed, sizeof(random_seed));
    return st;
}

/*
 * Securely wipe the entire 2 MiB MADV_HUGEPAGE vault arena with explicit_bzero and unmap.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    arena contents and *vault metadata zeroized, arena unmapped.
 * terminates: O(arena_bytes)
 * effects:    zeroizes and unmaps vault->arena, zeroizes *vault.
 */
void kira_aks_vault_destroy(kira_aks_vault_t *vault) {
    if (vault == NULL) {
        return;
    }
    if (vault->arena.ptr != NULL) {
        size_t wipe_len = (vault->arena.mapped_len > vault->arena_bytes)
                              ? vault->arena.mapped_len
                              : vault->arena_bytes;
        if (wipe_len > 0U && kira_huge_truss_range_valid(vault->arena.ptr, wipe_len)) {
            kira_aks_zeroize(vault->arena.ptr, wipe_len);
        }
    }
    kira_huge_free(&vault->arena);
    kira_aks_zeroize(vault, sizeof(*vault));
}

/*
 * Configure platform boot/OS metadata on a vault (enforces anti-rollback floor).
 * requires:   vault != NULL, boot_state valid.
 * ensures:    returns KIRA_AKS_OK on update, KIRA_AKS_ERR_ROLLBACK on downgrade,
 *             or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates *vault platform fields.
 */
kira_aks_status_t kira_aks_vault_configure_platform(kira_aks_vault_t *vault,
                                                    kira_aks_boot_state_t boot_state,
                                                    bool boot_device_locked,
                                                    uint32_t os_version,
                                                    uint32_t os_patchlevel) {
    if (vault == NULL || !aks_valid_boot_state(boot_state)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (os_version < vault->os_version || os_patchlevel < vault->os_patchlevel) {
        return KIRA_AKS_ERR_ROLLBACK;
    }
    vault->verified_boot_state = boot_state;
    vault->boot_device_locked = boot_device_locked;
    vault->os_version = os_version;
    vault->os_patchlevel = os_patchlevel;
    return KIRA_AKS_OK;
}

/*
 * Monotonically advance the anti-rollback security epoch on a vault.
 * requires:   vault != NULL, new_epoch >= vault->anti_rollback_epoch.
 * ensures:    returns KIRA_AKS_OK with anti_rollback_epoch updated and audit logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->anti_rollback_epoch, rollback-resistant slots, and audit_log.
 */
kira_aks_status_t kira_aks_vault_advance_epoch(kira_aks_vault_t *vault, uint32_t new_epoch) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_advance_epoch(&view, new_epoch);
}

/*
 * Update runtime device lock state on a vault.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    vault->device_locked == locked when vault != NULL.
 * terminates: O(1)
 * effects:    updates vault->device_locked.
 */
void kira_aks_vault_set_device_locked(kira_aks_vault_t *vault, bool locked) {
    if (vault == NULL) {
        return;
    }
    vault->device_locked = locked;
}

/*
 * Simulate reboot on a vault: increment boot_generation and restore per-boot uses.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    boot_generation incremented (saturating at UINT32_MAX) and remaining_uses_this_boot reset.
 * terminates: O(vault->key_capacity)
 * effects:    updates *vault.
 */
void kira_aks_vault_on_boot_reset(kira_aks_vault_t *vault) {
    if (vault == NULL || vault->keys == NULL) {
        return;
    }
    if (vault->boot_generation < UINT32_MAX) {
        vault->boot_generation++;
    }
    for (size_t i = 0U; i < vault->key_capacity; ++i) {
        if (vault->keys[i].in_use) {
            vault->keys[i].remaining_uses_this_boot = vault->keys[i].attrs.max_uses_per_boot;
        }
    }
}

/*
 * Register a key in the 2 MiB MADV_HUGEPAGE vault scoped to (uid, alias).
 * requires:   vault != NULL, valid alias, valid attrs.
 * ensures:    slot populated with key-blob MAC and audit entry logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys, vault->audit_log, and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              const kira_aks_auth_attrs_t *attrs,
                                              uint64_t now_sec,
                                              kira_aks_key_entry_t *out_entry) {
    return kira_aks_vault_register_key_ns(vault, KIRA_AKS_DOMAIN_APP, uid, 0,
                                          alias, attrs, now_sec, out_entry);
}

/*
 * Register a key in the vault scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, valid attrs.
 * ensures:    slot populated with namespace isolation, MAC, and audit entry.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys, vault->audit_log, and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key_ns(kira_aks_vault_t *vault,
                                                 kira_aks_key_domain_t domain,
                                                 uint32_t uid,
                                                 int64_t namespace_id,
                                                 const char *alias,
                                                 const kira_aks_auth_attrs_t *attrs,
                                                 uint64_t now_sec,
                                                 kira_aks_key_entry_t *out_entry) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_register_key_ns(&view, domain, uid, namespace_id,
                                    alias, attrs, now_sec, out_entry);
}

/*
 * Fetch a key from the vault after verifying its key-blob MAC.
 * requires:   vault != NULL, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK iff found and MAC-valid.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_vault_get_key(const kira_aks_vault_t *vault,
                                         uint32_t uid,
                                         const char *alias,
                                         kira_aks_key_entry_t *out_entry) {
    return kira_aks_vault_get_key_ns(vault, KIRA_AKS_DOMAIN_APP, uid, 0, alias, out_entry);
}

/*
 * Fetch a key from the vault scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK iff found and MAC-valid.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_vault_get_key_ns(const kira_aks_vault_t *vault,
                                            kira_aks_key_domain_t domain,
                                            uint32_t uid,
                                            int64_t namespace_id,
                                            const char *alias,
                                            kira_aks_key_entry_t *out_entry) {
    if (vault == NULL) {
        if (out_entry != NULL) {
            kira_aks_zeroize(out_entry, sizeof(*out_entry));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault((kira_aks_vault_t *)(uintptr_t)vault);
    return aks_view_get_key_ns(&view, domain, uid, namespace_id, alias, out_entry);
}

/*
 * Suspend an active key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    ACTIVE slot transitions to SUSPENDED and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_suspend_key(kira_aks_vault_t *vault,
                                             uint32_t uid,
                                             const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_suspend_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Resume a suspended key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    SUSPENDED slot transitions to ACTIVE and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_resume_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_resume_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Permanently revoke a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot marked revoked iff found and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot in vault->keys and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_revoke_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_revoke_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Zeroize and delete a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot zeroized, key_count decremented, and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes slot and updates vault->key_count and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_delete_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_delete_key_ns(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias);
}

/*
 * Zeroize and delete all keys for uid in the vault.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    all slots matching uid zeroized; returns count removed.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes matching slots and updates vault->key_count.
 */
size_t kira_aks_vault_delete_all_for_uid(kira_aks_vault_t *vault, uint32_t uid) {
    if (vault == NULL) {
        return 0U;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_delete_all_for_uid(&view, uid);
}

/*
 * Count active keys for uid in the vault.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    returns count of active slots matching uid.
 * terminates: O(vault->key_capacity)
 * effects:    none (read-only).
 */
size_t kira_aks_vault_count_for_uid(const kira_aks_vault_t *vault, uint32_t uid) {
    if (vault == NULL) {
        return 0U;
    }
    aks_store_view_t view = aks_view_from_vault((kira_aks_vault_t *)(uintptr_t)vault);
    return aks_view_count_for_uid(&view, uid);
}

/*
 * Evaluate KeyMint authorization policy for a vault key.
 * requires:   vault != NULL, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces UID/namespace isolation, blob MAC, lifecycle state,
 *             anti-rollback epoch, lock, purpose, time, auth, usage; logs audit.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters, audit_log, and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              uint32_t purpose,
                                              uint64_t now_sec,
                                              uint64_t last_user_auth_sec,
                                              kira_aks_decision_t *decision) {
    return kira_aks_vault_authorize_op_ns(vault, KIRA_AKS_DOMAIN_APP, uid, 0,
                                            alias, purpose, now_sec,
                                            last_user_auth_sec, decision);
}

/*
 * Evaluate KeyMint authorization policy for a vault key scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces UID+namespace isolation and all KeyMint policy gates; logs audit.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters, audit_log, and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op_ns(kira_aks_vault_t *vault,
                                                 kira_aks_key_domain_t domain,
                                                 uint32_t uid,
                                                 int64_t namespace_id,
                                                 const char *alias,
                                                 uint32_t purpose,
                                                 uint64_t now_sec,
                                                 uint64_t last_user_auth_sec,
                                                 kira_aks_decision_t *decision) {
    if (vault == NULL) {
        if (decision != NULL) {
            memset(decision, 0, sizeof(*decision));
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_authorize_op_ns(&view, domain, uid, namespace_id,
                                    alias, purpose, now_sec,
                                    last_user_auth_sec, decision);
}

/*
 * Export a bounds-checked sealed key blob from a vault.
 * requires:   vault != NULL, valid alias, out_blob != NULL.
 * ensures:    verifies slot MAC and writes bounded *out_blob.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_blob.
 */
kira_aks_status_t kira_aks_vault_export_key_blob(const kira_aks_vault_t *vault,
                                                 uint32_t uid,
                                                 const char *alias,
                                                 kira_aks_sealed_blob_t *out_blob) {
    if (vault == NULL) {
        if (out_blob != NULL) {
            kira_aks_zeroize(out_blob, sizeof(*out_blob));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault((kira_aks_vault_t *)(uintptr_t)vault);
    return aks_view_export_key_blob(&view, KIRA_AKS_DOMAIN_APP, uid, 0, alias, out_blob);
}

/*
 * Verify a sealed key blob against a vault's root key and anti-rollback epoch.
 * requires:   vault != NULL, blob != NULL.
 * ensures:    returns KIRA_AKS_OK iff bounds, epoch, and MAC checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_key_blob(const kira_aks_vault_t *vault,
                                                 const kira_aks_sealed_blob_t *blob) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_sealed_blob_with_key(vault->root_attest_key,
                                           vault->anti_rollback_epoch,
                                           blob);
}

/*
 * Generate and archive a hardware-bound attestation record in the vault's attestation log.
 * requires:   vault != NULL, valid alias, out_attest != NULL.
 * ensures:    verifies key-blob MAC, generates 2-tier chain attestation, and appends to vault log.
 * terminates: O(vault->key_capacity)
 * effects:    appends to vault->attestations, vault->audit_log, and writes *out_attest.
 */
kira_aks_status_t kira_aks_vault_generate_attestation(kira_aks_vault_t *vault,
                                                      uint32_t uid,
                                                      const char *alias,
                                                      const uint8_t *challenge,
                                                      size_t challenge_len,
                                                      uint64_t now_sec,
                                                      kira_aks_attestation_t *out_attest) {
    if (vault == NULL) {
        if (out_attest != NULL) {
            kira_aks_zeroize(out_attest, sizeof(*out_attest));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    kira_aks_status_t st = aks_view_generate_attestation_ns(
        &view, KIRA_AKS_DOMAIN_APP, uid, 0, alias,
        challenge, challenge_len, now_sec, out_attest);
    if (st == KIRA_AKS_OK) {
        if (vault->attestations != NULL && vault->attest_count < vault->attest_capacity) {
            vault->attestations[vault->attest_count++] = *out_attest;
        }
        aks_view_record_audit(&view, now_sec, KIRA_AKS_AUDIT_ATTEST,
                              KIRA_AKS_DOMAIN_APP, uid, 0,
                              out_attest->key_handle, true, KIRA_AKS_DENY_NONE);
    } else {
        kira_aks_deny_reason_t deny = KIRA_AKS_DENY_INVALID_ARGS;
        if (st == KIRA_AKS_ERR_NOT_FOUND) {
            deny = KIRA_AKS_DENY_KEY_NOT_FOUND;
        } else if (st == KIRA_AKS_ERR_ATTEST_FAIL) {
            deny = KIRA_AKS_DENY_BLOB_TAMPERED;
        } else if (st == KIRA_AKS_ERR_DENIED) {
            deny = KIRA_AKS_DENY_KEY_REVOKED;
        }
        aks_view_record_audit(&view, now_sec, KIRA_AKS_AUDIT_ATTEST,
                              KIRA_AKS_DOMAIN_APP, uid, 0,
                              0U, false, deny);
    }
    return st;
}

/*
 * Verify a KeyMint attestation record against a vault's hardware attestation chain and policy.
 * requires:   vault != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, epoch, and policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_attestation(const kira_aks_vault_t *vault,
                                                    const kira_aks_attestation_t *attest,
                                                    const uint8_t *expected_challenge,
                                                    size_t expected_challenge_len,
                                                    const kira_aks_attest_policy_t *policy) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_attestation_with_key(vault->root_attest_key,
                                           attest,
                                           expected_challenge,
                                           expected_challenge_len,
                                           policy);
}

/*
 * Build a bounds-checked DER-framed attestation certificate chain using vault's root key.
 * requires:   vault != NULL, attest != NULL, out_chain != NULL.
 * ensures:    populates 3-cert chain with DER bounds and HMAC-SHA256 signatures.
 * terminates: O(1)
 * effects:    writes *out_chain.
 */
kira_aks_status_t kira_aks_vault_build_cert_chain(const kira_aks_vault_t *vault,
                                                  const kira_aks_attestation_t *attest,
                                                  kira_aks_cert_chain_t *out_chain) {
    if (vault == NULL) {
        if (out_chain != NULL) {
            kira_aks_zeroize(out_chain, sizeof(*out_chain));
        }
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_build_cert_chain_with_key(vault->root_attest_key, attest, out_chain);
}

/*
 * Verify a hardware attestation certificate chain against a vault's root key and epoch.
 * requires:   vault != NULL, chain != NULL.
 * ensures:    returns KIRA_AKS_OK iff depth, DER bounds, epoch, and MACs pass.
 * terminates: O(KIRA_AKS_MAX_CERT_CHAIN_DEPTH)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_cert_chain(const kira_aks_vault_t *vault,
                                                   const kira_aks_cert_chain_t *chain,
                                                   uint32_t expected_uid,
                                                   uint64_t expected_key_handle) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    return aks_verify_cert_chain_with_key(vault->root_attest_key,
                                          vault->anti_rollback_epoch,
                                          chain,
                                          expected_uid,
                                          expected_key_handle);
}

/*
 * Return number of valid audit entries currently held in the vault's hugepage ring buffer.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    returns count <= vault->audit_capacity.
 * terminates: O(1)
 * effects:    none (read-only).
 */
size_t kira_aks_vault_get_audit_count(const kira_aks_vault_t *vault) {
    if (vault == NULL || vault->audit_log == NULL) {
        return 0U;
    }
    return vault->audit_count;
}

/*
 * Read an audit entry by chronological index (0 = oldest retained, count-1 = newest).
 * requires:   vault != NULL, out_entry != NULL, index < kira_aks_vault_get_audit_count(vault).
 * ensures:    writes *out_entry and returns KIRA_AKS_OK, or KIRA_AKS_ERR_INVAL / KIRA_AKS_ERR_NOT_FOUND.
 * terminates: O(1)
 * effects:    writes *out_entry.
 */
kira_aks_status_t kira_aks_vault_read_audit_entry(const kira_aks_vault_t *vault,
                                                  size_t index,
                                                  kira_aks_audit_entry_t *out_entry) {
    if (out_entry != NULL) {
        memset(out_entry, 0, sizeof(*out_entry));
    }
    if (vault == NULL || vault->audit_log == NULL ||
        vault->audit_capacity == 0U || out_entry == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (vault->audit_count > vault->audit_capacity) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (index >= vault->audit_count) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    size_t oldest = (vault->audit_count < vault->audit_capacity)
                        ? 0U
                        : (vault->audit_head % vault->audit_capacity);
    size_t rem = vault->audit_capacity - oldest;
    size_t pos = (index < rem) ? (oldest + index) : (index - rem);
    *out_entry = vault->audit_log[pos];
    return KIRA_AKS_OK;
}

/* ============================================================================
 * 0-float INT8 KeyMint / Keystore LSM syscall anomaly guard
 * ============================================================================ */

/*
 * Checked saturating addition for 0-float INT8 anomaly scoring in [0, 126].
 * Reserves 127 exclusively for fail-closed invalid/corrupted/tampered states.
 * requires:   none (handles arbitrary signed int32 inputs without UB).
 * ensures:    returns clamp(acc + delta, 0, 126) with zero signed overflow or float ops.
 * terminates: O(1)
 * effects:    none (pure).
 */
static inline int32_t aks_checked_add_score_i32(int32_t acc, int32_t delta) {
    if (acc < 0) {
        acc = 0;
    } else if (acc > 126) {
        acc = 126;
    }
    if (delta <= 0) {
        return acc;
    }
    if (delta >= 126 - acc) {
        return 126;
    }
    return acc + delta;
}

/*
 * Evaluate 0-float deterministic INT8 LSM syscall anomaly score over a store view.
 * requires:   none (fail-closed 127 on NULL/invalid view or args).
 * ensures:    returns graded INT8 score in [0, 126] with zero floating-point ops;
 *             returns 0 for a clean, hardware-backed, verified-boot authorized op,
 *             and 127 exclusively on invalid inputs, corrupted state, or MAC tampering.
 * terminates: O(view->key_capacity)
 * effects:    none (read-only, 0 floating-point operations).
 */
static int8_t aks_view_score_anomaly_i8(const aks_store_view_t *view,
                                        kira_aks_key_domain_t domain,
                                        uint32_t uid,
                                        int64_t namespace_id,
                                        const char *alias,
                                        uint32_t purpose,
                                        uint64_t now_sec,
                                        uint64_t last_user_auth_sec) {
    if (view == NULL || view->keys == NULL || view->root_attest_key == NULL ||
        view->key_count == NULL || view->device_locked == NULL ||
        view->verified_boot_state == NULL || view->boot_device_locked == NULL ||
        view->auth_allow_count == NULL || view->auth_deny_count == NULL) {
        return (int8_t)127;
    }
    if (view->key_capacity == 0U ||
        *view->key_count > view->key_capacity ||
        !aks_valid_boot_state(*view->verified_boot_state) ||
        !aks_valid_domain(domain) ||
        !aks_valid_alias(alias) ||
        !aks_valid_single_purpose(purpose)) {
        return (int8_t)127;
    }

    int32_t score = 0;
    uint64_t allow_cnt = *view->auth_allow_count;
    uint64_t deny_cnt = *view->auth_deny_count;
    if (deny_cnt > 8U && allow_cnt <= (UINT64_MAX / 2U) && deny_cnt > (allow_cnt * 2U)) {
        score = aks_checked_add_score_i32(score, 16);
    }

    ssize_t slot = aks_find_slot_ns(view->keys, view->key_capacity,
                                    domain, uid, namespace_id, alias);
    if (slot < 0) {
        bool other_uid = false;
        bool other_ns = false;
        aks_alias_exists_other_scope(view->keys, view->key_capacity,
                                     domain, uid, namespace_id, alias,
                                     &other_uid, &other_ns);
        if (other_uid) {
            score = aks_checked_add_score_i32(score, 64);
        } else if (other_ns) {
            score = aks_checked_add_score_i32(score, 48);
        } else {
            score = aks_checked_add_score_i32(score, 24);
        }
        return (int8_t)score;
    }

    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (entry->key_handle == 0U ||
        entry->uid != uid || entry->domain != domain ||
        entry->namespace_id != namespace_id ||
        !aks_valid_attrs(&entry->attrs) ||
        !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return (int8_t)127;
    }

    if (entry->revoked || entry->slot_state == KIRA_AKS_SLOT_REVOKED) {
        score = aks_checked_add_score_i32(score, 64);
    } else if (entry->slot_state == KIRA_AKS_SLOT_SUSPENDED) {
        score = aks_checked_add_score_i32(score, 40);
    } else if (entry->slot_state != KIRA_AKS_SLOT_ACTIVE) {
        return (int8_t)127;
    }

    uint32_t cur_epoch = (view->anti_rollback_epoch != NULL) ? *view->anti_rollback_epoch : 1U;
    if (cur_epoch < entry->min_allowed_epoch || cur_epoch < entry->created_epoch) {
        score = aks_checked_add_score_i32(score, 64);
    }

    if (entry->attrs.security_level == KIRA_AKS_SEC_SOFTWARE) {
        score = aks_checked_add_score_i32(score, 16);
    }
    if (*view->verified_boot_state != KIRA_AKS_BOOT_VERIFIED) {
        score = aks_checked_add_score_i32(score, 24);
    }
    if (!*view->boot_device_locked) {
        score = aks_checked_add_score_i32(score, 24);
    }
    if (entry->attrs.unlocked_device_required && *view->device_locked) {
        score = aks_checked_add_score_i32(score, 24);
    }
    if ((entry->attrs.purpose_mask & purpose) != purpose) {
        score = aks_checked_add_score_i32(score, 32);
    }
    if ((entry->attrs.active_not_before_sec > 0U && now_sec < entry->attrs.active_not_before_sec) ||
        (entry->attrs.origination_expire_sec > 0U && now_sec > entry->attrs.origination_expire_sec)) {
        score = aks_checked_add_score_i32(score, 32);
    }
    if (entry->attrs.auth_required) {
        if (last_user_auth_sec == 0U || last_user_auth_sec > now_sec ||
            (now_sec - last_user_auth_sec) > (uint64_t)entry->attrs.auth_timeout_sec) {
            score = aks_checked_add_score_i32(score, 32);
        }
    }
    if (entry->attrs.max_uses_per_boot > 0U && entry->remaining_uses_this_boot == 0U) {
        score = aks_checked_add_score_i32(score, 32);
    }

    return (int8_t)score;
}

/*
 * 0-float deterministic INT8 anomaly guard for a fixed store operation request.
 * requires:   none (fail-closed 127 on NULL/invalid store, domain, alias, or purpose).
 * ensures:    returns clamped INT8 score in [0, 127]; 0 for a clean, hardware-backed,
 *             authorized request; 127 on invalid args, corrupted state, or MAC tampering.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    none (read-only, 0 floating-point operations).
 */
int8_t kira_aks_score_anomaly_i8(const kira_aks_store_t *store,
                                 kira_aks_key_domain_t domain,
                                 uint32_t uid,
                                 int64_t namespace_id,
                                 const char *alias,
                                 uint32_t purpose,
                                 uint64_t now_sec,
                                 uint64_t last_user_auth_sec) {
    if (store == NULL) {
        return (int8_t)127;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_score_anomaly_i8(&view, domain, uid, namespace_id,
                                     alias, purpose, now_sec, last_user_auth_sec);
}

/*
 * 0-float deterministic INT8 anomaly guard for a 2 MiB MADV_HUGEPAGE vault request.
 * requires:   none (fail-closed 127 on NULL/invalid vault, corrupted arena, or invalid args).
 * ensures:    returns clamped INT8 score in [0, 127]; 0 for a clean, hardware-backed,
 *             authorized request; 127 on invalid args, corrupted arena, or MAC tampering.
 * terminates: O(vault->key_capacity)
 * effects:    none (read-only, 0 floating-point operations).
 */
int8_t kira_aks_vault_score_anomaly_i8(const kira_aks_vault_t *vault,
                                       kira_aks_key_domain_t domain,
                                       uint32_t uid,
                                       int64_t namespace_id,
                                       const char *alias,
                                       uint32_t purpose,
                                       uint64_t now_sec,
                                       uint64_t last_user_auth_sec) {
    if (vault == NULL || vault->arena.ptr == NULL || vault->keys == NULL ||
        vault->arena_bytes < KIRA_HUGEPAGE_SIZE ||
        !kira_huge_truss_buf_valid(&vault->arena, vault->arena_bytes) ||
        (const uint8_t *)vault->keys != (const uint8_t *)vault->arena.ptr ||
        vault->key_capacity == 0U ||
        vault->key_capacity > (vault->arena_bytes / sizeof(kira_aks_key_entry_t))) {
        return (int8_t)127;
    }
    uintptr_t arena_base = (uintptr_t)vault->arena.ptr;
    uintptr_t arena_end = arena_base + vault->arena_bytes;
    if (arena_end < arena_base) {
        return (int8_t)127;
    }
    if (vault->attest_capacity > 0U) {
        if (vault->attestations == NULL ||
            vault->attest_capacity > (vault->arena_bytes / sizeof(kira_aks_attestation_t))) {
            return (int8_t)127;
        }
        uintptr_t att_base = (uintptr_t)vault->attestations;
        size_t att_bytes = vault->attest_capacity * sizeof(kira_aks_attestation_t);
        if (att_base < arena_base || att_base > arena_end || att_bytes > (size_t)(arena_end - att_base)) {
            return (int8_t)127;
        }
    }
    if (vault->audit_capacity > 0U) {
        if (vault->audit_log == NULL ||
            vault->audit_capacity > (vault->arena_bytes / sizeof(kira_aks_audit_entry_t))) {
            return (int8_t)127;
        }
        uintptr_t aud_base = (uintptr_t)vault->audit_log;
        size_t aud_bytes = vault->audit_capacity * sizeof(kira_aks_audit_entry_t);
        if (aud_base < arena_base || aud_base > arena_end || aud_bytes > (size_t)(arena_end - aud_base)) {
            return (int8_t)127;
        }
    }
    aks_store_view_t view = aks_view_from_vault((kira_aks_vault_t *)(uintptr_t)vault);
    return aks_view_score_anomaly_i8(&view, domain, uid, namespace_id,
                                     alias, purpose, now_sec, last_user_auth_sec);
}

/* ============================================================================
 * 2 MiB MADV_HUGEPAGE key-blob/attestation staging & INT8 LSM syscall guard
 * ============================================================================ */

#define AKS_STAGING_MAGIC       0x4B415354U /* "KAST" */
#define AKS_LSM_MAX_KEY_BITS    8192U
#define AKS_LSM_MIN_KEY_BITS    128U
#define AKS_LSM_AUTH_FAIL_LIMIT 16U

typedef struct {
    kira_huge_buf_t arena;
    size_t          requested_bytes;
    size_t          used_bytes;
    uint32_t        magic;
} aks_staging_buf_t;

_Static_assert(sizeof(aks_staging_buf_t) < 65536U, "aks_staging_buf_t >= 64 KiB");

/*
 * Allocate a 2 MiB+ MADV_HUGEPAGE staging buffer for key-blob/attestation data.
 * requires:   stage != NULL.
 * ensures:    returns true iff stage->arena is validly allocated with tier >= 2 MiB
 *             (no artificial 4 MiB cap); on failure *stage is zeroed.
 * terminates: O(1)
 * effects:    allocates anonymous hugepage-advised mapping (or heap fallback) into *stage.
 */
static bool aks_staging_init(aks_staging_buf_t *stage, size_t min_bytes) {
    if (stage == NULL) {
        return false;
    }
    memset(stage, 0, sizeof(*stage));

    size_t alloc_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &stage->arena)) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&stage->arena, alloc_bytes)) {
        kira_huge_free(&stage->arena);
        return false;
    }
    stage->requested_bytes = (stage->arena.mapped_len > 0U) ? stage->arena.mapped_len : alloc_bytes;
    stage->used_bytes = 0U;
    stage->magic = AKS_STAGING_MAGIC;
    return true;
}

/*
 * Bounds-checked append of sensitive key-blob or attestation bytes into a staging buffer.
 * requires:   stage != NULL (initialized by aks_staging_init); len > 0 implies src != NULL.
 * ensures:    returns true iff len bytes were copied without overflow; fails closed otherwise.
 * terminates: O(len)
 * effects:    writes [stage->arena.ptr + used_bytes, stage->arena.ptr + used_bytes + len).
 */
static bool aks_staging_write(aks_staging_buf_t *stage, const void *src, size_t len) {
    if (stage == NULL || stage->magic != AKS_STAGING_MAGIC || stage->arena.ptr == NULL) {
        return false;
    }
    if (len == 0U) {
        return true;
    }
    size_t cap = stage->requested_bytes;
    if (stage->arena.mapped_len > 0U && stage->arena.mapped_len < cap) {
        cap = stage->arena.mapped_len;
    }
    if (src == NULL || stage->used_bytes > cap ||
        len > (cap - stage->used_bytes) ||
        !kira_huge_truss_range_valid(stage->arena.ptr, stage->used_bytes + len)) {
        return false;
    }
    uint8_t *dst = (uint8_t *)stage->arena.ptr + stage->used_bytes;
    memcpy(dst, src, len);
    stage->used_bytes += len;
    return true;
}

/*
 * Volatile-zeroize sensitive staged bytes and release a 2 MiB+ staging buffer.
 * requires:   none (safe on NULL or partially initialized stage).
 * ensures:    all written bytes in stage->arena.ptr are volatile-zeroized before free,
 *             and *stage is cleared.
 * terminates: O(used_bytes)
 * effects:    writes zeros to sensitive buffer prefix and unmaps/frees backing memory.
 */
static void aks_staging_destroy(aks_staging_buf_t *stage) {
    if (stage == NULL) {
        return;
    }
    if (stage->arena.ptr != NULL) {
        size_t cap = stage->requested_bytes;
        if (stage->arena.mapped_len > 0U && stage->arena.mapped_len < cap) {
            cap = stage->arena.mapped_len;
        }
        size_t wipe_len = stage->used_bytes;
        if (wipe_len > cap) {
            wipe_len = cap;
        }
        if (wipe_len > 0U && kira_huge_truss_range_valid(stage->arena.ptr, wipe_len)) {
            kira_aks_memzero(stage->arena.ptr, wipe_len);
        }
        kira_huge_free(&stage->arena);
    }
    stage->requested_bytes = 0U;
    stage->used_bytes = 0U;
    stage->magic = 0U;
}

/*
 * Zero-float deterministic INT8 LSM syscall/keystore anomaly guard.
 * requires:   none (fail-closed 127 on invalid context, bounds violation, rollback, or lockout).
 * ensures:    returns 127 on fail-closed conditions (invalid_context, rollback_delta > 0,
 *             key_size_bits == 0 || > 8192, max_blob_bytes == 0 || blob_bytes > max_blob_bytes,
 *             auth_fail_count >= 16); otherwise returns graded risk score in [0..126].
 * terminates: O(1)
 * effects:    none (pure, zero floating-point operations).
 */
static int8_t aks_lsm_syscall_guard_i8(uint32_t auth_fail_count,
                                       uint32_t rollback_delta,
                                       uint32_t key_size_bits,
                                       size_t blob_bytes,
                                       size_t max_blob_bytes,
                                       bool valid_context) {
    if (!valid_context ||
        rollback_delta > 0U ||
        key_size_bits == 0U ||
        key_size_bits > AKS_LSM_MAX_KEY_BITS ||
        max_blob_bytes == 0U ||
        blob_bytes > max_blob_bytes ||
        auth_fail_count >= AKS_LSM_AUTH_FAIL_LIMIT) {
        return (int8_t)127;
    }

    int32_t score = 0;
    if (auth_fail_count > 0U) {
        int32_t auth_pen = (int32_t)(auth_fail_count * 8U);
        score = (auth_pen > 120) ? 120 : auth_pen;
    }
    if (key_size_bits < AKS_LSM_MIN_KEY_BITS) {
        score += 32;
    }
    if (blob_bytes == 0U) {
        score += 16;
    }
    if (score > 126) {
        score = 126;
    }
    return (int8_t)score;
}

/* ============================================================================
 * Human-readable helpers & built-in selftest
 * ============================================================================ */

/*
 * Convert security level enum to static string.
 * requires:   none
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1)
 * effects:    none (pure).
 */
const char *kira_aks_security_level_str(kira_aks_security_level_t level) {
    switch (level) {
        case KIRA_AKS_SEC_SOFTWARE:            return "SOFTWARE";
        case KIRA_AKS_SEC_TRUSTED_ENVIRONMENT: return "TRUSTED_ENVIRONMENT";
        case KIRA_AKS_SEC_STRONGBOX:           return "STRONGBOX";
        default:                               return "UNKNOWN";
    }
}

/*
 * Convert deny reason enum to static string.
 * requires:   none
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1)
 * effects:    none (pure).
 */
const char *kira_aks_deny_reason_str(kira_aks_deny_reason_t reason) {
    switch (reason) {
        case KIRA_AKS_DENY_NONE:                return "NONE";
        case KIRA_AKS_DENY_INVALID_ARGS:        return "INVALID_ARGS";
        case KIRA_AKS_DENY_KEY_NOT_FOUND:       return "KEY_NOT_FOUND";
        case KIRA_AKS_DENY_UID_ISOLATION:       return "UID_ISOLATION";
        case KIRA_AKS_DENY_KEY_REVOKED:         return "KEY_REVOKED";
        case KIRA_AKS_DENY_DEVICE_LOCKED:       return "DEVICE_LOCKED";
        case KIRA_AKS_DENY_PURPOSE_MISMATCH:    return "PURPOSE_MISMATCH";
        case KIRA_AKS_DENY_NOT_YET_ACTIVE:      return "NOT_YET_ACTIVE";
        case KIRA_AKS_DENY_EXPIRED:             return "EXPIRED";
        case KIRA_AKS_DENY_AUTH_REQUIRED:       return "AUTH_REQUIRED";
        case KIRA_AKS_DENY_AUTH_EXPIRED:        return "AUTH_EXPIRED";
        case KIRA_AKS_DENY_MAX_USES_EXCEEDED:   return "MAX_USES_EXCEEDED";
        case KIRA_AKS_DENY_BLOB_TAMPERED:       return "BLOB_TAMPERED";
        case KIRA_AKS_DENY_NAMESPACE_ISOLATION: return "NAMESPACE_ISOLATION";
        case KIRA_AKS_DENY_KEY_SUSPENDED:       return "KEY_SUSPENDED";
        case KIRA_AKS_DENY_ROLLBACK_DETECTED:   return "ROLLBACK_DETECTED";
        default:                                return "UNKNOWN";
    }
}

/*
 * Run comprehensive built-in selftest (store, vault 2 MiB+ hugepages, isolation,
 * lifecycle, sealed blobs, DER cert chains, anti-rollback epoch, and zeroization).
 * requires:   none
 * ensures:    returns true iff all self-test assertions pass.
 * terminates: bounded
 * effects:    allocates and tears down temporary hugepage arenas.
 */
bool kira_aks_selftest(void) {
    /* 1. Constant-time comparison checks */
    uint8_t mac_a[KIRA_AKS_DIGEST_LEN];
    uint8_t mac_b[KIRA_AKS_DIGEST_LEN];
    for (size_t i = 0U; i < KIRA_AKS_DIGEST_LEN; ++i) {
        mac_a[i] = (uint8_t)(i + 1U);
        mac_b[i] = (uint8_t)(i + 1U);
    }
    if (!aks_consttime_eq(mac_a, mac_b, KIRA_AKS_DIGEST_LEN)) {
        return false;
    }
    mac_b[0] ^= 0x01U;
    if (aks_consttime_eq(mac_a, mac_b, KIRA_AKS_DIGEST_LEN)) {
        return false;
    }
    mac_b[0] ^= 0x01U;
    mac_b[KIRA_AKS_DIGEST_LEN - 1U] ^= 0x80U;
    if (aks_consttime_eq(mac_a, mac_b, KIRA_AKS_DIGEST_LEN)) {
        return false;
    }

    /* 2. Fixed store allocated in hugepage buffer to keep stack frame < 64 KiB */
    kira_huge_buf_t store_buf;
    if (!kira_huge_alloc(sizeof(kira_aks_store_t), true, &store_buf)) {
        return false;
    }
    kira_aks_store_t *store = (kira_aks_store_t *)store_buf.ptr;
    kira_aks_store_init(store);

    kira_aks_auth_attrs_t attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = false,
        .unlocked_device_required = false,
        .rollback_resistant = true,
        .auth_timeout_sec = 0U,
        .max_uses_per_boot = 4U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };

    if (kira_aks_register_key(store, 10001U, "selftest_key", &attrs, 100U, NULL) != KIRA_AKS_OK) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* UID & SELinux namespace isolation checks */
    kira_aks_decision_t dec;
    if (kira_aks_authorize_op(store, 10002U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
        dec.reason != KIRA_AKS_DENY_UID_ISOLATION) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }
    if (kira_aks_authorize_op_ns(store, KIRA_AKS_DOMAIN_SELINUX, 10001U, 42,
                                 "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
        dec.reason != KIRA_AKS_DENY_NAMESPACE_ISOLATION) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* Key slot lifecycle: ACTIVE -> SUSPENDED -> ACTIVE -> REVOKED */
    if (kira_aks_suspend_key(store, 10001U, "selftest_key") != KIRA_AKS_OK ||
        kira_aks_authorize_op(store, 10001U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
        dec.reason != KIRA_AKS_DENY_KEY_SUSPENDED ||
        kira_aks_resume_key(store, 10001U, "selftest_key") != KIRA_AKS_OK ||
        kira_aks_authorize_op(store, 10001U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_OK) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* Sealed key blob export, verification, and tamper rejection */
    kira_aks_sealed_blob_t blob;
    if (kira_aks_export_key_blob(store, 10001U, "selftest_key", &blob) != KIRA_AKS_OK ||
        kira_aks_verify_key_blob(store, &blob) != KIRA_AKS_OK) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }
    blob.sealed_key[0] ^= 0x5AU;
    if (kira_aks_verify_key_blob(store, &blob) != KIRA_AKS_ERR_DENIED) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* Anti-rollback: reject OS version/patchlevel downgrade and epoch regression */
    if (kira_aks_configure_platform(store, KIRA_AKS_BOOT_VERIFIED, true, 99U, 202612U) != KIRA_AKS_ERR_ROLLBACK ||
        kira_aks_advance_epoch(store, 3U) != KIRA_AKS_OK ||
        kira_aks_advance_epoch(store, 2U) != KIRA_AKS_ERR_ROLLBACK) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* Key-blob tamper detection check */
    store->keys[0].attrs.purpose_mask |= KIRA_AKS_PURPOSE_DECRYPT;
    if (kira_aks_authorize_op(store, 10001U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 102U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
        dec.reason != KIRA_AKS_DENY_BLOB_TAMPERED) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }
    kira_aks_key_entry_t fetched;
    if (kira_aks_get_key(store, 10001U, "selftest_key", &fetched) != KIRA_AKS_ERR_DENIED) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }
    kira_aks_attestation_t att_tmp;
    if (kira_aks_generate_attestation(store, 10001U, "selftest_key", NULL, 0U, 102U, &att_tmp) != KIRA_AKS_ERR_ATTEST_FAIL) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    kira_aks_store_destroy(store);
    kira_huge_free(&store_buf);

    /* 3. 2 MiB+ MADV_HUGEPAGE vault (unbounded arena > 4 MiB) */
    kira_aks_vault_t vault;
    if (kira_aks_vault_init(&vault, 20000U, 2048U) != KIRA_AKS_OK) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&vault.arena, KIRA_HUGEPAGE_SIZE) ||
        vault.arena_bytes <= (size_t)4U * 1024U * 1024U ||
        vault.arena.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    if (kira_aks_vault_configure_platform(&vault, KIRA_AKS_BOOT_VERIFIED, true, 30100U, 202612U) != KIRA_AKS_OK ||
        kira_aks_vault_advance_epoch(&vault, 5U) != KIRA_AKS_OK) {
        kira_aks_vault_destroy(&vault);
        return false;
    }
    if (kira_aks_vault_register_key(&vault, 20001U, "vault_key", &attrs, 500U, NULL) != KIRA_AKS_OK) {
        kira_aks_vault_destroy(&vault);
        return false;
    }
    if (kira_aks_vault_authorize_op(&vault, 20001U, "vault_key", KIRA_AKS_PURPOSE_SIGN, 510U, 0U, &dec) != KIRA_AKS_OK ||
        !dec.allowed || dec.remaining_uses != 3U) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    const uint8_t chal[] = "kiraos-vault-attest-nonce";
    kira_aks_attestation_t v_att;
    if (kira_aks_vault_generate_attestation(&vault, 20001U, "vault_key", chal, sizeof(chal) - 1U, 520U, &v_att) != KIRA_AKS_OK ||
        vault.attest_count != 1U) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    kira_aks_attest_policy_t pol = {
        .min_security_level = KIRA_AKS_SEC_STRONGBOX,
        .require_verified_boot = true,
        .require_boot_locked = true,
        .require_rollback_resistance = true,
        .min_os_version = 30100U,
        .min_os_patchlevel = 202612U,
        .required_purpose_mask = KIRA_AKS_PURPOSE_SIGN,
        .min_epoch = 5U
    };
    if (kira_aks_vault_verify_attestation(&vault, &v_att, chal, sizeof(chal) - 1U, &pol) != KIRA_AKS_OK) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    /* Hardware-backed DER certificate chain build, verify, and bounds-check */
    kira_aks_cert_chain_t chain;
    if (kira_aks_vault_build_cert_chain(&vault, &v_att, &chain) != KIRA_AKS_OK ||
        kira_aks_vault_verify_cert_chain(&vault, &chain, 20001U, v_att.key_handle) != KIRA_AKS_OK ||
        kira_aks_vault_verify_cert_chain(&vault, &chain, 20002U, v_att.key_handle) != KIRA_AKS_ERR_ATTEST_FAIL) {
        kira_aks_vault_destroy(&vault);
        return false;
    }
    chain.certs[0].der_len = (uint16_t)(KIRA_AKS_MAX_CERT_LEN + 1U);
    if (kira_aks_vault_verify_cert_chain(&vault, &chain, 20001U, v_att.key_handle) != KIRA_AKS_ERR_ATTEST_FAIL) {
        kira_aks_vault_destroy(&vault);
        return false;
    }
    {
        const uint8_t non_canon_der[8] = {0x30U, 0x82U, 0x00U, 0x04U, 0x04U, 0x02U, 0xAAU, 0xBBU};
        const uint8_t trunc_inner_der[6] = {0x30U, 0x04U, 0x04U, 0x10U, 0x01U, 0x02U};
        if (aks_validate_der_bounds(non_canon_der, (uint16_t)sizeof(non_canon_der)) ||
            aks_validate_der_bounds(trunc_inner_der, (uint16_t)sizeof(trunc_inner_der))) {
            kira_aks_vault_destroy(&vault);
            return false;
        }
    }

    /* Audit ring buffer verification */
    kira_aks_audit_entry_t audit_ev;
    size_t audit_cnt = kira_aks_vault_get_audit_count(&vault);
    if (audit_cnt < 4U ||
        kira_aks_vault_read_audit_entry(&vault, audit_cnt - 1U, &audit_ev) != KIRA_AKS_OK ||
        audit_ev.op != KIRA_AKS_AUDIT_ATTEST) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    /* Tampering with boot chain metadata invalidates 2-tier attestation MAC */
    kira_aks_attestation_t v_att_bad = v_att;
    v_att_bad.boot_generation += 1U;
    if (kira_aks_vault_verify_attestation(&vault, &v_att_bad, chal, sizeof(chal) - 1U, &pol) != KIRA_AKS_ERR_ATTEST_FAIL) {
        kira_aks_vault_destroy(&vault);
        return false;
    }

    /* 0-float INT8 anomaly guard checks on vault */
    if (kira_aks_vault_score_anomaly_i8(&vault, KIRA_AKS_DOMAIN_APP, 20001U, 0,
                                        "vault_key", KIRA_AKS_PURPOSE_SIGN, 520U, 0U) != 0 ||
        kira_aks_vault_score_anomaly_i8(&vault, KIRA_AKS_DOMAIN_APP, 29999U, 0,
                                        "vault_key", KIRA_AKS_PURPOSE_SIGN, 520U, 0U) < 64 ||
        kira_aks_vault_score_anomaly_i8(NULL, KIRA_AKS_DOMAIN_APP, 20001U, 0,
                                        "vault_key", KIRA_AKS_PURPOSE_SIGN, 520U, 0U) != (int8_t)127 ||
        kira_aks_score_anomaly_i8(NULL, KIRA_AKS_DOMAIN_APP, 20001U, 0,
                                  "vault_key", KIRA_AKS_PURPOSE_SIGN, 520U, 0U) != (int8_t)127) {
        kira_aks_vault_destroy(&vault);
        return false;
    }
    {
        kira_aks_boot_state_t saved_boot = vault.verified_boot_state;
        vault.verified_boot_state = (kira_aks_boot_state_t)0xFFU;
        int8_t bad_boot_score = kira_aks_vault_score_anomaly_i8(
            &vault, KIRA_AKS_DOMAIN_APP, 20001U, 0,
            "vault_key", KIRA_AKS_PURPOSE_SIGN, 520U, 0U);
        vault.verified_boot_state = saved_boot;
        if (bad_boot_score != (int8_t)127) {
            kira_aks_vault_destroy(&vault);
            return false;
        }
    }

    kira_aks_vault_destroy(&vault);
    if (vault.arena.ptr != NULL || vault.arena.mapped_len != 0U || vault.keys != NULL ||
        vault.audit_log != NULL) {
        return false;
    }

    uint8_t wipe_buf[16];
    memset(wipe_buf, 0xA5, sizeof(wipe_buf));
    kira_aks_memzero(wipe_buf, sizeof(wipe_buf));
    for (size_t i = 0U; i < sizeof(wipe_buf); ++i) {
        if (wipe_buf[i] != 0U) {
            return false;
        }
    }

    /* 4. Deterministic keystore audit proof/contract receipt chain */
    {
        typedef struct aks_audit_receipt {
            uint32_t magic;
            uint16_t version;
            uint16_t subsystem_id;
            uint32_t op_code;
            uint32_t status_code;
            uint64_t seq;
            uint64_t subject_hash;
            uint64_t prev_chain;
            uint64_t chain_digest;
            uint32_t crc32c;
            uint32_t flags;
            uint64_t reserved;
        } aks_audit_receipt_t;

        _Static_assert(sizeof(aks_audit_receipt_t) == 64U,
                       "aks_audit_receipt_t must be 64 bytes");

        /*
         * Contract: aks_audit_receipt_chain
         *   requires:   vault attestation and wipe checks passed
         *   ensures:    emits deterministic 64-byte CRC32C/FNV-1a chained proof receipts
         *               and verifies tamper detection fails closed
         *   terminates: O(1)
         *   effects:    stack-local only
         */
        aks_audit_receipt_t r0, r1;
        memset(&r0, 0, sizeof(r0));
        r0.magic = 0x4B545252U;
        r0.version = 1U;
        r0.subsystem_id = 4U; /* Android Keystore */
        r0.op_code = 0xA501U;
        r0.status_code = 0U;
        r0.seq = 0ULL;
        r0.subject_hash = v_att.key_handle;
        r0.prev_chain = 0ULL;
        r0.chain_digest = 0x9E3779B97F4A7C15ULL ^ r0.subject_hash;
        r0.flags = 0x1U;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r0;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r0.crc32c = ~crc;
        }

        r1 = r0;
        r1.seq = r0.seq + 1ULL;
        r1.op_code = 0xA502U;
        r1.status_code = 0U;
        r1.subject_hash = (uint64_t)v_att.boot_generation ^ ((uint64_t)pol.min_epoch << 32U);
        r1.prev_chain = r0.chain_digest;
        r1.chain_digest = (r1.prev_chain * 1099511628211ULL) ^
                          r1.subject_hash ^ ((uint64_t)r1.op_code << 16U) ^
                          (uint64_t)r1.seq;
        r1.flags = 0x3U;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r1.crc32c = ~crc;
        }

        if (r1.magic != 0x4B545252U || r1.version != 1U ||
            r1.seq != r0.seq + 1ULL || r1.prev_chain != r0.chain_digest) {
            return false;
        }

        uint32_t orig_crc = r1.crc32c;
        r1.subject_hash ^= 0x1ULL;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            if ((~crc) == orig_crc) {
                return false;
            }
        }
    }

    /* 5. Negative/regression checks: NULL, overflow, bounds, lifetime, auth, lock, zeroization */
    {
        uint8_t det_seed[KIRA_AKS_DIGEST_LEN];
        memset(det_seed, 0x42, sizeof(det_seed));
        kira_aks_vault_t neg_vault;
        memset(&neg_vault, 0, sizeof(neg_vault));

        if (kira_aks_store_init_with_seed(NULL, det_seed) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_init_with_seed(NULL, 16U, 16U, det_seed) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_init_with_seed(&neg_vault, SIZE_MAX, 16U, det_seed) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_init_with_seed(&neg_vault, 16U, SIZE_MAX, det_seed) != KIRA_AKS_ERR_INVAL) {
            return false;
        }

        if (kira_aks_vault_init_with_seed(&neg_vault, 64U, 16U, det_seed) != KIRA_AKS_OK) {
            return false;
        }

        kira_aks_auth_attrs_t bad_attrs = attrs;
        bad_attrs.active_not_before_sec = 500U;
        bad_attrs.origination_expire_sec = 400U;
        if (kira_aks_vault_register_key(&neg_vault, 30001U, "bad_win", &bad_attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "bad\x01k", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "bad\x80k", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "../escape", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "a/b", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "a\\b", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, ".", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL ||
            kira_aks_vault_register_key(&neg_vault, 30001U, "..", &attrs, 100U, NULL) != KIRA_AKS_ERR_INVAL) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        kira_aks_auth_attrs_t gated_attrs = {
            .purpose_mask = KIRA_AKS_PURPOSE_SIGN,
            .security_level = KIRA_AKS_SEC_TRUSTED_ENVIRONMENT,
            .algorithm = KIRA_AKS_ALG_EC,
            .key_size_bits = 256U,
            .auth_required = true,
            .unlocked_device_required = true,
            .rollback_resistant = true,
            .auth_timeout_sec = 30U,
            .max_uses_per_boot = 1U,
            .active_not_before_sec = 200U,
            .origination_expire_sec = 300U
        };
        if (kira_aks_vault_register_key(&neg_vault, 30001U, "gated_key", &gated_attrs, 100U, NULL) != KIRA_AKS_OK) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        kira_aks_decision_t ndec;
        /* Multi-bit purpose rejected */
        if (kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
                                        250U, 245U, &ndec) != KIRA_AKS_ERR_INVAL) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        /* Device locked rejected */
        kira_aks_vault_set_device_locked(&neg_vault, true);
        if (kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 250U, 245U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_DEVICE_LOCKED) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        kira_aks_vault_set_device_locked(&neg_vault, false);

        /* Active window & expiration checks */
        if (kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 150U, 145U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_NOT_YET_ACTIVE ||
            kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 301U, 295U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_EXPIRED) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        /* Auth required & auth timeout checks */
        if (kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 250U, 0U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_AUTH_REQUIRED ||
            kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 250U, 200U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_AUTH_EXPIRED) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        /* Valid use consumes per-boot quota; second use denied; revocation is terminal */
        if (kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 250U, 240U, &ndec) != KIRA_AKS_OK ||
            !ndec.allowed || ndec.remaining_uses != 0U ||
            kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 251U, 245U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_MAX_USES_EXCEEDED) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        if (kira_aks_vault_revoke_key(&neg_vault, 30001U, "gated_key") != KIRA_AKS_OK ||
            kira_aks_vault_resume_key(&neg_vault, 30001U, "gated_key") != KIRA_AKS_ERR_BAD_STATE ||
            kira_aks_vault_authorize_op(&neg_vault, 30001U, "gated_key",
                                        KIRA_AKS_PURPOSE_SIGN, 252U, 245U, &ndec) != KIRA_AKS_ERR_DENIED ||
            ndec.reason != KIRA_AKS_DENY_KEY_REVOKED) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        /* Zeroization-on-error check for out_entry & out_blob */
        kira_aks_key_entry_t stale_entry;
        memset(&stale_entry, 0xCC, sizeof(stale_entry));
        if (kira_aks_vault_get_key(&neg_vault, 30001U, "missing_key", &stale_entry) != KIRA_AKS_ERR_NOT_FOUND ||
            stale_entry.key_handle != 0U || stale_entry.in_use) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        kira_aks_sealed_blob_t stale_blob;
        memset(&stale_blob, 0xCC, sizeof(stale_blob));
        if (kira_aks_vault_export_key_blob(&neg_vault, 30001U, "gated_key", &stale_blob) != KIRA_AKS_ERR_DENIED ||
            stale_blob.magic != 0U || stale_blob.sealed_key_len != 0U) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        kira_aks_cert_chain_t stale_chain;
        memset(&stale_chain, 0xCC, sizeof(stale_chain));
        if (kira_aks_build_cert_chain(NULL, &v_att, &stale_chain) != KIRA_AKS_ERR_INVAL ||
            stale_chain.magic != 0U || stale_chain.cert_count != 0U) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }
        memset(&stale_chain, 0xCC, sizeof(stale_chain));
        if (kira_aks_vault_build_cert_chain(NULL, &v_att, &stale_chain) != KIRA_AKS_ERR_INVAL ||
            stale_chain.magic != 0U || stale_chain.cert_count != 0U) {
            kira_aks_vault_destroy(&neg_vault);
            return false;
        }

        kira_aks_vault_destroy(&neg_vault);
    }

    /* 5. Constant-time alias equality and cross-tier cert chain splice rejection */
    {
        char alias_a[KIRA_AKS_MAX_ALIAS_LEN];
        char alias_b[KIRA_AKS_MAX_ALIAS_LEN];
        memset(alias_a, 0x5A, sizeof(alias_a));
        memset(alias_b, 0x00, sizeof(alias_b));
        memcpy(alias_a, "key_alpha", 10U);
        memcpy(alias_b, "key_alpha", 10U);
        if (!aks_consttime_alias_eq(alias_a, alias_b)) {
            return false;
        }
        alias_b[9] = '2';
        alias_b[10] = '\0';
        if (aks_consttime_alias_eq(alias_a, alias_b)) {
            return false;
        }
        memset(alias_a, 'x', sizeof(alias_a));
        memset(alias_b, 'x', sizeof(alias_b));
        if (aks_consttime_alias_eq(alias_a, alias_b)) {
            return false;
        }

        uint8_t splice_seed[KIRA_AKS_DIGEST_LEN];
        memset(splice_seed, 0x3C, sizeof(splice_seed));
        kira_aks_attestation_t alt_att = v_att;
        alt_att.os_version += 1U;
        alt_att.attestation_digest[0] ^= 0xFFU;
        kira_aks_cert_chain_t chain_a;
        kira_aks_cert_chain_t chain_b;
        if (aks_build_cert_chain_with_key(splice_seed, &v_att, &chain_a) != KIRA_AKS_OK ||
            aks_build_cert_chain_with_key(splice_seed, &alt_att, &chain_b) != KIRA_AKS_OK) {
            return false;
        }
        if (aks_verify_cert_chain_with_key(splice_seed, 0U, &chain_a, v_att.uid, v_att.key_handle) != KIRA_AKS_OK) {
            return false;
        }
        chain_a.certs[1] = chain_b.certs[1];
        aks_compute_cert_chain_digest(splice_seed, &chain_a, chain_a.chain_digest);
        if (aks_verify_cert_chain_with_key(splice_seed, 0U, &chain_a, v_att.uid, v_att.key_handle) != KIRA_AKS_ERR_ATTEST_FAIL) {
            return false;
        }
    }

    /* 6. 2 MiB+ MADV_HUGEPAGE staging helper & zero-float INT8 LSM guard */
    {
        aks_staging_buf_t stage;
        if (!aks_staging_init(&stage, 6U * 1024U * 1024U) ||
            stage.requested_bytes < (6U * 1024U * 1024U) ||
            !kira_huge_truss_buf_valid(&stage.arena, 6U * 1024U * 1024U)) {
            aks_staging_destroy(&stage);
            return false;
        }
        const uint8_t sample[16] = {
            0x4BU, 0x69U, 0x72U, 0x61U, 0x4FU, 0x53U, 0x2DU, 0x41U,
            0x4BU, 0x53U, 0x2DU, 0x53U, 0x54U, 0x41U, 0x47U, 0x45U
        };
        if (!aks_staging_write(&stage, sample, sizeof(sample)) ||
            stage.used_bytes != sizeof(sample) ||
            aks_staging_write(&stage, sample, stage.requested_bytes)) {
            aks_staging_destroy(&stage);
            return false;
        }
        aks_staging_destroy(&stage);
        if (stage.arena.ptr != NULL || stage.used_bytes != 0U || stage.magic != 0U) {
            return false;
        }

        if (aks_lsm_syscall_guard_i8(0U, 0U, 256U, 64U, 4096U, true) != (int8_t)0 ||
            aks_lsm_syscall_guard_i8(2U, 0U, 256U, 64U, 4096U, true) != (int8_t)16 ||
            aks_lsm_syscall_guard_i8(1U, 0U, 64U, 0U, 4096U, true) != (int8_t)56 ||
            aks_lsm_syscall_guard_i8(15U, 0U, 64U, 0U, 4096U, true) != (int8_t)126 ||
            aks_lsm_syscall_guard_i8(16U, 0U, 256U, 64U, 4096U, true) != (int8_t)127 ||
            aks_lsm_syscall_guard_i8(0U, 1U, 256U, 64U, 4096U, true) != (int8_t)127 ||
            aks_lsm_syscall_guard_i8(0U, 0U, 0U, 64U, 4096U, true) != (int8_t)127 ||
            aks_lsm_syscall_guard_i8(0U, 0U, 256U, 4097U, 4096U, true) != (int8_t)127 ||
            aks_lsm_syscall_guard_i8(0U, 0U, 256U, 64U, 4096U, false) != (int8_t)127) {
            return false;
        }
    }

    return true;
}
