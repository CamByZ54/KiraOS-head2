#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kira_android_keystore.h"

#include <errno.h>
#include <fcntl.h>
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
 * Volatile zeroization barrier (explicit_bzero + non-elidable fallback)
 * ============================================================================ */

/*
 * Non-elidable zeroization of sensitive memory via explicit_bzero + volatile barrier.
 * requires:   buf != NULL implies [buf, buf + len) is writable.
 * ensures:    every byte in [buf, buf + len) is set to 0 when buf != NULL && len > 0.
 * terminates: O(len)
 * effects:    writes zeros to [buf, buf + len).
 */
void kira_aks_zeroize(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(buf, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len-- > 0U) {
        *p++ = 0U;
    }
#endif
}

/* ============================================================================
 * Internal pure-C11 SHA-256 (FIPS 180-4) and RFC 2104 HMAC-SHA256 for
 * hardware-bound key blob digests and KeyMint attestation chain verification.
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
    kira_aks_key_entry_t  *keys;
    size_t                 key_capacity;
    size_t                *key_count;
    uint64_t              *next_handle;
    uint32_t              *boot_generation;
    bool                  *device_locked;
    kira_aks_boot_state_t *verified_boot_state;
    bool                  *boot_device_locked;
    uint32_t              *os_version;
    uint32_t              *os_patchlevel;
    uint8_t               *root_attest_key;
    uint64_t              *auth_allow_count;
    uint64_t              *auth_deny_count;
} aks_store_view_t;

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
    return (x >> n) | (x << (32U - n));
}

/*
 * Process one 64-byte SHA-256 compression block and zeroize message schedule.
 * requires:   ctx != NULL, block != NULL (64 readable bytes).
 * ensures:    ctx->state updated per FIPS 180-4 and local schedule w zeroized.
 * terminates: O(1) (64 fixed rounds)
 * effects:    mutates ctx->state.
 */
static void aks_sha256_transform(aks_sha256_ctx_t *ctx, const uint8_t block[64]) {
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
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8U;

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
 * requires:   a != NULL, b != NULL.
 * ensures:    returns true iff a[0..len-1] == b[0..len-1], scanning all len bytes.
 * terminates: O(len)
 * effects:    none (read-only).
 */
static bool aks_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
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
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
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
        close(fd);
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
 * Validate key alias string (non-empty, printable ASCII, < KIRA_AKS_MAX_ALIAS_LEN).
 * requires:   none
 * ensures:    returns true iff alias is non-NULL, non-empty, printable, bounded.
 * terminates: O(KIRA_AKS_MAX_ALIAS_LEN)
 * effects:    none (read-only).
 */
static bool aks_valid_alias(const char *alias) {
    if (alias == NULL || alias[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    while (alias[len] != '\0') {
        unsigned char c = (unsigned char)alias[len];
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
        len++;
        if (len >= KIRA_AKS_MAX_ALIAS_LEN) {
            return false;
        }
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
 * Build a non-owning view over a fixed kira_aks_store_t.
 * requires:   store != NULL.
 * ensures:    returns aks_store_view_t bound to *store.
 * terminates: O(1)
 * effects:    none (pure).
 */
static aks_store_view_t aks_view_from_store(kira_aks_store_t *store) {
    aks_store_view_t v = {
        .keys = store->keys,
        .key_capacity = KIRA_AKS_MAX_KEYS,
        .key_count = &store->key_count,
        .next_handle = &store->next_handle,
        .boot_generation = &store->boot_generation,
        .device_locked = &store->device_locked,
        .verified_boot_state = &store->verified_boot_state,
        .boot_device_locked = &store->boot_device_locked,
        .os_version = &store->os_version,
        .os_patchlevel = &store->os_patchlevel,
        .root_attest_key = store->root_attest_key,
        .auth_allow_count = &store->auth_allow_count,
        .auth_deny_count = &store->auth_deny_count
    };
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
    aks_store_view_t v = {
        .keys = vault->keys,
        .key_capacity = vault->key_capacity,
        .key_count = &vault->key_count,
        .next_handle = &vault->next_handle,
        .boot_generation = &vault->boot_generation,
        .device_locked = &vault->device_locked,
        .verified_boot_state = &vault->verified_boot_state,
        .boot_device_locked = &vault->boot_device_locked,
        .os_version = &vault->os_version,
        .os_patchlevel = &vault->os_patchlevel,
        .root_attest_key = vault->root_attest_key,
        .auth_allow_count = &vault->auth_allow_count,
        .auth_deny_count = &vault->auth_deny_count
    };
    return v;
}

/*
 * Constant-scan lookup of (uid, alias) across all key_capacity slots.
 * requires:   keys != NULL (when key_capacity > 0), alias != NULL.
 * ensures:    returns slot index >= 0 iff matching (uid, alias) is in_use, else -1.
 * terminates: O(key_capacity)
 * effects:    none (read-only).
 */
static ssize_t aks_find_slot(const kira_aks_key_entry_t *keys,
                             size_t key_capacity,
                             uint32_t uid,
                             const char *alias) {
    ssize_t found = -1;
    for (size_t i = 0U; i < key_capacity; ++i) {
        if (keys[i].in_use &&
            keys[i].uid == uid &&
            strcmp(keys[i].alias, alias) == 0) {
            if (found < 0) {
                found = (ssize_t)i;
            }
        }
    }
    return found;
}

/*
 * Constant-scan check whether alias exists under a different UID.
 * requires:   keys != NULL (when key_capacity > 0), alias != NULL.
 * ensures:    returns true iff another UID owns an in-use slot with alias.
 * terminates: O(key_capacity)
 * effects:    none (read-only).
 */
static bool aks_alias_exists_other_uid(const kira_aks_key_entry_t *keys,
                                       size_t key_capacity,
                                       uint32_t caller_uid,
                                       const char *alias) {
    bool exists = false;
    for (size_t i = 0U; i < key_capacity; ++i) {
        if (keys[i].in_use &&
            keys[i].uid != caller_uid &&
            strcmp(keys[i].alias, alias) == 0) {
            exists = true;
        }
    }
    return exists;
}

/*
 * Feed canonical encoding of kira_aks_auth_attrs_t into HMAC-SHA256 context.
 * requires:   hctx != NULL, attrs != NULL.
 * ensures:    all attribute fields hashed deterministically in big-endian order.
 * terminates: O(1)
 * effects:    mutates *hctx.
 */
static void aks_hmac_attrs(aks_hmac_sha256_ctx_t *hctx, const kira_aks_auth_attrs_t *attrs) {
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
 * Compute domain-separated HMAC-SHA256 key-blob integrity MAC for a slot.
 * requires:   root_attest_key != NULL, entry != NULL, out != NULL.
 * ensures:    out[0..31] holds MAC binding root_attest_key, uid, handle, alias, attrs.
 * terminates: O(alias_len)
 * effects:    writes out[0..31].
 */
static void aks_compute_key_blob_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                        const kira_aks_key_entry_t *entry,
                                        uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-BLOB-V1";
    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strnlen(entry->alias, KIRA_AKS_MAX_ALIAS_LEN);

    aks_hmac_sha256_init(&hctx, root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, entry->uid);
    aks_hmac_sha256_update_u64(&hctx, entry->key_handle);
    aks_hmac_sha256_update_u64(&hctx, entry->created_at_sec);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)alias_len);
    aks_hmac_sha256_update(&hctx, (const uint8_t *)entry->alias, alias_len);
    aks_hmac_attrs(&hctx, &entry->attrs);
    aks_hmac_sha256_final(&hctx, out);
}

/*
 * Verify key-blob MAC in constant time against root_attest_key.
 * requires:   root_attest_key != NULL, entry != NULL.
 * ensures:    returns true iff recomputed MAC matches entry->key_blob_digest.
 * terminates: O(alias_len)
 * effects:    none (zeroizes temporary digest).
 */
static bool aks_verify_key_blob_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                       const kira_aks_key_entry_t *entry) {
    uint8_t expected[KIRA_AKS_DIGEST_LEN];
    aks_compute_key_blob_digest(root_attest_key, entry, expected);
    bool ok = aks_consttime_eq(expected, entry->key_blob_digest, KIRA_AKS_DIGEST_LEN);
    kira_aks_zeroize(expected, sizeof(expected));
    return ok;
}

/*
 * Derive 2-tier hardware attestation leaf key from root_attest_key:
 *   Tier 1: boot_chain_key = HMAC(root, "KIRAOS-HW-BOOT-CHAIN-V1" || boot metadata)
 *   Tier 2: leaf_key       = HMAC(boot_chain_key, "KIRAOS-HW-LEAF-CHAIN-V1" || sec levels || uid || handle)
 * requires:   root_attest_key != NULL, attest != NULL, leaf_key_out != NULL.
 * ensures:    leaf_key_out holds derived 32-byte key; intermediate boot_chain_key zeroized.
 * terminates: O(1)
 * effects:    writes leaf_key_out[0..31].
 */
static void aks_derive_attest_chain_key(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                        const kira_aks_attestation_t *attest,
                                        uint8_t leaf_key_out[KIRA_AKS_DIGEST_LEN]) {
    static const uint8_t boot_domain[] = "KIRAOS-HW-BOOT-CHAIN-V1";
    static const uint8_t leaf_domain[] = "KIRAOS-HW-LEAF-CHAIN-V1";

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
    aks_hmac_sha256_final(&bctx, boot_chain_key);

    aks_hmac_sha256_ctx_t lctx;
    aks_hmac_sha256_init(&lctx, boot_chain_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&lctx, leaf_domain, sizeof(leaf_domain) - 1U);
    aks_hmac_sha256_update_u32(&lctx, (uint32_t)attest->keymint_security_level);
    aks_hmac_sha256_update_u32(&lctx, (uint32_t)attest->attestation_security_level);
    aks_hmac_sha256_update_u32(&lctx, attest->uid);
    aks_hmac_sha256_update_u64(&lctx, attest->key_handle);
    aks_hmac_sha256_final(&lctx, leaf_key_out);

    kira_aks_zeroize(boot_chain_key, sizeof(boot_chain_key));
}

/*
 * Compute 2-tier hardware-chained HMAC-SHA256 attestation digest.
 * requires:   root_attest_key != NULL, attest != NULL, out != NULL,
 *             attest->challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    out[0..31] holds attestation MAC; derived leaf key zeroized.
 * terminates: O(alias_len + challenge_len)
 * effects:    writes out[0..31].
 */
static void aks_compute_attestation_digest(const uint8_t root_attest_key[KIRA_AKS_DIGEST_LEN],
                                           const kira_aks_attestation_t *attest,
                                           uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-ATTEST-V2";
    uint8_t leaf_key[KIRA_AKS_DIGEST_LEN];
    aks_derive_attest_chain_key(root_attest_key, attest, leaf_key);

    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strnlen(attest->alias, KIRA_AKS_MAX_ALIAS_LEN);

    aks_hmac_sha256_init(&hctx, leaf_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, attest->uid);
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
    aks_hmac_sha256_update_u64(&hctx, attest->issued_at_sec);
    aks_hmac_attrs(&hctx, &attest->attrs);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)attest->challenge_len);
    if (attest->challenge_len > 0U) {
        aks_hmac_sha256_update(&hctx, attest->challenge, attest->challenge_len);
    }
    aks_hmac_sha256_final(&hctx, out);
    kira_aks_zeroize(leaf_key, sizeof(leaf_key));
}

/* ============================================================================
 * Shared view-based implementation for store & hugepage vault
 * ============================================================================ */

/*
 * Register a key in a store view scoped to (uid, alias).
 * requires:   view != NULL, valid alias, valid attrs.
 * ensures:    free slot populated with key-blob MAC and *out_entry written if non-NULL.
 * terminates: O(view->key_capacity)
 * effects:    updates view->keys, *view->key_count, *view->next_handle.
 */
static kira_aks_status_t aks_view_register_key(aks_store_view_t *view,
                                               uint32_t uid,
                                               const char *alias,
                                               const kira_aks_auth_attrs_t *attrs,
                                               uint64_t now_sec,
                                               kira_aks_key_entry_t *out_entry) {
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias) || !aks_valid_attrs(attrs)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (aks_find_slot(view->keys, view->key_capacity, uid, alias) >= 0) {
        return KIRA_AKS_ERR_EXISTS;
    }

    ssize_t free_slot = -1;
    for (size_t i = 0U; i < view->key_capacity; ++i) {
        if (!view->keys[i].in_use) {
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
    entry->uid = uid;
    size_t alias_len = strnlen(alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    memcpy(entry->alias, alias, alias_len);
    entry->alias[alias_len] = '\0';
    if (*view->next_handle == 0U) {
        *view->next_handle = 1U;
    }
    entry->key_handle = (*view->next_handle)++;
    entry->created_at_sec = now_sec;
    entry->attrs = *attrs;
    entry->remaining_uses_this_boot = attrs->max_uses_per_boot;
    entry->total_uses = 0U;
    entry->last_used_sec = 0U;
    aks_compute_key_blob_digest(view->root_attest_key, entry, entry->key_blob_digest);

    (*view->key_count)++;
    if (out_entry != NULL) {
        *out_entry = *entry;
    }
    return KIRA_AKS_OK;
}

/*
 * Fetch a key from a store view after verifying UID match and key-blob MAC.
 * requires:   view != NULL, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(view->key_capacity)
 * effects:    writes *out_entry on success.
 */
static kira_aks_status_t aks_view_get_key(const aks_store_view_t *view,
                                          uint32_t uid,
                                          const char *alias,
                                          kira_aks_key_entry_t *out_entry) {
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias) || out_entry == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot(view->keys, view->key_capacity, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (entry->uid != uid || !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return KIRA_AKS_ERR_DENIED;
    }
    *out_entry = *entry;
    return KIRA_AKS_OK;
}

/*
 * Revoke a key in a store view.
 * requires:   view != NULL, valid alias.
 * ensures:    matching slot marked revoked iff found.
 * terminates: O(view->key_capacity)
 * effects:    mutates slot revoked flag.
 */
static kira_aks_status_t aks_view_revoke_key(aks_store_view_t *view,
                                             uint32_t uid,
                                             const char *alias) {
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot(view->keys, view->key_capacity, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    view->keys[(size_t)slot].revoked = true;
    return KIRA_AKS_OK;
}

/*
 * Zeroize and delete a key in a store view.
 * requires:   view != NULL, valid alias.
 * ensures:    matching slot zeroized and *view->key_count decremented iff found.
 * terminates: O(view->key_capacity)
 * effects:    zeroizes slot and decrements key_count.
 */
static kira_aks_status_t aks_view_delete_key(aks_store_view_t *view,
                                             uint32_t uid,
                                             const char *alias) {
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    ssize_t slot = aks_find_slot(view->keys, view->key_capacity, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    kira_aks_zeroize(&view->keys[(size_t)slot], sizeof(view->keys[(size_t)slot]));
    if (*view->key_count > 0U) {
        (*view->key_count)--;
    }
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
    if (view == NULL || view->keys == NULL) {
        return 0U;
    }
    size_t removed = 0U;
    for (size_t i = 0U; i < view->key_capacity; ++i) {
        if (view->keys[i].in_use && view->keys[i].uid == uid) {
            kira_aks_zeroize(&view->keys[i], sizeof(view->keys[i]));
            removed++;
            if (*view->key_count > 0U) {
                (*view->key_count)--;
            }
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
 * Evaluate KeyMint policy on a store view, enforcing UID isolation and key-blob MAC.
 * requires:   view != NULL, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces all policy gates; updates usage/audit counters; writes *decision.
 * terminates: O(view->key_capacity)
 * effects:    mutates matching slot usage counters, audit counters, and *decision.
 */
static kira_aks_status_t aks_view_authorize_op(aks_store_view_t *view,
                                               uint32_t uid,
                                               const char *alias,
                                               uint32_t purpose,
                                               uint64_t now_sec,
                                               uint64_t last_user_auth_sec,
                                               kira_aks_decision_t *decision) {
    if (decision != NULL) {
        memset(decision, 0, sizeof(*decision));
    }
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias) ||
        decision == NULL || !aks_valid_single_purpose(purpose)) {
        if (decision != NULL) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }

    /* 1. Strict (uid, alias) isolation lookup */
    ssize_t slot = aks_find_slot(view->keys, view->key_capacity, uid, alias);
    if (slot < 0) {
        decision->allowed = false;
        decision->reason = aks_alias_exists_other_uid(view->keys, view->key_capacity, uid, alias)
                               ? KIRA_AKS_DENY_UID_ISOLATION
                               : KIRA_AKS_DENY_KEY_NOT_FOUND;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];

    /* 2. Key-blob MAC integrity & UID defense-in-depth check */
    if (entry->uid != uid || !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_BLOB_TAMPERED;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    decision->security_level = entry->attrs.security_level;
    decision->key_handle = entry->key_handle;
    decision->has_use_limit = (entry->attrs.max_uses_per_boot > 0U);
    decision->remaining_uses = entry->remaining_uses_this_boot;

    /* 3. Revocation check */
    if (entry->revoked) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_KEY_REVOKED;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 4. Unlocked-device policy check */
    if (entry->attrs.unlocked_device_required && *view->device_locked) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_DEVICE_LOCKED;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 5. Purpose bitmask match */
    if ((entry->attrs.purpose_mask & purpose) != purpose) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_PURPOSE_MISMATCH;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 6. Active & origination time-window checks */
    if (entry->attrs.active_not_before_sec > 0U &&
        now_sec < entry->attrs.active_not_before_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_NOT_YET_ACTIVE;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->attrs.origination_expire_sec > 0U &&
        now_sec > entry->attrs.origination_expire_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_EXPIRED;
        (*view->auth_deny_count)++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 7. Biometric / PIN user authentication recency check */
    if (entry->attrs.auth_required) {
        if (last_user_auth_sec == 0U || last_user_auth_sec > now_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_REQUIRED;
            (*view->auth_deny_count)++;
            return KIRA_AKS_ERR_DENIED;
        }
        uint64_t age = now_sec - last_user_auth_sec;
        decision->auth_age_sec = age;
        if (age > (uint64_t)entry->attrs.auth_timeout_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_EXPIRED;
            (*view->auth_deny_count)++;
            return KIRA_AKS_ERR_DENIED;
        }
    } else if (last_user_auth_sec > 0U && last_user_auth_sec <= now_sec) {
        decision->auth_age_sec = now_sec - last_user_auth_sec;
    }

    /* 8. Monotonic per-boot usage limit check & atomic decrement */
    if (entry->attrs.max_uses_per_boot > 0U) {
        if (entry->remaining_uses_this_boot == 0U) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_MAX_USES_EXCEEDED;
            decision->remaining_uses = 0U;
            (*view->auth_deny_count)++;
            return KIRA_AKS_ERR_DENIED;
        }
        entry->remaining_uses_this_boot--;
        decision->remaining_uses = entry->remaining_uses_this_boot;
    }

    entry->total_uses++;
    entry->last_used_sec = now_sec;
    (*view->auth_allow_count)++;

    decision->allowed = true;
    decision->reason = KIRA_AKS_DENY_NONE;
    return KIRA_AKS_OK;
}

/*
 * Generate a 2-tier hardware-chained attestation record from a store view.
 * requires:   view != NULL, valid alias, out_attest != NULL,
 *             challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    verifies key-blob MAC and writes signed *out_attest.
 * terminates: O(view->key_capacity)
 * effects:    writes *out_attest.
 */
static kira_aks_status_t aks_view_generate_attestation(const aks_store_view_t *view,
                                                       uint32_t uid,
                                                       const char *alias,
                                                       const uint8_t *challenge,
                                                       size_t challenge_len,
                                                       uint64_t now_sec,
                                                       kira_aks_attestation_t *out_attest) {
    if (view == NULL || view->keys == NULL || !aks_valid_alias(alias) || out_attest == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        (challenge_len > 0U && challenge == NULL)) {
        return KIRA_AKS_ERR_INVAL;
    }

    ssize_t slot = aks_find_slot(view->keys, view->key_capacity, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }

    const kira_aks_key_entry_t *entry = &view->keys[(size_t)slot];
    if (entry->uid != uid || !aks_verify_key_blob_digest(view->root_attest_key, entry)) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }
    if (entry->revoked) {
        return KIRA_AKS_ERR_DENIED;
    }

    memset(out_attest, 0, sizeof(*out_attest));
    out_attest->uid = entry->uid;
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
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, and policy checks pass.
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

    /* 4. Verify Verified Boot & bootloader lock policies */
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
    (void)kira_aks_store_init_with_seed(store, random_seed);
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
 * requires:   store != NULL, boot_state is a valid kira_aks_boot_state_t.
 * ensures:    returns KIRA_AKS_OK on update, or KIRA_AKS_ERR_INVAL.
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
    store->verified_boot_state = boot_state;
    store->boot_device_locked = boot_device_locked;
    store->os_version = os_version;
    store->os_patchlevel = os_patchlevel;
    return KIRA_AKS_OK;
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
 * ensures:    boot_generation incremented and remaining_uses_this_boot reset for active slots.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates boot_generation and key slot counters in *store.
 */
void kira_aks_on_boot_reset(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    store->boot_generation++;
    for (size_t i = 0U; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use) {
            store->keys[i].remaining_uses_this_boot = store->keys[i].attrs.max_uses_per_boot;
        }
    }
}

/*
 * Register a new hardware-backed key scoped to (uid, alias) with key-blob MAC.
 * requires:   store != NULL, valid alias, valid attrs.
 * ensures:    new slot initialized with HMAC-SHA256 key_blob_digest or error returned.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates *store and optionally *out_entry.
 */
kira_aks_status_t kira_aks_register_key(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        const kira_aks_auth_attrs_t *attrs,
                                        uint64_t now_sec,
                                        kira_aks_key_entry_t *out_entry) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_register_key(&view, uid, alias, attrs, now_sec, out_entry);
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
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_get_key(&view, uid, alias, out_entry);
}

/*
 * Permanently revoke a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    slot marked revoked iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    sets revoked = true on matching slot.
 */
kira_aks_status_t kira_aks_revoke_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_revoke_key(&view, uid, alias);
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
    return aks_view_delete_key(&view, uid, alias);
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
 * ensures:    verifies UID isolation, key-blob MAC, revocation, lock state,
 *             purpose, time window, auth recency, and per-boot usage limit.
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
    if (store == NULL) {
        if (decision != NULL) {
            memset(decision, 0, sizeof(*decision));
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store(store);
    return aks_view_authorize_op(&view, uid, alias, purpose, now_sec, last_user_auth_sec, decision);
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
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_store((kira_aks_store_t *)(uintptr_t)store);
    return aks_view_generate_attestation(&view, uid, alias, challenge, challenge_len, now_sec, out_attest);
}

/*
 * Verify a KeyMint attestation record's 2-tier MAC chain, challenge, and policy.
 * requires:   store != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, and all policy checks pass.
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

/* ============================================================================
 * Public API implementation: 2 MiB MADV_HUGEPAGE Arena-Backed Vault
 * ============================================================================ */

/*
 * Initialize a 2 MiB MADV_HUGEPAGE vault deterministically with a 32-byte seed.
 * requires:   vault != NULL, seed != NULL.
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc (no 4 MiB cap) and copies seed.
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

    if (key_cap > SIZE_MAX / sizeof(kira_aks_key_entry_t) ||
        att_cap > SIZE_MAX / sizeof(kira_aks_attestation_t)) {
        return KIRA_AKS_ERR_INVAL;
    }

    size_t keys_bytes = key_cap * sizeof(kira_aks_key_entry_t);
    size_t attest_bytes = att_cap * sizeof(kira_aks_attestation_t);
    size_t attest_offset = kira_huge_align_up(keys_bytes, 64U);
    if (attest_offset == 0U || attest_offset > SIZE_MAX - attest_bytes) {
        return KIRA_AKS_ERR_INVAL;
    }

    size_t total_bytes = attest_offset + attest_bytes;
    size_t arena_bytes = (total_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : total_bytes;

    if (!kira_huge_alloc(arena_bytes, true, &vault->arena)) {
        return KIRA_AKS_ERR_FULL;
    }
    if (!kira_huge_truss_buf_valid(&vault->arena, arena_bytes)) {
        kira_aks_zeroize(vault->arena.ptr, arena_bytes);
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
    vault->next_handle = 1U;
    vault->boot_generation = 1U;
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
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc (no 4 MiB cap) and seeds key.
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
    if (vault->arena.ptr != NULL && vault->arena_bytes > 0U) {
        kira_aks_zeroize(vault->arena.ptr, vault->arena_bytes);
    }
    kira_huge_free(&vault->arena);
    kira_aks_zeroize(vault, sizeof(*vault));
}

/*
 * Configure platform boot/OS metadata on a vault.
 * requires:   vault != NULL, boot_state valid.
 * ensures:    returns KIRA_AKS_OK on update, or KIRA_AKS_ERR_INVAL.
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
    vault->verified_boot_state = boot_state;
    vault->boot_device_locked = boot_device_locked;
    vault->os_version = os_version;
    vault->os_patchlevel = os_patchlevel;
    return KIRA_AKS_OK;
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
 * ensures:    boot_generation incremented and remaining_uses_this_boot reset.
 * terminates: O(vault->key_capacity)
 * effects:    updates *vault.
 */
void kira_aks_vault_on_boot_reset(kira_aks_vault_t *vault) {
    if (vault == NULL || vault->keys == NULL) {
        return;
    }
    vault->boot_generation++;
    for (size_t i = 0U; i < vault->key_capacity; ++i) {
        if (vault->keys[i].in_use) {
            vault->keys[i].remaining_uses_this_boot = vault->keys[i].attrs.max_uses_per_boot;
        }
    }
}

/*
 * Register a key in the 2 MiB MADV_HUGEPAGE vault scoped to (uid, alias).
 * requires:   vault != NULL, valid alias, valid attrs.
 * ensures:    slot populated with key-blob MAC or error returned.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              const kira_aks_auth_attrs_t *attrs,
                                              uint64_t now_sec,
                                              kira_aks_key_entry_t *out_entry) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_register_key(&view, uid, alias, attrs, now_sec, out_entry);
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
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault((kira_aks_vault_t *)(uintptr_t)vault);
    return aks_view_get_key(&view, uid, alias, out_entry);
}

/*
 * Permanently revoke a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot marked revoked iff found.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot in vault->keys.
 */
kira_aks_status_t kira_aks_vault_revoke_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_revoke_key(&view, uid, alias);
}

/*
 * Zeroize and delete a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot zeroized and key_count decremented iff found.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes slot and updates vault->key_count.
 */
kira_aks_status_t kira_aks_vault_delete_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    return aks_view_delete_key(&view, uid, alias);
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
 * ensures:    enforces UID isolation, blob MAC, revocation, lock, purpose, time, auth, usage.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters in *vault and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op(kira_aks_vault_t *vault,
                                              uint32_t uid,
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
    return aks_view_authorize_op(&view, uid, alias, purpose, now_sec, last_user_auth_sec, decision);
}

/*
 * Generate and archive a hardware-bound attestation record in the vault's attestation log.
 * requires:   vault != NULL, valid alias, out_attest != NULL.
 * ensures:    verifies key-blob MAC, generates 2-tier chain attestation, and appends to vault log if space.
 * terminates: O(vault->key_capacity)
 * effects:    appends to vault->attestations and writes *out_attest.
 */
kira_aks_status_t kira_aks_vault_generate_attestation(kira_aks_vault_t *vault,
                                                      uint32_t uid,
                                                      const char *alias,
                                                      const uint8_t *challenge,
                                                      size_t challenge_len,
                                                      uint64_t now_sec,
                                                      kira_aks_attestation_t *out_attest) {
    if (vault == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    aks_store_view_t view = aks_view_from_vault(vault);
    kira_aks_status_t st = aks_view_generate_attestation(
        &view, uid, alias, challenge, challenge_len, now_sec, out_attest);
    if (st == KIRA_AKS_OK &&
        vault->attestations != NULL &&
        vault->attest_count < vault->attest_capacity) {
        vault->attestations[vault->attest_count++] = *out_attest;
    }
    return st;
}

/*
 * Verify a KeyMint attestation record against a vault's hardware attestation chain and policy.
 * requires:   vault != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, and policy checks pass.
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
        case KIRA_AKS_DENY_NONE:              return "NONE";
        case KIRA_AKS_DENY_INVALID_ARGS:      return "INVALID_ARGS";
        case KIRA_AKS_DENY_KEY_NOT_FOUND:     return "KEY_NOT_FOUND";
        case KIRA_AKS_DENY_UID_ISOLATION:     return "UID_ISOLATION";
        case KIRA_AKS_DENY_KEY_REVOKED:       return "KEY_REVOKED";
        case KIRA_AKS_DENY_DEVICE_LOCKED:     return "DEVICE_LOCKED";
        case KIRA_AKS_DENY_PURPOSE_MISMATCH:  return "PURPOSE_MISMATCH";
        case KIRA_AKS_DENY_NOT_YET_ACTIVE:    return "NOT_YET_ACTIVE";
        case KIRA_AKS_DENY_EXPIRED:           return "EXPIRED";
        case KIRA_AKS_DENY_AUTH_REQUIRED:     return "AUTH_REQUIRED";
        case KIRA_AKS_DENY_AUTH_EXPIRED:      return "AUTH_EXPIRED";
        case KIRA_AKS_DENY_MAX_USES_EXCEEDED: return "MAX_USES_EXCEEDED";
        case KIRA_AKS_DENY_BLOB_TAMPERED:     return "BLOB_TAMPERED";
        default:                              return "UNKNOWN";
    }
}

/*
 * Run comprehensive built-in selftest (store, vault 2 MiB+ hugepages, MAC & chain hardening).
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

    /* UID isolation check */
    kira_aks_decision_t dec;
    if (kira_aks_authorize_op(store, 10002U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
        dec.reason != KIRA_AKS_DENY_UID_ISOLATION) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    /* Key-blob tamper detection check */
    store->keys[0].attrs.purpose_mask |= KIRA_AKS_PURPOSE_DECRYPT;
    if (kira_aks_authorize_op(store, 10001U, "selftest_key", KIRA_AKS_PURPOSE_SIGN, 101U, 0U, &dec) != KIRA_AKS_ERR_DENIED ||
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
    if (kira_aks_generate_attestation(store, 10001U, "selftest_key", NULL, 0U, 101U, &att_tmp) != KIRA_AKS_ERR_ATTEST_FAIL) {
        kira_aks_store_destroy(store);
        kira_huge_free(&store_buf);
        return false;
    }

    kira_aks_store_destroy(store);
    kira_huge_free(&store_buf);

    /* 3. 2 MiB+ MADV_HUGEPAGE vault (> 4 MiB arena, proving no 4 MiB cap) */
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

    if (kira_aks_vault_configure_platform(&vault, KIRA_AKS_BOOT_VERIFIED, true, 30100U, 202612U) != KIRA_AKS_OK) {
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
        .required_purpose_mask = KIRA_AKS_PURPOSE_SIGN
    };
    if (kira_aks_vault_verify_attestation(&vault, &v_att, chal, sizeof(chal) - 1U, &pol) != KIRA_AKS_OK) {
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

    kira_aks_vault_destroy(&vault);
    if (vault.arena.ptr != NULL || vault.arena.mapped_len != 0U || vault.keys != NULL) {
        return false;
    }

    return true;
}
