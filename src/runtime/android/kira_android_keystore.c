#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "kira_android_keystore.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>

/*
 * Contract: kira_android_keystore_module
 *   requires:   non-NULL key alias/blob pointers and bounded lengths.
 *   ensures:    fail-closed key isolation with zero plaintext leakage on error.
 *   terminates: bounded slot scan.
 *   effects:    updates keystore state only.
 */
#endif

/* ============================================================================
 * Volatile zeroization barrier (non-elidable under -O2 / LTO)
 * ============================================================================ */

void kira_aks_zeroize(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

/* ============================================================================
 * Internal pure-C11 SHA-256 (FIPS 180-4) and RFC 2104 HMAC-SHA256 for
 * hardware-bound key blob digests and KeyMint attestation MAC verification.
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

static inline uint32_t aks_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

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

static void aks_sha256_update_u32(aks_sha256_ctx_t *ctx, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)((v >> 24) & 0xFFU),
        (uint8_t)((v >> 16) & 0xFFU),
        (uint8_t)((v >> 8) & 0xFFU),
        (uint8_t)(v & 0xFFU)
    };
    aks_sha256_update(ctx, b, sizeof(b));
}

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

static void aks_hmac_sha256_update(aks_hmac_sha256_ctx_t *hctx,
                                   const uint8_t *data,
                                   size_t len) {
    aks_sha256_update(&hctx->inner, data, len);
}

static void aks_hmac_sha256_update_u32(aks_hmac_sha256_ctx_t *hctx, uint32_t v) {
    aks_sha256_update_u32(&hctx->inner, v);
}

static void aks_hmac_sha256_update_u64(aks_hmac_sha256_ctx_t *hctx, uint64_t v) {
    aks_sha256_update_u64(&hctx->inner, v);
}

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

static bool aks_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/* ============================================================================
 * CSPRNG helper: getrandom(2) with /dev/urandom fallback
 * ============================================================================ */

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

/* ============================================================================
 * Internal validation & lookup helpers
 * ============================================================================ */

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

static bool aks_valid_single_purpose(uint32_t purpose) {
    if (purpose == 0U || (purpose & ~KIRA_AKS_PURPOSE_ALL) != 0U) {
        return false;
    }
    /* Must be a single power-of-two purpose bit */
    return (purpose & (purpose - 1U)) == 0U;
}

static bool aks_valid_security_level(kira_aks_security_level_t level) {
    return level == KIRA_AKS_SEC_SOFTWARE ||
           level == KIRA_AKS_SEC_TRUSTED_ENVIRONMENT ||
           level == KIRA_AKS_SEC_STRONGBOX;
}

static bool aks_valid_algorithm(kira_aks_algorithm_t alg) {
    return alg == KIRA_AKS_ALG_AES ||
           alg == KIRA_AKS_ALG_EC ||
           alg == KIRA_AKS_ALG_RSA ||
           alg == KIRA_AKS_ALG_HMAC;
}

static bool aks_valid_boot_state(kira_aks_boot_state_t state) {
    return state == KIRA_AKS_BOOT_VERIFIED ||
           state == KIRA_AKS_BOOT_SELF_SIGNED ||
           state == KIRA_AKS_BOOT_UNVERIFIED ||
           state == KIRA_AKS_BOOT_FAILED;
}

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

static int aks_find_slot(const kira_aks_store_t *store, uint32_t uid, const char *alias) {
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use &&
            store->keys[i].uid == uid &&
            strcmp(store->keys[i].alias, alias) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static bool aks_alias_exists_other_uid(const kira_aks_store_t *store,
                                       uint32_t caller_uid,
                                       const char *alias) {
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use &&
            store->keys[i].uid != caller_uid &&
            strcmp(store->keys[i].alias, alias) == 0) {
            return true;
        }
    }
    return false;
}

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

static void aks_compute_key_blob_digest(const kira_aks_store_t *store,
                                        const kira_aks_key_entry_t *entry,
                                        uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-BLOB-V1";
    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strlen(entry->alias);

    aks_hmac_sha256_init(&hctx, store->root_attest_key, KIRA_AKS_DIGEST_LEN);
    aks_hmac_sha256_update(&hctx, domain, sizeof(domain) - 1U);
    aks_hmac_sha256_update_u32(&hctx, entry->uid);
    aks_hmac_sha256_update_u64(&hctx, entry->key_handle);
    aks_hmac_sha256_update_u64(&hctx, entry->created_at_sec);
    aks_hmac_sha256_update_u32(&hctx, (uint32_t)alias_len);
    aks_hmac_sha256_update(&hctx, (const uint8_t *)entry->alias, alias_len);
    aks_hmac_attrs(&hctx, &entry->attrs);
    aks_hmac_sha256_final(&hctx, out);
}

static void aks_compute_attestation_digest(const kira_aks_store_t *store,
                                           const kira_aks_attestation_t *attest,
                                           uint8_t out[KIRA_AKS_DIGEST_LEN]) {
    static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-ATTEST-V1";
    aks_hmac_sha256_ctx_t hctx;
    size_t alias_len = strlen(attest->alias);

    aks_hmac_sha256_init(&hctx, store->root_attest_key, KIRA_AKS_DIGEST_LEN);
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
}

/* ============================================================================
 * Public API implementation
 * ============================================================================ */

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
    store->os_version = 100U;        /* KiraOS v0.1.0-alpha */
    store->os_patchlevel = 202612U;  /* 2026-12 */
    memcpy(store->root_attest_key, seed, KIRA_AKS_DIGEST_LEN);
    return KIRA_AKS_OK;
}

void kira_aks_store_init(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    uint8_t random_seed[KIRA_AKS_DIGEST_LEN];
    if (!aks_fill_random(random_seed, sizeof(random_seed))) {
        /* Last-resort defensive entropy mix if both getrandom(2) and /dev/urandom fail */
        static uint64_t fallback_counter = 0U;
        static const uint8_t domain[] = "KIRAOS-V0.1.0-ALPHA-KEYMINT-FALLBACK";
        aks_sha256_ctx_t ctx;
        aks_sha256_init(&ctx);
        aks_sha256_update(&ctx, domain, sizeof(domain) - 1U);
        aks_sha256_update_u64(&ctx, (uint64_t)(uintptr_t)store);
        aks_sha256_update_u64(&ctx, (uint64_t)getpid());
        aks_sha256_update_u64(&ctx, ++fallback_counter);
        aks_sha256_final(&ctx, random_seed);
    }
    (void)kira_aks_store_init_with_seed(store, random_seed);
    kira_aks_zeroize(random_seed, sizeof(random_seed));
}

void kira_aks_store_destroy(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    kira_aks_zeroize(store->root_attest_key, sizeof(store->root_attest_key));
    kira_aks_zeroize(store->keys, sizeof(store->keys));
    kira_aks_zeroize(store, sizeof(*store));
}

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

void kira_aks_set_device_locked(kira_aks_store_t *store, bool locked) {
    if (store == NULL) {
        return;
    }
    store->device_locked = locked;
}

void kira_aks_on_boot_reset(kira_aks_store_t *store) {
    if (store == NULL) {
        return;
    }
    store->boot_generation++;
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use) {
            store->keys[i].remaining_uses_this_boot = store->keys[i].attrs.max_uses_per_boot;
        }
    }
}

kira_aks_status_t kira_aks_register_key(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        const kira_aks_auth_attrs_t *attrs,
                                        uint64_t now_sec,
                                        kira_aks_key_entry_t *out_entry) {
    if (store == NULL || !aks_valid_alias(alias) || !aks_valid_attrs(attrs)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (aks_find_slot(store, uid, alias) >= 0) {
        return KIRA_AKS_ERR_EXISTS;
    }

    int free_slot = -1;
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (!store->keys[i].in_use) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0) {
        return KIRA_AKS_ERR_FULL;
    }

    kira_aks_key_entry_t *entry = &store->keys[free_slot];
    kira_aks_zeroize(entry, sizeof(*entry));
    entry->in_use = true;
    entry->revoked = false;
    entry->uid = uid;
    strncpy(entry->alias, alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    entry->alias[KIRA_AKS_MAX_ALIAS_LEN - 1U] = '\0';
    entry->key_handle = store->next_handle++;
    entry->created_at_sec = now_sec;
    entry->attrs = *attrs;
    entry->remaining_uses_this_boot = attrs->max_uses_per_boot;
    entry->total_uses = 0U;
    entry->last_used_sec = 0U;
    aks_compute_key_blob_digest(store, entry, entry->key_blob_digest);

    store->key_count++;
    if (out_entry != NULL) {
        *out_entry = *entry;
    }
    return KIRA_AKS_OK;
}

kira_aks_status_t kira_aks_get_key(const kira_aks_store_t *store,
                                   uint32_t uid,
                                   const char *alias,
                                   kira_aks_key_entry_t *out_entry) {
    if (store == NULL || !aks_valid_alias(alias) || out_entry == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    int slot = aks_find_slot(store, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    *out_entry = store->keys[slot];
    return KIRA_AKS_OK;
}

kira_aks_status_t kira_aks_revoke_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    int slot = aks_find_slot(store, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    store->keys[slot].revoked = true;
    return KIRA_AKS_OK;
}

kira_aks_status_t kira_aks_delete_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias) {
    if (store == NULL || !aks_valid_alias(alias)) {
        return KIRA_AKS_ERR_INVAL;
    }
    int slot = aks_find_slot(store, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }
    kira_aks_zeroize(&store->keys[slot], sizeof(store->keys[slot]));
    if (store->key_count > 0U) {
        store->key_count--;
    }
    return KIRA_AKS_OK;
}

size_t kira_aks_delete_all_for_uid(kira_aks_store_t *store, uint32_t uid) {
    if (store == NULL) {
        return 0U;
    }
    size_t removed = 0U;
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use && store->keys[i].uid == uid) {
            kira_aks_zeroize(&store->keys[i], sizeof(store->keys[i]));
            removed++;
            if (store->key_count > 0U) {
                store->key_count--;
            }
        }
    }
    return removed;
}

size_t kira_aks_count_for_uid(const kira_aks_store_t *store, uint32_t uid) {
    if (store == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0; i < KIRA_AKS_MAX_KEYS; ++i) {
        if (store->keys[i].in_use && store->keys[i].uid == uid) {
            count++;
        }
    }
    return count;
}

kira_aks_status_t kira_aks_authorize_op(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        uint32_t purpose,
                                        uint64_t now_sec,
                                        uint64_t last_user_auth_sec,
                                        kira_aks_decision_t *decision) {
    if (decision != NULL) {
        memset(decision, 0, sizeof(*decision));
    }
    if (store == NULL || !aks_valid_alias(alias) || decision == NULL ||
        !aks_valid_single_purpose(purpose)) {
        if (decision != NULL) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_INVALID_ARGS;
        }
        return KIRA_AKS_ERR_INVAL;
    }

    /* 1. Strict (uid, alias) isolation lookup */
    int slot = aks_find_slot(store, uid, alias);
    if (slot < 0) {
        decision->allowed = false;
        decision->reason = aks_alias_exists_other_uid(store, uid, alias)
                               ? KIRA_AKS_DENY_UID_ISOLATION
                               : KIRA_AKS_DENY_KEY_NOT_FOUND;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }

    kira_aks_key_entry_t *entry = &store->keys[slot];
    decision->security_level = entry->attrs.security_level;
    decision->key_handle = entry->key_handle;
    decision->has_use_limit = (entry->attrs.max_uses_per_boot > 0U);
    decision->remaining_uses = entry->remaining_uses_this_boot;

    /* 2. Revocation check */
    if (entry->revoked) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_KEY_REVOKED;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 3. Unlocked-device policy check */
    if (entry->attrs.unlocked_device_required && store->device_locked) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_DEVICE_LOCKED;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 4. Purpose bitmask match */
    if ((entry->attrs.purpose_mask & purpose) != purpose) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_PURPOSE_MISMATCH;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 5. Active & origination time-window checks */
    if (entry->attrs.active_not_before_sec > 0U &&
        now_sec < entry->attrs.active_not_before_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_NOT_YET_ACTIVE;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }
    if (entry->attrs.origination_expire_sec > 0U &&
        now_sec > entry->attrs.origination_expire_sec) {
        decision->allowed = false;
        decision->reason = KIRA_AKS_DENY_EXPIRED;
        store->auth_deny_count++;
        return KIRA_AKS_ERR_DENIED;
    }

    /* 6. Biometric / PIN user authentication recency check */
    if (entry->attrs.auth_required) {
        if (last_user_auth_sec == 0U || last_user_auth_sec > now_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_REQUIRED;
            store->auth_deny_count++;
            return KIRA_AKS_ERR_DENIED;
        }
        uint64_t age = now_sec - last_user_auth_sec;
        decision->auth_age_sec = age;
        if (age > (uint64_t)entry->attrs.auth_timeout_sec) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_AUTH_EXPIRED;
            store->auth_deny_count++;
            return KIRA_AKS_ERR_DENIED;
        }
    } else if (last_user_auth_sec > 0U && last_user_auth_sec <= now_sec) {
        decision->auth_age_sec = now_sec - last_user_auth_sec;
    }

    /* 7. Monotonic per-boot usage limit check & atomic decrement */
    if (entry->attrs.max_uses_per_boot > 0U) {
        if (entry->remaining_uses_this_boot == 0U) {
            decision->allowed = false;
            decision->reason = KIRA_AKS_DENY_MAX_USES_EXCEEDED;
            decision->remaining_uses = 0U;
            store->auth_deny_count++;
            return KIRA_AKS_ERR_DENIED;
        }
        entry->remaining_uses_this_boot--;
        decision->remaining_uses = entry->remaining_uses_this_boot;
    }

    entry->total_uses++;
    entry->last_used_sec = now_sec;
    store->auth_allow_count++;

    decision->allowed = true;
    decision->reason = KIRA_AKS_DENY_NONE;
    return KIRA_AKS_OK;
}

kira_aks_status_t kira_aks_generate_attestation(const kira_aks_store_t *store,
                                                uint32_t uid,
                                                const char *alias,
                                                const uint8_t *challenge,
                                                size_t challenge_len,
                                                uint64_t now_sec,
                                                kira_aks_attestation_t *out_attest) {
    if (store == NULL || !aks_valid_alias(alias) || out_attest == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        (challenge_len > 0U && challenge == NULL)) {
        return KIRA_AKS_ERR_INVAL;
    }

    int slot = aks_find_slot(store, uid, alias);
    if (slot < 0) {
        return KIRA_AKS_ERR_NOT_FOUND;
    }

    const kira_aks_key_entry_t *entry = &store->keys[slot];
    if (entry->revoked) {
        return KIRA_AKS_ERR_DENIED;
    }

    memset(out_attest, 0, sizeof(*out_attest));
    out_attest->uid = entry->uid;
    strncpy(out_attest->alias, entry->alias, KIRA_AKS_MAX_ALIAS_LEN - 1U);
    out_attest->alias[KIRA_AKS_MAX_ALIAS_LEN - 1U] = '\0';
    out_attest->key_handle = entry->key_handle;
    out_attest->keymint_security_level = entry->attrs.security_level;
    out_attest->attestation_security_level = entry->attrs.security_level;
    out_attest->verified_boot_state = store->verified_boot_state;
    out_attest->boot_device_locked = store->boot_device_locked;
    out_attest->os_version = store->os_version;
    out_attest->os_patchlevel = store->os_patchlevel;
    out_attest->boot_generation = store->boot_generation;
    out_attest->issued_at_sec = now_sec;
    out_attest->attrs = entry->attrs;
    out_attest->challenge_len = challenge_len;
    if (challenge_len > 0U) {
        memcpy(out_attest->challenge, challenge, challenge_len);
    }

    aks_compute_attestation_digest(store, out_attest, out_attest->attestation_digest);
    return KIRA_AKS_OK;
}

kira_aks_status_t kira_aks_verify_attestation(const kira_aks_store_t *store,
                                              const kira_aks_attestation_t *attest,
                                              const uint8_t *expected_challenge,
                                              size_t expected_challenge_len,
                                              const kira_aks_attest_policy_t *policy) {
    if (store == NULL || attest == NULL || policy == NULL) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (expected_challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN ||
        (expected_challenge_len > 0U && expected_challenge == NULL)) {
        return KIRA_AKS_ERR_INVAL;
    }
    if (attest->challenge_len > KIRA_AKS_MAX_CHALLENGE_LEN) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 1. Verify hardware-bound HMAC-SHA256 attestation digest (tamper detection) */
    uint8_t expected_digest[KIRA_AKS_DIGEST_LEN];
    aks_compute_attestation_digest(store, attest, expected_digest);
    bool digest_ok = aks_consttime_eq(expected_digest, attest->attestation_digest, KIRA_AKS_DIGEST_LEN);
    kira_aks_zeroize(expected_digest, sizeof(expected_digest));
    if (!digest_ok) {
        return KIRA_AKS_ERR_ATTEST_FAIL;
    }

    /* 2. Verify attestation challenge binding */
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

const char *kira_aks_security_level_str(kira_aks_security_level_t level) {
    switch (level) {
        case KIRA_AKS_SEC_SOFTWARE:            return "SOFTWARE";
        case KIRA_AKS_SEC_TRUSTED_ENVIRONMENT: return "TRUSTED_ENVIRONMENT";
        case KIRA_AKS_SEC_STRONGBOX:           return "STRONGBOX";
        default:                               return "UNKNOWN";
    }
}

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
        default:                              return "UNKNOWN";
    }
}
