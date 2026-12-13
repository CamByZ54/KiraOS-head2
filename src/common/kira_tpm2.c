#define _POSIX_C_SOURCE 200809L
/*
 * KiraOS v2.6.0 — TPM 2.0 Command/Response Framing Codec &
 * SHA-256 PCR Bank / Measured-Boot Event-Log Replay Verifier
 */

#include "kira_tpm2.h"

#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * Big-Endian Wire Helpers
 * ============================================================================ */

static void kira_tpm2_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void kira_tpm2_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint16_t kira_tpm2_get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t kira_tpm2_get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static int kira_tpm2_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0u;
    for (size_t i = 0; i < n; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

/* ============================================================================
 * Self-Contained FIPS 180-4 SHA-256 Implementation (Static / Prefixed)
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} kira_tpm2_sha256_ctx_t;

static const uint32_t kira_tpm2_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t kira_tpm2_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void kira_tpm2_sha256_transform(kira_tpm2_sha256_ctx_t *ctx,
                                       const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = kira_tpm2_get_be32(block + (size_t)i * 4u);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = kira_tpm2_rotr32(w[i - 15], 7u) ^
                      kira_tpm2_rotr32(w[i - 15], 18u) ^
                      (w[i - 15] >> 3u);
        uint32_t s1 = kira_tpm2_rotr32(w[i - 2], 17u) ^
                      kira_tpm2_rotr32(w[i - 2], 19u) ^
                      (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = kira_tpm2_rotr32(e, 6u) ^
                      kira_tpm2_rotr32(e, 11u) ^
                      kira_tpm2_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kira_tpm2_sha256_k[i] + w[i];
        uint32_t S0 = kira_tpm2_rotr32(a, 2u) ^
                      kira_tpm2_rotr32(a, 13u) ^
                      kira_tpm2_rotr32(a, 22u);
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
}

static void kira_tpm2_sha256_init(kira_tpm2_sha256_ctx_t *ctx) {
    ctx->datalen = 0u;
    ctx->bitlen = 0u;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void kira_tpm2_sha256_update(kira_tpm2_sha256_ctx_t *ctx,
                                    const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64u) {
            kira_tpm2_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512u;
            ctx->datalen = 0u;
        }
    }
}

static void kira_tpm2_sha256_final(kira_tpm2_sha256_ctx_t *ctx,
                                   uint8_t hash[KIRA_TPM2_SHA256_SIZE]) {
    size_t i = ctx->datalen;

    if (ctx->datalen < 56u) {
        ctx->data[i++] = 0x80u;
        while (i < 56u) {
            ctx->data[i++] = 0x00u;
        }
    } else {
        ctx->data[i++] = 0x80u;
        while (i < 64u) {
            ctx->data[i++] = 0x00u;
        }
        kira_tpm2_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56u);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[56] = (uint8_t)((ctx->bitlen >> 56) & 0xFFu);
    ctx->data[57] = (uint8_t)((ctx->bitlen >> 48) & 0xFFu);
    ctx->data[58] = (uint8_t)((ctx->bitlen >> 40) & 0xFFu);
    ctx->data[59] = (uint8_t)((ctx->bitlen >> 32) & 0xFFu);
    ctx->data[60] = (uint8_t)((ctx->bitlen >> 24) & 0xFFu);
    ctx->data[61] = (uint8_t)((ctx->bitlen >> 16) & 0xFFu);
    ctx->data[62] = (uint8_t)((ctx->bitlen >> 8) & 0xFFu);
    ctx->data[63] = (uint8_t)(ctx->bitlen & 0xFFu);
    kira_tpm2_sha256_transform(ctx, ctx->data);

    for (size_t j = 0; j < 8u; ++j) {
        kira_tpm2_put_be32(hash + j * 4u, ctx->state[j]);
    }
}

void kira_tpm2_sha256(const uint8_t *data, size_t len,
                      uint8_t out_digest[KIRA_TPM2_SHA256_SIZE]) {
    if (!out_digest) {
        return;
    }
    kira_tpm2_sha256_ctx_t ctx;
    kira_tpm2_sha256_init(&ctx);
    if (data && len > 0u) {
        kira_tpm2_sha256_update(&ctx, data, len);
    }
    kira_tpm2_sha256_final(&ctx, out_digest);
}

/* ============================================================================
 * Big-Endian TPM 2.0 Header & Command/Response Framing Codec
 * ============================================================================ */

static int kira_tpm2_tag_valid(uint16_t tag) {
    return (tag == KIRA_TPM2_ST_NO_SESSIONS) || (tag == KIRA_TPM2_ST_SESSIONS);
}

int kira_tpm2_hdr_encode(uint8_t *buf, size_t cap, const kira_tpm2_hdr_t *hdr) {
    if (!buf || !hdr) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (cap < KIRA_TPM2_HEADER_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }
    if (!kira_tpm2_tag_valid(hdr->tag) ||
        hdr->size < KIRA_TPM2_HEADER_SIZE ||
        hdr->size > KIRA_TPM2_MAX_CMD_SIZE) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }

    kira_tpm2_put_be16(buf + 0u, hdr->tag);
    kira_tpm2_put_be32(buf + 2u, hdr->size);
    kira_tpm2_put_be32(buf + 6u, hdr->code);
    return (int)KIRA_TPM2_HEADER_SIZE;
}

int kira_tpm2_hdr_decode(const uint8_t *buf, size_t len, kira_tpm2_hdr_t *out_hdr) {
    if (!buf || !out_hdr) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (len < KIRA_TPM2_HEADER_SIZE) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    uint16_t tag  = kira_tpm2_get_be16(buf + 0u);
    uint32_t size = kira_tpm2_get_be32(buf + 2u);
    uint32_t code = kira_tpm2_get_be32(buf + 6u);

    if (!kira_tpm2_tag_valid(tag) ||
        size < KIRA_TPM2_HEADER_SIZE ||
        size > KIRA_TPM2_MAX_CMD_SIZE) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    if ((size_t)size > len) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    out_hdr->tag  = tag;
    out_hdr->size = size;
    out_hdr->code = code;
    return KIRA_TPM2_OK;
}

int kira_tpm2_build_startup(uint8_t *buf, size_t cap, uint16_t startup_type) {
    if (!buf) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (startup_type != KIRA_TPM2_SU_CLEAR && startup_type != KIRA_TPM2_SU_STATE) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    const size_t total = KIRA_TPM2_HEADER_SIZE + 2u;
    if (cap < total) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_NO_SESSIONS,
        .size = (uint32_t)total,
        .code = KIRA_TPM2_CC_STARTUP
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }
    kira_tpm2_put_be16(buf + KIRA_TPM2_HEADER_SIZE, startup_type);
    return (int)total;
}

int kira_tpm2_build_get_random(uint8_t *buf, size_t cap, uint16_t bytes_requested) {
    if (!buf || bytes_requested == 0u) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    const size_t total = KIRA_TPM2_HEADER_SIZE + 2u;
    if (cap < total) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_NO_SESSIONS,
        .size = (uint32_t)total,
        .code = KIRA_TPM2_CC_GET_RANDOM
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }
    kira_tpm2_put_be16(buf + KIRA_TPM2_HEADER_SIZE, bytes_requested);
    return (int)total;
}

int kira_tpm2_build_pcr_read(uint8_t *buf, size_t cap, uint32_t pcr_mask) {
    if (!buf || (pcr_mask & ~0x00FFFFFFu) != 0u) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    /* Header(10) + count(4) + hashAlg(2) + sizeofSelect(1) + pcrSelect(3) = 20 */
    const size_t total = KIRA_TPM2_HEADER_SIZE + 10u;
    if (cap < total) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_NO_SESSIONS,
        .size = (uint32_t)total,
        .code = KIRA_TPM2_CC_PCR_READ
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }

    uint8_t *p = buf + KIRA_TPM2_HEADER_SIZE;
    kira_tpm2_put_be32(p + 0u, 1u);                    /* TPML_PCR_SELECTION.count */
    kira_tpm2_put_be16(p + 4u, KIRA_TPM2_ALG_SHA256);  /* hash = SHA-256 */
    p[6] = 3u;                                         /* sizeofSelect = 3 bytes (24 PCRs) */
    p[7] = (uint8_t)(pcr_mask & 0xFFu);                /* PCR 0..7 */
    p[8] = (uint8_t)((pcr_mask >> 8) & 0xFFu);         /* PCR 8..15 */
    p[9] = (uint8_t)((pcr_mask >> 16) & 0xFFu);        /* PCR 16..23 */
    return (int)total;
}

int kira_tpm2_build_pcr_extend(uint8_t *buf, size_t cap, uint32_t pcr_index,
                               const uint8_t digest32[KIRA_TPM2_SHA256_SIZE]) {
    if (!buf || !digest32) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (pcr_index >= KIRA_TPM2_PCR_COUNT) {
        return KIRA_TPM2_ERR_BAD_PCR;
    }
    /*
     * Header(10) + pcrHandle(4) + authSize(4) + PWAP(9) +
     * TPML_DIGEST_VALUES(count(4) + alg(2) + digest(32)) = 65 bytes
     */
    const size_t total = KIRA_TPM2_HEADER_SIZE + 4u + 4u + 9u + 4u + 2u + KIRA_TPM2_SHA256_SIZE;
    if (cap < total) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_SESSIONS,
        .size = (uint32_t)total,
        .code = KIRA_TPM2_CC_PCR_EXTEND
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }

    uint8_t *p = buf + KIRA_TPM2_HEADER_SIZE;
    kira_tpm2_put_be32(p + 0u, pcr_index);             /* pcrHandle */
    kira_tpm2_put_be32(p + 4u, 9u);                    /* authorizationSize */
    kira_tpm2_put_be32(p + 8u, KIRA_TPM2_RS_PW);       /* sessionHandle = TPM_RS_PW */
    kira_tpm2_put_be16(p + 12u, 0u);                   /* nonce.size = 0 */
    p[14] = 0u;                                        /* sessionAttributes = 0 */
    kira_tpm2_put_be16(p + 15u, 0u);                   /* hmac.size = 0 */
    kira_tpm2_put_be32(p + 17u, 1u);                   /* TPML_DIGEST_VALUES.count = 1 */
    kira_tpm2_put_be16(p + 21u, KIRA_TPM2_ALG_SHA256); /* hashAlg = SHA-256 */
    memcpy(p + 23u, digest32, KIRA_TPM2_SHA256_SIZE);
    return (int)total;
}

int kira_tpm2_parse_get_random_resp(const uint8_t *resp, size_t resp_len,
                                    uint8_t *out_random, size_t out_cap) {
    if (!resp || !out_random) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(resp, resp_len, &hdr);
    if (rc < 0) {
        return rc;
    }
    if (hdr.code != KIRA_TPM2_RC_SUCCESS) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    if (hdr.size < KIRA_TPM2_HEADER_SIZE + 2u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    uint16_t nbytes = kira_tpm2_get_be16(resp + KIRA_TPM2_HEADER_SIZE);
    if ((size_t)hdr.size < KIRA_TPM2_HEADER_SIZE + 2u + (size_t)nbytes) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }
    if (out_cap < (size_t)nbytes) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    memcpy(out_random, resp + KIRA_TPM2_HEADER_SIZE + 2u, (size_t)nbytes);
    return (int)nbytes;
}

int kira_tpm2_parse_pcr_read_resp(const uint8_t *resp, size_t resp_len,
                                  uint32_t *out_update_counter,
                                  uint32_t *out_pcr_mask,
                                  uint8_t out_digests[][KIRA_TPM2_SHA256_SIZE],
                                  size_t max_digests) {
    if (!resp || !out_digests) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(resp, resp_len, &hdr);
    if (rc < 0) {
        return rc;
    }
    if (hdr.code != KIRA_TPM2_RC_SUCCESS) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }

    /* Minimum: header(10) + updateCounter(4) + selCount(4) + digestCount(4) = 22 */
    size_t pos = KIRA_TPM2_HEADER_SIZE;
    size_t end = (size_t)hdr.size;
    if (end < pos + 12u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    uint32_t update_counter = kira_tpm2_get_be32(resp + pos);
    pos += 4u;

    uint32_t sel_count = kira_tpm2_get_be32(resp + pos);
    pos += 4u;

    uint32_t mask = 0u;
    for (uint32_t i = 0; i < sel_count; ++i) {
        if (pos + 3u > end) {
            return KIRA_TPM2_ERR_TRUNCATED;
        }
        uint16_t alg = kira_tpm2_get_be16(resp + pos);
        uint8_t sz_sel = resp[pos + 2u];
        pos += 3u;
        if (pos + (size_t)sz_sel > end) {
            return KIRA_TPM2_ERR_TRUNCATED;
        }
        if (alg == KIRA_TPM2_ALG_SHA256 && sz_sel >= 3u) {
            mask = (uint32_t)resp[pos] |
                   ((uint32_t)resp[pos + 1u] << 8) |
                   ((uint32_t)resp[pos + 2u] << 16);
        }
        pos += (size_t)sz_sel;
    }

    if (pos + 4u > end) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }
    uint32_t digest_count = kira_tpm2_get_be32(resp + pos);
    pos += 4u;

    if (digest_count > max_digests) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    for (uint32_t i = 0; i < digest_count; ++i) {
        if (pos + 2u > end) {
            return KIRA_TPM2_ERR_TRUNCATED;
        }
        uint16_t dsize = kira_tpm2_get_be16(resp + pos);
        pos += 2u;
        if (dsize != KIRA_TPM2_SHA256_SIZE || pos + (size_t)dsize > end) {
            return KIRA_TPM2_ERR_BAD_HEADER;
        }
        memcpy(out_digests[i], resp + pos, KIRA_TPM2_SHA256_SIZE);
        pos += (size_t)dsize;
    }

    if (out_update_counter) {
        *out_update_counter = update_counter;
    }
    if (out_pcr_mask) {
        *out_pcr_mask = mask;
    }
    return (int)digest_count;
}

/* ============================================================================
 * 24-Bank SHA-256 PCR State
 * ============================================================================ */

void kira_tpm2_pcr_reset(kira_tpm2_pcr_bank_t *bank) {
    if (!bank) {
        return;
    }
    memset(bank, 0, sizeof(*bank));
}

int kira_tpm2_pcr_extend(kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                         const uint8_t digest32[KIRA_TPM2_SHA256_SIZE]) {
    if (!bank || !digest32) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (pcr_idx >= KIRA_TPM2_PCR_COUNT) {
        return KIRA_TPM2_ERR_BAD_PCR;
    }

    uint8_t combined[KIRA_TPM2_SHA256_SIZE * 2u];
    memcpy(combined, bank->pcrs[pcr_idx], KIRA_TPM2_SHA256_SIZE);
    memcpy(combined + KIRA_TPM2_SHA256_SIZE, digest32, KIRA_TPM2_SHA256_SIZE);

    kira_tpm2_sha256(combined, sizeof(combined), bank->pcrs[pcr_idx]);
    bank->extend_count[pcr_idx] += 1u;
    bank->update_counter += 1u;
    return KIRA_TPM2_OK;
}

int kira_tpm2_pcr_extend_data(kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                              const uint8_t *data, size_t len) {
    if (!bank || (!data && len > 0u)) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (pcr_idx >= KIRA_TPM2_PCR_COUNT) {
        return KIRA_TPM2_ERR_BAD_PCR;
    }
    uint8_t digest[KIRA_TPM2_SHA256_SIZE];
    kira_tpm2_sha256(data, len, digest);
    return kira_tpm2_pcr_extend(bank, pcr_idx, digest);
}

int kira_tpm2_pcr_read(const kira_tpm2_pcr_bank_t *bank, uint32_t pcr_idx,
                       uint8_t out32[KIRA_TPM2_SHA256_SIZE]) {
    if (!bank || !out32) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (pcr_idx >= KIRA_TPM2_PCR_COUNT) {
        return KIRA_TPM2_ERR_BAD_PCR;
    }
    memcpy(out32, bank->pcrs[pcr_idx], KIRA_TPM2_SHA256_SIZE);
    return KIRA_TPM2_OK;
}

/* ============================================================================
 * Software TPM 2.0 Command Dispatcher
 * ============================================================================ */

static int kira_tpm2_write_error_resp(uint8_t *resp_buf, size_t resp_cap, uint32_t rc_code) {
    kira_tpm2_hdr_t rh = {
        .tag  = KIRA_TPM2_ST_NO_SESSIONS,
        .size = KIRA_TPM2_HEADER_SIZE,
        .code = rc_code
    };
    return kira_tpm2_hdr_encode(resp_buf, resp_cap, &rh);
}

int kira_tpm2_exec_command(kira_tpm2_pcr_bank_t *bank,
                           const uint8_t *cmd_buf, size_t cmd_len,
                           uint8_t *resp_buf, size_t resp_cap) {
    if (!bank || !cmd_buf || !resp_buf) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (resp_cap < KIRA_TPM2_HEADER_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(cmd_buf, cmd_len, &hdr);
    if (rc < 0) {
        return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
    }

    if (hdr.code == KIRA_TPM2_CC_STARTUP) {
        if (hdr.size != KIRA_TPM2_HEADER_SIZE + 2u) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
        }
        uint16_t su_type = kira_tpm2_get_be16(cmd_buf + KIRA_TPM2_HEADER_SIZE);
        if (su_type != KIRA_TPM2_SU_CLEAR && su_type != KIRA_TPM2_SU_STATE) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_VALUE);
        }
        if (su_type == KIRA_TPM2_SU_CLEAR) {
            kira_tpm2_pcr_reset(bank);
        }
        bank->started = 1u;
        return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_SUCCESS);
    }

    if (!bank->started) {
        return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_INITIALIZE);
    }

    if (hdr.code == KIRA_TPM2_CC_PCR_EXTEND) {
        const size_t min_sz = KIRA_TPM2_HEADER_SIZE + 4u + 4u + 9u + 4u + 2u + KIRA_TPM2_SHA256_SIZE;
        if (hdr.tag != KIRA_TPM2_ST_SESSIONS || hdr.size < min_sz) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
        }
        const uint8_t *p = cmd_buf + KIRA_TPM2_HEADER_SIZE;
        uint32_t pcr_idx = kira_tpm2_get_be32(p + 0u);
        uint32_t auth_sz = kira_tpm2_get_be32(p + 4u);
        if (auth_sz < 9u ||
            (size_t)auth_sz > (size_t)hdr.size - (KIRA_TPM2_HEADER_SIZE + 8u)) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_VALUE);
        }
        size_t digests_off = KIRA_TPM2_HEADER_SIZE + 8u + (size_t)auth_sz;
        if (digests_off + 4u + 2u + KIRA_TPM2_SHA256_SIZE > (size_t)hdr.size ||
            pcr_idx >= KIRA_TPM2_PCR_COUNT) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_VALUE);
        }
        const uint8_t *dp = cmd_buf + digests_off;
        uint32_t count = kira_tpm2_get_be32(dp + 0u);
        uint16_t alg   = kira_tpm2_get_be16(dp + 4u);
        if (count != 1u || alg != KIRA_TPM2_ALG_SHA256) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_VALUE);
        }

        rc = kira_tpm2_pcr_extend(bank, pcr_idx, dp + 6u);
        if (rc < 0) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_FAILURE);
        }

        /* ST_SESSIONS response: header(10) + parameterSize(4) + empty auth response(5) = 19 */
        const size_t rsz = KIRA_TPM2_HEADER_SIZE + 4u + 5u;
        if (resp_cap < rsz) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }
        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_SESSIONS,
            .size = (uint32_t)rsz,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        kira_tpm2_hdr_encode(resp_buf, resp_cap, &rh);
        kira_tpm2_put_be32(resp_buf + 10u, 0u);  /* parameterSize = 0 */
        kira_tpm2_put_be16(resp_buf + 14u, 0u);  /* nonce.size = 0 */
        resp_buf[16] = 0u;                       /* sessionAttributes = 0 */
        kira_tpm2_put_be16(resp_buf + 17u, 0u);  /* hmac.size = 0 */
        return (int)rsz;
    }

    if (hdr.code == KIRA_TPM2_CC_PCR_READ) {
        if (hdr.size < KIRA_TPM2_HEADER_SIZE + 10u) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
        }
        const uint8_t *p = cmd_buf + KIRA_TPM2_HEADER_SIZE;
        uint32_t sel_count = kira_tpm2_get_be32(p + 0u);
        uint16_t alg       = kira_tpm2_get_be16(p + 4u);
        uint8_t  sz_sel    = p[6];
        if (sel_count != 1u || alg != KIRA_TPM2_ALG_SHA256 || sz_sel != 3u) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_VALUE);
        }
        uint32_t mask = (uint32_t)p[7] | ((uint32_t)p[8] << 8) | ((uint32_t)p[9] << 16);

        uint32_t count = 0u;
        for (uint32_t i = 0; i < KIRA_TPM2_PCR_COUNT; ++i) {
            if (mask & (1u << i)) {
                count++;
            }
        }

        /* Header(10) + updateCounter(4) + TPML_PCR_SELECTION(10) + count(4) + count*(2+32) */
        size_t total = KIRA_TPM2_HEADER_SIZE + 4u + 10u + 4u + (size_t)count * (2u + KIRA_TPM2_SHA256_SIZE);
        if (resp_cap < total) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }

        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_NO_SESSIONS,
            .size = (uint32_t)total,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        kira_tpm2_hdr_encode(resp_buf, resp_cap, &rh);

        uint8_t *out = resp_buf + KIRA_TPM2_HEADER_SIZE;
        kira_tpm2_put_be32(out + 0u, bank->update_counter);
        kira_tpm2_put_be32(out + 4u, 1u);
        kira_tpm2_put_be16(out + 8u, KIRA_TPM2_ALG_SHA256);
        out[10] = 3u;
        out[11] = (uint8_t)(mask & 0xFFu);
        out[12] = (uint8_t)((mask >> 8) & 0xFFu);
        out[13] = (uint8_t)((mask >> 16) & 0xFFu);
        kira_tpm2_put_be32(out + 14u, count);

        uint8_t *dp = out + 18u;
        for (uint32_t i = 0; i < KIRA_TPM2_PCR_COUNT; ++i) {
            if (mask & (1u << i)) {
                kira_tpm2_put_be16(dp, (uint16_t)KIRA_TPM2_SHA256_SIZE);
                memcpy(dp + 2u, bank->pcrs[i], KIRA_TPM2_SHA256_SIZE);
                dp += 2u + KIRA_TPM2_SHA256_SIZE;
            }
        }
        return (int)total;
    }

    if (hdr.code == KIRA_TPM2_CC_GET_RANDOM) {
        if (hdr.size != KIRA_TPM2_HEADER_SIZE + 2u) {
            return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
        }
        uint16_t req = kira_tpm2_get_be16(cmd_buf + KIRA_TPM2_HEADER_SIZE);
        if (req > 32u) {
            req = 32u; /* TPM 2.0 spec allows returning up to SHA-256 digest size per call */
        }
        size_t total = KIRA_TPM2_HEADER_SIZE + 2u + (size_t)req;
        if (resp_cap < total) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }

        /* Deterministic SHA-256 DRBG block seeded from PCR0 + update_counter for reproducible tests */
        uint8_t seed[KIRA_TPM2_SHA256_SIZE + 8u];
        memcpy(seed, bank->pcrs[0], KIRA_TPM2_SHA256_SIZE);
        kira_tpm2_put_be32(seed + 32u, bank->update_counter);
        kira_tpm2_put_be32(seed + 36u, (uint32_t)req ^ 0x4B495241u);
        uint8_t rnd[KIRA_TPM2_SHA256_SIZE];
        kira_tpm2_sha256(seed, sizeof(seed), rnd);
        bank->update_counter += 1u;

        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_NO_SESSIONS,
            .size = (uint32_t)total,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        kira_tpm2_hdr_encode(resp_buf, resp_cap, &rh);
        kira_tpm2_put_be16(resp_buf + KIRA_TPM2_HEADER_SIZE, req);
        memcpy(resp_buf + KIRA_TPM2_HEADER_SIZE + 2u, rnd, (size_t)req);
        return (int)total;
    }

    return kira_tpm2_write_error_resp(resp_buf, resp_cap, KIRA_TPM2_RC_COMMAND_CODE);
}

/* ============================================================================
 * Measured-Boot Event-Log Replay Verifier
 * ============================================================================ */

static int kira_tpm2_replay_internal(const kira_tpm2_event_t *events,
                                     size_t event_count,
                                     const kira_tpm2_pcr_bank_t *expected_bank,
                                     uint32_t pcr_mask,
                                     kira_tpm2_replay_result_t *out_result) {
    kira_tpm2_replay_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));
    kira_tpm2_pcr_reset(&local_res.replayed_bank);
    local_res.first_bad_event = -1;

    int payload_tampered = 0;

    for (size_t i = 0; i < event_count; ++i) {
        const kira_tpm2_event_t *ev = &events[i];
        if (ev->pcr_index >= KIRA_TPM2_PCR_COUNT) {
            if (out_result) {
                *out_result = local_res;
            }
            return KIRA_TPM2_ERR_BAD_PCR;
        }

        /* TCG PC Client spec: EV_NO_ACTION (0x00000003) is informational only and
         * MUST NOT be hashed or extended into any PCR register. */
        if (ev->event_type == KIRA_TPM2_EV_NO_ACTION) {
            local_res.events_processed += 1u;
            continue;
        }

        if (ev->event_data != NULL && ev->event_size > 0u) {
            uint8_t computed[KIRA_TPM2_SHA256_SIZE];
            kira_tpm2_sha256(ev->event_data, ev->event_size, computed);
            if (!kira_tpm2_ct_memeq(computed, ev->digest, KIRA_TPM2_SHA256_SIZE)) {
                if (local_res.first_bad_event < 0) {
                    local_res.first_bad_event = (int)i;
                }
                payload_tampered = 1;
            }
        }

        int rc = kira_tpm2_pcr_extend(&local_res.replayed_bank, ev->pcr_index, ev->digest);
        if (rc < 0) {
            if (out_result) {
                *out_result = local_res;
            }
            return rc;
        }
        local_res.events_processed += 1u;
    }

    if (expected_bank != NULL) {
        uint32_t check_mask = (pcr_mask == 0u) ? 0x00FFFFFFu : (pcr_mask & 0x00FFFFFFu);
        local_res.pcr_mask_checked = check_mask;
        local_res.pcr_mask_mismatch = 0u;

        for (uint32_t pcr = 0; pcr < KIRA_TPM2_PCR_COUNT; ++pcr) {
            if ((check_mask & (1u << pcr)) == 0u) {
                continue;
            }
            if (!kira_tpm2_ct_memeq(local_res.replayed_bank.pcrs[pcr],
                                    expected_bank->pcrs[pcr],
                                    KIRA_TPM2_SHA256_SIZE)) {
                local_res.pcr_mask_mismatch |= (1u << pcr);
            }
        }
    } else {
        local_res.pcr_mask_checked = 0u;
        local_res.pcr_mask_mismatch = 0u;
    }

    if (out_result) {
        *out_result = local_res;
    }

    if (payload_tampered || local_res.pcr_mask_mismatch != 0u) {
        return KIRA_TPM2_ERR_TAMPERED;
    }
    return KIRA_TPM2_OK;
}

int kira_tpm2_replay_eventlog(const kira_tpm2_event_t *events, size_t event_count,
                              const kira_tpm2_pcr_bank_t *expected_bank,
                              uint32_t pcr_mask,
                              kira_tpm2_replay_result_t *out_result) {
    if (!expected_bank || (!events && event_count > 0u)) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    return kira_tpm2_replay_internal(events, event_count, expected_bank, pcr_mask, out_result);
}

int kira_tpm2_replay_log_only(const kira_tpm2_event_t *events, size_t event_count,
                              kira_tpm2_replay_result_t *out_result) {
    if (!out_result || (!events && event_count > 0u)) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    return kira_tpm2_replay_internal(events, event_count, NULL, 0u, out_result);
}


/* ============================================================================
 * RFC-W13: Linux /dev/tpmrm0 Transport & TCG Binary Event-Log Parser
 * ============================================================================ */

static uint16_t kira_tpm2_get_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_tpm2_get_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static size_t kira_tpm2_alg_digest_size(uint16_t alg_id) {
    switch (alg_id) {
        case KIRA_TPM2_ALG_SHA1:   return 20u;
        case KIRA_TPM2_ALG_SHA256: return 32u;
        case KIRA_TPM2_ALG_SHA384: return 48u;
        case KIRA_TPM2_ALG_SHA512: return 64u;
        default: return 0u;
    }
}

static int kira_tpm2_map_errno(int err) {
    switch (err) {
        case ENOENT:
        case ENXIO:
        case ENODEV:
            return KIRA_TPM2_ERR_NOT_FOUND;
        case EACCES:
        case EPERM:
            return KIRA_TPM2_ERR_PERM;
        case ETIMEDOUT:
            return KIRA_TPM2_ERR_TIMEOUT;
        default:
            return KIRA_TPM2_ERR_IO;
    }
}

int kira_tpm2_dev_open(kira_tpm2_dev_t *dev, const char *path) {
    if (!dev) return KIRA_TPM2_ERR_INVALID_ARG;
    dev->fd = -1;
    dev->timeout_ms = 2000u;
    const char *p = (path && path[0] != '\0') ? path : "/dev/tpmrm0";
    int fd = open(p, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return kira_tpm2_map_errno(errno);
    dev->fd = fd;
    return KIRA_TPM2_OK;
}

void kira_tpm2_dev_close(kira_tpm2_dev_t *dev) {
    if (!dev) return;
    if (dev->fd >= 0) {
        close(dev->fd);
        dev->fd = -1;
    }
}

static uint64_t kira_tpm2_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

int kira_tpm2_dev_transceive(kira_tpm2_dev_t *dev,
                             const uint8_t *cmd, size_t cmd_len,
                             uint8_t *resp, size_t resp_cap,
                             size_t *resp_len) {
    if (!dev || dev->fd < 0 || !cmd || !resp || !resp_len) return KIRA_TPM2_ERR_INVALID_ARG;
    if (cmd_len < KIRA_TPM2_HEADER_SIZE || cmd_len > KIRA_TPM2_MAX_CMD_SIZE) return KIRA_TPM2_ERR_INVALID_ARG;
    if (resp_cap < KIRA_TPM2_HEADER_SIZE) return KIRA_TPM2_ERR_BUF_TOO_SMALL;

    *resp_len = 0u;

    size_t sent = 0;
    while (sent < cmd_len) {
        ssize_t w = write(dev->fd, cmd + sent, cmd_len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return kira_tpm2_map_errno(errno);
        }
        if (w == 0) return KIRA_TPM2_ERR_IO;
        sent += (size_t)w;
    }

    uint64_t timeout_ms = dev->timeout_ms ? (uint64_t)dev->timeout_ms : 2000u;
    uint64_t deadline_ms = kira_tpm2_monotonic_ms() + timeout_ms;
    size_t got = 0u;
    size_t expected = KIRA_TPM2_HEADER_SIZE;
    int have_hdr = 0;

    while (got < expected) {
        uint64_t now_ms = kira_tpm2_monotonic_ms();
        if (now_ms >= deadline_ms) {
            return KIRA_TPM2_ERR_TIMEOUT;
        }
        uint64_t rem_ms = deadline_ms - now_ms;
        int poll_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;

        struct pollfd pfd;
        pfd.fd = dev->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return kira_tpm2_map_errno(errno);
        }
        if (prc == 0) {
            return KIRA_TPM2_ERR_TIMEOUT;
        }
        if ((pfd.revents & POLLERR) != 0 && (pfd.revents & POLLIN) == 0) {
            return KIRA_TPM2_ERR_IO;
        }

        size_t want = have_hdr ? (expected - got) : (resp_cap - got);
        ssize_t r = read(dev->fd, resp + got, want);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return kira_tpm2_map_errno(errno);
        }
        if (r == 0) {
            return KIRA_TPM2_ERR_TRUNCATED;
        }
        got += (size_t)r;

        if (!have_hdr && got >= KIRA_TPM2_HEADER_SIZE) {
            uint16_t tag = kira_tpm2_get_be16(resp + 0u);
            uint32_t resp_size = kira_tpm2_get_be32(resp + 2u);
            if (!kira_tpm2_tag_valid(tag) ||
                resp_size < KIRA_TPM2_HEADER_SIZE ||
                resp_size > KIRA_TPM2_MAX_CMD_SIZE) {
                return KIRA_TPM2_ERR_BAD_HEADER;
            }
            if ((size_t)resp_size > resp_cap) {
                return KIRA_TPM2_ERR_BUF_TOO_SMALL;
            }
            expected = (size_t)resp_size;
            have_hdr = 1;
        }
    }

    kira_tpm2_hdr_t hdr;
    int hrc = kira_tpm2_hdr_decode(resp, got, &hdr);
    if (hrc != KIRA_TPM2_OK) return hrc;
    if (hdr.size > got) return KIRA_TPM2_ERR_TRUNCATED;
    *resp_len = hdr.size;
    return KIRA_TPM2_OK;
}

int kira_tpm2_parse_tcg_eventlog(const uint8_t *blob, size_t blob_len,
                                 kira_tpm2_event_t *out_events,
                                 size_t max_events,
                                 size_t *out_count) {
    if (!blob || !out_events || !out_count || blob_len < 32u) return KIRA_TPM2_ERR_INVALID_ARG;
    *out_count = 0u;

    /* First record is legacy TCG_PCR_EVENT (Spec ID Event03):
     * uint32 pcrIndex | uint32 eventType | uint8 digest[20] | uint32 eventSize | uint8 event[eventSize] */
    size_t off = 0u;
    uint32_t first_pcr  = kira_tpm2_get_le32(blob + 0u);
    uint32_t first_type = kira_tpm2_get_le32(blob + 4u);
    uint32_t first_sz   = kira_tpm2_get_le32(blob + 28u);
    if (first_sz > blob_len - 32u) return KIRA_TPM2_ERR_TRUNCATED;
    off = 32u + (size_t)first_sz;

    /* Verify Spec ID Event03 header or treat single legacy event */
    if (!(first_pcr == 0u && first_type == KIRA_TPM2_EV_NO_ACTION && first_sz >= 16u &&
          memcmp(blob + 32u, "Spec ID Event03\0", 16u) == 0)) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }

    size_t count = 0u;
    while (off < blob_len) {
        /* TCG_PCR_EVENT2 header: uint32 pcrIndex | uint32 eventType | uint32 digestCount */
        if (blob_len - off < 12u) return KIRA_TPM2_ERR_TRUNCATED;
        uint32_t pcr_idx   = kira_tpm2_get_le32(blob + off + 0u);
        uint32_t ev_type   = kira_tpm2_get_le32(blob + off + 4u);
        uint32_t dig_cnt   = kira_tpm2_get_le32(blob + off + 8u);
        off += 12u;

        if (pcr_idx >= KIRA_TPM2_PCR_COUNT) return KIRA_TPM2_ERR_BAD_PCR;
        if (dig_cnt == 0u || dig_cnt > 8u) return KIRA_TPM2_ERR_BAD_HEADER;

        uint8_t sha256_dig[KIRA_TPM2_SHA256_SIZE];
        int has_sha256 = 0;
        memset(sha256_dig, 0, sizeof(sha256_dig));

        for (uint32_t d = 0u; d < dig_cnt; d++) {
            if (blob_len - off < 2u) return KIRA_TPM2_ERR_TRUNCATED;
            uint16_t alg = kira_tpm2_get_le16(blob + off);
            off += 2u;
            size_t dsz = kira_tpm2_alg_digest_size(alg);
            if (dsz == 0u) return KIRA_TPM2_ERR_UNSUPPORTED;
            if (blob_len - off < dsz) return KIRA_TPM2_ERR_TRUNCATED;
            if (alg == KIRA_TPM2_ALG_SHA256) {
                memcpy(sha256_dig, blob + off, KIRA_TPM2_SHA256_SIZE);
                has_sha256 = 1;
            }
            off += dsz;
        }

        if (blob_len - off < 4u) return KIRA_TPM2_ERR_TRUNCATED;
        uint32_t ev_sz = kira_tpm2_get_le32(blob + off);
        off += 4u;
        if (ev_sz > blob_len - off) return KIRA_TPM2_ERR_TRUNCATED;
        const uint8_t *ev_data = blob + off;
        off += (size_t)ev_sz;

        if (has_sha256) {
            if (count >= max_events) return KIRA_TPM2_ERR_BUF_TOO_SMALL;
            out_events[count].pcr_index = pcr_idx;
            out_events[count].event_type = ev_type;
            memcpy(out_events[count].digest, sha256_dig, KIRA_TPM2_SHA256_SIZE);
            out_events[count].event_data = (ev_sz > 0u) ? ev_data : NULL;
            out_events[count].event_size = (size_t)ev_sz;
            count++;
        }
    }

    *out_count = count;
    return KIRA_TPM2_OK;
}
/* ============================================================================
 * PCR-11 Rescue-Cap Builder & Device Prober
 * ============================================================================ */

int kira_tpm2_build_pcr11_extend_cmd(const uint8_t sha256_digest[32],
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0u;
    }
    if (!sha256_digest || !out_buf || !out_len) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (out_cap < KIRA_TPM2_PCR11_EXTEND_CMD_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    int rc = kira_tpm2_build_pcr_extend(out_buf, out_cap,
                                        KIRA_TPM2_PCR11_INDEX, sha256_digest);
    if (rc < 0) {
        return rc;
    }
    if ((size_t)rc != KIRA_TPM2_PCR11_EXTEND_CMD_SIZE) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }

    *out_len = (size_t)rc;
    return KIRA_TPM2_OK;
}

int kira_tpm2_pcr11_extend_dev(kira_tpm2_dev_t *dev,
                               const uint8_t sha256_digest[32],
                               uint32_t *out_tpm_rc) {
    if (out_tpm_rc) {
        *out_tpm_rc = KIRA_TPM2_RC_FAILURE;
    }
    if (!dev || dev->fd < 0 || !sha256_digest) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }

    uint8_t cmd[KIRA_TPM2_PCR11_EXTEND_CMD_SIZE];
    size_t cmd_len = 0u;
    int rc = kira_tpm2_build_pcr11_extend_cmd(sha256_digest, cmd, sizeof(cmd), &cmd_len);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }

    uint8_t resp[64];
    size_t resp_len = 0u;
    rc = kira_tpm2_dev_transceive(dev, cmd, cmd_len, resp, sizeof(resp), &resp_len);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }

    kira_tpm2_hdr_t hdr;
    rc = kira_tpm2_hdr_decode(resp, resp_len, &hdr);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }
    if (out_tpm_rc) {
        *out_tpm_rc = hdr.code;
    }
    if (hdr.code != KIRA_TPM2_RC_SUCCESS) {
        return KIRA_TPM2_ERR_IO;
    }
    return KIRA_TPM2_OK;
}

int kira_tpm2_pcr11_probe_cap(const char *dev_path,
                              const uint8_t sha256_digest[32],
                              uint32_t *out_tpm_rc) {
    if (out_tpm_rc) {
        *out_tpm_rc = KIRA_TPM2_RC_FAILURE;
    }
    if (!sha256_digest) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }

    kira_tpm2_dev_t dev;
    int rc = kira_tpm2_dev_open(&dev, dev_path);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }

    rc = kira_tpm2_pcr11_extend_dev(&dev, sha256_digest, out_tpm_rc);
    kira_tpm2_dev_close(&dev);
    return rc;
}

/* ============================================================================
 * RFC-W26-T1 (Q5): ChromeOS-Style TPM2 NV Anti-Rollback Floor & WriteLock
 * ============================================================================ */

static void kira_tpm2_put_empty_pwap(uint8_t *p) {
    kira_tpm2_put_be32(p + 0u, 9u);              /* authorizationSize = 9 */
    kira_tpm2_put_be32(p + 4u, KIRA_TPM2_RS_PW); /* sessionHandle = TPM_RS_PW */
    kira_tpm2_put_be16(p + 8u, 0u);              /* nonce.size = 0 */
    p[10] = 0u;                                  /* sessionAttributes = 0 */
    kira_tpm2_put_be16(p + 11u, 0u);             /* hmac.size = 0 */
}

int kira_tpm2_build_nv_read(uint32_t nv_index, uint16_t size,
                            uint8_t *buf, size_t cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0u;
    }
    if (!buf || !out_len || nv_index == 0u || size == 0u || size > 1024u) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (cap < KIRA_TPM2_NV_READ_CMD_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_SESSIONS,
        .size = KIRA_TPM2_NV_READ_CMD_SIZE,
        .code = KIRA_TPM2_CC_NV_READ
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }

    uint8_t *p = buf + KIRA_TPM2_HEADER_SIZE;
    kira_tpm2_put_be32(p + 0u, nv_index);  /* authHandle */
    kira_tpm2_put_be32(p + 4u, nv_index);  /* nvIndex */
    kira_tpm2_put_empty_pwap(p + 8u);      /* 4(authSize) + 9(PWAP) = 13 bytes */
    kira_tpm2_put_be16(p + 21u, size);     /* size */
    kira_tpm2_put_be16(p + 23u, 0u);       /* offset = 0 */

    *out_len = KIRA_TPM2_NV_READ_CMD_SIZE;
    return KIRA_TPM2_OK;
}

int kira_tpm2_build_nv_write(uint32_t nv_index, uint32_t packed_floor,
                             uint8_t *buf, size_t cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0u;
    }
    if (!buf || !out_len || nv_index == 0u) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (cap < KIRA_TPM2_NV_WRITE_CMD_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_SESSIONS,
        .size = KIRA_TPM2_NV_WRITE_CMD_SIZE,
        .code = KIRA_TPM2_CC_NV_WRITE
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }

    uint8_t *p = buf + KIRA_TPM2_HEADER_SIZE;
    kira_tpm2_put_be32(p + 0u, nv_index);      /* authHandle */
    kira_tpm2_put_be32(p + 4u, nv_index);      /* nvIndex */
    kira_tpm2_put_empty_pwap(p + 8u);          /* 13 bytes */
    kira_tpm2_put_be16(p + 21u, 4u);           /* TPM2B_MAX_NV_BUFFER.size = 4 */
    kira_tpm2_put_be32(p + 23u, packed_floor); /* TPM2B_MAX_NV_BUFFER.buffer[4] */
    kira_tpm2_put_be16(p + 27u, 0u);           /* offset = 0 */

    *out_len = KIRA_TPM2_NV_WRITE_CMD_SIZE;
    return KIRA_TPM2_OK;
}

int kira_tpm2_build_nv_writelock(uint32_t nv_index,
                                 uint8_t *buf, size_t cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0u;
    }
    if (!buf || !out_len || nv_index == 0u) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    if (cap < KIRA_TPM2_NV_WRITELOCK_CMD_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr = {
        .tag  = KIRA_TPM2_ST_SESSIONS,
        .size = KIRA_TPM2_NV_WRITELOCK_CMD_SIZE,
        .code = KIRA_TPM2_CC_NV_WRITELOCK
    };
    int rc = kira_tpm2_hdr_encode(buf, cap, &hdr);
    if (rc < 0) {
        return rc;
    }

    uint8_t *p = buf + KIRA_TPM2_HEADER_SIZE;
    kira_tpm2_put_be32(p + 0u, nv_index);  /* authHandle */
    kira_tpm2_put_be32(p + 4u, nv_index);  /* nvIndex */
    kira_tpm2_put_empty_pwap(p + 8u);      /* 13 bytes */

    *out_len = KIRA_TPM2_NV_WRITELOCK_CMD_SIZE;
    return KIRA_TPM2_OK;
}

/* Deterministic in-process mock TPM2 NV index backing "mock://nv" */
typedef struct {
    uint32_t floor_val;
    bool     writelocked;
} kira_tpm2_mock_nv_state_t;

static kira_tpm2_mock_nv_state_t g_kira_tpm2_mock_nv = {
    .floor_val   = 0u,
    .writelocked = false
};

static int kira_tpm2_nv_mock_transceive(const uint8_t *cmd, size_t cmd_len,
                                        uint8_t *resp, size_t resp_cap,
                                        size_t *resp_len) {
    if (!cmd || !resp || !resp_len) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    *resp_len = 0u;
    if (resp_cap < KIRA_TPM2_HEADER_SIZE) {
        return KIRA_TPM2_ERR_BUF_TOO_SMALL;
    }

    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(cmd, cmd_len, &hdr);
    if (rc != KIRA_TPM2_OK || hdr.size != cmd_len) {
        int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
        if (n < 0) return n;
        *resp_len = (size_t)n;
        return KIRA_TPM2_OK;
    }

    if (hdr.code == KIRA_TPM2_CC_NV_READ) {
        if (hdr.tag != KIRA_TPM2_ST_SESSIONS || hdr.size != KIRA_TPM2_NV_READ_CMD_SIZE) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        uint32_t nv_idx   = kira_tpm2_get_be32(cmd + 14u);
        uint16_t req_size = kira_tpm2_get_be16(cmd + 31u);
        uint16_t offset   = kira_tpm2_get_be16(cmd + 33u);
        if (nv_idx != KIRA_TPM2_NV_ANTIRB_IDX || req_size != 4u || offset != 0u) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_VALUE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        /* Header(10) + paramSize(4) + TPM2B.size(2) + data(4) + authResp(5) = 25 */
        const size_t rsz = KIRA_TPM2_HEADER_SIZE + 4u + 2u + 4u + 5u;
        if (resp_cap < rsz) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }
        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_SESSIONS,
            .size = (uint32_t)rsz,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        rc = kira_tpm2_hdr_encode(resp, resp_cap, &rh);
        if (rc < 0) return rc;
        kira_tpm2_put_be32(resp + 10u, 6u);                        /* parameterSize = 6 */
        kira_tpm2_put_be16(resp + 14u, 4u);                        /* TPM2B.size = 4 */
        kira_tpm2_put_be32(resp + 16u, g_kira_tpm2_mock_nv.floor_val);
        kira_tpm2_put_be16(resp + 20u, 0u);                        /* nonce.size = 0 */
        resp[22] = 0u;                                             /* sessionAttributes = 0 */
        kira_tpm2_put_be16(resp + 23u, 0u);                        /* hmac.size = 0 */
        *resp_len = rsz;
        return KIRA_TPM2_OK;
    }

    if (hdr.code == KIRA_TPM2_CC_NV_WRITE) {
        if (hdr.tag != KIRA_TPM2_ST_SESSIONS || hdr.size != KIRA_TPM2_NV_WRITE_CMD_SIZE) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        uint32_t nv_idx    = kira_tpm2_get_be32(cmd + 14u);
        uint16_t data_size = kira_tpm2_get_be16(cmd + 31u);
        uint16_t offset    = kira_tpm2_get_be16(cmd + 37u);
        if (nv_idx != KIRA_TPM2_NV_ANTIRB_IDX || data_size != 4u || offset != 0u) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_VALUE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        if (g_kira_tpm2_mock_nv.writelocked) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_NV_LOCKED);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        g_kira_tpm2_mock_nv.floor_val = kira_tpm2_get_be32(cmd + 33u);

        const size_t rsz = KIRA_TPM2_HEADER_SIZE + 4u + 5u;
        if (resp_cap < rsz) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }
        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_SESSIONS,
            .size = (uint32_t)rsz,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        rc = kira_tpm2_hdr_encode(resp, resp_cap, &rh);
        if (rc < 0) return rc;
        kira_tpm2_put_be32(resp + 10u, 0u);  /* parameterSize = 0 */
        kira_tpm2_put_be16(resp + 14u, 0u);  /* nonce.size = 0 */
        resp[16] = 0u;                       /* sessionAttributes = 0 */
        kira_tpm2_put_be16(resp + 17u, 0u);  /* hmac.size = 0 */
        *resp_len = rsz;
        return KIRA_TPM2_OK;
    }

    if (hdr.code == KIRA_TPM2_CC_NV_WRITELOCK) {
        if (hdr.tag != KIRA_TPM2_ST_SESSIONS || hdr.size != KIRA_TPM2_NV_WRITELOCK_CMD_SIZE) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_COMMAND_SIZE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        uint32_t nv_idx = kira_tpm2_get_be32(cmd + 14u);
        if (nv_idx != KIRA_TPM2_NV_ANTIRB_IDX) {
            int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_VALUE);
            if (n < 0) return n;
            *resp_len = (size_t)n;
            return KIRA_TPM2_OK;
        }
        g_kira_tpm2_mock_nv.writelocked = true;

        const size_t rsz = KIRA_TPM2_HEADER_SIZE + 4u + 5u;
        if (resp_cap < rsz) {
            return KIRA_TPM2_ERR_BUF_TOO_SMALL;
        }
        kira_tpm2_hdr_t rh = {
            .tag  = KIRA_TPM2_ST_SESSIONS,
            .size = (uint32_t)rsz,
            .code = KIRA_TPM2_RC_SUCCESS
        };
        rc = kira_tpm2_hdr_encode(resp, resp_cap, &rh);
        if (rc < 0) return rc;
        kira_tpm2_put_be32(resp + 10u, 0u);
        kira_tpm2_put_be16(resp + 14u, 0u);
        resp[16] = 0u;
        kira_tpm2_put_be16(resp + 17u, 0u);
        *resp_len = rsz;
        return KIRA_TPM2_OK;
    }

    int n = kira_tpm2_write_error_resp(resp, resp_cap, KIRA_TPM2_RC_COMMAND_CODE);
    if (n < 0) return n;
    *resp_len = (size_t)n;
    return KIRA_TPM2_OK;
}

static int kira_tpm2_parse_nv_read_resp(const uint8_t *resp, size_t resp_len,
                                        uint32_t *out_packed) {
    if (!resp || !out_packed) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(resp, resp_len, &hdr);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }
    if ((size_t)hdr.size != resp_len) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    if (hdr.code != KIRA_TPM2_RC_SUCCESS) {
        return KIRA_TPM2_ERR_IO;
    }
    if (hdr.tag != KIRA_TPM2_ST_SESSIONS) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    /* Header(10) + parameterSize(4) + TPM2B.size(2) + floor(4) + minAuth(5) = 25 */
    if (resp_len < KIRA_TPM2_HEADER_SIZE + 4u + 2u + 4u + 5u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    uint32_t param_size = kira_tpm2_get_be32(resp + KIRA_TPM2_HEADER_SIZE);
    size_t after_param_len = resp_len - (KIRA_TPM2_HEADER_SIZE + 4u);
    if ((size_t)param_size > after_param_len || (size_t)param_size < 6u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }
    if (after_param_len - (size_t)param_size < 5u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }

    uint16_t data_size = kira_tpm2_get_be16(resp + KIRA_TPM2_HEADER_SIZE + 4u);
    if (data_size < 4u || (size_t)data_size + 2u != (size_t)param_size) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }

    *out_packed = kira_tpm2_get_be32(resp + KIRA_TPM2_HEADER_SIZE + 6u);
    return KIRA_TPM2_OK;
}

static int kira_tpm2_parse_nv_status_resp(const uint8_t *resp, size_t resp_len) {
    if (!resp) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }
    kira_tpm2_hdr_t hdr;
    int rc = kira_tpm2_hdr_decode(resp, resp_len, &hdr);
    if (rc != KIRA_TPM2_OK) {
        return rc;
    }
    if ((size_t)hdr.size != resp_len) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    if (hdr.code == KIRA_TPM2_RC_NV_LOCKED) {
        return -EPERM;
    }
    if (hdr.code != KIRA_TPM2_RC_SUCCESS) {
        return KIRA_TPM2_ERR_IO;
    }
    if (hdr.tag != KIRA_TPM2_ST_SESSIONS) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    /* Header(10) + parameterSize(4) + minAuth(5) = 19 */
    if (resp_len < KIRA_TPM2_HEADER_SIZE + 4u + 5u) {
        return KIRA_TPM2_ERR_TRUNCATED;
    }
    uint32_t param_size = kira_tpm2_get_be32(resp + KIRA_TPM2_HEADER_SIZE);
    if (param_size != 0u) {
        return KIRA_TPM2_ERR_BAD_HEADER;
    }
    return KIRA_TPM2_OK;
}

static bool kira_tpm2_is_mock_nv_path(const char *dev_path) {
    return (dev_path != NULL && strcmp(dev_path, "mock://nv") == 0);
}

static int kira_tpm2_nv_transceive_any(bool is_mock, kira_tpm2_dev_t *dev,
                                       const uint8_t *cmd, size_t cmd_len,
                                       uint8_t *resp, size_t resp_cap,
                                       size_t *resp_len) {
    if (is_mock) {
        return kira_tpm2_nv_mock_transceive(cmd, cmd_len, resp, resp_cap, resp_len);
    }
    return kira_tpm2_dev_transceive(dev, cmd, cmd_len, resp, resp_cap, resp_len);
}

int kira_tpm2_nv_read_floor(const char *dev_path,
                            uint32_t *out_packed,
                            bool *out_tpm_present) {
    if (out_tpm_present) {
        *out_tpm_present = false;
    }
    if (out_packed) {
        *out_packed = 0u;
    }
    if (!out_packed) {
        return KIRA_TPM2_ERR_INVALID_ARG;
    }

    bool is_mock = kira_tpm2_is_mock_nv_path(dev_path);
    kira_tpm2_dev_t dev = { .fd = -1, .timeout_ms = 2000u };

    if (!is_mock) {
        int orc = kira_tpm2_dev_open(&dev, dev_path);
        if (orc == KIRA_TPM2_ERR_NOT_FOUND) {
            if (out_tpm_present) {
                *out_tpm_present = false;
            }
            *out_packed = 0u;
            return KIRA_TPM2_OK;
        }
        if (orc != KIRA_TPM2_OK) {
            return orc;
        }
    }

    if (out_tpm_present) {
        *out_tpm_present = true;
    }

    uint8_t cmd[KIRA_TPM2_NV_READ_CMD_SIZE];
    size_t cmd_len = 0u;
    int rc = kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u,
                                     cmd, sizeof(cmd), &cmd_len);
    if (rc == KIRA_TPM2_OK) {
        uint8_t resp[128];
        size_t resp_len = 0u;
        rc = kira_tpm2_nv_transceive_any(is_mock, &dev, cmd, cmd_len,
                                         resp, sizeof(resp), &resp_len);
        if (rc == KIRA_TPM2_OK) {
            rc = kira_tpm2_parse_nv_read_resp(resp, resp_len, out_packed);
        }
    }

    if (!is_mock) {
        kira_tpm2_dev_close(&dev);
    }
    return rc;
}

int kira_tpm2_nv_promote_and_lock(const char *dev_path,
                                  uint32_t new_packed,
                                  bool *out_tpm_present) {
    if (out_tpm_present) {
        *out_tpm_present = false;
    }

    bool is_mock = kira_tpm2_is_mock_nv_path(dev_path);
    kira_tpm2_dev_t dev = { .fd = -1, .timeout_ms = 2000u };

    if (!is_mock) {
        int orc = kira_tpm2_dev_open(&dev, dev_path);
        if (orc == KIRA_TPM2_ERR_NOT_FOUND) {
            if (out_tpm_present) {
                *out_tpm_present = false;
            }
            return KIRA_TPM2_OK;
        }
        if (orc != KIRA_TPM2_OK) {
            return orc;
        }
    }

    if (out_tpm_present) {
        *out_tpm_present = true;
    }

    uint8_t cmd[64];
    uint8_t resp[128];
    size_t cmd_len = 0u;
    size_t resp_len = 0u;

    /* 1. Read current floor from TPM2 NV index */
    int rc = kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u,
                                     cmd, sizeof(cmd), &cmd_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    rc = kira_tpm2_nv_transceive_any(is_mock, &dev, cmd, cmd_len,
                                     resp, sizeof(resp), &resp_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    uint32_t current_floor = 0u;
    rc = kira_tpm2_parse_nv_read_resp(resp, resp_len, &current_floor);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }

    /* 2. Reject any anti-rollback downgrade with -EPERM */
    if (new_packed < current_floor) {
        rc = -EPERM;
        goto cleanup;
    }

    /* 3. Write new packed floor via TPM2_CC_NV_WRITE */
    rc = kira_tpm2_build_nv_write(KIRA_TPM2_NV_ANTIRB_IDX, new_packed,
                                  cmd, sizeof(cmd), &cmd_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    rc = kira_tpm2_nv_transceive_any(is_mock, &dev, cmd, cmd_len,
                                     resp, sizeof(resp), &resp_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    rc = kira_tpm2_parse_nv_status_resp(resp, resp_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }

    /* 4. Lock NV index against further writes until next reset via TPM2_CC_NV_WRITELOCK */
    rc = kira_tpm2_build_nv_writelock(KIRA_TPM2_NV_ANTIRB_IDX,
                                      cmd, sizeof(cmd), &cmd_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    rc = kira_tpm2_nv_transceive_any(is_mock, &dev, cmd, cmd_len,
                                     resp, sizeof(resp), &resp_len);
    if (rc != KIRA_TPM2_OK) {
        goto cleanup;
    }
    rc = kira_tpm2_parse_nv_status_resp(resp, resp_len);

cleanup:
    if (!is_mock) {
        kira_tpm2_dev_close(&dev);
    }
    return rc;
}
