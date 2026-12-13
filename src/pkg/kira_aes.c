/*
 * KiraOS v1.4.0 FIPS 197 AES-128 Block & CTR Stream Cipher Engine
 * Pure C11, 100% self-contained, zero external libraries.
 */

#include "kira_aes.h"

#include <string.h>

/* FIPS 197 Figure 7: Forward S-box */
static const uint8_t KIRA_AES_SBOX[256] = {
    0x63U, 0x7cU, 0x77U, 0x7bU, 0xf2U, 0x6bU, 0x6fU, 0xc5U,
    0x30U, 0x01U, 0x67U, 0x2bU, 0xfeU, 0xd7U, 0xabU, 0x76U,
    0xcaU, 0x82U, 0xc9U, 0x7dU, 0xfaU, 0x59U, 0x47U, 0xf0U,
    0xadU, 0xd4U, 0xa2U, 0xafU, 0x9cU, 0xa4U, 0x72U, 0xc0U,
    0xb7U, 0xfdU, 0x93U, 0x26U, 0x36U, 0x3fU, 0xf7U, 0xccU,
    0x34U, 0xa5U, 0xe5U, 0xf1U, 0x71U, 0xd8U, 0x31U, 0x15U,
    0x04U, 0xc7U, 0x23U, 0xc3U, 0x18U, 0x96U, 0x05U, 0x9aU,
    0x07U, 0x12U, 0x80U, 0xe2U, 0xebU, 0x27U, 0xb2U, 0x75U,
    0x09U, 0x83U, 0x2cU, 0x1aU, 0x1bU, 0x6eU, 0x5aU, 0xa0U,
    0x52U, 0x3bU, 0xd6U, 0xb3U, 0x29U, 0xe3U, 0x2fU, 0x84U,
    0x53U, 0xd1U, 0x00U, 0xedU, 0x20U, 0xfcU, 0xb1U, 0x5bU,
    0x6aU, 0xcbU, 0xbeU, 0x39U, 0x4aU, 0x4cU, 0x58U, 0xcfU,
    0xd0U, 0xefU, 0xaaU, 0xfbU, 0x43U, 0x4dU, 0x33U, 0x85U,
    0x45U, 0xf9U, 0x02U, 0x7fU, 0x50U, 0x3cU, 0x9fU, 0xa8U,
    0x51U, 0xa3U, 0x40U, 0x8fU, 0x92U, 0x9dU, 0x38U, 0xf5U,
    0xbcU, 0xb6U, 0xdaU, 0x21U, 0x10U, 0xffU, 0xf3U, 0xd2U,
    0xcdU, 0x0cU, 0x13U, 0xecU, 0x5fU, 0x97U, 0x44U, 0x17U,
    0xc4U, 0xa7U, 0x7eU, 0x3dU, 0x64U, 0x5dU, 0x19U, 0x73U,
    0x60U, 0x81U, 0x4fU, 0xdcU, 0x22U, 0x2aU, 0x90U, 0x88U,
    0x46U, 0xeeU, 0xb8U, 0x14U, 0xdeU, 0x5eU, 0x0bU, 0xdbU,
    0xe0U, 0x32U, 0x3aU, 0x0aU, 0x49U, 0x06U, 0x24U, 0x5cU,
    0xc2U, 0xd3U, 0xacU, 0x62U, 0x91U, 0x95U, 0xe4U, 0x79U,
    0xe7U, 0xc8U, 0x37U, 0x6dU, 0x8dU, 0xd5U, 0x4eU, 0xa9U,
    0x6cU, 0x56U, 0xf4U, 0xeaU, 0x65U, 0x7aU, 0xaeU, 0x08U,
    0xbaU, 0x78U, 0x25U, 0x2eU, 0x1cU, 0xa6U, 0xb4U, 0xc6U,
    0xe8U, 0xddU, 0x74U, 0x1fU, 0x4bU, 0xbdU, 0x8bU, 0x8aU,
    0x70U, 0x3eU, 0xb5U, 0x66U, 0x48U, 0x03U, 0xf6U, 0x0eU,
    0x61U, 0x35U, 0x57U, 0xb9U, 0x86U, 0xc1U, 0x1dU, 0x9eU,
    0xe1U, 0xf8U, 0x98U, 0x11U, 0x69U, 0xd9U, 0x8eU, 0x94U,
    0x9bU, 0x1eU, 0x87U, 0xe9U, 0xceU, 0x55U, 0x28U, 0xdfU,
    0x8cU, 0xa1U, 0x89U, 0x0dU, 0xbfU, 0xe6U, 0x42U, 0x68U,
    0x41U, 0x99U, 0x2dU, 0x0fU, 0xb0U, 0x54U, 0xbbU, 0x16U
};

/* FIPS 197 Figure 14: Inverse S-box */
static const uint8_t KIRA_AES_INV_SBOX[256] = {
    0x52U, 0x09U, 0x6aU, 0xd5U, 0x30U, 0x36U, 0xa5U, 0x38U,
    0xbfU, 0x40U, 0xa3U, 0x9eU, 0x81U, 0xf3U, 0xd7U, 0xfbU,
    0x7cU, 0xe3U, 0x39U, 0x82U, 0x9bU, 0x2fU, 0xffU, 0x87U,
    0x34U, 0x8eU, 0x43U, 0x44U, 0xc4U, 0xdeU, 0xe9U, 0xcbU,
    0x54U, 0x7bU, 0x94U, 0x32U, 0xa6U, 0xc2U, 0x23U, 0x3dU,
    0xeeU, 0x4cU, 0x95U, 0x0bU, 0x42U, 0xfaU, 0xc3U, 0x4eU,
    0x08U, 0x2eU, 0xa1U, 0x66U, 0x28U, 0xd9U, 0x24U, 0xb2U,
    0x76U, 0x5bU, 0xa2U, 0x49U, 0x6dU, 0x8bU, 0xd1U, 0x25U,
    0x72U, 0xf8U, 0xf6U, 0x64U, 0x86U, 0x68U, 0x98U, 0x16U,
    0xd4U, 0xa4U, 0x5cU, 0xccU, 0x5dU, 0x65U, 0xb6U, 0x92U,
    0x6cU, 0x70U, 0x48U, 0x50U, 0xfdU, 0xedU, 0xb9U, 0xdaU,
    0x5eU, 0x15U, 0x46U, 0x57U, 0xa7U, 0x8dU, 0x9dU, 0x84U,
    0x90U, 0xd8U, 0xabU, 0x00U, 0x8cU, 0xbcU, 0xd3U, 0x0aU,
    0xf7U, 0xe4U, 0x58U, 0x05U, 0xb8U, 0xb3U, 0x45U, 0x06U,
    0xd0U, 0x2cU, 0x1eU, 0x8fU, 0xcaU, 0x3fU, 0x0fU, 0x02U,
    0xc1U, 0xafU, 0xbdU, 0x03U, 0x01U, 0x13U, 0x8aU, 0x6bU,
    0x3aU, 0x91U, 0x11U, 0x41U, 0x4fU, 0x67U, 0xdcU, 0xeaU,
    0x97U, 0xf2U, 0xcfU, 0xceU, 0xf0U, 0xb4U, 0xe6U, 0x73U,
    0x96U, 0xacU, 0x74U, 0x22U, 0xe7U, 0xadU, 0x35U, 0x85U,
    0xe2U, 0xf9U, 0x37U, 0xe8U, 0x1cU, 0x75U, 0xdfU, 0x6eU,
    0x47U, 0xf1U, 0x1aU, 0x71U, 0x1dU, 0x29U, 0xc5U, 0x89U,
    0x6fU, 0xb7U, 0x62U, 0x0eU, 0xaaU, 0x18U, 0xbeU, 0x1bU,
    0xfcU, 0x56U, 0x3eU, 0x4bU, 0xc6U, 0xd2U, 0x79U, 0x20U,
    0x9aU, 0xdbU, 0xc0U, 0xfeU, 0x78U, 0xcdU, 0x5aU, 0xf4U,
    0x1fU, 0xddU, 0xa8U, 0x33U, 0x88U, 0x07U, 0xc7U, 0x31U,
    0xb1U, 0x12U, 0x10U, 0x59U, 0x27U, 0x80U, 0xecU, 0x5fU,
    0x60U, 0x51U, 0x7fU, 0xa9U, 0x19U, 0xb5U, 0x4aU, 0x0dU,
    0x2dU, 0xe5U, 0x7aU, 0x9fU, 0x93U, 0xc9U, 0x9cU, 0xefU,
    0xa0U, 0xe0U, 0x3bU, 0x4dU, 0xaeU, 0x2aU, 0xf5U, 0xb0U,
    0xc8U, 0xebU, 0xbbU, 0x3cU, 0x83U, 0x53U, 0x99U, 0x61U,
    0x17U, 0x2bU, 0x04U, 0x7eU, 0xbaU, 0x77U, 0xd6U, 0x26U,
    0xe1U, 0x69U, 0x14U, 0x63U, 0x55U, 0x21U, 0x0cU, 0x7dU
};

/* FIPS 197 Section 5.2: Round constants Rcon[1..10] */
static const uint8_t KIRA_AES_RCON[10] = {
    0x01U, 0x02U, 0x04U, 0x08U, 0x10U,
    0x20U, 0x40U, 0x80U, 0x1bU, 0x36U
};

static void aes_secure_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0U) {
        *p++ = 0U;
        len--;
    }
}

/* Multiply by x (0x02) in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x1b) */
static inline uint8_t aes_xtime(uint8_t x) {
    return (uint8_t)((uint8_t)(x << 1) ^ (uint8_t)((x >> 7) * 0x1bU));
}

/* Multiply two elements in GF(2^8) */
static inline uint8_t aes_gf_mul(uint8_t a, uint8_t b) {
    uint8_t acc = 0U;
    for (int i = 0; i < 8; i++) {
        acc ^= (uint8_t)(a & (uint8_t)(0U - (uint8_t)(b & 1U)));
        a = aes_xtime(a);
        b >>= 1;
    }
    return acc;
}

static inline void aes_add_round_key(uint8_t state[16], const uint8_t rk[16]) {
    for (size_t i = 0; i < 16U; i++) {
        state[i] ^= rk[i];
    }
}

static inline void aes_sub_bytes(uint8_t state[16]) {
    for (size_t i = 0; i < 16U; i++) {
        state[i] = KIRA_AES_SBOX[state[i]];
    }
}

static inline void aes_inv_sub_bytes(uint8_t state[16]) {
    for (size_t i = 0; i < 16U; i++) {
        state[i] = KIRA_AES_INV_SBOX[state[i]];
    }
}

/*
 * State is stored column-major: state[4 * col + row].
 * ShiftRows shifts row r left by r positions.
 */
static inline void aes_shift_rows(uint8_t s[16]) {
    uint8_t t;

    /* Row 1: shift left by 1 */
    t     = s[1];
    s[1]  = s[5];
    s[5]  = s[9];
    s[9]  = s[13];
    s[13] = t;

    /* Row 2: shift left by 2 */
    t     = s[2];
    s[2]  = s[10];
    s[10] = t;
    t     = s[6];
    s[6]  = s[14];
    s[14] = t;

    /* Row 3: shift left by 3 (right by 1) */
    t     = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7]  = s[3];
    s[3]  = t;
}

/* InvShiftRows shifts row r right by r positions. */
static inline void aes_inv_shift_rows(uint8_t s[16]) {
    uint8_t t;

    /* Row 1: shift right by 1 */
    t     = s[13];
    s[13] = s[9];
    s[9]  = s[5];
    s[5]  = s[1];
    s[1]  = t;

    /* Row 2: shift right by 2 */
    t     = s[2];
    s[2]  = s[10];
    s[10] = t;
    t     = s[6];
    s[6]  = s[14];
    s[14] = t;

    /* Row 3: shift right by 3 (left by 1) */
    t     = s[3];
    s[3]  = s[7];
    s[7]  = s[11];
    s[11] = s[15];
    s[15] = t;
}

static inline void aes_mix_columns(uint8_t s[16]) {
    for (size_t c = 0; c < 4U; c++) {
        size_t i = c * 4U;
        uint8_t a0 = s[i + 0U];
        uint8_t a1 = s[i + 1U];
        uint8_t a2 = s[i + 2U];
        uint8_t a3 = s[i + 3U];
        uint8_t t  = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);

        s[i + 0U] = (uint8_t)(a0 ^ t ^ aes_xtime((uint8_t)(a0 ^ a1)));
        s[i + 1U] = (uint8_t)(a1 ^ t ^ aes_xtime((uint8_t)(a1 ^ a2)));
        s[i + 2U] = (uint8_t)(a2 ^ t ^ aes_xtime((uint8_t)(a2 ^ a3)));
        s[i + 3U] = (uint8_t)(a3 ^ t ^ aes_xtime((uint8_t)(a3 ^ a0)));
    }
}

static inline void aes_inv_mix_columns(uint8_t s[16]) {
    for (size_t c = 0; c < 4U; c++) {
        size_t i = c * 4U;
        uint8_t a0 = s[i + 0U];
        uint8_t a1 = s[i + 1U];
        uint8_t a2 = s[i + 2U];
        uint8_t a3 = s[i + 3U];

        s[i + 0U] = (uint8_t)(aes_gf_mul(a0, 0x0eU) ^ aes_gf_mul(a1, 0x0bU) ^
                              aes_gf_mul(a2, 0x0dU) ^ aes_gf_mul(a3, 0x09U));
        s[i + 1U] = (uint8_t)(aes_gf_mul(a0, 0x09U) ^ aes_gf_mul(a1, 0x0eU) ^
                              aes_gf_mul(a2, 0x0bU) ^ aes_gf_mul(a3, 0x0dU));
        s[i + 2U] = (uint8_t)(aes_gf_mul(a0, 0x0dU) ^ aes_gf_mul(a1, 0x09U) ^
                              aes_gf_mul(a2, 0x0eU) ^ aes_gf_mul(a3, 0x0bU));
        s[i + 3U] = (uint8_t)(aes_gf_mul(a0, 0x0bU) ^ aes_gf_mul(a1, 0x0dU) ^
                              aes_gf_mul(a2, 0x09U) ^ aes_gf_mul(a3, 0x0eU));
    }
}

/* Increment a 128-bit big-endian counter block by 1 (modulo 2^128) */
static void aes_ctr_increment(uint8_t counter[KIRA_AES128_BLOCK_SIZE]) {
    for (int i = (int)KIRA_AES128_BLOCK_SIZE - 1; i >= 0; i--) {
        counter[i]++;
        if (counter[i] != 0U) {
            break;
        }
    }
}

int kira_aes128_init(kira_aes128_ctx_t *ctx,
                     const uint8_t key[KIRA_AES128_KEY_SIZE]) {
    if (ctx == NULL || key == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    uint8_t *rk = ctx->round_keys;
    memcpy(rk, key, KIRA_AES128_KEY_SIZE);

    /* Expand words W[4]..W[43] */
    for (size_t word = 4U; word < 44U; word++) {
        uint8_t temp[4];
        size_t prev_off = (word - 1U) * 4U;
        size_t base_off = (word - 4U) * 4U;
        size_t dst_off  = word * 4U;

        temp[0] = rk[prev_off + 0U];
        temp[1] = rk[prev_off + 1U];
        temp[2] = rk[prev_off + 2U];
        temp[3] = rk[prev_off + 3U];

        if ((word % 4U) == 0U) {
            /* RotWord + SubWord + Rcon */
            uint8_t r0 = KIRA_AES_SBOX[temp[1]] ^ KIRA_AES_RCON[(word / 4U) - 1U];
            uint8_t r1 = KIRA_AES_SBOX[temp[2]];
            uint8_t r2 = KIRA_AES_SBOX[temp[3]];
            uint8_t r3 = KIRA_AES_SBOX[temp[0]];
            temp[0] = r0;
            temp[1] = r1;
            temp[2] = r2;
            temp[3] = r3;
        }

        rk[dst_off + 0U] = (uint8_t)(rk[base_off + 0U] ^ temp[0]);
        rk[dst_off + 1U] = (uint8_t)(rk[base_off + 1U] ^ temp[1]);
        rk[dst_off + 2U] = (uint8_t)(rk[base_off + 2U] ^ temp[2]);
        rk[dst_off + 3U] = (uint8_t)(rk[base_off + 3U] ^ temp[3]);
    }

    return KIRA_AES_OK;
}

void kira_aes128_clear(kira_aes128_ctx_t *ctx) {
    if (ctx != NULL) {
        aes_secure_wipe(ctx, sizeof(*ctx));
    }
}

int kira_aes128_encrypt_block(const kira_aes128_ctx_t *ctx,
                              const uint8_t in[KIRA_AES128_BLOCK_SIZE],
                              uint8_t out[KIRA_AES128_BLOCK_SIZE]) {
    if (ctx == NULL || in == NULL || out == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    uint8_t state[KIRA_AES128_BLOCK_SIZE];
    memcpy(state, in, KIRA_AES128_BLOCK_SIZE);

    aes_add_round_key(state, &ctx->round_keys[0]);

    for (size_t round = 1U; round < KIRA_AES128_ROUNDS; round++) {
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_mix_columns(state);
        aes_add_round_key(state, &ctx->round_keys[round * KIRA_AES128_BLOCK_SIZE]);
    }

    /* Final round (no MixColumns) */
    aes_sub_bytes(state);
    aes_shift_rows(state);
    aes_add_round_key(state, &ctx->round_keys[KIRA_AES128_ROUNDS * KIRA_AES128_BLOCK_SIZE]);

    memcpy(out, state, KIRA_AES128_BLOCK_SIZE);
    aes_secure_wipe(state, sizeof(state));
    return KIRA_AES_OK;
}

int kira_aes128_decrypt_block(const kira_aes128_ctx_t *ctx,
                              const uint8_t in[KIRA_AES128_BLOCK_SIZE],
                              uint8_t out[KIRA_AES128_BLOCK_SIZE]) {
    if (ctx == NULL || in == NULL || out == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    uint8_t state[KIRA_AES128_BLOCK_SIZE];
    memcpy(state, in, KIRA_AES128_BLOCK_SIZE);

    aes_add_round_key(state, &ctx->round_keys[KIRA_AES128_ROUNDS * KIRA_AES128_BLOCK_SIZE]);

    for (size_t round = KIRA_AES128_ROUNDS - 1U; round >= 1U; round--) {
        aes_inv_shift_rows(state);
        aes_inv_sub_bytes(state);
        aes_add_round_key(state, &ctx->round_keys[round * KIRA_AES128_BLOCK_SIZE]);
        aes_inv_mix_columns(state);
    }

    /* Final round (no InvMixColumns) */
    aes_inv_shift_rows(state);
    aes_inv_sub_bytes(state);
    aes_add_round_key(state, &ctx->round_keys[0]);

    memcpy(out, state, KIRA_AES128_BLOCK_SIZE);
    aes_secure_wipe(state, sizeof(state));
    return KIRA_AES_OK;
}

int kira_aes128_ctr_xcrypt(const kira_aes128_ctx_t *ctx,
                           const uint8_t iv[KIRA_AES128_BLOCK_SIZE],
                           const uint8_t *in,
                           uint8_t *out,
                           size_t len) {
    if (ctx == NULL || iv == NULL) {
        return KIRA_AES_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_AES_OK;
    }
    if (in == NULL || out == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    uint8_t counter[KIRA_AES128_BLOCK_SIZE];
    uint8_t keystream[KIRA_AES128_BLOCK_SIZE];
    memcpy(counter, iv, KIRA_AES128_BLOCK_SIZE);

    size_t offset = 0U;
    while (offset < len) {
        (void)kira_aes128_encrypt_block(ctx, counter, keystream);
        aes_ctr_increment(counter);

        size_t chunk = len - offset;
        if (chunk > KIRA_AES128_BLOCK_SIZE) {
            chunk = KIRA_AES128_BLOCK_SIZE;
        }
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = (uint8_t)(in[offset + i] ^ keystream[i]);
        }
        offset += chunk;
    }

    aes_secure_wipe(counter, sizeof(counter));
    aes_secure_wipe(keystream, sizeof(keystream));
    return KIRA_AES_OK;
}

int kira_aes128_ctr_init(kira_aes128_ctr_ctx_t *ctr_ctx,
                         const uint8_t key[KIRA_AES128_KEY_SIZE],
                         const uint8_t iv[KIRA_AES128_BLOCK_SIZE]) {
    if (ctr_ctx == NULL || key == NULL || iv == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    int rc = kira_aes128_init(&ctr_ctx->aes, key);
    if (rc != KIRA_AES_OK) {
        return rc;
    }

    memcpy(ctr_ctx->counter, iv, KIRA_AES128_BLOCK_SIZE);
    memset(ctr_ctx->keystream, 0, KIRA_AES128_BLOCK_SIZE);
    ctr_ctx->keystream_offset = KIRA_AES128_BLOCK_SIZE;
    return KIRA_AES_OK;
}

int kira_aes128_ctr_update(kira_aes128_ctr_ctx_t *ctr_ctx,
                           const uint8_t *in,
                           uint8_t *out,
                           size_t len) {
    if (ctr_ctx == NULL) {
        return KIRA_AES_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_AES_OK;
    }
    if (in == NULL || out == NULL) {
        return KIRA_AES_ERR_ARGS;
    }

    for (size_t i = 0; i < len; i++) {
        if (ctr_ctx->keystream_offset >= KIRA_AES128_BLOCK_SIZE) {
            (void)kira_aes128_encrypt_block(&ctr_ctx->aes,
                                            ctr_ctx->counter,
                                            ctr_ctx->keystream);
            aes_ctr_increment(ctr_ctx->counter);
            ctr_ctx->keystream_offset = 0U;
        }
        out[i] = (uint8_t)(in[i] ^ ctr_ctx->keystream[ctr_ctx->keystream_offset]);
        ctr_ctx->keystream_offset++;
    }

    return KIRA_AES_OK;
}

void kira_aes128_ctr_clear(kira_aes128_ctr_ctx_t *ctr_ctx) {
    if (ctr_ctx != NULL) {
        aes_secure_wipe(ctr_ctx, sizeof(*ctr_ctx));
    }
}
