#include "kira_curve.h"

#include <string.h>

/*
 * KiraOS v1.0.0 RFC 7748 X25519 Elliptic-Curve Key Exchange Core
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Field representation:
 *   Elements of GF(2^255 - 19) are represented as 16 signed 64-bit limbs
 *   (fe[16]) in radix 2^16:
 *     value = sum_{i=0..15} fe[i] * 2^(16*i) (mod 2^255 - 19)
 *
 * All operations avoid secret-dependent branches, secret-dependent memory
 * indexing, and signed-shift undefined behavior in strict C11.
 */

typedef int64_t kira_fe[16];

const uint8_t KIRA_X25519_BASEPOINT[KIRA_X25519_KEY_SIZE] = {
    9U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
};

/*
 * Constant-time arithmetic right-shift by 16 bits for signed 64-bit values,
 * using only unsigned shifts so behavior is well-defined across C11 compilers.
 */
static inline int64_t kira_asr16(int64_t x) {
    uint64_t u = (uint64_t)x;
    uint64_t neg_mask = 0ULL - (u >> 63);
    uint64_t shifted = (u >> 16) | (neg_mask << 48);
    int64_t out;
    memcpy(&out, &shifted, sizeof(out));
    return out;
}

void kira_curve_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0U;
    }
}

int kira_curve_ct_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

int kira_x25519_is_zero(const uint8_t buf[KIRA_X25519_KEY_SIZE]) {
    if (!buf) {
        return 0;
    }
    uint32_t acc = 0U;
    for (size_t i = 0; i < KIRA_X25519_KEY_SIZE; i++) {
        acc |= (uint32_t)buf[i];
    }
    /* Returns 1 iff acc == 0, else 0, without branches */
    return (int)(((acc | (0U - acc)) >> 31) ^ 1U);
}

void kira_x25519_clamp_scalar(uint8_t scalar[KIRA_X25519_KEY_SIZE]) {
    if (!scalar) {
        return;
    }
    scalar[0]  &= 0xF8U;
    scalar[31] &= 0x7FU;
    scalar[31] |= 0x40U;
}

/* Branchless conditional swap of two field elements based on bit b in {0, 1} */
static void fe_cswap(kira_fe p, kira_fe q, uint64_t b) {
    uint64_t mask = 0ULL - (b & 1ULL);
    for (int i = 0; i < 16; i++) {
        uint64_t up, uq;
        memcpy(&up, &p[i], sizeof(up));
        memcpy(&uq, &q[i], sizeof(uq));
        uint64_t t = mask & (up ^ uq);
        up ^= t;
        uq ^= t;
        memcpy(&p[i], &up, sizeof(up));
        memcpy(&q[i], &uq, sizeof(uq));
    }
}

/* Carry propagation across 16 radix-2^16 limbs with 2^256 == 38 (mod p) */
static void fe_carry(kira_fe o) {
    for (int i = 0; i < 16; i++) {
        o[i] += 65536LL;
        int64_t c = kira_asr16(o[i]);
        if (i < 15) {
            o[i + 1] += c - 1LL;
        } else {
            o[0] += 38LL * (c - 1LL);
        }
        o[i] -= c * 65536LL;
    }
}

/* Decode 32 little-endian bytes into a field element, masking MSB per RFC 7748 */
static void fe_frombytes(kira_fe o, const uint8_t in[KIRA_X25519_KEY_SIZE]) {
    for (int i = 0; i < 16; i++) {
        uint64_t lo = (uint64_t)in[2 * i];
        uint64_t hi = (uint64_t)in[2 * i + 1];
        o[i] = (int64_t)(lo | (hi << 8));
    }
    /* RFC 7748 Section 5: mask the most significant bit of the final byte */
    o[15] &= 0x7FFFLL;
}

/* Canonically reduce a field element modulo 2^255 - 19 and encode to 32 bytes */
static void fe_tobytes(uint8_t out[KIRA_X25519_KEY_SIZE], const kira_fe n) {
    kira_fe t, m;
    for (int i = 0; i < 16; i++) {
        t[i] = n[i];
    }
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);

    /*
     * Constant-time conditional subtraction of p = 2^255 - 19 performed twice,
     * guaranteeing canonical reduction from [0, 3p - 1] into [0, p - 1].
     */
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xFFEDLL;
        for (int i = 1; i < 15; i++) {
            int64_t borrow = (int64_t)(((uint64_t)m[i - 1] >> 16) & 1ULL);
            m[i] = t[i] - 0xFFFFLL - borrow;
            m[i - 1] = (int64_t)((uint64_t)m[i - 1] & 0xFFFFULL);
        }
        int64_t borrow14 = (int64_t)(((uint64_t)m[14] >> 16) & 1ULL);
        m[15] = t[15] - 0x7FFFLL - borrow14;
        uint64_t underflow = ((uint64_t)m[15] >> 16) & 1ULL;
        m[14] = (int64_t)((uint64_t)m[14] & 0xFFFFULL);
        fe_cswap(t, m, 1ULL - underflow);
    }

    for (int i = 0; i < 16; i++) {
        uint64_t v = (uint64_t)t[i];
        out[2 * i]     = (uint8_t)(v & 0xFFU);
        out[2 * i + 1] = (uint8_t)((v >> 8) & 0xFFU);
    }

    kira_curve_secure_zero(t, sizeof(t));
    kira_curve_secure_zero(m, sizeof(m));
}

static void fe_add(kira_fe o, const kira_fe a, const kira_fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void fe_sub(kira_fe o, const kira_fe a, const kira_fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

/* Field multiplication modulo 2^255 - 19 */
static void fe_mul(kira_fe o, const kira_fe a, const kira_fe b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) {
        t[i] = 0;
    }
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38LL * t[i + 16];
    }
    for (int i = 0; i < 16; i++) {
        o[i] = t[i];
    }
    fe_carry(o);
    fe_carry(o);
}

static void fe_sq(kira_fe o, const kira_fe a) {
    fe_mul(o, a, a);
}

/* Field multiplicative inverse: o = a^(p - 2) mod p, where p - 2 = 2^255 - 21 */
static void fe_invert(kira_fe o, const kira_fe a) {
    kira_fe c;
    for (int i = 0; i < 16; i++) {
        c[i] = a[i];
    }
    /*
     * Binary exponentiation for e = 2^255 - 21:
     * Bit 254 is 1 (initialized above); bits 253..0 are all 1 except bits 4 and 2.
     */
    for (int i = 253; i >= 0; i--) {
        fe_sq(c, c);
        if (i != 2 && i != 4) {
            fe_mul(c, c, a);
        }
    }
    for (int i = 0; i < 16; i++) {
        o[i] = c[i];
    }
    kira_curve_secure_zero(c, sizeof(c));
}

int kira_x25519(uint8_t out[KIRA_X25519_KEY_SIZE],
                const uint8_t scalar[KIRA_X25519_KEY_SIZE],
                const uint8_t u_coord[KIRA_X25519_KEY_SIZE]) {
    if (!out || !scalar || !u_coord) {
        return KIRA_X25519_ERR_ARGS;
    }

    uint8_t e[KIRA_X25519_KEY_SIZE];
    memcpy(e, scalar, KIRA_X25519_KEY_SIZE);
    kira_x25519_clamp_scalar(e);

    /* RFC 7748 Section 5: a24 = (486662 - 2) / 4 = 121665 = 0x1DB41 */
    static const kira_fe a24 = {
        0xDB41LL, 1LL, 0LL, 0LL, 0LL, 0LL, 0LL, 0LL,
        0LL,      0LL, 0LL, 0LL, 0LL, 0LL, 0LL, 0LL
    };

    kira_fe x1, x2, z2, x3, z3;
    kira_fe A, AA, B, BB, E, C, D, DA, CB, tmp0, tmp1;

    fe_frombytes(x1, u_coord);

    for (int i = 0; i < 16; i++) {
        x2[i] = 0;
        z2[i] = 0;
        x3[i] = x1[i];
        z3[i] = 0;
    }
    x2[0] = 1;
    z3[0] = 1;

    uint64_t swap = 0ULL;
    for (int t = 254; t >= 0; t--) {
        uint64_t k_t = (uint64_t)((e[t >> 3] >> (t & 7)) & 1U);
        swap ^= k_t;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = k_t;

        /* RFC 7748 Section 5 Montgomery ladder step */
        fe_add(A, x2, z2);
        fe_sq(AA, A);
        fe_sub(B, x2, z2);
        fe_sq(BB, B);
        fe_sub(E, AA, BB);
        fe_add(C, x3, z3);
        fe_sub(D, x3, z3);
        fe_mul(DA, D, A);
        fe_mul(CB, C, B);

        fe_add(tmp0, DA, CB);
        fe_sq(x3, tmp0);

        fe_sub(tmp1, DA, CB);
        fe_sq(tmp0, tmp1);
        fe_mul(z3, x1, tmp0);

        fe_mul(x2, AA, BB);

        fe_mul(tmp0, a24, E);
        fe_add(tmp1, AA, tmp0);
        fe_mul(z2, E, tmp1);
    }

    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_invert(tmp0, z2);
    fe_mul(tmp1, x2, tmp0);
    fe_tobytes(out, tmp1);

    /* Wipe all secret intermediates from the stack */
    kira_curve_secure_zero(e, sizeof(e));
    kira_curve_secure_zero(x1, sizeof(x1));
    kira_curve_secure_zero(x2, sizeof(x2));
    kira_curve_secure_zero(z2, sizeof(z2));
    kira_curve_secure_zero(x3, sizeof(x3));
    kira_curve_secure_zero(z3, sizeof(z3));
    kira_curve_secure_zero(A, sizeof(A));
    kira_curve_secure_zero(AA, sizeof(AA));
    kira_curve_secure_zero(B, sizeof(B));
    kira_curve_secure_zero(BB, sizeof(BB));
    kira_curve_secure_zero(E, sizeof(E));
    kira_curve_secure_zero(C, sizeof(C));
    kira_curve_secure_zero(D, sizeof(D));
    kira_curve_secure_zero(DA, sizeof(DA));
    kira_curve_secure_zero(CB, sizeof(CB));
    kira_curve_secure_zero(tmp0, sizeof(tmp0));
    kira_curve_secure_zero(tmp1, sizeof(tmp1));

    if (kira_x25519_is_zero(out)) {
        return KIRA_X25519_ERR_LOW_ORDER;
    }
    return KIRA_X25519_OK;
}

int kira_x25519_public_key(uint8_t out_pub[KIRA_X25519_KEY_SIZE],
                           const uint8_t secret_key[KIRA_X25519_KEY_SIZE]) {
    if (!out_pub || !secret_key) {
        return KIRA_X25519_ERR_ARGS;
    }
    return kira_x25519(out_pub, secret_key, KIRA_X25519_BASEPOINT);
}
