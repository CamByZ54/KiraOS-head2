#include "kira_ed25519.h"

#include <string.h>

/* =========================================================================
 * Internal Utilities
 * ========================================================================= */

void kira_ed25519_memzero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

static int kira_ed25519_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U) ? 1 : 0;
}

/* Portable floor-division helpers (avoids implementation-defined signed >>) */
static int64_t kira_ed25519_floor_div_2p16(int64_t x) {
    if (x >= 0) {
        return (int64_t)((uint64_t)x >> 16);
    }
    return -(int64_t)(((uint64_t)(-x - 1) >> 16) + 1ULL);
}

static int64_t kira_ed25519_floor_div_2p8(int64_t x) {
    if (x >= 0) {
        return (int64_t)((uint64_t)x >> 8);
    }
    return -(int64_t)(((uint64_t)(-x - 1) >> 8) + 1ULL);
}

static int64_t kira_ed25519_floor_div_2p4(int64_t x) {
    if (x >= 0) {
        return (int64_t)((uint64_t)x >> 4);
    }
    return -(int64_t)(((uint64_t)(-x - 1) >> 4) + 1ULL);
}

/* =========================================================================
 * FIPS 180-4 SHA-512 (Internal Streaming + One-Shot)
 * ========================================================================= */

typedef struct {
    uint64_t state[8];
    uint64_t count_lo;
    uint64_t count_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} kira_ed25519_sha512_ctx;

static const uint64_t kira_ed25519_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint64_t kira_ed25519_sha512_rotr(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64U - n));
}

static uint64_t kira_ed25519_sha512_load_be64(const uint8_t p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | ((uint64_t)p[7]);
}

static void kira_ed25519_sha512_store_be64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

static void kira_ed25519_sha512_compress(kira_ed25519_sha512_ctx *ctx, const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = kira_ed25519_sha512_load_be64(block + (size_t)i * 8U);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = kira_ed25519_sha512_rotr(w[i - 15], 1U) ^
                      kira_ed25519_sha512_rotr(w[i - 15], 8U) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = kira_ed25519_sha512_rotr(w[i - 2], 19U) ^
                      kira_ed25519_sha512_rotr(w[i - 2], 61U) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = ctx->state[0];
    uint64_t b = ctx->state[1];
    uint64_t c = ctx->state[2];
    uint64_t d = ctx->state[3];
    uint64_t e = ctx->state[4];
    uint64_t f = ctx->state[5];
    uint64_t g = ctx->state[6];
    uint64_t h = ctx->state[7];

    for (int i = 0; i < 80; i++) {
        uint64_t S1 = kira_ed25519_sha512_rotr(e, 14U) ^
                      kira_ed25519_sha512_rotr(e, 18U) ^
                      kira_ed25519_sha512_rotr(e, 41U);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t temp1 = h + S1 + ch + kira_ed25519_sha512_k[i] + w[i];
        uint64_t S0 = kira_ed25519_sha512_rotr(a, 28U) ^
                      kira_ed25519_sha512_rotr(a, 34U) ^
                      kira_ed25519_sha512_rotr(a, 39U);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t temp2 = S0 + maj;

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

    kira_ed25519_memzero(w, sizeof(w));
}

static void kira_ed25519_sha512_init(kira_ed25519_sha512_ctx *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->count_lo = 0ULL;
    ctx->count_hi = 0ULL;
    ctx->buf_len  = 0U;
}

static void kira_ed25519_sha512_update(kira_ed25519_sha512_ctx *ctx,
                                       const uint8_t *data, size_t len) {
    if (len == 0U || data == NULL) {
        return;
    }

    uint64_t prev_lo = ctx->count_lo;
    ctx->count_lo += (uint64_t)len;
    if (ctx->count_lo < prev_lo) {
        ctx->count_hi++;
    }

    if (ctx->buf_len > 0U) {
        size_t take = 128U - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 128U) {
            kira_ed25519_sha512_compress(ctx, ctx->buf);
            ctx->buf_len = 0U;
        }
    }

    while (len >= 128U) {
        kira_ed25519_sha512_compress(ctx, data);
        data += 128U;
        len -= 128U;
    }

    if (len > 0U) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void kira_ed25519_sha512_final(kira_ed25519_sha512_ctx *ctx, uint8_t out[64]) {
    uint64_t bit_hi = (ctx->count_hi << 3) | (ctx->count_lo >> 61);
    uint64_t bit_lo = ctx->count_lo << 3;

    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 112U) {
        memset(ctx->buf + ctx->buf_len, 0, 128U - ctx->buf_len);
        kira_ed25519_sha512_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112U - ctx->buf_len);

    kira_ed25519_sha512_store_be64(ctx->buf + 112U, bit_hi);
    kira_ed25519_sha512_store_be64(ctx->buf + 120U, bit_lo);
    kira_ed25519_sha512_compress(ctx, ctx->buf);

    for (int i = 0; i < 8; i++) {
        kira_ed25519_sha512_store_be64(out + (size_t)i * 8U, ctx->state[i]);
    }
    kira_ed25519_memzero(ctx, sizeof(*ctx));
}

void kira_ed25519_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    if (out == NULL) {
        return;
    }
    kira_ed25519_sha512_ctx ctx;
    kira_ed25519_sha512_init(&ctx);
    kira_ed25519_sha512_update(&ctx, data, len);
    kira_ed25519_sha512_final(&ctx, out);
}

/* =========================================================================
 * Field Arithmetic GF(2^255 - 19) using 16-limb radix-2^16 int64_t
 * ========================================================================= */

typedef int64_t fe[16];

static const fe fe_d = {
    30883, 4953, 19914, 30187, 55467, 16705, 2637, 112,
    59544, 30585, 16505, 36039, 65139, 11119, 27886, 20995
};

static const fe fe_d2 = {
    61785, 9906, 39828, 60374, 45398, 33411, 5274, 224,
    53552, 61171, 33010, 6542, 64743, 22239, 55772, 9222
};

static const fe fe_sqrtm1 = {
    41136, 18958, 6951, 50414, 58488, 44335, 6150, 12099,
    55207, 15867, 153, 11085, 57099, 20417, 9344, 11139
};

static const fe fe_bx = {
    54554, 36645, 11616, 51542, 42930, 38181, 51040, 26924,
    56412, 64982, 57905, 49316, 21502, 52590, 14035, 8553
};

static const fe fe_by = {
    26200, 26214, 26214, 26214, 26214, 26214, 26214, 26214,
    26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214
};

static const fe fe_bt = {
    56739, 42423, 35507, 28126, 21237, 30545, 40832, 8432,
    58237, 25771, 20110, 26346, 30309, 55179, 24335, 26503
};

static void fe_zero(fe o) {
    for (int i = 0; i < 16; i++) {
        o[i] = 0;
    }
}

static void fe_one(fe o) {
    fe_zero(o);
    o[0] = 1;
}

static void fe_copy(fe o, const fe a) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i];
    }
}

static void fe_add(fe o, const fe a, const fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void fe_sub(fe o, const fe a, const fe b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

static void fe_neg(fe o, const fe a) {
    for (int i = 0; i < 16; i++) {
        o[i] = -a[i];
    }
}

static void fe_carry(fe o) {
    for (int i = 0; i < 16; i++) {
        int64_t c = kira_ed25519_floor_div_2p16(o[i]);
        o[i] -= c * 65536LL;
        if (i < 15) {
            o[i + 1] += c;
        } else {
            o[0] += 38LL * c;
        }
    }
}

static void fe_mul(fe o, const fe a, const fe b) {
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

static void fe_sq(fe o, const fe a) {
    fe_mul(o, a, a);
}

/* Constant-time conditional move: if (b == 1) o = a; (b must be 0 or 1) */
static void fe_cmov(fe o, const fe a, int64_t b) {
    uint64_t mask = (uint64_t)(-b);
    for (int i = 0; i < 16; i++) {
        uint64_t diff = mask & ((uint64_t)o[i] ^ (uint64_t)a[i]);
        o[i] = (int64_t)((uint64_t)o[i] ^ diff);
    }
}

/* Canonical little-endian 32-byte encoding mod (2^255 - 19) */
static void fe_pack(uint8_t o[32], const fe n) {
    fe t, m;
    fe_copy(t, n);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);

    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffedLL;
        for (int i = 1; i < 15; i++) {
            int64_t borrow = (int64_t)(((uint64_t)m[i - 1] >> 16) & 1ULL);
            m[i] = t[i] - 0xffffLL - borrow;
            m[i - 1] &= 0xffffLL;
        }
        int64_t borrow14 = (int64_t)(((uint64_t)m[14] >> 16) & 1ULL);
        m[15] = t[15] - 0x7fffLL - borrow14;
        int64_t b = (int64_t)(((uint64_t)m[15] >> 16) & 1ULL);
        m[14] &= 0xffffLL;
        fe_cmov(t, m, 1 - b);
    }

    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xffLL);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xffLL);
    }
}

static void fe_unpack(fe o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fffLL;
}

static int fe_is_zero(const fe a) {
    uint8_t b[32];
    fe_pack(b, a);
    uint8_t acc = 0U;
    for (int i = 0; i < 32; i++) {
        acc |= b[i];
    }
    return (acc == 0U) ? 1 : 0;
}

static uint8_t fe_lsb(const fe a) {
    uint8_t b[32];
    fe_pack(b, a);
    return (uint8_t)(b[0] & 1U);
}

/* Compute z^(p - 2) mod p = z^(2^255 - 21) */
static void fe_inv(fe o, const fe z) {
    fe t;
    fe_copy(t, z);
    for (int i = 253; i >= 0; i--) {
        fe_sq(t, t);
        if (i != 2 && i != 4) {
            fe_mul(t, t, z);
        }
    }
    fe_copy(o, t);
}

/* Compute z^((p - 5) / 8) mod p = z^(2^252 - 3) */
static void fe_pow2523(fe o, const fe z) {
    fe t;
    fe_copy(t, z);
    for (int i = 250; i >= 0; i--) {
        fe_sq(t, t);
        if (i != 1) {
            fe_mul(t, t, z);
        }
    }
    fe_copy(o, t);
}

/* =========================================================================
 * Extended Twisted Edwards Coordinates (X : Y : Z : T)
 * ========================================================================= */

typedef struct {
    fe X;
    fe Y;
    fe Z;
    fe T;
} ge_p3;

static void ge_p3_zero(ge_p3 *p) {
    fe_zero(p->X);
    fe_one(p->Y);
    fe_one(p->Z);
    fe_zero(p->T);
}

static void ge_p3_base(ge_p3 *p) {
    fe_copy(p->X, fe_bx);
    fe_copy(p->Y, fe_by);
    fe_one(p->Z);
    fe_copy(p->T, fe_bt);
}

static void ge_p3_cmov(ge_p3 *r, const ge_p3 *p, int64_t b) {
    fe_cmov(r->X, p->X, b);
    fe_cmov(r->Y, p->Y, b);
    fe_cmov(r->Z, p->Z, b);
    fe_cmov(r->T, p->T, b);
}

/* Complete unified point addition (RFC 8032 Section 5.1.4, works for P+Q and 2P) */
static void ge_add(ge_p3 *r, const ge_p3 *p, const ge_p3 *q) {
    fe A, B, C, D, E, F, G, H, t0, t1;

    fe_sub(t0, p->Y, p->X);
    fe_sub(t1, q->Y, q->X);
    fe_mul(A, t0, t1);

    fe_add(t0, p->Y, p->X);
    fe_add(t1, q->Y, q->X);
    fe_mul(B, t0, t1);

    fe_mul(t0, p->T, fe_d2);
    fe_mul(C, t0, q->T);

    fe_mul(t0, p->Z, q->Z);
    fe_add(D, t0, t0);

    fe_sub(E, B, A);
    fe_sub(F, D, C);
    fe_add(G, D, C);
    fe_add(H, B, A);

    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

/* Constant-time scalar multiplication r = [s]p */
static void ge_scalarmult(ge_p3 *r, const ge_p3 *p, const uint8_t s[32]) {
    ge_p3 acc, tmp;
    ge_p3_zero(&acc);

    for (int i = 255; i >= 0; i--) {
        int64_t bit = (int64_t)((s[i >> 3] >> (i & 7)) & 1U);
        ge_add(&acc, &acc, &acc);
        ge_add(&tmp, &acc, p);
        ge_p3_cmov(&acc, &tmp, bit);
    }
    *r = acc;
    kira_ed25519_memzero(&acc, sizeof(acc));
    kira_ed25519_memzero(&tmp, sizeof(tmp));
}

static void ge_scalarmult_base(ge_p3 *r, const uint8_t s[32]) {
    ge_p3 B;
    ge_p3_base(&B);
    ge_scalarmult(r, &B, s);
}

static void ge_tobytes(uint8_t out[32], const ge_p3 *p) {
    fe zi, x, y;
    fe_inv(zi, p->Z);
    fe_mul(x, p->X, zi);
    fe_mul(y, p->Y, zi);
    fe_pack(out, y);
    out[31] ^= (uint8_t)(fe_lsb(x) << 7);
}

/* Check canonical y < 2^255 - 19 (little-endian with bit 255 already cleared) */
static int fe_bytes_is_canonical(const uint8_t yb[32]) {
    /* p = 2^255 - 19 = {0xed, 0xff, ..., 0xff, 0x7f} */
    if (yb[31] < 0x7fU) {
        return 1;
    }
    if (yb[31] > 0x7fU) {
        return 0;
    }
    for (int i = 30; i >= 1; i--) {
        if (yb[i] < 0xffU) {
            return 1;
        }
    }
    return (yb[0] < 0xedU) ? 1 : 0;
}

/* Decode 32-byte point per RFC 8032 Section 5.1.3; returns 1 on success, 0 on failure */
static int ge_frombytes(ge_p3 *p, const uint8_t in[32]) {
    uint8_t sign = (uint8_t)((in[31] >> 7) & 1U);
    uint8_t yb[32];
    memcpy(yb, in, 32U);
    yb[31] &= 0x7fU;

    if (!fe_bytes_is_canonical(yb)) {
        return 0;
    }

    fe y, y2, u, v, v3, v7, uv7, x, vx2, check, neg_u;
    fe one;
    fe_one(one);

    fe_unpack(y, yb);
    fe_sq(y2, y);
    fe_sub(u, y2, one);          /* u = y^2 - 1 */
    fe_mul(v, fe_d, y2);
    fe_add(v, v, one);           /* v = d * y^2 + 1 */

    fe_sq(v3, v);
    fe_mul(v3, v3, v);           /* v^3 */
    fe_sq(v7, v3);
    fe_mul(v7, v7, v);           /* v^7 */
    fe_mul(uv7, u, v7);          /* u * v^7 */

    fe_pow2523(x, uv7);          /* (u * v^7)^((p - 5) / 8) */
    fe_mul(x, x, v3);
    fe_mul(x, x, u);             /* x = u * v^3 * (u * v^7)^((p - 5) / 8) */

    fe_sq(vx2, x);
    fe_mul(vx2, vx2, v);         /* v * x^2 */

    fe_sub(check, vx2, u);
    if (!fe_is_zero(check)) {
        fe_add(check, vx2, u);
        if (!fe_is_zero(check)) {
            return 0;
        }
        fe_mul(x, x, fe_sqrtm1);
    }

    /* Double-check v * x^2 == u (handles u == 0 cleanly) */
    fe_sq(vx2, x);
    fe_mul(vx2, vx2, v);
    fe_sub(check, vx2, u);
    if (!fe_is_zero(check)) {
        return 0;
    }

    /* RFC 8032 Section 5.1.3: if x == 0 and sign == 1, decoding fails */
    if (fe_is_zero(x)) {
        if (sign != 0U) {
            return 0;
        }
    } else if (fe_lsb(x) != sign) {
        fe_neg(neg_u, x);
        fe_copy(x, neg_u);
    }

    fe_copy(p->X, x);
    fe_copy(p->Y, y);
    fe_one(p->Z);
    fe_mul(p->T, x, y);
    return 1;
}

static int ge_equal(const ge_p3 *p, const ge_p3 *q) {
    fe x1z2, x2z1, y1z2, y2z1, dx, dy;
    fe_mul(x1z2, p->X, q->Z);
    fe_mul(x2z1, q->X, p->Z);
    fe_mul(y1z2, p->Y, q->Z);
    fe_mul(y2z1, q->Y, p->Z);
    fe_sub(dx, x1z2, x2z1);
    fe_sub(dy, y1z2, y2z1);
    return (fe_is_zero(dx) && fe_is_zero(dy)) ? 1 : 0;
}

/* =========================================================================
 * Scalar Arithmetic mod L (L = 2^252 + 27742317777372353535851937790883648493)
 * ========================================================================= */

static const uint8_t sc_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static int sc_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; i--) {
        if (s[i] < sc_L[i]) {
            return 1;
        }
        if (s[i] > sc_L[i]) {
            return 0;
        }
    }
    return 0; /* s == L is non-canonical */
}

/* Reduce 64-byte little-endian integer in x[64] modulo L into r[32] */
static void sc_modL(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16LL * x[i] * (int64_t)sc_L[j - (i - 32)];
            carry = kira_ed25519_floor_div_2p8(x[j] + 128LL);
            x[j] -= carry * 256LL;
        }
        x[j] += carry;
        x[i] = 0;
    }

    int64_t carry = 0;
    int64_t q = kira_ed25519_floor_div_2p4(x[31]);
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - q * (int64_t)sc_L[j];
        carry = kira_ed25519_floor_div_2p8(x[j]);
        x[j] -= carry * 256LL;
    }

    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * (int64_t)sc_L[j];
    }

    for (int i = 0; i < 32; ++i) {
        int64_t c = kira_ed25519_floor_div_2p8(x[i]);
        x[i + 1] += c;
        r[i] = (uint8_t)(x[i] - c * 256LL);
    }
}

static void sc_reduce(uint8_t out[32], const uint8_t in[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) {
        x[i] = (int64_t)in[i];
    }
    sc_modL(out, x);
    kira_ed25519_memzero(x, sizeof(x));
}

/* Compute out = (a * b + c) mod L */
static void sc_muladd(uint8_t out[32], const uint8_t a[32],
                      const uint8_t b[32], const uint8_t c[32]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) {
        x[i] = 0;
    }
    for (int i = 0; i < 32; i++) {
        x[i] = (int64_t)c[i];
    }
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            x[i + j] += (int64_t)a[i] * (int64_t)b[j];
        }
    }
    sc_modL(out, x);
    kira_ed25519_memzero(x, sizeof(x));
}

/* =========================================================================
 * Public RFC 8032 Ed25519 API
 * ========================================================================= */

void kira_ed25519_derive_public(const uint8_t seed[32], uint8_t pk[32]) {
    if (seed == NULL || pk == NULL) {
        return;
    }

    uint8_t h[64];
    kira_ed25519_sha512(seed, 32U, h);

    /* RFC 8032 Section 5.1.5 scalar clamping */
    h[0]  &= 0xf8U;
    h[31] &= 0x7fU;
    h[31] |= 0x40U;

    ge_p3 A;
    ge_scalarmult_base(&A, h);
    ge_tobytes(pk, &A);

    kira_ed25519_memzero(h, sizeof(h));
    kira_ed25519_memzero(&A, sizeof(A));
}

void kira_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32],
                       const uint8_t *msg, size_t msg_len, uint8_t sig[64]) {
    if (seed == NULL || pk == NULL || sig == NULL) {
        return;
    }
    if (msg == NULL && msg_len > 0U) {
        return;
    }

    uint8_t h[64];
    uint8_t a[32];
    uint8_t r_hash[64];
    uint8_t r[32];
    uint8_t k_hash[64];
    uint8_t k[32];
    ge_p3 R;
    kira_ed25519_sha512_ctx ctx;

    /* Step 1: Hash 32-byte seed -> (a, prefix) */
    kira_ed25519_sha512(seed, 32U, h);
    memcpy(a, h, 32U);
    a[0]  &= 0xf8U;
    a[31] &= 0x7fU;
    a[31] |= 0x40U;

    /* Step 2: r = SHA-512(prefix || msg) mod L */
    kira_ed25519_sha512_init(&ctx);
    kira_ed25519_sha512_update(&ctx, h + 32U, 32U);
    kira_ed25519_sha512_update(&ctx, msg, msg_len);
    kira_ed25519_sha512_final(&ctx, r_hash);
    sc_reduce(r, r_hash);

    /* Step 3: R = [r]B, encode into sig[0..31] */
    ge_scalarmult_base(&R, r);
    ge_tobytes(sig, &R);

    /* Step 4: k = SHA-512(R || pk || msg) mod L */
    kira_ed25519_sha512_init(&ctx);
    kira_ed25519_sha512_update(&ctx, sig, 32U);
    kira_ed25519_sha512_update(&ctx, pk, 32U);
    kira_ed25519_sha512_update(&ctx, msg, msg_len);
    kira_ed25519_sha512_final(&ctx, k_hash);
    sc_reduce(k, k_hash);

    /* Step 5: S = (r + k * a) mod L -> sig[32..63] */
    sc_muladd(sig + 32U, k, a, r);

    /* Wipe secret intermediates */
    kira_ed25519_memzero(h, sizeof(h));
    kira_ed25519_memzero(a, sizeof(a));
    kira_ed25519_memzero(r_hash, sizeof(r_hash));
    kira_ed25519_memzero(r, sizeof(r));
    kira_ed25519_memzero(k_hash, sizeof(k_hash));
    kira_ed25519_memzero(k, sizeof(k));
    kira_ed25519_memzero(&R, sizeof(R));
    kira_ed25519_memzero(&ctx, sizeof(ctx));
}

int kira_ed25519_verify(const uint8_t pk[32], const uint8_t *msg,
                        size_t msg_len, const uint8_t sig[64]) {
    if (pk == NULL || sig == NULL) {
        return 0;
    }
    if (msg == NULL && msg_len > 0U) {
        return 0;
    }

    /* Reject all-zero 32-byte public key (small-order / uninitialized key) */
    uint8_t pk_nonzero = 0U;
    for (size_t i = 0U; i < 32U; i++) {
        pk_nonzero |= pk[i];
    }
    if (pk_nonzero == 0U) {
        return 0;
    }

    /* Check S is canonical: 0 <= S < L */
    if (!sc_is_canonical(sig + 32U)) {
        return 0;
    }

    /* Decode public key A and signature point R */
    ge_p3 A, R;
    if (!ge_frombytes(&A, pk)) {
        return 0;
    }
    /* Reject identity and all small-order torsion keys: [8]A must not be identity */
    ge_p3 t8;
    ge_add(&t8, &A, &A);
    ge_add(&t8, &t8, &t8);
    ge_add(&t8, &t8, &t8);
    if (fe_is_zero(t8.X)) {
        return 0;
    }
    if (!ge_frombytes(&R, sig)) {
        return 0;
    }

    /* k = SHA-512(R || pk || msg) mod L */
    uint8_t k_hash[64];
    uint8_t k[32];
    kira_ed25519_sha512_ctx ctx;
    kira_ed25519_sha512_init(&ctx);
    kira_ed25519_sha512_update(&ctx, sig, 32U);
    kira_ed25519_sha512_update(&ctx, pk, 32U);
    kira_ed25519_sha512_update(&ctx, msg, msg_len);
    kira_ed25519_sha512_final(&ctx, k_hash);
    sc_reduce(k, k_hash);

    /* Verify [S]B == R + [k]A */
    ge_p3 sB, kA, rhs;
    ge_scalarmult_base(&sB, sig + 32U);
    ge_scalarmult(&kA, &A, k);
    ge_add(&rhs, &R, &kA);

    uint8_t enc_lhs[32], enc_rhs[32];
    ge_tobytes(enc_lhs, &sB);
    ge_tobytes(enc_rhs, &rhs);

    int eq_proj = ge_equal(&sB, &rhs);
    int eq_enc  = kira_ed25519_ct_equal(enc_lhs, enc_rhs, 32U);
    return (eq_proj && eq_enc) ? 1 : 0;
}
