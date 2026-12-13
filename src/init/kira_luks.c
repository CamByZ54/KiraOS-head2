#include "kira_luks.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Internal Constants & Big-Endian Helpers                                    */
/* -------------------------------------------------------------------------- */

static const uint8_t k_magic_primary[KIRA_LUKS2_MAGIC_LEN] = {
    'L', 'U', 'K', 'S', 0xBAU, 0xBEU
};

static const uint8_t k_magic_secondary[KIRA_LUKS2_MAGIC_LEN] = {
    'S', 'K', 'U', 'L', 0xBAU, 0xBEU
};

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |
           ((uint32_t)p[3]);
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56U) |
           ((uint64_t)p[1] << 48U) |
           ((uint64_t)p[2] << 40U) |
           ((uint64_t)p[3] << 32U) |
           ((uint64_t)p[4] << 24U) |
           ((uint64_t)p[5] << 16U) |
           ((uint64_t)p[6] << 8U)  |
           ((uint64_t)p[7]);
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void write_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56U) & 0xFFU);
    p[1] = (uint8_t)((v >> 48U) & 0xFFU);
    p[2] = (uint8_t)((v >> 40U) & 0xFFU);
    p[3] = (uint8_t)((v >> 32U) & 0xFFU);
    p[4] = (uint8_t)((v >> 24U) & 0xFFU);
    p[5] = (uint8_t)((v >> 16U) & 0xFFU);
    p[6] = (uint8_t)((v >> 8U) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

/* Volatile secret zeroization (never optimized away by -O2) */
void kira_luks_memzero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}

/* Constant-time byte comparison (returns 0 if equal, non-zero otherwise) */
static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

static bool is_all_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < n; i++) {
        acc |= p[i];
    }
    return acc == 0U;
}

static bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* -------------------------------------------------------------------------- */
/* FIPS 180-4 SHA-256 Implementation                                          */
/* -------------------------------------------------------------------------- */

static const uint32_t k_sha256_k[64] = {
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

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; i++) {
        w[i] = read_be32(block + i * 4U);
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0U; i < 64U; i++) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k_sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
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

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    kira_luks_memzero(w, sizeof(w));
}

void kira_luks_sha256_init(kira_luks_sha256_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bit_count = 0ULL;
    ctx->buf_len = 0U;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

void kira_luks_sha256_update(kira_luks_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || (data == NULL && len > 0U)) {
        return;
    }
    ctx->bit_count += (uint64_t)len * 8ULL;

    size_t offset = 0U;
    if (ctx->buf_len > 0U) {
        size_t take = 64U - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64U) {
            sha256_transform(ctx->state, ctx->buffer);
            ctx->buf_len = 0U;
        }
    }

    while (len - offset >= 64U) {
        sha256_transform(ctx->state, data + offset);
        offset += 64U;
    }

    if (offset < len) {
        ctx->buf_len = len - offset;
        memcpy(ctx->buffer, data + offset, ctx->buf_len);
    }
}

void kira_luks_sha256_final(kira_luks_sha256_ctx_t *ctx, uint8_t digest[KIRA_LUKS2_SHA256_LEN]) {
    if (ctx == NULL || digest == NULL) {
        return;
    }
    uint64_t total_bits = ctx->bit_count;

    ctx->buffer[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buffer + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha256_transform(ctx->state, ctx->buffer);
        ctx->buf_len = 0U;
    }
    memset(ctx->buffer + ctx->buf_len, 0, 56U - ctx->buf_len);
    write_be64(ctx->buffer + 56U, total_bits);
    sha256_transform(ctx->state, ctx->buffer);

    for (size_t i = 0U; i < 8U; i++) {
        write_be32(digest + i * 4U, ctx->state[i]);
    }

    kira_luks_memzero(ctx, sizeof(*ctx));
}

void kira_luks_sha256(const uint8_t *data, size_t len, uint8_t digest[KIRA_LUKS2_SHA256_LEN]) {
    kira_luks_sha256_ctx_t ctx;
    kira_luks_sha256_init(&ctx);
    kira_luks_sha256_update(&ctx, data, len);
    kira_luks_sha256_final(&ctx, digest);
}

static void sha256_update_zeros(kira_luks_sha256_ctx_t *ctx, size_t zero_count) {
    static const uint8_t k_zeros[256] = { 0 };
    while (zero_count > 0U) {
        size_t chunk = (zero_count > sizeof(k_zeros)) ? sizeof(k_zeros) : zero_count;
        kira_luks_sha256_update(ctx, k_zeros, chunk);
        zero_count -= chunk;
    }
}

/* -------------------------------------------------------------------------- */
/* PBKDF2-HMAC-SHA256 & Keyslot Bounds Validation                             */
/* -------------------------------------------------------------------------- */

static void hmac_sha256_init_pads(const uint8_t *key,
                                  size_t key_len,
                                  uint8_t ipad[64],
                                  uint8_t opad[64]) {
    uint8_t key_block[64];
    memset(key_block, 0, sizeof(key_block));

    if (key_len > sizeof(key_block)) {
        kira_luks_sha256(key, key_len, key_block);
    } else if (key_len > 0U) {
        memcpy(key_block, key, key_len);
    }

    for (size_t i = 0U; i < sizeof(key_block); i++) {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(key_block[i] ^ 0x5CU);
    }

    kira_luks_memzero(key_block, sizeof(key_block));
}

static void hmac_sha256_with_pads(const uint8_t ipad[64],
                                  const uint8_t opad[64],
                                  const uint8_t *msg1,
                                  size_t msg1_len,
                                  const uint8_t *msg2,
                                  size_t msg2_len,
                                  uint8_t out_mac[KIRA_LUKS2_SHA256_LEN]) {
    kira_luks_sha256_ctx_t ctx;
    uint8_t inner_digest[KIRA_LUKS2_SHA256_LEN];

    kira_luks_sha256_init(&ctx);
    kira_luks_sha256_update(&ctx, ipad, 64U);
    if (msg1 != NULL && msg1_len > 0U) {
        kira_luks_sha256_update(&ctx, msg1, msg1_len);
    }
    if (msg2 != NULL && msg2_len > 0U) {
        kira_luks_sha256_update(&ctx, msg2, msg2_len);
    }
    kira_luks_sha256_final(&ctx, inner_digest);

    kira_luks_sha256_init(&ctx);
    kira_luks_sha256_update(&ctx, opad, 64U);
    kira_luks_sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    kira_luks_sha256_final(&ctx, out_mac);

    kira_luks_memzero(inner_digest, sizeof(inner_digest));
}

int kira_luks_pbkdf2_sha256(const uint8_t *passphrase,
                            size_t pass_len,
                            const uint8_t *salt,
                            size_t salt_len,
                            uint32_t iterations,
                            uint8_t *out_key,
                            size_t key_len) {
    if (passphrase == NULL || pass_len == 0U) {
        return KIRA_LUKS_ERR_ARGS;
    }
    if (salt == NULL || salt_len == 0U || is_all_zero(salt, salt_len)) {
        return KIRA_LUKS_ERR_SALT;
    }
    if (iterations == 0U) {
        return KIRA_LUKS_ERR_ITERATIONS;
    }
    if (out_key == NULL || key_len == 0U || key_len > KIRA_LUKS2_MAX_KEY_SIZE) {
        return KIRA_LUKS_ERR_KEY_SIZE;
    }

    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t u[KIRA_LUKS2_SHA256_LEN];
    uint8_t t[KIRA_LUKS2_SHA256_LEN];
    uint8_t be_block[4];

    hmac_sha256_init_pads(passphrase, pass_len, ipad, opad);

    size_t produced = 0U;
    uint32_t block_idx = 1U;
    while (produced < key_len) {
        write_be32(be_block, block_idx);
        hmac_sha256_with_pads(ipad, opad, salt, salt_len, be_block, sizeof(be_block), u);
        memcpy(t, u, sizeof(t));

        for (uint32_t iter = 1U; iter < iterations; iter++) {
            hmac_sha256_with_pads(ipad, opad, u, sizeof(u), NULL, 0U, u);
            for (size_t j = 0U; j < sizeof(t); j++) {
                t[j] ^= u[j];
            }
        }

        size_t take = key_len - produced;
        if (take > sizeof(t)) {
            take = sizeof(t);
        }
        memcpy(out_key + produced, t, take);
        produced += take;
        block_idx++;
    }

    kira_luks_memzero(ipad, sizeof(ipad));
    kira_luks_memzero(opad, sizeof(opad));
    kira_luks_memzero(u, sizeof(u));
    kira_luks_memzero(t, sizeof(t));
    kira_luks_memzero(be_block, sizeof(be_block));

    return KIRA_LUKS_OK;
}

int kira_luks_validate_keyslot(const kira_luks_keyslot_t *slot,
                               uint64_t hdr_size,
                               uint64_t device_size) {
    if (slot == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    if (!kira_luks_is_valid_hdr_size(hdr_size)) {
        return KIRA_LUKS_ERR_HDR_SIZE;
    }
    if (slot->key_size == 0U || slot->key_size > KIRA_LUKS2_MAX_KEY_SIZE) {
        return KIRA_LUKS_ERR_KEY_SIZE;
    }
    if (slot->kdf_iterations == 0U) {
        return KIRA_LUKS_ERR_ITERATIONS;
    }
    if (slot->salt_len == 0U ||
        slot->salt_len > KIRA_LUKS2_SALT_SIZE ||
        is_all_zero(slot->salt, slot->salt_len)) {
        return KIRA_LUKS_ERR_SALT;
    }

    /* Keyslot area must begin at or after primary + secondary header areas */
    uint64_t min_offset = hdr_size * 2ULL;
    if (slot->area_size == 0ULL ||
        slot->area_offset < min_offset ||
        slot->area_size < (uint64_t)slot->key_size) {
        return KIRA_LUKS_ERR_KEYSLOT_BOUNDS;
    }

    /* Overflow-safe check on area_offset + area_size */
    if (slot->area_size > UINT64_MAX - slot->area_offset) {
        return KIRA_LUKS_ERR_KEYSLOT_BOUNDS;
    }
    uint64_t area_end = slot->area_offset + slot->area_size;
    if (device_size < min_offset || area_end > device_size) {
        return KIRA_LUKS_ERR_KEYSLOT_BOUNDS;
    }

    return KIRA_LUKS_OK;
}

/* -------------------------------------------------------------------------- */
/* Validation Helpers                                                         */
/* -------------------------------------------------------------------------- */

bool kira_luks_is_valid_hdr_size(uint64_t hdr_size) {
    if (hdr_size < KIRA_LUKS2_HDR_SIZE_MIN || hdr_size > KIRA_LUKS2_HDR_SIZE_MAX) {
        return false;
    }
    return (hdr_size & (hdr_size - 1ULL)) == 0ULL;
}

bool kira_luks_is_valid_uuid(const char *uuid) {
    if (uuid == NULL) {
        return false;
    }
    size_t len = 0U;
    while (len <= KIRA_LUKS2_UUID_STR_LEN && uuid[len] != '\0') {
        len++;
    }
    if (len != KIRA_LUKS2_UUID_STR_LEN) {
        return false;
    }
    for (size_t i = 0U; i < KIRA_LUKS2_UUID_STR_LEN; i++) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (uuid[i] != '-') {
                return false;
            }
        } else {
            if (!is_hex_digit(uuid[i])) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Validate a fixed-size NUL-terminated ASCII string field in the binary header:
 *   - Must contain a NUL terminator within field_len bytes
 *   - Every character before the first NUL must be printable ASCII (0x20..0x7E)
 *   - Every byte after the first NUL must be 0x00 (zero-padded)
 */
static bool validate_and_copy_ascii_field(const uint8_t *raw,
                                          size_t field_len,
                                          char *dst) {
    size_t nul_pos = field_len;
    for (size_t i = 0U; i < field_len; i++) {
        if (raw[i] == 0U) {
            nul_pos = i;
            break;
        }
        if (raw[i] < 0x20U || raw[i] > 0x7EU) {
            return false;
        }
    }
    if (nul_pos == field_len) {
        return false; /* Missing NUL terminator */
    }
    for (size_t i = nul_pos; i < field_len; i++) {
        if (raw[i] != 0U) {
            return false; /* Non-zero trailing garbage after NUL */
        }
    }
    memcpy(dst, raw, field_len);
    return true;
}

static bool validate_input_cstr(const char *s, size_t field_len) {
    size_t len = 0U;
    while (len < field_len && s[len] != '\0') {
        unsigned char ch = (unsigned char)s[len];
        if (ch < 0x20U || ch > 0x7EU) {
            return false;
        }
        len++;
    }
    return len < field_len; /* Must leave room for NUL terminator */
}

static bool is_valid_offset_for_role(kira_luks_role_t role, uint64_t hdr_offset, uint64_t hdr_size) {
    if (role == KIRA_LUKS_ROLE_PRIMARY) {
        return hdr_offset == 0ULL;
    }
    if (role == KIRA_LUKS_ROLE_SECONDARY) {
        if (hdr_offset < hdr_size || hdr_offset > KIRA_LUKS2_HDR_SIZE_MAX) {
            return false;
        }
        return (hdr_offset & (hdr_offset - 1ULL)) == 0ULL;
    }
    return false;
}

/* -------------------------------------------------------------------------- */
/* Public API Implementation                                                  */
/* -------------------------------------------------------------------------- */

void kira_luks_header_init_defaults(kira_luks_header_t *hdr) {
    if (hdr == NULL) {
        return;
    }
    memset(hdr, 0, sizeof(*hdr));
    hdr->role = KIRA_LUKS_ROLE_PRIMARY;
    memcpy(hdr->magic, k_magic_primary, KIRA_LUKS2_MAGIC_LEN);
    hdr->version = KIRA_LUKS2_VERSION;
    hdr->hdr_size = KIRA_LUKS2_HDR_SIZE_MIN;
    hdr->seqid = 1ULL;
    memcpy(hdr->csum_alg, "sha256", 7U);
    hdr->hdr_offset = 0ULL;
}

int kira_luks_compute_checksum(const uint8_t *buf,
                               size_t len,
                               uint8_t out_digest[KIRA_LUKS2_SHA256_LEN]) {
    if (buf == NULL || out_digest == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    if (len < KIRA_LUKS2_HDR_BIN_SIZE) {
        return KIRA_LUKS_ERR_TRUNCATED;
    }

    kira_luks_sha256_ctx_t ctx;
    kira_luks_sha256_init(&ctx);

    /* Hash bytes [0x000 .. 0x1BF] (before csum) */
    kira_luks_sha256_update(&ctx, buf, KIRA_LUKS2_OFF_CSUM);
    /* Treat 64-byte csum field [0x1C0 .. 0x1FF] as all zeros */
    sha256_update_zeros(&ctx, KIRA_LUKS2_CSUM_SIZE);
    /* Hash remaining bytes [0x200 .. len - 1] (padding + optional JSON area) */
    kira_luks_sha256_update(&ctx,
                            buf + KIRA_LUKS2_OFF_PAD2,
                            len - KIRA_LUKS2_OFF_PAD2);

    kira_luks_sha256_final(&ctx, out_digest);
    return KIRA_LUKS_OK;
}

int kira_luks_build_header(const kira_luks_header_t *spec,
                           uint8_t out_hdr[KIRA_LUKS2_HDR_BIN_SIZE],
                           const uint8_t *json_area,
                           size_t json_len) {
    if (spec == NULL || out_hdr == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    if (json_area == NULL && json_len > 0U) {
        return KIRA_LUKS_ERR_ARGS;
    }

    const uint8_t *magic = NULL;
    kira_luks_role_t role = spec->role;
    if (role == KIRA_LUKS_ROLE_PRIMARY) {
        magic = k_magic_primary;
    } else if (role == KIRA_LUKS_ROLE_SECONDARY) {
        magic = k_magic_secondary;
    } else {
        return KIRA_LUKS_ERR_MAGIC;
    }

    if (spec->version != KIRA_LUKS2_VERSION) {
        return KIRA_LUKS_ERR_VERSION;
    }
    if (!kira_luks_is_valid_hdr_size(spec->hdr_size)) {
        return KIRA_LUKS_ERR_HDR_SIZE;
    }
    if (spec->seqid == 0ULL) {
        return KIRA_LUKS_ERR_SEQID;
    }
    if (!is_valid_offset_for_role(role, spec->hdr_offset, spec->hdr_size)) {
        return KIRA_LUKS_ERR_OFFSET;
    }
    if (!validate_input_cstr(spec->label, KIRA_LUKS2_LABEL_SIZE) ||
        !validate_input_cstr(spec->csum_alg, KIRA_LUKS2_CSUM_ALG_SIZE) ||
        !validate_input_cstr(spec->subsystem, KIRA_LUKS2_SUBSYSTEM_SIZE)) {
        return KIRA_LUKS_ERR_STRING;
    }
    if (strcmp(spec->csum_alg, "sha256") != 0) {
        return KIRA_LUKS_ERR_UNSUPPORTED_ALG;
    }
    if (is_all_zero(spec->salt, KIRA_LUKS2_SALT_SIZE)) {
        return KIRA_LUKS_ERR_SALT;
    }
    if (!kira_luks_is_valid_uuid(spec->uuid)) {
        return KIRA_LUKS_ERR_UUID;
    }

    uint64_t json_cap = spec->hdr_size - KIRA_LUKS2_HDR_BIN_SIZE;
    if (json_area != NULL && (uint64_t)json_len > json_cap) {
        return KIRA_LUKS_ERR_BUFFER_SMALL;
    }

    /* Zero the entire 4096-byte binary header (ensuring all padding is zero) */
    memset(out_hdr, 0, KIRA_LUKS2_HDR_BIN_SIZE);

    memcpy(out_hdr + KIRA_LUKS2_OFF_MAGIC, magic, KIRA_LUKS2_MAGIC_LEN);
    write_be16(out_hdr + KIRA_LUKS2_OFF_VERSION, spec->version);
    write_be64(out_hdr + KIRA_LUKS2_OFF_HDR_SIZE, spec->hdr_size);
    write_be64(out_hdr + KIRA_LUKS2_OFF_SEQID, spec->seqid);

    size_t label_len = strlen(spec->label);
    memcpy(out_hdr + KIRA_LUKS2_OFF_LABEL, spec->label, label_len);

    size_t alg_len = strlen(spec->csum_alg);
    memcpy(out_hdr + KIRA_LUKS2_OFF_CSUM_ALG, spec->csum_alg, alg_len);

    memcpy(out_hdr + KIRA_LUKS2_OFF_SALT, spec->salt, KIRA_LUKS2_SALT_SIZE);
    memcpy(out_hdr + KIRA_LUKS2_OFF_UUID, spec->uuid, KIRA_LUKS2_UUID_STR_LEN);

    size_t sub_len = strlen(spec->subsystem);
    memcpy(out_hdr + KIRA_LUKS2_OFF_SUBSYSTEM, spec->subsystem, sub_len);

    write_be64(out_hdr + KIRA_LUKS2_OFF_HDR_OFFSET, spec->hdr_offset);

    /* Compute SHA-256 over binary header (csum currently zeroed) + optional JSON area */
    kira_luks_sha256_ctx_t ctx;
    kira_luks_sha256_init(&ctx);
    kira_luks_sha256_update(&ctx, out_hdr, KIRA_LUKS2_HDR_BIN_SIZE);
    if (json_area != NULL) {
        if (json_len > 0U) {
            kira_luks_sha256_update(&ctx, json_area, json_len);
        }
        size_t pad_json = (size_t)(json_cap - (uint64_t)json_len);
        if (pad_json > 0U) {
            sha256_update_zeros(&ctx, pad_json);
        }
    }

    uint8_t digest[KIRA_LUKS2_SHA256_LEN];
    kira_luks_sha256_final(&ctx, digest);
    memcpy(out_hdr + KIRA_LUKS2_OFF_CSUM, digest, KIRA_LUKS2_SHA256_LEN);
    kira_luks_memzero(digest, sizeof(digest));

    return KIRA_LUKS_OK;
}

int kira_luks_build_area(const kira_luks_header_t *spec,
                         const char *json_str,
                         uint8_t *out_area,
                         size_t out_cap) {
    if (spec == NULL || out_area == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    if (!kira_luks_is_valid_hdr_size(spec->hdr_size)) {
        return KIRA_LUKS_ERR_HDR_SIZE;
    }
    if ((uint64_t)out_cap < spec->hdr_size) {
        return KIRA_LUKS_ERR_BUFFER_SMALL;
    }

    const char *json = (json_str != NULL) ? json_str : "{}";
    size_t json_len = strlen(json);
    size_t json_cap = (size_t)(spec->hdr_size - KIRA_LUKS2_HDR_BIN_SIZE);
    if (json_len >= json_cap) {
        /* LUKS2 JSON area must be NUL-terminated */
        return KIRA_LUKS_ERR_BUFFER_SMALL;
    }

    memset(out_area + KIRA_LUKS2_HDR_BIN_SIZE, 0, json_cap);
    memcpy(out_area + KIRA_LUKS2_HDR_BIN_SIZE, json, json_len);

    return kira_luks_build_header(spec,
                                  out_area,
                                  out_area + KIRA_LUKS2_HDR_BIN_SIZE,
                                  json_cap);
}

int kira_luks_parse_header(const uint8_t *buf, size_t len, kira_luks_header_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_LUKS2_HDR_BIN_SIZE) {
        return KIRA_LUKS_ERR_TRUNCATED;
    }

    /* 1. Verify magic bytes and identify header role */
    if (memcmp(buf + KIRA_LUKS2_OFF_MAGIC, k_magic_primary, KIRA_LUKS2_MAGIC_LEN) == 0) {
        out->role = KIRA_LUKS_ROLE_PRIMARY;
    } else if (memcmp(buf + KIRA_LUKS2_OFF_MAGIC, k_magic_secondary, KIRA_LUKS2_MAGIC_LEN) == 0) {
        out->role = KIRA_LUKS_ROLE_SECONDARY;
    } else {
        return KIRA_LUKS_ERR_MAGIC;
    }
    memcpy(out->magic, buf + KIRA_LUKS2_OFF_MAGIC, KIRA_LUKS2_MAGIC_LEN);

    /* 2. Verify version == 2 */
    out->version = read_be16(buf + KIRA_LUKS2_OFF_VERSION);
    if (out->version != KIRA_LUKS2_VERSION) {
        return KIRA_LUKS_ERR_VERSION;
    }

    /* 3. Verify hdr_size is a valid LUKS2 power-of-two size */
    out->hdr_size = read_be64(buf + KIRA_LUKS2_OFF_HDR_SIZE);
    if (!kira_luks_is_valid_hdr_size(out->hdr_size)) {
        return KIRA_LUKS_ERR_HDR_SIZE;
    }

    /* If caller passed more than 4096 bytes, expect a full hdr_size area */
    size_t hash_len = KIRA_LUKS2_HDR_BIN_SIZE;
    if (len > KIRA_LUKS2_HDR_BIN_SIZE) {
        if ((uint64_t)len < out->hdr_size) {
            return KIRA_LUKS_ERR_TRUNCATED;
        }
        hash_len = (size_t)out->hdr_size;
    }

    /* 4. Verify sequence ID >= 1 */
    out->seqid = read_be64(buf + KIRA_LUKS2_OFF_SEQID);
    if (out->seqid == 0ULL) {
        return KIRA_LUKS_ERR_SEQID;
    }

    /* 5. Validate and copy NUL-terminated ASCII fields */
    if (!validate_and_copy_ascii_field(buf + KIRA_LUKS2_OFF_LABEL,
                                       KIRA_LUKS2_LABEL_SIZE,
                                       out->label)) {
        return KIRA_LUKS_ERR_STRING;
    }
    if (!validate_and_copy_ascii_field(buf + KIRA_LUKS2_OFF_CSUM_ALG,
                                       KIRA_LUKS2_CSUM_ALG_SIZE,
                                       out->csum_alg)) {
        return KIRA_LUKS_ERR_STRING;
    }
    if (strcmp(out->csum_alg, "sha256") != 0) {
        return KIRA_LUKS_ERR_UNSUPPORTED_ALG;
    }

    memcpy(out->salt, buf + KIRA_LUKS2_OFF_SALT, KIRA_LUKS2_SALT_SIZE);
    if (is_all_zero(out->salt, KIRA_LUKS2_SALT_SIZE)) {
        kira_luks_memzero(out, sizeof(*out));
        return KIRA_LUKS_ERR_SALT;
    }

    if (!validate_and_copy_ascii_field(buf + KIRA_LUKS2_OFF_UUID,
                                       KIRA_LUKS2_UUID_SIZE,
                                       out->uuid)) {
        return KIRA_LUKS_ERR_UUID;
    }
    if (!kira_luks_is_valid_uuid(out->uuid)) {
        return KIRA_LUKS_ERR_UUID;
    }

    if (!validate_and_copy_ascii_field(buf + KIRA_LUKS2_OFF_SUBSYSTEM,
                                       KIRA_LUKS2_SUBSYSTEM_SIZE,
                                       out->subsystem)) {
        return KIRA_LUKS_ERR_STRING;
    }

    /* 6. Validate hdr_offset against header role */
    out->hdr_offset = read_be64(buf + KIRA_LUKS2_OFF_HDR_OFFSET);
    if (!is_valid_offset_for_role(out->role, out->hdr_offset, out->hdr_size)) {
        return KIRA_LUKS_ERR_OFFSET;
    }

    /* 7. Verify all reserved padding areas are strictly zero */
    if (!is_all_zero(buf + KIRA_LUKS2_OFF_PAD1, KIRA_LUKS2_PAD1_LEN)) {
        return KIRA_LUKS_ERR_PADDING;
    }
    memcpy(out->csum, buf + KIRA_LUKS2_OFF_CSUM, KIRA_LUKS2_CSUM_SIZE);
    if (!is_all_zero(out->csum + KIRA_LUKS2_SHA256_LEN,
                     KIRA_LUKS2_CSUM_SIZE - KIRA_LUKS2_SHA256_LEN)) {
        return KIRA_LUKS_ERR_PADDING;
    }
    if (!is_all_zero(buf + KIRA_LUKS2_OFF_PAD2, KIRA_LUKS2_PAD2_LEN)) {
        return KIRA_LUKS_ERR_PADDING;
    }

    /* 8. Verify embedded SHA-256 checksum in constant time */
    uint8_t computed[KIRA_LUKS2_SHA256_LEN];
    int crc = kira_luks_compute_checksum(buf, hash_len, computed);
    if (crc != KIRA_LUKS_OK) {
        kira_luks_memzero(computed, sizeof(computed));
        return crc;
    }
    int cmp = ct_memcmp(computed, out->csum, KIRA_LUKS2_SHA256_LEN);
    kira_luks_memzero(computed, sizeof(computed));
    if (cmp != 0) {
        return KIRA_LUKS_ERR_CHECKSUM;
    }

    out->checksum_verified = true;
    out->hashed_bytes = hash_len;
    return KIRA_LUKS_OK;
}

int kira_luks_inspect_pair(const uint8_t *primary_buf,
                           size_t primary_len,
                           const uint8_t *secondary_buf,
                           size_t secondary_len,
                           kira_luks_pair_report_t *report) {
    if (report == NULL) {
        return KIRA_LUKS_ERR_ARGS;
    }
    memset(report, 0, sizeof(*report));

    report->primary_rc = (primary_buf != NULL)
        ? kira_luks_parse_header(primary_buf, primary_len, &report->primary)
        : KIRA_LUKS_ERR_ARGS;
    if (report->primary_rc == KIRA_LUKS_OK && report->primary.role != KIRA_LUKS_ROLE_PRIMARY) {
        report->primary_rc = KIRA_LUKS_ERR_MAGIC;
    }

    report->secondary_rc = (secondary_buf != NULL)
        ? kira_luks_parse_header(secondary_buf, secondary_len, &report->secondary)
        : KIRA_LUKS_ERR_ARGS;
    if (report->secondary_rc == KIRA_LUKS_OK && report->secondary.role != KIRA_LUKS_ROLE_SECONDARY) {
        report->secondary_rc = KIRA_LUKS_ERR_MAGIC;
    }

    bool p_ok = (report->primary_rc == KIRA_LUKS_OK);
    bool s_ok = (report->secondary_rc == KIRA_LUKS_OK);

    if (p_ok && s_ok) {
        report->status = KIRA_LUKS_PAIR_BOTH_VALID;
        report->uuid_match = (strcmp(report->primary.uuid, report->secondary.uuid) == 0);
        report->seqid_match = (report->primary.seqid == report->secondary.seqid);
        if (!report->uuid_match) {
            return KIRA_LUKS_ERR_UUID_MISMATCH;
        }
        report->active_role = (report->secondary.seqid > report->primary.seqid)
            ? KIRA_LUKS_ROLE_SECONDARY
            : KIRA_LUKS_ROLE_PRIMARY;
        return KIRA_LUKS_OK;
    }
    if (p_ok) {
        report->status = KIRA_LUKS_PAIR_PRIMARY_ONLY;
        report->active_role = KIRA_LUKS_ROLE_PRIMARY;
        return KIRA_LUKS_OK;
    }
    if (s_ok) {
        report->status = KIRA_LUKS_PAIR_SECONDARY_ONLY;
        report->active_role = KIRA_LUKS_ROLE_SECONDARY;
        return KIRA_LUKS_OK;
    }

    report->status = KIRA_LUKS_PAIR_NONE_VALID;
    report->active_role = KIRA_LUKS_ROLE_UNKNOWN;
    return KIRA_LUKS_ERR_NO_VALID_HDR;
}

int kira_luks_format_summary(const kira_luks_header_t *hdr, char *out, size_t out_cap) {
    if (hdr == NULL || out == NULL || out_cap == 0U) {
        return KIRA_LUKS_ERR_ARGS;
    }

    const char *role_str = "unknown";
    if (hdr->role == KIRA_LUKS_ROLE_PRIMARY) {
        role_str = "primary";
    } else if (hdr->role == KIRA_LUKS_ROLE_SECONDARY) {
        role_str = "secondary";
    }

    char csum_hex[KIRA_LUKS2_SHA256_LEN * 2U + 1U];
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0U; i < KIRA_LUKS2_SHA256_LEN; i++) {
        csum_hex[i * 2U]      = k_hex[(hdr->csum[i] >> 4U) & 0x0FU];
        csum_hex[i * 2U + 1U] = k_hex[hdr->csum[i] & 0x0FU];
    }
    csum_hex[KIRA_LUKS2_SHA256_LEN * 2U] = '\0';

    int written = snprintf(
        out, out_cap,
        "LUKS%u (%s) | uuid=%s | label=%s | subsystem=%s | hdr_size=%llu | offset=%llu | seqid=%llu | alg=%s | csum=%s | verified=%s",
        (unsigned)hdr->version,
        role_str,
        hdr->uuid,
        hdr->label[0] ? hdr->label : "(none)",
        hdr->subsystem[0] ? hdr->subsystem : "(none)",
        (unsigned long long)hdr->hdr_size,
        (unsigned long long)hdr->hdr_offset,
        (unsigned long long)hdr->seqid,
        hdr->csum_alg,
        csum_hex,
        hdr->checksum_verified ? "yes" : "no");

    if (written < 0 || (size_t)written >= out_cap) {
        return KIRA_LUKS_ERR_BUFFER_SMALL;
    }
    return KIRA_LUKS_OK;
}

const char *kira_luks_strerror(int rc) {
    switch (rc) {
        case KIRA_LUKS_OK:                  return "ok";
        case KIRA_LUKS_ERR_ARGS:            return "invalid arguments";
        case KIRA_LUKS_ERR_TRUNCATED:       return "truncated header buffer";
        case KIRA_LUKS_ERR_MAGIC:           return "invalid LUKS2 magic bytes";
        case KIRA_LUKS_ERR_VERSION:         return "unsupported LUKS version";
        case KIRA_LUKS_ERR_HDR_SIZE:        return "invalid LUKS2 hdr_size";
        case KIRA_LUKS_ERR_SEQID:           return "invalid sequence id";
        case KIRA_LUKS_ERR_OFFSET:          return "invalid hdr_offset for header role";
        case KIRA_LUKS_ERR_STRING:          return "malformed ASCII header field";
        case KIRA_LUKS_ERR_UUID:            return "invalid UUID format";
        case KIRA_LUKS_ERR_UNSUPPORTED_ALG: return "unsupported checksum algorithm";
        case KIRA_LUKS_ERR_PADDING:         return "non-zero reserved padding bytes";
        case KIRA_LUKS_ERR_CHECKSUM:        return "SHA-256 header checksum mismatch";
        case KIRA_LUKS_ERR_BUFFER_SMALL:    return "output buffer too small";
        case KIRA_LUKS_ERR_UUID_MISMATCH:   return "primary/secondary UUID mismatch";
        case KIRA_LUKS_ERR_NO_VALID_HDR:    return "no valid LUKS2 header found";
        case KIRA_LUKS_ERR_SALT:            return "invalid or all-zero salt";
        case KIRA_LUKS_ERR_KEY_SIZE:        return "invalid key length";
        case KIRA_LUKS_ERR_ITERATIONS:      return "invalid KDF iteration count";
        case KIRA_LUKS_ERR_KEYSLOT_BOUNDS:  return "keyslot area out of bounds or overflow";
        default:                            return "unknown error";
    }
}

/* -------------------------------------------------------------------------- */
/* Ephemeral Swap Cipher Gate & Key Zeroization (RFC-W23-T1 N22 Part 2)       */
/* -------------------------------------------------------------------------- */

int kira_luks_validate_ephemeral_swap(const char *cipher,
                                      uint32_t key_bits,
                                      int allow_unauth_s4) {
    if (cipher == NULL) {
        return -1;
    }
    if (strcmp(cipher, "aes-xts-plain64") != 0) {
        return -1;
    }
    if (key_bits != 256U) {
        return -1;
    }
    if (allow_unauth_s4 != 0) {
        return -1;
    }
    return 0;
}

void kira_luks_wipe_ephemeral_key(void *key, size_t len) {
    if (key == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)key;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}
