#include "kira_dmverity.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal FIPS 180-4 SHA-256 (static, prefixed kira_dmv_sha256_)
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buffer[64];
    size_t   buflen;
} kira_dmv_sha256_ctx_t;

static const uint32_t kira_dmv_sha256_k[64] = {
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

static inline uint32_t kira_dmv_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t kira_dmv_be32_load(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void kira_dmv_be32_store(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8)  & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void kira_dmv_sha256_transform(kira_dmv_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = kira_dmv_be32_load(block + i * 4);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = kira_dmv_rotr32(w[i - 15], 7) ^
                      kira_dmv_rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = kira_dmv_rotr32(w[i - 2], 17) ^
                      kira_dmv_rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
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

    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = kira_dmv_rotr32(e, 6) ^
                      kira_dmv_rotr32(e, 11) ^
                      kira_dmv_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + kira_dmv_sha256_k[i] + w[i];
        uint32_t s0 = kira_dmv_rotr32(a, 2) ^
                      kira_dmv_rotr32(a, 13) ^
                      kira_dmv_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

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

static void kira_dmv_sha256_init(kira_dmv_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

static void kira_dmv_sha256_update(kira_dmv_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return;
    }
    ctx->bitcount += (uint64_t)len * 8U;

    size_t offset = 0;
    if (ctx->buflen > 0) {
        size_t need = 64U - ctx->buflen;
        if (len < need) {
            memcpy(ctx->buffer + ctx->buflen, data, len);
            ctx->buflen += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buflen, data, need);
        kira_dmv_sha256_transform(ctx, ctx->buffer);
        ctx->buflen = 0;
        offset = need;
    }

    while (len - offset >= 64U) {
        kira_dmv_sha256_transform(ctx, data + offset);
        offset += 64U;
    }

    if (offset < len) {
        ctx->buflen = len - offset;
        memcpy(ctx->buffer, data + offset, ctx->buflen);
    }
}

static void kira_dmv_sha256_final(kira_dmv_sha256_ctx_t *ctx, uint8_t out[KIRA_DMV_DIGEST_SIZE]) {
    ctx->buffer[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        memset(ctx->buffer + ctx->buflen, 0, 64U - ctx->buflen);
        kira_dmv_sha256_transform(ctx, ctx->buffer);
        ctx->buflen = 0;
    }
    memset(ctx->buffer + ctx->buflen, 0, 56U - ctx->buflen);

    uint64_t bits = ctx->bitcount;
    for (int i = 7; i >= 0; --i) {
        ctx->buffer[56 + (7 - i)] = (uint8_t)((bits >> (i * 8)) & 0xffU);
    }
    kira_dmv_sha256_transform(ctx, ctx->buffer);

    for (size_t i = 0; i < 8; ++i) {
        kira_dmv_be32_store(out + i * 4, ctx->state[i]);
    }
}

/* =========================================================================
 * Little-endian & constant-time helpers
 * ========================================================================= */

static inline uint16_t kira_dmv_le16_load(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void kira_dmv_le16_store(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static inline uint32_t kira_dmv_le32_load(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void kira_dmv_le32_store(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8)  & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline uint64_t kira_dmv_le64_load(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline void kira_dmv_le64_store(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8)  & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
    p[4] = (uint8_t)((v >> 32) & 0xffU);
    p[5] = (uint8_t)((v >> 40) & 0xffU);
    p[6] = (uint8_t)((v >> 48) & 0xffU);
    p[7] = (uint8_t)((v >> 56) & 0xffU);
}

static int kira_dmv_is_valid_block_size(uint32_t bs) {
    if (bs < KIRA_DMV_MIN_BLOCK_SIZE || bs > KIRA_DMV_MAX_BLOCK_SIZE) {
        return 0;
    }
    return (bs & (bs - 1U)) == 0U;
}

static int kira_dmv_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int kira_dmv_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

static const uint8_t kira_dmv_magic[8] = {
    'v', 'e', 'r', 'i', 't', 'y', '\0', '\0'
};

/* =========================================================================
 * Superblock API
 * ========================================================================= */

kira_dmv_status_t kira_dmv_superblock_init(
    kira_dmv_superblock_t *sb,
    const uint8_t uuid[KIRA_DMV_UUID_SIZE],
    uint32_t data_block_size,
    uint32_t hash_block_size,
    uint64_t data_blocks,
    const uint8_t *salt,
    uint16_t salt_size)
{
    if (!sb) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (salt_size > KIRA_DMV_MAX_SALT_SIZE) {
        return KIRA_DMV_ERR_BAD_SALT;
    }
    if (salt_size > 0 && !salt) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    memset(sb, 0, sizeof(*sb));
    memcpy(sb->signature, kira_dmv_magic, sizeof(kira_dmv_magic));
    sb->version = KIRA_DMV_VERSION_1;
    sb->hash_type = KIRA_DMV_HASH_TYPE_NORMAL;
    if (uuid) {
        memcpy(sb->uuid, uuid, KIRA_DMV_UUID_SIZE);
    }
    memcpy(sb->algorithm, "sha256", 6);
    sb->data_block_size = data_block_size;
    sb->hash_block_size = hash_block_size;
    sb->data_blocks = data_blocks;
    sb->salt_size = salt_size;
    if (salt_size > 0) {
        memcpy(sb->salt, salt, salt_size);
    }

    return kira_dmv_superblock_validate(sb);
}

kira_dmv_status_t kira_dmv_superblock_validate(const kira_dmv_superblock_t *sb) {
    if (!sb) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (memcmp(sb->signature, kira_dmv_magic, sizeof(kira_dmv_magic)) != 0) {
        return KIRA_DMV_ERR_BAD_MAGIC;
    }
    if (sb->version != KIRA_DMV_VERSION_1) {
        return KIRA_DMV_ERR_BAD_VERSION;
    }
    if (sb->hash_type != KIRA_DMV_HASH_TYPE_NORMAL) {
        return KIRA_DMV_ERR_BAD_HASH_TYPE;
    }

    /* Verify algorithm is NUL-terminated "sha256" */
    int has_nul = 0;
    for (size_t i = 0; i < KIRA_DMV_ALGO_SIZE; ++i) {
        if (sb->algorithm[i] == '\0') {
            has_nul = 1;
            break;
        }
    }
    if (!has_nul || strcmp(sb->algorithm, "sha256") != 0) {
        return KIRA_DMV_ERR_BAD_ALGO;
    }

    if (!kira_dmv_is_valid_block_size(sb->data_block_size) ||
        !kira_dmv_is_valid_block_size(sb->hash_block_size)) {
        return KIRA_DMV_ERR_BAD_BLOCK_SIZE;
    }
    if (sb->data_blocks == 0 ||
        sb->data_blocks > UINT64_MAX / (uint64_t)sb->data_block_size) {
        return KIRA_DMV_ERR_BAD_DATA_BLOCKS;
    }
    if (sb->salt_size > KIRA_DMV_MAX_SALT_SIZE) {
        return KIRA_DMV_ERR_BAD_SALT;
    }

    /* Verify Merkle tree depth fits within KIRA_DMV_MAX_LEVELS without overflow */
    uint32_t hpb = sb->hash_block_size / KIRA_DMV_DIGEST_SIZE;
    if (hpb < 2U) {
        return KIRA_DMV_ERR_BAD_BLOCK_SIZE;
    }
    uint32_t levels = 0;
    uint64_t remaining = sb->data_blocks;
    do {
        if (levels >= KIRA_DMV_MAX_LEVELS) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        remaining = ((remaining - 1U) / (uint64_t)hpb) + 1U;
        levels++;
    } while (remaining > 1U);

    return KIRA_DMV_OK;
}

kira_dmv_status_t kira_dmv_superblock_build(
    const kira_dmv_superblock_t *sb,
    uint8_t out_buf[KIRA_DMV_SUPERBLOCK_SIZE])
{
    if (!sb || !out_buf) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    kira_dmv_status_t st = kira_dmv_superblock_validate(sb);
    if (st != KIRA_DMV_OK) {
        return st;
    }

    memset(out_buf, 0, KIRA_DMV_SUPERBLOCK_SIZE);

    /* Offset 0..7: signature */
    memcpy(out_buf + 0, sb->signature, 8);
    /* Offset 8..11: version (LE32) */
    kira_dmv_le32_store(out_buf + 8, sb->version);
    /* Offset 12..15: hash_type (LE32) */
    kira_dmv_le32_store(out_buf + 12, sb->hash_type);
    /* Offset 16..31: uuid */
    memcpy(out_buf + 16, sb->uuid, KIRA_DMV_UUID_SIZE);
    /* Offset 32..63: algorithm (NUL-padded) */
    memcpy(out_buf + 32, sb->algorithm, strlen(sb->algorithm));
    /* Offset 64..67: data_block_size (LE32) */
    kira_dmv_le32_store(out_buf + 64, sb->data_block_size);
    /* Offset 68..71: hash_block_size (LE32) */
    kira_dmv_le32_store(out_buf + 68, sb->hash_block_size);
    /* Offset 72..79: data_blocks (LE64) */
    kira_dmv_le64_store(out_buf + 72, sb->data_blocks);
    /* Offset 80..81: salt_size (LE16) */
    kira_dmv_le16_store(out_buf + 80, sb->salt_size);
    /* Offset 82..87: pad1 (zeroed) */
    /* Offset 88..343: salt[256] (zero-padded after salt_size) */
    if (sb->salt_size > 0) {
        memcpy(out_buf + 88, sb->salt, sb->salt_size);
    }
    /* Offset 344..511: pad2 (zeroed) */

    return KIRA_DMV_OK;
}

kira_dmv_status_t kira_dmv_superblock_parse(
    const uint8_t in_buf[KIRA_DMV_SUPERBLOCK_SIZE],
    kira_dmv_superblock_t *out_sb)
{
    if (!in_buf || !out_sb) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    kira_dmv_superblock_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    memcpy(tmp.signature, in_buf + 0, 8);
    tmp.version = kira_dmv_le32_load(in_buf + 8);
    tmp.hash_type = kira_dmv_le32_load(in_buf + 12);
    memcpy(tmp.uuid, in_buf + 16, KIRA_DMV_UUID_SIZE);
    memcpy(tmp.algorithm, in_buf + 32, KIRA_DMV_ALGO_SIZE);
    tmp.data_block_size = kira_dmv_le32_load(in_buf + 64);
    tmp.hash_block_size = kira_dmv_le32_load(in_buf + 68);
    tmp.data_blocks = kira_dmv_le64_load(in_buf + 72);
    tmp.salt_size = kira_dmv_le16_load(in_buf + 80);

    kira_dmv_status_t st = kira_dmv_superblock_validate(&tmp);
    if (st != KIRA_DMV_OK) {
        return st;
    }

    if (tmp.salt_size > 0) {
        memcpy(tmp.salt, in_buf + 88, tmp.salt_size);
    }

    *out_sb = tmp;
    return KIRA_DMV_OK;
}

/* =========================================================================
 * Salted SHA-256 Block Hash & Merkle Tree
 * ========================================================================= */

kira_dmv_status_t kira_dmv_hash_block(
    const kira_dmv_superblock_t *sb,
    const uint8_t *block_data,
    size_t block_len,
    uint8_t out_digest[KIRA_DMV_DIGEST_SIZE])
{
    if (!sb || !block_data || !out_digest || block_len == 0) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (sb->salt_size > KIRA_DMV_MAX_SALT_SIZE) {
        return KIRA_DMV_ERR_BAD_SALT;
    }
    if ((uint64_t)block_len > (UINT64_MAX / 8U) - (uint64_t)KIRA_DMV_MAX_SALT_SIZE) {
        return KIRA_DMV_ERR_OUT_OF_RANGE;
    }

    kira_dmv_sha256_ctx_t ctx;
    kira_dmv_sha256_init(&ctx);
    if (sb->salt_size > 0) {
        kira_dmv_sha256_update(&ctx, sb->salt, sb->salt_size);
    }
    kira_dmv_sha256_update(&ctx, block_data, block_len);
    kira_dmv_sha256_final(&ctx, out_digest);
    return KIRA_DMV_OK;
}

kira_dmv_status_t kira_dmv_tree_build(
    const kira_dmv_superblock_t *sb,
    const uint8_t *data_buf,
    size_t data_len,
    kira_dmv_tree_t *out_tree)
{
    if (!sb || !data_buf || !out_tree) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    kira_dmv_status_t st = kira_dmv_superblock_validate(sb);
    if (st != KIRA_DMV_OK) {
        return st;
    }

    /* Check data_len == data_blocks * data_block_size without overflow */
    if (sb->data_blocks > (uint64_t)(SIZE_MAX / sb->data_block_size)) {
        return KIRA_DMV_ERR_OUT_OF_RANGE;
    }
    size_t expected_data_len = (size_t)sb->data_blocks * (size_t)sb->data_block_size;
    if (data_len != expected_data_len) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    memset(out_tree, 0, sizeof(*out_tree));

    uint32_t hpb = sb->hash_block_size / KIRA_DMV_DIGEST_SIZE;
    if (hpb < 2U) {
        return KIRA_DMV_ERR_BAD_BLOCK_SIZE;
    }

    /* Compute geometry for each Merkle level from bottom (level 0) to top */
    uint32_t num_levels = 0;
    uint64_t prev_count = sb->data_blocks;
    size_t total_hash_bytes = 0;

    do {
        if (num_levels >= KIRA_DMV_MAX_LEVELS) {
            memset(out_tree, 0, sizeof(*out_tree));
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        /* Overflow-safe ceil(prev_count / hpb); prev_count >= 1 is guaranteed */
        uint64_t lvl_blocks = ((prev_count - 1U) / (uint64_t)hpb) + 1U;
        if (lvl_blocks > (uint64_t)(SIZE_MAX / sb->hash_block_size)) {
            memset(out_tree, 0, sizeof(*out_tree));
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        size_t lvl_bytes = (size_t)lvl_blocks * (size_t)sb->hash_block_size;
        if (total_hash_bytes > SIZE_MAX - lvl_bytes) {
            memset(out_tree, 0, sizeof(*out_tree));
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }

        out_tree->level_blocks[num_levels] = lvl_blocks;
        out_tree->level_offsets[num_levels] = total_hash_bytes;
        total_hash_bytes += lvl_bytes;
        num_levels++;
        prev_count = lvl_blocks;
    } while (prev_count > 1U);

    uint8_t *area = (uint8_t *)calloc(1, total_hash_bytes);
    if (!area) {
        memset(out_tree, 0, sizeof(*out_tree));
        return KIRA_DMV_ERR_NOMEM;
    }

    out_tree->num_levels = num_levels;
    out_tree->hashes_per_block = hpb;
    out_tree->hash_block_size = sb->hash_block_size;
    out_tree->hash_area = area;
    out_tree->hash_area_size = total_hash_bytes;

    /* Level 0: hash each data block into level 0 hash blocks */
    uint8_t *lvl0 = area + out_tree->level_offsets[0];
    for (uint64_t i = 0; i < sb->data_blocks; ++i) {
        uint64_t hblk = i / (uint64_t)hpb;
        uint64_t slot = i % (uint64_t)hpb;
        uint8_t *dst = lvl0 + (size_t)hblk * sb->hash_block_size + (size_t)slot * KIRA_DMV_DIGEST_SIZE;
        const uint8_t *src = data_buf + (size_t)i * sb->data_block_size;

        st = kira_dmv_hash_block(sb, src, sb->data_block_size, dst);
        if (st != KIRA_DMV_OK) {
            kira_dmv_tree_free(out_tree);
            return st;
        }
    }

    /* Upper levels: hash each block of level (lvl - 1) into level (lvl) */
    for (uint32_t lvl = 1; lvl < num_levels; ++lvl) {
        const uint8_t *prev_area = area + out_tree->level_offsets[lvl - 1];
        uint64_t prev_blocks = out_tree->level_blocks[lvl - 1];
        uint8_t *cur_area = area + out_tree->level_offsets[lvl];

        for (uint64_t i = 0; i < prev_blocks; ++i) {
            uint64_t hblk = i / (uint64_t)hpb;
            uint64_t slot = i % (uint64_t)hpb;
            uint8_t *dst = cur_area + (size_t)hblk * sb->hash_block_size + (size_t)slot * KIRA_DMV_DIGEST_SIZE;
            const uint8_t *src = prev_area + (size_t)i * sb->hash_block_size;

            st = kira_dmv_hash_block(sb, src, sb->hash_block_size, dst);
            if (st != KIRA_DMV_OK) {
                kira_dmv_tree_free(out_tree);
                return st;
            }
        }
    }

    /* Root digest = salted SHA-256 of the single top-level hash block */
    const uint8_t *top_block = area + out_tree->level_offsets[num_levels - 1];
    st = kira_dmv_hash_block(sb, top_block, sb->hash_block_size, out_tree->root_digest);
    if (st != KIRA_DMV_OK) {
        kira_dmv_tree_free(out_tree);
        return st;
    }

    return KIRA_DMV_OK;
}

void kira_dmv_tree_free(kira_dmv_tree_t *tree) {
    if (!tree) {
        return;
    }
    free(tree->hash_area);
    memset(tree, 0, sizeof(*tree));
}

kira_dmv_status_t kira_dmv_compute_root(
    const kira_dmv_superblock_t *sb,
    const uint8_t *data_buf,
    size_t data_len,
    uint8_t out_root[KIRA_DMV_DIGEST_SIZE])
{
    if (!out_root) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    kira_dmv_tree_t tree;
    kira_dmv_status_t st = kira_dmv_tree_build(sb, data_buf, data_len, &tree);
    if (st != KIRA_DMV_OK) {
        return st;
    }
    memcpy(out_root, tree.root_digest, KIRA_DMV_DIGEST_SIZE);
    kira_dmv_tree_free(&tree);
    return KIRA_DMV_OK;
}

kira_dmv_status_t kira_dmv_verify_block(
    const kira_dmv_superblock_t *sb,
    const kira_dmv_tree_t *tree,
    const uint8_t expected_root[KIRA_DMV_DIGEST_SIZE],
    uint64_t block_index,
    const uint8_t *block_data,
    size_t block_len)
{
    if (!sb || !tree || !expected_root || !block_data) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    kira_dmv_status_t st = kira_dmv_superblock_validate(sb);
    if (st != KIRA_DMV_OK) {
        return st;
    }
    if (!tree->hash_area || tree->num_levels == 0 || tree->num_levels > KIRA_DMV_MAX_LEVELS) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (tree->hash_block_size != sb->hash_block_size ||
        tree->hashes_per_block < 2U ||
        tree->hashes_per_block != sb->hash_block_size / KIRA_DMV_DIGEST_SIZE) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (tree->level_blocks[tree->num_levels - 1U] != 1U) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }
    if (block_index >= sb->data_blocks) {
        return KIRA_DMV_ERR_OUT_OF_RANGE;
    }
    if (block_len != sb->data_block_size) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    /* Reject overlapping data block buffer and Merkle hash area */
    {
        uintptr_t d_start = (uintptr_t)block_data;
        uintptr_t h_start = (uintptr_t)tree->hash_area;
        if (block_len > UINTPTR_MAX - d_start ||
            tree->hash_area_size > UINTPTR_MAX - h_start) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        uintptr_t d_end = d_start + block_len;
        uintptr_t h_end = h_start + tree->hash_area_size;
        if (d_start < h_end && h_start < d_end) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
    }

    /* Validate all Merkle level ranges fit in hash_area and do not overlap */
    size_t lvl_ends[KIRA_DMV_MAX_LEVELS];
    for (uint32_t lvl = 0; lvl < tree->num_levels; ++lvl) {
        if (tree->level_blocks[lvl] == 0U ||
            tree->level_blocks[lvl] > (uint64_t)(SIZE_MAX / tree->hash_block_size)) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        size_t lvl_bytes = (size_t)tree->level_blocks[lvl] * (size_t)tree->hash_block_size;
        if (lvl_bytes > SIZE_MAX - tree->level_offsets[lvl]) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        size_t lvl_end = tree->level_offsets[lvl] + lvl_bytes;
        if (lvl_end > tree->hash_area_size) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        for (uint32_t prev = 0; prev < lvl; ++prev) {
            if (tree->level_offsets[prev] < lvl_end &&
                tree->level_offsets[lvl] < lvl_ends[prev]) {
                return KIRA_DMV_ERR_OUT_OF_RANGE;
            }
        }
        lvl_ends[lvl] = lvl_end;
    }

    uint8_t cur_digest[KIRA_DMV_DIGEST_SIZE];
    st = kira_dmv_hash_block(sb, block_data, block_len, cur_digest);
    if (st != KIRA_DMV_OK) {
        return st;
    }

    uint64_t idx = block_index;
    uint32_t hpb = tree->hashes_per_block;

    for (uint32_t lvl = 0; lvl < tree->num_levels; ++lvl) {
        uint64_t hblk = idx / (uint64_t)hpb;
        uint64_t slot = idx % (uint64_t)hpb;

        if (hblk >= tree->level_blocks[lvl]) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        if (hblk > (uint64_t)(SIZE_MAX / tree->hash_block_size)) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        size_t rel_off = (size_t)hblk * (size_t)tree->hash_block_size;
        if (rel_off > SIZE_MAX - tree->level_offsets[lvl]) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }
        size_t blk_off = tree->level_offsets[lvl] + rel_off;
        if (tree->hash_block_size > tree->hash_area_size ||
            blk_off > tree->hash_area_size - tree->hash_block_size) {
            return KIRA_DMV_ERR_OUT_OF_RANGE;
        }

        const uint8_t *hash_blk = tree->hash_area + blk_off;
        const uint8_t *expected_slot = hash_blk + (size_t)slot * KIRA_DMV_DIGEST_SIZE;

        if (!kira_dmv_ct_equal(cur_digest, expected_slot, KIRA_DMV_DIGEST_SIZE)) {
            return KIRA_DMV_ERR_VERIFY_FAILED;
        }

        st = kira_dmv_hash_block(sb, hash_blk, tree->hash_block_size, cur_digest);
        if (st != KIRA_DMV_OK) {
            return st;
        }

        idx = hblk;
    }

    if (!kira_dmv_ct_equal(cur_digest, expected_root, KIRA_DMV_DIGEST_SIZE)) {
        return KIRA_DMV_ERR_VERIFY_FAILED;
    }

    return KIRA_DMV_OK;
}

/* =========================================================================
 * Roothash Hex Codec (matching kira_initramfs roothash= 64-hex contract)
 * ========================================================================= */

int kira_dmverity_parse_roothash_hex(const char *hex64, uint8_t out32[32]) {
    if (!hex64 || !out32) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    uint8_t tmp[KIRA_DMV_DIGEST_SIZE];
    for (size_t i = 0; i < KIRA_DMV_DIGEST_SIZE; ++i) {
        int hi = kira_dmv_hex_nibble(hex64[i * 2U]);
        if (hi < 0) {
            return KIRA_DMV_ERR_INVALID_ARG;
        }
        int lo = kira_dmv_hex_nibble(hex64[i * 2U + 1U]);
        if (lo < 0) {
            return KIRA_DMV_ERR_INVALID_ARG;
        }
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }

    /* Strictly 64 hex characters: must be NUL-terminated with no trailing junk */
    if (hex64[KIRA_DMV_ROOTHASH_HEX_LEN] != '\0') {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    memcpy(out32, tmp, KIRA_DMV_DIGEST_SIZE);
    return KIRA_DMV_OK;
}

int kira_dmverity_format_roothash_hex(const uint8_t hash32[32], char out65[65]) {
    static const char hex_digits[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };

    if (!hash32 || !out65) {
        return KIRA_DMV_ERR_INVALID_ARG;
    }

    for (size_t i = 0; i < KIRA_DMV_DIGEST_SIZE; ++i) {
        out65[i * 2U]      = hex_digits[(hash32[i] >> 4) & 0x0fU];
        out65[i * 2U + 1U] = hex_digits[hash32[i] & 0x0fU];
    }
    out65[KIRA_DMV_ROOTHASH_HEX_LEN] = '\0';
    return KIRA_DMV_OK;
}

const char *kira_dmv_status_str(kira_dmv_status_t status) {
    switch (status) {
        case KIRA_DMV_OK:                 return "OK";
        case KIRA_DMV_ERR_INVALID_ARG:    return "INVALID_ARG";
        case KIRA_DMV_ERR_BAD_MAGIC:      return "BAD_MAGIC";
        case KIRA_DMV_ERR_BAD_VERSION:    return "BAD_VERSION";
        case KIRA_DMV_ERR_BAD_HASH_TYPE:  return "BAD_HASH_TYPE";
        case KIRA_DMV_ERR_BAD_ALGO:       return "BAD_ALGO";
        case KIRA_DMV_ERR_BAD_BLOCK_SIZE: return "BAD_BLOCK_SIZE";
        case KIRA_DMV_ERR_BAD_DATA_BLOCKS:return "BAD_DATA_BLOCKS";
        case KIRA_DMV_ERR_BAD_SALT:       return "BAD_SALT";
        case KIRA_DMV_ERR_OUT_OF_RANGE:   return "OUT_OF_RANGE";
        case KIRA_DMV_ERR_VERIFY_FAILED:  return "VERIFY_FAILED";
        case KIRA_DMV_ERR_NOMEM:          return "NOMEM";
        default:                          return "UNKNOWN";
    }
}
