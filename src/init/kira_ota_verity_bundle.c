#include "kira_ota_verity_bundle.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal Utilities (constant-time compare, LE codec, SPL calendar check)
 * ========================================================================= */

static size_t kira_otab_strnlen(const char *s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

static int kira_otab_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return (int)diff;
}

static bool kira_otab_is_all_zero(const uint8_t *buf, size_t len) {
    volatile uint8_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) {
        acc = (uint8_t)(acc | buf[i]);
    }
    return acc == 0U;
}

static bool kira_otab_add_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > UINT64_MAX - a) {
        return true;
    }
    if (out) {
        *out = a + b;
    }
    return false;
}

static bool kira_otab_add_size_overflow(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) {
        return true;
    }
    if (out) {
        *out = a + b;
    }
    return false;
}

static bool kira_otab_mul_size_overflow(size_t a, size_t b, size_t *out) {
    if (a != 0U && b > SIZE_MAX / a) {
        return true;
    }
    if (out) {
        *out = a * b;
    }
    return false;
}

static void kira_otab_put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_otab_put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_otab_put_le64(uint8_t *dst, uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static uint16_t kira_otab_get_le16(const uint8_t *src) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8));
}

static uint32_t kira_otab_get_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static uint64_t kira_otab_get_le64(const uint8_t *src) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= ((uint64_t)src[i] << (i * 8U));
    }
    return v;
}

/* =========================================================================
 * Self-contained FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 * ========================================================================= */

static const uint32_t kira_otab_sha256_k[64] = {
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

static inline uint32_t kira_otab_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static void kira_otab_sha256_transform(kira_otab_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16U; ++i) {
        w[i] = ((uint32_t)block[i * 4U] << 24) |
               ((uint32_t)block[i * 4U + 1U] << 16) |
               ((uint32_t)block[i * 4U + 2U] << 8) |
               ((uint32_t)block[i * 4U + 3U]);
    }
    for (unsigned i = 16U; i < 64U; ++i) {
        uint32_t s0 = kira_otab_rotr32(w[i - 15U], 7U) ^
                      kira_otab_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3);
        uint32_t s1 = kira_otab_rotr32(w[i - 2U], 17U) ^
                      kira_otab_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10);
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

    for (unsigned i = 0; i < 64U; ++i) {
        uint32_t S1 = kira_otab_rotr32(e, 6U) ^ kira_otab_rotr32(e, 11U) ^ kira_otab_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kira_otab_sha256_k[i] + w[i];
        uint32_t S0 = kira_otab_rotr32(a, 2U) ^ kira_otab_rotr32(a, 13U) ^ kira_otab_rotr32(a, 22U);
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

void kira_otab_sha256_init(kira_otab_sha256_ctx_t *ctx) {
    if (!ctx) {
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
    ctx->bitlen = 0;
    ctx->buffer_len = 0;
}

void kira_otab_sha256_update(kira_otab_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || (!data && len > 0)) {
        return;
    }
    size_t idx = 0;
    if (ctx->buffer_len > 0) {
        size_t take = 64U - ctx->buffer_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        idx += take;
        if (ctx->buffer_len == 64U) {
            kira_otab_sha256_transform(ctx, ctx->buffer);
            ctx->bitlen += 512U;
            ctx->buffer_len = 0;
        }
    }
    while (len - idx >= 64U) {
        kira_otab_sha256_transform(ctx, data + idx);
        ctx->bitlen += 512U;
        idx += 64U;
    }
    if (idx < len) {
        size_t rem = len - idx;
        memcpy(ctx->buffer, data + idx, rem);
        ctx->buffer_len = rem;
    }
}

void kira_otab_sha256_final(kira_otab_sha256_ctx_t *ctx, uint8_t out[KIRA_OTAB_SHA256_LEN]) {
    if (!ctx || !out) {
        return;
    }
    uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buffer_len * 8U);
    size_t i = ctx->buffer_len;

    ctx->buffer[i++] = 0x80U;
    if (i > 56U) {
        while (i < 64U) {
            ctx->buffer[i++] = 0x00U;
        }
        kira_otab_sha256_transform(ctx, ctx->buffer);
        i = 0;
    }
    while (i < 56U) {
        ctx->buffer[i++] = 0x00U;
    }

    for (unsigned j = 0; j < 8U; ++j) {
        ctx->buffer[56U + j] = (uint8_t)((total_bits >> (56U - j * 8U)) & 0xFFU);
    }
    kira_otab_sha256_transform(ctx, ctx->buffer);

    for (unsigned j = 0; j < 8U; ++j) {
        out[j * 4U]      = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        out[j * 4U + 1U] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        out[j * 4U + 2U] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        out[j * 4U + 3U] = (uint8_t)(ctx->state[j] & 0xFFU);
    }
}

void kira_otab_sha256(const uint8_t *data, size_t len, uint8_t out[KIRA_OTAB_SHA256_LEN]) {
    kira_otab_sha256_ctx_t ctx;
    kira_otab_sha256_init(&ctx);
    if (data && len > 0) {
        kira_otab_sha256_update(&ctx, data, len);
    }
    kira_otab_sha256_final(&ctx, out);
}

void kira_otab_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t out[KIRA_OTAB_SIG_LEN]) {
    uint8_t k_block[64];
    uint8_t o_key_pad[64];
    uint8_t i_key_pad[64];
    uint8_t inner_hash[KIRA_OTAB_SHA256_LEN];

    memset(k_block, 0, sizeof(k_block));
    if (key && key_len > 64U) {
        kira_otab_sha256(key, key_len, k_block);
    } else if (key && key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64U; ++i) {
        o_key_pad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
        i_key_pad[i] = (uint8_t)(k_block[i] ^ 0x36U);
    }

    kira_otab_sha256_ctx_t ctx;
    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, i_key_pad, sizeof(i_key_pad));
    if (data && data_len > 0) {
        kira_otab_sha256_update(&ctx, data, data_len);
    }
    kira_otab_sha256_final(&ctx, inner_hash);

    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, o_key_pad, sizeof(o_key_pad));
    kira_otab_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    kira_otab_sha256_final(&ctx, out);
}

/* =========================================================================
 * Helpers & Validation
 * ========================================================================= */

bool kira_otab_spl_is_valid(uint32_t spl_yyyymmdd) {
    uint32_t year  = spl_yyyymmdd / 10000U;
    uint32_t month = (spl_yyyymmdd / 100U) % 100U;
    uint32_t day   = spl_yyyymmdd % 100U;

    if (year < 2000U || year > 2099U) {
        return false;
    }
    if (month < 1U || month > 12U) {
        return false;
    }

    static const uint8_t days_in_month[12] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    uint32_t max_day = days_in_month[month - 1U];
    if (month == 2U) {
        bool is_leap = ((year % 4U == 0U) && (year % 100U != 0U)) || (year % 400U == 0U);
        if (is_leap) {
            max_day = 29U;
        }
    }
    return day >= 1U && day <= max_day;
}

const char *kira_otab_part_type_name(kira_otab_part_type_t type) {
    switch (type) {
        case KIRA_OTAB_PART_KERNEL:     return "kernel";
        case KIRA_OTAB_PART_INITRAMFS:  return "initramfs";
        case KIRA_OTAB_PART_ROOTFS:     return "rootfs";
        case KIRA_OTAB_PART_BOOTLOADER: return "bootloader";
        default:                        return "unknown";
    }
}

const char *kira_otab_slot_name(kira_otab_slot_t slot) {
    switch (slot) {
        case KIRA_OTAB_SLOT_A: return "A";
        case KIRA_OTAB_SLOT_B: return "B";
        default:               return "invalid";
    }
}

const char *kira_otab_err_str(kira_otab_err_t err) {
    switch (err) {
        case KIRA_OTAB_OK:                     return "ok";
        case KIRA_OTAB_ERR_INVALID_ARG:        return "invalid argument";
        case KIRA_OTAB_ERR_BUFFER_TOO_SMALL:   return "buffer too small";
        case KIRA_OTAB_ERR_TRUNCATED:          return "truncated bundle";
        case KIRA_OTAB_ERR_BAD_MAGIC:          return "bad KIRAOTA3 magic";
        case KIRA_OTAB_ERR_UNSUPPORTED_VER:    return "unsupported bundle version";
        case KIRA_OTAB_ERR_INVALID_SPL:        return "invalid security patch level";
        case KIRA_OTAB_ERR_INVALID_PART_COUNT: return "invalid partition count";
        case KIRA_OTAB_ERR_INVALID_PART_TYPE:  return "invalid partition type";
        case KIRA_OTAB_ERR_DUPLICATE_PART:     return "duplicate partition type";
        case KIRA_OTAB_ERR_MANIFEST_DIGEST:    return "manifest SHA-256 mismatch";
        case KIRA_OTAB_ERR_SIGNATURE_INVALID:  return "bundle signature invalid";
        case KIRA_OTAB_ERR_ROLLBACK_BLOCKED:   return "anti-rollback downgrade blocked";
        case KIRA_OTAB_ERR_MIN_SPL_UNMET:      return "device SPL below min_compatible_spl";
        case KIRA_OTAB_ERR_INVALID_SLOT:       return "invalid A/B slot";
        case KIRA_OTAB_ERR_PAYLOAD_SIZE:       return "partition payload size mismatch";
        case KIRA_OTAB_ERR_PAYLOAD_DIGEST:     return "partition payload SHA-256 mismatch";
        case KIRA_OTAB_ERR_VERITY_MISMATCH:    return "dm-verity root hash mismatch";
        case KIRA_OTAB_ERR_NO_MEMORY:          return "out of memory";
        default:                               return "unknown error";
    }
}

static bool kira_otab_part_type_is_valid(uint32_t raw_type) {
    return raw_type <= (uint32_t)KIRA_OTAB_PART_BOOTLOADER;
}

static bool kira_otab_block_size_is_valid(uint32_t bs) {
    return bs >= 512U && bs <= 65536U && (bs & (bs - 1U)) == 0U;
}

static bool kira_otab_ranges_overlap(uint64_t off_a, uint64_t len_a,
                                     uint64_t off_b, uint64_t len_b) {
    if (len_a == 0U || len_b == 0U) {
        return false;
    }
    uint64_t end_a = 0U;
    uint64_t end_b = 0U;
    if (kira_otab_add_u64_overflow(off_a, len_a, &end_a) ||
        kira_otab_add_u64_overflow(off_b, len_b, &end_b)) {
        return true;
    }
    return off_a < end_b && off_b < end_a;
}

/* =========================================================================
 * Bundle Construction & Lookup
 * ========================================================================= */

kira_otab_err_t kira_otab_bundle_init(kira_otab_bundle_t *bundle,
                                      const char *target_version,
                                      uint32_t security_patch_level,
                                      uint32_t min_compatible_spl,
                                      uint64_t build_timestamp) {
    if (!bundle || !target_version || target_version[0] == '\0') {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (!kira_otab_spl_is_valid(security_patch_level)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }
    if (min_compatible_spl != 0U && !kira_otab_spl_is_valid(min_compatible_spl)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }
    if (min_compatible_spl > security_patch_level) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }

    size_t vlen = strlen(target_version);
    if (vlen >= KIRA_OTAB_VERSION_MAX_LEN) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }

    memset(bundle, 0, sizeof(*bundle));
    bundle->format_version = KIRA_OTAB_FORMAT_VERSION;
    bundle->flags = KIRA_OTAB_FLAG_AB_ATOMIC | KIRA_OTAB_FLAG_DMVERITY_REQUIRED;
    memcpy(bundle->target_version, target_version, vlen + 1U);
    bundle->security_patch_level = security_patch_level;
    bundle->min_compatible_spl = min_compatible_spl;
    bundle->build_timestamp = build_timestamp;
    bundle->partition_count = 0;
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_bundle_add_partition(kira_otab_bundle_t *bundle,
                                               const kira_otab_part_entry_t *entry) {
    if (!bundle || !entry) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (!kira_otab_part_type_is_valid((uint32_t)entry->type)) {
        return KIRA_OTAB_ERR_INVALID_PART_TYPE;
    }
    if (bundle->partition_count >= KIRA_OTAB_MAX_PARTITIONS) {
        return KIRA_OTAB_ERR_INVALID_PART_COUNT;
    }
    if (!kira_otab_block_size_is_valid(entry->verity_block_size)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (entry->verity_salt_len > KIRA_OTAB_MAX_SALT_LEN) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (kira_otab_is_all_zero(entry->verity_root_hash, KIRA_OTAB_SHA256_LEN)) {
        return KIRA_OTAB_ERR_VERITY_MISMATCH;
    }
    uint64_t entry_end = 0U;
    if (kira_otab_add_u64_overflow(entry->payload_offset, entry->byte_size, &entry_end)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }

    uint64_t total_payload = 0U;
    for (uint32_t i = 0; i < bundle->partition_count; ++i) {
        if (bundle->partitions[i].type == entry->type) {
            return KIRA_OTAB_ERR_DUPLICATE_PART;
        }
        if (kira_otab_ranges_overlap(bundle->partitions[i].payload_offset,
                                     bundle->partitions[i].byte_size,
                                     entry->payload_offset,
                                     entry->byte_size)) {
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        if (kira_otab_add_u64_overflow(total_payload, bundle->partitions[i].byte_size,
                                       &total_payload)) {
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
    }
    if (kira_otab_add_u64_overflow(total_payload, entry->byte_size, &total_payload)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    uint64_t next_wire_size = (uint64_t)KIRA_OTAB_WIRE_HEADER_SIZE +
        ((uint64_t)(bundle->partition_count + 1U) * (uint64_t)KIRA_OTAB_WIRE_ENTRY_SIZE);
    if (kira_otab_add_u64_overflow(next_wire_size, entry_end, NULL) ||
        kira_otab_add_u64_overflow(next_wire_size, total_payload, NULL)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }

    kira_otab_part_entry_t dst = *entry;
    if (dst.name[0] == '\0') {
        const char *canonical = kira_otab_part_type_name(dst.type);
        size_t nlen = strlen(canonical);
        memset(dst.name, 0, sizeof(dst.name));
        memcpy(dst.name, canonical, nlen);
    } else {
        dst.name[KIRA_OTAB_PART_NAME_MAX_LEN - 1U] = '\0';
    }

    bundle->partitions[bundle->partition_count++] = dst;
    return KIRA_OTAB_OK;
}

const kira_otab_part_entry_t *kira_otab_find_partition(const kira_otab_bundle_t *bundle,
                                                       kira_otab_part_type_t type) {
    if (!bundle || bundle->partition_count > KIRA_OTAB_MAX_PARTITIONS) {
        return NULL;
    }
    for (uint32_t i = 0; i < bundle->partition_count; ++i) {
        if (bundle->partitions[i].type == type) {
            return &bundle->partitions[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * dm-verity Merkle Tree Root Hash Computation & Payload Verification
 * ========================================================================= */

kira_otab_err_t kira_otab_compute_verity_root(const uint8_t *data,
                                              size_t data_len,
                                              uint32_t block_size,
                                              const uint8_t *salt,
                                              size_t salt_len,
                                              uint8_t out_root[KIRA_OTAB_SHA256_LEN]) {
    if (!out_root || (!data && data_len > 0) || (!salt && salt_len > 0)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (salt_len > KIRA_OTAB_MAX_SALT_LEN) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (block_size == 0U) {
        block_size = KIRA_OTAB_DEFAULT_VERITY_BS;
    }
    /* Require power-of-two block size >= 512 and <= 65536 (standard dm-verity bounds) */
    if (!kira_otab_block_size_is_valid(block_size)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }

    /* Guard block count & allocation size against integer overflow */
    size_t num_blocks = 1U;
    if (data_len > 0U) {
        if (kira_otab_add_size_overflow(data_len, (size_t)block_size - 1U, NULL)) {
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        num_blocks = ((data_len - 1U) / (size_t)block_size) + 1U;
    }
    size_t level_bytes = 0U;
    if (kira_otab_mul_size_overflow(num_blocks, KIRA_OTAB_SHA256_LEN, &level_bytes)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    uint8_t *level = (uint8_t *)malloc(level_bytes);
    uint8_t *pad_block = (uint8_t *)calloc(1U, block_size);
    if (!level || !pad_block) {
        free(level);
        free(pad_block);
        return KIRA_OTAB_ERR_NO_MEMORY;
    }

    /* Level 0: SHA-256(salt || data_block_i) with zero-padding on final partial block */
    for (size_t b = 0; b < num_blocks; ++b) {
        kira_otab_sha256_ctx_t ctx;
        kira_otab_sha256_init(&ctx);
        if (salt && salt_len > 0U) {
            kira_otab_sha256_update(&ctx, salt, salt_len);
        }
        size_t offset = b * block_size;
        if (offset < data_len) {
            size_t avail = data_len - offset;
            if (avail >= block_size) {
                kira_otab_sha256_update(&ctx, data + offset, block_size);
            } else {
                kira_otab_sha256_update(&ctx, data + offset, avail);
                kira_otab_sha256_update(&ctx, pad_block, block_size - avail);
            }
        } else {
            kira_otab_sha256_update(&ctx, pad_block, block_size);
        }
        kira_otab_sha256_final(&ctx, level + b * KIRA_OTAB_SHA256_LEN);
    }

    /* Upper Merkle levels: pack hashes_per_block digests into a block_size hash block.
     * Always execute at least one hash-block level (even for 1-block images) so the
     * root digest matches standard dm-verity / kira_dmverity.c identically. */
    size_t hashes_per_block = block_size / KIRA_OTAB_SHA256_LEN;
    size_t curr_count = num_blocks;

    do {
        if (kira_otab_add_size_overflow(curr_count, hashes_per_block - 1U, NULL)) {
            free(level);
            free(pad_block);
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        size_t next_count = ((curr_count - 1U) / hashes_per_block) + 1U;
        size_t next_bytes = 0U;
        if (kira_otab_mul_size_overflow(next_count, KIRA_OTAB_SHA256_LEN, &next_bytes)) {
            free(level);
            free(pad_block);
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        uint8_t *next_level = (uint8_t *)malloc(next_bytes);
        if (!next_level) {
            free(level);
            free(pad_block);
            return KIRA_OTAB_ERR_NO_MEMORY;
        }

        for (size_t p = 0; p < next_count; ++p) {
            size_t start = p * hashes_per_block;
            size_t count = curr_count - start;
            if (count > hashes_per_block) {
                count = hashes_per_block;
            }
            size_t byte_len = count * KIRA_OTAB_SHA256_LEN;

            kira_otab_sha256_ctx_t ctx;
            kira_otab_sha256_init(&ctx);
            if (salt && salt_len > 0U) {
                kira_otab_sha256_update(&ctx, salt, salt_len);
            }
            kira_otab_sha256_update(&ctx, level + start * KIRA_OTAB_SHA256_LEN, byte_len);
            if (byte_len < block_size) {
                kira_otab_sha256_update(&ctx, pad_block, block_size - byte_len);
            }
            kira_otab_sha256_final(&ctx, next_level + p * KIRA_OTAB_SHA256_LEN);
        }

        free(level);
        level = next_level;
        curr_count = next_count;
    } while (curr_count > 1U);

    if (kira_otab_is_all_zero(level, KIRA_OTAB_SHA256_LEN)) {
        free(level);
        free(pad_block);
        return KIRA_OTAB_ERR_VERITY_MISMATCH;
    }
    memcpy(out_root, level, KIRA_OTAB_SHA256_LEN);
    free(level);
    free(pad_block);
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_build_partition_entry(kira_otab_part_entry_t *out_entry,
                                                kira_otab_part_type_t type,
                                                uint32_t flags,
                                                uint64_t payload_offset,
                                                const uint8_t *payload,
                                                size_t payload_len,
                                                uint32_t verity_block_size,
                                                const uint8_t *verity_salt,
                                                size_t verity_salt_len) {
    if (!out_entry || (!payload && payload_len > 0U) || (!verity_salt && verity_salt_len > 0U)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (!kira_otab_part_type_is_valid((uint32_t)type)) {
        return KIRA_OTAB_ERR_INVALID_PART_TYPE;
    }
    if (verity_salt_len > KIRA_OTAB_MAX_SALT_LEN) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (kira_otab_add_u64_overflow(payload_offset, (uint64_t)payload_len, NULL)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    if (verity_block_size == 0U) {
        verity_block_size = KIRA_OTAB_DEFAULT_VERITY_BS;
    }
    if (!kira_otab_block_size_is_valid(verity_block_size)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }

    memset(out_entry, 0, sizeof(*out_entry));
    out_entry->type = type;
    const char *cname = kira_otab_part_type_name(type);
    memcpy(out_entry->name, cname, strlen(cname));
    out_entry->flags = flags;
    out_entry->verity_block_size = verity_block_size;
    out_entry->verity_salt_len = (uint32_t)verity_salt_len;
    if (verity_salt && verity_salt_len > 0U) {
        memcpy(out_entry->verity_salt, verity_salt, verity_salt_len);
    }
    out_entry->payload_offset = payload_offset;
    out_entry->byte_size = (uint64_t)payload_len;

    kira_otab_sha256(payload, payload_len, out_entry->payload_sha256);

    if ((flags & KIRA_OTAB_PFLAG_VERITY_PROTECTED) != 0U) {
        kira_otab_err_t rc = kira_otab_compute_verity_root(
            payload, payload_len, verity_block_size,
            verity_salt, verity_salt_len, out_entry->verity_root_hash);
        if (rc != KIRA_OTAB_OK) {
            return rc;
        }
    }
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_verify_partition_payload(const kira_otab_part_entry_t *entry,
                                                   const uint8_t *payload,
                                                   size_t payload_len) {
    if (!entry || (!payload && payload_len > 0U)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (kira_otab_add_u64_overflow(entry->payload_offset, entry->byte_size, NULL)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    if ((uint64_t)payload_len != entry->byte_size) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    if (!kira_otab_block_size_is_valid(entry->verity_block_size)) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    /* Strictly reject all-zero 32-byte dm-verity root hashes (constant-time OR check) */
    if (kira_otab_is_all_zero(entry->verity_root_hash, KIRA_OTAB_SHA256_LEN)) {
        return KIRA_OTAB_ERR_VERITY_MISMATCH;
    }

    uint8_t digest[KIRA_OTAB_SHA256_LEN];
    kira_otab_sha256(payload, payload_len, digest);
    if (kira_otab_ct_memcmp(digest, entry->payload_sha256, KIRA_OTAB_SHA256_LEN) != 0) {
        return KIRA_OTAB_ERR_PAYLOAD_DIGEST;
    }

    uint8_t root[KIRA_OTAB_SHA256_LEN];
    kira_otab_err_t rc = kira_otab_compute_verity_root(
        payload, payload_len, entry->verity_block_size,
        entry->verity_salt, entry->verity_salt_len, root);
    if (rc != KIRA_OTAB_OK) {
        return rc;
    }
    if (kira_otab_ct_memcmp(root, entry->verity_root_hash, KIRA_OTAB_SHA256_LEN) != 0) {
        return KIRA_OTAB_ERR_VERITY_MISMATCH;
    }

    return KIRA_OTAB_OK;
}

/* =========================================================================
 * Binary KIRAOTA3 Wire Codec
 *
 * Wire Header (128 bytes):
 *   [  0..  7]  magic                 "KIRAOTA3" (8B)
 *   [  8..  9]  format_version        uint16 LE (3)
 *   [ 10.. 11]  flags                 uint16 LE
 *   [ 12.. 15]  security_patch_level  uint32 LE (YYYYMMDD)
 *   [ 16.. 19]  min_compatible_spl    uint32 LE (YYYYMMDD)
 *   [ 20.. 23]  partition_count       uint32 LE (1..4)
 *   [ 24.. 31]  build_timestamp       uint64 LE
 *   [ 32.. 63]  target_version        char[32] (NUL-padded)
 *   [ 64.. 95]  manifest_sha256       uint8[32] = SHA-256(hdr[0..63] || entries)
 *   [ 96..127]  signature             uint8[32] = HMAC-SHA256(key, manifest_sha256)
 *
 * Wire Partition Entry (160 bytes each):
 *   [  0..  3]  type                  uint32 LE
 *   [  4..  7]  flags                 uint32 LE
 *   [  8.. 11]  verity_block_size     uint32 LE
 *   [ 12.. 15]  verity_salt_len       uint32 LE
 *   [ 16.. 23]  payload_offset        uint64 LE
 *   [ 24.. 31]  byte_size             uint64 LE
 *   [ 32.. 63]  name                  char[32] (NUL-padded)
 *   [ 64.. 95]  payload_sha256        uint8[32]
 *   [ 96..127]  verity_root_hash      uint8[32]
 *   [128..159]  verity_salt           uint8[32]
 * ========================================================================= */

static kira_otab_err_t kira_otab_validate_bundle(const kira_otab_bundle_t *bundle) {
    if (!bundle) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (bundle->format_version != KIRA_OTAB_FORMAT_VERSION) {
        return KIRA_OTAB_ERR_UNSUPPORTED_VER;
    }
    if (!kira_otab_spl_is_valid(bundle->security_patch_level)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }
    if (bundle->min_compatible_spl != 0U &&
        (!kira_otab_spl_is_valid(bundle->min_compatible_spl) ||
         bundle->min_compatible_spl > bundle->security_patch_level)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }
    if (bundle->partition_count == 0U || bundle->partition_count > KIRA_OTAB_MAX_PARTITIONS) {
        return KIRA_OTAB_ERR_INVALID_PART_COUNT;
    }

    size_t wire_size = kira_otab_encoded_size(bundle);
    if (wire_size == 0U) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }

    uint32_t seen_mask = 0;
    uint64_t total_payload = 0U;
    for (uint32_t i = 0; i < bundle->partition_count; ++i) {
        const kira_otab_part_entry_t *p = &bundle->partitions[i];
        if (!kira_otab_part_type_is_valid((uint32_t)p->type)) {
            return KIRA_OTAB_ERR_INVALID_PART_TYPE;
        }
        uint32_t bit = 1U << (uint32_t)p->type;
        if ((seen_mask & bit) != 0U) {
            return KIRA_OTAB_ERR_DUPLICATE_PART;
        }
        seen_mask |= bit;
        if (!kira_otab_block_size_is_valid(p->verity_block_size)) {
            return KIRA_OTAB_ERR_INVALID_ARG;
        }
        if (p->verity_salt_len > KIRA_OTAB_MAX_SALT_LEN) {
            return KIRA_OTAB_ERR_INVALID_ARG;
        }
        if (kira_otab_is_all_zero(p->verity_root_hash, KIRA_OTAB_SHA256_LEN)) {
            return KIRA_OTAB_ERR_VERITY_MISMATCH;
        }
        uint64_t entry_end = 0U;
        if (kira_otab_add_u64_overflow(p->payload_offset, p->byte_size, &entry_end) ||
            kira_otab_add_u64_overflow((uint64_t)wire_size, entry_end, NULL) ||
            kira_otab_add_u64_overflow(total_payload, p->byte_size, &total_payload) ||
            kira_otab_add_u64_overflow((uint64_t)wire_size, total_payload, NULL)) {
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        for (uint32_t j = 0; j < i; ++j) {
            if (kira_otab_ranges_overlap(bundle->partitions[j].payload_offset,
                                         bundle->partitions[j].byte_size,
                                         p->payload_offset,
                                         p->byte_size)) {
                return KIRA_OTAB_ERR_PAYLOAD_SIZE;
            }
        }
    }
    return KIRA_OTAB_OK;
}

size_t kira_otab_encoded_size(const kira_otab_bundle_t *bundle) {
    if (!bundle || bundle->partition_count > KIRA_OTAB_MAX_PARTITIONS) {
        return 0U;
    }
    size_t entries_bytes = 0U;
    size_t total_size = 0U;
    if (kira_otab_mul_size_overflow((size_t)bundle->partition_count,
                                    KIRA_OTAB_WIRE_ENTRY_SIZE, &entries_bytes) ||
        kira_otab_add_size_overflow(KIRA_OTAB_WIRE_HEADER_SIZE,
                                    entries_bytes, &total_size)) {
        return 0U;
    }
    return total_size;
}

static void kira_otab_serialize_body(const kira_otab_bundle_t *bundle,
                                     uint8_t *out_buf,
                                     uint8_t out_manifest_sha256[KIRA_OTAB_SHA256_LEN]) {
    memset(out_buf, 0, KIRA_OTAB_WIRE_HEADER_SIZE);
    memcpy(out_buf, KIRA_OTAB_MAGIC, KIRA_OTAB_MAGIC_LEN);
    kira_otab_put_le16(out_buf + 8U, bundle->format_version);
    kira_otab_put_le16(out_buf + 10U, bundle->flags);
    kira_otab_put_le32(out_buf + 12U, bundle->security_patch_level);
    kira_otab_put_le32(out_buf + 16U, bundle->min_compatible_spl);
    kira_otab_put_le32(out_buf + 20U, bundle->partition_count);
    kira_otab_put_le64(out_buf + 24U, bundle->build_timestamp);

    size_t vlen = kira_otab_strnlen(bundle->target_version, KIRA_OTAB_VERSION_MAX_LEN - 1U);
    memcpy(out_buf + 32U, bundle->target_version, vlen);

    uint8_t *entries_ptr = out_buf + KIRA_OTAB_WIRE_HEADER_SIZE;
    for (uint32_t i = 0; i < bundle->partition_count; ++i) {
        const kira_otab_part_entry_t *p = &bundle->partitions[i];
        uint8_t *e = entries_ptr + ((size_t)i * KIRA_OTAB_WIRE_ENTRY_SIZE);
        memset(e, 0, KIRA_OTAB_WIRE_ENTRY_SIZE);
        kira_otab_put_le32(e + 0U, (uint32_t)p->type);
        kira_otab_put_le32(e + 4U, p->flags);
        kira_otab_put_le32(e + 8U, p->verity_block_size);
        kira_otab_put_le32(e + 12U, p->verity_salt_len);
        kira_otab_put_le64(e + 16U, p->payload_offset);
        kira_otab_put_le64(e + 24U, p->byte_size);

        size_t nlen = kira_otab_strnlen(p->name, KIRA_OTAB_PART_NAME_MAX_LEN - 1U);
        memcpy(e + 32U, p->name, nlen);
        memcpy(e + 64U, p->payload_sha256, KIRA_OTAB_SHA256_LEN);
        memcpy(e + 96U, p->verity_root_hash, KIRA_OTAB_SHA256_LEN);
        memcpy(e + 128U, p->verity_salt, p->verity_salt_len);
    }

    /* Manifest SHA-256 covers header[0..63] + all serialized partition entries */
    kira_otab_sha256_ctx_t ctx;
    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, out_buf, 64U);
    kira_otab_sha256_update(&ctx, entries_ptr,
                            (size_t)bundle->partition_count * KIRA_OTAB_WIRE_ENTRY_SIZE);
    kira_otab_sha256_final(&ctx, out_manifest_sha256);

    memcpy(out_buf + 64U, out_manifest_sha256, KIRA_OTAB_SHA256_LEN);
    memcpy(out_buf + 96U, bundle->signature, KIRA_OTAB_SIG_LEN);
}

kira_otab_err_t kira_otab_encode(const kira_otab_bundle_t *bundle,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!bundle || !out_buf) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    kira_otab_err_t vrc = kira_otab_validate_bundle(bundle);
    if (vrc != KIRA_OTAB_OK) {
        return vrc;
    }

    size_t needed = kira_otab_encoded_size(bundle);
    if (out_cap < needed) {
        return KIRA_OTAB_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t manifest_digest[KIRA_OTAB_SHA256_LEN];
    kira_otab_serialize_body(bundle, out_buf, manifest_digest);

    if (out_len) {
        *out_len = needed;
    }
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_encode_signed(kira_otab_bundle_t *bundle,
                                        const uint8_t *signing_key,
                                        size_t key_len,
                                        uint8_t *out_buf,
                                        size_t out_cap,
                                        size_t *out_len) {
    if (!bundle || !signing_key || key_len == 0U || !out_buf) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    bundle->flags |= KIRA_OTAB_FLAG_SIGNED;
    kira_otab_err_t vrc = kira_otab_validate_bundle(bundle);
    if (vrc != KIRA_OTAB_OK) {
        return vrc;
    }

    size_t needed = kira_otab_encoded_size(bundle);
    if (out_cap < needed) {
        return KIRA_OTAB_ERR_BUFFER_TOO_SMALL;
    }

    kira_otab_serialize_body(bundle, out_buf, bundle->manifest_sha256);
    kira_otab_hmac_sha256(signing_key, key_len,
                          bundle->manifest_sha256, KIRA_OTAB_SHA256_LEN,
                          bundle->signature);
    memcpy(out_buf + 96U, bundle->signature, KIRA_OTAB_SIG_LEN);

    if (out_len) {
        *out_len = needed;
    }
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_decode(const uint8_t *buf,
                                 size_t buf_len,
                                 kira_otab_bundle_t *out_bundle) {
    if (!buf || !out_bundle) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if (buf_len < KIRA_OTAB_WIRE_HEADER_SIZE) {
        return KIRA_OTAB_ERR_TRUNCATED;
    }
    if (memcmp(buf, KIRA_OTAB_MAGIC, KIRA_OTAB_MAGIC_LEN) != 0) {
        return KIRA_OTAB_ERR_BAD_MAGIC;
    }

    uint16_t format_ver = kira_otab_get_le16(buf + 8U);
    if (format_ver != KIRA_OTAB_FORMAT_VERSION) {
        return KIRA_OTAB_ERR_UNSUPPORTED_VER;
    }

    uint16_t flags = kira_otab_get_le16(buf + 10U);
    uint32_t spl = kira_otab_get_le32(buf + 12U);
    uint32_t min_spl = kira_otab_get_le32(buf + 16U);
    uint32_t part_count = kira_otab_get_le32(buf + 20U);
    uint64_t build_ts = kira_otab_get_le64(buf + 24U);

    if (part_count == 0U || part_count > KIRA_OTAB_MAX_PARTITIONS) {
        return KIRA_OTAB_ERR_INVALID_PART_COUNT;
    }

    size_t entries_bytes = 0U;
    size_t expected_len = 0U;
    if (kira_otab_mul_size_overflow((size_t)part_count, KIRA_OTAB_WIRE_ENTRY_SIZE,
                                    &entries_bytes) ||
        kira_otab_add_size_overflow(KIRA_OTAB_WIRE_HEADER_SIZE, entries_bytes,
                                    &expected_len)) {
        return KIRA_OTAB_ERR_PAYLOAD_SIZE;
    }
    if (buf_len < expected_len) {
        return KIRA_OTAB_ERR_TRUNCATED;
    }

    /* Verify SHA-256 manifest digest before accepting any parsed fields */
    uint8_t computed_digest[KIRA_OTAB_SHA256_LEN];
    kira_otab_sha256_ctx_t ctx;
    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, buf, 64U);
    kira_otab_sha256_update(&ctx, buf + KIRA_OTAB_WIRE_HEADER_SIZE,
                            (size_t)part_count * KIRA_OTAB_WIRE_ENTRY_SIZE);
    kira_otab_sha256_final(&ctx, computed_digest);

    if (kira_otab_ct_memcmp(computed_digest, buf + 64U, KIRA_OTAB_SHA256_LEN) != 0) {
        return KIRA_OTAB_ERR_MANIFEST_DIGEST;
    }

    if (!kira_otab_spl_is_valid(spl)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }
    if (min_spl != 0U && (!kira_otab_spl_is_valid(min_spl) || min_spl > spl)) {
        return KIRA_OTAB_ERR_INVALID_SPL;
    }

    kira_otab_bundle_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.format_version = format_ver;
    parsed.flags = flags;
    parsed.security_patch_level = spl;
    parsed.min_compatible_spl = min_spl;
    parsed.build_timestamp = build_ts;
    parsed.partition_count = part_count;

    memcpy(parsed.target_version, buf + 32U, KIRA_OTAB_VERSION_MAX_LEN - 1U);
    parsed.target_version[KIRA_OTAB_VERSION_MAX_LEN - 1U] = '\0';
    memcpy(parsed.manifest_sha256, buf + 64U, KIRA_OTAB_SHA256_LEN);
    memcpy(parsed.signature, buf + 96U, KIRA_OTAB_SIG_LEN);

    uint32_t seen_mask = 0;
    uint64_t total_payload = 0U;
    const uint8_t *entries_ptr = buf + KIRA_OTAB_WIRE_HEADER_SIZE;
    for (uint32_t i = 0; i < part_count; ++i) {
        const uint8_t *e = entries_ptr + ((size_t)i * KIRA_OTAB_WIRE_ENTRY_SIZE);
        uint32_t raw_type = kira_otab_get_le32(e + 0U);
        if (!kira_otab_part_type_is_valid(raw_type)) {
            return KIRA_OTAB_ERR_INVALID_PART_TYPE;
        }
        uint32_t bit = 1U << raw_type;
        if ((seen_mask & bit) != 0U) {
            return KIRA_OTAB_ERR_DUPLICATE_PART;
        }
        seen_mask |= bit;

        uint32_t salt_len = kira_otab_get_le32(e + 12U);
        if (salt_len > KIRA_OTAB_MAX_SALT_LEN) {
            return KIRA_OTAB_ERR_INVALID_ARG;
        }

        kira_otab_part_entry_t *dst = &parsed.partitions[i];
        dst->type = (kira_otab_part_type_t)raw_type;
        dst->flags = kira_otab_get_le32(e + 4U);
        dst->verity_block_size = kira_otab_get_le32(e + 8U);
        if (!kira_otab_block_size_is_valid(dst->verity_block_size)) {
            return KIRA_OTAB_ERR_INVALID_ARG;
        }
        dst->verity_salt_len = salt_len;
        dst->payload_offset = kira_otab_get_le64(e + 16U);
        dst->byte_size = kira_otab_get_le64(e + 24U);
        memcpy(dst->name, e + 32U, KIRA_OTAB_PART_NAME_MAX_LEN - 1U);
        dst->name[KIRA_OTAB_PART_NAME_MAX_LEN - 1U] = '\0';
        memcpy(dst->payload_sha256, e + 64U, KIRA_OTAB_SHA256_LEN);
        memcpy(dst->verity_root_hash, e + 96U, KIRA_OTAB_SHA256_LEN);
        memcpy(dst->verity_salt, e + 128U, salt_len);

        /* Reject all-zero 32-byte dm-verity root hashes (constant-time OR check) */
        if (kira_otab_is_all_zero(dst->verity_root_hash, KIRA_OTAB_SHA256_LEN)) {
            return KIRA_OTAB_ERR_VERITY_MISMATCH;
        }
        /* Guard payload offset/length and header+payload additions against overflow */
        uint64_t entry_end = 0U;
        if (kira_otab_add_u64_overflow(dst->payload_offset, dst->byte_size, &entry_end) ||
            kira_otab_add_u64_overflow((uint64_t)expected_len, entry_end, NULL) ||
            kira_otab_add_u64_overflow(total_payload, dst->byte_size, &total_payload) ||
            kira_otab_add_u64_overflow((uint64_t)expected_len, total_payload, NULL)) {
            return KIRA_OTAB_ERR_PAYLOAD_SIZE;
        }
        for (uint32_t j = 0; j < i; ++j) {
            if (kira_otab_ranges_overlap(parsed.partitions[j].payload_offset,
                                         parsed.partitions[j].byte_size,
                                         dst->payload_offset,
                                         dst->byte_size)) {
                return KIRA_OTAB_ERR_PAYLOAD_SIZE;
            }
        }
    }

    *out_bundle = parsed;
    return KIRA_OTAB_OK;
}

kira_otab_err_t kira_otab_verify_signature(const kira_otab_bundle_t *bundle,
                                           const uint8_t *signing_key,
                                           size_t key_len) {
    if (!bundle || !signing_key || key_len == 0U) {
        return KIRA_OTAB_ERR_INVALID_ARG;
    }
    if ((bundle->flags & KIRA_OTAB_FLAG_SIGNED) == 0U) {
        return KIRA_OTAB_ERR_SIGNATURE_INVALID;
    }

    uint8_t expected_sig[KIRA_OTAB_SIG_LEN];
    kira_otab_hmac_sha256(signing_key, key_len,
                          bundle->manifest_sha256, KIRA_OTAB_SHA256_LEN,
                          expected_sig);
    if (kira_otab_ct_memcmp(expected_sig, bundle->signature, KIRA_OTAB_SIG_LEN) != 0) {
        return KIRA_OTAB_ERR_SIGNATURE_INVALID;
    }
    return KIRA_OTAB_OK;
}

/* =========================================================================
 * Anti-Rollback Security-Patch Verifier & Inactive A/B Slot Selector
 * ========================================================================= */

kira_otab_err_t kira_otavb_check_rollback(uint64_t current_sec_ver,
                                          uint64_t candidate_sec_ver) {
    if (candidate_sec_ver < current_sec_ver) {
        return KIRA_OTAB_ERR_ROLLBACK_BLOCKED;
    }
    return KIRA_OTAB_OK;
}

kira_otab_eligibility_t kira_otab_check_eligibility(const kira_otab_bundle_t *bundle,
                                                    uint32_t current_spl,
                                                    kira_otab_slot_t current_slot) {
    kira_otab_eligibility_t res;
    memset(&res, 0, sizeof(res));
    res.eligible = false;
    res.current_slot = current_slot;
    res.target_slot = KIRA_OTAB_SLOT_INVALID;
    res.current_spl = current_spl;
    res.bundle_spl = bundle ? bundle->security_patch_level : 0U;

    if (!bundle) {
        res.status = KIRA_OTAB_ERR_INVALID_ARG;
        return res;
    }
    if (current_slot != KIRA_OTAB_SLOT_A && current_slot != KIRA_OTAB_SLOT_B) {
        res.status = KIRA_OTAB_ERR_INVALID_SLOT;
        return res;
    }
    if (!kira_otab_spl_is_valid(current_spl) ||
        !kira_otab_spl_is_valid(bundle->security_patch_level)) {
        res.status = KIRA_OTAB_ERR_INVALID_SPL;
        return res;
    }

    /* Strictly block anti-rollback downgrade attacks (bundle SPL < device SPL) */
    if (kira_otavb_check_rollback((uint64_t)current_spl,
                                  (uint64_t)bundle->security_patch_level) != KIRA_OTAB_OK) {
        res.status = KIRA_OTAB_ERR_ROLLBACK_BLOCKED;
        return res;
    }

    /* Enforce minimum compatible SPL floor when specified */
    if (bundle->min_compatible_spl != 0U && current_spl < bundle->min_compatible_spl) {
        res.status = KIRA_OTAB_ERR_MIN_SPL_UNMET;
        return res;
    }

    /* Select the inactive A/B target slot for atomic staging */
    res.target_slot = (current_slot == KIRA_OTAB_SLOT_A)
                          ? KIRA_OTAB_SLOT_B
                          : KIRA_OTAB_SLOT_A;
    res.eligible = true;
    res.status = KIRA_OTAB_OK;
    return res;
}
