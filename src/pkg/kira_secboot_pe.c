#include "kira_secboot_pe.h"

#include <string.h>

/* ============================================================================
 * Internal FIPS 180-4 SHA-256 Implementation (self-contained, static)
 * ============================================================================ */

typedef struct kira_sbpe_sha256_ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buffer[64];
    size_t   buf_len;
} kira_sbpe_sha256_ctx_t;

static const uint32_t kira_sbpe_sha256_k[64] = {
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

static inline uint32_t kira_sbpe_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint16_t kira_sbpe_read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static inline uint32_t kira_sbpe_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline uint32_t kira_sbpe_read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) |
           ((uint32_t)p[3]);
}

static inline void kira_sbpe_write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void kira_sbpe_sha256_transform(kira_sbpe_sha256_ctx_t *ctx,
                                       const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16U; ++i) {
        w[i] = kira_sbpe_read_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = kira_sbpe_rotr32(w[i - 15U], 7U) ^
                      kira_sbpe_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3U);
        uint32_t s1 = kira_sbpe_rotr32(w[i - 2U], 17U) ^
                      kira_sbpe_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10U);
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
        uint32_t s1 = kira_sbpe_rotr32(e, 6U) ^
                      kira_sbpe_rotr32(e, 11U) ^
                      kira_sbpe_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + kira_sbpe_sha256_k[i] + w[i];
        uint32_t s0 = kira_sbpe_rotr32(a, 2U) ^
                      kira_sbpe_rotr32(a, 13U) ^
                      kira_sbpe_rotr32(a, 22U);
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

static void kira_sbpe_sha256_init(kira_sbpe_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0U;
    ctx->buf_len  = 0U;
}

static void kira_sbpe_sha256_update(kira_sbpe_sha256_ctx_t *ctx,
                                    const uint8_t *data,
                                    size_t len) {
    if (len == 0U || data == NULL) {
        return;
    }

    ctx->bitcount += ((uint64_t)len) * 8U;

    size_t offset = 0U;
    if (ctx->buf_len > 0U) {
        size_t need = 64U - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64U) {
            kira_sbpe_sha256_transform(ctx, ctx->buffer);
            ctx->buf_len = 0U;
        }
    }

    while (len - offset >= 64U) {
        kira_sbpe_sha256_transform(ctx, data + offset);
        offset += 64U;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buffer, data + offset, rem);
        ctx->buf_len = rem;
    }
}

static void kira_sbpe_sha256_final(kira_sbpe_sha256_ctx_t *ctx,
                                   uint8_t out_hash[KIRA_SBPE_SHA256_LEN]) {
    uint64_t total_bits = ctx->bitcount;

    ctx->buffer[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buffer + ctx->buf_len, 0, 64U - ctx->buf_len);
        kira_sbpe_sha256_transform(ctx, ctx->buffer);
        ctx->buf_len = 0U;
    }

    memset(ctx->buffer + ctx->buf_len, 0, 56U - ctx->buf_len);
    kira_sbpe_write_be32(ctx->buffer + 56U, (uint32_t)(total_bits >> 32U));
    kira_sbpe_write_be32(ctx->buffer + 60U, (uint32_t)(total_bits & 0xFFFFFFFFU));
    kira_sbpe_sha256_transform(ctx, ctx->buffer);

    for (size_t i = 0; i < 8U; ++i) {
        kira_sbpe_write_be32(out_hash + (i * 4U), ctx->state[i]);
    }
}

void kira_sbpe_sha256_compute(const uint8_t *data,
                              size_t len,
                              uint8_t out_hash[KIRA_SBPE_SHA256_LEN]) {
    if (out_hash == NULL) {
        return;
    }
    kira_sbpe_sha256_ctx_t ctx;
    kira_sbpe_sha256_init(&ctx);
    kira_sbpe_sha256_update(&ctx, data, len);
    kira_sbpe_sha256_final(&ctx, out_hash);
}

void kira_sbpe_sha256_hex(const uint8_t hash[KIRA_SBPE_SHA256_LEN],
                          char out_hex[KIRA_SBPE_SHA256_HEX_LEN]) {
    static const char hex_digits[] = "0123456789abcdef";
    if (hash == NULL || out_hex == NULL) {
        return;
    }
    for (size_t i = 0; i < KIRA_SBPE_SHA256_LEN; ++i) {
        out_hex[i * 2U]      = hex_digits[(hash[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = hex_digits[hash[i] & 0x0FU];
    }
    out_hex[64] = '\0';
}

/* ============================================================================
 * PE/COFF Authenticode SHA-256 Image Hash (PeImageHash)
 * ============================================================================ */

typedef struct kira_sbpe_section_span {
    uint32_t raw_ptr;
    uint32_t raw_size;
} kira_sbpe_section_span_t;

static bool kira_sbpe_range_valid(size_t offset, size_t len, size_t total) {
    return (offset <= total) && (len <= total - offset);
}

static bool kira_sbpe_hash_ct_eq(const uint8_t a[KIRA_SBPE_SHA256_LEN],
                                 const uint8_t b[KIRA_SBPE_SHA256_LEN]) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < KIRA_SBPE_SHA256_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

kira_sbpe_status_t kira_sbpe_authenticode_sha256(
    const uint8_t *image,
    size_t image_len,
    uint8_t out_hash[KIRA_SBPE_SHA256_LEN],
    kira_sbpe_image_info_t *out_info) {
    if (image == NULL || out_hash == NULL) {
        return KIRA_SBPE_ERR_NULL_ARG;
    }

    /* 1. DOS Header: must be at least 64 bytes and start with "MZ". */
    if (image_len < 64U) {
        return KIRA_SBPE_ERR_TRUNCATED;
    }
    if (kira_sbpe_read_le16(image) != KIRA_SBPE_DOS_MAGIC) {
        return KIRA_SBPE_ERR_BAD_DOS_MAGIC;
    }

    uint32_t e_lfanew = kira_sbpe_read_le32(image + 0x3CU);
    if (e_lfanew < 0x40U || !kira_sbpe_range_valid((size_t)e_lfanew, 24U, image_len)) {
        return KIRA_SBPE_ERR_TRUNCATED;
    }

    /* 2. PE Signature ("PE\0\0") and 20-byte COFF File Header. */
    size_t pe_off = (size_t)e_lfanew;
    if (kira_sbpe_read_le32(image + pe_off) != KIRA_SBPE_NT_SIGNATURE) {
        return KIRA_SBPE_ERR_BAD_PE_SIG;
    }

    size_t coff_off = pe_off + 4U;
    uint16_t machine           = kira_sbpe_read_le16(image + coff_off + 0U);
    uint16_t num_sections      = kira_sbpe_read_le16(image + coff_off + 2U);
    uint16_t size_of_opt_hdr   = kira_sbpe_read_le16(image + coff_off + 16U);

    if (num_sections > KIRA_SBPE_MAX_SECTIONS) {
        return KIRA_SBPE_ERR_TOO_MANY_SECTIONS;
    }

    /* 3. PE32+ Optional Header (Magic == 0x020B, fixed fields == 112 bytes). */
    size_t opt_off = coff_off + 20U;
    if (size_of_opt_hdr < 112U ||
        !kira_sbpe_range_valid(opt_off, (size_t)size_of_opt_hdr, image_len)) {
        return KIRA_SBPE_ERR_BAD_HEADERS;
    }

    uint16_t opt_magic = kira_sbpe_read_le16(image + opt_off);
    if (opt_magic != KIRA_SBPE_OPT_MAGIC_PE32_PLUS) {
        return KIRA_SBPE_ERR_UNSUPPORTED_MAGIC;
    }

    uint32_t size_of_headers     = kira_sbpe_read_le32(image + opt_off + 60U);
    uint32_t checksum            = kira_sbpe_read_le32(image + opt_off + 64U);
    uint16_t subsystem           = kira_sbpe_read_le16(image + opt_off + 68U);
    uint32_t num_rva_and_sizes   = kira_sbpe_read_le32(image + opt_off + 108U);

    size_t checksum_off = opt_off + 64U;
    size_t sec_table_off = opt_off + (size_t)size_of_opt_hdr;
    size_t sec_table_bytes = (size_t)num_sections * 40U;

    if (!kira_sbpe_range_valid(sec_table_off, sec_table_bytes, image_len)) {
        return KIRA_SBPE_ERR_TRUNCATED;
    }
    if ((size_t)size_of_headers > image_len ||
        (size_t)size_of_headers < sec_table_off ||
        (size_t)size_of_headers - sec_table_off < sec_table_bytes) {
        return KIRA_SBPE_ERR_BAD_HEADERS;
    }

    /* Check Security Data Directory (entry index 4 at opt_off + 112 + 4*8 = opt_off + 144). */
    bool has_sec_dir = false;
    size_t sec_dir_off = opt_off + 112U + (KIRA_SBPE_DIR_ENTRY_SECURITY * 8U);
    uint32_t cert_table_offset = 0U;
    uint32_t cert_table_size   = 0U;

    if (num_rva_and_sizes > KIRA_SBPE_DIR_ENTRY_SECURITY) {
        if ((size_t)size_of_opt_hdr < 112U + ((KIRA_SBPE_DIR_ENTRY_SECURITY + 1U) * 8U)) {
            return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
        }
        has_sec_dir       = true;
        cert_table_offset = kira_sbpe_read_le32(image + sec_dir_off);
        cert_table_size   = kira_sbpe_read_le32(image + sec_dir_off + 4U);

        if (cert_table_size > 0U) {
            /* Overflow-safe bounds check using size_t subtraction. */
            if ((size_t)cert_table_offset > image_len ||
                (size_t)cert_table_size > image_len - (size_t)cert_table_offset) {
                return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
            }
            /* Reject Security DataDirectory overlapping PE headers. */
            if ((size_t)cert_table_offset < (size_t)size_of_headers) {
                return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
            }
            /* Per Authenticode spec, Certificate Table resides at end of image (overflow-safe). */
            if ((size_t)cert_table_size != image_len - (size_t)cert_table_offset) {
                return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
            }
            /* Validate 8-byte alignment and WIN_CERTIFICATE header framing only (no ASN.1/PKCS#7). */
            if (((size_t)cert_table_offset & 7U) != 0U || (size_t)cert_table_size < 8U) {
                return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
            }
            size_t cert_pos = 0U;
            while (cert_pos < (size_t)cert_table_size) {
                size_t rem = (size_t)cert_table_size - cert_pos;
                if (rem < 8U) {
                    return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
                }
                uint32_t dw_length =
                    kira_sbpe_read_le32(image + (size_t)cert_table_offset + cert_pos);
                if (dw_length < 8U || (size_t)dw_length > rem) {
                    return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
                }
                size_t entry_len = (size_t)dw_length;
                if (entry_len == rem) {
                    cert_pos += entry_len;
                    break;
                }
                /* Subsequent WIN_CERTIFICATE entries must begin on an 8-byte boundary. */
                size_t pad = (8U - (entry_len & 7U)) & 7U;
                if (pad > rem - entry_len) {
                    return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
                }
                cert_pos += entry_len + pad;
            }
        } else if (cert_table_offset != 0U) {
            return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
        }
    }

    /* 4. Parse & sort non-empty sections by PointerToRawData ascending. */
    kira_sbpe_section_span_t spans[KIRA_SBPE_MAX_SECTIONS];
    size_t span_count = 0U;

    for (size_t i = 0; i < (size_t)num_sections; ++i) {
        const uint8_t *sh = image + sec_table_off + (i * 40U);
        uint32_t raw_size = kira_sbpe_read_le32(sh + 16U);
        uint32_t raw_ptr  = kira_sbpe_read_le32(sh + 20U);

        if (raw_size == 0U) {
            continue;
        }
        if ((size_t)raw_ptr < (size_t)size_of_headers ||
            !kira_sbpe_range_valid((size_t)raw_ptr, (size_t)raw_size, image_len)) {
            return KIRA_SBPE_ERR_BAD_SECTION;
        }
        if (cert_table_size > 0U &&
            !kira_sbpe_range_valid((size_t)raw_ptr, (size_t)raw_size, (size_t)cert_table_offset)) {
            return KIRA_SBPE_ERR_BAD_SECTION;
        }

        /* Stable insertion sort by raw_ptr ascending. */
        size_t pos = span_count;
        while (pos > 0U && spans[pos - 1U].raw_ptr > raw_ptr) {
            spans[pos] = spans[pos - 1U];
            --pos;
        }
        spans[pos].raw_ptr  = raw_ptr;
        spans[pos].raw_size = raw_size;
        ++span_count;
    }

    /* Reject overlapping section raw data spans (overflow-safe). */
    for (size_t i = 1U; i < span_count; ++i) {
        if ((size_t)spans[i - 1U].raw_size >
            (size_t)spans[i].raw_ptr - (size_t)spans[i - 1U].raw_ptr) {
            return KIRA_SBPE_ERR_BAD_SECTION;
        }
    }

    /* 5. Perform Authenticode SHA-256 hashing. */
    kira_sbpe_sha256_ctx_t sha;
    kira_sbpe_sha256_init(&sha);

    /* (a) Hash [0, CheckSum) — skips 4-byte CheckSum. */
    kira_sbpe_sha256_update(&sha, image, checksum_off);
    size_t hashed_bytes = checksum_off;

    if (has_sec_dir) {
        /* (b) Hash [CheckSum + 4, SecurityDataDir) — skips 8-byte Certificate Table entry. */
        size_t after_checksum = checksum_off + 4U;
        kira_sbpe_sha256_update(&sha, image + after_checksum, sec_dir_off - after_checksum);
        hashed_bytes += (sec_dir_off - after_checksum);

        /* (c) Hash [SecurityDataDir + 8, SizeOfHeaders). */
        size_t after_sec_dir = sec_dir_off + 8U;
        kira_sbpe_sha256_update(&sha, image + after_sec_dir, (size_t)size_of_headers - after_sec_dir);
        hashed_bytes += ((size_t)size_of_headers - after_sec_dir);
    } else {
        /* No Security Data Directory: hash [CheckSum + 4, SizeOfHeaders). */
        size_t after_checksum = checksum_off + 4U;
        kira_sbpe_sha256_update(&sha, image + after_checksum, (size_t)size_of_headers - after_checksum);
        hashed_bytes += ((size_t)size_of_headers - after_checksum);
    }

    /* (d) Hash sorted sections and track sum_of_bytes_hashed per MS Authenticode spec. */
    size_t sum_of_bytes_hashed = (size_t)size_of_headers;
    for (size_t i = 0; i < span_count; ++i) {
        kira_sbpe_sha256_update(&sha, image + spans[i].raw_ptr, spans[i].raw_size);
        sum_of_bytes_hashed += (size_t)spans[i].raw_size;
        hashed_bytes += (size_t)spans[i].raw_size;
    }

    /* (e) Hash trailing non-signature bytes (overlay / extra data excluding Certificate Table). */
    size_t non_sig_end = image_len - (size_t)cert_table_size;
    if (sum_of_bytes_hashed > non_sig_end) {
        return KIRA_SBPE_ERR_BAD_SECURITY_DIR;
    }

    size_t trailing_bytes = non_sig_end - sum_of_bytes_hashed;
    if (trailing_bytes > 0U) {
        kira_sbpe_sha256_update(&sha, image + sum_of_bytes_hashed, trailing_bytes);
        hashed_bytes += trailing_bytes;
    }

    kira_sbpe_sha256_final(&sha, out_hash);

    if (out_info != NULL) {
        out_info->machine               = machine;
        out_info->number_of_sections    = num_sections;
        out_info->subsystem             = subsystem;
        out_info->size_of_headers       = size_of_headers;
        out_info->checksum              = checksum;
        out_info->cert_table_offset     = cert_table_offset;
        out_info->cert_table_size       = cert_table_size;
        out_info->total_hashed_bytes    = hashed_bytes;
        out_info->trailing_hashed_bytes = trailing_bytes;
    }

    return KIRA_SBPE_OK;
}

/* ============================================================================
 * UEFI Secure Boot db / dbx Policy Verifier
 * ============================================================================ */

kira_sbpe_policy_result_t kira_sbpe_eval_policy(
    const uint8_t hash[KIRA_SBPE_SHA256_LEN],
    const kira_sbpe_hash_t *db_hashes,
    size_t db_count,
    const kira_sbpe_hash_t *dbx_hashes,
    size_t dbx_count) {
    if (hash == NULL) {
        return KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED;
    }

    /* 1. dbx revocation check ALWAYS takes precedence over db allowlist. */
    if (dbx_hashes != NULL) {
        for (size_t i = 0; i < dbx_count; ++i) {
            if (kira_sbpe_hash_ct_eq(hash, dbx_hashes[i].bytes)) {
                return KIRA_SBPE_POLICY_DENIED_DBX;
            }
        }
    }

    /* 2. db allowlist check. */
    if (db_hashes != NULL) {
        for (size_t i = 0; i < db_count; ++i) {
            if (kira_sbpe_hash_ct_eq(hash, db_hashes[i].bytes)) {
                return KIRA_SBPE_POLICY_ALLOWED_DB;
            }
        }
    }

    /* 3. Not found in dbx or db -> untrusted. */
    return KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED;
}

kira_sbpe_status_t kira_sbpe_verify_image(
    const uint8_t *image,
    size_t image_len,
    const kira_sbpe_hash_t *db_hashes,
    size_t db_count,
    const kira_sbpe_hash_t *dbx_hashes,
    size_t dbx_count,
    uint8_t out_hash[KIRA_SBPE_SHA256_LEN],
    kira_sbpe_policy_result_t *out_policy,
    kira_sbpe_image_info_t *out_info) {
    if (out_policy == NULL) {
        return KIRA_SBPE_ERR_NULL_ARG;
    }

    uint8_t local_hash[KIRA_SBPE_SHA256_LEN];
    uint8_t *hash_dst = (out_hash != NULL) ? out_hash : local_hash;

    kira_sbpe_status_t st =
        kira_sbpe_authenticode_sha256(image, image_len, hash_dst, out_info);
    if (st != KIRA_SBPE_OK) {
        *out_policy = KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED;
        return st;
    }

    *out_policy = kira_sbpe_eval_policy(hash_dst, db_hashes, db_count,
                                        dbx_hashes, dbx_count);
    return KIRA_SBPE_OK;
}

const char *kira_sbpe_policy_str(kira_sbpe_policy_result_t result) {
    switch (result) {
    case KIRA_SBPE_POLICY_ALLOWED_DB:        return "ALLOWED_DB";
    case KIRA_SBPE_POLICY_DENIED_DBX:        return "DENIED_DBX";
    case KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED: return "UNKNOWN_UNTRUSTED";
    default:                                 return "UNKNOWN_POLICY";
    }
}

const char *kira_sbpe_status_str(kira_sbpe_status_t status) {
    switch (status) {
    case KIRA_SBPE_OK:                    return "OK";
    case KIRA_SBPE_ERR_NULL_ARG:          return "NULL_ARG";
    case KIRA_SBPE_ERR_TRUNCATED:         return "TRUNCATED";
    case KIRA_SBPE_ERR_BAD_DOS_MAGIC:     return "BAD_DOS_MAGIC";
    case KIRA_SBPE_ERR_BAD_PE_SIG:        return "BAD_PE_SIG";
    case KIRA_SBPE_ERR_UNSUPPORTED_MAGIC: return "UNSUPPORTED_MAGIC";
    case KIRA_SBPE_ERR_BAD_HEADERS:       return "BAD_HEADERS";
    case KIRA_SBPE_ERR_BAD_SECTION:       return "BAD_SECTION";
    case KIRA_SBPE_ERR_BAD_SECURITY_DIR:  return "BAD_SECURITY_DIR";
    case KIRA_SBPE_ERR_TOO_MANY_SECTIONS: return "TOO_MANY_SECTIONS";
    default:                              return "UNKNOWN_STATUS";
    }
}
