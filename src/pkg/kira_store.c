#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_store.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* =========================================================================
 * Pure C11 ASCII, Endian & Constant-Time Helpers
 * ========================================================================= */

static char ks_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ks_isspace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static bool ks_isxdigit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static bool ks_isalnum(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

static void ks_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static int ks_strcasecmp(const char *a, const char *b) {
    if (a == NULL && b == NULL) {
        return 0;
    }
    if (a == NULL) {
        return -1;
    }
    if (b == NULL) {
        return 1;
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)ks_tolower(*a);
        unsigned char cb = (unsigned char)ks_tolower(*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)ks_tolower(*a) - (int)(unsigned char)ks_tolower(*b);
}

static bool ks_starts_with_ci(const char *haystack, const char *prefix, size_t prefix_len) {
    if (haystack == NULL || prefix == NULL) {
        return false;
    }
    for (size_t i = 0U; i < prefix_len; i++) {
        if (haystack[i] == '\0') {
            return false;
        }
        if (ks_tolower(haystack[i]) != ks_tolower(prefix[i])) {
            return false;
        }
    }
    return true;
}

/* Case-insensitive substring search for a needle of explicit length.
 * Returns byte offset of first match, or -1 if not found. */
static int ks_find_substr_ci(const char *haystack, const char *needle, size_t needle_len) {
    if (haystack == NULL || needle == NULL || needle_len == 0U) {
        return -1;
    }
    size_t hlen = strlen(haystack);
    if (needle_len > hlen) {
        return -1;
    }
    size_t limit = hlen - needle_len;
    for (size_t i = 0U; i <= limit; i++) {
        size_t j = 0U;
        while (j < needle_len &&
               ks_tolower(haystack[i + j]) == ks_tolower(needle[j])) {
            j++;
        }
        if (j == needle_len) {
            return (int)i;
        }
    }
    return -1;
}

/* Case-insensitive search for needle at a word boundary inside haystack. */
static bool ks_has_word_prefix_ci(const char *haystack, const char *needle, size_t needle_len) {
    if (haystack == NULL || needle == NULL || needle_len == 0U) {
        return false;
    }
    size_t hlen = strlen(haystack);
    if (needle_len > hlen) {
        return false;
    }
    for (size_t i = 0U; i + needle_len <= hlen; i++) {
        bool at_boundary = (i == 0U) || !ks_isalnum(haystack[i - 1U]);
        if (at_boundary && ks_starts_with_ci(haystack + i, needle, needle_len)) {
            return true;
        }
    }
    return false;
}

/* Ordered fuzzy subsequence score for query against text (0 if not a subsequence). */
static int32_t ks_fuzzy_subseq_score(const char *text, const char *needle, size_t needle_len) {
    if (text == NULL || needle == NULL || needle_len == 0U) {
        return 0;
    }
    size_t ni = 0U;
    int32_t bonus = 0;
    bool prev_matched = false;

    for (size_t ti = 0U; text[ti] != '\0' && ni < needle_len; ti++) {
        if (ks_tolower(text[ti]) == ks_tolower(needle[ni])) {
            if (prev_matched) {
                bonus += 8;
            }
            if (ti == 0U || !ks_isalnum(text[ti - 1U])) {
                bonus += 10;
            }
            prev_matched = true;
            ni++;
        } else {
            prev_matched = false;
        }
    }
    if (ni < needle_len) {
        return 0;
    }
    return 40 + bonus;
}

static bool ks_ct_hex_equal(const char *a, const char *b) {
    unsigned char diff = 0U;
    for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN; i++) {
        unsigned char ca = (unsigned char)ks_tolower(a[i]);
        unsigned char cb = (unsigned char)ks_tolower(b[i]);
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0U;
}

static bool ks_ct_bytes_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    unsigned char diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static void ks_put_le16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void ks_put_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8U) & 0xFFU);
    out[2] = (uint8_t)((v >> 16U) & 0xFFU);
    out[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void ks_put_le64(uint8_t out[8], uint64_t v) {
    for (size_t i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static uint16_t ks_get_le16(const uint8_t in[2]) {
    return (uint16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8U));
}

static uint32_t ks_get_le32(const uint8_t in[4]) {
    return ((uint32_t)in[0]) |
           ((uint32_t)in[1] << 8U) |
           ((uint32_t)in[2] << 16U) |
           ((uint32_t)in[3] << 24U);
}

static uint64_t ks_get_le64(const uint8_t in[8]) {
    uint64_t v = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        v |= ((uint64_t)in[i] << (i * 8U));
    }
    return v;
}

/* =========================================================================
 * Self-Contained FIPS 180-4 SHA-256 (0 B .bss, 0 B .data)
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} ks_sha256_ctx_t;

static const uint32_t ks_sha256_k[64] = {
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

static uint32_t ks_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static void ks_sha256_compress(ks_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; i++) {
        w[i] = ((uint32_t)block[i * 4U] << 24U) |
               ((uint32_t)block[i * 4U + 1U] << 16U) |
               ((uint32_t)block[i * 4U + 2U] << 8U) |
               ((uint32_t)block[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = ks_rotr32(w[i - 15U], 7U) ^ ks_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = ks_rotr32(w[i - 2U], 17U) ^ ks_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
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

    for (size_t i = 0U; i < 64U; i++) {
        uint32_t s1 = ks_rotr32(e, 6U) ^ ks_rotr32(e, 11U) ^ ks_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + ks_sha256_k[i] + w[i];
        uint32_t s0 = ks_rotr32(a, 2U) ^ ks_rotr32(a, 13U) ^ ks_rotr32(a, 22U);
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

static void ks_sha256_init(ks_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0U;
    ctx->buf_len = 0U;
}

static void ks_sha256_update(ks_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0U || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t offset = 0U;

    if (ctx->buf_len > 0U) {
        size_t space = sizeof(ctx->buf) - ctx->buf_len;
        size_t take = (len < space) ? len : space;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == sizeof(ctx->buf)) {
            ks_sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0U;
        }
    }

    while (offset + 64U <= len) {
        ks_sha256_compress(ctx, data + offset);
        offset += 64U;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buf, data + offset, rem);
        ctx->buf_len = rem;
    }
}

static void ks_sha256_final(ks_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->total_len * 8U;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, sizeof(ctx->buf) - ctx->buf_len);
        ks_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    for (size_t i = 0U; i < 8U; i++) {
        ctx->buf[56U + i] = (uint8_t)((total_bits >> ((7U - i) * 8U)) & 0xFFU);
    }
    ks_sha256_compress(ctx, ctx->buf);

    for (size_t i = 0U; i < 8U; i++) {
        out[i * 4U]      = (uint8_t)((ctx->state[i] >> 24U) & 0xFFU);
        out[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16U) & 0xFFU);
        out[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8U) & 0xFFU);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
}

static void ks_sha256_to_hex(const uint8_t digest[32], char out_hex[KIRA_STORE_SHA256_BUF_SIZE]) {
    static const char ks_hex_chars[] = "0123456789abcdef";
    for (size_t i = 0U; i < 32U; i++) {
        out_hex[i * 2U]      = ks_hex_chars[(digest[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = ks_hex_chars[digest[i] & 0x0FU];
    }
    out_hex[KIRA_STORE_SHA256_HEX_LEN] = '\0';
}

/* =========================================================================
 * Entry Validation & Normalization
 * ========================================================================= */

static bool ks_valid_runtime(kira_store_runtime_t rt) {
    return (unsigned int)rt < KIRA_STORE_RUNTIME_COUNT;
}

static bool ks_valid_status(kira_store_status_t st) {
    return (unsigned int)st < KIRA_STORE_STATUS_COUNT;
}

static int ks_validate_entry(const kira_store_entry_t *entry) {
    if (entry == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (entry->id[0] == '\0' || entry->name[0] == '\0' ||
        entry->version[0] == '\0' || entry->category[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!ks_valid_runtime(entry->runtime) || !ks_valid_status(entry->status)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(entry->sha256_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    if (entry->rating_x10 > 50U) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (entry->verity_digest[0] != '\0' &&
        !kira_store_validate_sha256_hex(entry->verity_digest)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    if (entry->manifest_root_hex[0] != '\0' &&
        !kira_store_validate_sha256_hex(entry->manifest_root_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    return KIRA_STORE_OK;
}

static void ks_normalize_entry(kira_store_entry_t *dst, const kira_store_entry_t *src) {
    *dst = *src;
    dst->id[KIRA_STORE_ID_MAX - 1U] = '\0';
    dst->name[KIRA_STORE_NAME_MAX - 1U] = '\0';
    dst->version[KIRA_STORE_VERSION_MAX - 1U] = '\0';
    dst->installed_version[KIRA_STORE_VERSION_MAX - 1U] = '\0';
    dst->category[KIRA_STORE_CATEGORY_MAX - 1U] = '\0';
    dst->publisher[KIRA_STORE_PUBLISHER_MAX - 1U] = '\0';
    dst->description[KIRA_STORE_DESC_MAX - 1U] = '\0';
    dst->tags[KIRA_STORE_TAGS_MAX - 1U] = '\0';

    for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN; i++) {
        dst->sha256_hex[i] = ks_tolower(src->sha256_hex[i]);
    }
    dst->sha256_hex[KIRA_STORE_SHA256_HEX_LEN] = '\0';

    if (src->verity_digest[0] != '\0') {
        for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN && src->verity_digest[i] != '\0'; i++) {
            dst->verity_digest[i] = ks_tolower(src->verity_digest[i]);
        }
        dst->verity_digest[KIRA_STORE_SHA256_HEX_LEN] = '\0';
    } else {
        dst->verity_digest[0] = '\0';
    }

    if (src->manifest_root_hex[0] != '\0') {
        for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN && src->manifest_root_hex[i] != '\0'; i++) {
            dst->manifest_root_hex[i] = ks_tolower(src->manifest_root_hex[i]);
        }
        dst->manifest_root_hex[KIRA_STORE_SHA256_HEX_LEN] = '\0';
    } else {
        dst->manifest_root_hex[0] = '\0';
    }

    if (dst->status == AVAILABLE) {
        dst->installed_version[0] = '\0';
    } else if (dst->status == INSTALLED && dst->installed_version[0] == '\0') {
        ks_copy_str(dst->installed_version, sizeof(dst->installed_version), dst->version);
    }
}

/* =========================================================================
 * Lifecycle & Validation API
 * ========================================================================= */

void kira_store_init(kira_store_catalog_t *cat) {
    if (cat == NULL) {
        return;
    }
    memset(cat, 0, sizeof(*cat));
}

void kira_store_entry_init(kira_store_entry_t *entry) {
    if (entry == NULL) {
        return;
    }
    memset(entry, 0, sizeof(*entry));
    entry->runtime = NATIVE_KIRA;
    entry->status = AVAILABLE;
}

void kira_store_filter_init(kira_store_filter_t *filter) {
    if (filter == NULL) {
        return;
    }
    memset(filter, 0, sizeof(*filter));
}

bool kira_store_validate_sha256_hex(const char *hex) {
    if (hex == NULL) {
        return false;
    }
    size_t i = 0U;
    while (hex[i] != '\0') {
        if (i >= KIRA_STORE_SHA256_HEX_LEN || !ks_isxdigit(hex[i])) {
            return false;
        }
        i++;
    }
    return i == KIRA_STORE_SHA256_HEX_LEN;
}

static int ks_find_index(const kira_store_catalog_t *cat, const char *id) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return -1;
    }
    for (size_t i = 0U; i < cat->count; i++) {
        if (strcmp(cat->entries[i].id, id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int kira_store_add(kira_store_catalog_t *cat, const kira_store_entry_t *entry) {
    if (cat == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    int vr = ks_validate_entry(entry);
    if (vr != KIRA_STORE_OK) {
        return vr;
    }
    if (ks_find_index(cat, entry->id) >= 0) {
        return KIRA_STORE_ERR_DUPLICATE;
    }
    if (cat->count >= KIRA_STORE_MAX_ENTRIES) {
        return KIRA_STORE_ERR_FULL;
    }
    ks_normalize_entry(&cat->entries[cat->count], entry);
    cat->count++;
    return KIRA_STORE_OK;
}

int kira_store_upsert(kira_store_catalog_t *cat, const kira_store_entry_t *entry) {
    if (cat == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    int vr = ks_validate_entry(entry);
    if (vr != KIRA_STORE_OK) {
        return vr;
    }
    int idx = ks_find_index(cat, entry->id);
    if (idx >= 0) {
        ks_normalize_entry(&cat->entries[(size_t)idx], entry);
        return KIRA_STORE_OK;
    }
    if (cat->count >= KIRA_STORE_MAX_ENTRIES) {
        return KIRA_STORE_ERR_FULL;
    }
    ks_normalize_entry(&cat->entries[cat->count], entry);
    cat->count++;
    return KIRA_STORE_OK;
}

int kira_store_remove(kira_store_catalog_t *cat, const char *id) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    int idx = ks_find_index(cat, id);
    if (idx < 0) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    size_t pos = (size_t)idx;
    if (pos + 1U < cat->count) {
        memmove(&cat->entries[pos],
                &cat->entries[pos + 1U],
                (cat->count - pos - 1U) * sizeof(kira_store_entry_t));
    }
    cat->count--;
    memset(&cat->entries[cat->count], 0, sizeof(kira_store_entry_t));
    return KIRA_STORE_OK;
}

const kira_store_entry_t *kira_store_find_by_id(const kira_store_catalog_t *cat,
                                                const char *id) {
    int idx = ks_find_index(cat, id);
    if (idx < 0) {
        return NULL;
    }
    return &cat->entries[(size_t)idx];
}

kira_store_entry_t *kira_store_find_mut(kira_store_catalog_t *cat,
                                        const char *id) {
    int idx = ks_find_index(cat, id);
    if (idx < 0) {
        return NULL;
    }
    return &cat->entries[(size_t)idx];
}

/* =========================================================================
 * Built-in KiraOS v1.1.0 Multi-OS Seed Catalog
 * ========================================================================= */

int kira_store_seed_defaults(kira_store_catalog_t *cat) {
    if (cat == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }

    static const kira_store_entry_t defaults[] = {
        /* NATIVE_KIRA */
        {
            "org.kiraos.terminal", "Kira Terminal", "1.1.0", "1.1.0",
            "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
            14U, "System", "KiraOS Core Team",
            "GPU-accelerated VT220/xterm terminal with split panes and Wayland IME.",
            "shell,cli,vt100,console,dev",
            NATIVE_KIRA, INSTALLED, 49U, 185000U,
            "", false, "", 0U
        },
        {
            "org.kiraos.files", "Kira Files", "1.1.2", "1.0.9",
            "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            22U, "Utilities", "KiraOS Core Team",
            "Dual-pane native file manager with OverlayFS snapshots and archive preview.",
            "explorer,storage,folders,zip,overlayfs",
            NATIVE_KIRA, UPDATE_READY, 47U, 162000U,
            "", false, "", 0U
        },
        {
            "org.kiraos.studio", "Kira Screen Studio", "1.1.0", "",
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            48U, "Media", "KiraOS Core Team",
            "Low-overhead Delta-RLE screen recorder and frame-accurate clip editor.",
            "video,record,capture,rle,screencast",
            NATIVE_KIRA, AVAILABLE, 48U, 94000U,
            "", false, "", 0U
        },
        /* WINDOWS_PROTON */
        {
            "com.valvesoftware.steam", "Steam (Proton)", "2.10.91", "2.10.91",
            "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            640U, "Gaming", "Valve Corporation",
            "PC gaming storefront and Proton DXVK/VKD3D compatibility runtime.",
            "games,directx,vulkan,win32,pe32",
            WINDOWS_PROTON, INSTALLED, 48U, 520000U,
            "", false, "", 0U
        },
        {
            "com.foobar2000.player", "foobar2000", "2.24.1", "",
            "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
            18U, "Media", "Peter Pawlowski",
            "Audiophile Windows music player running cleanly via Kira Proton bridge.",
            "audio,flac,mp3,music,win32",
            WINDOWS_PROTON, AVAILABLE, 46U, 73000U,
            "", false, "", 0U
        },
        {
            "org.notepadpp.editor", "Notepad++", "8.7.5", "8.6.9",
            "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            26U, "Development", "Don Ho",
            "Fast source code and plain-text editor with multi-tab macros.",
            "code,text,editor,syntax,windows",
            WINDOWS_PROTON, UPDATE_READY, 47U, 210000U,
            "", false, "", 0U
        },
        /* ANDROID_WAYDROID */
        {
            "com.whatsapp.android", "WhatsApp Messenger", "2.26.18", "2.26.18",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            142U, "Social", "WhatsApp LLC",
            "End-to-end encrypted messaging, voice, and HD video calls via Waydroid.",
            "chat,messaging,calls,android,apk",
            ANDROID_WAYDROID, INSTALLED, 45U, 890000U,
            "", false, "", 0U
        },
        {
            "com.spotify.music", "Spotify", "9.0.12", "",
            "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
            118U, "Media", "Spotify AB",
            "Music and podcast streaming with offline playlists inside Waydroid.",
            "music,podcasts,streaming,audio,android",
            ANDROID_WAYDROID, AVAILABLE, 46U, 740000U,
            "", false, "", 0U
        },
        {
            "com.mihoyo.genshin", "Genshin Impact", "5.4.0", "5.3.0",
            "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
            4850U, "Gaming", "HoYoverse",
            "Open-world action RPG with hardware Vulkan passthrough on Waydroid.",
            "rpg,anime,openworld,vulkan,android",
            ANDROID_WAYDROID, UPDATE_READY, 47U, 610000U,
            "", false, "", 0U
        },
        /* LINUX_ELF */
        {
            "org.blender.blender", "Blender", "4.3.2", "",
            "2c624232cdd221771294dfbb310aca000a0df6ac8b66b696d90ef06fdefb64a3",
            395U, "Creativity", "Blender Foundation",
            "Open-source 3D modeling, sculpting, animation, and Cycles rendering suite.",
            "3d,cad,animation,render,elf64,linux",
            LINUX_ELF, AVAILABLE, 49U, 310000U,
            "", false, "", 0U
        },
        {
            "com.visualstudio.code", "Visual Studio Code", "1.96.2", "1.96.2",
            "19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7",
            312U, "Development", "Microsoft",
            "Extensible code editor with integrated Git, LSP, and remote debugging.",
            "ide,code,git,typescript,c11,linux",
            LINUX_ELF, INSTALLED, 48U, 670000U,
            "", false, "", 0U
        },
        {
            "org.gimp.gimp", "GIMP", "3.0.0", "",
            "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5",
            245U, "Creativity", "GIMP Team",
            "GNU Image Manipulation Program for retouching, compositing, and painting.",
            "photo,image,graphics,layers,linux",
            LINUX_ELF, AVAILABLE, 45U, 260000U,
            "", false, "", 0U
        },
        /* CHROME_PWA */
        {
            "com.figma.pwa", "Figma Web", "124.5.0", "",
            "4fc82b26aecb47d2868c4efbe3581732a3e7cbcc6c2efb32062c08170a05eeb8",
            6U, "Creativity", "Figma Inc.",
            "Collaborative interface design and prototyping workspace as a Chrome PWA.",
            "ui,ux,design,vector,web,pwa",
            CHROME_PWA, AVAILABLE, 48U, 410000U,
            "", false, "", 0U
        },
        {
            "com.google.docs.pwa", "Google Docs", "2026.12", "2026.12",
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            4U, "Productivity", "Google LLC",
            "Cloud document authoring with offline sync and real-time collaboration.",
            "docs,office,writing,cloud,pwa",
            CHROME_PWA, INSTALLED, 47U, 950000U,
            "", false, "", 0U
        },
        {
            "so.notion.pwa", "Notion", "4.1.0", "4.0.2",
            "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
            8U, "Productivity", "Notion Labs",
            "All-in-one notes, kanban boards, wikis, and personal knowledge base PWA.",
            "notes,wiki,tasks,workspace,pwa",
            CHROME_PWA, UPDATE_READY, 46U, 480000U,
            "", false, "", 0U
        }
    };

    size_t count = sizeof(defaults) / sizeof(defaults[0]);
    for (size_t i = 0U; i < count; i++) {
        int rc = kira_store_upsert(cat, &defaults[i]);
        if (rc != KIRA_STORE_OK) {
            return rc;
        }
    }
    return KIRA_STORE_OK;
}

/* =========================================================================
 * Install Status, Generation Binding & Integrity Verification API
 * ========================================================================= */

int kira_store_mark_installed(kira_store_catalog_t *cat, const char *id) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_entry_t *e = kira_store_find_mut(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    e->status = INSTALLED;
    ks_copy_str(e->installed_version, sizeof(e->installed_version), e->version);
    return KIRA_STORE_OK;
}

int kira_store_mark_available(kira_store_catalog_t *cat, const char *id) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_entry_t *e = kira_store_find_mut(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    e->status = AVAILABLE;
    e->installed_version[0] = '\0';
    return KIRA_STORE_OK;
}

int kira_store_publish_update(kira_store_catalog_t *cat,
                              const char *id,
                              const char *new_version,
                              const char *new_sha256_hex,
                              uint32_t new_size_mb) {
    if (cat == NULL || id == NULL || id[0] == '\0' ||
        new_version == NULL || new_version[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(new_sha256_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    kira_store_entry_t *e = kira_store_find_mut(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }

    ks_copy_str(e->version, sizeof(e->version), new_version);
    for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN; i++) {
        e->sha256_hex[i] = ks_tolower(new_sha256_hex[i]);
    }
    e->sha256_hex[KIRA_STORE_SHA256_HEX_LEN] = '\0';
    e->size_mb = new_size_mb;

    if (e->status == INSTALLED || e->status == UPDATE_READY) {
        if (strcmp(e->installed_version, e->version) != 0) {
            e->status = UPDATE_READY;
        } else {
            e->status = INSTALLED;
        }
    }
    return KIRA_STORE_OK;
}

int kira_store_apply_update(kira_store_catalog_t *cat, const char *id) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_entry_t *e = kira_store_find_mut(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    if (e->status != UPDATE_READY) {
        return KIRA_STORE_ERR_INVALID_STATE;
    }
    e->status = INSTALLED;
    ks_copy_str(e->installed_version, sizeof(e->installed_version), e->version);
    return KIRA_STORE_OK;
}

int kira_store_bind_committed_gen(kira_store_catalog_t *cat,
                                  const char *id,
                                  const char manifest_root_hex[KIRA_STORE_SHA256_BUF_SIZE],
                                  uint64_t security_epoch) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(manifest_root_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    kira_store_entry_t *e = kira_store_find_mut(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    if (e->status != UPDATE_READY && e->status != INSTALLED) {
        return KIRA_STORE_ERR_INVALID_STATE;
    }
    if (security_epoch < e->security_epoch) {
        return KIRA_STORE_ERR_ROLLBACK;
    }

    for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN; i++) {
        e->manifest_root_hex[i] = ks_tolower(manifest_root_hex[i]);
    }
    e->manifest_root_hex[KIRA_STORE_SHA256_HEX_LEN] = '\0';
    e->security_epoch = security_epoch;

    if (e->status == UPDATE_READY) {
        e->status = INSTALLED;
        ks_copy_str(e->installed_version, sizeof(e->installed_version), e->version);
    }
    return KIRA_STORE_OK;
}

int kira_store_verify_digest(const kira_store_catalog_t *cat,
                             const char *id,
                             const char *sha256_hex) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(sha256_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    const kira_store_entry_t *e = kira_store_find_by_id(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    return ks_ct_hex_equal(e->sha256_hex, sha256_hex)
               ? KIRA_STORE_OK
               : KIRA_STORE_ERR_INVALID_SHA256;
}

int kira_store_verify_manifest_root(const kira_store_catalog_t *cat,
                                    const char *id,
                                    const char *manifest_root_hex) {
    if (cat == NULL || id == NULL || id[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(manifest_root_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    const kira_store_entry_t *e = kira_store_find_by_id(cat, id);
    if (e == NULL) {
        return KIRA_STORE_ERR_NOT_FOUND;
    }
    if (e->manifest_root_hex[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_STATE;
    }
    return ks_ct_hex_equal(e->manifest_root_hex, manifest_root_hex)
               ? KIRA_STORE_OK
               : KIRA_STORE_ERR_INVALID_SHA256;
}

static void ks_hash_cstr(ks_sha256_ctx_t *ctx, const char *s, size_t max_len) {
    size_t len = 0U;
    while (len < max_len && s[len] != '\0') {
        len++;
    }
    uint8_t len_le[4];
    ks_put_le32(len_le, (uint32_t)len);
    ks_sha256_update(ctx, len_le, sizeof(len_le));
    if (len > 0U) {
        ks_sha256_update(ctx, (const uint8_t *)s, len);
    }
}

int kira_store_entry_digest_hex(const kira_store_entry_t *entry,
                                char out_hex[KIRA_STORE_SHA256_BUF_SIZE]) {
    if (entry == NULL || out_hex == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    int vr = ks_validate_entry(entry);
    if (vr != KIRA_STORE_OK) {
        return vr;
    }

    static const uint8_t ks_entry_domain[] = {
        'K', 'I', 'R', 'A', '-', 'S', 'T', 'O', 'R', 'E', '-',
        'E', 'N', 'T', 'R', 'Y', '-', 'v', '1', 0U
    };

    ks_sha256_ctx_t ctx;
    ks_sha256_init(&ctx);
    ks_sha256_update(&ctx, ks_entry_domain, sizeof(ks_entry_domain));
    ks_hash_cstr(&ctx, entry->id, KIRA_STORE_ID_MAX);
    ks_hash_cstr(&ctx, entry->name, KIRA_STORE_NAME_MAX);
    ks_hash_cstr(&ctx, entry->version, KIRA_STORE_VERSION_MAX);
    ks_hash_cstr(&ctx, entry->installed_version, KIRA_STORE_VERSION_MAX);
    ks_hash_cstr(&ctx, entry->sha256_hex, KIRA_STORE_SHA256_BUF_SIZE);
    ks_hash_cstr(&ctx, entry->verity_digest, KIRA_STORE_SHA256_BUF_SIZE);
    ks_hash_cstr(&ctx, entry->manifest_root_hex, KIRA_STORE_SHA256_BUF_SIZE);

    uint8_t meta[21];
    ks_put_le32(meta + 0U, entry->size_mb);
    ks_put_le32(meta + 4U, (uint32_t)entry->runtime);
    ks_put_le32(meta + 8U, (uint32_t)entry->status);
    meta[12] = entry->verity_enforced ? 1U : 0U;
    ks_put_le64(meta + 13U, entry->security_epoch);
    ks_sha256_update(&ctx, meta, sizeof(meta));

    uint8_t digest[32];
    ks_sha256_final(&ctx, digest);
    ks_sha256_to_hex(digest, out_hex);
    return KIRA_STORE_OK;
}

int kira_store_set_verity(kira_store_entry_t *e,
                          const char *hex_digest,
                          bool enforced) {
    if (e == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(hex_digest)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }
    for (size_t i = 0U; i < KIRA_STORE_SHA256_HEX_LEN; i++) {
        e->verity_digest[i] = ks_tolower(hex_digest[i]);
    }
    e->verity_digest[KIRA_STORE_SHA256_HEX_LEN] = '\0';
    e->verity_enforced = enforced;
    return KIRA_STORE_OK;
}

/* =========================================================================
 * FD-Pinned (O_NOFOLLOW | O_CLOEXEC) Atomic Staging & Durability API
 * ========================================================================= */

#define KS_BASENAME_MAX      128U
#define KS_TMP_NAME_BUF      256U
#define KS_TMP_RETRIES       64U
#define KS_IO_BUF_SIZE       4096U
#define KS_SNAPSHOT_HDR_SIZE 16U
#define KS_SNAPSHOT_TRL_SIZE 32U
#define KS_RECORD_WIRE_SIZE  879U

static bool ks_valid_basename(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    size_t len = 0U;
    while (name[len] != '\0') {
        unsigned char ch = (unsigned char)name[len];
        if (len >= KS_BASENAME_MAX || ch == '/' || ch < 0x20U || ch > 0x7EU) {
            return false;
        }
        len++;
    }
    return len > 0U;
}

static int ks_fsync_retry(int fd) {
    if (fd < 0) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    for (;;) {
        if (fsync(fd) == 0) {
            return KIRA_STORE_OK;
        }
        if (errno == EINTR) {
            continue;
        }
        return KIRA_STORE_ERR_IO;
    }
}

static int ks_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0U;
    while (written < len) {
        size_t remain = len - written;
        size_t chunk = (remain > (size_t)SSIZE_MAX) ? (size_t)SSIZE_MAX : remain;
        ssize_t n = write(fd, buf + written, chunk);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_STORE_ERR_IO;
        }
        if (n == 0) {
            return KIRA_STORE_ERR_IO;
        }
        written += (size_t)n;
    }
    return KIRA_STORE_OK;
}

static int ks_pread_exact(int fd, uint8_t *buf, size_t len, uint64_t offset) {
    size_t total = 0U;
    while (total < len) {
        uint64_t cur_off = 0U;
        if (__builtin_add_overflow(offset, (uint64_t)total, &cur_off) ||
            cur_off > (uint64_t)INT64_MAX) {
            return KIRA_STORE_ERR_INVALID_ARG;
        }
        size_t remain = len - total;
        size_t chunk = (remain > (size_t)SSIZE_MAX) ? (size_t)SSIZE_MAX : remain;
        ssize_t n = pread(fd, buf + total, chunk, (off_t)cur_off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_STORE_ERR_IO;
        }
        if (n == 0) {
            return KIRA_STORE_ERR_INTEGRITY;
        }
        total += (size_t)n;
    }
    return KIRA_STORE_OK;
}

static int ks_create_temp_pinned(int dirfd,
                                 const char *final_name,
                                 uint32_t mode,
                                 char tmp_name[KS_TMP_NAME_BUF]) {
    unsigned long pid = (unsigned long)getpid();
    mode_t create_mode = (mode_t)(mode & 0777U);

    for (unsigned int attempt = 0U; attempt < KS_TMP_RETRIES; attempt++) {
        int n = snprintf(tmp_name, KS_TMP_NAME_BUF, ".tmp.%s.%lu.%u",
                         final_name, pid, attempt);
        if (n <= 0 || (size_t)n >= KS_TMP_NAME_BUF) {
            return KIRA_STORE_ERR_INVALID_ARG;
        }
        int fd = openat(dirfd, tmp_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        create_mode);
        if (fd >= 0) {
            return fd;
        }
        if (errno == EEXIST) {
            continue;
        }
        return KIRA_STORE_ERR_IO;
    }
    return KIRA_STORE_ERR_IO;
}

int kira_store_open_dir_pinned(const char *dir_path) {
    if (dir_path == NULL || dir_path[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    int dirfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return KIRA_STORE_ERR_IO;
    }
    struct stat st;
    if (fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(dirfd);
        return KIRA_STORE_ERR_IO;
    }
    return dirfd;
}

int kira_store_fsync_dir_fd(int dirfd) {
    return ks_fsync_retry(dirfd);
}

int kira_store_verify_fd_sha256(int fd,
                                const char *expected_hex,
                                uint64_t *out_bytes) {
    if (fd < 0) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (!kira_store_validate_sha256_hex(expected_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }

    struct stat st_before;
    if (fstat(fd, &st_before) != 0 || !S_ISREG(st_before.st_mode) || st_before.st_size < 0) {
        return KIRA_STORE_ERR_IO;
    }

    uint64_t target_size = (uint64_t)st_before.st_size;
    uint64_t offset = 0U;
    uint8_t io_buf[KS_IO_BUF_SIZE];
    ks_sha256_ctx_t ctx;
    ks_sha256_init(&ctx);

    while (offset < target_size) {
        uint64_t remain = target_size - offset;
        size_t to_read = (remain < sizeof(io_buf)) ? (size_t)remain : sizeof(io_buf);
        int rc = ks_pread_exact(fd, io_buf, to_read, offset);
        if (rc != KIRA_STORE_OK) {
            return rc;
        }
        ks_sha256_update(&ctx, io_buf, to_read);
        uint64_t next_off = 0U;
        if (__builtin_add_overflow(offset, (uint64_t)to_read, &next_off)) {
            return KIRA_STORE_ERR_INTEGRITY;
        }
        offset = next_off;
    }

    struct stat st_after;
    if (fstat(fd, &st_after) != 0 ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino ||
        st_after.st_size != st_before.st_size) {
        return KIRA_STORE_ERR_INTEGRITY;
    }

    uint8_t digest[32];
    char actual_hex[KIRA_STORE_SHA256_BUF_SIZE];
    ks_sha256_final(&ctx, digest);
    ks_sha256_to_hex(digest, actual_hex);

    if (!ks_ct_hex_equal(actual_hex, expected_hex)) {
        return KIRA_STORE_ERR_INTEGRITY;
    }
    if (out_bytes != NULL) {
        *out_bytes = offset;
    }
    return KIRA_STORE_OK;
}

int kira_store_stage_write_atomic(int dirfd,
                                  const char *final_name,
                                  const uint8_t *data,
                                  size_t data_len,
                                  uint32_t mode,
                                  const char *expected_sha256_hex) {
    if (dirfd < 0 || !ks_valid_basename(final_name) || (data == NULL && data_len > 0U)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (expected_sha256_hex != NULL) {
        if (!kira_store_validate_sha256_hex(expected_sha256_hex)) {
            return KIRA_STORE_ERR_INVALID_SHA256;
        }
        ks_sha256_ctx_t ctx;
        uint8_t digest[32];
        char actual_hex[KIRA_STORE_SHA256_BUF_SIZE];
        ks_sha256_init(&ctx);
        ks_sha256_update(&ctx, data, data_len);
        ks_sha256_final(&ctx, digest);
        ks_sha256_to_hex(digest, actual_hex);
        if (!ks_ct_hex_equal(actual_hex, expected_sha256_hex)) {
            return KIRA_STORE_ERR_INTEGRITY;
        }
    }

    char tmp_name[KS_TMP_NAME_BUF];
    int tmp_fd = ks_create_temp_pinned(dirfd, final_name, mode, tmp_name);
    if (tmp_fd < 0) {
        return tmp_fd;
    }

    int rc = KIRA_STORE_OK;
    if (data_len > 0U) {
        rc = ks_write_all(tmp_fd, data, data_len);
    }
    if (rc == KIRA_STORE_OK && fchmod(tmp_fd, (mode_t)(mode & 0777U)) != 0) {
        rc = KIRA_STORE_ERR_IO;
    }
    if (rc == KIRA_STORE_OK) {
        rc = ks_fsync_retry(tmp_fd);
    }
    if (close(tmp_fd) != 0 && rc == KIRA_STORE_OK) {
        rc = KIRA_STORE_ERR_IO;
    }
    if (rc != KIRA_STORE_OK) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    if (renameat(dirfd, tmp_name, dirfd, final_name) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return KIRA_STORE_ERR_IO;
    }

    return kira_store_fsync_dir_fd(dirfd);
}

static void ks_serialize_entry(const kira_store_entry_t *e, uint8_t out[KS_RECORD_WIRE_SIZE]) {
    memset(out, 0, KS_RECORD_WIRE_SIZE);
    size_t pos = 0U;

    memcpy(out + pos, e->id, KIRA_STORE_ID_MAX);
    pos += KIRA_STORE_ID_MAX;
    memcpy(out + pos, e->name, KIRA_STORE_NAME_MAX);
    pos += KIRA_STORE_NAME_MAX;
    memcpy(out + pos, e->version, KIRA_STORE_VERSION_MAX);
    pos += KIRA_STORE_VERSION_MAX;
    memcpy(out + pos, e->installed_version, KIRA_STORE_VERSION_MAX);
    pos += KIRA_STORE_VERSION_MAX;
    memcpy(out + pos, e->sha256_hex, KIRA_STORE_SHA256_BUF_SIZE);
    pos += KIRA_STORE_SHA256_BUF_SIZE;
    ks_put_le32(out + pos, e->size_mb);
    pos += 4U;
    memcpy(out + pos, e->category, KIRA_STORE_CATEGORY_MAX);
    pos += KIRA_STORE_CATEGORY_MAX;
    memcpy(out + pos, e->publisher, KIRA_STORE_PUBLISHER_MAX);
    pos += KIRA_STORE_PUBLISHER_MAX;
    memcpy(out + pos, e->description, KIRA_STORE_DESC_MAX);
    pos += KIRA_STORE_DESC_MAX;
    memcpy(out + pos, e->tags, KIRA_STORE_TAGS_MAX);
    pos += KIRA_STORE_TAGS_MAX;
    ks_put_le32(out + pos, (uint32_t)e->runtime);
    pos += 4U;
    ks_put_le32(out + pos, (uint32_t)e->status);
    pos += 4U;
    ks_put_le16(out + pos, e->rating_x10);
    pos += 2U;
    out[pos] = e->verity_enforced ? 1U : 0U;
    pos += 1U;
    out[pos] = 0U;
    pos += 1U;
    ks_put_le32(out + pos, e->downloads);
    pos += 4U;
    memcpy(out + pos, e->verity_digest, KIRA_STORE_SHA256_BUF_SIZE);
    pos += KIRA_STORE_SHA256_BUF_SIZE;
    memcpy(out + pos, e->manifest_root_hex, KIRA_STORE_SHA256_BUF_SIZE);
    pos += KIRA_STORE_SHA256_BUF_SIZE;
    ks_put_le64(out + pos, e->security_epoch);
}

static void ks_deserialize_entry(const uint8_t in[KS_RECORD_WIRE_SIZE], kira_store_entry_t *e) {
    kira_store_entry_init(e);
    size_t pos = 0U;

    memcpy(e->id, in + pos, KIRA_STORE_ID_MAX);
    e->id[KIRA_STORE_ID_MAX - 1U] = '\0';
    pos += KIRA_STORE_ID_MAX;

    memcpy(e->name, in + pos, KIRA_STORE_NAME_MAX);
    e->name[KIRA_STORE_NAME_MAX - 1U] = '\0';
    pos += KIRA_STORE_NAME_MAX;

    memcpy(e->version, in + pos, KIRA_STORE_VERSION_MAX);
    e->version[KIRA_STORE_VERSION_MAX - 1U] = '\0';
    pos += KIRA_STORE_VERSION_MAX;

    memcpy(e->installed_version, in + pos, KIRA_STORE_VERSION_MAX);
    e->installed_version[KIRA_STORE_VERSION_MAX - 1U] = '\0';
    pos += KIRA_STORE_VERSION_MAX;

    memcpy(e->sha256_hex, in + pos, KIRA_STORE_SHA256_BUF_SIZE);
    e->sha256_hex[KIRA_STORE_SHA256_BUF_SIZE - 1U] = '\0';
    pos += KIRA_STORE_SHA256_BUF_SIZE;

    e->size_mb = ks_get_le32(in + pos);
    pos += 4U;

    memcpy(e->category, in + pos, KIRA_STORE_CATEGORY_MAX);
    e->category[KIRA_STORE_CATEGORY_MAX - 1U] = '\0';
    pos += KIRA_STORE_CATEGORY_MAX;

    memcpy(e->publisher, in + pos, KIRA_STORE_PUBLISHER_MAX);
    e->publisher[KIRA_STORE_PUBLISHER_MAX - 1U] = '\0';
    pos += KIRA_STORE_PUBLISHER_MAX;

    memcpy(e->description, in + pos, KIRA_STORE_DESC_MAX);
    e->description[KIRA_STORE_DESC_MAX - 1U] = '\0';
    pos += KIRA_STORE_DESC_MAX;

    memcpy(e->tags, in + pos, KIRA_STORE_TAGS_MAX);
    e->tags[KIRA_STORE_TAGS_MAX - 1U] = '\0';
    pos += KIRA_STORE_TAGS_MAX;

    e->runtime = (kira_store_runtime_t)ks_get_le32(in + pos);
    pos += 4U;

    e->status = (kira_store_status_t)ks_get_le32(in + pos);
    pos += 4U;

    e->rating_x10 = ks_get_le16(in + pos);
    pos += 2U;

    e->verity_enforced = (in[pos] != 0U);
    pos += 2U; /* flag + reserved pad */

    e->downloads = ks_get_le32(in + pos);
    pos += 4U;

    memcpy(e->verity_digest, in + pos, KIRA_STORE_SHA256_BUF_SIZE);
    e->verity_digest[KIRA_STORE_SHA256_BUF_SIZE - 1U] = '\0';
    pos += KIRA_STORE_SHA256_BUF_SIZE;

    memcpy(e->manifest_root_hex, in + pos, KIRA_STORE_SHA256_BUF_SIZE);
    e->manifest_root_hex[KIRA_STORE_SHA256_BUF_SIZE - 1U] = '\0';
    pos += KIRA_STORE_SHA256_BUF_SIZE;

    e->security_epoch = ks_get_le64(in + pos);
}

int kira_store_save_catalog_atomic(const kira_store_catalog_t *cat,
                                   int dirfd,
                                   const char *filename,
                                   char out_digest_hex[KIRA_STORE_SHA256_BUF_SIZE]) {
    if (cat == NULL || dirfd < 0 || !ks_valid_basename(filename) ||
        cat->count > KIRA_STORE_MAX_ENTRIES) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }

    char tmp_name[KS_TMP_NAME_BUF];
    int tmp_fd = ks_create_temp_pinned(dirfd, filename, 0644U, tmp_name);
    if (tmp_fd < 0) {
        return tmp_fd;
    }

    uint8_t hdr[KS_SNAPSHOT_HDR_SIZE];
    ks_put_le32(hdr + 0U, KIRA_STORE_SNAPSHOT_MAGIC);
    ks_put_le32(hdr + 4U, KIRA_STORE_SNAPSHOT_VERSION);
    ks_put_le32(hdr + 8U, (uint32_t)cat->count);
    ks_put_le32(hdr + 12U, 0U);

    ks_sha256_ctx_t payload_ctx;
    ks_sha256_ctx_t file_ctx;
    ks_sha256_init(&payload_ctx);
    ks_sha256_init(&file_ctx);

    int rc = ks_write_all(tmp_fd, hdr, sizeof(hdr));
    if (rc == KIRA_STORE_OK) {
        ks_sha256_update(&payload_ctx, hdr, sizeof(hdr));
        ks_sha256_update(&file_ctx, hdr, sizeof(hdr));
    }

    uint8_t rec[KS_RECORD_WIRE_SIZE];
    for (size_t i = 0U; rc == KIRA_STORE_OK && i < cat->count; i++) {
        int vr = ks_validate_entry(&cat->entries[i]);
        if (vr != KIRA_STORE_OK) {
            rc = vr;
            break;
        }
        ks_serialize_entry(&cat->entries[i], rec);
        rc = ks_write_all(tmp_fd, rec, sizeof(rec));
        if (rc == KIRA_STORE_OK) {
            ks_sha256_update(&payload_ctx, rec, sizeof(rec));
            ks_sha256_update(&file_ctx, rec, sizeof(rec));
        }
    }

    uint8_t trailer[KS_SNAPSHOT_TRL_SIZE];
    if (rc == KIRA_STORE_OK) {
        ks_sha256_final(&payload_ctx, trailer);
        rc = ks_write_all(tmp_fd, trailer, sizeof(trailer));
        if (rc == KIRA_STORE_OK) {
            ks_sha256_update(&file_ctx, trailer, sizeof(trailer));
        }
    }

    if (rc == KIRA_STORE_OK && fchmod(tmp_fd, 0644) != 0) {
        rc = KIRA_STORE_ERR_IO;
    }
    if (rc == KIRA_STORE_OK) {
        rc = ks_fsync_retry(tmp_fd);
    }
    if (close(tmp_fd) != 0 && rc == KIRA_STORE_OK) {
        rc = KIRA_STORE_ERR_IO;
    }
    if (rc != KIRA_STORE_OK) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    if (renameat(dirfd, tmp_name, dirfd, filename) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        return KIRA_STORE_ERR_IO;
    }

    rc = kira_store_fsync_dir_fd(dirfd);
    if (rc != KIRA_STORE_OK) {
        return rc;
    }

    if (out_digest_hex != NULL) {
        uint8_t file_digest[32];
        ks_sha256_final(&file_ctx, file_digest);
        ks_sha256_to_hex(file_digest, out_digest_hex);
    }
    return KIRA_STORE_OK;
}

int kira_store_load_catalog_pinned(kira_store_catalog_t *cat,
                                   int dirfd,
                                   const char *filename,
                                   const char *expected_digest_hex) {
    if (cat == NULL || dirfd < 0 || !ks_valid_basename(filename)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (expected_digest_hex != NULL && !kira_store_validate_sha256_hex(expected_digest_hex)) {
        return KIRA_STORE_ERR_INVALID_SHA256;
    }

    int fd = openat(dirfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_STORE_ERR_IO;
    }

    struct stat st_before;
    if (fstat(fd, &st_before) != 0 || !S_ISREG(st_before.st_mode) || st_before.st_size < 0) {
        close(fd);
        return KIRA_STORE_ERR_IO;
    }

    uint64_t file_size = (uint64_t)st_before.st_size;
    if (file_size < (uint64_t)(KS_SNAPSHOT_HDR_SIZE + KS_SNAPSHOT_TRL_SIZE)) {
        close(fd);
        return KIRA_STORE_ERR_INTEGRITY;
    }

    uint8_t hdr[KS_SNAPSHOT_HDR_SIZE];
    int rc = ks_pread_exact(fd, hdr, sizeof(hdr), 0U);
    if (rc != KIRA_STORE_OK) {
        close(fd);
        return rc;
    }

    uint32_t magic = ks_get_le32(hdr + 0U);
    uint32_t version = ks_get_le32(hdr + 4U);
    uint32_t entry_count = ks_get_le32(hdr + 8U);
    uint32_t reserved = ks_get_le32(hdr + 12U);

    if (magic != KIRA_STORE_SNAPSHOT_MAGIC ||
        version != KIRA_STORE_SNAPSHOT_VERSION ||
        entry_count > KIRA_STORE_MAX_ENTRIES ||
        reserved != 0U) {
        close(fd);
        return KIRA_STORE_ERR_INTEGRITY;
    }

    uint64_t expected_size = (uint64_t)KS_SNAPSHOT_HDR_SIZE +
                             ((uint64_t)entry_count * (uint64_t)KS_RECORD_WIRE_SIZE) +
                             (uint64_t)KS_SNAPSHOT_TRL_SIZE;
    if (file_size != expected_size) {
        close(fd);
        return KIRA_STORE_ERR_INTEGRITY;
    }

    /* Pass 1: verify every record and cryptographic trailers before touching cat */
    ks_sha256_ctx_t payload_ctx;
    ks_sha256_ctx_t file_ctx;
    ks_sha256_init(&payload_ctx);
    ks_sha256_init(&file_ctx);
    ks_sha256_update(&payload_ctx, hdr, sizeof(hdr));
    ks_sha256_update(&file_ctx, hdr, sizeof(hdr));

    uint8_t rec[KS_RECORD_WIRE_SIZE];
    kira_store_entry_t tmp_entry;
    uint64_t offset = (uint64_t)KS_SNAPSHOT_HDR_SIZE;

    for (uint32_t i = 0U; i < entry_count; i++) {
        rc = ks_pread_exact(fd, rec, sizeof(rec), offset);
        if (rc != KIRA_STORE_OK) {
            close(fd);
            return rc;
        }
        ks_deserialize_entry(rec, &tmp_entry);
        if (ks_validate_entry(&tmp_entry) != KIRA_STORE_OK) {
            close(fd);
            return KIRA_STORE_ERR_INTEGRITY;
        }
        ks_sha256_update(&payload_ctx, rec, sizeof(rec));
        ks_sha256_update(&file_ctx, rec, sizeof(rec));
        offset += (uint64_t)KS_RECORD_WIRE_SIZE;
    }

    uint8_t stored_trailer[KS_SNAPSHOT_TRL_SIZE];
    rc = ks_pread_exact(fd, stored_trailer, sizeof(stored_trailer), offset);
    if (rc != KIRA_STORE_OK) {
        close(fd);
        return rc;
    }

    uint8_t computed_trailer[KS_SNAPSHOT_TRL_SIZE];
    ks_sha256_final(&payload_ctx, computed_trailer);
    if (!ks_ct_bytes_equal(stored_trailer, computed_trailer, sizeof(stored_trailer))) {
        close(fd);
        return KIRA_STORE_ERR_INTEGRITY;
    }

    ks_sha256_update(&file_ctx, stored_trailer, sizeof(stored_trailer));
    if (expected_digest_hex != NULL) {
        uint8_t file_digest[32];
        char actual_hex[KIRA_STORE_SHA256_BUF_SIZE];
        ks_sha256_final(&file_ctx, file_digest);
        ks_sha256_to_hex(file_digest, actual_hex);
        if (!ks_ct_hex_equal(actual_hex, expected_digest_hex)) {
            close(fd);
            return KIRA_STORE_ERR_INTEGRITY;
        }
    }

    struct stat st_after;
    if (fstat(fd, &st_after) != 0 ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino ||
        st_after.st_size != st_before.st_size) {
        close(fd);
        return KIRA_STORE_ERR_INTEGRITY;
    }

    /* Pass 2: populate destination catalog from verified pinned FD */
    kira_store_init(cat);
    offset = (uint64_t)KS_SNAPSHOT_HDR_SIZE;
    for (uint32_t i = 0U; i < entry_count; i++) {
        rc = ks_pread_exact(fd, rec, sizeof(rec), offset);
        if (rc != KIRA_STORE_OK) {
            kira_store_init(cat);
            close(fd);
            return rc;
        }
        ks_deserialize_entry(rec, &tmp_entry);
        ks_normalize_entry(&cat->entries[i], &tmp_entry);
        cat->count++;
        offset += (uint64_t)KS_RECORD_WIRE_SIZE;
    }

    close(fd);
    return KIRA_STORE_OK;
}

/* =========================================================================
 * Filtering & Case-Insensitive Ranked Search Engine
 * ========================================================================= */

typedef struct {
    const char *ptr;
    size_t      len;
} ks_token_t;

static size_t ks_tokenize(const char *query, ks_token_t *tokens, size_t max_tokens) {
    if (query == NULL) {
        return 0U;
    }
    size_t count = 0U;
    const char *p = query;
    while (*p != '\0' && count < max_tokens) {
        while (*p != '\0' && ks_isspace(*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && !ks_isspace(*p)) {
            p++;
        }
        tokens[count].ptr = start;
        tokens[count].len = (size_t)(p - start);
        count++;
    }
    return count;
}

static bool ks_passes_filter(const kira_store_entry_t *e,
                             const kira_store_filter_t *filter) {
    if (filter == NULL) {
        return true;
    }
    if (filter->filter_runtime && e->runtime != filter->runtime) {
        return false;
    }
    if (filter->filter_status && e->status != filter->status) {
        return false;
    }
    if (filter->category != NULL && filter->category[0] != '\0') {
        if (ks_strcasecmp(e->category, filter->category) != 0) {
            return false;
        }
    }
    if (filter->max_size_mb > 0U && e->size_mb > filter->max_size_mb) {
        return false;
    }
    return true;
}

static int32_t ks_score_token(const kira_store_entry_t *e, const ks_token_t *tok) {
    int32_t best = 0;

    /* Name scoring */
    size_t name_len = strlen(e->name);
    if (name_len == tok->len && ks_starts_with_ci(e->name, tok->ptr, tok->len)) {
        best = 1000;
    } else if (ks_starts_with_ci(e->name, tok->ptr, tok->len)) {
        best = 550;
    } else if (ks_has_word_prefix_ci(e->name, tok->ptr, tok->len)) {
        best = 380;
    } else if (ks_find_substr_ci(e->name, tok->ptr, tok->len) >= 0) {
        best = 260;
    }

    /* ID scoring */
    size_t id_len = strlen(e->id);
    if (id_len == tok->len && ks_starts_with_ci(e->id, tok->ptr, tok->len)) {
        if (950 > best) best = 950;
    } else if (ks_find_substr_ci(e->id, tok->ptr, tok->len) >= 0) {
        if (220 > best) best = 220;
    }

    /* Category & Runtime scoring */
    if (ks_find_substr_ci(e->category, tok->ptr, tok->len) >= 0) {
        int32_t s = (strlen(e->category) == tok->len) ? 240 : 180;
        if (s > best) best = s;
    }
    const char *rt_str = kira_store_runtime_str(e->runtime);
    if (ks_find_substr_ci(rt_str, tok->ptr, tok->len) >= 0) {
        if (180 > best) best = 180;
    }

    /* Tags scoring */
    if (ks_has_word_prefix_ci(e->tags, tok->ptr, tok->len)) {
        if (190 > best) best = 190;
    } else if (ks_find_substr_ci(e->tags, tok->ptr, tok->len) >= 0) {
        if (150 > best) best = 150;
    }

    /* Publisher scoring */
    if (ks_find_substr_ci(e->publisher, tok->ptr, tok->len) >= 0) {
        if (130 > best) best = 130;
    }

    /* Description scoring */
    if (ks_find_substr_ci(e->description, tok->ptr, tok->len) >= 0) {
        if (85 > best) best = 85;
    }

    /* Fuzzy subsequence fallback on name (e.g. "kterm" -> "Kira Terminal") */
    if (best == 0 && tok->len >= 2U) {
        int32_t fz = ks_fuzzy_subseq_score(e->name, tok->ptr, tok->len);
        if (fz > 0) {
            best = fz;
        }
    }

    return best;
}

static int ks_compare_hits(const void *va, const void *vb) {
    const kira_store_search_hit_t *a = (const kira_store_search_hit_t *)va;
    const kira_store_search_hit_t *b = (const kira_store_search_hit_t *)vb;

    if (a->score != b->score) {
        return (a->score > b->score) ? -1 : 1;
    }
    if (a->entry->rating_x10 != b->entry->rating_x10) {
        return (a->entry->rating_x10 > b->entry->rating_x10) ? -1 : 1;
    }
    if (a->entry->downloads != b->entry->downloads) {
        return (a->entry->downloads > b->entry->downloads) ? -1 : 1;
    }
    int ncmp = ks_strcasecmp(a->entry->name, b->entry->name);
    if (ncmp != 0) {
        return ncmp;
    }
    return strcmp(a->entry->id, b->entry->id);
}

int kira_store_search(const kira_store_catalog_t *cat,
                      const char *query,
                      const kira_store_filter_t *filter,
                      kira_store_search_hit_t *out_hits,
                      size_t max_hits) {
    if (cat == NULL || (out_hits == NULL && max_hits > 0U)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }

    ks_token_t tokens[KIRA_STORE_MAX_TOKENS];
    size_t tok_count = ks_tokenize(query, tokens, KIRA_STORE_MAX_TOKENS);

    /* Extract trimmed full query span for phrase-match bonus */
    const char *q_start = NULL;
    size_t q_len = 0U;
    if (tok_count > 0U) {
        q_start = tokens[0].ptr;
        const char *q_end = tokens[tok_count - 1U].ptr + tokens[tok_count - 1U].len;
        q_len = (size_t)(q_end - q_start);
    }

    kira_store_search_hit_t scratch[KIRA_STORE_MAX_ENTRIES];
    size_t hit_count = 0U;

    for (size_t i = 0U; i < cat->count; i++) {
        const kira_store_entry_t *e = &cat->entries[i];
        if (!ks_passes_filter(e, filter)) {
            continue;
        }

        int32_t score = 0;
        if (tok_count == 0U) {
            score = (int32_t)e->rating_x10;
        } else {
            bool all_matched = true;
            for (size_t t = 0U; t < tok_count; t++) {
                int32_t ts = ks_score_token(e, &tokens[t]);
                if (ts <= 0) {
                    all_matched = false;
                    break;
                }
                score += ts;
            }
            if (!all_matched) {
                continue;
            }
            /* Phrase bonus when full multi-token query appears verbatim */
            if (tok_count > 1U && q_start != NULL && q_len > 0U) {
                if (strlen(e->name) == q_len &&
                    ks_starts_with_ci(e->name, q_start, q_len)) {
                    score += 600;
                } else if (ks_find_substr_ci(e->name, q_start, q_len) >= 0) {
                    score += 300;
                } else if (ks_find_substr_ci(e->description, q_start, q_len) >= 0) {
                    score += 60;
                }
            }
        }

        scratch[hit_count].index = i;
        scratch[hit_count].entry = e;
        scratch[hit_count].score = score;
        hit_count++;
    }

    if (hit_count > 1U) {
        qsort(scratch, hit_count, sizeof(scratch[0]), ks_compare_hits);
    }

    size_t to_copy = (hit_count < max_hits) ? hit_count : max_hits;
    if (to_copy > 0U) {
        memcpy(out_hits, scratch, to_copy * sizeof(scratch[0]));
    }
    return (int)to_copy;
}

int kira_store_filter_category(const kira_store_catalog_t *cat,
                               const char *category,
                               kira_store_search_hit_t *out_hits,
                               size_t max_hits) {
    if (cat == NULL || category == NULL || category[0] == '\0') {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_filter_t f;
    kira_store_filter_init(&f);
    f.category = category;
    return kira_store_search(cat, NULL, &f, out_hits, max_hits);
}

int kira_store_filter_runtime(const kira_store_catalog_t *cat,
                              kira_store_runtime_t runtime,
                              kira_store_search_hit_t *out_hits,
                              size_t max_hits) {
    if (cat == NULL || !ks_valid_runtime(runtime)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_filter_t f;
    kira_store_filter_init(&f);
    f.filter_runtime = true;
    f.runtime = runtime;
    return kira_store_search(cat, NULL, &f, out_hits, max_hits);
}

int kira_store_filter_status(const kira_store_catalog_t *cat,
                             kira_store_status_t status,
                             kira_store_search_hit_t *out_hits,
                             size_t max_hits) {
    if (cat == NULL || !ks_valid_status(status)) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    kira_store_filter_t f;
    kira_store_filter_init(&f);
    f.filter_status = true;
    f.status = status;
    return kira_store_search(cat, NULL, &f, out_hits, max_hits);
}

/* =========================================================================
 * Statistics & Enum String Utilities
 * ========================================================================= */

int kira_store_get_stats(const kira_store_catalog_t *cat,
                         kira_store_stats_t *out_stats) {
    if (cat == NULL || out_stats == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->total_apps = cat->count;

    for (size_t i = 0U; i < cat->count; i++) {
        const kira_store_entry_t *e = &cat->entries[i];
        if (ks_valid_runtime(e->runtime)) {
            out_stats->by_runtime[(unsigned int)e->runtime]++;
        }
        if (ks_valid_status(e->status)) {
            out_stats->by_status[(unsigned int)e->status]++;
        }
        out_stats->total_catalog_mb += (uint64_t)e->size_mb;
        if (e->status == INSTALLED || e->status == UPDATE_READY) {
            out_stats->installed_mb += (uint64_t)e->size_mb;
        }
    }
    return KIRA_STORE_OK;
}

const char *kira_store_runtime_str(kira_store_runtime_t rt) {
    switch (rt) {
        case NATIVE_KIRA:      return "NATIVE_KIRA";
        case WINDOWS_PROTON:   return "WINDOWS_PROTON";
        case ANDROID_WAYDROID: return "ANDROID_WAYDROID";
        case LINUX_ELF:        return "LINUX_ELF";
        case CHROME_PWA:       return "CHROME_PWA";
        default:               return "UNKNOWN";
    }
}

const char *kira_store_status_str(kira_store_status_t st) {
    switch (st) {
        case AVAILABLE:    return "AVAILABLE";
        case INSTALLED:    return "INSTALLED";
        case UPDATE_READY: return "UPDATE_READY";
        default:           return "UNKNOWN";
    }
}

int kira_store_parse_runtime(const char *str, kira_store_runtime_t *out_rt) {
    if (str == NULL || out_rt == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (ks_strcasecmp(str, "NATIVE_KIRA") == 0) {
        *out_rt = NATIVE_KIRA;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "WINDOWS_PROTON") == 0) {
        *out_rt = WINDOWS_PROTON;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "ANDROID_WAYDROID") == 0) {
        *out_rt = ANDROID_WAYDROID;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "LINUX_ELF") == 0) {
        *out_rt = LINUX_ELF;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "CHROME_PWA") == 0) {
        *out_rt = CHROME_PWA;
        return KIRA_STORE_OK;
    }
    return KIRA_STORE_ERR_INVALID_ARG;
}

int kira_store_parse_status(const char *str, kira_store_status_t *out_st) {
    if (str == NULL || out_st == NULL) {
        return KIRA_STORE_ERR_INVALID_ARG;
    }
    if (ks_strcasecmp(str, "AVAILABLE") == 0) {
        *out_st = AVAILABLE;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "INSTALLED") == 0) {
        *out_st = INSTALLED;
        return KIRA_STORE_OK;
    }
    if (ks_strcasecmp(str, "UPDATE_READY") == 0) {
        *out_st = UPDATE_READY;
        return KIRA_STORE_OK;
    }
    return KIRA_STORE_ERR_INVALID_ARG;
}
