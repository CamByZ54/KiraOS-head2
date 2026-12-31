#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_dxvk.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__GNUC__) && (defined(__x86_64__) || defined(_M_X64))
#include <immintrin.h>
#define KIRA_DXVK_RUNTIME_AVX2 1
#elif defined(__AVX2__)
#include <immintrin.h>
#define KIRA_DXVK_STATIC_AVX2 1
#endif

_Static_assert(sizeof(kira_dxvk_conf_t) < 65536U, "kira_dxvk_conf_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_dxvk_state_table_t) < 65536U, "kira_dxvk_state_table_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_dxvk_cache_builder_t) < 65536U, "kira_dxvk_cache_builder_t exceeds 64 KiB stack guard");


/* ========================================================================== */
/* Internal Little-Endian & Bit Helpers                                       */
/* ========================================================================== */

/*
 * Contract: read_u16_le
 *   requires:   p != NULL with >= 2 readable bytes.
 *   ensures:    returns little-endian uint16_t decoded from p[0..1].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: read_u32_le
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t decoded from p[0..3].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: write_u16_le
 *   requires:   p != NULL with >= 2 writable bytes.
 *   ensures:    encodes v in little-endian order into p[0..1].
 *   terminates: O(1).
 *   effects:    writes p[0..1].
 */
static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: write_u32_le
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v in little-endian order into p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: read_u32_be
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    returns big-endian uint32_t decoded from p[0..3].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

/*
 * Contract: write_u32_be
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v in big-endian order into p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/*
 * Contract: rotl32
 *   requires:   none.
 *   ensures:    returns 32-bit left rotation of x by (n & 31) bits.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t rotl32(uint32_t x, unsigned int n) {
    unsigned int shift = n & 31U;
    return (shift == 0U) ? x : ((x << shift) | (x >> (32U - shift)));
}

/*
 * Contract: ct_equal_20
 *   requires:   a != NULL and b != NULL (20 bytes each).
 *   ensures:    constant-time equality comparison returning true iff a[0..19] == b[0..19].
 *   terminates: bounded by 20 iterations.
 *   effects:    none (pure).
 */
static bool ct_equal_20(const uint8_t a[20], const uint8_t b[20]) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < 20U; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/*
 * Contract: is_shell_metachar
 *   requires:   none.
 *   ensures:    returns true iff c is a POSIX shell metacharacter.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_shell_metachar(unsigned char c) {
    return c == ';' || c == '|' || c == '&' || c == '$' || c == '`' ||
           c == '<' || c == '>' || c == '(' || c == ')' ||
           c == '{' || c == '}' || c == '\\' || c == '\'' ||
           c == '"' || c == '*' || c == '?' || c == '!';
}

/*
 * Contract: path_has_dotdot_segment
 *   requires:   none.
 *   ensures:    returns true iff path contains a '..' segment.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool path_has_dotdot_segment(const char *path) {
    if (path == NULL) {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            ++p;
        }
        if ((size_t)(p - seg_start) == 2U &&
            seg_start[0] == '.' && seg_start[1] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: skip_slashes_and_dot_segments
 *   requires:   p != NULL.
 *   ensures:    returns pointer past leading '/' and './' segments.
 *   terminates: bounded by strlen(p).
 *   effects:    none (pure).
 */
static const char *skip_slashes_and_dot_segments(const char *p) {
    for (;;) {
        while (*p == '/') {
            ++p;
        }
        if (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) {
            p += 1;
            continue;
        }
        return p;
    }
}

/*
 * Contract: path_has_dir_segment_prefix
 *   requires:   path != NULL, seg1 != NULL.
 *   ensures:    returns true iff normalized leading segments match seg1(/seg2).
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool path_has_dir_segment_prefix(const char *path,
                                        const char *seg1,
                                        const char *seg2) {
    const char *p = skip_slashes_and_dot_segments(path);
    size_t len1 = strlen(seg1);
    if (strncmp(p, seg1, len1) != 0 || (p[len1] != '\0' && p[len1] != '/')) {
        return false;
    }
    if (seg2 == NULL) {
        return true;
    }
    p += len1;
    if (*p != '/') {
        return false;
    }
    p = skip_slashes_and_dot_segments(p);
    size_t len2 = strlen(seg2);
    return strncmp(p, seg2, len2) == 0 && (p[len2] == '\0' || p[len2] == '/');
}

#define KIRA_DXVK_ENV_STR_MAX 4096U

/*
 * Contract: kira_dxvk_validate_env_str
 *   requires:   s != NULL and NUL-terminated.
 *   ensures:    rejects empty strings, oversized strings (>= 4096 bytes),
 *               ASCII control/DEL bytes, and shell metacharacters.
 *   terminates: bounded by KIRA_DXVK_ENV_STR_MAX iterations.
 *   effects:    none (read-only validation).
 */
kira_dxvk_status_t kira_dxvk_validate_env_str(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    for (size_t i = 0U; i < KIRA_DXVK_ENV_STR_MAX; ++i) {
        if (s[i] == '\0') {
            return KIRA_DXVK_OK;
        }
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU || is_shell_metachar(c)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    }
    return KIRA_DXVK_ERR_INVALID_VALUE;
}

/*
 * Contract: kira_dxvk_validate_cache_budget
 *   requires:   budget_bytes is an unsigned 64-bit byte count.
 *   ensures:    accepts budgets <= KIRA_DXVK_MAX_CACHE_BYTES (2 GiB); fails closed otherwise.
 *   terminates: constant time.
 *   effects:    none (read-only validation).
 */
kira_dxvk_status_t kira_dxvk_validate_cache_budget(uint64_t budget_bytes) {
    if (budget_bytes > KIRA_DXVK_MAX_CACHE_BYTES) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_build_launch_env
 *   requires:   out_buf != NULL, out_cap > 0, and cache_dir passes env/segment-traversal checks.
 *   ensures:    rejects '.' and '..' path segments (allowing names like 'foo..bar');
 *               writes NUL-terminated launch env block with MESA_SHADER_CACHE_MAX_SIZE
 *               formatted from validated KIRA_DXVK_MAX_CACHE_BYTES (<= 2 GiB), or clears
 *               out_buf[0] on error.
 *   terminates: bounded by KIRA_DXVK_ENV_STR_MAX.
 *   effects:    writes out_buf only.
 */
int kira_dxvk_build_launch_env(const char *cache_dir,
                               int enable_dxr11,
                               int enable_ntsync,
                               char *out_buf,
                               size_t out_cap) {
    if (out_buf == NULL || out_cap == 0U) {
        return -1;
    }
    out_buf[0] = '\0';

    if (kira_dxvk_validate_env_str(cache_dir) != KIRA_DXVK_OK) {
        return -1;
    }
    for (const char *seg = cache_dir; *seg != '\0';) {
        while (*seg == '/' || *seg == '\\') {
            seg++;
        }
        if (*seg == '\0') {
            break;
        }
        const char *end = seg;
        while (*end != '\0' && *end != '/' && *end != '\\') {
            end++;
        }
        const size_t seg_len = (size_t)(end - seg);
        if ((seg_len == 1U && seg[0] == '.') ||
            (seg_len == 2U && seg[0] == '.' && seg[1] == '.')) {
            return -1;
        }
        seg = end;
    }

    const uint64_t cache_budget_bytes = KIRA_DXVK_MAX_CACHE_BYTES;
    if (kira_dxvk_validate_cache_budget(cache_budget_bytes) != KIRA_DXVK_OK) {
        return -1;
    }
    const uint64_t gib_divisor = 1024ULL * 1024ULL * 1024ULL;
    const unsigned int cache_budget_gib = (unsigned int)(cache_budget_bytes / gib_divisor);

    int n = snprintf(out_buf, out_cap,
                     "DXVK_STATE_CACHE_PATH=%s\n"
                     "MESA_SHADER_CACHE_MAX_SIZE=%uG\n"
                     "%s%s",
                     cache_dir,
                     cache_budget_gib,
                     (enable_dxr11 != 0) ? "VKD3D_CONFIG=dxr11\n" : "",
                     (enable_ntsync != 0) ? "PROTON_USE_NTSYNC=1\n" : "");
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return 0;
}

/* ========================================================================== */
/* RFC 3174 / FIPS 180-4 SHA-1 Implementation                                 */
/*                                                                            */
/* Security Contract:                                                         */
/*   SHA-1 in this file is retained STRICTLY for non-cryptographic legacy     */
/*   DXVK state-cache key compatibility. It is collision-vulnerable and MUST  */
/*   NOT be used for trust boundaries, authentication, signing, or security   */
/*   integrity verification. Any trust-boundary digest or proof-chain check   */
/*   MUST use SHA-256 (or a keyed MAC such as SipHash-2-4/BLAKE3).            */
/* ========================================================================== */

/*
 * Contract: sha1_process_block
 *   requires:   state != NULL (5 words) and block != NULL (64 bytes).
 *   ensures:    executes one RFC 3174 SHA-1 compression round on state.
 *   terminates: bounded by 80 rounds.
 *   effects:    mutates state[0..4].
 */
static void sha1_process_block(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = read_u32_be(block + (i * 4U));
    }
    for (size_t i = 16U; i < 80U; ++i) {
        w[i] = rotl32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (size_t i = 0U; i < 80U; ++i) {
        uint32_t f = 0U;
        uint32_t k = 0U;
        if (i < 20U) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999U;
        } else if (i < 40U) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60U) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t temp = rotl32(a, 5U) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30U);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

typedef struct {
    uint32_t state[5];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_len;
} kira_dxvk_sha1_ctx_t;

/*
 * Contract: sha1_ctx_init
 *   requires:   ctx != NULL.
 *   ensures:    initializes SHA-1 IV and resets byte counters.
 *   terminates: O(1).
 *   effects:    mutates *ctx.
 */
static void sha1_ctx_init(kira_dxvk_sha1_ctx_t *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->total_bytes = 0ULL;
    ctx->block_len = 0U;
}

/*
 * Contract: sha1_ctx_update
 *   requires:   ctx != NULL; data != NULL when len > 0.
 *   ensures:    feeds data[0..len) into SHA-1 state with overflow protection.
 *   terminates: bounded by len / 64 block iterations.
 *   effects:    mutates *ctx.
 */
static kira_dxvk_status_t sha1_ctx_update(kira_dxvk_sha1_ctx_t *ctx,
                                          const uint8_t *data,
                                          size_t len) {
    if (ctx == NULL || (data == NULL && len > 0U)) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return KIRA_DXVK_OK;
    }
    if ((uint64_t)len > (UINT64_MAX / 8ULL) - ctx->total_bytes) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    ctx->total_bytes += (uint64_t)len;

    size_t offset = 0U;
    if (ctx->block_len > 0U) {
        size_t need = 64U - ctx->block_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == 64U) {
            sha1_process_block(ctx->state, ctx->block);
            ctx->block_len = 0U;
        }
    }

    while (len - offset >= 64U) {
        sha1_process_block(ctx->state, data + offset);
        offset += 64U;
    }

    size_t rem = len - offset;
    if (rem > 0U) {
        memcpy(ctx->block, data + offset, rem);
        ctx->block_len = rem;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: sha1_ctx_final
 *   requires:   ctx != NULL and out_hash != NULL (20 bytes).
 *   ensures:    applies SHA-1 padding/length and writes 20-byte digest to out_hash.
 *   terminates: bounded by 2 block compressions.
 *   effects:    mutates *ctx and out_hash[0..19].
 */
static void sha1_ctx_final(kira_dxvk_sha1_ctx_t *ctx,
                           uint8_t out_hash[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = ctx->block_len;
    if (rem > 0U) {
        memcpy(tail, ctx->block, rem);
    }
    tail[rem] = 0x80U;

    size_t pad_blocks = (rem + 1U + 8U <= 64U) ? 1U : 2U;
    size_t total_tail = pad_blocks * 64U;
    uint64_t bit_len = ctx->total_bytes * 8ULL;
    write_u32_be(tail + total_tail - 8U, (uint32_t)(bit_len >> 32));
    write_u32_be(tail + total_tail - 4U, (uint32_t)(bit_len & 0xFFFFFFFFULL));

    sha1_process_block(ctx->state, tail);
    if (pad_blocks == 2U) {
        sha1_process_block(ctx->state, tail + 64U);
    }

    for (size_t i = 0U; i < 5U; ++i) {
        write_u32_be(out_hash + (i * 4U), ctx->state[i]);
    }
}

/*
 * Contract: kira_dxvk_sha1
 *   requires:   out_hash != NULL; data != NULL if len > 0; len <= UINT64_MAX / 8.
 *   ensures:    computes RFC 3174 SHA-1 digest of data[0..len) into out_hash.
 *   terminates: bounded by (len / 64) + 2 block iterations.
 *   effects:    writes out_hash only.
 */
kira_dxvk_status_t kira_dxvk_sha1(const uint8_t *data,
                                  size_t len,
                                  uint8_t out_hash[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    if (out_hash == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (data == NULL && len > 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if ((uint64_t)len > (UINT64_MAX / 8ULL)) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    kira_dxvk_sha1_ctx_t ctx;
    sha1_ctx_init(&ctx);
    kira_dxvk_status_t st = sha1_ctx_update(&ctx, data, len);
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    sha1_ctx_final(&ctx, out_hash);
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_sha1_to_hex
 *   requires:   hash != NULL and out_hex != NULL (capacity >= KIRA_DXVK_SHA1_HEX_SIZE).
 *   ensures:    writes 40 lowercase hex chars + NUL into out_hex.
 *   terminates: bounded by KIRA_DXVK_SHA1_DIGEST_SIZE (20) iterations.
 *   effects:    writes out_hex only.
 */
kira_dxvk_status_t kira_dxvk_sha1_to_hex(const uint8_t hash[KIRA_DXVK_SHA1_DIGEST_SIZE],
                                         char out_hex[KIRA_DXVK_SHA1_HEX_SIZE]) {
    static const char hex_digits[] = "0123456789abcdef";
    if (hash == NULL || out_hex == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    for (size_t i = 0U; i < KIRA_DXVK_SHA1_DIGEST_SIZE; ++i) {
        out_hex[i * 2U] = hex_digits[(hash[i] >> 4) & 0x0FU];
        out_hex[i * 2U + 1U] = hex_digits[hash[i] & 0x0FU];
    }
    out_hex[KIRA_DXVK_SHA1_HEX_SIZE - 1U] = '\0';
    return KIRA_DXVK_OK;
}

/* ========================================================================== */
/* DXVK / VKD3D-Proton State-Cache Header & Stream Implementation             */
/* ========================================================================== */

/*
 * Contract: header_values_valid
 *   requires:   none.
 *   ensures:    returns true iff version != 0 and entry_size is within
 *               [KIRA_DXVK_ENTRY_HEADER_SIZE, KIRA_DXVK_CACHE_MAX_ENTRY_HDR_SIZE].
 *   terminates: constant time.
 *   effects:    none.
 */
static bool header_values_valid(uint32_t version, uint32_t entry_size) {
    if (version == 0U) {
        return false;
    }
    if (entry_size < KIRA_DXVK_ENTRY_HEADER_SIZE ||
        entry_size > KIRA_DXVK_CACHE_MAX_ENTRY_HDR_SIZE) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_dxvk_cache_header_parse
 *   requires:   buf != NULL and hdr != NULL.
 *   ensures:    validates DXVK state-cache magic/version/entry bounds; fails closed
 *               on truncated or malformed headers.
 *   terminates: constant time.
 *   effects:    writes *hdr only.
 */
kira_dxvk_status_t kira_dxvk_cache_header_parse(const uint8_t *buf,
                                                size_t len,
                                                kira_dxvk_cache_header_t *out_hdr) {
    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
    if (buf == NULL || out_hdr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (len < KIRA_DXVK_CACHE_HEADER_SIZE) {
        return KIRA_DXVK_ERR_TRUNCATED;
    }

    if (buf[0] != (uint8_t)KIRA_DXVK_CACHE_MAGIC_0 ||
        buf[1] != (uint8_t)KIRA_DXVK_CACHE_MAGIC_1 ||
        buf[2] != (uint8_t)KIRA_DXVK_CACHE_MAGIC_2 ||
        buf[3] != (uint8_t)KIRA_DXVK_CACHE_MAGIC_3) {
        return KIRA_DXVK_ERR_BAD_MAGIC;
    }

    uint32_t version = read_u32_le(buf + 4U);
    uint32_t entry_size = read_u32_le(buf + 8U);
    if (!header_values_valid(version, entry_size)) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }

    out_hdr->magic[0] = (char)buf[0];
    out_hdr->magic[1] = (char)buf[1];
    out_hdr->magic[2] = (char)buf[2];
    out_hdr->magic[3] = (char)buf[3];
    out_hdr->version = version;
    out_hdr->entry_size = entry_size;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cache_header_build
 *   requires:   hdr != NULL, out_buf != NULL, out_cap >= KIRA_DXVK_CACHE_HEADER_SIZE.
 *   ensures:    validates header fields, serializes 12-byte DXVK header, sets *out_written.
 *   terminates: constant time.
 *   effects:    writes out_buf[0..12) and optional *out_written only.
 */
kira_dxvk_status_t kira_dxvk_cache_header_build(const kira_dxvk_cache_header_t *hdr,
                                                uint8_t *out_buf,
                                                size_t out_cap,
                                                size_t *out_written) {
    if (out_written != NULL) {
        *out_written = 0U;
    }
    if (hdr == NULL || out_buf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (!header_values_valid(hdr->version, hdr->entry_size)) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (out_cap < KIRA_DXVK_CACHE_HEADER_SIZE) {
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }

    out_buf[0] = (uint8_t)KIRA_DXVK_CACHE_MAGIC_0;
    out_buf[1] = (uint8_t)KIRA_DXVK_CACHE_MAGIC_1;
    out_buf[2] = (uint8_t)KIRA_DXVK_CACHE_MAGIC_2;
    out_buf[3] = (uint8_t)KIRA_DXVK_CACHE_MAGIC_3;
    write_u32_le(out_buf + 4U, hdr->version);
    write_u32_le(out_buf + 8U, hdr->entry_size);

    if (out_written != NULL) {
        *out_written = KIRA_DXVK_CACHE_HEADER_SIZE;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_cache_stream_classify
 *   requires:   buf != NULL when validating a non-NULL stream.
 *   ensures:    validates upstream DXVK state-cache magic ('DXVK'), non-zero version,
 *               entry_size in [KIRA_DXVK_ENTRY_HEADER_SIZE, KIRA_DXVK_CACHE_MAX_ENTRY_HDR_SIZE],
 *               len <= KIRA_DXVK_MAX_CACHE_BYTES, and bounded entry-count/payload bounds
 *               without allocating memory or touching floats; fails closed on malformed blobs.
 *   terminates: strictly advancing offset bounded by len.
 *   effects:    writes optional *out_hdr, *out_entry_count, *out_total_payload_bytes,
 *               and *out_failed_index only.
 */
static kira_dxvk_status_t dxvk_cache_stream_classify(const uint8_t *buf,
                                                     size_t len,
                                                     kira_dxvk_cache_header_t *out_hdr,
                                                     uint32_t *out_entry_count,
                                                     size_t *out_total_payload_bytes,
                                                     uint32_t *out_failed_index) {
    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
    if (out_entry_count != NULL) {
        *out_entry_count = 0U;
    }
    if (out_total_payload_bytes != NULL) {
        *out_total_payload_bytes = 0U;
    }
    if (out_failed_index != NULL) {
        *out_failed_index = 0U;
    }
    if (buf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if ((uint64_t)len > KIRA_DXVK_MAX_CACHE_BYTES) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_dxvk_cache_header_t hdr;
    kira_dxvk_status_t st = kira_dxvk_cache_header_parse(buf, len, &hdr);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    size_t offset = KIRA_DXVK_CACHE_HEADER_SIZE;
    uint32_t entry_count = 0U;
    size_t total_payload = 0U;

    while (offset < len) {
        if ((len - offset) < (size_t)hdr.entry_size) {
            if (out_failed_index != NULL) {
                *out_failed_index = entry_count;
            }
            return KIRA_DXVK_ERR_TRUNCATED;
        }

        const uint8_t *eh = buf + offset;
        uint32_t data_size = read_u32_le(eh + 4U);
        offset += (size_t)hdr.entry_size;

        if ((len - offset) < (size_t)data_size) {
            if (out_failed_index != NULL) {
                *out_failed_index = entry_count;
            }
            return KIRA_DXVK_ERR_TRUNCATED;
        }
        if (entry_count == UINT32_MAX) {
            if (out_failed_index != NULL) {
                *out_failed_index = entry_count;
            }
            return KIRA_DXVK_ERR_TABLE_FULL;
        }
        if ((size_t)data_size > SIZE_MAX - total_payload ||
            (uint64_t)total_payload + (uint64_t)data_size > KIRA_DXVK_MAX_CACHE_BYTES) {
            if (out_failed_index != NULL) {
                *out_failed_index = entry_count;
            }
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }

        total_payload += (size_t)data_size;
        offset += (size_t)data_size;
        entry_count++;
    }

    if (out_hdr != NULL) {
        *out_hdr = hdr;
    }
    if (out_entry_count != NULL) {
        *out_entry_count = entry_count;
    }
    if (out_total_payload_bytes != NULL) {
        *out_total_payload_bytes = total_payload;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_cache_ingest_pressure_i8
 *   requires:   none.
 *   ensures:    computes 0-float INT8 Q7 ingestion pressure score in [0, 127] from
 *               cache byte size (vs KIRA_DXVK_MAX_CACHE_BYTES) and entry/table occupancy;
 *               fails closed to 127 on invalid/oversized inputs.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t dxvk_cache_ingest_pressure_i8(size_t cache_bytes,
                                            uint32_t entry_count,
                                            uint32_t table_capacity) {
    if ((uint64_t)cache_bytes > KIRA_DXVK_MAX_CACHE_BYTES) {
        return (int8_t)127;
    }
    uint64_t byte_term = ((uint64_t)cache_bytes * 64ULL) / KIRA_DXVK_MAX_CACHE_BYTES;
    uint64_t occ_term = 63ULL;
    if (table_capacity == 0U) {
        occ_term = (entry_count == 0U) ? 0ULL : 63ULL;
    } else {
        uint64_t capped_entries = (entry_count > table_capacity)
                                      ? (uint64_t)table_capacity
                                      : (uint64_t)entry_count;
        occ_term = (capped_entries * 63ULL) / (uint64_t)table_capacity;
    }
    int32_t score = (int32_t)(byte_term + occ_term);
    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

/*
 * Contract: dxvk_cache_residency_should_reclaim_i8
 *   requires:   none.
 *   ensures:    0-float INT8 cache-residency guard deciding whether a HugePage
 *               arena should release physical pages via MADV_DONTNEED. Returns
 *               false when arena is unmapped (< 64 KiB). Handles fail-closed
 *               sentinel pressure_q7 == 127 (and negative values) explicitly as
 *               immediate reclaim; for [0..126], returns true iff pressure_q7 >= 96
 *               or (pressure_q7 >= 64 and clamped hotness_i8 <= clamped cold_floor_i8).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool dxvk_cache_residency_should_reclaim_i8(const kira_huge_buf_t *arena,
                                                   int8_t pressure_q7,
                                                   int8_t hotness_i8,
                                                   int8_t cold_floor_i8) {
    if (arena == NULL || arena->ptr == NULL || arena->mapped_len < KIRA_MTHP_64K_SIZE) {
        return false;
    }
    /* Fail-closed sentinel (127) and invalid negative pressure handled separately from [0..126]. */
    if (pressure_q7 == (int8_t)127 || pressure_q7 < 0) {
        return true;
    }
    /* Valid pressure range: [0..126]. */
    if (pressure_q7 >= (int8_t)96) {
        return true;
    }
    int8_t floor_v = (cold_floor_i8 < 0) ? (int8_t)0 : cold_floor_i8;
    int8_t hot_v = (hotness_i8 < 0) ? (int8_t)0 : hotness_i8;
    return (hot_v <= floor_v) && (pressure_q7 >= (int8_t)64);
}

/*
 * Contract: kira_dxvk_cache_inspect
 *   requires:   buf != NULL, out_report != NULL, and len <= KIRA_DXVK_MAX_CACHE_BYTES.
 *   ensures:    validates header, entry bounds, overflow limits, and optional SHA-1 hashes.
 *   terminates: strictly advancing offset bounded by len.
 *   effects:    writes *out_report only.
 */
kira_dxvk_status_t kira_dxvk_cache_inspect(const uint8_t *buf,
                                           size_t len,
                                           bool verify_hashes,
                                           kira_dxvk_cache_report_t *out_report) {
    if (out_report != NULL) {
        memset(out_report, 0, sizeof(*out_report));
    }
    if (buf == NULL || out_report == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if ((uint64_t)len > KIRA_DXVK_MAX_CACHE_BYTES) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_dxvk_status_t st = kira_dxvk_cache_header_parse(buf, len, &out_report->header);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    out_report->total_file_bytes = len;
    out_report->hashes_verified = verify_hashes;

    const uint32_t entry_hdr_size = out_report->header.entry_size;
    size_t offset = KIRA_DXVK_CACHE_HEADER_SIZE;
    uint32_t entry_idx = 0U;

    while (offset < len) {
        if ((len - offset) < (size_t)entry_hdr_size) {
            out_report->failed_entry_index = entry_idx;
            return KIRA_DXVK_ERR_TRUNCATED;
        }

        const uint8_t *eh = buf + offset;
        kira_dxvk_cache_entry_header_t entry;
        entry.stage_mask = eh[0];
        entry.flags = eh[1];
        entry.reserved = read_u16_le(eh + 2U);
        entry.data_size = read_u32_le(eh + 4U);
        memcpy(entry.sha1, eh + 8U, KIRA_DXVK_SHA1_DIGEST_SIZE);
        (void)entry.flags;
        (void)entry.reserved;

        offset += (size_t)entry_hdr_size;

        if ((len - offset) < (size_t)entry.data_size) {
            out_report->failed_entry_index = entry_idx;
            return KIRA_DXVK_ERR_TRUNCATED;
        }
        if (entry_idx == UINT32_MAX) {
            out_report->failed_entry_index = entry_idx;
            return KIRA_DXVK_ERR_TABLE_FULL;
        }
        if ((size_t)entry.data_size > SIZE_MAX - out_report->total_payload_bytes ||
            (uint64_t)out_report->total_payload_bytes + (uint64_t)entry.data_size >
                KIRA_DXVK_MAX_CACHE_BYTES) {
            out_report->failed_entry_index = entry_idx;
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }

        const uint8_t *payload = buf + offset;
        if (verify_hashes) {
            uint8_t computed[KIRA_DXVK_SHA1_DIGEST_SIZE];
            st = kira_dxvk_sha1(payload, (size_t)entry.data_size, computed);
            if (st != KIRA_DXVK_OK) {
                out_report->failed_entry_index = entry_idx;
                return st;
            }
            if (!ct_equal_20(computed, entry.sha1)) {
                out_report->failed_entry_index = entry_idx;
                out_report->hashes_verified = false;
                return KIRA_DXVK_ERR_HASH_MISMATCH;
            }
            out_report->verified_entry_count++;
        }

        if (entry_idx == 0U) {
            memcpy(out_report->first_entry_sha1, entry.sha1, KIRA_DXVK_SHA1_DIGEST_SIZE);
        }

        if ((entry.stage_mask & KIRA_DXVK_STAGE_CS) != 0U) {
            out_report->compute_pipeline_count++;
        } else {
            out_report->graphics_pipeline_count++;
        }

        out_report->pipeline_entry_count++;
        out_report->total_payload_bytes += (size_t)entry.data_size;
        offset += (size_t)entry.data_size;
        entry_idx++;
    }

    (void)dxvk_cache_ingest_pressure_i8(len, out_report->pipeline_entry_count,
                                        out_report->pipeline_entry_count);

    return KIRA_DXVK_OK;
}

/*
 * Contract: cache_same_regular_inode
 *   requires:   path != NULL and expected != NULL.
 *   ensures:    returns true iff lstat(path) is regular and matches expected st_dev/st_ino.
 *   terminates: O(1) lstat syscall.
 *   effects:    reads filesystem metadata.
 */
static bool cache_same_regular_inode(const char *path, const struct stat *expected) {
    struct stat cur;
    if (lstat(path, &cur) != 0) {
        return false;
    }
    if (!S_ISREG(cur.st_mode)) {
        return false;
    }
    return cur.st_dev == expected->st_dev && cur.st_ino == expected->st_ino;
}

/*
 * Contract: kira_dxvk_cache_preflight_file
 *   requires:   cache_path != NULL without traversal/metacharacters; out may be NULL.
 *   ensures:    opens regular file with O_NOFOLLOW; rejects negative sizes and sizes
 *               > min(KIRA_DXVK_MAX_CACHE_BYTES, SIZE_MAX); validates header and all
 *               entries across ring-buffer wraps/refills failing closed on partial
 *               headers, short reads/unexpected read sizes, or integer overflow/underflow
 *               (no silent truncation); optionally quarantines corrupt files without
 *               overwriting existing targets after (st_dev, st_ino) verification.
 *   terminates: strictly bounded by file_len <= KIRA_DXVK_MAX_CACHE_BYTES (each refill
 *               advances toward file_len or eof) and at most 64 quarantine attempts.
 *   effects:    reads cache_path into a 2 MiB MADV_HUGEPAGE staging arena when >= 2 MiB
 *               (otherwise selected hugepage tier); writes *out if non-NULL; may
 *               link/unlink or rename cache_path if quarantine_on_error is true.
 */
kira_dxvk_status_t kira_dxvk_cache_preflight_file(const char *cache_path,
                                                  bool verify_hashes,
                                                  bool quarantine_on_error,
                                                  kira_dxvk_preflight_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    kira_dxvk_status_t path_st = kira_dxvk_validate_env_str(cache_path);
    if (path_st != KIRA_DXVK_OK) {
        if (out != NULL) {
            out->status = path_st;
        }
        return path_st;
    }
    if (path_has_dotdot_segment(cache_path)) {
        if (out != NULL) {
            out->status = KIRA_DXVK_ERR_INVALID_VALUE;
        }
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    int fd = open(cache_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        /* Reject missing files, symlinks (ELOOP), or unreadable paths cleanly
         * without renaming/quarantining. */
        if (out != NULL) {
            out->status = KIRA_DXVK_ERR_IO;
        }
        return KIRA_DXVK_ERR_IO;
    }

    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        if (out != NULL) {
            out->status = KIRA_DXVK_ERR_IO;
        }
        return KIRA_DXVK_ERR_IO;
    }

    if (sb.st_size < 0) {
        close(fd);
        if (out != NULL) {
            out->status = KIRA_DXVK_ERR_IO;
        }
        return KIRA_DXVK_ERR_IO;
    }

    if ((uint64_t)sb.st_size > (uint64_t)KIRA_DXVK_MAX_CACHE_BYTES ||
        (uint64_t)sb.st_size > (uint64_t)SIZE_MAX) {
        close(fd);
        if (out != NULL) {
            out->status = KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
        }
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }

    const uint64_t file_len = (uint64_t)sb.st_size;
    kira_dxvk_status_t st = KIRA_DXVK_OK;
    uint32_t entries_checked = 0U;
    size_t corrupt_offset = 0U;

    if (file_len < (uint64_t)KIRA_DXVK_CACHE_HEADER_SIZE) {
        close(fd);
        st = KIRA_DXVK_ERR_TRUNCATED;
        corrupt_offset = (size_t)file_len;
    } else {
        const size_t ring_cap = (file_len >= (uint64_t)KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGEPAGE_SIZE
                                    : (size_t)file_len;
        kira_huge_buf_t stage_arena = { 0 };
        kira_huge_tier_t tier = (ring_cap >= KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGE_TIER_2M
                                    : kira_huge_select_tier(ring_cap);
        if (!kira_huge_alloc_tier(ring_cap, tier, false, &stage_arena) ||
            !kira_huge_truss_buf_valid(&stage_arena, ring_cap)) {
            kira_huge_free(&stage_arena);
            close(fd);
            if (out != NULL) {
                out->status = KIRA_DXVK_ERR_IO;
            }
            return KIRA_DXVK_ERR_IO;
        }

        uint8_t *ring = (uint8_t *)stage_arena.ptr;
        size_t ring_pos = 0U;
        size_t ring_len = 0U;
        uint64_t file_offset = 0ULL;
        bool io_err = false;
        bool eof = false;

        /* Fill initial window for header */
        while (ring_len < KIRA_DXVK_CACHE_HEADER_SIZE && !eof) {
            size_t room = ring_cap - ring_len;
            ssize_t r = read(fd, ring + ring_len, room);
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                io_err = true;
                break;
            }
            if (r == 0) {
                eof = true;
                break;
            }
            if ((size_t)r > room) {
                io_err = true;
                break;
            }
            ring_len += (size_t)r;
        }

        if (io_err) {
            st = KIRA_DXVK_ERR_IO;
        } else if (ring_len < KIRA_DXVK_CACHE_HEADER_SIZE) {
            st = KIRA_DXVK_ERR_TRUNCATED;
            corrupt_offset = ring_len;
        } else {
            kira_dxvk_cache_header_t hdr;
            st = kira_dxvk_cache_header_parse(ring, ring_len, &hdr);
            if (st == KIRA_DXVK_ERR_BAD_MAGIC) {
                corrupt_offset = 0U;
            } else if (st == KIRA_DXVK_ERR_INVALID_HEADER) {
                corrupt_offset = 4U;
            } else if (st == KIRA_DXVK_OK) {
                const uint32_t entry_hdr_size = hdr.entry_size;
                ring_pos = KIRA_DXVK_CACHE_HEADER_SIZE;
                file_offset = (uint64_t)KIRA_DXVK_CACHE_HEADER_SIZE;

                while (file_offset < file_len) {
                    uint64_t entry_start = file_offset;
                    if ((file_len - file_offset) < (uint64_t)entry_hdr_size ||
                        (size_t)entry_hdr_size > ring_cap) {
                        st = KIRA_DXVK_ERR_TRUNCATED;
                        corrupt_offset = (size_t)entry_start;
                        break;
                    }
                    if (ring_pos > ring_len) {
                        st = KIRA_DXVK_ERR_IO;
                        corrupt_offset = (size_t)entry_start;
                        break;
                    }

                    /* Ensure entry_hdr_size bytes are contiguous in the 2 MiB ring */
                    if ((ring_len - ring_pos) < (size_t)entry_hdr_size) {
                        size_t avail = ring_len - ring_pos;
                        if (avail > 0U && ring_pos > 0U) {
                            memmove(ring, ring + ring_pos, avail);
                        }
                        ring_pos = 0U;
                        ring_len = avail;
                        while (ring_len < (size_t)entry_hdr_size && !eof) {
                            size_t room = ring_cap - ring_len;
                            ssize_t r = read(fd, ring + ring_len, room);
                            if (r < 0) {
                                if (errno == EINTR) {
                                    continue;
                                }
                                io_err = true;
                                break;
                            }
                            if (r == 0) {
                                eof = true;
                                break;
                            }
                            if ((size_t)r > room) {
                                io_err = true;
                                break;
                            }
                            ring_len += (size_t)r;
                        }
                        if (io_err) {
                            st = KIRA_DXVK_ERR_IO;
                            break;
                        }
                        if ((ring_len - ring_pos) < (size_t)entry_hdr_size) {
                            st = KIRA_DXVK_ERR_TRUNCATED;
                            corrupt_offset = (size_t)entry_start;
                            break;
                        }
                    }

                    const uint8_t *eh = ring + ring_pos;
                    uint32_t data_size = read_u32_le(eh + 4U);
                    uint8_t expected_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE];
                    memcpy(expected_sha1, eh + 8U, KIRA_DXVK_SHA1_DIGEST_SIZE);

                    ring_pos += (size_t)entry_hdr_size;
                    file_offset += (uint64_t)entry_hdr_size;
                    uint64_t payload_start = file_offset;

                    if ((file_len - file_offset) < (uint64_t)data_size) {
                        st = KIRA_DXVK_ERR_TRUNCATED;
                        corrupt_offset = (size_t)payload_start;
                        break;
                    }

                    kira_dxvk_sha1_ctx_t sha_ctx;
                    if (verify_hashes) {
                        sha1_ctx_init(&sha_ctx);
                    }

                    uint64_t rem_payload = (uint64_t)data_size;
                    while (rem_payload > 0ULL) {
                        if (ring_pos > ring_len) {
                            io_err = true;
                            break;
                        }
                        if (ring_pos == ring_len) {
                            if (eof) {
                                break;
                            }
                            ring_pos = 0U;
                            ring_len = 0U;
                            ssize_t r = read(fd, ring, ring_cap);
                            if (r < 0) {
                                if (errno == EINTR) {
                                    continue;
                                }
                                io_err = true;
                                break;
                            }
                            if (r == 0) {
                                eof = true;
                                break;
                            }
                            if ((size_t)r > ring_cap) {
                                io_err = true;
                                break;
                            }
                            ring_len = (size_t)r;
                        }
                        size_t avail = ring_len - ring_pos;
                        size_t chunk = ((uint64_t)avail < rem_payload)
                                           ? avail
                                           : (size_t)rem_payload;
                        if (verify_hashes) {
                            st = sha1_ctx_update(&sha_ctx, ring + ring_pos, chunk);
                            if (st != KIRA_DXVK_OK) {
                                corrupt_offset = (size_t)payload_start;
                                break;
                            }
                        }
                        ring_pos += chunk;
                        file_offset += (uint64_t)chunk;
                        rem_payload -= (uint64_t)chunk;
                    }

                    if (io_err) {
                        st = KIRA_DXVK_ERR_IO;
                        break;
                    }
                    if (st != KIRA_DXVK_OK) {
                        break;
                    }
                    if (rem_payload > 0ULL) {
                        st = KIRA_DXVK_ERR_TRUNCATED;
                        corrupt_offset = (size_t)file_offset;
                        break;
                    }

                    if (verify_hashes) {
                        uint8_t computed[KIRA_DXVK_SHA1_DIGEST_SIZE];
                        sha1_ctx_final(&sha_ctx, computed);
                        if (!ct_equal_20(computed, expected_sha1)) {
                            st = KIRA_DXVK_ERR_HASH_MISMATCH;
                            corrupt_offset = (size_t)payload_start;
                            break;
                        }
                    }

                    if (entries_checked == UINT32_MAX) {
                        st = KIRA_DXVK_ERR_TABLE_FULL;
                        corrupt_offset = (size_t)entry_start;
                        break;
                    }
                    entries_checked++;
                }
            }
        }

        kira_huge_free(&stage_arena);
        close(fd);
    }

    if (st == KIRA_DXVK_OK) {
        if (out != NULL) {
            out->valid = true;
            out->quarantined = false;
            out->entries_checked = entries_checked;
            out->corrupt_offset = 0U;
            out->status = KIRA_DXVK_OK;
            out->quarantine_path[0] = '\0';
        }
        return KIRA_DXVK_OK;
    }

    if (out != NULL) {
        out->valid = false;
        out->quarantined = false;
        out->entries_checked = entries_checked;
        out->corrupt_offset = corrupt_offset;
        out->status = st;
        out->quarantine_path[0] = '\0';
    }

    if (quarantine_on_error) {
        /* Verify (st_dev, st_ino) still matches the inspected regular file
         * before quarantining, and pick a unique collision-free target path
         * without ever overwriting an existing file. */
        if (!cache_same_regular_inode(cache_path, &sb)) {
            return st;
        }

        char qpath[KIRA_DXVK_QUARANTINE_PATH_MAX];
        long long ts = (long long)time(NULL);
        if (ts < 0) {
            ts = 0;
        }
        long pid = (long)getpid();

        for (unsigned int attempt = 0U; attempt < 64U; ++attempt) {
            int n;
            if (attempt == 0U) {
                n = snprintf(qpath, sizeof(qpath), "%s.corrupt.%lld", cache_path, ts);
            } else {
                n = snprintf(qpath, sizeof(qpath), "%s.corrupt.%lld.%ld.%u",
                             cache_path, ts, pid, attempt);
            }
            if (n < 0 || (size_t)n >= sizeof(qpath)) {
                if (out != NULL) {
                    out->status = KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
                }
                return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
            }

            if (!cache_same_regular_inode(cache_path, &sb)) {
                return st;
            }

            /* Prefer atomic non-overwriting hard-link + verified unlink */
            if (link(cache_path, qpath) == 0) {
                if (cache_same_regular_inode(cache_path, &sb) && unlink(cache_path) == 0) {
                    if (out != NULL) {
                        out->quarantined = true;
                        memcpy(out->quarantine_path, qpath, (size_t)n + 1U);
                    }
                    break;
                }
                (void)unlink(qpath);
                break;
            }

            if (errno == EEXIST) {
                continue;
            }

            /* Fallback for filesystems without hard-link support */
            if (errno == EPERM || errno == EXDEV || errno == EOPNOTSUPP || errno == ENOTSUP) {
                struct stat qst;
                if (lstat(qpath, &qst) == 0) {
                    continue;
                }
                if (errno != ENOENT) {
                    break;
                }
                if (!cache_same_regular_inode(cache_path, &sb)) {
                    return st;
                }
                if (rename(cache_path, qpath) == 0) {
                    if (out != NULL) {
                        out->quarantined = true;
                        memcpy(out->quarantine_path, qpath, (size_t)n + 1U);
                    }
                }
            }
            break;
        }
    }

    return st;
}

/*
 * Contract: kira_dxvk_cache_builder_init
 *   requires:   builder != NULL, buf != NULL, cap >= KIRA_DXVK_CACHE_HEADER_SIZE.
 *   ensures:    writes 12-byte DXVK header into buf and initializes builder state;
 *               zeros *builder on any error.
 *   terminates: constant time.
 *   effects:    writes *builder and buf[0..12).
 */
kira_dxvk_status_t kira_dxvk_cache_builder_init(kira_dxvk_cache_builder_t *builder,
                                                uint8_t *buf,
                                                size_t cap,
                                                uint32_t version,
                                                uint32_t entry_size) {
    if (builder != NULL) {
        memset(builder, 0, sizeof(*builder));
    }
    if (builder == NULL || buf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    uint32_t eff_version = (version == 0U) ? KIRA_DXVK_CACHE_VERSION_DEFAULT : version;
    uint32_t eff_entry_size = (entry_size == 0U) ? KIRA_DXVK_ENTRY_HEADER_SIZE : entry_size;

    kira_dxvk_cache_header_t hdr;
    hdr.magic[0] = KIRA_DXVK_CACHE_MAGIC_0;
    hdr.magic[1] = KIRA_DXVK_CACHE_MAGIC_1;
    hdr.magic[2] = KIRA_DXVK_CACHE_MAGIC_2;
    hdr.magic[3] = KIRA_DXVK_CACHE_MAGIC_3;
    hdr.version = eff_version;
    hdr.entry_size = eff_entry_size;

    size_t written = 0U;
    kira_dxvk_status_t st = kira_dxvk_cache_header_build(&hdr, buf, cap, &written);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    builder->buf = buf;
    builder->cap = cap;
    builder->len = written;
    builder->version = eff_version;
    builder->entry_size = eff_entry_size;
    builder->entry_count = 0U;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cache_builder_add_entry
 *   requires:   initialized builder (len >= KIRA_DXVK_CACHE_HEADER_SIZE),
 *               payload != NULL if payload_len > 0, payload_len <= UINT32_MAX.
 *   ensures:    appends entry header + SHA-1 + payload within builder->cap without overflow.
 *   terminates: bounded by SHA-1 block count over payload_len.
 *   effects:    writes builder->buf[builder->len..builder->len+needed), updates builder, optional out_sha1.
 */
kira_dxvk_status_t kira_dxvk_cache_builder_add_entry(kira_dxvk_cache_builder_t *builder,
                                                     uint8_t stage_mask,
                                                     uint8_t flags,
                                                     const uint8_t *payload,
                                                     size_t payload_len,
                                                     uint8_t out_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    if (builder == NULL || builder->buf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (payload == NULL && payload_len > 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (payload_len > (size_t)UINT32_MAX) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (builder->entry_size < KIRA_DXVK_ENTRY_HEADER_SIZE ||
        builder->entry_size > KIRA_DXVK_CACHE_MAX_ENTRY_HDR_SIZE) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (builder->entry_count == UINT32_MAX) {
        return KIRA_DXVK_ERR_TABLE_FULL;
    }

    size_t needed = (size_t)builder->entry_size;
    if (payload_len > SIZE_MAX - needed) {
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }
    needed += payload_len;

    if (builder->len < KIRA_DXVK_CACHE_HEADER_SIZE ||
        builder->len > builder->cap ||
        (builder->cap - builder->len) < needed) {
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
    kira_dxvk_status_t st = kira_dxvk_sha1(payload, payload_len, digest);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    uint8_t *dst = builder->buf + builder->len;
    memset(dst, 0, (size_t)builder->entry_size);
    dst[0] = stage_mask;
    dst[1] = flags;
    write_u16_le(dst + 2U, 0U);
    write_u32_le(dst + 4U, (uint32_t)payload_len);
    memcpy(dst + 8U, digest, KIRA_DXVK_SHA1_DIGEST_SIZE);

    if (payload_len > 0U) {
        memcpy(dst + builder->entry_size, payload, payload_len);
    }

    builder->len += needed;
    builder->entry_count++;

    if (out_sha1 != NULL) {
        memcpy(out_sha1, digest, KIRA_DXVK_SHA1_DIGEST_SIZE);
    }
    return KIRA_DXVK_OK;
}

/* ========================================================================== */
/* dxvk.conf Helpers                                                          */
/* ========================================================================== */

/*
 * Contract: conf_token_safe
 *   requires:   s != NULL when len > 0.
 *   ensures:    returns true iff len > 0 and s[0..len) is free of control/shell/delimiter bytes.
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static bool conf_token_safe(const char *s, size_t len) {
    if (s == NULL || len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU || c == '=' || c == '#' || is_shell_metachar(c)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: parse_uint64_strict
 *   requires:   s != NULL, out_val != NULL.
 *   ensures:    parses an unsigned base-10 uint64_t without leading whitespace/sign
 *               or trailing characters; writes *out_val on true only.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on success and may update errno via strtoull.
 */
static bool parse_uint64_strict(const char *s, uint64_t *out_val) {
    if (s == NULL || *s == '\0' || out_val == NULL) {
        return false;
    }
    if (isspace((unsigned char)*s) || *s == '-' || *s == '+') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out_val = (uint64_t)v;
    return true;
}

/*
 * Contract: parse_int32_strict
 *   requires:   s != NULL, out_val != NULL.
 *   ensures:    parses a base-10 int32_t within [INT32_MIN, INT32_MAX] without leading
 *               whitespace or trailing characters; writes *out_val on true only.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on success and may update errno via strtol.
 */
static bool parse_int32_strict(const char *s, int32_t *out_val) {
    if (s == NULL || *s == '\0' || out_val == NULL) {
        return false;
    }
    if (isspace((unsigned char)*s)) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    if (v < (long)INT32_MIN || v > (long)INT32_MAX) {
        return false;
    }
    *out_val = (int32_t)v;
    return true;
}

/*
 * Contract: equals_ignore_case
 *   requires:   a != NULL and b != NULL.
 *   ensures:    returns true iff a and b match ASCII case-insensitively.
 *   terminates: bounded by min(strlen(a), strlen(b)).
 *   effects:    none (pure).
 */
static bool equals_ignore_case(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract: parse_bool_strict
 *   requires:   s != NULL and out_val != NULL.
 *   ensures:    parses "true"/"1" or "false"/"0" into *out_val.
 *   terminates: O(1).
 *   effects:    writes *out_val on success.
 */
static bool parse_bool_strict(const char *s, bool *out_val) {
    if (s == NULL || out_val == NULL) {
        return false;
    }
    if (equals_ignore_case(s, "true") || strcmp(s, "1") == 0) {
        *out_val = true;
        return true;
    }
    if (equals_ignore_case(s, "false") || strcmp(s, "0") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

/*
 * Contract: parse_tristate_strict
 *   requires:   s != NULL and out_val != NULL.
 *   ensures:    parses "auto"/"true"/"1"/"false"/"0" into *out_val.
 *   terminates: O(1).
 *   effects:    writes *out_val on success.
 */
static bool parse_tristate_strict(const char *s, kira_dxvk_tristate_t *out_val) {
    if (s == NULL || out_val == NULL) {
        return false;
    }
    if (equals_ignore_case(s, "auto")) {
        *out_val = KIRA_DXVK_TRISTATE_AUTO;
        return true;
    }
    if (equals_ignore_case(s, "true") || strcmp(s, "1") == 0) {
        *out_val = KIRA_DXVK_TRISTATE_TRUE;
        return true;
    }
    if (equals_ignore_case(s, "false") || strcmp(s, "0") == 0) {
        *out_val = KIRA_DXVK_TRISTATE_FALSE;
        return true;
    }
    return false;
}

/* Swapchain & Vulkan optional-extension safety limits */
#define KIRA_DXVK_SWAPCHAIN_MIN_DIM         1U
#define KIRA_DXVK_SWAPCHAIN_MAX_DIM         16384U
#define KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS     16U
#define KIRA_DXVK_SWAPCHAIN_DEFAULT_BUFFERS 3U
#define KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP     8U
#define KIRA_DXVK_SWAPCHAIN_MAX_BPP         16U
#define KIRA_DXVK_SWAPCHAIN_MAX_REFRESH_HZ  1000U
#define KIRA_DXVK_SWAPCHAIN_MAX_BYTES       KIRA_DXVK_MAX_CACHE_BYTES
#define KIRA_DXVK_MAX_FRAME_RATE            10000
#define KIRA_DXVK_MAX_SYNC_INTERVAL         4
#define KIRA_DXVK_MAX_COMPILER_THREADS      256

/* Optional Vulkan extension capability bits for safe fallback selection */
#define KIRA_DXVK_VK_EXT_GPL                (1U << 0) /* VK_EXT_graphics_pipeline_library */
#define KIRA_DXVK_VK_EXT_HDR                (1U << 1) /* VK_EXT_swapchain_colorspace / hdr_metadata */
#define KIRA_DXVK_VK_EXT_TEARING            (1U << 2) /* VK_PRESENT_MODE_IMMEDIATE_KHR */
#define KIRA_DXVK_VK_EXT_DYNAMIC_RENDER     (1U << 3) /* VK_KHR_dynamic_rendering */
#define KIRA_DXVK_VK_EXT_DESC_BUFFER        (1U << 4) /* VK_EXT_descriptor_buffer */
#define KIRA_DXVK_VK_EXT_MESH_SHADER        (1U << 5) /* VK_EXT_mesh_shader */
#define KIRA_DXVK_VK_EXT_RAY_TRACING        (1U << 6) /* VK_KHR_ray_tracing_pipeline / ray_query */

/*
 * Contract: parse_uint32_strict
 *   requires:   s != NULL and out_val != NULL.
 *   ensures:    parses unsigned base-10 uint32_t into *out_val.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on success.
 */
static bool parse_uint32_strict(const char *s, uint32_t *out_val) {
    uint64_t v = 0ULL;
    if (!parse_uint64_strict(s, &v) || v > (uint64_t)UINT32_MAX) {
        return false;
    }
    *out_val = (uint32_t)v;
    return true;
}

/*
 * Contract: parse_uint32_mask_strict
 *   requires:   s != NULL and out_val != NULL.
 *   ensures:    parses unsigned base-10 or 0x-hex uint32_t mask into *out_val.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on success.
 */
static bool parse_uint32_mask_strict(const char *s, uint32_t *out_val) {
    if (s == NULL || *s == '\0' || out_val == NULL) {
        return false;
    }
    if (isspace((unsigned char)*s) || *s == '-' || *s == '+') {
        return false;
    }
    int base = 10;
    const char *digits = s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        if (s[2] == '\0') {
            return false;
        }
        base = 16;
        digits = s + 2;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(digits, &end, base);
    if (errno != 0 || end == digits || *end != '\0' || v > (unsigned long long)UINT32_MAX) {
        return false;
    }
    *out_val = (uint32_t)v;
    return true;
}

/*
 * Contract: validate_feature_level
 *   requires:   s != NULL.
 *   ensures:    returns true iff s is a valid D3D11 (or D3D12 when d3d12_only) feature level.
 *   terminates: bounded by 10 table entries.
 *   effects:    none (pure).
 */
static bool validate_feature_level(const char *s, bool d3d12_only) {
    static const char d3d_levels[][5] = {
        "9_1",  "9_2",  "9_3",
        "10_0", "10_1",
        "11_0", "11_1",
        "12_0", "12_1", "12_2"
    };
    if (s == NULL || *s == '\0') {
        return false;
    }
    size_t start = d3d12_only ? 5U : 0U;
    size_t count = sizeof(d3d_levels) / sizeof(d3d_levels[0]);
    for (size_t i = start; i < count; ++i) {
        if (strcmp(s, d3d_levels[i]) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: validate_swapchain_bounds
 *   requires:   none.
 *   ensures:    checks dimensions, buffer_count, bpp, and overflow-safe total bytes <= 2 GiB.
 *   terminates: constant time.
 *   effects:    none.
 */
static bool validate_swapchain_bounds(uint32_t width,
                                      uint32_t height,
                                      uint32_t buffer_count,
                                      uint32_t bpp) {
    if (width < KIRA_DXVK_SWAPCHAIN_MIN_DIM || width > KIRA_DXVK_SWAPCHAIN_MAX_DIM ||
        height < KIRA_DXVK_SWAPCHAIN_MIN_DIM || height > KIRA_DXVK_SWAPCHAIN_MAX_DIM) {
        return false;
    }
    if (buffer_count == 0U || buffer_count > KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS ||
        bpp == 0U || bpp > KIRA_DXVK_SWAPCHAIN_MAX_BPP) {
        return false;
    }
    uint64_t w64 = (uint64_t)width;
    uint64_t h64 = (uint64_t)height;
    if (w64 > UINT64_MAX / h64) {
        return false;
    }
    uint64_t pixels = w64 * h64;
    if (pixels > UINT64_MAX / (uint64_t)bpp) {
        return false;
    }
    uint64_t frame_bytes = pixels * (uint64_t)bpp;
    if (frame_bytes > KIRA_DXVK_SWAPCHAIN_MAX_BYTES / (uint64_t)buffer_count) {
        return false;
    }
    return true;
}

/*
 * Contract: parse_swapchain_resolution
 *   requires:   s != NULL, out_w != NULL, out_h != NULL.
 *   ensures:    parses "<W>x<H>" or "<W>x<H>@<Hz>" with strict integer & refresh bounds.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_w and *out_h on success only.
 */
static bool parse_swapchain_resolution(const char *s,
                                       uint32_t *out_w,
                                       uint32_t *out_h) {
    if (s == NULL || *s == '\0' || out_w == NULL || out_h == NULL) {
        return false;
    }
    const char *sep = strchr(s, 'x');
    if (sep == NULL) {
        sep = strchr(s, 'X');
    }
    if (sep == NULL || sep == s || *(sep + 1) == '\0') {
        return false;
    }

    size_t wlen = (size_t)(sep - s);
    if (wlen == 0U || wlen >= 16U) {
        return false;
    }
    char wbuf[16];
    memcpy(wbuf, s, wlen);
    wbuf[wlen] = '\0';

    const char *hstart = sep + 1;
    const char *at = strchr(hstart, '@');
    size_t hlen = (at != NULL) ? (size_t)(at - hstart) : strlen(hstart);
    if (hlen == 0U || hlen >= 16U) {
        return false;
    }
    char hbuf[16];
    memcpy(hbuf, hstart, hlen);
    hbuf[hlen] = '\0';

    uint32_t w = 0U;
    uint32_t h = 0U;
    if (!parse_uint32_strict(wbuf, &w) || !parse_uint32_strict(hbuf, &h)) {
        return false;
    }

    if (at != NULL) {
        uint32_t hz = 0U;
        if (!parse_uint32_strict(at + 1, &hz) ||
            hz == 0U || hz > KIRA_DXVK_SWAPCHAIN_MAX_REFRESH_HZ) {
            return false;
        }
    }

    *out_w = w;
    *out_h = h;
    return true;
}

/*
 * Contract: conf_effective_swapchain_buffers
 *   requires:   conf != NULL.
 *   ensures:    returns dxgi.numBackBuffers in [1, MAX_BUFFERS] or DEFAULT_BUFFERS.
 *   terminates: bounded by KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    none (pure).
 */
static uint32_t conf_effective_swapchain_buffers(const kira_dxvk_conf_t *conf) {
    const char *bufs_str = kira_dxvk_conf_get(conf, "dxgi.numBackBuffers");
    if (bufs_str != NULL) {
        uint32_t n = 0U;
        if (parse_uint32_strict(bufs_str, &n) &&
            n >= 1U && n <= KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS) {
            return n;
        }
    }
    return KIRA_DXVK_SWAPCHAIN_DEFAULT_BUFFERS;
}

/*
 * Contract: validate_conf_swapchain_cross_bounds
 *   requires:   conf != NULL, buffer_count in [1, KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS].
 *   ensures:    validates backBufferWidth/Height and resolution keys against
 *               buffer_count and KIRA_DXVK_SWAPCHAIN_MAX_BYTES without overflow.
 *   terminates: bounded by 4 resolution keys * KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    none (read-only validation).
 */
static bool validate_conf_swapchain_cross_bounds(const kira_dxvk_conf_t *conf,
                                                 uint32_t buffer_count) {
    const char *w_str = kira_dxvk_conf_get(conf, "dxgi.backBufferWidth");
    const char *h_str = kira_dxvk_conf_get(conf, "dxgi.backBufferHeight");
    if (w_str != NULL && h_str != NULL) {
        uint32_t w = 0U;
        uint32_t h = 0U;
        if (!parse_uint32_strict(w_str, &w) || !parse_uint32_strict(h_str, &h) ||
            !validate_swapchain_bounds(w, h, buffer_count, KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP)) {
            return false;
        }
    }

    static const char res_keys[][28] = {
        "dxgi.customDisplayMode",
        "dxgi.maxResolution",
        "dxgi.swapchainResolution",
        "dxgi.swapchainExtent"
    };
    for (size_t i = 0U; i < sizeof(res_keys) / sizeof(res_keys[0]); ++i) {
        const char *res = kira_dxvk_conf_get(conf, res_keys[i]);
        if (res != NULL) {
            uint32_t w = 0U;
            uint32_t h = 0U;
            if (!parse_swapchain_resolution(res, &w, &h) ||
                !validate_swapchain_bounds(w, h, buffer_count, KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP)) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: apply_vk_extension_fallbacks
 *   requires:   conf != NULL.
 *   ensures:    disables GPL/Async/HDR/tearing overrides when corresponding Vulkan caps are absent.
 *   terminates: O(1).
 *   effects:    mutates *conf.
 */
static void apply_vk_extension_fallbacks(kira_dxvk_conf_t *conf, uint32_t vk_ext_mask) {
    /* Fall back to monolithic pipeline compilation when VK_EXT_graphics_pipeline_library is absent. */
    if ((vk_ext_mask & KIRA_DXVK_VK_EXT_GPL) == 0U) {
        if (conf->has_enable_graphics_pipeline_library &&
            conf->enable_graphics_pipeline_library != KIRA_DXVK_TRISTATE_FALSE) {
            conf->enable_graphics_pipeline_library = KIRA_DXVK_TRISTATE_FALSE;
        }
        if (conf->has_enable_async && conf->enable_async) {
            conf->enable_async = false;
        }
    }
    /* Fall back to SDR swapchain when HDR color space / metadata extensions are absent. */
    if ((vk_ext_mask & KIRA_DXVK_VK_EXT_HDR) == 0U) {
        if (conf->has_enable_hdr && conf->enable_hdr) {
            conf->enable_hdr = false;
        }
    }
    /* Fall back to FIFO (tear-free) presentation when immediate present mode is absent. */
    if ((vk_ext_mask & KIRA_DXVK_VK_EXT_TEARING) == 0U) {
        if (conf->has_tear_free && conf->tear_free == KIRA_DXVK_TRISTATE_FALSE) {
            conf->tear_free = KIRA_DXVK_TRISTATE_TRUE;
        }
    }
}

/*
 * Contract: apply_typed_field
 *   requires:   conf != NULL, key != NULL, value != NULL.
 *   ensures:    validates known typed dxvk.conf keys against strict integer/bool/tristate/
 *               feature-level/budget/swapchain bounds and applies Vulkan extension fallbacks.
 *   terminates: bounded by KIRA_DXVK_CONF_MAX_ENTRIES and fixed key comparisons.
 *   effects:    mutates typed fields of *conf on valid known keys.
 */
static kira_dxvk_status_t apply_typed_field(kira_dxvk_conf_t *conf,
                                            const char *key,
                                            const char *value) {
    bool has_vk_mask = false;
    uint32_t vk_ext_mask = 0U;
    const char *existing_mask = kira_dxvk_conf_get(conf, "dxvk.vkExtensionMask");
    if (existing_mask != NULL && parse_uint32_mask_strict(existing_mask, &vk_ext_mask)) {
        has_vk_mask = true;
    }

    if (strcmp(key, "dxgi.maxFrameRate") == 0) {
        int32_t v = 0;
        if (!parse_int32_strict(value, &v) || v < 0 || v > KIRA_DXVK_MAX_FRAME_RATE) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_max_frame_rate = true;
        conf->max_frame_rate = v;
    } else if (strcmp(key, "dxgi.syncInterval") == 0) {
        int32_t v = 0;
        if (!parse_int32_strict(value, &v) || v < -1 || v > KIRA_DXVK_MAX_SYNC_INTERVAL) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_sync_interval = true;
        conf->sync_interval = v;
    } else if (strcmp(key, "dxvk.enableAsync") == 0) {
        bool b = false;
        if (!parse_bool_strict(value, &b)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_enable_async = true;
        conf->enable_async = b;
    } else if (strcmp(key, "d3d11.maxFeatureLevel") == 0) {
        if (!validate_feature_level(value, false)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        size_t flen = strlen(value);
        conf->has_max_feature_level = true;
        memcpy(conf->max_feature_level, value, flen + 1U);
    } else if (strcmp(key, "d3d12.maxFeatureLevel") == 0 ||
               strcmp(key, "vkd3d.maxFeatureLevel") == 0) {
        if (!validate_feature_level(value, true)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        size_t flen = strlen(value);
        conf->has_max_feature_level = true;
        memcpy(conf->max_feature_level, value, flen + 1U);
    } else if (strcmp(key, "dxvk.numCompilerThreads") == 0) {
        int32_t v = 0;
        if (!parse_int32_strict(value, &v) || v < 0 || v > KIRA_DXVK_MAX_COMPILER_THREADS) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_num_compiler_threads = true;
        conf->num_compiler_threads = v;
    } else if (strcmp(key, "dxvk.enableGraphicsPipelineLibrary") == 0) {
        kira_dxvk_tristate_t mode = KIRA_DXVK_TRISTATE_AUTO;
        if (!parse_tristate_strict(value, &mode)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_enable_graphics_pipeline_library = true;
        conf->enable_graphics_pipeline_library = mode;
    } else if (strcmp(key, "dxgi.tearFree") == 0) {
        kira_dxvk_tristate_t mode = KIRA_DXVK_TRISTATE_AUTO;
        if (!parse_tristate_strict(value, &mode)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_tear_free = true;
        conf->tear_free = mode;
    } else if (strcmp(key, "dxgi.enableHDR") == 0) {
        bool b = false;
        if (!parse_bool_strict(value, &b)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_enable_hdr = true;
        conf->enable_hdr = b;
    } else if (strcmp(key, "dxvk.maxCacheBytes") == 0 ||
               strcmp(key, "vkd3d.maxCacheBytes") == 0 ||
               strcmp(key, "dxvk.shaderCacheMaxBytes") == 0 ||
               strcmp(key, "vkd3d.shaderCacheMaxBytes") == 0) {
        uint64_t bytes = 0ULL;
        if (!parse_uint64_strict(value, &bytes) ||
            kira_dxvk_validate_cache_budget(bytes) != KIRA_DXVK_OK) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        conf->has_max_cache_bytes = true;
        conf->max_cache_bytes = bytes;
    } else if (strcmp(key, "dxgi.numBackBuffers") == 0) {
        int32_t v = 0;
        if (!parse_int32_strict(value, &v) ||
            v < 0 || v > (int32_t)KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        uint32_t eff_bufs = (v == 0) ? KIRA_DXVK_SWAPCHAIN_DEFAULT_BUFFERS : (uint32_t)v;
        if (!validate_conf_swapchain_cross_bounds(conf, eff_bufs)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    } else if (strcmp(key, "dxgi.maxFrameLatency") == 0) {
        int32_t v = 0;
        if (!parse_int32_strict(value, &v) ||
            v < 0 || v > (int32_t)KIRA_DXVK_SWAPCHAIN_MAX_BUFFERS) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    } else if (strcmp(key, "dxgi.backBufferWidth") == 0) {
        uint32_t w = 0U;
        if (!parse_uint32_strict(value, &w) ||
            w < KIRA_DXVK_SWAPCHAIN_MIN_DIM || w > KIRA_DXVK_SWAPCHAIN_MAX_DIM) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        const char *h_str = kira_dxvk_conf_get(conf, "dxgi.backBufferHeight");
        if (h_str != NULL) {
            uint32_t h = 0U;
            uint32_t bufs = conf_effective_swapchain_buffers(conf);
            if (!parse_uint32_strict(h_str, &h) ||
                !validate_swapchain_bounds(w, h, bufs, KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP)) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }
        }
    } else if (strcmp(key, "dxgi.backBufferHeight") == 0) {
        uint32_t h = 0U;
        if (!parse_uint32_strict(value, &h) ||
            h < KIRA_DXVK_SWAPCHAIN_MIN_DIM || h > KIRA_DXVK_SWAPCHAIN_MAX_DIM) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        const char *w_str = kira_dxvk_conf_get(conf, "dxgi.backBufferWidth");
        if (w_str != NULL) {
            uint32_t w = 0U;
            uint32_t bufs = conf_effective_swapchain_buffers(conf);
            if (!parse_uint32_strict(w_str, &w) ||
                !validate_swapchain_bounds(w, h, bufs, KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP)) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }
        }
    } else if (strcmp(key, "dxgi.customDisplayMode") == 0 ||
               strcmp(key, "dxgi.maxResolution") == 0 ||
               strcmp(key, "dxgi.swapchainResolution") == 0 ||
               strcmp(key, "dxgi.swapchainExtent") == 0) {
        uint32_t w = 0U;
        uint32_t h = 0U;
        uint32_t bufs = conf_effective_swapchain_buffers(conf);
        if (!parse_swapchain_resolution(value, &w, &h) ||
            !validate_swapchain_bounds(w, h, bufs, KIRA_DXVK_SWAPCHAIN_DEFAULT_BPP)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    } else if (strcmp(key, "dxvk.enableDynamicRendering") == 0 ||
               strcmp(key, "dxvk.enableDescriptorBuffer") == 0 ||
               strcmp(key, "vkd3d.enableMeshShaders") == 0 ||
               strcmp(key, "vkd3d.enableDXR") == 0) {
        kira_dxvk_tristate_t mode = KIRA_DXVK_TRISTATE_AUTO;
        if (!parse_tristate_strict(value, &mode)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    } else if (strcmp(key, "dxvk.vkExtensionMask") == 0) {
        uint32_t mask = 0U;
        if (!parse_uint32_mask_strict(value, &mask)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        has_vk_mask = true;
        vk_ext_mask = mask;
    }

    if (has_vk_mask) {
        apply_vk_extension_fallbacks(conf, vk_ext_mask);
    }
    return KIRA_DXVK_OK;
}

/* ========================================================================== */
/* dxvk.conf Public API Implementation                                        */
/* ========================================================================== */

/*
 * Contract: kira_dxvk_conf_init
 *   requires:   conf != NULL (no-op if NULL).
 *   ensures:    zero-initializes *conf.
 *   terminates: constant time.
 *   effects:    writes *conf.
 */
void kira_dxvk_conf_init(kira_dxvk_conf_t *conf) {
    if (conf == NULL) {
        return;
    }
    memset(conf, 0, sizeof(*conf));
}

/*
 * Contract: kira_dxvk_conf_set
 *   requires:   conf != NULL, key != NULL, value != NULL, entry_count <= KIRA_DXVK_CONF_MAX_ENTRIES.
 *   ensures:    validates key/value safety and typed bounds before updating *conf.
 *   terminates: bounded by KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    updates *conf on success only.
 */
kira_dxvk_status_t kira_dxvk_conf_set(kira_dxvk_conf_t *conf,
                                      const char *key,
                                      const char *value) {
    if (conf == NULL || key == NULL || value == NULL ||
        conf->entry_count > KIRA_DXVK_CONF_MAX_ENTRIES) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    size_t klen = strnlen(key, KIRA_DXVK_CONF_KEY_MAX);
    size_t vlen = strnlen(value, KIRA_DXVK_CONF_VAL_MAX);
    if (klen == 0U || klen >= KIRA_DXVK_CONF_KEY_MAX ||
        vlen == 0U || vlen >= KIRA_DXVK_CONF_VAL_MAX) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    if (!conf_token_safe(key, klen)) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (!conf_token_safe(value, vlen)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    size_t existing_idx = conf->entry_count;
    for (size_t i = 0U; i < conf->entry_count; ++i) {
        if (strncmp(conf->entries[i].key, key, KIRA_DXVK_CONF_KEY_MAX) == 0) {
            existing_idx = i;
            break;
        }
    }

    if (existing_idx == conf->entry_count &&
        conf->entry_count >= KIRA_DXVK_CONF_MAX_ENTRIES) {
        return KIRA_DXVK_ERR_TABLE_FULL;
    }

    kira_dxvk_status_t st = apply_typed_field(conf, key, value);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    if (existing_idx < conf->entry_count) {
        memcpy(conf->entries[existing_idx].value, value, vlen + 1U);
        return KIRA_DXVK_OK;
    }

    memcpy(conf->entries[conf->entry_count].key, key, klen + 1U);
    memcpy(conf->entries[conf->entry_count].value, value, vlen + 1U);
    conf->entry_count++;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_conf_get
 *   requires:   conf != NULL, key != NULL, entry_count <= KIRA_DXVK_CONF_MAX_ENTRIES.
 *   ensures:    returns NUL-terminated value pointer for matching key, or NULL.
 *   terminates: bounded by KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    none (read-only lookup).
 */
const char *kira_dxvk_conf_get(const kira_dxvk_conf_t *conf, const char *key) {
    if (conf == NULL || key == NULL || conf->entry_count > KIRA_DXVK_CONF_MAX_ENTRIES) {
        return NULL;
    }
    for (size_t i = 0U; i < conf->entry_count; ++i) {
        if (strnlen(conf->entries[i].key, KIRA_DXVK_CONF_KEY_MAX) >= KIRA_DXVK_CONF_KEY_MAX ||
            strnlen(conf->entries[i].value, KIRA_DXVK_CONF_VAL_MAX) >= KIRA_DXVK_CONF_VAL_MAX) {
            return NULL;
        }
        if (strcmp(conf->entries[i].key, key) == 0) {
            return conf->entries[i].value;
        }
    }
    return NULL;
}

/*
 * Contract: kira_dxvk_conf_parse
 *   requires:   out_conf != NULL; text != NULL if text_len > 0.
 *   ensures:    parses and validates key=value entries into out_conf or sets error_line.
 *   terminates: strictly advancing pos bounded by text_len.
 *   effects:    writes *out_conf only.
 */
kira_dxvk_status_t kira_dxvk_conf_parse(const char *text,
                                        size_t text_len,
                                        kira_dxvk_conf_t *out_conf) {
    if (out_conf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (text == NULL && text_len > 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    kira_dxvk_conf_init(out_conf);
    if (text_len == 0U) {
        return KIRA_DXVK_OK;
    }

    char key_buf[KIRA_DXVK_CONF_KEY_MAX];
    char val_buf[KIRA_DXVK_CONF_VAL_MAX];

    size_t pos = 0U;
    size_t line_no = 0U;

    while (pos < text_len) {
        if (line_no == SIZE_MAX) {
            out_conf->error_line = line_no;
            return KIRA_DXVK_ERR_PARSE;
        }
        line_no++;
        size_t line_start = pos;
        while (pos < text_len && text[pos] != '\n') {
            pos++;
        }
        size_t line_end = pos;
        if (pos < text_len && text[pos] == '\n') {
            pos++;
        }
        if (line_end > line_start && text[line_end - 1U] == '\r') {
            line_end--;
        }

        /* Strip '#' comments */
        for (size_t i = line_start; i < line_end; ++i) {
            if (text[i] == '#') {
                line_end = i;
                break;
            }
        }

        /* Trim leading and trailing whitespace */
        while (line_start < line_end && isspace((unsigned char)text[line_start])) {
            line_start++;
        }
        while (line_end > line_start && isspace((unsigned char)text[line_end - 1U])) {
            line_end--;
        }

        if (line_start == line_end) {
            continue; /* Blank or comment-only line */
        }

        /* Find '=' separator */
        size_t eq_pos = line_end;
        for (size_t i = line_start; i < line_end; ++i) {
            if (text[i] == '=') {
                eq_pos = i;
                break;
            }
        }
        if (eq_pos == line_end) {
            out_conf->error_line = line_no;
            return KIRA_DXVK_ERR_PARSE;
        }

        /* Trim key */
        size_t k_start = line_start;
        size_t k_end = eq_pos;
        while (k_end > k_start && isspace((unsigned char)text[k_end - 1U])) {
            k_end--;
        }

        /* Trim value */
        size_t v_start = eq_pos + 1U;
        size_t v_end = line_end;
        while (v_start < v_end && isspace((unsigned char)text[v_start])) {
            v_start++;
        }
        while (v_end > v_start && isspace((unsigned char)text[v_end - 1U])) {
            v_end--;
        }

        size_t klen = k_end - k_start;
        size_t vlen = v_end - v_start;
        if (klen == 0U || vlen == 0U ||
            klen >= KIRA_DXVK_CONF_KEY_MAX ||
            vlen >= KIRA_DXVK_CONF_VAL_MAX) {
            out_conf->error_line = line_no;
            return KIRA_DXVK_ERR_PARSE;
        }
        if (memchr(text + k_start, '\0', klen) != NULL ||
            memchr(text + v_start, '\0', vlen) != NULL) {
            out_conf->error_line = line_no;
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }

        memcpy(key_buf, text + k_start, klen);
        key_buf[klen] = '\0';
        memcpy(val_buf, text + v_start, vlen);
        val_buf[vlen] = '\0';

        kira_dxvk_status_t st = kira_dxvk_conf_set(out_conf, key_buf, val_buf);
        if (st != KIRA_DXVK_OK) {
            out_conf->error_line = line_no;
            return st;
        }
    }

    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_conf_merge
 *   requires:   base != NULL, override_profile != NULL, out_merged != NULL.
 *   ensures:    merges base then override_profile into *out_merged (aliasing-safe).
 *   terminates: bounded by 2 * KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    writes *out_merged on success only.
 */
kira_dxvk_status_t kira_dxvk_conf_merge(const kira_dxvk_conf_t *base,
                                        const kira_dxvk_conf_t *override_profile,
                                        kira_dxvk_conf_t *out_merged) {
    if (base == NULL || override_profile == NULL || out_merged == NULL ||
        base->entry_count > KIRA_DXVK_CONF_MAX_ENTRIES ||
        override_profile->entry_count > KIRA_DXVK_CONF_MAX_ENTRIES) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    kira_huge_buf_t tmp_arena = { 0 };
    if (!kira_huge_alloc(sizeof(kira_dxvk_conf_t), true, &tmp_arena) ||
        !kira_huge_truss_buf_valid(&tmp_arena, sizeof(kira_dxvk_conf_t))) {
        kira_huge_free(&tmp_arena);
        return KIRA_DXVK_ERR_IO;
    }
    kira_dxvk_conf_t *merged = (kira_dxvk_conf_t *)tmp_arena.ptr;
    kira_dxvk_conf_init(merged);

    for (size_t i = 0U; i < base->entry_count; ++i) {
        if (strnlen(base->entries[i].key, KIRA_DXVK_CONF_KEY_MAX) >= KIRA_DXVK_CONF_KEY_MAX ||
            strnlen(base->entries[i].value, KIRA_DXVK_CONF_VAL_MAX) >= KIRA_DXVK_CONF_VAL_MAX) {
            kira_huge_free(&tmp_arena);
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        kira_dxvk_status_t st = kira_dxvk_conf_set(merged,
                                                   base->entries[i].key,
                                                   base->entries[i].value);
        if (st != KIRA_DXVK_OK) {
            kira_huge_free(&tmp_arena);
            return st;
        }
    }

    for (size_t i = 0U; i < override_profile->entry_count; ++i) {
        if (strnlen(override_profile->entries[i].key, KIRA_DXVK_CONF_KEY_MAX) >= KIRA_DXVK_CONF_KEY_MAX ||
            strnlen(override_profile->entries[i].value, KIRA_DXVK_CONF_VAL_MAX) >= KIRA_DXVK_CONF_VAL_MAX) {
            kira_huge_free(&tmp_arena);
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        kira_dxvk_status_t st = kira_dxvk_conf_set(merged,
                                                   override_profile->entries[i].key,
                                                   override_profile->entries[i].value);
        if (st != KIRA_DXVK_OK) {
            kira_huge_free(&tmp_arena);
            return st;
        }
    }

    *out_merged = *merged;
    kira_huge_free(&tmp_arena);
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_conf_serialize
 *   requires:   conf != NULL, out_buf != NULL, out_cap > 0.
 *   ensures:    writes canonical "key = value\n" lines within out_cap or clears out_buf[0].
 *   terminates: bounded by KIRA_DXVK_CONF_MAX_ENTRIES.
 *   effects:    writes out_buf and optional *out_len.
 */
kira_dxvk_status_t kira_dxvk_conf_serialize(const kira_dxvk_conf_t *conf,
                                            char *out_buf,
                                            size_t out_cap,
                                            size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (conf == NULL || out_buf == NULL || out_cap == 0U ||
        conf->entry_count > KIRA_DXVK_CONF_MAX_ENTRIES) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    size_t pos = 0U;
    out_buf[0] = '\0';

    for (size_t i = 0U; i < conf->entry_count; ++i) {
        size_t klen = strnlen(conf->entries[i].key, KIRA_DXVK_CONF_KEY_MAX);
        size_t vlen = strnlen(conf->entries[i].value, KIRA_DXVK_CONF_VAL_MAX);
        if (klen >= KIRA_DXVK_CONF_KEY_MAX || vlen >= KIRA_DXVK_CONF_VAL_MAX ||
            !conf_token_safe(conf->entries[i].key, klen) ||
            !conf_token_safe(conf->entries[i].value, vlen)) {
            out_buf[0] = '\0';
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        /* "key = value\n" -> klen + 3 + vlen + 1 */
        if (pos >= out_cap || klen > (SIZE_MAX - 4U) ||
            (klen + 4U) > (SIZE_MAX - vlen)) {
            out_buf[0] = '\0';
            return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
        }
        size_t line_len = klen + 3U + vlen + 1U;
        if (line_len >= (out_cap - pos)) {
            out_buf[0] = '\0';
            return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
        }

        int n = snprintf(out_buf + pos, out_cap - pos, "%s = %s\n",
                         conf->entries[i].key, conf->entries[i].value);
        if (n < 0 || (size_t)n != line_len) {
            out_buf[0] = '\0';
            return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
        }
        pos += (size_t)n;
    }

    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_DXVK_OK;
}

/* ========================================================================== */
/* Linux 6.12+ Gaming Sync Mode & Shader-Cache Hardening                      */
/* ========================================================================== */

/*
 * Contract: kira_dxvk_detect_sync_mode
 *   requires:   none.
 *   ensures:    selects NTSYNC > FSYNC > ESYNC (nofile >= 524288) > NONE.
 *   terminates: constant time.
 *   effects:    none.
 */
kira_dxvk_sync_mode_t kira_dxvk_detect_sync_mode(bool has_ntsync_dev,
                                                 bool has_futex_waitv,
                                                 uint32_t nofile_limit) {
    if (has_ntsync_dev) {
        return KIRA_DXVK_SYNC_NTSYNC;
    }
    if (has_futex_waitv) {
        return KIRA_DXVK_SYNC_FSYNC;
    }
    if (nofile_limit >= KIRA_DXVK_ESYNC_MIN_NOFILE) {
        return KIRA_DXVK_SYNC_ESYNC;
    }
    return KIRA_DXVK_SYNC_NONE;
}

/*
 * Contract: kira_dxvk_validate_cache_dir
 *   requires:   dir != NULL.
 *   ensures:    accepts only absolute paths without traversal, control/metachars,
 *               or /tmp, /var/tmp, /dev/shm prefixes.
 *   terminates: bounded by KIRA_DXVK_ENV_STR_MAX.
 *   effects:    none (read-only validation).
 */
int kira_dxvk_validate_cache_dir(const char *dir) {
    if (dir == NULL || dir[0] == '\0') {
        return -1;
    }
    if (dir[0] != '/') {
        return -1;
    }
    if (kira_dxvk_validate_env_str(dir) != KIRA_DXVK_OK) {
        return -1;
    }
    if (strstr(dir, "..") != NULL) {
        return -1;
    }

    if (path_has_dir_segment_prefix(dir, "tmp", NULL) ||
        path_has_dir_segment_prefix(dir, "var", "tmp") ||
        path_has_dir_segment_prefix(dir, "dev", "shm")) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_dxvk_sync_mode_name
 *   requires:   none.
 *   ensures:    returns non-NULL static sync mode name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_dxvk_sync_mode_name(kira_dxvk_sync_mode_t m) {
    switch (m) {
        case KIRA_DXVK_SYNC_NONE:   return "none";
        case KIRA_DXVK_SYNC_ESYNC:  return "esync";
        case KIRA_DXVK_SYNC_FSYNC:  return "fsync";
        case KIRA_DXVK_SYNC_NTSYNC: return "ntsync";
        default:                    return "unknown";
    }
}

/*
 * Contract: kira_dxvk_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static status description string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_dxvk_status_str(kira_dxvk_status_t status) {
    switch (status) {
        case KIRA_DXVK_OK:                   return "OK";
        case KIRA_DXVK_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_DXVK_ERR_TRUNCATED:        return "TRUNCATED";
        case KIRA_DXVK_ERR_BAD_MAGIC:        return "BAD_MAGIC";
        case KIRA_DXVK_ERR_INVALID_HEADER:   return "INVALID_HEADER";
        case KIRA_DXVK_ERR_HASH_MISMATCH:    return "HASH_MISMATCH";
        case KIRA_DXVK_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_DXVK_ERR_PARSE:            return "PARSE_ERROR";
        case KIRA_DXVK_ERR_TABLE_FULL:       return "TABLE_FULL";
        case KIRA_DXVK_ERR_INVALID_VALUE:    return "INVALID_VALUE";
        case KIRA_DXVK_ERR_IO:               return "IO_ERROR";
        default:                             return "UNKNOWN";
    }
}

/* ========================================================================== */
/* DX11/DX12-to-Vulkan Capability & Shader-Cache Budget Guard                 */
/* ========================================================================== */

/*
 * Contract: kira_dxvk_validate_compat
 *   requires:   req != NULL.
 *   ensures:    validates D3D11/D3D12 API, Vulkan version, capability flags, and cache budget.
 *   terminates: constant time.
 *   effects:    none (read-only validation).
 */
kira_dxvk_status_t kira_dxvk_validate_compat(const kira_dxvk_compat_req_t *req) {
    if (req == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (req->api != KIRA_DXVK_API_D3D11 && req->api != KIRA_DXVK_API_D3D12) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (req->vulkan_major < KIRA_DXVK_VK_MIN_MAJOR ||
        (req->vulkan_major == KIRA_DXVK_VK_MIN_MAJOR &&
         req->vulkan_minor < KIRA_DXVK_VK_MIN_MINOR)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (req->api == KIRA_DXVK_API_D3D12 &&
        (req->vk_caps & KIRA_DXVK_CAP_DX12_REQUIRED) != KIRA_DXVK_CAP_DX12_REQUIRED) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (req->pipeline_cache_budget_bytes == 0ULL ||
        kira_dxvk_validate_cache_budget(req->pipeline_cache_budget_bytes) != KIRA_DXVK_OK ||
        kira_dxvk_validate_cache_budget(req->pipeline_cache_bytes) != KIRA_DXVK_OK ||
        req->pipeline_cache_bytes > req->pipeline_cache_budget_bytes) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_compat_selftest
 *   requires:   none.
 *   ensures:    verifies DX11/DX12 capability and cache-budget validation cases; returns 0 on pass.
 *   terminates: constant time.
 *   effects:    none.
 */
int kira_dxvk_compat_selftest(void) {
    const uint64_t mib256 = 256ULL * 1024ULL * 1024ULL;
    const uint64_t gib1   = 1024ULL * 1024ULL * 1024ULL;
    const kira_dxvk_compat_req_t ok_dx11 = { KIRA_DXVK_API_D3D11, 1U, 3U, 0U, mib256, gib1 };
    const kira_dxvk_compat_req_t ok_dx12 = { KIRA_DXVK_API_D3D12, 1U, 3U, KIRA_DXVK_CAP_DX12_REQUIRED, gib1, KIRA_DXVK_MAX_CACHE_BYTES };
    const kira_dxvk_compat_req_t bad_vk  = { KIRA_DXVK_API_D3D12, 1U, 2U, KIRA_DXVK_CAP_DX12_REQUIRED, mib256, gib1 };
    const kira_dxvk_compat_req_t no_desc = { KIRA_DXVK_API_D3D12, 1U, 3U, KIRA_DXVK_CAP_TIMELINE_SEMAPHORE, mib256, gib1 };
    const kira_dxvk_compat_req_t no_tl   = { KIRA_DXVK_API_D3D12, 1U, 3U, KIRA_DXVK_CAP_DESCRIPTOR_INDEXING, mib256, gib1 };
    const kira_dxvk_compat_req_t over_bg = { KIRA_DXVK_API_D3D11, 1U, 3U, 0U, gib1 + 1ULL, gib1 };
    const kira_dxvk_compat_req_t over_mx = { KIRA_DXVK_API_D3D12, 1U, 4U, KIRA_DXVK_CAP_DX12_REQUIRED, mib256, KIRA_DXVK_MAX_CACHE_BYTES + 1ULL };
    if (kira_dxvk_validate_compat(NULL) != KIRA_DXVK_ERR_INVALID_ARG) return -1;
    if (kira_dxvk_validate_compat(&ok_dx11) != KIRA_DXVK_OK) return -2;
    if (kira_dxvk_validate_compat(&ok_dx12) != KIRA_DXVK_OK) return -3;
    if (kira_dxvk_validate_compat(&bad_vk) != KIRA_DXVK_ERR_INVALID_VALUE) return -4;
    if (kira_dxvk_validate_compat(&no_desc) != KIRA_DXVK_ERR_INVALID_VALUE) return -5;
    if (kira_dxvk_validate_compat(&no_tl) != KIRA_DXVK_ERR_INVALID_VALUE) return -6;
    if (kira_dxvk_validate_compat(&over_bg) != KIRA_DXVK_ERR_INVALID_VALUE) return -7;
    if (kira_dxvk_validate_compat(&over_mx) != KIRA_DXVK_ERR_INVALID_VALUE) return -8;
    return 0;
}

/* ========================================================================== */
/* Order-Independent PSO Key & Generation-Tagged State Handles                */
/* ========================================================================== */

/*
 * Contract: dxvk_splitmix64
 *   requires:   none.
 *   ensures:    returns 64-bit SplitMix64 bijection of x.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t dxvk_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

/*
 * Contract: kira_dxvk_pso_key_init
 *   requires:   key != NULL (no-op if NULL).
 *   ensures:    zero-initializes *key and sets render_state_prod = 1.
 *   terminates: O(1).
 *   effects:    writes *key.
 */
void kira_dxvk_pso_key_init(kira_dxvk_pso_key_t *key) {
    if (key == NULL) {
        return;
    }
    memset(key, 0, sizeof(*key));
    key->render_state_prod = 1ULL;
}

/*
 * Contract: kira_dxvk_pso_key_add_stage
 *   requires:   key != NULL, spirv_sha1 != NULL, stage_bit is a single-bit mask in [0..7].
 *   ensures:    hashes spirv_sha1 into stage_hashes[slot], sets stage_mask bit, clears finalized.
 *   terminates: bounded by 8 stage checks + 20 SHA-1 digest bytes.
 *   effects:    mutates *key on success only.
 */
kira_dxvk_status_t kira_dxvk_pso_key_add_stage(
    kira_dxvk_pso_key_t *key,
    uint8_t stage_bit,
    const uint8_t spirv_sha1[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    if (key == NULL || spirv_sha1 == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    uint32_t slot = 8U;
    for (uint32_t i = 0U; i < 8U; ++i) {
        if (stage_bit == (uint8_t)(1U << i)) {
            slot = i;
            break;
        }
    }
    if (slot >= 8U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0U; i < KIRA_DXVK_SHA1_DIGEST_SIZE; ++i) {
        h ^= (uint64_t)spirv_sha1[i];
        h *= 0x100000001B3ULL;
    }
    key->stage_hashes[slot] = dxvk_splitmix64(h ^ (uint64_t)slot);
    key->stage_mask |= (uint32_t)stage_bit;
    key->finalized = false;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_pso_key_add_state
 *   requires:   key != NULL.
 *   ensures:    folds (state_tag, state_val) via commutative xor/add/odd-mul accumulators,
 *               increments state_count, and clears finalized.
 *   terminates: O(1).
 *   effects:    mutates *key.
 */
kira_dxvk_status_t kira_dxvk_pso_key_add_state(kira_dxvk_pso_key_t *key,
                                               uint32_t state_tag,
                                               uint32_t state_val) {
    if (key == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    uint64_t token = ((uint64_t)state_tag << 32) | (uint64_t)state_val;
    uint64_t mixed = dxvk_splitmix64(token);
    uint64_t odd_mixed = mixed | 1ULL;
    key->render_state_xor  ^= mixed;
    key->render_state_sum  += mixed;
    key->render_state_prod *= odd_mixed;
    key->state_count++;
    key->finalized = false;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_pso_key_set_layout
 *   requires:   key != NULL (no-op if NULL).
 *   ensures:    records layout_crc32c and clears finalized.
 *   terminates: O(1).
 *   effects:    mutates *key.
 */
void kira_dxvk_pso_key_set_layout(kira_dxvk_pso_key_t *key, uint32_t layout_crc) {
    if (key == NULL) {
        return;
    }
    key->layout_crc32c = layout_crc;
    key->finalized = false;
}

/*
 * Contract: kira_dxvk_pso_key_finalize
 *   requires:   key != NULL (no-op if NULL).
 *   ensures:    computes 128-bit order-independent (digest_lo, digest_hi) and sets finalized = true.
 *   terminates: bounded by 8 stage slots.
 *   effects:    mutates *key.
 */
void kira_dxvk_pso_key_finalize(kira_dxvk_pso_key_t *key) {
    if (key == NULL) {
        return;
    }
    uint64_t lo = dxvk_splitmix64(((uint64_t)key->stage_mask << 32) | (uint64_t)key->state_count);
    uint64_t hi = dxvk_splitmix64((uint64_t)key->layout_crc32c ^ key->render_state_xor);
    for (uint32_t i = 0U; i < 8U; ++i) {
        if ((key->stage_mask & (1U << i)) != 0U) {
            lo = dxvk_splitmix64(lo ^ key->stage_hashes[i]);
            hi = dxvk_splitmix64(hi + key->stage_hashes[i]);
        }
    }
    lo = dxvk_splitmix64(lo ^ key->render_state_sum);
    hi = dxvk_splitmix64(hi ^ key->render_state_prod);
    key->digest_lo = lo;
    key->digest_hi = hi;
    key->finalized = true;
}

/*
 * Contract: kira_dxvk_pso_key_equal
 *   requires:   a != NULL, b != NULL, both finalized (returns false otherwise).
 *   ensures:    returns true iff digests, stage_mask, state_count, and layout_crc32c match.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_dxvk_pso_key_equal(const kira_dxvk_pso_key_t *a,
                             const kira_dxvk_pso_key_t *b) {
    if (a == NULL || b == NULL || !a->finalized || !b->finalized) {
        return false;
    }
    return a->digest_lo == b->digest_lo &&
           a->digest_hi == b->digest_hi &&
           a->stage_mask == b->stage_mask &&
           a->state_count == b->state_count &&
           a->layout_crc32c == b->layout_crc32c;
}

#define KIRA_DXVK_STATE_INDEX_MAGIC 0x4B445856U /* "KDXV" */
#define KIRA_DXVK_HASH_EMPTY        UINT32_MAX

/* DCI-style invalidation mask bits for surface/state-block ring entries. */
#define KIRA_DXVK_DCI_INV_NONE      0x00U
#define KIRA_DXVK_DCI_INV_POINTER   0x01U
#define KIRA_DXVK_DCI_INV_STRIDE    0x02U
#define KIRA_DXVK_DCI_INV_FORMAT    0x04U
#define KIRA_DXVK_DCI_INV_MASK      (KIRA_DXVK_DCI_INV_POINTER | \
                                     KIRA_DXVK_DCI_INV_STRIDE  | \
                                     KIRA_DXVK_DCI_INV_FORMAT)

typedef struct {
    uint64_t surface_ptr;
    uint32_t stride_bytes;
    uint32_t format_fourcc;
    uint64_t batch_epoch;
    int8_t   hotness_i8;
    uint8_t  inv_mask;
} kira_dxvk_surface_ring_desc_t;

typedef struct {
    uint32_t magic;
    uint32_t capacity;
    uint32_t hash_mask;
    uint32_t free_top;
    uint64_t batch_epoch;
} kira_dxvk_state_index_hdr_t;

/*
 * Contract: kira_dxvk_ring_epoch_advance
 *   requires:   cur_epoch != NULL.
 *   ensures:    advances *cur_epoch monotonically iff next_epoch > *cur_epoch
 *               and *cur_epoch < UINT64_MAX; returns false without mutation otherwise.
 *   terminates: O(1).
 *   effects:    mutates *cur_epoch on valid advance only.
 */
static inline bool kira_dxvk_ring_epoch_advance(uint64_t *cur_epoch,
                                                uint64_t next_epoch) {
    if (cur_epoch == NULL || *cur_epoch == UINT64_MAX || next_epoch <= *cur_epoch) {
        return false;
    }
    *cur_epoch = next_epoch;
    return true;
}

/*
 * Contract: kira_dxvk_dci_invalidation_mask
 *   requires:   cached != NULL and incoming != NULL.
 *   ensures:    returns DCI bitmask of pointer/stride/format changes, or full
 *               KIRA_DXVK_DCI_INV_MASK on NULL args or non-monotonic batch_epoch.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint8_t kira_dxvk_dci_invalidation_mask(
    const kira_dxvk_surface_ring_desc_t *cached,
    const kira_dxvk_surface_ring_desc_t *incoming) {
    if (cached == NULL || incoming == NULL ||
        incoming->batch_epoch < cached->batch_epoch) {
        return (uint8_t)KIRA_DXVK_DCI_INV_MASK;
    }
    uint8_t mask = (uint8_t)KIRA_DXVK_DCI_INV_NONE;
    if (cached->surface_ptr != incoming->surface_ptr) {
        mask |= (uint8_t)KIRA_DXVK_DCI_INV_POINTER;
    }
    if (cached->stride_bytes != incoming->stride_bytes) {
        mask |= (uint8_t)KIRA_DXVK_DCI_INV_STRIDE;
    }
    if (cached->format_fourcc != incoming->format_fourcc) {
        mask |= (uint8_t)KIRA_DXVK_DCI_INV_FORMAT;
    }
    return mask;
}

/*
 * Contract: kira_dxvk_ring_hotness_step_i8
 *   requires:   none.
 *   ensures:    0-float saturating int8_t hotness update in [0, 127]:
 *               hit adds +16, miss decays -8; negative inputs clamp to 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline int8_t kira_dxvk_ring_hotness_step_i8(int8_t cur_hotness, bool hit) {
    int32_t v = (cur_hotness < 0) ? 0 : (int32_t)cur_hotness;
    v = hit ? (v + 16) : (v - 8);
    if (v < 0) {
        return (int8_t)0;
    }
    if (v > 127) {
        return (int8_t)127;
    }
    return (int8_t)v;
}

/*
 * Contract: kira_dxvk_ring_should_evict_i8
 *   requires:   none.
 *   ensures:    returns true iff any DCI invalidation bit is set or
 *               hotness_i8 <= clamped evict_floor_i8 (0-float guard).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool kira_dxvk_ring_should_evict_i8(int8_t hotness_i8,
                                                  uint8_t dci_mask,
                                                  int8_t evict_floor_i8) {
    if ((dci_mask & (uint8_t)KIRA_DXVK_DCI_INV_MASK) != 0U) {
        return true;
    }
    int8_t floor_v = (evict_floor_i8 < 0) ? (int8_t)0 : evict_floor_i8;
    return hotness_i8 <= floor_v;
}

/*
 * Contract: kira_dxvk_pso_hash32
 *   requires:   key != NULL.
 *   ensures:    returns 32-bit mixed hash of finalized PSO key fields.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_dxvk_pso_hash32(const kira_dxvk_pso_key_t *key) {
    uint64_t h = key->digest_lo ^ (key->digest_hi * UINT64_C(0x9E3779B97F4A7C15));
    h ^= ((uint64_t)key->stage_mask << 32) ^ (uint64_t)key->layout_crc32c;
    h ^= h >> 33;
    h *= UINT64_C(0xFF51AFD7ED558CCD);
    h ^= h >> 33;
    return (uint32_t)h;
}

/*
 * Contract: kira_dxvk_state_index_get
 *   requires:   tbl != NULL.
 *   ensures:    returns validated index header pointer (and sets *out_free_stack,
 *               *out_buckets) iff tbl->arena holds a valid KDXV index trailer;
 *               returns NULL otherwise.
 *   terminates: O(1).
 *   effects:    writes *out_free_stack and *out_buckets if non-NULL.
 */
static kira_dxvk_state_index_hdr_t *kira_dxvk_state_index_get(
    const kira_dxvk_state_table_t *tbl,
    uint32_t **out_free_stack,
    uint32_t **out_buckets) {
    if (tbl == NULL || tbl->slots == NULL || tbl->capacity == 0U ||
        tbl->capacity > (UINT32_MAX / 2U) ||
        tbl->arena.ptr != (const void *)tbl->slots) {
        return NULL;
    }
    uint64_t slots_bytes64 = (uint64_t)tbl->capacity * (uint64_t)sizeof(kira_dxvk_state_slot_t);
    if (slots_bytes64 > KIRA_DXVK_MAX_CACHE_BYTES || slots_bytes64 > (uint64_t)(SIZE_MAX - 15U)) {
        return NULL;
    }
    size_t slots_bytes = (size_t)slots_bytes64;
    size_t hdr_off = (slots_bytes + 15U) & ~(size_t)15U;
    if (tbl->arena.mapped_len > 0U &&
        (hdr_off > tbl->arena.mapped_len ||
         sizeof(kira_dxvk_state_index_hdr_t) > tbl->arena.mapped_len - hdr_off)) {
        return NULL;
    }
    kira_dxvk_state_index_hdr_t *hdr =
        (kira_dxvk_state_index_hdr_t *)((uint8_t *)tbl->arena.ptr + hdr_off);
    if (hdr->magic != KIRA_DXVK_STATE_INDEX_MAGIC || hdr->capacity != tbl->capacity ||
        hdr->free_top > tbl->capacity || hdr->hash_mask == 0U) {
        return NULL;
    }
    uint32_t hash_cap = hdr->hash_mask + 1U;
    if (hash_cap == 0U || (hash_cap & hdr->hash_mask) != 0U) {
        return NULL;
    }
    uint64_t trailer_bytes64 = (uint64_t)sizeof(kira_dxvk_state_index_hdr_t) +
                               ((uint64_t)tbl->capacity + (uint64_t)hash_cap) * (uint64_t)sizeof(uint32_t);
    if (trailer_bytes64 > KIRA_DXVK_MAX_CACHE_BYTES ||
        trailer_bytes64 > UINT64_MAX - (uint64_t)hdr_off ||
        ((uint64_t)hdr_off + trailer_bytes64) > KIRA_DXVK_MAX_CACHE_BYTES ||
        (tbl->arena.mapped_len > 0U && trailer_bytes64 > (uint64_t)(tbl->arena.mapped_len - hdr_off))) {
        return NULL;
    }
    uint32_t *free_stack = (uint32_t *)(hdr + 1);
    uint32_t *buckets = free_stack + tbl->capacity;
    if (out_free_stack != NULL) {
        *out_free_stack = free_stack;
    }
    if (out_buckets != NULL) {
        *out_buckets = buckets;
    }
    return hdr;
}

/*
 * Contract: kira_dxvk_state_table_init
 *   requires:   tbl != NULL; capacity == 0 (defaults to KIRA_DXVK_STATE_SLOTS_DEFAULT)
 *               or capacity * sizeof(kira_dxvk_state_slot_t) + index <= KIRA_DXVK_MAX_CACHE_BYTES.
 *   ensures:    allocates slot arena + O(1) free stack + open-addressed hash index via
 *               2 MiB MADV_HUGEPAGE and initializes all slot generations to 1;
 *               zeros *tbl on error.
 *   terminates: bounded by eff_capacity + hash_cap.
 *   effects:    allocates HugePage arena and mutates *tbl.
 */
kira_dxvk_status_t kira_dxvk_state_table_init(kira_dxvk_state_table_t *tbl,
                                              uint32_t capacity) {
    if (tbl == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(tbl, 0, sizeof(*tbl));

    uint32_t eff_cap = (capacity == 0U) ? KIRA_DXVK_STATE_SLOTS_DEFAULT : capacity;
    if (eff_cap > UINT32_MAX / 2U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint32_t hash_cap = 16U;
    uint32_t want_buckets = eff_cap * 2U;
    while (hash_cap < want_buckets) {
        if (hash_cap > UINT32_MAX / 2U) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        hash_cap <<= 1U;
    }

    uint64_t slots_bytes64 = (uint64_t)eff_cap * (uint64_t)sizeof(kira_dxvk_state_slot_t);
    if (slots_bytes64 > KIRA_DXVK_MAX_CACHE_BYTES || slots_bytes64 > (uint64_t)(SIZE_MAX - 15U)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    size_t hdr_off = ((size_t)slots_bytes64 + 15U) & ~(size_t)15U;
    uint64_t index_bytes64 = (uint64_t)sizeof(kira_dxvk_state_index_hdr_t) +
                             ((uint64_t)eff_cap + (uint64_t)hash_cap) * (uint64_t)sizeof(uint32_t);
    if (index_bytes64 > UINT64_MAX - (uint64_t)hdr_off) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint64_t total_bytes64 = (uint64_t)hdr_off + index_bytes64;
    if (total_bytes64 > KIRA_DXVK_MAX_CACHE_BYTES || total_bytes64 > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    size_t bytes = (size_t)total_bytes64;
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &tbl->arena) ||
        !kira_huge_truss_buf_valid(&tbl->arena, bytes)) {
        kira_huge_free(&tbl->arena);
        return KIRA_DXVK_ERR_IO;
    }

    tbl->slots = (kira_dxvk_state_slot_t *)tbl->arena.ptr;
    tbl->capacity = eff_cap;
    tbl->active_count = 0U;
    for (uint32_t i = 0U; i < eff_cap; ++i) {
        tbl->slots[i].generation = 1U;
    }

    kira_dxvk_state_index_hdr_t *hdr =
        (kira_dxvk_state_index_hdr_t *)((uint8_t *)tbl->arena.ptr + hdr_off);
    hdr->magic = KIRA_DXVK_STATE_INDEX_MAGIC;
    hdr->capacity = eff_cap;
    hdr->hash_mask = hash_cap - 1U;
    hdr->free_top = eff_cap;
    hdr->batch_epoch = 1ULL;

    uint32_t *free_stack = (uint32_t *)(hdr + 1);
    for (uint32_t i = 0U; i < eff_cap; ++i) {
        free_stack[i] = eff_cap - 1U - i;
    }
    uint32_t *buckets = free_stack + eff_cap;
    for (uint32_t i = 0U; i < hash_cap; ++i) {
        buckets[i] = KIRA_DXVK_HASH_EMPTY;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_state_table_destroy
 *   requires:   tbl != NULL (no-op if NULL).
 *   ensures:    releases HugePage slot arena and zeros *tbl.
 *   terminates: O(1) munmap/free.
 *   effects:    frees tbl->arena and mutates *tbl.
 */
void kira_dxvk_state_table_destroy(kira_dxvk_state_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    kira_huge_free(&tbl->arena);
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_dxvk_state_create
 *   requires:   tbl != NULL (initialized), key != NULL, out_handle != NULL, key->finalized == true.
 *   ensures:    pops a free slot in O(1), stores *key, inserts into open-addressed hash
 *               index in O(1) expected time, and returns handle; zeros *out_handle on error.
 *   terminates: bounded by hash_cap (<= 2 * capacity) probes.
 *   effects:    mutates *tbl, index trailer, and *out_handle.
 */
kira_dxvk_status_t kira_dxvk_state_create(kira_dxvk_state_table_t *tbl,
                                          const kira_dxvk_pso_key_t *key,
                                          kira_dxvk_state_handle_t *out_handle) {
    if (out_handle != NULL) {
        out_handle->index = 0U;
        out_handle->generation = 0U;
    }
    if (tbl == NULL || tbl->slots == NULL || tbl->capacity == 0U ||
        key == NULL || out_handle == NULL || !key->finalized) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    uint32_t *free_stack = NULL;
    uint32_t *buckets = NULL;
    kira_dxvk_state_index_hdr_t *hdr = kira_dxvk_state_index_get(tbl, &free_stack, &buckets);
    if (hdr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (tbl->active_count >= tbl->capacity || hdr->free_top == 0U) {
        return KIRA_DXVK_ERR_TABLE_FULL;
    }

    uint32_t slot_idx = free_stack[--hdr->free_top];
    if (slot_idx >= tbl->capacity ||
        (tbl->slots[slot_idx].flags & KIRA_DXVK_HANDLE_VALID) != 0U) {
        hdr->free_top++;
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint32_t mask = hdr->hash_mask;
    uint32_t pos = kira_dxvk_pso_hash32(key) & mask;
    uint32_t probes = 0U;
    uint32_t hash_cap = mask + 1U;
    while (buckets[pos] != KIRA_DXVK_HASH_EMPTY && probes < hash_cap) {
        pos = (pos + 1U) & mask;
        probes++;
    }
    if (probes >= hash_cap) {
        free_stack[hdr->free_top++] = slot_idx;
        return KIRA_DXVK_ERR_TABLE_FULL;
    }

    if (tbl->slots[slot_idx].generation == 0U) {
        tbl->slots[slot_idx].generation = 1U;
    }
    tbl->slots[slot_idx].flags = KIRA_DXVK_HANDLE_VALID;
    tbl->slots[slot_idx].pso_key = *key;
    buckets[pos] = slot_idx;
    tbl->active_count++;
    if (hdr->batch_epoch < UINT64_MAX) {
        (void)kira_dxvk_ring_epoch_advance(&hdr->batch_epoch, hdr->batch_epoch + 1ULL);
    }

    out_handle->index = slot_idx;
    out_handle->generation = tbl->slots[slot_idx].generation;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_state_lookup
 *   requires:   tbl != NULL.
 *   ensures:    returns true iff handle refers to an active non-destroyed slot with matching generation.
 *   terminates: O(1).
 *   effects:    writes *out_key if non-NULL and found.
 */
bool kira_dxvk_state_lookup(const kira_dxvk_state_table_t *tbl,
                            kira_dxvk_state_handle_t handle,
                            kira_dxvk_pso_key_t *out_key) {
    if (tbl == NULL || tbl->slots == NULL ||
        handle.index >= tbl->capacity || handle.generation == 0U) {
        return false;
    }
    const kira_dxvk_state_slot_t *slot = &tbl->slots[handle.index];
    if ((slot->flags & KIRA_DXVK_HANDLE_VALID) == 0U ||
        (slot->flags & KIRA_DXVK_HANDLE_DESTROY) != 0U ||
        slot->generation != handle.generation) {
        return false;
    }
    if (out_key != NULL) {
        *out_key = slot->pso_key;
    }
    return true;
}

/*
 * Contract: kira_dxvk_state_lookup_by_key
 *   requires:   tbl != NULL, key != NULL, key->finalized == true.
 *   ensures:    returns true iff an active slot matches *key via O(1) expected
 *               open-addressed hash lookup, writing *out_handle if non-NULL.
 *   terminates: bounded by hash_cap probes.
 *   effects:    writes *out_handle on match if non-NULL.
 */
bool kira_dxvk_state_lookup_by_key(const kira_dxvk_state_table_t *tbl,
                                   const kira_dxvk_pso_key_t *key,
                                   kira_dxvk_state_handle_t *out_handle) {
    if (out_handle != NULL) {
        out_handle->index = 0U;
        out_handle->generation = 0U;
    }
    if (tbl == NULL || tbl->slots == NULL || tbl->capacity == 0U ||
        tbl->active_count == 0U || key == NULL || !key->finalized) {
        return false;
    }
    uint32_t *buckets = NULL;
    kira_dxvk_state_index_hdr_t *hdr = kira_dxvk_state_index_get(tbl, NULL, &buckets);
    if (hdr == NULL) {
        return false;
    }

    uint32_t mask = hdr->hash_mask;
    uint32_t hash_cap = mask + 1U;
    uint32_t pos = kira_dxvk_pso_hash32(key) & mask;
    for (uint32_t probes = 0U; probes < hash_cap; ++probes) {
        uint32_t slot_idx = buckets[pos];
        if (slot_idx == KIRA_DXVK_HASH_EMPTY) {
            return false;
        }
        if (slot_idx < tbl->capacity) {
            const kira_dxvk_state_slot_t *slot = &tbl->slots[slot_idx];
            if ((slot->flags & KIRA_DXVK_HANDLE_VALID) != 0U &&
                (slot->flags & KIRA_DXVK_HANDLE_DESTROY) == 0U &&
                kira_dxvk_pso_key_equal(&slot->pso_key, key)) {
                if (out_handle != NULL) {
                    out_handle->index = slot_idx;
                    out_handle->generation = slot->generation;
                }
                return true;
            }
        }
        pos = (pos + 1U) & mask;
    }
    return false;
}

/*
 * Contract: kira_dxvk_state_destroy
 *   requires:   tbl != NULL.
 *   ensures:    removes handle.index from open-addressed hash index using
 *               tombstone-free backward-shift deletion, pushes slot back to
 *               free_stack in O(1), increments generation (skipping 0), and zeros key.
 *   terminates: bounded by hash_cap probes.
 *   effects:    mutates *tbl and index trailer.
 */
kira_dxvk_status_t kira_dxvk_state_destroy(kira_dxvk_state_table_t *tbl,
                                           kira_dxvk_state_handle_t handle) {
    if (tbl == NULL || tbl->slots == NULL ||
        handle.index >= tbl->capacity || handle.generation == 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    kira_dxvk_state_slot_t *slot = &tbl->slots[handle.index];
    if ((slot->flags & KIRA_DXVK_HANDLE_VALID) == 0U ||
        (slot->flags & KIRA_DXVK_HANDLE_DESTROY) != 0U ||
        slot->generation != handle.generation) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint32_t *free_stack = NULL;
    uint32_t *buckets = NULL;
    kira_dxvk_state_index_hdr_t *hdr = kira_dxvk_state_index_get(tbl, &free_stack, &buckets);
    if (hdr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    uint32_t mask = hdr->hash_mask;
    uint32_t hash_cap = mask + 1U;
    uint32_t pos = kira_dxvk_pso_hash32(&slot->pso_key) & mask;
    for (uint32_t probes = 0U; probes < hash_cap; ++probes) {
        uint32_t cur_slot = buckets[pos];
        if (cur_slot == KIRA_DXVK_HASH_EMPTY) {
            break;
        }
        if (cur_slot == handle.index) {
            uint32_t hole = pos;
            uint32_t scan = (hole + 1U) & mask;
            for (uint32_t shift = 0U; shift < hash_cap; ++shift) {
                uint32_t next_slot = buckets[scan];
                if (next_slot == KIRA_DXVK_HASH_EMPTY) {
                    buckets[hole] = KIRA_DXVK_HASH_EMPTY;
                    break;
                }
                if (next_slot >= tbl->capacity) {
                    buckets[hole] = KIRA_DXVK_HASH_EMPTY;
                    return KIRA_DXVK_ERR_INVALID_VALUE;
                }
                uint32_t ideal = kira_dxvk_pso_hash32(&tbl->slots[next_slot].pso_key) & mask;
                uint32_t dist_hole = (hole - ideal) & mask;
                uint32_t dist_scan = (scan - ideal) & mask;
                if (dist_scan > dist_hole) {
                    buckets[hole] = next_slot;
                    hole = scan;
                }
                scan = (scan + 1U) & mask;
            }
            buckets[hole] = KIRA_DXVK_HASH_EMPTY;
            break;
        }
        pos = (pos + 1U) & mask;
    }

    slot->flags = KIRA_DXVK_HANDLE_DESTROY;
    slot->generation++;
    if (slot->generation == 0U) {
        slot->generation = 1U;
    }
    memset(&slot->pso_key, 0, sizeof(slot->pso_key));
    if (tbl->active_count > 0U) {
        tbl->active_count--;
    }
    if (hdr->free_top < tbl->capacity) {
        free_stack[hdr->free_top++] = handle.index;
    }
    if (hdr->batch_epoch < UINT64_MAX) {
        (void)kira_dxvk_ring_epoch_advance(&hdr->batch_epoch, hdr->batch_epoch + 1ULL);
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_state_table_load_cache
 *   requires:   tbl != NULL (initialized), buf != NULL, len <= KIRA_DXVK_MAX_CACHE_BYTES.
 *   ensures:    validates DXVK binary cache stream (header, bounds, optional SHA-1) and
 *               inserts non-duplicate PSO keys into *tbl transactionally using an undo log.
 *               On any failure, rolls back every newly inserted slot in LIFO order, restores
 *               slot generation/flags and batch_epoch, and sets *out_loaded to 0 so no
 *               half-initialized or partial entries remain.
 *   terminates: strictly advancing offset bounded by len plus bounded LIFO rollback (<= loaded).
 *   effects:    allocates temporary undo-log arena (freed before return); mutates *tbl and
 *               optional *out_loaded on full commit only.
 */
kira_dxvk_status_t kira_dxvk_state_table_load_cache(kira_dxvk_state_table_t *tbl,
                                                    const uint8_t *buf,
                                                    size_t len,
                                                    bool verify_hashes,
                                                    uint32_t *out_loaded) {
    if (out_loaded != NULL) {
        *out_loaded = 0U;
    }
    if (tbl == NULL || tbl->slots == NULL || tbl->capacity == 0U || buf == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    kira_dxvk_state_index_hdr_t *idx_hdr = kira_dxvk_state_index_get(tbl, NULL, NULL);
    if (idx_hdr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    kira_dxvk_cache_header_t hdr;
    uint32_t stream_entries = 0U;
    kira_dxvk_status_t st = dxvk_cache_stream_classify(buf, len, &hdr, &stream_entries, NULL, NULL);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    (void)dxvk_cache_ingest_pressure_i8(len, stream_entries, tbl->capacity);

    if (verify_hashes) {
        size_t check_off = KIRA_DXVK_CACHE_HEADER_SIZE;
        while (check_off < len) {
            if ((len - check_off) < (size_t)hdr.entry_size) {
                return KIRA_DXVK_ERR_TRUNCATED;
            }
            const uint8_t *eh = buf + check_off;
            uint32_t data_size = read_u32_le(eh + 4U);
            const uint8_t *entry_sha1 = eh + 8U;
            check_off += (size_t)hdr.entry_size;
            if ((len - check_off) < (size_t)data_size) {
                return KIRA_DXVK_ERR_TRUNCATED;
            }
            const uint8_t *payload = buf + check_off;
            uint8_t computed[KIRA_DXVK_SHA1_DIGEST_SIZE];
            st = kira_dxvk_sha1(payload, (size_t)data_size, computed);
            if (st != KIRA_DXVK_OK) {
                return st;
            }
            if (!ct_equal_20(computed, entry_sha1)) {
                return KIRA_DXVK_ERR_HASH_MISMATCH;
            }
            check_off += (size_t)data_size;
        }
    }

    if (stream_entries == 0U) {
        return KIRA_DXVK_OK;
    }

    typedef struct {
        kira_dxvk_state_handle_t handle;
        uint32_t                 prev_generation;
        uint32_t                 prev_flags;
    } kira_dxvk_state_undo_t;

    const uint64_t undo_bytes64 =
        (uint64_t)stream_entries * (uint64_t)sizeof(kira_dxvk_state_undo_t);
    if (undo_bytes64 > KIRA_DXVK_MAX_CACHE_BYTES ||
        undo_bytes64 > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const size_t undo_bytes = (size_t)undo_bytes64;
    kira_huge_buf_t undo_arena = { 0 };
    kira_huge_tier_t undo_tier = (undo_bytes >= KIRA_HUGEPAGE_SIZE)
                                     ? KIRA_HUGE_TIER_2M
                                     : kira_huge_select_tier(undo_bytes);
    if (!kira_huge_alloc_tier(undo_bytes, undo_tier, false, &undo_arena) ||
        !kira_huge_truss_buf_valid(&undo_arena, undo_bytes)) {
        kira_huge_free(&undo_arena);
        return KIRA_DXVK_ERR_IO;
    }
    kira_dxvk_state_undo_t *undo_log = (kira_dxvk_state_undo_t *)undo_arena.ptr;
    const uint64_t saved_epoch = idx_hdr->batch_epoch;
    uint32_t *free_stack = NULL;
    (void)kira_dxvk_state_index_get(tbl, &free_stack, NULL);

    size_t offset = KIRA_DXVK_CACHE_HEADER_SIZE;
    uint32_t loaded = 0U;

    while (offset < len) {
        const uint8_t *eh = buf + offset;
        uint8_t stage_mask = eh[0];
        uint8_t flags = eh[1];
        uint32_t data_size = read_u32_le(eh + 4U);
        const uint8_t *entry_sha1 = eh + 8U;

        offset += (size_t)hdr.entry_size;

        kira_dxvk_pso_key_t key;
        kira_dxvk_pso_key_init(&key);
        for (uint32_t b = 0U; b < 8U; ++b) {
            if ((stage_mask & (uint8_t)(1U << b)) != 0U) {
                st = kira_dxvk_pso_key_add_stage(&key, (uint8_t)(1U << b), entry_sha1);
                if (st != KIRA_DXVK_OK) {
                    goto rollback;
                }
            }
        }
        st = kira_dxvk_pso_key_add_state(&key, 0U, (uint32_t)flags);
        if (st != KIRA_DXVK_OK) {
            goto rollback;
        }
        st = kira_dxvk_pso_key_add_state(&key, 1U, data_size);
        if (st != KIRA_DXVK_OK) {
            goto rollback;
        }
        kira_dxvk_pso_key_set_layout(&key, read_u32_le(entry_sha1));
        kira_dxvk_pso_key_finalize(&key);

        if (!kira_dxvk_state_lookup_by_key(tbl, &key, NULL)) {
            if (loaded >= stream_entries || loaded == UINT32_MAX) {
                st = KIRA_DXVK_ERR_TABLE_FULL;
                goto rollback;
            }
            uint32_t prev_gen = 0U;
            uint32_t prev_flags = 0U;
            if (free_stack != NULL && idx_hdr->free_top > 0U) {
                uint32_t next_slot = free_stack[idx_hdr->free_top - 1U];
                if (next_slot < tbl->capacity) {
                    prev_gen = tbl->slots[next_slot].generation;
                    prev_flags = tbl->slots[next_slot].flags;
                }
            }
            kira_dxvk_state_handle_t handle = { 0U, 0U };
            st = kira_dxvk_state_create(tbl, &key, &handle);
            if (st != KIRA_DXVK_OK) {
                goto rollback;
            }
            undo_log[loaded].handle = handle;
            undo_log[loaded].prev_generation = prev_gen;
            undo_log[loaded].prev_flags = prev_flags;
            loaded++;
        }

        offset += (size_t)data_size;
    }

    kira_huge_free(&undo_arena);
    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_DXVK_OK;

rollback:
    for (uint32_t u = loaded; u > 0U; --u) {
        kira_dxvk_state_undo_t rec = undo_log[u - 1U];
        (void)kira_dxvk_state_destroy(tbl, rec.handle);
        if (rec.handle.index < tbl->capacity) {
            tbl->slots[rec.handle.index].generation = rec.prev_generation;
            tbl->slots[rec.handle.index].flags = rec.prev_flags;
        }
    }
    idx_hdr->batch_epoch = saved_epoch;
    kira_huge_free(&undo_arena);
    if (out_loaded != NULL) {
        *out_loaded = 0U;
    }
    return st;
}

/*
 * Contract: kira_dxvk_cache_arena_init
 *   requires:   out_arena != NULL, out_builder != NULL,
 *               capacity_bytes in [KIRA_DXVK_CACHE_HEADER_SIZE, KIRA_DXVK_MAX_CACHE_BYTES].
 *   ensures:    allocates a 2 MiB MADV_HUGEPAGE-backed shader/state cache arena
 *               and initializes *out_builder; fails closed and frees arena on error.
 *   terminates: O(1) mmap/madvise.
 *   effects:    allocates *out_arena and mutates *out_builder.
 */
kira_dxvk_status_t kira_dxvk_cache_arena_init(size_t capacity_bytes,
                                              uint32_t version,
                                              uint32_t entry_size,
                                              kira_huge_buf_t *out_arena,
                                              kira_dxvk_cache_builder_t *out_builder) {
    if (out_arena != NULL) {
        memset(out_arena, 0, sizeof(*out_arena));
    }
    if (out_builder != NULL) {
        memset(out_builder, 0, sizeof(*out_builder));
    }
    if (out_arena == NULL || out_builder == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (capacity_bytes < KIRA_DXVK_CACHE_HEADER_SIZE ||
        (uint64_t)capacity_bytes > KIRA_DXVK_MAX_CACHE_BYTES) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    if (!kira_huge_alloc_tier(capacity_bytes, KIRA_HUGE_TIER_2M, false, out_arena) ||
        !kira_huge_truss_buf_valid(out_arena, capacity_bytes)) {
        kira_huge_free(out_arena);
        return KIRA_DXVK_ERR_IO;
    }

    kira_dxvk_status_t st = kira_dxvk_cache_builder_init(
        out_builder, (uint8_t *)out_arena->ptr, capacity_bytes, version, entry_size);
    if (st != KIRA_DXVK_OK) {
        kira_huge_free(out_arena);
        memset(out_builder, 0, sizeof(*out_builder));
        return st;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cache_arena_destroy
 *   requires:   none (NULL pointers are safe no-ops).
 *   ensures:    frees *arena and zeros *builder.
 *   terminates: O(1) munmap/free.
 *   effects:    frees *arena and mutates *builder.
 */
void kira_dxvk_cache_arena_destroy(kira_huge_buf_t *arena,
                                   kira_dxvk_cache_builder_t *builder) {
    if (arena != NULL) {
        kira_huge_free(arena);
    }
    if (builder != NULL) {
        memset(builder, 0, sizeof(*builder));
    }
}

/*
 * Contract: kira_dxvk_layer3_selftest
 *   requires:   none.
 *   ensures:    verifies incremental SHA-1, order-independent PSO key hashing,
 *               HugePage-backed state table, and cache stream hydration (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees HugePage-backed test arenas.
 */
int kira_dxvk_layer3_selftest(void) {
    /* 1. Incremental SHA-1 vs one-shot SHA-1 across chunk boundaries */
    uint8_t msg[192];
    for (size_t i = 0U; i < sizeof(msg); ++i) {
        msg[i] = (uint8_t)((i * 37U) ^ 0x5AU);
    }
    uint8_t oneshot[KIRA_DXVK_SHA1_DIGEST_SIZE];
    if (kira_dxvk_sha1(msg, sizeof(msg), oneshot) != KIRA_DXVK_OK) {
        return -1;
    }
    kira_dxvk_sha1_ctx_t ctx;
    sha1_ctx_init(&ctx);
    if (sha1_ctx_update(&ctx, msg, 13U) != KIRA_DXVK_OK ||
        sha1_ctx_update(&ctx, msg + 13U, 71U) != KIRA_DXVK_OK ||
        sha1_ctx_update(&ctx, msg + 84U, sizeof(msg) - 84U) != KIRA_DXVK_OK) {
        return -2;
    }
    uint8_t incr[KIRA_DXVK_SHA1_DIGEST_SIZE];
    sha1_ctx_final(&ctx, incr);
    if (!ct_equal_20(oneshot, incr)) {
        return -3;
    }

    /* 2. Order-independent PSO key */
    uint8_t vs_sha[KIRA_DXVK_SHA1_DIGEST_SIZE];
    uint8_t fs_sha[KIRA_DXVK_SHA1_DIGEST_SIZE];
    memset(vs_sha, 0x11, sizeof(vs_sha));
    memset(fs_sha, 0x22, sizeof(fs_sha));

    kira_dxvk_pso_key_t k1;
    kira_dxvk_pso_key_init(&k1);
    (void)kira_dxvk_pso_key_add_stage(&k1, KIRA_DXVK_STAGE_VS, vs_sha);
    (void)kira_dxvk_pso_key_add_stage(&k1, KIRA_DXVK_STAGE_FS, fs_sha);
    (void)kira_dxvk_pso_key_add_state(&k1, 10U, 1U);
    (void)kira_dxvk_pso_key_add_state(&k1, 20U, 2U);
    kira_dxvk_pso_key_set_layout(&k1, 0xABCD1234U);
    kira_dxvk_pso_key_finalize(&k1);

    kira_dxvk_pso_key_t k2;
    kira_dxvk_pso_key_init(&k2);
    (void)kira_dxvk_pso_key_add_state(&k2, 20U, 2U);
    (void)kira_dxvk_pso_key_add_stage(&k2, KIRA_DXVK_STAGE_FS, fs_sha);
    (void)kira_dxvk_pso_key_add_state(&k2, 10U, 1U);
    (void)kira_dxvk_pso_key_add_stage(&k2, KIRA_DXVK_STAGE_VS, vs_sha);
    kira_dxvk_pso_key_set_layout(&k2, 0xABCD1234U);
    kira_dxvk_pso_key_finalize(&k2);

    if (!kira_dxvk_pso_key_equal(&k1, &k2)) {
        return -4;
    }

    /* 3. HugePage-backed generation-tagged state handles & cache hydration */
    kira_dxvk_state_table_t tbl;
    if (kira_dxvk_state_table_init(&tbl, KIRA_DXVK_STATE_SLOTS_DEFAULT) != KIRA_DXVK_OK) {
        return -12;
    }
    int rc = 0;
    kira_dxvk_state_handle_t h1 = { 0U, 0U };
    if (kira_dxvk_state_create(&tbl, &k1, &h1) != KIRA_DXVK_OK) {
        rc = -5;
        goto cleanup;
    }
    kira_dxvk_pso_key_t looked_up;
    if (!kira_dxvk_state_lookup(&tbl, h1, &looked_up) ||
        !kira_dxvk_pso_key_equal(&looked_up, &k1)) {
        rc = -6;
        goto cleanup;
    }
    kira_dxvk_state_handle_t by_key = { 0U, 0U };
    if (!kira_dxvk_state_lookup_by_key(&tbl, &k2, &by_key) ||
        by_key.index != h1.index || by_key.generation != h1.generation) {
        rc = -13;
        goto cleanup;
    }
    if (kira_dxvk_state_destroy(&tbl, h1) != KIRA_DXVK_OK) {
        rc = -7;
        goto cleanup;
    }
    if (kira_dxvk_state_lookup(&tbl, h1, NULL)) {
        rc = -8;
        goto cleanup;
    }
    kira_dxvk_state_handle_t h2 = { 0U, 0U };
    if (kira_dxvk_state_create(&tbl, &k2, &h2) != KIRA_DXVK_OK) {
        rc = -9;
        goto cleanup;
    }
    if (h2.index != h1.index || h2.generation == h1.generation) {
        rc = -10;
        goto cleanup;
    }
    if (kira_dxvk_state_lookup(&tbl, h1, NULL) ||
        !kira_dxvk_state_lookup(&tbl, h2, NULL)) {
        rc = -11;
        goto cleanup;
    }

    /* 4. 2 MiB HugePage cache arena + state table hydration */
    kira_huge_buf_t cache_arena = { 0 };
    kira_dxvk_cache_builder_t builder;
    if (kira_dxvk_cache_arena_init(KIRA_HUGEPAGE_SIZE, 0U, 0U, &cache_arena, &builder) != KIRA_DXVK_OK) {
        rc = -14;
        goto cleanup;
    }
    uint32_t loaded = 0U;
    if (kira_dxvk_cache_builder_add_entry(&builder, KIRA_DXVK_STAGE_VS | KIRA_DXVK_STAGE_FS,
                                          0U, msg, sizeof(msg), NULL) != KIRA_DXVK_OK ||
        kira_dxvk_state_table_load_cache(&tbl, builder.buf, builder.len, true, &loaded) != KIRA_DXVK_OK ||
        loaded != 1U) {
        rc = -15;
    }
    kira_dxvk_cache_arena_destroy(&cache_arena, &builder);

    /* 5. Monotonic batch_epoch, DCI invalidation mask, and int8_t hotness guard */
    if (rc == 0) {
        kira_dxvk_state_index_hdr_t *idx_hdr = kira_dxvk_state_index_get(&tbl, NULL, NULL);
        if (idx_hdr == NULL || idx_hdr->batch_epoch < 5ULL) {
            rc = -16;
        } else {
            uint64_t ep = idx_hdr->batch_epoch;
            if (!kira_dxvk_ring_epoch_advance(&ep, ep + 1ULL) ||
                kira_dxvk_ring_epoch_advance(&ep, ep) ||
                kira_dxvk_ring_epoch_advance(&ep, ep - 1ULL)) {
                rc = -17;
            }
        }
    }
    if (rc == 0) {
        const kira_dxvk_surface_ring_desc_t cached = {
            UINT64_C(0x100000), 4096U, 0x34325241U, 10ULL, 64, KIRA_DXVK_DCI_INV_NONE
        };
        kira_dxvk_surface_ring_desc_t incoming = cached;
        incoming.batch_epoch = 11ULL;
        if (kira_dxvk_dci_invalidation_mask(&cached, &incoming) != KIRA_DXVK_DCI_INV_NONE) {
            rc = -18;
        }
        incoming.surface_ptr += 64ULL;
        if (kira_dxvk_dci_invalidation_mask(&cached, &incoming) != KIRA_DXVK_DCI_INV_POINTER) {
            rc = -19;
        }
        incoming.stride_bytes = 8192U;
        if (kira_dxvk_dci_invalidation_mask(&cached, &incoming) !=
            (KIRA_DXVK_DCI_INV_POINTER | KIRA_DXVK_DCI_INV_STRIDE)) {
            rc = -20;
        }
        incoming.format_fourcc = 0x34324241U;
        if (kira_dxvk_dci_invalidation_mask(&cached, &incoming) != KIRA_DXVK_DCI_INV_MASK) {
            rc = -21;
        }
        incoming = cached;
        incoming.batch_epoch = 9ULL; /* non-monotonic regression fails closed */
        if (kira_dxvk_dci_invalidation_mask(&cached, &incoming) != KIRA_DXVK_DCI_INV_MASK) {
            rc = -22;
        }

        int8_t hot = kira_dxvk_ring_hotness_step_i8(120, true);
        if (hot != 127 ||
            kira_dxvk_ring_should_evict_i8(hot, KIRA_DXVK_DCI_INV_NONE, 16) ||
            !kira_dxvk_ring_should_evict_i8(hot, KIRA_DXVK_DCI_INV_FORMAT, 16)) {
            rc = -23;
        }
        int8_t cold = kira_dxvk_ring_hotness_step_i8(4, false);
        if (cold != 0 || !kira_dxvk_ring_should_evict_i8(cold, KIRA_DXVK_DCI_INV_NONE, 8)) {
            rc = -24;
        }
        int8_t p_ok = dxvk_cache_ingest_pressure_i8(KIRA_HUGEPAGE_SIZE, 1U, tbl.capacity);
        if (p_ok < 0 || p_ok >= 64 ||
            dxvk_cache_ingest_pressure_i8((size_t)KIRA_DXVK_MAX_CACHE_BYTES + 1U, 1U, tbl.capacity) != 127 ||
            dxvk_cache_residency_should_reclaim_i8(&tbl.arena, p_ok, hot, 16) ||
            dxvk_cache_residency_should_reclaim_i8(NULL, 127, 0, 16)) {
            rc = -25;
        }
        if (rc == 0 && tbl.arena.mapped_len >= KIRA_MTHP_64K_SIZE &&
            (!dxvk_cache_residency_should_reclaim_i8(&tbl.arena, 96, hot, 16) ||
             !dxvk_cache_residency_should_reclaim_i8(&tbl.arena, 64, cold, 16))) {
            rc = -26;
        }
    }

    /* 6. Chunk-boundary split / truncated header fail-closed checks */
    if (rc == 0) {
        uint8_t split_buf[KIRA_DXVK_CACHE_HEADER_SIZE + KIRA_DXVK_ENTRY_HEADER_SIZE + 8U];
        memset(split_buf, 0, sizeof(split_buf));
        kira_dxvk_cache_header_t hdr = {
            { KIRA_DXVK_CACHE_MAGIC_0, KIRA_DXVK_CACHE_MAGIC_1,
              KIRA_DXVK_CACHE_MAGIC_2, KIRA_DXVK_CACHE_MAGIC_3 },
            1U,
            KIRA_DXVK_ENTRY_HEADER_SIZE
        };
        size_t hdr_written = 0U;
        kira_dxvk_cache_report_t rep;
        if (kira_dxvk_cache_header_build(&hdr, split_buf, sizeof(split_buf), &hdr_written) != KIRA_DXVK_OK ||
            hdr_written != KIRA_DXVK_CACHE_HEADER_SIZE) {
            rc = -27;
        } else {
            /* Partial file header, partial entry header, and split payload */
            uint8_t *eh = split_buf + KIRA_DXVK_CACHE_HEADER_SIZE;
            eh[0] = (uint8_t)KIRA_DXVK_STAGE_VS;
            write_u32_le(eh + 4U, 8U);
            if (kira_dxvk_cache_inspect(split_buf, KIRA_DXVK_CACHE_HEADER_SIZE - 1U, false, &rep) != KIRA_DXVK_ERR_TRUNCATED ||
                kira_dxvk_cache_inspect(split_buf, KIRA_DXVK_CACHE_HEADER_SIZE + KIRA_DXVK_ENTRY_HEADER_SIZE - 1U, false, &rep) != KIRA_DXVK_ERR_TRUNCATED ||
                rep.failed_entry_index != 0U ||
                kira_dxvk_cache_inspect(split_buf, sizeof(split_buf) - 1U, false, &rep) != KIRA_DXVK_ERR_TRUNCATED ||
                rep.failed_entry_index != 0U) {
                rc = -28;
            } else {
                /* Entry data_size overflow/wrap attempt fails closed */
                write_u32_le(eh + 4U, UINT32_MAX);
                if (kira_dxvk_cache_inspect(split_buf, sizeof(split_buf), false, &rep) != KIRA_DXVK_ERR_TRUNCATED ||
                    rep.failed_entry_index != 0U) {
                    rc = -29;
                }
            }
        }
    }

    /* 7. Transactional rollback on partial state_table_load_cache failure */
    if (rc == 0) {
        kira_dxvk_state_table_t small_tbl;
        memset(&small_tbl, 0, sizeof(small_tbl));
        uint8_t two_buf[KIRA_DXVK_CACHE_HEADER_SIZE + (2U * (KIRA_DXVK_ENTRY_HEADER_SIZE + 4U))];
        kira_dxvk_cache_builder_t tb;
        const uint8_t p1[4] = { 1U, 2U, 3U, 4U };
        const uint8_t p2[4] = { 5U, 6U, 7U, 8U };
        if (kira_dxvk_state_table_init(&small_tbl, 1U) != KIRA_DXVK_OK) {
            rc = -30;
        } else {
            kira_dxvk_state_index_hdr_t *sidx = kira_dxvk_state_index_get(&small_tbl, NULL, NULL);
            uint64_t epoch_before = (sidx != NULL) ? sidx->batch_epoch : 0ULL;
            uint32_t tx_loaded = 99U;
            if (sidx == NULL ||
                kira_dxvk_cache_builder_init(&tb, two_buf, sizeof(two_buf), 0U, 0U) != KIRA_DXVK_OK ||
                kira_dxvk_cache_builder_add_entry(&tb, KIRA_DXVK_STAGE_VS, 0U, p1, sizeof(p1), NULL) != KIRA_DXVK_OK ||
                kira_dxvk_cache_builder_add_entry(&tb, KIRA_DXVK_STAGE_FS, 0U, p2, sizeof(p2), NULL) != KIRA_DXVK_OK ||
                kira_dxvk_state_table_load_cache(&small_tbl, tb.buf, tb.len, true, &tx_loaded) != KIRA_DXVK_ERR_TABLE_FULL ||
                tx_loaded != 0U || small_tbl.active_count != 0U ||
                sidx->batch_epoch != epoch_before ||
                sidx->free_top != 1U) {
                rc = -31;
            }
            kira_dxvk_state_table_destroy(&small_tbl);
        }
    }

cleanup:
    kira_dxvk_state_table_destroy(&tbl);
    return rc;
}

/* ========================================================================== */
/* 0-Float INT8 Thermal/Sync & Pipeline Pressure Guard                        */
/* ========================================================================== */

#define KIRA_DXVK_TEMP_MIN_MC    (-50000)
#define KIRA_DXVK_TEMP_MAX_MC    200000
#define KIRA_DXVK_TEMP_CUTOFF_MC 92000

/*
 * Contract: kira_dxvk_score_pipeline_pressure_i8
 *   requires:   req != NULL and req->pipeline_cache_budget_bytes > 0.
 *   ensures:    computes 0-float INT8 Q7 pressure score in [0, 127] combining
 *               cache utilization, sync backend latency, and GPU temperature;
 *               fails closed to 127 on invalid args or >= 92 C.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int8_t kira_dxvk_score_pipeline_pressure_i8(const kira_dxvk_compat_req_t *req,
                                            kira_dxvk_sync_mode_t sync_mode,
                                            int32_t gpu_temp_mc) {
    if (req == NULL || req->pipeline_cache_budget_bytes == 0ULL ||
        gpu_temp_mc < KIRA_DXVK_TEMP_MIN_MC || gpu_temp_mc > KIRA_DXVK_TEMP_MAX_MC ||
        gpu_temp_mc >= KIRA_DXVK_TEMP_CUTOFF_MC) {
        return (int8_t)127;
    }

    uint64_t capped_bytes = (req->pipeline_cache_bytes > req->pipeline_cache_budget_bytes)
                                ? req->pipeline_cache_budget_bytes
                                : req->pipeline_cache_bytes;
    uint64_t budget_bytes = req->pipeline_cache_budget_bytes;
    if (capped_bytes > UINT64_MAX / 48ULL) {
        capped_bytes >>= 6;
        budget_bytes >>= 6;
        if (budget_bytes == 0ULL) {
            budget_bytes = 1ULL;
        }
    }
    int32_t score = (int32_t)((capped_bytes * 48ULL) / budget_bytes);

    switch (sync_mode) {
        case KIRA_DXVK_SYNC_NTSYNC: break;
        case KIRA_DXVK_SYNC_FSYNC:  score += 8;  break;
        case KIRA_DXVK_SYNC_ESYNC:  score += 16; break;
        case KIRA_DXVK_SYNC_NONE:   score += 32; break;
        default:                    return (int8_t)127;
    }

    if (gpu_temp_mc >= 75000) {
        score += ((gpu_temp_mc - 75000) * 47) / (KIRA_DXVK_TEMP_CUTOFF_MC - 75000);
    }

    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_dxvk_select_compiler_threads_l3
 *   requires:   none.
 *   ensures:    returns bounded DXVK compiler thread count in [1, KIRA_DXVK_MAX_COMPILER_THREADS]
 *               throttled down under INT8 pressure >= 64 using 0-float arithmetic.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
uint32_t kira_dxvk_select_compiler_threads_l3(uint32_t online_cores, int8_t pressure_q7) {
    uint32_t cores = (online_cores == 0U) ? 1U : online_cores;
    if (cores > (uint32_t)KIRA_DXVK_MAX_COMPILER_THREADS) {
        cores = (uint32_t)KIRA_DXVK_MAX_COMPILER_THREADS;
    }
    if (pressure_q7 < 0 || pressure_q7 >= 96) {
        return 1U;
    }
    if (pressure_q7 >= 64) {
        uint32_t throttled = cores / 4U;
        return (throttled < 1U) ? 1U : throttled;
    }
    uint32_t active = (cores > 2U) ? (cores / 2U) : 1U;
    return active;
}

/*
 * Contract: kira_dxvk_l5_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8x32 dot product clamping, 2 MiB THP command
 *               ring allocation, handle == 0 rejection, valid pack/commit,
 *               strictly monotonic seq_id, and deterministic SHA-1 proof digest
 *               replay (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees a 2 MiB HugePage-backed test ring.
 */
static int kira_dxvk_l5_selftest(void);
static int kira_dxvk_cmd_chain_selftest(void);
static int kira_dxvk_ipc_ring_selftest(void);
static int kira_dxvk_present_pacer_selftest(void);
static int kira_dxvk_stage_guard_selftest(void);
static int kira_dxvk_vmh_selftest(void);

/*
 * Contract: kira_dxvk_l3_guard_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8 pipeline pressure guard and compiler thread scaling (0 = pass).
 *   terminates: O(1).
 *   effects:    none.
 */
int kira_dxvk_l3_guard_selftest(void) {
    const kira_dxvk_compat_req_t req = {
        KIRA_DXVK_API_D3D12, 1U, 3U, KIRA_DXVK_CAP_DX12_REQUIRED,
        256ULL * 1024ULL * 1024ULL, 1024ULL * 1024ULL * 1024ULL
    };
    if (kira_dxvk_score_pipeline_pressure_i8(NULL, KIRA_DXVK_SYNC_NTSYNC, 60000) != 127) {
        return -1;
    }
    if (kira_dxvk_score_pipeline_pressure_i8(&req, KIRA_DXVK_SYNC_NTSYNC, 92000) != 127) {
        return -2;
    }
    int8_t low_p = kira_dxvk_score_pipeline_pressure_i8(&req, KIRA_DXVK_SYNC_NTSYNC, 60000);
    if (low_p != 12) {
        return -3;
    }
    if (kira_dxvk_select_compiler_threads_l3(16U, low_p) != 8U) {
        return -4;
    }
    if (kira_dxvk_select_compiler_threads_l3(16U, 96) != 1U) {
        return -5;
    }
    int l5_rc = kira_dxvk_l5_selftest();
    if (l5_rc != 0) {
        return l5_rc;
    }
    int chain_rc = kira_dxvk_cmd_chain_selftest();
    if (chain_rc != 0) {
        return chain_rc;
    }
    int ipc_rc = kira_dxvk_ipc_ring_selftest();
    if (ipc_rc != 0) {
        return ipc_rc;
    }
    int pacer_rc = kira_dxvk_present_pacer_selftest();
    if (pacer_rc != 0) {
        return pacer_rc;
    }
    int stage_rc = kira_dxvk_stage_guard_selftest();
    if (stage_rc != 0) {
        return stage_rc;
    }
    return kira_dxvk_vmh_selftest();
}

/* ========================================================================== */
/* Pointer-Free State-Block Pack/Commit & 0-Float LSM Guard                   */
/* ========================================================================== */

#define KIRA_DXVK_SB_MAGIC   0x4B534231U /* "KSB1" */
#define KIRA_DXVK_SB_VERSION 1U
#define KIRA_DXVK_SB_ALIGN   8ULL

typedef struct {
    uint32_t reg_id;
    uint32_t reg_flags;
    uint64_t value;
} kira_dxvk_sb_item_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t handle;          /* >= 1; handle == 0 rejected (NT5 d3dsset.c:48 underflow fix) */
    uint32_t item_count;
    uint64_t payload_off;     /* byte offset from ring arena base (pointer-free) */
    uint64_t payload_bytes;   /* item_count * sizeof(kira_dxvk_sb_item_t) */
    uint64_t seq_id;          /* strictly monotonic commit sequence identifier */
    int8_t   lsm_pressure_i8; /* 0-float INT8 Q7 pressure in [0, 127] */
    int8_t   hotness_i8;      /* 0-float INT8 hotness in [0, 127] */
    uint8_t  reclaim_hint;    /* 1 if residency reclaim guard recommends MADV_DONTNEED */
    uint8_t  reserved;
    uint8_t  proof_digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_sb_offset_hdr_t;

typedef struct {
    kira_huge_buf_t arena;
    uint64_t        capacity_bytes; /* no 4 MiB cap; caller-sized 2 MiB THP arena */
    uint64_t        write_off;      /* offset into arena for next packed block */
    uint64_t        read_off;       /* offset into arena for oldest unretired block */
    uint64_t        next_seq_id;    /* strictly monotonic, starts at 1 */
    uint64_t        retired_seq_id; /* highest retired seq_id (0 if none retired) */
    uint64_t        commit_count;
    int8_t          lsm_pressure_i8;
    int8_t          hotness_i8;
    uint8_t         chain_digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_cmd_ring_t;

/*
 * Contract: write_u64_le_l5
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    encodes v in little-endian order into p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void write_u64_le_l5(uint8_t *p, uint64_t v) {
    write_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_u32_le(p + 4U, (uint32_t)(v >> 32));
}

/*
 * Contract: kira_dxvk_dot_i8x32_scalar_acc
 *   requires:   a != NULL and b != NULL (each 32 int8_t elements).
 *   ensures:    returns exact unclamped int32_t dot product of a[0..31] and b[0..31].
 *   terminates: exactly 32 iterations (O(1)).
 *   effects:    none (pure).
 */
static int32_t kira_dxvk_dot_i8x32_scalar_acc(const int8_t a[32], const int8_t b[32]) {
    int32_t acc = 0;
    for (size_t i = 0U; i < 32U; ++i) {
        acc += (int32_t)a[i] * (int32_t)b[i];
    }
    return acc;
}

#if defined(KIRA_DXVK_RUNTIME_AVX2) || defined(KIRA_DXVK_STATIC_AVX2)
/*
 * Contract: kira_dxvk_dot_i8x32_avx2_acc
 *   requires:   a != NULL and b != NULL (each 32 int8_t elements); CPU supports AVX2.
 *   ensures:    returns exact unclamped int32_t dot product matching scalar path.
 *   terminates: O(1) fixed-width SIMD sequence.
 *   effects:    none (pure).
 */
static
#if defined(KIRA_DXVK_RUNTIME_AVX2)
__attribute__((target("avx2")))
#endif
int32_t kira_dxvk_dot_i8x32_avx2_acc(const int8_t a[32], const int8_t b[32]) {
    /*
     * Exact signed i8x32 dot product via _mm256_maddubs_epi16:
     * Shift a_i into uint8_t u_i = a_i + 128 = a_i ^ 0x80 so that
     *   sum(a_i * b_i) = sum(u_i * b_i) - 128 * sum(b_i).
     * Even/odd masking guarantees each 16-bit lane holds a single product
     * in [-32640, 32385] (never saturates, exact even for (-128)*(-128)).
     */
    const __m256i va = _mm256_loadu_si256((const __m256i *)(const void *)a);
    const __m256i vb = _mm256_loadu_si256((const __m256i *)(const void *)b);
    const __m256i vu = _mm256_xor_si256(va, _mm256_set1_epi8((char)(-128)));
    const __m256i u_even = _mm256_and_si256(vu, _mm256_set1_epi16((short)0x00FF));
    const __m256i u_odd = _mm256_and_si256(vu, _mm256_set1_epi16((short)(-256)));
    const __m256i p_even = _mm256_maddubs_epi16(u_even, vb);
    const __m256i p_odd = _mm256_maddubs_epi16(u_odd, vb);
    const __m256i ones16 = _mm256_set1_epi16(1);
    const __m256i sum_u32_vec = _mm256_add_epi32(
        _mm256_add_epi32(_mm256_cvtepi16_epi32(_mm256_castsi256_si128(p_even)),
                         _mm256_cvtepi16_epi32(_mm256_extracti128_si256(p_even, 1))),
        _mm256_add_epi32(_mm256_cvtepi16_epi32(_mm256_castsi256_si128(p_odd)),
                         _mm256_cvtepi16_epi32(_mm256_extracti128_si256(p_odd, 1))));
    const __m256i sum_b16 = _mm256_maddubs_epi16(_mm256_set1_epi8(1), vb);
    const __m256i sum_b32_vec = _mm256_madd_epi16(sum_b16, ones16);
    const __m256i diff_vec = _mm256_sub_epi32(
        sum_u32_vec, _mm256_mullo_epi32(sum_b32_vec, _mm256_set1_epi32(128)));
    __m128i s128 = _mm_add_epi32(_mm256_castsi256_si128(diff_vec),
                                 _mm256_extracti128_si256(diff_vec, 1));
    s128 = _mm_add_epi32(s128, _mm_shuffle_epi32(s128, _MM_SHUFFLE(1, 0, 3, 2)));
    s128 = _mm_add_epi32(s128, _mm_shuffle_epi32(s128, _MM_SHUFFLE(2, 3, 0, 1)));
    return _mm_cvtsi128_si32(s128);
}
#endif

_Static_assert(sizeof(kira_dxvk_cmd_ring_t) < 65536U, "kira_dxvk_cmd_ring_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_dxvk_sb_offset_hdr_t) < 65536U, "kira_dxvk_sb_offset_hdr_t exceeds 64 KiB stack guard");

#if defined(KIRA_DXVK_RUNTIME_AVX2)
/*
 * Contract: kira_dxvk_cpu_has_avx2
 *   requires:   x86_64 host supporting CPUID instruction.
 *   ensures:    returns true iff CPUID reports max leaf >= 7, OSXSAVE (leaf 1 ECX[27]),
 *               AVX (leaf 1 ECX[28]), XGETBV(0) XMM+YMM OS state enabled (XCR0[2:1] == 0x6),
 *               and AVX2 (leaf 7 subleaf 0 EBX[5]); caches result atomically after first probe.
 *   terminates: O(1) (cached atomic load on hot path; at most 3 CPUID + 1 XGETBV on cold path).
 *   effects:    updates static atomic cache on first invocation (idempotent, relaxed ordering).
 */
static bool kira_dxvk_cpu_has_avx2(void) {
    static _Atomic int avx2_cached = -1;
    int cached = atomic_load_explicit(&avx2_cached, memory_order_relaxed);
    if (cached >= 0) {
        return cached != 0;
    }
    uint32_t eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;
    bool has_avx2 = false;
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0U), "c"(0U));
    if (eax >= 7U) {
        __asm__ __volatile__("cpuid"
                             : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                             : "a"(1U), "c"(0U));
        /* Require OSXSAVE (bit 27) and AVX (bit 28). */
        const uint32_t osxsave_avx_mask = (1U << 27) | (1U << 28);
        if ((ecx & osxsave_avx_mask) == osxsave_avx_mask) {
            /* Verify OS saves/restores both XMM (bit 1) and YMM (bit 2) via XGETBV(0). */
            uint32_t xcr0_lo = 0U, xcr0_hi = 0U;
            __asm__ __volatile__("xgetbv"
                                 : "=a"(xcr0_lo), "=d"(xcr0_hi)
                                 : "c"(0U));
            (void)xcr0_hi;
            if ((xcr0_lo & 0x6U) == 0x6U) {
                __asm__ __volatile__("cpuid"
                                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                                     : "a"(7U), "c"(0U));
                has_avx2 = (ebx & (1U << 5)) != 0U;
            }
        }
    }
    atomic_store_explicit(&avx2_cached, has_avx2 ? 1 : 0, memory_order_relaxed);
    return has_avx2;
}
#endif

/*
 * Contract: kira_dxvk_dot_i8x32
 *   requires:   a != NULL and b != NULL (each 32 int8_t elements).
 *   ensures:    returns 0-float deterministic saturated INT8xINT8 dot product
 *               clamped to [0, 127] via runtime CPUID/XGETBV AVX2 dispatch
 *               (GCC/Clang x86_64) or bit-identical scalar ISO C11 fallback;
 *               fails closed to 127 on NULL inputs.
 *   terminates: O(1) (SIMD or 32 scalar iterations).
 *   effects:    none (pure).
 */
int8_t kira_dxvk_dot_i8x32(const int8_t a[32], const int8_t b[32]) {
    if (a == NULL || b == NULL) {
        return (int8_t)127;
    }
    int32_t acc;
#if defined(KIRA_DXVK_RUNTIME_AVX2)
    if (kira_dxvk_cpu_has_avx2()) {
        acc = kira_dxvk_dot_i8x32_avx2_acc(a, b);
    } else {
        acc = kira_dxvk_dot_i8x32_scalar_acc(a, b);
    }
#elif defined(KIRA_DXVK_STATIC_AVX2)
    acc = kira_dxvk_dot_i8x32_avx2_acc(a, b);
#else
    acc = kira_dxvk_dot_i8x32_scalar_acc(a, b);
#endif
    if (acc < 0) {
        return (int8_t)0;
    }
    if (acc > 127) {
        return (int8_t)127;
    }
    return (int8_t)acc;
}

/*
 * Contract: kira_dxvk_cmd_ring_init
 *   requires:   ring != NULL; capacity_bytes >= sizeof(kira_dxvk_sb_offset_hdr_t)
 *               and capacity_bytes <= SIZE_MAX (no 4 MiB cap).
 *   ensures:    allocates a KIRA_HUGE_TIER_2M backed arena via kira_huge_alloc_tier,
 *               initializes next_seq_id = 1, retired_seq_id = 0, zeroes chain_digest,
 *               write_off, and read_off.
 *   terminates: O(1) allocation + zero-init.
 *   effects:    allocates HugePage-backed arena; mutates *ring.
 */
static kira_dxvk_status_t kira_dxvk_cmd_ring_init(kira_dxvk_cmd_ring_t *ring,
                                                  uint64_t capacity_bytes) {
    if (ring == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(ring, 0, sizeof(*ring));
    if (capacity_bytes < (uint64_t)sizeof(kira_dxvk_sb_offset_hdr_t) ||
        capacity_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (!kira_huge_alloc_tier((size_t)capacity_bytes, KIRA_HUGE_TIER_2M, true, &ring->arena) ||
        !kira_huge_truss_buf_valid(&ring->arena, (size_t)capacity_bytes)) {
        kira_huge_free(&ring->arena);
        memset(ring, 0, sizeof(*ring));
        return KIRA_DXVK_ERR_IO;
    }
    ring->capacity_bytes = capacity_bytes;
    ring->write_off = 0ULL;
    ring->read_off = 0ULL;
    ring->next_seq_id = 1ULL;
    ring->retired_seq_id = 0ULL;
    ring->commit_count = 0ULL;
    ring->lsm_pressure_i8 = 0;
    ring->hotness_i8 = 64;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cmd_ring_destroy
 *   requires:   none (NULL is a safe no-op).
 *   ensures:    releases ring->arena and zeroes *ring.
 *   terminates: O(1).
 *   effects:    frees arena memory; mutates *ring.
 */
static void kira_dxvk_cmd_ring_destroy(kira_dxvk_cmd_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->arena);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_dxvk_sb_pack_commit
 *   requires:   ring != NULL with valid arena.ptr, out_hdr != NULL, handle >= 1,
 *               items != NULL when item_count > 0.
 *   ensures:    rejects handle == 0 (NT5 d3dsset.c:48 underflow guard), packs
 *               state-block items at a pointer-free offset within ring->arena,
 *               assigns strictly monotonic seq_id, updates 0-float INT8 LSM
 *               pressure and hotness, and chains a deterministic replayable
 *               SHA-1 proof_digest into ring->chain_digest and *out_hdr.
 *   terminates: bounded by item_count copy and SHA-1 block iterations.
 *   effects:    writes packed header+items into ring->arena, mutates *ring and *out_hdr.
 */
kira_dxvk_status_t kira_dxvk_sb_pack_commit(kira_dxvk_cmd_ring_t *ring,
                                            uint32_t handle,
                                            const kira_dxvk_sb_item_t *items,
                                            uint32_t item_count,
                                            const int8_t weight_vec[32],
                                            const int8_t signal_vec[32],
                                            kira_dxvk_sb_offset_hdr_t *out_hdr) {
    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
    if (ring == NULL || ring->arena.ptr == NULL || out_hdr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    /* Fix NT5 d3dsset.c:48 handle==0 underflow before any index calculation. */
    if (handle == 0U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (item_count > 0U && items == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (ring->next_seq_id == 0ULL || ring->next_seq_id == UINT64_MAX ||
        ring->commit_count == UINT64_MAX ||
        ring->retired_seq_id >= ring->next_seq_id ||
        ring->capacity_bytes < (uint64_t)sizeof(kira_dxvk_sb_offset_hdr_t) ||
        ring->capacity_bytes > (uint64_t)SIZE_MAX ||
        ring->write_off > ring->capacity_bytes ||
        ring->read_off > ring->capacity_bytes ||
        !kira_huge_truss_buf_valid(&ring->arena, (size_t)ring->capacity_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const uint64_t hdr_bytes = (uint64_t)sizeof(kira_dxvk_sb_offset_hdr_t);
    const uint64_t payload_bytes = (uint64_t)item_count * (uint64_t)sizeof(kira_dxvk_sb_item_t);
    if (payload_bytes > UINT64_MAX - hdr_bytes - (KIRA_DXVK_SB_ALIGN - 1ULL)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    const uint64_t raw_record = hdr_bytes + payload_bytes;
    const uint64_t record_bytes = (raw_record + (KIRA_DXVK_SB_ALIGN - 1ULL)) &
                                  ~(KIRA_DXVK_SB_ALIGN - 1ULL);
    if (record_bytes > ring->capacity_bytes) {
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }

    const bool ring_idle = (ring->retired_seq_id + 1ULL == ring->next_seq_id);
    uint64_t hdr_off = ring->write_off;
    if (record_bytes > ring->capacity_bytes - hdr_off) {
        /* Refuse to wrap over unconsumed records occupying [0, write_off) or starting at 0. */
        if (!ring_idle && (ring->write_off < ring->read_off || ring->read_off == 0ULL)) {
            return KIRA_DXVK_ERR_TABLE_FULL;
        }
        hdr_off = 0ULL;
        if (!ring_idle && record_bytes > ring->read_off) {
            return KIRA_DXVK_ERR_TABLE_FULL;
        }
    } else if (!ring_idle && ring->write_off < ring->read_off &&
               record_bytes > ring->read_off - ring->write_off) {
        /* Wrapped write offset would overwrite unconsumed records at read_off. */
        return KIRA_DXVK_ERR_TABLE_FULL;
    }
    const uint64_t payload_off = hdr_off + hdr_bytes;

    /* 0-float INT8 LSM pressure & hotness update. */
    int8_t pressure_i8 = ring->lsm_pressure_i8;
    if (weight_vec != NULL && signal_vec != NULL) {
        pressure_i8 = kira_dxvk_dot_i8x32(weight_vec, signal_vec);
    } else if (ring->capacity_bytes > 0ULL) {
        uint64_t next_used = hdr_off + record_bytes;
        if (next_used >= ring->capacity_bytes) {
            pressure_i8 = (int8_t)127;
        } else if (next_used <= UINT64_MAX / 127ULL) {
            pressure_i8 = (int8_t)((next_used * 127ULL) / ring->capacity_bytes);
        } else {
            uint64_t q = next_used / ring->capacity_bytes;
            uint64_t r = next_used % ring->capacity_bytes;
            uint64_t scaled = (q * 127ULL) + (r / ((ring->capacity_bytes / 127ULL) + 1ULL));
            pressure_i8 = (scaled > 127ULL) ? (int8_t)127 : (int8_t)scaled;
        }
    }
    if (pressure_i8 < 0) {
        pressure_i8 = 0;
    }
    const bool hit = (pressure_i8 < 96);
    const int8_t hotness_i8 = kira_dxvk_ring_hotness_step_i8(ring->hotness_i8, hit);
    const uint8_t reclaim_hint =
        (ring_idle &&
         dxvk_cache_residency_should_reclaim_i8(&ring->arena, pressure_i8, hotness_i8, 16))
            ? 1U
            : 0U;

    const uint64_t seq_id = ring->next_seq_id;

    /* Serialize canonical fields + prior chain digest into replayable SHA-1 proof. */
    uint8_t hdr_enc[44];
    write_u32_le(hdr_enc + 0U, KIRA_DXVK_SB_MAGIC);
    write_u32_le(hdr_enc + 4U, KIRA_DXVK_SB_VERSION);
    write_u32_le(hdr_enc + 8U, handle);
    write_u32_le(hdr_enc + 12U, item_count);
    write_u64_le_l5(hdr_enc + 16U, payload_off);
    write_u64_le_l5(hdr_enc + 24U, payload_bytes);
    write_u64_le_l5(hdr_enc + 32U, seq_id);
    hdr_enc[40] = (uint8_t)pressure_i8;
    hdr_enc[41] = (uint8_t)hotness_i8;
    hdr_enc[42] = reclaim_hint;
    hdr_enc[43] = 0U;

    kira_dxvk_sha1_ctx_t sha_ctx;
    sha1_ctx_init(&sha_ctx);
    kira_dxvk_status_t st = sha1_ctx_update(&sha_ctx, ring->chain_digest, KIRA_DXVK_SHA1_DIGEST_SIZE);
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    st = sha1_ctx_update(&sha_ctx, hdr_enc, sizeof(hdr_enc));
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    if (item_count > 0U) {
        uint8_t batch_enc[16U * 16U];
        uint32_t batched = 0U;
        for (uint32_t i = 0U; i < item_count; ++i) {
            uint8_t *dst = batch_enc + ((size_t)batched * 16U);
            write_u32_le(dst + 0U, items[i].reg_id);
            write_u32_le(dst + 4U, items[i].reg_flags);
            write_u64_le_l5(dst + 8U, items[i].value);
            batched++;
            if (batched == 16U) {
                st = sha1_ctx_update(&sha_ctx, batch_enc, sizeof(batch_enc));
                if (st != KIRA_DXVK_OK) {
                    return st;
                }
                batched = 0U;
            }
        }
        if (batched > 0U) {
            st = sha1_ctx_update(&sha_ctx, batch_enc, (size_t)batched * 16U);
            if (st != KIRA_DXVK_OK) {
                return st;
            }
        }
    }

    uint8_t digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
    sha1_ctx_final(&sha_ctx, digest);

    kira_dxvk_sb_offset_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = KIRA_DXVK_SB_MAGIC;
    hdr.version = KIRA_DXVK_SB_VERSION;
    hdr.handle = handle;
    hdr.item_count = item_count;
    hdr.payload_off = payload_off;
    hdr.payload_bytes = payload_bytes;
    hdr.seq_id = seq_id;
    hdr.lsm_pressure_i8 = pressure_i8;
    hdr.hotness_i8 = hotness_i8;
    hdr.reclaim_hint = reclaim_hint;
    hdr.reserved = 0U;
    memcpy(hdr.proof_digest, digest, KIRA_DXVK_SHA1_DIGEST_SIZE);

    uint8_t *base = (uint8_t *)ring->arena.ptr;
    memcpy(base + hdr_off, &hdr, sizeof(hdr));
    if (payload_bytes > 0U) {
        memcpy(base + payload_off, items, (size_t)payload_bytes);
    }

    if (ring_idle) {
        ring->read_off = hdr_off;
    }
    ring->write_off = hdr_off + record_bytes;
    ring->next_seq_id = seq_id + 1ULL;
    ring->commit_count += 1ULL;
    ring->lsm_pressure_i8 = pressure_i8;
    ring->hotness_i8 = hotness_i8;
    memcpy(ring->chain_digest, digest, KIRA_DXVK_SHA1_DIGEST_SIZE);

    *out_hdr = hdr;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_sb_retire_verify
 *   requires:   ring != NULL with valid arena.ptr and capacity_bytes >=
 *               sizeof(kira_dxvk_sb_offset_hdr_t), expected_digest != NULL
 *               (KIRA_DXVK_SHA1_DIGEST_SIZE readable bytes).
 *   ensures:    enforces strict in-order monotonic retirement
 *               (target_seq_id == ring->retired_seq_id + 1ULL and
 *               target_seq_id < ring->next_seq_id), verifies the record header
 *               and constant-time SHA-1 proof_digest via ct_equal_20, and
 *               advances ring->retired_seq_id and ring->read_off only on match;
 *               fails closed leaving ring state unchanged otherwise.
 *   terminates: O(1) (at most 2 header reads on tail wrap).
 *   effects:    mutates ring->retired_seq_id and ring->read_off on success.
 */
kira_dxvk_status_t kira_dxvk_sb_retire_verify(kira_dxvk_cmd_ring_t *ring,
                                              uint64_t target_seq_id,
                                              const uint8_t expected_digest[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    if (ring == NULL || ring->arena.ptr == NULL || expected_digest == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (ring->next_seq_id == 0ULL ||
        ring->retired_seq_id >= ring->next_seq_id ||
        ring->capacity_bytes < (uint64_t)sizeof(kira_dxvk_sb_offset_hdr_t) ||
        ring->capacity_bytes > (uint64_t)SIZE_MAX ||
        ring->read_off > ring->capacity_bytes ||
        ring->retired_seq_id == UINT64_MAX ||
        !kira_huge_truss_buf_valid(&ring->arena, (size_t)ring->capacity_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (target_seq_id != ring->retired_seq_id + 1ULL ||
        target_seq_id >= ring->next_seq_id) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const uint64_t hdr_bytes = (uint64_t)sizeof(kira_dxvk_sb_offset_hdr_t);
    if (hdr_bytes > ring->capacity_bytes) {
        return KIRA_DXVK_ERR_BUFFER_TOO_SMALL;
    }

    const uint8_t *base = (const uint8_t *)ring->arena.ptr;
    uint64_t hdr_off = ring->read_off;
    if ((hdr_off & (KIRA_DXVK_SB_ALIGN - 1ULL)) != 0ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (hdr_bytes > ring->capacity_bytes - hdr_off) {
        hdr_off = 0ULL;
    }

    kira_dxvk_sb_offset_hdr_t hdr;
    memcpy(&hdr, base + hdr_off, sizeof(hdr));
    if (hdr_off != 0ULL &&
        (hdr.magic != KIRA_DXVK_SB_MAGIC ||
         hdr.version != KIRA_DXVK_SB_VERSION ||
         hdr.seq_id != target_seq_id)) {
        hdr_off = 0ULL;
        memcpy(&hdr, base, sizeof(hdr));
    }

    if (hdr.magic != KIRA_DXVK_SB_MAGIC ||
        hdr.version != KIRA_DXVK_SB_VERSION ||
        hdr.handle == 0U ||
        hdr.seq_id != target_seq_id) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    const uint64_t expected_payload_bytes =
        (uint64_t)hdr.item_count * (uint64_t)sizeof(kira_dxvk_sb_item_t);
    if (hdr.payload_bytes != expected_payload_bytes ||
        hdr.payload_off != hdr_off + hdr_bytes) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (hdr.payload_bytes > UINT64_MAX - hdr_bytes - (KIRA_DXVK_SB_ALIGN - 1ULL)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    const uint64_t raw_record = hdr_bytes + hdr.payload_bytes;
    const uint64_t record_bytes = (raw_record + (KIRA_DXVK_SB_ALIGN - 1ULL)) &
                                  ~(KIRA_DXVK_SB_ALIGN - 1ULL);
    if (record_bytes > ring->capacity_bytes - hdr_off) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (!ct_equal_20(hdr.proof_digest, expected_digest)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    ring->retired_seq_id = target_seq_id;
    ring->read_off = hdr_off + record_bytes;
    if (ring->read_off == ring->capacity_bytes) {
        ring->read_off = 0ULL;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_l5_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8x32 dot product clamping, 2 MiB THP command
 *               ring allocation, handle == 0 rejection, valid pack/commit,
 *               strictly monotonic seq_id, and deterministic SHA-1 proof digest
 *               replay (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees two 2 MiB HugePage-backed test rings.
 */
static int kira_dxvk_l5_selftest(void) {
    int8_t w[32];
    int8_t s[32];
    for (size_t i = 0U; i < 32U; ++i) {
        w[i] = 2;
        s[i] = 3;
    }
    /* 32 * 2 * 3 = 192 -> saturated to 127 */
    if (kira_dxvk_dot_i8x32(w, s) != 127) {
        return -101;
    }
    /* Negative dot product -> clamped to 0 */
    w[0] = -10;
    for (size_t i = 1U; i < 32U; ++i) {
        w[i] = 0;
        s[i] = 0;
    }
    s[0] = 5;
    if (kira_dxvk_dot_i8x32(w, s) != 0) {
        return -102;
    }
    /* In-range dot product: 32 * 1 * 2 = 64 */
    for (size_t i = 0U; i < 32U; ++i) {
        w[i] = 1;
        s[i] = 2;
    }
    if (kira_dxvk_dot_i8x32(w, s) != 64) {
        return -103;
    }
    /* Fail-closed 127 on malformed/NULL inputs. */
    if (kira_dxvk_dot_i8x32(NULL, s) != 127 || kira_dxvk_dot_i8x32(w, NULL) != 127) {
        return -115;
    }
    /* AVX2 vs scalar parity check across signed int8 extremes and mixed signs. */
#if defined(KIRA_DXVK_RUNTIME_AVX2) || defined(KIRA_DXVK_STATIC_AVX2)
    {
        bool check_avx2 = true;
#if defined(KIRA_DXVK_RUNTIME_AVX2)
        check_avx2 = kira_dxvk_cpu_has_avx2();
#endif
        if (check_avx2) {
            int8_t pa[32];
            int8_t pb[32];
            for (size_t i = 0U; i < 32U; ++i) {
                pa[i] = (int8_t)-128;
                pb[i] = (int8_t)-128;
            }
            if (kira_dxvk_dot_i8x32_avx2_acc(pa, pb) != kira_dxvk_dot_i8x32_scalar_acc(pa, pb)) {
                return -116;
            }
            for (size_t i = 0U; i < 32U; ++i) {
                pa[i] = (i & 1U) ? (int8_t)-128 : (int8_t)127;
                pb[i] = (i & 1U) ? (int8_t)127 : (int8_t)-128;
            }
            if (kira_dxvk_dot_i8x32_avx2_acc(pa, pb) != kira_dxvk_dot_i8x32_scalar_acc(pa, pb)) {
                return -117;
            }
            for (size_t i = 0U; i < 32U; ++i) {
                pa[i] = (int8_t)((int32_t)((i * 29U + 13U) & 0xFFU) - 128);
                pb[i] = (int8_t)((int32_t)((i * 53U + 71U) & 0xFFU) - 128);
            }
            if (kira_dxvk_dot_i8x32_avx2_acc(pa, pb) != kira_dxvk_dot_i8x32_scalar_acc(pa, pb)) {
                return -118;
            }
        }
    }
#endif

    kira_dxvk_cmd_ring_t ring_a;
    memset(&ring_a, 0, sizeof(ring_a));
    int rc = 0;

    if (kira_dxvk_cmd_ring_init(&ring_a, KIRA_HUGEPAGE_SIZE) != KIRA_DXVK_OK) {
        rc = -104;
        goto cleanup;
    }

    const kira_dxvk_sb_item_t items[2] = {
        { 0x10U, 0x01U, 0x1122334455667788ULL },
        { 0x14U, 0x02U, 0x8877665544332211ULL }
    };
    kira_dxvk_sb_offset_hdr_t h0;
    kira_dxvk_sb_offset_hdr_t h1a;
    kira_dxvk_sb_offset_hdr_t h2a;
    kira_dxvk_sb_offset_hdr_t h1b;
    kira_dxvk_sb_offset_hdr_t h2b;

    /* Reject handle == 0 (NT5 d3dsset.c:48 underflow fix). */
    if (kira_dxvk_sb_pack_commit(&ring_a, 0U, items, 2U, w, s, &h0) != KIRA_DXVK_ERR_INVALID_VALUE) {
        rc = -105;
        goto cleanup;
    }

    if (kira_dxvk_sb_pack_commit(&ring_a, 7U, items, 2U, w, s, &h1a) != KIRA_DXVK_OK ||
        kira_dxvk_sb_pack_commit(&ring_a, 9U, items, 2U, w, s, &h2a) != KIRA_DXVK_OK) {
        rc = -106;
        goto cleanup;
    }
    if (h1a.magic != KIRA_DXVK_SB_MAGIC || h1a.version != KIRA_DXVK_SB_VERSION ||
        h1a.handle != 7U || h1a.item_count != 2U || h1a.payload_bytes != sizeof(items)) {
        rc = -107;
        goto cleanup;
    }
    if (h1a.seq_id != 1ULL || h2a.seq_id != 2ULL || h2a.seq_id <= h1a.seq_id) {
        rc = -108;
        goto cleanup;
    }

    /* Deterministic proof digest replay after resetting the ring state. */
    ring_a.write_off = 0ULL;
    ring_a.read_off = 0ULL;
    ring_a.next_seq_id = 1ULL;
    ring_a.retired_seq_id = 0ULL;
    ring_a.commit_count = 0ULL;
    ring_a.lsm_pressure_i8 = 0;
    ring_a.hotness_i8 = 64;
    memset(ring_a.chain_digest, 0, sizeof(ring_a.chain_digest));
    if (kira_dxvk_sb_pack_commit(&ring_a, 7U, items, 2U, w, s, &h1b) != KIRA_DXVK_OK ||
        kira_dxvk_sb_pack_commit(&ring_a, 9U, items, 2U, w, s, &h2b) != KIRA_DXVK_OK) {
        rc = -109;
        goto cleanup;
    }
    if (!ct_equal_20(h1a.proof_digest, h1b.proof_digest) ||
        !ct_equal_20(h2a.proof_digest, h2b.proof_digest) ||
        ct_equal_20(h1a.proof_digest, h2a.proof_digest)) {
        rc = -110;
        goto cleanup;
    }

    /* Retire verification: reject tampered digest, accept valid digest, enforce monotonic seq_id. */
    uint8_t bad_digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
    memcpy(bad_digest, h1b.proof_digest, sizeof(bad_digest));
    bad_digest[0] ^= 0xFFU;
    if (kira_dxvk_sb_retire_verify(&ring_a, 1ULL, bad_digest) != KIRA_DXVK_ERR_INVALID_VALUE ||
        ring_a.retired_seq_id != 0ULL) {
        rc = -111;
        goto cleanup;
    }
    if (kira_dxvk_sb_retire_verify(&ring_a, 1ULL, h1b.proof_digest) != KIRA_DXVK_OK ||
        ring_a.retired_seq_id != 1ULL) {
        rc = -112;
        goto cleanup;
    }
    if (kira_dxvk_sb_retire_verify(&ring_a, 1ULL, h1b.proof_digest) != KIRA_DXVK_ERR_INVALID_VALUE) {
        rc = -113;
        goto cleanup;
    }
    if (kira_dxvk_sb_retire_verify(&ring_a, 2ULL, h2b.proof_digest) != KIRA_DXVK_OK ||
        ring_a.retired_seq_id != 2ULL) {
        rc = -114;
        goto cleanup;
    }

    /* Backpressure: refuse wrap/overwrite when unconsumed records occupy [0, write_off). */
    ring_a.read_off = 0ULL;
    ring_a.retired_seq_id = 0ULL;
    ring_a.next_seq_id = 2ULL;
    ring_a.write_off = ring_a.capacity_bytes - 8ULL;
    if (kira_dxvk_sb_pack_commit(&ring_a, 11U, items, 2U, w, s, &h0) != KIRA_DXVK_ERR_TABLE_FULL) {
        rc = -115;
        goto cleanup;
    }

cleanup:
    kira_dxvk_cmd_ring_destroy(&ring_a);
    return rc;
}

/* ========================================================================== */
/* Chained 2 MiB HugePage Command & Surface Arena (64 B Records, Replay Hash) */
/* ========================================================================== */

#define KIRA_DXVK_CMD_CHAIN_MAGIC       0x4B444331U /* "KDC1" */
#define KIRA_DXVK_CMD_CHAIN_VERSION     1U
#define KIRA_DXVK_CMD_RECORD_ALIGN      64ULL
#define KIRA_DXVK_CMD_SLAB_MIN_BYTES    KIRA_HUGEPAGE_SIZE

/* Explicit per-surface pre/post state transition mask bits */
#define KIRA_DXVK_SURF_STATE_NONE           0x00000000U
#define KIRA_DXVK_SURF_STATE_UNDEFINED      (1U << 0)
#define KIRA_DXVK_SURF_STATE_COPY_SRC       (1U << 1)
#define KIRA_DXVK_SURF_STATE_COPY_DST       (1U << 2)
#define KIRA_DXVK_SURF_STATE_SHADER_READ    (1U << 3)
#define KIRA_DXVK_SURF_STATE_RENDER_TARGET  (1U << 4)
#define KIRA_DXVK_SURF_STATE_DEPTH_WRITE    (1U << 5)
#define KIRA_DXVK_SURF_STATE_DEPTH_READ     (1U << 6)
#define KIRA_DXVK_SURF_STATE_PRESENT        (1U << 7)
#define KIRA_DXVK_SURF_STATE_UAV_STORAGE    (1U << 8)
#define KIRA_DXVK_SURF_STATE_VALID_MASK     0x000001FFU
#define KIRA_DXVK_SURF_STATE_WRITE_MASK     (KIRA_DXVK_SURF_STATE_COPY_DST | \
                                             KIRA_DXVK_SURF_STATE_RENDER_TARGET | \
                                             KIRA_DXVK_SURF_STATE_DEPTH_WRITE | \
                                             KIRA_DXVK_SURF_STATE_UAV_STORAGE)
#define KIRA_DXVK_SURF_STATE_READ_EXCL_MASK (KIRA_DXVK_SURF_STATE_SHADER_READ | \
                                             KIRA_DXVK_SURF_STATE_PRESENT)

/* Command/surface record opcodes */
#define KIRA_DXVK_CMD_OP_BARRIER        1U
#define KIRA_DXVK_CMD_OP_DRAW           2U
#define KIRA_DXVK_CMD_OP_DISPATCH       3U
#define KIRA_DXVK_CMD_OP_COPY           4U
#define KIRA_DXVK_CMD_OP_SURFACE        5U

/* Surface format alignment flags */
#define KIRA_DXVK_SURF_FMT_RAW          0U
#define KIRA_DXVK_SURF_FMT_BC_DXT       1U

typedef struct {
    uint32_t magic;                                   /*  0..3  */
    uint16_t version;                                 /*  4..5  */
    uint16_t opcode;                                  /*  6..7  */
    uint32_t surface_id;                              /*  8..11 */
    uint32_t pre_state_mask;                          /* 12..15 */
    uint32_t post_state_mask;                         /* 16..19 */
    uint32_t payload_bytes;                           /* 20..23 */
    uint16_t width_px;                                /* 24..25 */
    uint16_t height_px;                               /* 26..27 */
    uint32_t flags;                                   /* 28..31 */
    uint64_t seq_id;                                  /* 32..39 */
    uint8_t  replay_hash[KIRA_DXVK_SHA1_DIGEST_SIZE]; /* 40..59 */
    uint32_t record_stride;                           /* 60..63 */
} kira_dxvk_cmd_record_t;

typedef struct kira_dxvk_cmd_slab {
    kira_huge_buf_t            node_buf;
    kira_huge_buf_t            buf;
    uint64_t                   capacity_bytes; /* >= 2 MiB, no 4 MiB cap */
    uint64_t                   used_bytes;     /* always 64 B-aligned */
    uint64_t                   record_count;
    struct kira_dxvk_cmd_slab *next;
} kira_dxvk_cmd_slab_t;

typedef struct {
    kira_dxvk_cmd_slab_t *head;
    kira_dxvk_cmd_slab_t *tail;
    uint64_t              slab_size_bytes;     /* default >= 2 MiB, no 4 MiB cap */
    uint64_t              slab_count;
    uint64_t              total_capacity_bytes;
    uint64_t              total_used_bytes;
    uint64_t              total_records;
    uint64_t              next_seq_id;         /* strictly monotonic, starts at 1 */
    int8_t                pressure_i8;         /* 0-float INT8 guard score in [0, 127] */
    uint8_t               chain_hash[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_cmd_chain_t;

_Static_assert(sizeof(kira_dxvk_cmd_record_t) == KIRA_DXVK_CMD_RECORD_ALIGN,
               "kira_dxvk_cmd_record_t must be exactly 64 bytes");
_Static_assert(sizeof(kira_dxvk_cmd_slab_t) < 65536U,
               "kira_dxvk_cmd_slab_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_dxvk_cmd_chain_t) < 65536U,
               "kira_dxvk_cmd_chain_t exceeds 64 KiB stack guard");

/*
 * Contract: dxvk_align_up_u64
 *   requires:   align is a non-zero power of two.
 *   ensures:    returns n rounded up to the next multiple of align, or 0 on overflow.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t dxvk_align_up_u64(uint64_t n, uint64_t align) {
    if (align == 0ULL || (align & (align - 1ULL)) != 0ULL) {
        return 0ULL;
    }
    if (n > UINT64_MAX - (align - 1ULL)) {
        return 0ULL;
    }
    return (n + (align - 1ULL)) & ~(align - 1ULL);
}

/*
 * Contract: dxvk_surface_validate_dims_and_masks
 *   requires:   none.
 *   ensures:    accepts only known opcodes, surface_id >= 1, valid pre/post state mask bits,
 *               non-empty non-UNDEFINED post_state_mask with at most one exclusive write state
 *               and no simultaneous write+read-exclusive transition, and 4x4 block-aligned
 *               non-zero dimensions when KIRA_DXVK_SURF_FMT_BC_DXT is set.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static kira_dxvk_status_t dxvk_surface_validate_dims_and_masks(uint16_t opcode,
                                                               uint32_t surface_id,
                                                               uint32_t pre_mask,
                                                               uint32_t post_mask,
                                                               uint16_t width_px,
                                                               uint16_t height_px,
                                                               uint32_t flags) {
    if (opcode < KIRA_DXVK_CMD_OP_BARRIER || opcode > KIRA_DXVK_CMD_OP_SURFACE) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (surface_id == 0U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if ((flags & ~KIRA_DXVK_SURF_FMT_BC_DXT) != 0U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if ((pre_mask & ~KIRA_DXVK_SURF_STATE_VALID_MASK) != 0U ||
        (post_mask & ~KIRA_DXVK_SURF_STATE_VALID_MASK) != 0U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (post_mask == KIRA_DXVK_SURF_STATE_NONE ||
        (post_mask & KIRA_DXVK_SURF_STATE_UNDEFINED) != 0U) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint32_t post_writes = post_mask & KIRA_DXVK_SURF_STATE_WRITE_MASK;
    if (post_writes != 0U) {
        /* At most one exclusive write state bit in post_state_mask. */
        if ((post_writes & (post_writes - 1U)) != 0U) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        /* Reject simultaneous write + read-exclusive post states. */
        if ((post_mask & KIRA_DXVK_SURF_STATE_READ_EXCL_MASK) != 0U) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    }
    if ((flags & KIRA_DXVK_SURF_FMT_BC_DXT) != 0U) {
        if (width_px == 0U || height_px == 0U ||
            (width_px & 3U) != 0U || (height_px & 3U) != 0U) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_cmd_record_compute_hash
 *   requires:   prev_hash != NULL (20 bytes), rec != NULL, out_hash != NULL (20 bytes),
 *               and payload != NULL when rec->payload_bytes > 0.
 *   ensures:    computes canonical little-endian SHA-1 digest over prev_hash, record header
 *               fields (excluding replay_hash), and payload[0..rec->payload_bytes).
 *   terminates: bounded by rec->payload_bytes / 64 + 2 SHA-1 compressions.
 *   effects:    writes out_hash[0..19] only.
 */
static kira_dxvk_status_t dxvk_cmd_record_compute_hash(
    const uint8_t prev_hash[KIRA_DXVK_SHA1_DIGEST_SIZE],
    const kira_dxvk_cmd_record_t *rec,
    const uint8_t *payload,
    uint8_t out_hash[KIRA_DXVK_SHA1_DIGEST_SIZE]) {
    if (prev_hash == NULL || rec == NULL || out_hash == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (rec->payload_bytes > 0U && payload == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    uint8_t enc[44];
    write_u32_le(enc + 0U, rec->magic);
    write_u16_le(enc + 4U, rec->version);
    write_u16_le(enc + 6U, rec->opcode);
    write_u32_le(enc + 8U, rec->surface_id);
    write_u32_le(enc + 12U, rec->pre_state_mask);
    write_u32_le(enc + 16U, rec->post_state_mask);
    write_u32_le(enc + 20U, rec->payload_bytes);
    write_u16_le(enc + 24U, rec->width_px);
    write_u16_le(enc + 26U, rec->height_px);
    write_u32_le(enc + 28U, rec->flags);
    write_u64_le_l5(enc + 32U, rec->seq_id);
    write_u32_le(enc + 40U, rec->record_stride);

    kira_dxvk_sha1_ctx_t ctx;
    sha1_ctx_init(&ctx);
    kira_dxvk_status_t st = sha1_ctx_update(&ctx, prev_hash, KIRA_DXVK_SHA1_DIGEST_SIZE);
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    st = sha1_ctx_update(&ctx, enc, sizeof(enc));
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    if (rec->payload_bytes > 0U) {
        st = sha1_ctx_update(&ctx, payload, (size_t)rec->payload_bytes);
        if (st != KIRA_DXVK_OK) {
            return st;
        }
    }
    sha1_ctx_final(&ctx, out_hash);
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_cmd_slab_reclaim_unused_tail
 *   requires:   slab != NULL (NULL or unmapped slab is a safe no-op).
 *   ensures:    releases physical pages in the unused page-aligned suffix
 *               [page_align_up(used_bytes), mapped_len) via MADV_DONTNEED when
 *               at least KIRA_MTHP_64K_SIZE bytes are reclaimable, preserving
 *               every written byte in [0, used_bytes) and leaving capacity/used
 *               counters unchanged.
 *   terminates: O(1) syscall.
 *   effects:    may discard unused physical trailing pages of slab->buf.
 */
static void dxvk_cmd_slab_reclaim_unused_tail(kira_dxvk_cmd_slab_t *slab) {
    if (slab == NULL || slab->buf.ptr == NULL || slab->buf.mapped_len == 0U) {
        return;
    }
    if (slab->used_bytes >= (uint64_t)slab->buf.mapped_len) {
        return;
    }
    long psize = sysconf(_SC_PAGESIZE);
    size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096U;
    size_t aligned_used = kira_huge_align_up((size_t)slab->used_bytes, page_bytes);
    if (aligned_used == 0U || aligned_used >= slab->buf.mapped_len) {
        return;
    }
    size_t reclaim_len = slab->buf.mapped_len - aligned_used;
    if (reclaim_len < KIRA_MTHP_64K_SIZE) {
        return;
    }
    uint8_t *tail_ptr = (uint8_t *)slab->buf.ptr + aligned_used;
    if (!kira_huge_truss_is_aligned(tail_ptr, page_bytes)) {
        return;
    }
    (void)kira_huge_dontneed(tail_ptr, reclaim_len);
}

/*
 * Contract: dxvk_cmd_translation_cost_i8
 *   requires:   none.
 *   ensures:    computes a 0-float INT8 Q7 translation cost/anomaly score in [0, 127]
 *               from opcode, payload_bytes, slab_capacity_bytes, slab_count, and
 *               pressure_i8 (payload ratio [0..64] + chaining depth [0..31] +
 *               scaled ambient pressure [0..31]); fails closed to 127 on invalid
 *               or out-of-range inputs (zero opcode, zero capacity, zero slab count,
 *               or negative pressure_i8).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t dxvk_cmd_translation_cost_i8(uint16_t opcode,
                                           uint32_t payload_bytes,
                                           uint64_t slab_capacity_bytes,
                                           uint64_t slab_count,
                                           int8_t pressure_i8) {
    if (opcode == 0U || slab_capacity_bytes == 0ULL || slab_count == 0ULL ||
        pressure_i8 < 0) {
        return (int8_t)127;
    }

    uint64_t payload_u64 = (uint64_t)payload_bytes;
    uint64_t payload_term;
    if (payload_u64 >= slab_capacity_bytes) {
        payload_term = 64ULL;
    } else if (payload_u64 <= UINT64_MAX / 64ULL) {
        payload_term = (payload_u64 * 64ULL) / slab_capacity_bytes;
    } else {
        uint64_t denom = (slab_capacity_bytes / 64ULL) + 1ULL;
        payload_term = payload_u64 / denom;
        if (payload_term > 64ULL) {
            payload_term = 64ULL;
        }
    }

    uint64_t chain_excess = (slab_count > 1ULL) ? (slab_count - 1ULL) : 0ULL;
    uint64_t chain_term = (chain_excess > 31ULL) ? 31ULL : chain_excess;
    uint64_t pressure_term = ((uint64_t)(uint8_t)pressure_i8) >> 2;
    if (pressure_term > 32ULL) {
        pressure_term = 32ULL;
    }

    uint64_t total = payload_term + chain_term + pressure_term;
    if (total > 127ULL) {
        return (int8_t)127;
    }
    return (int8_t)total;
}

/*
 * Contract: dxvk_cmd_chain_append_slab
 *   requires:   chain != NULL with slab_size_bytes >= KIRA_DXVK_CMD_SLAB_MIN_BYTES.
 *   ensures:    allocates and links a 2 MiB-aligned HugePage slab (no 4 MiB cap) large enough
 *               for max(chain->slab_size_bytes, align_up(min_bytes, 2 MiB)); fails closed
 *               leaving *chain unmodified on allocation or overflow error.
 *   terminates: O(1) allocation + list append.
 *   effects:    allocates slab node + HugePage buffer; mutates *chain.
 */
static kira_dxvk_status_t dxvk_cmd_chain_append_slab(kira_dxvk_cmd_chain_t *chain,
                                                     uint64_t min_bytes) {
    if (chain == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    uint64_t req_bytes = dxvk_align_up_u64(min_bytes, (uint64_t)KIRA_DXVK_CMD_SLAB_MIN_BYTES);
    if (min_bytes > 0ULL && req_bytes == 0ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint64_t slab_bytes = (req_bytes > chain->slab_size_bytes) ? req_bytes : chain->slab_size_bytes;
    if (slab_bytes < (uint64_t)KIRA_DXVK_CMD_SLAB_MIN_BYTES ||
        slab_bytes > (uint64_t)SIZE_MAX ||
        chain->total_capacity_bytes > UINT64_MAX - slab_bytes ||
        chain->slab_count == UINT64_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_huge_buf_t node_buf;
    memset(&node_buf, 0, sizeof(node_buf));
    if (!kira_huge_alloc_tier(sizeof(kira_dxvk_cmd_slab_t),
                              kira_huge_select_tier(sizeof(kira_dxvk_cmd_slab_t)),
                              true,
                              &node_buf) ||
        !kira_huge_truss_buf_valid(&node_buf, sizeof(kira_dxvk_cmd_slab_t))) {
        kira_huge_free(&node_buf);
        return KIRA_DXVK_ERR_IO;
    }
    kira_dxvk_cmd_slab_t *slab = (kira_dxvk_cmd_slab_t *)node_buf.ptr;
    slab->node_buf = node_buf;
    if (!kira_huge_alloc_tier((size_t)slab_bytes, KIRA_HUGE_TIER_2M, true, &slab->buf) ||
        !kira_huge_truss_buf_valid(&slab->buf, (size_t)slab_bytes)) {
        kira_huge_free(&slab->buf);
        kira_huge_free(&node_buf);
        return KIRA_DXVK_ERR_IO;
    }

    slab->capacity_bytes = slab_bytes;
    slab->used_bytes = 0ULL;
    slab->record_count = 0ULL;
    slab->next = NULL;

    if (chain->tail == NULL) {
        chain->head = slab;
        chain->tail = slab;
    } else {
        chain->tail->next = slab;
        chain->tail = slab;
    }
    chain->slab_count += 1ULL;
    chain->total_capacity_bytes += slab_bytes;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cmd_chain_init
 *   requires:   chain != NULL; initial_slab_bytes <= SIZE_MAX (no 4 MiB cap; 0 defaults to 2 MiB).
 *   ensures:    initializes *chain with a 2 MiB-aligned HugePage slab, next_seq_id = 1,
 *               zeroed chain_hash and pressure_i8 = 0.
 *   terminates: O(1).
 *   effects:    allocates initial HugePage slab; mutates *chain.
 */
kira_dxvk_status_t kira_dxvk_cmd_chain_init(kira_dxvk_cmd_chain_t *chain,
                                            uint64_t initial_slab_bytes) {
    if (chain == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(chain, 0, sizeof(*chain));

    uint64_t slab_bytes = (initial_slab_bytes < (uint64_t)KIRA_DXVK_CMD_SLAB_MIN_BYTES)
                              ? (uint64_t)KIRA_DXVK_CMD_SLAB_MIN_BYTES
                              : dxvk_align_up_u64(initial_slab_bytes,
                                                  (uint64_t)KIRA_DXVK_CMD_SLAB_MIN_BYTES);
    if (slab_bytes == 0ULL || slab_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    chain->slab_size_bytes = slab_bytes;
    chain->next_seq_id = 1ULL;
    chain->pressure_i8 = 0;

    kira_dxvk_status_t st = dxvk_cmd_chain_append_slab(chain, slab_bytes);
    if (st != KIRA_DXVK_OK) {
        memset(chain, 0, sizeof(*chain));
        return st;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cmd_chain_destroy
 *   requires:   none (NULL is a safe no-op).
 *   ensures:    frees all chained HugePage slabs and zeroes *chain.
 *   terminates: bounded by chain->slab_count.
 *   effects:    frees slab nodes and HugePage backing buffers; mutates *chain.
 */
void kira_dxvk_cmd_chain_destroy(kira_dxvk_cmd_chain_t *chain) {
    if (chain == NULL) {
        return;
    }
    kira_dxvk_cmd_slab_t *cur = chain->head;
    while (cur != NULL) {
        kira_dxvk_cmd_slab_t *next = cur->next;
        kira_huge_buf_t node_buf = cur->node_buf;
        kira_huge_free(&cur->buf);
        kira_huge_free(&node_buf);
        cur = next;
    }
    memset(chain, 0, sizeof(*chain));
}

/*
 * Contract: kira_dxvk_cmd_chain_append
 *   requires:   chain != NULL with initialized head/tail; payload != NULL when payload_bytes > 0;
 *               opcode, surface_id, pre/post state masks, and dimensions pass validation.
 *   ensures:    writes a 64 B-aligned command/surface record (+ payload + zero pad) into the
 *               tail slab, automatically chaining a new 2 MiB+ HugePage slab when full (no
 *               4 MiB cap), updates 0-float INT8 pressure_i8, and advances strictly monotonic
 *               seq_id and chained SHA-1 replay_hash.
 *   terminates: O(payload_bytes) copy and SHA-1 update (at most one slab allocation).
 *   effects:    may allocate/link a new slab; writes record+payload and mutates *chain and *out_rec.
 */
kira_dxvk_status_t kira_dxvk_cmd_chain_append(kira_dxvk_cmd_chain_t *chain,
                                              uint16_t opcode,
                                              uint32_t surface_id,
                                              uint32_t pre_state_mask,
                                              uint32_t post_state_mask,
                                              uint16_t width_px,
                                              uint16_t height_px,
                                              uint32_t flags,
                                              const uint8_t *payload,
                                              uint32_t payload_bytes,
                                              kira_dxvk_cmd_record_t *out_rec) {
    if (out_rec != NULL) {
        memset(out_rec, 0, sizeof(*out_rec));
    }
    if (chain == NULL || chain->tail == NULL || chain->tail->buf.ptr == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (payload_bytes > 0U && payload == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (chain->next_seq_id == 0ULL || chain->next_seq_id == UINT64_MAX ||
        chain->total_records == UINT64_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_dxvk_status_t st = dxvk_surface_validate_dims_and_masks(
        opcode, surface_id, pre_state_mask, post_state_mask, width_px, height_px, flags);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    const uint64_t hdr_bytes = (uint64_t)sizeof(kira_dxvk_cmd_record_t);
    const uint64_t raw_stride = hdr_bytes + (uint64_t)payload_bytes;
    const uint64_t stride64 = dxvk_align_up_u64(raw_stride, KIRA_DXVK_CMD_RECORD_ALIGN);
    if (stride64 == 0ULL || stride64 > (uint64_t)UINT32_MAX ||
        chain->total_used_bytes > UINT64_MAX - stride64) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_dxvk_cmd_slab_t *slab = chain->tail;
    if (slab->used_bytes > slab->capacity_bytes ||
        (slab->used_bytes & (KIRA_DXVK_CMD_RECORD_ALIGN - 1ULL)) != 0ULL ||
        slab->record_count == UINT64_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    kira_dxvk_cmd_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = KIRA_DXVK_CMD_CHAIN_MAGIC;
    rec.version = KIRA_DXVK_CMD_CHAIN_VERSION;
    rec.opcode = opcode;
    rec.surface_id = surface_id;
    rec.pre_state_mask = pre_state_mask;
    rec.post_state_mask = post_state_mask;
    rec.payload_bytes = payload_bytes;
    rec.width_px = width_px;
    rec.height_px = height_px;
    rec.flags = flags;
    rec.seq_id = chain->next_seq_id;
    rec.record_stride = (uint32_t)stride64;

    /* Compute replay hash before allocating any new slab so errors leave chain untouched. */
    st = dxvk_cmd_record_compute_hash(chain->chain_hash, &rec, payload, rec.replay_hash);
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    if (stride64 > slab->capacity_bytes - slab->used_bytes) {
        st = dxvk_cmd_chain_append_slab(chain, stride64);
        if (st != KIRA_DXVK_OK) {
            return st;
        }
        dxvk_cmd_slab_reclaim_unused_tail(slab);
        slab = chain->tail;
    }

    uint8_t *dst = (uint8_t *)slab->buf.ptr + slab->used_bytes;
    memcpy(dst, &rec, sizeof(rec));
    if (payload_bytes > 0U) {
        memcpy(dst + sizeof(rec), payload, (size_t)payload_bytes);
    }
    uint64_t pad_bytes = stride64 - raw_stride;
    if (pad_bytes > 0U) {
        memset(dst + raw_stride, 0, (size_t)pad_bytes);
    }

    slab->used_bytes += stride64;
    slab->record_count += 1ULL;
    chain->total_used_bytes += stride64;
    chain->total_records += 1ULL;
    chain->next_seq_id += 1ULL;
    memcpy(chain->chain_hash, rec.replay_hash, KIRA_DXVK_SHA1_DIGEST_SIZE);

    /* 0-float INT8 utilization pressure score in [0, 127]. */
    if (chain->total_capacity_bytes > 0ULL) {
        if (chain->total_used_bytes <= UINT64_MAX / 127ULL) {
            uint64_t score = (chain->total_used_bytes * 127ULL) / chain->total_capacity_bytes;
            chain->pressure_i8 = (score > 127ULL) ? (int8_t)127 : (int8_t)score;
        } else {
            chain->pressure_i8 = (int8_t)127;
        }
    }
    (void)dxvk_cmd_translation_cost_i8(opcode, payload_bytes, slab->capacity_bytes,
                                       chain->slab_count, chain->pressure_i8);

    if (out_rec != NULL) {
        *out_rec = rec;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_cmd_chain_verify_replay
 *   requires:   chain != NULL; optional expected_final_hash (20 bytes) and out_verified_count.
 *   ensures:    replays every 64 B-aligned record across all chained HugePage slabs, verifies
 *               header magic/version, strictly monotonic seq_id, pre/post surface state masks,
 *               4x4 DXT alignment, and constant-time SHA-1 hash chain integrity against both
 *               chain->chain_hash and optional expected_final_hash.
 *   terminates: bounded by total chained slab bytes.
 *   effects:    writes optional *out_verified_count only.
 */
kira_dxvk_status_t kira_dxvk_cmd_chain_verify_replay(
    const kira_dxvk_cmd_chain_t *chain,
    const uint8_t expected_final_hash[KIRA_DXVK_SHA1_DIGEST_SIZE],
    uint64_t *out_verified_count) {
    if (out_verified_count != NULL) {
        *out_verified_count = 0ULL;
    }
    if (chain == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    uint8_t running_hash[KIRA_DXVK_SHA1_DIGEST_SIZE];
    memset(running_hash, 0, sizeof(running_hash));

    uint64_t expected_seq = 1ULL;
    uint64_t verified = 0ULL;
    uint64_t total_used_check = 0ULL;

    const kira_dxvk_cmd_slab_t *slab = chain->head;
    while (slab != NULL) {
        if (slab->buf.ptr == NULL || slab->used_bytes > slab->capacity_bytes ||
            (slab->used_bytes & (KIRA_DXVK_CMD_RECORD_ALIGN - 1ULL)) != 0ULL) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        const uint8_t *base = (const uint8_t *)slab->buf.ptr;
        uint64_t off = 0ULL;
        uint64_t slab_recs = 0ULL;

        while (off < slab->used_bytes) {
            if (slab->used_bytes - off < (uint64_t)sizeof(kira_dxvk_cmd_record_t)) {
                return KIRA_DXVK_ERR_TRUNCATED;
            }
            kira_dxvk_cmd_record_t rec;
            memcpy(&rec, base + off, sizeof(rec));

            if (rec.magic != KIRA_DXVK_CMD_CHAIN_MAGIC ||
                rec.version != KIRA_DXVK_CMD_CHAIN_VERSION ||
                rec.seq_id != expected_seq) {
                return KIRA_DXVK_ERR_INVALID_HEADER;
            }
            kira_dxvk_status_t st = dxvk_surface_validate_dims_and_masks(
                rec.opcode, rec.surface_id, rec.pre_state_mask, rec.post_state_mask,
                rec.width_px, rec.height_px, rec.flags);
            if (st != KIRA_DXVK_OK) {
                return st;
            }

            uint64_t raw_stride = (uint64_t)sizeof(kira_dxvk_cmd_record_t) + (uint64_t)rec.payload_bytes;
            uint64_t expect_stride = dxvk_align_up_u64(raw_stride, KIRA_DXVK_CMD_RECORD_ALIGN);
            if (expect_stride == 0ULL || (uint64_t)rec.record_stride != expect_stride ||
                expect_stride > slab->used_bytes - off) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }

            uint8_t computed[KIRA_DXVK_SHA1_DIGEST_SIZE];
            const uint8_t *payload = (rec.payload_bytes > 0U)
                                         ? (base + off + sizeof(rec))
                                         : NULL;
            st = dxvk_cmd_record_compute_hash(running_hash, &rec, payload, computed);
            if (st != KIRA_DXVK_OK) {
                return st;
            }
            if (!ct_equal_20(computed, rec.replay_hash)) {
                return KIRA_DXVK_ERR_HASH_MISMATCH;
            }

            if (expected_seq == UINT64_MAX || slab_recs == UINT64_MAX ||
                verified == UINT64_MAX) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }
            memcpy(running_hash, computed, sizeof(running_hash));
            off += expect_stride;
            expected_seq += 1ULL;
            slab_recs += 1ULL;
            verified += 1ULL;
        }
        if (slab_recs != slab->record_count ||
            slab->used_bytes > UINT64_MAX - total_used_check) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        total_used_check += slab->used_bytes;
        slab = slab->next;
    }

    if (verified != chain->total_records ||
        total_used_check != chain->total_used_bytes ||
        expected_seq != chain->next_seq_id) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (!ct_equal_20(running_hash, chain->chain_hash)) {
        return KIRA_DXVK_ERR_HASH_MISMATCH;
    }
    if (expected_final_hash != NULL && !ct_equal_20(running_hash, expected_final_hash)) {
        return KIRA_DXVK_ERR_HASH_MISMATCH;
    }
    if (out_verified_count != NULL) {
        *out_verified_count = verified;
    }
    return KIRA_DXVK_OK;
}

/* ========================================================================== */
/* Surface State Tracker & Coalesced Batch Flush                              */
/* ========================================================================== */

#define KIRA_DXVK_SURF_TRACKER_CAP 256U

typedef struct {
    uint32_t surface_id;           /* 0 == empty slot */
    uint32_t last_post_state_mask; /* last committed post_state_mask */
    uint64_t last_seq_id;          /* sequence ID of last commit */
    uint8_t  occupied;             /* 0 == empty, 1 == occupied */
    uint8_t  reserved[7];
} kira_dxvk_surface_state_entry_t;

typedef struct {
    kira_dxvk_surface_state_entry_t slots[KIRA_DXVK_SURF_TRACKER_CAP];
    uint32_t                        count;
    uint32_t                        coalesced_batches;
    uint64_t                        committed_records;
    int8_t                          last_batch_pressure_i8;
    uint8_t                         reclaim_triggered;
    uint8_t                         reserved[2];
    uint8_t                         last_batch_digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_surface_state_tracker_t;

typedef struct {
    uint16_t       opcode;
    uint16_t       width_px;
    uint16_t       height_px;
    uint16_t       reserved;
    uint32_t       surface_id;
    uint32_t       pre_state_mask;
    uint32_t       post_state_mask;
    uint32_t       flags;
    const uint8_t *payload;
    uint32_t       payload_bytes;
} kira_dxvk_batch_item_t;

typedef struct {
    uint32_t submitted_count;
    uint32_t committed_count;
    uint32_t coalesced_group_count;
    int8_t   batch_cost_i8;
    int8_t   pressure_i8;
    uint8_t  reclaim_triggered;
    uint8_t  reserved;
    uint8_t  batch_proof_digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
} kira_dxvk_batch_flush_report_t;

_Static_assert(sizeof(kira_dxvk_surface_state_tracker_t) < 65536U,
               "kira_dxvk_surface_state_tracker_t exceeds 64 KiB stack guard");
_Static_assert((KIRA_DXVK_SURF_TRACKER_CAP & (KIRA_DXVK_SURF_TRACKER_CAP - 1U)) == 0U,
               "KIRA_DXVK_SURF_TRACKER_CAP must be a power of two");

/*
 * Contract: dxvk_surface_tracker_slot_find
 *   requires:   tracker != NULL, surface_id != 0, out_idx != NULL.
 *   ensures:    performs bounded linear probing in the fixed open-addressed table.
 *               Returns true with *out_idx pointing to the matching occupied slot,
 *               or false with *out_idx set to the first empty slot (or
 *               KIRA_DXVK_SURF_TRACKER_CAP when full).
 *   terminates: bounded by KIRA_DXVK_SURF_TRACKER_CAP iterations.
 *   effects:    writes *out_idx only.
 */
static bool dxvk_surface_tracker_slot_find(const kira_dxvk_surface_state_tracker_t *tracker,
                                           uint32_t surface_id,
                                           uint32_t *out_idx) {
    uint32_t mask = KIRA_DXVK_SURF_TRACKER_CAP - 1U;
    uint32_t idx = (surface_id * 2654435761U) & mask;
    uint32_t first_empty = KIRA_DXVK_SURF_TRACKER_CAP;

    for (uint32_t probe = 0U; probe < KIRA_DXVK_SURF_TRACKER_CAP; ++probe) {
        const kira_dxvk_surface_state_entry_t *e = &tracker->slots[idx];
        if (e->occupied == 0U) {
            if (first_empty == KIRA_DXVK_SURF_TRACKER_CAP) {
                first_empty = idx;
            }
            break;
        }
        if (e->surface_id == surface_id) {
            *out_idx = idx;
            return true;
        }
        idx = (idx + 1U) & mask;
    }

    *out_idx = first_empty;
    return false;
}

/*
 * Contract: dxvk_cmd_ops_coalesceable
 *   requires:   none.
 *   ensures:    returns true iff two adjacent BARRIER/DRAW/COPY operations target
 *               the same surface_id with continuous state masks (prev_post == next_pre)
 *               and either share the same opcode or transition BARRIER -> DRAW/COPY.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool dxvk_cmd_ops_coalesceable(uint16_t prev_op,
                                      uint32_t prev_surf,
                                      uint32_t prev_post,
                                      uint16_t next_op,
                                      uint32_t next_surf,
                                      uint32_t next_pre) {
    if (prev_surf == 0U || prev_surf != next_surf || prev_post != next_pre) {
        return false;
    }
    bool prev_ok = (prev_op == KIRA_DXVK_CMD_OP_BARRIER ||
                    prev_op == KIRA_DXVK_CMD_OP_DRAW ||
                    prev_op == KIRA_DXVK_CMD_OP_COPY);
    bool next_ok = (next_op == KIRA_DXVK_CMD_OP_BARRIER ||
                    next_op == KIRA_DXVK_CMD_OP_DRAW ||
                    next_op == KIRA_DXVK_CMD_OP_COPY);
    if (!prev_ok || !next_ok) {
        return false;
    }
    if (prev_op == next_op) {
        return true;
    }
    return prev_op == KIRA_DXVK_CMD_OP_BARRIER &&
           (next_op == KIRA_DXVK_CMD_OP_DRAW || next_op == KIRA_DXVK_CMD_OP_COPY);
}

/*
 * Contract: kira_dxvk_cmd_chain_flush_batch
 *   requires:   chain != NULL with initialized tail slab, tracker != NULL,
 *               out_report != NULL, and items != NULL when item_count > 0.
 *   ensures:    validates every item's dims/masks and verifies pre_state_mask matches
 *               live surface state in a scratch copy before committing any record
 *               (fail-closed on mismatch or table full, leaving chain and tracker
 *               unchanged). Phase 2 commits transactionally against a pre-batch
 *               snapshot: on any mid-batch append or hash error, frees newly chained
 *               slabs, zeroes partial writes in the saved tail slab, restores all
 *               chain/tail counters and chain_hash, zeroes *out_report, and leaves
 *               *tracker unchanged. On success, coalesces compatible adjacent
 *               BARRIER/DRAW/COPY items into grouped SHA-1 batch proof digest,
 *               updates 0-float INT8 pressure_i8 cost and triggers unused tail
 *               reclaim when pressure_i8 or batch cost >= 96.
 *   terminates: bounded by item_count * (KIRA_DXVK_SURF_TRACKER_CAP + payload SHA-1)
 *               plus newly chained slab count on rollback.
 *   effects:    mutates *chain, *tracker, and *out_report on full commit only;
 *               may reclaim unused physical tail pages via MADV_DONTNEED.
 */
static kira_dxvk_status_t kira_dxvk_cmd_chain_flush_batch(
    kira_dxvk_cmd_chain_t *chain,
    kira_dxvk_surface_state_tracker_t *tracker,
    const kira_dxvk_batch_item_t *items,
    uint32_t item_count,
    kira_dxvk_batch_flush_report_t *out_report) {
    if (out_report != NULL) {
        memset(out_report, 0, sizeof(*out_report));
    }
    if (chain == NULL || chain->tail == NULL || chain->tail->buf.ptr == NULL ||
        tracker == NULL || out_report == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (item_count > 0U && items == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (item_count == 0U) {
        out_report->pressure_i8 = chain->pressure_i8;
        return KIRA_DXVK_OK;
    }

    /* Phase 1: validate all items and verify pre_state_mask continuity fail-closed. */
    kira_dxvk_surface_state_tracker_t scratch = *tracker;
    for (uint32_t i = 0U; i < item_count; ++i) {
        const kira_dxvk_batch_item_t *it = &items[i];
        if (it->payload_bytes > 0U && it->payload == NULL) {
            return KIRA_DXVK_ERR_INVALID_ARG;
        }
        kira_dxvk_status_t st = dxvk_surface_validate_dims_and_masks(
            it->opcode, it->surface_id, it->pre_state_mask, it->post_state_mask,
            it->width_px, it->height_px, it->flags);
        if (st != KIRA_DXVK_OK) {
            return st;
        }
        uint32_t slot_idx = 0U;
        bool found = dxvk_surface_tracker_slot_find(&scratch, it->surface_id, &slot_idx);
        if (found) {
            if (scratch.slots[slot_idx].last_post_state_mask != it->pre_state_mask) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }
        } else {
            if (slot_idx >= KIRA_DXVK_SURF_TRACKER_CAP) {
                return KIRA_DXVK_ERR_TABLE_FULL;
            }
            scratch.slots[slot_idx].surface_id = it->surface_id;
            scratch.slots[slot_idx].occupied = 1U;
            scratch.count += 1U;
        }
        scratch.slots[slot_idx].last_post_state_mask = it->post_state_mask;
    }

    /* Phase 2: snapshot chain state, commit records, coalesce, compute proof digest. */
    kira_dxvk_cmd_slab_t *const saved_tail = chain->tail;
    const uint64_t saved_tail_used = saved_tail->used_bytes;
    const uint64_t saved_tail_recs = saved_tail->record_count;
    const uint64_t saved_slab_count = chain->slab_count;
    const uint64_t saved_total_cap = chain->total_capacity_bytes;
    const uint64_t saved_total_used = chain->total_used_bytes;
    const uint64_t saved_total_recs = chain->total_records;
    const uint64_t saved_next_seq = chain->next_seq_id;
    const int8_t saved_pressure = chain->pressure_i8;
    uint8_t saved_chain_hash[KIRA_DXVK_SHA1_DIGEST_SIZE];
    memcpy(saved_chain_hash, chain->chain_hash, sizeof(saved_chain_hash));

    kira_dxvk_sha1_ctx_t batch_ctx;
    sha1_ctx_init(&batch_ctx);
    kira_dxvk_status_t st = sha1_ctx_update(&batch_ctx, chain->chain_hash,
                                            KIRA_DXVK_SHA1_DIGEST_SIZE);
    if (st != KIRA_DXVK_OK) {
        return st;
    }
    uint8_t count_enc[4];
    write_u32_le(count_enc, item_count);
    st = sha1_ctx_update(&batch_ctx, count_enc, sizeof(count_enc));
    if (st != KIRA_DXVK_OK) {
        return st;
    }

    uint16_t prev_op = 0U;
    uint32_t prev_surf = 0U;
    uint32_t prev_post = 0U;
    bool has_prev = false;
    uint32_t groups = 0U;
    uint64_t total_payload = 0ULL;

    for (uint32_t i = 0U; i < item_count; ++i) {
        const kira_dxvk_batch_item_t *it = &items[i];
        kira_dxvk_cmd_record_t rec;
        st = kira_dxvk_cmd_chain_append(chain, it->opcode, it->surface_id,
                                        it->pre_state_mask, it->post_state_mask,
                                        it->width_px, it->height_px, it->flags,
                                        it->payload, it->payload_bytes, &rec);
        if (st != KIRA_DXVK_OK) {
            goto rollback;
        }

        if (!has_prev || !dxvk_cmd_ops_coalesceable(prev_op, prev_surf, prev_post,
                                                    it->opcode, it->surface_id,
                                                    it->pre_state_mask)) {
            groups += 1U;
        }
        prev_op = it->opcode;
        prev_surf = it->surface_id;
        prev_post = it->post_state_mask;
        has_prev = true;

        uint32_t slot_idx = 0U;
        if (dxvk_surface_tracker_slot_find(&scratch, it->surface_id, &slot_idx)) {
            scratch.slots[slot_idx].last_seq_id = rec.seq_id;
        }

        if ((uint64_t)it->payload_bytes <= UINT64_MAX - total_payload) {
            total_payload += (uint64_t)it->payload_bytes;
        } else {
            total_payload = UINT64_MAX;
        }

        uint8_t item_enc[28];
        write_u32_le(item_enc + 0U, groups);
        write_u64_le_l5(item_enc + 4U, rec.seq_id);
        write_u16_le(item_enc + 12U, rec.opcode);
        write_u16_le(item_enc + 14U, 0U);
        write_u32_le(item_enc + 16U, rec.surface_id);
        write_u32_le(item_enc + 20U, rec.pre_state_mask);
        write_u32_le(item_enc + 24U, rec.post_state_mask);

        st = sha1_ctx_update(&batch_ctx, item_enc, sizeof(item_enc));
        if (st != KIRA_DXVK_OK) {
            goto rollback;
        }
        st = sha1_ctx_update(&batch_ctx, rec.replay_hash, KIRA_DXVK_SHA1_DIGEST_SIZE);
        if (st != KIRA_DXVK_OK) {
            goto rollback;
        }
    }

    uint8_t digest[KIRA_DXVK_SHA1_DIGEST_SIZE];
    sha1_ctx_final(&batch_ctx, digest);

    uint32_t capped_payload = (total_payload > (uint64_t)UINT32_MAX)
                                  ? UINT32_MAX
                                  : (uint32_t)total_payload;
    int8_t cost_i8 = dxvk_cmd_translation_cost_i8(prev_op, capped_payload,
                                                  chain->tail->capacity_bytes,
                                                  chain->slab_count,
                                                  chain->pressure_i8);
    uint8_t reclaimed = 0U;
    if (chain->pressure_i8 >= 96 || cost_i8 >= 96) {
        dxvk_cmd_slab_reclaim_unused_tail(chain->tail);
        reclaimed = 1U;
    }

    scratch.coalesced_batches += 1U;
    scratch.committed_records += (uint64_t)item_count;
    scratch.last_batch_pressure_i8 = chain->pressure_i8;
    scratch.reclaim_triggered = reclaimed;
    memcpy(scratch.last_batch_digest, digest, sizeof(digest));
    *tracker = scratch;

    out_report->submitted_count = item_count;
    out_report->committed_count = item_count;
    out_report->coalesced_group_count = groups;
    out_report->batch_cost_i8 = cost_i8;
    out_report->pressure_i8 = chain->pressure_i8;
    out_report->reclaim_triggered = reclaimed;
    memcpy(out_report->batch_proof_digest, digest, sizeof(digest));
    return KIRA_DXVK_OK;

rollback:
    {
        kira_dxvk_cmd_slab_t *extra = saved_tail->next;
        saved_tail->next = NULL;
        while (extra != NULL) {
            kira_dxvk_cmd_slab_t *next = extra->next;
            kira_huge_buf_t node_buf = extra->node_buf;
            kira_huge_free(&extra->buf);
            kira_huge_free(&node_buf);
            extra = next;
        }
    }
    if (saved_tail->buf.ptr != NULL &&
        saved_tail->used_bytes > saved_tail_used &&
        saved_tail_used < saved_tail->capacity_bytes) {
        uint64_t zero_end = (saved_tail->used_bytes <= saved_tail->capacity_bytes)
                                ? saved_tail->used_bytes
                                : saved_tail->capacity_bytes;
        memset((uint8_t *)saved_tail->buf.ptr + saved_tail_used,
               0, (size_t)(zero_end - saved_tail_used));
    }
    saved_tail->used_bytes = saved_tail_used;
    saved_tail->record_count = saved_tail_recs;
    chain->tail = saved_tail;
    chain->slab_count = saved_slab_count;
    chain->total_capacity_bytes = saved_total_cap;
    chain->total_used_bytes = saved_total_used;
    chain->total_records = saved_total_recs;
    chain->next_seq_id = saved_next_seq;
    chain->pressure_i8 = saved_pressure;
    memcpy(chain->chain_hash, saved_chain_hash, sizeof(saved_chain_hash));
    memset(out_report, 0, sizeof(*out_report));
    return st;
}

/* ========================================================================== */
/* HugePage Surface State Table                                               */
/* ========================================================================== */

#define KIRA_DXVK_SURF_TABLE_INIT_CAP  65536ULL /* 65536 * 32 B = 2 MiB */
#define KIRA_DXVK_SURF_SLOT_OCCUPIED   (1U << 0)
#define KIRA_DXVK_SURF_SLOT_LOST       (1U << 1)

typedef struct {
    uint64_t last_seq_id;
    uint32_t surface_id;
    uint32_t last_post_mask;
    uint32_t sync_scope;
    uint32_t cpu_lock_count;
    uint16_t mip_begin;
    uint16_t mip_count;
    int8_t   hotness_i8; /* 0-float [0, 127] */
    uint8_t  flags;      /* KIRA_DXVK_SURF_SLOT_* */
    uint8_t  reserved[2];
} kira_dxvk_surf_slot_t;

_Static_assert(sizeof(kira_dxvk_surf_slot_t) == 32U,
               "kira_dxvk_surf_slot_t must be exactly 32 bytes");

typedef struct {
    kira_huge_buf_t        arena;
    kira_dxvk_surf_slot_t *slots;
    uint64_t               capacity;       /* power-of-two, >= 65536 */
    uint64_t               count;          /* occupied slots */
    uint64_t               grow_threshold; /* 75% load factor */
    uint64_t               committed_deltas;
    uint64_t               rehash_count;
} kira_dxvk_surf_table_t;

_Static_assert(sizeof(kira_dxvk_surf_table_t) <= 128U,
               "kira_dxvk_surf_table_t handle must be <= 128 bytes");
_Static_assert((KIRA_DXVK_SURF_TABLE_INIT_CAP & (KIRA_DXVK_SURF_TABLE_INIT_CAP - 1ULL)) == 0ULL,
               "KIRA_DXVK_SURF_TABLE_INIT_CAP must be a power of two");

typedef struct {
    uint64_t seq_id;
    uint32_t surface_id;
    uint32_t pre_state_mask;
    uint32_t post_state_mask;
    uint32_t sync_scope;
    uint16_t mip_begin;
    uint16_t mip_count;
    int8_t   hotness_i8;
    uint8_t  flags;
    uint8_t  reserved[2];
} kira_dxvk_surf_delta_t;

typedef struct {
    uint64_t              slot_idx;
    kira_dxvk_surf_slot_t prev_slot;
    uint8_t               was_occupied;
    uint8_t               reserved[7];
} kira_dxvk_surf_undo_t;

/*
 * Contract: dxvk_surf_slot_hash
 *   requires:   none.
 *   ensures:    returns deterministic 64-bit hash over (surface_id, mip_begin, mip_count).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t dxvk_surf_slot_hash(uint32_t surface_id,
                                    uint16_t mip_begin,
                                    uint16_t mip_count) {
    uint64_t k = ((uint64_t)surface_id << 32) |
                 ((uint64_t)mip_begin << 16) |
                 (uint64_t)mip_count;
    k = (k ^ (k >> 30)) * 0xBF58476D1CE4E5B9ULL;
    k = (k ^ (k >> 27)) * 0x94D049BB133111EBULL;
    return k ^ (k >> 31);
}

/*
 * Contract: dxvk_surf_table_find_slot
 *   requires:   tbl != NULL, tbl->slots != NULL, tbl->capacity is a power of two, out_idx != NULL.
 *   ensures:    linear-probes by (surface_id, mip_begin, mip_count); returns true with
 *               *out_idx at the matching occupied slot, or false with *out_idx at the
 *               first empty slot (or tbl->capacity if full).
 *   terminates: bounded by tbl->capacity iterations.
 *   effects:    writes *out_idx only.
 */
static bool dxvk_surf_table_find_slot(const kira_dxvk_surf_table_t *tbl,
                                      uint32_t surface_id,
                                      uint16_t mip_begin,
                                      uint16_t mip_count,
                                      uint64_t *out_idx) {
    const uint64_t mask = tbl->capacity - 1ULL;
    uint64_t idx = dxvk_surf_slot_hash(surface_id, mip_begin, mip_count) & mask;

    for (uint64_t probe = 0ULL; probe < tbl->capacity; ++probe) {
        const kira_dxvk_surf_slot_t *s = &tbl->slots[idx];
        if ((s->flags & KIRA_DXVK_SURF_SLOT_OCCUPIED) == 0U) {
            *out_idx = idx;
            return false;
        }
        if (s->surface_id == surface_id &&
            s->mip_begin == mip_begin &&
            s->mip_count == mip_count) {
            *out_idx = idx;
            return true;
        }
        idx = (idx + 1ULL) & mask;
    }

    *out_idx = tbl->capacity;
    return false;
}

/*
 * Contract: kira_dxvk_surf_table_destroy
 *   requires:   tbl may be NULL.
 *   ensures:    releases HugePage slot arena and zeroes *tbl.
 *   terminates: O(1).
 *   effects:    frees tbl->arena and mutates *tbl.
 */
static void kira_dxvk_surf_table_destroy(kira_dxvk_surf_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    kira_huge_free(&tbl->arena);
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_dxvk_surf_table_init
 *   requires:   tbl != NULL.
 *   ensures:    allocates a zero-initialized KIRA_HUGE_TIER_2M-backed power-of-two table
 *               with capacity >= KIRA_DXVK_SURF_TABLE_INIT_CAP (65536 slots = 2 MiB)
 *               and no fixed 256-slot or 4 MiB ceiling.
 *   terminates: bounded by 64 bit shifts for power-of-two rounding.
 *   effects:    allocates tbl->arena and initializes *tbl.
 */
static kira_dxvk_status_t kira_dxvk_surf_table_init(kira_dxvk_surf_table_t *tbl,
                                                    uint64_t min_capacity) {
    if (tbl == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(tbl, 0, sizeof(*tbl));

    uint64_t cap = KIRA_DXVK_SURF_TABLE_INIT_CAP;
    while (cap < min_capacity) {
        if (cap > (UINT64_MAX / 2ULL)) {
            return KIRA_DXVK_ERR_INVALID_VALUE;
        }
        cap <<= 1U;
    }
    if (cap > ((uint64_t)SIZE_MAX / (uint64_t)sizeof(kira_dxvk_surf_slot_t))) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const size_t bytes = (size_t)cap * sizeof(kira_dxvk_surf_slot_t);
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &tbl->arena) ||
        !kira_huge_truss_buf_valid(&tbl->arena, bytes)) {
        kira_huge_free(&tbl->arena);
        memset(tbl, 0, sizeof(*tbl));
        return KIRA_DXVK_ERR_IO;
    }

    tbl->slots = (kira_dxvk_surf_slot_t *)tbl->arena.ptr;
    tbl->capacity = cap;
    tbl->grow_threshold = (cap / 4ULL) * 3ULL;
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_surf_table_rehash
 *   requires:   tbl != NULL, tbl->slots != NULL, new_cap is a power of two > tbl->capacity.
 *   ensures:    allocates a new KIRA_HUGE_TIER_2M arena of new_cap slots, re-inserts all
 *               occupied entries, discards old physical pages via MADV_DONTNEED before
 *               freeing the old arena, and leaves *tbl unchanged on allocation failure.
 *   terminates: bounded by tbl->capacity * new_cap worst-case probe (O(count) expected).
 *   effects:    allocates new arena, advises/frees old arena, mutates *tbl on success.
 */
static kira_dxvk_status_t dxvk_surf_table_rehash(kira_dxvk_surf_table_t *tbl,
                                                 uint64_t new_cap) {
    if (tbl == NULL || tbl->slots == NULL || new_cap <= tbl->capacity ||
        (new_cap & (new_cap - 1ULL)) != 0ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (new_cap > ((uint64_t)SIZE_MAX / (uint64_t)sizeof(kira_dxvk_surf_slot_t))) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const size_t new_bytes = (size_t)new_cap * sizeof(kira_dxvk_surf_slot_t);
    kira_huge_buf_t new_arena;
    memset(&new_arena, 0, sizeof(new_arena));
    if (!kira_huge_alloc_tier(new_bytes, KIRA_HUGE_TIER_2M, true, &new_arena) ||
        !kira_huge_truss_buf_valid(&new_arena, new_bytes)) {
        kira_huge_free(&new_arena);
        return KIRA_DXVK_ERR_IO;
    }

    kira_dxvk_surf_slot_t *new_slots = (kira_dxvk_surf_slot_t *)new_arena.ptr;
    const uint64_t new_mask = new_cap - 1ULL;
    for (uint64_t i = 0ULL; i < tbl->capacity; ++i) {
        const kira_dxvk_surf_slot_t *src = &tbl->slots[i];
        if ((src->flags & KIRA_DXVK_SURF_SLOT_OCCUPIED) == 0U) {
            continue;
        }
        uint64_t dst_idx = dxvk_surf_slot_hash(src->surface_id,
                                               src->mip_begin,
                                               src->mip_count) & new_mask;
        for (uint64_t probe = 0ULL; probe < new_cap; ++probe) {
            if ((new_slots[dst_idx].flags & KIRA_DXVK_SURF_SLOT_OCCUPIED) == 0U) {
                new_slots[dst_idx] = *src;
                break;
            }
            dst_idx = (dst_idx + 1ULL) & new_mask;
        }
    }

    kira_huge_buf_t old_arena = tbl->arena;
    if (old_arena.ptr != NULL && old_arena.mapped_len > 0U) {
        (void)kira_huge_dontneed(old_arena.ptr, old_arena.mapped_len);
    }
    kira_huge_free(&old_arena);

    tbl->arena = new_arena;
    tbl->slots = new_slots;
    tbl->capacity = new_cap;
    tbl->grow_threshold = (new_cap / 4ULL) * 3ULL;
    tbl->rehash_count += 1ULL;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_surf_table_commit_delta
 *   requires:   tbl != NULL with initialized HugePage arena; deltas != NULL when
 *               delta_count > 0.
 *   ensures:    geometrically doubles capacity ahead of batch mutation when needed so
 *               no full-table stack copy is required and slot indices stay invariant;
 *               enforces fail-closed rejection on invalid key/hotness, cpu_lock_count > 0,
 *               lost-surface flag, and (surface_id, mip_begin, mip_count) pre_state_mask
 *               continuity mismatch. On any mid-batch error, rolls back exactly the
 *               mutated entries in reverse via an O(mutated_count) heap undo log, leaving
 *               all table slots, count, and committed_deltas unchanged.
 *   terminates: bounded by rehash (when triggered) plus delta_count probes and at most
 *               mutated_count undo steps on rollback.
 *   effects:    may geometrically grow tbl->arena (MADV_DONTNEED + free on old arena),
 *               temporarily allocates/frees an O(delta_count) undo log, and mutates *tbl
 *               on full commit only.
 */
static kira_dxvk_status_t kira_dxvk_surf_table_commit_delta(
    kira_dxvk_surf_table_t *tbl,
    const kira_dxvk_surf_delta_t *deltas,
    uint32_t delta_count) {
    if (tbl == NULL || tbl->slots == NULL || tbl->capacity == 0ULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (delta_count == 0U) {
        return KIRA_DXVK_OK;
    }
    if (deltas == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    if ((uint64_t)delta_count > UINT64_MAX - tbl->count) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    const uint64_t needed = tbl->count + (uint64_t)delta_count;
    if (needed > tbl->grow_threshold) {
        uint64_t new_cap = tbl->capacity;
        while ((new_cap / 4ULL) * 3ULL < needed) {
            if (new_cap > (UINT64_MAX / 2ULL)) {
                return KIRA_DXVK_ERR_INVALID_VALUE;
            }
            new_cap <<= 1U;
        }
        kira_dxvk_status_t gr = dxvk_surf_table_rehash(tbl, new_cap);
        if (gr != KIRA_DXVK_OK) {
            return gr;
        }
    }

    if (sizeof(kira_dxvk_surf_undo_t) > SIZE_MAX / (size_t)delta_count) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    const size_t undo_bytes = (size_t)delta_count * sizeof(kira_dxvk_surf_undo_t);
    kira_huge_buf_t undo_buf;
    memset(&undo_buf, 0, sizeof(undo_buf));
    if (!kira_huge_alloc_tier(undo_bytes, kira_huge_select_tier(undo_bytes), true, &undo_buf) ||
        !kira_huge_truss_buf_valid(&undo_buf, undo_bytes)) {
        kira_huge_free(&undo_buf);
        return KIRA_DXVK_ERR_IO;
    }
    kira_dxvk_surf_undo_t *undo = (kira_dxvk_surf_undo_t *)undo_buf.ptr;

    uint32_t mutated = 0U;
    kira_dxvk_status_t st = KIRA_DXVK_OK;

    for (uint32_t i = 0U; i < delta_count; ++i) {
        const kira_dxvk_surf_delta_t *d = &deltas[i];
        if (d->surface_id == 0U || d->mip_count == 0U ||
            d->hotness_i8 < 0 || d->post_state_mask == KIRA_DXVK_SURF_STATE_NONE) {
            st = KIRA_DXVK_ERR_INVALID_VALUE;
            goto rollback;
        }

        uint64_t slot_idx = 0ULL;
        const bool found = dxvk_surf_table_find_slot(
            tbl, d->surface_id, d->mip_begin, d->mip_count, &slot_idx);
        if (found) {
            const kira_dxvk_surf_slot_t *cur = &tbl->slots[slot_idx];
            if ((cur->flags & KIRA_DXVK_SURF_SLOT_LOST) != 0U ||
                cur->cpu_lock_count > 0U ||
                cur->last_post_mask != d->pre_state_mask) {
                st = KIRA_DXVK_ERR_INVALID_VALUE;
                goto rollback;
            }
        } else {
            if (slot_idx >= tbl->capacity) {
                st = KIRA_DXVK_ERR_TABLE_FULL;
                goto rollback;
            }
        }

        undo[mutated].slot_idx = slot_idx;
        undo[mutated].prev_slot = tbl->slots[slot_idx];
        undo[mutated].was_occupied = found ? 1U : 0U;
        mutated += 1U;

        if (!found) {
            tbl->count += 1ULL;
        }
        kira_dxvk_surf_slot_t *dst = &tbl->slots[slot_idx];
        dst->last_seq_id = d->seq_id;
        dst->surface_id = d->surface_id;
        dst->last_post_mask = d->post_state_mask;
        dst->sync_scope = d->sync_scope;
        dst->cpu_lock_count = 0U;
        dst->mip_begin = d->mip_begin;
        dst->mip_count = d->mip_count;
        dst->hotness_i8 = d->hotness_i8;
        dst->flags = (uint8_t)(KIRA_DXVK_SURF_SLOT_OCCUPIED |
                               (d->flags & KIRA_DXVK_SURF_SLOT_LOST));
    }

    tbl->committed_deltas += (uint64_t)delta_count;
    kira_huge_free(&undo_buf);
    return KIRA_DXVK_OK;

rollback:
    for (uint32_t j = mutated; j > 0U; --j) {
        const kira_dxvk_surf_undo_t *u = &undo[j - 1U];
        tbl->slots[u->slot_idx] = u->prev_slot;
        if (u->was_occupied == 0U) {
            tbl->count -= 1ULL;
        }
    }
    kira_huge_free(&undo_buf);
    return st;
}

/*
 * Contract: kira_dxvk_surf_table_selftest
 *   requires:   none.
 *   ensures:    verifies 2 MiB HugePage backing, > 256 surfaces without cap,
 *               cpu_lock_count > 0 rejection, lost-surface rejection,
 *               (surface_id, mip_begin, mip_count) subresource isolation, and
 *               O(mutated_count) undo-log rollback on mid-batch failure (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees a temporary 2 MiB HugePage table.
 */
static int kira_dxvk_surf_table_selftest(void) {
    int rc = 0;
    kira_dxvk_surf_table_t tbl;
    if (kira_dxvk_surf_table_init(&tbl, 0ULL) != KIRA_DXVK_OK) {
        return -301;
    }
    if (tbl.capacity != KIRA_DXVK_SURF_TABLE_INIT_CAP || tbl.slots == NULL) {
        rc = -302;
        goto cleanup;
    }

    /* 1. Commit 512 distinct surfaces (> legacy 256-slot cap). */
    for (uint32_t s = 1U; s <= 512U; ++s) {
        const kira_dxvk_surf_delta_t d = {
            (uint64_t)s, s,
            KIRA_DXVK_SURF_STATE_UNDEFINED,
            KIRA_DXVK_SURF_STATE_COPY_DST,
            1U, 0U, 1U, (int8_t)(s & 0x7FU), 0U, { 0U, 0U }
        };
        if (kira_dxvk_surf_table_commit_delta(&tbl, &d, 1U) != KIRA_DXVK_OK) {
            rc = -303;
            goto cleanup;
        }
    }
    if (tbl.count != 512ULL || tbl.committed_deltas != 512ULL) {
        rc = -304;
        goto cleanup;
    }

    /* 2. Subresource range isolation on same surface_id (mip 1..2 vs mip 0..1). */
    const kira_dxvk_surf_delta_t sub_d = {
        513ULL, 10U,
        KIRA_DXVK_SURF_STATE_UNDEFINED,
        KIRA_DXVK_SURF_STATE_SHADER_READ,
        2U, 1U, 2U, 40, 0U, { 0U, 0U }
    };
    if (kira_dxvk_surf_table_commit_delta(&tbl, &sub_d, 1U) != KIRA_DXVK_OK ||
        tbl.count != 513ULL) {
        rc = -305;
        goto cleanup;
    }
    uint64_t idx0 = 0ULL;
    uint64_t idx1 = 0ULL;
    if (!dxvk_surf_table_find_slot(&tbl, 10U, 0U, 1U, &idx0) ||
        !dxvk_surf_table_find_slot(&tbl, 10U, 1U, 2U, &idx1) ||
        tbl.slots[idx0].last_post_mask != KIRA_DXVK_SURF_STATE_COPY_DST ||
        tbl.slots[idx1].last_post_mask != KIRA_DXVK_SURF_STATE_SHADER_READ) {
        rc = -306;
        goto cleanup;
    }

    /* 3. CPU-lock busy rejection. */
    tbl.slots[idx0].cpu_lock_count = 1U;
    const kira_dxvk_surf_delta_t lock_d = {
        514ULL, 10U,
        KIRA_DXVK_SURF_STATE_COPY_DST,
        KIRA_DXVK_SURF_STATE_RENDER_TARGET,
        1U, 0U, 1U, 50, 0U, { 0U, 0U }
    };
    if (kira_dxvk_surf_table_commit_delta(&tbl, &lock_d, 1U) != KIRA_DXVK_ERR_INVALID_VALUE ||
        tbl.slots[idx0].last_post_mask != KIRA_DXVK_SURF_STATE_COPY_DST) {
        rc = -307;
        goto cleanup;
    }
    tbl.slots[idx0].cpu_lock_count = 0U;

    /* 4. Lost-surface rejection. */
    tbl.slots[idx1].flags |= KIRA_DXVK_SURF_SLOT_LOST;
    const kira_dxvk_surf_delta_t lost_d = {
        515ULL, 10U,
        KIRA_DXVK_SURF_STATE_SHADER_READ,
        KIRA_DXVK_SURF_STATE_COPY_SRC,
        2U, 1U, 2U, 60, 0U, { 0U, 0U }
    };
    if (kira_dxvk_surf_table_commit_delta(&tbl, &lost_d, 1U) != KIRA_DXVK_ERR_INVALID_VALUE ||
        tbl.slots[idx1].last_post_mask != KIRA_DXVK_SURF_STATE_SHADER_READ) {
        rc = -308;
        goto cleanup;
    }

    /* 5. Mid-batch O(mutated_count) undo rollback (valid new + valid update + failing lost). */
    const uint64_t saved_count = tbl.count;
    const uint64_t saved_committed = tbl.committed_deltas;
    const uint32_t saved_mask0 = tbl.slots[idx0].last_post_mask;
    const kira_dxvk_surf_delta_t rollback_batch[3] = {
        { 516ULL, 999U, KIRA_DXVK_SURF_STATE_UNDEFINED, KIRA_DXVK_SURF_STATE_COPY_DST,
          1U, 0U, 1U, 10, 0U, { 0U, 0U } },
        { 517ULL, 10U, KIRA_DXVK_SURF_STATE_COPY_DST, KIRA_DXVK_SURF_STATE_RENDER_TARGET,
          1U, 0U, 1U, 20, 0U, { 0U, 0U } },
        { 518ULL, 10U, KIRA_DXVK_SURF_STATE_SHADER_READ, KIRA_DXVK_SURF_STATE_COPY_SRC,
          2U, 1U, 2U, 30, 0U, { 0U, 0U } }
    };
    uint64_t idx999 = 0ULL;
    if (kira_dxvk_surf_table_commit_delta(&tbl, rollback_batch, 3U) != KIRA_DXVK_ERR_INVALID_VALUE ||
        tbl.count != saved_count ||
        tbl.committed_deltas != saved_committed ||
        tbl.slots[idx0].last_post_mask != saved_mask0 ||
        dxvk_surf_table_find_slot(&tbl, 999U, 0U, 1U, &idx999)) {
        rc = -309;
        goto cleanup;
    }

cleanup:
    kira_dxvk_surf_table_destroy(&tbl);
    return rc;
}

/*
 * Contract: kira_dxvk_cmd_chain_selftest
 *   requires:   none.
 *   ensures:    verifies chained 2 MiB HugePage arena allocation, 64 B record alignment,
 *               pre/post surface state mask and 4x4 DXT validation, automatic multi-slab
 *               chaining past 2 MiB (no 4 MiB cap), intact replay hash verification,
 *               fail-closed tamper detection, and surface state tracker batch coalescing
 *               with pre_state_mask mismatch rejection (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees chained HugePage test slabs and a HugePage-backed payload.
 */
static int kira_dxvk_cmd_chain_selftest(void) {
    int rc = 0;
    kira_dxvk_cmd_chain_t chain;
    memset(&chain, 0, sizeof(chain));
    kira_huge_buf_t big_payload_buf;
    memset(&big_payload_buf, 0, sizeof(big_payload_buf));
    uint8_t *big_payload = NULL;

    if (kira_dxvk_cmd_chain_init(&chain, KIRA_HUGEPAGE_SIZE) != KIRA_DXVK_OK) {
        return -201;
    }
    if (chain.slab_count != 1ULL || chain.total_capacity_bytes != (uint64_t)KIRA_HUGEPAGE_SIZE) {
        rc = -202;
        goto cleanup;
    }

    kira_dxvk_cmd_record_t rec;
    /* Reject handle 0, empty post mask, UNDEFINED post mask, conflicting write+read, bad DXT dims. */
    if (kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_BARRIER, 0U,
                                   KIRA_DXVK_SURF_STATE_UNDEFINED,
                                   KIRA_DXVK_SURF_STATE_RENDER_TARGET,
                                   64U, 64U, KIRA_DXVK_SURF_FMT_RAW,
                                   NULL, 0U, &rec) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_BARRIER, 1U,
                                   KIRA_DXVK_SURF_STATE_SHADER_READ,
                                   KIRA_DXVK_SURF_STATE_NONE,
                                   64U, 64U, KIRA_DXVK_SURF_FMT_RAW,
                                   NULL, 0U, &rec) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_BARRIER, 1U,
                                   KIRA_DXVK_SURF_STATE_SHADER_READ,
                                   KIRA_DXVK_SURF_STATE_UNDEFINED,
                                   64U, 64U, KIRA_DXVK_SURF_FMT_RAW,
                                   NULL, 0U, &rec) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_BARRIER, 1U,
                                   KIRA_DXVK_SURF_STATE_SHADER_READ,
                                   KIRA_DXVK_SURF_STATE_RENDER_TARGET | KIRA_DXVK_SURF_STATE_SHADER_READ,
                                   64U, 64U, KIRA_DXVK_SURF_FMT_RAW,
                                   NULL, 0U, &rec) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_SURFACE, 1U,
                                   KIRA_DXVK_SURF_STATE_UNDEFINED,
                                   KIRA_DXVK_SURF_STATE_COPY_DST,
                                   65U, 64U, KIRA_DXVK_SURF_FMT_BC_DXT,
                                   NULL, 0U, &rec) != KIRA_DXVK_ERR_INVALID_VALUE) {
        rc = -203;
        goto cleanup;
    }

    /* Payload > 1 MiB forces chaining across two 2 MiB HugePage slabs (no 4 MiB cap). */
    const uint32_t chunk_len = 1100U * 1024U;
    if (!kira_huge_alloc_tier((size_t)chunk_len, KIRA_HUGE_TIER_2M, true, &big_payload_buf) ||
        !kira_huge_truss_buf_valid(&big_payload_buf, (size_t)chunk_len)) {
        rc = -204;
        goto cleanup;
    }
    big_payload = (uint8_t *)big_payload_buf.ptr;
    big_payload[0] = 0x5AU;
    big_payload[chunk_len - 1U] = 0xA5U;

    kira_dxvk_cmd_record_t r1;
    kira_dxvk_cmd_record_t r2;
    if (kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_SURFACE, 42U,
                                   KIRA_DXVK_SURF_STATE_UNDEFINED,
                                   KIRA_DXVK_SURF_STATE_COPY_DST,
                                   256U, 256U, KIRA_DXVK_SURF_FMT_BC_DXT,
                                   big_payload, chunk_len, &r1) != KIRA_DXVK_OK ||
        kira_dxvk_cmd_chain_append(&chain, KIRA_DXVK_CMD_OP_DRAW, 42U,
                                   KIRA_DXVK_SURF_STATE_COPY_DST,
                                   KIRA_DXVK_SURF_STATE_RENDER_TARGET,
                                   256U, 256U, KIRA_DXVK_SURF_FMT_BC_DXT,
                                   big_payload, chunk_len, &r2) != KIRA_DXVK_OK) {
        rc = -205;
        goto cleanup;
    }

    if (chain.slab_count != 2ULL ||
        chain.total_capacity_bytes != (2ULL * (uint64_t)KIRA_HUGEPAGE_SIZE) ||
        (r1.record_stride & (KIRA_DXVK_CMD_RECORD_ALIGN - 1ULL)) != 0ULL ||
        (r2.record_stride & (KIRA_DXVK_CMD_RECORD_ALIGN - 1ULL)) != 0ULL ||
        r1.seq_id != 1ULL || r2.seq_id != 2ULL) {
        rc = -206;
        goto cleanup;
    }

    uint64_t verified = 0ULL;
    if (kira_dxvk_cmd_chain_verify_replay(&chain, r2.replay_hash, &verified) != KIRA_DXVK_OK ||
        verified != 2ULL) {
        rc = -207;
        goto cleanup;
    }

    /* Tamper single payload byte and confirm replay verifier fails closed. */
    uint8_t *first_payload = (uint8_t *)chain.head->buf.ptr + sizeof(kira_dxvk_cmd_record_t);
    first_payload[0] ^= 0x01U;
    if (kira_dxvk_cmd_chain_verify_replay(&chain, r2.replay_hash, &verified) != KIRA_DXVK_ERR_HASH_MISMATCH) {
        rc = -208;
        goto cleanup;
    }
    first_payload[0] ^= 0x01U;

    /* Confirm chain recovers cleanly when intact again. */
    if (kira_dxvk_cmd_chain_verify_replay(&chain, r2.replay_hash, &verified) != KIRA_DXVK_OK) {
        rc = -209;
        goto cleanup;
    }

    /* 0-float INT8 translation cost/anomaly guard checks. */
    int8_t c_low = dxvk_cmd_translation_cost_i8(KIRA_DXVK_CMD_OP_BARRIER, 0U,
                                                (uint64_t)KIRA_HUGEPAGE_SIZE, 1ULL, 0);
    int8_t c_high = dxvk_cmd_translation_cost_i8(KIRA_DXVK_CMD_OP_DRAW, chunk_len,
                                                 (uint64_t)KIRA_HUGEPAGE_SIZE, 2ULL,
                                                 chain.pressure_i8);
    if (c_low != 0 || c_high <= c_low ||
        dxvk_cmd_translation_cost_i8(0U, 0U, (uint64_t)KIRA_HUGEPAGE_SIZE, 1ULL, 0) != 127 ||
        dxvk_cmd_translation_cost_i8(KIRA_DXVK_CMD_OP_DRAW, 0U, 0ULL, 1ULL, 0) != 127 ||
        dxvk_cmd_translation_cost_i8(KIRA_DXVK_CMD_OP_DRAW, 0U, (uint64_t)KIRA_HUGEPAGE_SIZE, 0ULL, 0) != 127 ||
        dxvk_cmd_translation_cost_i8(KIRA_DXVK_CMD_OP_DRAW, 0U, (uint64_t)KIRA_HUGEPAGE_SIZE, 1ULL, -1) != 127) {
        rc = -210;
        goto cleanup;
    }

    /* Surface state tracker + coalescing batch flush selftest. */
    kira_dxvk_surface_state_tracker_t tracker;
    memset(&tracker, 0, sizeof(tracker));
    kira_dxvk_batch_flush_report_t report;
    const kira_dxvk_batch_item_t good_batch[3] = {
        { KIRA_DXVK_CMD_OP_BARRIER, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_UNDEFINED, KIRA_DXVK_SURF_STATE_COPY_DST,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U },
        { KIRA_DXVK_CMD_OP_COPY, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_COPY_DST, KIRA_DXVK_SURF_STATE_SHADER_READ,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U },
        { KIRA_DXVK_CMD_OP_COPY, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_SHADER_READ, KIRA_DXVK_SURF_STATE_RENDER_TARGET,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U }
    };
    if (kira_dxvk_cmd_chain_flush_batch(&chain, &tracker, good_batch, 3U, &report) != KIRA_DXVK_OK ||
        report.committed_count != 3U || report.coalesced_group_count != 1U ||
        tracker.committed_records != 3ULL || tracker.coalesced_batches != 1U ||
        tracker.count != 1U || report.batch_cost_i8 < 0) {
        rc = -211;
        goto cleanup;
    }
    const uint64_t recs_before_bad = chain.total_records;
    const kira_dxvk_batch_item_t bad_batch[1] = {
        { KIRA_DXVK_CMD_OP_DRAW, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_SHADER_READ, KIRA_DXVK_SURF_STATE_RENDER_TARGET,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U }
    };
    if (kira_dxvk_cmd_chain_flush_batch(&chain, &tracker, bad_batch, 1U, &report) != KIRA_DXVK_ERR_INVALID_VALUE ||
        chain.total_records != recs_before_bad || tracker.committed_records != 3ULL) {
        rc = -212;
        goto cleanup;
    }

    /* Verify Phase 2 mid-batch rollback leaves chain and tracker intact. */
    const uint64_t saved_seq = chain.next_seq_id;
    const uint64_t saved_used = chain.total_used_bytes;
    const uint64_t saved_slabs = chain.slab_count;
    uint8_t saved_hash[KIRA_DXVK_SHA1_DIGEST_SIZE];
    memcpy(saved_hash, chain.chain_hash, sizeof(saved_hash));
    const kira_dxvk_batch_item_t partial_fail_batch[2] = {
        { KIRA_DXVK_CMD_OP_BARRIER, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_RENDER_TARGET, KIRA_DXVK_SURF_STATE_COPY_SRC,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U },
        { KIRA_DXVK_CMD_OP_COPY, 64U, 64U, 0U, 99U,
          KIRA_DXVK_SURF_STATE_COPY_SRC, KIRA_DXVK_SURF_STATE_PRESENT,
          KIRA_DXVK_SURF_FMT_RAW, NULL, 0U }
    };
    chain.next_seq_id = UINT64_MAX - 1ULL;
    if (kira_dxvk_cmd_chain_flush_batch(&chain, &tracker, partial_fail_batch, 2U, &report) != KIRA_DXVK_ERR_INVALID_VALUE ||
        chain.total_records != recs_before_bad ||
        chain.total_used_bytes != saved_used ||
        chain.slab_count != saved_slabs ||
        chain.next_seq_id != UINT64_MAX - 1ULL ||
        !ct_equal_20(chain.chain_hash, saved_hash) ||
        tracker.committed_records != 3ULL ||
        report.committed_count != 0U) {
        chain.next_seq_id = saved_seq;
        rc = -213;
        goto cleanup;
    }
    chain.next_seq_id = saved_seq;
    if (kira_dxvk_cmd_chain_verify_replay(&chain, saved_hash, &verified) != KIRA_DXVK_OK ||
        verified != recs_before_bad) {
        rc = -214;
        goto cleanup;
    }

    rc = kira_dxvk_surf_table_selftest();

cleanup:
    kira_huge_free(&big_payload_buf);
    kira_dxvk_cmd_chain_destroy(&chain);
    return rc;
}

/* ========================================================================== */
/* Lock-Free Shared-Section GDI/DXVK IPC Ring (KIPC / KIPR)                 */
/* ========================================================================== */

#define KIRA_DXVK_IPC_HEADER_MAGIC   0x4350494BU /* "KIPC" LE */
#define KIRA_DXVK_IPC_PACKET_MAGIC   0x5250494BU /* "KIPR" LE */
#define KIRA_DXVK_IPC_VERSION        1U
#define KIRA_DXVK_IPC_HEADER_SIZE    128U
#define KIRA_DXVK_IPC_PACKET_SIZE    64U
#define KIRA_DXVK_IPC_DIGEST_SIZE    32U
#define KIRA_DXVK_IPC_TAG_SIZE       16U
#define KIRA_DXVK_IPC_MAX_INLINE     16U

#define KIRA_DXVK_IPC_FLAG_OOB_PTR   (1U << 0)
#define KIRA_DXVK_IPC_FLAG_CHAINED   (1U << 1)
#define KIRA_DXVK_IPC_FLAG_BARRIER   (1U << 2)
#define KIRA_DXVK_IPC_FLAG_RETIRED   (1U << 3)
#define KIRA_DXVK_IPC_FLAG_VALID_MASK \
    (KIRA_DXVK_IPC_FLAG_OOB_PTR | KIRA_DXVK_IPC_FLAG_CHAINED | \
     KIRA_DXVK_IPC_FLAG_BARRIER | KIRA_DXVK_IPC_FLAG_RETIRED)

typedef struct {
    uint32_t          magic;
    uint16_t          version;
    uint16_t          packet_size;
    uint64_t          ring_bytes;
    uint64_t          oob_bytes;
    uint64_t          capacity_packets;
    _Atomic uint64_t  producer_off;
    _Atomic uint64_t  producer_fence;
    _Atomic uint64_t  consumer_off;
    _Atomic uint64_t  consumer_fence;
    uint8_t           chain_sha256[KIRA_DXVK_IPC_DIGEST_SIZE];
    uint64_t          reclaimed_bytes;
    uint64_t          last_reclaimed_off;
    int8_t            pressure_i8;
    uint8_t           flags;
    uint8_t           reserved[14];
} kira_dxvk_ipc_header_t;

typedef struct {
    uint32_t magic;
    uint16_t opcode;
    uint16_t flags;
    uint64_t seq_fence;
    uint64_t payload_off;
    uint32_t payload_len;
    uint32_t surface_handle;
    uint8_t  inline_data[KIRA_DXVK_IPC_MAX_INLINE];
    uint8_t  digest_sha256[KIRA_DXVK_IPC_TAG_SIZE];
} kira_dxvk_ipc_packet_t;

typedef struct {
    kira_huge_buf_t          section_buf;
    kira_dxvk_ipc_header_t  *hdr;
    kira_dxvk_ipc_packet_t  *packets;
    uint8_t                 *oob_base;
    uint64_t                 ring_bytes;
    uint64_t                 oob_bytes;
    uint64_t                 capacity_packets;
    uint64_t                 next_fence;
    uint8_t                  producer_chain_sha256[KIRA_DXVK_IPC_DIGEST_SIZE];
    uint8_t                  consumer_chain_sha256[KIRA_DXVK_IPC_DIGEST_SIZE];
    uint32_t                 page_bytes;
    uint32_t                 initialized;
} kira_dxvk_ipc_ring_t;

_Static_assert(sizeof(kira_dxvk_ipc_header_t) == 128U, "KIPC header must be 128 bytes");
_Static_assert(sizeof(kira_dxvk_ipc_packet_t) == 64U, "KIPR packet must be 64 bytes");
_Static_assert(sizeof(kira_dxvk_ipc_ring_t) < 65536U, "kira_dxvk_ipc_ring_t exceeds 64 KiB stack guard");

/*
 * Contract: dxvk_rotr32
 *   requires:   none.
 *   ensures:    returns 32-bit right rotation of x by (n & 31) bits.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t dxvk_rotr32(uint32_t x, unsigned int n) {
    unsigned int shift = n & 31U;
    return (shift == 0U) ? x : ((x >> shift) | (x << (32U - shift)));
}

/*
 * Contract: dxvk_write_u64_le
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    encodes v in little-endian order into p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void dxvk_write_u64_le(uint8_t *p, uint64_t v) {
    for (size_t i = 0U; i < 8U; ++i) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

/*
 * Contract: dxvk_ct_equal_16
 *   requires:   a != NULL and b != NULL (16 bytes each).
 *   ensures:    constant-time equality returning true iff a[0..15] == b[0..15].
 *   terminates: bounded by 16 iterations.
 *   effects:    none (pure).
 */
static bool dxvk_ct_equal_16(const uint8_t a[KIRA_DXVK_IPC_TAG_SIZE],
                             const uint8_t b[KIRA_DXVK_IPC_TAG_SIZE]) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < KIRA_DXVK_IPC_TAG_SIZE; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_len;
} dxvk_sha256_ctx_t;

/*
 * Contract: dxvk_sha256_process_block
 *   requires:   state != NULL (8 words) and block != NULL (64 bytes).
 *   ensures:    executes one FIPS 180-4 SHA-256 compression on state.
 *   terminates: bounded by 64 rounds.
 *   effects:    mutates state[0..7].
 */
static void dxvk_sha256_process_block(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U,
        0x3956C25BU, 0x59F111F1U, 0x923F82A4U, 0xAB1C5ED5U,
        0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U,
        0x72BE5D74U, 0x80DEB1FEU, 0x9BDC06A7U, 0xC19BF174U,
        0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU,
        0x2DE92C6FU, 0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU,
        0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
        0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U,
        0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU, 0x53380D13U,
        0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U,
        0xA2BFE8A1U, 0xA81A664BU, 0xC24B8B70U, 0xC76C51A3U,
        0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U,
        0x19A4C116U, 0x1E376C08U, 0x2748774CU, 0x34B0BCB5U,
        0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
        0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U,
        0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U, 0xC67178F2U
    };
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = read_u32_be(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = dxvk_rotr32(w[i - 15U], 7U) ^ dxvk_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = dxvk_rotr32(w[i - 2U], 17U) ^ dxvk_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10);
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

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1 = dxvk_rotr32(e, 6U) ^ dxvk_rotr32(e, 11U) ^ dxvk_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = dxvk_rotr32(a, 2U) ^ dxvk_rotr32(a, 13U) ^ dxvk_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

/*
 * Contract: dxvk_sha256_init
 *   requires:   ctx may be NULL (no-op).
 *   ensures:    initializes SHA-256 IV state, total_bytes = 0, and block_len = 0.
 *   terminates: O(1).
 *   effects:    mutates *ctx when non-NULL.
 */
static void dxvk_sha256_init(dxvk_sha256_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->state[0] = 0x6A09E667U;
    ctx->state[1] = 0xBB67AE85U;
    ctx->state[2] = 0x3C6EF372U;
    ctx->state[3] = 0xA54FF53AU;
    ctx->state[4] = 0x510E527FU;
    ctx->state[5] = 0x9B05688CU;
    ctx->state[6] = 0x1F83D9ABU;
    ctx->state[7] = 0x5BE0CD19U;
    ctx->total_bytes = 0ULL;
    ctx->block_len = 0U;
}

/*
 * Contract: dxvk_sha256_update
 *   requires:   ctx != NULL when updating; data != NULL when len > 0; ctx->block_len < 64.
 *   ensures:    absorbs data[0..len) into the running SHA-256 state, maintains block_len < 64,
 *               and fails closed (no mutation) if total_bytes + len would exceed UINT64_MAX / 8.
 *   terminates: bounded by len / 64 iterations.
 *   effects:    mutates *ctx.
 */
static void dxvk_sha256_update(dxvk_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || len == 0U || data == NULL || ctx->block_len >= 64U) {
        return;
    }
    if (ctx->total_bytes > (UINT64_MAX / 8ULL) ||
        (uint64_t)len > (UINT64_MAX / 8ULL) - ctx->total_bytes) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;
    size_t offset = 0U;
    if (ctx->block_len > 0U) {
        size_t need = 64U - ctx->block_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == 64U) {
            dxvk_sha256_process_block(ctx->state, ctx->block);
            ctx->block_len = 0U;
        }
    }
    while (len - offset >= 64U) {
        dxvk_sha256_process_block(ctx->state, data + offset);
        offset += 64U;
    }
    size_t rem = len - offset;
    if (rem > 0U) {
        memcpy(ctx->block, data + offset, rem);
        ctx->block_len = rem;
    }
}

/*
 * Contract: dxvk_sha256_final
 *   requires:   ctx != NULL && out_hash != NULL; ctx->block_len < 64.
 *   ensures:    pads final block safely within tail[128] and writes 32-byte big-endian digest to out_hash.
 *   terminates: O(1) (at most 2 compression blocks).
 *   effects:    mutates *ctx and out_hash[0..KIRA_DXVK_IPC_DIGEST_SIZE).
 */
static void dxvk_sha256_final(dxvk_sha256_ctx_t *ctx,
                              uint8_t out_hash[KIRA_DXVK_IPC_DIGEST_SIZE]) {
    if (ctx == NULL || out_hash == NULL) {
        return;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = (ctx->block_len < 64U) ? ctx->block_len : 0U;
    if (rem > 0U) {
        memcpy(tail, ctx->block, rem);
    }
    tail[rem] = 0x80U;
    size_t pad_blocks = (rem + 1U + 8U <= 64U) ? 1U : 2U;
    size_t total_tail = pad_blocks * 64U;
    uint64_t bit_len = ctx->total_bytes * 8ULL;
    write_u32_be(tail + total_tail - 8U, (uint32_t)(bit_len >> 32));
    write_u32_be(tail + total_tail - 4U, (uint32_t)(bit_len & 0xFFFFFFFFULL));
    dxvk_sha256_process_block(ctx->state, tail);
    if (pad_blocks == 2U) {
        dxvk_sha256_process_block(ctx->state, tail + 64U);
    }
    for (size_t i = 0U; i < 8U; ++i) {
        write_u32_be(out_hash + (i * 4U), ctx->state[i]);
    }
}

/*
 * Contract: dxvk_ipc_pressure_i8
 *   requires:   none.
 *   ensures:    returns 0-float INT8 Q7 ring occupancy guard in [0, 127];
 *               fails closed to 127 when ring_bytes == 0 or used_bytes > ring_bytes.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t dxvk_ipc_pressure_i8(uint64_t used_bytes, uint64_t ring_bytes) {
    if (ring_bytes == 0ULL || used_bytes > ring_bytes) {
        return (int8_t)127;
    }
    uint64_t q = (used_bytes <= (UINT64_MAX / 127ULL))
                     ? ((used_bytes * 127ULL) / ring_bytes)
                     : ((used_bytes / (ring_bytes / 127ULL + 1ULL)));
    if (q > 127ULL) {
        return (int8_t)127;
    }
    return (int8_t)q;
}

/*
 * Contract: dxvk_ipc_validate_oob_ptr
 *   requires:   ring != NULL and initialized.
 *   ensures:    fails closed on unknown flags, OOB_PTR without backing region,
 *               overflowing or out-of-range [payload_off, payload_off + payload_len),
 *               or inline payload_len > KIRA_DXVK_IPC_MAX_INLINE / non-zero payload_off.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool dxvk_ipc_validate_oob_ptr(const kira_dxvk_ipc_ring_t *ring,
                                      uint16_t flags,
                                      uint64_t payload_off,
                                      uint32_t payload_len) {
    if (ring == NULL || ring->initialized == 0U) {
        return false;
    }
    if ((flags & (uint16_t)(~KIRA_DXVK_IPC_FLAG_VALID_MASK)) != 0U) {
        return false;
    }
    if ((flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) != 0U) {
        if (ring->oob_base == NULL || ring->oob_bytes == 0ULL || payload_len == 0U) {
            return false;
        }
        if (payload_off > ring->oob_bytes) {
            return false;
        }
        if ((uint64_t)payload_len > ring->oob_bytes - payload_off) {
            return false;
        }
        return true;
    }
    return (payload_off == 0ULL) && (payload_len <= KIRA_DXVK_IPC_MAX_INLINE);
}

/*
 * Contract: dxvk_ipc_chain_step_sha256
 *   requires:   prev_digest != NULL (32 B), pkt != NULL, out_digest != NULL (32 B).
 *               When OOB_PTR flag is set, oob_ptr != NULL with pkt->payload_len readable bytes.
 *   ensures:    computes SHA-256(prev_digest || packet_header_and_inline || optional_oob_payload)
 *               into out_digest without using SHA-1.
 *   terminates: bounded by 48 + payload_len bytes hashed.
 *   effects:    writes out_digest[0..31] only.
 */
static void dxvk_ipc_chain_step_sha256(const uint8_t prev_digest[KIRA_DXVK_IPC_DIGEST_SIZE],
                                       const kira_dxvk_ipc_packet_t *pkt,
                                       const uint8_t *oob_ptr,
                                       uint8_t out_digest[KIRA_DXVK_IPC_DIGEST_SIZE]) {
    uint8_t wire[48];
    write_u32_le(wire + 0U, pkt->magic);
    write_u16_le(wire + 4U, pkt->opcode);
    write_u16_le(wire + 6U, pkt->flags);
    dxvk_write_u64_le(wire + 8U, pkt->seq_fence);
    dxvk_write_u64_le(wire + 16U, pkt->payload_off);
    write_u32_le(wire + 24U, pkt->payload_len);
    write_u32_le(wire + 28U, pkt->surface_handle);
    memcpy(wire + 32U, pkt->inline_data, KIRA_DXVK_IPC_MAX_INLINE);

    dxvk_sha256_ctx_t ctx;
    dxvk_sha256_init(&ctx);
    dxvk_sha256_update(&ctx, prev_digest, KIRA_DXVK_IPC_DIGEST_SIZE);
    dxvk_sha256_update(&ctx, wire, sizeof(wire));
    if ((pkt->flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) != 0U && oob_ptr != NULL && pkt->payload_len > 0U) {
        dxvk_sha256_update(&ctx, oob_ptr, (size_t)pkt->payload_len);
    }
    dxvk_sha256_final(&ctx, out_digest);
}

/*
 * Contract: kira_dxvk_ipc_ring_init
 *   requires:   ring != NULL, ring_bytes >= 64 and multiple of 64 (no 4 MiB cap).
 *   ensures:    allocates HugePage-backed shared section (128 B KIPC header + ring_bytes +
 *               optional oob_bytes), zeroes state, and initializes release-ordered atomics.
 *   terminates: O(1) allocation + header initialization.
 *   effects:    allocates ring->section_buf; writes *ring.
 */
static kira_dxvk_status_t kira_dxvk_ipc_ring_init(kira_dxvk_ipc_ring_t *ring,
                                                  uint64_t ring_bytes,
                                                  uint64_t oob_bytes) {
    if (ring == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(ring, 0, sizeof(*ring));
    if (ring_bytes < (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        (ring_bytes & ((uint64_t)KIRA_DXVK_IPC_PACKET_SIZE - 1ULL)) != 0ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    long psize = sysconf(_SC_PAGESIZE);
    uint32_t page_bytes = (psize > 0) ? (uint32_t)psize : 4096U;
    uint64_t hdr_stride = (uint64_t)page_bytes;
    if (hdr_stride < (uint64_t)KIRA_DXVK_IPC_HEADER_SIZE) {
        hdr_stride = (uint64_t)KIRA_DXVK_IPC_HEADER_SIZE;
    }

    if (ring_bytes > UINT64_MAX - hdr_stride ||
        oob_bytes > UINT64_MAX - (hdr_stride + ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint64_t total_u64 = hdr_stride + ring_bytes + oob_bytes;
    if (total_u64 > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    size_t total_bytes = (size_t)total_u64;
    kira_huge_tier_t tier = (total_bytes >= KIRA_HUGEPAGE_SIZE)
                                ? KIRA_HUGE_TIER_2M
                                : kira_huge_select_tier(total_bytes);
    if (!kira_huge_alloc_tier(total_bytes, tier, true, &ring->section_buf) ||
        !kira_huge_truss_buf_valid(&ring->section_buf, total_bytes)) {
        kira_huge_free(&ring->section_buf);
        memset(ring, 0, sizeof(*ring));
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint8_t *base = (uint8_t *)ring->section_buf.ptr;
    ring->hdr = (kira_dxvk_ipc_header_t *)base;
    ring->packets = (kira_dxvk_ipc_packet_t *)(base + (size_t)hdr_stride);
    ring->oob_base = (oob_bytes > 0ULL)
                         ? (base + (size_t)hdr_stride + (size_t)ring_bytes)
                         : NULL;
    ring->ring_bytes = ring_bytes;
    ring->oob_bytes = oob_bytes;
    ring->capacity_packets = ring_bytes / (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE;
    ring->next_fence = 1ULL;
    ring->page_bytes = page_bytes;

    ring->hdr->magic = KIRA_DXVK_IPC_HEADER_MAGIC;
    ring->hdr->version = KIRA_DXVK_IPC_VERSION;
    ring->hdr->packet_size = KIRA_DXVK_IPC_PACKET_SIZE;
    ring->hdr->ring_bytes = ring_bytes;
    ring->hdr->oob_bytes = oob_bytes;
    ring->hdr->capacity_packets = ring->capacity_packets;
    atomic_store_explicit(&ring->hdr->producer_off, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->hdr->producer_fence, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->hdr->consumer_off, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->hdr->consumer_fence, 0ULL, memory_order_release);
    ring->hdr->reclaimed_bytes = 0ULL;
    ring->hdr->last_reclaimed_off = 0ULL;
    ring->hdr->pressure_i8 = 0;
    ring->hdr->flags = 0U;
    ring->initialized = 1U;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_ipc_ring_destroy
 *   requires:   ring may be NULL or initialized.
 *   ensures:    releases HugePage section memory and zeroes *ring.
 *   terminates: O(1).
 *   effects:    frees ring->section_buf.
 */
static void kira_dxvk_ipc_ring_destroy(kira_dxvk_ipc_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->section_buf);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_dxvk_ipc_ring_publish
 *   requires:   ring != NULL and initialized; opcode != 0.
 *   ensures:    validates OOB_PTR bounds fail-closed, checks lock-free SPSC free space
 *               via consumer_off acquire, writes 64 B KIPR packet with SHA-256 chain tag,
 *               and publishes producer_off/producer_fence with release ordering.
 *   terminates: O(1) + SHA-256 over packet (+ optional OOB payload).
 *   effects:    mutates ring packet slot, header digest/pressure, and release atomics.
 */
static kira_dxvk_status_t kira_dxvk_ipc_ring_publish(kira_dxvk_ipc_ring_t *ring,
                                                     uint16_t opcode,
                                                     uint16_t flags,
                                                     uint32_t surface_handle,
                                                     uint64_t payload_off,
                                                     uint32_t payload_len,
                                                     const uint8_t *inline_data,
                                                     uint64_t *out_fence) {
    if (out_fence != NULL) {
        *out_fence = 0ULL;
    }
    if (ring == NULL || ring->initialized == 0U || ring->hdr == NULL || opcode == 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (ring->hdr->magic != KIRA_DXVK_IPC_HEADER_MAGIC ||
        ring->hdr->version != KIRA_DXVK_IPC_VERSION ||
        ring->hdr->packet_size != KIRA_DXVK_IPC_PACKET_SIZE) {
        return KIRA_DXVK_ERR_BAD_MAGIC;
    }
    if (ring->capacity_packets == 0ULL ||
        ring->ring_bytes < (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        ring->ring_bytes > (uint64_t)SIZE_MAX ||
        ring->hdr->capacity_packets != ring->capacity_packets ||
        ring->hdr->ring_bytes != ring->ring_bytes ||
        !kira_huge_truss_buf_valid(&ring->section_buf, (size_t)ring->ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint16_t effective_flags = (uint16_t)(flags | KIRA_DXVK_IPC_FLAG_CHAINED);
    if (!dxvk_ipc_validate_oob_ptr(ring, effective_flags, payload_off, payload_len)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if ((effective_flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) == 0U &&
        payload_len > 0U && inline_data == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }

    uint64_t cons_off = atomic_load_explicit(&ring->hdr->consumer_off, memory_order_acquire);
    uint64_t prod_off = atomic_load_explicit(&ring->hdr->producer_off, memory_order_relaxed);
    if ((prod_off & ((uint64_t)KIRA_DXVK_IPC_PACKET_SIZE - 1ULL)) != 0ULL ||
        (cons_off & ((uint64_t)KIRA_DXVK_IPC_PACKET_SIZE - 1ULL)) != 0ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (prod_off < cons_off || (prod_off - cons_off) >= ring->ring_bytes) {
        return KIRA_DXVK_ERR_TABLE_FULL;
    }
    if (prod_off > UINT64_MAX - (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        ring->next_fence == UINT64_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t slot_idx = (prod_off / (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE) % ring->capacity_packets;
    kira_dxvk_ipc_packet_t *pkt = &ring->packets[slot_idx];
    memset(pkt, 0, sizeof(*pkt));
    uint64_t fence = ring->next_fence;
    pkt->magic = KIRA_DXVK_IPC_PACKET_MAGIC;
    pkt->opcode = opcode;
    pkt->flags = effective_flags;
    pkt->seq_fence = fence;
    pkt->payload_off = payload_off;
    pkt->payload_len = payload_len;
    pkt->surface_handle = surface_handle;
    if ((effective_flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) == 0U && payload_len > 0U) {
        memcpy(pkt->inline_data, inline_data, (size_t)payload_len);
    }

    const uint8_t *oob_ptr = ((effective_flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) != 0U)
                                 ? (ring->oob_base + (size_t)payload_off)
                                 : NULL;
    uint8_t next_digest[KIRA_DXVK_IPC_DIGEST_SIZE];
    dxvk_ipc_chain_step_sha256(ring->producer_chain_sha256, pkt, oob_ptr, next_digest);
    memcpy(pkt->digest_sha256, next_digest, KIRA_DXVK_IPC_TAG_SIZE);
    memcpy(ring->producer_chain_sha256, next_digest, KIRA_DXVK_IPC_DIGEST_SIZE);
    memcpy(ring->hdr->chain_sha256, next_digest, KIRA_DXVK_IPC_DIGEST_SIZE);

    uint64_t new_prod_off = prod_off + (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE;
    ring->hdr->pressure_i8 = dxvk_ipc_pressure_i8(new_prod_off - cons_off, ring->ring_bytes);
    ring->next_fence = fence + 1ULL;

    atomic_store_explicit(&ring->hdr->producer_off, new_prod_off, memory_order_release);
    atomic_store_explicit(&ring->hdr->producer_fence, fence, memory_order_release);
    if (out_fence != NULL) {
        *out_fence = fence;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_ipc_ring_consume
 *   requires:   ring != NULL and initialized; out_pkt != NULL.
 *   ensures:    acquires producer_off/producer_fence, validates KIPC header invariants,
 *               HugePage section bounds, offset alignment, KIPR magic, OOB_PTR bounds,
 *               fence ordering, and SHA-256 chain tag (fail-closed on tamper), then advances
 *               consumer_off/consumer_fence with release ordering.
 *   terminates: O(1) + SHA-256 over packet (+ optional OOB payload).
 *   effects:    mutates consumer_chain_sha256, consumer_off/consumer_fence, and *out_pkt.
 */
static kira_dxvk_status_t kira_dxvk_ipc_ring_consume(kira_dxvk_ipc_ring_t *ring,
                                                     kira_dxvk_ipc_packet_t *out_pkt,
                                                     uint8_t out_chain_sha256[KIRA_DXVK_IPC_DIGEST_SIZE]) {
    if (out_pkt != NULL) {
        memset(out_pkt, 0, sizeof(*out_pkt));
    }
    if (ring == NULL || ring->initialized == 0U || ring->hdr == NULL || out_pkt == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (ring->hdr->magic != KIRA_DXVK_IPC_HEADER_MAGIC ||
        ring->hdr->version != KIRA_DXVK_IPC_VERSION ||
        ring->hdr->packet_size != KIRA_DXVK_IPC_PACKET_SIZE) {
        return KIRA_DXVK_ERR_BAD_MAGIC;
    }
    if (ring->capacity_packets == 0ULL ||
        ring->ring_bytes < (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        ring->ring_bytes > (uint64_t)SIZE_MAX ||
        ring->hdr->capacity_packets != ring->capacity_packets ||
        ring->hdr->ring_bytes != ring->ring_bytes ||
        !kira_huge_truss_buf_valid(&ring->section_buf, (size_t)ring->ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint64_t prod_fence = atomic_load_explicit(&ring->hdr->producer_fence, memory_order_acquire);
    uint64_t prod_off = atomic_load_explicit(&ring->hdr->producer_off, memory_order_acquire);
    uint64_t cons_off = atomic_load_explicit(&ring->hdr->consumer_off, memory_order_relaxed);
    if (cons_off >= prod_off) {
        return KIRA_DXVK_ERR_TRUNCATED;
    }
    if ((cons_off & ((uint64_t)KIRA_DXVK_IPC_PACKET_SIZE - 1ULL)) != 0ULL ||
        (prod_off & ((uint64_t)KIRA_DXVK_IPC_PACKET_SIZE - 1ULL)) != 0ULL ||
        cons_off > UINT64_MAX - (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        (prod_off - cons_off) > ring->ring_bytes) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t slot_idx = (cons_off / (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE) % ring->capacity_packets;
    const kira_dxvk_ipc_packet_t *pkt = &ring->packets[slot_idx];
    if (pkt->magic != KIRA_DXVK_IPC_PACKET_MAGIC) {
        return KIRA_DXVK_ERR_BAD_MAGIC;
    }
    if (pkt->seq_fence == 0ULL || pkt->seq_fence > prod_fence) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (!dxvk_ipc_validate_oob_ptr(ring, pkt->flags, pkt->payload_off, pkt->payload_len)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    const uint8_t *oob_ptr = ((pkt->flags & KIRA_DXVK_IPC_FLAG_OOB_PTR) != 0U)
                                 ? (ring->oob_base + (size_t)pkt->payload_off)
                                 : NULL;
    uint8_t expected_digest[KIRA_DXVK_IPC_DIGEST_SIZE];
    dxvk_ipc_chain_step_sha256(ring->consumer_chain_sha256, pkt, oob_ptr, expected_digest);
    if (!dxvk_ct_equal_16(pkt->digest_sha256, expected_digest)) {
        return KIRA_DXVK_ERR_HASH_MISMATCH;
    }

    *out_pkt = *pkt;
    memcpy(ring->consumer_chain_sha256, expected_digest, KIRA_DXVK_IPC_DIGEST_SIZE);
    if (out_chain_sha256 != NULL) {
        memcpy(out_chain_sha256, expected_digest, KIRA_DXVK_IPC_DIGEST_SIZE);
    }

    uint64_t new_cons_off = cons_off + (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE;
    ring->hdr->pressure_i8 = dxvk_ipc_pressure_i8(prod_off - new_cons_off, ring->ring_bytes);
    atomic_store_explicit(&ring->hdr->consumer_off, new_cons_off, memory_order_release);
    atomic_store_explicit(&ring->hdr->consumer_fence, pkt->seq_fence, memory_order_release);
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_ipc_ring_retire_and_reclaim
 *   requires:   ring != NULL and initialized; retire_fence > 0.
 *   ensures:    validates KIPC header invariants, HugePage section bounds, and
 *               last_reclaimed_off <= ring_bytes; fails closed when retire_fence > consumer_fence
 *               (never reclaims unconsumed or in-flight pages). Reclaims only full page-aligned
 *               retired ring bytes strictly behind consumer_off via kira_huge_dontneed.
 *   terminates: O(1).
 *   effects:    may release retired physical pages and update reclaimed_bytes / last_reclaimed_off.
 */
static kira_dxvk_status_t kira_dxvk_ipc_ring_retire_and_reclaim(kira_dxvk_ipc_ring_t *ring,
                                                                uint64_t retire_fence,
                                                                uint64_t *out_reclaimed_bytes) {
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = 0ULL;
    }
    if (ring == NULL || ring->initialized == 0U || ring->hdr == NULL || retire_fence == 0ULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (ring->hdr->magic != KIRA_DXVK_IPC_HEADER_MAGIC ||
        ring->hdr->version != KIRA_DXVK_IPC_VERSION ||
        ring->hdr->packet_size != KIRA_DXVK_IPC_PACKET_SIZE) {
        return KIRA_DXVK_ERR_BAD_MAGIC;
    }
    if (ring->ring_bytes < (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE ||
        ring->ring_bytes > (uint64_t)SIZE_MAX ||
        ring->hdr->ring_bytes != ring->ring_bytes ||
        ring->hdr->last_reclaimed_off > ring->ring_bytes ||
        !kira_huge_truss_buf_valid(&ring->section_buf, (size_t)ring->ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    uint64_t cons_fence = atomic_load_explicit(&ring->hdr->consumer_fence, memory_order_acquire);
    uint64_t cons_off = atomic_load_explicit(&ring->hdr->consumer_off, memory_order_acquire);
    if (retire_fence > cons_fence) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t page = (uint64_t)((ring->page_bytes > 0U) ? ring->page_bytes : 4096U);
    uint64_t retired_bytes = (cons_off <= ring->ring_bytes) ? cons_off : ring->ring_bytes;
    uint64_t aligned_retired = (retired_bytes / page) * page;
    uint64_t last_off = ring->hdr->last_reclaimed_off;
    if (aligned_retired <= last_off) {
        return KIRA_DXVK_OK;
    }

    uint64_t reclaim_span = aligned_retired - last_off;
    if (reclaim_span < (uint64_t)KIRA_MTHP_64K_SIZE) {
        return KIRA_DXVK_OK;
    }

    uint8_t *reclaim_ptr = (uint8_t *)ring->packets + (size_t)last_off;
    if (!kira_huge_truss_is_aligned(reclaim_ptr, (size_t)page)) {
        return KIRA_DXVK_OK;
    }
    if (!kira_huge_dontneed(reclaim_ptr, (size_t)reclaim_span)) {
        return KIRA_DXVK_OK;
    }
    ring->hdr->last_reclaimed_off = aligned_retired;
    if (ring->hdr->reclaimed_bytes <= UINT64_MAX - reclaim_span) {
        ring->hdr->reclaimed_bytes += reclaim_span;
    } else {
        ring->hdr->reclaimed_bytes = UINT64_MAX;
    }
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = reclaim_span;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_ipc_ring_selftest
 *   requires:   none.
 *   ensures:    verifies 128 B KIPC / 64 B KIPR lock-free SPSC ring, inline + OOB_PTR
 *               validation (including overflow fail-closed), SHA-256 chain integrity and
 *               tamper detection, full/empty bounds, 0-float INT8 pressure guard, header
 *               invariant fail-closed checks, and fence-gated retire_and_reclaim (0 = pass).
 *   terminates: bounded by fixed test iterations.
 *   effects:    allocates and frees a HugePage-backed test section.
 */
static int kira_dxvk_ipc_ring_selftest(void) {
    int rc = 0;
    kira_dxvk_ipc_ring_t ring;
    memset(&ring, 0, sizeof(ring));

    /* 128 KiB ring + 64 KiB OOB region. */
    const uint64_t test_ring_bytes = 128ULL * 1024ULL;
    const uint64_t test_oob_bytes = 64ULL * 1024ULL;
    if (kira_dxvk_ipc_ring_init(&ring, test_ring_bytes, test_oob_bytes) != KIRA_DXVK_OK) {
        return -301;
    }
    if (ring.hdr->magic != KIRA_DXVK_IPC_HEADER_MAGIC ||
        ring.capacity_packets != (test_ring_bytes / (uint64_t)KIRA_DXVK_IPC_PACKET_SIZE)) {
        rc = -302;
        goto cleanup;
    }

    /* Fail-closed empty consume & bad OOB_PTR cases. */
    kira_dxvk_ipc_packet_t pkt;
    uint8_t digest[KIRA_DXVK_IPC_DIGEST_SIZE];
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_ERR_TRUNCATED) {
        rc = -303;
        goto cleanup;
    }
    uint64_t f_dummy = 0ULL;
    if (kira_dxvk_ipc_ring_publish(&ring, 1U, KIRA_DXVK_IPC_FLAG_OOB_PTR, 1U,
                                   test_oob_bytes - 4ULL, 16U, NULL, &f_dummy) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_ipc_ring_publish(&ring, 1U, KIRA_DXVK_IPC_FLAG_OOB_PTR, 1U,
                                   UINT64_MAX - 2ULL, 16U, NULL, &f_dummy) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_ipc_ring_publish(&ring, 1U, 0x8000U, 1U, 0ULL, 0U, NULL, &f_dummy) != KIRA_DXVK_ERR_INVALID_VALUE ||
        dxvk_ipc_pressure_i8(10U, 0ULL) != 127 ||
        dxvk_ipc_pressure_i8(100U, 50ULL) != 127) {
        rc = -304;
        goto cleanup;
    }

    /* Publish 1 inline + 1 OOB_PTR packet. */
    const uint8_t inline_msg[8] = { 'K', 'I', 'R', 'A', 'D', 'X', 'V', 'K' };
    const char oob_msg[] = "Q8_OOB_SHA256_CHAIN";
    memcpy(ring.oob_base, oob_msg, sizeof(oob_msg));
    uint64_t f1 = 0ULL;
    uint64_t f2 = 0ULL;
    if (kira_dxvk_ipc_ring_publish(&ring, 0x10U, 0U, 7U, 0ULL, 8U, inline_msg, &f1) != KIRA_DXVK_OK ||
        kira_dxvk_ipc_ring_publish(&ring, 0x20U, KIRA_DXVK_IPC_FLAG_OOB_PTR, 7U,
                                   0ULL, (uint32_t)sizeof(oob_msg), NULL, &f2) != KIRA_DXVK_OK ||
        f1 != 1ULL || f2 != 2ULL) {
        rc = -305;
        goto cleanup;
    }

    /* Fence-gated reclaim must reject retiring ahead of consumer_fence (0). */
    uint64_t reclaimed = 0ULL;
    if (kira_dxvk_ipc_ring_retire_and_reclaim(&ring, f1, &reclaimed) != KIRA_DXVK_ERR_INVALID_VALUE) {
        rc = -306;
        goto cleanup;
    }

    /* Corrupted header packet_size / last_reclaimed_off / capacity_packets must fail closed. */
    uint32_t saved_pkt_size = ring.hdr->packet_size;
    ring.hdr->packet_size = 0U;
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_ERR_BAD_MAGIC) {
        ring.hdr->packet_size = saved_pkt_size;
        rc = -314;
        goto cleanup;
    }
    ring.hdr->packet_size = saved_pkt_size;

    uint64_t saved_last_off = ring.hdr->last_reclaimed_off;
    ring.hdr->last_reclaimed_off = test_ring_bytes + 4096ULL;
    if (kira_dxvk_ipc_ring_retire_and_reclaim(&ring, f1, &reclaimed) != KIRA_DXVK_ERR_INVALID_VALUE) {
        ring.hdr->last_reclaimed_off = saved_last_off;
        rc = -315;
        goto cleanup;
    }
    ring.hdr->last_reclaimed_off = saved_last_off;

    uint64_t saved_cap = ring.capacity_packets;
    ring.capacity_packets = 0ULL;
    if (kira_dxvk_ipc_ring_publish(&ring, 0x10U, 0U, 7U, 0ULL, 0U, NULL, &f_dummy) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_ERR_INVALID_VALUE) {
        ring.capacity_packets = saved_cap;
        rc = -316;
        goto cleanup;
    }
    ring.capacity_packets = saved_cap;

    /* Consume both packets and verify chain digest matches producer head. */
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_OK ||
        pkt.seq_fence != f1 || memcmp(pkt.inline_data, inline_msg, 8U) != 0) {
        rc = -307;
        goto cleanup;
    }
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_OK ||
        pkt.seq_fence != f2 ||
        memcmp(digest, ring.producer_chain_sha256, KIRA_DXVK_IPC_DIGEST_SIZE) != 0) {
        rc = -308;
        goto cleanup;
    }

    /* Tamper OOB payload and verify consumer fails closed with HASH_MISMATCH. */
    uint64_t f3 = 0ULL;
    if (kira_dxvk_ipc_ring_publish(&ring, 0x21U, KIRA_DXVK_IPC_FLAG_OOB_PTR, 7U,
                                   0ULL, (uint32_t)sizeof(oob_msg), NULL, &f3) != KIRA_DXVK_OK) {
        rc = -309;
        goto cleanup;
    }
    ring.oob_base[0] ^= 0xFFU;
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_ERR_HASH_MISMATCH) {
        rc = -310;
        goto cleanup;
    }
    ring.oob_base[0] ^= 0xFFU;
    if (kira_dxvk_ipc_ring_consume(&ring, &pkt, digest) != KIRA_DXVK_OK || pkt.seq_fence != f3) {
        rc = -311;
        goto cleanup;
    }

    /* Now advance past 64 KiB (1024 packets) and verify fence-gated reclaim releases pages. */
    for (uint32_t i = 0U; i < 1024U; ++i) {
        uint64_t fi = 0ULL;
        if (kira_dxvk_ipc_ring_publish(&ring, 0x30U, 0U, 9U, 0ULL, 0U, NULL, &fi) != KIRA_DXVK_OK ||
            kira_dxvk_ipc_ring_consume(&ring, &pkt, NULL) != KIRA_DXVK_OK) {
            rc = -312;
            goto cleanup;
        }
    }
    uint64_t cons_fence = atomic_load_explicit(&ring.hdr->consumer_fence, memory_order_acquire);
    if (kira_dxvk_ipc_ring_retire_and_reclaim(&ring, cons_fence + 1ULL, &reclaimed) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_ipc_ring_retire_and_reclaim(&ring, cons_fence, &reclaimed) != KIRA_DXVK_OK ||
        reclaimed < (uint64_t)KIRA_MTHP_64K_SIZE) {
        rc = -313;
        goto cleanup;
    }

cleanup:
    kira_dxvk_ipc_ring_destroy(&ring);
    return rc;
}

/* ========================================================================== */
/* KPRP Timeline Present-Pacing & Flip-Gate Ring                              */
/* ========================================================================== */

#define KIRA_DXVK_KPRP_MAGIC              0x5052504BU /* "KPRP" */
#define KIRA_DXVK_KPRP_VERSION            1U
#define KIRA_DXVK_KPRP_SLOT_SIZE          64U
#define KIRA_DXVK_KPRP_DEFAULT_RING_BYTES ((uint64_t)KIRA_HUGEPAGE_SIZE)
#define KIRA_DXVK_KPRP_MAX_IN_FLIGHT_MIN  1U
#define KIRA_DXVK_KPRP_MAX_IN_FLIGHT_MAX  16U

#define KIRA_DXVK_KPRP_SLOT_FREE          0U
#define KIRA_DXVK_KPRP_SLOT_SUBMITTED     1U
#define KIRA_DXVK_KPRP_SLOT_RETIRED       2U

typedef struct {
    uint64_t present_id;        /* Monotonic 1-based present identifier */
    uint64_t submit_fence;      /* Monotonic GPU timeline submit fence */
    uint64_t target_vblank_ns;  /* Target display scanout timestamp (ns) */
    uint64_t actual_scanout_ns; /* Actual display scanout timestamp (ns) */
    int64_t  drift_ns;          /* actual_scanout_ns - target_vblank_ns */
    uint64_t proof_tag;         /* Chained FNV-1a64 proof tag */
    uint32_t magic;             /* KIRA_DXVK_KPRP_MAGIC */
    uint32_t surface_handle;    /* Non-zero swapchain surface handle */
    uint32_t state;             /* KIRA_DXVK_KPRP_SLOT_* */
    int8_t   drift_score_i8;    /* 0-float INT8 drift score [0..126]; 127 fail-closed */
    uint8_t  flags;             /* Reserved slot flags (0) */
    uint16_t reserved;          /* Zero padding to exact 64 B */
} kira_dxvk_present_slot_t;

_Static_assert(sizeof(kira_dxvk_present_slot_t) == KIRA_DXVK_KPRP_SLOT_SIZE,
               "kira_dxvk_present_slot_t must be exactly 64 bytes");

typedef struct {
    uint32_t                  magic;
    uint32_t                  version;
    uint32_t                  max_in_flight;      /* Bounded 1..16 backpressure */
    uint32_t                  page_bytes;         /* OS page size for MADV_DONTNEED */
    kira_huge_buf_t           ring_buf;           /* 2 MiB HugePage-backed ring (no 4 MiB cap) */
    kira_dxvk_present_slot_t *slots;              /* Base of 64 B slot array */
    uint64_t                  ring_bytes;         /* Allocated ring bytes */
    uint64_t                  capacity_slots;     /* ring_bytes / 64 */
    uint64_t                  next_present_id;    /* Next monotonic present_id (starts at 1) */
    uint64_t                  last_submit_fence;  /* Last accepted submit_fence */
    uint64_t                  retired_present_id; /* Highest retired present_id */
    uint64_t                  retired_fence;      /* Highest retired completed_fence */
    uint64_t                  last_reclaimed_off; /* Page-aligned byte offset last reclaimed */
    uint64_t                  reclaimed_bytes;    /* Cumulative reclaimed bytes */
    uint64_t                  chain_proof;        /* Rolling FNV-1a64 proof digest */
    uint32_t                  in_flight;          /* Current submitted-but-unretired count */
    int8_t                    last_drift_score_i8;/* Latest 0-float INT8 drift score */
    uint8_t                   initialized;        /* 1 iff initialized */
    uint16_t                  reserved;
} kira_dxvk_present_pacer_t;

_Static_assert(sizeof(kira_dxvk_present_pacer_t) < 65536U,
               "kira_dxvk_present_pacer_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_dxvk_kprp_mix64
 *   requires:   none.
 *   ensures:    returns deterministic FNV-1a64 step mixing (a, b) into prev.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t kira_dxvk_kprp_mix64(uint64_t prev, uint64_t a, uint64_t b) {
    uint64_t h = (prev != 0ULL) ? prev : 14695981039346656037ULL;
    const uint64_t prime = 1099511628211ULL;
    for (uint32_t i = 0U; i < 8U; ++i) {
        h ^= (a >> (i * 8U)) & 0xFFULL;
        h *= prime;
    }
    for (uint32_t i = 0U; i < 8U; ++i) {
        h ^= (b >> (i * 8U)) & 0xFFULL;
        h *= prime;
    }
    return h;
}

/*
 * Contract: kira_dxvk_kprp_score_drift_i8
 *   requires:   budget_ns > 0 for valid scoring.
 *   ensures:    computes 0-float INT8 frame-drift score using kira_dxvk_dot_i8x32();
 *               returns [0..126] on valid input, 127 fail-closed when budget_ns <= 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_dxvk_kprp_score_drift_i8(int64_t drift_ns, int64_t budget_ns) {
    if (budget_ns <= 0) {
        return 127;
    }
    uint64_t abs_drift = (drift_ns < 0)
                             ? ((uint64_t)(-(drift_ns + 1)) + 1ULL)
                             : (uint64_t)drift_ns;
    uint64_t u_budget = (uint64_t)budget_ns;

    /* Scale absolute drift against frame budget into [0..127] using overflow-safe integer math. */
    uint64_t scaled = (abs_drift >= u_budget)
                          ? 127ULL
                          : ((abs_drift <= (UINT64_MAX / 127ULL))
                                 ? ((abs_drift * 127ULL) / u_budget)
                                 : (abs_drift / (u_budget / 127ULL + 1ULL)));
    uint8_t mag = (scaled > 127ULL) ? 127U : (uint8_t)scaled;

    int8_t weight_vec[32];
    int8_t signal_vec[32];
    memset(weight_vec, 0, sizeof(weight_vec));
    memset(signal_vec, 0, sizeof(signal_vec));

    /* Dot product of (weight=127, signal=mag) maps cleanly via >> 7 to [0..126]. */
    weight_vec[0] = 127;
    signal_vec[0] = (int8_t)((mag > 126U) ? 126U : mag);
    int8_t score = kira_dxvk_dot_i8x32(weight_vec, signal_vec);
    if (score < 0) {
        return 0;
    }
    if (score >= 127) {
        return 126;
    }
    return score;
}

/*
 * Contract: kira_dxvk_present_pacer_init
 *   requires:   pacer != NULL, max_in_flight in [1..16], ring_bytes == 0 (default 2 MiB)
 *               or (>= 2 MiB and multiple of 64 B, with no 4 MiB cap).
 *   ensures:    allocates a 2 MiB HugePage-backed KPRP slot ring and initializes state.
 *   terminates: O(1) allocation and metadata setup.
 *   effects:    allocates pacer->ring_buf; writes *pacer.
 */
static kira_dxvk_status_t kira_dxvk_present_pacer_init(kira_dxvk_present_pacer_t *pacer,
                                                       uint64_t ring_bytes,
                                                       uint32_t max_in_flight) {
    if (pacer == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(pacer, 0, sizeof(*pacer));

    if (max_in_flight < KIRA_DXVK_KPRP_MAX_IN_FLIGHT_MIN ||
        max_in_flight > KIRA_DXVK_KPRP_MAX_IN_FLIGHT_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t bytes = (ring_bytes == 0ULL) ? KIRA_DXVK_KPRP_DEFAULT_RING_BYTES : ring_bytes;
    if (bytes < KIRA_DXVK_KPRP_DEFAULT_RING_BYTES ||
        (bytes & ((uint64_t)KIRA_DXVK_KPRP_SLOT_SIZE - 1ULL)) != 0ULL ||
        bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    size_t alloc_bytes = (size_t)bytes;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &pacer->ring_buf) ||
        !kira_huge_truss_buf_valid(&pacer->ring_buf, alloc_bytes)) {
        kira_huge_free(&pacer->ring_buf);
        memset(pacer, 0, sizeof(*pacer));
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    long psize = sysconf(_SC_PAGESIZE);
    pacer->magic = KIRA_DXVK_KPRP_MAGIC;
    pacer->version = KIRA_DXVK_KPRP_VERSION;
    pacer->max_in_flight = max_in_flight;
    pacer->page_bytes = (psize > 0) ? (uint32_t)psize : 4096U;
    pacer->slots = (kira_dxvk_present_slot_t *)pacer->ring_buf.ptr;
    pacer->ring_bytes = bytes;
    pacer->capacity_slots = bytes / (uint64_t)KIRA_DXVK_KPRP_SLOT_SIZE;
    pacer->next_present_id = 1ULL;
    pacer->last_submit_fence = 0ULL;
    pacer->retired_present_id = 0ULL;
    pacer->retired_fence = 0ULL;
    pacer->last_reclaimed_off = 0ULL;
    pacer->reclaimed_bytes = 0ULL;
    pacer->chain_proof = kira_dxvk_kprp_mix64(0ULL, bytes, (uint64_t)max_in_flight);
    pacer->in_flight = 0U;
    pacer->last_drift_score_i8 = 0;
    pacer->initialized = 1U;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_present_pacer_destroy
 *   requires:   none (NULL safe).
 *   ensures:    releases HugePage-backed KPRP ring and zeroes handle.
 *   terminates: O(1).
 *   effects:    frees pacer->ring_buf; clears *pacer.
 */
static void kira_dxvk_present_pacer_destroy(kira_dxvk_present_pacer_t *pacer) {
    if (pacer == NULL) {
        return;
    }
    kira_huge_free(&pacer->ring_buf);
    memset(pacer, 0, sizeof(*pacer));
}

/*
 * Contract: kira_dxvk_present_pacer_submit
 *   requires:   initialized pacer, surface_handle != 0, strictly monotonic submit_fence,
 *               out_present_id != NULL.
 *   ensures:    enforces bounded max_in_flight backpressure (returns KIRA_DXVK_ERR_TABLE_FULL
 *               with zero spin-wait), populates the 64 B slot, and advances present_id.
 *   terminates: O(1).
 *   effects:    writes slot in pacer->slots and updates pacer metadata.
 */
static kira_dxvk_status_t kira_dxvk_present_pacer_submit(kira_dxvk_present_pacer_t *pacer,
                                                         uint64_t submit_fence,
                                                         uint32_t surface_handle,
                                                         uint64_t target_vblank_ns,
                                                         uint64_t *out_present_id) {
    if (pacer == NULL || out_present_id == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (pacer->initialized == 0U || pacer->magic != KIRA_DXVK_KPRP_MAGIC ||
        pacer->slots == NULL || pacer->capacity_slots == 0ULL ||
        pacer->ring_bytes > (uint64_t)SIZE_MAX ||
        !kira_huge_truss_buf_valid(&pacer->ring_buf, (size_t)pacer->ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (surface_handle == 0U || submit_fence == 0ULL ||
        submit_fence <= pacer->last_submit_fence) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (pacer->in_flight >= pacer->max_in_flight) {
        return KIRA_DXVK_ERR_TABLE_FULL;
    }

    uint64_t pid = pacer->next_present_id;
    uint64_t idx = (pid - 1ULL) % pacer->capacity_slots;
    kira_dxvk_present_slot_t *slot = &pacer->slots[idx];

    uint64_t next_proof = kira_dxvk_kprp_mix64(pacer->chain_proof, pid, submit_fence);
    slot->present_id = pid;
    slot->submit_fence = submit_fence;
    slot->target_vblank_ns = target_vblank_ns;
    slot->actual_scanout_ns = 0ULL;
    slot->drift_ns = 0;
    slot->proof_tag = next_proof;
    slot->magic = KIRA_DXVK_KPRP_MAGIC;
    slot->surface_handle = surface_handle;
    slot->state = KIRA_DXVK_KPRP_SLOT_SUBMITTED;
    slot->drift_score_i8 = 0;
    slot->flags = 0U;
    slot->reserved = 0U;

    pacer->next_present_id = pid + 1ULL;
    pacer->last_submit_fence = submit_fence;
    pacer->chain_proof = next_proof;
    pacer->in_flight += 1U;
    *out_present_id = pid;
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_present_pacer_retire
 *   requires:   initialized pacer, present_id == retired_present_id + 1,
 *               completed_fence >= slot->submit_fence, frame_budget_ns > 0.
 *   ensures:    computes signed scanout drift, scores via 0-float kira_dxvk_dot_i8x32(),
 *               retires the slot FIFO, and decrements in_flight.
 *   terminates: O(1).
 *   effects:    updates slot and pacer retirement metadata.
 */
static kira_dxvk_status_t kira_dxvk_present_pacer_retire(kira_dxvk_present_pacer_t *pacer,
                                                         uint64_t present_id,
                                                         uint64_t completed_fence,
                                                         uint64_t actual_scanout_ns,
                                                         int64_t frame_budget_ns,
                                                         int8_t *out_drift_score_i8) {
    if (pacer == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (pacer->initialized == 0U || pacer->magic != KIRA_DXVK_KPRP_MAGIC ||
        pacer->slots == NULL || pacer->capacity_slots == 0ULL) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (pacer->in_flight == 0U || present_id != pacer->retired_present_id + 1ULL) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t idx = (present_id - 1ULL) % pacer->capacity_slots;
    kira_dxvk_present_slot_t *slot = &pacer->slots[idx];
    if (slot->magic != KIRA_DXVK_KPRP_MAGIC ||
        slot->state != KIRA_DXVK_KPRP_SLOT_SUBMITTED ||
        slot->present_id != present_id ||
        completed_fence < slot->submit_fence) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    int64_t drift_ns = 0;
    if (actual_scanout_ns >= slot->target_vblank_ns) {
        uint64_t delta = actual_scanout_ns - slot->target_vblank_ns;
        drift_ns = (delta > (uint64_t)INT64_MAX) ? INT64_MAX : (int64_t)delta;
    } else {
        uint64_t delta = slot->target_vblank_ns - actual_scanout_ns;
        drift_ns = (delta > (uint64_t)INT64_MAX) ? -INT64_MAX : -(int64_t)delta;
    }
    int8_t score = kira_dxvk_kprp_score_drift_i8(drift_ns, frame_budget_ns);
    if (score == 127) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    slot->actual_scanout_ns = actual_scanout_ns;
    slot->drift_ns = drift_ns;
    slot->drift_score_i8 = score;
    slot->state = KIRA_DXVK_KPRP_SLOT_RETIRED;
    slot->proof_tag = kira_dxvk_kprp_mix64(pacer->chain_proof, completed_fence, (uint64_t)score);

    pacer->retired_present_id = present_id;
    pacer->retired_fence = completed_fence;
    pacer->last_drift_score_i8 = score;
    pacer->chain_proof = slot->proof_tag;
    pacer->in_flight -= 1U;
    if (out_drift_score_i8 != NULL) {
        *out_drift_score_i8 = score;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_present_pacer_reclaim
 *   requires:   initialized pacer, reclaim_fence <= retired_fence.
 *   ensures:    reclaims page-aligned retired slot memory strictly behind retired_present_id
 *               via kira_huge_dontneed() once span >= KIRA_MTHP_64K_SIZE.
 *   terminates: O(1).
 *   effects:    invokes kira_huge_dontneed() on retired pages; updates reclaim counters.
 */
static kira_dxvk_status_t kira_dxvk_present_pacer_reclaim(kira_dxvk_present_pacer_t *pacer,
                                                          uint64_t reclaim_fence,
                                                          uint64_t *out_reclaimed_bytes) {
    if (pacer == NULL) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = 0ULL;
    }
    if (pacer->initialized == 0U || pacer->magic != KIRA_DXVK_KPRP_MAGIC ||
        pacer->slots == NULL || pacer->ring_bytes == 0ULL ||
        pacer->ring_bytes > (uint64_t)SIZE_MAX ||
        !kira_huge_truss_buf_valid(&pacer->ring_buf, (size_t)pacer->ring_bytes)) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (reclaim_fence > pacer->retired_fence) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }

    uint64_t page = (uint64_t)((pacer->page_bytes > 0U) ? pacer->page_bytes : 4096U);
    uint64_t max_slots = pacer->ring_bytes / (uint64_t)KIRA_DXVK_KPRP_SLOT_SIZE;
    uint64_t retired_bytes = (pacer->retired_present_id >= max_slots)
                                 ? pacer->ring_bytes
                                 : (pacer->retired_present_id * (uint64_t)KIRA_DXVK_KPRP_SLOT_SIZE);
    uint64_t aligned_retired = (retired_bytes / page) * page;
    if (aligned_retired <= pacer->last_reclaimed_off) {
        return KIRA_DXVK_OK;
    }
    uint64_t reclaim_span = aligned_retired - pacer->last_reclaimed_off;
    if (reclaim_span < (uint64_t)KIRA_MTHP_64K_SIZE) {
        return KIRA_DXVK_OK;
    }

    uint8_t *reclaim_ptr = (uint8_t *)pacer->slots + (size_t)pacer->last_reclaimed_off;
    if (!kira_huge_truss_is_aligned(reclaim_ptr, (size_t)page)) {
        return KIRA_DXVK_ERR_INVALID_HEADER;
    }
    if (!kira_huge_dontneed(reclaim_ptr, (size_t)reclaim_span)) {
        return KIRA_DXVK_ERR_IO;
    }

    pacer->last_reclaimed_off = aligned_retired;
    if (pacer->reclaimed_bytes <= UINT64_MAX - reclaim_span) {
        pacer->reclaimed_bytes += reclaim_span;
    } else {
        pacer->reclaimed_bytes = UINT64_MAX;
    }
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = reclaim_span;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: kira_dxvk_present_pacer_selftest
 *   requires:   none.
 *   ensures:    verifies 64 B KPRP slot size, 2 MiB HugePage ring, max_in_flight 1..16
 *               backpressure, monotonic submit fences, 0-float kira_dxvk_dot_i8x32() drift
 *               scoring, and fence-gated kira_huge_dontneed() reclaim (0 = pass).
 *   terminates: bounded by 1024 test presents.
 *   effects:    allocates and frees a 2 MiB HugePage ring.
 */
static int kira_dxvk_present_pacer_selftest(void) {
    if (sizeof(kira_dxvk_present_slot_t) != 64U) {
        return -400;
    }

    kira_dxvk_present_pacer_t pacer;
    if (kira_dxvk_present_pacer_init(&pacer, 0ULL, 0U) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_present_pacer_init(&pacer, 0ULL, 17U) != KIRA_DXVK_ERR_INVALID_VALUE) {
        return -401;
    }

    /* Default 0ULL selects 2 MiB HugePage ring with max_in_flight == 2. */
    if (kira_dxvk_present_pacer_init(&pacer, 0ULL, 2U) != KIRA_DXVK_OK) {
        return -402;
    }

    int rc = 0;
    uint64_t p1 = 0ULL;
    uint64_t p2 = 0ULL;
    uint64_t p3 = 0ULL;
    int8_t score = 0;
    uint64_t reclaimed = 0ULL;

    if (kira_dxvk_present_pacer_submit(&pacer, 10ULL, 1U, 16666666ULL, &p1) != KIRA_DXVK_OK ||
        kira_dxvk_present_pacer_submit(&pacer, 10ULL, 1U, 33333332ULL, &p2) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_present_pacer_submit(&pacer, 11ULL, 1U, 33333332ULL, &p2) != KIRA_DXVK_OK) {
        rc = -403;
        goto cleanup;
    }
    /* Bounded max_in_flight == 2 backpressure rejects 3rd submit without spin-wait. */
    if (kira_dxvk_present_pacer_submit(&pacer, 12ULL, 1U, 49999998ULL, &p3) != KIRA_DXVK_ERR_TABLE_FULL) {
        rc = -404;
        goto cleanup;
    }
    /* Fail closed on invalid budget and premature fence. */
    if (kira_dxvk_present_pacer_retire(&pacer, p1, 9ULL, 16666666ULL, 16666666, &score) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_present_pacer_retire(&pacer, p1, 10ULL, 16666666ULL, 0, &score) != KIRA_DXVK_ERR_INVALID_VALUE) {
        rc = -405;
        goto cleanup;
    }
    if (kira_dxvk_present_pacer_retire(&pacer, p1, 10ULL, 25000000ULL, 16666666, &score) != KIRA_DXVK_OK ||
        score <= 0 || score >= 127) {
        rc = -406;
        goto cleanup;
    }
    if (kira_dxvk_present_pacer_retire(&pacer, p2, 11ULL, 33333332ULL, 16666666, &score) != KIRA_DXVK_OK ||
        score != 0) {
        rc = -407;
        goto cleanup;
    }

    /* Advance past 64 KiB (1024 x 64 B slots) and verify fence-gated reclaim. */
    uint64_t fence = 20ULL;
    for (uint32_t i = 0U; i < 1024U; ++i) {
        uint64_t pid = 0ULL;
        if (kira_dxvk_present_pacer_submit(&pacer, fence, 1U, fence * 1000ULL, &pid) != KIRA_DXVK_OK ||
            kira_dxvk_present_pacer_retire(&pacer, pid, fence, fence * 1000ULL, 16666666, &score) != KIRA_DXVK_OK) {
            rc = -408;
            goto cleanup;
        }
        fence += 1ULL;
    }
    if (kira_dxvk_present_pacer_reclaim(&pacer, pacer.retired_fence + 1ULL, &reclaimed) != KIRA_DXVK_ERR_INVALID_VALUE ||
        kira_dxvk_present_pacer_reclaim(&pacer, pacer.retired_fence, &reclaimed) != KIRA_DXVK_OK ||
        reclaimed < (uint64_t)KIRA_MTHP_64K_SIZE) {
        rc = -409;
        goto cleanup;
    }

cleanup:
    kira_dxvk_present_pacer_destroy(&pacer);
    return rc;
}

/* ========================================================================== */
/* Shader/Pipeline-Cache 2 MiB HugePage Staging & INT8 VRAM/RSS Guard         */
/* ========================================================================== */

/*
 * Contract: dxvk_scale_ratio_63_u64
 *   requires:   budget > 0 and used <= budget.
 *   ensures:    computes floor((used * 63) / budget) in [0, 63] without uint64_t overflow
 *               and without floating-point arithmetic.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t dxvk_scale_ratio_63_u64(uint64_t used, uint64_t budget) {
    uint64_t q = used / budget;
    uint64_t r = used % budget;
    uint64_t whole = q * 63ULL;
    uint64_t frac = (r <= (UINT64_MAX / 63ULL))
                        ? ((r * 63ULL) / budget)
                        : ((r / (budget / 63ULL + 1ULL)));
    uint64_t total = whole + frac;
    return (total > 63ULL) ? 63ULL : total;
}

/*
 * Contract: dxvk_vram_rss_pressure_i8
 *   requires:   none.
 *   ensures:    returns 0-float INT8 VRAM/RSS pressure score in [0..126] when both budgets
 *               are non-zero and neither used count exceeds its budget; fails closed to
 *               127 on zero budget or over-budget VRAM/RSS usage.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t dxvk_vram_rss_pressure_i8(uint64_t used_vram_bytes,
                                        uint64_t budget_vram_bytes,
                                        uint64_t rss_bytes,
                                        uint64_t rss_budget_bytes) {
    if (budget_vram_bytes == 0ULL || rss_budget_bytes == 0ULL) {
        return (int8_t)127;
    }
    if (used_vram_bytes > budget_vram_bytes || rss_bytes > rss_budget_bytes) {
        return (int8_t)127;
    }
    uint64_t vram_term = dxvk_scale_ratio_63_u64(used_vram_bytes, budget_vram_bytes);
    uint64_t rss_term = dxvk_scale_ratio_63_u64(rss_bytes, rss_budget_bytes);
    uint64_t score = vram_term + rss_term;
    if (score > 126ULL) {
        return (int8_t)126;
    }
    return (int8_t)score;
}

/*
 * Contract: dxvk_stage_cache_alloc_2m
 *   requires:   min_bytes > 0 and out_buf != NULL; no 4 MiB upper cap (bounded only by SIZE_MAX).
 *   ensures:    rounds min_bytes up to a multiple of KIRA_HUGEPAGE_SIZE (2 MiB), allocates
 *               a KIRA_HUGE_TIER_2M-backed staging arena via kira_huge_alloc_tier(), and
 *               verifies kira_huge_truss_buf_valid(); leaves *out_buf zeroed on error.
 *   terminates: O(1) syscall/allocator path.
 *   effects:    allocates anonymous HugePage-advised memory (or heap fallback); writes *out_buf.
 */
static kira_dxvk_status_t dxvk_stage_cache_alloc_2m(size_t min_bytes,
                                                    bool zero_init,
                                                    kira_huge_buf_t *out_buf) {
    if (out_buf == NULL || min_bytes == 0U) {
        return KIRA_DXVK_ERR_INVALID_ARG;
    }
    memset(out_buf, 0, sizeof(*out_buf));

    size_t aligned_bytes = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes < KIRA_HUGEPAGE_SIZE) {
        return KIRA_DXVK_ERR_INVALID_VALUE;
    }
    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, zero_init, out_buf) ||
        !kira_huge_truss_buf_valid(out_buf, aligned_bytes)) {
        kira_huge_free(out_buf);
        memset(out_buf, 0, sizeof(*out_buf));
        return KIRA_DXVK_ERR_IO;
    }
    return KIRA_DXVK_OK;
}

/*
 * Contract: dxvk_stage_cache_release
 *   requires:   none (NULL-safe).
 *   ensures:    when reclaim_only is true and buf is mapped (>= 64 KiB), drops physical
 *               backing pages via kira_huge_dontneed() to lower Peak RSS while preserving
 *               the virtual mapping; otherwise frees and zeroes *buf via kira_huge_free().
 *   terminates: O(1) syscall/allocator path.
 *   effects:    releases physical pages or frees virtual mapping; mutates *buf on full free.
 */
static bool dxvk_stage_cache_release(kira_huge_buf_t *buf, bool reclaim_only) {
    if (buf == NULL || buf->ptr == NULL) {
        return false;
    }
    if (reclaim_only && buf->mapped_len >= KIRA_MTHP_64K_SIZE) {
        return kira_huge_dontneed(buf->ptr, buf->mapped_len);
    }
    kira_huge_free(buf);
    return true;
}

/*
 * Contract: kira_dxvk_stage_guard_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8 VRAM/RSS pressure guard ([0..126] / 127 fail-closed),
 *               2 MiB MADV_HUGEPAGE staging allocation via kira_huge_alloc_tier() with no
 *               4 MiB cap, and Peak-RSS reclaim/release (0 = pass).
 *   terminates: O(1).
 *   effects:    allocates, reclaims, and frees a 2 MiB staging buffer.
 */
static int kira_dxvk_stage_guard_selftest(void) {
    const uint64_t mib512 = 512ULL * 1024ULL * 1024ULL;
    const uint64_t gib1 = 1024ULL * 1024ULL * 1024ULL;

    /* Fail-closed checks for zero/exceeded VRAM or RSS budgets. */
    if (dxvk_vram_rss_pressure_i8(0ULL, 0ULL, 0ULL, gib1) != 127 ||
        dxvk_vram_rss_pressure_i8(0ULL, gib1, 0ULL, 0ULL) != 127 ||
        dxvk_vram_rss_pressure_i8(gib1 + 1ULL, gib1, 0ULL, gib1) != 127 ||
        dxvk_vram_rss_pressure_i8(0ULL, gib1, gib1 + 1ULL, gib1) != 127) {
        return -500;
    }

    /* Healthy [0..126] range checks. */
    int8_t p_idle = dxvk_vram_rss_pressure_i8(0ULL, gib1, 0ULL, gib1);
    int8_t p_half = dxvk_vram_rss_pressure_i8(mib512, gib1, mib512, gib1);
    int8_t p_full = dxvk_vram_rss_pressure_i8(gib1, gib1, gib1, gib1);
    if (p_idle != 0 || p_half != 62 || p_full != 126) {
        return -501;
    }

    /* 2 MiB staging allocation, validation, RSS reclaim, and release. */
    kira_huge_buf_t stage;
    if (dxvk_stage_cache_alloc_2m(0U, true, &stage) != KIRA_DXVK_ERR_INVALID_ARG ||
        dxvk_stage_cache_alloc_2m(KIRA_HUGEPAGE_SIZE, true, NULL) != KIRA_DXVK_ERR_INVALID_ARG) {
        return -502;
    }
    if (dxvk_stage_cache_alloc_2m(1U, true, &stage) != KIRA_DXVK_OK) {
        return -503;
    }
    int rc = 0;
    if (!kira_huge_truss_buf_valid(&stage, KIRA_HUGEPAGE_SIZE)) {
        rc = -504;
        goto cleanup;
    }
    if (stage.mapped_len >= KIRA_HUGEPAGE_SIZE) {
        if (!dxvk_stage_cache_release(&stage, true)) {
            rc = -505;
            goto cleanup;
        }
    }

cleanup:
    (void)dxvk_stage_cache_release(&stage, false);
    if (rc == 0 && stage.ptr != NULL) {
        return -506;
    }
    return rc;
}

/* ========================================================================== */
/* Alignment-Aware Reserve/Commit Video-Memory Heap (KVMH)                    */
/* ========================================================================== */

#define KIRA_DXVK_VMH_MAGIC          0x4B564D48U /* "KVMH" */
#define KIRA_DXVK_VMH_VERSION        1U
#define KIRA_DXVK_VMH_DIGEST_SIZE    32U

#define KIRA_DXVK_VMH_STATE_FREE      0U
#define KIRA_DXVK_VMH_STATE_RESERVED  1U
#define KIRA_DXVK_VMH_STATE_COMMITTED 2U

#define KIRA_DXVK_VMH_CLASS_LOCAL        1U
#define KIRA_DXVK_VMH_CLASS_HOST_VISIBLE 2U
#define KIRA_DXVK_VMH_CLASS_STAGING      3U

#define KIRA_DXVK_VMH_OP_INIT         1U
#define KIRA_DXVK_VMH_OP_ALLOC        2U
#define KIRA_DXVK_VMH_OP_FREE_RECLAIM 3U

/*
 * Pointer-free 64-byte Video-Memory Heap extent descriptor.
 * Tracks 64-bit offsets/sizes (no 4 MiB or 32-bit cap), ABA-safe generation,
 * device-handle binding, heap class, and 0-float INT8 hotness ([0..126], 127 sentinel).
 */
typedef struct {
    uint64_t base_off;
    uint64_t dev_off;
    uint64_t size_bytes;
    uint64_t generation;
    uint64_t align_bytes;
    uint64_t device_handle;
    uint32_t heap_class;
    uint32_t state;
    int8_t   hotness_i8;
    uint8_t  flags;
    uint16_t reserved16;
    uint32_t reserved32;
} kira_dxvk_vmh_block_t;

_Static_assert(sizeof(kira_dxvk_vmh_block_t) == 64U,
               "kira_dxvk_vmh_block_t must be exactly 64 bytes");

/*
 * Pointer-free 128-byte replay log record chained via FIPS 180-4 SHA-256.
 */
typedef struct {
    uint64_t seq;
    uint64_t device_handle;
    uint64_t base_off;
    uint64_t size_bytes;
    uint64_t generation;
    uint32_t op;
    uint32_t heap_class;
    int8_t   score_i8;
    uint8_t  reserved[7];
    uint64_t reserved64;
    uint8_t  prev_sha256[KIRA_DXVK_VMH_DIGEST_SIZE];
    uint8_t  entry_sha256[KIRA_DXVK_VMH_DIGEST_SIZE];
} kira_dxvk_vmh_log_t;

_Static_assert(sizeof(kira_dxvk_vmh_log_t) == 128U,
               "kira_dxvk_vmh_log_t must be exactly 128 bytes");

/*
 * Compact Video-Memory Heap header (<= 256 bytes) backed by 2 MiB HugePage arenas.
 */
typedef struct {
    uint32_t        magic;
    uint32_t        version;
    uint64_t        device_handle;
    kira_huge_buf_t vram_arena;
    kira_huge_buf_t meta_arena;
    kira_huge_buf_t log_arena;
    uint64_t        total_bytes;
    uint64_t        committed_bytes;
    uint64_t        max_align_bytes;
    uint32_t        block_cap;
    uint32_t        block_count;
    uint32_t        log_cap;
    uint32_t        log_count;
    uint64_t        next_gen;
    uint64_t        seq;
    uint8_t         chain_sha256[KIRA_DXVK_VMH_DIGEST_SIZE];
    uint32_t        last_error;
    uint32_t        flags;
} kira_dxvk_vmh_t;

_Static_assert(sizeof(kira_dxvk_vmh_t) <= 256U,
               "kira_dxvk_vmh_t must be <= 256 bytes");

/*
 * Contract: dxvk_vmh_ct_equal_32
 *   requires:   a != NULL and b != NULL (32 bytes each).
 *   ensures:    constant-time equality check returning true iff a[0..31] == b[0..31].
 *   terminates: bounded by 32 iterations.
 *   effects:    none (pure).
 */
static bool dxvk_vmh_ct_equal_32(const uint8_t a[KIRA_DXVK_VMH_DIGEST_SIZE],
                                 const uint8_t b[KIRA_DXVK_VMH_DIGEST_SIZE]) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < KIRA_DXVK_VMH_DIGEST_SIZE; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/*
 * Contract: dxvk_vmh_align_up_u64
 *   requires:   align is a non-zero power of two.
 *   ensures:    returns smallest multiple of align >= val, or sets *ok = false on 64-bit overflow.
 *   terminates: O(1).
 *   effects:    writes *ok.
 */
static uint64_t dxvk_vmh_align_up_u64(uint64_t val, uint64_t align, bool *ok) {
    if (ok == NULL) {
        return 0ULL;
    }
    if (align == 0ULL || (align & (align - 1ULL)) != 0ULL) {
        *ok = false;
        return 0ULL;
    }
    uint64_t mask = align - 1ULL;
    if (val > UINT64_MAX - mask) {
        *ok = false;
        return 0ULL;
    }
    *ok = true;
    return (val + mask) & ~mask;
}

/*
 * Contract: dxvk_vmh_compute_entry_sha256
 *   requires:   prev_sha256 != NULL, rec != NULL, out_sha256 != NULL.
 *   ensures:    hashes canonical little-endian record fields chained from prev_sha256
 *               using existing dxvk_sha256_* helpers into out_sha256[0..32).
 *   terminates: O(1) (fixed 56-byte wire payload + 32-byte prev digest).
 *   effects:    writes out_sha256[0..32) only.
 */
static void dxvk_vmh_compute_entry_sha256(
    const uint8_t prev_sha256[KIRA_DXVK_VMH_DIGEST_SIZE],
    const kira_dxvk_vmh_log_t *rec,
    uint8_t out_sha256[KIRA_DXVK_VMH_DIGEST_SIZE]) {
    uint8_t wire[56];
    memset(wire, 0, sizeof(wire));
    dxvk_write_u64_le(wire + 0U, rec->seq);
    dxvk_write_u64_le(wire + 8U, rec->device_handle);
    dxvk_write_u64_le(wire + 16U, rec->base_off);
    dxvk_write_u64_le(wire + 24U, rec->size_bytes);
    dxvk_write_u64_le(wire + 32U, rec->generation);
    write_u32_le(wire + 40U, rec->op);
    write_u32_le(wire + 44U, rec->heap_class);
    wire[48U] = (uint8_t)rec->score_i8;

    dxvk_sha256_ctx_t ctx;
    dxvk_sha256_init(&ctx);
    dxvk_sha256_update(&ctx, prev_sha256, KIRA_DXVK_VMH_DIGEST_SIZE);
    dxvk_sha256_update(&ctx, wire, sizeof(wire));
    dxvk_sha256_final(&ctx, out_sha256);
}

/*
 * Contract: dxvk_vmh_append_log
 *   requires:   vmh != NULL with valid log_arena.
 *   ensures:    appends a SHA-256 chained log record and advances vmh->seq and
 *               vmh->chain_sha256; fails closed with -ENOSPC when log_count >= log_cap.
 *   terminates: O(1).
 *   effects:    writes log_arena[log_count] and updates vmh->log_count, vmh->seq, vmh->chain_sha256.
 */
static int dxvk_vmh_append_log(kira_dxvk_vmh_t *vmh,
                               uint32_t op,
                               uint64_t device_handle,
                               uint64_t base_off,
                               uint64_t size_bytes,
                               uint64_t generation,
                               uint32_t heap_class,
                               int8_t score_i8) {
    if (vmh == NULL || vmh->log_arena.ptr == NULL) {
        return -EINVAL;
    }
    if (vmh->log_count >= vmh->log_cap || vmh->seq == UINT64_MAX) {
        return -ENOSPC;
    }
    kira_dxvk_vmh_log_t *logs = (kira_dxvk_vmh_log_t *)vmh->log_arena.ptr;
    kira_dxvk_vmh_log_t *rec = &logs[vmh->log_count];
    memset(rec, 0, sizeof(*rec));
    rec->seq = vmh->seq + 1ULL;
    rec->device_handle = device_handle;
    rec->base_off = base_off;
    rec->size_bytes = size_bytes;
    rec->generation = generation;
    rec->op = op;
    rec->heap_class = heap_class;
    rec->score_i8 = score_i8;
    memcpy(rec->prev_sha256, vmh->chain_sha256, KIRA_DXVK_VMH_DIGEST_SIZE);
    dxvk_vmh_compute_entry_sha256(vmh->chain_sha256, rec, rec->entry_sha256);

    memcpy(vmh->chain_sha256, rec->entry_sha256, KIRA_DXVK_VMH_DIGEST_SIZE);
    vmh->seq = rec->seq;
    vmh->log_count++;
    return 0;
}

/*
 * Contract: dxvk_vmh_score_block_i8
 *   requires:   blk != NULL.
 *   ensures:    computes 0-float INT8x32 block suitability score reusing
 *               kira_dxvk_dot_i8x32_avx2_acc (with scalar parity fallback);
 *               returns sentinel 127 (fail-closed) when blk->hotness_i8 is
 *               negative or 127, or req_hotness_i8 is outside [0..126].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t dxvk_vmh_score_block_i8(const kira_dxvk_vmh_block_t *blk,
                                      uint64_t req_size,
                                      uint64_t pad_bytes,
                                      uint64_t avail_after_pad,
                                      int8_t req_hotness_i8) {
    if (blk == NULL || blk->hotness_i8 < 0 || blk->hotness_i8 >= 127 ||
        req_hotness_i8 < 0 || req_hotness_i8 >= 127 || req_size == 0ULL) {
        return (int8_t)127;
    }

    int8_t feat[32];
    int8_t weight[32];
    memset(feat, 0, sizeof(feat));
    memset(weight, 0, sizeof(weight));

    uint64_t waste = (avail_after_pad >= req_size) ? (avail_after_pad - req_size) : 0ULL;
    uint64_t waste_q = 63ULL;
    uint64_t pad_q = 32ULL;
    if (avail_after_pad > 0ULL) {
        waste_q = (waste <= (UINT64_MAX / 63ULL))
                      ? ((waste * 63ULL) / avail_after_pad)
                      : (waste / ((avail_after_pad / 63ULL) + 1ULL));
        pad_q = (pad_bytes <= (UINT64_MAX / 32ULL))
                    ? ((pad_bytes * 32ULL) / avail_after_pad)
                    : (pad_bytes / ((avail_after_pad / 32ULL) + 1ULL));
    }

    feat[0] = (int8_t)((waste_q > 63ULL) ? 63ULL : waste_q);
    feat[1] = (int8_t)((pad_q > 32ULL) ? 32ULL : pad_q);
    feat[2] = (int8_t)((req_hotness_i8 > 31) ? (req_hotness_i8 / 4) : 0);
    feat[3] = blk->hotness_i8;
    weight[0] = 1;
    weight[1] = 1;
    weight[2] = 1;
    weight[3] = 0;

    int32_t acc;
#if defined(KIRA_DXVK_RUNTIME_AVX2)
    if (kira_dxvk_cpu_has_avx2()) {
        acc = kira_dxvk_dot_i8x32_avx2_acc(feat, weight);
    } else {
        acc = kira_dxvk_dot_i8x32_scalar_acc(feat, weight);
    }
#elif defined(KIRA_DXVK_STATIC_AVX2)
    acc = kira_dxvk_dot_i8x32_avx2_acc(feat, weight);
#else
    acc = kira_dxvk_dot_i8x32_scalar_acc(feat, weight);
#endif
    if (acc < 0) {
        return (int8_t)0;
    }
    if (acc > 126) {
        return (int8_t)126;
    }
    return (int8_t)acc;
}

/*
 * Contract: kira_dxvk_vmh_destroy
 *   requires:   vmh may be NULL.
 *   ensures:    releases all HugePage-backed arenas owned by vmh and zeroes *vmh.
 *   terminates: O(1).
 *   effects:    unmaps/frees vram_arena, meta_arena, log_arena and zeroes *vmh.
 */
static void kira_dxvk_vmh_destroy(kira_dxvk_vmh_t *vmh) {
    if (vmh == NULL) {
        return;
    }
    kira_huge_free(&vmh->vram_arena);
    kira_huge_free(&vmh->meta_arena);
    kira_huge_free(&vmh->log_arena);
    memset(vmh, 0, sizeof(*vmh));
}

/*
 * Contract: kira_dxvk_vmh_init
 *   requires:   vmh != NULL, device_handle != 0, total_bytes > 0, block_cap > 0, log_cap > 0.
 *   ensures:    initializes a 2 MiB HugePage-backed alignment-aware reserve/commit heap
 *               with no 4 MiB cap, binds device_handle (fail-closed on 0), creates initial
 *               FREE extent covering total aligned reservation, and appends genesis SHA-256
 *               log record. On error, releases any partial mappings and zeroes *vmh.
 *   terminates: O(1).
 *   effects:    allocates vram_arena, meta_arena, and log_arena via kira_huge_alloc_tier.
 */
static int kira_dxvk_vmh_init(kira_dxvk_vmh_t *vmh,
                              uint64_t device_handle,
                              uint64_t total_bytes,
                              uint32_t block_cap,
                              uint32_t log_cap) {
    if (vmh == NULL) {
        return -EINVAL;
    }
    memset(vmh, 0, sizeof(*vmh));
    if (device_handle == 0ULL || total_bytes == 0ULL ||
        block_cap == 0U || log_cap == 0U) {
        return -EINVAL;
    }

    if (total_bytes > (uint64_t)SIZE_MAX) {
        return -EOVERFLOW;
    }
    bool align_ok = false;
    uint64_t total_aligned = dxvk_vmh_align_up_u64(
        total_bytes, (uint64_t)KIRA_HUGEPAGE_SIZE, &align_ok);
    if (!align_ok || total_aligned > (uint64_t)SIZE_MAX) {
        return -EOVERFLOW;
    }

    const uint64_t meta_cap_limit = (uint64_t)SIZE_MAX / sizeof(kira_dxvk_vmh_block_t);
    const uint64_t log_cap_limit = (uint64_t)SIZE_MAX / sizeof(kira_dxvk_vmh_log_t);
    if ((uint64_t)block_cap > meta_cap_limit || (uint64_t)log_cap > log_cap_limit) {
        return -EOVERFLOW;
    }
    size_t meta_bytes = (size_t)block_cap * sizeof(kira_dxvk_vmh_block_t);
    size_t log_bytes = (size_t)log_cap * sizeof(kira_dxvk_vmh_log_t);

    if (!kira_huge_alloc_tier((size_t)total_aligned, KIRA_HUGE_TIER_2M,
                              true, &vmh->vram_arena)) {
        kira_dxvk_vmh_destroy(vmh);
        return -ENOMEM;
    }
    if (!kira_huge_alloc_tier(meta_bytes, KIRA_HUGE_TIER_2M,
                              true, &vmh->meta_arena)) {
        kira_dxvk_vmh_destroy(vmh);
        return -ENOMEM;
    }
    if (!kira_huge_alloc_tier(log_bytes, KIRA_HUGE_TIER_2M,
                              true, &vmh->log_arena)) {
        kira_dxvk_vmh_destroy(vmh);
        return -ENOMEM;
    }

    uint64_t effective_total = (vmh->vram_arena.mapped_len > 0U)
                                   ? (uint64_t)vmh->vram_arena.mapped_len
                                   : total_aligned;

    vmh->magic = KIRA_DXVK_VMH_MAGIC;
    vmh->version = KIRA_DXVK_VMH_VERSION;
    vmh->device_handle = device_handle;
    vmh->total_bytes = effective_total;
    vmh->committed_bytes = 0ULL;
    vmh->max_align_bytes = (uint64_t)KIRA_HUGEPAGE_SIZE;
    vmh->block_cap = block_cap;
    vmh->block_count = 1U;
    vmh->log_cap = log_cap;
    vmh->log_count = 0U;
    vmh->next_gen = 1ULL;
    vmh->seq = 0ULL;

    kira_dxvk_vmh_block_t *blocks = (kira_dxvk_vmh_block_t *)vmh->meta_arena.ptr;
    memset(&blocks[0], 0, sizeof(blocks[0]));
    blocks[0].base_off = 0ULL;
    blocks[0].dev_off = 0ULL;
    blocks[0].size_bytes = effective_total;
    blocks[0].generation = 1ULL;
    blocks[0].align_bytes = (uint64_t)KIRA_HUGEPAGE_SIZE;
    blocks[0].device_handle = device_handle;
    blocks[0].heap_class = KIRA_DXVK_VMH_CLASS_LOCAL;
    blocks[0].state = KIRA_DXVK_VMH_STATE_FREE;
    blocks[0].hotness_i8 = 0;

    int lrc = dxvk_vmh_append_log(vmh, KIRA_DXVK_VMH_OP_INIT, device_handle,
                                  0ULL, effective_total, 1ULL,
                                  KIRA_DXVK_VMH_CLASS_LOCAL, 0);
    if (lrc != 0) {
        kira_dxvk_vmh_destroy(vmh);
        return lrc;
    }
    return 0;
}

/*
 * Contract: kira_dxvk_vmh_alloc_aligned
 *   requires:   vmh != NULL (initialized), device_handle != 0 matching vmh->device_handle,
 *               size_bytes > 0, align_bytes non-zero power of two, req_hotness_i8 in [0..126],
 *               out_dev_off/out_generation/out_block_idx != NULL.
 *   ensures:    performs 64-bit overflow-checked alignment, scores FREE extents with
 *               0-float INT8/AVX2 scorer (rejecting sentinel 127), splits leading/trailing
 *               remainder blocks when room exists, bumps ABA-safe generation, and appends
 *               a SHA-256 chained ALLOC log record.
 *   terminates: bounded by vmh->block_count.
 *   effects:    mutates meta_arena, log_arena, and vmh metadata on success only.
 */
static int kira_dxvk_vmh_alloc_aligned(kira_dxvk_vmh_t *vmh,
                                       uint64_t device_handle,
                                       uint64_t size_bytes,
                                       uint64_t align_bytes,
                                       uint32_t heap_class,
                                       int8_t req_hotness_i8,
                                       uint64_t *out_dev_off,
                                       uint64_t *out_generation,
                                       uint32_t *out_block_idx) {
    if (vmh == NULL || vmh->magic != KIRA_DXVK_VMH_MAGIC ||
        vmh->meta_arena.ptr == NULL || vmh->log_arena.ptr == NULL ||
        out_dev_off == NULL || out_generation == NULL || out_block_idx == NULL) {
        return -EINVAL;
    }
    if (device_handle == 0ULL || device_handle != vmh->device_handle) {
        vmh->last_error = (uint32_t)EACCES;
        return -EACCES;
    }
    if (size_bytes == 0ULL || align_bytes == 0ULL ||
        (align_bytes & (align_bytes - 1ULL)) != 0ULL) {
        vmh->last_error = (uint32_t)EINVAL;
        return -EINVAL;
    }
    if (req_hotness_i8 < 0 || req_hotness_i8 >= 127) {
        vmh->last_error = (uint32_t)EPERM;
        return -EPERM;
    }
    if (vmh->log_count >= vmh->log_cap) {
        return -ENOSPC;
    }
    if (vmh->seq == UINT64_MAX) {
        return -EOVERFLOW;
    }

    kira_dxvk_vmh_block_t *blocks = (kira_dxvk_vmh_block_t *)vmh->meta_arena.ptr;
    uint32_t best_idx = UINT32_MAX;
    int8_t best_score = 127;
    uint64_t best_aligned_off = 0ULL;
    uint64_t best_pad = 0ULL;
    uint64_t best_tail = 0ULL;

    for (uint32_t i = 0U; i < vmh->block_count; ++i) {
        const kira_dxvk_vmh_block_t *blk = &blocks[i];
        if (blk->state != KIRA_DXVK_VMH_STATE_FREE) {
            continue;
        }
        bool ok = false;
        uint64_t aligned_off = dxvk_vmh_align_up_u64(blk->base_off, align_bytes, &ok);
        if (!ok || aligned_off < blk->base_off) {
            continue;
        }
        uint64_t pad = aligned_off - blk->base_off;
        if (pad > blk->size_bytes) {
            continue;
        }
        uint64_t avail_after_pad = blk->size_bytes - pad;
        if (avail_after_pad < size_bytes) {
            continue;
        }
        int8_t score = dxvk_vmh_score_block_i8(
            blk, size_bytes, pad, avail_after_pad, req_hotness_i8);
        if (score >= 127 || score < 0) {
            continue;
        }
        if (best_idx == UINT32_MAX || score < best_score) {
            best_idx = i;
            best_score = score;
            best_aligned_off = aligned_off;
            best_pad = pad;
            best_tail = avail_after_pad - size_bytes;
        }
    }

    if (best_idx == UINT32_MAX) {
        return -ENOMEM;
    }

    uint32_t extra_splits = (best_pad > 0ULL ? 1U : 0U) + (best_tail > 0ULL ? 1U : 0U);
    if (extra_splits > vmh->block_cap || vmh->block_count > vmh->block_cap - extra_splits) {
        return -ENOSPC;
    }
    if (vmh->next_gen > UINT64_MAX - (uint64_t)(extra_splits + 1U)) {
        return -EOVERFLOW;
    }

    uint32_t target_idx = best_idx;
    if (extra_splits > 0U) {
        uint32_t shift_src = best_idx + 1U;
        if (shift_src < vmh->block_count) {
            memmove(&blocks[shift_src + extra_splits],
                    &blocks[shift_src],
                    (size_t)(vmh->block_count - shift_src) * sizeof(blocks[0]));
        }
        vmh->block_count += extra_splits;

        uint64_t orig_base = blocks[best_idx].base_off;
        uint64_t orig_end = orig_base + blocks[best_idx].size_bytes;

        if (best_pad > 0ULL) {
            memset(&blocks[target_idx], 0, sizeof(blocks[0]));
            blocks[target_idx].base_off = orig_base;
            blocks[target_idx].dev_off = orig_base;
            blocks[target_idx].size_bytes = best_pad;
            blocks[target_idx].generation = ++vmh->next_gen;
            blocks[target_idx].align_bytes = 1ULL;
            blocks[target_idx].device_handle = device_handle;
            blocks[target_idx].state = KIRA_DXVK_VMH_STATE_FREE;
            blocks[target_idx].hotness_i8 = 0;
            target_idx++;
        }

        if (best_tail > 0ULL) {
            uint32_t tail_idx = target_idx + 1U;
            memset(&blocks[tail_idx], 0, sizeof(blocks[0]));
            blocks[tail_idx].base_off = best_aligned_off + size_bytes;
            blocks[tail_idx].dev_off = best_aligned_off + size_bytes;
            blocks[tail_idx].size_bytes = orig_end - (best_aligned_off + size_bytes);
            blocks[tail_idx].generation = ++vmh->next_gen;
            blocks[tail_idx].align_bytes = 1ULL;
            blocks[tail_idx].device_handle = device_handle;
            blocks[tail_idx].state = KIRA_DXVK_VMH_STATE_FREE;
            blocks[tail_idx].hotness_i8 = 0;
        }
    }

    uint64_t gen = ++vmh->next_gen;
    kira_dxvk_vmh_block_t *alloc_blk = &blocks[target_idx];
    memset(alloc_blk, 0, sizeof(*alloc_blk));
    alloc_blk->base_off = best_aligned_off;
    alloc_blk->dev_off = best_aligned_off;
    alloc_blk->size_bytes = size_bytes;
    alloc_blk->generation = gen;
    alloc_blk->align_bytes = align_bytes;
    alloc_blk->device_handle = device_handle;
    alloc_blk->heap_class = heap_class;
    alloc_blk->state = KIRA_DXVK_VMH_STATE_COMMITTED;
    alloc_blk->hotness_i8 = req_hotness_i8;

    vmh->committed_bytes += size_bytes;
    if (align_bytes > vmh->max_align_bytes) {
        vmh->max_align_bytes = align_bytes;
    }

    int lrc = dxvk_vmh_append_log(vmh, KIRA_DXVK_VMH_OP_ALLOC, device_handle,
                                  best_aligned_off, size_bytes, gen,
                                  heap_class, best_score);
    if (lrc != 0) {
        alloc_blk->state = KIRA_DXVK_VMH_STATE_FREE;
        vmh->committed_bytes -= size_bytes;
        return lrc;
    }

    *out_dev_off = best_aligned_off;
    *out_generation = gen;
    *out_block_idx = target_idx;
    return 0;
}

/*
 * Contract: kira_dxvk_vmh_free_and_reclaim
 *   requires:   vmh != NULL (initialized), device_handle != 0 matching vmh->device_handle,
 *               block_idx < vmh->block_count, expected_gen matching live block generation.
 *   ensures:    rejects stale-gen/double-free and wrong-device frees (ABA-safe); bumps
 *               generation, transitions extent to FREE, releases page-aligned interior
 *               physical pages via kira_huge_dontneed(), coalesces adjacent FREE extents,
 *               and appends a SHA-256 chained FREE_RECLAIM log record.
 *   terminates: bounded by vmh->block_count.
 *   effects:    mutates meta_arena, log_arena, vmh metadata, and may invoke MADV_DONTNEED.
 */
static int kira_dxvk_vmh_free_and_reclaim(kira_dxvk_vmh_t *vmh,
                                          uint64_t device_handle,
                                          uint32_t block_idx,
                                          uint64_t expected_gen) {
    if (vmh == NULL || vmh->magic != KIRA_DXVK_VMH_MAGIC ||
        vmh->meta_arena.ptr == NULL || vmh->log_arena.ptr == NULL) {
        return -EINVAL;
    }
    if (device_handle == 0ULL || device_handle != vmh->device_handle) {
        return -EACCES;
    }
    if (block_idx >= vmh->block_count) {
        return -ERANGE;
    }
    if (vmh->log_count >= vmh->log_cap) {
        return -ENOSPC;
    }
    if (vmh->seq == UINT64_MAX) {
        return -EOVERFLOW;
    }

    kira_dxvk_vmh_block_t *blocks = (kira_dxvk_vmh_block_t *)vmh->meta_arena.ptr;
    kira_dxvk_vmh_block_t *blk = &blocks[block_idx];
    if (blk->state != KIRA_DXVK_VMH_STATE_COMMITTED ||
        blk->device_handle != device_handle ||
        blk->generation != expected_gen) {
        return -ESTALE;
    }
    if (vmh->next_gen == UINT64_MAX) {
        return -EOVERFLOW;
    }

    uint64_t freed_off = blk->base_off;
    uint64_t freed_size = blk->size_bytes;
    uint32_t freed_class = blk->heap_class;
    uint64_t new_gen = ++vmh->next_gen;

    blk->state = KIRA_DXVK_VMH_STATE_FREE;
    blk->generation = new_gen;
    blk->hotness_i8 = 0;
    blk->heap_class = 0U;
    if (vmh->committed_bytes >= freed_size) {
        vmh->committed_bytes -= freed_size;
    } else {
        vmh->committed_bytes = 0ULL;
    }

    /* Best-effort physical page reclaim on page-aligned interior span. */
    if (vmh->vram_arena.mapped_len > 0U && vmh->vram_arena.ptr != NULL) {
        uint64_t page_sz = 4096ULL;
#if defined(__unix__) || defined(__APPLE__)
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0) {
            page_sz = (uint64_t)ps;
        }
#endif
        bool ok = false;
        uint64_t start = dxvk_vmh_align_up_u64(freed_off, page_sz, &ok);
        if (ok && freed_off <= UINT64_MAX - freed_size) {
            uint64_t end = freed_off + freed_size;
            if (end > start) {
                uint64_t len = (end - start) & ~(page_sz - 1ULL);
                if (len >= page_sz &&
                    start <= (uint64_t)vmh->vram_arena.mapped_len &&
                    len <= (uint64_t)vmh->vram_arena.mapped_len - start) {
                    (void)kira_huge_dontneed(
                        (uint8_t *)vmh->vram_arena.ptr + (size_t)start, (size_t)len);
                }
            }
        }
    }

    /* Coalesce adjacent FREE extents (forward then backward). */
    while (block_idx + 1U < vmh->block_count) {
        kira_dxvk_vmh_block_t *next = &blocks[block_idx + 1U];
        if (next->state == KIRA_DXVK_VMH_STATE_FREE &&
            blocks[block_idx].base_off <= UINT64_MAX - blocks[block_idx].size_bytes &&
            blocks[block_idx].base_off + blocks[block_idx].size_bytes == next->base_off &&
            blocks[block_idx].size_bytes <= UINT64_MAX - next->size_bytes) {
            blocks[block_idx].size_bytes += next->size_bytes;
            blocks[block_idx].generation = new_gen;
            if (block_idx + 2U < vmh->block_count) {
                memmove(&blocks[block_idx + 1U],
                        &blocks[block_idx + 2U],
                        (size_t)(vmh->block_count - (block_idx + 2U)) * sizeof(blocks[0]));
            }
            vmh->block_count--;
        } else {
            break;
        }
    }
    while (block_idx > 0U) {
        kira_dxvk_vmh_block_t *prev = &blocks[block_idx - 1U];
        if (prev->state == KIRA_DXVK_VMH_STATE_FREE &&
            prev->base_off <= UINT64_MAX - prev->size_bytes &&
            prev->base_off + prev->size_bytes == blocks[block_idx].base_off &&
            prev->size_bytes <= UINT64_MAX - blocks[block_idx].size_bytes) {
            prev->size_bytes += blocks[block_idx].size_bytes;
            prev->generation = new_gen;
            if (block_idx + 1U < vmh->block_count) {
                memmove(&blocks[block_idx],
                        &blocks[block_idx + 1U],
                        (size_t)(vmh->block_count - (block_idx + 1U)) * sizeof(blocks[0]));
            }
            vmh->block_count--;
            block_idx--;
        } else {
            break;
        }
    }

    return dxvk_vmh_append_log(vmh, KIRA_DXVK_VMH_OP_FREE_RECLAIM, device_handle,
                               freed_off, freed_size, new_gen, freed_class, 0);
}

/*
 * Contract: kira_dxvk_vmh_verify_replay
 *   requires:   vmh != NULL (initialized).
 *   ensures:    pure read-only constant-time SHA-256 chain replay over
 *               log_arena[0..log_count), verifying monotonic seq, score_i8 in [0..126],
 *               prev_sha256 links, per-entry digests, and final vmh->chain_sha256.
 *   terminates: bounded by vmh->log_count.
 *   effects:    writes optional *out_bad_index only.
 */
static int kira_dxvk_vmh_verify_replay(const kira_dxvk_vmh_t *vmh,
                                       uint32_t *out_bad_index) {
    if (out_bad_index != NULL) {
        *out_bad_index = 0U;
    }
    if (vmh == NULL || vmh->magic != KIRA_DXVK_VMH_MAGIC ||
        vmh->log_arena.ptr == NULL || vmh->log_count > vmh->log_cap) {
        return -EINVAL;
    }

    const kira_dxvk_vmh_log_t *logs = (const kira_dxvk_vmh_log_t *)vmh->log_arena.ptr;
    uint8_t running[KIRA_DXVK_VMH_DIGEST_SIZE];
    memset(running, 0, sizeof(running));

    for (uint32_t i = 0U; i < vmh->log_count; ++i) {
        const kira_dxvk_vmh_log_t *rec = &logs[i];
        if (rec->seq != (uint64_t)i + 1ULL ||
            rec->score_i8 < 0 || rec->score_i8 >= 127 ||
            !dxvk_vmh_ct_equal_32(rec->prev_sha256, running)) {
            if (out_bad_index != NULL) {
                *out_bad_index = i;
            }
            return -EBADMSG;
        }
        uint8_t expected[KIRA_DXVK_VMH_DIGEST_SIZE];
        dxvk_vmh_compute_entry_sha256(running, rec, expected);
        if (!dxvk_vmh_ct_equal_32(rec->entry_sha256, expected)) {
            if (out_bad_index != NULL) {
                *out_bad_index = i;
            }
            return -EBADMSG;
        }
        memcpy(running, expected, KIRA_DXVK_VMH_DIGEST_SIZE);
    }

    if (!dxvk_vmh_ct_equal_32(running, vmh->chain_sha256)) {
        if (out_bad_index != NULL) {
            *out_bad_index = vmh->log_count;
        }
        return -EBADMSG;
    }
    return 0;
}

/*
 * Contract: kira_dxvk_vmh_selftest
 *   requires:   none.
 *   ensures:    verifies fail-closed device_handle == 0 rejection, > 4 MiB HugePage
 *               reservation (6 MiB), aligned allocation + sentinel 127 rejection,
 *               ABA-safe stale-gen double-free rejection, coalescing/reclaim, and
 *               tampered-log SHA-256 replay failure (0 = pass).
 *   terminates: O(1) fixed test sequence.
 *   effects:    allocates and releases temporary 2 MiB HugePage arenas.
 */
static int kira_dxvk_vmh_selftest(void) {
    kira_dxvk_vmh_t vmh;
    const uint64_t dev = 0xD3D120001ULL;
    const uint64_t mib6 = 6ULL * 1024ULL * 1024ULL;
    const uint64_t mib2 = 2ULL * 1024ULL * 1024ULL;

    /* Fail closed on device_handle == 0. */
    if (kira_dxvk_vmh_init(&vmh, 0ULL, mib6, 64U, 64U) == 0) {
        kira_dxvk_vmh_destroy(&vmh);
        return -600;
    }

    /* > 4 MiB reservation backed by 2 MiB HugePage arenas. */
    if (kira_dxvk_vmh_init(&vmh, dev, mib6, 64U, 64U) != 0) {
        return -601;
    }
    int rc = 0;
    if (vmh.total_bytes < mib6) {
        rc = -602;
        goto cleanup;
    }

    /* Reject device_handle == 0 and sentinel 127 hotness on alloc. */
    uint64_t off1 = 0ULL, gen1 = 0ULL;
    uint32_t idx1 = 0U;
    if (kira_dxvk_vmh_alloc_aligned(&vmh, 0ULL, mib2, 4096ULL,
                                    KIRA_DXVK_VMH_CLASS_LOCAL, 16,
                                    &off1, &gen1, &idx1) == 0) {
        rc = -603;
        goto cleanup;
    }
    if (kira_dxvk_vmh_alloc_aligned(&vmh, dev, mib2, 4096ULL,
                                    KIRA_DXVK_VMH_CLASS_LOCAL, 127,
                                    &off1, &gen1, &idx1) == 0) {
        rc = -604;
        goto cleanup;
    }

    /* Valid aligned allocation > 2 MiB + second allocation. */
    if (kira_dxvk_vmh_alloc_aligned(&vmh, dev, mib2 + 65536ULL, 65536ULL,
                                    KIRA_DXVK_VMH_CLASS_LOCAL, 32,
                                    &off1, &gen1, &idx1) != 0) {
        rc = -605;
        goto cleanup;
    }
    if ((off1 & 65535ULL) != 0ULL) {
        rc = -606;
        goto cleanup;
    }

    /* Free and reclaim, then verify ABA-safe stale-gen double-free rejection. */
    if (kira_dxvk_vmh_free_and_reclaim(&vmh, dev, idx1, gen1) != 0) {
        rc = -607;
        goto cleanup;
    }
    if (kira_dxvk_vmh_free_and_reclaim(&vmh, dev, idx1, gen1) != -ESTALE) {
        rc = -608;
        goto cleanup;
    }
    if (vmh.committed_bytes != 0ULL || vmh.block_count != 1U) {
        rc = -609;
        goto cleanup;
    }

    /* Clean SHA-256 chain replay must pass. */
    uint32_t bad_idx = 0U;
    if (kira_dxvk_vmh_verify_replay(&vmh, &bad_idx) != 0) {
        rc = -610;
        goto cleanup;
    }

    /* Tampered log record must fail SHA-256 replay verification. */
    kira_dxvk_vmh_log_t *logs = (kira_dxvk_vmh_log_t *)vmh.log_arena.ptr;
    logs[1].size_bytes ^= 0x100ULL;
    if (kira_dxvk_vmh_verify_replay(&vmh, &bad_idx) != -EBADMSG || bad_idx != 1U) {
        rc = -611;
        goto cleanup;
    }

cleanup:
    kira_dxvk_vmh_destroy(&vmh);
    return rc;
}

