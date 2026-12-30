#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L

#include "kira_mac_bundle.h"
#include "kira_hugepage.h"

/*
 * Contract: kira_mac_bundle_module
 *   requires:   non-NULL bundle path / Mach-O / UDIF koly inputs with valid lengths.
 *   ensures:    enforces O_NOFOLLOW FD-pinned traversal, bounds-checked Mach-O/CDHash/koly parsing, and fail-closed Gatekeeper policy.
 *   terminates: bounded by KIRA_BUNDLE_PATH_MAX, KIRA_MACHO_MAX_LOAD_CMDS, KIRA_CS_MAX_CODE_SLOTS, and KIRA_MACHO_FAT_MAX_ARCHS.
 *   effects:    reads bundle FDs/buffers, optionally clones via FICLONE/openat(O_NOFOLLOW), and writes caller output structs only.
 */

#include <string.h>
#ifndef KIRA_SHA256_DIGEST_SIZE
#define KIRA_SHA256_DIGEST_SIZE 32u
#endif
/*
 * Contract: mb_ct_memcmp
 *   requires:   a != NULL, b != NULL (or n == 0).
 *   ensures:    returns 0 iff a[0..n-1] == b[0..n-1] in constant time.
 *   terminates: O(n)
 *   effects:    none (pure)
 */
static int mb_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff != 0;
}
/* Self-contained FIPS 180-4 SHA-256 (0 B .bss, zero external link dependency) */
typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} mb_sha256_ctx_t;

static const uint32_t mb_sha256_k[64] = {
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

/*
 * Contract: mb_rotr32
 *   requires:   0 < n < 32.
 *   ensures:    returns 32-bit right-rotation of x by n bits.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static inline uint32_t mb_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

/*
 * Contract: mb_sha256_block
 *   requires:   st != NULL (8 words), blk != NULL (64 bytes).
 *   ensures:    applies one FIPS 180-4 SHA-256 compression round to st.
 *   terminates: O(1) (64 rounds)
 *   effects:    updates st[0..7].
 */
static void mb_sha256_block(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               ((uint32_t)blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = mb_rotr32(w[i - 15], 7) ^ mb_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = mb_rotr32(w[i - 2], 17) ^ mb_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = mb_rotr32(e, 6) ^ mb_rotr32(e, 11) ^ mb_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + mb_sha256_k[i] + w[i];
        uint32_t S0 = mb_rotr32(a, 2) ^ mb_rotr32(a, 13) ^ mb_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/*
 * Contract: mb_sha256_init
 *   requires:   ctx != NULL.
 *   ensures:    initializes SHA-256 context with FIPS 180-4 IV.
 *   terminates: O(1)
 *   effects:    writes *ctx.
 */
static void mb_sha256_init(mb_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

/*
 * Contract: mb_sha256_update
 *   requires:   ctx != NULL, data != NULL (or len == 0).
 *   ensures:    absorbs len bytes into SHA-256 state.
 *   terminates: O(len)
 *   effects:    updates *ctx.
 */
static void mb_sha256_update(mb_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t need = 64u - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, need);
        mb_sha256_block(ctx->state, ctx->buf);
        ctx->buf_len = 0;
        off += need;
    }
    while (off + 64u <= len) {
        mb_sha256_block(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->buf_len = len - off;
        memcpy(ctx->buf, data + off, ctx->buf_len);
    }
}

/*
 * Contract: mb_sha256_final
 *   requires:   ctx != NULL, out != NULL (32 bytes).
 *   ensures:    pads final block and writes 32-byte SHA-256 digest to out.
 *   terminates: O(1)
 *   effects:    mutates *ctx; writes out[0..31].
 */
static void mb_sha256_final(mb_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        mb_sha256_block(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
    }
    mb_sha256_block(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

/*
 * Contract: mb_sha256
 *   requires:   data != NULL (or len == 0), out != NULL (32 bytes).
 *   ensures:    computes FIPS 180-4 SHA-256 of data[0..len-1] into out[0..31].
 *   terminates: O(len)
 *   effects:    writes out[0..31].
 */
static void mb_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    mb_sha256_ctx_t ctx;
    mb_sha256_init(&ctx);
    mb_sha256_update(&ctx, data, len);
    mb_sha256_final(&ctx, out);
}


#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#include <linux/fsverity.h>
#endif

#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

#define KIRA_CODE_RESOURCES_MIN_BYTES  32u
#define KIRA_CODE_RESOURCES_MAX_BYTES  (16u * 1024u * 1024u)

#define KIRA_BUNDLE_PATH_MAX           4096u
#define KIRA_BUNDLE_COMPONENT_MAX      255u
#define KIRA_BUNDLE_CLONE_MAX_BYTES    (64u * 1024u * 1024u)

#define KIRA_MACHO_MAGIC_32            0xFEEDFACEu
#define KIRA_MACHO_CIGAM_32            0xCEFAEDFEu
#define KIRA_MACHO_MAGIC_64            0xFEEDFACFu
#define KIRA_MACHO_CIGAM_64            0xCFFAEDFEu
#define KIRA_MACHO_FAT_MAGIC_32        0xCAFEBABEu
#define KIRA_MACHO_FAT_CIGAM_32        0xBEBAFECAu
#define KIRA_MACHO_FAT_MAGIC_64        0xCAFEBABFu
#define KIRA_MACHO_FAT_CIGAM_64        0xBFBAFECAu
#define KIRA_MACHO_FAT_MAX_ARCHS       64u

#define KIRA_LC_CODE_SIGNATURE         0x0000001Du
#define KIRA_MACHO_MAX_LOAD_CMDS       4096u
#define KIRA_CS_MAX_SUPERBLOB_BYTES    (64u * 1024u * 1024u)
#define KIRA_CS_MAX_CD_BYTES           (16u * 1024u * 1024u)
#define KIRA_CS_MAX_SPECIAL_SLOTS      64u
#define KIRA_CS_CD_HDR_MIN_BYTES       44u

/* ---------------- Overflow-safe & endian helpers ---------------- */

/*
 * Contract: be32
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    decodes big-endian uint32_t from p[0..3].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/*
 * Contract: le32
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    decodes little-endian uint32_t from p[0..3].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t le32(const uint8_t *p) {
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8)  | (uint32_t)p[0];
}

/*
 * Contract: be64
 *   requires:   p != NULL with >= 8 readable bytes.
 *   ensures:    decodes big-endian uint64_t from p[0..7].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t be64(const uint8_t *p) {
    return ((uint64_t)be32(p) << 32) | (uint64_t)be32(p + 4);
}

/*
 * Contract: le64
 *   requires:   p != NULL with >= 8 readable bytes.
 *   ensures:    decodes little-endian uint64_t from p[0..7].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t le64(const uint8_t *p) {
    return ((uint64_t)le32(p + 4) << 32) | (uint64_t)le32(p);
}

/*
 * Contract: read_u32_e
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    decodes uint32_t in big-endian (is_be) or little-endian order.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_u32_e(const uint8_t *p, bool is_be) {
    return is_be ? be32(p) : le32(p);
}

/*
 * Contract: read_u64_e
 *   requires:   p != NULL with >= 8 readable bytes.
 *   ensures:    decodes uint64_t in big-endian (is_be) or little-endian order.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t read_u64_e(const uint8_t *p, bool is_be) {
    return is_be ? be64(p) : le64(p);
}

/*
 * Contract: checked_add_size
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a + b iff a + b <= SIZE_MAX.
 *   terminates: O(1)
 *   effects:    writes *out on success.
 */
static bool checked_add_size(size_t a, size_t b, size_t *out) {
    if (a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Contract: checked_add_u64
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a + b iff a + b <= UINT64_MAX.
 *   terminates: O(1)
 *   effects:    writes *out on success.
 */
static bool checked_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Contract: has_illegal_xml_bytes
 *   requires:   buf != NULL or len == 0.
 *   ensures:    returns true iff buf[0..len-1] contains NUL, DEL (0x7F), or disallowed C0 control bytes.
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool has_illegal_xml_bytes(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = buf[i];
        if ((c < 0x20u && c != '\t' && c != '\n' && c != '\r') || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: is_all_zero_32
 *   requires:   buf != NULL (32 bytes).
 *   ensures:    returns true iff all 32 bytes are 0x00.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_all_zero_32(const uint8_t buf[32]) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        acc |= buf[i];
    }
    return acc == 0u;
}

/* ---------------- Path & FD confinement helpers ---------------- */

/*
 * Contract: validate_bundle_path
 *   requires:   p != NULL.
 *   ensures:    rejects empty paths, control chars, '\\', '..' traversal, >255B components,
 *               and paths whose derived Contents subpaths exceed KIRA_BUNDLE_PATH_MAX.
 *   terminates: O(min(strlen(p), KIRA_BUNDLE_PATH_MAX))
 *   effects:    writes *out_len (if non-NULL).
 */
static int validate_bundle_path(const char *p, size_t *out_len) {
    if (p == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }
    size_t len = 0u;
    const char *s = p;
    while (*s != '\0') {
        if (len >= KIRA_BUNDLE_PATH_MAX) {
            return KIRA_BUNDLE_ERR_OVERFLOW;
        }
        unsigned char c = (unsigned char)*s;
        if (c == '\\') {
            return KIRA_BUNDLE_ERR_TRAVERSAL;
        }
        if (c < 0x20u || c == 0x7Fu) {
            return KIRA_BUNDLE_ERR_INVAL;
        }
        s++;
        len++;
    }
    if (len == 0u) {
        return KIRA_BUNDLE_ERR_INVAL;
    }

    s = p;
    while (*s == '/') {
        s++;
    }
    while (*s != '\0') {
        const char *comp = s;
        size_t comp_len = 0u;
        while (*s != '\0' && *s != '/') {
            s++;
            comp_len++;
            if (comp_len > KIRA_BUNDLE_COMPONENT_MAX) {
                return KIRA_BUNDLE_ERR_OVERFLOW;
            }
        }
        if (comp_len == 2u && comp[0] == '.' && comp[1] == '.') {
            return KIRA_BUNDLE_ERR_TRAVERSAL;
        }
        while (*s == '/') {
            s++;
        }
    }

    /* Ensure derived Contents/Info.plist, Contents/MacOS/, and
     * Contents/_CodeSignature/CodeResources paths fit within KIRA_BUNDLE_PATH_MAX. */
    size_t plist_path_len = 0u;
    size_t cs_path_len = 0u;
    size_t macos_dir_len = 0u;
    if (!checked_add_size(len, sizeof("/Contents/Info.plist"), &plist_path_len) ||
        plist_path_len > KIRA_BUNDLE_PATH_MAX ||
        !checked_add_size(len, sizeof("/Contents/_CodeSignature/CodeResources"), &cs_path_len) ||
        cs_path_len > KIRA_BUNDLE_PATH_MAX ||
        !checked_add_size(len, sizeof("/Contents/MacOS/"), &macos_dir_len) ||
        macos_dir_len > KIRA_BUNDLE_PATH_MAX) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    if (out_len != NULL) {
        *out_len = len;
    }
    return KIRA_BUNDLE_OK;
}

/*
 * Contract: valid_exec_name
 *   requires:   none.
 *   ensures:    returns true iff name is a safe single path component (non-empty, <=255B, no '/', '\\', '.', '..', or control chars).
 *   terminates: O(min(strlen(name), KIRA_PLIST_MAX_STR))
 *   effects:    writes *out_len (if non-NULL).
 */
static bool valid_exec_name(const char *name, size_t *out_len) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    size_t len = strnlen(name, KIRA_PLIST_MAX_STR);
    if (len == 0u || len >= KIRA_PLIST_MAX_STR || len > KIRA_BUNDLE_COMPONENT_MAX) {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

/*
 * Contract: valid_bundle_id
 *   requires:   none.
 *   ensures:    returns true iff id is non-empty, < KIRA_PLIST_MAX_STR, and has no '/', '\\', '..', spaces, or control chars.
 *   terminates: O(min(strlen(id), KIRA_PLIST_MAX_STR))
 *   effects:    none (pure)
 */
static bool valid_bundle_id(const char *id) {
    if (id == NULL || id[0] == '\0') {
        return false;
    }
    size_t len = strnlen(id, KIRA_PLIST_MAX_STR);
    if (len == 0u || len >= KIRA_PLIST_MAX_STR) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (c == '/' || c == '\\' || c <= 0x20u || c == 0x7Fu) {
            return false;
        }
        if (i + 1u < len && id[i] == '.' && id[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: valid_optional_plist_str
 *   requires:   none.
 *   ensures:    returns true iff val is NULL/empty or < KIRA_PLIST_MAX_STR without '/', '\\', '..', or control chars.
 *   terminates: O(min(strlen(val), KIRA_PLIST_MAX_STR))
 *   effects:    none (pure)
 */
static bool valid_optional_plist_str(const char *val) {
    if (val == NULL || val[0] == '\0') {
        return true;
    }
    size_t len = strnlen(val, KIRA_PLIST_MAX_STR);
    if (len >= KIRA_PLIST_MAX_STR) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu) {
            return false;
        }
        if (i + 1u < len && val[i] == '.' && val[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: pread_exact_fd
 *   requires:   fd >= 0, buf != NULL.
 *   ensures:    reads exact len bytes from fd at offset without off_t overflow, retrying EINTR.
 *   terminates: O(len)
 *   effects:    preads fd; writes buf[0..len-1].
 */
static bool pread_exact_fd(int fd, uint8_t *buf, size_t len, uint64_t offset) {
    size_t got = 0u;
    while (got < len) {
        uint64_t cur_off = 0u;
        if (!checked_add_u64(offset, (uint64_t)got, &cur_off) ||
            cur_off > (uint64_t)INT64_MAX) {
            return false;
        }
        ssize_t n = pread(fd, buf + got, len - got, (off_t)cur_off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0 || (size_t)n > len - got) {
            return false;
        }
        got += (size_t)n;
    }
    return true;
}

/*
 * Contract: validate_exec_macho_header
 *   requires:   exec_fd >= 0.
 *   ensures:    validates Thin Mach-O magic or Fat Mach-O arch table bounds & non-overlap.
 *   terminates: bounded by nfat_arch <= KIRA_MACHO_FAT_MAX_ARCHS.
 *   effects:    preads exec_fd.
 */
static bool validate_exec_macho_header(int exec_fd, uint64_t exec_size) {
    if (exec_size < 4u) {
        return false;
    }
    uint8_t magic_bytes[4];
    if (!pread_exact_fd(exec_fd, magic_bytes, sizeof(magic_bytes), 0u)) {
        return false;
    }
    uint32_t magic = be32(magic_bytes);
    if (magic == KIRA_MACHO_MAGIC_32 || magic == KIRA_MACHO_CIGAM_32 ||
        magic == KIRA_MACHO_MAGIC_64 || magic == KIRA_MACHO_CIGAM_64) {
        return true;
    }
    if (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_CIGAM_32 ||
        magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64) {
        if (exec_size < 8u) {
            return false;
        }
        uint8_t nfat_bytes[4];
        if (!pread_exact_fd(exec_fd, nfat_bytes, sizeof(nfat_bytes), 4u)) {
            return false;
        }
        uint32_t nfat_arch = (magic == KIRA_MACHO_FAT_MAGIC_32 ||
                              magic == KIRA_MACHO_FAT_MAGIC_64)
                                 ? be32(nfat_bytes)
                                 : le32(nfat_bytes);
        if (nfat_arch == 0u || nfat_arch > KIRA_MACHO_FAT_MAX_ARCHS) {
            return false;
        }
        bool fat_be = (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_MAGIC_64);
        bool fat_64 = (magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64);
        uint64_t entry_size = fat_64 ? 32u : 20u;
        uint64_t table_end = 0u;
        if (!checked_add_u64(8u, (uint64_t)nfat_arch * entry_size, &table_end) ||
            table_end > exec_size) {
            return false;
        }
        uint64_t slice_starts[KIRA_MACHO_FAT_MAX_ARCHS];
        uint64_t slice_ends[KIRA_MACHO_FAT_MAX_ARCHS];
        for (uint32_t i = 0u; i < nfat_arch; i++) {
            uint8_t arch_buf[32];
            uint64_t ent_off = 8u + (uint64_t)i * entry_size;
            if (!pread_exact_fd(exec_fd, arch_buf, (size_t)entry_size, ent_off)) {
                return false;
            }
            uint64_t arch_off = fat_64 ? read_u64_e(arch_buf + 8, fat_be)
                                       : (uint64_t)read_u32_e(arch_buf + 8, fat_be);
            uint64_t arch_sz  = fat_64 ? read_u64_e(arch_buf + 16, fat_be)
                                       : (uint64_t)read_u32_e(arch_buf + 12, fat_be);
            uint64_t arch_end = 0u;
            if (arch_off < table_end || arch_sz < 28u ||
                !checked_add_u64(arch_off, arch_sz, &arch_end) ||
                arch_end > exec_size) {
                return false;
            }
            for (uint32_t j = 0u; j < i; j++) {
                if (arch_off < slice_ends[j] && slice_starts[j] < arch_end) {
                    return false;
                }
            }
            slice_starts[i] = arch_off;
            slice_ends[i] = arch_end;
        }
        return true;
    }
    return false;
}

/*
 * Contract: map_open_err
 *   requires:   none.
 *   ensures:    maps errno from open/openat(O_NOFOLLOW) to KIRA_BUNDLE_ERR_* fail-closed codes.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int map_open_err(int err) {
    if (err == ELOOP) {
        return KIRA_BUNDLE_ERR_SYMLINK;
    }
    if (err == ENAMETOOLONG) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }
    if (err == ENOENT || err == ENOTDIR) {
        return KIRA_BUNDLE_ERR_MISSING;
    }
    return KIRA_BUNDLE_ERR_INVAL;
}

/*
 * Contract: fd_has_quarantine_xattr
 *   requires:   fd >= 0.
 *   ensures:    returns true iff user.com.apple.quarantine or com.apple.quarantine xattr is present on fd.
 *   terminates: O(1)
 *   effects:    reads xattr metadata on fd.
 */
static bool fd_has_quarantine_xattr(int fd) {
    if (fgetxattr(fd, "user.com.apple.quarantine", NULL, 0) >= 0) {
        return true;
    }
    if (fgetxattr(fd, "com.apple.quarantine", NULL, 0) >= 0) {
        return true;
    }
    return false;
}

/*
 * Contract: read_fd_all
 *   requires:   fd >= 0, 0 < expected_size <= KIRA_PLIST_MAX_BYTES, hbuf_out != NULL.
 *   ensures:    reads exact expected_size bytes into *hbuf_out (2 MiB MADV_HUGEPAGE when >= 2 MiB)
 *               and rejects TOCTOU file growth.
 *   terminates: O(expected_size)
 *   effects:    reads fd; allocates *hbuf_out.
 */
static int read_fd_all(int fd, size_t expected_size, kira_huge_buf_t *hbuf_out) {
    if (fd < 0 || expected_size == 0u || expected_size > KIRA_PLIST_MAX_BYTES || hbuf_out == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }
    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc(expected_size, false, &hbuf)) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }
    uint8_t *buf = (uint8_t *)hbuf.ptr;
    size_t got = 0u;
    while (got < expected_size) {
        ssize_t n = read(fd, buf + got, expected_size - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            kira_huge_free(&hbuf);
            return KIRA_BUNDLE_ERR_INVAL;
        }
        if (n == 0) break;
        if ((size_t)n > expected_size - got) {
            kira_huge_free(&hbuf);
            return KIRA_BUNDLE_ERR_OVERFLOW;
        }
        got += (size_t)n;
    }
    if (got != expected_size) {
        kira_huge_free(&hbuf);
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    /* Detect TOCTOU file growth past the bounded stat size */
    for (;;) {
        uint8_t extra = 0;
        ssize_t tail = read(fd, &extra, 1u);
        if (tail < 0) {
            if (errno == EINTR) continue;
            kira_huge_free(&hbuf);
            return KIRA_BUNDLE_ERR_INVAL;
        }
        if (tail > 0) {
            kira_huge_free(&hbuf);
            return KIRA_BUNDLE_ERR_OVERFLOW;
        }
        break;
    }
    *hbuf_out = hbuf;
    return KIRA_BUNDLE_OK;
}

/* Validate Contents/_CodeSignature/CodeResources as a bounded XML plist
 * containing Apple seal dictionary markers, returning the pinned buffer for
 * CDHash special-slot (-3) verification without re-reading. */
/*
 * Contract: validate_code_resources_fd
 *   requires:   cr_fd >= 0.
 *   ensures:    reads bounded CodeResources XML plist, verifies Apple seal dict keys,
 *               and returns pinned buffer in *hbuf_out (2 MiB MADV_HUGEPAGE when >= 2 MiB).
 *   terminates: O(file_size) bounded by KIRA_CODE_RESOURCES_MAX_BYTES.
 *   effects:    reads cr_fd; allocates *hbuf_out (if non-NULL).
 */
static bool validate_code_resources_fd(int cr_fd, kira_huge_buf_t *hbuf_out, size_t *len_out) {
    if (hbuf_out != NULL) {
        memset(hbuf_out, 0, sizeof(*hbuf_out));
    }
    if (len_out != NULL) {
        *len_out = 0u;
    }
    if (cr_fd < 0) {
        return false;
    }

    struct stat cs_st;
    if (fstat(cr_fd, &cs_st) != 0 || !S_ISREG(cs_st.st_mode)) {
        return false;
    }
    if (cs_st.st_size <= 0 || (uint64_t)cs_st.st_size > KIRA_CODE_RESOURCES_MAX_BYTES) {
        return false;
    }

    size_t sz = (size_t)cs_st.st_size;
    if (sz < KIRA_CODE_RESOURCES_MIN_BYTES) {
        return false;
    }

    size_t alloc_sz = 0u;
    if (!checked_add_size(sz, 1u, &alloc_sz)) {
        return false;
    }
    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc(alloc_sz, false, &hbuf)) {
        return false;
    }
    char *text = (char *)hbuf.ptr;
    size_t got = 0u;
    while (got < sz) {
        ssize_t n = read(cr_fd, text + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            kira_huge_free(&hbuf);
            return false;
        }
        if (n == 0) break;
        if ((size_t)n > sz - got) {
            kira_huge_free(&hbuf);
            return false;
        }
        got += (size_t)n;
    }
    if (got != sz) {
        kira_huge_free(&hbuf);
        return false;
    }
    /* Reject TOCTOU file growth past the bounded stat size */
    for (;;) {
        uint8_t extra = 0;
        ssize_t tail = read(cr_fd, &extra, 1u);
        if (tail < 0) {
            if (errno == EINTR) continue;
            kira_huge_free(&hbuf);
            return false;
        }
        if (tail > 0) {
            kira_huge_free(&hbuf);
            return false;
        }
        break;
    }
    text[sz] = '\0';

    /* Reject embedded NUL and illegal XML control bytes */
    if (has_illegal_xml_bytes((const uint8_t *)text, sz)) {
        kira_huge_free(&hbuf);
        return false;
    }

    /* Enforce full bounded XML plist grammar (depth, node count, no DTD/XXE) */
    kira_plist_info_t cr_plist;
    if (kira_plist_parse_buf((const uint8_t *)text, sz, &cr_plist) != KIRA_PLIST_OK ||
        cr_plist.is_binary) {
        kira_huge_free(&hbuf);
        return false;
    }

    bool valid = false;
    const char *p_open     = strstr(text, "<plist");
    const char *p_dict     = (p_open != NULL) ? strstr(p_open, "<dict>") : NULL;
    const char *p_dict_end = (p_dict != NULL) ? strstr(p_dict, "</dict>") : NULL;
    const char *p_close    = (p_dict_end != NULL) ? strstr(p_dict_end, "</plist>") : NULL;
    if (p_open != NULL && p_dict != NULL && p_dict_end != NULL && p_close != NULL) {
        const char *k_files  = strstr(p_dict, "<key>files</key>");
        const char *k_files2 = strstr(p_dict, "<key>files2</key>");
        const char *k_rules  = strstr(p_dict, "<key>rules</key>");
        if ((k_files  != NULL && k_files  < p_dict_end) ||
            (k_files2 != NULL && k_files2 < p_dict_end) ||
            (k_rules  != NULL && k_rules  < p_dict_end)) {
            valid = true;
        }
    }

    if (!valid) {
        kira_huge_free(&hbuf);
        return false;
    }

    if (hbuf_out != NULL && len_out != NULL) {
        *hbuf_out = hbuf;
        *len_out = sz;
    } else {
        kira_huge_free(&hbuf);
    }
    return true;
}

/* ---------------- FD-Pinned Mach-O CDHash, fs-verity & CoW Clone ---------------- */

/*
 * Contract: resolve_macho_slice
 *   requires:   exec_fd >= 0, slice_off_out != NULL, slice_size_out != NULL.
 *   ensures:    resolves Thin Mach-O or first Fat Mach-O slice with bounds & overlap checks.
 *   terminates: bounded by KIRA_MACHO_FAT_MAX_ARCHS.
 *   effects:    preads exec_fd; writes *slice_off_out and *slice_size_out.
 */
static int resolve_macho_slice(int exec_fd, uint64_t exec_size,
                               uint64_t *slice_off_out, uint64_t *slice_size_out) {
    if (exec_size < 4u) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    uint8_t magic_bytes[4];
    if (!pread_exact_fd(exec_fd, magic_bytes, sizeof(magic_bytes), 0u)) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    uint32_t magic = be32(magic_bytes);
    if (magic == KIRA_MACHO_MAGIC_32 || magic == KIRA_MACHO_CIGAM_32 ||
        magic == KIRA_MACHO_MAGIC_64 || magic == KIRA_MACHO_CIGAM_64) {
        *slice_off_out = 0u;
        *slice_size_out = exec_size;
        return KIRA_BUNDLE_OK;
    }
    if (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_CIGAM_32 ||
        magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64) {
        bool fat_be = (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_MAGIC_64);
        bool fat_64 = (magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64);
        if (exec_size < 8u) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint8_t nfat_bytes[4];
        if (!pread_exact_fd(exec_fd, nfat_bytes, sizeof(nfat_bytes), 4u)) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint32_t nfat_arch = read_u32_e(nfat_bytes, fat_be);
        if (nfat_arch == 0u || nfat_arch > KIRA_MACHO_FAT_MAX_ARCHS) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint64_t entry_size = fat_64 ? 32u : 20u;
        uint64_t table_end = 0u;
        if (!checked_add_u64(8u, (uint64_t)nfat_arch * entry_size, &table_end) ||
            table_end > exec_size) {
            return KIRA_BUNDLE_ERR_OVERFLOW;
        }
        uint64_t slice_starts[KIRA_MACHO_FAT_MAX_ARCHS];
        uint64_t slice_ends[KIRA_MACHO_FAT_MAX_ARCHS];
        for (uint32_t i = 0u; i < nfat_arch; i++) {
            uint8_t arch_buf[32];
            uint64_t ent_off = 8u + (uint64_t)i * entry_size;
            if (!pread_exact_fd(exec_fd, arch_buf, (size_t)entry_size, ent_off)) {
                return KIRA_BUNDLE_ERR_FORMAT;
            }
            uint64_t arch_off = fat_64 ? read_u64_e(arch_buf + 8, fat_be)
                                       : (uint64_t)read_u32_e(arch_buf + 8, fat_be);
            uint64_t arch_sz  = fat_64 ? read_u64_e(arch_buf + 16, fat_be)
                                       : (uint64_t)read_u32_e(arch_buf + 12, fat_be);
            uint64_t arch_end = 0u;
            if (arch_off < table_end || arch_sz < 28u ||
                !checked_add_u64(arch_off, arch_sz, &arch_end) ||
                arch_end > exec_size) {
                return KIRA_BUNDLE_ERR_OVERFLOW;
            }
            for (uint32_t j = 0u; j < i; j++) {
                if (arch_off < slice_ends[j] && slice_starts[j] < arch_end) {
                    return KIRA_BUNDLE_ERR_FORMAT;
                }
            }
            slice_starts[i] = arch_off;
            slice_ends[i] = arch_end;
        }
        *slice_off_out = slice_starts[0];
        *slice_size_out = slice_ends[0] - slice_starts[0];
        return KIRA_BUNDLE_OK;
    }
    return KIRA_BUNDLE_ERR_FORMAT;
}

/*
 * Contract: sha256_fd_range
 *   requires:   fd >= 0, out_digest != NULL.
 *   ensures:    hashes [offset, offset + len) from fd into out_digest[0..31] without integer overflow.
 *   terminates: O(len)
 *   effects:    preads fd; writes out_digest[0..31].
 */
static bool sha256_fd_range(int fd, uint64_t offset, uint64_t len, uint8_t out_digest[32]) {
    mb_sha256_ctx_t ctx;
    mb_sha256_init(&ctx);

    uint8_t io_buf[4096];
    uint64_t pos = 0u;
    while (pos < len) {
        uint64_t remain = len - pos;
        size_t chunk = (remain < sizeof(io_buf)) ? (size_t)remain : sizeof(io_buf);
        uint64_t read_off = 0u;
        if (!checked_add_u64(offset, pos, &read_off)) {
            return false;
        }
        if (!pread_exact_fd(fd, io_buf, chunk, read_off)) {
            return false;
        }
        mb_sha256_update(&ctx, io_buf, chunk);
        pos += (uint64_t)chunk;
    }
    mb_sha256_final(&ctx, out_digest);
    return true;
}

/*
 * Contract: kira_mac_bundle_verify_cdhash_fd
 *   requires:   exec_fd >= 0, exec_size >= 28, plist_buf != NULL, cr_buf != NULL, out_cdhash != NULL, out_cr_sealed != NULL.
 *   ensures:    verifies Mach-O LC_CODE_SIGNATURE CodeDirectory page slots and special slots -1/-3 with TOCTOU re-stat.
 *   terminates: bounded by ncmds <= KIRA_MACHO_MAX_LOAD_CMDS and cd_n_code <= KIRA_CS_MAX_CODE_SLOTS.
 *   effects:    fstats/preads exec_fd, allocates temporary CodeDirectory buffer, writes *out_cdhash and *out_cr_sealed.
 */
int kira_mac_bundle_verify_cdhash_fd(int exec_fd, uint64_t exec_size,
                                     const uint8_t *plist_buf, size_t plist_len,
                                     const uint8_t *cr_buf, size_t cr_len,
                                     uint8_t out_cdhash[32],
                                     bool *out_cr_sealed) {
    if (out_cdhash != NULL) {
        memset(out_cdhash, 0, 32u);
    }
    if (out_cr_sealed != NULL) {
        *out_cr_sealed = false;
    }
    if (exec_fd < 0 || exec_size < 28u ||
        plist_buf == NULL || plist_len == 0u ||
        cr_buf == NULL || cr_len == 0u ||
        out_cdhash == NULL || out_cr_sealed == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }

    struct stat st_before;
    if (fstat(exec_fd, &st_before) != 0 || !S_ISREG(st_before.st_mode) ||
        st_before.st_size <= 0 || (uint64_t)st_before.st_size != exec_size) {
        return KIRA_BUNDLE_ERR_INVAL;
    }

    uint64_t slice_off = 0u;
    uint64_t slice_size = 0u;
    int rc = resolve_macho_slice(exec_fd, exec_size, &slice_off, &slice_size);
    if (rc != KIRA_BUNDLE_OK) {
        return rc;
    }

    uint8_t hdr[32];
    memset(hdr, 0, sizeof(hdr));
    if (slice_size < 28u || !pread_exact_fd(exec_fd, hdr, 28u, slice_off)) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    uint32_t magic = be32(hdr);
    bool is_64 = false;
    bool is_be = false;
    if (magic == KIRA_MACHO_MAGIC_64) {
        is_64 = true;
        is_be = true;
    } else if (magic == KIRA_MACHO_CIGAM_64) {
        is_64 = true;
        is_be = false;
    } else if (magic == KIRA_MACHO_MAGIC_32) {
        is_64 = false;
        is_be = true;
    } else if (magic == KIRA_MACHO_CIGAM_32) {
        is_64 = false;
        is_be = false;
    } else {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t hdr_size = is_64 ? 32u : 28u;
    if (slice_size < hdr_size) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint32_t ncmds = read_u32_e(hdr + 16, is_be);
    uint32_t sizeofcmds = read_u32_e(hdr + 20, is_be);
    uint64_t cmds_end = 0u;
    if (ncmds == 0u || ncmds > KIRA_MACHO_MAX_LOAD_CMDS ||
        !checked_add_u64(hdr_size, (uint64_t)sizeofcmds, &cmds_end) ||
        cmds_end > slice_size) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    bool found_cs = false;
    uint32_t cs_dataoff = 0u;
    uint32_t cs_datasize = 0u;
    uint64_t cmd_pos = hdr_size;
    for (uint32_t i = 0u; i < ncmds; i++) {
        uint64_t cmd_hdr_end = 0u;
        if (!checked_add_u64(cmd_pos, 8u, &cmd_hdr_end) || cmd_hdr_end > cmds_end) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint8_t lc[16];
        uint64_t file_cmd_off = 0u;
        if (!checked_add_u64(slice_off, cmd_pos, &file_cmd_off) ||
            !pread_exact_fd(exec_fd, lc, 8u, file_cmd_off)) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint32_t cmd = read_u32_e(lc, is_be);
        uint32_t cmdsize = read_u32_e(lc + 4, is_be);
        uint32_t align_mask = is_64 ? 7u : 3u;
        uint64_t next_pos = 0u;
        if (cmd == 0u || cmdsize < 8u || (cmdsize & align_mask) != 0u ||
            !checked_add_u64(cmd_pos, (uint64_t)cmdsize, &next_pos) ||
            next_pos > cmds_end) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        if (cmd == KIRA_LC_CODE_SIGNATURE) {
            if (found_cs || cmdsize != 16u ||
                !pread_exact_fd(exec_fd, lc + 8, 8u, file_cmd_off + 8u)) {
                return KIRA_BUNDLE_ERR_FORMAT;
            }
            cs_dataoff = read_u32_e(lc + 8, is_be);
            cs_datasize = read_u32_e(lc + 12, is_be);
            found_cs = true;
        }
        cmd_pos = next_pos;
    }

    if (cmd_pos != cmds_end) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    if (!found_cs) {
        return KIRA_BUNDLE_ERR_MISSING;
    }

    uint64_t cs_end = 0u;
    if (cs_datasize < 12u || cs_datasize > KIRA_CS_MAX_SUPERBLOB_BYTES ||
        (uint64_t)cs_dataoff < cmds_end ||
        !checked_add_u64((uint64_t)cs_dataoff, (uint64_t)cs_datasize, &cs_end) ||
        cs_end > slice_size) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    uint64_t sb_file_off = 0u;
    if (!checked_add_u64(slice_off, (uint64_t)cs_dataoff, &sb_file_off)) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    uint8_t sb_hdr[12];
    if (!pread_exact_fd(exec_fd, sb_hdr, sizeof(sb_hdr), sb_file_off)) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    uint32_t sb_magic = be32(sb_hdr);
    uint32_t sb_len = be32(sb_hdr + 4);
    uint32_t sb_count = be32(sb_hdr + 8);
    if (sb_magic != KIRA_CS_MAGIC_SUPERBLOB ||
        sb_len < 12u || sb_len > cs_datasize ||
        sb_count == 0u || sb_count > KIRA_CS_MAX_SUPERBLOB_BLOBS) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t idx_table_end = 0u;
    if (!checked_add_u64(12u, (uint64_t)sb_count * 8u, &idx_table_end) ||
        idx_table_end > (uint64_t)sb_len) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    bool found_cd = false;
    uint32_t cd_rel_off = 0u;
    for (uint32_t i = 0u; i < sb_count; i++) {
        uint8_t idx_entry[8];
        uint64_t idx_off = 0u;
        if (!checked_add_u64(sb_file_off, 12u + (uint64_t)i * 8u, &idx_off) ||
            !pread_exact_fd(exec_fd, idx_entry, sizeof(idx_entry), idx_off)) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        uint32_t blob_type = be32(idx_entry);
        uint32_t blob_off = be32(idx_entry + 4);
        if (blob_type == KIRA_CS_SLOT_CODEDIRECTORY) {
            if (found_cd) {
                return KIRA_BUNDLE_ERR_FORMAT;
            }
            cd_rel_off = blob_off;
            found_cd = true;
        }
    }
    if (!found_cd) {
        return KIRA_BUNDLE_ERR_MISSING;
    }

    uint64_t cd_hdr_end = 0u;
    if ((uint64_t)cd_rel_off < idx_table_end ||
        !checked_add_u64((uint64_t)cd_rel_off, KIRA_CS_CD_HDR_MIN_BYTES, &cd_hdr_end) ||
        cd_hdr_end > (uint64_t)sb_len) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    uint64_t cd_file_off = 0u;
    if (!checked_add_u64(sb_file_off, (uint64_t)cd_rel_off, &cd_file_off)) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    uint8_t cd_hdr[KIRA_CS_CD_HDR_MIN_BYTES];
    if (!pread_exact_fd(exec_fd, cd_hdr, sizeof(cd_hdr), cd_file_off)) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint32_t cd_magic         = be32(cd_hdr + 0);
    uint32_t cd_length        = be32(cd_hdr + 4);
    uint32_t cd_version       = be32(cd_hdr + 8);
    uint32_t cd_hash_offset   = be32(cd_hdr + 16);
    uint32_t cd_n_special     = be32(cd_hdr + 24);
    uint32_t cd_n_code        = be32(cd_hdr + 28);
    uint32_t cd_code_limit    = be32(cd_hdr + 32);
    uint8_t  cd_hash_size     = cd_hdr[36];
    uint8_t  cd_hash_type     = cd_hdr[37];
    uint8_t  cd_page_shift    = cd_hdr[39];

    uint64_t cd_end = 0u;
    if (cd_magic != KIRA_CS_MAGIC_CODEDIRECTORY ||
        cd_length < KIRA_CS_CD_HDR_MIN_BYTES ||
        cd_length > KIRA_CS_MAX_CD_BYTES ||
        !checked_add_u64((uint64_t)cd_rel_off, (uint64_t)cd_length, &cd_end) ||
        cd_end > (uint64_t)sb_len ||
        cd_version < 0x20000u ||
        cd_hash_size != KIRA_SHA256_DIGEST_SIZE ||
        cd_hash_type != KIRA_CS_HASH_TYPE_SHA256 ||
        cd_n_special < 3u || cd_n_special > KIRA_CS_MAX_SPECIAL_SLOTS ||
        cd_n_code == 0u || cd_n_code > KIRA_CS_MAX_CODE_SLOTS ||
        cd_code_limit == 0u || (uint64_t)cd_code_limit < cmds_end ||
        cd_code_limit > cs_dataoff) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t page_bytes = 0u;
    if (cd_page_shift == 0u) {
        if (cd_n_code != 1u) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        page_bytes = (uint64_t)cd_code_limit;
    } else if (cd_page_shift >= 9u && cd_page_shift <= 16u) {
        page_bytes = 1ULL << cd_page_shift;
    } else {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t expected_slots = ((uint64_t)cd_code_limit + page_bytes - 1u) / page_bytes;
    if (expected_slots != (uint64_t)cd_n_code) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t special_bytes = (uint64_t)cd_n_special * (uint64_t)cd_hash_size;
    uint64_t code_bytes = (uint64_t)cd_n_code * (uint64_t)cd_hash_size;
    uint64_t min_hash_off = 0u;
    uint64_t hash_table_end = 0u;
    if (!checked_add_u64(KIRA_CS_CD_HDR_MIN_BYTES, special_bytes, &min_hash_off) ||
        (uint64_t)cd_hash_offset < min_hash_off ||
        !checked_add_u64((uint64_t)cd_hash_offset, code_bytes, &hash_table_end) ||
        hash_table_end > (uint64_t)cd_length) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    kira_huge_buf_t cd_hbuf;
    if (!kira_huge_alloc((size_t)cd_length, false, &cd_hbuf)) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }
    uint8_t *cd_buf = (uint8_t *)cd_hbuf.ptr;
    if (!pread_exact_fd(exec_fd, cd_buf, (size_t)cd_length, cd_file_off)) {
        kira_huge_free(&cd_hbuf);
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    /* Verify code page slots 0 .. nCodeSlots - 1 on pinned exec_fd */
    for (uint32_t slot = 0u; slot < cd_n_code; slot++) {
        uint64_t rel_page_off = (uint64_t)slot * page_bytes;
        uint64_t remain = (uint64_t)cd_code_limit - rel_page_off;
        uint64_t chunk = (remain < page_bytes) ? remain : page_bytes;
        uint64_t abs_page_off = 0u;
        if (!checked_add_u64(slice_off, rel_page_off, &abs_page_off)) {
            kira_huge_free(&cd_hbuf);
            return KIRA_BUNDLE_ERR_OVERFLOW;
        }
        uint8_t page_digest[KIRA_SHA256_DIGEST_SIZE];
        if (!sha256_fd_range(exec_fd, abs_page_off, chunk, page_digest)) {
            kira_huge_free(&cd_hbuf);
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        const uint8_t *expected_slot = cd_buf + (size_t)cd_hash_offset + (size_t)slot * 32u;
        if (mb_ct_memcmp(page_digest, expected_slot, 32u) != 0) {
            kira_huge_free(&cd_hbuf);
            return KIRA_BUNDLE_ERR_FORMAT;
        }
    }

    /* Verify special slot -1 (Info.plist) */
    const uint8_t *slot_plist = cd_buf + (size_t)cd_hash_offset - 1u * 32u;
    uint8_t plist_digest[KIRA_SHA256_DIGEST_SIZE];
    mb_sha256(plist_buf, plist_len, plist_digest);
    if (is_all_zero_32(slot_plist) ||
        mb_ct_memcmp(plist_digest, slot_plist, 32u) != 0) {
        kira_huge_free(&cd_hbuf);
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    /* Verify special slot -3 (CodeResources) */
    const uint8_t *slot_cr = cd_buf + (size_t)cd_hash_offset - 3u * 32u;
    uint8_t cr_digest[KIRA_SHA256_DIGEST_SIZE];
    mb_sha256(cr_buf, cr_len, cr_digest);
    if (is_all_zero_32(slot_cr) ||
        mb_ct_memcmp(cr_digest, slot_cr, 32u) != 0) {
        kira_huge_free(&cd_hbuf);
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    /* Compute final SHA-256 CDHash over the verified CodeDirectory blob */
    uint8_t computed_cdhash[KIRA_SHA256_DIGEST_SIZE];
    mb_sha256(cd_buf, (size_t)cd_length, computed_cdhash);
    kira_huge_free(&cd_hbuf);

    /* Post-hash TOCTOU inode and size cross-check on pinned exec_fd */
    struct stat st_after;
    if (fstat(exec_fd, &st_after) != 0 || !S_ISREG(st_after.st_mode) ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino ||
        st_after.st_size != st_before.st_size) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    memcpy(out_cdhash, computed_cdhash, 32u);
    *out_cr_sealed = true;
    return KIRA_BUNDLE_OK;
}

/*
 * Contract: kira_mac_bundle_measure_fsverity_fd
 *   requires:   fd >= 0, out_measured != NULL, out_digest != NULL.
 *   ensures:    probes FS_IOC_MEASURE_VERITY on regular file fd and outputs SHA-256 fs-verity digest if enabled.
 *   terminates: O(1)
 *   effects:    fstat/ioctl on fd; writes *out_measured and out_digest[0..31].
 */
int kira_mac_bundle_measure_fsverity_fd(int fd, bool *out_measured, uint8_t out_digest[32]) {
    if (out_measured != NULL) {
        *out_measured = false;
    }
    if (out_digest != NULL) {
        memset(out_digest, 0, 32u);
    }
    if (fd < 0 || out_measured == NULL || out_digest == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return KIRA_BUNDLE_ERR_INVAL;
    }

#if defined(__linux__) && defined(FS_IOC_MEASURE_VERITY)
    union {
        struct fsverity_digest hdr;
        uint8_t raw[sizeof(struct fsverity_digest) + 32u];
    } measure_buf;
    memset(&measure_buf, 0, sizeof(measure_buf));
    measure_buf.hdr.digest_size = 32u;

    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &measure_buf.hdr) == 0) {
        if (measure_buf.hdr.digest_algorithm == FS_VERITY_HASH_ALG_SHA256 &&
            measure_buf.hdr.digest_size == 32u) {
            memcpy(out_digest, measure_buf.raw + sizeof(struct fsverity_digest), 32u);
            *out_measured = true;
            return KIRA_BUNDLE_OK;
        }
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    int err = errno;
    if (err == EOPNOTSUPP || err == ENOTTY || err == ENODATA ||
        err == EINVAL || err == ENOSYS) {
        *out_measured = false;
        return KIRA_BUNDLE_OK;
    }
    return KIRA_BUNDLE_ERR_INVAL;
#else
    *out_measured = false;
    return KIRA_BUNDLE_OK;
#endif
}

/*
 * Contract: kira_mac_bundle_clone_file_cow
 *   requires:   src_fd >= 0, dst_dirfd >= 0, valid_exec_name(dst_name).
 *   ensures:    clones src_fd to dst_dirfd/dst_name via FICLONE (or bounded copy if !require_cow) with O_EXCL|O_NOFOLLOW and TOCTOU re-stat.
 *   terminates: bounded by src_st.st_size <= KIRA_BUNDLE_CLONE_MAX_BYTES.
 *   effects:    creates/writes dst_name under dst_dirfd (unlinks on error); writes *used_cow_out (if non-NULL).
 */
int kira_mac_bundle_clone_file_cow(int src_fd, int dst_dirfd, const char *dst_name,
                                   bool require_cow, bool *used_cow_out) {
    if (used_cow_out != NULL) {
        *used_cow_out = false;
    }
    if (src_fd < 0 || dst_dirfd < 0 || !valid_exec_name(dst_name, NULL)) {
        return -EINVAL;
    }

    struct stat src_st;
    if (fstat(src_fd, &src_st) != 0) {
        return -errno;
    }
    if (!S_ISREG(src_st.st_mode) || src_st.st_size < 0) {
        return -EINVAL;
    }
    if ((uint64_t)src_st.st_size > KIRA_BUNDLE_CLONE_MAX_BYTES) {
        return -EFBIG;
    }

    int dst_fd = openat(dst_dirfd, dst_name,
                        O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst_fd < 0) {
        return -errno;
    }

    if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
        struct stat src_st_after_cow;
        if (fstat(src_fd, &src_st_after_cow) != 0 ||
            src_st_after_cow.st_dev != src_st.st_dev ||
            src_st_after_cow.st_ino != src_st.st_ino ||
            src_st_after_cow.st_size != src_st.st_size ||
            (uint64_t)src_st_after_cow.st_size > KIRA_BUNDLE_CLONE_MAX_BYTES) {
            close(dst_fd);
            unlinkat(dst_dirfd, dst_name, 0);
            return -EIO;
        }
        if (used_cow_out != NULL) {
            *used_cow_out = true;
        }
        close(dst_fd);
        return 0;
    }

    int cow_err = errno;
    if (require_cow) {
        close(dst_fd);
        unlinkat(dst_dirfd, dst_name, 0);
        return (cow_err > 0) ? -cow_err : -EOPNOTSUPP;
    }

    if (cow_err != EOPNOTSUPP && cow_err != EXDEV && cow_err != EINVAL &&
        cow_err != ENOTTY && cow_err != ENOSYS) {
        close(dst_fd);
        unlinkat(dst_dirfd, dst_name, 0);
        return -cow_err;
    }

    uint64_t total = (uint64_t)src_st.st_size;
    uint64_t pos = 0u;
    uint8_t io_buf[4096];
    while (pos < total) {
        uint64_t remain = total - pos;
        size_t chunk = (remain < sizeof(io_buf)) ? (size_t)remain : sizeof(io_buf);
        if (!pread_exact_fd(src_fd, io_buf, chunk, pos)) {
            close(dst_fd);
            unlinkat(dst_dirfd, dst_name, 0);
            return -EIO;
        }
        size_t written = 0u;
        while (written < chunk) {
            ssize_t n = write(dst_fd, io_buf + written, chunk - written);
            if (n < 0) {
                if (errno == EINTR) continue;
                int w_err = errno;
                close(dst_fd);
                unlinkat(dst_dirfd, dst_name, 0);
                return -w_err;
            }
            if (n == 0) {
                close(dst_fd);
                unlinkat(dst_dirfd, dst_name, 0);
                return -EIO;
            }
            written += (size_t)n;
        }
        pos += (uint64_t)chunk;
    }

    struct stat src_st_after;
    if (fstat(src_fd, &src_st_after) != 0 ||
        src_st_after.st_dev != src_st.st_dev ||
        src_st_after.st_ino != src_st.st_ino ||
        src_st_after.st_size != src_st.st_size) {
        close(dst_fd);
        unlinkat(dst_dirfd, dst_name, 0);
        return -EIO;
    }

    close(dst_fd);
    return 0;
}

/* ---------------- Offline Gatekeeper ---------------- */

/*
 * Contract: kira_gk_evaluate
 *   requires:   none.
 *   ensures:    enforces fail-closed Gatekeeper policy (invalid or unsigned+quarantined -> DENY; signed+unquarantined -> ALLOW; else QUARANTINE).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_gk_decision_t kira_gk_evaluate(bool bundle_valid,
                                    bool has_code_signature,
                                    bool is_quarantined) {
    if (!bundle_valid) {
        return KIRA_GK_DENY;
    }
    if (is_quarantined && !has_code_signature) {
        return KIRA_GK_DENY;
    }
    if (is_quarantined || !has_code_signature) {
        return KIRA_GK_QUARANTINE;
    }
    return KIRA_GK_ALLOW;
}

/* ---------------- .app Bundle Verifier ---------------- */

/*
 * Contract: kira_mac_bundle_verify
 *   requires:   bundle_path != NULL, out != NULL.
 *   ensures:    validates .app bundle via O_NOFOLLOW FD pinning, Info.plist, Mach-O CDHash, CodeResources, and Gatekeeper policy.
 *   terminates: bounded by KIRA_BUNDLE_PATH_MAX, KIRA_PLIST_MAX_BYTES, and KIRA_CS_MAX_CODE_SLOTS.
 *   effects:    opens bundle FDs with O_NOFOLLOW, reads files/xattrs, writes *out.
 */
int kira_mac_bundle_verify(const char *bundle_path, bool force_quarantine,
                           kira_mac_bundle_info_t *out) {
    if (bundle_path == NULL || bundle_path[0] == '\0' || out == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    out->gk_decision = KIRA_GK_DENY;

    size_t bundle_len = 0u;
    int path_rc = validate_bundle_path(bundle_path, &bundle_len);
    if (path_rc != KIRA_BUNDLE_OK) {
        return path_rc;
    }

    int root_fd = open(bundle_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) {
        return map_open_err(errno);
    }

    int contents_fd = -1;
    int plist_fd    = -1;
    int macos_fd    = -1;
    int exec_fd     = -1;
    kira_huge_buf_t plist_hbuf = { NULL, 0u, false };
    kira_huge_buf_t cr_hbuf    = { NULL, 0u, false };
    uint8_t *plist_buf = NULL;
    size_t   cr_len    = 0u;
    bool cs_quarantined = false;
    int rc = KIRA_BUNDLE_OK;

    contents_fd = openat(root_fd, "Contents", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (contents_fd < 0) {
        rc = map_open_err(errno);
        goto cleanup;
    }

    plist_fd = openat(contents_fd, "Info.plist", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (plist_fd < 0) {
        rc = map_open_err(errno);
        goto cleanup;
    }

    struct stat st;
    if (fstat(plist_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        rc = KIRA_BUNDLE_ERR_MISSING;
        goto cleanup;
    }
    if ((uint64_t)st.st_size > KIRA_PLIST_MAX_BYTES) {
        rc = KIRA_BUNDLE_ERR_OVERFLOW;
        goto cleanup;
    }

    size_t plist_size = (size_t)st.st_size;
    rc = read_fd_all(plist_fd, plist_size, &plist_hbuf);
    if (rc != KIRA_BUNDLE_OK) {
        goto cleanup;
    }
    plist_buf = (uint8_t *)plist_hbuf.ptr;

    /* Reject embedded NUL and illegal control bytes in XML Info.plist */
    bool is_bplist = (plist_size >= 8u && memcmp(plist_buf, "bplist00", 8u) == 0);
    if (!is_bplist && has_illegal_xml_bytes(plist_buf, plist_size)) {
        rc = KIRA_BUNDLE_ERR_PLIST;
        goto cleanup;
    }

    if (kira_plist_parse_buf(plist_buf, plist_size, &out->plist) != KIRA_PLIST_OK) {
        rc = KIRA_BUNDLE_ERR_PLIST;
        goto cleanup;
    }

    if (out->plist.executable[0] == '\0') {
        rc = KIRA_BUNDLE_ERR_PLIST;
        goto cleanup;
    }
    size_t exec_name_len = 0u;
    if (!valid_exec_name(out->plist.executable, &exec_name_len)) {
        rc = KIRA_BUNDLE_ERR_TRAVERSAL;
        goto cleanup;
    }
    size_t exec_rel_len = 0u;
    size_t exec_full_len = 0u;
    if (!checked_add_size(sizeof("/Contents/MacOS/") - 1u, exec_name_len, &exec_rel_len) ||
        !checked_add_size(exec_rel_len, 1u, &exec_rel_len) ||
        !checked_add_size(bundle_len, exec_rel_len, &exec_full_len) ||
        exec_full_len > KIRA_BUNDLE_PATH_MAX) {
        rc = KIRA_BUNDLE_ERR_OVERFLOW;
        goto cleanup;
    }
    if (!valid_bundle_id(out->plist.bundle_id) ||
        !valid_optional_plist_str(out->plist.short_version) ||
        !valid_optional_plist_str(out->plist.min_os_version)) {
        rc = KIRA_BUNDLE_ERR_PLIST;
        goto cleanup;
    }

    macos_fd = openat(contents_fd, "MacOS", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (macos_fd < 0) {
        rc = map_open_err(errno);
        goto cleanup;
    }

    exec_fd = openat(macos_fd, out->plist.executable, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (exec_fd < 0) {
        rc = map_open_err(errno);
        goto cleanup;
    }
    if (fstat(exec_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        rc = KIRA_BUNDLE_ERR_MISSING;
        goto cleanup;
    }
    out->exec_size = (uint64_t)st.st_size;
    if (!validate_exec_macho_header(exec_fd, out->exec_size)) {
        rc = KIRA_BUNDLE_ERR_FORMAT;
        goto cleanup;
    }

    /* Record SIP-grade read-only boundary properties from pinned exec_fd */
    if ((st.st_mode & 0022u) == 0u) {
        out->sip_boundary_flags |= KIRA_BUNDLE_SIP_NON_WRITABLE;
    }
    struct statvfs vfs;
    if (fstatvfs(exec_fd, &vfs) == 0 && (vfs.f_flag & ST_RDONLY) != 0u) {
        out->sip_boundary_flags |= KIRA_BUNDLE_SIP_RDONLY_MOUNT;
    }

    (void)kira_mac_bundle_measure_fsverity_fd(exec_fd, &out->fsverity_measured,
                                              out->fsverity_digest);
    if (out->fsverity_measured) {
        out->sip_boundary_flags |= KIRA_BUNDLE_SIP_FSVERITY_SEALED;
    }

    /* Check confined Contents/_CodeSignature/CodeResources */
    int cs_dir = openat(contents_fd, "_CodeSignature", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cs_dir < 0) {
        if (errno == ELOOP) {
            rc = KIRA_BUNDLE_ERR_SYMLINK;
            goto cleanup;
        }
    } else {
        cs_quarantined = fd_has_quarantine_xattr(cs_dir);
        int cr_fd = openat(cs_dir, "CodeResources", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (cr_fd < 0) {
            int cr_err = errno;
            close(cs_dir);
            if (cr_err == ELOOP) {
                rc = KIRA_BUNDLE_ERR_SYMLINK;
                goto cleanup;
            }
        } else {
            if (fd_has_quarantine_xattr(cr_fd)) {
                cs_quarantined = true;
            }
            if (validate_code_resources_fd(cr_fd, &cr_hbuf, &cr_len)) {
                int cd_rc = kira_mac_bundle_verify_cdhash_fd(
                    exec_fd, out->exec_size,
                    plist_buf, plist_size,
                    (const uint8_t *)cr_hbuf.ptr, cr_len,
                    out->cdhash, &out->code_resources_sealed);
                out->has_valid_cdhash = (cd_rc == KIRA_BUNDLE_OK);
                if (out->has_valid_cdhash && out->code_resources_sealed) {
                    out->has_code_signature = true;
                    out->sip_boundary_flags |= KIRA_BUNDLE_SIP_CDHASH_SEALED;
                }
            } else if (out->exec_size < 32u) {
                /* Legacy minimal Mach-O header stub without load commands:
                 * record structural CodeResources presence only, leaving
                 * has_valid_cdhash/code_resources_sealed/SIP_CDHASH_SEALED false. */
                struct stat cr_st;
                if (fstat(cr_fd, &cr_st) == 0 && S_ISREG(cr_st.st_mode) && cr_st.st_size > 0) {
                    out->has_code_signature = true;
                }
            }
            close(cr_fd);
            close(cs_dir);
        }
    }

    out->is_quarantined = force_quarantine ||
                          cs_quarantined ||
                          fd_has_quarantine_xattr(root_fd) ||
                          fd_has_quarantine_xattr(contents_fd) ||
                          fd_has_quarantine_xattr(plist_fd) ||
                          fd_has_quarantine_xattr(macos_fd) ||
                          fd_has_quarantine_xattr(exec_fd);
    out->gk_decision = kira_gk_evaluate(true, out->has_code_signature, out->is_quarantined);
    rc = KIRA_BUNDLE_OK;

cleanup:
    if (rc != KIRA_BUNDLE_OK) {
        memset(out, 0, sizeof(*out));
        out->gk_decision = KIRA_GK_DENY;
    }
    kira_huge_free(&cr_hbuf);
    kira_huge_free(&plist_hbuf);
    if (exec_fd >= 0) close(exec_fd);
    if (macos_fd >= 0) close(macos_fd);
    if (plist_fd >= 0) close(plist_fd);
    if (contents_fd >= 0) close(contents_fd);
    if (root_fd >= 0) close(root_fd);
    return rc;
}

/* ---------------- UDIF .dmg 512-byte koly Trailer Parser ---------------- */

/*
 * Contract: range_in_bounds
 *   requires:   none.
 *   ensures:    returns true iff [off, off + len) fits within [0, limit] without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool range_in_bounds(uint64_t off, uint64_t len, uint64_t limit) {
    return (off <= limit) && (len <= limit - off);
}

/*
 * Contract: ranges_overlap
 *   requires:   none.
 *   ensures:    returns true iff non-empty ranges [a_off, a_off+a_len) and [b_off, b_off+b_len) intersect.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ranges_overlap(uint64_t a_off, uint64_t a_len,
                           uint64_t b_off, uint64_t b_len) {
    if (a_len == 0u || b_len == 0u) {
        return false;
    }
    if (a_off < b_off) {
        return (b_off - a_off) < a_len;
    }
    return (a_off - b_off) < b_len;
}

/*
 * Contract: kira_dmg_parse_koly
 *   requires:   trailer != NULL (512 bytes), out != NULL.
 *   ensures:    validates UDIF koly magic/version, segment numbering, non-overlapping fork bounds, and sector count.
 *   terminates: O(1)
 *   effects:    writes *out.
 */
int kira_dmg_parse_koly(const uint8_t trailer[KIRA_DMG_KOLY_SIZE],
                        uint64_t file_size, kira_dmg_koly_t *out) {
    if (trailer == NULL || out == NULL) {
        return KIRA_BUNDLE_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (file_size < KIRA_DMG_KOLY_SIZE) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    uint32_t sig = be32(trailer + 0);
    uint32_t ver = be32(trailer + 4);
    uint32_t hsz = be32(trailer + 8);
    if (sig != KIRA_DMG_KOLY_MAGIC || ver != KIRA_DMG_KOLY_VERSION || hsz != KIRA_DMG_KOLY_SIZE) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    kira_dmg_koly_t k;
    memset(&k, 0, sizeof(k));
    k.signature                = sig;
    k.version                  = ver;
    k.header_size              = hsz;
    k.flags                    = be32(trailer + 12);
    k.running_data_fork_offset = be64(trailer + 16);
    k.data_fork_offset         = be64(trailer + 24);
    k.data_fork_length         = be64(trailer + 32);
    k.rsrc_fork_offset         = be64(trailer + 40);
    k.rsrc_fork_length         = be64(trailer + 48);
    k.segment_number           = be32(trailer + 56);
    k.segment_count            = be32(trailer + 60);
    /* 16-byte segment_id at [64..79], 136-byte data_fork_checksum at [80..215] */
    k.xml_offset               = be64(trailer + 216);
    k.xml_length               = be64(trailer + 224);
    /* 120-byte reserved at [232..351], 136-byte master_checksum at [352..487],
       4-byte image_variant at [488..491] */
    k.sector_count             = be64(trailer + 492);

    if ((k.segment_count == 0u && k.segment_number != 0u) ||
        (k.segment_count > 0u &&
         (k.segment_number == 0u || k.segment_number > k.segment_count))) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }

    uint64_t trailer_off = file_size - KIRA_DMG_KOLY_SIZE;
    uint64_t running_end = 0u;
    uint64_t total_forks = 0u;
    if (k.running_data_fork_offset > trailer_off ||
        !checked_add_u64(k.running_data_fork_offset, k.data_fork_length, &running_end) ||
        running_end > trailer_off ||
        !range_in_bounds(k.data_fork_offset, k.data_fork_length, trailer_off) ||
        !range_in_bounds(k.rsrc_fork_offset, k.rsrc_fork_length, trailer_off) ||
        !range_in_bounds(k.xml_offset, k.xml_length, trailer_off) ||
        k.xml_length > KIRA_PLIST_MAX_BYTES ||
        !checked_add_u64(k.data_fork_length, k.rsrc_fork_length, &total_forks) ||
        !checked_add_u64(total_forks, k.xml_length, &total_forks) ||
        total_forks > trailer_off) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }
    if (ranges_overlap(k.data_fork_offset, k.data_fork_length, k.xml_offset, k.xml_length) ||
        ranges_overlap(k.data_fork_offset, k.data_fork_length, k.rsrc_fork_offset, k.rsrc_fork_length) ||
        ranges_overlap(k.rsrc_fork_offset, k.rsrc_fork_length, k.xml_offset, k.xml_length)) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    if (k.sector_count == 0u || k.sector_count > (UINT64_MAX / 512u)) {
        return KIRA_BUNDLE_ERR_OVERFLOW;
    }

    *out = k;
    return KIRA_BUNDLE_OK;
}

/* ---------------- Selftest ---------------- */

/*
 * Contract: put_be32
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v as big-endian uint32_t at p[0..3].
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

/*
 * Contract: put_le32
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v as little-endian uint32_t at p[0..3].
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/*
 * Contract: put_be64
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    encodes v as big-endian uint64_t at p[0..7].
 *   terminates: O(1)
 *   effects:    writes p[0..7].
 */
static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/*
 * Contract: selftest_write_at
 *   requires:   dir_fd >= 0, name != NULL, data != NULL.
 *   ensures:    creates/truncates name under dir_fd with O_NOFOLLOW and writes len bytes.
 *   terminates: O(len)
 *   effects:    filesystem write under dir_fd.
 */
static bool selftest_write_at(int dir_fd, const char *name,
                              const void *data, size_t len) {
    int fd = openat(dir_fd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        written += (size_t)n;
    }
    close(fd);
    return true;
}

/*
 * Contract: selftest_build_signed_macho
 *   requires:   out_buf != NULL (276 bytes), plist_data != NULL, cr_data != NULL.
 *   ensures:    synthesizes a 64-bit Mach-O with LC_CODE_SIGNATURE, CS_SuperBlob, and SHA-256 CodeDirectory.
 *   terminates: O(plist_len + cr_len)
 *   effects:    writes out_buf[0..275].
 */
static size_t selftest_build_signed_macho(uint8_t out_buf[276],
                                          const uint8_t *plist_data, size_t plist_len,
                                          const uint8_t *cr_data, size_t cr_len) {
    static const char ident[] = "org.kiraos.Selftest";
    const uint32_t code_limit = 64u;
    const uint32_t cd_ident_off = 44u;
    const uint32_t cd_hash_off = 44u + (uint32_t)sizeof(ident) + 3u * 32u; /* 160 */
    const uint32_t cd_len = cd_hash_off + 32u;                             /* 192 */
    const uint32_t sb_len = 20u + cd_len;                                  /* 212 */

    memset(out_buf, 0, 276u);

    /* mach_header_64 (32 bytes, little-endian) */
    put_le32(out_buf + 0,  KIRA_MACHO_MAGIC_64);
    put_le32(out_buf + 4,  0x01000007u); /* CPU_TYPE_X86_64 */
    put_le32(out_buf + 8,  3u);          /* CPU_SUBTYPE_X86_64_ALL */
    put_le32(out_buf + 12, 2u);          /* MH_EXECUTE */
    put_le32(out_buf + 16, 1u);          /* ncmds */
    put_le32(out_buf + 20, 16u);         /* sizeofcmds */

    /* LC_CODE_SIGNATURE (16 bytes at offset 32) */
    put_le32(out_buf + 32, KIRA_LC_CODE_SIGNATURE);
    put_le32(out_buf + 36, 16u);
    put_le32(out_buf + 40, code_limit);  /* dataoff */
    put_le32(out_buf + 44, sb_len);      /* datasize */

    /* Code payload bytes [48..63] */
    for (size_t i = 0u; i < 16u; i++) {
        out_buf[48u + i] = (uint8_t)(0xA0u + i);
    }

    /* CS_SuperBlob at offset 64 (big-endian) */
    uint8_t *sb = out_buf + code_limit;
    put_be32(sb + 0,  KIRA_CS_MAGIC_SUPERBLOB);
    put_be32(sb + 4,  sb_len);
    put_be32(sb + 8,  1u);
    put_be32(sb + 12, KIRA_CS_SLOT_CODEDIRECTORY);
    put_be32(sb + 16, 20u);

    /* CS_CodeDirectory at sb + 20 (big-endian) */
    uint8_t *cd = sb + 20u;
    put_be32(cd + 0,  KIRA_CS_MAGIC_CODEDIRECTORY);
    put_be32(cd + 4,  cd_len);
    put_be32(cd + 8,  0x20400u);
    put_be32(cd + 12, 0u);
    put_be32(cd + 16, cd_hash_off);
    put_be32(cd + 20, cd_ident_off);
    put_be32(cd + 24, 3u);         /* nSpecialSlots */
    put_be32(cd + 28, 1u);         /* nCodeSlots */
    put_be32(cd + 32, code_limit);
    cd[36] = KIRA_SHA256_DIGEST_SIZE;
    cd[37] = (uint8_t)KIRA_CS_HASH_TYPE_SHA256;
    cd[38] = 0u;
    cd[39] = 12u;                  /* 4096-byte code pages */
    memcpy(cd + cd_ident_off, ident, sizeof(ident));

    /* Special slot -3 (CodeResources), -1 (Info.plist), and code slot 0 */
    mb_sha256(cr_data, cr_len, cd + cd_hash_off - 3u * 32u);
    mb_sha256(plist_data, plist_len, cd + cd_hash_off - 1u * 32u);
    mb_sha256(out_buf, code_limit, cd + cd_hash_off);

    return (size_t)(code_limit + sb_len);
}

/*
 * Contract: kira_mac_bundle_selftest
 *   requires:   /tmp writable for temporary bundle directory tests.
 *   ensures:    returns 0 iff Gatekeeper, koly, traversal, CDHash, fs-verity, and CoW clone checks pass.
 *   terminates: bounded by fixed selftest inputs.
 *   effects:    creates and cleans up temporary /tmp/kira_bundle_st_* directory.
 */
int kira_mac_bundle_selftest(void) {
    /* 1. Gatekeeper policy matrix */
    if (kira_gk_evaluate(true,  true,  false) != KIRA_GK_ALLOW)      return -1;
    if (kira_gk_evaluate(true,  true,  true)  != KIRA_GK_QUARANTINE) return -2;
    if (kira_gk_evaluate(true,  false, false) != KIRA_GK_QUARANTINE) return -3;
    if (kira_gk_evaluate(true,  false, true)  != KIRA_GK_DENY)       return -4;
    if (kira_gk_evaluate(false, true,  false) != KIRA_GK_DENY)       return -5;

    /* 2. Valid UDIF koly trailer */
    uint8_t koly[KIRA_DMG_KOLY_SIZE];
    memset(koly, 0, sizeof(koly));
    put_be32(koly + 0,   KIRA_DMG_KOLY_MAGIC);
    put_be32(koly + 4,   KIRA_DMG_KOLY_VERSION);
    put_be32(koly + 8,   KIRA_DMG_KOLY_SIZE);
    put_be64(koly + 24,  0u);
    put_be64(koly + 32,  4096u);
    put_be64(koly + 216, 4096u);
    put_be64(koly + 224, 1024u);
    put_be64(koly + 492, 64u);

    kira_dmg_koly_t parsed;
    if (kira_dmg_parse_koly(koly, 4096u + 1024u + 512u, &parsed) != KIRA_BUNDLE_OK) {
        return -6;
    }
    if (parsed.data_fork_length != 4096u || parsed.xml_offset != 4096u || parsed.sector_count != 64u) {
        return -7;
    }

    /* 3. Overflow & bad segment koly trailers must fail */
    put_be32(koly + 56, 3u);
    put_be32(koly + 60, 2u);
    if (kira_dmg_parse_koly(koly, 4096u + 1024u + 512u, &parsed) != KIRA_BUNDLE_ERR_FORMAT) {
        return -8;
    }
    put_be32(koly + 56, 1u);
    put_be32(koly + 60, 0u);
    if (kira_dmg_parse_koly(koly, 4096u + 1024u + 512u, &parsed) != KIRA_BUNDLE_ERR_FORMAT) {
        return -8;
    }
    put_be32(koly + 56, 0u);
    put_be32(koly + 60, 0u);
    put_be64(koly + 32, UINT64_MAX);
    if (kira_dmg_parse_koly(koly, 4096u + 1024u + 512u, &parsed) == KIRA_BUNDLE_OK) {
        return -8;
    }

    /* 4. Traversal, control byte, and overly long path rejection */
    kira_mac_bundle_info_t info;
    if (kira_mac_bundle_verify("/tmp/../etc/Test.app", false, &info) != KIRA_BUNDLE_ERR_TRAVERSAL) {
        return -9;
    }
    if (kira_mac_bundle_verify("/tmp/..\\etc/Test.app", false, &info) != KIRA_BUNDLE_ERR_TRAVERSAL) {
        return -9;
    }
    if (kira_mac_bundle_verify("/tmp/Test\x01.app", false, &info) != KIRA_BUNDLE_ERR_INVAL) {
        return -9;
    }
    char *long_path = (char *)malloc(KIRA_BUNDLE_PATH_MAX);
    if (long_path == NULL) {
        return -9;
    }
    memset(long_path, 'a', KIRA_BUNDLE_PATH_MAX - 1u);
    long_path[0] = '/';
    for (size_t i = 200u; i < KIRA_BUNDLE_PATH_MAX - 1u; i += 200u) {
        long_path[i] = '/';
    }
    long_path[KIRA_BUNDLE_PATH_MAX - 1u] = '\0';
    int long_rc = kira_mac_bundle_verify(long_path, false, &info);
    free(long_path);
    if (long_rc != KIRA_BUNDLE_ERR_OVERFLOW) {
        return -9;
    }

    /* 5. Cryptographic CDHash, CodeResources seal, tamper rejection, fs-verity & CoW clone */
    char tmpdir[] = "/tmp/kira_bundle_st_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        return -10;
    }

    int st_rc = 0;
    int tmp_fd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int app_fd = -1;
    int contents_fd = -1;
    int macos_fd = -1;
    int cs_fd = -1;
    int clone_src_fd = -1;
    char app_path[128];

    if (tmp_fd < 0) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (mkdirat(tmp_fd, "Test.app", 0755) != 0) {
        st_rc = -10;
        goto st_cleanup;
    }
    app_fd = openat(tmp_fd, "Test.app", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (app_fd < 0 || mkdirat(app_fd, "Contents", 0755) != 0) {
        st_rc = -10;
        goto st_cleanup;
    }
    contents_fd = openat(app_fd, "Contents", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (contents_fd < 0 ||
        mkdirat(contents_fd, "MacOS", 0755) != 0 ||
        mkdirat(contents_fd, "_CodeSignature", 0755) != 0) {
        st_rc = -10;
        goto st_cleanup;
    }
    macos_fd = openat(contents_fd, "MacOS", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    cs_fd = openat(contents_fd, "_CodeSignature", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (macos_fd < 0 || cs_fd < 0) {
        st_rc = -10;
        goto st_cleanup;
    }

    static const char st_plist[] =
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.Selftest</string>"
        "<key>CFBundleExecutable</key><string>SelftestBin</string>"
        "</dict></plist>";
    static const char dummy_cr[] = "dummy";
    static const char empty_dict_cr[] = "<plist><dict/></plist>";
    static const char valid_cr[] =
        "<plist><dict><key>files2</key><dict/></dict></plist>";

    uint8_t signed_macho[276];
    size_t signed_macho_len = selftest_build_signed_macho(
        signed_macho,
        (const uint8_t *)st_plist, sizeof(st_plist) - 1u,
        (const uint8_t *)valid_cr, sizeof(valid_cr) - 1u);

    if (!selftest_write_at(contents_fd, "Info.plist", st_plist, sizeof(st_plist) - 1u) ||
        !selftest_write_at(macos_fd, "SelftestBin", signed_macho, signed_macho_len) ||
        !selftest_write_at(cs_fd, "CodeResources", dummy_cr, sizeof(dummy_cr) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }

    int n_path = snprintf(app_path, sizeof(app_path), "%s/Test.app", tmpdir);
    if (n_path < 0 || (size_t)n_path >= sizeof(app_path)) {
        st_rc = -10;
        goto st_cleanup;
    }

    /* 5a. Dummy non-plist CodeResources -> has_code_signature == false & DENY when quarantined */
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        info.has_code_signature || info.has_valid_cdhash || !info.is_quarantined ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -11;
        goto st_cleanup;
    }

    /* 5b. Empty-dict <plist><dict/></plist> bypass must be rejected */
    if (!selftest_write_at(cs_fd, "CodeResources", empty_dict_cr, sizeof(empty_dict_cr) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        info.has_code_signature || info.code_resources_sealed ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -12;
        goto st_cleanup;
    }

    /* 5c. Authentic LC_CODE_SIGNATURE + CodeResources -> valid CDHash & ALLOW */
    if (!selftest_write_at(cs_fd, "CodeResources", valid_cr, sizeof(valid_cr) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, false, &info) != KIRA_BUNDLE_OK ||
        !info.has_code_signature || !info.has_valid_cdhash ||
        !info.code_resources_sealed || is_all_zero_32(info.cdhash) ||
        (info.sip_boundary_flags & KIRA_BUNDLE_SIP_CDHASH_SEALED) == 0u ||
        (info.sip_boundary_flags & KIRA_BUNDLE_SIP_NON_WRITABLE) == 0u ||
        info.is_quarantined || info.gk_decision != KIRA_GK_ALLOW) {
        st_rc = -13;
        goto st_cleanup;
    }

    /* 5d. Authentic sealed bundle + quarantined -> QUARANTINE */
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        !info.has_code_signature || !info.is_quarantined ||
        info.gk_decision != KIRA_GK_QUARANTINE) {
        st_rc = -14;
        goto st_cleanup;
    }

    /* 5e. 1-bit tamper in code page 0 must invalidate CDHash */
    signed_macho[50] ^= 0x01u;
    if (!selftest_write_at(macos_fd, "SelftestBin", signed_macho, signed_macho_len)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        info.has_valid_cdhash || info.has_code_signature ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -15;
        goto st_cleanup;
    }
    signed_macho[50] ^= 0x01u;
    if (!selftest_write_at(macos_fd, "SelftestBin", signed_macho, signed_macho_len)) {
        st_rc = -10;
        goto st_cleanup;
    }

    /* 5f. 1-bit tamper in Info.plist (special slot -1) must invalidate CDHash */
    static const char tampered_plist[] =
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.Selftesu</string>"
        "<key>CFBundleExecutable</key><string>SelftestBin</string>"
        "</dict></plist>";
    if (!selftest_write_at(contents_fd, "Info.plist", tampered_plist, sizeof(tampered_plist) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        info.has_valid_cdhash || info.has_code_signature ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -16;
        goto st_cleanup;
    }
    if (!selftest_write_at(contents_fd, "Info.plist", st_plist, sizeof(st_plist) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }

    /* 5g. 1-bit tamper in CodeResources (special slot -3) must invalidate CDHash */
    static const char tampered_cr[] =
        "<plist><dict><key>files2</key><dict/> </dict></plist>";
    if (!selftest_write_at(cs_fd, "CodeResources", tampered_cr, sizeof(tampered_cr) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, true, &info) != KIRA_BUNDLE_OK ||
        info.has_valid_cdhash || info.code_resources_sealed || info.has_code_signature ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -17;
        goto st_cleanup;
    }
    if (!selftest_write_at(cs_fd, "CodeResources", valid_cr, sizeof(valid_cr) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }

    /* 5h. fs-verity probe & CoW clone (require_cow=false and require_cow=true) */
    clone_src_fd = openat(macos_fd, "SelftestBin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (clone_src_fd < 0) {
        st_rc = -18;
        goto st_cleanup;
    }
    bool fv_measured = true;
    uint8_t fv_digest[32];
    if (kira_mac_bundle_measure_fsverity_fd(clone_src_fd, &fv_measured, fv_digest) != KIRA_BUNDLE_OK) {
        st_rc = -18;
        goto st_cleanup;
    }
    bool used_cow = false;
    if (kira_mac_bundle_clone_file_cow(clone_src_fd, tmp_fd, "SelftestBin.copy",
                                       false, &used_cow) != 0) {
        st_rc = -19;
        goto st_cleanup;
    }
    int cow_req_rc = kira_mac_bundle_clone_file_cow(clone_src_fd, tmp_fd, "SelftestBin.cow",
                                                    true, &used_cow);
    if (cow_req_rc != 0 && cow_req_rc != -EOPNOTSUPP && cow_req_rc != -EXDEV &&
        cow_req_rc != -EINVAL && cow_req_rc != -ENOTTY) {
        st_rc = -20;
        goto st_cleanup;
    }
    close(clone_src_fd);
    clone_src_fd = -1;

    /* 5i. Truncated/non-Mach-O executable must be rejected */
    static const uint8_t bad_exec[2] = { 0xCF, 0xFA };
    if (!selftest_write_at(macos_fd, "SelftestBin", bad_exec, sizeof(bad_exec))) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, false, &info) != KIRA_BUNDLE_ERR_FORMAT ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -21;
        goto st_cleanup;
    }

    /* 5j. Malformed CFBundleIdentifier with path separator must be rejected */
    static const char bad_id_plist[] =
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos/../Evil</string>"
        "<key>CFBundleExecutable</key><string>SelftestBin</string>"
        "</dict></plist>";
    if (!selftest_write_at(macos_fd, "SelftestBin", signed_macho, signed_macho_len) ||
        !selftest_write_at(contents_fd, "Info.plist", bad_id_plist, sizeof(bad_id_plist) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, false, &info) != KIRA_BUNDLE_ERR_PLIST ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -22;
        goto st_cleanup;
    }

    /* 5k. Embedded NUL in XML Info.plist must be rejected */
    static const char nul_plist[] =
        "<plist version=\"1.0\"><dict>\0"
        "<key>CFBundleIdentifier</key><string>org.kiraos.Selftest</string>"
        "<key>CFBundleExecutable</key><string>SelftestBin</string>"
        "</dict></plist>";
    if (!selftest_write_at(contents_fd, "Info.plist", nul_plist, sizeof(nul_plist) - 1u)) {
        st_rc = -10;
        goto st_cleanup;
    }
    if (kira_mac_bundle_verify(app_path, false, &info) != KIRA_BUNDLE_ERR_PLIST ||
        info.gk_decision != KIRA_GK_DENY) {
        st_rc = -23;
        goto st_cleanup;
    }

st_cleanup:
    if (clone_src_fd >= 0) {
        close(clone_src_fd);
    }
    if (cs_fd >= 0) {
        unlinkat(cs_fd, "CodeResources", 0);
        close(cs_fd);
    }
    if (macos_fd >= 0) {
        unlinkat(macos_fd, "SelftestBin", 0);
        close(macos_fd);
    }
    if (contents_fd >= 0) {
        unlinkat(contents_fd, "Info.plist", 0);
        unlinkat(contents_fd, "_CodeSignature", AT_REMOVEDIR);
        unlinkat(contents_fd, "MacOS", AT_REMOVEDIR);
        close(contents_fd);
    }
    if (app_fd >= 0) {
        unlinkat(app_fd, "Contents", AT_REMOVEDIR);
        close(app_fd);
    }
    if (tmp_fd >= 0) {
        unlinkat(tmp_fd, "SelftestBin.copy", 0);
        unlinkat(tmp_fd, "SelftestBin.cow", 0);
        unlinkat(tmp_fd, "Test.app", AT_REMOVEDIR);
        close(tmp_fd);
    }
    rmdir(tmpdir);
    return st_rc;
}

/*
 * Contract: kira_mac_bundle_validate_executable_name
 *   requires:   exec_name != NULL.
 *   ensures:    rejects empty, >255B, control chars, '/', '\\', '.', and '..' executable names.
 *   terminates: O(min(strlen(exec_name), KIRA_BUNDLE_COMPONENT_MAX))
 *   effects:    none (pure)
 */
int kira_mac_bundle_validate_executable_name(const char *exec_name) {
    if (exec_name == NULL || exec_name[0] == '\0') return KIRA_BUNDLE_ERR_INVAL;
    size_t len = 0u;
    for (; exec_name[len] != '\0'; len++) {
        unsigned char c = (unsigned char)exec_name[len];
        if (len >= KIRA_BUNDLE_COMPONENT_MAX) return KIRA_BUNDLE_ERR_OVERFLOW;
        if (c == '/' || c == '\\' || (c == '.' && exec_name[len + 1u] == '.')) return KIRA_BUNDLE_ERR_TRAVERSAL;
        if (c < 0x20u || c == 0x7Fu) return KIRA_BUNDLE_ERR_INVAL;
    }
    return (len == 1u && exec_name[0] == '.') ? KIRA_BUNDLE_ERR_TRAVERSAL : KIRA_BUNDLE_OK;
}
/*
 * Contract: macho_inspect_slice
 *   requires:   s != NULL, cpu_out != NULL, has_cs != NULL.
 *   ensures:    validates Mach-O header, load-command bounds, and LC_CODE_SIGNATURE bounds.
 *   terminates: bounded by ncmds <= KIRA_MACHO_MAX_LOAD_CMDS.
 *   effects:    writes *cpu_out and *has_cs.
 */
static int macho_inspect_slice(const uint8_t *s, uint64_t sz, uint32_t *cpu_out, bool *has_cs) {
    if (sz < 28u) return KIRA_BUNDLE_ERR_FORMAT;
    uint32_t m = be32(s);
    bool is_64 = (m == KIRA_MACHO_MAGIC_64 || m == KIRA_MACHO_CIGAM_64);
    bool is_be = (m == KIRA_MACHO_MAGIC_64 || m == KIRA_MACHO_MAGIC_32);
    if (!is_64 && m != KIRA_MACHO_MAGIC_32 && m != KIRA_MACHO_CIGAM_32) return KIRA_BUNDLE_ERR_FORMAT;
    uint64_t pos = is_64 ? 32u : 28u, cmds_end = 0u;
    uint32_t ncmds = read_u32_e(s + 16, is_be), sizeofcmds = read_u32_e(s + 20, is_be);
    if (sz < pos || ncmds > KIRA_MACHO_MAX_LOAD_CMDS || !checked_add_u64(pos, sizeofcmds, &cmds_end) || cmds_end > sz)
        return KIRA_BUNDLE_ERR_OVERFLOW;
    *cpu_out = read_u32_e(s + 4, is_be); *has_cs = false;
    uint32_t align_mask = is_64 ? 7u : 3u;
    for (uint32_t i = 0u; i < ncmds; i++) {
        uint64_t next = 0u;
        if (cmds_end - pos < 8u) return KIRA_BUNDLE_ERR_FORMAT;
        uint32_t cmd = read_u32_e(s + pos, is_be), cmdsz = read_u32_e(s + pos + 4, is_be);
        if (cmd == 0u || cmdsz < 8u || (cmdsz & align_mask) != 0u ||
            !checked_add_u64(pos, cmdsz, &next) || next > cmds_end) {
            return KIRA_BUNDLE_ERR_FORMAT;
        }
        if (cmd == KIRA_LC_CODE_SIGNATURE) {
            uint64_t cs_off = 0u, cs_sz = 0u, cs_end = 0u;
            if (cmdsz < 16u) return KIRA_BUNDLE_ERR_FORMAT;
            cs_off = (uint64_t)read_u32_e(s + pos + 8, is_be);
            cs_sz  = (uint64_t)read_u32_e(s + pos + 12, is_be);
            if (cs_sz == 0u || cs_off < cmds_end ||
                !checked_add_u64(cs_off, cs_sz, &cs_end) || cs_end > sz) {
                return KIRA_BUNDLE_ERR_FORMAT;
            }
            *has_cs = true;
        }
        pos = next;
    }
    if (pos != cmds_end) {
        return KIRA_BUNDLE_ERR_FORMAT;
    }
    return KIRA_BUNDLE_OK;
}

/*
 * Contract: kira_mac_bundle_select_macho_slice
 *   requires:   buf != NULL, out != NULL, buf_len >= 8.
 *   ensures:    selects preferred or fallback ARM64/x86_64 slice from Thin or Fat Mach-O, rejecting overlaps/OOB/missing LC_CODE_SIGNATURE.
 *   terminates: bounded by nfat <= KIRA_MACHO_FAT_MAX_ARCHS and ncmds <= KIRA_MACHO_MAX_LOAD_CMDS.
 *   effects:    writes *out.
 */
int kira_mac_bundle_select_macho_slice(const uint8_t *buf, size_t buf_len, uint32_t preferred_cputype,
                                       bool require_codesign, kira_mac_macho_slice_t *out) {
    if (out != NULL) memset(out, 0, sizeof(*out));
    if (buf == NULL || out == NULL || buf_len < 8u) return KIRA_BUNDLE_ERR_INVAL;
    uint32_t pref = (preferred_cputype == KIRA_MACHO_CPU_X86_64) ? KIRA_MACHO_CPU_X86_64 : KIRA_MACHO_CPU_ARM64;
    uint32_t alt = (pref == KIRA_MACHO_CPU_ARM64) ? KIRA_MACHO_CPU_X86_64 : KIRA_MACHO_CPU_ARM64, magic = be32(buf), scpu = 0u;
    bool has_cs = false, found = false;
    kira_mac_macho_slice_t best = {0};
    if (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_CIGAM_32 ||
        magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64) {
        bool be = (magic == KIRA_MACHO_FAT_MAGIC_32 || magic == KIRA_MACHO_FAT_MAGIC_64);
        bool f64 = (magic == KIRA_MACHO_FAT_MAGIC_64 || magic == KIRA_MACHO_FAT_CIGAM_64);
        uint32_t nfat = read_u32_e(buf + 4, be); uint64_t esz = f64 ? 32u : 20u, tend = 0u;
        if (nfat == 0u || nfat > KIRA_MACHO_FAT_MAX_ARCHS || !checked_add_u64(8u, (uint64_t)nfat * esz, &tend) || tend > buf_len)
            return KIRA_BUNDLE_ERR_OVERFLOW;
        uint64_t starts[KIRA_MACHO_FAT_MAX_ARCHS];
        uint64_t ends[KIRA_MACHO_FAT_MAX_ARCHS];
        for (uint32_t i = 0u; i < nfat; i++) {
            const uint8_t *e = buf + 8u + (size_t)i * (size_t)esz;
            uint32_t cpu = read_u32_e(e, be); uint64_t end = 0u;
            uint64_t off = f64 ? read_u64_e(e + 8, be) : (uint64_t)read_u32_e(e + 8, be);
            uint64_t sz  = f64 ? read_u64_e(e + 16, be) : (uint64_t)read_u32_e(e + 12, be);
            if (off < tend || sz < 28u || !checked_add_u64(off, sz, &end) || end > buf_len) return KIRA_BUNDLE_ERR_OVERFLOW;
            for (uint32_t j = 0u; j < i; j++) {
                if (off < ends[j] && starts[j] < end) return KIRA_BUNDLE_ERR_FORMAT;
            }
            starts[i] = off;
            ends[i] = end;
            if (cpu == pref || (!found && cpu == alt)) {
                if (macho_inspect_slice(buf + off, sz, &scpu, &has_cs) != KIRA_BUNDLE_OK || scpu != cpu) return KIRA_BUNDLE_ERR_FORMAT;
                best = (kira_mac_macho_slice_t){ cpu, off, sz, has_cs }; found = true;
            }
        }
        if (!found) return KIRA_BUNDLE_ERR_FORMAT;
    } else if (macho_inspect_slice(buf, (uint64_t)buf_len, &scpu, &has_cs) == KIRA_BUNDLE_OK &&
               (scpu == KIRA_MACHO_CPU_ARM64 || scpu == KIRA_MACHO_CPU_X86_64)) {
        best = (kira_mac_macho_slice_t){ scpu, 0u, (uint64_t)buf_len, has_cs };
    } else return KIRA_BUNDLE_ERR_FORMAT;
    if (require_codesign && !best.has_code_signature) return KIRA_BUNDLE_ERR_FORMAT;
    *out = best;
    return KIRA_BUNDLE_OK;
}

/*
 * Contract: kira_mac_bundle_loader_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff executable name and universal Mach-O slice selection checks pass.
 *   terminates: O(1)
 *   effects:    stack-local buffers only.
 */
int kira_mac_bundle_loader_selftest(void) {
    const char *bad[4] = { "..", "../bin", "dir/bin", "dir\\bin" };
    if (kira_mac_bundle_validate_executable_name("KiraApp") != KIRA_BUNDLE_OK ||
        kira_mac_bundle_validate_executable_name("") != KIRA_BUNDLE_ERR_INVAL) return -1;
    for (size_t i = 0u; i < 4u; i++) if (kira_mac_bundle_validate_executable_name(bad[i]) != KIRA_BUNDLE_ERR_TRAVERSAL) return -1;
    uint8_t fat[192] = {0};
    put_be32(fat, KIRA_MACHO_FAT_MAGIC_32); put_be32(fat + 4, 2u);
    put_be32(fat + 8, KIRA_MACHO_CPU_X86_64); put_be32(fat + 16, 64u); put_be32(fat + 20, 48u);
    put_be32(fat + 28, KIRA_MACHO_CPU_ARM64); put_be32(fat + 36, 112u); put_be32(fat + 40, 80u);
    put_le32(fat + 64, KIRA_MACHO_MAGIC_64); put_le32(fat + 68, KIRA_MACHO_CPU_X86_64);
    put_le32(fat + 112, KIRA_MACHO_MAGIC_64); put_le32(fat + 116, KIRA_MACHO_CPU_ARM64);
    put_le32(fat + 128, 1u); put_le32(fat + 132, 16u); put_le32(fat + 144, KIRA_LC_CODE_SIGNATURE);
    put_le32(fat + 148, 16u); put_le32(fat + 152, 48u); put_le32(fat + 156, 16u);
    kira_mac_macho_slice_t sl;
    if (kira_mac_bundle_select_macho_slice(fat, sizeof(fat), KIRA_MACHO_CPU_ARM64, true, &sl) != KIRA_BUNDLE_OK ||
        sl.cputype != KIRA_MACHO_CPU_ARM64 || sl.offset != 112u || sl.size != 80u || !sl.has_code_signature) return -2;
    if (kira_mac_bundle_select_macho_slice(fat, sizeof(fat), KIRA_MACHO_CPU_X86_64, false, &sl) != KIRA_BUNDLE_OK ||
        sl.cputype != KIRA_MACHO_CPU_X86_64 || sl.has_code_signature) return -3;
    if (kira_mac_bundle_select_macho_slice(fat, sizeof(fat), KIRA_MACHO_CPU_X86_64, true, &sl) != KIRA_BUNDLE_ERR_FORMAT) return -4;
    put_be32(fat + 40, 256u);
    return (kira_mac_bundle_select_macho_slice(fat, sizeof(fat), KIRA_MACHO_CPU_ARM64, false, &sl) == KIRA_BUNDLE_ERR_OVERFLOW) ? 0 : -5;
}
