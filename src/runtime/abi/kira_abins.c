#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_abins.h"
#include "kira_hugepage.h"

#include <string.h>

/*
 * Kira-AbiNamespace implementation.
 * Pure ISO C11, 0 B static .bss, zero heap allocation, zero libm, fail-closed.
 */

#define ABINS_PATH_MAX 4096u

_Static_assert(KIRA_ABINS_MAX_NS <= 32u,
               "KIRA_ABINS_MAX_NS must fit in 32-bit ns_present_mask/allow_mask");
_Static_assert(KIRA_ABINS_MAX_LIBS > 0u &&
                   (KIRA_ABINS_MAX_LIBS & (KIRA_ABINS_MAX_LIBS - 1u)) == 0u,
               "KIRA_ABINS_MAX_LIBS must be a power of two for open-address masking");
_Static_assert(KIRA_ABINS_NAME_MAX >= 2u,
               "KIRA_ABINS_NAME_MAX must accommodate at least 1 char + NUL");
_Static_assert(KIRA_ABINS_SHA256_PREFIX_LEN == 8u,
               "KIRA_ABINS_SHA256_PREFIX_LEN must be 8 bytes");
_Static_assert(sizeof(kira_abins_ns_t) < 65536u,
               "kira_abins_ns_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_abins_lib_t) < 65536u,
               "kira_abins_lib_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_abins_open_req_t) < 65536u,
               "kira_abins_open_req_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_abins_ctx_t) < 65536u,
               "kira_abins_ctx_t must stay well below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_abins_lib_t[128]) < 65536u,
               "selftest ext_libs[128] must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_abins_ctx_t) + sizeof(kira_abins_lib_t[128]) +
                   sizeof(kira_abins_open_req_t) + sizeof(kira_huge_buf_t) < 65536u,
               "combined abins selftest structs must stay below 64 KiB stack frame limit");

/*
 * Contract: abins_ptr_is_aligned
 *   requires:   align is a power of two.
 *   ensures:    returns true iff ptr != NULL and (uintptr_t)ptr % align == 0.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline bool abins_ptr_is_aligned(const void *ptr, size_t align) {
    if (ptr == NULL || align == 0u || (align & (align - 1u)) != 0u) {
        return false;
    }
    return (((uintptr_t)ptr) & (uintptr_t)(align - 1u)) == 0u;
}

/*
 * Contract: abins_is_pow2_u32
 *   requires:   none.
 *   ensures:    returns true iff v > 0 and v is an exact power of two.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline bool abins_is_pow2_u32(uint32_t v) {
    return (v > 0u) && ((v & (v - 1u)) == 0u);
}

/*
 * Contract: abins_ctx_is_valid
 *   requires:   ctx may be NULL or point to a kira_abins_ctx_t.
 *   ensures:    returns true iff ctx is aligned, carries KIRA_ABINS_MAGIC,
 *               has lib_count <= KIRA_ABINS_MAX_LIBS, and has consistent ext_libs.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only check).
 */
static inline bool abins_ctx_is_valid(const kira_abins_ctx_t *ctx) {
    if (!abins_ptr_is_aligned(ctx, _Alignof(kira_abins_ctx_t)) ||
        ctx->magic != KIRA_ABINS_MAGIC ||
        ctx->lib_count > KIRA_ABINS_MAX_LIBS) {
        return false;
    }
    if (ctx->ext_libs == NULL) {
        return (ctx->ext_lib_cap == 0u) && (ctx->ext_lib_count == 0u);
    }
    if (!abins_ptr_is_aligned(ctx->ext_libs, _Alignof(kira_abins_lib_t)) ||
        !abins_is_pow2_u32(ctx->ext_lib_cap) ||
        ctx->ext_lib_count > ctx->ext_lib_cap) {
        return false;
    }
#if SIZE_MAX <= UINT32_MAX
    if ((size_t)ctx->ext_lib_cap > (SIZE_MAX / sizeof(kira_abins_lib_t))) {
        return false;
    }
#endif
    return true;
}

/*
 * Contract: abins_rotl64
 *   requires:   none.
 *   ensures:    returns x rotated left by (b & 63u) bits without UB.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline uint64_t abins_rotl64(uint64_t x, unsigned int b) {
    b &= 63u;
    if (b == 0u) {
        return x;
    }
    return (x << b) | (x >> (64u - b));
}

/*
 * Contract: abins_load64_le
 *   requires:   p != NULL with 8 readable bytes.
 *   ensures:    returns little-endian uint64_t decoded from p[0..7].
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline uint64_t abins_load64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

#define ABINS_SIPROUND(v0, v1, v2, v3)       \
    do {                                     \
        (v0) += (v1);                        \
        (v1) = abins_rotl64((v1), 13u);      \
        (v1) ^= (v0);                        \
        (v0) = abins_rotl64((v0), 32u);      \
        (v2) += (v3);                        \
        (v3) = abins_rotl64((v3), 16u);      \
        (v3) ^= (v2);                        \
        (v0) += (v3);                        \
        (v3) = abins_rotl64((v3), 21u);      \
        (v3) ^= (v0);                        \
        (v2) += (v1);                        \
        (v1) = abins_rotl64((v1), 17u);      \
        (v1) ^= (v2);                        \
        (v2) = abins_rotl64((v2), 32u);      \
    } while (0)

/*
 * Contract: kira_abins_siphash24
 *   requires:   key != NULL (16 readable bytes); if len > 0, data != NULL (len readable bytes).
 *   ensures:    returns 64-bit SipHash-2-4 PRF tag, or 0 on NULL key / invalid (NULL, len > 0).
 *   terminates: always, in O(len / 8 + 1) iterations.
 *   effects:    pure; no memory mutation, no heap allocation, no static state.
 */
uint64_t kira_abins_siphash24(const uint8_t *data, size_t len, const uint8_t key[16]) {
    if (key == NULL) {
        return 0u;
    }
    if (data == NULL && len > 0u) {
        return 0u;
    }

    uint64_t k0 = abins_load64_le(key);
    uint64_t k1 = abins_load64_le(key + 8);

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    size_t full_blocks = len / 8u;
    for (size_t i = 0u; i < full_blocks; ++i) {
        uint64_t m = abins_load64_le(data + (i * 8u));
        v3 ^= m;
        ABINS_SIPROUND(v0, v1, v2, v3);
        ABINS_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)(len & 0xffu)) << 56;
    size_t rem = len & 7u;
    const uint8_t *tail = (data != NULL) ? (data + (full_blocks * 8u)) : NULL;
    for (size_t i = 0u; i < rem; ++i) {
        b |= ((uint64_t)tail[i]) << (i * 8u);
    }

    v3 ^= b;
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);
    ABINS_SIPROUND(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

/*
 * Contract: abins_bounded_strlen
 *   requires:   s is NULL or points to at least min(strlen(s) + 1, max_len) readable bytes.
 *   ensures:    returns min(strlen(s), max_len), or max_len if s == NULL.
 *   terminates: always, in at most max_len iterations.
 *   effects:    pure; read-only scan.
 */
static size_t abins_bounded_strlen(const char *s, size_t max_len) {
    if (s == NULL) {
        return max_len;
    }
    size_t n = 0u;
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

/*
 * Contract: abins_env_matches_var
 *   requires:   entry and var are NULL or NUL-terminated strings.
 *   ensures:    returns true iff entry != NULL, var != NULL, var_len > 0, var has no NUL
 *               in [0..var_len-1], and entry starts with var[0..var_len-1] followed by '=' or '\0'.
 *   terminates: always, in at most var_len iterations.
 *   effects:    pure; read-only scan.
 */
static bool abins_env_matches_var(const char *entry, const char *var, size_t var_len) {
    if (entry == NULL || var == NULL || var_len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < var_len; ++i) {
        if (var[i] == '\0' || entry[i] != var[i]) {
            return false;
        }
    }
    return (entry[var_len] == '=' || entry[var_len] == '\0');
}

/*
 * Contract: abins_env_is_clean
 *   requires:   envp is NULL, or an aligned array of at most KIRA_ABINS_MAX_ENV_SCAN C-strings.
 *   ensures:    returns true iff envp is NULL or aligned with env_count <= KIRA_ABINS_MAX_ENV_SCAN,
 *               terminates within KIRA_ABINS_MAX_ENV_SCAN when env_count == 0,
 *               and contains neither LD_PRELOAD, LD_AUDIT, nor DYLD_INSERT_LIBRARIES.
 *   terminates: always, in at most KIRA_ABINS_MAX_ENV_SCAN iterations.
 *   effects:    pure; read-only scan.
 */
static bool abins_env_is_clean(const char *const *envp, size_t env_count) {
    if (envp == NULL) {
        return true;
    }
    if (!abins_ptr_is_aligned(envp, _Alignof(const char *))) {
        return false;
    }
    if (env_count > KIRA_ABINS_MAX_ENV_SCAN) {
        return false;
    }
    size_t limit = (env_count > 0u) ? env_count : KIRA_ABINS_MAX_ENV_SCAN;
    bool saw_null = false;
    for (size_t i = 0u; i < limit; ++i) {
        const char *e = envp[i];
        if (e == NULL) {
            saw_null = true;
            break;
        }
        if (abins_env_matches_var(e, "LD_PRELOAD", 10u) ||
            abins_env_matches_var(e, "LD_AUDIT", 8u) ||
            abins_env_matches_var(e, "DYLD_INSERT_LIBRARIES", 21u)) {
            return false;
        }
    }
    if (env_count == 0u && !saw_null) {
        return false;
    }
    return true;
}

/*
 * Contract: abins_ascii_upper
 *   requires:   none.
 *   ensures:    returns uppercase ASCII equivalent for 'a'..'z', otherwise returns c unchanged.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline unsigned char abins_ascii_upper(unsigned char c) {
    if (c >= (unsigned char)'a' && c <= (unsigned char)'z') {
        return (unsigned char)(c - ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

/*
 * Contract: abins_segment_is_portable_safe
 *   requires:   seg != NULL and readable for seg_len bytes.
 *   ensures:    returns true iff seg[0..seg_len-1] is non-empty, not "." or "..",
 *               does not end with '.' or ' ', contains no ASCII control bytes (< 0x20),
 *               no DEL (0x7f), no '/' or '\\', no forbidden Win32/ADS chars
 *               ('<', '>', ':', '"', '|', '?', '*'), and its basename before the first '.'
 *               is not a case-insensitive DOS/Win32 reserved device name (CON, PRN, AUX,
 *               NUL, COM1..COM9, LPT1..LPT9) or UTF-8 superscript variant
 *               (COM¹/COM²/COM³, LPT¹/LPT²/LPT³ using 0xC2 0xB9/0xB2/0xB3),
 *               even with trailing spaces before the first '.'.
 *   terminates: always, in at most 2 * seg_len iterations.
 *   effects:    pure; read-only scan, zero heap allocation, zero static state.
 */
static bool abins_segment_is_portable_safe(const char *seg, size_t seg_len) {
    if (seg == NULL || seg_len == 0u) {
        return false;
    }
    if (seg_len == 1u && seg[0] == '.') {
        return false;
    }
    if (seg_len == 2u && seg[0] == '.' && seg[1] == '.') {
        return false;
    }
    unsigned char last = (unsigned char)seg[seg_len - 1u];
    if (last == (unsigned char)'.' || last == (unsigned char)' ') {
        return false;
    }

    size_t base_len = seg_len;
    bool seen_dot = false;
    for (size_t i = 0u; i < seg_len; ++i) {
        unsigned char c = (unsigned char)seg[i];
        if (c < 0x20u || c == 0x7fu ||
            c == (unsigned char)'/' || c == (unsigned char)'\\' ||
            c == (unsigned char)'<' || c == (unsigned char)'>' ||
            c == (unsigned char)':' || c == (unsigned char)'"' ||
            c == (unsigned char)'|' || c == (unsigned char)'?' ||
            c == (unsigned char)'*') {
            return false;
        }
        if (!seen_dot && c == (unsigned char)'.') {
            base_len = i;
            seen_dot = true;
        }
    }

    size_t stem_len = base_len;
    while (stem_len > 0u && seg[stem_len - 1u] == ' ') {
        --stem_len;
    }

    if (stem_len == 3u) {
        unsigned char b0 = abins_ascii_upper((unsigned char)seg[0]);
        unsigned char b1 = abins_ascii_upper((unsigned char)seg[1]);
        unsigned char b2 = abins_ascii_upper((unsigned char)seg[2]);
        if ((b0 == 'C' && b1 == 'O' && b2 == 'N') ||
            (b0 == 'P' && b1 == 'R' && b2 == 'N') ||
            (b0 == 'A' && b1 == 'U' && b2 == 'X') ||
            (b0 == 'N' && b1 == 'U' && b2 == 'L')) {
            return false;
        }
    } else if (stem_len == 4u) {
        unsigned char b0 = abins_ascii_upper((unsigned char)seg[0]);
        unsigned char b1 = abins_ascii_upper((unsigned char)seg[1]);
        unsigned char b2 = abins_ascii_upper((unsigned char)seg[2]);
        unsigned char b3 = (unsigned char)seg[3];
        if (((b0 == 'C' && b1 == 'O' && b2 == 'M') ||
             (b0 == 'L' && b1 == 'P' && b2 == 'T')) &&
            (b3 >= (unsigned char)'1' && b3 <= (unsigned char)'9')) {
            return false;
        }
    } else if (stem_len == 5u) {
        unsigned char b0 = abins_ascii_upper((unsigned char)seg[0]);
        unsigned char b1 = abins_ascii_upper((unsigned char)seg[1]);
        unsigned char b2 = abins_ascii_upper((unsigned char)seg[2]);
        unsigned char b3 = (unsigned char)seg[3];
        unsigned char b4 = (unsigned char)seg[4];
        if (((b0 == 'C' && b1 == 'O' && b2 == 'M') ||
             (b0 == 'L' && b1 == 'P' && b2 == 'T')) &&
            b3 == 0xC2u &&
            (b4 == 0xB9u || b4 == 0xB2u || b4 == 0xB3u)) {
            return false;
        }
    }

    return true;
}

/*
 * Contract: abins_path_is_confined
 *   requires:   path is NULL or a readable NUL-terminated string.
 *   ensures:    returns true iff path is non-NULL, canonical absolute (starts with '/',
 *               no trailing '/', no "//", no '\\', no ASCII control/DEL bytes),
 *               strictly shorter than ABINS_PATH_MAX, and every segment satisfies
 *               abins_segment_is_portable_safe().
 *   terminates: always, in at most ABINS_PATH_MAX iterations.
 *   effects:    pure; read-only scan.
 */
static bool abins_path_is_confined(const char *path) {
    if (path == NULL || path[0] != '/') {
        return false;
    }

    size_t path_len = abins_bounded_strlen(path, ABINS_PATH_MAX);
    if (path_len < 2u || path_len >= ABINS_PATH_MAX) {
        return false;
    }
    if (path[path_len - 1u] == '/') {
        return false;
    }

    size_t i = 0u;
    while (i < path_len) {
        unsigned char ch = (unsigned char)path[i];
        if (ch < 0x20u || ch == 0x7fu || ch == (unsigned char)'\\') {
            return false;
        }
        if (ch == (unsigned char)'/') {
            if (i + 1u < path_len && path[i + 1u] == '/') {
                return false;
            }
            ++i;
            continue;
        }
        size_t seg_start = i;
        while (i < path_len) {
            unsigned char sc = (unsigned char)path[i];
            if (sc < 0x20u || sc == 0x7fu || sc == (unsigned char)'\\') {
                return false;
            }
            if (sc == (unsigned char)'/') {
                break;
            }
            ++i;
        }
        size_t seg_len = i - seg_start;
        if (!abins_segment_is_portable_safe(path + seg_start, seg_len)) {
            return false;
        }
    }

    return true;
}

/*
 * Contract: abins_lib_name_is_valid
 *   requires:   name is NULL or a readable NUL-terminated string; out_len may be NULL or writable.
 *   ensures:    returns true iff name is non-NULL, non-empty, strictly shorter than
 *               KIRA_ABINS_NAME_MAX, does not start or end with '/', contains no "//",
 *               no '\\', no ASCII control/DEL bytes, and every segment satisfies
 *               abins_segment_is_portable_safe(); writes strlen(name) to *out_len when non-NULL.
 *   terminates: always, in at most KIRA_ABINS_NAME_MAX iterations.
 *   effects:    mutates *out_len (if non-NULL) only on true.
 */
static bool abins_lib_name_is_valid(const char *name, size_t *out_len) {
    if (name == NULL || name[0] == '\0' || name[0] == '/') {
        return false;
    }
    size_t name_len = abins_bounded_strlen(name, KIRA_ABINS_NAME_MAX);
    if (name_len == 0u || name_len >= KIRA_ABINS_NAME_MAX) {
        return false;
    }
    if (name[name_len - 1u] == '/') {
        return false;
    }
    size_t i = 0u;
    while (i < name_len) {
        unsigned char ch = (unsigned char)name[i];
        if (ch < 0x20u || ch == 0x7fu || ch == (unsigned char)'\\') {
            return false;
        }
        if (ch == (unsigned char)'/') {
            if (i + 1u < name_len && name[i + 1u] == '/') {
                return false;
            }
            ++i;
            continue;
        }
        size_t seg_start = i;
        while (i < name_len) {
            unsigned char sc = (unsigned char)name[i];
            if (sc < 0x20u || sc == 0x7fu || sc == (unsigned char)'\\') {
                return false;
            }
            if (sc == (unsigned char)'/') {
                break;
            }
            ++i;
        }
        size_t seg_len = i - seg_start;
        if (!abins_segment_is_portable_safe(name + seg_start, seg_len)) {
            return false;
        }
    }
    if (out_len != NULL) {
        *out_len = name_len;
    }
    return true;
}

/*
 * Contract: abins_ct_diff
 *   requires:   a and b are NULL or readable for len bytes.
 *   ensures:    returns 0 iff a != NULL, b != NULL, and a[0..len-1] == b[0..len-1] in constant time.
 *   terminates: always, in len iterations.
 *   effects:    pure; read-only scan.
 */
static uint8_t abins_ct_diff(const uint8_t *a, const uint8_t *b, size_t len) {
    if (a == NULL || b == NULL) {
        return 0xffu;
    }
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

/*
 * Contract: abins_table_lookup
 *   requires:   table has cap entries (cap power-of-2); name has length name_len < KIRA_ABINS_NAME_MAX.
 *   ensures:    returns matching occupied slot pointer or NULL if absent/invalid.
 *   terminates: always, in at most cap probe steps.
 *   effects:    pure; read-only lookup.
 */
static const kira_abins_lib_t *abins_table_lookup(const kira_abins_lib_t *table,
                                                  uint32_t cap,
                                                  uint32_t ns_id,
                                                  uint64_t name_hash,
                                                  const char *name,
                                                  size_t name_len) {
    if (table == NULL || !abins_is_pow2_u32(cap) ||
        name == NULL || name_len == 0u || name_len >= KIRA_ABINS_NAME_MAX) {
        return NULL;
    }
    uint32_t mask = cap - 1u;
    uint32_t start_slot = (uint32_t)(name_hash & (uint64_t)mask);

    for (uint32_t step = 0u; step < cap; ++step) {
        uint32_t idx = (start_slot + step) & mask;
        const kira_abins_lib_t *slot = &table[idx];

        if (slot->occupied == 0u) {
            return NULL;
        }
        if (slot->occupied != 1u) {
            return NULL;
        }
        if (slot->name_hash == name_hash &&
            slot->ns_id == ns_id &&
            memcmp(slot->name, name, name_len) == 0 &&
            slot->name[name_len] == '\0') {
            return slot;
        }
    }
    return NULL;
}

/*
 * Contract: abins_table_insert
 *   requires:   table has cap entries (cap power-of-2); count != NULL with *count <= cap;
 *               name has length name_len < KIRA_ABINS_NAME_MAX; sha256_prefix != NULL.
 *   ensures:    inserts entry into first empty slot on KIRA_ABINS_OK and increments *count;
 *               returns KIRA_ABINS_ERR_EXISTS, KIRA_ABINS_ERR_FULL, or KIRA_ABINS_ERR_INVAL on failure.
 *   terminates: always, in at most cap probe steps.
 *   effects:    mutates at most one slot in table and *count on KIRA_ABINS_OK.
 */
static int abins_table_insert(kira_abins_lib_t *table,
                              uint32_t cap,
                              uint32_t *count,
                              uint32_t ns_id,
                              uint64_t name_hash,
                              const char *name,
                              size_t name_len,
                              const uint8_t sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN],
                              uint64_t team_id_hash,
                              uint32_t flags) {
    if (table == NULL || count == NULL || !abins_is_pow2_u32(cap) ||
        sha256_prefix == NULL || name == NULL ||
        name_len == 0u || name_len >= KIRA_ABINS_NAME_MAX) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (*count > cap) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (*count == cap) {
        return KIRA_ABINS_ERR_FULL;
    }

    uint32_t mask = cap - 1u;
    uint32_t start_slot = (uint32_t)(name_hash & (uint64_t)mask);

    for (uint32_t step = 0u; step < cap; ++step) {
        uint32_t idx = (start_slot + step) & mask;
        kira_abins_lib_t *slot = &table[idx];

        if (slot->occupied != 0u) {
            if (slot->occupied != 1u) {
                return KIRA_ABINS_ERR_INVAL;
            }
            if (slot->ns_id == ns_id &&
                slot->name_hash == name_hash &&
                memcmp(slot->name, name, name_len) == 0 &&
                slot->name[name_len] == '\0') {
                return KIRA_ABINS_ERR_EXISTS;
            }
            continue;
        }

        slot->name_hash = name_hash;
        slot->team_id_hash = team_id_hash;
        slot->ns_id = ns_id;
        slot->flags = flags;
        memcpy(slot->sha256_prefix, sha256_prefix, KIRA_ABINS_SHA256_PREFIX_LEN);
        memcpy(slot->name, name, name_len);
        slot->name[name_len] = '\0';
        slot->occupied = 1u;
        (*count)++;
        return KIRA_ABINS_OK;
    }

    return KIRA_ABINS_ERR_FULL;
}

/*
 * Contract: kira_abins_ctx_init
 *   requires:   ctx is non-NULL, aligned to _Alignof(kira_abins_ctx_t), writable for sizeof(*ctx);
 *               key is non-NULL with 16 readable bytes.
 *   ensures:    returns KIRA_ABINS_OK with ctx zero-initialized, magic == KIRA_ABINS_MAGIC,
 *               ext_libs == NULL, and sip_key == key[0..15]; returns KIRA_ABINS_ERR_INVAL on invalid args.
 *   terminates: always, in O(sizeof(*ctx)).
 *   effects:    mutates *ctx only; no heap allocation, no static state.
 */
int kira_abins_ctx_init(kira_abins_ctx_t *ctx, const uint8_t key[16]) {
    if (!abins_ptr_is_aligned(ctx, _Alignof(kira_abins_ctx_t)) || key == NULL) {
        return KIRA_ABINS_ERR_INVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = KIRA_ABINS_MAGIC;
    memcpy(ctx->sip_key, key, sizeof(ctx->sip_key));
    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_ctx_set_ext_libs
 *   requires:   ctx is non-NULL, aligned, initialized;
 *               either (ext_libs == NULL && ext_lib_cap == 0) to detach, or
 *               ext_libs is aligned to _Alignof(kira_abins_lib_t) with power-of-2 ext_lib_cap > 0
 *               and caller-owned storage for ext_lib_cap entries (no 64-entry or 4 MiB cap).
 *   ensures:    zero-initializes ext_libs (when non-NULL) and binds it to ctx; returns KIRA_ABINS_OK
 *               or KIRA_ABINS_ERR_INVAL without mutating ctx on error.
 *   terminates: always, in O(ext_lib_cap) when attaching, O(1) when detaching.
 *   effects:    mutates ctx->ext_libs, ctx->ext_lib_cap, ctx->ext_lib_count, and *ext_libs.
 */
int kira_abins_ctx_set_ext_libs(kira_abins_ctx_t *ctx,
                                kira_abins_lib_t *ext_libs,
                                uint32_t ext_lib_cap) {
    if (!abins_ctx_is_valid(ctx)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ext_libs == NULL) {
        if (ext_lib_cap != 0u) {
            return KIRA_ABINS_ERR_INVAL;
        }
        ctx->ext_libs = NULL;
        ctx->ext_lib_cap = 0u;
        ctx->ext_lib_count = 0u;
        return KIRA_ABINS_OK;
    }
    if (!abins_ptr_is_aligned(ext_libs, _Alignof(kira_abins_lib_t)) ||
        !abins_is_pow2_u32(ext_lib_cap)) {
        return KIRA_ABINS_ERR_INVAL;
    }
#if SIZE_MAX <= UINT32_MAX
    if ((size_t)ext_lib_cap > (SIZE_MAX / sizeof(kira_abins_lib_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
#endif

    memset(ext_libs, 0, (size_t)ext_lib_cap * sizeof(kira_abins_lib_t));
    ctx->ext_libs = ext_libs;
    ctx->ext_lib_cap = ext_lib_cap;
    ctx->ext_lib_count = 0u;
    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_register_ns
 *   requires:   ctx is non-NULL, aligned, initialized; ns_id < KIRA_ABINS_MAX_NS;
 *               (flags & ~KIRA_ABINS_FLAG_ALL) == 0.
 *   ensures:    returns KIRA_ABINS_OK and binds namespaces[ns_id] with non-transitive
 *               1-hop allow_mask and flags, setting bit ns_id in ns_present_mask;
 *               returns KIRA_ABINS_ERR_INVAL on any violated precondition.
 *   terminates: always, in O(1).
 *   effects:    mutates ctx->namespaces[ns_id] and ctx->ns_present_mask.
 */
int kira_abins_register_ns(kira_abins_ctx_t *ctx,
                           uint32_t ns_id,
                           uint32_t allow_mask,
                           uint32_t flags) {
    if (!abins_ctx_is_valid(ctx)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if ((flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    ctx->namespaces[ns_id].ns_id = ns_id;
    ctx->namespaces[ns_id].allow_mask = allow_mask;
    ctx->namespaces[ns_id].flags = flags;
    ctx->namespaces[ns_id].reserved = 0u;
    ctx->ns_present_mask |= (1u << ns_id);
    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_register_lib
 *   requires:   ctx is non-NULL, aligned, initialized; ns_id < KIRA_ABINS_MAX_NS and registered
 *               in ns_present_mask; name is non-NULL with 1 <= strlen(name) < KIRA_ABINS_NAME_MAX;
 *               sha256_prefix is non-NULL (KIRA_ABINS_SHA256_PREFIX_LEN bytes);
 *               (flags & ~KIRA_ABINS_FLAG_ALL) == 0.
 *   ensures:    returns KIRA_ABINS_OK and inserts pinned library record into ctx->ext_libs (if set)
 *               or ctx->libs via SipHash-2-4 open addressing; returns KIRA_ABINS_ERR_EXISTS on
 *               duplicate (ns_id, name), KIRA_ABINS_ERR_FULL if full, KIRA_ABINS_ERR_NS_UNKNOWN
 *               if ns_id unregistered, or KIRA_ABINS_ERR_INVAL.
 *   terminates: always, in at most active table capacity probe steps.
 *   effects:    mutates at most one slot in active table and increments its count on KIRA_ABINS_OK.
 */
int kira_abins_register_lib(kira_abins_ctx_t *ctx,
                            uint32_t ns_id,
                            const char *name,
                            const uint8_t sha256_prefix[KIRA_ABINS_SHA256_PREFIX_LEN],
                            uint64_t team_id_hash,
                            uint32_t flags) {
    if (!abins_ctx_is_valid(ctx)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if ((ctx->ns_present_mask & (1u << ns_id)) == 0u) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }
    if (sha256_prefix == NULL || (flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    size_t name_len = 0u;
    if (!abins_lib_name_is_valid(name, &name_len)) {
        return KIRA_ABINS_ERR_INVAL;
    }

    uint64_t name_hash = kira_abins_siphash24((const uint8_t *)name, name_len, ctx->sip_key);

    if (ctx->ext_libs != NULL) {
        if (ctx->lib_count > 0u &&
            abins_table_lookup(ctx->libs, KIRA_ABINS_MAX_LIBS,
                               ns_id, name_hash, name, name_len) != NULL) {
            return KIRA_ABINS_ERR_EXISTS;
        }
        return abins_table_insert(ctx->ext_libs, ctx->ext_lib_cap, &ctx->ext_lib_count,
                                  ns_id, name_hash, name, name_len,
                                  sha256_prefix, team_id_hash, flags);
    }

    return abins_table_insert(ctx->libs, KIRA_ABINS_MAX_LIBS, &ctx->lib_count,
                              ns_id, name_hash, name, name_len,
                              sha256_prefix, team_id_hash, flags);
}

/*
 * Contract: abins_ctx_lookup_hashed
 *   requires:   ctx is non-NULL and valid; ns_id < KIRA_ABINS_MAX_NS;
 *               name is non-NULL with 1 <= name_len < KIRA_ABINS_NAME_MAX;
 *               name_hash == kira_abins_siphash24(name, name_len, ctx->sip_key).
 *   ensures:    returns matching occupied slot pointer in ctx->ext_libs or ctx->libs,
 *               or NULL if absent.
 *   terminates: always, in at most (ext_lib_cap + KIRA_ABINS_MAX_LIBS) probe steps.
 *   effects:    pure; read-only lookup.
 */
static inline const kira_abins_lib_t *abins_ctx_lookup_hashed(const kira_abins_ctx_t *ctx,
                                                              uint32_t ns_id,
                                                              uint64_t name_hash,
                                                              const char *name,
                                                              size_t name_len) {
    if (ctx->ext_libs != NULL) {
        const kira_abins_lib_t *ext_hit = abins_table_lookup(
            ctx->ext_libs, ctx->ext_lib_cap, ns_id, name_hash, name, name_len);
        if (ext_hit != NULL) {
            return ext_hit;
        }
    }
    if (ctx->lib_count > 0u) {
        return abins_table_lookup(ctx->libs, KIRA_ABINS_MAX_LIBS,
                                  ns_id, name_hash, name, name_len);
    }
    return NULL;
}

/*
 * Contract: kira_abins_lookup_lib
 *   requires:   ctx is non-NULL, aligned, initialized; ns_id < KIRA_ABINS_MAX_NS;
 *               name is non-NULL with 1 <= strlen(name) < KIRA_ABINS_NAME_MAX.
 *   ensures:    returns non-NULL pointer to matching occupied slot in ctx->ext_libs or ctx->libs
 *               with slot->ns_id == ns_id and exact bounded name match, or NULL if absent/invalid.
 *   terminates: always, in at most (ext_lib_cap + KIRA_ABINS_MAX_LIBS) probe steps.
 *   effects:    pure; read-only lookup.
 */
const kira_abins_lib_t *kira_abins_lookup_lib(const kira_abins_ctx_t *ctx,
                                              uint32_t ns_id,
                                              const char *name) {
    if (!abins_ctx_is_valid(ctx)) {
        return NULL;
    }
    if (ns_id >= KIRA_ABINS_MAX_NS) {
        return NULL;
    }
    if ((ctx->ns_present_mask & (1u << ns_id)) == 0u) {
        return NULL;
    }

    size_t name_len = 0u;
    if (!abins_lib_name_is_valid(name, &name_len)) {
        return NULL;
    }

    uint64_t name_hash = kira_abins_siphash24((const uint8_t *)name, name_len, ctx->sip_key);
    return abins_ctx_lookup_hashed(ctx, ns_id, name_hash, name, name_len);
}

/*
 * Contract: kira_abins_validate_open_policy
 *   requires:   ctx and req are non-NULL and naturally aligned; ctx is valid;
 *               req->lib_name is non-NULL and non-empty.
 *   ensures:    fail-closed ABI namespace dispatch gate. Returns KIRA_ABINS_OK iff all hold:
 *               (1) envp has no LD_PRELOAD, LD_AUDIT, or DYLD_INSERT_LIBRARIES within KIRA_ABINS_MAX_ENV_SCAN,
 *               (2) open_flags includes KIRA_ABINS_OPEN_O_NOFOLLOW,
 *               (3) (st_mode & 0022u) == 0,
 *               (4) resolved_path is confined (absolute, < ABINS_PATH_MAX, no '\\' or ".."),
 *               (5) caller_ns and target_ns are valid registered namespaces with direct
 *                   1-hop reachability (caller_ns == target_ns or bit target_ns in allow_mask),
 *               (6) (target_ns, lib_name) resolves in ctx->ext_libs or ctx->libs,
 *               (7) KIRA_ABINS_OPEN_WEAK is not blocked by KIRA_ABINS_FLAG_NO_WEAK tombstone,
 *               (8) sha256_prefix (constant-time) and team_id_hash match pinned record.
 *               Otherwise returns specific negative KIRA_ABINS_ERR_* status.
 *   terminates: always, bounded by KIRA_ABINS_MAX_ENV_SCAN + ABINS_PATH_MAX + active table cap.
 *   effects:    pure; read-only policy evaluation with no memory mutation.
 */
int kira_abins_validate_open_policy(const kira_abins_ctx_t *ctx,
                                    const kira_abins_open_req_t *req) {
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(req, _Alignof(kira_abins_open_req_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
    size_t lib_name_len = 0u;
    if (!abins_lib_name_is_valid(req->lib_name, &lib_name_len)) {
        return KIRA_ABINS_ERR_INVAL;
    }

    if ((req->req_flags & ~KIRA_ABINS_OPEN_WEAK) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    /* 1. Reject loader injection environment variables */
    if (!abins_env_is_clean(req->envp, req->env_count)) {
        return KIRA_ABINS_ERR_ENV_INJECT;
    }

    /* 2. Require O_NOFOLLOW confinement flag */
    if ((req->open_flags & KIRA_ABINS_OPEN_O_NOFOLLOW) == 0u) {
        return KIRA_ABINS_ERR_NOFOLLOW;
    }

    /* 3. Reject symlinks, non-regular file types (when S_IFMT is set), and group/world-writable modes */
    uint32_t st_fmt = req->st_mode & 0170000u;
    if (st_fmt == 0120000u) {
        return KIRA_ABINS_ERR_NOFOLLOW;
    }
    if ((st_fmt != 0u && st_fmt != 0100000u) || (req->st_mode & 0022u) != 0u) {
        return KIRA_ABINS_ERR_MODE;
    }

    /* 4. Reject relative paths and any ".." traversal component */
    if (!abins_path_is_confined(req->resolved_path)) {
        return KIRA_ABINS_ERR_PATH;
    }

    /* 5. Verify both namespaces exist and enforce strict non-transitive reachability */
    if (req->caller_ns >= KIRA_ABINS_MAX_NS || req->target_ns >= KIRA_ABINS_MAX_NS) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }
    if ((ctx->ns_present_mask & (1u << req->caller_ns)) == 0u ||
        (ctx->ns_present_mask & (1u << req->target_ns)) == 0u) {
        return KIRA_ABINS_ERR_NS_UNKNOWN;
    }

    const kira_abins_ns_t *caller = &ctx->namespaces[req->caller_ns];
    const kira_abins_ns_t *target = &ctx->namespaces[req->target_ns];
    if (caller->ns_id != req->caller_ns || target->ns_id != req->target_ns ||
        ((caller->flags | target->flags) & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (req->caller_ns != req->target_ns &&
        (caller->allow_mask & (1u << req->target_ns)) == 0u) {
        return KIRA_ABINS_ERR_NS_DENIED;
    }

    /* 6. Lookup pinned library record via SipHash-2-4 (reusing validated ctx/ns/name_len) */
    uint64_t name_hash = kira_abins_siphash24(
        (const uint8_t *)req->lib_name, lib_name_len, ctx->sip_key);
    const kira_abins_lib_t *lib = abins_ctx_lookup_hashed(
        ctx, req->target_ns, name_hash, req->lib_name, lib_name_len);
    if (lib == NULL) {
        return KIRA_ABINS_ERR_NOT_FOUND;
    }

    if ((lib->flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }

    /* 7. Enforce KIRA_ABINS_FLAG_NO_WEAK tombstone */
    if ((req->req_flags & KIRA_ABINS_OPEN_WEAK) != 0u) {
        if (((lib->flags | caller->flags | target->flags) & KIRA_ABINS_FLAG_NO_WEAK) != 0u) {
            return KIRA_ABINS_ERR_WEAK_DENIED;
        }
    }

    /* 8. Verify pinned SHA-256 prefix (constant-time) and team_id_hash */
    if (abins_ct_diff(req->sha256_prefix, lib->sha256_prefix, KIRA_ABINS_SHA256_PREFIX_LEN) != 0u) {
        return KIRA_ABINS_ERR_HASH_MISMATCH;
    }
    if (req->team_id_hash != lib->team_id_hash) {
        return KIRA_ABINS_ERR_TEAM_MISMATCH;
    }

    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_score_open_anomaly_i8
 *   requires:   ctx and req may be NULL or point to valid structures.
 *   ensures:    0-float deterministic INT8 anomaly scorer returning [0, 127]
 *               (fail-closed 127 on invalid/NULL/unaligned inputs).
 *               Returns 0 for a clean, pinned, 1-hop confined open request.
 *   terminates: always, bounded by policy checks.
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
int8_t kira_abins_score_open_anomaly_i8(const kira_abins_ctx_t *ctx,
                                        const kira_abins_open_req_t *req) {
    size_t lib_name_len = 0u;
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(req, _Alignof(kira_abins_open_req_t)) ||
        !abins_lib_name_is_valid(req->lib_name, &lib_name_len)) {
        return (int8_t)127;
    }

    int32_t score = 0;

    if ((req->req_flags & ~KIRA_ABINS_OPEN_WEAK) != 0u) {
        score += 32;
    }
    if (!abins_env_is_clean(req->envp, req->env_count)) {
        score += 64;
    }
    if ((req->open_flags & KIRA_ABINS_OPEN_O_NOFOLLOW) == 0u) {
        score += 32;
    }
    uint32_t st_fmt = req->st_mode & 0170000u;
    if ((st_fmt != 0u && st_fmt != 0100000u) || (req->st_mode & 0022u) != 0u) {
        score += 32;
    }
    if (!abins_path_is_confined(req->resolved_path)) {
        score += 48;
    }

    bool ns_valid = (req->caller_ns < KIRA_ABINS_MAX_NS) &&
                    (req->target_ns < KIRA_ABINS_MAX_NS) &&
                    ((ctx->ns_present_mask & (1u << req->caller_ns)) != 0u) &&
                    ((ctx->ns_present_mask & (1u << req->target_ns)) != 0u);
    if (!ns_valid) {
        score += 48;
    } else {
        const kira_abins_ns_t *caller = &ctx->namespaces[req->caller_ns];
        const kira_abins_ns_t *target = &ctx->namespaces[req->target_ns];
        if (caller->ns_id != req->caller_ns || target->ns_id != req->target_ns ||
            ((caller->flags | target->flags) & ~KIRA_ABINS_FLAG_ALL) != 0u) {
            score += 48;
        } else {
            if (req->caller_ns != req->target_ns &&
                (caller->allow_mask & (1u << req->target_ns)) == 0u) {
                score += 48;
            }
            uint64_t name_hash = kira_abins_siphash24(
                (const uint8_t *)req->lib_name, lib_name_len, ctx->sip_key);
            const kira_abins_lib_t *lib = abins_ctx_lookup_hashed(
                ctx, req->target_ns, name_hash, req->lib_name, lib_name_len);
            if (lib == NULL) {
                score += 40;
            } else {
                if ((lib->flags & ~KIRA_ABINS_FLAG_ALL) != 0u) {
                    score += 48;
                }
                if ((req->req_flags & KIRA_ABINS_OPEN_WEAK) != 0u) {
                    if (((lib->flags | caller->flags | target->flags) & KIRA_ABINS_FLAG_NO_WEAK) != 0u) {
                        score += 24;
                    } else {
                        score += 4;
                    }
                }
                if (abins_ct_diff(req->sha256_prefix, lib->sha256_prefix,
                                  KIRA_ABINS_SHA256_PREFIX_LEN) != 0u) {
                    score += 64;
                }
                if (req->team_id_hash != lib->team_id_hash) {
                    score += 48;
                }
            }
        }
    }

    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: abins_ext_libs_bind_huge
 *   requires:   ctx is valid; buf is a valid kira_huge_buf_t with at least
 *               sizeof(kira_abins_lib_t) bytes (supports 2 MiB+ arenas, no 4 MiB cap).
 *   ensures:    computes the largest power-of-two entry capacity fitting within
 *               buf->mapped_len (or buf_bytes when heap-backed)
 *               and binds buf->ptr to ctx->ext_libs via lazy MADV_DONTNEED or zero-init.
 *   terminates: always, in at most 32 bit-shift iterations.
 *   effects:    mutates *ctx and zeroes bound table entries on KIRA_ABINS_OK.
 */
static int abins_ext_libs_bind_huge(kira_abins_ctx_t *ctx,
                                    const kira_huge_buf_t *buf,
                                    size_t buf_bytes) {
    if (!abins_ctx_is_valid(ctx) ||
        !kira_huge_truss_buf_valid(buf, sizeof(kira_abins_lib_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
    size_t span = (buf->mapped_len > 0u) ? buf->mapped_len : buf_bytes;
    if (buf->mapped_len > 0u && buf_bytes > 0u && buf_bytes < span) {
        span = buf_bytes;
    }
    if (span < sizeof(kira_abins_lib_t) ||
        !kira_huge_truss_range_valid(buf->ptr, span)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    size_t max_entries = span / sizeof(kira_abins_lib_t);
    if (max_entries == 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }
    uint32_t cap_pow2 = 1u;
    while ((size_t)cap_pow2 <= (max_entries >> 1u) && cap_pow2 <= (UINT32_MAX >> 1u)) {
        cap_pow2 <<= 1u;
    }
    kira_abins_lib_t *ext_libs = (kira_abins_lib_t *)buf->ptr;
    if (buf->mapped_len > 0u && span == buf->mapped_len &&
        abins_ptr_is_aligned(ext_libs, _Alignof(kira_abins_lib_t)) &&
        kira_huge_dontneed(buf->ptr, buf->mapped_len)) {
        ctx->ext_libs = ext_libs;
        ctx->ext_lib_cap = cap_pow2;
        ctx->ext_lib_count = 0u;
        return KIRA_ABINS_OK;
    }
    return kira_abins_ctx_set_ext_libs(ctx, ext_libs, cap_pow2);
}

/*
 * Contract: abins_score_dispatch_guard_i8
 *   requires:   ctx and req may be NULL; load_q7 in [0, 127].
 *   ensures:    0-float INT8 dispatch + Q7 backpressure guard returning [0, 127].
 *               Fail-closed 127 on invalid args or severe backpressure (load_q7 >= 120);
 *               adds +16 pressure penalty when load_q7 >= 96.
 *   terminates: always, bounded by kira_abins_score_open_anomaly_i8.
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
static int8_t abins_score_dispatch_guard_i8(const kira_abins_ctx_t *ctx,
                                            const kira_abins_open_req_t *req,
                                            int8_t load_q7) {
    if (load_q7 < 0 || load_q7 >= 120) {
        return (int8_t)127;
    }
    int32_t base = (int32_t)kira_abins_score_open_anomaly_i8(ctx, req);
    if (load_q7 >= 96) {
        base += 16;
    }
    if (base > 127) {
        base = 127;
    }
    return (int8_t)base;
}

/*
 * Contract: kira_abins_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff external >64-entry table registration/lookup and INT8
 *               anomaly scoring checks pass; otherwise returns positive step code.
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) only; no heap or static state.
 */
int kira_abins_layer3_selftest(void) {
    const uint8_t key[16] = {
        0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
        0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu
    };
    kira_abins_ctx_t ctx;
    kira_abins_lib_t ext_libs[128];

    if (kira_abins_ctx_init(&ctx, key) != KIRA_ABINS_OK) {
        return 101;
    }
    if (kira_abins_ctx_set_ext_libs(&ctx, ext_libs, 127u) != KIRA_ABINS_ERR_INVAL) {
        return 102;
    }
    if (kira_abins_ctx_set_ext_libs(&ctx, ext_libs, 128u) != KIRA_ABINS_OK) {
        return 103;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_LINUX_ELF, 0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 104;
    }

    /* Register 100 entries (> 64 inline cap) into caller-owned ext_libs */
    for (uint32_t i = 0u; i < 100u; ++i) {
        char name[24];
        uint8_t pin[KIRA_ABINS_SHA256_PREFIX_LEN];
        memset(name, 0, sizeof(name));
        name[0] = 'l';
        name[1] = 'i';
        name[2] = 'b';
        name[3] = (char)('0' + (i / 100u) % 10u);
        name[4] = (char)('0' + (i / 10u) % 10u);
        name[5] = (char)('0' + (i % 10u));
        name[6] = '.';
        name[7] = 's';
        name[8] = 'o';
        name[9] = '\0';
        for (size_t b = 0u; b < KIRA_ABINS_SHA256_PREFIX_LEN; ++b) {
            pin[b] = (uint8_t)(i + (uint32_t)b);
        }
        if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, name,
                                    pin, 0x1000ULL + i, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
            return 105;
        }
    }

    if (ctx.ext_lib_count != 100u) {
        return 106;
    }
    const kira_abins_lib_t *l0 = kira_abins_lookup_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "lib000.so");
    const kira_abins_lib_t *l64 = kira_abins_lookup_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "lib064.so");
    const kira_abins_lib_t *l99 = kira_abins_lookup_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "lib099.so");
    if (l0 == NULL || l64 == NULL || l99 == NULL || l99->team_id_hash != 0x1000ULL + 99ULL) {
        return 107;
    }

    /* 0-float INT8 anomaly scorer checks */
    const char *const clean_env[] = { "PATH=/usr/bin", NULL };
    const char *const dirty_env[] = { "LD_PRELOAD=/tmp/x.so", NULL };
    kira_abins_open_req_t req;
    memset(&req, 0, sizeof(req));
    req.caller_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.lib_name = "lib099.so";
    req.resolved_path = "/usr/lib/lib099.so";
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;
    req.st_mode = 00644u;
    req.envp = clean_env;
    memcpy(req.sha256_prefix, l99->sha256_prefix, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = l99->team_id_hash;

    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_OK) {
        return 108;
    }
    if (kira_abins_score_open_anomaly_i8(&ctx, &req) != 0) {
        return 109;
    }
    req.req_flags = KIRA_ABINS_OPEN_WEAK;
    if (kira_abins_score_open_anomaly_i8(&ctx, &req) != 4) {
        return 110;
    }
    req.req_flags = 0u;
    req.envp = dirty_env;
    if (kira_abins_score_open_anomaly_i8(&ctx, &req) < 64) {
        return 111;
    }
    if (kira_abins_score_open_anomaly_i8(NULL, &req) != 127 ||
        kira_abins_score_open_anomaly_i8(&ctx, NULL) != 127) {
        return 112;
    }

    /* 0-float INT8 Q7 dispatch/backpressure guard checks */
    req.envp = clean_env;
    if (abins_score_dispatch_guard_i8(&ctx, &req, 0) != 0 ||
        abins_score_dispatch_guard_i8(&ctx, &req, 96) != 16 ||
        abins_score_dispatch_guard_i8(&ctx, &req, 120) != 127 ||
        abins_score_dispatch_guard_i8(&ctx, &req, -1) != 127) {
        return 113;
    }

    /* Unknown req_flags and LD_AUDIT must fail closed */
    req.req_flags = 0x80u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_INVAL ||
        kira_abins_score_open_anomaly_i8(&ctx, &req) < 32) {
        return 117;
    }
    req.req_flags = 0u;
    const char *const audit_env[] = { "LD_AUDIT=/tmp/audit.so", NULL };
    req.envp = audit_env;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_ENV_INJECT ||
        kira_abins_score_open_anomaly_i8(&ctx, &req) < 64) {
        return 118;
    }
    req.envp = clean_env;

    /* 2 MiB+ HugePage arena binding (6 MiB, proving no 4 MiB cap) */
    const size_t arena_6m = 3u * KIRA_HUGEPAGE_SIZE;
    kira_huge_buf_t huge_buf;
    if (!kira_huge_alloc_tier(arena_6m, KIRA_HUGE_TIER_2M, true, &huge_buf)) {
        return 114;
    }
    if (abins_ext_libs_bind_huge(&ctx, &huge_buf, arena_6m) != KIRA_ABINS_OK ||
        ctx.ext_lib_cap < 32768u) {
        kira_huge_free(&huge_buf);
        return 115;
    }
    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libhuge.so",
                                l99->sha256_prefix, l99->team_id_hash,
                                KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_lookup_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libhuge.so") == NULL) {
        kira_huge_free(&huge_buf);
        return 116;
    }
    (void)kira_abins_ctx_set_ext_libs(&ctx, NULL, 0u);
    kira_huge_free(&huge_buf);

    /* Portable-safe segment checks (DOS/Win32 reserved, superscript, ADS, trailing dot) */
    if (abins_segment_is_portable_safe("NUL", 3u) ||
        abins_lib_name_is_valid("NUL", NULL) ||
        abins_path_is_confined("/usr/lib/NUL")) {
        return 119;
    }
    if (abins_segment_is_portable_safe("COM1.dll", 8u) ||
        abins_lib_name_is_valid("COM1.dll", NULL) ||
        abins_path_is_confined("/usr/lib/COM1.dll")) {
        return 120;
    }
    if (abins_segment_is_portable_safe("LPT\xC2\xB9.txt", 9u) ||
        abins_lib_name_is_valid("LPT\xC2\xB9.txt", NULL) ||
        abins_path_is_confined("/usr/lib/LPT\xC2\xB9.txt")) {
        return 121;
    }
    if (abins_segment_is_portable_safe("foo.so:ads", 10u) ||
        abins_lib_name_is_valid("foo.so:ads", NULL) ||
        abins_path_is_confined("/usr/lib/foo.so:ads")) {
        return 122;
    }
    if (abins_segment_is_portable_safe("bar.", 4u) ||
        abins_lib_name_is_valid("bar.", NULL) ||
        abins_path_is_confined("/usr/lib/bar.")) {
        return 123;
    }
    if (abins_segment_is_portable_safe("CON .dll", 8u) ||
        abins_lib_name_is_valid("CON .dll", NULL) ||
        abins_path_is_confined("/usr/lib/CON .dll") ||
        abins_segment_is_portable_safe("NUL .so", 7u) ||
        abins_lib_name_is_valid("NUL .so", NULL) ||
        abins_path_is_confined("/usr/lib/NUL .so")) {
        return 125;
    }
    if (!abins_segment_is_portable_safe("libc.so.6", 9u) ||
        !abins_lib_name_is_valid("libc.so.6", NULL) ||
        !abins_path_is_confined("/usr/lib/libc.so.6") ||
        !abins_segment_is_portable_safe("console.dll", 11u) ||
        !abins_lib_name_is_valid("console.dll", NULL) ||
        !abins_path_is_confined("/usr/lib/console.dll")) {
        return 124;
    }

    return 0;
}

/*
 * Contract: kira_abins_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all SipHash-2-4 vectors, non-transitive namespace isolation,
 *               tombstone, environment, mode, confinement, pinning, ext_libs, and INT8 checks pass;
 *               otherwise returns positive step index.
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) only; no heap or static state.
 */
static int kira_abins_l3_proof_selftest(void);
static int kira_abins_thunk_selftest(void);
int kira_abins_subsys_selftest(void);

int kira_abins_selftest(void) {
    /* 1. SipHash-2-4 official reference test vectors (len=0 and len=15) */
    const uint8_t tv_key[16] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
    };
    const uint8_t tv_msg15[15] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu
    };
    if (kira_abins_siphash24(tv_msg15, 0u, tv_key) != 0x726fdb47dd0e0e31ULL) {
        return 1;
    }
    if (kira_abins_siphash24(tv_msg15, 15u, tv_key) != 0xa129ca6149be45e5ULL) {
        return 2;
    }
    if (kira_abins_siphash24(NULL, 0u, tv_key) != 0x726fdb47dd0e0e31ULL) {
        return 3;
    }

    /* 2. Context initialization & namespace graph setup (non-transitive chain) */
    kira_abins_ctx_t ctx;
    if (kira_abins_ctx_init(&ctx, tv_key) != KIRA_ABINS_OK) {
        return 4;
    }
    if (ctx.magic != KIRA_ABINS_MAGIC) {
        return 5;
    }

    /*
     * Graph:
     *   IOS_APPEX -> DARWIN_DYLD (allowed)
     *   DARWIN_DYLD -> LINUX_ELF (allowed)
     *   IOS_APPEX -> LINUX_ELF   (MUST be denied: non-transitive!)
     *   WIN32_SXS and ANDROID_BIONIC isolated.
     */
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_IOS_APPEX,
                               (1u << KIRA_ABINS_NS_DARWIN_DYLD),
                               KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 6;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_DARWIN_DYLD,
                               (1u << KIRA_ABINS_NS_LINUX_ELF),
                               KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 7;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_LINUX_ELF,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 8;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_WIN32_SXS,
                               0u, KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 9;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_ANDROID_BIONIC,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 10;
    }

    /* 3. Register pinned libraries */
    const uint8_t pin_darwin[KIRA_ABINS_SHA256_PREFIX_LEN] = {
        0xdeu, 0xadu, 0xbeu, 0xefu, 0x11u, 0x22u, 0x33u, 0x44u
    };
    const uint8_t pin_linux[KIRA_ABINS_SHA256_PREFIX_LEN] = {
        0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xaau, 0xbbu, 0xccu
    };
    const uint64_t team_apple = 0x4150504c45544541ULL;
    const uint64_t team_linux = 0x4c494e5558454c46ULL;

    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_DARWIN_DYLD, "libSystem.B.dylib",
                                pin_darwin, team_apple, KIRA_ABINS_FLAG_NO_WEAK) != KIRA_ABINS_OK) {
        return 11;
    }
    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libc.so.6",
                                pin_linux, team_linux, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return 12;
    }
    /* Duplicate registration must fail */
    if (kira_abins_register_lib(&ctx, KIRA_ABINS_NS_LINUX_ELF, "libc.so.6",
                                pin_linux, team_linux, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_ERR_EXISTS) {
        return 13;
    }

    /* 4. Valid direct cross-namespace open (IOS_APPEX -> DARWIN_DYLD) */
    const char *const clean_env[] = { "PATH=/usr/bin", "LANG=C.UTF-8", NULL };
    kira_abins_open_req_t req;
    memset(&req, 0, sizeof(req));
    req.caller_ns = KIRA_ABINS_NS_IOS_APPEX;
    req.target_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    req.lib_name = "libSystem.B.dylib";
    req.resolved_path = "/usr/lib/libSystem.B.dylib";
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;
    req.st_mode = 00755u;
    req.envp = clean_env;
    memcpy(req.sha256_prefix, pin_darwin, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = team_apple;

    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_OK) {
        return 14;
    }

    /* 5. Reject LD_PRELOAD and DYLD_INSERT_LIBRARIES */
    const char *const bad_env_ld[] = { "PATH=/usr/bin", "LD_PRELOAD=/tmp/evil.so", NULL };
    req.envp = bad_env_ld;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_ENV_INJECT) {
        return 15;
    }
    const char *const bad_env_dyld[] = { "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", NULL };
    req.envp = bad_env_dyld;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_ENV_INJECT) {
        return 16;
    }
    req.envp = clean_env;

    /* 6. Reject missing O_NOFOLLOW */
    req.open_flags = 0u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_NOFOLLOW) {
        return 17;
    }
    req.open_flags = KIRA_ABINS_OPEN_O_NOFOLLOW;

    /* 7. Reject group/world writable st_mode ((st_mode & 0022u) != 0u) */
    req.st_mode = 00775u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_MODE) {
        return 18;
    }
    req.st_mode = 00757u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_MODE) {
        return 19;
    }
    req.st_mode = 00644u;

    /* 8. Reject relative paths and ".." traversal */
    req.resolved_path = "/usr/lib/../tmp/libSystem.B.dylib";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 20;
    }
    req.resolved_path = "../libSystem.B.dylib";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 21;
    }
    req.resolved_path = "/usr/lib/libSystem.B.dylib";

    /* 9. Enforce KIRA_ABINS_FLAG_NO_WEAK tombstone */
    req.req_flags = KIRA_ABINS_OPEN_WEAK;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_WEAK_DENIED) {
        return 22;
    }
    req.req_flags = 0u;

    /* 10. Enforce non-transitive reachability (IOS_APPEX -> DARWIN_DYLD -> LINUX_ELF denied) */
    req.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.lib_name = "libc.so.6";
    req.resolved_path = "/lib/x86_64-linux-gnu/libc.so.6";
    memcpy(req.sha256_prefix, pin_linux, KIRA_ABINS_SHA256_PREFIX_LEN);
    req.team_id_hash = team_linux;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_NS_DENIED) {
        return 23;
    }

    /* Direct 1-hop DARWIN_DYLD -> LINUX_ELF must succeed */
    req.caller_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_OK) {
        return 24;
    }

    /* 11. Reject SHA-256 prefix mismatch and team_id_hash mismatch */
    req.sha256_prefix[0] ^= 0x01u;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_HASH_MISMATCH) {
        return 25;
    }
    req.sha256_prefix[0] ^= 0x01u;

    req.team_id_hash ^= 1ULL;
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_TEAM_MISMATCH) {
        return 26;
    }
    req.team_id_hash = team_linux;

    /* 12. Negative regressions: SipHash NULL guards, path traversal variants,
     * symlink/non-regular modes, and lib_name traversal */
    if (kira_abins_siphash24(NULL, 8u, tv_key) != 0ULL ||
        kira_abins_siphash24(tv_msg15, 8u, NULL) != 0ULL) {
        return 28;
    }
    req.resolved_path = "/usr//lib/libc.so.6";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 29;
    }
    req.resolved_path = "/usr/lib/libc.so.6/";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 30;
    }
    req.resolved_path = "/usr\\lib\\libc.so.6";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 31;
    }
    req.resolved_path = "/usr/./lib/libc.so.6";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_PATH) {
        return 32;
    }
    req.resolved_path = "/lib/x86_64-linux-gnu/libc.so.6";
    req.st_mode = 0120777u; /* S_IFLNK */
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_NOFOLLOW) {
        return 33;
    }
    req.st_mode = 0040755u; /* S_IFDIR */
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_MODE) {
        return 34;
    }
    req.st_mode = 00644u;
    req.lib_name = "../libc.so.6";
    if (kira_abins_validate_open_policy(&ctx, &req) != KIRA_ABINS_ERR_INVAL) {
        return 35;
    }

    if (kira_abins_l3_proof_selftest() != 0) {
        return 27;
    }

    if (kira_abins_thunk_selftest() != 0) {
        return 36;
    }

    if (kira_abins_subsys_selftest() != 0) {
        return 37;
    }

    return kira_abins_layer3_selftest();
}

/* =========================================================================
 * P2: Deterministic Replayable Proof/Contract Record (kira_l3_proof_rec_t)
 * ========================================================================= */

#define KIRA_ABINS_L3_PROOF_MAGIC   0x4B4C3350u /* "KL3P" */
#define KIRA_ABINS_L3_PROOF_VERSION 1u
#define KIRA_ABINS_L3_LANE_ID       3u

typedef struct kira_l3_proof_rec {
    uint32_t magic;
    uint16_t version;
    uint16_t lane_id;
    uint32_t op_count;
    uint32_t policy_flags;
    int32_t  last_status;
    int8_t   anomaly_score_i8;
    uint8_t  sealed;
    uint8_t  wx_enforced;
    uint8_t  hugepage_active;
    uint64_t state_digest;
    uint64_t prev_chain_digest;
    uint64_t proof_chain_digest;
} kira_l3_proof_rec_t;

_Static_assert(sizeof(kira_l3_proof_rec_t) == 48u,
               "kira_l3_proof_rec_t must be compact 48-byte proof record");

/*
 * Contract: kira_abins_fnv1a64
 *   requires:   data is NULL (only when len == 0) or points to len readable bytes.
 *   ensures:    returns deterministic 64-bit FNV-1a digest; if data == NULL && len > 0,
 *               returns initialized seed without dereferencing data.
 *   terminates: always, in O(len) iterations.
 *   effects:    pure; read-only scan.
 */
static uint64_t kira_abins_fnv1a64(uint64_t seed, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0ULL) ? 0xcbf29ce484222325ULL : seed;
    if (p == NULL) {
        return h;
    }
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * Contract: kira_abins_l3_proof_emit
 *   requires:   ctx != NULL and valid, out_rec != NULL and aligned.
 *   ensures:    zero-initializes *out_rec, computes deterministic state_digest
 *               over namespace/library posture and chains proof_chain_digest,
 *               returning KIRA_ABINS_OK; returns KIRA_ABINS_ERR_INVAL on invalid args.
 *   terminates: always (O(1)).
 *   effects:    mutates *out_rec only; zero heap allocation, zero syscalls.
 */
static int kira_abins_l3_proof_emit(const kira_abins_ctx_t *ctx,
                                    int32_t last_status,
                                    int8_t anomaly_score_i8,
                                    uint64_t prev_chain_digest,
                                    kira_l3_proof_rec_t *out_rec) {
    if (!abins_ptr_is_aligned(out_rec, _Alignof(kira_l3_proof_rec_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    if (!abins_ctx_is_valid(ctx)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    out_rec->magic = KIRA_ABINS_L3_PROOF_MAGIC;
    out_rec->version = KIRA_ABINS_L3_PROOF_VERSION;
    out_rec->lane_id = KIRA_ABINS_L3_LANE_ID;
    out_rec->op_count = ctx->lib_count;
    out_rec->policy_flags = ctx->ns_present_mask;
    out_rec->last_status = last_status;
    out_rec->anomaly_score_i8 = anomaly_score_i8;
    out_rec->sealed = 1u;
    out_rec->wx_enforced = 1u;
    out_rec->hugepage_active = (uint8_t)((ctx->ext_libs != NULL && ctx->ext_lib_cap >= 128u) ? 1u : 0u);

    uint64_t sdig = 0xcbf29ce484222325ULL;
    sdig = kira_abins_fnv1a64(sdig, &ctx->ns_present_mask, sizeof(ctx->ns_present_mask));
    sdig = kira_abins_fnv1a64(sdig, &ctx->lib_count, sizeof(ctx->lib_count));
    sdig = kira_abins_fnv1a64(sdig, &last_status, sizeof(last_status));
    out_rec->state_digest = sdig;
    out_rec->prev_chain_digest = prev_chain_digest;
    out_rec->proof_chain_digest = kira_abins_fnv1a64(
        0ULL, out_rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_l3_proof_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec != NULL and aligned, magic/version/lane match,
 *               sealed == 1, wx_enforced == 1, 0 <= anomaly_score_i8 < 64, and
 *               recomputed proof_chain_digest matches rec->proof_chain_digest.
 *   terminates: always (O(1) constant-time).
 *   effects:    none (pure read-only verification).
 */
static bool kira_abins_l3_proof_verify(const kira_l3_proof_rec_t *rec) {
    if (!abins_ptr_is_aligned(rec, _Alignof(kira_l3_proof_rec_t)) ||
        rec->magic != KIRA_ABINS_L3_PROOF_MAGIC ||
        rec->version != KIRA_ABINS_L3_PROOF_VERSION ||
        rec->lane_id != KIRA_ABINS_L3_LANE_ID ||
        rec->sealed != 1u ||
        rec->wx_enforced != 1u ||
        rec->anomaly_score_i8 < 0 ||
        rec->anomaly_score_i8 >= 64) {
        return false;
    }
    uint64_t expected = kira_abins_fnv1a64(
        0ULL, rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return (expected ^ rec->proof_chain_digest) == 0ULL;
}

/*
 * Contract: kira_abins_l3_proof_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff AbiNS proof emission, verification, and tamper
 *               rejection all succeed.
 *   terminates: always (O(1)).
 *   effects:    none external (stack-local ctx and proof record only).
 */
static int kira_abins_l3_proof_selftest(void) {
    kira_abins_ctx_t ctx;
    uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    kira_l3_proof_rec_t rec;
    if (kira_abins_ctx_init(&ctx, key) != KIRA_ABINS_OK) {
        return -1;
    }
    if (kira_abins_l3_proof_emit(&ctx, KIRA_ABINS_OK, 0, 0ULL, &rec) != KIRA_ABINS_OK ||
        !kira_abins_l3_proof_verify(&rec)) {
        return -2;
    }
    rec.state_digest ^= 1ULL;
    if (kira_abins_l3_proof_verify(&rec) || kira_abins_l3_proof_verify(NULL)) {
        return -3;
    }
    return 0;
}

/* =========================================================================
 * Study 157 Q10: Cross-ABI Thunk Gate, 16 KiB Alignment & Storm Guard
 * ========================================================================= */

#define KIRA_ABINS_THUNK_FLAG_CET_IBT   (1u << 0) /* x86-64 CET Indirect Branch Tracking */
#define KIRA_ABINS_THUNK_FLAG_CET_SHSTK (1u << 1) /* x86-64 CET Shadow Stack */
#define KIRA_ABINS_THUNK_FLAG_PAC_AUTH  (1u << 2) /* ARM64e PAC pointer authentication */
#define KIRA_ABINS_THUNK_FLAG_PAGE_16K  (1u << 3) /* Android 15-17 16 KiB ABI alignment */
#define KIRA_ABINS_THUNK_FLAG_ALL \
    (KIRA_ABINS_THUNK_FLAG_CET_IBT | KIRA_ABINS_THUNK_FLAG_CET_SHSTK | \
     KIRA_ABINS_THUNK_FLAG_PAC_AUTH | KIRA_ABINS_THUNK_FLAG_PAGE_16K)

#define KIRA_ABINS_THUNK_ALIGN_4K       4096u
#define KIRA_ABINS_THUNK_ALIGN_16K      16384u

#define KIRA_ABINS_THUNK_PROOF_MAGIC    0x4B545031u /* "KTP1" */
#define KIRA_ABINS_THUNK_PROOF_VERSION  1u

#define KIRA_ABINS_STORM_THROTTLE_Q7    64
#define KIRA_ABINS_STORM_LOCKOUT_Q7     127

typedef struct kira_abins_thunk_entry {
    uint64_t target_addr;
    uint64_t sip_tag;
    uint32_t page_align;
    uint32_t sec_flags;
    uint16_t caller_ns;
    uint16_t target_ns;
    uint32_t thunk_id;
} kira_abins_thunk_entry_t;

typedef struct kira_abins_storm_guard {
    uint32_t total_calls;
    uint32_t trap_count;
    uint32_t deny_count;
    int8_t   ewma_q7;
    uint8_t  locked;
    uint8_t  throttled;
    uint8_t  reserved;
} kira_abins_storm_guard_t;

typedef struct kira_abins_thunk_proof {
    uint32_t magic;
    uint16_t version;
    uint16_t caller_ns;
    uint16_t target_ns;
    int8_t   ewma_q7;
    uint8_t  locked;
    uint32_t sec_flags;
    uint32_t page_align;
    int32_t  status;
    uint64_t thunk_id;
    uint64_t prev_siphash;
    uint64_t chain_siphash;
} kira_abins_thunk_proof_t;

_Static_assert(sizeof(kira_abins_thunk_entry_t) == 32u,
               "kira_abins_thunk_entry_t must be exactly 32 bytes");
_Static_assert(sizeof(kira_abins_storm_guard_t) == 16u,
               "kira_abins_storm_guard_t must be exactly 16 bytes");
_Static_assert(sizeof(kira_abins_thunk_proof_t) == 48u,
               "kira_abins_thunk_proof_t must be exactly 48 bytes");

/*
 * Contract: abins_storm_guard_step
 *   requires:   guard != NULL and naturally aligned.
 *   ensures:    updates 0-float INT8 Q7 EWMA trap-storm estimator in [0, 127].
 *               Sets throttled = 1 when ewma_q7 >= 64; latches locked = 1 when
 *               ewma_q7 reaches 127 (sticky lockout until explicit reset).
 *   terminates: always, in O(1) integer operations.
 *   effects:    mutates *guard only.
 */
static void abins_storm_guard_step(kira_abins_storm_guard_t *guard, bool is_trap) {
    if (guard->total_calls < UINT32_MAX) {
        guard->total_calls++;
    }
    if (is_trap && guard->trap_count < UINT32_MAX) {
        guard->trap_count++;
    }
    if (guard->locked != 0u || guard->ewma_q7 >= KIRA_ABINS_STORM_LOCKOUT_Q7) {
        guard->ewma_q7 = (int8_t)KIRA_ABINS_STORM_LOCKOUT_Q7;
        guard->locked = 1u;
        guard->throttled = 1u;
        return;
    }
    int32_t cur = (int32_t)guard->ewma_q7;
    if (cur < 0) {
        guard->ewma_q7 = (int8_t)KIRA_ABINS_STORM_LOCKOUT_Q7;
        guard->locked = 1u;
        guard->throttled = 1u;
        return;
    }
    int32_t next = is_trap
        ? ((cur * 3 + KIRA_ABINS_STORM_LOCKOUT_Q7 + 3) >> 2)
        : ((cur * 3) >> 2);
    if (next >= KIRA_ABINS_STORM_LOCKOUT_Q7) {
        guard->ewma_q7 = (int8_t)KIRA_ABINS_STORM_LOCKOUT_Q7;
        guard->locked = 1u;
        guard->throttled = 1u;
    } else {
        guard->ewma_q7 = (int8_t)next;
        guard->throttled = (uint8_t)((next >= KIRA_ABINS_STORM_THROTTLE_Q7) ? 1u : 0u);
    }
}

/*
 * Contract: abins_thunk_proof_finalize
 *   requires:   ctx valid, entry != NULL, guard != NULL, out_proof != NULL and aligned.
 *   ensures:    populates out_proof fields and chains chain_siphash over bytes
 *               [0 .. offsetof(chain_siphash)) using ctx->sip_key via SipHash-2-4.
 *   terminates: always, in O(1).
 *   effects:    mutates *out_proof only.
 */
static void abins_thunk_proof_finalize(const kira_abins_ctx_t *ctx,
                                       const kira_abins_thunk_entry_t *entry,
                                       const kira_abins_storm_guard_t *guard,
                                       uint32_t observed_sec_flags,
                                       int32_t status,
                                       uint64_t prev_siphash,
                                       kira_abins_thunk_proof_t *out_proof) {
    memset(out_proof, 0, sizeof(*out_proof));
    out_proof->magic = KIRA_ABINS_THUNK_PROOF_MAGIC;
    out_proof->version = KIRA_ABINS_THUNK_PROOF_VERSION;
    out_proof->caller_ns = entry->caller_ns;
    out_proof->target_ns = entry->target_ns;
    out_proof->ewma_q7 = guard->ewma_q7;
    out_proof->locked = guard->locked;
    out_proof->sec_flags = observed_sec_flags;
    out_proof->page_align = entry->page_align;
    out_proof->status = status;
    out_proof->thunk_id = (uint64_t)entry->thunk_id;
    out_proof->prev_siphash = prev_siphash;
    out_proof->chain_siphash = kira_abins_siphash24(
        (const uint8_t *)out_proof,
        offsetof(kira_abins_thunk_proof_t, chain_siphash),
        ctx->sip_key);
}

/*
 * Contract: kira_abins_thunk_gate
 *   requires:   ctx valid; entry, guard, out_proof non-NULL and naturally aligned.
 *   ensures:    fail-closed cross-ABI thunk gate enforcing:
 *               (1) 0-float INT8 Q7 EWMA trap-storm lockout (>= 64 throttle, 127 lockout),
 *               (2) CET/PAC validation flags (all required flags present, no unknown bits),
 *               (3) 4096u/16384u page alignment (16384u enforced for Android 15-17 ABI
 *                   or KIRA_ABINS_THUNK_FLAG_PAGE_16K),
 *               (4) strict 1-hop allow_mask namespace reachability (non-transitive),
 *               (5) keyed SipHash-2-4 proof chaining into *out_proof.
 *   terminates: always, in O(1).
 *   effects:    mutates *guard and *out_proof only; zero heap allocation, zero floats.
 */
static int kira_abins_thunk_gate(const kira_abins_ctx_t *ctx,
                                 const kira_abins_thunk_entry_t *entry,
                                 uint32_t observed_sec_flags,
                                 bool is_trap,
                                 kira_abins_storm_guard_t *guard,
                                 uint64_t prev_siphash,
                                 kira_abins_thunk_proof_t *out_proof) {
    if (!abins_ptr_is_aligned(out_proof, _Alignof(kira_abins_thunk_proof_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(entry, _Alignof(kira_abins_thunk_entry_t)) ||
        !abins_ptr_is_aligned(guard, _Alignof(kira_abins_storm_guard_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }

    int32_t status = KIRA_ABINS_OK;
    bool was_locked = (guard->locked != 0u ||
                       guard->ewma_q7 >= KIRA_ABINS_STORM_LOCKOUT_Q7);
    abins_storm_guard_step(guard, is_trap);
    if (was_locked || guard->locked != 0u || is_trap) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (((entry->sec_flags | observed_sec_flags) & ~KIRA_ABINS_THUNK_FLAG_ALL) != 0u) {
        status = KIRA_ABINS_ERR_INVAL;
    } else if ((observed_sec_flags & entry->sec_flags) != entry->sec_flags) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (entry->page_align != KIRA_ABINS_THUNK_ALIGN_4K &&
               entry->page_align != KIRA_ABINS_THUNK_ALIGN_16K) {
        status = KIRA_ABINS_ERR_INVAL;
    } else if (((entry->sec_flags & KIRA_ABINS_THUNK_FLAG_PAGE_16K) != 0u ||
                entry->target_ns == KIRA_ABINS_NS_ANDROID_BIONIC) &&
               entry->page_align != KIRA_ABINS_THUNK_ALIGN_16K) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (entry->target_addr == 0ULL ||
               (entry->target_addr & ((uint64_t)entry->page_align - 1ULL)) != 0ULL) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (entry->caller_ns >= KIRA_ABINS_MAX_NS ||
               entry->target_ns >= KIRA_ABINS_MAX_NS ||
               (ctx->ns_present_mask & (1u << entry->caller_ns)) == 0u ||
               (ctx->ns_present_mask & (1u << entry->target_ns)) == 0u) {
        status = KIRA_ABINS_ERR_NS_UNKNOWN;
    } else {
        const kira_abins_ns_t *caller = &ctx->namespaces[entry->caller_ns];
        const kira_abins_ns_t *target = &ctx->namespaces[entry->target_ns];
        if (caller->ns_id != entry->caller_ns || target->ns_id != entry->target_ns) {
            status = KIRA_ABINS_ERR_INVAL;
        } else if (entry->caller_ns != entry->target_ns &&
                   (caller->allow_mask & (1u << entry->target_ns)) == 0u) {
            status = KIRA_ABINS_ERR_NS_DENIED;
        }
    }

    if (status != KIRA_ABINS_OK && guard->deny_count < UINT32_MAX) {
        guard->deny_count++;
    }
    abins_thunk_proof_finalize(ctx, entry, guard, observed_sec_flags,
                               status, prev_siphash, out_proof);
    return status;
}

/*
 * Contract: abins_thunk_proof_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff ctx valid, proof non-NULL and aligned, magic/version match,
 *               prev_siphash matches expected_prev, and recomputed SipHash-2-4 matches chain_siphash.
 *   terminates: always, in O(1).
 *   effects:    pure; read-only verification.
 */
static bool abins_thunk_proof_verify(const kira_abins_ctx_t *ctx,
                                     const kira_abins_thunk_proof_t *proof,
                                     uint64_t expected_prev) {
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(proof, _Alignof(kira_abins_thunk_proof_t)) ||
        proof->magic != KIRA_ABINS_THUNK_PROOF_MAGIC ||
        proof->version != KIRA_ABINS_THUNK_PROOF_VERSION ||
        proof->prev_siphash != expected_prev) {
        return false;
    }
    uint64_t expected = kira_abins_siphash24(
        (const uint8_t *)proof,
        offsetof(kira_abins_thunk_proof_t, chain_siphash),
        ctx->sip_key);
    return (expected ^ proof->chain_siphash) == 0ULL;
}

/*
 * Contract: kira_abins_thunk_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all thunk gate checks pass (1-hop allow_mask, 4K/16K page
 *               alignment, CET/PAC flags, INT8 Q7 EWMA throttle/lockout, SipHash-2-4 chaining).
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) only; no heap or static state.
 */
static int kira_abins_thunk_selftest(void) {
    const uint8_t key[16] = {
        0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u, 0x28u,
        0x29u, 0x2au, 0x2bu, 0x2cu, 0x2du, 0x2eu, 0x2fu, 0x30u
    };
    kira_abins_ctx_t ctx;
    kira_abins_storm_guard_t guard;
    kira_abins_thunk_entry_t entry;
    kira_abins_thunk_proof_t p1;
    kira_abins_thunk_proof_t p2;

    if (kira_abins_ctx_init(&ctx, key) != KIRA_ABINS_OK) {
        return -1;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_IOS_APPEX,
                               (1u << KIRA_ABINS_NS_DARWIN_DYLD),
                               KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&ctx, KIRA_ABINS_NS_DARWIN_DYLD,
                               (1u << KIRA_ABINS_NS_ANDROID_BIONIC),
                               KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&ctx, KIRA_ABINS_NS_ANDROID_BIONIC,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return -2;
    }

    /* 1. Valid 1-hop thunk with 4 KiB alignment and CET flags */
    memset(&guard, 0, sizeof(guard));
    memset(&entry, 0, sizeof(entry));
    entry.target_addr = 0x100000ULL;
    entry.page_align = KIRA_ABINS_THUNK_ALIGN_4K;
    entry.sec_flags = KIRA_ABINS_THUNK_FLAG_CET_IBT | KIRA_ABINS_THUNK_FLAG_CET_SHSTK;
    entry.caller_ns = KIRA_ABINS_NS_IOS_APPEX;
    entry.target_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    entry.thunk_id = 1u;

    uint32_t ok_flags = KIRA_ABINS_THUNK_FLAG_CET_IBT | KIRA_ABINS_THUNK_FLAG_CET_SHSTK;
    if (kira_abins_thunk_gate(&ctx, &entry, ok_flags, false, &guard, 0ULL, &p1) != KIRA_ABINS_OK ||
        !abins_thunk_proof_verify(&ctx, &p1, 0ULL)) {
        return -3;
    }

    /* 2. Missing CET flag must fail closed */
    if (kira_abins_thunk_gate(&ctx, &entry, KIRA_ABINS_THUNK_FLAG_CET_IBT,
                              false, &guard, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_MODE ||
        !abins_thunk_proof_verify(&ctx, &p2, p1.chain_siphash)) {
        return -4;
    }

    /* 3. Non-transitive 2-hop IOS_APPEX -> ANDROID_BIONIC denied */
    entry.target_ns = KIRA_ABINS_NS_ANDROID_BIONIC;
    entry.page_align = KIRA_ABINS_THUNK_ALIGN_16K;
    entry.sec_flags = KIRA_ABINS_THUNK_FLAG_PAC_AUTH | KIRA_ABINS_THUNK_FLAG_PAGE_16K;
    if (kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                              false, &guard, p2.chain_siphash, &p1) != KIRA_ABINS_ERR_NS_DENIED) {
        return -5;
    }

    /* 4. Android 15-17 16 KiB ABI: 4 KiB page_align rejected; misaligned 16 KiB rejected; aligned 16 KiB accepted */
    entry.caller_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    entry.page_align = KIRA_ABINS_THUNK_ALIGN_4K;
    if (kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                              false, &guard, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_MODE) {
        return -6;
    }
    entry.page_align = KIRA_ABINS_THUNK_ALIGN_16K;
    entry.target_addr = 0x101000ULL; /* 4 KiB aligned, NOT 16 KiB aligned */
    if (kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                              false, &guard, p2.chain_siphash, &p1) != KIRA_ABINS_ERR_MODE) {
        return -7;
    }
    entry.target_addr = 0x104000ULL; /* 16 KiB aligned */
    if (kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                              false, &guard, p1.chain_siphash, &p2) != KIRA_ABINS_OK ||
        !abins_thunk_proof_verify(&ctx, &p2, p1.chain_siphash)) {
        return -8;
    }

    /* 5. Tampered proof rejected */
    p2.thunk_id ^= 1ULL;
    if (abins_thunk_proof_verify(&ctx, &p2, p1.chain_siphash)) {
        return -9;
    }

    /* 6. 0-float INT8 Q7 EWMA trap-storm throttle (>= 64) and sticky lockout (127) */
    memset(&guard, 0, sizeof(guard));
    bool saw_throttle = false;
    uint64_t chain = 0ULL;
    for (int i = 0; i < 20; ++i) {
        int rc = kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                                       true, &guard, chain, &p1);
        if (rc != KIRA_ABINS_ERR_MODE) {
            return -10;
        }
        if (guard.ewma_q7 >= KIRA_ABINS_STORM_THROTTLE_Q7 && guard.throttled != 0u) {
            saw_throttle = true;
        }
        chain = p1.chain_siphash;
    }
    if (!saw_throttle || guard.ewma_q7 != KIRA_ABINS_STORM_LOCKOUT_Q7 || guard.locked != 1u) {
        return -11;
    }
    /* Sticky lockout blocks even clean calls */
    if (kira_abins_thunk_gate(&ctx, &entry, entry.sec_flags,
                              false, &guard, chain, &p2) != KIRA_ABINS_ERR_MODE ||
        guard.locked != 1u || guard.ewma_q7 != KIRA_ABINS_STORM_LOCKOUT_Q7) {
        return -12;
    }

    return 0;
}

/* =========================================================================
 * Exported Subsystem Dispatch & Capture-Buffer Boundary Gate
 * Pure ISO C11, 0-float INT8 guard, no 4 MiB cap, < 64 KiB stack frames.
 * ========================================================================= */

#define KIRA_ABINS_API_WIN_MAGIC      0x4B415731u /* "KAW1" */
#define KIRA_ABINS_CAP_BUF_MAGIC      0x4B434255464D4150ULL /* "KCBUFMAP" */
#define KIRA_ABINS_SUBSYS_PROOF_MAGIC 0x4B535031u /* "KSP1" */
#define KIRA_ABINS_SUBSYS_PROOF_VER   1u

#define KIRA_ABINS_SUBSYS_FLAG_NONE   0u
#define KIRA_ABINS_SUBSYS_FLAG_ALL    0u

#define KIRA_ABINS_SUBSYS_LOAD_WARN_Q7    96
#define KIRA_ABINS_SUBSYS_LOAD_LOCKOUT_Q7 120

typedef struct kira_abins_api_window {
    uint32_t magic;
    uint32_t server_idx;
    uint32_t api_base;
    uint32_t api_limit;
    uint32_t flags;
    uint32_t reserved;
} kira_abins_api_window_t;

typedef struct kira_abins_cap_buf {
    uint64_t        magic;
    uintptr_t       base_addr;
    size_t          length;
    size_t          header_bytes;
    uint64_t        expected_seq;
    uint64_t        last_ack_seq;
    uint32_t        owner_ns;
    uint32_t        flags;
    uint64_t        generation;
    kira_huge_buf_t huge_backing;
} kira_abins_cap_buf_t;

typedef struct kira_abins_subsys_req {
    uint32_t  caller_ns;
    uint32_t  target_ns;
    uint32_t  api_num;
    uint32_t  server_idx;
    uint64_t  client_seq;
    uintptr_t buf_ptr;
    size_t    buf_len;
    size_t    elem_align;
    uint32_t  req_flags;
    int8_t    load_q7;
    uint8_t   pad[3];
} kira_abins_subsys_req_t;

typedef struct kira_abins_subsys_proof {
    uint32_t magic;
    uint16_t version;
    uint16_t caller_ns;
    uint16_t target_ns;
    int8_t   guard_score_i8;
    uint8_t  huge_backed;
    uint32_t api_num;
    uint32_t server_idx;
    int32_t  status;
    uint64_t client_seq;
    uint64_t cap_offset;
    uint64_t buf_len;
    uint64_t prev_siphash;
    uint64_t chain_siphash;
} kira_abins_subsys_proof_t;

_Static_assert(sizeof(kira_abins_api_window_t) == 24u,
               "kira_abins_api_window_t must be exactly 24 bytes");
_Static_assert(sizeof(kira_abins_cap_buf_t) == 88u,
               "kira_abins_cap_buf_t must be exactly 88 bytes");
_Static_assert(sizeof(kira_abins_subsys_req_t) == 56u,
               "kira_abins_subsys_req_t must be exactly 56 bytes");
_Static_assert(sizeof(kira_abins_subsys_proof_t) == 64u,
               "kira_abins_subsys_proof_t must be exactly 64 bytes");
_Static_assert(sizeof(kira_abins_ctx_t) + sizeof(kira_abins_api_window_t) +
                   sizeof(kira_abins_cap_buf_t) + sizeof(kira_abins_subsys_req_t) +
                   sizeof(kira_abins_subsys_proof_t) < 65536u,
               "combined subsystem dispatch structs must stay below 64 KiB stack limit");

/*
 * Contract: kira_abins_validate_cap_span
 *   requires:   cap is NULL or points to a naturally aligned kira_abins_cap_buf_t;
 *               out_offset is NULL or writable for sizeof(size_t).
 *   ensures:    returns KIRA_ABINS_OK iff cap carries KIRA_ABINS_CAP_BUF_MAGIC,
 *               [base_addr, base_addr + length) does not wrap, header_bytes <= length,
 *               buf_ptr >= base_addr + header_bytes (no underflow below CaptureBuffer
 *               or header prefix), buf_ptr <= base_addr + length,
 *               buf_len <= length - (buf_ptr - base_addr) (subtraction-form end-of-span),
 *               and elem_align (when non-zero) is a power of two dividing buf_ptr.
 *               Writes (buf_ptr - base_addr) to *out_offset iff non-NULL and OK.
 *   terminates: always, in O(1).
 *   effects:    mutates *out_offset (if non-NULL) on KIRA_ABINS_OK only.
 */
int kira_abins_validate_cap_span(const kira_abins_cap_buf_t *cap,
                                 uintptr_t buf_ptr,
                                 size_t buf_len,
                                 size_t elem_align,
                                 size_t *out_offset) {
    if (!abins_ptr_is_aligned(cap, _Alignof(kira_abins_cap_buf_t)) ||
        cap->magic != KIRA_ABINS_CAP_BUF_MAGIC ||
        cap->base_addr == 0u ||
        cap->length == 0u) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (cap->length > (size_t)(UINTPTR_MAX - cap->base_addr)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (cap->header_bytes > cap->length) {
        return KIRA_ABINS_ERR_INVAL;
    }
    if (elem_align != 0u) {
        if ((elem_align & (elem_align - 1u)) != 0u) {
            return KIRA_ABINS_ERR_INVAL;
        }
        if ((buf_ptr & (uintptr_t)(elem_align - 1u)) != 0u) {
            return KIRA_ABINS_ERR_MODE;
        }
    }

    uintptr_t min_ptr = cap->base_addr + (uintptr_t)cap->header_bytes;
    if (buf_ptr < min_ptr) {
        return KIRA_ABINS_ERR_PATH;
    }

    size_t rel_from_base = (size_t)(buf_ptr - cap->base_addr);
    if (rel_from_base > cap->length) {
        return KIRA_ABINS_ERR_PATH;
    }
    size_t remaining = cap->length - rel_from_base;
    if (buf_len > remaining) {
        return KIRA_ABINS_ERR_PATH;
    }

    if (out_offset != NULL) {
        *out_offset = rel_from_base;
    }
    return KIRA_ABINS_OK;
}

/*
 * Contract: kira_abins_cap_bind_huge
 *   requires:   cap != NULL and aligned; buf != NULL and valid kira_huge_buf_t with
 *               at least header_bytes (supports 2 MiB+ arenas, no 4 MiB cap);
 *               owner_ns < KIRA_ABINS_MAX_NS.
 *   ensures:    binds buf's backing span into *cap with KIRA_ABINS_CAP_BUF_MAGIC,
 *               sets expected_seq = 1 and last_ack_seq = 0, increments generation,
 *               and returns KIRA_ABINS_OK; returns KIRA_ABINS_ERR_INVAL on violation.
 *   terminates: always, in O(1).
 *   effects:    mutates *cap only (caller retains ownership of *buf).
 */
int kira_abins_cap_bind_huge(kira_abins_cap_buf_t *cap,
                             const kira_huge_buf_t *buf,
                             size_t buf_bytes,
                             uint32_t owner_ns,
                             size_t header_bytes) {
    if (!abins_ptr_is_aligned(cap, _Alignof(kira_abins_cap_buf_t)) ||
        owner_ns >= KIRA_ABINS_MAX_NS ||
        buf == NULL) {
        return KIRA_ABINS_ERR_INVAL;
    }
    size_t min_bytes = (buf_bytes > 0u) ? buf_bytes : header_bytes;
    if (!kira_huge_truss_buf_valid(buf, min_bytes)) {
        return KIRA_ABINS_ERR_INVAL;
    }
    size_t span = (buf->mapped_len > 0u) ? buf->mapped_len : buf_bytes;
    if (buf->mapped_len > 0u && buf_bytes > 0u && buf_bytes < span) {
        span = buf_bytes;
    }
    if (span == 0u || header_bytes > span || !kira_huge_truss_range_valid(buf->ptr, span)) {
        return KIRA_ABINS_ERR_INVAL;
    }

    uint64_t next_gen = 1ULL;
    if (cap->magic == KIRA_ABINS_CAP_BUF_MAGIC && cap->generation != UINT64_MAX) {
        next_gen = cap->generation + 1ULL;
    }
    memset(cap, 0, sizeof(*cap));
    cap->magic = KIRA_ABINS_CAP_BUF_MAGIC;
    cap->base_addr = (uintptr_t)buf->ptr;
    cap->length = span;
    cap->header_bytes = header_bytes;
    cap->expected_seq = 1ULL;
    cap->last_ack_seq = 0ULL;
    cap->owner_ns = owner_ns;
    cap->flags = KIRA_ABINS_SUBSYS_FLAG_NONE;
    cap->generation = next_gen;
    cap->huge_backing = *buf;
    return KIRA_ABINS_OK;
}

/*
 * Contract: abins_subsys_guard_i8
 *   requires:   ctx, win, cap, req may be NULL or point to valid structures.
 *   ensures:    0-float deterministic INT8 guard returning [0, 127] (fail-closed 127
 *               on invalid/NULL inputs, unknown flags, or load_q7 < 0 / >= 120).
 *               Returns 0 for a clean, in-window, in-span, sequence-matched request.
 *   terminates: always, in O(1).
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
static int8_t abins_subsys_guard_i8(const kira_abins_ctx_t *ctx,
                                    const kira_abins_api_window_t *win,
                                    const kira_abins_cap_buf_t *cap,
                                    const kira_abins_subsys_req_t *req) {
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(win, _Alignof(kira_abins_api_window_t)) ||
        !abins_ptr_is_aligned(cap, _Alignof(kira_abins_cap_buf_t)) ||
        !abins_ptr_is_aligned(req, _Alignof(kira_abins_subsys_req_t)) ||
        win->magic != KIRA_ABINS_API_WIN_MAGIC ||
        cap->magic != KIRA_ABINS_CAP_BUF_MAGIC) {
        return (int8_t)127;
    }
    if (req->load_q7 < 0 || req->load_q7 >= KIRA_ABINS_SUBSYS_LOAD_LOCKOUT_Q7) {
        return (int8_t)127;
    }
    if (((req->req_flags | win->flags | cap->flags) & ~KIRA_ABINS_SUBSYS_FLAG_ALL) != 0u) {
        return (int8_t)127;
    }

    int32_t score = 0;
    if (req->load_q7 >= KIRA_ABINS_SUBSYS_LOAD_WARN_Q7) {
        score += 16;
    }
    if (req->caller_ns >= KIRA_ABINS_MAX_NS || req->target_ns >= KIRA_ABINS_MAX_NS ||
        (ctx->ns_present_mask & (1u << req->caller_ns)) == 0u ||
        (ctx->ns_present_mask & (1u << req->target_ns)) == 0u) {
        score += 48;
    } else if (req->caller_ns != req->target_ns &&
               (ctx->namespaces[req->caller_ns].allow_mask & (1u << req->target_ns)) == 0u) {
        score += 48;
    }
    if (cap->owner_ns != req->target_ns) {
        score += 48;
    }
    if (win->server_idx != req->server_idx ||
        win->api_base >= win->api_limit ||
        req->api_num < win->api_base ||
        req->api_num >= win->api_limit) {
        score += 48;
    }
    if (cap->expected_seq == 0ULL || req->client_seq != cap->expected_seq) {
        score += 64;
    }
    if (kira_abins_validate_cap_span(cap, req->buf_ptr, req->buf_len,
                                     req->elem_align, NULL) != KIRA_ABINS_OK) {
        score += 64;
    }

    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_abins_subsys_dispatch_gate
 *   requires:   ctx valid; win, cap, req, out_proof non-NULL and naturally aligned.
 *   ensures:    fail-closed subsystem dispatch gate enforcing:
 *               (1) 0-float INT8 load/integrity guard (fail-closed 127 on load_q7 < 0 or >= 120),
 *               (2) strict 1-hop allow_mask namespace reachability and target cap owner_ns,
 *               (3) API-window bounds (server_idx match and api_base <= api_num < api_limit),
 *               (4) exact client_seq == expected_seq binding (replay returns KIRA_ABINS_ERR_EXISTS;
 *                   mismatch returns KIRA_ABINS_ERR_MODE),
 *               (5) capture-buffer span validation (*Buffer >= CaptureBuffer and subtraction-form end check),
 *               (6) keyed SipHash-2-4 proof digest written to *out_proof.
 *               Advances cap->last_ack_seq and cap->expected_seq on KIRA_ABINS_OK only.
 *   terminates: always, in O(1).
 *   effects:    mutates *out_proof; mutates cap->last_ack_seq and cap->expected_seq on OK only.
 */
int kira_abins_subsys_dispatch_gate(const kira_abins_ctx_t *ctx,
                                    const kira_abins_api_window_t *win,
                                    kira_abins_cap_buf_t *cap,
                                    const kira_abins_subsys_req_t *req,
                                    uint64_t prev_siphash,
                                    kira_abins_subsys_proof_t *out_proof) {
    if (!abins_ptr_is_aligned(out_proof, _Alignof(kira_abins_subsys_proof_t))) {
        return KIRA_ABINS_ERR_INVAL;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(win, _Alignof(kira_abins_api_window_t)) ||
        !abins_ptr_is_aligned(cap, _Alignof(kira_abins_cap_buf_t)) ||
        !abins_ptr_is_aligned(req, _Alignof(kira_abins_subsys_req_t)) ||
        win->magic != KIRA_ABINS_API_WIN_MAGIC ||
        cap->magic != KIRA_ABINS_CAP_BUF_MAGIC) {
        return KIRA_ABINS_ERR_INVAL;
    }

    int8_t guard_score = abins_subsys_guard_i8(ctx, win, cap, req);
    size_t cap_offset = 0u;
    int32_t status = KIRA_ABINS_OK;

    if (((req->req_flags | win->flags | cap->flags) & ~KIRA_ABINS_SUBSYS_FLAG_ALL) != 0u) {
        status = KIRA_ABINS_ERR_INVAL;
    } else if (guard_score >= 127 ||
               req->load_q7 < 0 ||
               req->load_q7 >= KIRA_ABINS_SUBSYS_LOAD_LOCKOUT_Q7) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (req->caller_ns >= KIRA_ABINS_MAX_NS ||
               req->target_ns >= KIRA_ABINS_MAX_NS ||
               (ctx->ns_present_mask & (1u << req->caller_ns)) == 0u ||
               (ctx->ns_present_mask & (1u << req->target_ns)) == 0u) {
        status = KIRA_ABINS_ERR_NS_UNKNOWN;
    } else if (req->caller_ns != req->target_ns &&
               (ctx->namespaces[req->caller_ns].allow_mask & (1u << req->target_ns)) == 0u) {
        status = KIRA_ABINS_ERR_NS_DENIED;
    } else if (cap->owner_ns != req->target_ns) {
        status = KIRA_ABINS_ERR_NS_DENIED;
    } else if (win->server_idx != req->server_idx ||
               win->api_base >= win->api_limit ||
               req->api_num < win->api_base ||
               req->api_num >= win->api_limit) {
        status = KIRA_ABINS_ERR_INVAL;
    } else if (cap->expected_seq == 0ULL) {
        status = KIRA_ABINS_ERR_MODE;
    } else if (req->client_seq < cap->expected_seq) {
        status = KIRA_ABINS_ERR_EXISTS;
    } else if (req->client_seq != cap->expected_seq) {
        status = KIRA_ABINS_ERR_MODE;
    } else {
        int span_rc = kira_abins_validate_cap_span(
            cap, req->buf_ptr, req->buf_len, req->elem_align, &cap_offset);
        if (span_rc != KIRA_ABINS_OK) {
            status = span_rc;
        } else if (cap->expected_seq == UINT64_MAX) {
            status = KIRA_ABINS_ERR_FULL;
        } else {
            cap->last_ack_seq = req->client_seq;
            cap->expected_seq = req->client_seq + 1ULL;
        }
    }

    out_proof->magic = KIRA_ABINS_SUBSYS_PROOF_MAGIC;
    out_proof->version = KIRA_ABINS_SUBSYS_PROOF_VER;
    out_proof->caller_ns = (uint16_t)req->caller_ns;
    out_proof->target_ns = (uint16_t)req->target_ns;
    out_proof->guard_score_i8 = guard_score;
    out_proof->huge_backed = (uint8_t)((cap->huge_backing.mapped_len > 0u) ? 1u : 0u);
    out_proof->api_num = req->api_num;
    out_proof->server_idx = req->server_idx;
    out_proof->status = status;
    out_proof->client_seq = req->client_seq;
    out_proof->cap_offset = (uint64_t)cap_offset;
    out_proof->buf_len = (uint64_t)req->buf_len;
    out_proof->prev_siphash = prev_siphash;
    out_proof->chain_siphash = kira_abins_siphash24(
        (const uint8_t *)out_proof,
        offsetof(kira_abins_subsys_proof_t, chain_siphash),
        ctx->sip_key);
    return status;
}

/*
 * Contract: kira_abins_subsys_proof_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff ctx valid, proof non-NULL and aligned, magic/version match,
 *               prev_siphash == expected_prev, guard_score_i8 in [0, 127], and recomputed
 *               keyed SipHash-2-4 matches proof->chain_siphash.
 *   terminates: always, in O(1).
 *   effects:    pure; read-only verification.
 */
bool kira_abins_subsys_proof_verify(const kira_abins_ctx_t *ctx,
                                    const kira_abins_subsys_proof_t *proof,
                                    uint64_t expected_prev) {
    if (!abins_ctx_is_valid(ctx) ||
        !abins_ptr_is_aligned(proof, _Alignof(kira_abins_subsys_proof_t)) ||
        proof->magic != KIRA_ABINS_SUBSYS_PROOF_MAGIC ||
        proof->version != KIRA_ABINS_SUBSYS_PROOF_VER ||
        proof->prev_siphash != expected_prev ||
        proof->guard_score_i8 < 0) {
        return false;
    }
    uint64_t expected = kira_abins_siphash24(
        (const uint8_t *)proof,
        offsetof(kira_abins_subsys_proof_t, chain_siphash),
        ctx->sip_key);
    return (expected ^ proof->chain_siphash) == 0ULL;
}

/*
 * Contract: kira_abins_subsys_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all 10 replayable proof cases pass:
 *               (1) underflow *Buffer < CaptureBuffer,
 *               (2) end-of-span overflow,
 *               (3) out-of-window API,
 *               (4) sequence mismatch,
 *               (5) replay reject,
 *               (6) valid dispatch + seq advance,
 *               (7) proof digest verify,
 *               (8) tamper reject,
 *               (9) HugePage bind (2 MiB+),
 *               (10) INT8 guard fail-closed.
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) plus temporary HugePage allocation freed before return.
 */
int kira_abins_subsys_selftest(void) {
    const uint8_t key[16] = {
        0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u, 0x38u,
        0x39u, 0x3au, 0x3bu, 0x3cu, 0x3du, 0x3eu, 0x3fu, 0x40u
    };
    kira_abins_ctx_t ctx;
    kira_abins_api_window_t win;
    kira_abins_cap_buf_t cap;
    kira_abins_subsys_req_t req;
    kira_abins_subsys_proof_t p1;
    kira_abins_subsys_proof_t p2;
    kira_huge_buf_t huge;

    if (kira_abins_ctx_init(&ctx, key) != KIRA_ABINS_OK) {
        return -1;
    }
    if (kira_abins_register_ns(&ctx, KIRA_ABINS_NS_WIN32_SXS,
                               (1u << KIRA_ABINS_NS_LINUX_ELF),
                               KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&ctx, KIRA_ABINS_NS_LINUX_ELF,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return -2;
    }

    memset(&win, 0, sizeof(win));
    win.magic = KIRA_ABINS_API_WIN_MAGIC;
    win.server_idx = 2u;
    win.api_base = 0x100u;
    win.api_limit = 0x120u;
    win.flags = KIRA_ABINS_SUBSYS_FLAG_NONE;

    /* Case 9 (setup): 2 MiB HugePage bind */
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &huge)) {
        return -3;
    }
    if (kira_abins_cap_bind_huge(&cap, &huge, KIRA_HUGEPAGE_SIZE,
                                 KIRA_ABINS_NS_LINUX_ELF, 64u) != KIRA_ABINS_OK ||
        cap.expected_seq != 1ULL || cap.last_ack_seq != 0ULL ||
        cap.length != KIRA_HUGEPAGE_SIZE) {
        kira_huge_free(&huge);
        return -4;
    }

    memset(&req, 0, sizeof(req));
    req.caller_ns = KIRA_ABINS_NS_WIN32_SXS;
    req.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    req.api_num = 0x104u;
    req.server_idx = 2u;
    req.client_seq = 1ULL;
    req.buf_ptr = cap.base_addr + 64u;
    req.buf_len = 128u;
    req.elem_align = 8u;
    req.req_flags = KIRA_ABINS_SUBSYS_FLAG_NONE;
    req.load_q7 = 16;

    /* Case 1: Underflow *Buffer < CaptureBuffer (and inside reserved header) */
    req.buf_ptr = cap.base_addr - 16u;
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, 0ULL, &p1) != KIRA_ABINS_ERR_PATH ||
        cap.expected_seq != 1ULL) {
        kira_huge_free(&huge);
        return -5;
    }
    req.buf_ptr = cap.base_addr + 16u;
    if (kira_abins_validate_cap_span(&cap, req.buf_ptr, 16u, 8u, NULL) != KIRA_ABINS_ERR_PATH) {
        kira_huge_free(&huge);
        return -6;
    }

    /* Case 2: End-of-span overflow (subtraction-form check, no wraparound) */
    req.buf_ptr = cap.base_addr + (cap.length - 32u);
    req.buf_len = 64u;
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_PATH ||
        kira_abins_validate_cap_span(&cap, req.buf_ptr, SIZE_MAX, 0u, NULL) != KIRA_ABINS_ERR_PATH) {
        kira_huge_free(&huge);
        return -7;
    }
    req.buf_ptr = cap.base_addr + 64u;
    req.buf_len = 128u;

    /* Case 3: Out-of-window API number */
    req.api_num = 0x120u; /* exclusive upper bound */
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p2.chain_siphash, &p1) != KIRA_ABINS_ERR_INVAL ||
        cap.expected_seq != 1ULL) {
        kira_huge_free(&huge);
        return -8;
    }
    req.api_num = 0x104u;

    /* Case 4: Sequence mismatch (client_seq > expected_seq) */
    req.client_seq = 5ULL;
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_MODE ||
        cap.expected_seq != 1ULL) {
        kira_huge_free(&huge);
        return -9;
    }
    req.client_seq = 1ULL;

    /* Case 6 & Case 7: Valid dispatch + sequence advance + proof digest verify */
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p2.chain_siphash, &p1) != KIRA_ABINS_OK ||
        cap.last_ack_seq != 1ULL || cap.expected_seq != 2ULL ||
        p1.cap_offset != 64ULL || p1.guard_score_i8 != 0 || p1.huge_backed != (uint8_t)((huge.mapped_len > 0u) ? 1u : 0u) ||
        !kira_abins_subsys_proof_verify(&ctx, &p1, p2.chain_siphash)) {
        kira_huge_free(&huge);
        return -10;
    }

    /* Case 5: Replay reject (resubmitting client_seq == 1 when expected_seq == 2) */
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_EXISTS ||
        cap.expected_seq != 2ULL ||
        !kira_abins_subsys_proof_verify(&ctx, &p2, p1.chain_siphash)) {
        kira_huge_free(&huge);
        return -11;
    }

    /* Case 8: Tamper reject */
    p1.cap_offset ^= 1ULL;
    if (kira_abins_subsys_proof_verify(&ctx, &p1, p2.prev_siphash) ||
        kira_abins_subsys_proof_verify(&ctx, NULL, 0ULL)) {
        kira_huge_free(&huge);
        return -12;
    }

    /* Case 10: 0-float INT8 guard fail-closed (severe load_q7 >= 120 and negative load_q7) */
    req.client_seq = 2ULL;
    req.load_q7 = 120;
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p2.chain_siphash, &p1) != KIRA_ABINS_ERR_MODE ||
        p1.guard_score_i8 != 127 || cap.expected_seq != 2ULL) {
        kira_huge_free(&huge);
        return -13;
    }
    req.load_q7 = -1;
    if (kira_abins_subsys_dispatch_gate(&ctx, &win, &cap, &req, p1.chain_siphash, &p2) != KIRA_ABINS_ERR_MODE ||
        p2.guard_score_i8 != 127 || cap.expected_seq != 2ULL) {
        kira_huge_free(&huge);
        return -14;
    }

    kira_huge_free(&huge);
    return 0;
}


