#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_reg.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define KIRA_REG_HAS_OPENAT2_HDR 1
#endif
#endif
#endif
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#endif

/* =========================================================================
 * Internal Utilities (Strict C11, Zero External Dependencies)
 * ========================================================================= */

/*
 * Contract: reg_set_error
 *   requires:   err may be NULL; msg may be NULL.
 *   ensures:    populates *err with code, line, col, and bounded NUL-terminated msg.
 *   terminates: O(min(strlen(msg), sizeof(err->message))).
 *   effects:    mutates *err if non-NULL.
 */
static void reg_set_error(kira_reg_error_t *err, int code, size_t line, size_t col,
                          const char *msg) {
    if (!err) {
        return;
    }
    err->code = code;
    err->line = line;
    err->col = col;
    if (msg) {
        size_t n = strlen(msg);
        if (n >= sizeof(err->message)) {
            n = sizeof(err->message) - 1;
        }
        memcpy(err->message, msg, n);
        err->message[n] = '\0';
    } else {
        err->message[0] = '\0';
    }
}

/*
 * Contract: reg_strndup
 *   requires:   s != NULL when n > 0; n < SIZE_MAX.
 *   ensures:    returns heap-allocated NUL-terminated copy of s[0..n) or NULL.
 *   terminates: O(n).
 *   effects:    allocates n + 1 bytes on heap.
 */
static char *reg_strndup(const char *s, size_t n) {
    if ((!s && n > 0) || n == SIZE_MAX) {
        return NULL;
    }
    char *copy = (char *)malloc(n + 1);
    if (!copy) {
        return NULL;
    }
    if (n > 0) {
        memcpy(copy, s, n);
    }
    copy[n] = '\0';
    return copy;
}

/*
 * Contract: reg_strdup
 *   requires:   s may be NULL.
 *   ensures:    returns heap-allocated NUL-terminated copy of s or NULL.
 *   terminates: O(strlen(s)).
 *   effects:    allocates strlen(s) + 1 bytes on heap.
 */
static char *reg_strdup(const char *s) {
    if (!s) {
        return NULL;
    }
    return reg_strndup(s, strlen(s));
}

/*
 * Contract: reg_tolower_ascii
 *   requires:   any unsigned char c.
 *   ensures:    returns ASCII-lowercased codepoint.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int reg_tolower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c + ('a' - 'A'));
    }
    return (int)c;
}

/*
 * Contract: reg_strcasecmp
 *   requires:   a and b may be NULL or NUL-terminated strings.
 *   ensures:    returns < 0, 0, or > 0 under ASCII case-folding.
 *   terminates: O(min(strlen(a), strlen(b))).
 *   effects:    none (pure).
 */
static int reg_strcasecmp(const char *a, const char *b) {
    if (a == b) {
        return 0;
    }
    if (!a) {
        return -1;
    }
    if (!b) {
        return 1;
    }
    while (*a && *b) {
        int ca = reg_tolower_ascii((unsigned char)*a);
        int cb = reg_tolower_ascii((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return reg_tolower_ascii((unsigned char)*a) - reg_tolower_ascii((unsigned char)*b);
}

/*
 * Contract: reg_strncasecmp
 *   requires:   a != NULL && b != NULL when n > 0.
 *   ensures:    returns < 0, 0, or > 0 over at most n bytes (ASCII case-insensitive).
 *   terminates: bounded by n iterations.
 *   effects:    none (pure).
 */
static int reg_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = reg_tolower_ascii((unsigned char)a[i]);
        int cb = reg_tolower_ascii((unsigned char)b[i]);
        if (ca != cb || a[i] == '\0' || b[i] == '\0') {
            return ca - cb;
        }
    }
    return 0;
}

/*
 * Contract: reg_hex_val
 *   requires:   any char c.
 *   ensures:    returns [0, 15] for hex digits, else -1.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int reg_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/* Arena header placed immediately before user pointer inside hugepage-backed tables. */
#define REG_ARENA_MAGIC     0x4B52474855474531ULL /* "KRGHUGE1" */
#define REG_ARENA_HDR_BYTES 64U

typedef struct {
    uint64_t        magic;
    size_t          user_size;
    kira_huge_buf_t huge_buf;
} reg_arena_hdr_t;

_Static_assert(sizeof(reg_arena_hdr_t) <= REG_ARENA_HDR_BYTES,
               "reg_arena_hdr_t must fit within 64-byte header");
_Static_assert((REG_ARENA_HDR_BYTES % _Alignof(max_align_t)) == 0U,
               "REG_ARENA_HDR_BYTES must satisfy max_align_t alignment");

/*
 * Contract: reg_arena_free
 *   requires:   ptr is NULL or was returned by reg_arena_alloc/reg_arena_realloc.
 *   ensures:    releases backing 2 MiB MADV_HUGEPAGE / mTHP / heap storage; double-free safe.
 *   terminates: O(1).
 *   effects:    clears header magic and frees arena memory.
 */
static void reg_arena_free(void *ptr) {
    if (!ptr) {
        return;
    }
    uint8_t *base = (uint8_t *)ptr - REG_ARENA_HDR_BYTES;
    reg_arena_hdr_t hdr;
    memcpy(&hdr, base, sizeof(hdr));
    if (hdr.magic != REG_ARENA_MAGIC) {
        return;
    }
    hdr.magic = 0U;
    memcpy(base, &hdr, sizeof(hdr));
    kira_huge_free(&hdr.huge_buf);
}

/*
 * Contract: reg_arena_alloc
 *   requires:   size > 0 && size <= SIZE_MAX - REG_ARENA_HDR_BYTES.
 *   ensures:    returns aligned user pointer backed by 2 MiB MADV_HUGEPAGE arena when
 *               total >= KIRA_HUGEPAGE_SIZE (NO 4 MiB cap), mTHP >= 64 KiB, or heap fallback.
 *   terminates: O(1) syscall/allocator call.
 *   effects:    allocates arena memory.
 */
static void *reg_arena_alloc(size_t size, bool zero_init) {
    if (size == 0U || size > SIZE_MAX - REG_ARENA_HDR_BYTES) {
        return NULL;
    }
    size_t total = REG_ARENA_HDR_BYTES + size;
    kira_huge_tier_t min_tier = (total >= KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGE_TIER_2M
                                    : KIRA_HUGE_TIER_NONE;
    kira_huge_buf_t hb;
    if (!kira_huge_alloc_tier(total, min_tier, zero_init, &hb)) {
        return NULL;
    }
    reg_arena_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = REG_ARENA_MAGIC;
    hdr.user_size = size;
    hdr.huge_buf = hb;
    memcpy(hb.ptr, &hdr, sizeof(hdr));
    return (uint8_t *)hb.ptr + REG_ARENA_HDR_BYTES;
}

/*
 * Contract: reg_arena_realloc
 *   requires:   ptr is NULL or returned by reg_arena_alloc/reg_arena_realloc.
 *   ensures:    resizes arena buffer preserving min(old_size, new_size) bytes;
 *               preserves *ptr unchanged on OOM; no 4 MiB cap.
 *   terminates: O(old_size).
 *   effects:    may allocate new arena and free old arena.
 */
static void *reg_arena_realloc(void *ptr, size_t new_size) {
    if (!ptr) {
        return reg_arena_alloc(new_size, false);
    }
    if (new_size == 0U) {
        reg_arena_free(ptr);
        return NULL;
    }
    const uint8_t *base = (const uint8_t *)ptr - REG_ARENA_HDR_BYTES;
    reg_arena_hdr_t hdr;
    memcpy(&hdr, base, sizeof(hdr));
    if (hdr.magic != REG_ARENA_MAGIC) {
        return NULL;
    }
    if (new_size <= hdr.user_size) {
        return ptr;
    }
    void *next = reg_arena_alloc(new_size, false);
    if (!next) {
        return NULL;
    }
    memcpy(next, ptr, hdr.user_size);
    reg_arena_free(ptr);
    return next;
}

/* Dynamic byte buffer for building strings and serialized output */
typedef struct {
    char            *data;
    size_t           len;
    size_t           cap;
    kira_huge_buf_t  huge_buf;
} reg_buf_t;

/*
 * Contract: reg_buf_init
 *   requires:   b != NULL.
 *   ensures:    zero-initializes dynamic byte buffer *b.
 *   terminates: O(1).
 *   effects:    mutates *b.
 */
static void reg_buf_init(reg_buf_t *b) {
    memset(b, 0, sizeof(*b));
}

/*
 * Contract: reg_buf_free
 *   requires:   b != NULL.
 *   ensures:    frees b->huge_buf (HugePage or heap) and resets *b to empty.
 *   terminates: O(1).
 *   effects:    frees arena/heap memory; mutates *b.
 */
static void reg_buf_free(reg_buf_t *b) {
    kira_huge_free(&b->huge_buf);
    memset(b, 0, sizeof(*b));
}

/*
 * Contract: reg_buf_detach_free_safe
 *   requires:   b may be NULL (returns NULL).
 *   ensures:    returns a NUL-terminated buffer safe to pass to free() containing
 *               b->data[0..b->len], zero-copy when heap-backed or copied if mmap-backed;
 *               always resets *b to empty when b != NULL.
 *   terminates: O(1) when heap-backed; O(b->len) when mmap-backed.
 *   effects:    transfers or copies ownership and mutates *b.
 */
static char *reg_buf_detach_free_safe(reg_buf_t *b) {
    if (!b) {
        return NULL;
    }
    if (!b->data) {
        memset(b, 0, sizeof(*b));
        return NULL;
    }
    if (b->huge_buf.mapped_len == 0U) {
        char *out = b->data;
        memset(b, 0, sizeof(*b));
        return out;
    }
    if (b->len == SIZE_MAX) {
        reg_buf_free(b);
        return NULL;
    }
    char *copy = (char *)malloc(b->len + 1U);
    if (!copy) {
        reg_buf_free(b);
        return NULL;
    }
    memcpy(copy, b->data, b->len);
    copy[b->len] = '\0';
    reg_buf_free(b);
    return copy;
}

/*
 * Contract: reg_buf_reserve
 *   requires:   b != NULL.
 *   ensures:    ensures capacity >= b->len + extra + 1 with overflow check using
 *               2 MiB MADV_HUGEPAGE arenas for >= 2 MiB (NO 4 MiB cap).
 *   terminates: O(b->len) on growth; O(1) when capacity suffices.
 *   effects:    allocates new arena/heap buffer, copies live bytes, frees old buffer; mutates *b.
 */
static int reg_buf_reserve(reg_buf_t *b, size_t extra) {
    if (!b) {
        return KIRA_REG_ERR_ARGS;
    }
    if (b->len >= SIZE_MAX || extra > SIZE_MAX - 1U - b->len) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t needed = b->len + extra + 1U;
    if (needed <= b->cap && b->data != NULL) {
        return KIRA_REG_OK;
    }
    size_t new_cap = (b->cap > 0U) ? b->cap : 64U;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        size_t doubled = new_cap * 2U;
        if (doubled <= new_cap) {
            new_cap = needed;
            break;
        }
        new_cap = doubled;
    }
    if (new_cap < needed || new_cap == 0U) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    kira_huge_tier_t min_tier = (new_cap >= KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGE_TIER_2M
                                    : KIRA_HUGE_TIER_NONE;
    kira_huge_buf_t next_hb;
    if (!kira_huge_alloc_tier(new_cap, min_tier, false, &next_hb)) {
        return KIRA_REG_ERR_NOMEM;
    }
    char *next = (char *)next_hb.ptr;
    if (b->data != NULL && b->len > 0U) {
        memcpy(next, b->data, b->len);
    }
    next[b->len] = '\0';
    kira_huge_free(&b->huge_buf);
    b->huge_buf = next_hb;
    b->data = next;
    b->cap = new_cap;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_buf_push_char
 *   requires:   b != NULL.
 *   ensures:    appends c and NUL-terminator to *b, or returns error.
 *   terminates: O(1) amortized.
 *   effects:    mutates *b (may realloc).
 */
static int reg_buf_push_char(reg_buf_t *b, char c) {
    if (b->cap < 2U || b->len > b->cap - 2U) {
        int rc = reg_buf_reserve(b, 1);
        if (rc != KIRA_REG_OK) {
            return rc;
        }
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return KIRA_REG_OK;
}

/*
 * Contract: reg_buf_push_mem
 *   requires:   b != NULL; s != NULL when n > 0.
 *   ensures:    appends n bytes from s and NUL-terminates *b.
 *   terminates: O(n).
 *   effects:    mutates *b (may realloc).
 */
static int reg_buf_push_mem(reg_buf_t *b, const char *s, size_t n) {
    int rc = reg_buf_reserve(b, n);
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    if (n > 0) {
        memcpy(b->data + b->len, s, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return KIRA_REG_OK;
}

/*
 * Contract: reg_buf_push_str
 *   requires:   b != NULL && s != NULL.
 *   ensures:    appends NUL-terminated s to *b.
 *   terminates: O(strlen(s)).
 *   effects:    mutates *b (may realloc).
 */
static int reg_buf_push_str(reg_buf_t *b, const char *s) {
    return reg_buf_push_mem(b, s, strlen(s));
}

/* =========================================================================
 * Section / Value Storage Helpers
 * ========================================================================= */

/*
 * Contract: reg_value_free
 *   requires:   v may be NULL.
 *   ensures:    frees v->name and v->str_val and zeroes fields.
 *   terminates: O(1).
 *   effects:    frees heap memory; mutates *v.
 */
static void reg_value_free(kira_reg_value_t *v) {
    if (!v) {
        return;
    }
    free(v->name);
    free(v->str_val);
    v->name = NULL;
    v->str_val = NULL;
    v->dword_val = 0;
}

/*
 * Contract: reg_section_free
 *   requires:   sec may be NULL.
 *   ensures:    frees sec->path and all sec->values[0..value_count).
 *   terminates: O(sec->value_count).
 *   effects:    frees heap memory; mutates *sec.
 */
static void reg_section_free(kira_reg_section_t *sec) {
    if (!sec) {
        return;
    }
    free(sec->path);
    for (size_t i = 0; i < sec->value_count; i++) {
        reg_value_free(&sec->values[i]);
    }
    reg_arena_free(sec->values);
    sec->path = NULL;
    sec->values = NULL;
    sec->value_count = 0;
    sec->value_cap = 0;
}

/*
 * Contract: reg_normalize_value_name
 *   requires:   name may be NULL.
 *   ensures:    maps NULL or "@" to "", otherwise returns name unchanged.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static const char *reg_normalize_value_name(const char *name) {
    if (!name || (name[0] == '@' && name[1] == '\0')) {
        return "";
    }
    return name;
}

/* Unescape Wine section path: collapses "\\" to "\" so logical paths use single backslashes. */
/*
 * Contract: reg_unescape_section_path
 *   requires:   raw != NULL when len > 0; len < SIZE_MAX.
 *   ensures:    collapses "\\\\" to "\\" in heap-allocated NUL-terminated path,
 *               or returns NULL on invalid args, overflow, or OOM.
 *   terminates: O(len).
 *   effects:    allocates <= len + 1 bytes on heap.
 */
static char *reg_unescape_section_path(const char *raw, size_t len) {
    if ((!raw && len > 0U) || len == SIZE_MAX) {
        return NULL;
    }
    if (len == 0U || memchr(raw, '\\', len) == NULL) {
        return reg_strndup(raw, len);
    }
    char *out = (char *)malloc(len + 1U);
    if (!out) {
        return NULL;
    }
    size_t j = 0U;
    for (size_t i = 0U; i < len; i++) {
        if (raw[i] == '\\' && i + 1U < len && raw[i + 1U] == '\\') {
            out[j++] = '\\';
            i++;
        } else {
            out[j++] = raw[i];
        }
    }
    out[j] = '\0';
    return out;
}

/*
 * Contract: reg_fnv1a_ci
 *   requires:   s != NULL.
 *   ensures:    returns non-zero 32-bit FNV-1a hash of ASCII-lowercased s.
 *   terminates: O(strlen(s)).
 *   effects:    none (pure).
 */
static uint32_t reg_fnv1a_ci(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        h ^= (uint32_t)reg_tolower_ascii(*p);
        h *= 16777619u;
    }
    return (h == 0u) ? 1u : h;
}

#define REG_SEC_IDX_EMPTY     SIZE_MAX
#define REG_SEC_IDX_TOMBSTONE (SIZE_MAX - 1U)

typedef struct {
    size_t          *slots;
    size_t           cap;
    size_t           used;
    kira_huge_buf_t  huge_buf;
} reg_sec_idx_t;

/*
 * Contract: reg_sec_idx_free
 *   requires:   idx != NULL.
 *   ensures:    releases slot table (HugePage or heap) and zeroes *idx.
 *   terminates: O(1).
 *   effects:    frees memory and mutates *idx.
 */
static void reg_sec_idx_free(reg_sec_idx_t *idx) {
    if (!idx) {
        return;
    }
    if (idx->slots) {
        kira_huge_free(&idx->huge_buf);
    }
    memset(idx, 0, sizeof(*idx));
}

/*
 * Contract: reg_sec_idx_init
 *   requires:   idx != NULL && init_cap is a power of two >= 16.
 *   ensures:    allocates slot table (2 MiB HugePage-aligned when >= 64 KiB) initialized to REG_SEC_IDX_EMPTY.
 *   terminates: O(init_cap).
 *   effects:    allocates memory and mutates *idx.
 */
static bool reg_sec_idx_init(reg_sec_idx_t *idx, size_t init_cap) {
    memset(idx, 0, sizeof(*idx));
    if (init_cap < 16U || !kira_huge_truss_is_pow2(init_cap) ||
        init_cap > SIZE_MAX / sizeof(size_t)) {
        return false;
    }
    size_t bytes = init_cap * sizeof(size_t);
    if (bytes >= KIRA_MTHP_64K_SIZE) {
        kira_huge_tier_t tier = (bytes >= KIRA_HUGEPAGE_SIZE) ? KIRA_HUGE_TIER_2M : KIRA_HUGE_TIER_64K;
        if (!kira_huge_alloc_tier(bytes, tier, false, &idx->huge_buf)) {
            return false;
        }
    } else {
        if (!kira_huge_alloc(bytes, false, &idx->huge_buf)) {
            return false;
        }
    }
    idx->slots = (size_t *)idx->huge_buf.ptr;
    idx->cap = init_cap;
    idx->used = 0U;
    for (size_t i = 0U; i < init_cap; ++i) {
        idx->slots[i] = REG_SEC_IDX_EMPTY;
    }
    return true;
}

/*
 * Contract: reg_sec_idx_grow
 *   requires:   idx != NULL && reg != NULL && idx->slots != NULL.
 *   ensures:    doubles slot capacity and rehashes all live section indices; preserves *idx on OOM.
 *   terminates: O(idx->cap).
 *   effects:    allocates new slot table, frees old table, mutates *idx.
 */
static bool reg_sec_idx_grow(reg_sec_idx_t *idx, const kira_reg_t *reg) {
    if (idx->cap > SIZE_MAX / 2U) {
        return false;
    }
    size_t new_cap = idx->cap * 2U;
    reg_sec_idx_t next;
    if (!reg_sec_idx_init(&next, new_cap)) {
        return false;
    }
    size_t mask = new_cap - 1U;
    size_t live = 0U;
    for (size_t i = 0U; i < idx->cap; ++i) {
        size_t sec_i = idx->slots[i];
        if (sec_i == REG_SEC_IDX_EMPTY || sec_i == REG_SEC_IDX_TOMBSTONE ||
            sec_i >= reg->section_count) {
            continue;
        }
        uint32_t h = reg_fnv1a_ci(reg->sections[sec_i].path);
        size_t slot = (size_t)h & mask;
        while (next.slots[slot] != REG_SEC_IDX_EMPTY) {
            slot = (slot + 1U) & mask;
        }
        next.slots[slot] = sec_i;
        live++;
    }
    next.used = live;
    reg_sec_idx_free(idx);
    *idx = next;
    return true;
}

/*
 * Contract: reg_sec_idx_lookup
 *   requires:   idx != NULL && reg != NULL && path != NULL.
 *   ensures:    returns matching section index in reg->sections or REG_SEC_IDX_EMPTY;
 *               sets *out_insert_slot (if non-NULL) to first available slot.
 *   terminates: O(1) expected, bounded by idx->cap.
 *   effects:    writes *out_insert_slot if non-NULL.
 */
static size_t reg_sec_idx_lookup(const reg_sec_idx_t *idx, const kira_reg_t *reg,
                                 const char *path, size_t *out_insert_slot) {
    size_t mask = idx->cap - 1U;
    uint32_t h = reg_fnv1a_ci(path);
    size_t slot = (size_t)h & mask;
    size_t first_tomb = REG_SEC_IDX_EMPTY;

    for (size_t probe = 0U; probe < idx->cap; ++probe) {
        size_t val = idx->slots[slot];
        if (val == REG_SEC_IDX_EMPTY) {
            if (out_insert_slot) {
                *out_insert_slot = (first_tomb != REG_SEC_IDX_EMPTY) ? first_tomb : slot;
            }
            return REG_SEC_IDX_EMPTY;
        }
        if (val == REG_SEC_IDX_TOMBSTONE) {
            if (first_tomb == REG_SEC_IDX_EMPTY) {
                first_tomb = slot;
            }
        } else if (val < reg->section_count &&
                   reg_strcasecmp(reg->sections[val].path, path) == 0) {
            if (out_insert_slot) {
                *out_insert_slot = slot;
            }
            return val;
        }
        slot = (slot + 1U) & mask;
    }
    if (out_insert_slot) {
        *out_insert_slot = first_tomb;
    }
    return REG_SEC_IDX_EMPTY;
}

/*
 * Contract: reg_sec_idx_on_delete
 *   requires:   idx != NULL && reg != NULL && path != NULL.
 *   ensures:    removes path from *idx with tombstone and shifts indices > deleted_idx down by 1.
 *   terminates: O(idx->cap) when deleted_idx < reg->section_count (after shift), O(1) expected for last.
 *   effects:    mutates *idx.
 */
static void reg_sec_idx_on_delete(reg_sec_idx_t *idx, const kira_reg_t *reg, const char *path) {
    if (!idx || !idx->slots) {
        return;
    }
    size_t slot = REG_SEC_IDX_EMPTY;
    size_t deleted_idx = reg_sec_idx_lookup(idx, reg, path, &slot);
    if (deleted_idx == REG_SEC_IDX_EMPTY) {
        /* Fallback: linear scan in case path was already removed from reg->sections */
        for (size_t i = 0U; i < idx->cap; ++i) {
            size_t v = idx->slots[i];
            if (v != REG_SEC_IDX_EMPTY && v != REG_SEC_IDX_TOMBSTONE &&
                v >= reg->section_count) {
                idx->slots[i] = REG_SEC_IDX_TOMBSTONE;
            }
        }
        return;
    }
    idx->slots[slot] = REG_SEC_IDX_TOMBSTONE;
    for (size_t i = 0U; i < idx->cap; ++i) {
        size_t v = idx->slots[i];
        if (v != REG_SEC_IDX_EMPTY && v != REG_SEC_IDX_TOMBSTONE && v > deleted_idx) {
            idx->slots[i] = v - 1U;
        }
    }
}

/*
 * Contract: reg_find_section
 *   requires:   reg and path may be NULL.
 *   ensures:    returns matching section pointer (case-insensitive) or NULL.
 *   terminates: O(reg->section_count).
 *   effects:    none (pure).
 */
static kira_reg_section_t *reg_find_section(const kira_reg_t *reg, const char *path) {
    if (!reg || !path) {
        return NULL;
    }
    for (size_t i = 0; i < reg->section_count; i++) {
        if (reg_strcasecmp(reg->sections[i].path, path) == 0) {
            return &reg->sections[i];
        }
    }
    return NULL;
}

/*
 * Contract: reg_get_or_create_section_indexed
 *   requires:   reg != NULL && path != NULL; idx may be NULL.
 *   ensures:    returns existing or newly appended section with optional timestamp in O(1) expected
 *               when idx != NULL, or NULL on OOM.
 *   terminates: O(1) amortized when idx != NULL; O(reg->section_count) if idx == NULL.
 *   effects:    mutates *reg (may realloc reg->sections) and *idx.
 */
static kira_reg_section_t *reg_get_or_create_section_indexed(kira_reg_t *reg,
                                                             reg_sec_idx_t *idx,
                                                             const char *path,
                                                             bool has_ts, int64_t ts) {
    size_t insert_slot = REG_SEC_IDX_EMPTY;
    kira_reg_section_t *existing = NULL;
    if (idx && idx->slots) {
        size_t found = reg_sec_idx_lookup(idx, reg, path, &insert_slot);
        if (found != REG_SEC_IDX_EMPTY) {
            existing = &reg->sections[found];
        }
    } else {
        existing = reg_find_section(reg, path);
    }

    if (existing) {
        if (has_ts) {
            existing->has_timestamp = true;
            existing->timestamp = ts;
        }
        return existing;
    }

    if (idx && idx->slots &&
        (idx->used >= idx->cap ||
         (uint64_t)idx->cap > UINT64_MAX / 10ULL ||
         (uint64_t)(idx->used + 1U) * 10ULL >= (uint64_t)idx->cap * 7ULL ||
         insert_slot == REG_SEC_IDX_EMPTY)) {
        if (!reg_sec_idx_grow(idx, reg)) {
            return NULL;
        }
        (void)reg_sec_idx_lookup(idx, reg, path, &insert_slot);
    }

    if (reg->section_count == reg->section_cap) {
        size_t max_elems = SIZE_MAX / sizeof(kira_reg_section_t);
        if (reg->section_cap == 0U) {
            if (max_elems < 8U) {
                return NULL;
            }
        } else if (reg->section_cap > max_elems / 2U) {
            return NULL;
        }
        size_t new_cap = reg->section_cap ? (reg->section_cap * 2U) : 8U;
        if (new_cap <= reg->section_cap || new_cap > max_elems) {
            return NULL;
        }
        size_t new_bytes = new_cap * sizeof(kira_reg_section_t);
        kira_reg_section_t *next = (kira_reg_section_t *)reg_arena_realloc(
            reg->sections, new_bytes);
        if (!next) {
            return NULL;
        }
        reg->sections = next;
        reg->section_cap = new_cap;
    }

    char *path_copy = reg_strdup(path);
    if (!path_copy) {
        return NULL;
    }

    size_t new_idx = reg->section_count++;
    kira_reg_section_t *sec = &reg->sections[new_idx];
    memset(sec, 0, sizeof(*sec));
    sec->path = path_copy;
    sec->has_timestamp = has_ts;
    sec->timestamp = ts;

    if (idx && idx->slots && insert_slot != REG_SEC_IDX_EMPTY) {
        idx->slots[insert_slot] = new_idx;
        idx->used++;
    }
    return sec;
}

/*
 * Contract: reg_get_or_create_section
 *   requires:   reg != NULL && path != NULL.
 *   ensures:    returns existing or newly appended section with optional timestamp, or NULL on OOM.
 *   terminates: O(reg->section_count).
 *   effects:    mutates *reg (may realloc reg->sections).
 */
static kira_reg_section_t *reg_get_or_create_section(kira_reg_t *reg, const char *path,
                                                     bool has_ts, int64_t ts) {
    return reg_get_or_create_section_indexed(reg, NULL, path, has_ts, ts);
}

/*
 * Contract: reg_find_value
 *   requires:   sec may be NULL; name may be NULL.
 *   ensures:    returns matching value pointer (case-insensitive) or NULL.
 *   terminates: O(sec->value_count).
 *   effects:    none (pure).
 */
static kira_reg_value_t *reg_find_value(const kira_reg_section_t *sec, const char *name) {
    if (!sec) {
        return NULL;
    }
    const char *norm = reg_normalize_value_name(name);
    for (size_t i = 0; i < sec->value_count; i++) {
        if (reg_strcasecmp(sec->values[i].name, norm) == 0) {
            return &sec->values[i];
        }
    }
    return NULL;
}

/*
 * Contract: reg_get_or_create_value
 *   requires:   sec != NULL.
 *   ensures:    returns existing or newly appended value slot, or NULL on OOM.
 *   terminates: O(sec->value_count).
 *   effects:    mutates *sec (may realloc sec->values).
 */
static kira_reg_value_t *reg_get_or_create_value(kira_reg_section_t *sec, const char *name) {
    const char *norm = reg_normalize_value_name(name);
    kira_reg_value_t *existing = reg_find_value(sec, norm);
    if (existing) {
        return existing;
    }

    if (sec->value_count == sec->value_cap) {
        size_t max_elems = SIZE_MAX / sizeof(kira_reg_value_t);
        if (sec->value_cap == 0U) {
            if (max_elems < 8U) {
                return NULL;
            }
        } else if (sec->value_cap > max_elems / 2U) {
            return NULL;
        }
        size_t new_cap = sec->value_cap ? (sec->value_cap * 2U) : 8U;
        if (new_cap <= sec->value_cap || new_cap > max_elems) {
            return NULL;
        }
        size_t new_bytes = new_cap * sizeof(kira_reg_value_t);
        kira_reg_value_t *next = (kira_reg_value_t *)reg_arena_realloc(
            sec->values, new_bytes);
        if (!next) {
            return NULL;
        }
        sec->values = next;
        sec->value_cap = new_cap;
    }

    char *name_copy = reg_strdup(norm);
    if (!name_copy) {
        return NULL;
    }

    kira_reg_value_t *val = &sec->values[sec->value_count++];
    memset(val, 0, sizeof(*val));
    val->name = name_copy;
    return val;
}

/*
 * Contract: reg_section_set_raw
 *   requires:   sec != NULL && raw_rhs != NULL.
 *   ensures:    stores heap copy of raw_rhs as KIRA_REG_RAW under name.
 *   terminates: O(sec->value_count + strlen(raw_rhs)).
 *   effects:    mutates *sec; allocates heap string.
 */
static int reg_section_set_raw(kira_reg_section_t *sec, const char *name, const char *raw_rhs) {
    char *copy = reg_strdup(raw_rhs);
    if (!copy) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        free(copy);
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->type = KIRA_REG_RAW;
    v->str_val = copy;
    v->dword_val = 0;
    return KIRA_REG_OK;
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

/*
 * Contract: kira_reg_init
 *   requires:   reg != NULL (no-op if NULL).
 *   ensures:    zero-initializes *reg to an empty registry document.
 *   terminates: O(1).
 *   effects:    mutates *reg only.
 */
void kira_reg_init(kira_reg_t *reg) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

/*
 * Contract: kira_reg_free
 *   requires:   reg != NULL (no-op if NULL).
 *   ensures:    frees all owned strings/sections/values and zeroes *reg.
 *   terminates: bounded by section_count and value_count.
 *   effects:    releases heap allocations; mutates *reg.
 */
void kira_reg_free(kira_reg_t *reg) {
    if (!reg) {
        return;
    }
    free(reg->header);
    free(reg->arch);
    for (size_t i = 0; i < reg->section_count; i++) {
        reg_section_free(&reg->sections[i]);
    }
    reg_arena_free(reg->sections);
    memset(reg, 0, sizeof(*reg));
}

/* =========================================================================
 * Parser Implementation
 * ========================================================================= */

/*
 * Contract: reg_parse_quoted_string
 *   requires:   s != NULL && pos != NULL && out_str != NULL; *pos <= len.
 *   ensures:    if s[*pos] == '"', decodes escapes (rejecting embedded \x00 NUL),
 *               advances *pos past closing '"', and sets *out_str to heap-allocated
 *               NUL-terminated string; on error leaves *out_str unset and sets *err.
 *   terminates: linear scan of s[*pos..len).
 *   effects:    advances *pos, allocates *out_str on success, mutates optional *err.
 */
static int reg_parse_quoted_string(const char *s, size_t len, size_t *pos,
                                   size_t line, kira_reg_error_t *err,
                                   char **out_str) {
    if (*pos >= len || s[*pos] != '"') {
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1, "expected '\"'");
        return KIRA_REG_ERR_SYNTAX;
    }
    (*pos)++; /* skip opening quote */

    /* Fast path: scan unescaped span directly to closing quote */
    size_t span_start = *pos;
    while (*pos < len && s[*pos] != '"' && s[*pos] != '\\') {
        (*pos)++;
    }
    if (*pos < len && s[*pos] == '"') {
        size_t span_len = *pos - span_start;
        (*pos)++; /* skip closing quote */
        *out_str = reg_strndup(s + span_start, span_len);
        if (!*out_str) {
            reg_set_error(err, KIRA_REG_ERR_NOMEM, line, *pos + 1, "out of memory");
            return KIRA_REG_ERR_NOMEM;
        }
        return KIRA_REG_OK;
    }

    reg_buf_t buf;
    reg_buf_init(&buf);
    if (*pos > span_start) {
        int rc = reg_buf_push_mem(&buf, s + span_start, *pos - span_start);
        if (rc != KIRA_REG_OK) {
            reg_buf_free(&buf);
            reg_set_error(err, rc, line, *pos + 1, "out of memory");
            return rc;
        }
    }

    while (*pos < len) {
        char c = s[*pos];
        if (c == '"') {
            (*pos)++; /* skip closing quote */
            if (!buf.data) {
                *out_str = reg_strdup("");
                if (!*out_str) {
                    reg_set_error(err, KIRA_REG_ERR_NOMEM, line, *pos + 1, "out of memory");
                    return KIRA_REG_ERR_NOMEM;
                }
            } else {
                *out_str = reg_buf_detach_free_safe(&buf);
                if (!*out_str) {
                    reg_set_error(err, KIRA_REG_ERR_NOMEM, line, *pos + 1, "out of memory");
                    return KIRA_REG_ERR_NOMEM;
                }
            }
            return KIRA_REG_OK;
        }
        if (c == '\\') {
            (*pos)++;
            if (*pos >= len) {
                reg_buf_free(&buf);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1,
                              "unterminated escape sequence");
                return KIRA_REG_ERR_SYNTAX;
            }
            char esc = s[*pos];
            char decoded;
            switch (esc) {
                case '\\': decoded = '\\'; break;
                case '"':  decoded = '"';  break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'a':  decoded = '\a'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'v':  decoded = '\v'; break;
                case 'x': {
                    /* Optional hex escape \xHH */
                    if (len - *pos > 2U &&
                        reg_hex_val(s[*pos + 1]) >= 0 &&
                        reg_hex_val(s[*pos + 2]) >= 0) {
                        int hi = reg_hex_val(s[*pos + 1]);
                        int lo = reg_hex_val(s[*pos + 2]);
                        if (hi == 0 && lo == 0) {
                            reg_buf_free(&buf);
                            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1,
                                          "embedded NUL escape in quoted string");
                            return KIRA_REG_ERR_SYNTAX;
                        }
                        decoded = (char)((hi << 4) | lo);
                        *pos += 2;
                    } else {
                        decoded = esc;
                    }
                    break;
                }
                default:
                    decoded = esc;
                    break;
            }
            int rc = reg_buf_push_char(&buf, decoded);
            if (rc != KIRA_REG_OK) {
                reg_buf_free(&buf);
                reg_set_error(err, rc, line, *pos + 1, "out of memory");
                return rc;
            }
            (*pos)++;
        } else {
            size_t run_start = *pos;
            (*pos)++;
            while (*pos < len && s[*pos] != '"' && s[*pos] != '\\') {
                (*pos)++;
            }
            int rc = reg_buf_push_mem(&buf, s + run_start, *pos - run_start);
            if (rc != KIRA_REG_OK) {
                reg_buf_free(&buf);
                reg_set_error(err, rc, line, *pos + 1, "out of memory");
                return rc;
            }
        }
    }

    reg_buf_free(&buf);
    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line, *pos + 1, "unterminated quoted string");
    return KIRA_REG_ERR_SYNTAX;
}

/*
 * Contract: reg_skip_ws
 *   requires:   s != NULL when *pos < len; pos != NULL.
 *   ensures:    advances *pos past horizontal ASCII whitespace (' ', '\t').
 *   terminates: bounded by len - *pos.
 *   effects:    mutates *pos.
 */
static void reg_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t')) {
        (*pos)++;
    }
}

/*
 * Contract: reg_trim_right
 *   requires:   s != NULL when len > 0.
 *   ensures:    returns length excluding trailing ' ', '\t', '\r'.
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static size_t reg_trim_right(const char *s, size_t len) {
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r')) {
        len--;
    }
    return len;
}

/*
 * Contract: reg_next_raw_line
 *   requires:   offset != NULL && out_start != NULL && out_len != NULL;
 *               input != NULL when *offset < len; *offset <= len.
 *   ensures:    sets *out_start and *out_len to the next line excluding trailing
 *               '\n' or "\r\n", and advances *offset past '\n' (or to len).
 *   terminates: linear scan from *offset to next '\n' or len.
 *   effects:    mutates *offset, *out_start, and *out_len.
 */
static void reg_next_raw_line(const char *input, size_t len, size_t *offset,
                              const char **out_start, size_t *out_len) {
    size_t start = *offset;
    size_t cur = start;
    while (cur < len && input[cur] != '\n') {
        cur++;
    }
    size_t line_len = cur - start;
    if (line_len > 0 && input[start + line_len - 1] == '\r') {
        line_len--;
    }
    *out_start = input + start;
    *out_len = line_len;
    *offset = (cur < len) ? (cur + 1) : len;
}

/*
 * Contract: reg_is_valid_header
 *   requires:   line != NULL when len > 0.
 *   ensures:    returns true iff line[0..len) matches a recognized .reg header
 *               ("WINE REGISTRY Version 2", "Windows Registry Editor Version 5.00", or "REGEDIT4").
 *   terminates: O(1) (at most 36-byte case-insensitive comparison).
 *   effects:    none (pure).
 */
static bool reg_is_valid_header(const char *line, size_t len) {
    if (len == 23 && reg_strncasecmp(line, "WINE REGISTRY Version 2", 23) == 0) {
        return true;
    }
    if (len == 36 && reg_strncasecmp(line, "Windows Registry Editor Version 5.00", 36) == 0) {
        return true;
    }
    if (len == 8 && reg_strncasecmp(line, "REGEDIT4", 8) == 0) {
        return true;
    }
    return false;
}

static int reg_validate_nt_hive(const uint8_t *buf, size_t len, int8_t *out_anomaly_i8);
static bool reg_is_safe_path(const char *path);

/*
 * Contract: reg_parse_with_index
 *   requires:   reg != NULL; input != NULL when len > 0; sec_idx != NULL.
 *   ensures:    parses bounded Windows .reg text with NUL/length guards using O(1) section
 *               hash indexing; returns 0 on success or negative error code (populating *err).
 *   terminates: linear scan of input[0..len).
 *   effects:    mutates *reg, *sec_idx, and optional *err.
 */
static int reg_parse_with_index(kira_reg_t *reg, const char *input, size_t len,
                                kira_reg_error_t *err, reg_sec_idx_t *sec_idx) {
    if (!reg || (!input && len > 0)) {
        reg_set_error(err, KIRA_REG_ERR_ARGS, 0, 0, "invalid arguments");
        return KIRA_REG_ERR_ARGS;
    }
    if (err) {
        memset(err, 0, sizeof(*err));
    }

    /* Reset any previous content */
    kira_reg_free(reg);
    kira_reg_init(reg);

    /* Detect binary NT registry hive ("regf") and validate header/hbin bounds */
    if (len >= 4U && memcmp(input, "regf", 4U) == 0) {
        int8_t anomaly_i8 = 127;
        int hrc = reg_validate_nt_hive((const uint8_t *)input, len, &anomaly_i8);
        if (hrc == KIRA_REG_OK) {
            reg_set_error(err, KIRA_REG_ERR_TYPE, 0, 0,
                          "binary NT registry hive format not supported by text parser");
            return KIRA_REG_ERR_TYPE;
        }
        reg_set_error(err, hrc, 0, 0, "invalid binary NT registry hive");
        return hrc;
    }

    /* Reject embedded NUL bytes to prevent C-string truncation/smuggling */
    if (len > 0 && memchr(input, '\0', len) != NULL) {
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, 0, 0, "embedded NUL byte in registry input");
        return KIRA_REG_ERR_SYNTAX;
    }

    size_t offset = 0;
    /* Strip UTF-8 BOM if present */
    if (len >= 3 &&
        (unsigned char)input[0] == 0xEF &&
        (unsigned char)input[1] == 0xBB &&
        (unsigned char)input[2] == 0xBF) {
        offset = 3;
    }

    size_t line_no = 0;
    bool seen_header = false;
    kira_reg_section_t *current_sec = NULL;

    while (offset < len) {
        const char *raw_line = NULL;
        size_t raw_len = 0;
        reg_next_raw_line(input, len, &offset, &raw_line, &raw_len);
        line_no++;

        size_t pos = 0;
        reg_skip_ws(raw_line, raw_len, &pos);
        size_t trimmed_end = reg_trim_right(raw_line, raw_len);

        /* Blank line */
        if (pos >= trimmed_end) {
            continue;
        }

        const char *line = raw_line + pos;
        size_t l_len = trimmed_end - pos;

        /* Comments: ';' */
        if (line[0] == ';') {
            continue;
        }

        /* Wine directives: '#' (e.g. #arch=win64, #time=..., #link) */
        if (line[0] == '#') {
            if (l_len > 6 && reg_strncasecmp(line, "#arch=", 6) == 0) {
                char *arch_copy = reg_strndup(line + 6, l_len - 6);
                if (!arch_copy) {
                    reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_NOMEM;
                }
                free(reg->arch);
                reg->arch = arch_copy;
            }
            continue;
        }

        /* Header line (must precede sections if present, or may be omitted only if error?
         * Wine/Windows .reg files start with header; if first non-comment line is header, capture it.)
         */
        if (!seen_header && !current_sec && reg_is_valid_header(line, l_len)) {
            reg->header = reg_strndup(line, l_len);
            if (!reg->header) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            seen_header = true;
            continue;
        }

        /* Section header: [Section\\Key] or [-Section\\Key] with optional Wine timestamp */
        if (line[0] == '[') {
            const char *close = (l_len > 1U)
                                    ? (const char *)memchr(line + 1, ']', l_len - 1U)
                                    : NULL;
            if (!close) {
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                              "unterminated section header (missing ']')");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }

            const char *sec_start = line + 1;
            size_t sec_raw_len = (size_t)(close - sec_start);
            bool is_delete = false;
            if (sec_raw_len > 0 && sec_start[0] == '-') {
                is_delete = true;
                sec_start++;
                sec_raw_len--;
            }
            if (sec_raw_len == 0) {
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 2,
                              "empty section header");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }

            /* Check trailing text after ']' for optional Wine Unix timestamp */
            size_t after_pos = (size_t)((close + 1) - line);
            reg_skip_ws(line, l_len, &after_pos);
            bool has_ts = false;
            int64_t ts = 0;
            if (after_pos < l_len) {
                size_t ts_start = after_pos;
                bool neg = false;
                if (line[after_pos] == '-') {
                    neg = true;
                    after_pos++;
                }
                if (after_pos >= l_len || !isdigit((unsigned char)line[after_pos])) {
                    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + ts_start + 1,
                                  "unexpected trailing characters after section header");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_SYNTAX;
                }
                uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
                uint64_t acc = 0;
                while (after_pos < l_len && isdigit((unsigned char)line[after_pos])) {
                    uint64_t digit = (uint64_t)(line[after_pos] - '0');
                    if (acc > (limit - digit) / 10ULL) {
                        reg_set_error(err, KIRA_REG_ERR_OVERFLOW, line_no, pos + ts_start + 1,
                                      "section timestamp overflow");
                        kira_reg_free(reg);
                        return KIRA_REG_ERR_OVERFLOW;
                    }
                    acc = acc * 10ULL + digit;
                    after_pos++;
                }
                reg_skip_ws(line, l_len, &after_pos);
                if (after_pos < l_len) {
                    reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + after_pos + 1,
                                  "unexpected trailing text after section timestamp");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_SYNTAX;
                }
                has_ts = true;
                if (neg) {
                    if (acc == (uint64_t)INT64_MAX + 1ULL) {
                        ts = INT64_MIN;
                    } else {
                        ts = -(int64_t)acc;
                    }
                } else {
                    ts = (int64_t)acc;
                }
            }

            char *unescaped_path = reg_unescape_section_path(sec_start, sec_raw_len);
            if (!unescaped_path) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            if (!reg_is_safe_path(unescaped_path)) {
                free(unescaped_path);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                              "unsafe path segment or control character in section header");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }

            if (is_delete) {
                if (kira_reg_delete_section(reg, unescaped_path) == KIRA_REG_OK) {
                    reg_sec_idx_on_delete(sec_idx, reg, unescaped_path);
                }
                current_sec = NULL;
                free(unescaped_path);
                continue;
            }

            current_sec = reg_get_or_create_section_indexed(reg, sec_idx, unescaped_path, has_ts, ts);
            free(unescaped_path);
            if (!current_sec) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            continue;
        }

        /* Value assignment: must be inside a section */
        if (!current_sec) {
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                          "expected registry header or [Section] before value");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        /* Parse value name: either '@' or "QuotedName" */
        size_t lpos = 0;
        char *val_name = NULL;
        if (line[lpos] == '@') {
            val_name = reg_strdup("");
            if (!val_name) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            lpos++;
        } else if (line[lpos] == '"') {
            int rc = reg_parse_quoted_string(line, l_len, &lpos, line_no, err, &val_name);
            if (rc != KIRA_REG_OK) {
                kira_reg_free(reg);
                return rc;
            }
        } else {
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + 1,
                          "expected quoted value name or '@'");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        reg_skip_ws(line, l_len, &lpos);
        if (lpos >= l_len || line[lpos] != '=') {
            free(val_name);
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                          "expected '=' after value name");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }
        lpos++; /* skip '=' */
        reg_skip_ws(line, l_len, &lpos);

        if (lpos >= l_len) {
            free(val_name);
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                          "missing value data after '='");
            kira_reg_free(reg);
            return KIRA_REG_ERR_SYNTAX;
        }

        /* Value deletion: "Name"=- */
        if (line[lpos] == '-' && lpos + 1 == l_len) {
            (void)kira_reg_delete_value(reg, current_sec->path, val_name);
            free(val_name);
            continue;
        }

        /* String value: "Name"="String" */
        if (line[lpos] == '"') {
            char *val_str = NULL;
            int rc = reg_parse_quoted_string(line, l_len, &lpos, line_no, err, &val_str);
            if (rc != KIRA_REG_OK) {
                free(val_name);
                kira_reg_free(reg);
                return rc;
            }
            reg_skip_ws(line, l_len, &lpos);
            if (lpos < l_len) {
                free(val_name);
                free(val_str);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                              "unexpected trailing characters after string value");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            kira_reg_value_t *v = reg_get_or_create_value(current_sec, val_name);
            free(val_name);
            if (!v) {
                free(val_str);
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            free(v->str_val);
            v->type = KIRA_REG_SZ;
            v->str_val = val_str;
            v->dword_val = 0;
            continue;
        }

        /* DWORD value: "Dpi"=dword:00000060 */
        if (l_len - lpos >= 6 && reg_strncasecmp(line + lpos, "dword:", 6) == 0) {
            lpos += 6;
            size_t hex_start = lpos;
            uint32_t dword_val = 0;
            size_t digits = 0;
            while (lpos < l_len) {
                int hv = reg_hex_val(line[lpos]);
                if (hv < 0) {
                    break;
                }
                digits++;
                if (digits > 8) {
                    free(val_name);
                    reg_set_error(err, KIRA_REG_ERR_OVERFLOW, line_no, pos + hex_start + 1,
                                  "dword hex value exceeds 32 bits (max 8 hex digits)");
                    kira_reg_free(reg);
                    return KIRA_REG_ERR_OVERFLOW;
                }
                dword_val = (dword_val << 4) | (uint32_t)hv;
                lpos++;
            }
            if (digits == 0) {
                free(val_name);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + hex_start + 1,
                              "expected hexadecimal digits after 'dword:'");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            reg_skip_ws(line, l_len, &lpos);
            if (lpos < l_len) {
                free(val_name);
                reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                              "invalid trailing characters in dword value");
                kira_reg_free(reg);
                return KIRA_REG_ERR_SYNTAX;
            }
            kira_reg_value_t *v = reg_get_or_create_value(current_sec, val_name);
            free(val_name);
            if (!v) {
                reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return KIRA_REG_ERR_NOMEM;
            }
            free(v->str_val);
            v->str_val = NULL;
            v->type = KIRA_REG_DWORD;
            v->dword_val = dword_val;
            continue;
        }

        /* Raw typed values: hex:..., hex(N):..., str(N):... (with '\' line continuations) */
        if ((l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "hex:", 4) == 0) ||
            (l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "hex(", 4) == 0) ||
            (l_len - lpos >= 4 && reg_strncasecmp(line + lpos, "str(", 4) == 0)) {
            reg_buf_t raw_buf;
            reg_buf_init(&raw_buf);

            const char *chunk = line + lpos;
            size_t chunk_len = l_len - lpos;
            for (;;) {
                bool cont = (chunk_len > 0 && chunk[chunk_len - 1] == '\\');
                int rc = reg_buf_push_mem(&raw_buf, chunk, chunk_len);
                if (rc != KIRA_REG_OK) {
                    reg_buf_free(&raw_buf);
                    free(val_name);
                    reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return rc;
                }
                if (!cont || offset >= len) {
                    break;
                }
                rc = reg_buf_push_char(&raw_buf, '\n');
                if (rc != KIRA_REG_OK) {
                    reg_buf_free(&raw_buf);
                    free(val_name);
                    reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                    kira_reg_free(reg);
                    return rc;
                }
                const char *next_line = NULL;
                size_t next_len = 0;
                reg_next_raw_line(input, len, &offset, &next_line, &next_len);
                line_no++;
                chunk = next_line;
                chunk_len = reg_trim_right(next_line, next_len);
            }

            int rc = reg_section_set_raw(current_sec, val_name,
                                         raw_buf.data ? raw_buf.data : "");
            reg_buf_free(&raw_buf);
            free(val_name);
            if (rc != KIRA_REG_OK) {
                reg_set_error(err, rc, line_no, pos + 1, "out of memory");
                kira_reg_free(reg);
                return rc;
            }
            continue;
        }

        free(val_name);
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, line_no, pos + lpos + 1,
                      "unsupported or malformed registry value syntax");
        kira_reg_free(reg);
        return KIRA_REG_ERR_SYNTAX;
    }

    if (!reg->header) {
        reg->header = reg_strdup("WINE REGISTRY Version 2");
        if (!reg->header) {
            reg_set_error(err, KIRA_REG_ERR_NOMEM, line_no, 0, "out of memory");
            kira_reg_free(reg);
            return KIRA_REG_ERR_NOMEM;
        }
    }

    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_parse
 *   requires:   reg != NULL; input != NULL when len > 0.
 *   ensures:    parses bounded Windows .reg text with NUL/length guards and O(1) section
 *               hash indexing; returns 0 on success or negative error code (populating *err).
 *   terminates: linear scan of input[0..len).
 *   effects:    mutates *reg and optional *err; allocates/frees temporary section index.
 */
int kira_reg_parse(kira_reg_t *reg, const char *input, size_t len, kira_reg_error_t *err) {
    if (!reg || (!input && len > 0U)) {
        reg_set_error(err, KIRA_REG_ERR_ARGS, 0, 0, "invalid arguments");
        return KIRA_REG_ERR_ARGS;
    }
    reg_sec_idx_t sec_idx;
    if (!reg_sec_idx_init(&sec_idx, 64U)) {
        /* Fallback cleanly without index if tiny allocation fails */
        memset(&sec_idx, 0, sizeof(sec_idx));
    }
    int rc = reg_parse_with_index(reg, input, len, err, &sec_idx);
    reg_sec_idx_free(&sec_idx);
    return rc;
}

/*
 * Contract: reg_is_safe_path
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff path is non-empty, has no ASCII control chars,
 *               and contains no '..' path-traversal segments.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool reg_is_safe_path(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    const char *seg = path;
    for (const char *cur = path; ; cur++) {
        unsigned char uc = (unsigned char)*cur;
        if (uc != '\0' && (uc < 0x20U || uc == 0x7FU)) {
            return false;
        }
        if (uc == '\0' || uc == '/' || uc == '\\') {
            size_t seg_len = (size_t)(cur - seg);
            if (seg_len == 2U && seg[0] == '.' && seg[1] == '.') {
                return false;
            }
            if (uc == '\0') {
                break;
            }
            seg = cur + 1;
        }
    }
    return true;
}

/*
 * Contract: reg_open_readonly_nofollow
 *   requires:   path != NULL && path[0] != '\0'.
 *   ensures:    opens path read-only with O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
 *               on Linux with SYS_openat2, additionally enforces RESOLVE_NO_SYMLINKS
 *               | RESOLVE_NO_MAGICLINKS across all path components (falling back
 *               cleanly to open(O_NOFOLLOW) only if openat2 is unavailable via ENOSYS).
 *   terminates: bounded by EINTR retries on the kernel open syscall.
 *   effects:    opens and returns a file descriptor, or -1 with errno preserved.
 */
static int reg_open_readonly_nofollow(const char *path) {
    int fd = -1;
#if defined(__linux__) && defined(SYS_openat2) && defined(KIRA_REG_HAS_OPENAT2_HDR) && defined(RESOLVE_NO_SYMLINKS)
#  ifndef RESOLVE_NO_MAGICLINKS
#    define RESOLVE_NO_MAGICLINKS 0x02ULL
#  endif
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    how.resolve = (uint64_t)(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    do {
        fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0 || errno != ENOSYS) {
        return fd;
    }
#endif
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

static int8_t reg_nt_hive_score_i8(const uint8_t feat[32]);

/*
 * Contract: reg_lsm_score_untrusted_hive_i8
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 0 for non-binary text streams; for untrusted "regf"/.LOG or
 *               "hbin" binary streams, computes a 0-float INT8 anomaly score in [0, 127]
 *               via reg_nt_hive_score_i8 (CPUID-guarded AVX2 dot product or scalar
 *               fallback). Strictly separates [0..126] allow vs 127 fail-closed: returns
 *               127 on NULL, truncated, misaligned, inconsistent-sequence, or overflowing
 *               metadata.
 *   terminates: bounded by len (single pass over base header and hbin cell headers).
 *   effects:    none (pure).
 */
static int8_t reg_lsm_score_untrusted_hive_i8(const uint8_t *data, size_t len) {
    if (!data) {
        return 127;
    }
    if (len < 4u) {
        return 0;
    }

    bool is_regf = (memcmp(data, "regf", 4u) == 0);
    bool is_hbin = (memcmp(data, "hbin", 4u) == 0);
    if (!is_regf && !is_hbin) {
        return 0;
    }

    uint8_t feat[32];
    memset(feat, 0, sizeof(feat));

    if (is_regf) {
        if (len < 4096u) {
            return 127;
        }
        uint32_t seq1 = (uint32_t)data[0x04u] | ((uint32_t)data[0x05u] << 8) |
                        ((uint32_t)data[0x06u] << 16) | ((uint32_t)data[0x07u] << 24);
        uint32_t seq2 = (uint32_t)data[0x08u] | ((uint32_t)data[0x09u] << 8) |
                        ((uint32_t)data[0x0Au] << 16) | ((uint32_t)data[0x0Bu] << 24);
        if (seq1 != seq2) {
            return 127;
        }
        uint32_t major_ver = (uint32_t)data[0x14u] | ((uint32_t)data[0x15u] << 8) |
                             ((uint32_t)data[0x16u] << 16) | ((uint32_t)data[0x17u] << 24);
        uint32_t root_cell_off = (uint32_t)data[0x24u] | ((uint32_t)data[0x25u] << 8) |
                                 ((uint32_t)data[0x26u] << 16) | ((uint32_t)data[0x27u] << 24);
        uint32_t bins_size = (uint32_t)data[0x28u] | ((uint32_t)data[0x29u] << 8) |
                             ((uint32_t)data[0x2Au] << 16) | ((uint32_t)data[0x2Bu] << 24);
        if ((bins_size & 0xFFFu) != 0u || (size_t)bins_size > len - 4096u) {
            return 127;
        }
        if (seq1 == 0u) {
            feat[0] = 1u;
        }
        if (major_ver != 1u) {
            feat[1] = 1u;
        }
        if (bins_size == 0u || root_cell_off >= bins_size ||
            ((size_t)bins_size - (size_t)root_cell_off) < 4u) {
            feat[2] = 1u;
        }
        uint32_t xor_sum = 0u;
        for (size_t w = 0u; w < 127u; ++w) {
            size_t o = w * 4u;
            uint32_t word = (uint32_t)data[o] | ((uint32_t)data[o + 1u] << 8) |
                            ((uint32_t)data[o + 2u] << 16) | ((uint32_t)data[o + 3u] << 24);
            xor_sum ^= word;
        }
        if (xor_sum == 0xFFFFFFFFu) {
            xor_sum = 0xFFFFFFFEu;
        } else if (xor_sum == 0u) {
            xor_sum = 1u;
        }
        uint32_t stored = (uint32_t)data[0x1FCu] | ((uint32_t)data[0x1FDu] << 8) |
                          ((uint32_t)data[0x1FEu] << 16) | ((uint32_t)data[0x1FFu] << 24);
        if (stored != xor_sum) {
            feat[3] = 1u;
        }
        return reg_nt_hive_score_i8(feat);
    }

    /* Standalone "hbin" block */
    if (len < 32u) {
        return 127;
    }
    uint32_t hbin_off = (uint32_t)data[0x04u] | ((uint32_t)data[0x05u] << 8) |
                        ((uint32_t)data[0x06u] << 16) | ((uint32_t)data[0x07u] << 24);
    uint32_t hbin_size = (uint32_t)data[0x08u] | ((uint32_t)data[0x09u] << 8) |
                         ((uint32_t)data[0x0Au] << 16) | ((uint32_t)data[0x0Bu] << 24);
    if (hbin_size < 32u || (hbin_size & 0xFFFu) != 0u ||
        (hbin_off & 0xFFFu) != 0u || (size_t)hbin_size > len ||
        hbin_off > UINT32_MAX - hbin_size) {
        return 127;
    }
    size_t off = 32u;
    uint8_t unaligned = 0u;
    while (off < (size_t)hbin_size) {
        if ((size_t)hbin_size - off < 4u) {
            return 127;
        }
        uint32_t raw_sz = (uint32_t)data[off] | ((uint32_t)data[off + 1u] << 8) |
                          ((uint32_t)data[off + 2u] << 16) | ((uint32_t)data[off + 3u] << 24);
        if (raw_sz == 0u || raw_sz == 0x80000000u) {
            return 127;
        }
        int32_t ssz = (int32_t)raw_sz;
        uint32_t mag = (ssz < 0) ? (0u - raw_sz) : raw_sz;
        if (mag < 4u || (size_t)mag > (size_t)hbin_size - off) {
            return 127;
        }
        if ((mag & 7u) != 0u && unaligned < 16u) {
            unaligned++;
        }
        off += (size_t)mag;
    }
    feat[4] = unaligned;
    return reg_nt_hive_score_i8(feat);
}

/*
 * Contract: kira_reg_parse_file
 *   requires:   reg != NULL && path != NULL && path[0] != '\0'.
 *   ensures:    opens regular file without following symlinks (openat2 RESOLVE_NO_SYMLINKS
 *               when available, else O_NOFOLLOW | O_NONBLOCK),
 *               maps non-empty streams via mmap + MADV_DONTFORK (fail-closed) +
 *               MADV_HUGEPAGE when expected >= 2 MiB (NO 4 MiB cap) +
 *               kira_huge_advise_region (with kira_huge_alloc + read fallback),
 *               runs reg_lsm_score_untrusted_hive_i8 with strict [0..126] allow vs
 *               127 fail-closed to reject malformed/overflowing binary .LOG/.hbin/.regf
 *               streams, and parses into *reg without truncation.
 *   terminates: bounded by regular file size (< SIZE_MAX).
 *   effects:    reads filesystem via fd, maps/unmaps memory, mutates *reg and optional *err.
 */
int kira_reg_parse_file(kira_reg_t *reg, const char *path, kira_reg_error_t *err) {
    if (!reg || !reg_is_safe_path(path)) {
        reg_set_error(err, KIRA_REG_ERR_ARGS, 0, 0, "invalid arguments");
        return KIRA_REG_ERR_ARGS;
    }

    int fd = reg_open_readonly_nofollow(path);
    if (fd < 0) {
        if (errno == ELOOP) {
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "refusing to follow symlink");
        } else {
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to open file for reading");
        }
        return KIRA_REG_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to stat file");
        return KIRA_REG_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "not a regular file");
        return KIRA_REG_ERR_IO;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)(SIZE_MAX - 1U)) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_OVERFLOW, 0, 0, "file size overflow");
        return KIRA_REG_ERR_OVERFLOW;
    }

    size_t expected = (size_t)st.st_size;
    if (expected == 0U) {
        close(fd);
        return kira_reg_parse(reg, "", 0U, err);
    }

#if defined(__unix__) || defined(__APPLE__)
    void *mapped = mmap(NULL, expected, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped != MAP_FAILED) {
        close(fd);
#if defined(MADV_DONTFORK)
        if (madvise(mapped, expected, MADV_DONTFORK) != 0) {
            (void)munmap(mapped, expected);
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to enforce MADV_DONTFORK on hive mapping");
            return KIRA_REG_ERR_IO;
        }
#endif
        (void)kira_huge_advise_region(mapped, expected);
        int8_t lsm_score = reg_lsm_score_untrusted_hive_i8((const uint8_t *)mapped, expected);
        if (lsm_score < 0 || lsm_score == 127) {
            (void)munmap(mapped, expected);
            reg_set_error(err, KIRA_REG_ERR_SYNTAX, 0, 0, "malformed binary hive metadata");
            return KIRA_REG_ERR_SYNTAX;
        }
        int rc = kira_reg_parse(reg, (const char *)mapped, expected, err);
        (void)munmap(mapped, expected);
        return rc;
    }
#endif

    kira_huge_buf_t file_buf;
    if (!kira_huge_alloc(expected + 1U, false, &file_buf)) {
        close(fd);
        reg_set_error(err, KIRA_REG_ERR_NOMEM, 0, 0, "out of memory");
        return KIRA_REG_ERR_NOMEM;
    }
    char *buf = (char *)file_buf.ptr;

    size_t total = 0;
    while (total < expected) {
        ssize_t n = read(fd, buf + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(&file_buf);
            close(fd);
            reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "failed to read file");
            return KIRA_REG_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (total != expected) {
        kira_huge_free(&file_buf);
        reg_set_error(err, KIRA_REG_ERR_IO, 0, 0, "short read on registry file");
        return KIRA_REG_ERR_IO;
    }
    buf[total] = '\0';

    int8_t lsm_score = reg_lsm_score_untrusted_hive_i8((const uint8_t *)buf, total);
    if (lsm_score < 0 || lsm_score == 127) {
        kira_huge_free(&file_buf);
        reg_set_error(err, KIRA_REG_ERR_SYNTAX, 0, 0, "malformed binary hive metadata");
        return KIRA_REG_ERR_SYNTAX;
    }

    int rc = kira_reg_parse(reg, buf, total, err);
    kira_huge_free(&file_buf);
    return rc;
}

/* =========================================================================
 * Query & Edit API
 * ========================================================================= */

/*
 * Contract: kira_reg_get_str
 *   requires:   reg != NULL && section != NULL && out_val != NULL.
 *   ensures:    sets *out_val to non-NULL string on KIRA_REG_OK; leaves *out_val untouched on error.
 *   terminates: linear scan of sections and values.
 *   effects:    mutates *out_val on success only.
 */
int kira_reg_get_str(const kira_reg_t *reg, const char *section, const char *name,
                     const char **out_val) {
    if (!reg || !section || !out_val) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    if (v->type != KIRA_REG_SZ) {
        return KIRA_REG_ERR_TYPE;
    }
    *out_val = v->str_val ? v->str_val : "";
    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_set_str
 *   requires:   reg != NULL && section != NULL && section[0] != '\0' && val != NULL.
 *   ensures:    stores a heap copy of val under section/name as KIRA_REG_SZ.
 *   terminates: linear lookup plus bounded allocation.
 *   effects:    mutates *reg; allocates heap memory.
 */
int kira_reg_set_str(kira_reg_t *reg, const char *section, const char *name,
                     const char *val) {
    if (!reg || !section || section[0] == '\0' || !val) {
        return KIRA_REG_ERR_ARGS;
    }
    char *val_copy = reg_strdup(val);
    if (!val_copy) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_section_t *sec = reg_get_or_create_section(reg, section, false, 0);
    if (!sec) {
        free(val_copy);
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        free(val_copy);
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->type = KIRA_REG_SZ;
    v->str_val = val_copy;
    v->dword_val = 0;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_get_dword
 *   requires:   reg != NULL && section != NULL && out_val != NULL.
 *   ensures:    writes 32-bit DWORD value to *out_val on KIRA_REG_OK.
 *   terminates: linear scan of sections and values.
 *   effects:    mutates *out_val on success only.
 */
int kira_reg_get_dword(const kira_reg_t *reg, const char *section, const char *name,
                       uint32_t *out_val) {
    if (!reg || !section || !out_val) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    if (v->type != KIRA_REG_DWORD) {
        return KIRA_REG_ERR_TYPE;
    }
    *out_val = v->dword_val;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_set_dword
 *   requires:   reg != NULL && section != NULL && section[0] != '\0'.
 *   ensures:    stores 32-bit DWORD val under section/name as KIRA_REG_DWORD.
 *   terminates: linear lookup plus bounded allocation.
 *   effects:    mutates *reg.
 */
int kira_reg_set_dword(kira_reg_t *reg, const char *section, const char *name,
                       uint32_t val) {
    if (!reg || !section || section[0] == '\0') {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_get_or_create_section(reg, section, false, 0);
    if (!sec) {
        return KIRA_REG_ERR_NOMEM;
    }
    kira_reg_value_t *v = reg_get_or_create_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOMEM;
    }
    free(v->str_val);
    v->str_val = NULL;
    v->type = KIRA_REG_DWORD;
    v->dword_val = val;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_get_type
 *   requires:   reg != NULL && section != NULL && out_type != NULL.
 *   ensures:    writes value type to *out_type on KIRA_REG_OK.
 *   terminates: linear scan of sections and values.
 *   effects:    mutates *out_type on success only.
 */
int kira_reg_get_type(const kira_reg_t *reg, const char *section, const char *name,
                      kira_reg_type_t *out_type) {
    if (!reg || !section || !out_type) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    kira_reg_value_t *v = reg_find_value(sec, name);
    if (!v) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    *out_type = v->type;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_reg_delete_value
 *   requires:   reg != NULL && section != NULL.
 *   ensures:    removes matching value and shifts remaining entries without gaps.
 *   terminates: linear scan of sections and values.
 *   effects:    mutates *reg and frees deleted value memory.
 */
int kira_reg_delete_value(kira_reg_t *reg, const char *section, const char *name) {
    if (!reg || !section) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_reg_section_t *sec = reg_find_section(reg, section);
    if (!sec) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    const char *norm = reg_normalize_value_name(name);
    for (size_t i = 0; i < sec->value_count; i++) {
        if (reg_strcasecmp(sec->values[i].name, norm) == 0) {
            reg_value_free(&sec->values[i]);
            if (i + 1 < sec->value_count) {
                memmove(&sec->values[i], &sec->values[i + 1],
                        (sec->value_count - i - 1) * sizeof(kira_reg_value_t));
            }
            sec->value_count--;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

/*
 * Contract: kira_reg_delete_section
 *   requires:   reg != NULL && section != NULL.
 *   ensures:    removes matching section and frees all its values.
 *   terminates: linear scan of sections.
 *   effects:    mutates *reg and frees deleted section memory.
 */
int kira_reg_delete_section(kira_reg_t *reg, const char *section) {
    if (!reg || !section) {
        return KIRA_REG_ERR_ARGS;
    }
    for (size_t i = 0; i < reg->section_count; i++) {
        if (reg_strcasecmp(reg->sections[i].path, section) == 0) {
            reg_section_free(&reg->sections[i]);
            if (i + 1 < reg->section_count) {
                memmove(&reg->sections[i], &reg->sections[i + 1],
                        (reg->section_count - i - 1) * sizeof(kira_reg_section_t));
            }
            reg->section_count--;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

/*
 * Contract: kira_reg_has_section
 *   requires:   none (returns false if reg or section is NULL).
 *   ensures:    returns true iff section exists in *reg (case-insensitive ASCII).
 *   terminates: linear scan of reg->section_count.
 *   effects:    none (pure).
 */
bool kira_reg_has_section(const kira_reg_t *reg, const char *section) {
    return reg_find_section(reg, section) != NULL;
}

/*
 * Contract: kira_reg_section_count
 *   requires:   none (returns 0 if reg == NULL).
 *   ensures:    returns reg->section_count.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
size_t kira_reg_section_count(const kira_reg_t *reg) {
    return reg ? reg->section_count : 0;
}

/*
 * Contract: kira_reg_value_count
 *   requires:   none (returns 0 if reg or section is NULL or not found).
 *   ensures:    returns number of values in matching section.
 *   terminates: linear scan of reg->section_count.
 *   effects:    none (pure).
 */
size_t kira_reg_value_count(const kira_reg_t *reg, const char *section) {
    kira_reg_section_t *sec = reg_find_section(reg, section);
    return sec ? sec->value_count : 0;
}

/* =========================================================================
 * Serialization
 * ========================================================================= */

/*
 * Contract: reg_buf_push_escaped_section
 *   requires:   b != NULL && path != NULL.
 *   ensures:    appends path with '\\' escaped as "\\\\" into *b.
 *   terminates: O(strlen(path)).
 *   effects:    mutates *b (may realloc).
 */
static int reg_buf_push_escaped_section(reg_buf_t *b, const char *path) {
    const char *p = path;
    while (*p != '\0') {
        const char *run = p;
        while (*p != '\0' && *p != '\\') {
            p++;
        }
        if (p > run) {
            int rc = reg_buf_push_mem(b, run, (size_t)(p - run));
            if (rc != KIRA_REG_OK) {
                return rc;
            }
        }
        if (*p == '\\') {
            int rc = reg_buf_push_mem(b, "\\\\", 2);
            if (rc != KIRA_REG_OK) {
                return rc;
            }
            p++;
        }
    }
    return KIRA_REG_OK;
}

/*
 * Contract: reg_buf_push_quoted
 *   requires:   b != NULL && s != NULL.
 *   ensures:    appends s enclosed in '"' with control/quote escapes into *b.
 *   terminates: O(strlen(s)).
 *   effects:    mutates *b (may realloc).
 */
static int reg_buf_push_quoted(reg_buf_t *b, const char *s) {
    int rc = reg_buf_push_char(b, '"');
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    const char *p = s;
    while (*p != '\0') {
        const char *run = p;
        while (*p != '\0' && *p != '\\' && *p != '"' &&
               *p != '\n' && *p != '\r' && *p != '\t') {
            p++;
        }
        if (p > run) {
            rc = reg_buf_push_mem(b, run, (size_t)(p - run));
            if (rc != KIRA_REG_OK) {
                return rc;
            }
        }
        if (*p == '\0') {
            break;
        }
        switch (*p) {
            case '\\': rc = reg_buf_push_mem(b, "\\\\", 2); break;
            case '"':  rc = reg_buf_push_mem(b, "\\\"", 2); break;
            case '\n': rc = reg_buf_push_mem(b, "\\n", 2);  break;
            case '\r': rc = reg_buf_push_mem(b, "\\r", 2);  break;
            case '\t': rc = reg_buf_push_mem(b, "\\t", 2);  break;
            default:   rc = reg_buf_push_char(b, *p);       break;
        }
        if (rc != KIRA_REG_OK) {
            return rc;
        }
        p++;
    }
    return reg_buf_push_char(b, '"');
}

/*
 * Contract: kira_reg_serialize
 *   requires:   reg != NULL && out_buf != NULL; sections/values arrays valid when counts > 0.
 *   ensures:    on KIRA_REG_OK, *out_buf is NUL-terminated heap string; on error, *out_buf == NULL.
 *   terminates: linear traversal of reg->sections and each section's values.
 *   effects:    allocates *out_buf; mutates *out_buf and optional *out_len.
 */
int kira_reg_serialize(const kira_reg_t *reg, char **out_buf, size_t *out_len) {
    if (out_buf) {
        *out_buf = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    if (!reg || !out_buf) {
        return KIRA_REG_ERR_ARGS;
    }
    if (reg->section_count > 0U && !reg->sections) {
        return KIRA_REG_ERR_ARGS;
    }

    reg_buf_t b;
    reg_buf_init(&b);

    const char *hdr = (reg->header && reg->header[0] != '\0')
                          ? reg->header
                          : "WINE REGISTRY Version 2";
    int rc = reg_buf_push_str(&b, hdr);
    if (rc != KIRA_REG_OK) goto fail;
    rc = reg_buf_push_char(&b, '\n');
    if (rc != KIRA_REG_OK) goto fail;

    if (reg->arch && reg->arch[0] != '\0') {
        rc = reg_buf_push_str(&b, "\n#arch=");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_str(&b, reg->arch);
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_char(&b, '\n');
        if (rc != KIRA_REG_OK) goto fail;
    }

    for (size_t i = 0; i < reg->section_count; i++) {
        const kira_reg_section_t *sec = &reg->sections[i];
        if (sec->value_count > 0U && !sec->values) {
            rc = KIRA_REG_ERR_ARGS;
            goto fail;
        }
        rc = reg_buf_push_str(&b, "\n[");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_escaped_section(&b, sec->path ? sec->path : "");
        if (rc != KIRA_REG_OK) goto fail;
        rc = reg_buf_push_char(&b, ']');
        if (rc != KIRA_REG_OK) goto fail;

        if (sec->has_timestamp) {
            char ts_buf[32];
            int n = snprintf(ts_buf, sizeof(ts_buf), " %lld", (long long)sec->timestamp);
            if (n < 0 || (size_t)n >= sizeof(ts_buf)) {
                rc = KIRA_REG_ERR_OVERFLOW;
                goto fail;
            }
            rc = reg_buf_push_mem(&b, ts_buf, (size_t)n);
            if (rc != KIRA_REG_OK) goto fail;
        }
        rc = reg_buf_push_char(&b, '\n');
        if (rc != KIRA_REG_OK) goto fail;

        for (size_t j = 0; j < sec->value_count; j++) {
            const kira_reg_value_t *v = &sec->values[j];
            if (!v->name || v->name[0] == '\0') {
                rc = reg_buf_push_char(&b, '@');
            } else {
                rc = reg_buf_push_quoted(&b, v->name);
            }
            if (rc != KIRA_REG_OK) goto fail;

            rc = reg_buf_push_char(&b, '=');
            if (rc != KIRA_REG_OK) goto fail;

            if (v->type == KIRA_REG_SZ) {
                rc = reg_buf_push_quoted(&b, v->str_val ? v->str_val : "");
            } else if (v->type == KIRA_REG_DWORD) {
                char dw_buf[24];
                int n = snprintf(dw_buf, sizeof(dw_buf), "dword:%08x",
                                 (unsigned int)v->dword_val);
                if (n < 0 || (size_t)n >= sizeof(dw_buf)) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                rc = reg_buf_push_mem(&b, dw_buf, (size_t)n);
            } else {
                rc = reg_buf_push_str(&b, v->str_val ? v->str_val : "");
            }
            if (rc != KIRA_REG_OK) goto fail;

            rc = reg_buf_push_char(&b, '\n');
            if (rc != KIRA_REG_OK) goto fail;
        }
    }

    size_t out_n = b.len;
    char *out_ptr = reg_buf_detach_free_safe(&b);
    if (!out_ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    *out_buf = out_ptr;
    if (out_len) {
        *out_len = out_n;
    }
    return KIRA_REG_OK;

fail:
    reg_buf_free(&b);
    return rc;
}

/*
 * Contract: reg_fsync_parent_dir
 *   requires:   path != NULL.
 *   ensures:    best-effort fsync of parent directory containing path using
 *               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
 *   terminates: O(1) syscall.
 *   effects:    syncs directory metadata on filesystem without following symlinks.
 */
static void reg_fsync_parent_dir(const char *path) {
    if (!path) {
        return;
    }
    const char *slash = strrchr(path, '/');
    char dir_stack[512];
    _Static_assert(sizeof(dir_stack) < 65536U, "dir_stack must stay < 64 KiB");
    kira_huge_buf_t dir_hb = { NULL, 0U, false };
    const char *dir_path = ".";

    if (slash) {
        if (slash == path) {
            dir_path = "/";
        } else {
            size_t dir_len = (size_t)(slash - path);
            char *dst = dir_stack;
            if (dir_len >= sizeof(dir_stack)) {
                if (dir_len == SIZE_MAX ||
                    !kira_huge_alloc(dir_len + 1U, false, &dir_hb)) {
                    return;
                }
                dst = (char *)dir_hb.ptr;
            }
            memcpy(dst, path, dir_len);
            dst[dir_len] = '\0';
            dir_path = dst;
        }
    }

    int dir_fd;
    do {
        dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (dir_fd < 0 && errno == EINTR);
    if (dir_fd >= 0) {
        int rc;
        do {
            rc = fsync(dir_fd);
        } while (rc != 0 && errno == EINTR);
        (void)rc;
        close(dir_fd);
    }

    kira_huge_free(&dir_hb);
}

/*
 * Contract: kira_reg_write_file
 *   requires:   reg != NULL && path != NULL && path[0] != '\0'.
 *   ensures:    atomically writes serialized registry via O_EXCL/O_NOFOLLOW temp file + fsync + rename;
 *               refuses pre-existing symlinks or non-regular files; zero static .bss state.
 *   terminates: bounded by 16 temp-file creation attempts and serialized length.
 *   effects:    writes filesystem; zero static mutable state.
 */
int kira_reg_write_file(const kira_reg_t *reg, const char *path) {
    if (!reg || !reg_is_safe_path(path)) {
        return KIRA_REG_ERR_ARGS;
    }

    /* Reject pre-existing symlinks (including dangling) and non-regular files */
    struct stat lst;
    if (lstat(path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
            return KIRA_REG_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return KIRA_REG_ERR_IO;
    }

    char *buf = NULL;
    size_t len = 0;
    int rc = kira_reg_serialize(reg, &buf, &len);
    if (rc != KIRA_REG_OK) {
        return rc;
    }

    size_t path_len = strlen(path);
    if (path_len > SIZE_MAX - 64U) {
        free(buf);
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t tmp_cap = path_len + 64U;
    char tmp_stack[512];
    _Static_assert(sizeof(tmp_stack) < 65536U, "tmp_stack must stay < 64 KiB");
    kira_huge_buf_t tmp_hb = { NULL, 0U, false };
    char *tmp_path = tmp_stack;
    if (tmp_cap > sizeof(tmp_stack)) {
        if (!kira_huge_alloc(tmp_cap, false, &tmp_hb)) {
            free(buf);
            return KIRA_REG_ERR_NOMEM;
        }
        tmp_path = (char *)tmp_hb.ptr;
    }

    int fd = -1;
    unsigned long pid = (unsigned long)getpid();
    for (int attempt = 0; attempt < 16; attempt++) {
        unsigned long seq = ((unsigned long)(uintptr_t)&fd >> 4) ^
                            ((unsigned long)attempt * 2654435761UL);
        int n = snprintf(tmp_path, tmp_cap, "%s.tmp.%lu.%lu", path, pid, seq);
        if (n < 0 || (size_t)n >= tmp_cap) {
            kira_huge_free(&tmp_hb);
            free(buf);
            return KIRA_REG_ERR_IO;
        }
        do {
            fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            kira_huge_free(&tmp_hb);
            free(buf);
            return KIRA_REG_ERR_IO;
        }
    }
    if (fd < 0) {
        kira_huge_free(&tmp_hb);
        free(buf);
        return KIRA_REG_ERR_IO;
    }

    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            goto fail_fd;
        }
        if (n == 0 || (size_t)n > len - written) {
            goto fail_fd;
        }
        written += (size_t)n;
    }

    while (fsync(fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        goto fail_fd;
    }

    if (close(fd) != 0) {
        fd = -1;
        goto fail_tmp;
    }
    fd = -1;

    if (rename(tmp_path, path) != 0) {
        goto fail_tmp;
    }

    reg_fsync_parent_dir(path);

    kira_huge_free(&tmp_hb);
    free(buf);
    return KIRA_REG_OK;

fail_fd:
    if (fd >= 0) {
        close(fd);
    }
fail_tmp:
    unlink(tmp_path);
    kira_huge_free(&tmp_hb);
    free(buf);
    return KIRA_REG_ERR_IO;
}

/* =========================================================================
 * Error Descriptions
 * ========================================================================= */

/*
 * Contract: kira_reg_strerror
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated error string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_reg_strerror(int code) {
    switch (code) {
        case KIRA_REG_OK:            return "ok";
        case KIRA_REG_ERR_ARGS:      return "invalid arguments";
        case KIRA_REG_ERR_NOMEM:     return "out of memory";
        case KIRA_REG_ERR_SYNTAX:    return "syntax error";
        case KIRA_REG_ERR_NOT_FOUND: return "section or value not found";
        case KIRA_REG_ERR_TYPE:      return "value type mismatch";
        case KIRA_REG_ERR_IO:        return "I/O error";
        case KIRA_REG_ERR_OVERFLOW:  return "numeric overflow";
        default:                     return "unknown error";
    }
}

/* =========================================================================
 * Castagnoli CRC32C (Slicing-by-8 / __SSE4_2__) & Dual O(1) Hash Functions
 * ========================================================================= */

#if defined(__SSE4_2__)
#include <nmmintrin.h>
#define KIRA_REG_STATIC_SSE42 1
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
#include <nmmintrin.h>
#define KIRA_REG_RUNTIME_SSE42 1
#endif

#if !defined(KIRA_REG_STATIC_SSE42)
static const uint32_t reg_crc32c_tab[8][256] = {
    {
        0x00000000u, 0xF26B8303u, 0xE13B70F7u, 0x1350F3F4u, 0xC79A971Fu, 0x35F1141Cu, 0x26A1E7E8u, 0xD4CA64EBu,
        0x8AD958CFu, 0x78B2DBCCu, 0x6BE22838u, 0x9989AB3Bu, 0x4D43CFD0u, 0xBF284CD3u, 0xAC78BF27u, 0x5E133C24u,
        0x105EC76Fu, 0xE235446Cu, 0xF165B798u, 0x030E349Bu, 0xD7C45070u, 0x25AFD373u, 0x36FF2087u, 0xC494A384u,
        0x9A879FA0u, 0x68EC1CA3u, 0x7BBCEF57u, 0x89D76C54u, 0x5D1D08BFu, 0xAF768BBCu, 0xBC267848u, 0x4E4DFB4Bu,
        0x20BD8EDEu, 0xD2D60DDDu, 0xC186FE29u, 0x33ED7D2Au, 0xE72719C1u, 0x154C9AC2u, 0x061C6936u, 0xF477EA35u,
        0xAA64D611u, 0x580F5512u, 0x4B5FA6E6u, 0xB93425E5u, 0x6DFE410Eu, 0x9F95C20Du, 0x8CC531F9u, 0x7EAEB2FAu,
        0x30E349B1u, 0xC288CAB2u, 0xD1D83946u, 0x23B3BA45u, 0xF779DEAEu, 0x05125DADu, 0x1642AE59u, 0xE4292D5Au,
        0xBA3A117Eu, 0x4851927Du, 0x5B016189u, 0xA96AE28Au, 0x7DA08661u, 0x8FCB0562u, 0x9C9BF696u, 0x6EF07595u,
        0x417B1DBCu, 0xB3109EBFu, 0xA0406D4Bu, 0x522BEE48u, 0x86E18AA3u, 0x748A09A0u, 0x67DAFA54u, 0x95B17957u,
        0xCBA24573u, 0x39C9C670u, 0x2A993584u, 0xD8F2B687u, 0x0C38D26Cu, 0xFE53516Fu, 0xED03A29Bu, 0x1F682198u,
        0x5125DAD3u, 0xA34E59D0u, 0xB01EAA24u, 0x42752927u, 0x96BF4DCCu, 0x64D4CECFu, 0x77843D3Bu, 0x85EFBE38u,
        0xDBFC821Cu, 0x2997011Fu, 0x3AC7F2EBu, 0xC8AC71E8u, 0x1C661503u, 0xEE0D9600u, 0xFD5D65F4u, 0x0F36E6F7u,
        0x61C69362u, 0x93AD1061u, 0x80FDE395u, 0x72966096u, 0xA65C047Du, 0x5437877Eu, 0x4767748Au, 0xB50CF789u,
        0xEB1FCBADu, 0x197448AEu, 0x0A24BB5Au, 0xF84F3859u, 0x2C855CB2u, 0xDEEEDFB1u, 0xCDBE2C45u, 0x3FD5AF46u,
        0x7198540Du, 0x83F3D70Eu, 0x90A324FAu, 0x62C8A7F9u, 0xB602C312u, 0x44694011u, 0x5739B3E5u, 0xA55230E6u,
        0xFB410CC2u, 0x092A8FC1u, 0x1A7A7C35u, 0xE811FF36u, 0x3CDB9BDDu, 0xCEB018DEu, 0xDDE0EB2Au, 0x2F8B6829u,
        0x82F63B78u, 0x709DB87Bu, 0x63CD4B8Fu, 0x91A6C88Cu, 0x456CAC67u, 0xB7072F64u, 0xA457DC90u, 0x563C5F93u,
        0x082F63B7u, 0xFA44E0B4u, 0xE9141340u, 0x1B7F9043u, 0xCFB5F4A8u, 0x3DDE77ABu, 0x2E8E845Fu, 0xDCE5075Cu,
        0x92A8FC17u, 0x60C37F14u, 0x73938CE0u, 0x81F80FE3u, 0x55326B08u, 0xA759E80Bu, 0xB4091BFFu, 0x466298FCu,
        0x1871A4D8u, 0xEA1A27DBu, 0xF94AD42Fu, 0x0B21572Cu, 0xDFEB33C7u, 0x2D80B0C4u, 0x3ED04330u, 0xCCBBC033u,
        0xA24BB5A6u, 0x502036A5u, 0x4370C551u, 0xB11B4652u, 0x65D122B9u, 0x97BAA1BAu, 0x84EA524Eu, 0x7681D14Du,
        0x2892ED69u, 0xDAF96E6Au, 0xC9A99D9Eu, 0x3BC21E9Du, 0xEF087A76u, 0x1D63F975u, 0x0E330A81u, 0xFC588982u,
        0xB21572C9u, 0x407EF1CAu, 0x532E023Eu, 0xA145813Du, 0x758FE5D6u, 0x87E466D5u, 0x94B49521u, 0x66DF1622u,
        0x38CC2A06u, 0xCAA7A905u, 0xD9F75AF1u, 0x2B9CD9F2u, 0xFF56BD19u, 0x0D3D3E1Au, 0x1E6DCDEEu, 0xEC064EEDu,
        0xC38D26C4u, 0x31E6A5C7u, 0x22B65633u, 0xD0DDD530u, 0x0417B1DBu, 0xF67C32D8u, 0xE52CC12Cu, 0x1747422Fu,
        0x49547E0Bu, 0xBB3FFD08u, 0xA86F0EFCu, 0x5A048DFFu, 0x8ECEE914u, 0x7CA56A17u, 0x6FF599E3u, 0x9D9E1AE0u,
        0xD3D3E1ABu, 0x21B862A8u, 0x32E8915Cu, 0xC083125Fu, 0x144976B4u, 0xE622F5B7u, 0xF5720643u, 0x07198540u,
        0x590AB964u, 0xAB613A67u, 0xB831C993u, 0x4A5A4A90u, 0x9E902E7Bu, 0x6CFBAD78u, 0x7FAB5E8Cu, 0x8DC0DD8Fu,
        0xE330A81Au, 0x115B2B19u, 0x020BD8EDu, 0xF0605BEEu, 0x24AA3F05u, 0xD6C1BC06u, 0xC5914FF2u, 0x37FACCF1u,
        0x69E9F0D5u, 0x9B8273D6u, 0x88D28022u, 0x7AB90321u, 0xAE7367CAu, 0x5C18E4C9u, 0x4F48173Du, 0xBD23943Eu,
        0xF36E6F75u, 0x0105EC76u, 0x12551F82u, 0xE03E9C81u, 0x34F4F86Au, 0xC69F7B69u, 0xD5CF889Du, 0x27A40B9Eu,
        0x79B737BAu, 0x8BDCB4B9u, 0x988C474Du, 0x6AE7C44Eu, 0xBE2DA0A5u, 0x4C4623A6u, 0x5F16D052u, 0xAD7D5351u
    },
    {
        0x00000000u, 0x13A29877u, 0x274530EEu, 0x34E7A899u, 0x4E8A61DCu, 0x5D28F9ABu, 0x69CF5132u, 0x7A6DC945u,
        0x9D14C3B8u, 0x8EB65BCFu, 0xBA51F356u, 0xA9F36B21u, 0xD39EA264u, 0xC03C3A13u, 0xF4DB928Au, 0xE7790AFDu,
        0x3FC5F181u, 0x2C6769F6u, 0x1880C16Fu, 0x0B225918u, 0x714F905Du, 0x62ED082Au, 0x560AA0B3u, 0x45A838C4u,
        0xA2D13239u, 0xB173AA4Eu, 0x859402D7u, 0x96369AA0u, 0xEC5B53E5u, 0xFFF9CB92u, 0xCB1E630Bu, 0xD8BCFB7Cu,
        0x7F8BE302u, 0x6C297B75u, 0x58CED3ECu, 0x4B6C4B9Bu, 0x310182DEu, 0x22A31AA9u, 0x1644B230u, 0x05E62A47u,
        0xE29F20BAu, 0xF13DB8CDu, 0xC5DA1054u, 0xD6788823u, 0xAC154166u, 0xBFB7D911u, 0x8B507188u, 0x98F2E9FFu,
        0x404E1283u, 0x53EC8AF4u, 0x670B226Du, 0x74A9BA1Au, 0x0EC4735Fu, 0x1D66EB28u, 0x298143B1u, 0x3A23DBC6u,
        0xDD5AD13Bu, 0xCEF8494Cu, 0xFA1FE1D5u, 0xE9BD79A2u, 0x93D0B0E7u, 0x80722890u, 0xB4958009u, 0xA737187Eu,
        0xFF17C604u, 0xECB55E73u, 0xD852F6EAu, 0xCBF06E9Du, 0xB19DA7D8u, 0xA23F3FAFu, 0x96D89736u, 0x857A0F41u,
        0x620305BCu, 0x71A19DCBu, 0x45463552u, 0x56E4AD25u, 0x2C896460u, 0x3F2BFC17u, 0x0BCC548Eu, 0x186ECCF9u,
        0xC0D23785u, 0xD370AFF2u, 0xE797076Bu, 0xF4359F1Cu, 0x8E585659u, 0x9DFACE2Eu, 0xA91D66B7u, 0xBABFFEC0u,
        0x5DC6F43Du, 0x4E646C4Au, 0x7A83C4D3u, 0x69215CA4u, 0x134C95E1u, 0x00EE0D96u, 0x3409A50Fu, 0x27AB3D78u,
        0x809C2506u, 0x933EBD71u, 0xA7D915E8u, 0xB47B8D9Fu, 0xCE1644DAu, 0xDDB4DCADu, 0xE9537434u, 0xFAF1EC43u,
        0x1D88E6BEu, 0x0E2A7EC9u, 0x3ACDD650u, 0x296F4E27u, 0x53028762u, 0x40A01F15u, 0x7447B78Cu, 0x67E52FFBu,
        0xBF59D487u, 0xACFB4CF0u, 0x981CE469u, 0x8BBE7C1Eu, 0xF1D3B55Bu, 0xE2712D2Cu, 0xD69685B5u, 0xC5341DC2u,
        0x224D173Fu, 0x31EF8F48u, 0x050827D1u, 0x16AABFA6u, 0x6CC776E3u, 0x7F65EE94u, 0x4B82460Du, 0x5820DE7Au,
        0xFBC3FAF9u, 0xE861628Eu, 0xDC86CA17u, 0xCF245260u, 0xB5499B25u, 0xA6EB0352u, 0x920CABCBu, 0x81AE33BCu,
        0x66D73941u, 0x7575A136u, 0x419209AFu, 0x523091D8u, 0x285D589Du, 0x3BFFC0EAu, 0x0F186873u, 0x1CBAF004u,
        0xC4060B78u, 0xD7A4930Fu, 0xE3433B96u, 0xF0E1A3E1u, 0x8A8C6AA4u, 0x992EF2D3u, 0xADC95A4Au, 0xBE6BC23Du,
        0x5912C8C0u, 0x4AB050B7u, 0x7E57F82Eu, 0x6DF56059u, 0x1798A91Cu, 0x043A316Bu, 0x30DD99F2u, 0x237F0185u,
        0x844819FBu, 0x97EA818Cu, 0xA30D2915u, 0xB0AFB162u, 0xCAC27827u, 0xD960E050u, 0xED8748C9u, 0xFE25D0BEu,
        0x195CDA43u, 0x0AFE4234u, 0x3E19EAADu, 0x2DBB72DAu, 0x57D6BB9Fu, 0x447423E8u, 0x70938B71u, 0x63311306u,
        0xBB8DE87Au, 0xA82F700Du, 0x9CC8D894u, 0x8F6A40E3u, 0xF50789A6u, 0xE6A511D1u, 0xD242B948u, 0xC1E0213Fu,
        0x26992BC2u, 0x353BB3B5u, 0x01DC1B2Cu, 0x127E835Bu, 0x68134A1Eu, 0x7BB1D269u, 0x4F567AF0u, 0x5CF4E287u,
        0x04D43CFDu, 0x1776A48Au, 0x23910C13u, 0x30339464u, 0x4A5E5D21u, 0x59FCC556u, 0x6D1B6DCFu, 0x7EB9F5B8u,
        0x99C0FF45u, 0x8A626732u, 0xBE85CFABu, 0xAD2757DCu, 0xD74A9E99u, 0xC4E806EEu, 0xF00FAE77u, 0xE3AD3600u,
        0x3B11CD7Cu, 0x28B3550Bu, 0x1C54FD92u, 0x0FF665E5u, 0x759BACA0u, 0x663934D7u, 0x52DE9C4Eu, 0x417C0439u,
        0xA6050EC4u, 0xB5A796B3u, 0x81403E2Au, 0x92E2A65Du, 0xE88F6F18u, 0xFB2DF76Fu, 0xCFCA5FF6u, 0xDC68C781u,
        0x7B5FDFFFu, 0x68FD4788u, 0x5C1AEF11u, 0x4FB87766u, 0x35D5BE23u, 0x26772654u, 0x12908ECDu, 0x013216BAu,
        0xE64B1C47u, 0xF5E98430u, 0xC10E2CA9u, 0xD2ACB4DEu, 0xA8C17D9Bu, 0xBB63E5ECu, 0x8F844D75u, 0x9C26D502u,
        0x449A2E7Eu, 0x5738B609u, 0x63DF1E90u, 0x707D86E7u, 0x0A104FA2u, 0x19B2D7D5u, 0x2D557F4Cu, 0x3EF7E73Bu,
        0xD98EEDC6u, 0xCA2C75B1u, 0xFECBDD28u, 0xED69455Fu, 0x97048C1Au, 0x84A6146Du, 0xB041BCF4u, 0xA3E32483u
    },
    {
        0x00000000u, 0xA541927Eu, 0x4F6F520Du, 0xEA2EC073u, 0x9EDEA41Au, 0x3B9F3664u, 0xD1B1F617u, 0x74F06469u,
        0x38513EC5u, 0x9D10ACBBu, 0x773E6CC8u, 0xD27FFEB6u, 0xA68F9ADFu, 0x03CE08A1u, 0xE9E0C8D2u, 0x4CA15AACu,
        0x70A27D8Au, 0xD5E3EFF4u, 0x3FCD2F87u, 0x9A8CBDF9u, 0xEE7CD990u, 0x4B3D4BEEu, 0xA1138B9Du, 0x045219E3u,
        0x48F3434Fu, 0xEDB2D131u, 0x079C1142u, 0xA2DD833Cu, 0xD62DE755u, 0x736C752Bu, 0x9942B558u, 0x3C032726u,
        0xE144FB14u, 0x4405696Au, 0xAE2BA919u, 0x0B6A3B67u, 0x7F9A5F0Eu, 0xDADBCD70u, 0x30F50D03u, 0x95B49F7Du,
        0xD915C5D1u, 0x7C5457AFu, 0x967A97DCu, 0x333B05A2u, 0x47CB61CBu, 0xE28AF3B5u, 0x08A433C6u, 0xADE5A1B8u,
        0x91E6869Eu, 0x34A714E0u, 0xDE89D493u, 0x7BC846EDu, 0x0F382284u, 0xAA79B0FAu, 0x40577089u, 0xE516E2F7u,
        0xA9B7B85Bu, 0x0CF62A25u, 0xE6D8EA56u, 0x43997828u, 0x37691C41u, 0x92288E3Fu, 0x78064E4Cu, 0xDD47DC32u,
        0xC76580D9u, 0x622412A7u, 0x880AD2D4u, 0x2D4B40AAu, 0x59BB24C3u, 0xFCFAB6BDu, 0x16D476CEu, 0xB395E4B0u,
        0xFF34BE1Cu, 0x5A752C62u, 0xB05BEC11u, 0x151A7E6Fu, 0x61EA1A06u, 0xC4AB8878u, 0x2E85480Bu, 0x8BC4DA75u,
        0xB7C7FD53u, 0x12866F2Du, 0xF8A8AF5Eu, 0x5DE93D20u, 0x29195949u, 0x8C58CB37u, 0x66760B44u, 0xC337993Au,
        0x8F96C396u, 0x2AD751E8u, 0xC0F9919Bu, 0x65B803E5u, 0x1148678Cu, 0xB409F5F2u, 0x5E273581u, 0xFB66A7FFu,
        0x26217BCDu, 0x8360E9B3u, 0x694E29C0u, 0xCC0FBBBEu, 0xB8FFDFD7u, 0x1DBE4DA9u, 0xF7908DDAu, 0x52D11FA4u,
        0x1E704508u, 0xBB31D776u, 0x511F1705u, 0xF45E857Bu, 0x80AEE112u, 0x25EF736Cu, 0xCFC1B31Fu, 0x6A802161u,
        0x56830647u, 0xF3C29439u, 0x19EC544Au, 0xBCADC634u, 0xC85DA25Du, 0x6D1C3023u, 0x8732F050u, 0x2273622Eu,
        0x6ED23882u, 0xCB93AAFCu, 0x21BD6A8Fu, 0x84FCF8F1u, 0xF00C9C98u, 0x554D0EE6u, 0xBF63CE95u, 0x1A225CEBu,
        0x8B277743u, 0x2E66E53Du, 0xC448254Eu, 0x6109B730u, 0x15F9D359u, 0xB0B84127u, 0x5A968154u, 0xFFD7132Au,
        0xB3764986u, 0x1637DBF8u, 0xFC191B8Bu, 0x595889F5u, 0x2DA8ED9Cu, 0x88E97FE2u, 0x62C7BF91u, 0xC7862DEFu,
        0xFB850AC9u, 0x5EC498B7u, 0xB4EA58C4u, 0x11ABCABAu, 0x655BAED3u, 0xC01A3CADu, 0x2A34FCDEu, 0x8F756EA0u,
        0xC3D4340Cu, 0x6695A672u, 0x8CBB6601u, 0x29FAF47Fu, 0x5D0A9016u, 0xF84B0268u, 0x1265C21Bu, 0xB7245065u,
        0x6A638C57u, 0xCF221E29u, 0x250CDE5Au, 0x804D4C24u, 0xF4BD284Du, 0x51FCBA33u, 0xBBD27A40u, 0x1E93E83Eu,
        0x5232B292u, 0xF77320ECu, 0x1D5DE09Fu, 0xB81C72E1u, 0xCCEC1688u, 0x69AD84F6u, 0x83834485u, 0x26C2D6FBu,
        0x1AC1F1DDu, 0xBF8063A3u, 0x55AEA3D0u, 0xF0EF31AEu, 0x841F55C7u, 0x215EC7B9u, 0xCB7007CAu, 0x6E3195B4u,
        0x2290CF18u, 0x87D15D66u, 0x6DFF9D15u, 0xC8BE0F6Bu, 0xBC4E6B02u, 0x190FF97Cu, 0xF321390Fu, 0x5660AB71u,
        0x4C42F79Au, 0xE90365E4u, 0x032DA597u, 0xA66C37E9u, 0xD29C5380u, 0x77DDC1FEu, 0x9DF3018Du, 0x38B293F3u,
        0x7413C95Fu, 0xD1525B21u, 0x3B7C9B52u, 0x9E3D092Cu, 0xEACD6D45u, 0x4F8CFF3Bu, 0xA5A23F48u, 0x00E3AD36u,
        0x3CE08A10u, 0x99A1186Eu, 0x738FD81Du, 0xD6CE4A63u, 0xA23E2E0Au, 0x077FBC74u, 0xED517C07u, 0x4810EE79u,
        0x04B1B4D5u, 0xA1F026ABu, 0x4BDEE6D8u, 0xEE9F74A6u, 0x9A6F10CFu, 0x3F2E82B1u, 0xD50042C2u, 0x7041D0BCu,
        0xAD060C8Eu, 0x08479EF0u, 0xE2695E83u, 0x4728CCFDu, 0x33D8A894u, 0x96993AEAu, 0x7CB7FA99u, 0xD9F668E7u,
        0x9557324Bu, 0x3016A035u, 0xDA386046u, 0x7F79F238u, 0x0B899651u, 0xAEC8042Fu, 0x44E6C45Cu, 0xE1A75622u,
        0xDDA47104u, 0x78E5E37Au, 0x92CB2309u, 0x378AB177u, 0x437AD51Eu, 0xE63B4760u, 0x0C158713u, 0xA954156Du,
        0xE5F54FC1u, 0x40B4DDBFu, 0xAA9A1DCCu, 0x0FDB8FB2u, 0x7B2BEBDBu, 0xDE6A79A5u, 0x3444B9D6u, 0x91052BA8u
    },
    {
        0x00000000u, 0xDD45AAB8u, 0xBF672381u, 0x62228939u, 0x7B2231F3u, 0xA6679B4Bu, 0xC4451272u, 0x1900B8CAu,
        0xF64463E6u, 0x2B01C95Eu, 0x49234067u, 0x9466EADFu, 0x8D665215u, 0x5023F8ADu, 0x32017194u, 0xEF44DB2Cu,
        0xE964B13Du, 0x34211B85u, 0x560392BCu, 0x8B463804u, 0x924680CEu, 0x4F032A76u, 0x2D21A34Fu, 0xF06409F7u,
        0x1F20D2DBu, 0xC2657863u, 0xA047F15Au, 0x7D025BE2u, 0x6402E328u, 0xB9474990u, 0xDB65C0A9u, 0x06206A11u,
        0xD725148Bu, 0x0A60BE33u, 0x6842370Au, 0xB5079DB2u, 0xAC072578u, 0x71428FC0u, 0x136006F9u, 0xCE25AC41u,
        0x2161776Du, 0xFC24DDD5u, 0x9E0654ECu, 0x4343FE54u, 0x5A43469Eu, 0x8706EC26u, 0xE524651Fu, 0x3861CFA7u,
        0x3E41A5B6u, 0xE3040F0Eu, 0x81268637u, 0x5C632C8Fu, 0x45639445u, 0x98263EFDu, 0xFA04B7C4u, 0x27411D7Cu,
        0xC805C650u, 0x15406CE8u, 0x7762E5D1u, 0xAA274F69u, 0xB327F7A3u, 0x6E625D1Bu, 0x0C40D422u, 0xD1057E9Au,
        0xABA65FE7u, 0x76E3F55Fu, 0x14C17C66u, 0xC984D6DEu, 0xD0846E14u, 0x0DC1C4ACu, 0x6FE34D95u, 0xB2A6E72Du,
        0x5DE23C01u, 0x80A796B9u, 0xE2851F80u, 0x3FC0B538u, 0x26C00DF2u, 0xFB85A74Au, 0x99A72E73u, 0x44E284CBu,
        0x42C2EEDAu, 0x9F874462u, 0xFDA5CD5Bu, 0x20E067E3u, 0x39E0DF29u, 0xE4A57591u, 0x8687FCA8u, 0x5BC25610u,
        0xB4868D3Cu, 0x69C32784u, 0x0BE1AEBDu, 0xD6A40405u, 0xCFA4BCCFu, 0x12E11677u, 0x70C39F4Eu, 0xAD8635F6u,
        0x7C834B6Cu, 0xA1C6E1D4u, 0xC3E468EDu, 0x1EA1C255u, 0x07A17A9Fu, 0xDAE4D027u, 0xB8C6591Eu, 0x6583F3A6u,
        0x8AC7288Au, 0x57828232u, 0x35A00B0Bu, 0xE8E5A1B3u, 0xF1E51979u, 0x2CA0B3C1u, 0x4E823AF8u, 0x93C79040u,
        0x95E7FA51u, 0x48A250E9u, 0x2A80D9D0u, 0xF7C57368u, 0xEEC5CBA2u, 0x3380611Au, 0x51A2E823u, 0x8CE7429Bu,
        0x63A399B7u, 0xBEE6330Fu, 0xDCC4BA36u, 0x0181108Eu, 0x1881A844u, 0xC5C402FCu, 0xA7E68BC5u, 0x7AA3217Du,
        0x52A0C93Fu, 0x8FE56387u, 0xEDC7EABEu, 0x30824006u, 0x2982F8CCu, 0xF4C75274u, 0x96E5DB4Du, 0x4BA071F5u,
        0xA4E4AAD9u, 0x79A10061u, 0x1B838958u, 0xC6C623E0u, 0xDFC69B2Au, 0x02833192u, 0x60A1B8ABu, 0xBDE41213u,
        0xBBC47802u, 0x6681D2BAu, 0x04A35B83u, 0xD9E6F13Bu, 0xC0E649F1u, 0x1DA3E349u, 0x7F816A70u, 0xA2C4C0C8u,
        0x4D801BE4u, 0x90C5B15Cu, 0xF2E73865u, 0x2FA292DDu, 0x36A22A17u, 0xEBE780AFu, 0x89C50996u, 0x5480A32Eu,
        0x8585DDB4u, 0x58C0770Cu, 0x3AE2FE35u, 0xE7A7548Du, 0xFEA7EC47u, 0x23E246FFu, 0x41C0CFC6u, 0x9C85657Eu,
        0x73C1BE52u, 0xAE8414EAu, 0xCCA69DD3u, 0x11E3376Bu, 0x08E38FA1u, 0xD5A62519u, 0xB784AC20u, 0x6AC10698u,
        0x6CE16C89u, 0xB1A4C631u, 0xD3864F08u, 0x0EC3E5B0u, 0x17C35D7Au, 0xCA86F7C2u, 0xA8A47EFBu, 0x75E1D443u,
        0x9AA50F6Fu, 0x47E0A5D7u, 0x25C22CEEu, 0xF8878656u, 0xE1873E9Cu, 0x3CC29424u, 0x5EE01D1Du, 0x83A5B7A5u,
        0xF90696D8u, 0x24433C60u, 0x4661B559u, 0x9B241FE1u, 0x8224A72Bu, 0x5F610D93u, 0x3D4384AAu, 0xE0062E12u,
        0x0F42F53Eu, 0xD2075F86u, 0xB025D6BFu, 0x6D607C07u, 0x7460C4CDu, 0xA9256E75u, 0xCB07E74Cu, 0x16424DF4u,
        0x106227E5u, 0xCD278D5Du, 0xAF050464u, 0x7240AEDCu, 0x6B401616u, 0xB605BCAEu, 0xD4273597u, 0x09629F2Fu,
        0xE6264403u, 0x3B63EEBBu, 0x59416782u, 0x8404CD3Au, 0x9D0475F0u, 0x4041DF48u, 0x22635671u, 0xFF26FCC9u,
        0x2E238253u, 0xF36628EBu, 0x9144A1D2u, 0x4C010B6Au, 0x5501B3A0u, 0x88441918u, 0xEA669021u, 0x37233A99u,
        0xD867E1B5u, 0x05224B0Du, 0x6700C234u, 0xBA45688Cu, 0xA345D046u, 0x7E007AFEu, 0x1C22F3C7u, 0xC167597Fu,
        0xC747336Eu, 0x1A0299D6u, 0x782010EFu, 0xA565BA57u, 0xBC65029Du, 0x6120A825u, 0x0302211Cu, 0xDE478BA4u,
        0x31035088u, 0xEC46FA30u, 0x8E647309u, 0x5321D9B1u, 0x4A21617Bu, 0x9764CBC3u, 0xF54642FAu, 0x2803E842u
    },
    {
        0x00000000u, 0x38116FACu, 0x7022DF58u, 0x4833B0F4u, 0xE045BEB0u, 0xD854D11Cu, 0x906761E8u, 0xA8760E44u,
        0xC5670B91u, 0xFD76643Du, 0xB545D4C9u, 0x8D54BB65u, 0x2522B521u, 0x1D33DA8Du, 0x55006A79u, 0x6D1105D5u,
        0x8F2261D3u, 0xB7330E7Fu, 0xFF00BE8Bu, 0xC711D127u, 0x6F67DF63u, 0x5776B0CFu, 0x1F45003Bu, 0x27546F97u,
        0x4A456A42u, 0x725405EEu, 0x3A67B51Au, 0x0276DAB6u, 0xAA00D4F2u, 0x9211BB5Eu, 0xDA220BAAu, 0xE2336406u,
        0x1BA8B557u, 0x23B9DAFBu, 0x6B8A6A0Fu, 0x539B05A3u, 0xFBED0BE7u, 0xC3FC644Bu, 0x8BCFD4BFu, 0xB3DEBB13u,
        0xDECFBEC6u, 0xE6DED16Au, 0xAEED619Eu, 0x96FC0E32u, 0x3E8A0076u, 0x069B6FDAu, 0x4EA8DF2Eu, 0x76B9B082u,
        0x948AD484u, 0xAC9BBB28u, 0xE4A80BDCu, 0xDCB96470u, 0x74CF6A34u, 0x4CDE0598u, 0x04EDB56Cu, 0x3CFCDAC0u,
        0x51EDDF15u, 0x69FCB0B9u, 0x21CF004Du, 0x19DE6FE1u, 0xB1A861A5u, 0x89B90E09u, 0xC18ABEFDu, 0xF99BD151u,
        0x37516AAEu, 0x0F400502u, 0x4773B5F6u, 0x7F62DA5Au, 0xD714D41Eu, 0xEF05BBB2u, 0xA7360B46u, 0x9F2764EAu,
        0xF236613Fu, 0xCA270E93u, 0x8214BE67u, 0xBA05D1CBu, 0x1273DF8Fu, 0x2A62B023u, 0x625100D7u, 0x5A406F7Bu,
        0xB8730B7Du, 0x806264D1u, 0xC851D425u, 0xF040BB89u, 0x5836B5CDu, 0x6027DA61u, 0x28146A95u, 0x10050539u,
        0x7D1400ECu, 0x45056F40u, 0x0D36DFB4u, 0x3527B018u, 0x9D51BE5Cu, 0xA540D1F0u, 0xED736104u, 0xD5620EA8u,
        0x2CF9DFF9u, 0x14E8B055u, 0x5CDB00A1u, 0x64CA6F0Du, 0xCCBC6149u, 0xF4AD0EE5u, 0xBC9EBE11u, 0x848FD1BDu,
        0xE99ED468u, 0xD18FBBC4u, 0x99BC0B30u, 0xA1AD649Cu, 0x09DB6AD8u, 0x31CA0574u, 0x79F9B580u, 0x41E8DA2Cu,
        0xA3DBBE2Au, 0x9BCAD186u, 0xD3F96172u, 0xEBE80EDEu, 0x439E009Au, 0x7B8F6F36u, 0x33BCDFC2u, 0x0BADB06Eu,
        0x66BCB5BBu, 0x5EADDA17u, 0x169E6AE3u, 0x2E8F054Fu, 0x86F90B0Bu, 0xBEE864A7u, 0xF6DBD453u, 0xCECABBFFu,
        0x6EA2D55Cu, 0x56B3BAF0u, 0x1E800A04u, 0x269165A8u, 0x8EE76BECu, 0xB6F60440u, 0xFEC5B4B4u, 0xC6D4DB18u,
        0xABC5DECDu, 0x93D4B161u, 0xDBE70195u, 0xE3F66E39u, 0x4B80607Du, 0x73910FD1u, 0x3BA2BF25u, 0x03B3D089u,
        0xE180B48Fu, 0xD991DB23u, 0x91A26BD7u, 0xA9B3047Bu, 0x01C50A3Fu, 0x39D46593u, 0x71E7D567u, 0x49F6BACBu,
        0x24E7BF1Eu, 0x1CF6D0B2u, 0x54C56046u, 0x6CD40FEAu, 0xC4A201AEu, 0xFCB36E02u, 0xB480DEF6u, 0x8C91B15Au,
        0x750A600Bu, 0x4D1B0FA7u, 0x0528BF53u, 0x3D39D0FFu, 0x954FDEBBu, 0xAD5EB117u, 0xE56D01E3u, 0xDD7C6E4Fu,
        0xB06D6B9Au, 0x887C0436u, 0xC04FB4C2u, 0xF85EDB6Eu, 0x5028D52Au, 0x6839BA86u, 0x200A0A72u, 0x181B65DEu,
        0xFA2801D8u, 0xC2396E74u, 0x8A0ADE80u, 0xB21BB12Cu, 0x1A6DBF68u, 0x227CD0C4u, 0x6A4F6030u, 0x525E0F9Cu,
        0x3F4F0A49u, 0x075E65E5u, 0x4F6DD511u, 0x777CBABDu, 0xDF0AB4F9u, 0xE71BDB55u, 0xAF286BA1u, 0x9739040Du,
        0x59F3BFF2u, 0x61E2D05Eu, 0x29D160AAu, 0x11C00F06u, 0xB9B60142u, 0x81A76EEEu, 0xC994DE1Au, 0xF185B1B6u,
        0x9C94B463u, 0xA485DBCFu, 0xECB66B3Bu, 0xD4A70497u, 0x7CD10AD3u, 0x44C0657Fu, 0x0CF3D58Bu, 0x34E2BA27u,
        0xD6D1DE21u, 0xEEC0B18Du, 0xA6F30179u, 0x9EE26ED5u, 0x36946091u, 0x0E850F3Du, 0x46B6BFC9u, 0x7EA7D065u,
        0x13B6D5B0u, 0x2BA7BA1Cu, 0x63940AE8u, 0x5B856544u, 0xF3F36B00u, 0xCBE204ACu, 0x83D1B458u, 0xBBC0DBF4u,
        0x425B0AA5u, 0x7A4A6509u, 0x3279D5FDu, 0x0A68BA51u, 0xA21EB415u, 0x9A0FDBB9u, 0xD23C6B4Du, 0xEA2D04E1u,
        0x873C0134u, 0xBF2D6E98u, 0xF71EDE6Cu, 0xCF0FB1C0u, 0x6779BF84u, 0x5F68D028u, 0x175B60DCu, 0x2F4A0F70u,
        0xCD796B76u, 0xF56804DAu, 0xBD5BB42Eu, 0x854ADB82u, 0x2D3CD5C6u, 0x152DBA6Au, 0x5D1E0A9Eu, 0x650F6532u,
        0x081E60E7u, 0x300F0F4Bu, 0x783CBFBFu, 0x402DD013u, 0xE85BDE57u, 0xD04AB1FBu, 0x9879010Fu, 0xA0686EA3u
    },
    {
        0x00000000u, 0xEF306B19u, 0xDB8CA0C3u, 0x34BCCBDAu, 0xB2F53777u, 0x5DC55C6Eu, 0x697997B4u, 0x8649FCADu,
        0x6006181Fu, 0x8F367306u, 0xBB8AB8DCu, 0x54BAD3C5u, 0xD2F32F68u, 0x3DC34471u, 0x097F8FABu, 0xE64FE4B2u,
        0xC00C303Eu, 0x2F3C5B27u, 0x1B8090FDu, 0xF4B0FBE4u, 0x72F90749u, 0x9DC96C50u, 0xA975A78Au, 0x4645CC93u,
        0xA00A2821u, 0x4F3A4338u, 0x7B8688E2u, 0x94B6E3FBu, 0x12FF1F56u, 0xFDCF744Fu, 0xC973BF95u, 0x2643D48Cu,
        0x85F4168Du, 0x6AC47D94u, 0x5E78B64Eu, 0xB148DD57u, 0x370121FAu, 0xD8314AE3u, 0xEC8D8139u, 0x03BDEA20u,
        0xE5F20E92u, 0x0AC2658Bu, 0x3E7EAE51u, 0xD14EC548u, 0x570739E5u, 0xB83752FCu, 0x8C8B9926u, 0x63BBF23Fu,
        0x45F826B3u, 0xAAC84DAAu, 0x9E748670u, 0x7144ED69u, 0xF70D11C4u, 0x183D7ADDu, 0x2C81B107u, 0xC3B1DA1Eu,
        0x25FE3EACu, 0xCACE55B5u, 0xFE729E6Fu, 0x1142F576u, 0x970B09DBu, 0x783B62C2u, 0x4C87A918u, 0xA3B7C201u,
        0x0E045BEBu, 0xE13430F2u, 0xD588FB28u, 0x3AB89031u, 0xBCF16C9Cu, 0x53C10785u, 0x677DCC5Fu, 0x884DA746u,
        0x6E0243F4u, 0x813228EDu, 0xB58EE337u, 0x5ABE882Eu, 0xDCF77483u, 0x33C71F9Au, 0x077BD440u, 0xE84BBF59u,
        0xCE086BD5u, 0x213800CCu, 0x1584CB16u, 0xFAB4A00Fu, 0x7CFD5CA2u, 0x93CD37BBu, 0xA771FC61u, 0x48419778u,
        0xAE0E73CAu, 0x413E18D3u, 0x7582D309u, 0x9AB2B810u, 0x1CFB44BDu, 0xF3CB2FA4u, 0xC777E47Eu, 0x28478F67u,
        0x8BF04D66u, 0x64C0267Fu, 0x507CEDA5u, 0xBF4C86BCu, 0x39057A11u, 0xD6351108u, 0xE289DAD2u, 0x0DB9B1CBu,
        0xEBF65579u, 0x04C63E60u, 0x307AF5BAu, 0xDF4A9EA3u, 0x5903620Eu, 0xB6330917u, 0x828FC2CDu, 0x6DBFA9D4u,
        0x4BFC7D58u, 0xA4CC1641u, 0x9070DD9Bu, 0x7F40B682u, 0xF9094A2Fu, 0x16392136u, 0x2285EAECu, 0xCDB581F5u,
        0x2BFA6547u, 0xC4CA0E5Eu, 0xF076C584u, 0x1F46AE9Du, 0x990F5230u, 0x763F3929u, 0x4283F2F3u, 0xADB399EAu,
        0x1C08B7D6u, 0xF338DCCFu, 0xC7841715u, 0x28B47C0Cu, 0xAEFD80A1u, 0x41CDEBB8u, 0x75712062u, 0x9A414B7Bu,
        0x7C0EAFC9u, 0x933EC4D0u, 0xA7820F0Au, 0x48B26413u, 0xCEFB98BEu, 0x21CBF3A7u, 0x1577387Du, 0xFA475364u,
        0xDC0487E8u, 0x3334ECF1u, 0x0788272Bu, 0xE8B84C32u, 0x6EF1B09Fu, 0x81C1DB86u, 0xB57D105Cu, 0x5A4D7B45u,
        0xBC029FF7u, 0x5332F4EEu, 0x678E3F34u, 0x88BE542Du, 0x0EF7A880u, 0xE1C7C399u, 0xD57B0843u, 0x3A4B635Au,
        0x99FCA15Bu, 0x76CCCA42u, 0x42700198u, 0xAD406A81u, 0x2B09962Cu, 0xC439FD35u, 0xF08536EFu, 0x1FB55DF6u,
        0xF9FAB944u, 0x16CAD25Du, 0x22761987u, 0xCD46729Eu, 0x4B0F8E33u, 0xA43FE52Au, 0x90832EF0u, 0x7FB345E9u,
        0x59F09165u, 0xB6C0FA7Cu, 0x827C31A6u, 0x6D4C5ABFu, 0xEB05A612u, 0x0435CD0Bu, 0x308906D1u, 0xDFB96DC8u,
        0x39F6897Au, 0xD6C6E263u, 0xE27A29B9u, 0x0D4A42A0u, 0x8B03BE0Du, 0x6433D514u, 0x508F1ECEu, 0xBFBF75D7u,
        0x120CEC3Du, 0xFD3C8724u, 0xC9804CFEu, 0x26B027E7u, 0xA0F9DB4Au, 0x4FC9B053u, 0x7B757B89u, 0x94451090u,
        0x720AF422u, 0x9D3A9F3Bu, 0xA98654E1u, 0x46B63FF8u, 0xC0FFC355u, 0x2FCFA84Cu, 0x1B736396u, 0xF443088Fu,
        0xD200DC03u, 0x3D30B71Au, 0x098C7CC0u, 0xE6BC17D9u, 0x60F5EB74u, 0x8FC5806Du, 0xBB794BB7u, 0x544920AEu,
        0xB206C41Cu, 0x5D36AF05u, 0x698A64DFu, 0x86BA0FC6u, 0x00F3F36Bu, 0xEFC39872u, 0xDB7F53A8u, 0x344F38B1u,
        0x97F8FAB0u, 0x78C891A9u, 0x4C745A73u, 0xA344316Au, 0x250DCDC7u, 0xCA3DA6DEu, 0xFE816D04u, 0x11B1061Du,
        0xF7FEE2AFu, 0x18CE89B6u, 0x2C72426Cu, 0xC3422975u, 0x450BD5D8u, 0xAA3BBEC1u, 0x9E87751Bu, 0x71B71E02u,
        0x57F4CA8Eu, 0xB8C4A197u, 0x8C786A4Du, 0x63480154u, 0xE501FDF9u, 0x0A3196E0u, 0x3E8D5D3Au, 0xD1BD3623u,
        0x37F2D291u, 0xD8C2B988u, 0xEC7E7252u, 0x034E194Bu, 0x8507E5E6u, 0x6A378EFFu, 0x5E8B4525u, 0xB1BB2E3Cu
    },
    {
        0x00000000u, 0x68032CC8u, 0xD0065990u, 0xB8057558u, 0xA5E0C5D1u, 0xCDE3E919u, 0x75E69C41u, 0x1DE5B089u,
        0x4E2DFD53u, 0x262ED19Bu, 0x9E2BA4C3u, 0xF628880Bu, 0xEBCD3882u, 0x83CE144Au, 0x3BCB6112u, 0x53C84DDAu,
        0x9C5BFAA6u, 0xF458D66Eu, 0x4C5DA336u, 0x245E8FFEu, 0x39BB3F77u, 0x51B813BFu, 0xE9BD66E7u, 0x81BE4A2Fu,
        0xD27607F5u, 0xBA752B3Du, 0x02705E65u, 0x6A7372ADu, 0x7796C224u, 0x1F95EEECu, 0xA7909BB4u, 0xCF93B77Cu,
        0x3D5B83BDu, 0x5558AF75u, 0xED5DDA2Du, 0x855EF6E5u, 0x98BB466Cu, 0xF0B86AA4u, 0x48BD1FFCu, 0x20BE3334u,
        0x73767EEEu, 0x1B755226u, 0xA370277Eu, 0xCB730BB6u, 0xD696BB3Fu, 0xBE9597F7u, 0x0690E2AFu, 0x6E93CE67u,
        0xA100791Bu, 0xC90355D3u, 0x7106208Bu, 0x19050C43u, 0x04E0BCCAu, 0x6CE39002u, 0xD4E6E55Au, 0xBCE5C992u,
        0xEF2D8448u, 0x872EA880u, 0x3F2BDDD8u, 0x5728F110u, 0x4ACD4199u, 0x22CE6D51u, 0x9ACB1809u, 0xF2C834C1u,
        0x7AB7077Au, 0x12B42BB2u, 0xAAB15EEAu, 0xC2B27222u, 0xDF57C2ABu, 0xB754EE63u, 0x0F519B3Bu, 0x6752B7F3u,
        0x349AFA29u, 0x5C99D6E1u, 0xE49CA3B9u, 0x8C9F8F71u, 0x917A3FF8u, 0xF9791330u, 0x417C6668u, 0x297F4AA0u,
        0xE6ECFDDCu, 0x8EEFD114u, 0x36EAA44Cu, 0x5EE98884u, 0x430C380Du, 0x2B0F14C5u, 0x930A619Du, 0xFB094D55u,
        0xA8C1008Fu, 0xC0C22C47u, 0x78C7591Fu, 0x10C475D7u, 0x0D21C55Eu, 0x6522E996u, 0xDD279CCEu, 0xB524B006u,
        0x47EC84C7u, 0x2FEFA80Fu, 0x97EADD57u, 0xFFE9F19Fu, 0xE20C4116u, 0x8A0F6DDEu, 0x320A1886u, 0x5A09344Eu,
        0x09C17994u, 0x61C2555Cu, 0xD9C72004u, 0xB1C40CCCu, 0xAC21BC45u, 0xC422908Du, 0x7C27E5D5u, 0x1424C91Du,
        0xDBB77E61u, 0xB3B452A9u, 0x0BB127F1u, 0x63B20B39u, 0x7E57BBB0u, 0x16549778u, 0xAE51E220u, 0xC652CEE8u,
        0x959A8332u, 0xFD99AFFAu, 0x459CDAA2u, 0x2D9FF66Au, 0x307A46E3u, 0x58796A2Bu, 0xE07C1F73u, 0x887F33BBu,
        0xF56E0EF4u, 0x9D6D223Cu, 0x25685764u, 0x4D6B7BACu, 0x508ECB25u, 0x388DE7EDu, 0x808892B5u, 0xE88BBE7Du,
        0xBB43F3A7u, 0xD340DF6Fu, 0x6B45AA37u, 0x034686FFu, 0x1EA33676u, 0x76A01ABEu, 0xCEA56FE6u, 0xA6A6432Eu,
        0x6935F452u, 0x0136D89Au, 0xB933ADC2u, 0xD130810Au, 0xCCD53183u, 0xA4D61D4Bu, 0x1CD36813u, 0x74D044DBu,
        0x27180901u, 0x4F1B25C9u, 0xF71E5091u, 0x9F1D7C59u, 0x82F8CCD0u, 0xEAFBE018u, 0x52FE9540u, 0x3AFDB988u,
        0xC8358D49u, 0xA036A181u, 0x1833D4D9u, 0x7030F811u, 0x6DD54898u, 0x05D66450u, 0xBDD31108u, 0xD5D03DC0u,
        0x8618701Au, 0xEE1B5CD2u, 0x561E298Au, 0x3E1D0542u, 0x23F8B5CBu, 0x4BFB9903u, 0xF3FEEC5Bu, 0x9BFDC093u,
        0x546E77EFu, 0x3C6D5B27u, 0x84682E7Fu, 0xEC6B02B7u, 0xF18EB23Eu, 0x998D9EF6u, 0x2188EBAEu, 0x498BC766u,
        0x1A438ABCu, 0x7240A674u, 0xCA45D32Cu, 0xA246FFE4u, 0xBFA34F6Du, 0xD7A063A5u, 0x6FA516FDu, 0x07A63A35u,
        0x8FD9098Eu, 0xE7DA2546u, 0x5FDF501Eu, 0x37DC7CD6u, 0x2A39CC5Fu, 0x423AE097u, 0xFA3F95CFu, 0x923CB907u,
        0xC1F4F4DDu, 0xA9F7D815u, 0x11F2AD4Du, 0x79F18185u, 0x6414310Cu, 0x0C171DC4u, 0xB412689Cu, 0xDC114454u,
        0x1382F328u, 0x7B81DFE0u, 0xC384AAB8u, 0xAB878670u, 0xB66236F9u, 0xDE611A31u, 0x66646F69u, 0x0E6743A1u,
        0x5DAF0E7Bu, 0x35AC22B3u, 0x8DA957EBu, 0xE5AA7B23u, 0xF84FCBAAu, 0x904CE762u, 0x2849923Au, 0x404ABEF2u,
        0xB2828A33u, 0xDA81A6FBu, 0x6284D3A3u, 0x0A87FF6Bu, 0x17624FE2u, 0x7F61632Au, 0xC7641672u, 0xAF673ABAu,
        0xFCAF7760u, 0x94AC5BA8u, 0x2CA92EF0u, 0x44AA0238u, 0x594FB2B1u, 0x314C9E79u, 0x8949EB21u, 0xE14AC7E9u,
        0x2ED97095u, 0x46DA5C5Du, 0xFEDF2905u, 0x96DC05CDu, 0x8B39B544u, 0xE33A998Cu, 0x5B3FECD4u, 0x333CC01Cu,
        0x60F48DC6u, 0x08F7A10Eu, 0xB0F2D456u, 0xD8F1F89Eu, 0xC5144817u, 0xAD1764DFu, 0x15121187u, 0x7D113D4Fu
    },
    {
        0x00000000u, 0x493C7D27u, 0x9278FA4Eu, 0xDB448769u, 0x211D826Du, 0x6821FF4Au, 0xB3657823u, 0xFA590504u,
        0x423B04DAu, 0x0B0779FDu, 0xD043FE94u, 0x997F83B3u, 0x632686B7u, 0x2A1AFB90u, 0xF15E7CF9u, 0xB86201DEu,
        0x847609B4u, 0xCD4A7493u, 0x160EF3FAu, 0x5F328EDDu, 0xA56B8BD9u, 0xEC57F6FEu, 0x37137197u, 0x7E2F0CB0u,
        0xC64D0D6Eu, 0x8F717049u, 0x5435F720u, 0x1D098A07u, 0xE7508F03u, 0xAE6CF224u, 0x7528754Du, 0x3C14086Au,
        0x0D006599u, 0x443C18BEu, 0x9F789FD7u, 0xD644E2F0u, 0x2C1DE7F4u, 0x65219AD3u, 0xBE651DBAu, 0xF759609Du,
        0x4F3B6143u, 0x06071C64u, 0xDD439B0Du, 0x947FE62Au, 0x6E26E32Eu, 0x271A9E09u, 0xFC5E1960u, 0xB5626447u,
        0x89766C2Du, 0xC04A110Au, 0x1B0E9663u, 0x5232EB44u, 0xA86BEE40u, 0xE1579367u, 0x3A13140Eu, 0x732F6929u,
        0xCB4D68F7u, 0x827115D0u, 0x593592B9u, 0x1009EF9Eu, 0xEA50EA9Au, 0xA36C97BDu, 0x782810D4u, 0x31146DF3u,
        0x1A00CB32u, 0x533CB615u, 0x8878317Cu, 0xC1444C5Bu, 0x3B1D495Fu, 0x72213478u, 0xA965B311u, 0xE059CE36u,
        0x583BCFE8u, 0x1107B2CFu, 0xCA4335A6u, 0x837F4881u, 0x79264D85u, 0x301A30A2u, 0xEB5EB7CBu, 0xA262CAECu,
        0x9E76C286u, 0xD74ABFA1u, 0x0C0E38C8u, 0x453245EFu, 0xBF6B40EBu, 0xF6573DCCu, 0x2D13BAA5u, 0x642FC782u,
        0xDC4DC65Cu, 0x9571BB7Bu, 0x4E353C12u, 0x07094135u, 0xFD504431u, 0xB46C3916u, 0x6F28BE7Fu, 0x2614C358u,
        0x1700AEABu, 0x5E3CD38Cu, 0x857854E5u, 0xCC4429C2u, 0x361D2CC6u, 0x7F2151E1u, 0xA465D688u, 0xED59ABAFu,
        0x553BAA71u, 0x1C07D756u, 0xC743503Fu, 0x8E7F2D18u, 0x7426281Cu, 0x3D1A553Bu, 0xE65ED252u, 0xAF62AF75u,
        0x9376A71Fu, 0xDA4ADA38u, 0x010E5D51u, 0x48322076u, 0xB26B2572u, 0xFB575855u, 0x2013DF3Cu, 0x692FA21Bu,
        0xD14DA3C5u, 0x9871DEE2u, 0x4335598Bu, 0x0A0924ACu, 0xF05021A8u, 0xB96C5C8Fu, 0x6228DBE6u, 0x2B14A6C1u,
        0x34019664u, 0x7D3DEB43u, 0xA6796C2Au, 0xEF45110Du, 0x151C1409u, 0x5C20692Eu, 0x8764EE47u, 0xCE589360u,
        0x763A92BEu, 0x3F06EF99u, 0xE44268F0u, 0xAD7E15D7u, 0x572710D3u, 0x1E1B6DF4u, 0xC55FEA9Du, 0x8C6397BAu,
        0xB0779FD0u, 0xF94BE2F7u, 0x220F659Eu, 0x6B3318B9u, 0x916A1DBDu, 0xD856609Au, 0x0312E7F3u, 0x4A2E9AD4u,
        0xF24C9B0Au, 0xBB70E62Du, 0x60346144u, 0x29081C63u, 0xD3511967u, 0x9A6D6440u, 0x4129E329u, 0x08159E0Eu,
        0x3901F3FDu, 0x703D8EDAu, 0xAB7909B3u, 0xE2457494u, 0x181C7190u, 0x51200CB7u, 0x8A648BDEu, 0xC358F6F9u,
        0x7B3AF727u, 0x32068A00u, 0xE9420D69u, 0xA07E704Eu, 0x5A27754Au, 0x131B086Du, 0xC85F8F04u, 0x8163F223u,
        0xBD77FA49u, 0xF44B876Eu, 0x2F0F0007u, 0x66337D20u, 0x9C6A7824u, 0xD5560503u, 0x0E12826Au, 0x472EFF4Du,
        0xFF4CFE93u, 0xB67083B4u, 0x6D3404DDu, 0x240879FAu, 0xDE517CFEu, 0x976D01D9u, 0x4C2986B0u, 0x0515FB97u,
        0x2E015D56u, 0x673D2071u, 0xBC79A718u, 0xF545DA3Fu, 0x0F1CDF3Bu, 0x4620A21Cu, 0x9D642575u, 0xD4585852u,
        0x6C3A598Cu, 0x250624ABu, 0xFE42A3C2u, 0xB77EDEE5u, 0x4D27DBE1u, 0x041BA6C6u, 0xDF5F21AFu, 0x96635C88u,
        0xAA7754E2u, 0xE34B29C5u, 0x380FAEACu, 0x7133D38Bu, 0x8B6AD68Fu, 0xC256ABA8u, 0x19122CC1u, 0x502E51E6u,
        0xE84C5038u, 0xA1702D1Fu, 0x7A34AA76u, 0x3308D751u, 0xC951D255u, 0x806DAF72u, 0x5B29281Bu, 0x1215553Cu,
        0x230138CFu, 0x6A3D45E8u, 0xB179C281u, 0xF845BFA6u, 0x021CBAA2u, 0x4B20C785u, 0x906440ECu, 0xD9583DCBu,
        0x613A3C15u, 0x28064132u, 0xF342C65Bu, 0xBA7EBB7Cu, 0x4027BE78u, 0x091BC35Fu, 0xD25F4436u, 0x9B633911u,
        0xA777317Bu, 0xEE4B4C5Cu, 0x350FCB35u, 0x7C33B612u, 0x866AB316u, 0xCF56CE31u, 0x14124958u, 0x5D2E347Fu,
        0xE54C35A1u, 0xAC704886u, 0x7734CFEFu, 0x3E08B2C8u, 0xC451B7CCu, 0x8D6DCAEBu, 0x56294D82u, 0x1F1530A5u
    }
};
#endif

#if defined(KIRA_REG_STATIC_SSE42) || defined(KIRA_REG_RUNTIME_SSE42)
/*
 * Contract: reg_crc32c_update_sse42
 *   requires:   p != NULL when len > 0; CPU supports SSE4.2.
 *   ensures:    returns updated Castagnoli CRC32C using hardware _mm_crc32_*.
 *   terminates: linear scan of len bytes.
 *   effects:    none (pure).
 */
#if defined(KIRA_REG_RUNTIME_SSE42)
__attribute__((target("sse4.2")))
#endif
static uint32_t reg_crc32c_update_sse42(uint32_t crc, const uint8_t *p, size_t len) {
#if defined(__x86_64__) || defined(_M_X64)
    uint64_t acc = (uint64_t)crc;
    while (len >= 8u) {
        uint64_t w = 0u;
        memcpy(&w, p, 8u);
        acc = _mm_crc32_u64(acc, w);
        p += 8u;
        len -= 8u;
    }
    crc = (uint32_t)acc;
#else
    while (len >= 4u) {
        uint32_t w = 0u;
        memcpy(&w, p, 4u);
        crc = _mm_crc32_u32(crc, w);
        p += 4u;
        len -= 4u;
    }
#endif
    while (len > 0u) {
        crc = _mm_crc32_u8(crc, *p);
        p++;
        len--;
    }
    return crc;
}
#endif

/*
 * Contract: reg_crc32c_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns updated Castagnoli CRC32C via SSE4.2 (static or CPUID-gated)
 *               with Slicing-by-8 fallback (zero .bss).
 *   terminates: linear scan of len bytes.
 *   effects:    none (pure).
 */
static uint32_t reg_crc32c_update(uint32_t crc, const void *data, size_t len) {
    if (!data || len == 0u) {
        return crc;
    }
    const uint8_t *p = (const uint8_t *)data;
#if defined(KIRA_REG_STATIC_SSE42)
    return reg_crc32c_update_sse42(crc, p, len);
#else
#if defined(KIRA_REG_RUNTIME_SSE42)
    if (__builtin_cpu_supports("sse4.2")) {
        return reg_crc32c_update_sse42(crc, p, len);
    }
#endif
    while (len >= 8u) {
        uint32_t lo = ((uint32_t)p[0]       | ((uint32_t)p[1] << 8) |
                       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24)) ^ crc;
        uint32_t hi = ((uint32_t)p[4]       | ((uint32_t)p[5] << 8) |
                       ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24));
        crc = reg_crc32c_tab[7][lo & 0xFFu] ^
              reg_crc32c_tab[6][(lo >> 8) & 0xFFu] ^
              reg_crc32c_tab[5][(lo >> 16) & 0xFFu] ^
              reg_crc32c_tab[4][(lo >> 24) & 0xFFu] ^
              reg_crc32c_tab[3][hi & 0xFFu] ^
              reg_crc32c_tab[2][(hi >> 8) & 0xFFu] ^
              reg_crc32c_tab[1][(hi >> 16) & 0xFFu] ^
              reg_crc32c_tab[0][(hi >> 24) & 0xFFu];
        p += 8u;
        len -= 8u;
    }
    while (len > 0u) {
        crc = (crc >> 8) ^ reg_crc32c_tab[0][(crc ^ *p) & 0xFFu];
        p++;
        len--;
    }
    return crc;
#endif
}

/*
 * Contract: kira_hive_crc32c
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns Castagnoli CRC32C of data[0..len), or 0 if data == NULL or len == 0.
 *   terminates: linear scan of len bytes.
 *   effects:    pure; no state mutation.
 */
uint32_t kira_hive_crc32c(const void *data, size_t len) {
    if (!data || len == 0u) {
        return 0u;
    }
    return ~reg_crc32c_update(0xFFFFFFFFu, data, len);
}

/*
 * Contract: reg_read_le16
 *   requires:   p != NULL with >= 2 readable bytes.
 *   ensures:    returns little-endian 16-bit unsigned integer.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint16_t reg_read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/*
 * Contract: reg_read_le32
 *   requires:   p != NULL with >= 4 readable bytes.
 *   ensures:    returns little-endian 32-bit unsigned integer.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t reg_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * Contract: reg_rotl32
 *   requires:   0 < r < 32.
 *   ensures:    returns 32-bit left rotation of x by r bits.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t reg_rotl32(uint32_t x, uint32_t r) {
    return (x << r) | (x >> (32u - r));
}

/*
 * Contract: kira_hive_fnv1a_32
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 32-bit FNV-1a hash of data[0..len) (offset basis if empty).
 *   terminates: linear scan of len bytes.
 *   effects:    none (pure).
 */
uint32_t kira_hive_fnv1a_32(const void *data, size_t len) {
    uint32_t h = 2166136261u;
    if (!data || len == 0u) {
        return h;
    }
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return h;
}

/*
 * Contract: kira_hive_xxh32
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 32-bit XXH32 hash of data[0..len) with seed.
 *   terminates: linear scan of len bytes.
 *   effects:    none (pure).
 */
uint32_t kira_hive_xxh32(const void *data, size_t len, uint32_t seed) {
    const uint32_t P1 = 0x9E3779B1u;
    const uint32_t P2 = 0x85EBCA77u;
    const uint32_t P3 = 0xC2B2AE3Du;
    const uint32_t P4 = 0x27D4EB2Fu;
    const uint32_t P5 = 0x165667B1u;

    const uint8_t *p = (const uint8_t *)data;
    uint32_t h32;

    if (data && len >= 16u) {
        const uint8_t *end = p + len;
        const uint8_t *limit = end - 16u;
        uint32_t v1 = seed + P1 + P2;
        uint32_t v2 = seed + P2;
        uint32_t v3 = seed;
        uint32_t v4 = seed - P1;

        do {
            v1 = reg_rotl32(v1 + reg_read_le32(p) * P2, 13u) * P1;
            p += 4u;
            v2 = reg_rotl32(v2 + reg_read_le32(p) * P2, 13u) * P1;
            p += 4u;
            v3 = reg_rotl32(v3 + reg_read_le32(p) * P2, 13u) * P1;
            p += 4u;
            v4 = reg_rotl32(v4 + reg_read_le32(p) * P2, 13u) * P1;
            p += 4u;
        } while (p <= limit);

        h32 = reg_rotl32(v1, 1u) + reg_rotl32(v2, 7u) +
              reg_rotl32(v3, 12u) + reg_rotl32(v4, 18u);
    } else {
        h32 = seed + P5;
    }

    h32 += (uint32_t)len;

    if (p) {
        size_t rem = (size_t)((const uint8_t *)data + len - p);
        while (rem >= 4u) {
            h32 += reg_read_le32(p) * P3;
            h32 = reg_rotl32(h32, 17u) * P4;
            p += 4u;
            rem -= 4u;
        }
        while (rem > 0u) {
            h32 += (uint32_t)(*p) * P5;
            h32 = reg_rotl32(h32, 11u) * P1;
            p++;
            rem--;
        }
    }

    h32 ^= h32 >> 15;
    h32 *= P2;
    h32 ^= h32 >> 13;
    h32 *= P3;
    h32 ^= h32 >> 16;
    return h32;
}

/* =========================================================================
 * Legacy Sealed KV Hive (v1 Compatibility)
 * ========================================================================= */

/*
 * Contract: reg_hive_compute_crc
 *   requires:   hive != NULL && super != NULL; cell_count <= KIRA_HIVE_MAX_CELLS;
 *               used_bytes <= KIRA_HIVE_ARENA_BYTES.
 *   ensures:    computes Castagnoli CRC32C over superblock prefix, cell_count,
 *               active cells, and used arena bytes.
 *   terminates: O(cell_count + used_bytes).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_compute_crc(const kira_hive_kv_t *hive,
                                     const kira_hive_super_t *super,
                                     uint32_t cell_count,
                                     uint32_t used_bytes) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, super, offsetof(kira_hive_super_t, crc32c));
    crc = reg_crc32c_update(crc, &cell_count, sizeof(cell_count));
    if (cell_count > 0u) {
        crc = reg_crc32c_update(crc, hive->cells,
                                (size_t)cell_count * sizeof(kira_hive_cell_t));
    }
    if (used_bytes > 0u) {
        crc = reg_crc32c_update(crc, hive->arena, (size_t)used_bytes);
    }
    return ~crc;
}

/*
 * Contract: kira_hive_init
 *   requires:   hive != NULL (no-op if NULL).
 *   ensures:    initializes legacy sealed KV hive and seals superblock 0 with CRC32C.
 *   terminates: O(1).
 *   effects:    mutates *hive; issues hugepage advisory.
 */
void kira_hive_init(kira_hive_kv_t *hive) {
    if (!hive) {
        return;
    }
    memset(hive, 0, sizeof(*hive));
    (void)kira_huge_advise_region((void *)hive->arena, sizeof(hive->arena));
    hive->super[0].epoch = 1u;
    hive->super[0].used_bytes = 0u;
    hive->super[0].crc32c = reg_hive_compute_crc(hive, &hive->super[0], 0u, 0u);
}

/*
 * Contract: kira_hive_write_cell
 *   requires:   hive != NULL && val != NULL && key_hash != 0 && 0 < val_len <= KIRA_HIVE_ARENA_BYTES.
 *   ensures:    verifies active superblock CRC32C, appends cell, and flips sealed superblock.
 *   terminates: O(cell_count + used_bytes).
 *   effects:    mutates *hive.
 */
int kira_hive_write_cell(kira_hive_kv_t *hive, uint32_t key_hash, const void *val, uint32_t val_len) {
    if (!hive || !val || key_hash == 0u || val_len == 0u || val_len > KIRA_HIVE_ARENA_BYTES) {
        return KIRA_REG_ERR_ARGS;
    }
    if (hive->active_super > 1u || hive->cell_count > KIRA_HIVE_MAX_CELLS) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    const kira_hive_super_t *cur = &hive->super[hive->active_super];
    uint32_t used = cur->used_bytes;
    if (used > KIRA_HIVE_ARENA_BYTES || cur->epoch == UINT64_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (cur->crc32c != reg_hive_compute_crc(hive, cur, hive->cell_count, used)) {
        return KIRA_REG_ERR_IO;
    }
    if (val_len > KIRA_HIVE_ARENA_BYTES - used || hive->cell_count >= KIRA_HIVE_MAX_CELLS) {
        return KIRA_REG_ERR_NOMEM;
    }

    uint32_t idx = hive->cell_count++;
    kira_hive_cell_t *cell = &hive->cells[idx];
    cell->serial += 1u;
    memcpy(hive->arena + used, val, val_len);
    cell->offset = used;
    cell->len = val_len;
    cell->key_hash = key_hash;
    cell->serial += 1u;

    uint32_t next_slot = (hive->active_super ^ 1u) & 1u;
    uint32_t next_used = used + val_len;
    hive->super[next_slot].epoch = cur->epoch + 1u;
    hive->super[next_slot].used_bytes = next_used;
    hive->super[next_slot].crc32c = reg_hive_compute_crc(
        hive, &hive->super[next_slot], hive->cell_count, next_used);
    hive->active_super = next_slot;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_read_serial
 *   requires:   hive != NULL && out_buf != NULL && out_len != NULL && key_hash != 0.
 *   ensures:    verifies superblock CRC32C, checks bounds, and copies latest matching cell into out_buf.
 *   terminates: O(cell_count + used_bytes).
 *   effects:    writes *out_buf and *out_len on success.
 */
int kira_hive_read_serial(const kira_hive_kv_t *hive, uint32_t key_hash, void *out_buf, uint32_t cap, uint32_t *out_len) {
    if (!hive || !out_buf || !out_len || key_hash == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (hive->active_super > 1u || hive->cell_count > KIRA_HIVE_MAX_CELLS) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    const kira_hive_super_t *cur = &hive->super[hive->active_super];
    if (cur->used_bytes > KIRA_HIVE_ARENA_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (cur->crc32c != reg_hive_compute_crc(hive, cur, hive->cell_count, cur->used_bytes)) {
        return KIRA_REG_ERR_IO;
    }
    for (uint32_t i = hive->cell_count; i > 0u; --i) {
        const kira_hive_cell_t *c = &hive->cells[i - 1u];
        if (c->key_hash == key_hash) {
            if ((c->serial & 1u) != 0u) {
                return KIRA_REG_ERR_IO;
            }
            if (c->offset > cur->used_bytes ||
                c->len > cur->used_bytes - c->offset ||
                c->len > cap) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            memcpy(out_buf, hive->arena + c->offset, c->len);
            *out_len = c->len;
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

/*
 * Contract: kira_sealed_hive_selftest
 *   requires:   none.
 *   ensures:    exercises sealed KV hive v1 write, read, and tamper rejection; returns 0 on pass.
 *   terminates: bounded selftest.
 *   effects:    allocates/frees kira_hive_kv_t via kira_huge_alloc/kira_huge_free (< 64 KiB stack).
 */
int kira_sealed_hive_selftest(void) {
    kira_huge_buf_t hive_buf;
    if (!kira_huge_alloc(sizeof(kira_hive_kv_t), true, &hive_buf)) {
        return -10;
    }
    kira_hive_kv_t *hive = (kira_hive_kv_t *)hive_buf.ptr;
    if (hive_buf.mapped_len > 0U) {
        (void)kira_huge_advise_region((void *)hive->arena, sizeof(hive->arena));
        hive->super[0].epoch = 1u;
        hive->super[0].used_bytes = 0u;
        hive->super[0].crc32c = reg_hive_compute_crc(hive, &hive->super[0], 0u, 0u);
    } else {
        kira_hive_init(hive);
    }
    const char msg[] = "KiraHiveOK";
    char out[32];
    uint32_t out_len = 0u;
    int rc = 0;
    if (kira_hive_write_cell(hive, 0xABCD1234u, msg, (uint32_t)sizeof(msg)) != KIRA_REG_OK) {
        rc = -1;
        goto cleanup;
    }
    if (kira_hive_read_serial(hive, 0xABCD1234u, out, (uint32_t)sizeof(out), &out_len) != KIRA_REG_OK ||
        out_len != (uint32_t)sizeof(msg) || memcmp(out, msg, sizeof(msg)) != 0) {
        rc = -2;
        goto cleanup;
    }
    uint32_t check = reg_hive_compute_crc(
        hive, &hive->super[hive->active_super],
        hive->cell_count, hive->super[hive->active_super].used_bytes);
    if (check != hive->super[hive->active_super].crc32c) {
        rc = -3;
        goto cleanup;
    }
    hive->arena[0] ^= 0x5Au;
    if (kira_hive_read_serial(hive, 0xABCD1234u, out, (uint32_t)sizeof(out), &out_len) != KIRA_REG_ERR_IO) {
        rc = -4;
        goto cleanup;
    }
    hive->arena[0] ^= 0x5Au;
    hive->cells[0].len ^= 0x1u;
    if (kira_hive_read_serial(hive, 0xABCD1234u, out, (uint32_t)sizeof(out), &out_len) != KIRA_REG_ERR_IO) {
        rc = -5;
        goto cleanup;
    }
    hive->cells[0].len ^= 0x1u;
cleanup:
    kira_huge_free(&hive_buf);
    return rc;
}

/* =========================================================================
 * Layer-3 HugePage Bin Cache Hive (kira_hive_v2_t)
 * ========================================================================= */

_Static_assert(sizeof(kira_hive_v2_t) <= 128u, "kira_hive_v2_t handle must stay <= 128 B");
_Static_assert(sizeof(kira_hive_bin_hdr_t) == 32u, "kira_hive_bin_hdr_t must be 32 B");
_Static_assert(sizeof(kira_hive_cell_v2_t) == 32u, "kira_hive_cell_v2_t must be 32 B");

/*
 * Contract: reg_align_up8_u32
 *   requires:   n <= UINT32_MAX - 7u.
 *   ensures:    returns smallest multiple of 8 >= n.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t reg_align_up8_u32(uint32_t n) {
    return (n + 7u) & ~7u;
}

/*
 * Contract: reg_hive_v2_key_fnv1a
 *   requires:   key != NULL when key_len > 0.
 *   ensures:    returns non-zero 32-bit FNV-1a hash (remaps 0 to 1).
 *   terminates: O(key_len).
 *   effects:    none (pure).
 */
static inline uint32_t reg_hive_v2_key_fnv1a(const void *key, size_t key_len) {
    uint32_t h = kira_hive_fnv1a_32(key, key_len);
    return (h == 0u) ? 1u : h;
}

#define KIRA_NT_REGF_MAGIC       0x66676572u /* "regf" LE */
#define KIRA_NT_HBIN_MAGIC       0x6E696268u /* "hbin" LE */
#define KIRA_NT_HIVE_BLOCK_BYTES 4096u
#define KIRA_NT_HBIN_HDR_BYTES   32u

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/*
 * Contract: reg_cpu_has_avx2
 *   requires:   true.
 *   ensures:    returns true iff target compiles with AVX2 or runtime CPUID/XGETBV
 *               reports AVX2 support.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static bool reg_cpu_has_avx2(void) {
#if defined(__AVX2__)
    return true;
#else
    return __builtin_cpu_supports("avx2") != 0;
#endif
}

/*
 * Contract: reg_nt_hive_dot32_avx2
 *   requires:   CPUID/XGETBV verified AVX2; feat and weights may be NULL (fail-closed).
 *   ensures:    returns INT32_MAX if feat == NULL || weights == NULL; otherwise returns
 *               0-float INT8xINT8 saturated dot product matching
 *               _mm256_maddubs_epi16 + _mm256_madd_epi16 semantics (sum bounded in [-524288, 524272]).
 *   terminates: constant time.
 *   effects:    none (pure).
 */
__attribute__((target("avx2")))
static int32_t reg_nt_hive_dot32_avx2(const uint8_t feat[32], const int8_t weights[32]) {
    if (!feat || !weights) {
        return INT32_MAX;
    }
    __m256i vf = _mm256_loadu_si256((const __m256i *)(const void *)feat);
    __m256i vw = _mm256_loadu_si256((const __m256i *)(const void *)weights);
    __m256i prod16 = _mm256_maddubs_epi16(vf, vw);
    __m256i ones16 = _mm256_set1_epi16(1);
    __m256i sum32 = _mm256_madd_epi16(prod16, ones16);
    int32_t lanes[8];
    _mm256_storeu_si256((__m256i *)(void *)lanes, sum32);
    int32_t total = 0;
    for (size_t i = 0u; i < 8u; ++i) {
        total += lanes[i];
    }
    return total;
}
#endif

/*
 * Contract: reg_nt_hive_dot32_scalar
 *   requires:   feat and weights may be NULL (fail-closed).
 *   ensures:    returns INT32_MAX if feat == NULL || weights == NULL; otherwise returns
 *               portable ISO C11 0-float INT8xINT8 dot product matching
 *               _mm256_maddubs_epi16 + _mm256_madd_epi16 semantics (sum bounded in [-524288, 524272]).
 *   terminates: constant time (16 iterations).
 *   effects:    none (pure).
 */
static int32_t reg_nt_hive_dot32_scalar(const uint8_t feat[32], const int8_t weights[32]) {
    if (!feat || !weights) {
        return INT32_MAX;
    }
    int32_t total = 0;
    for (size_t i = 0u; i < 32u; i += 2u) {
        int32_t p0 = (int32_t)feat[i] * (int32_t)weights[i];
        int32_t p1 = (int32_t)feat[i + 1u] * (int32_t)weights[i + 1u];
        int32_t pair = p0 + p1;
        if (pair > 32767) {
            pair = 32767;
        } else if (pair < -32768) {
            pair = -32768;
        }
        total += pair;
    }
    return total;
}

/*
 * Contract: reg_nt_hive_score_i8
 *   requires:   feat may be NULL (fail-closed); otherwise 32 readable uint8_t entries.
 *   ensures:    returns 127 if feat == NULL; otherwise returns deterministic 0-float
 *               INT8 anomaly score clamped to [0, 127] via CPUID-guarded AVX2 dot product
 *               or ISO C11 scalar fallback.
 *               Feature lanes: [0]=seq0, [1]=bad_major_ver, [2]=bad_root_or_bins,
 *               [3]=xor_mismatch, [4]=unaligned_cells (clamped to 16).
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static int8_t reg_nt_hive_score_i8(const uint8_t feat[32]) {
    if (!feat) {
        return 127;
    }
    static const int8_t k_weights[32] = {
        8,  /* [0] seq1 == 0 */
        16, /* [1] major_ver != 1 */
        16, /* [2] bins_size == 0 || root_cell_off >= bins_size */
        12, /* [3] base-block XOR checksum mismatch */
        8,  /* [4] unaligned cell count (clamped to 16) */
        0
    };
    int32_t raw;
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (reg_cpu_has_avx2()) {
        raw = reg_nt_hive_dot32_avx2(feat, k_weights);
    } else {
        raw = reg_nt_hive_dot32_scalar(feat, k_weights);
    }
#else
    raw = reg_nt_hive_dot32_scalar(feat, k_weights);
#endif
    if (raw < 0) {
        return 0;
    }
    if (raw > 127) {
        return 127;
    }
    return (int8_t)raw;
}

/*
 * Contract: reg_validate_nt_hive
 *   requires:   buf may be NULL; out_anomaly_i8 may be NULL.
 *   ensures:    bounds-checked, overflow-safe validation of NT binary registry hive
 *               ("regf" signature, sequence1 == sequence2 consistency, 4 KiB-aligned
 *               hive_bins_data_size <= len - 4096, "hbin" header/offset/size bounds,
 *               non-zero bounded cell headers, and 0-float INT8 anomaly score in [0, 127]).
 *               Fails closed (anomaly 127) on invalid structure or score >= 64.
 *   terminates: bounded by len (single pass over regf header, hbin headers, and cells).
 *   effects:    writes optional *out_anomaly_i8; zero float, O(1) stack.
 */
static int reg_validate_nt_hive(const uint8_t *buf, size_t len, int8_t *out_anomaly_i8) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (!buf) {
        return KIRA_REG_ERR_ARGS;
    }
    if (len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le32(buf + 0x00u) != KIRA_NT_REGF_MAGIC) {
        return KIRA_REG_ERR_SYNTAX;
    }

    uint32_t seq1 = reg_read_le32(buf + 0x04u);
    uint32_t seq2 = reg_read_le32(buf + 0x08u);
    if (seq1 != seq2) {
        return KIRA_REG_ERR_IO;
    }

    uint32_t major_ver = reg_read_le32(buf + 0x14u);
    uint32_t root_cell_off = reg_read_le32(buf + 0x24u);
    uint32_t bins_size = reg_read_le32(buf + 0x28u);
    if ((bins_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if ((size_t)bins_size > len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint8_t feat[32];
    memset(feat, 0, sizeof(feat));
    if (seq1 == 0u) {
        feat[0] = 1u;
    }
    if (major_ver != 1u) {
        feat[1] = 1u;
    }
    if (bins_size == 0u || root_cell_off >= bins_size) {
        feat[2] = 1u;
    }

    uint32_t xor_sum = 0u;
    for (size_t w = 0u; w < 127u; ++w) {
        xor_sum ^= reg_read_le32(buf + (w * 4u));
    }
    if (xor_sum == 0xFFFFFFFFu) {
        xor_sum = 0xFFFFFFFEu;
    } else if (xor_sum == 0u) {
        xor_sum = 1u;
    }
    if (reg_read_le32(buf + 0x1FCu) != xor_sum) {
        feat[3] = 1u;
    }

    size_t rel_off = 0u;
    while (rel_off < (size_t)bins_size) {
        size_t rem_bins = (size_t)bins_size - rel_off;
        if (rem_bins < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        const uint8_t *hbin = buf + (size_t)KIRA_NT_HIVE_BLOCK_BYTES + rel_off;
        if (reg_read_le32(hbin + 0x00u) != KIRA_NT_HBIN_MAGIC) {
            return KIRA_REG_ERR_SYNTAX;
        }
        uint32_t hbin_file_off = reg_read_le32(hbin + 0x04u);
        uint32_t hbin_size = reg_read_le32(hbin + 0x08u);
        if ((size_t)hbin_file_off != rel_off) {
            return KIRA_REG_ERR_IO;
        }
        if (hbin_size < KIRA_NT_HIVE_BLOCK_BYTES ||
            (hbin_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
            (size_t)hbin_size > rem_bins) {
            return KIRA_REG_ERR_OVERFLOW;
        }

        size_t cell_off = (size_t)KIRA_NT_HBIN_HDR_BYTES;
        while (cell_off < (size_t)hbin_size) {
            size_t hbin_rem = (size_t)hbin_size - cell_off;
            if (hbin_rem < 4u) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            uint32_t raw_cell_sz = reg_read_le32(hbin + cell_off);
            uint32_t abs_sz = ((raw_cell_sz & 0x80000000u) != 0u)
                                  ? (0u - raw_cell_sz)
                                  : raw_cell_sz;
            if (abs_sz < 4u || (size_t)abs_sz > hbin_rem) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            if ((abs_sz & 7u) != 0u && feat[4] < 16u) {
                feat[4]++;
            }
            cell_off += (size_t)abs_sz;
        }
        rel_off += (size_t)hbin_size;
    }

    int8_t score = reg_nt_hive_score_i8(feat);
    if (out_anomaly_i8) {
        *out_anomaly_i8 = score;
    }
    if (score >= 64) {
        return KIRA_REG_ERR_IO;
    }
    return KIRA_REG_OK;
}

#define KIRA_NT_RECOVERY_RECEIPT_MAGIC 0x5247524Bu /* "KRGR" LE */
#define KIRA_NT_SECTOR_BYTES           512u
#define KIRA_NT_HIVE_TYPE_LOG          1u
#define KIRA_NT_DIRT_SIG               0x54524944u /* "DIRT" LE */
#define KIRA_NT_DIRT_OFFSET            0x200u      /* Default dirty vector start (Cluster == 1) */
#define KIRA_NT_CLUSTER_MIN            1u
#define KIRA_NT_CLUSTER_MAX            8u

/*
 * Contract: reg_nt_hive_cluster_bytes
 *   requires:   hdr != NULL pointing to >= 512 readable bytes; out_bytes != NULL.
 *   ensures:    reads NT base-block Cluster field at offset 0x2C (0 defaults to 1
 *               for legacy headers), rejects values > KIRA_NT_CLUSTER_MAX (8),
 *               and stores cluster * 512 in *out_bytes.
 *   terminates: O(1).
 *   effects:    writes *out_bytes on KIRA_REG_OK.
 */
static int reg_nt_hive_cluster_bytes(const uint8_t *hdr, size_t *out_bytes) {
    if (!hdr || !out_bytes) {
        return KIRA_REG_ERR_ARGS;
    }
    uint32_t raw_cluster = reg_read_le32(hdr + 0x2Cu);
    uint32_t cluster = (raw_cluster == 0u) ? KIRA_NT_CLUSTER_MIN : raw_cluster;
    if (cluster < KIRA_NT_CLUSTER_MIN || cluster > KIRA_NT_CLUSTER_MAX) {
        return KIRA_REG_ERR_SYNTAX;
    }
    *out_bytes = (size_t)cluster * (size_t)KIRA_NT_SECTOR_BYTES;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_align_up_cluster
 *   requires:   cluster_bytes > 0; out_aligned != NULL.
 *   ensures:    rounds value up to the next multiple of cluster_bytes with overflow
 *               protection (supports non-power-of-two cluster counts 3, 5, 6, 7).
 *   terminates: O(1).
 *   effects:    writes *out_aligned on KIRA_REG_OK.
 */
static int reg_nt_align_up_cluster(size_t value, size_t cluster_bytes, size_t *out_aligned) {
    if (cluster_bytes == 0u || !out_aligned) {
        return KIRA_REG_ERR_ARGS;
    }
    size_t rem = value % cluster_bytes;
    size_t pad = (rem == 0u) ? 0u : (cluster_bytes - rem);
    if (value > SIZE_MAX - pad) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    *out_aligned = value + pad;
    return KIRA_REG_OK;
}

typedef struct {
    uint32_t magic;            /* KIRA_NT_RECOVERY_RECEIPT_MAGIC ("KRGR" LE) */
    uint32_t status_code;      /* KIRA_REG_OK (0) or (uint32_t)KIRA_REG_ERR_* */
    uint32_t seq_pre;          /* Hive Sequence1 before recovery */
    uint32_t seq_post;         /* Hive Sequence1 after recovery */
    uint32_t dirty_sectors;    /* Number of 512 B dirty sectors replayed */
    uint32_t hbin_count;       /* Number of validated "hbin" blocks */
    uint32_t allocated_bytes;  /* Sum of allocated cell bytes across hbins */
    uint32_t free_bytes;       /* Sum of free cell bytes across hbins */
    uint32_t crc32c_pre;       /* Castagnoli CRC32C of caller hive_buf[0..hive_len) */
    uint32_t crc32c_post;      /* Castagnoli CRC32C of staged/recovered hive */
    uint32_t log_replayed;     /* 1 if NT .LOG dirty sectors were replayed, 0 otherwise */
    uint32_t reserved0;        /* 0 (explicit 8-byte alignment padding) */
    uint64_t receipt_fnv1a;    /* Deterministic FNV-1a 64-bit over receipt fields */
    int8_t   anomaly_i8;       /* 0-float INT8 anomaly in [0, 127]; 127 fail-closed */
    uint8_t  huge_tier;        /* kira_huge_tier_t used for staging allocation */
    uint8_t  reserved1[6];     /* 0 */
} kira_nt_recovery_receipt_t;

_Static_assert(sizeof(kira_nt_recovery_receipt_t) <= 64u,
               "kira_nt_recovery_receipt_t must be <= 64 B");
_Static_assert(sizeof(kira_nt_recovery_receipt_t) == 64u,
               "kira_nt_recovery_receipt_t layout must be 64 B");

/*
 * Contract: reg_nt_header_xor_checksum
 *   requires:   hdr != NULL pointing to >= 512 readable bytes.
 *   ensures:    computes NT base-block XOR checksum over words [0..126] with
 *               NT sentinel remapping (0xFFFFFFFF -> 0xFFFFFFFE, 0 -> 1).
 *   terminates: exactly 127 iterations.
 *   effects:    none (pure).
 */
static uint32_t reg_nt_header_xor_checksum(const uint8_t *hdr) {
    uint32_t xor_sum = 0u;
    for (size_t w = 0u; w < 127u; ++w) {
        xor_sum ^= reg_read_le32(hdr + (w * 4u));
    }
    if (xor_sum == 0xFFFFFFFFu) {
        xor_sum = 0xFFFFFFFEu;
    } else if (xor_sum == 0u) {
        xor_sum = 1u;
    }
    return xor_sum;
}

/*
 * Contract: reg_fnv1a_64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest of data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure).
 */
static uint64_t reg_fnv1a_64(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: reg_nt_receipt_seal
 *   requires:   r != NULL.
 *   ensures:    sets r->magic = KIRA_NT_RECOVERY_RECEIPT_MAGIC, clears reserved bytes,
 *               and computes deterministic FNV-1a 64-bit digest into r->receipt_fnv1a.
 *   terminates: O(1).
 *   effects:    mutates *r.
 */
static void reg_nt_receipt_seal(kira_nt_recovery_receipt_t *r) {
    r->magic = KIRA_NT_RECOVERY_RECEIPT_MAGIC;
    r->reserved0 = 0u;
    memset(r->reserved1, 0, sizeof(r->reserved1));
    uint64_t h = reg_fnv1a_64(r, offsetof(kira_nt_recovery_receipt_t, receipt_fnv1a));
    uint8_t tail[2];
    tail[0] = (uint8_t)r->anomaly_i8;
    tail[1] = r->huge_tier;
    for (size_t i = 0u; i < sizeof(tail); ++i) {
        h ^= (uint64_t)tail[i];
        h *= 1099511628211ULL;
    }
    r->receipt_fnv1a = h;
}

static int kira_nt_hive_persist_atomic(const uint8_t *buf, size_t len, const char *path);

/*
 * Contract: kira_nt_hive_recover_impl
 *   requires:   hive_buf may be NULL; log_buf may be NULL; out_stage may be NULL; out_receipt may be NULL.
 *   ensures:    never mutates caller hive_buf or log_buf; stages hive_buf into a fresh
 *               kira_huge_alloc_tier() buffer (KIRA_HUGE_TIER_2M when >= 2 MiB, else
 *               KIRA_HUGE_TIER_64K; NO 4 MiB cap, 0 >= 64 KiB stack frames).
 *               When seq1 != seq2 (torn primary), recovery is permitted only when a
 *               verified NT .LOG (log_seq1 == log_seq2 >= seq2, valid XOR checksum) is
 *               supplied; fails closed when log_buf == NULL.
 *               When log_buf != NULL, validates NT .LOG "regf"/Type==1/XOR checksum,
 *               Sequence1 == Sequence2 && log_seq1 >= seq2, dynamic Cluster (1..8)
 *               "DIRT" dirty-vector signature and cluster-aligned data offset, and
 *               supports hive growth staging (log_bins_size >= bins_size) via
 *               kira_huge_alloc_tier() with zero 4 MiB cap. Validates all dirty
 *               512 B sector source/destination bounds before replaying any sector
 *               atomically into the staged copy (fail-closed, zeroed scrub on error).
 *               Verifies every "hbin" header and enforces allocated + freespace + 32u ==
 *               hbin_size and exact cell_off == hbin_size. Computes Castagnoli CRC32C
 *               pre/post, 0-float INT8 anomaly_i8 (127 fail-closed), and deterministic
 *               receipt_fnv1a sealed with KIRA_NT_RECOVERY_RECEIPT_MAGIC ("KRGR").
 *   terminates: bounded by hive_len, stage_len, and log_len (two-pass log check + single hbin pass).
 *   effects:    allocates and releases temporary staged buffer via kira_huge_alloc_tier /
 *               kira_huge_free; optionally writes persist_path atomically; writes optional *out_stage and *out_receipt.
 */
static int kira_nt_hive_recover_impl(const uint8_t *hive_buf, size_t hive_len,
                                     const uint8_t *log_buf, size_t log_len,
                                     kira_huge_buf_t *out_stage,
                                     const char *persist_path,
                                     kira_nt_recovery_receipt_t *out_receipt) {
    kira_nt_recovery_receipt_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.anomaly_i8 = 127;

    kira_huge_buf_t stage;
    memset(&stage, 0, sizeof(stage));
    size_t stage_len = 0u;
    if (out_stage) {
        memset(out_stage, 0, sizeof(*out_stage));
    }

    int rc = KIRA_REG_OK;
    if (!hive_buf) {
        rc = KIRA_REG_ERR_ARGS;
        goto fail;
    }
    if (hive_len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        rc = KIRA_REG_ERR_SYNTAX;
        goto fail;
    }

    if (reg_read_le32(hive_buf + 0x00u) != KIRA_NT_REGF_MAGIC) {
        rc = KIRA_REG_ERR_SYNTAX;
        goto fail;
    }
    uint32_t seq1 = reg_read_le32(hive_buf + 0x04u);
    uint32_t seq2 = reg_read_le32(hive_buf + 0x08u);
    rec.seq_pre = seq1;
    rec.seq_post = seq1;
    /* Torn primary (seq1 != seq2) is recoverable only with a verified NT .LOG. */
    if (seq1 != seq2 && log_buf == NULL) {
        rc = KIRA_REG_ERR_IO;
        goto fail;
    }

    uint32_t bins_size = reg_read_le32(hive_buf + 0x28u);
    uint32_t effective_bins_size = bins_size;
    if ((bins_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u) {
        rc = KIRA_REG_ERR_SYNTAX;
        goto fail;
    }
    if ((size_t)bins_size > hive_len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        rc = KIRA_REG_ERR_OVERFLOW;
        goto fail;
    }

    rec.crc32c_pre = kira_hive_crc32c(hive_buf, hive_len);

    kira_huge_tier_t tier = (hive_len >= KIRA_HUGEPAGE_SIZE)
                                ? KIRA_HUGE_TIER_2M
                                : KIRA_HUGE_TIER_64K;
    if (!kira_huge_alloc_tier(hive_len, tier, false, &stage) || !stage.ptr) {
        rc = KIRA_REG_ERR_NOMEM;
        goto fail;
    }
    stage_len = hive_len;
    rec.huge_tier = (uint8_t)tier;

    uint8_t *staged = (uint8_t *)stage.ptr;
    memcpy(staged, hive_buf, hive_len);

    uint8_t feat[32];
    memset(feat, 0, sizeof(feat));
    if (log_buf != NULL) {
        if (log_len < (size_t)KIRA_NT_DIRT_OFFSET + 4u) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }
        if (reg_read_le32(log_buf + 0x00u) != KIRA_NT_REGF_MAGIC) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }
        uint32_t log_seq1 = reg_read_le32(log_buf + 0x04u);
        uint32_t log_seq2 = reg_read_le32(log_buf + 0x08u);
        uint32_t log_type = reg_read_le32(log_buf + 0x1Cu);
        uint32_t log_bins_size = reg_read_le32(log_buf + 0x28u);
        uint32_t log_cksum = reg_read_le32(log_buf + 0x1FCu);
        if (log_type != KIRA_NT_HIVE_TYPE_LOG) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }
        if (log_seq1 != log_seq2 || log_seq1 < seq2) {
            rc = KIRA_REG_ERR_IO;
            goto fail;
        }
        if (log_cksum != reg_nt_header_xor_checksum(log_buf)) {
            rc = KIRA_REG_ERR_IO;
            goto fail;
        }
        if (log_bins_size < bins_size ||
            (log_bins_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }

        size_t cluster_bytes = 0u;
        rc = reg_nt_hive_cluster_bytes(log_buf, &cluster_bytes);
        if (rc != KIRA_REG_OK) {
            goto fail;
        }
        size_t dirt_off = cluster_bytes;
        if (dirt_off > log_len || log_len - dirt_off < 4u) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }
        if (reg_read_le32(log_buf + dirt_off) != KIRA_NT_DIRT_SIG) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }

        size_t bitmap_off = dirt_off + 4u;
        size_t bitmap_bytes = (size_t)(log_bins_size / KIRA_NT_HIVE_BLOCK_BYTES);
        if (bitmap_bytes > log_len - bitmap_off) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }
        size_t hdr_end = bitmap_off + bitmap_bytes;
        size_t data_off = 0u;
        rc = reg_nt_align_up_cluster(hdr_end, cluster_bytes, &data_off);
        if (rc != KIRA_REG_OK) {
            goto fail;
        }
        if (data_off > log_len) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }

        if (log_bins_size > bins_size) {
            size_t log_bins_sz = (size_t)log_bins_size;
            if (log_bins_sz > SIZE_MAX - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
                rc = KIRA_REG_ERR_OVERFLOW;
                goto fail;
            }
            size_t grown_len = (size_t)KIRA_NT_HIVE_BLOCK_BYTES + log_bins_sz;
            size_t target_len = (grown_len > stage_len) ? grown_len : stage_len;
            if (target_len > stage_len) {
                kira_huge_tier_t new_tier = (target_len >= KIRA_HUGEPAGE_SIZE)
                                                ? KIRA_HUGE_TIER_2M
                                                : KIRA_HUGE_TIER_64K;
                kira_huge_buf_t grown_stage;
                memset(&grown_stage, 0, sizeof(grown_stage));
                if (!kira_huge_alloc_tier(target_len, new_tier, true, &grown_stage) ||
                    !grown_stage.ptr) {
                    rc = KIRA_REG_ERR_NOMEM;
                    goto fail;
                }
                memcpy(grown_stage.ptr, stage.ptr, stage_len);
                memset(stage.ptr, 0, stage_len);
                kira_huge_free(&stage);
                stage = grown_stage;
                stage_len = target_len;
                staged = (uint8_t *)stage.ptr;
                rec.huge_tier = (uint8_t)new_tier;
            }
        }
        effective_bins_size = log_bins_size;

        /* Pass 1: validate every dirty sector's src/dst bounds before mutating staged */
        const uint8_t *bitmap = log_buf + bitmap_off;
        uint32_t dirty_count = 0u;
        size_t check_off = data_off;
        for (size_t bi = 0u; bi < bitmap_bytes; ++bi) {
            uint8_t byte_val = bitmap[bi];
            if (byte_val == 0u) {
                continue;
            }
            for (size_t bit = 0u; bit < 8u; ++bit) {
                if ((byte_val & (uint8_t)(1u << bit)) == 0u) {
                    continue;
                }
                size_t sector_idx = (bi * 8u) + bit;
                if (sector_idx > (SIZE_MAX - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) /
                                     (size_t)KIRA_NT_SECTOR_BYTES) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                size_t dst_off = (size_t)KIRA_NT_HIVE_BLOCK_BYTES +
                                 (sector_idx * (size_t)KIRA_NT_SECTOR_BYTES);
                if (dst_off > stage_len ||
                    stage_len - dst_off < (size_t)KIRA_NT_SECTOR_BYTES) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                if (check_off > log_len ||
                    log_len - check_off < (size_t)KIRA_NT_SECTOR_BYTES) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                check_off += (size_t)KIRA_NT_SECTOR_BYTES;
                if (dirty_count == UINT32_MAX) {
                    rc = KIRA_REG_ERR_OVERFLOW;
                    goto fail;
                }
                dirty_count++;
            }
        }

        /* Pass 2: atomic replay into staged copy */
        size_t src_off = data_off;
        for (size_t bi = 0u; bi < bitmap_bytes; ++bi) {
            uint8_t byte_val = bitmap[bi];
            if (byte_val == 0u) {
                continue;
            }
            for (size_t bit = 0u; bit < 8u; ++bit) {
                if ((byte_val & (uint8_t)(1u << bit)) == 0u) {
                    continue;
                }
                size_t sector_idx = (bi * 8u) + bit;
                size_t dst_off = (size_t)KIRA_NT_HIVE_BLOCK_BYTES +
                                 (sector_idx * (size_t)KIRA_NT_SECTOR_BYTES);
                memcpy(staged + dst_off, log_buf + src_off, (size_t)KIRA_NT_SECTOR_BYTES);
                src_off += (size_t)KIRA_NT_SECTOR_BYTES;
            }
        }

        /* Update staged base block sequence, committed bins length, and XOR checksum */
        uint32_t post_seq = log_seq1;
        staged[0x04u] = (uint8_t)(post_seq & 0xFFu);
        staged[0x05u] = (uint8_t)((post_seq >> 8) & 0xFFu);
        staged[0x06u] = (uint8_t)((post_seq >> 16) & 0xFFu);
        staged[0x07u] = (uint8_t)((post_seq >> 24) & 0xFFu);
        staged[0x08u] = staged[0x04u];
        staged[0x09u] = staged[0x05u];
        staged[0x0Au] = staged[0x06u];
        staged[0x0Bu] = staged[0x07u];
        staged[0x28u] = (uint8_t)(effective_bins_size & 0xFFu);
        staged[0x29u] = (uint8_t)((effective_bins_size >> 8) & 0xFFu);
        staged[0x2Au] = (uint8_t)((effective_bins_size >> 16) & 0xFFu);
        staged[0x2Bu] = (uint8_t)((effective_bins_size >> 24) & 0xFFu);
        uint32_t new_cksum = reg_nt_header_xor_checksum(staged);
        staged[0x1FCu] = (uint8_t)(new_cksum & 0xFFu);
        staged[0x1FDu] = (uint8_t)((new_cksum >> 8) & 0xFFu);
        staged[0x1FEu] = (uint8_t)((new_cksum >> 16) & 0xFFu);
        staged[0x1FFu] = (uint8_t)((new_cksum >> 24) & 0xFFu);

        rec.seq_post = post_seq;
        rec.dirty_sectors = dirty_count;
        rec.log_replayed = 1u;
    }

    /* Validate staged base block fields */
    uint32_t major_ver = reg_read_le32(staged + 0x14u);
    uint32_t root_cell_off = reg_read_le32(staged + 0x24u);
    if (rec.seq_post == 0u) {
        feat[0] = 1u;
    }
    if (major_ver != 1u) {
        feat[1] = 1u;
    }
    if (effective_bins_size == 0u || root_cell_off >= effective_bins_size) {
        feat[2] = 1u;
    }
    if (reg_read_le32(staged + 0x1FCu) != reg_nt_header_xor_checksum(staged)) {
        feat[3] = 1u;
    }

    /* Validate every hbin block and exact cell/freespace accounting */
    size_t rel_off = 0u;
    uint32_t hbin_count = 0u;
    uint64_t total_alloc = 0u;
    uint64_t total_free = 0u;
    while (rel_off < (size_t)effective_bins_size) {
        size_t rem_bins = (size_t)effective_bins_size - rel_off;
        if (rem_bins < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }
        const uint8_t *hbin = staged + (size_t)KIRA_NT_HIVE_BLOCK_BYTES + rel_off;
        if (reg_read_le32(hbin + 0x00u) != KIRA_NT_HBIN_MAGIC) {
            rc = KIRA_REG_ERR_SYNTAX;
            goto fail;
        }
        uint32_t hbin_file_off = reg_read_le32(hbin + 0x04u);
        uint32_t hbin_size = reg_read_le32(hbin + 0x08u);
        if ((size_t)hbin_file_off != rel_off) {
            rc = KIRA_REG_ERR_IO;
            goto fail;
        }
        if (hbin_size < KIRA_NT_HIVE_BLOCK_BYTES ||
            (hbin_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
            (size_t)hbin_size > rem_bins) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }

        size_t cell_off = (size_t)KIRA_NT_HBIN_HDR_BYTES;
        uint64_t hbin_alloc = 0u;
        uint64_t hbin_free = 0u;
        while (cell_off < (size_t)hbin_size) {
            size_t hbin_rem = (size_t)hbin_size - cell_off;
            if (hbin_rem < 4u) {
                rc = KIRA_REG_ERR_OVERFLOW;
                goto fail;
            }
            uint32_t raw_cell_sz = reg_read_le32(hbin + cell_off);
            bool is_alloc = (raw_cell_sz & 0x80000000u) != 0u;
            uint32_t abs_sz = is_alloc ? (0u - raw_cell_sz) : raw_cell_sz;
            if (abs_sz < 4u || (size_t)abs_sz > hbin_rem) {
                rc = KIRA_REG_ERR_OVERFLOW;
                goto fail;
            }
            if ((abs_sz & 7u) != 0u && feat[4] < 16u) {
                feat[4]++;
            }
            if (is_alloc) {
                hbin_alloc += (uint64_t)abs_sz;
            } else {
                hbin_free += (uint64_t)abs_sz;
            }
            cell_off += (size_t)abs_sz;
        }
        if (cell_off != (size_t)hbin_size ||
            hbin_alloc + hbin_free + (uint64_t)KIRA_NT_HBIN_HDR_BYTES != (uint64_t)hbin_size) {
            rc = KIRA_REG_ERR_OVERFLOW;
            goto fail;
        }

        total_alloc += hbin_alloc;
        total_free += hbin_free;
        hbin_count++;
        rel_off += (size_t)hbin_size;
    }

    int8_t score = reg_nt_hive_score_i8(feat);
    rec.hbin_count = hbin_count;
    rec.allocated_bytes = (total_alloc > UINT32_MAX) ? UINT32_MAX : (uint32_t)total_alloc;
    rec.free_bytes = (total_free > UINT32_MAX) ? UINT32_MAX : (uint32_t)total_free;
    rec.crc32c_post = kira_hive_crc32c(staged, stage_len);
    rec.anomaly_i8 = score;

    if (score >= 64) {
        rc = KIRA_REG_ERR_IO;
        goto fail;
    }

    if (persist_path != NULL) {
        rc = kira_nt_hive_persist_atomic(staged, stage_len, persist_path);
        if (rc != KIRA_REG_OK) {
            goto fail;
        }
    }

    rec.status_code = (uint32_t)KIRA_REG_OK;
    reg_nt_receipt_seal(&rec);
    if (out_receipt) {
        *out_receipt = rec;
    }
    if (out_stage) {
        *out_stage = stage;
    } else {
        kira_huge_free(&stage);
    }
    return KIRA_REG_OK;

fail:
    if (stage.ptr) {
        if (stage_len > 0u) {
            memset(stage.ptr, 0, stage_len);
        }
        kira_huge_free(&stage);
    }
    if (out_stage) {
        memset(out_stage, 0, sizeof(*out_stage));
    }
    rec.status_code = (uint32_t)rc;
    rec.dirty_sectors = 0u;
    rec.log_replayed = 0u;
    rec.anomaly_i8 = 127;
    reg_nt_receipt_seal(&rec);
    if (out_receipt) {
        *out_receipt = rec;
    }
    return rc;
}

/*
 * Contract: kira_nt_hive_recover_and_verify
 *   requires:   hive_buf != NULL when hive_len > 0; log_buf may be NULL when log_len == 0;
 *               out_receipt may be NULL.
 *   ensures:    delegates to kira_nt_hive_recover_impl without output hive/size pointers.
 *   terminates: bounded by hive_len and log_len.
 *   effects:    writes *out_receipt when non-NULL.
 */
static int kira_nt_hive_recover_and_verify(const uint8_t *hive_buf, size_t hive_len,
                                           const uint8_t *log_buf, size_t log_len,
                                           kira_nt_recovery_receipt_t *out_receipt) {
    return kira_nt_hive_recover_impl(hive_buf, hive_len, log_buf, log_len,
                                     NULL, NULL, out_receipt);
}

/*
 * Contract: reg_nt_path_has_traversal
 *   requires:   path may be NULL.
 *   ensures:    returns true iff path is NULL, empty, contains ASCII control chars,
 *               or contains a ".." path component (delimited by '/' or '\\').
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
static bool reg_nt_path_has_traversal(const char *path) {
    return !reg_is_safe_path(path);
}

/*
 * Contract: kira_nt_hive_persist_atomic
 *   requires:   buf != NULL && len > 0 && path != NULL (no ".." traversal or control chars).
 *   ensures:    refuses pre-existing symlinks (including dangling) and non-regular files
 *               via lstat(2), writes buf[0..len) to a unique sibling temp file created with
 *               O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC (mode 0600), flushes data via
 *               fdatasync (or fsync fallback), closes, atomically renames over path,
 *               and fsyncs parent directory. Unlinks temp file on failure.
 *   terminates: bounded by len write iterations + 64 unique-name attempts.
 *   effects:    filesystem lstat, write, fdatasync, rename, parent-dir fsync.
 */
static int kira_nt_hive_persist_atomic(const uint8_t *buf, size_t len, const char *path) {
    if (!buf || len == 0u || reg_nt_path_has_traversal(path)) {
        return KIRA_REG_ERR_ARGS;
    }
    struct stat lst;
    if (lstat(path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
            return KIRA_REG_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return KIRA_REG_ERR_IO;
    }
    size_t path_len = strlen(path);
    if (path_len == 0u || path_len > SIZE_MAX - 64u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t tmp_cap = path_len + 64u;
    kira_huge_buf_t tmp_hb;
    memset(&tmp_hb, 0, sizeof(tmp_hb));
    if (!kira_huge_alloc(tmp_cap, false, &tmp_hb) || !tmp_hb.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    char *tmp_path = (char *)tmp_hb.ptr;
    int fd = -1;
    unsigned long pid = (unsigned long)getpid();
    for (unsigned attempt = 0u; attempt < 64u; ++attempt) {
        int n = snprintf(tmp_path, tmp_cap, "%s.tmp.%lu.%u", path, pid, attempt);
        if (n <= 0 || (size_t)n >= tmp_cap) {
            kira_huge_free(&tmp_hb);
            return KIRA_REG_ERR_OVERFLOW;
        }
        do {
            fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            kira_huge_free(&tmp_hb);
            return KIRA_REG_ERR_IO;
        }
    }
    if (fd < 0) {
        kira_huge_free(&tmp_hb);
        return KIRA_REG_ERR_IO;
    }

    int rc = KIRA_REG_OK;
    const uint8_t *p = buf;
    size_t rem = len;
    while (rem > 0u) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = KIRA_REG_ERR_IO;
            break;
        }
        if (w == 0 || (size_t)w > rem) {
            rc = KIRA_REG_ERR_IO;
            break;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
    if (rc == KIRA_REG_OK) {
        int s_rc;
        do {
#if defined(_POSIX_SYNCHRONIZED_IO) && _POSIX_SYNCHRONIZED_IO > 0
            s_rc = fdatasync(fd);
#else
            s_rc = fsync(fd);
#endif
        } while (s_rc != 0 && errno == EINTR);
        if (s_rc != 0) {
            rc = KIRA_REG_ERR_IO;
        }
    }
    if (close(fd) != 0 && rc == KIRA_REG_OK) {
        rc = KIRA_REG_ERR_IO;
    }
    if (rc == KIRA_REG_OK && rename(tmp_path, path) != 0) {
        rc = KIRA_REG_ERR_IO;
    }
    if (rc == KIRA_REG_OK) {
        reg_fsync_parent_dir(path);
    } else {
        (void)unlink(tmp_path);
    }
    kira_huge_free(&tmp_hb);
    return rc;
}

/*
 * Contract: kira_nt_hive_recover_to_arena
 *   requires:   hive_buf != NULL; out_arena != NULL; log_buf, persist_path, out_receipt may be NULL.
 *   ensures:    recovers and verifies hive_buf (and optional NT .LOG dirty replay) into a fresh
 *               kira_huge_alloc_tier() arena returned via *out_arena (NO 4 MiB cap). When
 *               persist_path != NULL, persists atomically via temp + fdatasync + rename +
 *               parent-dir fsync before returning ownership of *out_arena. Fail-closed on error.
 *   terminates: bounded by hive_len and log_len.
 *   effects:    allocates *out_arena on success; optional atomic filesystem write.
 */
static int kira_nt_hive_recover_to_arena(const uint8_t *hive_buf, size_t hive_len,
                                         const uint8_t *log_buf, size_t log_len,
                                         kira_huge_buf_t *out_arena,
                                         const char *persist_path,
                                         kira_nt_recovery_receipt_t *out_receipt) {
    if (!out_arena) {
        return KIRA_REG_ERR_ARGS;
    }
    return kira_nt_hive_recover_impl(hive_buf, hive_len, log_buf, log_len,
                                     out_arena, persist_path, out_receipt);
}

/* =========================================================================
 * Segregated 24-Bin Free-List Index (Clean-Room NT5 Display-Size Model)
 * ========================================================================= */

#define KIRA_NT_FREE_DISPLAY_SIZE 24u
#define KIRA_NT_FREE_INDEX_SHIFT  3u
#define KIRA_NT_FREE_MIN_CELL     8u
#define KIRA_NT_FREE_INVALID_OFF  0xFFFFFFFFu

typedef struct {
    uint32_t cell_off;
    uint32_t cell_size;
} kira_nt_freelist_entry_t;

typedef struct {
    kira_nt_freelist_entry_t *items;
    kira_huge_buf_t           items_buf;
    uint32_t                  count;
    uint32_t                  cap;
} kira_nt_freelist_bin_t;

typedef struct {
    kira_nt_freelist_bin_t bins[KIRA_NT_FREE_DISPLAY_SIZE];
    uint32_t               free_summary;
    uint32_t               total_entries;
    uint32_t               arena_bins_size;
    uint64_t               total_free_bytes;
} kira_nt_freelist_t;

_Static_assert(sizeof(kira_nt_freelist_t) < 65536u,
               "kira_nt_freelist_t must stay < 64 KiB");

/*
 * Contract: kira_nt_freelist_bin_index
 *   requires:   size > 0.
 *   ensures:    maps cell size to segregated bin [0, KIRA_NT_FREE_DISPLAY_SIZE - 1]
 *               using power-of-two display buckets shifted by 3 (8-byte units).
 *   terminates: bounded by 24 iterations.
 *   effects:    none (pure).
 */
static uint32_t kira_nt_freelist_bin_index(uint32_t size) {
    uint32_t units = size >> KIRA_NT_FREE_INDEX_SHIFT;
    if (units <= 1u) {
        return 0u;
    }
    uint32_t idx = 0u;
    while (units > 1u && idx < KIRA_NT_FREE_DISPLAY_SIZE - 1u) {
        units >>= 1u;
        idx++;
    }
    return idx;
}

/*
 * Contract: kira_nt_freelist_init
 *   requires:   fl may be NULL (no-op).
 *   ensures:    zero-initializes *fl and sets fl->arena_bins_size.
 *   terminates: O(1).
 *   effects:    mutates *fl when non-NULL.
 */
static void kira_nt_freelist_init(kira_nt_freelist_t *fl, uint32_t arena_bins_size) {
    if (!fl) {
        return;
    }
    memset(fl, 0, sizeof(*fl));
    fl->arena_bins_size = arena_bins_size;
}

/*
 * Contract: kira_nt_freelist_free
 *   requires:   fl may be NULL (no-op).
 *   ensures:    frees all bin item arrays and zeroes *fl.
 *   terminates: bounded by KIRA_NT_FREE_DISPLAY_SIZE.
 *   effects:    releases heap memory and mutates *fl when non-NULL.
 */
static void kira_nt_freelist_free(kira_nt_freelist_t *fl) {
    if (!fl) {
        return;
    }
    for (uint32_t i = 0u; i < KIRA_NT_FREE_DISPLAY_SIZE; ++i) {
        kira_huge_free(&fl->bins[i].items_buf);
    }
    memset(fl, 0, sizeof(*fl));
}

/*
 * Contract: kira_nt_freelist_insert
 *   requires:   fl != NULL; cell_off and cell_size are 8-byte aligned; cell_size >= 8;
 *               cell_off + cell_size <= fl->arena_bins_size without wrap.
 *   ensures:    inserts (cell_off, cell_size) into its segregated bin and updates
 *               free_summary, total_entries, and total_free_bytes. Rejects overlaps
 *               or out-of-bounds cells.
 *   terminates: bounded by bin count.
 *   effects:    may realloc bin items; mutates *fl.
 */
static int kira_nt_freelist_insert(kira_nt_freelist_t *fl,
                                   uint32_t cell_off, uint32_t cell_size) {
    if (!fl || cell_size < KIRA_NT_FREE_MIN_CELL ||
        (cell_off & 7u) != 0u || (cell_size & 7u) != 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (cell_off > fl->arena_bins_size || cell_size > fl->arena_bins_size - cell_off) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t bin_idx = kira_nt_freelist_bin_index(cell_size);
    kira_nt_freelist_bin_t *b = &fl->bins[bin_idx];

    /* Coalesce-safe overlap check within the target bin */
    uint32_t new_end = cell_off + cell_size;
    for (uint32_t i = 0u; i < b->count; ++i) {
        uint32_t ex_off = b->items[i].cell_off;
        uint32_t ex_end = ex_off + b->items[i].cell_size;
        if (cell_off < ex_end && ex_off < new_end) {
            return KIRA_REG_ERR_IO;
        }
    }

    if (fl->total_entries == UINT32_MAX ||
        fl->total_free_bytes > UINT64_MAX - (uint64_t)cell_size) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    if (b->count == b->cap) {
        uint32_t next_cap = (b->cap == 0u) ? 8u : (b->cap <= UINT32_MAX / 2u ? b->cap * 2u : 0u);
        if (next_cap == 0u || sizeof(kira_nt_freelist_entry_t) > SIZE_MAX / (size_t)next_cap) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        size_t next_bytes = (size_t)next_cap * sizeof(kira_nt_freelist_entry_t);
        kira_huge_buf_t next_buf;
        if (!kira_huge_alloc(next_bytes, true, &next_buf)) {
            return KIRA_REG_ERR_NOMEM;
        }
        if (b->items && b->count > 0u) {
            memcpy(next_buf.ptr, b->items, (size_t)b->count * sizeof(kira_nt_freelist_entry_t));
        }
        kira_huge_free(&b->items_buf);
        b->items_buf = next_buf;
        b->items = (kira_nt_freelist_entry_t *)next_buf.ptr;
        b->cap = next_cap;
    }

    b->items[b->count].cell_off = cell_off;
    b->items[b->count].cell_size = cell_size;
    b->count++;
    fl->free_summary |= (1u << bin_idx);
    fl->total_entries++;
    fl->total_free_bytes += (uint64_t)cell_size;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_nt_freelist_remove
 *   requires:   fl != NULL; cell_size >= 8.
 *   ensures:    removes exact (cell_off, cell_size) entry for coalesce-safe updates.
 *   terminates: bounded by target bin count.
 *   effects:    mutates *fl.
 */
static int kira_nt_freelist_remove(kira_nt_freelist_t *fl,
                                   uint32_t cell_off, uint32_t cell_size) {
    if (!fl || cell_size < KIRA_NT_FREE_MIN_CELL) {
        return KIRA_REG_ERR_ARGS;
    }
    uint32_t bin_idx = kira_nt_freelist_bin_index(cell_size);
    kira_nt_freelist_bin_t *b = &fl->bins[bin_idx];
    for (uint32_t i = 0u; i < b->count; ++i) {
        if (b->items[i].cell_off == cell_off && b->items[i].cell_size == cell_size) {
            b->count--;
            if (i < b->count) {
                b->items[i] = b->items[b->count];
            }
            if (b->count == 0u) {
                fl->free_summary &= ~(1u << bin_idx);
            }
            if (fl->total_entries > 0u) {
                fl->total_entries--;
            }
            if (fl->total_free_bytes >= (uint64_t)cell_size) {
                fl->total_free_bytes -= (uint64_t)cell_size;
            }
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

/*
 * Contract: kira_nt_freelist_alloc
 *   requires:   fl != NULL && out_cell_off != NULL && req_size > 0; out_cell_size may be NULL.
 *   ensures:    rounds req_size up to 8-byte alignment (min 8), finds first-fit cell >=
 *               aligned_req across non-empty bins via free_summary bitmap, removes it,
 *               and re-inserts any split remainder >= 8 bytes so interior space is preserved.
 *   terminates: bounded by 24 bins and target bin scan.
 *   effects:    mutates *fl and writes *out_cell_off (and *out_cell_size if non-NULL).
 */
static int kira_nt_freelist_alloc(kira_nt_freelist_t *fl, uint32_t req_size,
                                  uint32_t *out_cell_off, uint32_t *out_cell_size) {
    if (!fl || !out_cell_off || req_size == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (req_size > UINT32_MAX - 7u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t aligned = (req_size + 7u) & ~7u;
    if (aligned < KIRA_NT_FREE_MIN_CELL) {
        aligned = KIRA_NT_FREE_MIN_CELL;
    }
    uint32_t start_bin = kira_nt_freelist_bin_index(aligned);
    for (uint32_t bi = start_bin; bi < KIRA_NT_FREE_DISPLAY_SIZE; ++bi) {
        if ((fl->free_summary & (1u << bi)) == 0u) {
            continue;
        }
        kira_nt_freelist_bin_t *b = &fl->bins[bi];
        for (uint32_t i = 0u; i < b->count; ++i) {
            if (b->items[i].cell_size >= aligned) {
                uint32_t found_off = b->items[i].cell_off;
                uint32_t found_sz = b->items[i].cell_size;
                b->count--;
                if (i < b->count) {
                    b->items[i] = b->items[b->count];
                }
                if (b->count == 0u) {
                    fl->free_summary &= ~(1u << bi);
                }
                if (fl->total_entries > 0u) {
                    fl->total_entries--;
                }
                if (fl->total_free_bytes >= (uint64_t)found_sz) {
                    fl->total_free_bytes -= (uint64_t)found_sz;
                }

                uint32_t rem = found_sz - aligned;
                if (rem >= KIRA_NT_FREE_MIN_CELL) {
                    if (kira_nt_freelist_insert(fl, found_off + aligned, rem) != KIRA_REG_OK) {
                        /* Restore original cell if split re-insert failed */
                        (void)kira_nt_freelist_insert(fl, found_off, found_sz);
                        return KIRA_REG_ERR_NOMEM;
                    }
                    found_sz = aligned;
                }
                *out_cell_off = found_off;
                if (out_cell_size) {
                    *out_cell_size = found_sz;
                }
                return KIRA_REG_OK;
            }
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

/*
 * Contract: reg_nt_freelist_alloc_vicinity
 *   requires:   fl != NULL && out_cell_off != NULL && req_size > 0; out_cell_size may be NULL.
 *   ensures:    rounds req_size up to 8-byte alignment (min 8). If vicinity_off is
 *               KIRA_NT_FREE_INVALID_OFF, delegates to first-fit kira_nt_freelist_alloc().
 *               Otherwise selects the free cell >= aligned_req across non-empty bins that
 *               minimizes |cell_off - vicinity_off| (breaking ties by smallest cell_size,
 *               then lowest cell_off), removes it, and re-inserts any split remainder >= 8 B.
 *   terminates: bounded by 24 bins and scanned free-list entries.
 *   effects:    mutates *fl and writes *out_cell_off (and *out_cell_size if non-NULL).
 */
static int reg_nt_freelist_alloc_vicinity(kira_nt_freelist_t *fl,
                                          uint32_t req_size,
                                          uint32_t vicinity_off,
                                          uint32_t *out_cell_off,
                                          uint32_t *out_cell_size) {
    if (!fl || !out_cell_off || req_size == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (vicinity_off == KIRA_NT_FREE_INVALID_OFF) {
        return kira_nt_freelist_alloc(fl, req_size, out_cell_off, out_cell_size);
    }
    if (req_size > UINT32_MAX - 7u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t aligned = (req_size + 7u) & ~7u;
    if (aligned < KIRA_NT_FREE_MIN_CELL) {
        aligned = KIRA_NT_FREE_MIN_CELL;
    }

    uint32_t start_bin = kira_nt_freelist_bin_index(aligned);
    bool found = false;
    uint32_t best_bin = 0u;
    uint32_t best_idx = 0u;
    uint32_t best_off = 0u;
    uint32_t best_sz = 0u;
    uint32_t best_dist = UINT32_MAX;

    for (uint32_t bi = start_bin; bi < KIRA_NT_FREE_DISPLAY_SIZE; ++bi) {
        if ((fl->free_summary & (1u << bi)) == 0u) {
            continue;
        }
        const kira_nt_freelist_bin_t *b = &fl->bins[bi];
        for (uint32_t i = 0u; i < b->count; ++i) {
            uint32_t sz = b->items[i].cell_size;
            if (sz < aligned) {
                continue;
            }
            uint32_t off = b->items[i].cell_off;
            uint32_t dist = (off >= vicinity_off) ? (off - vicinity_off)
                                                  : (vicinity_off - off);
            if (!found || dist < best_dist ||
                (dist == best_dist && (sz < best_sz || (sz == best_sz && off < best_off)))) {
                found = true;
                best_bin = bi;
                best_idx = i;
                best_off = off;
                best_sz = sz;
                best_dist = dist;
                if (dist == 0u && sz == aligned) {
                    break;
                }
            }
        }
        if (found && best_dist == 0u && best_sz == aligned) {
            break;
        }
    }

    if (!found) {
        return KIRA_REG_ERR_NOT_FOUND;
    }

    kira_nt_freelist_bin_t *b = &fl->bins[best_bin];
    b->count--;
    if (best_idx < b->count) {
        b->items[best_idx] = b->items[b->count];
    }
    if (b->count == 0u) {
        fl->free_summary &= ~(1u << best_bin);
    }
    if (fl->total_entries > 0u) {
        fl->total_entries--;
    }
    if (fl->total_free_bytes >= (uint64_t)best_sz) {
        fl->total_free_bytes -= (uint64_t)best_sz;
    }

    uint32_t rem = best_sz - aligned;
    if (rem >= KIRA_NT_FREE_MIN_CELL) {
        if (kira_nt_freelist_insert(fl, best_off + aligned, rem) != KIRA_REG_OK) {
            (void)kira_nt_freelist_insert(fl, best_off, best_sz);
            return KIRA_REG_ERR_NOMEM;
        }
        best_sz = aligned;
    }

    *out_cell_off = best_off;
    if (out_cell_size) {
        *out_cell_size = best_sz;
    }
    return KIRA_REG_OK;
}


/* =========================================================================
 * Refcounted CM_KEY_SECURITY ('sk' / 0x6B73) Dedup Cache (FNV-1a64 + memcmp)
 * ========================================================================= */

#define KIRA_NT_SK_SIG       0x6B73u /* "sk" LE */
#define KIRA_NT_SK_HDR_BYTES 20u     /* sig(2)+res(2)+flink(4)+blink(4)+refcnt(4)+desclen(4) */

typedef struct {
    uint64_t        hash;
    uint32_t        cell_off;
    uint32_t        ref_count;
    uint32_t        desc_len;
    uint8_t        *desc_bytes;
    kira_huge_buf_t desc_buf;
} kira_nt_sk_entry_t;

typedef struct {
    kira_nt_sk_entry_t *entries;
    kira_huge_buf_t     entries_buf;
    uint32_t            count;
    uint32_t            cap;
    uint64_t            hit_count;
    uint64_t            miss_count;
    uint64_t            collision_count;
} kira_nt_sk_cache_t;

/*
 * Contract: kira_nt_sk_fnv1a64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns non-zero 64-bit FNV-1a hash of data[0..len) (maps 0 to 1).
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static uint64_t kira_nt_sk_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    if (!data && len > 0u) {
        return 1u;
    }
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return (h == 0u) ? 1u : h;
}

/*
 * Contract: kira_nt_sk_cache_init
 *   requires:   cache may be NULL (no-op).
 *   ensures:    zero-initializes *cache.
 *   terminates: O(1).
 *   effects:    mutates *cache when non-NULL.
 */
static void kira_nt_sk_cache_init(kira_nt_sk_cache_t *cache) {
    if (!cache) {
        return;
    }
    memset(cache, 0, sizeof(*cache));
}

/*
 * Contract: kira_nt_sk_cache_free
 *   requires:   cache may be NULL (no-op).
 *   ensures:    frees all cached security descriptors and entries array, then zeroes *cache.
 *   terminates: bounded by cache->count.
 *   effects:    releases heap memory and mutates *cache when non-NULL.
 */
static void kira_nt_sk_cache_free(kira_nt_sk_cache_t *cache) {
    if (!cache) {
        return;
    }
    for (uint32_t i = 0u; i < cache->count; ++i) {
        kira_huge_free(&cache->entries[i].desc_buf);
    }
    kira_huge_free(&cache->entries_buf);
    memset(cache, 0, sizeof(*cache));
}

/*
 * Contract: kira_nt_sk_validate_cell
 *   requires:   cell_bytes != NULL when cell_len > 0; out_desc_len may be NULL.
 *   ensures:    validates CM_KEY_SECURITY signature (0x6B73) and descriptor bounds
 *               (KIRA_NT_SK_HDR_BYTES + desc_len <= cell_len).
 *   terminates: O(1).
 *   effects:    writes *out_desc_len if non-NULL.
 */
static int kira_nt_sk_validate_cell(const uint8_t *cell_bytes, size_t cell_len,
                                    uint32_t *out_desc_len) {
    if (!cell_bytes || cell_len < (size_t)KIRA_NT_SK_HDR_BYTES) {
        return KIRA_REG_ERR_SYNTAX;
    }
    uint16_t sig = reg_read_le16(cell_bytes + 0u);
    if (sig != KIRA_NT_SK_SIG) {
        return KIRA_REG_ERR_SYNTAX;
    }
    uint32_t desc_len = reg_read_le32(cell_bytes + 16u);
    if (desc_len == 0u || (size_t)desc_len > cell_len - (size_t)KIRA_NT_SK_HDR_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (out_desc_len) {
        *out_desc_len = desc_len;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: kira_nt_sk_cache_intern
 *   requires:   cache != NULL && desc_bytes != NULL && desc_len > 0 && out_cell_off != NULL.
 *   ensures:    hashes desc_bytes with FNV-1a64 and verifies exact byte equality via memcmp.
 *               On hit, increments ref_count and returns canonical cached cell_off.
 *               On miss, copies desc_bytes into cache with ref_count = 1.
 *   terminates: O(cache->count).
 *   effects:    may allocate/realloc cache storage; mutates *cache, *out_cell_off, *out_dedup_hit.
 */
static int kira_nt_sk_cache_intern(kira_nt_sk_cache_t *cache, uint32_t cell_off,
                                   const uint8_t *desc_bytes, uint32_t desc_len,
                                   uint32_t *out_cell_off, bool *out_dedup_hit) {
    if (!cache || !desc_bytes || desc_len == 0u || !out_cell_off) {
        return KIRA_REG_ERR_ARGS;
    }
    uint64_t h = kira_nt_sk_fnv1a64(desc_bytes, (size_t)desc_len);
    for (uint32_t i = 0u; i < cache->count; ++i) {
        kira_nt_sk_entry_t *e = &cache->entries[i];
        if (e->hash == h) {
            if (e->desc_len == desc_len &&
                memcmp(e->desc_bytes, desc_bytes, (size_t)desc_len) == 0) {
                if (e->ref_count == UINT32_MAX) {
                    return KIRA_REG_ERR_OVERFLOW;
                }
                e->ref_count++;
                cache->hit_count++;
                *out_cell_off = e->cell_off;
                if (out_dedup_hit) {
                    *out_dedup_hit = true;
                }
                return KIRA_REG_OK;
            }
            cache->collision_count++;
        }
    }

    if (cache->count == UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    if (cache->count == cache->cap) {
        uint32_t next_cap = (cache->cap == 0u)
                                ? 16u
                                : (cache->cap <= UINT32_MAX / 2u ? cache->cap * 2u : 0u);
        if (next_cap == 0u || sizeof(kira_nt_sk_entry_t) > SIZE_MAX / (size_t)next_cap) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        size_t next_bytes = (size_t)next_cap * sizeof(kira_nt_sk_entry_t);
        kira_huge_buf_t next_buf;
        if (!kira_huge_alloc(next_bytes, true, &next_buf)) {
            return KIRA_REG_ERR_NOMEM;
        }
        if (cache->entries && cache->count > 0u) {
            memcpy(next_buf.ptr, cache->entries,
                   (size_t)cache->count * sizeof(kira_nt_sk_entry_t));
        }
        kira_huge_free(&cache->entries_buf);
        cache->entries_buf = next_buf;
        cache->entries = (kira_nt_sk_entry_t *)next_buf.ptr;
        cache->cap = next_cap;
    }

    kira_huge_buf_t desc_buf;
    if (!kira_huge_alloc((size_t)desc_len, true, &desc_buf)) {
        return KIRA_REG_ERR_NOMEM;
    }
    memcpy(desc_buf.ptr, desc_bytes, (size_t)desc_len);

    kira_nt_sk_entry_t *slot = &cache->entries[cache->count++];
    slot->hash = h;
    slot->cell_off = cell_off;
    slot->ref_count = 1u;
    slot->desc_len = desc_len;
    slot->desc_bytes = (uint8_t *)desc_buf.ptr;
    slot->desc_buf = desc_buf;
    cache->miss_count++;
    *out_cell_off = cell_off;
    if (out_dedup_hit) {
        *out_dedup_hit = false;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: kira_nt_sk_cache_release
 *   requires:   cache != NULL for lookup; entry ref_count > 0.
 *   ensures:    decrements ref_count for matching cell_off without underflow, removing
 *               and freeing the entry when ref_count reaches 0; returns KIRA_REG_ERR_OVERFLOW
 *               if ref_count is already 0, or KIRA_REG_ERR_NOT_FOUND if absent.
 *   terminates: bounded by cache->count.
 *   effects:    may free entry desc_bytes and mutate *cache.
 */
static int kira_nt_sk_cache_release(kira_nt_sk_cache_t *cache, uint32_t cell_off) {
    if (!cache) {
        return KIRA_REG_ERR_ARGS;
    }
    for (uint32_t i = 0u; i < cache->count; ++i) {
        if (cache->entries[i].cell_off == cell_off) {
            if (cache->entries[i].ref_count == 0u) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            cache->entries[i].ref_count--;
            if (cache->entries[i].ref_count == 0u) {
                kira_huge_free(&cache->entries[i].desc_buf);
                cache->count--;
                if (i < cache->count) {
                    cache->entries[i] = cache->entries[cache->count];
                    memset(&cache->entries[cache->count], 0, sizeof(cache->entries[cache->count]));
                }
            }
            return KIRA_REG_OK;
        }
    }
    return KIRA_REG_ERR_NOT_FOUND;
}

#define KIRA_NT_IDX_SIG_IR        0x6972u /* 'ir' / "ri" index root */
#define KIRA_NT_IDX_SIG_IL        0x696Cu /* 'il' / "li" index leaf */
#define KIRA_NT_IDX_SIG_FL        0x666Cu /* 'fl' / "lf" fast leaf */
#define KIRA_NT_IDX_SIG_HL        0x686Cu /* 'hl' / "lh" hash leaf */
#define KIRA_NT_IDX_MAX_STACK     256u
#define KIRA_NT_IDX_MAX_STEPS     65536u
#define KIRA_NT_IDX_VISITED_CAP   512u
#define KIRA_NT_IDX_VISITED_EMPTY 0xFFFFFFFFu

typedef struct {
    uint32_t cell_off;
    uint32_t depth;
} kira_nt_idx_frame_t;

/*
 * Contract: kira_nt_idx_visited_insert
 *   requires:   visited != NULL with length cap (power of two);
 *               cell_off != KIRA_NT_IDX_VISITED_EMPTY.
 *   ensures:    inserts cell_off into the open-addressing hash set and returns 1
 *               if absent; returns 0 if already present (cycle or duplicate cell);
 *               returns -1 if the table is full.
 *   terminates: bounded by cap linear-probe iterations.
 *   effects:    mutates at most one slot in visited[].
 */
static int kira_nt_idx_visited_insert(uint32_t *visited, uint32_t cap, uint32_t cell_off) {
    if (!visited || cap == 0u || (cap & (cap - 1u)) != 0u ||
        cell_off == KIRA_NT_IDX_VISITED_EMPTY) {
        return -1;
    }
    uint32_t mask = cap - 1u;
    uint32_t idx = ((cell_off >> 2u) * 2654435761u) & mask;
    for (uint32_t probe = 0u; probe < cap; ++probe) {
        uint32_t slot = visited[idx];
        if (slot == cell_off) {
            return 0;
        }
        if (slot == KIRA_NT_IDX_VISITED_EMPTY) {
            visited[idx] = cell_off;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    return -1;
}

/*
 * Contract: reg_nt_offset_in_bounds
 *   requires:   any uint32_t off and bins_size.
 *   ensures:    returns true iff off is non-sentinel, >= KIRA_NT_HBIN_HDR_BYTES,
 *               4-byte aligned, strictly less than bins_size, and leaves >= 8 bytes.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool reg_nt_offset_in_bounds(uint32_t off, uint32_t bins_size) {
    return off != KIRA_NT_IDX_VISITED_EMPTY &&
           off >= KIRA_NT_HBIN_HDR_BYTES &&
           off < bins_size &&
           (off & 3u) == 0u &&
           (bins_size - off) >= 8u;
}

/*
 * Contract: reg_nt_validate_key_cell
 *   requires:   bins_base != NULL pointing to at least bins_size readable bytes.
 *   ensures:    verifies key_off is a valid in-bounds allocated NT cell header
 *               (size negative / high bit set, abs_sz >= 8, abs_sz <= bins_size - key_off).
 *               Returns KIRA_REG_OK, KIRA_REG_ERR_OVERFLOW, or KIRA_REG_ERR_IO.
 *   terminates: O(1).
 *   effects:    none (pure read-only check).
 */
static inline int reg_nt_validate_key_cell(const uint8_t *bins_base, uint32_t bins_size,
                                           uint32_t key_off) {
    if (!reg_nt_offset_in_bounds(key_off, bins_size)) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t kraw = reg_read_le32(bins_base + (size_t)key_off);
    if ((kraw & 0x80000000u) == 0u) {
        return KIRA_REG_ERR_IO;
    }
    uint32_t kabs = 0u - kraw;
    if (kabs < 8u || kabs > bins_size - key_off) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: kira_nt_hive_validate_index
 *   requires:   buf != NULL when len > 0; len >= KIRA_NT_HIVE_BLOCK_BYTES.
 *   ensures:    iteratively validates NT registry index cells ('ir' 0x6972, 'il' 0x696c,
 *               'fl' 0x666c, 'hl' 0x686c) starting at cell_off within hive bins bounds,
 *               verifying allocated cell headers, entry array bounds, child/key cell
 *               bounds, and depth <= min(max_depth, KIRA_NT_IDX_MAX_STACK - 1) with
 *               stack-local visited-cell cycle detection for 'ir' cells and bounded step
 *               count (zero recursion, < 8 KiB stack).
 *   terminates: bounded by KIRA_NT_IDX_MAX_STEPS (65536 iterations) and
 *               KIRA_NT_IDX_VISITED_CAP (512 distinct 'ir' cells).
 *   effects:    none (pure read-only validation).
 */
int kira_nt_hive_validate_index(const uint8_t *buf, size_t len, uint32_t cell_off, uint32_t max_depth) {
    if (!buf) {
        return KIRA_REG_ERR_ARGS;
    }
    if (len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le32(buf + 0x00u) != KIRA_NT_REGF_MAGIC) {
        return KIRA_REG_ERR_SYNTAX;
    }
    uint32_t bins_size = reg_read_le32(buf + 0x28u);
    if (bins_size < KIRA_NT_HIVE_BLOCK_BYTES ||
        (bins_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if ((size_t)bins_size > len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const uint8_t *bins_base = buf + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    uint32_t depth_cap = (max_depth < (KIRA_NT_IDX_MAX_STACK - 1u))
                             ? max_depth
                             : (KIRA_NT_IDX_MAX_STACK - 1u);

    kira_nt_idx_frame_t stack[KIRA_NT_IDX_MAX_STACK];
    uint32_t visited[KIRA_NT_IDX_VISITED_CAP];
    _Static_assert(KIRA_NT_IDX_VISITED_EMPTY == 0xFFFFFFFFu,
                   "memset 0xFF requires VISITED_EMPTY == UINT32_MAX");
    memset(visited, 0xFF, sizeof(visited));
    uint32_t sp = 0u;
    uint32_t steps = 0u;

    stack[sp].cell_off = cell_off;
    stack[sp].depth = 0u;
    sp++;

    while (sp > 0u) {
        if (steps >= KIRA_NT_IDX_MAX_STEPS) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        steps++;

        sp--;
        uint32_t cur_off = stack[sp].cell_off;
        uint32_t cur_depth = stack[sp].depth;

        if (!reg_nt_offset_in_bounds(cur_off, bins_size)) {
            return KIRA_REG_ERR_OVERFLOW;
        }

        uint32_t raw_cell_sz = reg_read_le32(bins_base + (size_t)cur_off);
        if ((raw_cell_sz & 0x80000000u) == 0u) {
            return KIRA_REG_ERR_IO; /* cell must be allocated */
        }
        uint32_t abs_sz = 0u - raw_cell_sz;
        if (abs_sz < 8u || abs_sz > bins_size - cur_off) {
            return KIRA_REG_ERR_OVERFLOW;
        }

        const uint8_t *payload = bins_base + (size_t)cur_off + 4u;
        uint32_t payload_len = abs_sz - 4u;
        uint16_t sig = reg_read_le16(payload + 0u);
        uint16_t count = reg_read_le16(payload + 2u);

        if (sig == KIRA_NT_IDX_SIG_IR) {
            int vis_rc = kira_nt_idx_visited_insert(visited, KIRA_NT_IDX_VISITED_CAP, cur_off);
            if (vis_rc == 0) {
                return KIRA_REG_ERR_SYNTAX; /* cyclic or duplicate 'ir' cell */
            }
            if (vis_rc < 0) {
                return KIRA_REG_ERR_OVERFLOW; /* visited set exhausted */
            }
            if ((uint32_t)count > (payload_len - 4u) / 4u) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            if (count > 0u && cur_depth >= depth_cap) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            for (uint32_t i = 0u; i < (uint32_t)count; ++i) {
                uint32_t child_off = reg_read_le32(payload + 4u + ((size_t)i * 4u));
                if (!reg_nt_offset_in_bounds(child_off, bins_size)) {
                    return KIRA_REG_ERR_OVERFLOW;
                }
                if (child_off == cur_off) {
                    return KIRA_REG_ERR_SYNTAX; /* direct self-cycle in 'ir' */
                }
                if (sp >= KIRA_NT_IDX_MAX_STACK) {
                    return KIRA_REG_ERR_OVERFLOW;
                }
                stack[sp].cell_off = child_off;
                stack[sp].depth = cur_depth + 1u;
                sp++;
            }
        } else if (sig == KIRA_NT_IDX_SIG_IL) {
            if ((uint32_t)count > (payload_len - 4u) / 4u) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            for (uint32_t i = 0u; i < (uint32_t)count; ++i) {
                uint32_t key_off = reg_read_le32(payload + 4u + ((size_t)i * 4u));
                if (key_off == cur_off) {
                    return KIRA_REG_ERR_SYNTAX; /* self-referencing key leaf */
                }
                int krc = reg_nt_validate_key_cell(bins_base, bins_size, key_off);
                if (krc != KIRA_REG_OK) {
                    return krc;
                }
            }
        } else if (sig == KIRA_NT_IDX_SIG_FL || sig == KIRA_NT_IDX_SIG_HL) {
            if ((uint32_t)count > (payload_len - 4u) / 8u) {
                return KIRA_REG_ERR_OVERFLOW;
            }
            for (uint32_t i = 0u; i < (uint32_t)count; ++i) {
                uint32_t key_off = reg_read_le32(payload + 4u + ((size_t)i * 8u));
                if (key_off == cur_off) {
                    return KIRA_REG_ERR_SYNTAX; /* self-referencing key leaf */
                }
                int krc = reg_nt_validate_key_cell(bins_base, bins_size, key_off);
                if (krc != KIRA_REG_OK) {
                    return krc;
                }
            }
        } else {
            return KIRA_REG_ERR_SYNTAX;
        }
    }

    return KIRA_REG_OK;
}

/*
 * Contract: reg_hive_v2_valid_meta
 *   requires:   hive may be NULL.
 *   ensures:    returns true iff hive has valid magic, non-NULL directory/bins,
 *               0 < bin_count <= bin_cap, power-of-two index_cap with matching index_mask,
 *               index_used < index_cap, and 2 MiB MADV_HUGEPAGE directory mapping invariants.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool reg_hive_v2_valid_meta(const kira_hive_v2_t *hive) {
    if (!hive || hive->magic != KIRA_HIVE_V2_MAGIC || !hive->dir_ptr || !hive->bins ||
        hive->bin_count == 0u || hive->bin_count > hive->bin_cap ||
        !kira_huge_truss_is_pow2((size_t)hive->index_cap) ||
        hive->index_mask != (hive->index_cap - 1u) ||
        hive->index_used >= hive->index_cap ||
        hive->index_cap > UINT32_MAX / (uint32_t)sizeof(kira_hive_idx_slot_t)) {
        return false;
    }
    if (hive->dir_mapped_len > 0u) {
        size_t dir_min_bytes = (size_t)hive->index_cap * sizeof(kira_hive_idx_slot_t);
        if (hive->dir_mapped_len < KIRA_HUGEPAGE_SIZE ||
            hive->dir_mapped_len < dir_min_bytes ||
            !kira_huge_truss_range_valid(hive->dir_ptr, hive->dir_mapped_len) ||
            !kira_huge_truss_is_aligned(hive->dir_ptr, KIRA_HUGEPAGE_SIZE)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: reg_hive_v2_valid_bin_hdr
 *   requires:   b and bhdr may be NULL.
 *   ensures:    returns true iff bin metadata and mapped header agree on magic,
 *               bin_id, capacity (>= 2 MiB), used_bytes, cell_count, and bin_crc32c, with
 *               sizeof(kira_hive_bin_hdr_t) <= bhdr->used_bytes <= bhdr->capacity and
 *               2 MiB MADV_HUGEPAGE mapping invariants when mapped_len > 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool reg_hive_v2_valid_bin_hdr(const kira_hive_bin_t *b, uint32_t bin_id,
                                      const kira_hive_bin_hdr_t *bhdr) {
    if (!b || !b->ptr || !bhdr ||
        b->capacity < KIRA_HIVE_V2_BIN_BYTES ||
        b->capacity < (uint32_t)sizeof(kira_hive_bin_hdr_t) ||
        bhdr->magic != KIRA_HIVE_BIN_MAGIC || bhdr->bin_id != bin_id ||
        bhdr->capacity != b->capacity || bhdr->used_bytes != b->used_bytes ||
        bhdr->cell_count != b->cell_count ||
        bhdr->used_bytes < (uint32_t)sizeof(kira_hive_bin_hdr_t) ||
        bhdr->used_bytes > bhdr->capacity ||
        bhdr->bin_crc32c != b->bin_crc32c) {
        return false;
    }
    if (b->mapped_len > 0u) {
        if (b->mapped_len < KIRA_HUGEPAGE_SIZE ||
            b->mapped_len < (size_t)b->capacity ||
            !kira_huge_truss_range_valid(b->ptr, b->mapped_len) ||
            !kira_huge_truss_is_aligned(b->ptr, KIRA_HUGEPAGE_SIZE)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: reg_hive_v2_compute_cell_crc
 *   requires:   cell != NULL; kv_data != NULL when cell->key_len + cell->val_len > 0.
 *   ensures:    returns Castagnoli CRC32C over cell metadata (key_hash, xxh32_hash,
 *               key_len, val_len), exact key bytes, and value payload bytes.
 *   terminates: O(cell->key_len + cell->val_len).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_compute_cell_crc(const kira_hive_cell_v2_t *cell, const uint8_t *kv_data) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &cell->key_hash, sizeof(cell->key_hash));
    crc = reg_crc32c_update(crc, &cell->xxh32_hash, sizeof(cell->xxh32_hash));
    crc = reg_crc32c_update(crc, &cell->key_len, sizeof(cell->key_len));
    crc = reg_crc32c_update(crc, &cell->val_len, sizeof(cell->val_len));
    if (cell->key_len > 0u && kv_data) {
        crc = reg_crc32c_update(crc, kv_data, (size_t)cell->key_len);
    }
    if (cell->val_len > 0u && kv_data) {
        crc = reg_crc32c_update(crc, kv_data + cell->key_len, (size_t)cell->val_len);
    }
    return ~crc;
}

/*
 * Contract: reg_hive_v2_compute_bin_hdr_crc
 *   requires:   hdr != NULL.
 *   ensures:    returns Castagnoli CRC32C over the 6 immutable/metadata bin header fields.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_compute_bin_hdr_crc(const kira_hive_bin_hdr_t *hdr) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &hdr->magic, sizeof(hdr->magic));
    crc = reg_crc32c_update(crc, &hdr->bin_id, sizeof(hdr->bin_id));
    crc = reg_crc32c_update(crc, &hdr->capacity, sizeof(hdr->capacity));
    crc = reg_crc32c_update(crc, &hdr->used_bytes, sizeof(hdr->used_bytes));
    crc = reg_crc32c_update(crc, &hdr->cell_count, sizeof(hdr->cell_count));
    crc = reg_crc32c_update(crc, &hdr->epoch, sizeof(hdr->epoch));
    return ~crc;
}

/*
 * Contract: reg_hive_v2_compute_bin_crc
 *   requires:   hdr != NULL && bin_base != NULL;
 *               sizeof(*hdr) <= hdr->used_bytes <= hdr->capacity.
 *   ensures:    returns hdr_crc ^ payload_crc (Castagnoli CRC32C), enabling O(cell_total)
 *               incremental updates on append without scanning prior bin bytes.
 *   terminates: O(hdr->used_bytes).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_compute_bin_crc(const kira_hive_bin_hdr_t *hdr, const uint8_t *bin_base) {
    uint32_t hdr_crc = reg_hive_v2_compute_bin_hdr_crc(hdr);
    uint32_t payload_crc = 0u;
    if (hdr->used_bytes > (uint32_t)sizeof(kira_hive_bin_hdr_t)) {
        size_t payload_bytes = (size_t)(hdr->used_bytes - (uint32_t)sizeof(kira_hive_bin_hdr_t));
        payload_crc = ~reg_crc32c_update(0xFFFFFFFFu,
                                         bin_base + sizeof(kira_hive_bin_hdr_t),
                                         payload_bytes);
    }
    return hdr_crc ^ payload_crc;
}

/*
 * Contract: reg_hive_v2_compute_dir_meta_crc
 *   requires:   hive != NULL.
 *   ensures:    returns Castagnoli CRC32C over hive scalar directory metadata fields.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_compute_dir_meta_crc(const kira_hive_v2_t *hive) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &hive->magic, sizeof(hive->magic));
    crc = reg_crc32c_update(crc, &hive->epoch, sizeof(hive->epoch));
    crc = reg_crc32c_update(crc, &hive->bin_count, sizeof(hive->bin_count));
    crc = reg_crc32c_update(crc, &hive->cell_count, sizeof(hive->cell_count));
    crc = reg_crc32c_update(crc, &hive->index_cap, sizeof(hive->index_cap));
    crc = reg_crc32c_update(crc, &hive->index_used, sizeof(hive->index_used));
    crc = reg_crc32c_update(crc, &hive->total_payload_bytes, sizeof(hive->total_payload_bytes));
    crc = reg_crc32c_update(crc, &hive->total_allocated_bytes, sizeof(hive->total_allocated_bytes));
    return ~crc;
}

/*
 * Contract: reg_hive_v2_bin_tag
 *   requires:   b != NULL.
 *   ensures:    returns position-bound Castagnoli CRC32C tag for bin descriptor b at bin_id.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_bin_tag(uint32_t bin_id, const kira_hive_bin_t *b) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &bin_id, sizeof(bin_id));
    crc = reg_crc32c_update(crc, &b->capacity, sizeof(b->capacity));
    crc = reg_crc32c_update(crc, &b->used_bytes, sizeof(b->used_bytes));
    crc = reg_crc32c_update(crc, &b->cell_count, sizeof(b->cell_count));
    crc = reg_crc32c_update(crc, &b->bin_crc32c, sizeof(b->bin_crc32c));
    return ~crc;
}

/*
 * Contract: reg_hive_v2_slot_tag
 *   requires:   s != NULL.
 *   ensures:    returns position-bound Castagnoli CRC32C tag for directory slot *s at slot_idx.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_slot_tag(uint32_t slot_idx, const kira_hive_idx_slot_t *s) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &slot_idx, sizeof(slot_idx));
    crc = reg_crc32c_update(crc, s, sizeof(*s));
    return ~crc;
}

/*
 * Contract: reg_hive_v2_compute_dir_crc
 *   requires:   hive != NULL.
 *   ensures:    returns meta_crc ^ XOR(bin_tags) ^ XOR(slot_tags), enabling O(1) incremental
 *               updates on put while catching any single-byte directory or bin-table tamper in verify.
 *   terminates: O(hive->bin_count + hive->index_cap).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_v2_compute_dir_crc(const kira_hive_v2_t *hive) {
    uint32_t acc = reg_hive_v2_compute_dir_meta_crc(hive);
    if (hive->bins) {
        for (uint32_t i = 0u; i < hive->bin_count; ++i) {
            acc ^= reg_hive_v2_bin_tag(i, &hive->bins[i]);
        }
    }
    if (hive->dir_ptr && hive->index_cap > 0u) {
        const kira_hive_idx_slot_t *slots = (const kira_hive_idx_slot_t *)hive->dir_ptr;
        for (uint32_t i = 0u; i < hive->index_cap; ++i) {
            acc ^= reg_hive_v2_slot_tag(i, &slots[i]);
        }
    }
    return acc;
}

/*
 * Contract: reg_hive_v2_alloc_bin
 *   requires:   hive != NULL; min_bytes > 0.
 *   ensures:    allocates a >= 2 MiB HugePage-advised bin via kira_huge_alloc_tier
 *               (aligned to 2 MiB multiples up to UINT32_MAX), initializes its CRC32C-sealed header, and appends it
 *               to hive->bins; returns KIRA_REG_OK or negative error without partial
 *               bin_count bump.
 *   terminates: O(1) amortized (bin array growth + single mmap/alloc).
 *   effects:    mutates *hive (reallocs hive->bins, maps HugePage bin via kira_huge_alloc_tier).
 */
static int reg_hive_v2_alloc_bin(kira_hive_v2_t *hive, uint32_t min_bytes) {
    if (!hive) {
        return KIRA_REG_ERR_ARGS;
    }
    size_t req = KIRA_HIVE_V2_BIN_BYTES;
    if ((size_t)min_bytes > req) {
        req = kira_huge_align_up((size_t)min_bytes, KIRA_HUGEPAGE_SIZE);
        if (req == 0u || req > (size_t)UINT32_MAX) {
            return KIRA_REG_ERR_OVERFLOW;
        }
    }
    if (hive->total_allocated_bytes > UINT64_MAX - (uint64_t)req) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    if (hive->bin_count == hive->bin_cap) {
        size_t max_elems = SIZE_MAX / sizeof(kira_hive_bin_t);
        if (hive->bin_cap > UINT32_MAX / 2u) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t next_cap = hive->bin_cap ? (hive->bin_cap * 2u) : 16u;
        if (next_cap <= hive->bin_cap || (size_t)next_cap > max_elems) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        size_t next_bytes = (size_t)next_cap * sizeof(kira_hive_bin_t);
        kira_huge_tier_t btier = kira_huge_select_tier(next_bytes);
        kira_huge_buf_t next_bins_buf;
        if (!kira_huge_alloc_tier(next_bytes, btier, true, &next_bins_buf) ||
            !next_bins_buf.ptr) {
            return KIRA_REG_ERR_NOMEM;
        }
        if (hive->bins && hive->bin_count > 0u) {
            memcpy(next_bins_buf.ptr, hive->bins,
                   (size_t)hive->bin_count * sizeof(kira_hive_bin_t));
        }
        kira_huge_buf_t old_bins_buf;
        old_bins_buf.ptr = hive->bins;
        old_bins_buf.mapped_len = hive->bins_mapped_len;
        old_bins_buf.hugepage_hint = hive->bins_hugepage_hint;
        kira_huge_free(&old_bins_buf);
        hive->bins = (kira_hive_bin_t *)next_bins_buf.ptr;
        hive->bins_mapped_len = next_bins_buf.mapped_len;
        hive->bins_hugepage_hint = next_bins_buf.hugepage_hint;
        hive->bin_cap = next_cap;
    }

    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc_tier(req, KIRA_HUGE_TIER_2M, true, &hbuf) ||
        !kira_huge_truss_buf_valid(&hbuf, req)) {
        kira_huge_free(&hbuf);
        return KIRA_REG_ERR_NOMEM;
    }

    uint32_t bin_id = hive->bin_count;
    kira_hive_bin_hdr_t *hdr = (kira_hive_bin_hdr_t *)hbuf.ptr;
    hdr->magic = KIRA_HIVE_BIN_MAGIC;
    hdr->bin_id = bin_id;
    hdr->capacity = (uint32_t)req;
    hdr->used_bytes = (uint32_t)sizeof(kira_hive_bin_hdr_t);
    hdr->cell_count = 0u;
    hdr->epoch = hive->epoch;
    hdr->bin_crc32c = reg_hive_v2_compute_bin_crc(hdr, (const uint8_t *)hbuf.ptr);

    kira_hive_bin_t *b = &hive->bins[bin_id];
    b->ptr = hbuf.ptr;
    b->mapped_len = hbuf.mapped_len;
    b->capacity = (uint32_t)req;
    b->used_bytes = hdr->used_bytes;
    b->cell_count = 0u;
    b->bin_crc32c = hdr->bin_crc32c;
    b->hugepage_hint = hbuf.hugepage_hint;

    hive->bin_count++;
    hive->total_allocated_bytes += (uint64_t)req;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_hive_v2_grow_index
 *   requires:   hive != NULL && hive->dir_ptr != NULL.
 *   ensures:    doubles index_cap in a 2 MiB HugePage arena and rehashes all slots.
 *   terminates: O(hive->index_cap).
 *   effects:    allocates new HugePage arena, frees old arena, mutates *hive.
 */
static int reg_hive_v2_grow_index(kira_hive_v2_t *hive) {
    if (hive->index_cap > UINT32_MAX / 2u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t new_cap = hive->index_cap * 2u;
    if (new_cap > UINT32_MAX / (uint32_t)sizeof(kira_hive_idx_slot_t)) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t needed_bytes = (size_t)new_cap * sizeof(kira_hive_idx_slot_t);
    size_t alloc_bytes = (needed_bytes < KIRA_HUGEPAGE_SIZE)
                             ? KIRA_HUGEPAGE_SIZE
                             : kira_huge_align_up(needed_bytes, KIRA_HUGEPAGE_SIZE);
    if (alloc_bytes == 0u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    kira_huge_buf_t new_dir;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &new_dir) ||
        !kira_huge_truss_buf_valid(&new_dir, alloc_bytes)) {
        kira_huge_free(&new_dir);
        return KIRA_REG_ERR_NOMEM;
    }

    const kira_hive_idx_slot_t *old_slots = (const kira_hive_idx_slot_t *)hive->dir_ptr;
    kira_hive_idx_slot_t *new_slots = (kira_hive_idx_slot_t *)new_dir.ptr;
    uint32_t new_mask = new_cap - 1u;

    for (uint32_t i = 0u; i < hive->index_cap; ++i) {
        const kira_hive_idx_slot_t *src = &old_slots[i];
        if (src->key_hash == 0u) {
            continue;
        }
        uint32_t idx = (src->key_hash ^ src->xxh32_hash) & new_mask;
        while (new_slots[idx].key_hash != 0u) {
            idx = (idx + 1u) & new_mask;
        }
        new_slots[idx] = *src;
    }

    kira_huge_buf_t old_dir;
    old_dir.ptr = hive->dir_ptr;
    old_dir.mapped_len = hive->dir_mapped_len;
    old_dir.hugepage_hint = hive->dir_hugepage_hint;
    kira_huge_free(&old_dir);

    hive->dir_ptr = new_dir.ptr;
    hive->dir_mapped_len = new_dir.mapped_len;
    hive->dir_hugepage_hint = new_dir.hugepage_hint;
    hive->index_cap = new_cap;
    hive->index_mask = new_mask;
    hive->dir_crc32c = reg_hive_v2_compute_dir_crc(hive);
    return KIRA_REG_OK;
}

/*
 * Contract: reg_hive_v2_find_slot
 *   requires:   hive != NULL && hive->dir_ptr != NULL && key_hash != 0;
 *               key != NULL when key_len > 0.
 *   ensures:    probes open-addressing table and verifies exact key bytes against
 *               the backing bin cell to prevent hash-collision aliasing; fails closed
 *               with *out_err != KIRA_REG_OK on corrupt slot/cell metadata; records
 *               first empty slot in *out_slot_idx when not found.
 *   terminates: bounded by hive->index_cap.
 *   effects:    writes optional *out_slot_idx and *out_err.
 */
static kira_hive_idx_slot_t *reg_hive_v2_find_slot(const kira_hive_v2_t *hive,
                                                   const void *key,
                                                   uint32_t key_len,
                                                   uint32_t key_hash,
                                                   uint32_t xxh32_hash,
                                                   uint32_t *out_slot_idx,
                                                   int *out_err) {
    if (out_err) {
        *out_err = KIRA_REG_OK;
    }
    kira_hive_idx_slot_t *slots = (kira_hive_idx_slot_t *)hive->dir_ptr;
    uint32_t idx = (key_hash ^ xxh32_hash) & hive->index_mask;
    for (uint32_t probe = 0u; probe < hive->index_cap; ++probe) {
        kira_hive_idx_slot_t *s = &slots[idx];
        if (s->key_hash == 0u) {
            if (out_slot_idx) {
                *out_slot_idx = idx;
            }
            return NULL;
        }
        if (s->key_hash == key_hash && s->xxh32_hash == xxh32_hash && s->key_len == key_len) {
            if (s->bin_id >= hive->bin_count) {
                if (out_err) {
                    *out_err = KIRA_REG_ERR_OVERFLOW;
                }
                return NULL;
            }
            const kira_hive_bin_t *b = &hive->bins[s->bin_id];
            const uint8_t *bin_base = (const uint8_t *)b->ptr;
            const kira_hive_bin_hdr_t *bhdr = (const kira_hive_bin_hdr_t *)bin_base;
            if (!reg_hive_v2_valid_bin_hdr(b, s->bin_id, bhdr)) {
                if (out_err) {
                    *out_err = KIRA_REG_ERR_IO;
                }
                return NULL;
            }
            if (s->cell_offset < (uint32_t)sizeof(kira_hive_bin_hdr_t) ||
                s->cell_offset > bhdr->used_bytes ||
                bhdr->used_bytes - s->cell_offset < (uint32_t)sizeof(kira_hive_cell_v2_t)) {
                if (out_err) {
                    *out_err = KIRA_REG_ERR_OVERFLOW;
                }
                return NULL;
            }
            const kira_hive_cell_v2_t *cell =
                (const kira_hive_cell_v2_t *)(bin_base + s->cell_offset);
            uint32_t kv_off = s->cell_offset + (uint32_t)sizeof(kira_hive_cell_v2_t);
            if (cell->magic != KIRA_HIVE_CELL_MAGIC || (cell->serial & 1u) != 0u ||
                cell->key_hash != s->key_hash || cell->xxh32_hash != s->xxh32_hash ||
                cell->key_len != s->key_len || cell->val_len != s->val_len ||
                cell->serial != s->serial) {
                if (out_err) {
                    *out_err = KIRA_REG_ERR_IO;
                }
                return NULL;
            }
            if (cell->key_len > bhdr->used_bytes - kv_off ||
                cell->val_len > bhdr->used_bytes - kv_off - cell->key_len) {
                if (out_err) {
                    *out_err = KIRA_REG_ERR_OVERFLOW;
                }
                return NULL;
            }
            if (key_len == 0u || memcmp(bin_base + kv_off, key, (size_t)key_len) == 0) {
                if (out_slot_idx) {
                    *out_slot_idx = idx;
                }
                return s;
            }
        }
        idx = (idx + 1u) & hive->index_mask;
    }
    if (out_err) {
        *out_err = KIRA_REG_ERR_NOMEM;
    }
    return NULL;
}

/*
 * Contract: kira_hive_v2_init
 *   requires:   hive != NULL.
 *   ensures:    initializes ~96 B handle with 2 MiB MADV_HUGEPAGE directory/index arena
 *               and initial 2 MiB MADV_HUGEPAGE bin, sealed by bin_crc32c and dir_crc32c.
 *   terminates: O(1).
 *   effects:    allocates 2 MiB HugePage mappings via kira_huge_alloc_tier.
 */
int kira_hive_v2_init(kira_hive_v2_t *hive) {
    if (!hive) {
        return KIRA_REG_ERR_ARGS;
    }
    memset(hive, 0, sizeof(*hive));

    kira_huge_buf_t dir_buf;
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &dir_buf) ||
        !kira_huge_truss_buf_valid(&dir_buf, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&dir_buf);
        return KIRA_REG_ERR_NOMEM;
    }

    hive->magic = KIRA_HIVE_V2_MAGIC;
    hive->epoch = 1u;
    hive->dir_ptr = dir_buf.ptr;
    hive->dir_mapped_len = dir_buf.mapped_len;
    hive->dir_hugepage_hint = dir_buf.hugepage_hint;
    hive->index_cap = KIRA_HIVE_V2_INIT_INDEX_CAP;
    hive->index_mask = KIRA_HIVE_V2_INIT_INDEX_CAP - 1u;
    hive->index_used = 0u;

    int rc = reg_hive_v2_alloc_bin(hive, KIRA_HIVE_V2_BIN_BYTES);
    if (rc != KIRA_REG_OK) {
        kira_huge_free(&dir_buf);
        memset(hive, 0, sizeof(*hive));
        return rc;
    }

    hive->dir_crc32c = reg_hive_v2_compute_dir_crc(hive);
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_free
 *   requires:   hive != NULL (no-op if NULL).
 *   ensures:    unmaps all 2 MiB HugePage bins and directory arena, frees bin table, zeroes *hive.
 *   terminates: bounded by bin_count.
 *   effects:    releases all mappings and heap allocations.
 */
void kira_hive_v2_free(kira_hive_v2_t *hive) {
    if (!hive) {
        return;
    }
    if (hive->bins) {
        for (uint32_t i = 0u; i < hive->bin_count; ++i) {
            kira_huge_buf_t b;
            b.ptr = hive->bins[i].ptr;
            b.mapped_len = hive->bins[i].mapped_len;
            b.hugepage_hint = hive->bins[i].hugepage_hint;
            kira_huge_free(&b);
        }
        kira_huge_buf_t bins_buf;
        bins_buf.ptr = hive->bins;
        bins_buf.mapped_len = hive->bins_mapped_len;
        bins_buf.hugepage_hint = hive->bins_hugepage_hint;
        kira_huge_free(&bins_buf);
    }

    kira_huge_buf_t dir_buf;
    dir_buf.ptr = hive->dir_ptr;
    dir_buf.mapped_len = hive->dir_mapped_len;
    dir_buf.hugepage_hint = hive->dir_hugepage_hint;
    kira_huge_free(&dir_buf);

    memset(hive, 0, sizeof(*hive));
}

/*
 * Contract: kira_hive_v2_put
 *   requires:   hive != NULL; key != NULL when key_len > 0; val != NULL when val_len > 0.
 *   ensures:    O(1) metadata/header validation; stores exact key bytes and payload in a
 *               >= 2 MiB HugePage bin (aligned to 2 MiB multiples), updates O(1) FNV-1a/XXH32 hash index
 *               with exact key-byte matching, and incrementally updates cell_crc32c,
 *               bin_crc32c (O(cell_total)), and dir_crc32c (O(1)) without full-dir/bin scans.
 *   terminates: O(1) amortized (O(N) on rare power-of-two index rehash).
 *   effects:    mutates *hive, bin memory, and directory memory.
 */
int kira_hive_v2_put(kira_hive_v2_t *hive, const void *key, size_t key_len,
                     const void *val, uint32_t val_len) {
    if (!hive || (!key && key_len > 0u) || (!val && val_len > 0u)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (!reg_hive_v2_valid_meta(hive)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (key_len > (size_t)UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t klen32 = (uint32_t)key_len;
    if (klen32 > UINT32_MAX - val_len) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t kv_len = klen32 + val_len;
    if (kv_len > UINT32_MAX - 7u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t aligned_kv = reg_align_up8_u32(kv_len);
    if (aligned_kv > UINT32_MAX - (uint32_t)sizeof(kira_hive_cell_v2_t)) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t cell_total = (uint32_t)sizeof(kira_hive_cell_v2_t) + aligned_kv;
    if (cell_total > UINT32_MAX - (uint32_t)sizeof(kira_hive_bin_hdr_t)) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (hive->epoch == UINT64_MAX ||
        hive->total_payload_bytes > UINT64_MAX - (uint64_t)val_len) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint32_t key_hash = reg_hive_v2_key_fnv1a(key, key_len);
    uint32_t xxh32_hash = kira_hive_xxh32(key, key_len, 0x9E3779B1u);

    uint32_t slot_idx = 0u;
    int find_err = KIRA_REG_OK;
    kira_hive_idx_slot_t *existing = reg_hive_v2_find_slot(
        hive, key, klen32, key_hash, xxh32_hash, &slot_idx, &find_err);
    if (find_err != KIRA_REG_OK) {
        return find_err;
    }
    if (!existing && hive->cell_count == UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (existing && existing->serial > UINT32_MAX - 2u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (!existing && (uint64_t)(hive->index_used + 1u) * 10ULL >= (uint64_t)hive->index_cap * 7ULL) {
        int grc = reg_hive_v2_grow_index(hive);
        if (grc != KIRA_REG_OK) {
            return grc;
        }
        existing = reg_hive_v2_find_slot(
            hive, key, klen32, key_hash, xxh32_hash, &slot_idx, &find_err);
        if (find_err != KIRA_REG_OK) {
            return find_err;
        }
    }

    uint32_t old_meta_crc = reg_hive_v2_compute_dir_meta_crc(hive);
    bool new_bin_added = false;

    uint32_t target_bin_id = hive->bin_count - 1u;
    kira_hive_bin_t *target_bin = &hive->bins[target_bin_id];
    if (!target_bin->ptr || target_bin->used_bytes > target_bin->capacity) {
        return KIRA_REG_ERR_IO;
    }
    if (cell_total > target_bin->capacity - target_bin->used_bytes) {
        uint32_t min_bin_bytes = (uint32_t)sizeof(kira_hive_bin_hdr_t) + cell_total;
        int brc = reg_hive_v2_alloc_bin(hive, min_bin_bytes);
        if (brc != KIRA_REG_OK) {
            return brc;
        }
        new_bin_added = true;
        target_bin_id = hive->bin_count - 1u;
        target_bin = &hive->bins[target_bin_id];
    }

    uint8_t *bin_base = (uint8_t *)target_bin->ptr;
    kira_hive_bin_hdr_t *bhdr = (kira_hive_bin_hdr_t *)bin_base;
    if (!reg_hive_v2_valid_bin_hdr(target_bin, target_bin_id, bhdr)) {
        return KIRA_REG_ERR_IO;
    }
    if (bhdr->cell_count == UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint32_t old_bin_tag = new_bin_added ? 0u : reg_hive_v2_bin_tag(target_bin_id, target_bin);
    uint32_t old_hdr_crc = reg_hive_v2_compute_bin_hdr_crc(bhdr);
    uint32_t old_payload_crc = bhdr->bin_crc32c ^ old_hdr_crc;
    uint32_t raw_payload = (bhdr->used_bytes > (uint32_t)sizeof(kira_hive_bin_hdr_t))
                               ? (~old_payload_crc)
                               : 0xFFFFFFFFu;

    uint32_t cell_offset = bhdr->used_bytes;
    kira_hive_cell_v2_t *cell = (kira_hive_cell_v2_t *)(bin_base + cell_offset);
    uint32_t kv_off = cell_offset + (uint32_t)sizeof(kira_hive_cell_v2_t);
    uint32_t next_serial = existing ? (existing->serial + 2u) : 2u;

    cell->magic = KIRA_HIVE_CELL_MAGIC;
    cell->serial = next_serial - 1u; /* odd = write in progress */
    cell->key_hash = key_hash;
    cell->xxh32_hash = xxh32_hash;
    cell->key_len = klen32;
    cell->val_len = val_len;
    cell->reserved = 0u;
    if (klen32 > 0u) {
        memcpy(bin_base + kv_off, key, (size_t)klen32);
    }
    if (val_len > 0u) {
        memcpy(bin_base + kv_off + klen32, val, (size_t)val_len);
    }
    if (aligned_kv > kv_len) {
        memset(bin_base + kv_off + kv_len, 0, (size_t)(aligned_kv - kv_len));
    }
    cell->cell_crc32c = reg_hive_v2_compute_cell_crc(cell, bin_base + kv_off);
    cell->serial = next_serial; /* even = committed */

    raw_payload = reg_crc32c_update(raw_payload, bin_base + cell_offset, (size_t)cell_total);
    uint32_t new_payload_crc = ~raw_payload;

    hive->epoch++;
    bhdr->used_bytes = cell_offset + cell_total;
    bhdr->cell_count++;
    bhdr->epoch = hive->epoch;
    bhdr->bin_crc32c = reg_hive_v2_compute_bin_hdr_crc(bhdr) ^ new_payload_crc;

    target_bin->used_bytes = bhdr->used_bytes;
    target_bin->cell_count = bhdr->cell_count;
    target_bin->bin_crc32c = bhdr->bin_crc32c;

    kira_hive_idx_slot_t *slots = (kira_hive_idx_slot_t *)hive->dir_ptr;
    kira_hive_idx_slot_t *slot = existing ? existing : &slots[slot_idx];
    uint32_t old_slot_tag = reg_hive_v2_slot_tag(slot_idx, slot);
    if (!existing) {
        hive->index_used++;
        hive->cell_count++;
    }
    slot->key_hash = key_hash;
    slot->xxh32_hash = xxh32_hash;
    slot->key_len = klen32;
    slot->bin_id = target_bin_id;
    slot->cell_offset = cell_offset;
    slot->val_len = val_len;
    slot->serial = next_serial;

    hive->total_payload_bytes += (uint64_t)val_len;

    uint32_t new_meta_crc = reg_hive_v2_compute_dir_meta_crc(hive);
    uint32_t new_bin_tag = reg_hive_v2_bin_tag(target_bin_id, target_bin);
    uint32_t new_slot_tag = reg_hive_v2_slot_tag(slot_idx, slot);
    hive->dir_crc32c ^= old_meta_crc ^ new_meta_crc ^
                        old_bin_tag ^ new_bin_tag ^
                        old_slot_tag ^ new_slot_tag;
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_get
 *   requires:   hive != NULL && out_len != NULL; key != NULL when key_len > 0.
 *   ensures:    O(1) FNV-1a/XXH32 lookup with O(1) metadata/header validation, exact
 *               key-byte verification, per-cell cell_crc32c verification, and bounded
 *               copy into out_buf[0..cap) (zero full-dir or full-bin CRC32C scan).
 *   terminates: O(1) expected + O(key_len + val_len) for cell CRC/copy.
 *   effects:    writes *out_len and optional *out_buf.
 */
int kira_hive_v2_get(const kira_hive_v2_t *hive, const void *key, size_t key_len,
                     void *out_buf, uint32_t cap, uint32_t *out_len) {
    if (!hive || (!key && key_len > 0u) || !out_len) {
        return KIRA_REG_ERR_ARGS;
    }
    if (!reg_hive_v2_valid_meta(hive)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (key_len > (size_t)UINT32_MAX) {
        return KIRA_REG_ERR_NOT_FOUND;
    }

    uint32_t klen32 = (uint32_t)key_len;
    uint32_t key_hash = reg_hive_v2_key_fnv1a(key, key_len);
    uint32_t xxh32_hash = kira_hive_xxh32(key, key_len, 0x9E3779B1u);
    int find_err = KIRA_REG_OK;
    const kira_hive_idx_slot_t *slot = reg_hive_v2_find_slot(
        hive, key, klen32, key_hash, xxh32_hash, NULL, &find_err);
    if (find_err != KIRA_REG_OK) {
        return find_err;
    }
    if (!slot) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    if (slot->bin_id >= hive->bin_count) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const kira_hive_bin_t *b = &hive->bins[slot->bin_id];
    const uint8_t *bin_base = (const uint8_t *)b->ptr;
    const kira_hive_bin_hdr_t *bhdr = (const kira_hive_bin_hdr_t *)bin_base;
    if (!reg_hive_v2_valid_bin_hdr(b, slot->bin_id, bhdr)) {
        return KIRA_REG_ERR_IO;
    }
    if (slot->cell_offset < (uint32_t)sizeof(kira_hive_bin_hdr_t) ||
        slot->cell_offset > bhdr->used_bytes ||
        bhdr->used_bytes - slot->cell_offset < (uint32_t)sizeof(kira_hive_cell_v2_t)) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const kira_hive_cell_v2_t *cell = (const kira_hive_cell_v2_t *)(bin_base + slot->cell_offset);
    if (cell->magic != KIRA_HIVE_CELL_MAGIC || (cell->serial & 1u) != 0u ||
        cell->key_hash != key_hash || cell->xxh32_hash != xxh32_hash ||
        cell->key_len != klen32 || cell->serial != slot->serial ||
        cell->val_len != slot->val_len) {
        return KIRA_REG_ERR_IO;
    }
    uint32_t kv_off = slot->cell_offset + (uint32_t)sizeof(kira_hive_cell_v2_t);
    if (cell->key_len > bhdr->used_bytes - kv_off ||
        cell->val_len > bhdr->used_bytes - kv_off - cell->key_len) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (cell->cell_crc32c != reg_hive_v2_compute_cell_crc(cell, bin_base + kv_off)) {
        return KIRA_REG_ERR_IO;
    }
    if (klen32 > 0u && memcmp(bin_base + kv_off, key, (size_t)klen32) != 0) {
        return KIRA_REG_ERR_IO;
    }

    *out_len = cell->val_len;
    if (cell->val_len > cap) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (cell->val_len > 0u) {
        if (!out_buf) {
            return KIRA_REG_ERR_ARGS;
        }
        memcpy(out_buf, bin_base + kv_off + cell->key_len, cell->val_len);
    }
    return KIRA_REG_OK;
}

/*
 * Contract: reg_hive_v2_anomaly_score_i8
 *   requires:   hive may be NULL.
 *   ensures:    pure 0-float INT8 anomaly score in [0, 127]; returns 127
 *               (fail-closed) on NULL, corrupt magic, non-pow2 index_cap,
 *               dir_crc32c mismatch, or invalid bin metadata.
 *   terminates: bounded by hive->bin_count.
 *   effects:    none (pure, zero float, zero BSS).
 */
static int8_t reg_hive_v2_anomaly_score_i8(const kira_hive_v2_t *hive) {
    if (!reg_hive_v2_valid_meta(hive)) {
        return 127;
    }
    if (hive->dir_crc32c != reg_hive_v2_compute_dir_crc(hive)) {
        return 127;
    }

    int32_t score = 0;
    if (!hive->dir_hugepage_hint) {
        score += 8;
    }
    if ((uint64_t)hive->index_used * 10ULL >= (uint64_t)hive->index_cap * 8ULL) {
        score += 16;
    } else if ((uint64_t)hive->index_used * 10ULL >= (uint64_t)hive->index_cap * 7ULL) {
        score += 8;
    }

    for (uint32_t i = 0u; i < hive->bin_count; ++i) {
        const kira_hive_bin_t *b = &hive->bins[i];
        if (!b->ptr) {
            return 127;
        }
        const uint8_t *bin_base = (const uint8_t *)b->ptr;
        const kira_hive_bin_hdr_t *bhdr = (const kira_hive_bin_hdr_t *)bin_base;
        if (!reg_hive_v2_valid_bin_hdr(b, i, bhdr) ||
            bhdr->bin_crc32c != reg_hive_v2_compute_bin_crc(bhdr, bin_base)) {
            return 127;
        }
        if (!b->hugepage_hint) {
            score += 4;
        }
    }

    if (hive->bin_count > 1u && hive->total_allocated_bytes > 0u &&
        hive->total_payload_bytes <= (UINT64_MAX / 4ULL) &&
        (hive->total_payload_bytes * 4ULL) < hive->total_allocated_bytes) {
        score += 10;
    }

    if (score < 0) {
        score = 0;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_hive_verify
 *   requires:   hive != NULL.
 *   ensures:    strictly iterative (zero-recursion) verification of dir_crc32c,
 *               every bin's bin_crc32c, every committed cell's bounds/key_len/serial/cell_crc32c,
 *               every occupied hash-index slot's consistency, and 0-float INT8 anomaly gate.
 *   terminates: bounded by bin_count, total cells, and index_cap.
 *   effects:    pure read-only verification; O(1) stack.
 */
int kira_hive_verify(const kira_hive_v2_t *hive) {
    if (!reg_hive_v2_valid_meta(hive)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (reg_hive_v2_anomaly_score_i8(hive) >= 64) {
        return KIRA_REG_ERR_IO;
    }
    if (hive->dir_crc32c != reg_hive_v2_compute_dir_crc(hive)) {
        return KIRA_REG_ERR_IO;
    }

    for (uint32_t b_idx = 0u; b_idx < hive->bin_count; ++b_idx) {
        const kira_hive_bin_t *b = &hive->bins[b_idx];
        if (!b->ptr) {
            return KIRA_REG_ERR_IO;
        }
        const uint8_t *bin_base = (const uint8_t *)b->ptr;
        const kira_hive_bin_hdr_t *bhdr = (const kira_hive_bin_hdr_t *)bin_base;
        if (!reg_hive_v2_valid_bin_hdr(b, b_idx, bhdr) ||
            bhdr->bin_crc32c != reg_hive_v2_compute_bin_crc(bhdr, bin_base)) {
            return KIRA_REG_ERR_IO;
        }

        uint32_t off = (uint32_t)sizeof(kira_hive_bin_hdr_t);
        uint32_t seen = 0u;
        while (off < bhdr->used_bytes && seen < bhdr->cell_count) {
            if (bhdr->used_bytes - off < (uint32_t)sizeof(kira_hive_cell_v2_t)) {
                return KIRA_REG_ERR_IO;
            }
            const kira_hive_cell_v2_t *cell = (const kira_hive_cell_v2_t *)(bin_base + off);
            if (cell->magic != KIRA_HIVE_CELL_MAGIC || (cell->serial & 1u) != 0u ||
                cell->key_hash == 0u) {
                return KIRA_REG_ERR_IO;
            }
            uint32_t kv_off = off + (uint32_t)sizeof(kira_hive_cell_v2_t);
            if (cell->key_len > bhdr->used_bytes - kv_off ||
                cell->val_len > bhdr->used_bytes - kv_off - cell->key_len) {
                return KIRA_REG_ERR_IO;
            }
            if (cell->cell_crc32c != reg_hive_v2_compute_cell_crc(cell, bin_base + kv_off)) {
                return KIRA_REG_ERR_IO;
            }
            uint32_t kv_len = cell->key_len + cell->val_len;
            if (kv_len > UINT32_MAX - 7u) {
                return KIRA_REG_ERR_IO;
            }
            uint32_t aligned_len = reg_align_up8_u32(kv_len);
            if (aligned_len > bhdr->used_bytes - kv_off) {
                return KIRA_REG_ERR_IO;
            }
            off = kv_off + aligned_len;
            seen++;
        }
        if (seen != bhdr->cell_count || off != bhdr->used_bytes) {
            return KIRA_REG_ERR_IO;
        }
    }

    const kira_hive_idx_slot_t *slots = (const kira_hive_idx_slot_t *)hive->dir_ptr;
    uint32_t counted_slots = 0u;
    for (uint32_t s_idx = 0u; s_idx < hive->index_cap; ++s_idx) {
        const kira_hive_idx_slot_t *s = &slots[s_idx];
        if (s->key_hash == 0u) {
            continue;
        }
        counted_slots++;
        if (s->bin_id >= hive->bin_count) {
            return KIRA_REG_ERR_IO;
        }
        const kira_hive_bin_t *b = &hive->bins[s->bin_id];
        if (!b->ptr ||
            (s->cell_offset & 7u) != 0u ||
            s->cell_offset < (uint32_t)sizeof(kira_hive_bin_hdr_t) ||
            s->cell_offset > b->used_bytes ||
            b->used_bytes - s->cell_offset < (uint32_t)sizeof(kira_hive_cell_v2_t)) {
            return KIRA_REG_ERR_IO;
        }
        const kira_hive_cell_v2_t *cell =
            (const kira_hive_cell_v2_t *)((const uint8_t *)b->ptr + s->cell_offset);
        uint32_t rem_kv = b->used_bytes - s->cell_offset - (uint32_t)sizeof(kira_hive_cell_v2_t);
        if (cell->magic != KIRA_HIVE_CELL_MAGIC ||
            (cell->serial & 1u) != 0u ||
            cell->key_hash != s->key_hash ||
            cell->xxh32_hash != s->xxh32_hash ||
            cell->key_len != s->key_len ||
            cell->val_len != s->val_len ||
            cell->serial != s->serial ||
            cell->key_len > rem_kv ||
            cell->val_len > rem_kv - cell->key_len) {
            return KIRA_REG_ERR_IO;
        }
    }
    if (counted_slots != hive->index_used || counted_slots != hive->cell_count) {
        return KIRA_REG_ERR_IO;
    }

    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_compact
 *   requires:   hive != NULL.
 *   ensures:    verifies *hive, then copies all live indexed cells into a fresh
 *               2 MiB MADV_HUGEPAGE compacted hive (reclaiming orphaned dead-update
 *               cells and normalizing total_payload_bytes), verifies the compacted
 *               hive, and swaps it into *hive. Leaves *hive intact on OOM or error.
 *   terminates: bounded by hive->index_cap and total live key/value bytes.
 *   effects:    allocates fresh 2 MiB HugePage mappings; on success frees old *hive
 *               mappings and mutates *hive.
 */
int kira_hive_v2_compact(kira_hive_v2_t *hive) {
    if (!hive) {
        return KIRA_REG_ERR_ARGS;
    }
    int vrc = kira_hive_verify(hive);
    if (vrc != KIRA_REG_OK) {
        return vrc;
    }

    kira_hive_v2_t compacted;
    int irc = kira_hive_v2_init(&compacted);
    if (irc != KIRA_REG_OK) {
        return irc;
    }

    const kira_hive_idx_slot_t *slots = (const kira_hive_idx_slot_t *)hive->dir_ptr;
    for (uint32_t i = 0u; i < hive->index_cap; ++i) {
        const kira_hive_idx_slot_t *s = &slots[i];
        if (s->key_hash == 0u) {
            continue;
        }
        const uint8_t *bin_base = (const uint8_t *)hive->bins[s->bin_id].ptr;
        const kira_hive_cell_v2_t *cell =
            (const kira_hive_cell_v2_t *)(bin_base + s->cell_offset);
        uint32_t kv_off = s->cell_offset + (uint32_t)sizeof(kira_hive_cell_v2_t);
        const void *key_ptr = (cell->key_len > 0u)
                                  ? (const void *)(bin_base + kv_off)
                                  : NULL;
        const void *val_ptr = (cell->val_len > 0u)
                                  ? (const void *)(bin_base + kv_off + cell->key_len)
                                  : NULL;
        int prc = kira_hive_v2_put(&compacted, key_ptr, (size_t)cell->key_len,
                                   val_ptr, cell->val_len);
        if (prc != KIRA_REG_OK) {
            kira_hive_v2_free(&compacted);
            return prc;
        }
    }

    if (kira_hive_verify(&compacted) != KIRA_REG_OK) {
        kira_hive_v2_free(&compacted);
        return KIRA_REG_ERR_IO;
    }

    kira_hive_v2_free(hive);
    *hive = compacted;
    return KIRA_REG_OK;
}

#define KIRA_HIVE_DIRT_MAGIC 0x54524944u /* "DIRT" LE */

typedef struct {
    uint32_t magic;          /* KIRA_HIVE_DIRT_MAGIC */
    uint32_t sequence1;      /* Must equal sequence2 for committed journal */
    uint32_t sequence2;
    uint32_t record_count;   /* Number of committed cell records */
    uint32_t payload_bytes;  /* Total serialized bytes of records */
    uint32_t journal_crc32c; /* Castagnoli CRC32C over header prefix + payload */
} kira_hive_journal_hdr_t;

_Static_assert(sizeof(kira_hive_journal_hdr_t) == 24u, "kira_hive_journal_hdr_t must be 24 B");

/*
 * Contract: reg_hive_compute_journal_crc
 *   requires:   hdr != NULL; payload != NULL when payload_bytes > 0.
 *   ensures:    returns Castagnoli CRC32C over hdr prefix (excluding journal_crc32c)
 *               and payload[0..payload_bytes).
 *   terminates: O(payload_bytes).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_compute_journal_crc(const kira_hive_journal_hdr_t *hdr,
                                             const uint8_t *payload,
                                             uint32_t payload_bytes) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, hdr, offsetof(kira_hive_journal_hdr_t, journal_crc32c));
    if (payload_bytes > 0u && payload) {
        crc = reg_crc32c_update(crc, payload, (size_t)payload_bytes);
    }
    return ~crc;
}

typedef struct {
    uint64_t pre_epoch;
    uint64_t post_epoch;
    uint32_t pre_dir_crc32c;
    uint32_t post_dir_crc32c;
    uint32_t applied_count;
    int8_t   anomaly_i8;
} kira_hive_v2_journal_receipt_t;

/*
 * Contract: reg_hive_v2_clone
 *   requires:   src != NULL && dst != NULL; src passes kira_hive_verify(src).
 *   ensures:    creates an isolated deep copy of *src in *dst backed by kira_huge_alloc_tier
 *               (preserving exact epoch, dir_crc32c, dir_mapped_len, bins_mapped_len, and all
 *               bin payloads); cleans up all partial mappings and zeroes *dst on any failure.
 *   terminates: bounded by src->bin_count and total mapped bytes.
 *   effects:    allocates HugePage/mTHP mappings for *dst; zero mutation of *src.
 */
static int reg_hive_v2_clone(const kira_hive_v2_t *src, kira_hive_v2_t *dst) {
    if (!src || !dst) {
        return KIRA_REG_ERR_ARGS;
    }
    memset(dst, 0, sizeof(*dst));

    if (src->bin_cap == 0u || src->bin_count == 0u || src->bin_count > src->bin_cap ||
        src->bin_cap > (uint32_t)(SIZE_MAX / sizeof(kira_hive_bin_t))) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    size_t dir_bytes = (src->dir_mapped_len > 0u)
                           ? src->dir_mapped_len
                           : ((size_t)src->index_cap * sizeof(kira_hive_idx_slot_t));
    if (dir_bytes == 0u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    kira_huge_buf_t dir_buf;
    if (!kira_huge_alloc_tier(dir_bytes, KIRA_HUGE_TIER_2M, false, &dir_buf) ||
        !dir_buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    memcpy(dir_buf.ptr, src->dir_ptr, dir_bytes);

    size_t bins_bytes = (size_t)src->bin_cap * sizeof(kira_hive_bin_t);
    kira_huge_buf_t bins_buf;
    if (!kira_huge_alloc_tier(bins_bytes, kira_huge_select_tier(bins_bytes), true, &bins_buf) ||
        !bins_buf.ptr) {
        kira_huge_free(&dir_buf);
        return KIRA_REG_ERR_NOMEM;
    }

    dst->magic = src->magic;
    dst->epoch = src->epoch;
    dst->dir_ptr = dir_buf.ptr;
    dst->dir_mapped_len = dir_buf.mapped_len;
    dst->dir_hugepage_hint = dir_buf.hugepage_hint;
    dst->bins = (kira_hive_bin_t *)bins_buf.ptr;
    dst->bins_mapped_len = bins_buf.mapped_len;
    dst->bins_hugepage_hint = bins_buf.hugepage_hint;
    dst->bin_cap = src->bin_cap;
    dst->bin_count = 0u;
    dst->cell_count = src->cell_count;
    dst->index_cap = src->index_cap;
    dst->index_mask = src->index_mask;
    dst->index_used = src->index_used;
    dst->dir_crc32c = src->dir_crc32c;
    dst->flags = src->flags;
    dst->total_payload_bytes = src->total_payload_bytes;
    dst->total_allocated_bytes = src->total_allocated_bytes;

    for (uint32_t i = 0u; i < src->bin_count; ++i) {
        size_t bbytes = (src->bins[i].mapped_len > 0u)
                            ? src->bins[i].mapped_len
                            : (size_t)src->bins[i].capacity;
        if (bbytes == 0u || !src->bins[i].ptr) {
            kira_hive_v2_free(dst);
            return KIRA_REG_ERR_IO;
        }
        kira_huge_buf_t hbuf;
        if (!kira_huge_alloc_tier(bbytes, KIRA_HUGE_TIER_2M, false, &hbuf) ||
            !hbuf.ptr) {
            kira_hive_v2_free(dst);
            return KIRA_REG_ERR_NOMEM;
        }
        memcpy(hbuf.ptr, src->bins[i].ptr, bbytes);
        dst->bins[i].ptr = hbuf.ptr;
        dst->bins[i].mapped_len = hbuf.mapped_len;
        dst->bins[i].capacity = src->bins[i].capacity;
        dst->bins[i].used_bytes = src->bins[i].used_bytes;
        dst->bins[i].cell_count = src->bins[i].cell_count;
        dst->bins[i].bin_crc32c = src->bins[i].bin_crc32c;
        dst->bins[i].hugepage_hint = hbuf.hugepage_hint;
        dst->bin_count = i + 1u;
    }

    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_journal_recover_ex
 *   requires:   hive != NULL; log_buf != NULL when log_len > 0;
 *               out_anomaly_i8 and out_receipt may be NULL.
 *   ensures:    validates "DIRT" magic, Sequence1 == Sequence2 parity, Castagnoli CRC32C,
 *               and every committed cell's header/CRC32C/hashes in Pass 1 before mutating
 *               any state. Pass 2 replays onto an isolated staged clone and swaps into *hive
 *               only if every kira_hive_v2_put and post-replay kira_hive_verify succeeds;
 *               on any mid-batch failure, discards staged state so *hive retains its exact
 *               pre_epoch and pre_dir_crc32c with anomaly_i8 = 127 and applied_count = 0.
 *   terminates: bounded by log_len, record_count, and hive->bin_count.
 *   effects:    mutates *hive on full committed replay only; writes optional *out_anomaly_i8
 *               and *out_receipt (0 float).
 */
int kira_hive_v2_journal_recover_ex(kira_hive_v2_t *hive, const void *log_buf, size_t log_len,
                                    int8_t *out_anomaly_i8,
                                    kira_hive_v2_journal_receipt_t *out_receipt) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (out_receipt) {
        memset(out_receipt, 0, sizeof(*out_receipt));
        out_receipt->anomaly_i8 = 127;
    }
    if (!hive || !log_buf) {
        return KIRA_REG_ERR_ARGS;
    }
    if (log_len < sizeof(kira_hive_journal_hdr_t)) {
        return KIRA_REG_ERR_SYNTAX;
    }
    int vrc = kira_hive_verify(hive);
    if (vrc != KIRA_REG_OK) {
        return vrc;
    }

    uint64_t pre_epoch = hive->epoch;
    uint32_t pre_dir_crc32c = hive->dir_crc32c;
    if (out_receipt) {
        out_receipt->pre_epoch = pre_epoch;
        out_receipt->post_epoch = pre_epoch;
        out_receipt->pre_dir_crc32c = pre_dir_crc32c;
        out_receipt->post_dir_crc32c = pre_dir_crc32c;
    }

    kira_hive_journal_hdr_t hdr;
    memcpy(&hdr, log_buf, sizeof(hdr));
    if (hdr.magic != KIRA_HIVE_DIRT_MAGIC) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (hdr.sequence1 != hdr.sequence2) {
        return KIRA_REG_ERR_IO;
    }
    if ((size_t)hdr.payload_bytes > log_len - sizeof(hdr)) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const uint8_t *payload = (const uint8_t *)log_buf + sizeof(hdr);
    if (hdr.journal_crc32c != reg_hive_compute_journal_crc(&hdr, payload, hdr.payload_bytes)) {
        return KIRA_REG_ERR_IO;
    }

    /* Pass 1: validate all committed cell records before mutating any state */
    uint32_t off = 0u;
    for (uint32_t i = 0u; i < hdr.record_count; ++i) {
        if (hdr.payload_bytes - off < (uint32_t)sizeof(kira_hive_cell_v2_t)) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        kira_hive_cell_v2_t cell;
        memcpy(&cell, payload + off, sizeof(cell));
        if (cell.magic != KIRA_HIVE_CELL_MAGIC || (cell.serial & 1u) != 0u ||
            cell.key_hash == 0u) {
            return KIRA_REG_ERR_IO;
        }
        uint32_t kv_off = off + (uint32_t)sizeof(kira_hive_cell_v2_t);
        if (cell.key_len > hdr.payload_bytes - kv_off ||
            cell.val_len > hdr.payload_bytes - kv_off - cell.key_len) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t kv_len = cell.key_len + cell.val_len;
        if (kv_len > UINT32_MAX - 7u) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t aligned_kv = reg_align_up8_u32(kv_len);
        if (aligned_kv > hdr.payload_bytes - kv_off) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        const uint8_t *kv_ptr = payload + kv_off;
        if (cell.cell_crc32c != reg_hive_v2_compute_cell_crc(&cell, kv_ptr)) {
            return KIRA_REG_ERR_IO;
        }
        if (cell.key_hash != reg_hive_v2_key_fnv1a(kv_ptr, (size_t)cell.key_len) ||
            cell.xxh32_hash != kira_hive_xxh32(kv_ptr, (size_t)cell.key_len, 0x9E3779B1u)) {
            return KIRA_REG_ERR_IO;
        }
        off = kv_off + aligned_kv;
    }
    if (off != hdr.payload_bytes) {
        return KIRA_REG_ERR_SYNTAX;
    }

    int32_t score = (hdr.sequence1 == 0u) ? 8 : 0;
    if (score >= 64) {
        return KIRA_REG_ERR_IO;
    }

    /* Pass 2: replay validated committed cells onto isolated clone with full rollback on error */
    kira_hive_v2_t staged;
    int crc = reg_hive_v2_clone(hive, &staged);
    if (crc != KIRA_REG_OK) {
        return crc;
    }

    off = 0u;
    for (uint32_t i = 0u; i < hdr.record_count; ++i) {
        kira_hive_cell_v2_t cell;
        memcpy(&cell, payload + off, sizeof(cell));
        uint32_t kv_off = off + (uint32_t)sizeof(kira_hive_cell_v2_t);
        const void *key_ptr = (cell.key_len > 0u) ? (const void *)(payload + kv_off) : NULL;
        const void *val_ptr = (cell.val_len > 0u)
                                  ? (const void *)(payload + kv_off + cell.key_len)
                                  : NULL;
        int prc = kira_hive_v2_put(&staged, key_ptr, (size_t)cell.key_len, val_ptr, cell.val_len);
        if (prc != KIRA_REG_OK) {
            kira_hive_v2_free(&staged);
            return prc;
        }
        off = kv_off + reg_align_up8_u32(cell.key_len + cell.val_len);
    }

    if (kira_hive_verify(&staged) != KIRA_REG_OK) {
        kira_hive_v2_free(&staged);
        return KIRA_REG_ERR_IO;
    }

    kira_hive_v2_free(hive);
    *hive = staged;

    if (out_receipt) {
        out_receipt->pre_epoch = pre_epoch;
        out_receipt->post_epoch = hive->epoch;
        out_receipt->pre_dir_crc32c = pre_dir_crc32c;
        out_receipt->post_dir_crc32c = hive->dir_crc32c;
        out_receipt->applied_count = hdr.record_count;
        out_receipt->anomaly_i8 = (int8_t)score;
    }
    if (out_anomaly_i8) {
        *out_anomaly_i8 = (int8_t)score;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_journal_recover
 *   requires:   hive != NULL; log_buf != NULL when log_len > 0; out_anomaly_i8 may be NULL.
 *   ensures:    delegates to kira_hive_v2_journal_recover_ex with atomic 2-phase rollback.
 *   terminates: bounded by log_len, record_count, and hive->bin_count.
 *   effects:    mutates *hive on valid replay only; writes optional *out_anomaly_i8 (0 float).
 */
int kira_hive_v2_journal_recover(kira_hive_v2_t *hive, const void *log_buf, size_t log_len,
                                 int8_t *out_anomaly_i8) {
    return kira_hive_v2_journal_recover_ex(hive, log_buf, log_len, out_anomaly_i8, NULL);
}

/*
 * Contract: reg_test_append_journal_cell
 *   requires:   buf != NULL && off != NULL; key != NULL when key_len > 0;
 *               val != NULL when val_len > 0.
 *   ensures:    appends a committed kira_hive_cell_v2_t record into buf[*off..cap)
 *               for selftest use.
 *   terminates: O(key_len + val_len).
 *   effects:    mutates buf and *off.
 */
static bool reg_test_append_journal_cell(uint8_t *buf, size_t cap, uint32_t *off,
                                         const void *key, uint32_t key_len,
                                         const void *val, uint32_t val_len,
                                         uint32_t serial) {
    uint32_t aligned_kv = reg_align_up8_u32(key_len + val_len);
    uint32_t total = (uint32_t)sizeof(kira_hive_cell_v2_t) + aligned_kv;
    if ((size_t)(*off) > cap || (size_t)total > cap - (size_t)(*off)) {
        return false;
    }
    kira_hive_cell_v2_t cell;
    memset(&cell, 0, sizeof(cell));
    cell.magic = KIRA_HIVE_CELL_MAGIC;
    cell.key_hash = reg_hive_v2_key_fnv1a(key, (size_t)key_len);
    cell.xxh32_hash = kira_hive_xxh32(key, (size_t)key_len, 0x9E3779B1u);
    cell.key_len = key_len;
    cell.val_len = val_len;
    cell.serial = serial;

    uint32_t kv_off = *off + (uint32_t)sizeof(kira_hive_cell_v2_t);
    if (key_len > 0u) {
        memcpy(buf + kv_off, key, (size_t)key_len);
    }
    if (val_len > 0u) {
        memcpy(buf + kv_off + key_len, val, (size_t)val_len);
    }
    if (aligned_kv > key_len + val_len) {
        memset(buf + kv_off + key_len + val_len, 0,
               (size_t)(aligned_kv - (key_len + val_len)));
    }
    cell.cell_crc32c = reg_hive_v2_compute_cell_crc(&cell, buf + kv_off);
    memcpy(buf + *off, &cell, sizeof(cell));
    *off += total;
    return true;
}

/* =========================================================================
 * Paged Cell Index Validator, Dual-Sequence WAL Commit Guard & lh Hash Check
 * (Pure ISO C11, NO 4 MiB cap, 0 >= 64 KiB stack frames, 0-float INT8 guard)
 * ========================================================================= */

#define KIRA_WAL_COMMIT_MAGIC 0x4C41574Bu /* "KWAL" LE */

typedef struct {
    uint32_t magic;       /* KIRA_WAL_COMMIT_MAGIC */
    uint32_t sequence1;   /* Must equal sequence2 for committed WAL record */
    uint32_t sequence2;
    uint32_t payload_len; /* Payload byte count following this header */
    uint32_t crc32c;      /* Castagnoli CRC32C over header prefix + payload */
    uint32_t fnv1a_32;    /* FNV-1a 32-bit digest over header prefix + payload */
} kira_wal_commit_hdr_t;

_Static_assert(sizeof(kira_wal_commit_hdr_t) == 24u, "kira_wal_commit_hdr_t must be 24 B");

typedef struct {
    uint32_t page_size;
    uint32_t page_count;
    uint32_t total_cells;
    uint32_t root_cell_idx;
} kira_paged_cell_dir_t;

/*
 * Contract: reg_nt_lh_hash32
 *   requires:   name != NULL when len > 0.
 *   ensures:    returns NT cmindex.c 'lh' base-37 ASCII-uppercased 32-bit hash.
 *   terminates: O(len).
 *   effects:    none (pure, zero float).
 */
static uint32_t reg_nt_lh_hash32(const char *name, size_t len) {
    uint32_t h = 0u;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 'a' && c <= 'z') {
            c = (unsigned char)(c - ('a' - 'A'));
        }
        h = (h * 37u) + (uint32_t)c;
    }
    return h;
}

/*
 * Contract: reg_nt_lh_leaf_check
 *   requires:   name != NULL when name_len > 0.
 *   ensures:    returns true iff stored_hash matches NT base-37 'lh' hash or
 *               32-bit FNV-1a hash of name[0..name_len).
 *   terminates: O(name_len).
 *   effects:    none (pure, zero float).
 */
static bool reg_nt_lh_leaf_check(const char *name, size_t name_len, uint32_t stored_hash) {
    if (!name && name_len > 0u) {
        return false;
    }
    uint32_t lh = reg_nt_lh_hash32(name, name_len);
    if (stored_hash == lh) {
        return true;
    }
    uint32_t fnv = kira_hive_fnv1a_32(name, name_len);
    return (stored_hash == fnv);
}

/*
 * Contract: reg_wal_commit_guard_verify
 *   requires:   buf != NULL; out_prefix_i8 may be NULL.
 *   ensures:    validates KIRA_WAL_COMMIT_MAGIC, Sequence1 == Sequence2 parity,
 *               non-wrapping payload bounds, Castagnoli CRC32C, FNV-1a 32-bit digest,
 *               and emits 0-float INT8 prefix guard score in [0, 127] (127 fail-closed).
 *   terminates: O(payload_len).
 *   effects:    writes optional *out_prefix_i8; zero float, O(1) stack.
 */
static int reg_wal_commit_guard_verify(const void *buf, size_t len, int8_t *out_prefix_i8) {
    if (out_prefix_i8) {
        *out_prefix_i8 = 127;
    }
    if (!buf) {
        return KIRA_REG_ERR_ARGS;
    }
    if (len < sizeof(kira_wal_commit_hdr_t)) {
        return KIRA_REG_ERR_SYNTAX;
    }
    kira_wal_commit_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != KIRA_WAL_COMMIT_MAGIC) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (hdr.sequence1 != hdr.sequence2) {
        return KIRA_REG_ERR_IO;
    }
    if ((size_t)hdr.payload_len > len - sizeof(hdr)) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const size_t prefix_len = offsetof(kira_wal_commit_hdr_t, crc32c);
    const uint8_t *payload = (const uint8_t *)buf + sizeof(hdr);

    uint32_t crc = 0xFFFFFFFFu;
    crc = reg_crc32c_update(crc, &hdr, prefix_len);
    if (hdr.payload_len > 0u) {
        crc = reg_crc32c_update(crc, payload, (size_t)hdr.payload_len);
    }
    crc = ~crc;
    if (crc != hdr.crc32c) {
        return KIRA_REG_ERR_IO;
    }

    uint32_t fnv = 2166136261u;
    const uint8_t *hb = (const uint8_t *)&hdr;
    for (size_t i = 0u; i < prefix_len; ++i) {
        fnv ^= (uint32_t)hb[i];
        fnv *= 16777619u;
    }
    for (uint32_t i = 0u; i < hdr.payload_len; ++i) {
        fnv ^= (uint32_t)payload[i];
        fnv *= 16777619u;
    }
    if (fnv != hdr.fnv1a_32) {
        return KIRA_REG_ERR_IO;
    }

    int32_t score = (hdr.sequence1 == 0u) ? 8 : 0;
    if (hdr.payload_len == 0u) {
        score += 4;
    }
    if (out_prefix_i8) {
        *out_prefix_i8 = (int8_t)((score > 127) ? 127 : score);
    }
    return (score >= 64) ? KIRA_REG_ERR_IO : KIRA_REG_OK;
}

/*
 * Contract: reg_paged_cell_index_validate
 *   requires:   dir != NULL; next_indices != NULL when dir->total_cells > 0.
 *   ensures:    validates a dynamic paged cell index chain with NO 4 MiB cap and
 *               zero >= 64 KiB stack frames using a dynamically allocated visited bitmap
 *               (tiered mTHP/HugePage via kira_huge_alloc_tier when >= 64 KiB).
 *               Rejects out-of-bounds cell indices, zero page_size, and cycles.
 *               Emits 0-float INT8 prefix guard score in [0, 127] (127 fail-closed).
 *   terminates: bounded by dir->total_cells steps.
 *   effects:    temporarily allocates and frees visited bitmap; writes optional *out_prefix_i8.
 */
static int reg_paged_cell_index_validate(const kira_paged_cell_dir_t *dir,
                                         const uint32_t *next_indices,
                                         uint32_t entry_count,
                                         int8_t *out_prefix_i8) {
    if (out_prefix_i8) {
        *out_prefix_i8 = 127;
    }
    if (!dir || (dir->total_cells > 0u && !next_indices)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (dir->page_size == 0u || dir->page_count == 0u ||
        !kira_huge_truss_is_pow2((size_t)dir->page_size)) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (dir->total_cells == 0u || dir->total_cells > entry_count ||
        dir->root_cell_idx >= dir->total_cells) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    size_t bm_bytes = ((size_t)dir->total_cells >> 3u) +
                      (((size_t)dir->total_cells & 7u) ? 1u : 0u);
    if (bm_bytes == 0u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    kira_huge_buf_t visited_buf;
    if (bm_bytes >= KIRA_MTHP_64K_SIZE) {
        kira_huge_tier_t tier = kira_huge_select_tier(bm_bytes);
        if (!kira_huge_alloc_tier(bm_bytes, tier, true, &visited_buf)) {
            return KIRA_REG_ERR_NOMEM;
        }
    } else if (!kira_huge_alloc(bm_bytes, true, &visited_buf)) {
        return KIRA_REG_ERR_NOMEM;
    }

    uint8_t *visited = (uint8_t *)visited_buf.ptr;
    uint32_t cur = dir->root_cell_idx;
    uint32_t steps = 0u;
    int rc = KIRA_REG_OK;

    while (cur != 0xFFFFFFFFu) {
        if (cur >= dir->total_cells || steps >= dir->total_cells) {
            rc = KIRA_REG_ERR_OVERFLOW;
            break;
        }
        size_t byte_i = (size_t)(cur >> 3u);
        uint8_t bit_m = (uint8_t)(1u << (cur & 7u));
        if ((visited[byte_i] & bit_m) != 0u) {
            rc = KIRA_REG_ERR_SYNTAX; /* cycle detected */
            break;
        }
        visited[byte_i] |= bit_m;
        cur = next_indices[cur];
        steps++;
    }

    kira_huge_free(&visited_buf);
    if (rc != KIRA_REG_OK) {
        return rc;
    }

    int32_t score = (steps == 0u) ? 16 : 0;
    if (out_prefix_i8) {
        *out_prefix_i8 = (int8_t)((score > 127) ? 127 : score);
    }
    return KIRA_REG_OK;
}

/* =========================================================================
 * Expandable 2 MiB-Aligned NT Hive Arena, CM_KEY_HASH_LEAF ('lh') Indexer,
 * and Append-Only RWF_ATOMIC-Style Mutation Replay Log
 * (Pure ISO C11, NO 4 MiB cap, 0 >= 64 KiB stack frames, 0-float INT8 guard)
 * ========================================================================= */

#define KIRA_NT_ATOMIC_LOG_MAGIC   0x4C41544Eu /* "NATL" LE */
#define KIRA_NT_KV_CELL_SIG        0x6B6E5F4Bu /* "K_nk" LE */
#define KIRA_NT_ARENA_CELL_ALIGN   8u
#define KIRA_NT_ARENA_MIN_FREE_SZ  4u

typedef enum {
    KIRA_NT_MUT_SET_KEY     = 1u,
    KIRA_NT_MUT_DEL_KEY     = 2u,
    KIRA_NT_MUT_EXTEND_HBIN = 3u,
    KIRA_NT_MUT_CHECKPOINT  = 4u
} kira_nt_mut_op_t;

typedef struct {
    kira_huge_buf_t buf;
    size_t          logical_len;       /* 4096 B base block + bins_size */
    uint32_t        seq1;              /* Dual sequence 1 (even = committed) */
    uint32_t        seq2;              /* Dual sequence 2 (must match seq1) */
    uint32_t        bins_size;         /* Total hbin bytes (multiple of 4096 B) */
    uint32_t        hbin_count;        /* Number of initialized "hbin" blocks */
    uint32_t        header_xor_sum;    /* Cached NT XOR checksum over 127 words */
    uint32_t        active_hbin_rel;   /* Relative offset inside bins region */
    uint32_t        active_hbin_size;  /* Size of active hbin block */
    uint32_t           next_cell_rel;     /* Next free cell cursor inside bins region */
    kira_nt_freelist_t freelist;          /* Embedded 24-bin segregated free-list */
    uint64_t           live_bytes;        /* Tracked allocated cell bytes across all hbins */
} kira_nt_hive_arena_t;

typedef struct {
    uint32_t cell_offset; /* Relative offset from start of bins region */
    uint32_t name_hash;   /* NT base-37 ASCII-uppercased 'lh' hash */
} kira_nt_lh_entry_t;

_Static_assert(sizeof(kira_nt_lh_entry_t) == 8u, "kira_nt_lh_entry_t must be 8 B");

typedef struct {
    kira_huge_buf_t     buf;
    kira_nt_lh_entry_t *entries;
    uint32_t            count;
    uint32_t            cap;
} kira_nt_lh_index_t;

typedef struct {
    uint32_t magic;          /* KIRA_NT_ATOMIC_LOG_MAGIC */
    uint32_t seq_before;     /* Hive sequence prior to mutation */
    uint32_t seq_after;      /* Hive sequence after mutation (even when committed) */
    uint32_t op_type;        /* kira_nt_mut_op_t */
    uint32_t key_len;        /* Key byte length */
    uint32_t val_len;        /* Value byte length */
    uint32_t payload_crc32c; /* Castagnoli CRC32C over key + val bytes */
    uint32_t frame_xor_sum;  /* NT-style XOR checksum over first 7 uint32_t words */
} kira_nt_atomic_frame_t;

_Static_assert(sizeof(kira_nt_atomic_frame_t) == 32u, "kira_nt_atomic_frame_t must be 32 B");

typedef struct {
    kira_huge_buf_t buf;
    size_t          used_bytes;
    size_t          cap_bytes;
    uint32_t        frame_count;
    uint32_t        last_seq;
} kira_nt_mutation_log_t;

/*
 * Contract: reg_write_le16 / reg_write_le32
 *   requires:   p != NULL with >= 2 (or 4) writable bytes.
 *   ensures:    encodes v in little-endian byte order without aliasing UB.
 *   terminates: O(1).
 *   effects:    writes p[0..1] (or p[0..3]).
 */
static inline void reg_write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void reg_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: reg_nt_frame_xor_checksum
 *   requires:   f != NULL.
 *   ensures:    computes NT-style XOR checksum over the first 7 uint32_t words of *f,
 *               remapping 0xFFFFFFFF -> 0xFFFFFFFE and 0 -> 1.
 *   terminates: exactly 7 iterations.
 *   effects:    none (pure, zero float).
 */
static uint32_t reg_nt_frame_xor_checksum(const kira_nt_atomic_frame_t *f) {
    const uint8_t *p = (const uint8_t *)f;
    uint32_t x = 0u;
    for (size_t w = 0u; w < 7u; ++w) {
        x ^= reg_read_le32(p + (w * 4u));
    }
    if (x == 0xFFFFFFFFu) {
        x = 0xFFFFFFFEu;
    } else if (x == 0u) {
        x = 1u;
    }
    return x;
}

/*
 * Contract: reg_nt_arena_commit_header
 *   requires:   arena != NULL && arena->buf.ptr != NULL && arena->logical_len >= KIRA_NT_HIVE_BLOCK_BYTES.
 *   ensures:    writes "regf" magic, major=1, root_cell=0x20, bins_size, dual Sequence1/Sequence2,
 *               and recomputed NT XOR checksum at 0x1FC; updates arena->header_xor_sum.
 *   terminates: O(1) (127 XOR words).
 *   effects:    mutates base block inside arena->buf.ptr and arena->header_xor_sum.
 */
static void reg_nt_arena_commit_header(kira_nt_hive_arena_t *arena) {
    uint8_t *base = (uint8_t *)arena->buf.ptr;
    reg_write_le32(base + 0x00u, KIRA_NT_REGF_MAGIC);
    /* Sequence1 odd during transition, then Sequence1 == Sequence2 on commit. */
    reg_write_le32(base + 0x04u, arena->seq1);
    reg_write_le32(base + 0x08u, arena->seq2);
    reg_write_le32(base + 0x14u, 1u); /* major version */
    reg_write_le32(base + 0x24u, (uint32_t)KIRA_NT_HBIN_HDR_BYTES); /* root cell */
    reg_write_le32(base + 0x28u, arena->bins_size);
    uint32_t cksum = reg_nt_header_xor_checksum(base);
    reg_write_le32(base + 0x1FCu, cksum);
    arena->header_xor_sum = cksum;
}

/*
 * Contract: reg_nt_arena_free
 *   requires:   arena may be NULL.
 *   ensures:    releases backing 2 MiB-aligned HugePage/mTHP arena and zeroes *arena.
 *   terminates: O(1).
 *   effects:    frees arena memory and mutates *arena.
 */
static void reg_nt_arena_free(kira_nt_hive_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_nt_freelist_free(&arena->freelist);
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: reg_nt_arena_freelist_rebuild
 *   requires:   arena != NULL && arena->buf.ptr != NULL; out_live_bytes and out_free_bytes
 *               may be NULL.
 *   ensures:    scans all hbins in [0, arena->bins_size), verifies cell headers, bounds,
 *               and per-hbin conservation (alloc + free + 32 == hbin_size), reconstructs
 *               the embedded kira_nt_freelist_t from all valid free cells, and verifies
 *               global conservation (live + free + hbins * 32 == bins_size). Preserves
 *               arena->freelist unmodified if validation or allocation fails.
 *   terminates: bounded by total number of hbins and cells inside arena->bins_size.
 *   effects:    allocates temporary rebuilt free-list; swaps into arena->freelist and
 *               updates arena->live_bytes on success; writes optional output counters.
 */
static int reg_nt_arena_freelist_rebuild(kira_nt_hive_arena_t *arena,
                                         uint64_t *out_live_bytes,
                                         uint64_t *out_free_bytes) {
    if (!arena || !arena->buf.ptr ||
        arena->logical_len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_ARGS;
    }
    uint32_t bins_sz = arena->bins_size;
    if ((bins_sz & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
        (size_t)bins_sz > arena->logical_len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    const uint8_t *bins = (const uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    kira_nt_freelist_t rebuilt;
    kira_nt_freelist_init(&rebuilt, bins_sz);

    uint64_t total_live = 0u;
    uint64_t total_free = 0u;
    uint32_t hbins_seen = 0u;
    size_t rel_off = 0u;
    int rc = KIRA_REG_OK;

    while (rel_off < (size_t)bins_sz) {
        size_t rem_bins = (size_t)bins_sz - rel_off;
        if (rem_bins < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
            rc = KIRA_REG_ERR_SYNTAX;
            break;
        }
        const uint8_t *hbin = bins + rel_off;
        if (reg_read_le32(hbin + 0x00u) != KIRA_NT_HBIN_MAGIC) {
            rc = KIRA_REG_ERR_SYNTAX;
            break;
        }
        uint32_t hbin_file_off = reg_read_le32(hbin + 0x04u);
        uint32_t hbin_size = reg_read_le32(hbin + 0x08u);
        if ((size_t)hbin_file_off != rel_off ||
            hbin_size < KIRA_NT_HIVE_BLOCK_BYTES ||
            (hbin_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
            (size_t)hbin_size > rem_bins) {
            rc = KIRA_REG_ERR_SYNTAX;
            break;
        }

        size_t cell_off = (size_t)KIRA_NT_HBIN_HDR_BYTES;
        uint64_t hbin_alloc = 0u;
        uint64_t hbin_free = 0u;
        while (cell_off < (size_t)hbin_size) {
            size_t hbin_rem = (size_t)hbin_size - cell_off;
            if (hbin_rem < (size_t)KIRA_NT_ARENA_MIN_FREE_SZ) {
                rc = KIRA_REG_ERR_SYNTAX;
                break;
            }
            int32_t raw_sz = (int32_t)reg_read_le32(hbin + cell_off);
            if (raw_sz == 0 || raw_sz == INT32_MIN) {
                rc = KIRA_REG_ERR_SYNTAX;
                break;
            }
            uint32_t cell_sz = (raw_sz < 0) ? (uint32_t)(-raw_sz) : (uint32_t)raw_sz;
            if (cell_sz < KIRA_NT_ARENA_MIN_FREE_SZ || (size_t)cell_sz > hbin_rem) {
                rc = KIRA_REG_ERR_OVERFLOW;
                break;
            }
            if (raw_sz < 0) {
                hbin_alloc += (uint64_t)cell_sz;
            } else {
                hbin_free += (uint64_t)cell_sz;
                uint32_t abs_cell = (uint32_t)(rel_off + cell_off);
                if ((abs_cell & 7u) == 0u && (cell_sz & 7u) == 0u &&
                    cell_sz >= KIRA_NT_FREE_MIN_CELL) {
                    int irc = kira_nt_freelist_insert(&rebuilt, abs_cell, cell_sz);
                    if (irc != KIRA_REG_OK) {
                        rc = irc;
                        break;
                    }
                }
            }
            cell_off += (size_t)cell_sz;
        }
        if (rc != KIRA_REG_OK) {
            break;
        }
        if (cell_off != (size_t)hbin_size ||
            hbin_alloc + hbin_free + (uint64_t)KIRA_NT_HBIN_HDR_BYTES != (uint64_t)hbin_size) {
            rc = KIRA_REG_ERR_IO;
            break;
        }
        total_live += hbin_alloc;
        total_free += hbin_free;
        hbins_seen++;
        rel_off += (size_t)hbin_size;
    }

    if (rc == KIRA_REG_OK) {
        if (total_live + total_free +
                (uint64_t)hbins_seen * (uint64_t)KIRA_NT_HBIN_HDR_BYTES !=
            (uint64_t)bins_sz) {
            rc = KIRA_REG_ERR_IO;
        }
    }

    if (rc != KIRA_REG_OK) {
        kira_nt_freelist_free(&rebuilt);
        return rc;
    }

    kira_nt_freelist_free(&arena->freelist);
    arena->freelist = rebuilt;
    arena->live_bytes = total_live;
    if (out_live_bytes) {
        *out_live_bytes = total_live;
    }
    if (out_free_bytes) {
        *out_free_bytes = total_free;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates an expandable 2 MiB-aligned MADV_HUGEPAGE arena (minimum 2 MiB,
 *               NO 4 MiB cap), initializes a valid 4096 B "regf" base block (seq1=seq2=2,
 *               XOR checksum valid) and an initial 4096 B "hbin" block with trailing free cell
 *               indexed in the embedded segregated free-list.
 *   terminates: O(1) allocation + header init.
 *   effects:    allocates arena memory and mutates *arena.
 */
static int reg_nt_arena_init(kira_nt_hive_arena_t *arena, size_t init_cap_bytes) {
    if (!arena) {
        return KIRA_REG_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    size_t target = (init_cap_bytes < KIRA_HUGEPAGE_SIZE)
                        ? KIRA_HUGEPAGE_SIZE
                        : kira_huge_align_up(init_cap_bytes, KIRA_HUGEPAGE_SIZE);
    if (target == 0u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc_tier(target, KIRA_HUGE_TIER_2M, true, &arena->buf) ||
        !arena->buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }

    uint8_t *base = (uint8_t *)arena->buf.ptr;
    uint8_t *hbin = base + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    uint32_t init_hbin_size = KIRA_NT_HIVE_BLOCK_BYTES;
    uint32_t init_free_size = init_hbin_size - KIRA_NT_HBIN_HDR_BYTES;
    reg_write_le32(hbin + 0x00u, KIRA_NT_HBIN_MAGIC);
    reg_write_le32(hbin + 0x04u, 0u);
    reg_write_le32(hbin + 0x08u, init_hbin_size);
    reg_write_le32(hbin + KIRA_NT_HBIN_HDR_BYTES, init_free_size); /* free cell */

    kira_nt_freelist_init(&arena->freelist, init_hbin_size);
    int fl_rc = kira_nt_freelist_insert(&arena->freelist, KIRA_NT_HBIN_HDR_BYTES, init_free_size);
    if (fl_rc != KIRA_REG_OK) {
        kira_nt_freelist_free(&arena->freelist);
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return fl_rc;
    }

    arena->seq1 = 2u;
    arena->seq2 = 2u;
    arena->bins_size = init_hbin_size;
    arena->hbin_count = 1u;
    arena->active_hbin_rel = 0u;
    arena->active_hbin_size = init_hbin_size;
    arena->next_cell_rel = KIRA_NT_HBIN_HDR_BYTES;
    arena->live_bytes = 0u;
    arena->logical_len = (size_t)KIRA_NT_HIVE_BLOCK_BYTES + (size_t)init_hbin_size;
    reg_nt_arena_commit_header(arena);
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_arena_verify_header
 *   requires:   arena may be NULL; out_anomaly_i8 may be NULL.
 *   ensures:    verifies "regf" magic, dual-sequence equality and even committed parity,
 *               bins_size alignment/bounds, exact NT XOR checksum over 127 words, and
 *               emits 0-float INT8 anomaly score in [0, 127] (127 fail-closed).
 *   terminates: O(1) (127 XOR words).
 *   effects:    writes optional *out_anomaly_i8; zero mutation of *arena.
 */
static int reg_nt_arena_verify_header(const kira_nt_hive_arena_t *arena,
                                      int8_t *out_anomaly_i8) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (!arena || !arena->buf.ptr ||
        arena->logical_len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_ARGS;
    }
    const uint8_t *base = (const uint8_t *)arena->buf.ptr;
    if (reg_read_le32(base + 0x00u) != KIRA_NT_REGF_MAGIC) {
        return KIRA_REG_ERR_SYNTAX;
    }
    uint32_t s1 = reg_read_le32(base + 0x04u);
    uint32_t s2 = reg_read_le32(base + 0x08u);
    if (s1 != s2 || (s1 & 1u) != 0u || s1 != arena->seq1 || s2 != arena->seq2) {
        return KIRA_REG_ERR_IO;
    }
    uint32_t bsz = reg_read_le32(base + 0x28u);
    if (bsz != arena->bins_size || (bsz & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
        (size_t)bsz > arena->logical_len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t stored = reg_read_le32(base + 0x1FCu);
    uint32_t computed = reg_nt_header_xor_checksum(base);
    if (stored != computed || stored != arena->header_xor_sum) {
        return KIRA_REG_ERR_IO;
    }

    int32_t score = 0;
    if (arena->buf.mapped_len > 0u &&
        !kira_huge_truss_is_aligned(arena->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
        return KIRA_REG_ERR_IO;
    }
    if (!arena->buf.hugepage_hint) {
        score += 4;
    }
    if (s1 == 0u) {
        score += 8;
    }
    if (score > 127) {
        score = 127;
    }
    if (out_anomaly_i8) {
        *out_anomaly_i8 = (int8_t)score;
    }
    return (score >= 64) ? KIRA_REG_ERR_IO : KIRA_REG_OK;
}

/*
 * Contract: reg_nt_arena_extend_hbin
 *   requires:   arena != NULL && arena->buf.ptr != NULL.
 *   ensures:    appends a new 4096 B-aligned "hbin" block of at least min_hbin_bytes,
 *               growing the backing 2 MiB-aligned arena seamlessly if needed (NO 4 MiB cap),
 *               preserving all existing hbins/cells, bumping dual Sequence1/Sequence2,
 *               and recomputing the NT XOR header checksum. Preserves *arena on OOM.
 *   terminates: O(arena->logical_len) when remapping; O(1) when capacity suffices.
 *   effects:    may allocate new 2 MiB-aligned arena and free old one; mutates *arena.
 */
static int reg_nt_arena_extend_hbin(kira_nt_hive_arena_t *arena, size_t min_hbin_bytes) {
    if (!arena || !arena->buf.ptr) {
        return KIRA_REG_ERR_ARGS;
    }
    size_t req_hbin = (min_hbin_bytes < (size_t)KIRA_NT_HIVE_BLOCK_BYTES)
                          ? (size_t)KIRA_NT_HIVE_BLOCK_BYTES
                          : kira_huge_align_up(min_hbin_bytes, (size_t)KIRA_NT_HIVE_BLOCK_BYTES);
    if (req_hbin == 0u || req_hbin > (size_t)UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t hbin_sz = (uint32_t)req_hbin;
    if (arena->bins_size > UINT32_MAX - hbin_sz ||
        arena->logical_len > SIZE_MAX - req_hbin ||
        arena->hbin_count == UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (arena->seq1 > UINT32_MAX - 2u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    size_t needed_len = arena->logical_len + req_hbin;
    size_t cur_cap = (arena->buf.mapped_len > 0u) ? arena->buf.mapped_len : KIRA_HUGEPAGE_SIZE;
    if (needed_len > cur_cap) {
        size_t new_cap = cur_cap;
        while (new_cap < needed_len) {
            if (new_cap > SIZE_MAX / 2u) {
                new_cap = kira_huge_align_up(needed_len, KIRA_HUGEPAGE_SIZE);
                break;
            }
            new_cap *= 2u;
        }
        new_cap = kira_huge_align_up(new_cap, KIRA_HUGEPAGE_SIZE);
        if (new_cap == 0u || new_cap < needed_len) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        kira_huge_buf_t next_buf;
        if (!kira_huge_alloc_tier(new_cap, KIRA_HUGE_TIER_2M, true, &next_buf) ||
            !next_buf.ptr) {
            return KIRA_REG_ERR_NOMEM;
        }
        memcpy(next_buf.ptr, arena->buf.ptr, arena->logical_len);
        kira_huge_free(&arena->buf);
        arena->buf = next_buf;
    }

    uint32_t new_hbin_rel = arena->bins_size;
    uint32_t new_free_rel = new_hbin_rel + KIRA_NT_HBIN_HDR_BYTES;
    uint32_t new_free_sz = hbin_sz - KIRA_NT_HBIN_HDR_BYTES;
    uint32_t prev_bins_sz = arena->freelist.arena_bins_size;
    arena->freelist.arena_bins_size = arena->bins_size + hbin_sz;
    int fl_rc = kira_nt_freelist_insert(&arena->freelist, new_free_rel, new_free_sz);
    if (fl_rc != KIRA_REG_OK) {
        arena->freelist.arena_bins_size = prev_bins_sz;
        return fl_rc;
    }

    uint8_t *base = (uint8_t *)arena->buf.ptr;
    uint8_t *hbin = base + (size_t)KIRA_NT_HIVE_BLOCK_BYTES + (size_t)new_hbin_rel;
    reg_write_le32(hbin + 0x00u, KIRA_NT_HBIN_MAGIC);
    reg_write_le32(hbin + 0x04u, new_hbin_rel);
    reg_write_le32(hbin + 0x08u, hbin_sz);
    reg_write_le32(hbin + KIRA_NT_HBIN_HDR_BYTES, new_free_sz);

    arena->bins_size += hbin_sz;
    arena->logical_len += (size_t)hbin_sz;
    arena->hbin_count++;
    arena->active_hbin_rel = new_hbin_rel;
    arena->active_hbin_size = hbin_sz;
    arena->next_cell_rel = new_free_rel;
    arena->seq1 += 2u;
    arena->seq2 = arena->seq1;
    reg_nt_arena_commit_header(arena);
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_arena_alloc_cell
 *   requires:   arena != NULL && arena->buf.ptr != NULL && out_cell_rel != NULL.
 *   ensures:    allocates an 8-byte-aligned NT cell (negative size header) of >= 4 + payload_bytes
 *               by querying the embedded segregated free-list with NT5-style vicinity placement
 *               around arena->next_cell_rel, reusing interior freed cells before extending with
 *               a new hbin (NO 4 MiB cap). Writes any split remainder free header and updates
 *               arena->live_bytes so live + free + hbins * 32 == bins_size.
 *   terminates: bounded by 24 free-list bins and scanned entries (O(arena->logical_len) only
 *               when extending the backing mmap arena).
 *   effects:    mutates *arena, *arena->buf.ptr, and writes *out_cell_rel.
 */
static int reg_nt_arena_alloc_cell(kira_nt_hive_arena_t *arena, size_t payload_bytes,
                                   uint32_t *out_cell_rel) {
    if (!arena || !arena->buf.ptr || !out_cell_rel) {
        return KIRA_REG_ERR_ARGS;
    }
    if (payload_bytes > (size_t)(UINT32_MAX - 16u)) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t cell_sz = reg_align_up8_u32((uint32_t)(4u + payload_bytes));
    if (cell_sz < KIRA_NT_FREE_MIN_CELL) {
        cell_sz = KIRA_NT_FREE_MIN_CELL;
    }

    uint32_t rel = KIRA_NT_FREE_INVALID_OFF;
    uint32_t alloc_sz = 0u;
    int fl_rc = kira_nt_freelist_alloc(&arena->freelist, cell_sz, &rel, &alloc_sz);
    if (fl_rc == KIRA_REG_ERR_NOT_FOUND) {
        size_t need_hbin = (size_t)KIRA_NT_HBIN_HDR_BYTES + (size_t)cell_sz;
        int erc = reg_nt_arena_extend_hbin(arena, need_hbin);
        if (erc != KIRA_REG_OK) {
            return erc;
        }
        fl_rc = reg_nt_freelist_alloc_vicinity(&arena->freelist, cell_sz,
                                               arena->next_cell_rel, &rel, &alloc_sz);
    }
    if (fl_rc != KIRA_REG_OK) {
        return fl_rc;
    }
    if (rel >= arena->bins_size || alloc_sz < KIRA_NT_ARENA_MIN_FREE_SZ ||
        alloc_sz > arena->bins_size - rel) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint8_t *bins = (uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    int32_t orig_raw = (int32_t)reg_read_le32(bins + rel);
    uint32_t orig_sz = (orig_raw > 0) ? (uint32_t)orig_raw : alloc_sz;
    uint32_t rem = (orig_sz > alloc_sz) ? (orig_sz - alloc_sz) : 0u;

    reg_write_le32(bins + rel, (uint32_t)(0u - alloc_sz)); /* negative = allocated */
    if (rem >= KIRA_NT_ARENA_MIN_FREE_SZ && rel + alloc_sz <= arena->bins_size - rem) {
        reg_write_le32(bins + rel + alloc_sz, rem); /* positive = split free cell */
    }
    arena->live_bytes += (uint64_t)alloc_sz;
    if (rel == arena->next_cell_rel &&
        rel >= arena->active_hbin_rel &&
        arena->active_hbin_size <= arena->bins_size - arena->active_hbin_rel &&
        rel < arena->active_hbin_rel + arena->active_hbin_size) {
        arena->next_cell_rel = rel + alloc_sz;
    }
    *out_cell_rel = rel;
    return KIRA_REG_OK;
}

#define KIRA_NT_TX_SECTOR_BYTES 512u

typedef struct {
    uint32_t sector_idx;
    uint32_t prev_seq1;
    uint8_t  prev_bytes[KIRA_NT_TX_SECTOR_BYTES];
} kira_nt_tx_undo_entry_t;

typedef struct {
    kira_huge_buf_t undo_buf;
    kira_huge_buf_t dirty_bm_buf;
    uint32_t        undo_count;
    uint32_t        undo_cap;
    size_t          dirty_bm_bytes;
    uint32_t        base_seq1;
    uint32_t        base_seq2;
    uint32_t        base_bins_size;
    uint32_t        base_hbin_count;
    uint32_t        base_active_hbin_rel;
    uint32_t        base_active_hbin_size;
    uint32_t        base_next_cell_rel;
    size_t          base_logical_len;
    uint32_t        dirt_magic;
    bool            active;
} kira_nt_arena_tx_t;

/*
 * Contract: reg_nt_arena_tx_release
 *   requires:   tx may be NULL.
 *   ensures:    frees undo ring and DIRT sector bitmap and zeroes *tx.
 *   terminates: O(1).
 *   effects:    releases hugepage/heap buffers and mutates *tx.
 */
static void reg_nt_arena_tx_release(kira_nt_arena_tx_t *tx) {
    if (!tx) {
        return;
    }
    kira_huge_free(&tx->undo_buf);
    kira_huge_free(&tx->dirty_bm_buf);
    memset(tx, 0, sizeof(*tx));
}

/*
 * Contract: reg_nt_tx_grow_undo
 *   requires:   tx != NULL && tx->undo_cap > 0.
 *   ensures:    doubles undo ring capacity using 2 MiB HugePage tier (NO 4 MiB cap)
 *               while preserving existing undo entries; preserves *tx on OOM.
 *   terminates: O(tx->undo_count).
 *   effects:    allocates new undo ring, copies live entries, frees old ring.
 */
static int reg_nt_tx_grow_undo(kira_nt_arena_tx_t *tx) {
    if (!tx || tx->undo_cap == 0u || tx->undo_cap > UINT32_MAX / 2u ||
        tx->undo_count > tx->undo_cap) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (tx->undo_count > 0u && !tx->undo_buf.ptr) {
        return KIRA_REG_ERR_ARGS;
    }
    size_t cur_bytes = tx->undo_buf.mapped_len;
    if (cur_bytes == 0u) {
        cur_bytes = KIRA_HUGEPAGE_SIZE;
    }
    if (cur_bytes > SIZE_MAX / 2u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t next_bytes = kira_huge_align_up(cur_bytes * 2u, KIRA_HUGEPAGE_SIZE);
    if (next_bytes == 0u || next_bytes < cur_bytes) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t next_cap = next_bytes / sizeof(kira_nt_tx_undo_entry_t);
    if (next_cap <= (size_t)tx->undo_cap || next_cap > (size_t)UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t cur_cap = cur_bytes / sizeof(kira_nt_tx_undo_entry_t);
    if ((size_t)tx->undo_count > cur_cap || (size_t)tx->undo_count > next_cap) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t copy_bytes = (size_t)tx->undo_count * sizeof(kira_nt_tx_undo_entry_t);
    kira_huge_buf_t next_buf;
    if (!kira_huge_alloc_tier(next_bytes, KIRA_HUGE_TIER_2M, false, &next_buf) ||
        !next_buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    if (copy_bytes > 0u) {
        memcpy(next_buf.ptr, tx->undo_buf.ptr, copy_bytes);
    }
    kira_huge_free(&tx->undo_buf);
    tx->undo_buf = next_buf;
    tx->undo_cap = (uint32_t)next_cap;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_tx_ensure_dirty_bm
 *   requires:   tx != NULL && tx->active.
 *   ensures:    ensures tx->dirty_bm_buf covers every 512 B sector in [0, cover_bins_size)
 *               with at least one bit per sector (minimum 64 B), growing via kira_huge_alloc()
 *               and copying existing dirty bits without silent truncation. Preserves *tx on OOM.
 *   terminates: O(tx->dirty_bm_bytes) when growing; O(1) when capacity already suffices.
 *   effects:    may allocate new bitmap buffer, copy old bits, and free old buffer; mutates *tx.
 */
static int reg_nt_tx_ensure_dirty_bm(kira_nt_arena_tx_t *tx, uint32_t cover_bins_size) {
    if (!tx || !tx->active) {
        return KIRA_REG_ERR_ARGS;
    }
    uint64_t sectors = ((uint64_t)cover_bins_size + (uint64_t)(KIRA_NT_TX_SECTOR_BYTES - 1u)) /
                       (uint64_t)KIRA_NT_TX_SECTOR_BYTES;
    uint64_t needed_u64 = (sectors + 7u) / 8u;
    if (needed_u64 < 64u) {
        needed_u64 = 64u;
    }
    if (needed_u64 > (uint64_t)SIZE_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t needed_bytes = (size_t)needed_u64;
    if (tx->dirty_bm_buf.ptr != NULL && tx->dirty_bm_bytes >= needed_bytes) {
        return KIRA_REG_OK;
    }

    size_t new_bytes = tx->dirty_bm_bytes;
    if (new_bytes < 64u) {
        new_bytes = 64u;
    }
    while (new_bytes < needed_bytes) {
        if (new_bytes > SIZE_MAX / 2u) {
            new_bytes = needed_bytes;
            break;
        }
        new_bytes *= 2u;
    }
    if (new_bytes < needed_bytes) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    kira_huge_buf_t next_buf;
    if (!kira_huge_alloc(new_bytes, true, &next_buf) || !next_buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    if (tx->dirty_bm_buf.ptr != NULL && tx->dirty_bm_bytes > 0u) {
        memcpy(next_buf.ptr, tx->dirty_bm_buf.ptr, tx->dirty_bm_bytes);
    }
    kira_huge_free(&tx->dirty_bm_buf);
    tx->dirty_bm_buf = next_buf;
    tx->dirty_bm_bytes = new_bytes;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_tx_snapshot_range
 *   requires:   arena != NULL && tx != NULL && tx->active && arena->buf.ptr != NULL.
 *   ensures:    snapshots every untouched 512 B sector overlapping [rel_off, rel_off + byte_len)
 *               into the 2 MiB HugePage undo ring and sets its bit in the DIRT bitmap.
 *   terminates: O(ceil(byte_len / 512)).
 *   effects:    mutates tx->dirty_bm_buf and tx->undo_buf (may grow undo ring).
 */
static int reg_nt_tx_snapshot_range(const kira_nt_hive_arena_t *arena,
                                    kira_nt_arena_tx_t *tx,
                                    uint32_t rel_off, uint32_t byte_len) {
    if (!arena || !arena->buf.ptr || !tx || !tx->active || byte_len == 0u) {
        return (!tx || !tx->active) ? KIRA_REG_ERR_ARGS : KIRA_REG_OK;
    }
    if (!tx->dirty_bm_buf.ptr || !tx->undo_buf.ptr) {
        return KIRA_REG_ERR_ARGS;
    }
    if (tx->base_bins_size < KIRA_NT_TX_SECTOR_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (arena->buf.mapped_len > 0u) {
        if (arena->buf.mapped_len < (size_t)KIRA_NT_HIVE_BLOCK_BYTES ||
            (size_t)tx->base_bins_size > arena->buf.mapped_len - (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
            return KIRA_REG_ERR_OVERFLOW;
        }
    }
    if (rel_off >= tx->base_bins_size) {
        return KIRA_REG_OK;
    }
    uint32_t end_off = (byte_len > tx->base_bins_size - rel_off)
                           ? tx->base_bins_size
                           : (rel_off + byte_len);
    uint32_t first_sec = rel_off / KIRA_NT_TX_SECTOR_BYTES;
    uint32_t last_sec = (end_off - 1u) / KIRA_NT_TX_SECTOR_BYTES;
    const uint8_t *bins = (const uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    uint8_t *bm = (uint8_t *)tx->dirty_bm_buf.ptr;

    for (uint32_t sec = first_sec; sec <= last_sec; ++sec) {
        size_t bm_byte = (size_t)(sec >> 3u);
        uint8_t bm_mask = (uint8_t)(1u << (sec & 7u));
        if (bm_byte >= tx->dirty_bm_bytes) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        if ((bm[bm_byte] & bm_mask) != 0u) {
            continue;
        }
        if (tx->undo_count >= tx->undo_cap) {
            int grc = reg_nt_tx_grow_undo(tx);
            if (grc != KIRA_REG_OK) {
                return grc;
            }
            if (!tx->undo_buf.ptr || tx->undo_count >= tx->undo_cap) {
                return KIRA_REG_ERR_OVERFLOW;
            }
        }
        size_t src_off = (size_t)sec * (size_t)KIRA_NT_TX_SECTOR_BYTES;
        if (src_off > (size_t)tx->base_bins_size - (size_t)KIRA_NT_TX_SECTOR_BYTES) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        kira_nt_tx_undo_entry_t *entries = (kira_nt_tx_undo_entry_t *)tx->undo_buf.ptr;
        kira_nt_tx_undo_entry_t *e = &entries[tx->undo_count];
        e->sector_idx = sec;
        e->prev_seq1 = tx->base_seq1;
        memcpy(e->prev_bytes, bins + src_off, KIRA_NT_TX_SECTOR_BYTES);
        bm[bm_byte] |= bm_mask;
        tx->undo_count++;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_arena_tx_begin
 *   requires:   arena != NULL && tx != NULL; out_anomaly_i8 may be NULL.
 *   ensures:    verifies dual-sequence parity (seq1 == seq2, even) and header integrity,
 *               allocates a 2 MiB HugePage undo ring (NO 4 MiB cap) and 512 B DIRT sector
 *               bitmap, transitions arena->seq1 to odd in-flight state, and emits a 0-float
 *               INT8 LSM anomaly score in [0, 127].
 *   terminates: O(1) header check and allocation.
 *   effects:    allocates tx buffers; updates arena->seq1 and header checksum; writes *tx.
 */
static int reg_nt_arena_tx_begin(kira_nt_hive_arena_t *arena,
                                 kira_nt_arena_tx_t *tx,
                                 int8_t *out_anomaly_i8) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (!arena || !tx || !arena->buf.ptr) {
        return KIRA_REG_ERR_ARGS;
    }
    int8_t anom = 127;
    int vrc = reg_nt_arena_verify_header(arena, &anom);
    if (vrc != KIRA_REG_OK || anom >= 64) {
        if (out_anomaly_i8) {
            *out_anomaly_i8 = anom;
        }
        return (vrc != KIRA_REG_OK) ? vrc : KIRA_REG_ERR_IO;
    }
    if (arena->seq1 > UINT32_MAX - 2u ||
        (arena->bins_size % KIRA_NT_TX_SECTOR_BYTES) != 0u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    memset(tx, 0, sizeof(*tx));
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, false, &tx->undo_buf) ||
        !tx->undo_buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    uint32_t sector_count = arena->bins_size / KIRA_NT_TX_SECTOR_BYTES;
    uint64_t bm_u64 = ((uint64_t)sector_count + 7u) / 8u;
    if (bm_u64 < 64u) {
        bm_u64 = 64u;
    }
    if (bm_u64 > (uint64_t)SIZE_MAX) {
        reg_nt_arena_tx_release(tx);
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t bm_bytes = (size_t)bm_u64;
    if (!kira_huge_alloc_tier(bm_bytes, kira_huge_select_tier(bm_bytes), true,
                              &tx->dirty_bm_buf) ||
        !tx->dirty_bm_buf.ptr) {
        reg_nt_arena_tx_release(tx);
        return KIRA_REG_ERR_NOMEM;
    }

    size_t undo_mapped = (tx->undo_buf.mapped_len > 0u)
                             ? tx->undo_buf.mapped_len
                             : KIRA_HUGEPAGE_SIZE;
    size_t cap_sz = undo_mapped / sizeof(kira_nt_tx_undo_entry_t);
    if (cap_sz == 0u || cap_sz > (size_t)UINT32_MAX) {
        reg_nt_arena_tx_release(tx);
        return KIRA_REG_ERR_OVERFLOW;
    }
    tx->undo_cap = (uint32_t)cap_sz;
    tx->dirty_bm_bytes = bm_bytes;
    tx->base_seq1 = arena->seq1;
    tx->base_seq2 = arena->seq2;
    tx->base_bins_size = arena->bins_size;
    tx->base_hbin_count = arena->hbin_count;
    tx->base_active_hbin_rel = arena->active_hbin_rel;
    tx->base_active_hbin_size = arena->active_hbin_size;
    tx->base_next_cell_rel = arena->next_cell_rel;
    tx->base_logical_len = arena->logical_len;
    tx->dirt_magic = KIRA_NT_DIRT_SIG;
    tx->active = true;

    /* Mark base block sequence in-flight (seq1 odd != seq2). */
    arena->seq1 = tx->base_seq1 + 1u;
    reg_nt_arena_commit_header(arena);

    if (out_anomaly_i8) {
        *out_anomaly_i8 = anom;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_is_free_neighbor
 *   requires:   bins != NULL; cell_rel within [hbin_body, hbin_end).
 *   ensures:    returns true iff cell at cell_rel has a positive free-cell header
 *               whose byte span stays aligned and strictly inside [hbin_body, hbin_end],
 *               writing its byte size to *out_size when non-NULL.
 *   terminates: O(1).
 *   effects:    writes *out_size if non-NULL.
 */
static bool reg_nt_is_free_neighbor(const uint8_t *bins, uint32_t cell_rel,
                                    uint32_t hbin_end, uint32_t *out_size) {
    if (!bins || cell_rel >= hbin_end || (hbin_end - cell_rel) < KIRA_NT_ARENA_MIN_FREE_SZ) {
        return false;
    }
    uint32_t raw = reg_read_le32(bins + cell_rel);
    int32_t ssz = (int32_t)raw;
    if (ssz <= 0) {
        return false;
    }
    uint32_t sz = (uint32_t)ssz;
    if (sz < KIRA_NT_ARENA_MIN_FREE_SZ || sz > hbin_end - cell_rel) {
        return false;
    }
    if (out_size) {
        *out_size = sz;
    }
    return true;
}

/*
 * Contract: reg_nt_arena_free_cell
 *   requires:   arena != NULL && arena->buf.ptr != NULL; tx, out_coalesced_size,
 *               and out_anomaly_i8 may be NULL.
 *   ensures:    validates that cell_rel points to an allocated cell (negative size header)
 *               inside a valid hbin, snapshots affected 512 B DIRT sectors if tx is active,
 *               marks the cell free, and performs HvpIsFreeNeighbor-style forward and
 *               backward free-cell coalescing within the enclosing hbin.
 *   terminates: bounded by number of cells in the enclosing hbin.
 *   effects:    mutates cell headers in arena->buf.ptr and optional *tx / out pointers.
 */
static int reg_nt_arena_free_cell(kira_nt_hive_arena_t *arena,
                                  uint32_t cell_rel,
                                  kira_nt_arena_tx_t *tx,
                                  uint32_t *out_coalesced_size,
                                  int8_t *out_anomaly_i8) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (!arena || !arena->buf.ptr || cell_rel >= arena->bins_size) {
        return KIRA_REG_ERR_ARGS;
    }
    if (tx && (!tx->active || tx->dirt_magic != KIRA_NT_DIRT_SIG)) {
        return KIRA_REG_ERR_ARGS;
    }

    uint8_t *bins = (uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    /* Locate enclosing hbin block. */
    uint32_t hbin_rel = 0u;
    uint32_t hbin_sz = 0u;
    bool found_hbin = false;
    while (hbin_rel < arena->bins_size) {
        if (arena->bins_size - hbin_rel < KIRA_NT_HBIN_HDR_BYTES) {
            return KIRA_REG_ERR_SYNTAX;
        }
        uint32_t magic = reg_read_le32(bins + hbin_rel);
        uint32_t bsz = reg_read_le32(bins + hbin_rel + 0x08u);
        if (magic != KIRA_NT_HBIN_MAGIC || bsz < KIRA_NT_HBIN_HDR_BYTES ||
            bsz > arena->bins_size - hbin_rel) {
            return KIRA_REG_ERR_SYNTAX;
        }
        if (cell_rel >= hbin_rel + KIRA_NT_HBIN_HDR_BYTES && cell_rel < hbin_rel + bsz) {
            hbin_sz = bsz;
            found_hbin = true;
            break;
        }
        hbin_rel += bsz;
    }
    if (!found_hbin) {
        return KIRA_REG_ERR_NOT_FOUND;
    }

    uint32_t hbin_body = hbin_rel + KIRA_NT_HBIN_HDR_BYTES;
    uint32_t hbin_end = hbin_rel + hbin_sz;
    if (hbin_end - cell_rel < KIRA_NT_ARENA_MIN_FREE_SZ) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    int32_t raw_sz = (int32_t)reg_read_le32(bins + cell_rel);
    if (raw_sz >= 0 || raw_sz == INT32_MIN) {
        return KIRA_REG_ERR_SYNTAX; /* Not an allocated cell (double free or corrupt) */
    }
    uint32_t cell_sz = (uint32_t)(-raw_sz);
    if (cell_sz < KIRA_NT_ARENA_MIN_FREE_SZ || cell_sz > hbin_end - cell_rel) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    /* Find immediately preceding cell for HvpIsFreeNeighbor-style backward coalescing. */
    uint32_t prev_rel = hbin_body;
    uint32_t prev_sz = 0u;
    bool prev_is_free = false;
    uint32_t cur = hbin_body;
    bool cur_aligned = false;
    while (cur < hbin_end) {
        if (cur == cell_rel) {
            cur_aligned = true;
            break;
        }
        if (hbin_end - cur < KIRA_NT_ARENA_MIN_FREE_SZ) {
            return KIRA_REG_ERR_SYNTAX;
        }
        int32_t s = (int32_t)reg_read_le32(bins + cur);
        if (s == 0 || s == INT32_MIN) {
            return KIRA_REG_ERR_SYNTAX;
        }
        uint32_t step = (s < 0) ? (uint32_t)(-s) : (uint32_t)s;
        if (step < KIRA_NT_ARENA_MIN_FREE_SZ || step > hbin_end - cur) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        prev_rel = cur;
        prev_sz = step;
        prev_is_free = (s > 0);
        cur += step;
    }
    if (!cur_aligned) {
        return KIRA_REG_ERR_SYNTAX;
    }

    uint32_t merged_rel = cell_rel;
    uint32_t merged_sz = cell_sz;
    uint32_t next_rel = cell_rel + cell_sz;
    uint32_t next_sz = 0u;
    bool fwd_free = reg_nt_is_free_neighbor(bins, next_rel, hbin_end, &next_sz);

    if (tx) {
        int src = reg_nt_tx_snapshot_range(arena, tx, cell_rel, 4u);
        if (src != KIRA_REG_OK) {
            return src;
        }
        if (fwd_free) {
            src = reg_nt_tx_snapshot_range(arena, tx, next_rel, 4u);
            if (src != KIRA_REG_OK) {
                return src;
            }
        }
        if (prev_is_free && cell_rel > hbin_body) {
            src = reg_nt_tx_snapshot_range(arena, tx, prev_rel, 4u);
            if (src != KIRA_REG_OK) {
                return src;
            }
        }
    }

    /* Forward coalesce */
    if (fwd_free) {
        (void)kira_nt_freelist_remove(&arena->freelist, next_rel, next_sz);
        merged_sz += next_sz;
    }
    /* Backward coalesce */
    if (prev_is_free && cell_rel > hbin_body) {
        (void)kira_nt_freelist_remove(&arena->freelist, prev_rel, prev_sz);
        merged_rel = prev_rel;
        merged_sz = prev_sz + merged_sz;
    }

    reg_write_le32(bins + merged_rel, merged_sz);
    if (merged_rel != cell_rel) {
        reg_write_le32(bins + cell_rel, 0u);
    }
    if (fwd_free) {
        reg_write_le32(bins + next_rel, 0u);
    }

    if (arena->live_bytes >= (uint64_t)cell_sz) {
        arena->live_bytes -= (uint64_t)cell_sz;
    } else {
        arena->live_bytes = 0u;
    }

    if ((merged_rel & 7u) == 0u && (merged_sz & 7u) == 0u &&
        merged_sz >= KIRA_NT_FREE_MIN_CELL) {
        int fl_rc = kira_nt_freelist_insert(&arena->freelist, merged_rel, merged_sz);
        if (fl_rc != KIRA_REG_OK) {
            return fl_rc;
        }
    }

    /* Update bump cursor if the coalesced free block now reaches the tail. */
    if (merged_rel + merged_sz == hbin_end && hbin_rel == arena->active_hbin_rel &&
        merged_rel < arena->next_cell_rel) {
        arena->next_cell_rel = merged_rel;
    }

    if (out_coalesced_size) {
        *out_coalesced_size = merged_sz;
    }
    if (out_anomaly_i8) {
        int32_t score = (!arena->buf.hugepage_hint) ? 4 : 0;
        *out_anomaly_i8 = (int8_t)score;
    }
    return KIRA_REG_OK;
}

#define KIRA_NT_TX_RECEIPT_MAGIC 0x4754524Bu /* "KRTG" LE */

typedef struct {
    uint32_t magic;                /* 0x00: KIRA_NT_TX_RECEIPT_MAGIC ("KRTG" LE) */
    uint32_t committed;            /* 0x04: 1 on verified commit, 0 on rollback */
    uint32_t pre_seq;              /* 0x08: tx->base_seq1 before transaction */
    uint32_t post_seq;             /* 0x0C: arena->seq1 after commit or rollback */
    uint32_t dirty_sectors;        /* 0x10: tx->undo_count (512 B sectors) */
    uint32_t hbins_checked;        /* 0x14: dirty hbins checked by HvCheckBin sweep */
    uint64_t alloc_bytes_checked;  /* 0x18: sum of allocated cell bytes in checked hbins */
    uint64_t free_bytes_checked;   /* 0x20: sum of free cell bytes in checked hbins */
    uint32_t pre_crc32c;           /* 0x28: Castagnoli CRC32C of logical arena pre-commit */
    uint32_t post_crc32c;          /* 0x2C: Castagnoli CRC32C of logical arena post-commit/rollback */
    int8_t   anomaly_i8;           /* 0x30: 0-float INT8 anomaly score in [0, 127] */
    uint8_t  huge_tier;            /* 0x31: kira_huge_tier_t for arena backing buffer */
    uint8_t  reserved[10];         /* 0x32: zero-filled reserved bytes */
    uint32_t proof_crc32c;         /* 0x3C: Castagnoli CRC32C over bytes [0x00..0x3B] */
} kira_nt_tx_receipt_t;

_Static_assert(sizeof(kira_nt_tx_receipt_t) == 64u,
               "kira_nt_tx_receipt_t must be 64 B");

/*
 * Contract: reg_nt_tx_receipt_seal
 *   requires:   r != NULL.
 *   ensures:    sets r->magic = KIRA_NT_TX_RECEIPT_MAGIC, zeroes r->reserved, and
 *               computes Castagnoli CRC32C over bytes [0..offsetof(proof_crc32c)).
 *   terminates: O(1) (60 bytes).
 *   effects:    mutates *r.
 */
static void reg_nt_tx_receipt_seal(kira_nt_tx_receipt_t *r) {
    r->magic = KIRA_NT_TX_RECEIPT_MAGIC;
    memset(r->reserved, 0, sizeof(r->reserved));
    r->proof_crc32c = kira_hive_crc32c(r, offsetof(kira_nt_tx_receipt_t, proof_crc32c));
}

/*
 * Contract: reg_nt_arena_tx_commit_verified
 *   requires:   arena != NULL && tx != NULL && tx->active; out_receipt and out_anomaly_i8
 *               may be NULL.
 *   ensures:    on commit, performs a single-pass O(dirty_hbins) HvCheckBin conservation
 *               sweep verifying non-zero bounded signed cell sizes and
 *               alloc_sum + free_sum + 32u == hbin_size && cell_off == hbin_size on every
 *               hbin with at least one dirty 512 B sector in tx->dirty_bm_buf. Scores a
 *               live 32-byte feature vector via reg_nt_hive_score_i8() (0-float INT8xINT8
 *               AVX2/scalar) and fails closed into backward undo replay if structure is
 *               corrupt, dual-sequence parity fails, or score >= 64. On commit advances
 *               seq1 = seq2 = base_seq1 + 2 (even); on rollback replays tx->undo_buf
 *               backward in O(dirty) time restoring seq1 == seq2 == base_seq1. Always
 *               seals optional *out_receipt with Castagnoli CRC32C ("KRTG") and releases *tx.
 *   terminates: O(dirty_hbins) + O(logical_len) CRC32C on commit; O(undo_count * 512) +
 *               O(logical_len) CRC32C on rollback.
 *   effects:    mutates arena->buf.ptr, arena metadata, optional *out_receipt and
 *               *out_anomaly_i8, and frees *tx buffers.
 */
static int reg_nt_arena_tx_commit_verified(kira_nt_hive_arena_t *arena,
                                           kira_nt_arena_tx_t *tx,
                                           bool commit,
                                           kira_nt_tx_receipt_t *out_receipt,
                                           int8_t *out_anomaly_i8) {
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (out_receipt) {
        memset(out_receipt, 0, sizeof(*out_receipt));
        out_receipt->anomaly_i8 = 127;
    }
    if (!arena || !tx || !tx->active || !arena->buf.ptr ||
        tx->dirt_magic != KIRA_NT_DIRT_SIG) {
        if (out_receipt) {
            reg_nt_tx_receipt_seal(out_receipt);
        }
        return KIRA_REG_ERR_ARGS;
    }

    uint8_t *base = (uint8_t *)arena->buf.ptr;
    uint8_t *bins = base + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    const uint8_t *dirty_bm = (const uint8_t *)tx->dirty_bm_buf.ptr;

    kira_nt_tx_receipt_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.pre_seq = tx->base_seq1;
    rec.dirty_sectors = tx->undo_count;
    rec.huge_tier = (uint8_t)kira_huge_select_tier(arena->buf.mapped_len);
    rec.anomaly_i8 = 127;
    if (arena->logical_len <= arena->buf.mapped_len || arena->buf.mapped_len == 0u) {
        rec.pre_crc32c = kira_hive_crc32c(base, arena->logical_len);
    }

    int rc = KIRA_REG_OK;
    int8_t score = 0;

    if (commit) {
        uint32_t s1 = reg_read_le32(base + 0x04u);
        uint32_t s2 = reg_read_le32(base + 0x08u);
        uint32_t bins_sz = arena->bins_size;
        bool struct_bad = false;
        uint32_t unaligned_cells = 0u;

        if (s1 != tx->base_seq1 + 1u || s2 != tx->base_seq1 ||
            arena->seq1 != tx->base_seq1 + 1u || arena->seq2 != tx->base_seq2 ||
            (bins_sz & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
            (size_t)bins_sz + (size_t)KIRA_NT_HIVE_BLOCK_BYTES != arena->logical_len) {
            struct_bad = true;
        }

        /* Ensure dirty bitmap covers all extended bins without silent truncation. */
        if (!struct_bad && bins_sz > 0u) {
            if (reg_nt_tx_ensure_dirty_bm(tx, bins_sz) != KIRA_REG_OK) {
                struct_bad = true;
            } else {
                dirty_bm = (const uint8_t *)tx->dirty_bm_buf.ptr;
            }
        }

        /* Single-pass O(dirty_hbins) HvCheckBin conservation sweep. */
        if (!struct_bad && tx->undo_count > 0u && dirty_bm) {
            size_t rel_off = 0u;
            while (rel_off < (size_t)bins_sz) {
                size_t rem_bins = (size_t)bins_sz - rel_off;
                if (rem_bins < (size_t)KIRA_NT_HIVE_BLOCK_BYTES) {
                    struct_bad = true;
                    break;
                }
                const uint8_t *hbin = bins + rel_off;
                if (reg_read_le32(hbin + 0x00u) != KIRA_NT_HBIN_MAGIC) {
                    struct_bad = true;
                    break;
                }
                uint32_t hbin_file_off = reg_read_le32(hbin + 0x04u);
                uint32_t hbin_size = reg_read_le32(hbin + 0x08u);
                if ((size_t)hbin_file_off != rel_off ||
                    hbin_size < KIRA_NT_HIVE_BLOCK_BYTES ||
                    (hbin_size & (KIRA_NT_HIVE_BLOCK_BYTES - 1u)) != 0u ||
                    (size_t)hbin_size > rem_bins) {
                    struct_bad = true;
                    break;
                }

                /* One bitmap byte covers 8 * 512 B = 4096 B (one hive block). */
                size_t bm_start = rel_off / (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
                size_t bm_end = (rel_off + (size_t)hbin_size) / (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
                if (bm_end > tx->dirty_bm_bytes) {
                    struct_bad = true;
                    break;
                }
                bool hbin_dirty = false;
                for (size_t b = bm_start; b < bm_end; ++b) {
                    if (dirty_bm[b] != 0u) {
                        hbin_dirty = true;
                        break;
                    }
                }

                if (hbin_dirty) {
                    rec.hbins_checked++;
                    size_t cell_off = (size_t)KIRA_NT_HBIN_HDR_BYTES;
                    uint64_t hbin_alloc = 0u;
                    uint64_t hbin_free = 0u;
                    while (cell_off < (size_t)hbin_size) {
                        size_t hbin_rem = (size_t)hbin_size - cell_off;
                        if (hbin_rem < (size_t)KIRA_NT_ARENA_MIN_FREE_SZ) {
                            struct_bad = true;
                            break;
                        }
                        int32_t raw_sz = (int32_t)reg_read_le32(hbin + cell_off);
                        if (raw_sz == 0 || raw_sz == INT32_MIN) {
                            struct_bad = true;
                            break;
                        }
                        uint32_t cell_sz = (raw_sz < 0) ? (uint32_t)(-raw_sz) : (uint32_t)raw_sz;
                        if (cell_sz < KIRA_NT_ARENA_MIN_FREE_SZ || (size_t)cell_sz > hbin_rem) {
                            struct_bad = true;
                            break;
                        }
                        if ((cell_sz & 7u) != 0u && unaligned_cells < 16u) {
                            unaligned_cells++;
                        }
                        if (raw_sz < 0) {
                            hbin_alloc += (uint64_t)cell_sz;
                        } else {
                            hbin_free += (uint64_t)cell_sz;
                        }
                        cell_off += (size_t)cell_sz;
                    }
                    if (struct_bad || cell_off != (size_t)hbin_size ||
                        hbin_alloc + hbin_free + (uint64_t)KIRA_NT_HBIN_HDR_BYTES !=
                            (uint64_t)hbin_size) {
                        struct_bad = true;
                        break;
                    }
                    rec.alloc_bytes_checked += hbin_alloc;
                    rec.free_bytes_checked += hbin_free;
                }

                rel_off += (size_t)hbin_size;
            }
        }

        uint8_t feat[32];
        memset(feat, 0, sizeof(feat));
        if (s1 == 0u) {
            feat[0] = 1u;
        }
        if (reg_read_le32(base + 0x14u) != 1u) {
            feat[1] = 1u;
        }
        if (bins_sz == 0u || reg_read_le32(base + 0x24u) >= bins_sz) {
            feat[2] = 1u;
        }
        if (reg_read_le32(base + 0x1FCu) != reg_nt_header_xor_checksum(base)) {
            feat[3] = 1u;
        }
        feat[4] = (uint8_t)unaligned_cells;

        score = struct_bad ? 127 : reg_nt_hive_score_i8(feat);
        if (!struct_bad && !arena->buf.hugepage_hint && score < 123) {
            score = (int8_t)(score + 4);
        }

        if (score >= 64) {
            /* Fail closed: fall through to backward undo replay. */
            commit = false;
            rc = KIRA_REG_ERR_IO;
        } else {
            arena->seq1 = tx->base_seq1 + 2u;
            arena->seq2 = arena->seq1;
            reg_nt_arena_commit_header(arena);
            int8_t verify_anom = 127;
            rc = reg_nt_arena_verify_header(arena, &verify_anom);
            rec.committed = (rc == KIRA_REG_OK) ? 1u : 0u;
            rec.post_seq = arena->seq1;
            rec.post_crc32c = kira_hive_crc32c(base, arena->logical_len);
            rec.anomaly_i8 = (score > verify_anom) ? score : verify_anom;
            reg_nt_tx_receipt_seal(&rec);
            if (out_receipt) {
                *out_receipt = rec;
            }
            if (out_anomaly_i8) {
                *out_anomaly_i8 = rec.anomaly_i8;
            }
            reg_nt_arena_tx_release(tx);
            return rc;
        }
    }

    /* O(dirty) backward undo replay. */
    const kira_nt_tx_undo_entry_t *entries =
        (const kira_nt_tx_undo_entry_t *)tx->undo_buf.ptr;
    for (uint32_t i = tx->undo_count; i > 0u; --i) {
        const kira_nt_tx_undo_entry_t *e = &entries[i - 1u];
        size_t dst_off = (size_t)e->sector_idx * (size_t)KIRA_NT_TX_SECTOR_BYTES;
        if (dst_off + KIRA_NT_TX_SECTOR_BYTES <= (size_t)tx->base_bins_size) {
            memcpy(bins + dst_off, e->prev_bytes, KIRA_NT_TX_SECTOR_BYTES);
        }
    }
    arena->seq1 = tx->base_seq1;
    arena->seq2 = tx->base_seq2;
    arena->bins_size = tx->base_bins_size;
    arena->hbin_count = tx->base_hbin_count;
    arena->active_hbin_rel = tx->base_active_hbin_rel;
    arena->active_hbin_size = tx->base_active_hbin_size;
    arena->next_cell_rel = tx->base_next_cell_rel;
    arena->logical_len = tx->base_logical_len;
    reg_nt_arena_commit_header(arena);
    int rb_fl_rc = reg_nt_arena_freelist_rebuild(arena, NULL, NULL);
    if (rc == KIRA_REG_OK) {
        if (rb_fl_rc != KIRA_REG_OK) {
            rc = rb_fl_rc;
            rec.anomaly_i8 = 127;
        } else {
            int8_t verify_anom = 127;
            rc = reg_nt_arena_verify_header(arena, &verify_anom);
            rec.anomaly_i8 = verify_anom;
        }
    } else {
        rec.anomaly_i8 = (score >= 64) ? score : 127;
    }
    rec.committed = 0u;
    rec.post_seq = arena->seq1;
    rec.post_crc32c = kira_hive_crc32c(base, arena->logical_len);
    reg_nt_tx_receipt_seal(&rec);
    if (out_receipt) {
        *out_receipt = rec;
    }
    if (out_anomaly_i8) {
        *out_anomaly_i8 = rec.anomaly_i8;
    }
    reg_nt_arena_tx_release(tx);
    return rc;
}

/*
 * Contract: reg_nt_arena_tx_commit_or_rollback
 *   requires:   arena != NULL && tx != NULL && tx->active; out_anomaly_i8 may be NULL.
 *   ensures:    routes directly to reg_nt_arena_tx_commit_verified() with out_receipt = NULL.
 *   terminates: O(dirty_hbins) + O(logical_len) CRC32C on commit; O(undo_count * 512) +
 *               O(logical_len) CRC32C on rollback.
 *   effects:    mutates arena->buf.ptr, arena metadata, optional *out_anomaly_i8, and frees *tx.
 */
static int reg_nt_arena_tx_commit_or_rollback(kira_nt_hive_arena_t *arena,
                                              kira_nt_arena_tx_t *tx,
                                              bool commit,
                                              int8_t *out_anomaly_i8) {
    return reg_nt_arena_tx_commit_verified(arena, tx, commit, NULL, out_anomaly_i8);
}

/*
 * Contract: reg_nt_lh_index_free
 *   requires:   idx may be NULL.
 *   ensures:    releases CM_KEY_HASH_LEAF backing buffer and zeroes *idx.
 *   terminates: O(1).
 *   effects:    frees memory and mutates *idx.
 */
static void reg_nt_lh_index_free(kira_nt_lh_index_t *idx) {
    if (!idx) {
        return;
    }
    kira_huge_free(&idx->buf);
    memset(idx, 0, sizeof(*idx));
}

/*
 * Contract: reg_nt_lh_index_init
 *   requires:   idx != NULL && init_cap > 0.
 *   ensures:    allocates dynamic CM_KEY_HASH_LEAF index buffer (tiered mTHP/2 MiB HugePage
 *               when >= 64 KiB, zero >= 64 KiB stack frames).
 *   terminates: O(1).
 *   effects:    allocates memory and mutates *idx.
 */
static int reg_nt_lh_index_init(kira_nt_lh_index_t *idx, uint32_t init_cap) {
    if (!idx || init_cap == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    size_t max_cap = SIZE_MAX / sizeof(kira_nt_lh_entry_t);
    size_t req_cap = (size_t)init_cap;
    if (req_cap > max_cap) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    memset(idx, 0, sizeof(*idx));
    size_t bytes = req_cap * sizeof(kira_nt_lh_entry_t);
    kira_huge_tier_t tier = kira_huge_select_tier(bytes);
    if (!kira_huge_alloc_tier(bytes, tier, true, &idx->buf) || !idx->buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    idx->entries = (kira_nt_lh_entry_t *)idx->buf.ptr;
    idx->cap = init_cap;
    idx->count = 0u;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_lh_index_insert
 *   requires:   idx != NULL && idx->entries != NULL; name != NULL when name_len > 0.
 *   ensures:    inserts (cell_offset, reg_nt_lh_hash32(name, name_len)) in sorted hash order
 *               into CM_KEY_HASH_LEAF table, growing dynamically with no 4 MiB cap.
 *   terminates: O(idx->count) for sorted insertion.
 *   effects:    may reallocate idx->buf; mutates *idx.
 */
static int reg_nt_lh_index_insert(kira_nt_lh_index_t *idx, const char *name,
                                  size_t name_len, uint32_t cell_offset) {
    if (!idx || !idx->entries || (!name && name_len > 0u)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (idx->count == idx->cap) {
        if (idx->cap > UINT32_MAX / 2u) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t new_cap = idx->cap * 2u;
        size_t max_cap = SIZE_MAX / sizeof(kira_nt_lh_entry_t);
        if ((size_t)new_cap > max_cap) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        size_t new_bytes = (size_t)new_cap * sizeof(kira_nt_lh_entry_t);
        kira_huge_buf_t next_buf;
        if (!kira_huge_alloc_tier(new_bytes, kira_huge_select_tier(new_bytes), true, &next_buf) ||
            !next_buf.ptr) {
            return KIRA_REG_ERR_NOMEM;
        }
        memcpy(next_buf.ptr, idx->entries, (size_t)idx->count * sizeof(kira_nt_lh_entry_t));
        kira_huge_free(&idx->buf);
        idx->buf = next_buf;
        idx->entries = (kira_nt_lh_entry_t *)next_buf.ptr;
        idx->cap = new_cap;
    }

    uint32_t h = reg_nt_lh_hash32(name, name_len);
    uint32_t lo = 0u;
    uint32_t hi = idx->count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) / 2u);
        if (idx->entries[mid].name_hash < h) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo < idx->count) {
        memmove(&idx->entries[lo + 1u], &idx->entries[lo],
                (size_t)(idx->count - lo) * sizeof(kira_nt_lh_entry_t));
    }
    idx->entries[lo].cell_offset = cell_offset;
    idx->entries[lo].name_hash = h;
    idx->count++;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_lh_index_find
 *   requires:   idx != NULL && arena != NULL && out_cell_offset != NULL;
 *               name != NULL when name_len > 0.
 *   ensures:    binary-searches sorted CM_KEY_HASH_LEAF entries by base-37 hash and resolves
 *               collisions by verifying exact case-insensitive key bytes in the arena cell.
 *               Returns KIRA_REG_OK with latest matching cell_offset or KIRA_REG_ERR_NOT_FOUND.
 *   terminates: O(log(idx->count) + collision_run).
 *   effects:    writes *out_cell_offset on match.
 */
static int reg_nt_lh_index_find(const kira_nt_lh_index_t *idx,
                                const kira_nt_hive_arena_t *arena,
                                const char *name, size_t name_len,
                                uint32_t *out_cell_offset) {
    if (!idx || !idx->entries || !arena || !arena->buf.ptr || !out_cell_offset ||
        (!name && name_len > 0u)) {
        return KIRA_REG_ERR_ARGS;
    }
    uint32_t h = reg_nt_lh_hash32(name, name_len);
    uint32_t lo = 0u;
    uint32_t hi = idx->count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) / 2u);
        if (idx->entries[mid].name_hash < h) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }

    const uint8_t *bins = (const uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    bool found = false;
    uint32_t match_off = 0u;
    for (uint32_t i = lo; i < idx->count && idx->entries[i].name_hash == h; ++i) {
        uint32_t rel = idx->entries[i].cell_offset;
        if (rel < KIRA_NT_HBIN_HDR_BYTES || rel > arena->bins_size ||
            arena->bins_size - rel < 16u) {
            continue;
        }
        uint32_t raw_sz = reg_read_le32(bins + rel);
        if ((raw_sz & 0x80000000u) == 0u) {
            continue;
        }
        uint32_t abs_sz = 0u - raw_sz;
        if (abs_sz < 16u || abs_sz > arena->bins_size - rel) {
            continue;
        }
        if (reg_read_le32(bins + rel + 4u) != KIRA_NT_KV_CELL_SIG) {
            continue;
        }
        uint32_t klen = reg_read_le32(bins + rel + 8u);
        if ((size_t)klen != name_len || klen > abs_sz - 16u) {
            continue;
        }
        const char *stored_key = (const char *)(bins + rel + 16u);
        if (name_len == 0u || reg_strncasecmp(stored_key, name, name_len) == 0) {
            match_off = rel;
            found = true;
        }
    }
    if (!found) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    *out_cell_offset = match_off;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_lh_index_emit_cell
 *   requires:   idx != NULL && arena != NULL && out_lh_cell_rel != NULL.
 *   ensures:    serializes a valid NT CM_KEY_HASH_LEAF ('lh' / 0x686C) cell into *arena
 *               containing idx->count (cell_offset, name_hash) entries.
 *   terminates: O(idx->count).
 *   effects:    allocates cell in *arena and writes *out_lh_cell_rel.
 */
static int reg_nt_lh_index_emit_cell(const kira_nt_lh_index_t *idx,
                                     kira_nt_hive_arena_t *arena,
                                     uint32_t *out_lh_cell_rel) {
    if (!idx || !arena || !arena->buf.ptr || !out_lh_cell_rel ||
        (idx->count > 0u && !idx->entries)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (idx->count > UINT16_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t payload = 4u + ((size_t)idx->count * 8u);
    uint32_t lh_rel = 0u;
    int arc = reg_nt_arena_alloc_cell(arena, payload, &lh_rel);
    if (arc != KIRA_REG_OK) {
        return arc;
    }
    uint8_t *cell = (uint8_t *)arena->buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES + (size_t)lh_rel;
    reg_write_le16(cell + 4u, (uint16_t)KIRA_NT_IDX_SIG_HL);
    reg_write_le16(cell + 6u, (uint16_t)idx->count);
    for (uint32_t i = 0u; i < idx->count; ++i) {
        size_t eoff = 8u + ((size_t)i * 8u);
        reg_write_le32(cell + eoff, idx->entries[i].cell_offset);
        reg_write_le32(cell + eoff + 4u, idx->entries[i].name_hash);
    }
    *out_lh_cell_rel = lh_rel;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_mutlog_free
 *   requires:   log may be NULL.
 *   ensures:    releases mutation replay log buffer and zeroes *log.
 *   terminates: O(1).
 *   effects:    frees memory and mutates *log.
 */
static void reg_nt_mutlog_free(kira_nt_mutation_log_t *log) {
    if (!log) {
        return;
    }
    kira_huge_free(&log->buf);
    memset(log, 0, sizeof(*log));
}

/*
 * Contract: reg_nt_mutlog_init
 *   requires:   log != NULL.
 *   ensures:    initializes append-only RWF_ATOMIC-style mutation log buffer (tiered mTHP/2 MiB
 *               HugePage when >= 64 KiB, NO 4 MiB cap).
 *   terminates: O(1).
 *   effects:    allocates memory and mutates *log.
 */
static int reg_nt_mutlog_init(kira_nt_mutation_log_t *log, size_t init_cap) {
    if (!log) {
        return KIRA_REG_ERR_ARGS;
    }
    memset(log, 0, sizeof(*log));
    size_t cap = (init_cap < 4096u) ? 4096u : init_cap;
    if (!kira_huge_alloc_tier(cap, kira_huge_select_tier(cap), true, &log->buf) ||
        !log->buf.ptr) {
        return KIRA_REG_ERR_NOMEM;
    }
    log->cap_bytes = (log->buf.mapped_len > 0u) ? log->buf.mapped_len : cap;
    log->used_bytes = 0u;
    log->frame_count = 0u;
    log->last_seq = 0u;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_mutlog_append
 *   requires:   log != NULL && log->buf.ptr != NULL; key != NULL when key_len > 0;
 *               val != NULL when val_len > 0.
 *   ensures:    appends an 8-byte-aligned RWF_ATOMIC-framed mutation record sealed with
 *               Castagnoli payload_crc32c and NT XOR frame_xor_sum; grows dynamically with
 *               NO 4 MiB cap. Rejects odd/non-monotonic seq_after or invalid op_type.
 *   terminates: O(key_len + val_len) (plus O(used_bytes) on rare growth).
 *   effects:    may reallocate log->buf; mutates *log.
 */
static int reg_nt_mutlog_append(kira_nt_mutation_log_t *log, uint32_t op_type,
                                uint32_t seq_before, uint32_t seq_after,
                                const void *key, uint32_t key_len,
                                const void *val, uint32_t val_len) {
    if (!log || !log->buf.ptr || (!key && key_len > 0u) || (!val && val_len > 0u)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (op_type < (uint32_t)KIRA_NT_MUT_SET_KEY ||
        op_type > (uint32_t)KIRA_NT_MUT_CHECKPOINT) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if ((seq_after & 1u) != 0u || seq_after < seq_before ||
        (log->frame_count > 0u && seq_before < log->last_seq)) {
        return KIRA_REG_ERR_IO;
    }
    if (key_len > UINT32_MAX - val_len) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t kv_len = key_len + val_len;
    if (kv_len > UINT32_MAX - 7u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t aligned_kv = reg_align_up8_u32(kv_len);
    size_t max_payload = SIZE_MAX - sizeof(kira_nt_atomic_frame_t);
    size_t aligned_sz = (size_t)aligned_kv;
    if (aligned_sz > max_payload) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t frame_bytes = sizeof(kira_nt_atomic_frame_t) + aligned_sz;
    if (log->used_bytes > SIZE_MAX - frame_bytes) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t needed = log->used_bytes + frame_bytes;
    if (needed > log->cap_bytes) {
        size_t new_cap = (log->cap_bytes > 0u) ? log->cap_bytes : 4096u;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2u) {
                new_cap = needed;
                break;
            }
            new_cap *= 2u;
        }
        if (new_cap < needed) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        kira_huge_buf_t next_buf;
        if (!kira_huge_alloc_tier(new_cap, kira_huge_select_tier(new_cap), false, &next_buf) ||
            !next_buf.ptr) {
            return KIRA_REG_ERR_NOMEM;
        }
        if (log->used_bytes > 0u) {
            memcpy(next_buf.ptr, log->buf.ptr, log->used_bytes);
        }
        kira_huge_free(&log->buf);
        log->buf = next_buf;
        log->cap_bytes = (next_buf.mapped_len > 0u) ? next_buf.mapped_len : new_cap;
    }

    uint32_t crc = 0xFFFFFFFFu;
    if (key_len > 0u) {
        crc = reg_crc32c_update(crc, key, (size_t)key_len);
    }
    if (val_len > 0u) {
        crc = reg_crc32c_update(crc, val, (size_t)val_len);
    }
    crc = ~crc;

    kira_nt_atomic_frame_t frame;
    frame.magic = KIRA_NT_ATOMIC_LOG_MAGIC;
    frame.seq_before = seq_before;
    frame.seq_after = seq_after;
    frame.op_type = op_type;
    frame.key_len = key_len;
    frame.val_len = val_len;
    frame.payload_crc32c = crc;
    frame.frame_xor_sum = reg_nt_frame_xor_checksum(&frame);

    uint8_t *dst = (uint8_t *)log->buf.ptr + log->used_bytes;
    memcpy(dst, &frame, sizeof(frame));
    size_t pay_off = sizeof(frame);
    if (key_len > 0u) {
        memcpy(dst + pay_off, key, (size_t)key_len);
    }
    if (val_len > 0u) {
        memcpy(dst + pay_off + (size_t)key_len, val, (size_t)val_len);
    }
    if (aligned_kv > kv_len) {
        memset(dst + pay_off + (size_t)kv_len, 0, (size_t)(aligned_kv - kv_len));
    }

    log->used_bytes = needed;
    log->frame_count++;
    log->last_seq = seq_after;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_mutlog_flush_atomic
 *   requires:   log != NULL && path != NULL && path[0] != '\0'.
 *   ensures:    validates path with reg_is_safe_path (no traversal/control chars),
 *               refuses pre-existing symlinks or non-regular files via lstat, and
 *               persists append-only RWF_ATOMIC-framed log to path using a temp file created
 *               with O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC + EINTR-safe fsync
 *               + atomic rename + parent directory fsync (portable safe fallback where
 *               pwritev2(RWF_ATOMIC) is unavailable).
 *   terminates: bounded by 16 temp-name attempts and log->used_bytes.
 *   effects:    writes filesystem atomically.
 */
static int reg_nt_mutlog_flush_atomic(const kira_nt_mutation_log_t *log, const char *path) {
    if (!log || !log->buf.ptr || !reg_is_safe_path(path)) {
        return KIRA_REG_ERR_ARGS;
    }
    struct stat lst;
    if (lstat(path, &lst) == 0) {
        if (S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
            return KIRA_REG_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return KIRA_REG_ERR_IO;
    }
    size_t path_len = strlen(path);
    if (path_len > SIZE_MAX - 64u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    size_t tmp_cap = path_len + 64u;
    kira_huge_buf_t tmp_buf;
    if (!kira_huge_alloc_tier(
            tmp_cap,
            (tmp_cap >= KIRA_HUGEPAGE_SIZE) ? KIRA_HUGE_TIER_2M : KIRA_HUGE_TIER_NONE,
            false,
            &tmp_buf)) {
        return KIRA_REG_ERR_NOMEM;
    }
    char *tmp_path = (char *)tmp_buf.ptr;

    int fd = -1;
    unsigned long pid_tag = (unsigned long)getpid();
    for (unsigned int attempt = 0u; attempt < 16u; ++attempt) {
        int n = snprintf(tmp_path, tmp_cap, "%s.ntlog.%lu.%u", path, pid_tag, attempt);
        if (n <= 0 || (size_t)n >= tmp_cap) {
            kira_huge_free(&tmp_buf);
            return KIRA_REG_ERR_OVERFLOW;
        }
        do {
            fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            kira_huge_free(&tmp_buf);
            return KIRA_REG_ERR_IO;
        }
    }
    if (fd < 0) {
        kira_huge_free(&tmp_buf);
        return KIRA_REG_ERR_IO;
    }

    int rc = KIRA_REG_OK;
    const uint8_t *p = (const uint8_t *)log->buf.ptr;
    size_t rem = log->used_bytes;
    while (rem > 0u) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = KIRA_REG_ERR_IO;
            break;
        }
        if (w == 0) {
            rc = KIRA_REG_ERR_IO;
            break;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
    if (rc == KIRA_REG_OK) {
        while (fsync(fd) != 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = KIRA_REG_ERR_IO;
            break;
        }
    }
    if (close(fd) != 0 && rc == KIRA_REG_OK) {
        rc = KIRA_REG_ERR_IO;
    }
    if (rc == KIRA_REG_OK && rename(tmp_path, path) != 0) {
        rc = KIRA_REG_ERR_IO;
    }
    if (rc == KIRA_REG_OK) {
        reg_fsync_parent_dir(path);
    } else {
        (void)unlink(tmp_path);
    }
    kira_huge_free(&tmp_buf);
    return rc;
}

/*
 * Contract: reg_nt_mutlog_replay
 *   requires:   log != NULL && arena != NULL && idx != NULL;
 *               out_applied_count and out_anomaly_i8 may be NULL.
 *   ensures:    performs strict 2-pass fail-closed replay:
 *               Pass 1 verifies every frame's magic, seq_after parity/monotonicity,
 *               op_type, payload bounds, Castagnoli payload_crc32c, and NT XOR frame_xor_sum
 *               before mutating any state.
 *               Pass 2 replays mutations into *arena and CM_KEY_HASH_LEAF *idx, bumps dual
 *               Sequence1/Sequence2, recomputes NT XOR header checksum, and verifies the header.
 *               Emits 0-float INT8 anomaly score (127 fail-closed).
 *   terminates: bounded by log->used_bytes.
 *   effects:    mutates *arena and *idx only after Pass 1 succeeds; writes optional outputs.
 */
static int reg_nt_mutlog_replay(const kira_nt_mutation_log_t *log,
                                kira_nt_hive_arena_t *arena,
                                kira_nt_lh_index_t *idx,
                                uint32_t *out_applied_count,
                                int8_t *out_anomaly_i8) {
    if (out_applied_count) {
        *out_applied_count = 0u;
    }
    if (out_anomaly_i8) {
        *out_anomaly_i8 = 127;
    }
    if (!log || !log->buf.ptr || !arena || !arena->buf.ptr || !idx || !idx->entries) {
        return KIRA_REG_ERR_ARGS;
    }
    const uint8_t *buf = (const uint8_t *)log->buf.ptr;
    size_t len = log->used_bytes;

    /* Pass 1: validate every frame before mutating arena or index. */
    size_t off = 0u;
    uint32_t frame_n = 0u;
    uint32_t prev_seq = arena->seq1;
    while (off < len) {
        if (len - off < sizeof(kira_nt_atomic_frame_t)) {
            return KIRA_REG_ERR_SYNTAX;
        }
        kira_nt_atomic_frame_t f;
        memcpy(&f, buf + off, sizeof(f));
        if (f.magic != KIRA_NT_ATOMIC_LOG_MAGIC) {
            return KIRA_REG_ERR_SYNTAX;
        }
        if (f.frame_xor_sum != reg_nt_frame_xor_checksum(&f)) {
            return KIRA_REG_ERR_IO;
        }
        if (f.op_type < (uint32_t)KIRA_NT_MUT_SET_KEY ||
            f.op_type > (uint32_t)KIRA_NT_MUT_CHECKPOINT) {
            return KIRA_REG_ERR_SYNTAX;
        }
        if ((f.seq_after & 1u) != 0u || f.seq_after < f.seq_before || f.seq_before < prev_seq) {
            return KIRA_REG_ERR_IO;
        }
        if (f.key_len > UINT32_MAX - f.val_len) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t kv_len = f.key_len + f.val_len;
        if (kv_len > UINT32_MAX - 12u) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t aligned_kv = reg_align_up8_u32(kv_len);
        size_t pay_off = off + sizeof(f);
        if ((size_t)aligned_kv > len - pay_off) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        uint32_t crc = 0xFFFFFFFFu;
        if (f.key_len > 0u) {
            crc = reg_crc32c_update(crc, buf + pay_off, (size_t)f.key_len);
        }
        if (f.val_len > 0u) {
            crc = reg_crc32c_update(crc, buf + pay_off + (size_t)f.key_len, (size_t)f.val_len);
        }
        crc = ~crc;
        if (crc != f.payload_crc32c) {
            return KIRA_REG_ERR_IO;
        }
        prev_seq = f.seq_after;
        off = pay_off + (size_t)aligned_kv;
        frame_n++;
    }

    /* Pass 2: deterministic replay into arena + CM_KEY_HASH_LEAF index. */
    off = 0u;
    uint32_t applied = 0u;
    while (off < len) {
        kira_nt_atomic_frame_t f;
        memcpy(&f, buf + off, sizeof(f));
        size_t pay_off = off + sizeof(f);
        const uint8_t *key_ptr = buf + pay_off;
        const uint8_t *val_ptr = buf + pay_off + (size_t)f.key_len;
        uint32_t aligned_kv = reg_align_up8_u32(f.key_len + f.val_len);

        if (f.op_type == (uint32_t)KIRA_NT_MUT_SET_KEY) {
            size_t cell_payload = 12u + (size_t)f.key_len + (size_t)f.val_len;
            uint32_t cell_rel = 0u;
            int arc = reg_nt_arena_alloc_cell(arena, cell_payload, &cell_rel);
            if (arc != KIRA_REG_OK) {
                return arc;
            }
            uint8_t *cell = (uint8_t *)arena->buf.ptr +
                            (size_t)KIRA_NT_HIVE_BLOCK_BYTES + (size_t)cell_rel;
            reg_write_le32(cell + 4u, KIRA_NT_KV_CELL_SIG);
            reg_write_le32(cell + 8u, f.key_len);
            reg_write_le32(cell + 12u, f.val_len);
            if (f.key_len > 0u) {
                memcpy(cell + 16u, key_ptr, (size_t)f.key_len);
            }
            if (f.val_len > 0u) {
                memcpy(cell + 16u + (size_t)f.key_len, val_ptr, (size_t)f.val_len);
            }
            int irc = reg_nt_lh_index_insert(idx, (const char *)key_ptr,
                                             (size_t)f.key_len, cell_rel);
            if (irc != KIRA_REG_OK) {
                return irc;
            }
        } else if (f.op_type == (uint32_t)KIRA_NT_MUT_EXTEND_HBIN) {
            int erc = reg_nt_arena_extend_hbin(arena, (size_t)KIRA_NT_HIVE_BLOCK_BYTES);
            if (erc != KIRA_REG_OK) {
                return erc;
            }
        }
        arena->seq1 = f.seq_after;
        arena->seq2 = f.seq_after;
        reg_nt_arena_commit_header(arena);
        applied++;
        off = pay_off + (size_t)aligned_kv;
    }

    int8_t anom = 127;
    int vrc = reg_nt_arena_verify_header(arena, &anom);
    if (vrc != KIRA_REG_OK) {
        return vrc;
    }
    if (out_applied_count) {
        *out_applied_count = applied;
    }
    if (out_anomaly_i8) {
        *out_anomaly_i8 = anom;
    }
    return (frame_n == applied) ? KIRA_REG_OK : KIRA_REG_ERR_IO;
}

/* =========================================================================
 * Unsigned Cell Reference, 16-Bucket Free-List & Dirty-Range Delta WAL
 * ========================================================================= */

#define KIRA_HIVE_CELL_ALLOC_FILL  0xB2u
#define KIRA_HIVE_CELL_FREE_POISON 0xFCu
#define KIRA_HIVE_SEG_BUCKET_COUNT 16u
#define KIRA_HIVE_CELL_ALIGN_BYTES 8u
#define KIRA_HIVE_PROOF_MAGIC      0x48565031u /* "HVP1" */

typedef struct {
    uint32_t bin_id;
    uint32_t offset;
    uint32_t gen;
    uint32_t size;
} kira_hive_cell_ref_t;

_Static_assert(sizeof(kira_hive_cell_ref_t) == 16u,
               "kira_hive_cell_ref_t must be exactly 16 bytes");

typedef struct {
    uint32_t bin_id;
    uint32_t offset;
    uint32_t length;
    uint32_t pre_crc32c;
    uint32_t post_crc32c;
    uint32_t flags;
} kira_hive_dirty_run_t;

_Static_assert(sizeof(kira_hive_dirty_run_t) == 24u,
               "kira_hive_dirty_run_t must be exactly 24 bytes");

typedef struct {
    uint32_t magic;
    uint32_t run_count;
    uint64_t epoch;
    uint32_t pre_chain_crc;
    uint32_t post_chain_crc;
    uint32_t delta_bytes;
    uint32_t proof_crc32c;
} kira_hive_proof_t;

_Static_assert(sizeof(kira_hive_proof_t) == 32u,
               "kira_hive_proof_t must be exactly 32 bytes");

/*
 * Contract: reg_hive_cell_ref_validate
 *   requires:   ref may be NULL; bin_count and bin_capacity are unsigned bounds.
 *   ensures:    returns true iff ref is non-NULL, bin_id < bin_count, gen != 0,
 *               offset and size are non-zero 8-byte aligned (size > 0), and
 *               [offset, offset + size) fits inside [0, bin_capacity) without overflow.
 *               Fail-closed on all invalid inputs; no artificial 4 MiB cap.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool reg_hive_cell_ref_validate(const kira_hive_cell_ref_t *ref,
                                       uint32_t bin_count,
                                       uint32_t bin_capacity) {
    if (!ref || ref->bin_id >= bin_count || ref->gen == 0u || ref->size == 0u) {
        return false;
    }
    if ((ref->offset & (KIRA_HIVE_CELL_ALIGN_BYTES - 1u)) != 0u ||
        (ref->size & (KIRA_HIVE_CELL_ALIGN_BYTES - 1u)) != 0u) {
        return false;
    }
    if (ref->offset >= bin_capacity || ref->size > bin_capacity - ref->offset) {
        return false;
    }
    return true;
}

/*
 * Contract: reg_hive_seg_bucket_for_size
 *   requires:   any unsigned uint32_t cell_size.
 *   ensures:    returns segregated power-of-two bucket index in
 *               [0, KIRA_HIVE_SEG_BUCKET_COUNT - 1] starting at 16-byte class 0.
 *   terminates: O(1) (at most 15 shifts).
 *   effects:    none (pure).
 */
static uint32_t reg_hive_seg_bucket_for_size(uint32_t cell_size) {
    uint32_t bound = 16u;
    for (uint32_t b = 0u; b < KIRA_HIVE_SEG_BUCKET_COUNT - 1u; ++b) {
        if (cell_size <= bound) {
            return b;
        }
        bound <<= 1u;
    }
    return KIRA_HIVE_SEG_BUCKET_COUNT - 1u;
}

/*
 * Contract: reg_hive_cell_fill_pattern
 *   requires:   cell_payload != NULL when size > 0.
 *   ensures:    fills cell_payload[0..size) with 0xB2 when allocated is true,
 *               or 0xFC free-poison when allocated is false; returns false if
 *               cell_payload is NULL or size == 0.
 *   terminates: O(size).
 *   effects:    mutates cell_payload[0..size).
 */
static bool reg_hive_cell_fill_pattern(void *cell_payload, uint32_t size, bool allocated) {
    if (!cell_payload || size == 0u) {
        return false;
    }
    memset(cell_payload,
           allocated ? (int)KIRA_HIVE_CELL_ALLOC_FILL : (int)KIRA_HIVE_CELL_FREE_POISON,
           (size_t)size);
    return true;
}

/*
 * Contract: reg_hive_dirty_run_validate
 *   requires:   run may be NULL; bin_count and bin_capacity are unsigned bounds.
 *   ensures:    returns true iff run is non-NULL, bin_id < bin_count, length > 0,
 *               and [offset, offset + length) fits inside [0, bin_capacity) without overflow.
 *               Fail-closed; no artificial 4 MiB cap.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool reg_hive_dirty_run_validate(const kira_hive_dirty_run_t *run,
                                        uint32_t bin_count,
                                        uint32_t bin_capacity) {
    if (!run || run->bin_id >= bin_count || run->length == 0u) {
        return false;
    }
    if (run->offset >= bin_capacity || run->length > bin_capacity - run->offset) {
        return false;
    }
    return true;
}

/*
 * Contract: reg_hive_build_proof
 *   requires:   out_proof != NULL; runs != NULL when run_count > 0;
 *               run_count <= UINT32_MAX.
 *   ensures:    validates every dirty run against bin_count/bin_capacity, accumulates
 *               overflow-checked delta_bytes and chained CRC32C witnesses, writes a
 *               sealed 32-byte kira_hive_proof_t into *out_proof, and returns KIRA_REG_OK.
 *               Fails closed with KIRA_REG_ERR_ARGS / KIRA_REG_ERR_OVERFLOW on invalid input.
 *   terminates: O(run_count).
 *   effects:    writes *out_proof.
 */
static int reg_hive_build_proof(const kira_hive_dirty_run_t *runs,
                                size_t run_count,
                                uint32_t bin_count,
                                uint32_t bin_capacity,
                                uint64_t epoch,
                                kira_hive_proof_t *out_proof) {
    if (!out_proof || (run_count > 0u && !runs)) {
        return KIRA_REG_ERR_ARGS;
    }
    if (run_count > (size_t)UINT32_MAX) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint32_t pre_crc = 0xFFFFFFFFu;
    uint32_t post_crc = 0xFFFFFFFFu;
    uint32_t total_delta = 0u;

    for (size_t i = 0u; i < run_count; ++i) {
        if (!reg_hive_dirty_run_validate(&runs[i], bin_count, bin_capacity)) {
            return KIRA_REG_ERR_ARGS;
        }
        if (runs[i].length > UINT32_MAX - total_delta) {
            return KIRA_REG_ERR_OVERFLOW;
        }
        total_delta += runs[i].length;
        pre_crc = reg_crc32c_update(pre_crc, &runs[i].bin_id, sizeof(runs[i].bin_id));
        pre_crc = reg_crc32c_update(pre_crc, &runs[i].offset, sizeof(runs[i].offset));
        pre_crc = reg_crc32c_update(pre_crc, &runs[i].length, sizeof(runs[i].length));
        pre_crc = reg_crc32c_update(pre_crc, &runs[i].pre_crc32c, sizeof(runs[i].pre_crc32c));
        post_crc = reg_crc32c_update(post_crc, &runs[i].bin_id, sizeof(runs[i].bin_id));
        post_crc = reg_crc32c_update(post_crc, &runs[i].offset, sizeof(runs[i].offset));
        post_crc = reg_crc32c_update(post_crc, &runs[i].length, sizeof(runs[i].length));
        post_crc = reg_crc32c_update(post_crc, &runs[i].post_crc32c, sizeof(runs[i].post_crc32c));
    }

    kira_hive_proof_t p;
    memset(&p, 0, sizeof(p));
    p.magic = KIRA_HIVE_PROOF_MAGIC;
    p.run_count = (uint32_t)run_count;
    p.epoch = epoch;
    p.pre_chain_crc = ~pre_crc;
    p.post_chain_crc = ~post_crc;
    p.delta_bytes = total_delta;
    p.proof_crc32c = ~reg_crc32c_update(0xFFFFFFFFu, &p,
                                        offsetof(kira_hive_proof_t, proof_crc32c));
    *out_proof = p;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_hive_verify_proof
 *   requires:   proof may be NULL.
 *   ensures:    returns true iff proof is non-NULL, magic equals KIRA_HIVE_PROOF_MAGIC,
 *               and trailing proof_crc32c matches CRC32C over the preceding 28 bytes.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool reg_hive_verify_proof(const kira_hive_proof_t *proof) {
    if (!proof || proof->magic != KIRA_HIVE_PROOF_MAGIC) {
        return false;
    }
    uint32_t expected = ~reg_crc32c_update(0xFFFFFFFFu, proof,
                                           offsetof(kira_hive_proof_t, proof_crc32c));
    return proof->proof_crc32c == expected;
}

typedef struct {
    const uint8_t *arena;
    uint64_t       arena_len;
    uint64_t       bin_offset;
    uint64_t       bin_size;
    uint64_t       epoch;
} kira_reg_hive_view_t;

/*
 * Contract: reg_hive_hash_u64
 *   requires:   any 64-bit accumulator h and value val.
 *   ensures:    mixes all 8 little-endian bytes of val into h using FNV-1a 64-bit prime.
 *   terminates: O(1) (exactly 8 iterations).
 *   effects:    none (pure).
 */
static uint64_t reg_hive_hash_u64(uint64_t h, uint64_t val) {
    for (unsigned i = 0u; i < 8u; ++i) {
        h ^= (val >> (i * 8u)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_reg_cell_resolve
 *   requires:   h, out, and proof_hash non-NULL; h->arena non-NULL.
 *   ensures:    validates 64-bit cell offset and bin containment in production builds
 *               (never assert-only), converts negative allocated cell sizes via unsigned
 *               arithmetic (0u - (uint32_t)raw) while rejecting zero and INT32_MIN,
 *               enforces idx + mag <= arena_len and bin bounds without 32-bit wrap or
 *               artificial 4 MiB cap, sets *out to the cell payload pointer, and emits
 *               a deterministic 64-bit proof_hash.
 *   terminates: O(1).
 *   effects:    writes *out and *proof_hash.
 */
int kira_reg_cell_resolve(const kira_reg_hive_view_t *h, uint64_t idx,
                          const uint8_t **out, uint64_t *proof_hash) {
    if (out) {
        *out = NULL;
    }
    if (proof_hash) {
        *proof_hash = 0u;
    }
    if (!h || !out || !proof_hash || !h->arena || h->arena_len < 4u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (idx > h->arena_len - 4u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint64_t bound_end = h->arena_len;
    if (h->bin_size > 0u) {
        if (h->bin_size < 4u ||
            h->bin_offset > h->arena_len ||
            h->bin_size > h->arena_len - h->bin_offset) {
            return KIRA_REG_ERR_ARGS;
        }
        bound_end = h->bin_offset + h->bin_size;
        if (idx < h->bin_offset || idx > bound_end - 4u) {
            return KIRA_REG_ERR_OVERFLOW;
        }
    }

    uint32_t raw_u = reg_read_le32(h->arena + (size_t)idx);
    int32_t raw;
    memcpy(&raw, &raw_u, sizeof(raw));

    if (raw == 0) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (raw == INT32_MIN) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint32_t mag = (raw < 0) ? (0u - (uint32_t)raw) : (uint32_t)raw;
    if (mag < 4u || (uint64_t)mag > bound_end - idx) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    uint64_t ph = 14695981039346656037ULL;
    ph = reg_hive_hash_u64(ph, h->epoch);
    ph = reg_hive_hash_u64(ph, idx);
    ph = reg_hive_hash_u64(ph, (uint64_t)raw_u);
    ph = reg_hive_hash_u64(ph, (uint64_t)mag);
    ph = reg_hive_hash_u64(ph, h->bin_offset);
    ph = reg_hive_hash_u64(ph, h->bin_size);
    ph = reg_hive_hash_u64(ph, h->arena_len);

    *out = h->arena + (size_t)idx + 4u;
    *proof_hash = (ph == 0u) ? 1u : ph;
    return KIRA_REG_OK;
}

/* =========================================================================
 * NT5 Registry Value ('vk'), Big Data ('db'), Legacy Leaf ('li') Codecs
 * & Read-Only WAL Proof Verifier
 * ========================================================================= */

#define KIRA_NT_HCELL_TYPE_MASK  0x80000000u /* Volatile cell index selector bit */
#define KIRA_NT_VK_SIG           0x6B76u     /* "vk" LE */
#define KIRA_NT_VK_INLINE_BIT    0x80000000u /* Bit 31 of DataLength: inline in DataOffset */
#define KIRA_NT_VK_HDR_BYTES     20u
#define KIRA_NT_DB_SIG           0x6264u     /* "db" LE (CM_BIG_DATA) */
#define KIRA_NT_DB_HDR_BYTES     8u
#define KIRA_NT_DB_MAX_SEG_BYTES 16344u      /* NT5 big-data segment payload ceiling */
#define KIRA_NT_LI_SIG           0x696Cu     /* "li" LE (CM_KEY_INDEX_LEAF) */
#define KIRA_NT_LI_HDR_BYTES     4u

typedef struct {
    const uint8_t *name;          /* Pointer into caller cell bytes (length name_len) */
    uint16_t       name_len;      /* Value name byte count */
    uint16_t       flags;         /* NT value flags (bit 0: compressed ASCII name) */
    uint32_t       value_type;    /* REG_* type identifier */
    uint32_t       data_len;      /* Decoded payload byte length (bit 31 cleared) */
    uint32_t       data_cell_idx; /* Cell index when !is_inline; UINT32_MAX when is_inline */
    uint8_t        inline_data[4];/* Inline bytes copied from DataOffset when is_inline */
    bool           is_inline;     /* True iff DataLength bit 31 was set */
    uint8_t        reserved[3];
} kira_nt_vk_decoded_t;

/*
 * Contract: reg_nt_bin_cell_payload
 *   requires:   bins != NULL, bins_len >= 4, out_data != NULL, out_len != NULL.
 *   ensures:    resolves an allocated (negative size) non-volatile NT hive cell
 *               within [0, bins_len) using unsigned arithmetic (rejects INT32_MIN)
 *               and returns payload pointer and byte length.
 *   terminates: O(1).
 *   effects:    writes *out_data and *out_len on KIRA_REG_OK.
 */
static int reg_nt_bin_cell_payload(const uint8_t *bins, size_t bins_len,
                                   uint32_t cell_idx, const uint8_t **out_data,
                                   size_t *out_len) {
    if (!bins || !out_data || !out_len) {
        return KIRA_REG_ERR_ARGS;
    }
    *out_data = NULL;
    *out_len = 0u;
    if ((cell_idx & KIRA_NT_HCELL_TYPE_MASK) != 0u || (cell_idx & 3u) != 0u) {
        return KIRA_REG_ERR_SYNTAX;
    }
    size_t off = (size_t)cell_idx;
    if (off > bins_len || bins_len - off < 4u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t raw_u = reg_read_le32(bins + off);
    int32_t raw = (int32_t)raw_u;
    if (raw >= 0) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (raw == INT32_MIN) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    uint32_t mag = 0u - (uint32_t)raw;
    if (mag < 4u || (size_t)mag > bins_len - off) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    *out_data = bins + off + 4u;
    *out_len = (size_t)mag - 4u;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_vk_decode
 *   requires:   cell != NULL, out != NULL.
 *   ensures:    validates NT5 "vk" (0x6B76) header and unsigned name bounds; when
 *               DataLength bit 31 is set, copies inline bytes (<= 4) from DataOffset
 *               and sets data_cell_idx = UINT32_MAX so callers never dereference it.
 *   terminates: O(1).
 *   effects:    writes *out.
 */
static int reg_nt_vk_decode(const uint8_t *cell, size_t cell_len,
                            kira_nt_vk_decoded_t *out) {
    if (!cell || !out) {
        return KIRA_REG_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    out->data_cell_idx = UINT32_MAX;

    if (cell_len < KIRA_NT_VK_HDR_BYTES) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le16(cell + 0u) != KIRA_NT_VK_SIG) {
        return KIRA_REG_ERR_TYPE;
    }
    uint16_t name_len = reg_read_le16(cell + 2u);
    uint32_t raw_data_len = reg_read_le32(cell + 4u);
    uint32_t raw_data_off = reg_read_le32(cell + 8u);
    uint32_t value_type = reg_read_le32(cell + 12u);
    uint16_t flags = reg_read_le16(cell + 16u);

    if ((size_t)name_len > cell_len - KIRA_NT_VK_HDR_BYTES) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    if ((raw_data_len & KIRA_NT_VK_INLINE_BIT) != 0u) {
        uint32_t inline_len = raw_data_len & ~KIRA_NT_VK_INLINE_BIT;
        if (inline_len > 4u) {
            return KIRA_REG_ERR_SYNTAX;
        }
        out->is_inline = true;
        out->data_len = inline_len;
        out->data_cell_idx = UINT32_MAX;
        if (inline_len > 0u) {
            memcpy(out->inline_data, cell + 8u, (size_t)inline_len);
        }
    } else {
        out->is_inline = false;
        out->data_len = raw_data_len;
        out->data_cell_idx = raw_data_off;
    }

    out->name = cell + KIRA_NT_VK_HDR_BYTES;
    out->name_len = name_len;
    out->value_type = value_type;
    out->flags = flags;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_db_read
 *   requires:   hive_bins != NULL, out_buf != NULL, out_len != NULL, total_bytes > 0.
 *   ensures:    decodes NT5 CM_BIG_DATA ("db" / 0x6264) segment list into a HugePage/heap
 *               buffer (no 4 MiB cap) using unsigned bounds checks; fails closed if
 *               reg_lsm_score_untrusted_hive_i8 >= 127 or < 0.
 *   terminates: O(total_bytes + seg_count).
 *   effects:    allocates *out_buf (caller frees via kira_huge_free) and writes *out_len.
 */
static int reg_nt_db_read(const uint8_t *hive_bins, size_t bins_len,
                          uint32_t db_cell_idx, uint32_t total_bytes,
                          kira_huge_buf_t *out_buf, size_t *out_len) {
    if (!hive_bins || !out_buf || !out_len || total_bytes == 0u) {
        return KIRA_REG_ERR_ARGS;
    }
    kira_huge_buf_zero(out_buf);
    *out_len = 0u;

    const uint8_t *db_data = NULL;
    size_t db_len = 0u;
    int rc = reg_nt_bin_cell_payload(hive_bins, bins_len, db_cell_idx, &db_data, &db_len);
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    if (db_len < KIRA_NT_DB_HDR_BYTES || reg_read_le16(db_data + 0u) != KIRA_NT_DB_SIG) {
        return KIRA_REG_ERR_TYPE;
    }
    uint16_t seg_count = reg_read_le16(db_data + 2u);
    uint32_t list_cell_idx = reg_read_le32(db_data + 4u);
    if (seg_count == 0u) {
        return KIRA_REG_ERR_SYNTAX;
    }

    const uint8_t *list_data = NULL;
    size_t list_len = 0u;
    rc = reg_nt_bin_cell_payload(hive_bins, bins_len, list_cell_idx, &list_data, &list_len);
    if (rc != KIRA_REG_OK) {
        return rc;
    }
    if ((size_t)seg_count > list_len / 4u) {
        return KIRA_REG_ERR_OVERFLOW;
    }

    size_t want = (size_t)total_bytes;
    kira_huge_tier_t min_tier = (want >= KIRA_HUGEPAGE_SIZE)
                                    ? KIRA_HUGE_TIER_2M
                                    : KIRA_HUGE_TIER_NONE;
    kira_huge_buf_t hb;
    if (!kira_huge_alloc_tier(want, min_tier, false, &hb)) {
        return KIRA_REG_ERR_NOMEM;
    }

    uint8_t *dst = (uint8_t *)hb.ptr;
    size_t copied = 0u;
    for (uint16_t i = 0u; i < seg_count && copied < want; ++i) {
        uint32_t seg_cell_idx = reg_read_le32(list_data + ((size_t)i * 4u));
        const uint8_t *seg_data = NULL;
        size_t seg_len = 0u;
        rc = reg_nt_bin_cell_payload(hive_bins, bins_len, seg_cell_idx, &seg_data, &seg_len);
        if (rc != KIRA_REG_OK) {
            kira_huge_free(&hb);
            return rc;
        }
        size_t remain = want - copied;
        size_t take = seg_len;
        if (take > KIRA_NT_DB_MAX_SEG_BYTES) {
            take = KIRA_NT_DB_MAX_SEG_BYTES;
        }
        if (take > remain) {
            take = remain;
        }
        if (take > 0u) {
            memcpy(dst + copied, seg_data, take);
            copied += take;
        }
    }
    if (copied != want) {
        kira_huge_free(&hb);
        return KIRA_REG_ERR_OVERFLOW;
    }

    int8_t score = reg_lsm_score_untrusted_hive_i8(dst, want);
    if (score < 0 || score >= 127) {
        kira_huge_free(&hb);
        return KIRA_REG_ERR_SYNTAX;
    }

    *out_buf = hb;
    *out_len = want;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_li_lookup
 *   requires:   li_cell != NULL, out_subkey_cell != NULL.
 *   ensures:    validates legacy NT "li" (0x6C69) raw subkey leaf list bounds,
 *               rejects volatile/empty sentinel entries, and returns entry[index].
 *   terminates: O(1).
 *   effects:    writes *out_subkey_cell on KIRA_REG_OK.
 */
static int reg_nt_li_lookup(const uint8_t *li_cell, size_t li_len,
                            uint16_t index, uint32_t *out_subkey_cell) {
    if (!li_cell || !out_subkey_cell) {
        return KIRA_REG_ERR_ARGS;
    }
    *out_subkey_cell = UINT32_MAX;
    if (li_len < KIRA_NT_LI_HDR_BYTES) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le16(li_cell + 0u) != KIRA_NT_LI_SIG) {
        return KIRA_REG_ERR_TYPE;
    }
    uint16_t count = reg_read_le16(li_cell + 2u);
    if ((size_t)count > (li_len - KIRA_NT_LI_HDR_BYTES) / 4u) {
        return KIRA_REG_ERR_OVERFLOW;
    }
    if (index >= count) {
        return KIRA_REG_ERR_NOT_FOUND;
    }
    uint32_t subkey_cell = reg_read_le32(li_cell + KIRA_NT_LI_HDR_BYTES + ((size_t)index * 4u));
    if (subkey_cell == UINT32_MAX || (subkey_cell & KIRA_NT_HCELL_TYPE_MASK) != 0u) {
        return KIRA_REG_ERR_SYNTAX;
    }
    *out_subkey_cell = subkey_cell;
    return KIRA_REG_OK;
}

/*
 * Contract: reg_nt_header_xor127
 *   requires:   base_block != NULL with len >= 512 bytes.
 *   ensures:    computes NT5 HvpHeaderCheckSum XOR over the first 127 LE uint32_t
 *               words with sentinel remapping (0xFFFFFFFF -> 0xFFFFFFFE, 0 -> 1);
 *               returns 0 on invalid arguments.
 *   terminates: exactly 127 iterations.
 *   effects:    none (pure).
 */
static uint32_t reg_nt_header_xor127(const uint8_t *base_block, size_t len) {
    if (!base_block || len < 512u) {
        return 0u;
    }
    uint32_t xor_sum = 0u;
    for (size_t w = 0u; w < 127u; ++w) {
        xor_sum ^= reg_read_le32(base_block + (w * 4u));
    }
    if (xor_sum == 0xFFFFFFFFu) {
        xor_sum = 0xFFFFFFFEu;
    } else if (xor_sum == 0u) {
        xor_sum = 1u;
    }
    return xor_sum;
}

/*
 * Contract: reg_nt_verify_wal_proof
 *   requires:   base_block != NULL (len >= 512); dirt_payload != NULL (len >= 4).
 *   ensures:    pure read-only verification of seq_after == seq_before + 2 (no wrap),
 *               matching Sequence1/Sequence2, "regf" signature, XOR-127 header checksum,
 *               "DIRT" payload CRC32C, and 0 <= lsm_score_i8 < 127.
 *   terminates: O(dirt_len).
 *   effects:    none (pure read-only).
 */
static int reg_nt_verify_wal_proof(const uint8_t *base_block, size_t base_len,
                                   uint32_t seq_before, uint32_t seq_after,
                                   const uint8_t *dirt_payload, size_t dirt_len,
                                   uint32_t expected_dirt_crc32c,
                                   int8_t lsm_score_i8) {
    if (!base_block || base_len < 512u || !dirt_payload || dirt_len < 4u) {
        return KIRA_REG_ERR_ARGS;
    }
    if (seq_before > UINT32_MAX - 2u || seq_after != seq_before + 2u) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le32(base_block + 0x00u) != KIRA_NT_REGF_MAGIC) {
        return KIRA_REG_ERR_TYPE;
    }
    if (reg_read_le32(base_block + 0x04u) != seq_after ||
        reg_read_le32(base_block + 0x08u) != seq_after) {
        return KIRA_REG_ERR_SYNTAX;
    }
    uint32_t computed_xor = reg_nt_header_xor127(base_block, base_len);
    if (computed_xor == 0u || reg_read_le32(base_block + 0x1FCu) != computed_xor) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (reg_read_le32(dirt_payload + 0u) != KIRA_NT_DIRT_SIG) {
        return KIRA_REG_ERR_TYPE;
    }
    if (kira_hive_crc32c(dirt_payload, dirt_len) != expected_dirt_crc32c) {
        return KIRA_REG_ERR_SYNTAX;
    }
    if (lsm_score_i8 < 0 || lsm_score_i8 >= 127) {
        return KIRA_REG_ERR_SYNTAX;
    }
    return KIRA_REG_OK;
}

/*
 * Contract: kira_hive_v2_selftest
 *   requires:   none.
 *   ensures:    verifies kira_hive_v2_t handle size (<= 128 B), 2 MiB HugePage bin backing,
 *               slicing-by-8 / SSE4.2 CRC32C vector, > 64-cell and > 4 KiB writes, O(1) FNV-1a/XXH32
 *               lookup with exact key-byte verification, iterative kira_hive_verify(), tamper rejection,
 *               compaction preserving live keys, "DIRT" journal recovery rejecting bad CRCs,
 *               iterative NT 'ir'/'il'/'fl'/'hl' index validation, expandable 2 MiB-aligned NT hive
 *               arena, CM_KEY_HASH_LEAF ('lh') indexing, and append-only RWF_ATOMIC-style mutation log.
 *   terminates: bounded selftest.
 *   effects:    allocates and frees temporary HugePage mappings; zero static .bss.
 */
int kira_hive_v2_selftest(void) {
    if (sizeof(kira_hive_v2_t) > 128u) {
        return -1;
    }
    /* Standard Castagnoli CRC32C check value for "123456789" */
    if (kira_hive_crc32c("123456789", 9u) != 0xE3069283u) {
        return -2;
    }

    kira_hive_v2_t hive;
    if (kira_hive_v2_init(&hive) != KIRA_REG_OK) {
        return -3;
    }
    if (hive.bin_count != 1u || hive.bins[0].capacity < KIRA_HIVE_V2_BIN_BYTES) {
        kira_hive_v2_free(&hive);
        return -4;
    }

    /* Exceed legacy 64-cell and 4 KiB ceilings */
    char key_buf[32];
    uint8_t val_buf[128];
    uint8_t read_buf[128];
    uint32_t read_len = 0u;
    for (uint32_t i = 0u; i < 66u; ++i) {
        int kn = snprintf(key_buf, sizeof(key_buf), "hive_key_%03u", (unsigned int)i);
        if (kn <= 0) {
            kira_hive_v2_free(&hive);
            return -5;
        }
        memset(val_buf, (int)(i & 0xFFu), sizeof(val_buf));
        if (kira_hive_v2_put(&hive, key_buf, (size_t)kn, val_buf, (uint32_t)sizeof(val_buf)) != KIRA_REG_OK) {
            kira_hive_v2_free(&hive);
            return -6;
        }
    }

    /* Update an existing key and verify latest value */
    const char upd_val[] = "UpdatedLayer3HiveValue";
    if (kira_hive_v2_put(&hive, "hive_key_042", 12u, upd_val, (uint32_t)sizeof(upd_val)) != KIRA_REG_OK) {
        kira_hive_v2_free(&hive);
        return -7;
    }
    if (kira_hive_v2_get(&hive, "hive_key_042", 12u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != (uint32_t)sizeof(upd_val) || memcmp(read_buf, upd_val, sizeof(upd_val)) != 0) {
        kira_hive_v2_free(&hive);
        return -8;
    }

    /* Empty key and prefix-distinct key check */
    if (kira_hive_v2_put(&hive, "", 0u, "empty_key_val", 13u) != KIRA_REG_OK ||
        kira_hive_v2_get(&hive, "", 0u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != 13u || memcmp(read_buf, "empty_key_val", 13u) != 0 ||
        kira_hive_v2_get(&hive, "hive_key_042_extra", 18u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_ERR_NOT_FOUND) {
        kira_hive_v2_free(&hive);
        return -8;
    }

    /* Iterative verification across all bins, cells, and O(1) index */
    if (kira_hive_verify(&hive) != KIRA_REG_OK) {
        kira_hive_v2_free(&hive);
        return -9;
    }

    /* Tamper test 1: corrupt bin key/payload byte -> bin_crc32c + kira_hive_verify fail */
    uint8_t *bin0 = (uint8_t *)hive.bins[0].ptr;
    bin0[sizeof(kira_hive_bin_hdr_t) + sizeof(kira_hive_cell_v2_t)] ^= 0xA5u;
    if (kira_hive_verify(&hive) != KIRA_REG_ERR_IO) {
        kira_hive_v2_free(&hive);
        return -10;
    }
    bin0[sizeof(kira_hive_bin_hdr_t) + sizeof(kira_hive_cell_v2_t)] ^= 0xA5u;

    /* Tamper test 2: corrupt directory index -> dir_crc32c + kira_hive_verify fail;
     * corrupt cell 0 header -> O(1) kira_hive_v2_get fails closed without full-dir scan */
    uint8_t *dir0 = (uint8_t *)hive.dir_ptr;
    dir0[0] ^= 0x5Au;
    if (kira_hive_verify(&hive) != KIRA_REG_ERR_IO) {
        kira_hive_v2_free(&hive);
        return -11;
    }
    dir0[0] ^= 0x5Au;

    bin0[sizeof(kira_hive_bin_hdr_t)] ^= 0x01u;
    if (kira_hive_v2_get(&hive, "hive_key_000", 12u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_ERR_IO) {
        kira_hive_v2_free(&hive);
        return -11;
    }
    bin0[sizeof(kira_hive_bin_hdr_t)] ^= 0x01u;

    if (kira_hive_verify(&hive) != KIRA_REG_OK) {
        kira_hive_v2_free(&hive);
        return -12;
    }
    if ((hive.dir_mapped_len > 0u && !kira_huge_truss_is_aligned(hive.dir_ptr, KIRA_HUGEPAGE_SIZE)) ||
        reg_hive_v2_anomaly_score_i8(&hive) >= 64 ||
        reg_hive_v2_anomaly_score_i8(NULL) != 127) {
        kira_hive_v2_free(&hive);
        return -13;
    }

    /* Compaction test: dead-update cell reclaimed while live keys preserved */
    uint32_t pre_compact_bin_cells = hive.bins[0].cell_count;
    if (pre_compact_bin_cells <= hive.cell_count) {
        kira_hive_v2_free(&hive);
        return -18;
    }
    if (kira_hive_v2_compact(&hive) != KIRA_REG_OK ||
        kira_hive_verify(&hive) != KIRA_REG_OK ||
        hive.bins[0].cell_count != hive.cell_count) {
        kira_hive_v2_free(&hive);
        return -19;
    }
    if (kira_hive_v2_get(&hive, "hive_key_042", 12u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != (uint32_t)sizeof(upd_val) || memcmp(read_buf, upd_val, sizeof(upd_val)) != 0 ||
        kira_hive_v2_get(&hive, "", 0u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != 13u || memcmp(read_buf, "empty_key_val", 13u) != 0) {
        kira_hive_v2_free(&hive);
        return -20;
    }

    /* Journal recovery test: "DIRT" magic, Sequence1/Sequence2 parity, Castagnoli CRC32C */
    uint8_t jbuf[512];
    memset(jbuf, 0, sizeof(jbuf));
    uint32_t joff = (uint32_t)sizeof(kira_hive_journal_hdr_t);
    const char j_val1[] = "JournalVal1";
    const char j_val2[] = "JournalRecoveredVal";
    if (!reg_test_append_journal_cell(jbuf, sizeof(jbuf), &joff,
                                      "j_key_1", 7u, j_val1, (uint32_t)sizeof(j_val1), 2u) ||
        !reg_test_append_journal_cell(jbuf, sizeof(jbuf), &joff,
                                      "hive_key_042", 12u, j_val2, (uint32_t)sizeof(j_val2), 4u)) {
        kira_hive_v2_free(&hive);
        return -21;
    }
    kira_hive_journal_hdr_t jhdr;
    jhdr.magic = KIRA_HIVE_DIRT_MAGIC;
    jhdr.sequence1 = 2u;
    jhdr.sequence2 = 2u;
    jhdr.record_count = 2u;
    jhdr.payload_bytes = joff - (uint32_t)sizeof(kira_hive_journal_hdr_t);
    jhdr.journal_crc32c = reg_hive_compute_journal_crc(
        &jhdr, jbuf + sizeof(kira_hive_journal_hdr_t), jhdr.payload_bytes);
    memcpy(jbuf, &jhdr, sizeof(jhdr));

    int8_t j_anom = 0;
    uint64_t pre_j_epoch = hive.epoch;
    uint32_t pre_j_crc = hive.dir_crc32c;
    kira_hive_v2_journal_receipt_t j_rcpt;
    /* Corrupted journal CRC32C must fail closed with anomaly_i8 = 127 and zero mutation */
    jbuf[sizeof(jhdr) - 1u] ^= 0xFFu;
    if (kira_hive_v2_journal_recover_ex(&hive, jbuf, (size_t)joff, &j_anom, &j_rcpt) == KIRA_REG_OK ||
        j_anom != 127 || j_rcpt.anomaly_i8 != 127 || j_rcpt.applied_count != 0u ||
        j_rcpt.pre_epoch != pre_j_epoch || j_rcpt.post_epoch != pre_j_epoch ||
        j_rcpt.pre_dir_crc32c != pre_j_crc || j_rcpt.post_dir_crc32c != pre_j_crc ||
        hive.epoch != pre_j_epoch || hive.dir_crc32c != pre_j_crc) {
        kira_hive_v2_free(&hive);
        return -22;
    }
    jbuf[sizeof(jhdr) - 1u] ^= 0xFFu;

    /* Mismatched Sequence1/Sequence2 must fail closed with anomaly_i8 = 127 */
    jhdr.sequence2 = 3u;
    jhdr.journal_crc32c = reg_hive_compute_journal_crc(
        &jhdr, jbuf + sizeof(kira_hive_journal_hdr_t), jhdr.payload_bytes);
    memcpy(jbuf, &jhdr, sizeof(jhdr));
    j_anom = 0;
    if (kira_hive_v2_journal_recover(&hive, jbuf, (size_t)joff, &j_anom) == KIRA_REG_OK ||
        j_anom != 127) {
        kira_hive_v2_free(&hive);
        return -23;
    }
    jhdr.sequence2 = 2u;
    jhdr.journal_crc32c = reg_hive_compute_journal_crc(
        &jhdr, jbuf + sizeof(kira_hive_journal_hdr_t), jhdr.payload_bytes);
    memcpy(jbuf, &jhdr, sizeof(jhdr));

    /* Valid journal replay must succeed, update hive, and emit consistent receipt */
    j_anom = 127;
    if (kira_hive_v2_journal_recover_ex(&hive, jbuf, (size_t)joff, &j_anom, &j_rcpt) != KIRA_REG_OK ||
        j_anom != 0 || j_rcpt.anomaly_i8 != 0 || j_rcpt.applied_count != 2u ||
        j_rcpt.pre_epoch != pre_j_epoch || j_rcpt.post_epoch != hive.epoch ||
        j_rcpt.post_epoch != pre_j_epoch + 2u ||
        j_rcpt.pre_dir_crc32c != pre_j_crc || j_rcpt.post_dir_crc32c != hive.dir_crc32c ||
        j_rcpt.post_dir_crc32c == j_rcpt.pre_dir_crc32c ||
        kira_hive_verify(&hive) != KIRA_REG_OK) {
        kira_hive_v2_free(&hive);
        return -24;
    }
    if (kira_hive_v2_get(&hive, "j_key_1", 7u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != (uint32_t)sizeof(j_val1) || memcmp(read_buf, j_val1, sizeof(j_val1)) != 0 ||
        kira_hive_v2_get(&hive, "hive_key_042", 12u, read_buf, (uint32_t)sizeof(read_buf), &read_len) != KIRA_REG_OK ||
        read_len != (uint32_t)sizeof(j_val2) || memcmp(read_buf, j_val2, sizeof(j_val2)) != 0) {
        kira_hive_v2_free(&hive);
        return -25;
    }

    kira_hive_v2_free(&hive);

    /* Validate NT binary registry hive ("regf" / "hbin") validator helper */
    kira_huge_buf_t nt_buf_h;
    if (!kira_huge_alloc(8192u, true, &nt_buf_h)) {
        return -14;
    }
    uint8_t *nt_buf = (uint8_t *)nt_buf_h.ptr;
    /* "regf" LE, seq1=seq2=1, major=1, root_cell=0x20, bins_size=4096 */
    nt_buf[0] = 'r'; nt_buf[1] = 'e'; nt_buf[2] = 'g'; nt_buf[3] = 'f';
    nt_buf[4] = 1u; nt_buf[8] = 1u;
    nt_buf[0x14] = 1u;
    nt_buf[0x24] = 0x20u;
    nt_buf[0x29] = 0x10u; /* 4096 LE */
    uint32_t nt_cksum = 0u;
    for (size_t w = 0u; w < 127u; ++w) {
        nt_cksum ^= reg_read_le32(nt_buf + (w * 4u));
    }
    if (nt_cksum == 0xFFFFFFFFu) {
        nt_cksum = 0xFFFFFFFEu;
    } else if (nt_cksum == 0u) {
        nt_cksum = 1u;
    }
    nt_buf[0x1FC] = (uint8_t)(nt_cksum & 0xFFu);
    nt_buf[0x1FD] = (uint8_t)((nt_cksum >> 8) & 0xFFu);
    nt_buf[0x1FE] = (uint8_t)((nt_cksum >> 16) & 0xFFu);
    nt_buf[0x1FF] = (uint8_t)((nt_cksum >> 24) & 0xFFu);
    /* "hbin" at 0x1000: file_offset=0, size=4096, free cell 4064 at +0x20 */
    nt_buf[0x1000] = 'h'; nt_buf[0x1001] = 'b'; nt_buf[0x1002] = 'i'; nt_buf[0x1003] = 'n';
    nt_buf[0x1009] = 0x10u; /* 4096 LE */
    nt_buf[0x1020] = 0xE0u; nt_buf[0x1021] = 0x0Fu; /* 4064 LE */

    int8_t nt_anom = 127;
    if (reg_validate_nt_hive(nt_buf, 8192u, &nt_anom) != KIRA_REG_OK || nt_anom != 0) {
        kira_huge_free(&nt_buf_h);
        return -15;
    }
    nt_buf[8] = 2u; /* sequence1 != sequence2 */
    if (reg_validate_nt_hive(nt_buf, 8192u, &nt_anom) == KIRA_REG_OK || nt_anom != 127) {
        kira_huge_free(&nt_buf_h);
        return -16;
    }
    nt_buf[8] = 1u;
    nt_buf[0x1020] = 0u; nt_buf[0x1021] = 0u; /* zero-size cell */
    if (reg_validate_nt_hive(nt_buf, 8192u, &nt_anom) == KIRA_REG_OK || nt_anom != 127) {
        kira_huge_free(&nt_buf_h);
        return -17;
    }

    /* Validate NT 'ir' (0x6972), 'hl' (0x686c), 'fl' (0x666c), 'il' (0x696c) index cells:
     * +0x20: 'ir' (32B, -32 = 0xFFFFFFE0) -> [+0x40 ('hl'), +0x60 ('fl'), +0x80 ('il')]
     * +0x40: 'hl' (32B) -> [+0xA0]
     * +0x60: 'fl' (32B) -> [+0xA0]
     * +0x80: 'il' (32B) -> [+0xA0]
     * +0xA0: allocated dummy key cell (32B)
     */
    uint8_t *bins = nt_buf + 0x1000u;
    /* -32 LE = 0xFFFFFFE0 */
    uint8_t neg32[4] = { 0xE0u, 0xFFu, 0xFFu, 0xFFu };
    memcpy(bins + 0x20u, neg32, 4u);
    bins[0x24u] = 'r'; bins[0x25u] = 'i'; /* 0x6972 ('ir') */
    bins[0x26u] = 3u;  bins[0x27u] = 0u;  /* count = 3 */
    bins[0x28u] = 0x40u;
    bins[0x2Cu] = 0x60u;
    bins[0x30u] = 0x80u;

    memcpy(bins + 0x40u, neg32, 4u);
    bins[0x44u] = 'l'; bins[0x45u] = 'h'; /* 0x686c ('hl') */
    bins[0x46u] = 1u;  bins[0x47u] = 0u;
    bins[0x48u] = 0xA0u;

    memcpy(bins + 0x60u, neg32, 4u);
    bins[0x64u] = 'l'; bins[0x65u] = 'f'; /* 0x666c ('fl') */
    bins[0x66u] = 1u;  bins[0x67u] = 0u;
    bins[0x68u] = 0xA0u;

    memcpy(bins + 0x80u, neg32, 4u);
    bins[0x84u] = 'l'; bins[0x85u] = 'i'; /* 0x696c ('il') */
    bins[0x86u] = 1u;  bins[0x87u] = 0u;
    bins[0x88u] = 0xA0u;

    memcpy(bins + 0xA0u, neg32, 4u);
    bins[0xA4u] = 'n'; bins[0xA5u] = 'k';

    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 4u) != KIRA_REG_OK ||
        kira_nt_hive_validate_index(nt_buf, 8192u, 0x40u, 0u) != KIRA_REG_OK ||
        kira_nt_hive_validate_index(nt_buf, 8192u, 0x60u, 0u) != KIRA_REG_OK ||
        kira_nt_hive_validate_index(nt_buf, 8192u, 0x80u, 0u) != KIRA_REG_OK) {
        kira_huge_free(&nt_buf_h);
        return -26;
    }
    /* Depth 0 must reject 'ir' root with children; bad sig must fail; cyclic 'ir' must terminate */
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 0u) == KIRA_REG_OK) {
        kira_huge_free(&nt_buf_h);
        return -27;
    }
    bins[0x44u] = 'x';
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 4u) == KIRA_REG_OK) {
        kira_huge_free(&nt_buf_h);
        return -28;
    }
    bins[0x44u] = 'l';
    bins[0x28u] = 0x20u; /* cyclic self-reference in 'ir' */
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 8u) == KIRA_REG_OK) {
        kira_huge_free(&nt_buf_h);
        return -29;
    }
    /* Offsets inside the first hbin header (0x00..0x1F) must be rejected */
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x00u, 4u) != KIRA_REG_ERR_OVERFLOW ||
        kira_nt_hive_validate_index(nt_buf, 8192u, 0x04u, 4u) != KIRA_REG_ERR_OVERFLOW) {
        kira_huge_free(&nt_buf_h);
        return -34;
    }
    /* Truncated hive buffer and bins_size overflow must fail closed */
    if (kira_nt_hive_validate_index(nt_buf, 4095u, 0x20u, 4u) != KIRA_REG_ERR_SYNTAX ||
        kira_nt_hive_validate_index(nt_buf, 4096u, 0x20u, 4u) != KIRA_REG_ERR_OVERFLOW) {
        kira_huge_free(&nt_buf_h);
        return -35;
    }
    /* Direct self-cycle in 'ir' must return KIRA_REG_ERR_SYNTAX */
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 8u) != KIRA_REG_ERR_SYNTAX) {
        kira_huge_free(&nt_buf_h);
        return -36;
    }
    /* Duplicate child 'ir' offset (at +0xC0) referenced twice must be rejected */
    memcpy(bins + 0xC0u, neg32, 4u);
    bins[0xC4u] = 'r'; bins[0xC5u] = 'i';
    bins[0xC6u] = 0u;  bins[0xC7u] = 0u;
    bins[0x26u] = 2u;  bins[0x27u] = 0u;
    bins[0x28u] = 0xC0u;
    bins[0x2Cu] = 0xC0u;
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x20u, 4u) != KIRA_REG_ERR_SYNTAX) {
        kira_huge_free(&nt_buf_h);
        return -37;
    }
    /* Leaf 'hl' count exceeding cell payload must fail with KIRA_REG_ERR_OVERFLOW */
    bins[0x46u] = 0xFFu; bins[0x47u] = 0x00u;
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x40u, 0u) != KIRA_REG_ERR_OVERFLOW) {
        kira_huge_free(&nt_buf_h);
        return -38;
    }
    bins[0x46u] = 1u; bins[0x47u] = 0u;
    /* Unallocated key cell target inside 'il' leaf must fail with KIRA_REG_ERR_IO */
    bins[0xA3u] = 0x00u; /* clear high allocation bit */
    if (kira_nt_hive_validate_index(nt_buf, 8192u, 0x80u, 0u) != KIRA_REG_ERR_IO) {
        kira_huge_free(&nt_buf_h);
        return -39;
    }
    bins[0xA3u] = 0xFFu;
    /* kira_reg_parse invalid-args guard and duplicate section/value override */
    const char dup_reg[] =
        "Windows Registry Editor Version 5.00\n"
        "[HKEY_LOCAL_MACHINE\\Software\\Test]\n"
        "\"K\"=\"first\"\n"
        "[HKEY_LOCAL_MACHINE\\Software\\Test]\n"
        "\"K\"=\"second\"\n";
    kira_reg_t dup_doc;
    kira_reg_init(&dup_doc);
    if (kira_reg_parse(NULL, dup_reg, sizeof(dup_reg) - 1u, NULL) != KIRA_REG_ERR_ARGS ||
        kira_reg_parse(&dup_doc, dup_reg, sizeof(dup_reg) - 1u, NULL) != KIRA_REG_OK ||
        dup_doc.section_count != 1u ||
        dup_doc.sections[0].value_count != 1u ||
        !dup_doc.sections[0].values[0].str_val ||
        strcmp(dup_doc.sections[0].values[0].str_val, "second") != 0) {
        kira_reg_free(&dup_doc);
        kira_huge_free(&nt_buf_h);
        return -40;
    }
    kira_reg_free(&dup_doc);

    /* Validate lh-style 32-bit FNV/37-hash leaf check */
    const char lh_key[] = "ControlSet001";
    uint32_t lh_h = reg_nt_lh_hash32(lh_key, sizeof(lh_key) - 1u);
    uint32_t fnv_h = kira_hive_fnv1a_32(lh_key, sizeof(lh_key) - 1u);
    if (!reg_nt_lh_leaf_check(lh_key, sizeof(lh_key) - 1u, lh_h) ||
        !reg_nt_lh_leaf_check(lh_key, sizeof(lh_key) - 1u, fnv_h) ||
        reg_nt_lh_leaf_check(lh_key, sizeof(lh_key) - 1u, lh_h ^ 0x1u)) {
        kira_huge_free(&nt_buf_h);
        return -30;
    }

    /* Validate dual-sequence CRC32C + FNV-1a WAL commit guard */
    uint8_t wal_buf[sizeof(kira_wal_commit_hdr_t) + 8u];
    static const uint8_t wal_payload[8] = { 'K', 'I', 'R', 'A', 1u, 2u, 3u, 4u };
    kira_wal_commit_hdr_t whdr;
    whdr.magic = KIRA_WAL_COMMIT_MAGIC;
    whdr.sequence1 = 7u;
    whdr.sequence2 = 7u;
    whdr.payload_len = (uint32_t)sizeof(wal_payload);
    const size_t wprefix = offsetof(kira_wal_commit_hdr_t, crc32c);
    uint32_t wcrc = 0xFFFFFFFFu;
    wcrc = reg_crc32c_update(wcrc, &whdr, wprefix);
    wcrc = reg_crc32c_update(wcrc, wal_payload, sizeof(wal_payload));
    whdr.crc32c = ~wcrc;
    uint32_t wfnv = 2166136261u;
    const uint8_t *whb = (const uint8_t *)&whdr;
    for (size_t i = 0u; i < wprefix; ++i) {
        wfnv ^= (uint32_t)whb[i];
        wfnv *= 16777619u;
    }
    for (size_t i = 0u; i < sizeof(wal_payload); ++i) {
        wfnv ^= (uint32_t)wal_payload[i];
        wfnv *= 16777619u;
    }
    whdr.fnv1a_32 = wfnv;
    memcpy(wal_buf, &whdr, sizeof(whdr));
    memcpy(wal_buf + sizeof(whdr), wal_payload, sizeof(wal_payload));
    int8_t w_anom = 127;
    if (reg_wal_commit_guard_verify(wal_buf, sizeof(wal_buf), &w_anom) != KIRA_REG_OK ||
        w_anom != 0) {
        kira_huge_free(&nt_buf_h);
        return -31;
    }
    wal_buf[sizeof(kira_wal_commit_hdr_t) - 1u] ^= 0x01u; /* flip fnv1a_32 */
    if (reg_wal_commit_guard_verify(wal_buf, sizeof(wal_buf), &w_anom) == KIRA_REG_OK ||
        w_anom != 127) {
        kira_huge_free(&nt_buf_h);
        return -32;
    }

    /* Validate dynamic paged cell index validator (acyclic ok, cyclic rejected) */
    const kira_paged_cell_dir_t pdir = { 4096u, 2u, 4u, 0u };
    const uint32_t pnext_ok[4] = { 1u, 2u, 3u, 0xFFFFFFFFu };
    const uint32_t pnext_cyc[4] = { 1u, 2u, 0u, 0xFFFFFFFFu };
    int8_t p_anom = 127;
    if (reg_paged_cell_index_validate(&pdir, pnext_ok, 4u, &p_anom) != KIRA_REG_OK ||
        p_anom != 0 ||
        reg_paged_cell_index_validate(&pdir, pnext_cyc, 4u, &p_anom) == KIRA_REG_OK ||
        p_anom != 127) {
        kira_huge_free(&nt_buf_h);
        return -33;
    }

    /* Validate Study 151 Lane 2: "KRGR" NT hive recovery, truncated log & hbin accounting */
    kira_huge_buf_t nt_clean_h = { NULL, 0u, false };
    kira_huge_buf_t nt_log_h = { NULL, 0u, false };
    if (!kira_huge_alloc(8192u, true, &nt_clean_h) ||
        !kira_huge_alloc(1536u, true, &nt_log_h)) {
        kira_huge_free(&nt_clean_h);
        kira_huge_free(&nt_log_h);
        kira_huge_free(&nt_buf_h);
        return -41;
    }
    uint8_t *nt_clean = (uint8_t *)nt_clean_h.ptr;
    uint8_t *nt_log = (uint8_t *)nt_log_h.ptr;
    /* Base clean hive: "regf", seq1=seq2=1, major=1, root_cell=0x20, bins_size=4096 */
    nt_clean[0] = 'r'; nt_clean[1] = 'e'; nt_clean[2] = 'g'; nt_clean[3] = 'f';
    nt_clean[4] = 1u; nt_clean[8] = 1u;
    nt_clean[0x14] = 1u;
    nt_clean[0x24] = 0x20u;
    nt_clean[0x29] = 0x10u; /* 4096 LE */
    uint32_t clean_cksum = reg_nt_header_xor_checksum(nt_clean);
    nt_clean[0x1FC] = (uint8_t)(clean_cksum & 0xFFu);
    nt_clean[0x1FD] = (uint8_t)((clean_cksum >> 8) & 0xFFu);
    nt_clean[0x1FE] = (uint8_t)((clean_cksum >> 16) & 0xFFu);
    nt_clean[0x1FF] = (uint8_t)((clean_cksum >> 24) & 0xFFu);
    /* "hbin" at 0x1000: size=4096, alloc cell 32 B (-32) at +0x20, free cell 4032 B at +0x40 */
    nt_clean[0x1000] = 'h'; nt_clean[0x1001] = 'b'; nt_clean[0x1002] = 'i'; nt_clean[0x1003] = 'n';
    nt_clean[0x1009] = 0x10u;
    memcpy(nt_clean + 0x1020u, neg32, 4u);
    nt_clean[0x1040] = 0xC0u; nt_clean[0x1041] = 0x0Fu; /* 4032 LE: 32 + 4032 + 32 == 4096 */
    uint32_t caller_crc = kira_hive_crc32c(nt_clean, 8192u);

    /* NT .LOG: "regf", seq1=seq2=2, Type=1, bins_size=4096, "DIRT" bitmap=0x01, sector 0 at 0x400 */
    nt_log[0] = 'r'; nt_log[1] = 'e'; nt_log[2] = 'g'; nt_log[3] = 'f';
    nt_log[4] = 2u; nt_log[8] = 2u;
    nt_log[0x14] = 1u;
    nt_log[0x1C] = KIRA_NT_HIVE_TYPE_LOG;
    nt_log[0x29] = 0x10u; /* 4096 LE */
    uint32_t log_cksum = reg_nt_header_xor_checksum(nt_log);
    nt_log[0x1FC] = (uint8_t)(log_cksum & 0xFFu);
    nt_log[0x1FD] = (uint8_t)((log_cksum >> 8) & 0xFFu);
    nt_log[0x1FE] = (uint8_t)((log_cksum >> 16) & 0xFFu);
    nt_log[0x1FF] = (uint8_t)((log_cksum >> 24) & 0xFFu);
    nt_log[0x200] = 'D'; nt_log[0x201] = 'I'; nt_log[0x202] = 'R'; nt_log[0x203] = 'T';
    nt_log[0x204] = 0x01u; /* sector 0 dirty */
    /* Sector 0 payload: "hbin" 4096, alloc cell 64 B (-64 = 0xFFFFFFC0) at +0x20, free 4000 B at +0x60 */
    memcpy(nt_log + 0x400u, nt_clean + 0x1000u, 512u);
    uint8_t neg64[4] = { 0xC0u, 0xFFu, 0xFFu, 0xFFu };
    memcpy(nt_log + 0x420u, neg64, 4u);
    nt_log[0x424u] = 'n'; nt_log[0x425u] = 'k';
    nt_log[0x440u] = 0u; nt_log[0x441u] = 0u; /* clear old free header inside sector 0 */
    nt_log[0x460u] = 0xA0u; nt_log[0x461u] = 0x0Fu; /* 4000 LE: 64 + 4000 + 32 == 4096 */

    kira_nt_recovery_receipt_t krgr;
    memset(&krgr, 0, sizeof(krgr));
    if (kira_nt_hive_recover_and_verify(nt_clean, 8192u, nt_log, 1536u, &krgr) != KIRA_REG_OK ||
        krgr.magic != KIRA_NT_RECOVERY_RECEIPT_MAGIC ||
        krgr.status_code != (uint32_t)KIRA_REG_OK ||
        krgr.seq_pre != 1u || krgr.seq_post != 2u ||
        krgr.dirty_sectors != 1u || krgr.log_replayed != 1u ||
        krgr.hbin_count != 1u || krgr.allocated_bytes != 64u || krgr.free_bytes != 4000u ||
        krgr.anomaly_i8 != 0 || krgr.crc32c_pre != caller_crc ||
        krgr.crc32c_post == krgr.crc32c_pre || krgr.receipt_fnv1a == 0u ||
        kira_hive_crc32c(nt_clean, 8192u) != caller_crc) {
        kira_huge_free(&nt_clean_h);
        kira_huge_free(&nt_log_h);
        kira_huge_free(&nt_buf_h);
        return -42;
    }

    /* Layer-3 selftest 3: recover_to_arena + atomic temp/fdatasync/rename/dir-fsync persist */
    {
        kira_huge_buf_t rec_arena;
        memset(&rec_arena, 0, sizeof(rec_arena));
        kira_nt_recovery_receipt_t rec_r;
        memset(&rec_r, 0, sizeof(rec_r));
        char rec_path[96];
        int rn = snprintf(rec_path, sizeof(rec_path),
                          "/tmp/kira_nt_recover_selftest_%lu.hiv", (unsigned long)getpid());
        if (rn <= 0 || (size_t)rn >= sizeof(rec_path) ||
            kira_nt_hive_recover_to_arena(nt_clean, 8192u, nt_log, 1536u,
                                          &rec_arena, rec_path, &rec_r) != KIRA_REG_OK ||
            !rec_arena.ptr || rec_r.anomaly_i8 >= 64 || rec_r.log_replayed != 1u ||
            rec_r.crc32c_post != krgr.crc32c_post) {
            (void)unlink(rec_path);
            kira_huge_free(&rec_arena);
            kira_huge_free(&nt_clean_h);
            kira_huge_free(&nt_log_h);
            kira_huge_free(&nt_buf_h);
            return -67;
        }
        struct stat rec_st;
        bool rec_file_ok = (stat(rec_path, &rec_st) == 0 && (size_t)rec_st.st_size == 8192u);
        (void)unlink(rec_path);
        kira_huge_free(&rec_arena);
        if (!rec_file_ok ||
            kira_nt_hive_recover_to_arena(nt_clean, 8192u, nt_log, 1536u,
                                          &rec_arena, "/tmp/../escape.hiv", &rec_r) != KIRA_REG_ERR_ARGS) {
            kira_huge_free(&nt_clean_h);
            kira_huge_free(&nt_log_h);
            kira_huge_free(&nt_buf_h);
            return -68;
        }
    }

    /* Truncated NT .LOG must fail closed with anomaly_i8 = 127 and zero partial state */
    memset(&krgr, 0, sizeof(krgr));
    if (kira_nt_hive_recover_and_verify(nt_clean, 8192u, nt_log, 1535u, &krgr) == KIRA_REG_OK ||
        krgr.magic != KIRA_NT_RECOVERY_RECEIPT_MAGIC ||
        krgr.anomaly_i8 != 127 || krgr.dirty_sectors != 0u || krgr.log_replayed != 0u ||
        kira_hive_crc32c(nt_clean, 8192u) != caller_crc) {
        kira_huge_free(&nt_clean_h);
        kira_huge_free(&nt_log_h);
        kira_huge_free(&nt_buf_h);
        return -43;
    }

    /* Corrupted hbin accounting (32 + 4024 + 32 != 4096) must fail closed with anomaly_i8 = 127 */
    nt_clean[0x1040] = 0xB8u; nt_clean[0x1041] = 0x0Fu; /* 4024 LE */
    memset(&krgr, 0, sizeof(krgr));
    if (kira_nt_hive_recover_and_verify(nt_clean, 8192u, NULL, 0u, &krgr) == KIRA_REG_OK ||
        krgr.magic != KIRA_NT_RECOVERY_RECEIPT_MAGIC ||
        krgr.anomaly_i8 != 127 || krgr.dirty_sectors != 0u || krgr.log_replayed != 0u) {
        kira_huge_free(&nt_clean_h);
        kira_huge_free(&nt_log_h);
        kira_huge_free(&nt_buf_h);
        return -44;
    }

    kira_huge_free(&nt_clean_h);
    kira_huge_free(&nt_log_h);
    kira_huge_free(&nt_buf_h);

    /* Validate expandable 2 MiB-aligned NT hive arena, CM_KEY_HASH_LEAF ('lh') index,
     * and append-only RWF_ATOMIC-style mutation replay log. */
    kira_nt_hive_arena_t nt_arena;
    kira_nt_lh_index_t lh_idx;
    kira_nt_mutation_log_t mlog;
    memset(&nt_arena, 0, sizeof(nt_arena));
    memset(&lh_idx, 0, sizeof(lh_idx));
    memset(&mlog, 0, sizeof(mlog));

    int8_t arena_anom = 127;
    if (reg_nt_arena_init(&nt_arena, 0u) != KIRA_REG_OK ||
        (nt_arena.buf.mapped_len > 0u &&
         !kira_huge_truss_is_aligned(nt_arena.buf.ptr, KIRA_HUGEPAGE_SIZE)) ||
        reg_nt_arena_verify_header(&nt_arena, &arena_anom) != KIRA_REG_OK ||
        arena_anom >= 64) {
        reg_nt_arena_free(&nt_arena);
        return -45;
    }

    if (reg_nt_lh_index_init(&lh_idx, 4u) != KIRA_REG_OK ||
        reg_nt_mutlog_init(&mlog, 4096u) != KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -46;
    }

    const char mk1[] = "ControlSet001";
    const char mv1[] = "Current";
    const char mk2[] = "SessionManager";
    const char mv2[] = "BootExecute";
    if (reg_nt_mutlog_append(&mlog, KIRA_NT_MUT_SET_KEY, 2u, 4u,
                             mk1, (uint32_t)(sizeof(mk1) - 1u),
                             mv1, (uint32_t)(sizeof(mv1) - 1u)) != KIRA_REG_OK ||
        reg_nt_mutlog_append(&mlog, KIRA_NT_MUT_EXTEND_HBIN, 4u, 6u,
                             NULL, 0u, NULL, 0u) != KIRA_REG_OK ||
        reg_nt_mutlog_append(&mlog, KIRA_NT_MUT_SET_KEY, 6u, 8u,
                             mk2, (uint32_t)(sizeof(mk2) - 1u),
                             mv2, (uint32_t)(sizeof(mv2) - 1u)) != KIRA_REG_OK ||
        reg_nt_mutlog_append(&mlog, KIRA_NT_MUT_CHECKPOINT, 8u, 10u,
                             NULL, 0u, NULL, 0u) != KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -47;
    }

    /* Odd sequence rejected on append */
    if (reg_nt_mutlog_append(&mlog, KIRA_NT_MUT_CHECKPOINT, 10u, 11u,
                             NULL, 0u, NULL, 0u) == KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -48;
    }

    /* Tampered payload CRC32C must fail closed with zero mutation */
    uint8_t *mlog_bytes = (uint8_t *)mlog.buf.ptr;
    uint32_t applied = 99u;
    int8_t replay_anom = 0;
    mlog_bytes[sizeof(kira_nt_atomic_frame_t)] ^= 0x5Au;
    if (reg_nt_mutlog_replay(&mlog, &nt_arena, &lh_idx, &applied, &replay_anom) == KIRA_REG_OK ||
        applied != 0u || replay_anom != 127 || lh_idx.count != 0u || nt_arena.seq1 != 2u) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -49;
    }
    mlog_bytes[sizeof(kira_nt_atomic_frame_t)] ^= 0x5Au;

    /* Valid replay populates arena, extends hbin, and builds CM_KEY_HASH_LEAF index */
    if (reg_nt_mutlog_replay(&mlog, &nt_arena, &lh_idx, &applied, &replay_anom) != KIRA_REG_OK ||
        applied != 4u || replay_anom >= 64 ||
        nt_arena.seq1 != 10u || nt_arena.seq2 != 10u ||
        nt_arena.hbin_count != 2u || lh_idx.count != 2u) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -50;
    }

    uint32_t found_rel = 0u;
    uint32_t lh_cell_rel = 0u;
    if (reg_nt_lh_index_find(&lh_idx, &nt_arena, "controlset001", 13u, &found_rel) != KIRA_REG_OK ||
        reg_nt_lh_index_find(&lh_idx, &nt_arena, "SESSIONMANAGER", 14u, &found_rel) != KIRA_REG_OK ||
        reg_nt_lh_index_find(&lh_idx, &nt_arena, "MissingKey", 10u, &found_rel) != KIRA_REG_ERR_NOT_FOUND ||
        reg_nt_lh_index_emit_cell(&lh_idx, &nt_arena, &lh_cell_rel) != KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -51;
    }

    const uint8_t *lh_raw = (const uint8_t *)nt_arena.buf.ptr +
                            (size_t)KIRA_NT_HIVE_BLOCK_BYTES + (size_t)lh_cell_rel;
    if (reg_read_le16(lh_raw + 4u) != (uint16_t)KIRA_NT_IDX_SIG_HL ||
        reg_read_le16(lh_raw + 6u) != 2u) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -52;
    }

    /* Atomic flush guard (temp + fsync + rename fallback) */
    char flush_path[96];
    int fn = snprintf(flush_path, sizeof(flush_path),
                      "/tmp/kira_nt_mutlog_selftest_%lu.bin", (unsigned long)getpid());
    if (fn <= 0 || (size_t)fn >= sizeof(flush_path) ||
        reg_nt_mutlog_flush_atomic(&mlog, flush_path) != KIRA_REG_OK) {
        (void)unlink(flush_path);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -53;
    }
    (void)unlink(flush_path);

    /* Ensure header integrity still passes after emitting 'lh' cell */
    arena_anom = 127;
    if (reg_nt_arena_verify_header(&nt_arena, &arena_anom) != KIRA_REG_OK ||
        arena_anom >= 64) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -54;
    }

    /* Negative regression checks: path traversal on atomic log flush & malformed hive index */
    if (reg_nt_mutlog_flush_atomic(&mlog, "../escape.bin") != KIRA_REG_ERR_ARGS ||
        reg_nt_mutlog_flush_atomic(&mlog, "/tmp/../escape.bin") != KIRA_REG_ERR_ARGS ||
        reg_nt_mutlog_flush_atomic(&mlog, "") != KIRA_REG_ERR_ARGS) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -55;
    }
    uint8_t tiny_hive[16];
    memset(tiny_hive, 0, sizeof(tiny_hive));
    if (kira_nt_hive_validate_index(NULL, 0u, 0u, 4u) != KIRA_REG_ERR_ARGS ||
        kira_nt_hive_validate_index(tiny_hive, sizeof(tiny_hive), 0u, 4u) != KIRA_REG_ERR_SYNTAX) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -56;
    }

    /* Transactional NT hive arena selftest: alloc -> tx write/rollback -> free/coalesce -> commit */
    uint32_t tx_c1 = 0u;
    uint32_t tx_c2 = 0u;
    uint32_t tx_coalesced = 0u;
    uint32_t seq_before_tx = nt_arena.seq1;
    int8_t tx_anom = 127;
    kira_nt_arena_tx_t arena_tx;
    memset(&arena_tx, 0, sizeof(arena_tx));
    if (reg_nt_arena_alloc_cell(&nt_arena, 24u, &tx_c1) != KIRA_REG_OK ||
        reg_nt_arena_alloc_cell(&nt_arena, 24u, &tx_c2) != KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -57;
    }
    uint8_t *tx_bins = (uint8_t *)nt_arena.buf.ptr + (size_t)KIRA_NT_HIVE_BLOCK_BYTES;
    static const uint8_t tx_orig_pat[8] = { 0x4Bu, 0x49u, 0x52u, 0x41u, 0x31u, 0x35u, 0x35u, 0x00u };
    memcpy(tx_bins + tx_c1 + 4u, tx_orig_pat, sizeof(tx_orig_pat));

    if (reg_nt_arena_tx_begin(&nt_arena, &arena_tx, &tx_anom) != KIRA_REG_OK ||
        tx_anom >= 64 || nt_arena.seq1 != seq_before_tx + 1u ||
        nt_arena.seq2 != seq_before_tx ||
        reg_nt_tx_snapshot_range(&nt_arena, &arena_tx, tx_c1 + 4u, sizeof(tx_orig_pat)) != KIRA_REG_OK) {
        reg_nt_arena_tx_release(&arena_tx);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -58;
    }
    memset(tx_bins + tx_c1 + 4u, 0xEE, sizeof(tx_orig_pat));
    if (reg_nt_arena_tx_commit_or_rollback(&nt_arena, &arena_tx, false, &tx_anom) != KIRA_REG_OK ||
        tx_anom >= 64 || nt_arena.seq1 != seq_before_tx || nt_arena.seq2 != seq_before_tx ||
        memcmp(tx_bins + tx_c1 + 4u, tx_orig_pat, sizeof(tx_orig_pat)) != 0) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -59;
    }

    if (reg_nt_arena_tx_begin(&nt_arena, &arena_tx, &tx_anom) != KIRA_REG_OK ||
        reg_nt_arena_free_cell(&nt_arena, tx_c2, &arena_tx, &tx_coalesced, &tx_anom) != KIRA_REG_OK ||
        reg_nt_arena_free_cell(&nt_arena, tx_c1, &arena_tx, &tx_coalesced, &tx_anom) != KIRA_REG_OK ||
        tx_coalesced < 64u ||
        reg_nt_arena_tx_commit_or_rollback(&nt_arena, &arena_tx, true, &tx_anom) != KIRA_REG_OK ||
        tx_anom >= 64 || nt_arena.seq1 != seq_before_tx + 2u ||
        nt_arena.seq2 != seq_before_tx + 2u) {
        reg_nt_arena_tx_release(&arena_tx);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -60;
    }

    /* Verified commit receipt + corrupted-bin fail-closed rollback selftest */
    uint32_t tx_v1 = 0u;
    uint32_t seq_before_v = nt_arena.seq1;
    kira_nt_tx_receipt_t tx_rec;
    memset(&tx_rec, 0, sizeof(tx_rec));
    if (reg_nt_arena_alloc_cell(&nt_arena, 24u, &tx_v1) != KIRA_REG_OK ||
        reg_nt_arena_tx_begin(&nt_arena, &arena_tx, &tx_anom) != KIRA_REG_OK ||
        reg_nt_tx_snapshot_range(&nt_arena, &arena_tx, tx_v1 + 4u, 8u) != KIRA_REG_OK) {
        reg_nt_arena_tx_release(&arena_tx);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -61;
    }
    memcpy(tx_bins + tx_v1 + 4u, tx_orig_pat, sizeof(tx_orig_pat));
    if (reg_nt_arena_tx_commit_verified(&nt_arena, &arena_tx, true, &tx_rec, &tx_anom) != KIRA_REG_OK ||
        tx_rec.magic != KIRA_NT_TX_RECEIPT_MAGIC ||
        tx_rec.committed != 1u ||
        tx_rec.pre_seq != seq_before_v ||
        tx_rec.post_seq != seq_before_v + 2u ||
        tx_rec.dirty_sectors < 1u ||
        tx_rec.hbins_checked < 1u ||
        tx_rec.alloc_bytes_checked + tx_rec.free_bytes_checked + (uint64_t)KIRA_NT_HBIN_HDR_BYTES !=
            (uint64_t)nt_arena.active_hbin_size ||
        tx_rec.anomaly_i8 >= 64 || tx_anom >= 64 ||
        tx_rec.proof_crc32c != kira_hive_crc32c(&tx_rec, offsetof(kira_nt_tx_receipt_t, proof_crc32c))) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -62;
    }

    uint32_t seq_after_v = nt_arena.seq1;
    uint32_t saved_cell_hdr = reg_read_le32(tx_bins + tx_v1);
    memset(&tx_rec, 0, sizeof(tx_rec));
    if (reg_nt_arena_tx_begin(&nt_arena, &arena_tx, &tx_anom) != KIRA_REG_OK ||
        reg_nt_tx_snapshot_range(&nt_arena, &arena_tx, tx_v1, 4u) != KIRA_REG_OK) {
        reg_nt_arena_tx_release(&arena_tx);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -63;
    }
    reg_write_le32(tx_bins + tx_v1, 0u); /* corrupt cell size to 0 */
    if (reg_nt_arena_tx_commit_verified(&nt_arena, &arena_tx, true, &tx_rec, &tx_anom) != KIRA_REG_ERR_IO ||
        tx_rec.magic != KIRA_NT_TX_RECEIPT_MAGIC ||
        tx_rec.committed != 0u ||
        tx_rec.pre_seq != seq_after_v ||
        tx_rec.post_seq != seq_after_v ||
        nt_arena.seq1 != seq_after_v ||
        nt_arena.seq2 != seq_after_v ||
        tx_rec.anomaly_i8 != 127 || tx_anom != 127 ||
        reg_read_le32(tx_bins + tx_v1) != saved_cell_hdr ||
        tx_rec.proof_crc32c != kira_hive_crc32c(&tx_rec, offsetof(kira_nt_tx_receipt_t, proof_crc32c))) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -64;
    }

    /* Layer-3 selftest 1: 24-bin segregated free-list index */
    kira_nt_freelist_t fl;
    kira_nt_freelist_init(&fl, 4096u);
    uint32_t fl_off = KIRA_NT_FREE_INVALID_OFF;
    uint32_t fl_sz = 0u;
    if (kira_nt_freelist_insert(&fl, 32u, 64u) != KIRA_REG_OK ||
        kira_nt_freelist_insert(&fl, 128u, 256u) != KIRA_REG_OK ||
        kira_nt_freelist_insert(&fl, 33u, 16u) != KIRA_REG_ERR_ARGS ||
        kira_nt_freelist_insert(&fl, 4088u, 16u) != KIRA_REG_ERR_OVERFLOW ||
        kira_nt_freelist_insert(&fl, 40u, 64u) != KIRA_REG_ERR_IO ||
        fl.total_entries != 2u || fl.total_free_bytes != 320u ||
        fl.free_summary == 0u ||
        kira_nt_freelist_alloc(&fl, 24u, &fl_off, &fl_sz) != KIRA_REG_OK ||
        fl_off != 32u || fl_sz != 24u || fl.total_free_bytes != 296u ||
        kira_nt_freelist_remove(&fl, 128u, 256u) != KIRA_REG_OK ||
        fl.total_free_bytes != 40u) {
        kira_nt_freelist_free(&fl);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -65;
    }
    kira_nt_freelist_free(&fl);

    /* Layer-3 selftest 2: refcounted CM_KEY_SECURITY ('sk' / 0x6B73) dedup cache */
    uint8_t sk_cell[32];
    memset(sk_cell, 0, sizeof(sk_cell));
    sk_cell[0] = (uint8_t)(KIRA_NT_SK_SIG & 0xFFu);
    sk_cell[1] = (uint8_t)((KIRA_NT_SK_SIG >> 8) & 0xFFu);
    reg_write_le32(sk_cell + 16u, 8u);
    memcpy(sk_cell + KIRA_NT_SK_HDR_BYTES, tx_orig_pat, 8u);
    uint8_t sk_desc2[8] = { 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u };
    uint32_t sk_desc_len = 0u;
    uint32_t sk_out_off = 0u;
    bool sk_hit = false;
    kira_nt_sk_cache_t sk_cache;
    kira_nt_sk_cache_init(&sk_cache);
    if (kira_nt_sk_validate_cell(sk_cell, sizeof(sk_cell), &sk_desc_len) != KIRA_REG_OK ||
        sk_desc_len != 8u ||
        kira_nt_sk_validate_cell(sk_cell, 16u, &sk_desc_len) != KIRA_REG_ERR_SYNTAX ||
        kira_nt_sk_cache_intern(&sk_cache, 0x100u, tx_orig_pat, 8u, &sk_out_off, &sk_hit) != KIRA_REG_OK ||
        sk_hit || sk_out_off != 0x100u ||
        kira_nt_sk_cache_intern(&sk_cache, 0x200u, tx_orig_pat, 8u, &sk_out_off, &sk_hit) != KIRA_REG_OK ||
        !sk_hit || sk_out_off != 0x100u || sk_cache.hit_count != 1u ||
        kira_nt_sk_cache_intern(&sk_cache, 0x300u, sk_desc2, 8u, &sk_out_off, &sk_hit) != KIRA_REG_OK ||
        sk_hit || sk_cache.count != 2u ||
        kira_nt_sk_cache_release(&sk_cache, 0x100u) != KIRA_REG_OK ||
        sk_cache.count != 2u ||
        kira_nt_sk_cache_release(&sk_cache, 0x100u) != KIRA_REG_OK ||
        sk_cache.count != 1u) {
        kira_nt_sk_cache_free(&sk_cache);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -66;
    }
    kira_nt_sk_cache_free(&sk_cache);

    /* Fail-closed allocation and bounds guard assertions */
    char *unesc_ok = reg_unescape_section_path("a\\\\b", 4U);
    if (reg_buf_detach_free_safe(NULL) != NULL ||
        reg_unescape_section_path(NULL, 4U) != NULL ||
        reg_unescape_section_path("a\\b", SIZE_MAX) != NULL ||
        unesc_ok == NULL || strcmp(unesc_ok, "a\\b") != 0 ||
        kira_nt_sk_cache_intern(NULL, 0u, sk_desc2, 8u, &sk_out_off, &sk_hit) != KIRA_REG_ERR_ARGS ||
        kira_nt_sk_cache_intern(&sk_cache, 0x400u, sk_desc2, 0u, &sk_out_off, &sk_hit) != KIRA_REG_ERR_ARGS) {
        free(unesc_ok);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -67;
    }
    free(unesc_ok);

    /* Segregated free-list integration selftests (clean standalone arena) */
    kira_nt_hive_arena_t fl_arena;
    memset(&fl_arena, 0, sizeof(fl_arena));
    if (reg_nt_arena_init(&fl_arena, 0u) != KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -68;
    }

    /* Case 1: interior cell reuse (no bump-only leak) */
    uint32_t ic_a = 0u, ic_b = 0u, ic_c = 0u, ic_reuse = 0u;
    uint32_t ic_coal = 0u;
    int8_t ic_anom = 127;
    if (reg_nt_arena_alloc_cell(&fl_arena, 28u, &ic_a) != KIRA_REG_OK ||
        reg_nt_arena_alloc_cell(&fl_arena, 60u, &ic_b) != KIRA_REG_OK ||
        reg_nt_arena_alloc_cell(&fl_arena, 28u, &ic_c) != KIRA_REG_OK) {
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -68;
    }
    uint32_t bump_before = fl_arena.next_cell_rel;
    uint32_t hbins_before = fl_arena.hbin_count;
    if (reg_nt_arena_free_cell(&fl_arena, ic_b, NULL, &ic_coal, &ic_anom) != KIRA_REG_OK ||
        reg_nt_arena_alloc_cell(&fl_arena, 60u, &ic_reuse) != KIRA_REG_OK ||
        ic_reuse != ic_b ||
        fl_arena.next_cell_rel != bump_before ||
        fl_arena.hbin_count != hbins_before) {
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -68;
    }

    /* Case 2: NT5-style vicinity allocation */
    kira_nt_freelist_t vfl;
    kira_nt_freelist_init(&vfl, 8192u);
    uint32_t v_off = KIRA_NT_FREE_INVALID_OFF;
    uint32_t v_sz = 0u;
    if (kira_nt_freelist_insert(&vfl, 64u, 64u) != KIRA_REG_OK ||
        kira_nt_freelist_insert(&vfl, 1024u, 64u) != KIRA_REG_OK ||
        kira_nt_freelist_insert(&vfl, 4096u, 64u) != KIRA_REG_OK ||
        reg_nt_freelist_alloc_vicinity(&vfl, 32u, 1040u, &v_off, &v_sz) != KIRA_REG_OK ||
        v_off != 1024u || v_sz != 32u ||
        reg_nt_freelist_alloc_vicinity(&vfl, 32u, 4096u, &v_off, &v_sz) != KIRA_REG_OK ||
        v_off != 4096u || v_sz != 32u) {
        kira_nt_freelist_free(&vfl);
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -69;
    }
    kira_nt_freelist_free(&vfl);

    /* Case 3: dirty-bitmap growth on extend without silent truncation */
    kira_nt_arena_tx_t bm_tx;
    memset(&bm_tx, 0, sizeof(bm_tx));
    if (reg_nt_arena_tx_begin(&fl_arena, &bm_tx, &ic_anom) != KIRA_REG_OK) {
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -70;
    }
    size_t bm_initial = bm_tx.dirty_bm_bytes;
    ((uint8_t *)bm_tx.dirty_bm_buf.ptr)[0] = 0x5Au;
    if (reg_nt_arena_extend_hbin(&fl_arena, 512u * 1024u) != KIRA_REG_OK ||
        reg_nt_tx_ensure_dirty_bm(&bm_tx, fl_arena.bins_size) != KIRA_REG_OK ||
        bm_tx.dirty_bm_bytes <= bm_initial ||
        bm_tx.dirty_bm_bytes < (size_t)(((uint64_t)fl_arena.bins_size / 512u + 7u) / 8u) ||
        ((const uint8_t *)bm_tx.dirty_bm_buf.ptr)[0] != 0x5Au) {
        reg_nt_arena_tx_release(&bm_tx);
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -70;
    }
    if (reg_nt_arena_tx_commit_verified(&fl_arena, &bm_tx, false, NULL, &ic_anom) != KIRA_REG_OK) {
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -70;
    }

    /* Case 4: rollback free-list rebuild */
    uint64_t pre_rb_live = fl_arena.live_bytes;
    uint64_t pre_rb_free = fl_arena.freelist.total_free_bytes;
    memset(&bm_tx, 0, sizeof(bm_tx));
    if (reg_nt_arena_tx_begin(&fl_arena, &bm_tx, &ic_anom) != KIRA_REG_OK ||
        reg_nt_arena_free_cell(&fl_arena, ic_a, &bm_tx, &ic_coal, &ic_anom) != KIRA_REG_OK ||
        fl_arena.live_bytes >= pre_rb_live ||
        reg_nt_arena_tx_commit_verified(&fl_arena, &bm_tx, false, NULL, &ic_anom) != KIRA_REG_OK ||
        fl_arena.live_bytes != pre_rb_live ||
        fl_arena.freelist.total_free_bytes != pre_rb_free) {
        reg_nt_arena_tx_release(&bm_tx);
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -71;
    }

    /* Case 5: live + free byte conservation proof */
    uint64_t cons_live = 0u;
    uint64_t cons_free = 0u;
    if (reg_nt_arena_freelist_rebuild(&fl_arena, &cons_live, &cons_free) != KIRA_REG_OK ||
        cons_live != fl_arena.live_bytes ||
        cons_free != fl_arena.freelist.total_free_bytes ||
        cons_live + cons_free +
            (uint64_t)fl_arena.hbin_count * (uint64_t)KIRA_NT_HBIN_HDR_BYTES !=
            (uint64_t)fl_arena.bins_size) {
        reg_nt_arena_free(&fl_arena);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -72;
    }
    reg_nt_arena_free(&fl_arena);

    /* Unsigned cell ref, 16-bucket classifier, 0xB2/0xFC fill & delta WAL proof selftests */
    const uint32_t test_bin_cap = 2u * 1024u * 1024u;
    kira_hive_cell_ref_t ref_ok = { 0u, 64u, 1u, 128u };
    kira_hive_cell_ref_t ref_oob_bin = { 2u, 64u, 1u, 64u };
    kira_hive_cell_ref_t ref_zero_gen = { 0u, 64u, 0u, 64u };
    kira_hive_cell_ref_t ref_unalign = { 0u, 68u, 1u, 64u };
    kira_hive_cell_ref_t ref_ovf = { 0u, test_bin_cap - 16u, 1u, 64u };
    if (!reg_hive_cell_ref_validate(&ref_ok, 2u, test_bin_cap) ||
        reg_hive_cell_ref_validate(NULL, 2u, test_bin_cap) ||
        reg_hive_cell_ref_validate(&ref_oob_bin, 2u, test_bin_cap) ||
        reg_hive_cell_ref_validate(&ref_zero_gen, 2u, test_bin_cap) ||
        reg_hive_cell_ref_validate(&ref_unalign, 2u, test_bin_cap) ||
        reg_hive_cell_ref_validate(&ref_ovf, 2u, test_bin_cap)) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -73;
    }

    uint8_t fill_buf[32];
    if (reg_hive_seg_bucket_for_size(0u) != 0u ||
        reg_hive_seg_bucket_for_size(16u) != 0u ||
        reg_hive_seg_bucket_for_size(17u) != 1u ||
        reg_hive_seg_bucket_for_size(262144u) != 14u ||
        reg_hive_seg_bucket_for_size(262145u) != 15u ||
        !reg_hive_cell_fill_pattern(fill_buf, sizeof(fill_buf), true) ||
        fill_buf[0] != (uint8_t)KIRA_HIVE_CELL_ALLOC_FILL ||
        !reg_hive_cell_fill_pattern(fill_buf, sizeof(fill_buf), false) ||
        fill_buf[sizeof(fill_buf) - 1u] != (uint8_t)KIRA_HIVE_CELL_FREE_POISON) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -74;
    }

    const kira_hive_dirty_run_t runs[2] = {
        { 0u, 0u, 4096u, 0x11223344u, 0x55667788u, 0u },
        { 1u, 4096u, 8192u, 0x99AABBCCu, 0xDDEEFF00u, 0u }
    };
    const kira_hive_dirty_run_t bad_run = { 0u, test_bin_cap - 1024u, 4096u, 0u, 0u, 0u };
    kira_hive_proof_t proof;
    if (reg_hive_build_proof(runs, 2u, 2u, test_bin_cap, 42u, &proof) != KIRA_REG_OK ||
        proof.run_count != 2u || proof.delta_bytes != 12288u ||
        !reg_hive_verify_proof(&proof) ||
        reg_hive_build_proof(&bad_run, 1u, 2u, test_bin_cap, 43u, &proof) == KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -75;
    }
    proof.delta_bytes ^= 1u;
    if (reg_hive_verify_proof(&proof)) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -75;
    }

    /* 64-bit cell resolution, unsigned magnitude & runtime bounds selftest */
    uint8_t cell_arena[128];
    memset(cell_arena, 0, sizeof(cell_arena));
    kira_reg_hive_view_t hv = {
        cell_arena, (uint64_t)sizeof(cell_arena), 16u, 80u, 7u
    };
    const uint8_t *cell_out = NULL;
    uint64_t cell_ph = 0u;
    uint64_t cell_ph2 = 0u;
    reg_write_le32(cell_arena + 16u, 0xFFFFFFE0u); /* allocated cell: -32 -> mag 32 */
    if (kira_reg_cell_resolve(&hv, 16u, &cell_out, &cell_ph) != KIRA_REG_OK ||
        cell_out != cell_arena + 20u ||
        cell_ph == 0u ||
        kira_reg_cell_resolve(&hv, 16u, &cell_out, &cell_ph2) != KIRA_REG_OK ||
        cell_ph2 != cell_ph) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -76;
    }
    /* Reject INT32_MIN (must never trigger signed negation UB) */
    reg_write_le32(cell_arena + 16u, 0x80000000u);
    if (kira_reg_cell_resolve(&hv, 16u, &cell_out, &cell_ph) != KIRA_REG_ERR_OVERFLOW ||
        cell_out != NULL || cell_ph != 0u) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -76;
    }
    /* Reject zero-size cell, bin/arena OOB cell, OOB offset, and NULL args */
    reg_write_le32(cell_arena + 16u, 0u);
    if (kira_reg_cell_resolve(&hv, 16u, &cell_out, &cell_ph) != KIRA_REG_ERR_SYNTAX ||
        cell_out != NULL || cell_ph != 0u) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -76;
    }
    reg_write_le32(cell_arena + 16u, 0xFFFFFFA0u); /* -96 -> mag 96 > bin_size 80 */
    if (kira_reg_cell_resolve(&hv, 16u, &cell_out, &cell_ph) != KIRA_REG_ERR_OVERFLOW ||
        kira_reg_cell_resolve(&hv, 12u, &cell_out, &cell_ph) != KIRA_REG_ERR_OVERFLOW ||
        kira_reg_cell_resolve(&hv, 128u, &cell_out, &cell_ph) != KIRA_REG_ERR_OVERFLOW ||
        kira_reg_cell_resolve(NULL, 16u, &cell_out, &cell_ph) != KIRA_REG_ERR_ARGS ||
        kira_reg_cell_resolve(&hv, 16u, NULL, &cell_ph) != KIRA_REG_ERR_ARGS ||
        kira_reg_cell_resolve(&hv, 16u, &cell_out, NULL) != KIRA_REG_ERR_ARGS) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -76;
    }

    /* NT5 'vk', 'db' (CM_BIG_DATA), 'li', XOR-127 header & WAL proof selftests */
    uint8_t vk_cell[24];
    memset(vk_cell, 0, sizeof(vk_cell));
    reg_write_le16(vk_cell + 0u, KIRA_NT_VK_SIG);
    reg_write_le16(vk_cell + 2u, 4u); /* name_len */
    reg_write_le32(vk_cell + 4u, KIRA_NT_VK_INLINE_BIT | 4u);
    reg_write_le32(vk_cell + 8u, 0x11223344u);
    reg_write_le32(vk_cell + 12u, 4u); /* REG_DWORD */
    memcpy(vk_cell + 20u, "test", 4u);
    kira_nt_vk_decoded_t vk_dec;
    if (reg_nt_vk_decode(vk_cell, sizeof(vk_cell), &vk_dec) != KIRA_REG_OK ||
        !vk_dec.is_inline || vk_dec.data_len != 4u ||
        vk_dec.data_cell_idx != UINT32_MAX ||
        reg_read_le32(vk_dec.inline_data) != 0x11223344u ||
        vk_dec.name_len != 4u || memcmp(vk_dec.name, "test", 4u) != 0) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -77;
    }
    reg_write_le32(vk_cell + 4u, KIRA_NT_VK_INLINE_BIT | 5u);
    if (reg_nt_vk_decode(vk_cell, sizeof(vk_cell), &vk_dec) != KIRA_REG_ERR_SYNTAX) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -77;
    }

    /* Synthetic 2-segment CM_BIG_DATA ('db') buffer */
    uint8_t db_bins[64];
    memset(db_bins, 0, sizeof(db_bins));
    /* cell 0: 'db' header (12 B total: 4 B size + 8 B payload) */
    reg_write_le32(db_bins + 0u, (uint32_t)(0u - 12u));
    reg_write_le16(db_bins + 4u, KIRA_NT_DB_SIG);
    reg_write_le16(db_bins + 6u, 2u);  /* seg_count */
    reg_write_le32(db_bins + 8u, 12u); /* list_cell_idx */
    /* cell 12: segment list (12 B total: 4 B size + 8 B payload for 2 cell indices) */
    reg_write_le32(db_bins + 12u, (uint32_t)(0u - 12u));
    reg_write_le32(db_bins + 16u, 24u); /* seg 0 */
    reg_write_le32(db_bins + 20u, 36u); /* seg 1 */
    /* cell 24: seg 0 (12 B total: 4 B size + 8 B data) */
    reg_write_le32(db_bins + 24u, (uint32_t)(0u - 12u));
    memcpy(db_bins + 28u, "KIRA_DB_", 8u);
    /* cell 36: seg 1 (12 B total: 4 B size + 8 B data) */
    reg_write_le32(db_bins + 36u, (uint32_t)(0u - 12u));
    memcpy(db_bins + 40u, "TEST_SEG", 8u);
    kira_huge_buf_t db_out;
    size_t db_out_len = 0u;
    if (reg_nt_db_read(db_bins, sizeof(db_bins), 0u, 16u, &db_out, &db_out_len) != KIRA_REG_OK ||
        db_out_len != 16u || memcmp(db_out.ptr, "KIRA_DB_TEST_SEG", 16u) != 0 ||
        reg_nt_db_read(db_bins, sizeof(db_bins), KIRA_NT_HCELL_TYPE_MASK, 16u,
                       &db_out, &db_out_len) != KIRA_REG_ERR_SYNTAX) {
        kira_huge_free(&db_out);
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -78;
    }
    kira_huge_free(&db_out);

    /* Legacy 'li' leaf list lookup */
    uint8_t li_cell[12];
    li_cell[0u] = (uint8_t)'l';
    li_cell[1u] = (uint8_t)'i';
    reg_write_le16(li_cell + 2u, 2u);
    reg_write_le32(li_cell + 4u, 0x100u);
    reg_write_le32(li_cell + 8u, KIRA_NT_HCELL_TYPE_MASK | 0x20u);
    uint32_t li_target = 0u;
    if (reg_nt_li_lookup(li_cell, sizeof(li_cell), 0u, &li_target) != KIRA_REG_OK ||
        li_target != 0x100u ||
        reg_nt_li_lookup(li_cell, sizeof(li_cell), 1u, &li_target) != KIRA_REG_ERR_SYNTAX ||
        reg_nt_li_lookup(li_cell, sizeof(li_cell), 2u, &li_target) != KIRA_REG_ERR_NOT_FOUND) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -79;
    }

    /* Read-only XOR-127 header & DIRT WAL proof verification */
    uint8_t wal_hdr[512];
    memset(wal_hdr, 0, sizeof(wal_hdr));
    reg_write_le32(wal_hdr + 0x00u, KIRA_NT_REGF_MAGIC);
    reg_write_le32(wal_hdr + 0x04u, 12u);
    reg_write_le32(wal_hdr + 0x08u, 12u);
    uint32_t wal_xor = reg_nt_header_xor127(wal_hdr, sizeof(wal_hdr));
    reg_write_le32(wal_hdr + 0x1FCu, wal_xor);
    uint8_t wal_dirt[16];
    memset(wal_dirt, 0x5Au, sizeof(wal_dirt));
    reg_write_le32(wal_dirt + 0u, KIRA_NT_DIRT_SIG);
    uint32_t dirt_crc = kira_hive_crc32c(wal_dirt, sizeof(wal_dirt));
    if (wal_xor == 0u ||
        reg_nt_verify_wal_proof(wal_hdr, sizeof(wal_hdr), 10u, 12u,
                                wal_dirt, sizeof(wal_dirt), dirt_crc, 0) != KIRA_REG_OK ||
        reg_nt_verify_wal_proof(wal_hdr, sizeof(wal_hdr), 10u, 11u,
                                wal_dirt, sizeof(wal_dirt), dirt_crc, 0) == KIRA_REG_OK ||
        reg_nt_verify_wal_proof(wal_hdr, sizeof(wal_hdr), 10u, 12u,
                                wal_dirt, sizeof(wal_dirt), dirt_crc ^ 1u, 0) == KIRA_REG_OK ||
        reg_nt_verify_wal_proof(wal_hdr, sizeof(wal_hdr), 10u, 12u,
                                wal_dirt, sizeof(wal_dirt), dirt_crc, 127) == KIRA_REG_OK) {
        reg_nt_mutlog_free(&mlog);
        reg_nt_lh_index_free(&lh_idx);
        reg_nt_arena_free(&nt_arena);
        return -80;
    }

    reg_nt_mutlog_free(&mlog);
    reg_nt_lh_index_free(&lh_idx);
    reg_nt_arena_free(&nt_arena);
    return 0;
}
