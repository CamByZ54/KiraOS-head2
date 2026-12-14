#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_plist.h"
#include "kira_hugepage.h"

#include <limits.h>
#include <string.h>

/*
 * Contract: kira_plist_module
 *   requires:   non-NULL bplist00/XML plist buffer and bounded len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 trailer, offset-table bounds, DAG/cycle state,
 *               UTF-8/UTF-16BE NUL-free strings, and recursion depth.
 *   terminates: bounded by object count, input length, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes parsed plist summary; uses 2 MiB MADV_HUGEPAGE arenas for large plists.
 */

#define KIRA_PLIST_SMALL_STATE_BYTES 256u
#define KIRA_PLIST_SMALL_OBJ_THRESH  1024u

/* ---------------- Common helpers ---------------- */

/*
 * Contract: utf8_validate_step
 *   requires:   p != NULL.
 *   ensures:    validates one RFC 3629 UTF-8 codepoint at p[0..avail-1], rejecting
 *               raw NUL (0x00), overlong encodings, UTF-16 surrogates, and > U+10FFFF;
 *               writes byte length (1..4) to *seq_len_out on KIRA_PLIST_OK.
 *   terminates: O(1).
 *   effects:    writes *seq_len_out on success.
 */
static int utf8_validate_step(const uint8_t *p, size_t avail, size_t *seq_len_out) {
    if (p == NULL || seq_len_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (avail == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint8_t b0 = p[0];
    if (b0 == 0x00u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (b0 < 0x80u) {
        *seq_len_out = 1u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (avail < 2u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        if ((p[1] & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 2u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (avail < 3u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        uint8_t b1 = p[1];
        uint8_t b2 = p[2];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xE0u && b1 < 0xA0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xEDu && b1 >= 0xA0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 3u;
        return KIRA_PLIST_OK;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (avail < 4u) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        uint8_t b1 = p[1];
        uint8_t b2 = p[2];
        uint8_t b3 = p[3];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xF0u && b1 < 0x90u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (b0 == 0xF4u && b1 > 0x8Fu) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        *seq_len_out = 4u;
        return KIRA_PLIST_OK;
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: utf8_validate_buf
 *   requires:   p != NULL or len == 0.
 *   ensures:    returns KIRA_PLIST_OK iff p[0..len-1] is valid NUL-free UTF-8.
 *   terminates: O(len), advances >= 1 byte per iteration.
 *   effects:    none (pure).
 */
static int utf8_validate_buf(const uint8_t *p, size_t len) {
    if (len == 0u) {
        return KIRA_PLIST_OK;
    }
    if (p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t pos = 0u;
    while (pos < len) {
        size_t slen = 0u;
        int rc = utf8_validate_step(p + pos, len - pos, &slen);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        pos += slen;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: utf8_encode_cp
 *   requires:   cp <= 0x10FFFFu, not in [0xD800, 0xDFFF], cp != 0; out != NULL.
 *   ensures:    writes 1..4 UTF-8 bytes to out and sets *len_out.
 *   terminates: O(1).
 *   effects:    writes out[0..3] and *len_out.
 */
static void utf8_encode_cp(uint32_t cp, uint8_t out[4], size_t *len_out) {
    if (cp < 0x80u) {
        out[0] = (uint8_t)cp;
        *len_out = 1u;
    } else if (cp < 0x800u) {
        out[0] = (uint8_t)(0xC0u | (cp >> 6));
        out[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 2u;
    } else if (cp < 0x10000u) {
        out[0] = (uint8_t)(0xE0u | (cp >> 12));
        out[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 3u;
    } else {
        out[0] = (uint8_t)(0xF0u | (cp >> 18));
        out[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        out[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        out[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        *len_out = 4u;
    }
}

/*
 * Contract: plist_store_kv
 *   requires:   out, key, val may be NULL (no-op); if non-NULL, key/val are NUL-terminated.
 *   ensures:    copies recognized Info.plist key value into corresponding *out field,
 *               truncated to KIRA_PLIST_MAX_STR - 1 bytes and NUL-terminated.
 *   terminates: O(strlen(key) + min(strlen(val), KIRA_PLIST_MAX_STR)).
 *   effects:    mutates *out.
 */
static void plist_store_kv(kira_plist_info_t *out, const char *key, const char *val) {
    if (out == NULL || key == NULL || val == NULL) {
        return;
    }
    char *dst = NULL;
    if (strcmp(key, "CFBundleIdentifier") == 0) {
        dst = out->bundle_id;
    } else if (strcmp(key, "CFBundleExecutable") == 0) {
        dst = out->executable;
    } else if (strcmp(key, "CFBundleShortVersionString") == 0) {
        dst = out->short_version;
    } else if (strcmp(key, "LSMinimumSystemVersion") == 0 ||
               strcmp(key, "MinimumOSVersion") == 0) {
        dst = out->min_os_version;
    }
    if (dst != NULL) {
        size_t n = strlen(val);
        if (n >= KIRA_PLIST_MAX_STR) {
            n = KIRA_PLIST_MAX_STR - 1u;
        }
        if (n > 0u) {
            memcpy(dst, val, n);
        }
        dst[n] = '\0';
    }
}

typedef enum {
    ENT_KEY_UNKNOWN = 0,
    ENT_KEY_BOOL_APP_SANDBOX,
    ENT_KEY_BOOL_NET_CLIENT,
    ENT_KEY_BOOL_NET_SERVER,
    ENT_KEY_BOOL_DEV_CAMERA,
    ENT_KEY_BOOL_DEV_MIC,
    ENT_KEY_BOOL_FILES_USER_RO,
    ENT_KEY_STR_DEFAULT_DP,
    ENT_KEY_ARR_APP_GROUPS,
    ENT_KEY_ARR_KEYCHAIN_GROUPS
} ent_key_kind_t;

/*
 * Contract: ent_classify_key
 *   requires:   key may be NULL or NUL-terminated.
 *   ensures:    returns matching ent_key_kind_t enum or ENT_KEY_UNKNOWN.
 *   terminates: O(1) bounded string comparisons.
 *   effects:    none (pure).
 */
static ent_key_kind_t ent_classify_key(const char *key) {
    if (key == NULL) {
        return ENT_KEY_UNKNOWN;
    }
    if (strcmp(key, "com.apple.security.app-sandbox") == 0) {
        return ENT_KEY_BOOL_APP_SANDBOX;
    }
    if (strcmp(key, "com.apple.security.network.client") == 0) {
        return ENT_KEY_BOOL_NET_CLIENT;
    }
    if (strcmp(key, "com.apple.security.network.server") == 0) {
        return ENT_KEY_BOOL_NET_SERVER;
    }
    if (strcmp(key, "com.apple.security.device.camera") == 0) {
        return ENT_KEY_BOOL_DEV_CAMERA;
    }
    if (strcmp(key, "com.apple.security.device.microphone") == 0) {
        return ENT_KEY_BOOL_DEV_MIC;
    }
    if (strcmp(key, "com.apple.security.files.user-selected.read-only") == 0) {
        return ENT_KEY_BOOL_FILES_USER_RO;
    }
    if (strcmp(key, "com.apple.developer.default-data-protection") == 0) {
        return ENT_KEY_STR_DEFAULT_DP;
    }
    if (strcmp(key, "com.apple.security.application-groups") == 0) {
        return ENT_KEY_ARR_APP_GROUPS;
    }
    if (strcmp(key, "keychain-access-groups") == 0) {
        return ENT_KEY_ARR_KEYCHAIN_GROUPS;
    }
    return ENT_KEY_UNKNOWN;
}

/*
 * Contract: ent_key_is_bool
 *   requires:   none.
 *   ensures:    returns true iff kind represents a boolean entitlement key.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool ent_key_is_bool(ent_key_kind_t kind) {
    return (kind == ENT_KEY_BOOL_APP_SANDBOX ||
            kind == ENT_KEY_BOOL_NET_CLIENT ||
            kind == ENT_KEY_BOOL_NET_SERVER ||
            kind == ENT_KEY_BOOL_DEV_CAMERA ||
            kind == ENT_KEY_BOOL_DEV_MIC ||
            kind == ENT_KEY_BOOL_FILES_USER_RO);
}

/*
 * Contract: ent_store_bool
 *   requires:   out may be NULL (no-op).
 *   ensures:    updates the boolean field in *out corresponding to kind.
 *   terminates: O(1).
 *   effects:    mutates *out.
 */
static void ent_store_bool(kira_plist_entitlements_t *out, ent_key_kind_t kind, bool val) {
    if (out == NULL) {
        return;
    }
    switch (kind) {
        case ENT_KEY_BOOL_APP_SANDBOX:
            out->app_sandbox_present = true;
            out->app_sandbox = val;
            break;
        case ENT_KEY_BOOL_NET_CLIENT:
            out->net_client = val;
            break;
        case ENT_KEY_BOOL_NET_SERVER:
            out->net_server = val;
            break;
        case ENT_KEY_BOOL_DEV_CAMERA:
            out->device_camera = val;
            break;
        case ENT_KEY_BOOL_DEV_MIC:
            out->device_microphone = val;
            break;
        case ENT_KEY_BOOL_FILES_USER_RO:
            out->files_user_ro = val;
            break;
        default:
            break;
    }
}

/*
 * Contract: read_be_uint
 *   requires:   p != NULL and 1 <= nbytes <= 8 (otherwise returns 0).
 *   ensures:    decodes nbytes big-endian unsigned integer without UB or alignment assumptions.
 *   terminates: O(nbytes), max 8 iterations.
 *   effects:    none (pure).
 */
static uint64_t read_be_uint(const uint8_t *p, size_t nbytes) {
    if (p == NULL || nbytes == 0u || nbytes > 8u) {
        return 0u;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

/* ---------------- Binary Plist (bplist00) ---------------- */

typedef struct {
    uint8_t  offset_int_size;
    uint8_t  object_ref_size;
    uint64_t num_objects;
    uint64_t top_object;
    uint64_t offset_table_offset;
    uint64_t body_end;
} bplist_trailer_t;

typedef struct {
    uint8_t         *state;
    size_t           state_bytes;
    kira_huge_buf_t  arena;
    bool             uses_arena;
} bplist_val_ctx_t;

/*
 * Contract: valid_int_width
 *   requires:   none.
 *   ensures:    returns true iff w is 1, 2, 4, or 8.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool valid_int_width(uint8_t w) {
    return (w == 1u || w == 2u || w == 4u || w == 8u);
}

/*
 * Contract: bplist_val_ctx_init
 *   requires:   ctx != NULL, small_buf != NULL, small_cap >= KIRA_PLIST_SMALL_STATE_BYTES,
 *               0 < num_objects <= KIRA_PLIST_MAX_OBJS.
 *   ensures:    initializes zeroed 2-bit-per-object state table in small_buf (for small plists)
 *               or in a 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc (for large plists).
 *   terminates: O(1) syscall or O(small_cap) memset.
 *   effects:    mutates *ctx and small_buf; may allocate 2 MiB MADV_HUGEPAGE arena.
 */
static int bplist_val_ctx_init(bplist_val_ctx_t *ctx, uint8_t *small_buf, size_t small_cap,
                               uint64_t num_objects, size_t input_len) {
    if (ctx == NULL || small_buf == NULL || num_objects == 0u ||
        num_objects > KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    size_t need_bytes = (size_t)((num_objects + 3u) / 4u);
    if (num_objects <= KIRA_PLIST_SMALL_OBJ_THRESH &&
        input_len < KIRA_HUGEPAGE_SIZE &&
        need_bytes <= small_cap) {
        memset(small_buf, 0, need_bytes);
        ctx->state = small_buf;
        ctx->state_bytes = need_bytes;
        ctx->uses_arena = false;
        return KIRA_PLIST_OK;
    }
    size_t alloc_bytes = (need_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : need_bytes;
    if (!kira_huge_alloc(alloc_bytes, true, &ctx->arena) || ctx->arena.ptr == NULL) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    ctx->state = (uint8_t *)ctx->arena.ptr;
    ctx->state_bytes = need_bytes;
    ctx->uses_arena = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_val_ctx_free
 *   requires:   ctx may be NULL (no-op).
 *   ensures:    releases any allocated MADV_HUGEPAGE arena and zeroes *ctx.
 *   terminates: O(1).
 *   effects:    frees arena memory if ctx->uses_arena is true.
 */
static void bplist_val_ctx_free(bplist_val_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->uses_arena) {
        kira_huge_free(&ctx->arena);
    }
    ctx->state = NULL;
    ctx->state_bytes = 0u;
    ctx->uses_arena = false;
}

/*
 * Contract: bplist_val_get_state
 *   requires:   ctx != NULL, ctx->state != NULL, (idx >> 2) < ctx->state_bytes.
 *   ensures:    returns 2-bit object state (0=unvisited, 1=visiting, 2=visited).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint8_t bplist_val_get_state(const bplist_val_ctx_t *ctx, uint64_t idx) {
    size_t byte_i = (size_t)(idx >> 2u);
    unsigned shift = (unsigned)((idx & 3u) << 1u);
    return (uint8_t)((ctx->state[byte_i] >> shift) & 0x03u);
}

/*
 * Contract: bplist_val_set_state
 *   requires:   ctx != NULL, ctx->state != NULL, (idx >> 2) < ctx->state_bytes, st <= 3.
 *   ensures:    sets 2-bit state for object idx to st.
 *   terminates: O(1).
 *   effects:    mutates ctx->state[idx >> 2].
 */
static void bplist_val_set_state(bplist_val_ctx_t *ctx, uint64_t idx, uint8_t st) {
    size_t byte_i = (size_t)(idx >> 2u);
    unsigned shift = (unsigned)((idx & 3u) << 1u);
    uint8_t mask = (uint8_t)(0x03u << shift);
    ctx->state[byte_i] = (uint8_t)((ctx->state[byte_i] & ~mask) | ((st & 0x03u) << shift));
}

/*
 * Contract: bplist_get_offset
 *   requires:   buf != NULL, tr != NULL, off_out != NULL.
 *   ensures:    validates idx < tr->num_objects and offset-table bounds without overflow;
 *               writes body offset in [8, tr->offset_table_offset) to *off_out.
 *   terminates: O(1).
 *   effects:    writes *off_out on KIRA_PLIST_OK.
 */
static int bplist_get_offset(const uint8_t *buf, const bplist_trailer_t *tr,
                             uint64_t idx, uint64_t *off_out) {
    if (buf == NULL || tr == NULL || off_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (idx >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t step = (uint64_t)tr->offset_int_size;
    if (step == 0u || tr->offset_table_offset >= tr->body_end) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t table_avail = tr->body_end - tr->offset_table_offset;
    if (idx >= table_avail / step) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t pos = tr->offset_table_offset + idx * step;
    if (pos > tr->body_end - step) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint64_t off = read_be_uint(buf + pos, tr->offset_int_size);
    if (off < 8u || off >= tr->offset_table_offset) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    *off_out = off;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_count
 *   requires:   buf != NULL, count_out != NULL, next_pos != NULL.
 *   ensures:    decodes inline nibble count (< 0x0F) or extended bplist integer count;
 *               rejects negative 64-bit two's complement counts and out-of-bounds reads.
 *   terminates: O(1).
 *   effects:    writes *count_out and *next_pos on KIRA_PLIST_OK.
 */
static int bplist_read_count(const uint8_t *buf, uint64_t limit, uint64_t pos,
                             uint8_t low, uint64_t *count_out, uint64_t *next_pos) {
    if (buf == NULL || count_out == NULL || next_pos == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (pos > limit) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (low < 0x0Fu) {
        *count_out = (uint64_t)low;
        *next_pos = pos;
        return KIRA_PLIST_OK;
    }
    if (pos >= limit) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint8_t m = buf[pos];
    if ((m & 0xF0u) != 0x10u) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    uint8_t exp = (uint8_t)(m & 0x0Fu);
    if (exp > 3u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t nbytes = (uint64_t)1u << exp;
    uint64_t after_marker = pos + 1u;
    if (after_marker > limit || nbytes > limit - after_marker) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    uint64_t cnt = read_be_uint(buf + after_marker, (size_t)nbytes);
    /* Apple bplist encodes 8-byte integer counts as signed two's complement */
    if (exp == 3u && (cnt & (UINT64_C(1) << 63)) != 0u) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    *count_out = cnt;
    *next_pos = after_marker + nbytes;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_validate_utf16be
 *   requires:   p != NULL or unit_count == 0.
 *   ensures:    returns KIRA_PLIST_OK iff p[0..2*unit_count-1] is valid NUL-free UTF-16BE
 *               with properly paired surrogates.
 *   terminates: O(unit_count).
 *   effects:    none (pure).
 */
static int bplist_validate_utf16be(const uint8_t *p, uint64_t unit_count) {
    if (unit_count == 0u) {
        return KIRA_PLIST_OK;
    }
    if (p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (uint64_t i = 0u; i < unit_count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(p + i * 2u, 2u);
        if (ch == 0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch >= 0xDC00u && ch <= 0xDFFFu) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            if (i + 1u >= unit_count) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint16_t lo = (uint16_t)read_be_uint(p + (i + 1u) * 2u, 2u);
            if (lo < 0xDC00u || lo > 0xDFFFu) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            i++;
        }
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str_impl
 *   requires:   buf != NULL, tr != NULL, dst != NULL, dst_cap > 0, is_str != NULL.
 *   ensures:    decodes ASCII/UTF-8 (0x50) or UTF-16BE (0x60) object into NUL-terminated dst,
 *               rejecting embedded NULs, invalid UTF-8, and unpaired UTF-16 surrogates;
 *               if reject_trunc is true, returns KIRA_PLIST_ERR_OVERFLOW on truncation.
 *   terminates: O(count).
 *   effects:    writes dst and *is_str.
 */
static int bplist_read_str_impl(const uint8_t *buf, const bplist_trailer_t *tr,
                                uint64_t obj_idx, char *dst, size_t dst_cap,
                                bool reject_trunc, bool *is_str) {
    if (buf == NULL || tr == NULL || dst == NULL || dst_cap == 0u || is_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);

    *is_str = false;
    dst[0] = '\0';

    if (hi != 0x50u && hi != 0x60u) {
        return KIRA_PLIST_OK;
    }

    uint64_t count = 0;
    uint64_t start = 0;
    rc = bplist_read_count(buf, limit, off + 1u, lo, &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    if (hi == 0x50u) {
        if (count > limit - start) {
            return KIRA_PLIST_ERR_TRUNCATED;
        }
        rc = utf8_validate_buf(buf + start, (size_t)count);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (reject_trunc && count >= (uint64_t)dst_cap) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        size_t pos = 0u;
        size_t out_i = 0u;
        while (pos < (size_t)count) {
            size_t slen = 0u;
            rc = utf8_validate_step(buf + start + pos, (size_t)count - pos, &slen);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
            if (out_i + slen < dst_cap) {
                memcpy(dst + out_i, buf + start + pos, slen);
                out_i += slen;
            } else {
                break;
            }
            pos += slen;
        }
        dst[out_i] = '\0';
        *is_str = true;
        return KIRA_PLIST_OK;
    }

    /* UTF-16BE string */
    if (count > (limit - start) / 2u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    rc = bplist_validate_utf16be(buf + start, count);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    size_t out_i = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(buf + start + i * 2u, 2u);
        uint32_t cp = (uint32_t)ch;
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            uint16_t low_s = (uint16_t)read_be_uint(buf + start + (i + 1u) * 2u, 2u);
            cp = 0x10000u + ((((uint32_t)ch - 0xD800u) << 10) | ((uint32_t)low_s - 0xDC00u));
            i++;
        }
        uint8_t enc[4];
        size_t elen = 0u;
        utf8_encode_cp(cp, enc, &elen);
        if (out_i + elen < dst_cap) {
            memcpy(dst + out_i, enc, elen);
            out_i += elen;
        } else if (reject_trunc) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
    }
    dst[out_i] = '\0';
    *is_str = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str
 *   requires:   buf != NULL, tr != NULL, dst != NULL, dst_cap > 0, is_str != NULL.
 *   ensures:    reads bplist00 string allowing safe truncation into dst.
 *   terminates: O(count).
 *   effects:    writes dst and *is_str.
 */
static int bplist_read_str(const uint8_t *buf, const bplist_trailer_t *tr,
                           uint64_t obj_idx, char *dst, size_t dst_cap, bool *is_str) {
    return bplist_read_str_impl(buf, tr, obj_idx, dst, dst_cap, false, is_str);
}

/*
 * Contract: bplist_read_bool
 *   requires:   buf != NULL, tr != NULL, val_out != NULL, is_bool != NULL.
 *   ensures:    sets *is_bool = true and *val_out on 0x08/0x09 markers; otherwise *is_bool = false.
 *   terminates: O(1).
 *   effects:    writes *val_out and *is_bool.
 */
static int bplist_read_bool(const uint8_t *buf, const bplist_trailer_t *tr,
                            uint64_t obj_idx, bool *val_out, bool *is_bool) {
    if (buf == NULL || tr == NULL || val_out == NULL || is_bool == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint8_t marker = buf[off];
    if (marker == 0x08u) {
        *val_out = false;
        *is_bool = true;
        return KIRA_PLIST_OK;
    }
    if (marker == 0x09u) {
        *val_out = true;
        *is_bool = true;
        return KIRA_PLIST_OK;
    }
    *val_out = false;
    *is_bool = false;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_read_str_array
 *   requires:   buf != NULL, tr != NULL, items != NULL, count_out != NULL, is_arr != NULL.
 *   ensures:    reads bplist00 array of <= max_items non-truncated strings into items[][64].
 *   terminates: O(count * str_len).
 *   effects:    writes items, *count_out, and *is_arr.
 */
static int bplist_read_str_array(const uint8_t *buf, const bplist_trailer_t *tr,
                                 uint64_t obj_idx,
                                 char items[][KIRA_PLIST_ENT_GROUP_LEN],
                                 uint32_t max_items, uint32_t *count_out,
                                 bool *is_arr) {
    if (buf == NULL || tr == NULL || items == NULL || count_out == NULL || is_arr == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);

    *is_arr = false;
    if (hi != 0xA0u) {
        return KIRA_PLIST_OK;
    }

    uint64_t count = 0;
    uint64_t start = 0;
    rc = bplist_read_count(buf, limit, off + 1u, lo, &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
    if (count > tr->num_objects || count > (limit - start) / ref_sz) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (count > (uint64_t)max_items) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    memset(items, 0, (size_t)max_items * KIRA_PLIST_ENT_GROUP_LEN);
    *count_out = 0u;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t elem_ref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
        bool elem_is_str = false;
        rc = bplist_read_str_impl(buf, tr, elem_ref, items[i], KIRA_PLIST_ENT_GROUP_LEN,
                                  true, &elem_is_str);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (!elem_is_str) {
            return KIRA_PLIST_ERR_FORMAT;
        }
    }

    *count_out = (uint32_t)count;
    *is_arr = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: bplist_validate_obj
 *   requires:   buf != NULL, tr != NULL, vctx != NULL, vctx->state != NULL.
 *   ensures:    recursively validates object graph reachable from obj_idx in O(V + E)
 *               using 2-bit gray/black cycle/DAG tracking; rejects cycles and depth >
 *               KIRA_PLIST_MAX_DEPTH with KIRA_PLIST_ERR_DEPTH, bounds/count errors with
 *               KIRA_PLIST_ERR_OVERFLOW/TRUNCATED, and malformed markers/strings with
 *               KIRA_PLIST_ERR_FORMAT.
 *   terminates: bounded by tr->num_objects and KIRA_PLIST_MAX_DEPTH.
 *   effects:    updates vctx->state.
 */
static int bplist_validate_obj(const uint8_t *buf, const bplist_trailer_t *tr,
                               uint64_t obj_idx, uint32_t depth, bplist_val_ctx_t *vctx) {
    if (buf == NULL || tr == NULL || vctx == NULL || vctx->state == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (obj_idx >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint8_t st = bplist_val_get_state(vctx, obj_idx);
    if (st == 1u) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (st == 2u) {
        return KIRA_PLIST_OK;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }

    bplist_val_set_state(vctx, obj_idx, 1u);

    uint64_t off = 0;
    int rc = bplist_get_offset(buf, tr, obj_idx, &off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t limit = tr->offset_table_offset;
    uint8_t marker = buf[off];
    uint8_t hi = (uint8_t)(marker & 0xF0u);
    uint8_t lo = (uint8_t)(marker & 0x0Fu);
    uint64_t pos = off + 1u;

    switch (hi) {
        case 0x00u:
            if (lo != 0x00u && lo != 0x08u && lo != 0x09u && lo != 0x0Fu) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            rc = KIRA_PLIST_OK;
            break;
        case 0x10u: {
            if (lo > 4u) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint64_t n = (uint64_t)1u << lo;
            rc = (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
            break;
        }
        case 0x20u: {
            if (lo != 2u && lo != 3u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint64_t n = (uint64_t)1u << lo;
            rc = (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
            break;
        }
        case 0x30u:
            if (lo != 0x03u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            rc = (8u <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
            break;
        case 0x40u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            rc = (count <= limit - start) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
            break;
        }
        case 0x50u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            if (count > limit - start) return KIRA_PLIST_ERR_TRUNCATED;
            rc = utf8_validate_buf(buf + start, (size_t)count);
            break;
        }
        case 0x60u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            if (count > (limit - start) / 2u) return KIRA_PLIST_ERR_TRUNCATED;
            rc = bplist_validate_utf16be(buf + start, count);
            break;
        }
        case 0x80u: {
            uint64_t n = (uint64_t)lo + 1u;
            rc = (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
            break;
        }
        case 0xA0u:
        case 0xC0u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            uint64_t ref_sz = (uint64_t)tr->object_ref_size;
            if (count > tr->num_objects || count > (limit - start) / ref_sz) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            for (uint64_t i = 0; i < count; i++) {
                uint64_t ref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
                rc = bplist_validate_obj(buf, tr, ref, depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            rc = KIRA_PLIST_OK;
            break;
        }
        case 0xD0u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            uint64_t ref_sz = (uint64_t)tr->object_ref_size;
            if (count > tr->num_objects || count > (limit - start) / (2u * ref_sz)) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint64_t vals_start = start + count * ref_sz;
            for (uint64_t i = 0; i < count; i++) {
                uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr->object_ref_size);
                uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr->object_ref_size);
                rc = bplist_validate_obj(buf, tr, kref, depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
                rc = bplist_validate_obj(buf, tr, vref, depth + 1u, vctx);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            rc = KIRA_PLIST_OK;
            break;
        }
        default:
            return KIRA_PLIST_ERR_FORMAT;
    }

    if (rc == KIRA_PLIST_OK) {
        bplist_val_set_state(vctx, obj_idx, 2u);
    }
    return rc;
}

/*
 * Contract: bplist_parse_top_dict
 *   requires:   buf != NULL, tr != NULL, count_out != NULL,
 *               keys_start_out != NULL, vals_start_out != NULL.
 *   ensures:    parses 32-byte trailer, validates full object graph with 2 MiB
 *               MADV_HUGEPAGE arena for large plists, verifies top object is a dict,
 *               and outputs key/value reference array bounds.
 *   terminates: O(V + E).
 *   effects:    writes *tr, *count_out, *keys_start_out, *vals_start_out;
 *               allocates/frees temporary validation arena.
 */
static int bplist_parse_top_dict(const uint8_t *buf, size_t len, bplist_trailer_t *tr,
                                 uint64_t *count_out, uint64_t *keys_start_out,
                                 uint64_t *vals_start_out) {
    if (buf == NULL || tr == NULL || count_out == NULL ||
        keys_start_out == NULL || vals_start_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (len < 40u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    const uint8_t *t = buf + (len - 32u);
    tr->offset_int_size     = t[6];
    tr->object_ref_size     = t[7];
    tr->num_objects         = read_be_uint(t + 8, 8);
    tr->top_object          = read_be_uint(t + 16, 8);
    tr->offset_table_offset = read_be_uint(t + 24, 8);
    tr->body_end            = (uint64_t)(len - 32u);

    if (!valid_int_width(tr->offset_int_size) || !valid_int_width(tr->object_ref_size)) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (tr->num_objects == 0u || tr->num_objects > KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (tr->top_object >= tr->num_objects) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    if (tr->offset_table_offset <= 8u || tr->offset_table_offset >= tr->body_end) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    uint64_t table_avail = tr->body_end - tr->offset_table_offset;
    if (tr->num_objects > table_avail / (uint64_t)tr->offset_int_size) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    uint8_t small_state[KIRA_PLIST_SMALL_STATE_BYTES];
    bplist_val_ctx_t vctx;
    int rc = bplist_val_ctx_init(&vctx, small_state, sizeof(small_state),
                                 tr->num_objects, len);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    rc = bplist_validate_obj(buf, tr, tr->top_object, 1u, &vctx);
    bplist_val_ctx_free(&vctx);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t top_off = 0;
    rc = bplist_get_offset(buf, tr, tr->top_object, &top_off);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint8_t marker = buf[top_off];
    if ((marker & 0xF0u) != 0xD0u) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    uint64_t count = 0, start = 0;
    rc = bplist_read_count(buf, tr->offset_table_offset, top_off + 1u,
                           (uint8_t)(marker & 0x0Fu), &count, &start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }
    uint64_t ref_sz = (uint64_t)tr->object_ref_size;
    if (count > tr->num_objects ||
        count > (tr->offset_table_offset - start) / (2u * ref_sz)) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }

    *count_out      = count;
    *keys_start_out = start;
    *vals_start_out = start + count * ref_sz;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_bplist
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 Info.plist and populates *out with is_binary = true.
 *   terminates: O(V + E).
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE validation arena.
 */
static int parse_bplist(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bplist_trailer_t tr;
    uint64_t count = 0, start = 0, vals_start = 0;
    int rc = bplist_parse_top_dict(buf, len, &tr, &count, &start, &vals_start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t ref_sz = (uint64_t)tr.object_ref_size;
    char key_buf[KIRA_PLIST_MAX_STR];
    char val_buf[KIRA_PLIST_MAX_STR];

    for (uint64_t i = 0; i < count; i++) {
        uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr.object_ref_size);
        uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr.object_ref_size);
        bool k_is_str = false, v_is_str = false;
        rc = bplist_read_str(buf, &tr, kref, key_buf, sizeof(key_buf), &k_is_str);
        if (rc != KIRA_PLIST_OK) return rc;
        rc = bplist_read_str(buf, &tr, vref, val_buf, sizeof(val_buf), &v_is_str);
        if (rc != KIRA_PLIST_OK) return rc;
        if (k_is_str && v_is_str) {
            plist_store_kv(out, key_buf, val_buf);
        }
        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }

    out->is_binary = true;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_bplist_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    validates bplist00 entitlements, rejects duplicate known keys and type
 *               mismatches, and populates *out with is_binary = true.
 *   terminates: O(V + E).
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE validation arena.
 */
static int parse_bplist_entitlements(const uint8_t *buf, size_t len,
                                     kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    bplist_trailer_t tr;
    uint64_t count = 0, start = 0, vals_start = 0;
    int rc = bplist_parse_top_dict(buf, len, &tr, &count, &start, &vals_start);
    if (rc != KIRA_PLIST_OK) {
        return rc;
    }

    uint64_t ref_sz = (uint64_t)tr.object_ref_size;
    char key_buf[KIRA_PLIST_MAX_STR];
    uint32_t seen_mask = 0u;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t kref = read_be_uint(buf + start + i * ref_sz, tr.object_ref_size);
        uint64_t vref = read_be_uint(buf + vals_start + i * ref_sz, tr.object_ref_size);
        bool k_is_str = false;
        rc = bplist_read_str_impl(buf, &tr, kref, key_buf, sizeof(key_buf), false, &k_is_str);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (k_is_str) {
            ent_key_kind_t kind = ent_classify_key(key_buf);
            if (kind != ENT_KEY_UNKNOWN) {
                uint32_t kbit = 1u << (unsigned)kind;
                if ((seen_mask & kbit) != 0u) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                seen_mask |= kbit;
            }
            if (ent_key_is_bool(kind)) {
                bool bval = false, is_bool = false;
                rc = bplist_read_bool(buf, &tr, vref, &bval, &is_bool);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_bool) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                ent_store_bool(out, kind, bval);
            } else if (kind == ENT_KEY_STR_DEFAULT_DP) {
                bool is_str = false;
                rc = bplist_read_str_impl(buf, &tr, vref,
                                          out->default_data_protection,
                                          sizeof(out->default_data_protection),
                                          true, &is_str);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_str) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            } else if (kind == ENT_KEY_ARR_APP_GROUPS) {
                bool is_arr = false;
                rc = bplist_read_str_array(buf, &tr, vref,
                                           out->app_groups,
                                           KIRA_PLIST_MAX_ENT_GROUPS,
                                           &out->app_group_count,
                                           &is_arr);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_arr) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            } else if (kind == ENT_KEY_ARR_KEYCHAIN_GROUPS) {
                bool is_arr = false;
                rc = bplist_read_str_array(buf, &tr, vref,
                                           out->keychain_groups,
                                           KIRA_PLIST_MAX_ENT_GROUPS,
                                           &out->keychain_group_count,
                                           &is_arr);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
                if (!is_arr) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
            }
        }
        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }

    out->is_binary = true;
    return KIRA_PLIST_OK;
}

/* ---------------- XML Property List ---------------- */

typedef struct {
    const char *p;
    size_t      len;
    size_t      pos;
    uint32_t    node_count;
} xml_cursor_t;

/*
 * Contract: is_ws
 *   requires:   none.
 *   ensures:    returns true iff c is XML whitespace (space, tab, CR, LF).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_ws(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

/*
 * Contract: is_illegal_xml_ctrl
 *   requires:   none.
 *   ensures:    returns true iff c is an illegal XML 1.0 control byte (< 0x20 non-ws or 0x7F).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_illegal_xml_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20u && !is_ws(c)) || uc == 0x7Fu;
}

/*
 * Contract: is_tag_name_char
 *   requires:   none.
 *   ensures:    returns true iff c is a valid XML plist tag name character.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_tag_name_char(char c) {
    return ((c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '_' || c == '-' || c == ':');
}

/*
 * Contract: xml_skip_ws
 *   requires:   c != NULL, c->p != NULL.
 *   ensures:    advances c->pos past contiguous XML whitespace.
 *   terminates: O(c->len - c->pos).
 *   effects:    mutates c->pos.
 */
static void xml_skip_ws(xml_cursor_t *c) {
    while (c->pos < c->len && is_ws(c->p[c->pos])) {
        c->pos++;
    }
}

/*
 * Contract: xml_starts_with
 *   requires:   c != NULL, c->p != NULL, lit != NULL.
 *   ensures:    returns true iff c->p[c->pos..] begins with lit within c->len.
 *   terminates: O(strlen(lit)).
 *   effects:    none (pure).
 */
static bool xml_starts_with(const xml_cursor_t *c, const char *lit) {
    size_t n = strlen(lit);
    return (n <= c->len - c->pos) && (memcmp(c->p + c->pos, lit, n) == 0);
}

/*
 * Contract: xml_skip_ignored
 *   requires:   c != NULL, c->p != NULL.
 *   ensures:    skips whitespace, comments, PIs, and simple DOCTYPEs while rejecting
 *               internal DTD subsets, NUL/control bytes, and invalid UTF-8 sequences.
 *   terminates: O(c->len - c->pos).
 *   effects:    mutates c->pos.
 */
static int xml_skip_ignored(xml_cursor_t *c) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    for (;;) {
        xml_skip_ws(c);
        if (c->pos < c->len && is_illegal_xml_ctrl(c->p[c->pos])) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (xml_starts_with(c, "<!--")) {
            c->pos += 4u;
            bool found = false;
            while (c->pos + 3u <= c->len) {
                if (memcmp(c->p + c->pos, "-->", 3u) == 0) {
                    c->pos += 3u;
                    found = true;
                    break;
                }
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen == 1u && is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                c->pos += slen;
            }
            if (!found) return KIRA_PLIST_ERR_TRUNCATED;
        } else if (xml_starts_with(c, "<?")) {
            c->pos += 2u;
            bool found = false;
            while (c->pos + 2u <= c->len) {
                if (memcmp(c->p + c->pos, "?>", 2u) == 0) {
                    c->pos += 2u;
                    found = true;
                    break;
                }
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen == 1u && is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                c->pos += slen;
            }
            if (!found) return KIRA_PLIST_ERR_TRUNCATED;
        } else if (xml_starts_with(c, "<!DOCTYPE")) {
            c->pos += 9u;
            if (c->pos >= c->len || !is_ws(c->p[c->pos])) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            bool found = false;
            char quote = '\0';
            while (c->pos < c->len) {
                size_t slen = 0u;
                int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                            c->len - c->pos, &slen);
                if (rc != KIRA_PLIST_OK) return rc;
                if (slen > 1u) {
                    c->pos += slen;
                    continue;
                }
                char ch = c->p[c->pos++];
                if (is_illegal_xml_ctrl(ch)) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                if (quote != '\0') {
                    if (ch == quote) {
                        quote = '\0';
                    }
                    continue;
                }
                if (ch == '"' || ch == '\'') {
                    quote = ch;
                } else if (ch == '[' || ch == '<') {
                    /* Reject internal DTD subsets / entity declarations */
                    return KIRA_PLIST_ERR_FORMAT;
                } else if (ch == '>') {
                    found = true;
                    break;
                }
            }
            if (!found || quote != '\0') return KIRA_PLIST_ERR_TRUNCATED;
        } else {
            return KIRA_PLIST_OK;
        }
    }
}

/*
 * Contract: xml_read_tag
 *   requires:   c != NULL, c->p != NULL, name != NULL, cap >= 2,
 *               is_close != NULL, is_self_close != NULL.
 *   ensures:    parses next opening, closing, or self-closing XML tag into name,
 *               validating UTF-8 and rejecting illegal control/NUL bytes.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes name, *is_close, *is_self_close.
 */
static int xml_read_tag(xml_cursor_t *c, char *name, size_t cap,
                        bool *is_close, bool *is_self_close) {
    if (c == NULL || c->p == NULL || name == NULL || cap < 2u ||
        is_close == NULL || is_self_close == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    int rc = xml_skip_ignored(c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c->pos >= c->len) return KIRA_PLIST_ERR_TRUNCATED;
    if (c->p[c->pos] != '<') return KIRA_PLIST_ERR_FORMAT;
    c->pos++;

    *is_close = false;
    *is_self_close = false;
    if (c->pos < c->len && c->p[c->pos] == '/') {
        *is_close = true;
        c->pos++;
    }

    size_t n = 0;
    while (c->pos < c->len) {
        char ch = c->p[c->pos];
        if (is_ws(ch) || ch == '>' || ch == '/') break;
        if (!is_tag_name_char(ch)) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (n + 1u >= cap) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        name[n++] = ch;
        c->pos++;
    }
    name[n] = '\0';
    if (n == 0u) return KIRA_PLIST_ERR_FORMAT;

    if (*is_close) {
        xml_skip_ws(c);
        if (c->pos >= c->len) return KIRA_PLIST_ERR_TRUNCATED;
        if (c->p[c->pos] != '>') return KIRA_PLIST_ERR_FORMAT;
        c->pos++;
        return KIRA_PLIST_OK;
    }

    /* Parse optional attributes until '>' or '/>' */
    char quote = '\0';
    while (c->pos < c->len) {
        size_t slen = 0u;
        rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                c->len - c->pos, &slen);
        if (rc != KIRA_PLIST_OK) return rc;
        if (slen > 1u) {
            c->pos += slen;
            continue;
        }
        char ch = c->p[c->pos];
        if (is_illegal_xml_ctrl(ch) || ch == '<') {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (quote != '\0') {
            if (ch == quote) {
                quote = '\0';
            }
            c->pos++;
            continue;
        }
        if (ch == '"' || ch == '\'') {
            quote = ch;
            c->pos++;
            continue;
        }
        if (ch == '/') {
            if (c->pos + 1u >= c->len) {
                return KIRA_PLIST_ERR_TRUNCATED;
            }
            if (c->p[c->pos + 1u] != '>') {
                return KIRA_PLIST_ERR_FORMAT;
            }
            *is_self_close = true;
            c->pos += 2u;
            return KIRA_PLIST_OK;
        }
        if (ch == '>') {
            c->pos++;
            return KIRA_PLIST_OK;
        }
        c->pos++;
    }
    return KIRA_PLIST_ERR_TRUNCATED;
}

/*
 * Contract: xml_read_text_until_close_impl
 *   requires:   c != NULL, c->p != NULL, tag_name != NULL.
 *   ensures:    decodes XML text content (5 standard named entities only) until </tag_name>,
 *               validating UTF-8 and rejecting NUL/control bytes and unknown entities;
 *               copies valid UTF-8 into dst without mid-codepoint truncation.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes dst if dst != NULL.
 */
static int xml_read_text_until_close_impl(xml_cursor_t *c, const char *tag_name,
                                          char *dst, size_t dst_cap, bool reject_trunc) {
    if (c == NULL || c->p == NULL || tag_name == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t out_i = 0;
    bool truncated = false;
    while (c->pos < c->len && c->p[c->pos] != '<') {
        size_t slen = 0u;
        int rc = utf8_validate_step((const uint8_t *)(c->p + c->pos),
                                    c->len - c->pos, &slen);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (slen > 1u) {
            if (dst != NULL && dst_cap > 0u) {
                if (!truncated && out_i + slen < dst_cap) {
                    memcpy(dst + out_i, c->p + c->pos, slen);
                    out_i += slen;
                } else if (reject_trunc) {
                    return KIRA_PLIST_ERR_OVERFLOW;
                } else {
                    truncated = true;
                }
            }
            c->pos += slen;
            continue;
        }
        char ch = c->p[c->pos++];
        if (is_illegal_xml_ctrl(ch)) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (ch == '&') {
            if (4u <= c->len - c->pos && memcmp(c->p + c->pos, "amp;", 4u) == 0) {
                ch = '&'; c->pos += 4u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "lt;", 3u) == 0) {
                ch = '<'; c->pos += 3u;
            } else if (3u <= c->len - c->pos && memcmp(c->p + c->pos, "gt;", 3u) == 0) {
                ch = '>'; c->pos += 3u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "quot;", 5u) == 0) {
                ch = '"'; c->pos += 5u;
            } else if (5u <= c->len - c->pos && memcmp(c->p + c->pos, "apos;", 5u) == 0) {
                ch = '\''; c->pos += 5u;
            } else {
                /* Reject unknown/numeric XML entity references (prevents entity smuggling) */
                return KIRA_PLIST_ERR_FORMAT;
            }
        }
        if (dst != NULL && dst_cap > 0u) {
            if (!truncated && out_i + 1u < dst_cap) {
                dst[out_i++] = ch;
            } else if (reject_trunc) {
                return KIRA_PLIST_ERR_OVERFLOW;
            } else {
                truncated = true;
            }
        }
    }
    if (dst != NULL && dst_cap > 0u) {
        dst[out_i] = '\0';
    }

    char close_name[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, close_name, sizeof(close_name), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(close_name, tag_name) != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    return KIRA_PLIST_OK;
}

/*
 * Contract: xml_read_text_until_close
 *   requires:   c != NULL, c->p != NULL, tag_name != NULL.
 *   ensures:    reads XML text until </tag_name>, allowing safe truncation into dst.
 *   terminates: O(c->len - c->pos).
 *   effects:    advances c->pos; writes dst if dst != NULL.
 */
static int xml_read_text_until_close(xml_cursor_t *c, const char *tag_name,
                                     char *dst, size_t dst_cap) {
    return xml_read_text_until_close_impl(c, tag_name, dst, dst_cap, false);
}

static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str);

static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str);

/*
 * Contract: xml_parse_dict
 *   requires:   c != NULL, c->p != NULL, depth >= 1.
 *   ensures:    parses XML <dict>...</dict> up to KIRA_PLIST_MAX_DEPTH;
 *               if top_out != NULL, stores recognized Info.plist keys and increments entry_count.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *top_out, key_buf, val_buf if non-NULL.
 */
static int xml_parse_dict(xml_cursor_t *c, uint32_t depth, kira_plist_info_t *top_out,
                          char *key_buf, size_t key_cap, char *val_buf, size_t val_cap) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];

    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) return rc;
        if (is_close) {
            return (strcmp(tag, "dict") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "key") != 0 || is_self) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;

        rc = xml_read_text_until_close(c, "key",
                                       (top_out != NULL) ? key_buf : NULL,
                                       (top_out != NULL) ? key_cap : 0u);
        if (rc != KIRA_PLIST_OK) return rc;

        bool got_str = false;
        if (top_out != NULL && val_buf != NULL && val_cap > 0u) {
            val_buf[0] = '\0';
        }
        rc = xml_parse_value(c, depth + 1u,
                             (top_out != NULL) ? val_buf : NULL,
                             (top_out != NULL) ? val_cap : 0u,
                             &got_str);
        if (rc != KIRA_PLIST_OK) return rc;

        if (top_out != NULL) {
            if (got_str && key_buf != NULL && val_buf != NULL) {
                plist_store_kv(top_out, key_buf, val_buf);
            }
            if (top_out->entry_count == UINT32_MAX) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            top_out->entry_count++;
        }
    }
}

/*
 * Contract: xml_parse_array
 *   requires:   c != NULL, c->p != NULL, depth >= 1.
 *   ensures:    validates XML <array>...</array> recursively up to KIRA_PLIST_MAX_DEPTH.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos and c->node_count.
 */
static int xml_parse_array(xml_cursor_t *c, uint32_t depth) {
    if (c == NULL || c->p == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];
    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) return rc;
        if (is_close) {
            return (strcmp(tag, "array") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        bool got_str = false;
        rc = xml_parse_value_from_tag(c, depth + 1u, tag, is_self, NULL, 0u, &got_str);
        if (rc != KIRA_PLIST_OK) return rc;
    }
}

/*
 * Contract: xml_parse_value_from_tag
 *   requires:   c != NULL, tag != NULL, got_str != NULL.
 *   ensures:    validates plist value element matching tag; sets *got_str = true and
 *               captures string into str_out when tag is "string".
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; writes str_out and *got_str.
 */
static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str) {
    if (c == NULL || tag == NULL || got_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    c->node_count++;

    *got_str = false;

    if (strcmp(tag, "string") == 0) {
        if (is_self) {
            if (str_out != NULL && str_cap > 0u) str_out[0] = '\0';
            *got_str = true;
            return KIRA_PLIST_OK;
        }
        int rc = xml_read_text_until_close(c, "string", str_out, str_cap);
        if (rc == KIRA_PLIST_OK) *got_str = true;
        return rc;
    }
    if (strcmp(tag, "true") == 0 || strcmp(tag, "false") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_read_text_until_close(c, tag, NULL, 0u);
    }
    if (strcmp(tag, "integer") == 0 || strcmp(tag, "real") == 0 ||
        strcmp(tag, "data") == 0 || strcmp(tag, "date") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_read_text_until_close(c, tag, NULL, 0u);
    }
    if (strcmp(tag, "dict") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_parse_dict(c, depth, NULL, NULL, 0u, NULL, 0u);
    }
    if (strcmp(tag, "array") == 0) {
        if (is_self) return KIRA_PLIST_OK;
        return xml_parse_array(c, depth);
    }
    return KIRA_PLIST_ERR_FORMAT;
}

/*
 * Contract: xml_parse_value
 *   requires:   c != NULL, got_str != NULL.
 *   ensures:    reads next opening/self-closing value tag and delegates to xml_parse_value_from_tag.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; writes str_out and *got_str.
 */
static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str) {
    if (c == NULL || got_str == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    char tag[32];
    bool is_close = false, is_self = false;
    int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close) return KIRA_PLIST_ERR_FORMAT;
    return xml_parse_value_from_tag(c, depth, tag, is_self, str_out, str_cap, got_str);
}

/*
 * Contract: xml_parse_entitlement_str_array
 *   requires:   c != NULL, items != NULL, count_out != NULL.
 *   ensures:    parses XML <array> containing <= max_items <string> elements without truncation.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and max_items.
 *   effects:    advances c->pos, c->node_count; writes items and *count_out.
 */
static int xml_parse_entitlement_str_array(xml_cursor_t *c, uint32_t depth,
                                           char items[][KIRA_PLIST_ENT_GROUP_LEN],
                                           uint32_t max_items, uint32_t *count_out) {
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c == NULL || items == NULL || count_out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    char tag[32];
    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (is_close) {
            return (strcmp(tag, "array") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "string") != 0) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;
        if (*count_out >= max_items) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        uint32_t idx = *count_out;
        if (is_self) {
            items[idx][0] = '\0';
        } else {
            rc = xml_read_text_until_close_impl(c, "string", items[idx],
                                                KIRA_PLIST_ENT_GROUP_LEN, true);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
        }
        (*count_out)++;
    }
}

/*
 * Contract: xml_parse_entitlement_dict
 *   requires:   c != NULL, out != NULL, key_buf != NULL, key_cap > 0.
 *   ensures:    parses XML entitlements <dict>, rejecting duplicate known keys and type mismatches.
 *   terminates: bounded by c->len - c->pos, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    advances c->pos, c->node_count; mutates *out and key_buf.
 */
static int xml_parse_entitlement_dict(xml_cursor_t *c, uint32_t depth,
                                      kira_plist_entitlements_t *out,
                                      char *key_buf, size_t key_cap) {
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c == NULL || out == NULL || key_buf == NULL || key_cap == 0u) {
        return KIRA_PLIST_ERR_INVAL;
    }
    char tag[32];
    uint32_t seen_mask = 0u;

    for (;;) {
        bool is_close = false, is_self = false;
        int rc = xml_read_tag(c, tag, sizeof(tag), &is_close, &is_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (is_close) {
            return (strcmp(tag, "dict") == 0) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_FORMAT;
        }
        if (strcmp(tag, "key") != 0 || is_self) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        c->node_count++;

        rc = xml_read_text_until_close(c, "key", key_buf, key_cap);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }

        ent_key_kind_t kind = ent_classify_key(key_buf);
        if (kind != ENT_KEY_UNKNOWN) {
            uint32_t kbit = 1u << (unsigned)kind;
            if ((seen_mask & kbit) != 0u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            seen_mask |= kbit;
        }
        if (kind == ENT_KEY_UNKNOWN) {
            bool got_str = false;
            rc = xml_parse_value(c, depth + 1u, NULL, 0u, &got_str);
            if (rc != KIRA_PLIST_OK) {
                return rc;
            }
            if (out->entry_count == UINT32_MAX) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            out->entry_count++;
            continue;
        }

        if (depth + 1u > KIRA_PLIST_MAX_DEPTH) {
            return KIRA_PLIST_ERR_DEPTH;
        }
        if (c->node_count >= KIRA_PLIST_MAX_OBJS) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }

        bool val_close = false, val_self = false;
        rc = xml_read_tag(c, tag, sizeof(tag), &val_close, &val_self);
        if (rc != KIRA_PLIST_OK) {
            return rc;
        }
        if (val_close) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        c->node_count++;

        if (ent_key_is_bool(kind)) {
            bool bval = false;
            if (strcmp(tag, "true") == 0) {
                bval = true;
            } else if (strcmp(tag, "false") == 0) {
                bval = false;
            } else {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (!val_self) {
                if (c->pos < c->len && c->p[c->pos] != '<') {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                rc = xml_read_text_until_close(c, tag, NULL, 0u);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
            ent_store_bool(out, kind, bval);
        } else if (kind == ENT_KEY_STR_DEFAULT_DP) {
            if (strcmp(tag, "string") != 0) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            if (val_self) {
                out->default_data_protection[0] = '\0';
            } else {
                rc = xml_read_text_until_close_impl(c, "string",
                                                    out->default_data_protection,
                                                    sizeof(out->default_data_protection),
                                                    true);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
        } else if (kind == ENT_KEY_ARR_APP_GROUPS || kind == ENT_KEY_ARR_KEYCHAIN_GROUPS) {
            if (strcmp(tag, "array") != 0) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            char (*target_arr)[KIRA_PLIST_ENT_GROUP_LEN] =
                (kind == ENT_KEY_ARR_APP_GROUPS) ? out->app_groups : out->keychain_groups;
            uint32_t *target_cnt =
                (kind == ENT_KEY_ARR_APP_GROUPS) ? &out->app_group_count : &out->keychain_group_count;
            memset(target_arr, 0, (size_t)KIRA_PLIST_MAX_ENT_GROUPS * KIRA_PLIST_ENT_GROUP_LEN);
            *target_cnt = 0u;
            if (!val_self) {
                rc = xml_parse_entitlement_str_array(c, depth + 1u, target_arr,
                                                     KIRA_PLIST_MAX_ENT_GROUPS, target_cnt);
                if (rc != KIRA_PLIST_OK) {
                    return rc;
                }
            }
        }

        if (out->entry_count == UINT32_MAX) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        out->entry_count++;
    }
}

/*
 * Contract: parse_xml_plist
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses XML Info.plist, using a 2 MiB MADV_HUGEPAGE scratch arena when
 *               len >= KIRA_HUGEPAGE_SIZE, and populates *out with is_binary = false.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE arena.
 */
static int parse_xml_plist(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    xml_cursor_t c = { (const char *)buf, len, 0u, 0u };
    char tag[32];
    bool is_close = false, is_self = false;

    int rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || strcmp(tag, "dict") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (!is_self) {
        char small_key[KIRA_PLIST_MAX_STR];
        char small_val[KIRA_PLIST_MAX_STR];
        char *key_buf = small_key;
        char *val_buf = small_val;
        kira_huge_buf_t arena = { NULL, 0u, false };
        if (len >= KIRA_HUGEPAGE_SIZE) {
            if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena) || arena.ptr == NULL) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            key_buf = (char *)arena.ptr;
            val_buf = (char *)arena.ptr + KIRA_PLIST_MAX_STR;
        }
        rc = xml_parse_dict(&c, 1u, out, key_buf, KIRA_PLIST_MAX_STR,
                            val_buf, KIRA_PLIST_MAX_STR);
        if (arena.ptr != NULL) {
            kira_huge_free(&arena);
        }
        if (rc != KIRA_PLIST_OK) return rc;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_skip_ignored(&c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c.pos != c.len) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    out->is_binary = false;
    return KIRA_PLIST_OK;
}

/*
 * Contract: parse_xml_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    parses XML entitlements, using a 2 MiB MADV_HUGEPAGE scratch arena when
 *               len >= KIRA_HUGEPAGE_SIZE, and populates *out with is_binary = false.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    mutates *out; may allocate/free 2 MiB MADV_HUGEPAGE arena.
 */
static int parse_xml_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    xml_cursor_t c = { (const char *)buf, len, 0u, 0u };
    char tag[32];
    bool is_close = false, is_self = false;

    int rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (is_close || strcmp(tag, "dict") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }
    if (!is_self) {
        char small_key[KIRA_PLIST_MAX_STR];
        char *key_buf = small_key;
        kira_huge_buf_t arena = { NULL, 0u, false };
        if (len >= KIRA_HUGEPAGE_SIZE) {
            if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena) || arena.ptr == NULL) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            key_buf = (char *)arena.ptr;
        }
        rc = xml_parse_entitlement_dict(&c, 1u, out, key_buf, KIRA_PLIST_MAX_STR);
        if (arena.ptr != NULL) {
            kira_huge_free(&arena);
        }
        if (rc != KIRA_PLIST_OK) return rc;
    }

    rc = xml_read_tag(&c, tag, sizeof(tag), &is_close, &is_self);
    if (rc != KIRA_PLIST_OK) return rc;
    if (!is_close || is_self || strcmp(tag, "plist") != 0) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    rc = xml_skip_ignored(&c);
    if (rc != KIRA_PLIST_OK) return rc;
    if (c.pos != c.len) {
        return KIRA_PLIST_ERR_FORMAT;
    }

    out->is_binary = false;
    return KIRA_PLIST_OK;
}

/* ---------------- Public API ---------------- */

/*
 * Contract: kira_plist_parse_buf
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               Info.plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_buf(const uint8_t *buf, size_t len, kira_plist_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (len == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc;
    if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
        rc = parse_bplist(buf, len, out);
    } else {
        rc = parse_xml_plist(buf, len, out);
    }
    if (rc != KIRA_PLIST_OK) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}

/*
 * Contract: kira_plist_parse_entitlements
 *   requires:   buf != NULL, out != NULL, 0 < len <= KIRA_PLIST_MAX_BYTES.
 *   ensures:    returns KIRA_PLIST_OK and populates *out on valid XML or bplist00
 *               entitlements plist; otherwise zero-initializes *out and returns < 0.
 *   terminates: bounded by len, KIRA_PLIST_MAX_OBJS, and KIRA_PLIST_MAX_DEPTH.
 *   effects:    writes *out; may allocate/free a 2 MiB MADV_HUGEPAGE arena.
 */
int kira_plist_parse_entitlements(const uint8_t *buf, size_t len,
                                  kira_plist_entitlements_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (len == 0u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (len > KIRA_PLIST_MAX_BYTES) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    int rc;
    if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
        rc = parse_bplist_entitlements(buf, len, out);
    } else {
        rc = parse_xml_entitlements(buf, len, out);
    }
    if (rc != KIRA_PLIST_OK) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}

/* ---------------- Selftest Helpers ---------------- */

/*
 * Contract: selftest_put_be64
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    writes v in big-endian byte order to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void selftest_put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
}

/*
 * Contract: selftest_put_be32
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    writes v in big-endian byte order to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void selftest_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >>  8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/*
 * Contract: kira_plist_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all XML, bplist00, >4 MiB hugepage arena, cycle, overflow,
 *               depth, and UTF-8/UTF-16BE NUL-byte hardening checks pass; < 0 otherwise.
 *   terminates: O(test_cases), bounded.
 *   effects:    allocates/frees temporary 2 MiB MADV_HUGEPAGE test arenas.
 */
int kira_plist_selftest(void) {
    static const char xml_sample[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.demo</string>"
        "<key>CFBundleExecutable</key><string>KiraDemo</string>"
        "<key>CFBundleShortVersionString</key><string>1.2.3</string>"
        "<key>LSMinimumSystemVersion</key><string>14.0</string>"
        "</dict></plist>";

    kira_plist_info_t info;
    if (kira_plist_parse_buf(NULL, 10u, &info) != KIRA_PLIST_ERR_INVAL ||
        kira_plist_parse_buf((const uint8_t *)xml_sample, sizeof(xml_sample) - 1u, NULL) != KIRA_PLIST_ERR_INVAL) {
        return -10;
    }
    if (kira_plist_parse_buf((const uint8_t *)xml_sample, sizeof(xml_sample) - 1u, &info) != KIRA_PLIST_OK) {
        return -1;
    }
    if (info.is_binary || info.entry_count != 4u ||
        strcmp(info.bundle_id, "org.kiraos.demo") != 0 ||
        strcmp(info.executable, "KiraDemo") != 0 ||
        strcmp(info.short_version, "1.2.3") != 0 ||
        strcmp(info.min_os_version, "14.0") != 0) {
        return -2;
    }

    /* Malformed XML tags, internal DTD subset, and trailing junk must fail closed */
    static const char xml_bad_tag[] =
        "<plist><dict <key>CFBundleIdentifier</key><string>x</string></dict></plist>";
    static const char xml_bad_close[] =
        "<plist><dict></dict/></plist>";
    static const char xml_bad_dtd[] =
        "<!DOCTYPE plist [<!ENTITY xxe \"a\">]><plist><dict/></plist>";
    static const char xml_bad_trail[] =
        "<plist><dict/></plist><extra/>";
    if (kira_plist_parse_buf((const uint8_t *)xml_bad_tag, sizeof(xml_bad_tag) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_close, sizeof(xml_bad_close) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_dtd, sizeof(xml_bad_dtd) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf((const uint8_t *)xml_bad_trail, sizeof(xml_bad_trail) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -6;
    }

    /* UTF-8 NUL-byte, overlong UTF-8, surrogate, and truncated UTF-8 checks in XML */
    static const uint8_t xml_raw_nul[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>a\x00" "b</string></dict></plist>";
    static const uint8_t xml_overlong_nul[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>a\xC0\x80" "b</string></dict></plist>";
    static const uint8_t xml_utf8_surrogate[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>\xED\xA0\x80</string></dict></plist>";
    static const uint8_t xml_utf8_trunc[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>\xE2\x82</string></dict></plist>";
    if (kira_plist_parse_buf(xml_raw_nul, sizeof(xml_raw_nul) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_overlong_nul, sizeof(xml_overlong_nul) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_utf8_surrogate, sizeof(xml_utf8_surrogate) - 1u, &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(xml_utf8_trunc, sizeof(xml_utf8_trunc) - 1u, &info) != KIRA_PLIST_ERR_FORMAT) {
        return -18;
    }

    /* Minimal valid bplist00: 1 dict with 1 key "CFBundleIdentifier" -> "org.kiraos.bin" */
    static const uint8_t bplist_sample[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,                                           /* obj 0 @ 8: dict(1) */
        0x5F, 0x10, 0x12,                                           /* obj 1 @ 11: ascii(18) */
        'C','F','B','u','n','d','l','e','I','d','e','n','t','i','f','i','e','r',
        0x5E, 'o','r','g','.','k','i','r','a','o','s','.','b','i','n', /* obj 2 @ 32: ascii(14) */
        0x08, 0x0B, 0x20,                                           /* offset table @ 47 */
        /* 32-byte trailer */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,47
    };
    if (kira_plist_parse_buf(bplist_sample, sizeof(bplist_sample), &info) != KIRA_PLIST_OK) {
        return -3;
    }
    if (!info.is_binary || info.entry_count != 1u ||
        strcmp(info.bundle_id, "org.kiraos.bin") != 0) {
        return -4;
    }

    /* Truncated bplist must fail */
    if (kira_plist_parse_buf(bplist_sample, 20u, &info) == KIRA_PLIST_OK) {
        return -5;
    }

    /* Binary plist with offset_table_offset == 8 (zero object body) must fail */
    static const uint8_t bplist_zero_body[] = {
        'b','p','l','i','s','t','0','0',
        0x08,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,8
    };
    if (kira_plist_parse_buf(bplist_zero_body, sizeof(bplist_zero_body), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -7;
    }

    /* Cyclic 2-node object reference in bplist00 (dict -> array -> dict) must fail with DEPTH */
    static const uint8_t bplist_cycle2[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02, /* obj 0 @ 8: dict(1) key=1, val=2 */
        0x51, 'k',        /* obj 1 @ 11: "k" */
        0xA1, 0x00,       /* obj 2 @ 13: array(1) -> obj 0 */
        0x08, 0x0B, 0x0D, /* offset table @ 15 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,15
    };
    if (kira_plist_parse_buf(bplist_cycle2, sizeof(bplist_cycle2), &info) != KIRA_PLIST_ERR_DEPTH) {
        return -19;
    }

    /* Binary plist with negative 64-bit count (0x13 0x80...) must fail with OVERFLOW */
    static const uint8_t bplist_neg_cnt[] = {
        'b','p','l','i','s','t','0','0',
        0xDF, 0x13, 0x80,0,0,0,0,0,0,1,
        0x08,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,18
    };
    if (kira_plist_parse_buf(bplist_neg_cnt, sizeof(bplist_neg_cnt), &info) != KIRA_PLIST_ERR_OVERFLOW) {
        return -20;
    }

    /* Binary plist UTF-8 NUL/overlong in 0x50 and unpaired surrogate in 0x60 must fail */
    static const uint8_t bplist_overlong_nul[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x51, 'k',
        0x53, 'a', 0xC0, 0x80,
        0x08, 0x0B, 0x0D,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,17
    };
    static const uint8_t bplist_lone_surr[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x51, 'k',
        0x61, 0xD8, 0x3D,
        0x08, 0x0B, 0x0D,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,16
    };
    if (kira_plist_parse_buf(bplist_overlong_nul, sizeof(bplist_overlong_nul), &info) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_buf(bplist_lone_surr, sizeof(bplist_lone_surr), &info) != KIRA_PLIST_ERR_FORMAT) {
        return -21;
    }

    /* Valid UTF-16BE surrogate pair in bplist00 (U+1F600) */
    static const uint8_t bplist_utf16_ok[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x01, 0x02,
        0x5F, 0x10, 0x12,
        'C','F','B','u','n','d','l','e','I','d','e','n','t','i','f','i','e','r',
        0x62, 0xD8, 0x3D, 0xDE, 0x00,
        0x08, 0x0B, 0x20,
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,3,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,37
    };
    if (kira_plist_parse_buf(bplist_utf16_ok, sizeof(bplist_utf16_ok), &info) != KIRA_PLIST_OK ||
        strcmp(info.bundle_id, "\xF0\x9F\x98\x80") != 0) {
        return -22;
    }

    /* XML entitlements round-trip */
    static const char xml_ent_ok[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>"
        "<key>com.apple.security.app-sandbox</key><true/>"
        "<key>com.apple.security.network.client</key><true/>"
        "<key>com.apple.security.network.server</key><false/>"
        "<key>com.apple.security.device.camera</key><true/>"
        "<key>com.apple.security.device.microphone</key><false/>"
        "<key>com.apple.security.files.user-selected.read-only</key><true/>"
        "<key>com.apple.developer.default-data-protection</key>"
        "<string>NSFileProtectionComplete</string>"
        "<key>com.apple.security.application-groups</key>"
        "<array><string>TEAM123.group.kira.a</string>"
        "<string>TEAM123.group.kira.b</string></array>"
        "<key>keychain-access-groups</key>"
        "<array><string>TEAM123.org.kiraos.demo</string></array>"
        "<key>get-task-allow</key><false/>"
        "</dict></plist>";

    kira_plist_entitlements_t ent;
    if (kira_plist_parse_entitlements(NULL, 10u, &ent) != KIRA_PLIST_ERR_INVAL ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_ok, sizeof(xml_ent_ok) - 1u, NULL) != KIRA_PLIST_ERR_INVAL) {
        return -11;
    }
    if (kira_plist_parse_entitlements((const uint8_t *)xml_ent_ok, sizeof(xml_ent_ok) - 1u, &ent) != KIRA_PLIST_OK) {
        return -12;
    }
    if (ent.is_binary || ent.entry_count != 10u ||
        !ent.app_sandbox_present || !ent.app_sandbox ||
        !ent.net_client || ent.net_server ||
        !ent.device_camera || ent.device_microphone || !ent.files_user_ro ||
        strcmp(ent.default_data_protection, "NSFileProtectionComplete") != 0 ||
        ent.app_group_count != 2u ||
        strcmp(ent.app_groups[0], "TEAM123.group.kira.a") != 0 ||
        strcmp(ent.app_groups[1], "TEAM123.group.kira.b") != 0 ||
        ent.keychain_group_count != 1u ||
        strcmp(ent.keychain_groups[0], "TEAM123.org.kiraos.demo") != 0) {
        return -13;
    }

    /* Malformed XML entitlement types and overflow must fail closed */
    static const char xml_ent_bad_arr[] =
        "<plist><dict><key>com.apple.security.application-groups</key>"
        "<array><integer>1</integer></array></dict></plist>";
    static const char xml_ent_bad_bool[] =
        "<plist><dict><key>com.apple.security.app-sandbox</key>"
        "<string>true</string></dict></plist>";
    static const char xml_ent_ovf_arr[] =
        "<plist><dict><key>com.apple.security.application-groups</key><array>"
        "<string>g1</string><string>g2</string><string>g3</string><string>g4</string>"
        "<string>g5</string><string>g6</string><string>g7</string><string>g8</string>"
        "<string>g9</string></array></dict></plist>";
    if (kira_plist_parse_entitlements((const uint8_t *)xml_ent_bad_arr, sizeof(xml_ent_bad_arr) - 1u, &ent) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_bad_bool, sizeof(xml_ent_bad_bool) - 1u, &ent) != KIRA_PLIST_ERR_FORMAT ||
        kira_plist_parse_entitlements((const uint8_t *)xml_ent_ovf_arr, sizeof(xml_ent_ovf_arr) - 1u, &ent) != KIRA_PLIST_ERR_OVERFLOW) {
        return -14;
    }

    /* Binary plist (bplist00) entitlements round-trip */
    static const uint8_t bplist_ent_ok[] = {
        0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xD9, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0B, 0x0E, 0x0B, 0x0E, 0x0B, 0x0F, 0x5F, 0x10, 0x2B, 0x63, 0x6F,
        0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x64, 0x65, 0x76, 0x65, 0x6C, 0x6F, 0x70, 0x65,
        0x72, 0x2E, 0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x2D, 0x64, 0x61, 0x74, 0x61, 0x2D, 0x70,
        0x72, 0x6F, 0x74, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x5F, 0x10, 0x1E, 0x63, 0x6F, 0x6D, 0x2E,
        0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x61,
        0x70, 0x70, 0x2D, 0x73, 0x61, 0x6E, 0x64, 0x62, 0x6F, 0x78, 0x5F, 0x10, 0x25, 0x63, 0x6F, 0x6D,
        0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E,
        0x61, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x67, 0x72, 0x6F, 0x75,
        0x70, 0x73, 0x5F, 0x10, 0x20, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73,
        0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x64, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2E, 0x63,
        0x61, 0x6D, 0x65, 0x72, 0x61, 0x5F, 0x10, 0x24, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C,
        0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x64, 0x65, 0x76, 0x69, 0x63,
        0x65, 0x2E, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x70, 0x68, 0x6F, 0x6E, 0x65, 0x5F, 0x10, 0x30, 0x63,
        0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74,
        0x79, 0x2E, 0x66, 0x69, 0x6C, 0x65, 0x73, 0x2E, 0x75, 0x73, 0x65, 0x72, 0x2D, 0x73, 0x65, 0x6C,
        0x65, 0x63, 0x74, 0x65, 0x64, 0x2E, 0x72, 0x65, 0x61, 0x64, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x5F,
        0x10, 0x21, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75,
        0x72, 0x69, 0x74, 0x79, 0x2E, 0x6E, 0x65, 0x74, 0x77, 0x6F, 0x72, 0x6B, 0x2E, 0x63, 0x6C, 0x69,
        0x65, 0x6E, 0x74, 0x5F, 0x10, 0x21, 0x63, 0x6F, 0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E,
        0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2E, 0x6E, 0x65, 0x74, 0x77, 0x6F, 0x72, 0x6B,
        0x2E, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x5F, 0x10, 0x16, 0x6B, 0x65, 0x79, 0x63, 0x68, 0x61,
        0x69, 0x6E, 0x2D, 0x61, 0x63, 0x63, 0x65, 0x73, 0x73, 0x2D, 0x67, 0x72, 0x6F, 0x75, 0x70, 0x73,
        0x5F, 0x10, 0x34, 0x4E, 0x53, 0x46, 0x69, 0x6C, 0x65, 0x50, 0x72, 0x6F, 0x74, 0x65, 0x63, 0x74,
        0x69, 0x6F, 0x6E, 0x43, 0x6F, 0x6D, 0x70, 0x6C, 0x65, 0x74, 0x65, 0x55, 0x6E, 0x74, 0x69, 0x6C,
        0x46, 0x69, 0x72, 0x73, 0x74, 0x55, 0x73, 0x65, 0x72, 0x41, 0x75, 0x74, 0x68, 0x65, 0x6E, 0x74,
        0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x09, 0xA1, 0x0D, 0x5F, 0x10, 0x11, 0x54, 0x45, 0x41,
        0x4D, 0x31, 0x32, 0x33, 0x2E, 0x67, 0x72, 0x6F, 0x75, 0x70, 0x2E, 0x62, 0x69, 0x6E, 0x08, 0xA1,
        0x10, 0x5E, 0x54, 0x45, 0x41, 0x4D, 0x31, 0x32, 0x33, 0x2E, 0x6B, 0x63, 0x2E, 0x62, 0x69, 0x6E,
        0x00, 0x08, 0x00, 0x1B, 0x00, 0x49, 0x00, 0x6A, 0x00, 0x92, 0x00, 0xB5, 0x00, 0xDC, 0x01, 0x0F,
        0x01, 0x33, 0x01, 0x57, 0x01, 0x70, 0x01, 0xA7, 0x01, 0xA8, 0x01, 0xAA, 0x01, 0xBE, 0x01, 0xBF,
        0x01, 0xC1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0xD0
    };
    if (kira_plist_parse_entitlements(bplist_ent_ok, sizeof(bplist_ent_ok), &ent) != KIRA_PLIST_OK) {
        return -15;
    }
    if (!ent.is_binary || ent.entry_count != 9u ||
        !ent.app_sandbox_present || !ent.app_sandbox ||
        ent.net_client || !ent.net_server ||
        !ent.device_camera || ent.device_microphone || !ent.files_user_ro ||
        strcmp(ent.default_data_protection, "NSFileProtectionCompleteUntilFirstUserAuthentication") != 0 ||
        ent.app_group_count != 1u ||
        strcmp(ent.app_groups[0], "TEAM123.group.bin") != 0 ||
        ent.keychain_group_count != 1u ||
        strcmp(ent.keychain_groups[0], "TEAM123.kc.bin") != 0) {
        return -16;
    }

    /* Binary plist array with non-string element must fail closed */
    static const uint8_t bplist_ent_bad[] = {
        0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xD1, 0x01, 0x02, 0x5F, 0x10, 0x25, 0x63, 0x6F,
        0x6D, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79,
        0x2E, 0x61, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2D, 0x67, 0x72, 0x6F,
        0x75, 0x70, 0x73, 0xA1, 0x03, 0x09, 0x08, 0x0B, 0x33, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36
    };
    if (kira_plist_parse_entitlements(bplist_ent_bad, sizeof(bplist_ent_bad), &ent) != KIRA_PLIST_ERR_FORMAT) {
        return -17;
    }

    /* Large (> 4 MiB) XML Info.plist + XML Entitlements in 2 MiB MADV_HUGEPAGE arena */
    kira_huge_buf_t huge_test = { NULL, 0u, false };
    size_t big_cap = (size_t)5u * 1024u * 1024u;
    if (!kira_huge_alloc(big_cap, false, &huge_test) || huge_test.ptr == NULL) {
        return -23;
    }
    char *big_xml = (char *)huge_test.ptr;
    static const char big_hdr[] =
        "<plist><dict><key>CFBundleIdentifier</key><string>org.kiraos.huge</string>"
        "<key>Pad</key><string>";
    static const char big_ftr[] = "</string></dict></plist>";
    size_t hdr_len = sizeof(big_hdr) - 1u;
    size_t ftr_len = sizeof(big_ftr) - 1u;
    size_t pad_len = (size_t)4600u * 1024u; /* > 4 MiB total */
    memcpy(big_xml, big_hdr, hdr_len);
    memset(big_xml + hdr_len, 'A', pad_len);
    memcpy(big_xml + hdr_len + pad_len, big_ftr, ftr_len);
    if (kira_plist_parse_buf((const uint8_t *)big_xml, hdr_len + pad_len + ftr_len, &info) != KIRA_PLIST_OK ||
        info.is_binary || info.entry_count != 2u ||
        strcmp(info.bundle_id, "org.kiraos.huge") != 0) {
        kira_huge_free(&huge_test);
        return -24;
    }

    static const char ent_hdr[] =
        "<plist><dict><key>com.apple.security.app-sandbox</key><true/>"
        "<key>com.apple.security.application-groups</key><array><string>TEAM.huge</string></array>"
        "<key>Pad</key><string>";
    size_t ehdr_len = sizeof(ent_hdr) - 1u;
    memcpy(big_xml, ent_hdr, ehdr_len);
    memset(big_xml + ehdr_len, 'B', pad_len);
    memcpy(big_xml + ehdr_len + pad_len, big_ftr, ftr_len);
    if (kira_plist_parse_entitlements((const uint8_t *)big_xml, ehdr_len + pad_len + ftr_len, &ent) != KIRA_PLIST_OK ||
        ent.is_binary || !ent.app_sandbox || ent.app_group_count != 1u ||
        strcmp(ent.app_groups[0], "TEAM.huge") != 0) {
        kira_huge_free(&huge_test);
        return -25;
    }

    /* Large (> 4 MiB, 5000-object) bplist00 test exercising 2 MiB MADV_HUGEPAGE DAG arena */
    uint8_t *big_bp = (uint8_t *)huge_test.ptr;
    uint32_t n_pairs = 2500u; /* 1 dict + 2500 keys + 2500 vals = 5001 objects (> 4096) */
    uint32_t n_objs = 1u + 2u * n_pairs;
    size_t pos = 0u;
    memcpy(big_bp, "bplist00", 8u);
    pos += 8u;

    /* obj 0: dict(2500) -> 0xDF 0x11 <be16 count> followed by 2500*2 2-byte obj refs */
    uint32_t off0 = (uint32_t)pos;
    big_bp[pos++] = 0xDFu;
    big_bp[pos++] = 0x11u;
    big_bp[pos++] = (uint8_t)((n_pairs >> 8) & 0xFFu);
    big_bp[pos++] = (uint8_t)(n_pairs & 0xFFu);
    for (uint32_t i = 0u; i < n_pairs; i++) {
        uint16_t kref = (uint16_t)(1u + i);
        big_bp[pos++] = (uint8_t)(kref >> 8);
        big_bp[pos++] = (uint8_t)(kref & 0xFFu);
    }
    for (uint32_t i = 0u; i < n_pairs; i++) {
        uint16_t vref = (uint16_t)(1u + n_pairs + i);
        big_bp[pos++] = (uint8_t)(vref >> 8);
        big_bp[pos++] = (uint8_t)(vref & 0xFFu);
    }

    /* obj 1: "CFBundleIdentifier" */
    uint32_t off_k0 = (uint32_t)pos;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x10u;
    big_bp[pos++] = 18u;
    memcpy(big_bp + pos, "CFBundleIdentifier", 18u);
    pos += 18u;

    /* obj 2..2500: "k" */
    uint32_t off_k_rest = (uint32_t)pos;
    big_bp[pos++] = 0x51u;
    big_bp[pos++] = 'k';

    /* obj 2501: "org.kiraos.bigbin" */
    uint32_t off_v0 = (uint32_t)pos;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x10u;
    big_bp[pos++] = 17u;
    memcpy(big_bp + pos, "org.kiraos.bigbin", 17u);
    pos += 17u;

    /* obj 2502..5000: large 4.5 MiB string on obj 2502, "v" on rest */
    uint32_t off_v_big = (uint32_t)pos;
    uint32_t big_str_len = 4500000u;
    big_bp[pos++] = 0x5Fu;
    big_bp[pos++] = 0x12u;
    selftest_put_be32(big_bp + pos, big_str_len);
    pos += 4u;
    memset(big_bp + pos, 'Z', big_str_len);
    pos += big_str_len;

    uint32_t off_v_rest = (uint32_t)pos;
    big_bp[pos++] = 0x51u;
    big_bp[pos++] = 'v';

    /* 4-byte offset table */
    uint64_t off_tbl = (uint64_t)pos;
    selftest_put_be32(big_bp + pos, off0); pos += 4u;
    selftest_put_be32(big_bp + pos, off_k0); pos += 4u;
    for (uint32_t i = 1u; i < n_pairs; i++) {
        selftest_put_be32(big_bp + pos, off_k_rest); pos += 4u;
    }
    selftest_put_be32(big_bp + pos, off_v0); pos += 4u;
    selftest_put_be32(big_bp + pos, off_v_big); pos += 4u;
    for (uint32_t i = 2u; i < n_pairs; i++) {
        selftest_put_be32(big_bp + pos, off_v_rest); pos += 4u;
    }

    memset(big_bp + pos, 0, 32u);
    big_bp[pos + 6] = 4u;
    big_bp[pos + 7] = 2u;
    selftest_put_be64(big_bp + pos + 8, (uint64_t)n_objs);
    selftest_put_be64(big_bp + pos + 16, 0u);
    selftest_put_be64(big_bp + pos + 24, off_tbl);
    pos += 32u;

    if (kira_plist_parse_buf(big_bp, pos, &info) != KIRA_PLIST_OK ||
        !info.is_binary || info.entry_count != n_pairs ||
        strcmp(info.bundle_id, "org.kiraos.bigbin") != 0) {
        kira_huge_free(&huge_test);
        return -26;
    }
    kira_huge_free(&huge_test);

    return 0;
}
