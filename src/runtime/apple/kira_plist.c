#include "kira_plist.h"

#include <limits.h>
#include <string.h>

/*
 * Contract: kira_plist_module
 *   requires:   non-NULL bplist00/XML plist buffer and bounded len.
 *   ensures:    validates bplist00 trailer, offset-table bounds, and recursion depth.
 *   terminates: bounded by object count and max depth.
 *   effects:    writes parsed plist tree/summary only.
 */

/* ---------------- Common helpers ---------------- */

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

static bool ent_key_is_bool(ent_key_kind_t kind) {
    return (kind == ENT_KEY_BOOL_APP_SANDBOX ||
            kind == ENT_KEY_BOOL_NET_CLIENT ||
            kind == ENT_KEY_BOOL_NET_SERVER ||
            kind == ENT_KEY_BOOL_DEV_CAMERA ||
            kind == ENT_KEY_BOOL_DEV_MIC ||
            kind == ENT_KEY_BOOL_FILES_USER_RO);
}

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

static bool valid_int_width(uint8_t w) {
    return (w == 1u || w == 2u || w == 4u || w == 8u);
}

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
        if (count > 0u && memchr(buf + start, '\0', (size_t)count) != NULL) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (reject_trunc && count >= (uint64_t)dst_cap) {
            return KIRA_PLIST_ERR_OVERFLOW;
        }
        size_t copy_n = (count < (uint64_t)(dst_cap - 1u)) ? (size_t)count : (dst_cap - 1u);
        if (copy_n > 0u) {
            memcpy(dst, buf + start, copy_n);
        }
        dst[copy_n] = '\0';
        *is_str = true;
        return KIRA_PLIST_OK;
    }

    /* UTF-16BE string */
    if (count > (limit - start) / 2u) {
        return KIRA_PLIST_ERR_TRUNCATED;
    }
    if (reject_trunc && count >= (uint64_t)dst_cap) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    size_t out_i = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint16_t ch = (uint16_t)read_be_uint(buf + start + i * 2u, 2u);
        if (ch == 0u) {
            return KIRA_PLIST_ERR_FORMAT;
        }
        if (out_i + 1u < dst_cap) {
            dst[out_i++] = (ch < 0x80u) ? (char)ch : '?';
        }
    }
    dst[out_i] = '\0';
    *is_str = true;
    return KIRA_PLIST_OK;
}

static int bplist_read_str(const uint8_t *buf, const bplist_trailer_t *tr,
                           uint64_t obj_idx, char *dst, size_t dst_cap, bool *is_str) {
    return bplist_read_str_impl(buf, tr, obj_idx, dst, dst_cap, false, is_str);
}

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

#define KIRA_PLIST_MAX_VISITS 4096u

static int bplist_validate_obj(const uint8_t *buf, const bplist_trailer_t *tr,
                               uint64_t obj_idx, uint32_t depth, uint32_t *visits) {
    if (buf == NULL || tr == NULL || visits == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (*visits >= KIRA_PLIST_MAX_VISITS) {
        return KIRA_PLIST_ERR_OVERFLOW;
    }
    (*visits)++;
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
            return KIRA_PLIST_OK;
        case 0x10u: {
            if (lo > 4u) {
                return KIRA_PLIST_ERR_OVERFLOW;
            }
            uint64_t n = (uint64_t)1u << lo;
            return (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
        }
        case 0x20u: {
            if (lo != 2u && lo != 3u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            uint64_t n = (uint64_t)1u << lo;
            return (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
        }
        case 0x30u:
            if (lo != 0x03u) {
                return KIRA_PLIST_ERR_FORMAT;
            }
            return (8u <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
        case 0x40u:
        case 0x50u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            return (count <= limit - start) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
        }
        case 0x60u: {
            uint64_t count = 0, start = 0;
            rc = bplist_read_count(buf, limit, pos, lo, &count, &start);
            if (rc != KIRA_PLIST_OK) return rc;
            return (count <= (limit - start) / 2u) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
        }
        case 0x80u: {
            uint64_t n = (uint64_t)lo + 1u;
            return (n <= limit - pos) ? KIRA_PLIST_OK : KIRA_PLIST_ERR_TRUNCATED;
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
                rc = bplist_validate_obj(buf, tr, ref, depth + 1u, visits);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            return KIRA_PLIST_OK;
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
                rc = bplist_validate_obj(buf, tr, kref, depth + 1u, visits);
                if (rc != KIRA_PLIST_OK) return rc;
                rc = bplist_validate_obj(buf, tr, vref, depth + 1u, visits);
                if (rc != KIRA_PLIST_OK) return rc;
            }
            return KIRA_PLIST_OK;
        }
        default:
            return KIRA_PLIST_ERR_FORMAT;
    }
}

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

    uint32_t visits = 0u;
    int rc = bplist_validate_obj(buf, tr, tr->top_object, 1u, &visits);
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
        out->entry_count++;
    }

    out->is_binary = true;
    return KIRA_PLIST_OK;
}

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

static bool is_ws(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static bool is_illegal_xml_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20u && !is_ws(c)) || uc == 0x7Fu;
}

static bool is_tag_name_char(char c) {
    return ((c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '_' || c == '-' || c == ':');
}

static void xml_skip_ws(xml_cursor_t *c) {
    while (c->pos < c->len && is_ws(c->p[c->pos])) {
        c->pos++;
    }
}

static bool xml_starts_with(const xml_cursor_t *c, const char *lit) {
    size_t n = strlen(lit);
    return (n <= c->len - c->pos) && (memcmp(c->p + c->pos, lit, n) == 0);
}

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
                if (is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                if (memcmp(c->p + c->pos, "-->", 3u) == 0) {
                    c->pos += 3u;
                    found = true;
                    break;
                }
                c->pos++;
            }
            if (!found) return KIRA_PLIST_ERR_TRUNCATED;
        } else if (xml_starts_with(c, "<?")) {
            c->pos += 2u;
            bool found = false;
            while (c->pos + 2u <= c->len) {
                if (is_illegal_xml_ctrl(c->p[c->pos])) {
                    return KIRA_PLIST_ERR_FORMAT;
                }
                if (memcmp(c->p + c->pos, "?>", 2u) == 0) {
                    c->pos += 2u;
                    found = true;
                    break;
                }
                c->pos++;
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

static int xml_read_text_until_close_impl(xml_cursor_t *c, const char *tag_name,
                                          char *dst, size_t dst_cap, bool reject_trunc) {
    if (c == NULL || c->p == NULL || tag_name == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    size_t out_i = 0;
    while (c->pos < c->len && c->p[c->pos] != '<') {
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
            if (out_i + 1u < dst_cap) {
                dst[out_i++] = ch;
            } else if (reject_trunc) {
                return KIRA_PLIST_ERR_OVERFLOW;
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

static int xml_read_text_until_close(xml_cursor_t *c, const char *tag_name,
                                     char *dst, size_t dst_cap) {
    return xml_read_text_until_close_impl(c, tag_name, dst, dst_cap, false);
}

static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str);

static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str);

static int xml_parse_dict(xml_cursor_t *c, uint32_t depth, kira_plist_info_t *top_out,
                          char *key_buf, size_t key_cap, char *val_buf, size_t val_cap) {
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
            top_out->entry_count++;
        }
    }
}

static int xml_parse_array(xml_cursor_t *c, uint32_t depth) {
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

static int xml_parse_value_from_tag(xml_cursor_t *c, uint32_t depth,
                                    const char *tag, bool is_self,
                                    char *str_out, size_t str_cap, bool *got_str) {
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

static int xml_parse_value(xml_cursor_t *c, uint32_t depth,
                           char *str_out, size_t str_cap, bool *got_str) {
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

static int xml_parse_entitlement_dict(xml_cursor_t *c, uint32_t depth,
                                      kira_plist_entitlements_t *out) {
    if (depth > KIRA_PLIST_MAX_DEPTH) {
        return KIRA_PLIST_ERR_DEPTH;
    }
    if (c == NULL || out == NULL) {
        return KIRA_PLIST_ERR_INVAL;
    }
    char tag[32];
    char key_buf[KIRA_PLIST_MAX_STR];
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

        rc = xml_read_text_until_close(c, "key", key_buf, sizeof(key_buf));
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

        out->entry_count++;
    }
}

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
        char key_buf[KIRA_PLIST_MAX_STR];
        char val_buf[KIRA_PLIST_MAX_STR];
        rc = xml_parse_dict(&c, 1u, out, key_buf, sizeof(key_buf),
                            val_buf, sizeof(val_buf));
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
        rc = xml_parse_entitlement_dict(&c, 1u, out);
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

    return 0;
}
