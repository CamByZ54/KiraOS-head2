/*
 * KiraOS v2.1.0 - Wayland Wire Protocol Binary Framing Encoder/Decoder & Object Registry
 */

#include "kira_wayland_proto.h"

#include <limits.h>
#include <string.h>

static void kira_wlp_put_u32_raw(uint8_t *dst, uint32_t val) {
    memcpy(dst, &val, sizeof(val));
}

static uint32_t kira_wlp_get_u32_raw(const uint8_t *src) {
    uint32_t val = 0;
    memcpy(&val, src, sizeof(val));
    return val;
}

const char *kira_wlp_strerror(int err) {
    switch (err) {
        case KIRA_WLP_OK:            return "ok";
        case KIRA_WLP_ERR_INVALID:   return "invalid argument";
        case KIRA_WLP_ERR_OVERFLOW:  return "buffer overflow";
        case KIRA_WLP_ERR_TRUNCATED: return "truncated packet";
        case KIRA_WLP_ERR_MALFORMED: return "malformed packet";
        case KIRA_WLP_ERR_OVERSIZED: return "oversized packet";
        case KIRA_WLP_ERR_OPCODE:    return "unexpected opcode";
        case KIRA_WLP_ERR_EXISTS:    return "object already exists";
        case KIRA_WLP_ERR_NOT_FOUND: return "object not found";
        case KIRA_WLP_ERR_FULL:      return "registry full";
        default:                     return "unknown error";
    }
}

/* -------------------------------------------------------------------------
 * 24.8 signed fixed-point (wl_fixed_t) conversions
 * ------------------------------------------------------------------------- */

kira_wlp_fixed_t kira_wlp_fixed_from_double(double d) {
    if (d != d) {
        return 0;
    }
    double scaled = d * 256.0;
    if (scaled >= (double)INT32_MAX) {
        return INT32_MAX;
    }
    if (scaled <= (double)INT32_MIN) {
        return INT32_MIN;
    }
    if (scaled >= 0.0) {
        return (kira_wlp_fixed_t)(scaled + 0.5);
    }
    return (kira_wlp_fixed_t)(scaled - 0.5);
}

double kira_wlp_fixed_to_double(kira_wlp_fixed_t f) {
    return (double)f / 256.0;
}

kira_wlp_fixed_t kira_wlp_fixed_from_int(int32_t i) {
    if (i > KIRA_WLP_FIXED_INT_MAX) {
        i = KIRA_WLP_FIXED_INT_MAX;
    } else if (i < KIRA_WLP_FIXED_INT_MIN) {
        i = KIRA_WLP_FIXED_INT_MIN;
    }
    /* Multiply by 256 in unsigned space to avoid signed left-shift UB in C11 */
    return (kira_wlp_fixed_t)((uint32_t)i << 8);
}

int32_t kira_wlp_fixed_to_int(kira_wlp_fixed_t f) {
    return f / 256;
}

/* -------------------------------------------------------------------------
 * Wire framing encoder (writer)
 * ------------------------------------------------------------------------- */

static int kira_wlp_writer_reserve(kira_wlp_writer_t *w, size_t need) {
    if (!w) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (w->error != KIRA_WLP_OK) {
        return w->error;
    }
    if (!w->buf) {
        w->error = KIRA_WLP_ERR_INVALID;
        return w->error;
    }
    if (need > KIRA_WLP_MAX_MSG_SIZE || w->len > KIRA_WLP_MAX_MSG_SIZE - need) {
        w->error = KIRA_WLP_ERR_OVERSIZED;
        return w->error;
    }
    if (need > w->cap || w->len > w->cap - need) {
        w->error = KIRA_WLP_ERR_OVERFLOW;
        return w->error;
    }
    return KIRA_WLP_OK;
}

int kira_wlp_writer_begin(kira_wlp_writer_t *w, uint8_t *buf, size_t cap,
                          uint32_t object_id, uint16_t opcode) {
    if (!w || !buf || object_id == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (cap < KIRA_WLP_HEADER_SIZE) {
        return KIRA_WLP_ERR_OVERFLOW;
    }
    w->buf       = buf;
    w->cap       = cap;
    w->len       = KIRA_WLP_HEADER_SIZE;
    w->object_id = object_id;
    w->opcode    = opcode;
    w->error     = KIRA_WLP_OK;
    return KIRA_WLP_OK;
}

int kira_wlp_writer_put_uint32(kira_wlp_writer_t *w, uint32_t val) {
    int rc = kira_wlp_writer_reserve(w, sizeof(uint32_t));
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    kira_wlp_put_u32_raw(w->buf + w->len, val);
    w->len += sizeof(uint32_t);
    return KIRA_WLP_OK;
}

int kira_wlp_writer_put_int32(kira_wlp_writer_t *w, int32_t val) {
    return kira_wlp_writer_put_uint32(w, (uint32_t)val);
}

int kira_wlp_writer_put_fixed(kira_wlp_writer_t *w, kira_wlp_fixed_t val) {
    return kira_wlp_writer_put_int32(w, (int32_t)val);
}

int kira_wlp_writer_put_string(kira_wlp_writer_t *w, const char *str) {
    if (!w) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (str == NULL) {
        /* Per Wayland wire spec, a NULL string is encoded as length 0 with no payload */
        return kira_wlp_writer_put_uint32(w, 0u);
    }

    size_t slen = strlen(str);
    if (slen >= KIRA_WLP_MAX_MSG_SIZE) {
        w->error = KIRA_WLP_ERR_OVERSIZED;
        return w->error;
    }
    size_t wire_len = slen + 1u; /* Includes NUL terminator */
    size_t padded   = kira_wlp_align4(wire_len);
    size_t total    = sizeof(uint32_t) + padded;

    int rc = kira_wlp_writer_reserve(w, total);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }

    kira_wlp_put_u32_raw(w->buf + w->len, (uint32_t)wire_len);
    w->len += sizeof(uint32_t);

    memcpy(w->buf + w->len, str, wire_len); /* Copies string + NUL */
    if (padded > wire_len) {
        memset(w->buf + w->len + wire_len, 0, padded - wire_len);
    }
    w->len += padded;
    return KIRA_WLP_OK;
}

int kira_wlp_writer_put_array(kira_wlp_writer_t *w, const void *data, size_t len) {
    if (!w || (len > 0u && data == NULL)) {
        if (w && w->error == KIRA_WLP_OK) {
            w->error = KIRA_WLP_ERR_INVALID;
        }
        return KIRA_WLP_ERR_INVALID;
    }
    if (len > KIRA_WLP_MAX_MSG_SIZE) {
        w->error = KIRA_WLP_ERR_OVERSIZED;
        return w->error;
    }

    size_t padded = kira_wlp_align4(len);
    size_t total  = sizeof(uint32_t) + padded;

    int rc = kira_wlp_writer_reserve(w, total);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }

    kira_wlp_put_u32_raw(w->buf + w->len, (uint32_t)len);
    w->len += sizeof(uint32_t);

    if (len > 0u) {
        memcpy(w->buf + w->len, data, len);
    }
    if (padded > len) {
        memset(w->buf + w->len + len, 0, padded - len);
    }
    w->len += padded;
    return KIRA_WLP_OK;
}

int kira_wlp_writer_finish(kira_wlp_writer_t *w, size_t *out_len) {
    if (!w) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (w->error != KIRA_WLP_OK) {
        return w->error;
    }
    if (!w->buf || w->len < KIRA_WLP_HEADER_SIZE || (w->len & 3u) != 0u) {
        w->error = KIRA_WLP_ERR_MALFORMED;
        return w->error;
    }
    if (w->len > KIRA_WLP_MAX_MSG_SIZE || w->len > 0xFFFCu) {
        w->error = KIRA_WLP_ERR_OVERSIZED;
        return w->error;
    }

    uint32_t size_and_opcode = kira_wlp_pack_size_opcode((uint16_t)w->len, w->opcode);
    kira_wlp_put_u32_raw(w->buf, w->object_id);
    kira_wlp_put_u32_raw(w->buf + sizeof(uint32_t), size_and_opcode);

    if (out_len) {
        *out_len = w->len;
    }
    return KIRA_WLP_OK;
}

/* -------------------------------------------------------------------------
 * Wire framing decoder (reader)
 * ------------------------------------------------------------------------- */

int kira_wlp_reader_init(kira_wlp_reader_t *r, const uint8_t *buf, size_t buf_len) {
    if (!r || !buf) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (buf_len < KIRA_WLP_HEADER_SIZE) {
        return KIRA_WLP_ERR_TRUNCATED;
    }

    uint32_t object_id       = kira_wlp_get_u32_raw(buf);
    uint32_t size_and_opcode = kira_wlp_get_u32_raw(buf + sizeof(uint32_t));
    uint16_t msg_size        = kira_wlp_unpack_size(size_and_opcode);
    uint16_t opcode          = kira_wlp_unpack_opcode(size_and_opcode);

    if (object_id == 0u) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    if (msg_size < KIRA_WLP_HEADER_SIZE || (msg_size & 3u) != 0u) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    if (msg_size > KIRA_WLP_MAX_MSG_SIZE) {
        return KIRA_WLP_ERR_OVERSIZED;
    }
    if ((size_t)msg_size > buf_len) {
        return KIRA_WLP_ERR_TRUNCATED;
    }

    r->buf              = buf;
    r->msg_len          = (size_t)msg_size;
    r->pos              = KIRA_WLP_HEADER_SIZE;
    r->header.object_id = object_id;
    r->header.opcode    = opcode;
    r->header.size      = msg_size;
    return KIRA_WLP_OK;
}

int kira_wlp_reader_get_uint32(kira_wlp_reader_t *r, uint32_t *out) {
    if (!r || !r->buf || !out) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (r->msg_len - r->pos < sizeof(uint32_t)) {
        return KIRA_WLP_ERR_TRUNCATED;
    }
    *out = kira_wlp_get_u32_raw(r->buf + r->pos);
    r->pos += sizeof(uint32_t);
    return KIRA_WLP_OK;
}

int kira_wlp_reader_get_int32(kira_wlp_reader_t *r, int32_t *out) {
    if (!out) {
        return KIRA_WLP_ERR_INVALID;
    }
    uint32_t raw = 0;
    int rc = kira_wlp_reader_get_uint32(r, &raw);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    *out = (int32_t)raw;
    return KIRA_WLP_OK;
}

int kira_wlp_reader_get_fixed(kira_wlp_reader_t *r, kira_wlp_fixed_t *out) {
    if (!out) {
        return KIRA_WLP_ERR_INVALID;
    }
    int32_t raw = 0;
    int rc = kira_wlp_reader_get_int32(r, &raw);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    *out = (kira_wlp_fixed_t)raw;
    return KIRA_WLP_OK;
}

int kira_wlp_reader_get_string(kira_wlp_reader_t *r, char *out_buf, size_t out_cap,
                               bool *out_is_null) {
    if (!r || !r->buf || (!out_buf && out_cap > 0u)) {
        return KIRA_WLP_ERR_INVALID;
    }

    size_t saved_pos = r->pos;

    uint32_t wire_len = 0;
    int rc = kira_wlp_reader_get_uint32(r, &wire_len);
    if (rc != KIRA_WLP_OK) {
        r->pos = saved_pos;
        return rc;
    }

    if (wire_len == 0u) {
        if (out_is_null) {
            *out_is_null = true;
        }
        if (out_buf && out_cap > 0u) {
            out_buf[0] = '\0';
        }
        return KIRA_WLP_OK;
    }

    if (wire_len > KIRA_WLP_MAX_MSG_SIZE) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_OVERSIZED;
    }

    size_t padded = kira_wlp_align4((size_t)wire_len);
    if (padded > r->msg_len - r->pos) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_TRUNCATED;
    }

    /* Wayland strings MUST be NUL-terminated at wire_len - 1 */
    if (r->buf[r->pos + wire_len - 1u] != '\0') {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_MALFORMED;
    }

    /* Reject embedded NUL bytes prior to the trailing terminator */
    if (wire_len > 1u && memchr(r->buf + r->pos, '\0', (size_t)wire_len - 1u) != NULL) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_MALFORMED;
    }

    if (!out_buf || (size_t)wire_len > out_cap) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_OVERFLOW;
    }

    memcpy(out_buf, r->buf + r->pos, wire_len);
    r->pos += padded;
    if (out_is_null) {
        *out_is_null = false;
    }
    return KIRA_WLP_OK;
}

int kira_wlp_reader_get_array(kira_wlp_reader_t *r, void *out_buf, size_t out_cap,
                              size_t *out_len) {
    if (!r || !r->buf || !out_len) {
        return KIRA_WLP_ERR_INVALID;
    }

    size_t saved_pos = r->pos;

    uint32_t byte_len = 0;
    int rc = kira_wlp_reader_get_uint32(r, &byte_len);
    if (rc != KIRA_WLP_OK) {
        r->pos = saved_pos;
        return rc;
    }

    if (byte_len > KIRA_WLP_MAX_MSG_SIZE) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_OVERSIZED;
    }

    size_t padded = kira_wlp_align4((size_t)byte_len);
    if (padded > r->msg_len - r->pos) {
        r->pos = saved_pos;
        return KIRA_WLP_ERR_TRUNCATED;
    }

    if (byte_len > 0u) {
        if (!out_buf || (size_t)byte_len > out_cap) {
            r->pos = saved_pos;
            return KIRA_WLP_ERR_OVERFLOW;
        }
        memcpy(out_buf, r->buf + r->pos, byte_len);
    }

    r->pos += padded;
    *out_len = (size_t)byte_len;
    return KIRA_WLP_OK;
}

size_t kira_wlp_reader_remaining(const kira_wlp_reader_t *r) {
    if (!r || r->pos > r->msg_len) {
        return 0u;
    }
    return r->msg_len - r->pos;
}

int kira_wlp_reader_expect_eof(const kira_wlp_reader_t *r) {
    if (!r) {
        return KIRA_WLP_ERR_INVALID;
    }
    return (r->pos == r->msg_len) ? KIRA_WLP_OK : KIRA_WLP_ERR_MALFORMED;
}

/* -------------------------------------------------------------------------
 * Protocol message helper encoders / decoders
 * ------------------------------------------------------------------------- */

int kira_wlp_encode_get_registry(uint8_t *buf, size_t cap, uint32_t display_id,
                                 uint32_t new_registry_id, size_t *out_len) {
    if (display_id == 0u || new_registry_id == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_writer_t w;
    int rc = kira_wlp_writer_begin(&w, buf, cap, display_id, KIRA_WLP_WL_DISPLAY_GET_REGISTRY);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    rc = kira_wlp_writer_put_uint32(&w, new_registry_id);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    return kira_wlp_writer_finish(&w, out_len);
}

int kira_wlp_decode_get_registry(const uint8_t *buf, size_t len,
                                 uint32_t *out_display_id, uint32_t *out_registry_id) {
    if (!out_registry_id) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_reader_t r;
    int rc = kira_wlp_reader_init(&r, buf, len);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (r.header.opcode != KIRA_WLP_WL_DISPLAY_GET_REGISTRY) {
        return KIRA_WLP_ERR_OPCODE;
    }
    uint32_t reg_id = 0;
    rc = kira_wlp_reader_get_uint32(&r, &reg_id);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (reg_id < KIRA_WLP_CLIENT_ID_MIN || reg_id > KIRA_WLP_CLIENT_ID_MAX) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    rc = kira_wlp_reader_expect_eof(&r);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (out_display_id) {
        *out_display_id = r.header.object_id;
    }
    *out_registry_id = reg_id;
    return KIRA_WLP_OK;
}

int kira_wlp_encode_registry_global(uint8_t *buf, size_t cap, uint32_t registry_id,
                                    uint32_t name, const char *interface_name,
                                    uint32_t version, size_t *out_len) {
    if (registry_id == 0u || !interface_name || interface_name[0] == '\0' || version == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_writer_t w;
    int rc = kira_wlp_writer_begin(&w, buf, cap, registry_id, KIRA_WLP_WL_REGISTRY_GLOBAL);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    (void)kira_wlp_writer_put_uint32(&w, name);
    (void)kira_wlp_writer_put_string(&w, interface_name);
    (void)kira_wlp_writer_put_uint32(&w, version);
    return kira_wlp_writer_finish(&w, out_len);
}

int kira_wlp_decode_registry_global(const uint8_t *buf, size_t len,
                                    uint32_t *out_registry_id, uint32_t *out_name,
                                    char *out_interface, size_t iface_cap,
                                    uint32_t *out_version) {
    if (!out_name || !out_interface || iface_cap == 0u || !out_version) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_reader_t r;
    int rc = kira_wlp_reader_init(&r, buf, len);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (r.header.opcode != KIRA_WLP_WL_REGISTRY_GLOBAL) {
        return KIRA_WLP_ERR_OPCODE;
    }

    uint32_t name    = 0;
    uint32_t version = 0;
    bool     is_null = false;

    rc = kira_wlp_reader_get_uint32(&r, &name);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    rc = kira_wlp_reader_get_string(&r, out_interface, iface_cap, &is_null);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (is_null || out_interface[0] == '\0') {
        return KIRA_WLP_ERR_MALFORMED;
    }
    rc = kira_wlp_reader_get_uint32(&r, &version);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (version == 0u) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    rc = kira_wlp_reader_expect_eof(&r);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }

    if (out_registry_id) {
        *out_registry_id = r.header.object_id;
    }
    *out_name    = name;
    *out_version = version;
    return KIRA_WLP_OK;
}

int kira_wlp_encode_create_surface(uint8_t *buf, size_t cap, uint32_t compositor_id,
                                   uint32_t new_surface_id, size_t *out_len) {
    if (compositor_id == 0u || new_surface_id == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_writer_t w;
    int rc = kira_wlp_writer_begin(&w, buf, cap, compositor_id,
                                   KIRA_WLP_WL_COMPOSITOR_CREATE_SURFACE);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    (void)kira_wlp_writer_put_uint32(&w, new_surface_id);
    return kira_wlp_writer_finish(&w, out_len);
}

int kira_wlp_decode_create_surface(const uint8_t *buf, size_t len,
                                   uint32_t *out_compositor_id, uint32_t *out_surface_id) {
    if (!out_surface_id) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_reader_t r;
    int rc = kira_wlp_reader_init(&r, buf, len);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (r.header.opcode != KIRA_WLP_WL_COMPOSITOR_CREATE_SURFACE) {
        return KIRA_WLP_ERR_OPCODE;
    }
    uint32_t surface_id = 0;
    rc = kira_wlp_reader_get_uint32(&r, &surface_id);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (surface_id < KIRA_WLP_CLIENT_ID_MIN || surface_id > KIRA_WLP_CLIENT_ID_MAX) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    rc = kira_wlp_reader_expect_eof(&r);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (out_compositor_id) {
        *out_compositor_id = r.header.object_id;
    }
    *out_surface_id = surface_id;
    return KIRA_WLP_OK;
}

int kira_wlp_encode_xdg_set_title(uint8_t *buf, size_t cap, uint32_t toplevel_id,
                                  const char *title, size_t *out_len) {
    if (toplevel_id == 0u || !title) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_writer_t w;
    int rc = kira_wlp_writer_begin(&w, buf, cap, toplevel_id, KIRA_WLP_XDG_TOPLEVEL_SET_TITLE);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    (void)kira_wlp_writer_put_string(&w, title);
    return kira_wlp_writer_finish(&w, out_len);
}

int kira_wlp_decode_xdg_set_title(const uint8_t *buf, size_t len,
                                  uint32_t *out_toplevel_id,
                                  char *out_title, size_t title_cap) {
    if (!out_title || title_cap == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    kira_wlp_reader_t r;
    int rc = kira_wlp_reader_init(&r, buf, len);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (r.header.opcode != KIRA_WLP_XDG_TOPLEVEL_SET_TITLE) {
        return KIRA_WLP_ERR_OPCODE;
    }

    bool is_null = false;
    rc = kira_wlp_reader_get_string(&r, out_title, title_cap, &is_null);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (is_null) {
        return KIRA_WLP_ERR_MALFORMED;
    }
    rc = kira_wlp_reader_expect_eof(&r);
    if (rc != KIRA_WLP_OK) {
        return rc;
    }
    if (out_toplevel_id) {
        *out_toplevel_id = r.header.object_id;
    }
    return KIRA_WLP_OK;
}

/* -------------------------------------------------------------------------
 * Lightweight Object Registry (object_id -> interface_name + version)
 * ------------------------------------------------------------------------- */

void kira_wlp_registry_init(kira_wlp_registry_t *reg) {
    if (!reg) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

int kira_wlp_registry_bind(kira_wlp_registry_t *reg, uint32_t object_id,
                           const char *interface_name, uint32_t version) {
    if (!reg || object_id == 0u || !interface_name || interface_name[0] == '\0' || version == 0u) {
        return KIRA_WLP_ERR_INVALID;
    }
    if (object_id == KIRA_WLP_DISPLAY_ID && strcmp(interface_name, "wl_display") != 0) {
        return KIRA_WLP_ERR_INVALID;
    }
    size_t name_len = strlen(interface_name);
    if (name_len >= KIRA_WLP_MAX_IFACE_NAME) {
        return KIRA_WLP_ERR_OVERFLOW;
    }

    size_t free_idx = KIRA_WLP_MAX_OBJECTS;
    for (size_t i = 0; i < KIRA_WLP_MAX_OBJECTS; ++i) {
        if (reg->entries[i].active) {
            if (reg->entries[i].object_id == object_id) {
                return KIRA_WLP_ERR_EXISTS;
            }
        } else if (free_idx == KIRA_WLP_MAX_OBJECTS) {
            free_idx = i;
        }
    }

    if (free_idx == KIRA_WLP_MAX_OBJECTS) {
        return KIRA_WLP_ERR_FULL;
    }

    reg->entries[free_idx].object_id = object_id;
    memcpy(reg->entries[free_idx].interface_name, interface_name, name_len + 1u);
    reg->entries[free_idx].version = version;
    reg->entries[free_idx].active  = true;
    reg->count++;
    return KIRA_WLP_OK;
}

const kira_wlp_object_t *kira_wlp_registry_lookup(const kira_wlp_registry_t *reg,
                                                  uint32_t object_id) {
    if (!reg || object_id == 0u) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_WLP_MAX_OBJECTS; ++i) {
        if (reg->entries[i].active && reg->entries[i].object_id == object_id) {
            return &reg->entries[i];
        }
    }
    return NULL;
}

const kira_wlp_object_t *kira_wlp_registry_find_by_interface(const kira_wlp_registry_t *reg,
                                                             const char *interface_name) {
    if (!reg || !interface_name || interface_name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_WLP_MAX_OBJECTS; ++i) {
        if (reg->entries[i].active &&
            strcmp(reg->entries[i].interface_name, interface_name) == 0) {
            return &reg->entries[i];
        }
    }
    return NULL;
}

int kira_wlp_registry_unbind(kira_wlp_registry_t *reg, uint32_t object_id) {
    if (!reg || object_id == 0u || object_id == KIRA_WLP_DISPLAY_ID) {
        return KIRA_WLP_ERR_INVALID;
    }
    for (size_t i = 0; i < KIRA_WLP_MAX_OBJECTS; ++i) {
        if (reg->entries[i].active && reg->entries[i].object_id == object_id) {
            memset(&reg->entries[i], 0, sizeof(reg->entries[i]));
            reg->count--;
            return KIRA_WLP_OK;
        }
    }
    return KIRA_WLP_ERR_NOT_FOUND;
}

size_t kira_wlp_registry_count(const kira_wlp_registry_t *reg) {
    return reg ? reg->count : 0u;
}
