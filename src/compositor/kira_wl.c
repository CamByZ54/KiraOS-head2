#include "kira_wl.h"

#include <string.h>

/*
 * KiraOS v0.8.0 Wayland Wire-Format Protocol Framing & Registry Engine
 * Pure C11, 100% self-contained, zero external libraries.
 */

static uint32_t load_u32(const uint8_t *p) {
    uint32_t v = 0U;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void store_u32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

static int32_t load_i32(const uint8_t *p) {
    int32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void store_i32(uint8_t *p, int32_t v) {
    memcpy(p, &v, sizeof(v));
}

static bool copy_cstr_bounded(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U || src == NULL) {
        return false;
    }
    size_t n = strlen(src);
    if (n >= dst_cap) {
        return false;
    }
    memcpy(dst, src, n + 1U);
    return true;
}

/* =========================================================================
 * Wire Header & Packet Framing
 * ========================================================================= */

int kira_wl_parse_header(const uint8_t *buf,
                         size_t len,
                         kira_wl_header_t *out_hdr,
                         uint16_t *out_size,
                         uint16_t *out_opcode) {
    if (buf == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (len < KIRA_WL_HEADER_SIZE) {
        return KIRA_WL_ERR_INCOMPLETE;
    }

    kira_wl_header_t hdr;
    hdr.obj_id = load_u32(buf);
    hdr.size_opcode = load_u32(buf + 4U);

    uint16_t msg_size = kira_wl_header_size(hdr.size_opcode);
    uint16_t opcode = kira_wl_header_opcode(hdr.size_opcode);

    if (hdr.obj_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_MALFORMED;
    }
    if (msg_size < KIRA_WL_HEADER_SIZE || (msg_size & 3U) != 0U) {
        return KIRA_WL_ERR_MALFORMED;
    }

    if (out_hdr != NULL) {
        *out_hdr = hdr;
    }
    if (out_size != NULL) {
        *out_size = msg_size;
    }
    if (out_opcode != NULL) {
        *out_opcode = opcode;
    }

    if ((size_t)msg_size > len) {
        return KIRA_WL_ERR_INCOMPLETE;
    }
    return KIRA_WL_OK;
}

int kira_wl_next_packet(const uint8_t *stream,
                        size_t stream_len,
                        size_t *offset,
                        kira_wl_packet_t *out_pkt) {
    if (stream == NULL || offset == NULL || out_pkt == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (*offset > stream_len) {
        return KIRA_WL_ERR_BOUNDS;
    }

    size_t avail = stream_len - *offset;
    const uint8_t *base = stream + *offset;

    kira_wl_header_t hdr;
    uint16_t msg_size = 0U;
    uint16_t opcode = 0U;
    int rc = kira_wl_parse_header(base, avail, &hdr, &msg_size, &opcode);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    out_pkt->header = hdr;
    out_pkt->size = msg_size;
    out_pkt->opcode = opcode;
    out_pkt->raw = base;
    out_pkt->payload = base + KIRA_WL_HEADER_SIZE;
    out_pkt->payload_len = (size_t)msg_size - KIRA_WL_HEADER_SIZE;

    *offset += (size_t)msg_size;
    return KIRA_WL_OK;
}

/* =========================================================================
 * Wire Message Writer
 * ========================================================================= */

int kira_wl_writer_init(kira_wl_writer_t *w,
                        uint8_t *buf,
                        size_t cap,
                        uint32_t obj_id,
                        uint16_t opcode) {
    if (w == NULL || buf == NULL || obj_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    memset(w, 0, sizeof(*w));
    if (cap < KIRA_WL_HEADER_SIZE) {
        w->failed = true;
        w->err = KIRA_WL_ERR_BUFFER_SMALL;
        return KIRA_WL_ERR_BUFFER_SMALL;
    }

    w->buf = buf;
    w->cap = cap;
    w->offset = KIRA_WL_HEADER_SIZE;
    w->obj_id = obj_id;
    w->opcode = opcode;
    w->failed = false;
    w->err = KIRA_WL_OK;

    store_u32(buf, obj_id);
    store_u32(buf + 4U, kira_wl_pack_size_opcode((uint16_t)KIRA_WL_HEADER_SIZE, opcode));
    return KIRA_WL_OK;
}

static int writer_fail(kira_wl_writer_t *w, int err) {
    if (!w->failed) {
        w->failed = true;
        w->err = err;
    }
    return w->err;
}

int kira_wl_write_u32(kira_wl_writer_t *w, uint32_t v) {
    if (w == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (w->failed) {
        return w->err;
    }
    if (w->cap - w->offset < 4U) {
        return writer_fail(w, KIRA_WL_ERR_BUFFER_SMALL);
    }
    if (w->offset + 4U > KIRA_WL_MAX_MSG_SIZE) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }
    store_u32(w->buf + w->offset, v);
    w->offset += 4U;
    return KIRA_WL_OK;
}

int kira_wl_write_i32(kira_wl_writer_t *w, int32_t v) {
    if (w == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (w->failed) {
        return w->err;
    }
    if (w->cap - w->offset < 4U) {
        return writer_fail(w, KIRA_WL_ERR_BUFFER_SMALL);
    }
    if (w->offset + 4U > KIRA_WL_MAX_MSG_SIZE) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }
    store_i32(w->buf + w->offset, v);
    w->offset += 4U;
    return KIRA_WL_OK;
}

int kira_wl_write_fixed(kira_wl_writer_t *w, kira_wl_fixed_t f) {
    return kira_wl_write_i32(w, (int32_t)f);
}

int kira_wl_write_string(kira_wl_writer_t *w, const char *str) {
    if (w == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (w->failed) {
        return w->err;
    }

    if (str == NULL) {
        return kira_wl_write_u32(w, 0U);
    }

    size_t slen = strlen(str);
    if (slen > KIRA_WL_MAX_MSG_SIZE - 1U) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }

    size_t wire_len = slen + 1U; /* Includes NUL terminator */
    size_t padded = kira_wl_align4(wire_len);
    size_t total = 4U + padded;

    if (w->offset > KIRA_WL_MAX_MSG_SIZE || total > KIRA_WL_MAX_MSG_SIZE - w->offset) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }
    if (total > w->cap - w->offset) {
        return writer_fail(w, KIRA_WL_ERR_BUFFER_SMALL);
    }

    store_u32(w->buf + w->offset, (uint32_t)wire_len);
    w->offset += 4U;

    memcpy(w->buf + w->offset, str, wire_len);
    size_t pad = padded - wire_len;
    if (pad > 0U) {
        memset(w->buf + w->offset + wire_len, 0, pad);
    }
    w->offset += padded;
    return KIRA_WL_OK;
}

int kira_wl_write_array(kira_wl_writer_t *w, const void *data, size_t len) {
    if (w == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (w->failed) {
        return w->err;
    }
    if (len > 0U && data == NULL) {
        return writer_fail(w, KIRA_WL_ERR_ARGS);
    }
    if (len > KIRA_WL_MAX_MSG_SIZE) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }

    size_t padded = kira_wl_align4(len);
    size_t total = 4U + padded;

    if (w->offset > KIRA_WL_MAX_MSG_SIZE || total > KIRA_WL_MAX_MSG_SIZE - w->offset) {
        return writer_fail(w, KIRA_WL_ERR_OVERFLOW);
    }
    if (total > w->cap - w->offset) {
        return writer_fail(w, KIRA_WL_ERR_BUFFER_SMALL);
    }

    store_u32(w->buf + w->offset, (uint32_t)len);
    w->offset += 4U;

    if (len > 0U) {
        memcpy(w->buf + w->offset, data, len);
    }
    size_t pad = padded - len;
    if (pad > 0U) {
        memset(w->buf + w->offset + len, 0, pad);
    }
    w->offset += padded;
    return KIRA_WL_OK;
}

int kira_wl_writer_finish(kira_wl_writer_t *w, size_t *out_len) {
    if (w == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (w->failed) {
        return w->err;
    }
    if (w->offset < KIRA_WL_HEADER_SIZE ||
        w->offset > KIRA_WL_MAX_MSG_SIZE ||
        (w->offset & 3U) != 0U) {
        return writer_fail(w, KIRA_WL_ERR_MALFORMED);
    }

    store_u32(w->buf, w->obj_id);
    store_u32(w->buf + 4U, kira_wl_pack_size_opcode((uint16_t)w->offset, w->opcode));

    if (out_len != NULL) {
        *out_len = w->offset;
    }
    return KIRA_WL_OK;
}

/* =========================================================================
 * Bounds-Checked Wire Message Reader
 * ========================================================================= */

int kira_wl_reader_init(kira_wl_reader_t *r, const uint8_t *packet, size_t packet_len) {
    if (r == NULL || packet == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    memset(r, 0, sizeof(*r));

    kira_wl_header_t hdr;
    uint16_t msg_size = 0U;
    uint16_t opcode = 0U;
    int rc = kira_wl_parse_header(packet, packet_len, &hdr, &msg_size, &opcode);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    r->buf = packet;
    r->len = (size_t)msg_size;
    r->offset = KIRA_WL_HEADER_SIZE;
    r->obj_id = hdr.obj_id;
    r->opcode = opcode;
    return KIRA_WL_OK;
}

size_t kira_wl_reader_remaining(const kira_wl_reader_t *r) {
    if (r == NULL || r->offset >= r->len) {
        return 0U;
    }
    return r->len - r->offset;
}

int kira_wl_read_u32(kira_wl_reader_t *r, uint32_t *out) {
    if (r == NULL || out == NULL || r->buf == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (r->len - r->offset < 4U) {
        return KIRA_WL_ERR_BOUNDS;
    }
    *out = load_u32(r->buf + r->offset);
    r->offset += 4U;
    return KIRA_WL_OK;
}

int kira_wl_read_i32(kira_wl_reader_t *r, int32_t *out) {
    if (r == NULL || out == NULL || r->buf == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (r->len - r->offset < 4U) {
        return KIRA_WL_ERR_BOUNDS;
    }
    *out = load_i32(r->buf + r->offset);
    r->offset += 4U;
    return KIRA_WL_OK;
}

int kira_wl_read_fixed(kira_wl_reader_t *r, kira_wl_fixed_t *out) {
    return kira_wl_read_i32(r, (int32_t *)out);
}

int kira_wl_read_string(kira_wl_reader_t *r,
                        char *out_buf,
                        size_t out_cap,
                        bool *out_is_null,
                        size_t *out_str_len) {
    if (r == NULL || r->buf == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (r->len - r->offset < 4U) {
        return KIRA_WL_ERR_BOUNDS;
    }

    uint32_t wire_len = load_u32(r->buf + r->offset);
    if (wire_len == 0U) {
        r->offset += 4U;
        if (out_buf != NULL && out_cap > 0U) {
            out_buf[0] = '\0';
        }
        if (out_is_null != NULL) {
            *out_is_null = true;
        }
        if (out_str_len != NULL) {
            *out_str_len = 0U;
        }
        return KIRA_WL_OK;
    }

    if ((size_t)wire_len > KIRA_WL_MAX_MSG_SIZE) {
        return KIRA_WL_ERR_BOUNDS;
    }
    size_t padded = kira_wl_align4((size_t)wire_len);
    size_t avail_after_len = (r->len - r->offset) - 4U;
    if (padded > avail_after_len) {
        return KIRA_WL_ERR_BOUNDS;
    }

    const uint8_t *str_ptr = r->buf + r->offset + 4U;
    /* Wayland strings MUST be NUL-terminated at str_ptr[wire_len - 1] */
    if (str_ptr[(size_t)wire_len - 1U] != '\0') {
        return KIRA_WL_ERR_MALFORMED;
    }

    if (out_buf != NULL) {
        if (out_cap < (size_t)wire_len) {
            return KIRA_WL_ERR_BUFFER_SMALL;
        }
        memcpy(out_buf, str_ptr, (size_t)wire_len);
    }

    if (out_is_null != NULL) {
        *out_is_null = false;
    }
    if (out_str_len != NULL) {
        *out_str_len = (size_t)wire_len - 1U;
    }

    r->offset += 4U + padded;
    return KIRA_WL_OK;
}

int kira_wl_read_array(kira_wl_reader_t *r,
                       uint8_t *out_buf,
                       size_t out_cap,
                       size_t *out_len) {
    if (r == NULL || r->buf == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (r->len - r->offset < 4U) {
        return KIRA_WL_ERR_BOUNDS;
    }

    uint32_t wire_len = load_u32(r->buf + r->offset);
    if ((size_t)wire_len > KIRA_WL_MAX_MSG_SIZE) {
        return KIRA_WL_ERR_BOUNDS;
    }

    size_t padded = kira_wl_align4((size_t)wire_len);
    size_t avail_after_len = (r->len - r->offset) - 4U;
    if (padded > avail_after_len) {
        return KIRA_WL_ERR_BOUNDS;
    }

    if (wire_len > 0U && out_buf != NULL) {
        if (out_cap < (size_t)wire_len) {
            return KIRA_WL_ERR_BUFFER_SMALL;
        }
        memcpy(out_buf, r->buf + r->offset + 4U, (size_t)wire_len);
    }

    if (out_len != NULL) {
        *out_len = (size_t)wire_len;
    }

    r->offset += 4U + padded;
    return KIRA_WL_OK;
}

/* =========================================================================
 * Internal Object & Event Helpers
 * ========================================================================= */

static kira_wl_object_t *find_object_mut(kira_wl_server_t *srv, uint32_t obj_id) {
    if (srv == NULL || obj_id == KIRA_WL_NULL_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_WL_MAX_OBJECTS; i++) {
        if (srv->objects[i].active && srv->objects[i].id == obj_id) {
            return &srv->objects[i];
        }
    }
    return NULL;
}

static int register_object(kira_wl_server_t *srv,
                           uint32_t obj_id,
                           const char *interface,
                           uint32_t version,
                           uint32_t global_name,
                           uint32_t parent_id) {
    if (srv == NULL || obj_id == KIRA_WL_NULL_ID || interface == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (find_object_mut(srv, obj_id) != NULL) {
        return KIRA_WL_ERR_DUPLICATE_ID;
    }

    for (size_t i = 0U; i < KIRA_WL_MAX_OBJECTS; i++) {
        if (!srv->objects[i].active) {
            kira_wl_object_t *o = &srv->objects[i];
            memset(o, 0, sizeof(*o));
            o->id = obj_id;
            if (!copy_cstr_bounded(o->interface, sizeof(o->interface), interface)) {
                return KIRA_WL_ERR_ARGS;
            }
            o->version = version;
            o->global_name = global_name;
            o->parent_id = parent_id;
            o->active = true;
            srv->object_count++;
            return KIRA_WL_OK;
        }
    }
    return KIRA_WL_ERR_FULL;
}

static void remove_object(kira_wl_server_t *srv, uint32_t obj_id) {
    kira_wl_object_t *o = find_object_mut(srv, obj_id);
    if (o != NULL) {
        o->active = false;
        if (srv->object_count > 0U) {
            srv->object_count--;
        }
    }
}

static int emit_display_error(kira_wl_server_t *srv,
                              uint32_t target_obj_id,
                              uint32_t code,
                              const char *msg,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_pos) {
    srv->error_count++;
    if (out_buf == NULL || out_pos == NULL) {
        return KIRA_WL_OK;
    }
    if (*out_pos > out_cap) {
        return KIRA_WL_ERR_BUFFER_SMALL;
    }

    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, out_buf + *out_pos, out_cap - *out_pos,
                                 KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_EVT_ERROR);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, target_obj_id);
    (void)kira_wl_write_u32(&w, code);
    (void)kira_wl_write_string(&w, msg != NULL ? msg : "protocol error");

    size_t written = 0U;
    rc = kira_wl_writer_finish(&w, &written);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    *out_pos += written;
    return KIRA_WL_OK;
}

static int emit_display_delete_id(uint32_t deleted_id,
                                  uint8_t *out_buf,
                                  size_t out_cap,
                                  size_t *out_pos) {
    if (out_buf == NULL || out_pos == NULL) {
        return KIRA_WL_OK;
    }
    if (*out_pos > out_cap) {
        return KIRA_WL_ERR_BUFFER_SMALL;
    }

    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, out_buf + *out_pos, out_cap - *out_pos,
                                 KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_EVT_DELETE_ID);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, deleted_id);

    size_t written = 0U;
    rc = kira_wl_writer_finish(&w, &written);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    *out_pos += written;
    return KIRA_WL_OK;
}

static int emit_callback_done(uint32_t cb_id,
                              uint32_t callback_data,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_pos) {
    if (out_buf == NULL || out_pos == NULL) {
        return KIRA_WL_OK;
    }
    if (*out_pos > out_cap) {
        return KIRA_WL_ERR_BUFFER_SMALL;
    }

    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, out_buf + *out_pos, out_cap - *out_pos,
                                 cb_id, KIRA_WL_CALLBACK_EVT_DONE);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, callback_data);

    size_t written = 0U;
    rc = kira_wl_writer_finish(&w, &written);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    *out_pos += written;
    return KIRA_WL_OK;
}

static int emit_registry_global(uint32_t registry_id,
                                const kira_wl_global_t *g,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_pos) {
    if (out_buf == NULL || out_pos == NULL) {
        return KIRA_WL_OK;
    }
    if (*out_pos > out_cap) {
        return KIRA_WL_ERR_BUFFER_SMALL;
    }

    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, out_buf + *out_pos, out_cap - *out_pos,
                                 registry_id, KIRA_WL_REGISTRY_EVT_GLOBAL);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, g->name);
    (void)kira_wl_write_string(&w, g->interface);
    (void)kira_wl_write_u32(&w, g->version);

    size_t written = 0U;
    rc = kira_wl_writer_finish(&w, &written);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    *out_pos += written;
    return KIRA_WL_OK;
}

/* =========================================================================
 * Global Registry & Object Management
 * ========================================================================= */

int kira_wl_server_init(kira_wl_server_t *srv) {
    if (srv == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    memset(srv, 0, sizeof(*srv));
    srv->next_global_name = 1U;
    srv->serial = 1U;

    /* Object ID 1 is always wl_display */
    int rc = register_object(srv, KIRA_WL_DISPLAY_ID, KIRA_WL_IFACE_DISPLAY,
                             KIRA_WL_VER_DISPLAY, 0U, 0U);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    /* Register core KiraOS Wayland globals */
    rc = kira_wl_server_add_global(srv, KIRA_WL_IFACE_COMPOSITOR,
                                   KIRA_WL_VER_COMPOSITOR, NULL);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    rc = kira_wl_server_add_global(srv, KIRA_WL_IFACE_XDG_WM_BASE,
                                   KIRA_WL_VER_XDG_WM_BASE, NULL);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    return KIRA_WL_OK;
}

int kira_wl_server_add_global(kira_wl_server_t *srv,
                              const char *interface,
                              uint32_t version,
                              uint32_t *out_name) {
    if (srv == NULL || interface == NULL || interface[0] == '\0' || version == 0U) {
        return KIRA_WL_ERR_ARGS;
    }

    for (size_t i = 0U; i < KIRA_WL_MAX_GLOBALS; i++) {
        if (!srv->globals[i].active) {
            kira_wl_global_t *g = &srv->globals[i];
            memset(g, 0, sizeof(*g));
            if (!copy_cstr_bounded(g->interface, sizeof(g->interface), interface)) {
                return KIRA_WL_ERR_ARGS;
            }
            g->name = srv->next_global_name++;
            g->version = version;
            g->active = true;
            srv->global_count++;
            if (out_name != NULL) {
                *out_name = g->name;
            }
            return KIRA_WL_OK;
        }
    }
    return KIRA_WL_ERR_FULL;
}

int kira_wl_server_remove_global(kira_wl_server_t *srv, uint32_t name) {
    if (srv == NULL || name == 0U) {
        return KIRA_WL_ERR_ARGS;
    }
    for (size_t i = 0U; i < KIRA_WL_MAX_GLOBALS; i++) {
        if (srv->globals[i].active && srv->globals[i].name == name) {
            srv->globals[i].active = false;
            if (srv->global_count > 0U) {
                srv->global_count--;
            }
            return KIRA_WL_OK;
        }
    }
    return KIRA_WL_ERR_NO_GLOBAL;
}

const kira_wl_global_t *kira_wl_server_find_global(const kira_wl_server_t *srv,
                                                   const char *interface) {
    if (srv == NULL || interface == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_WL_MAX_GLOBALS; i++) {
        if (srv->globals[i].active && strcmp(srv->globals[i].interface, interface) == 0) {
            return &srv->globals[i];
        }
    }
    return NULL;
}

const kira_wl_global_t *kira_wl_server_find_global_by_name(const kira_wl_server_t *srv,
                                                           uint32_t name) {
    if (srv == NULL || name == 0U) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_WL_MAX_GLOBALS; i++) {
        if (srv->globals[i].active && srv->globals[i].name == name) {
            return &srv->globals[i];
        }
    }
    return NULL;
}

const kira_wl_object_t *kira_wl_server_find_object(const kira_wl_server_t *srv,
                                                   uint32_t obj_id) {
    if (srv == NULL || obj_id == KIRA_WL_NULL_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_WL_MAX_OBJECTS; i++) {
        if (srv->objects[i].active && srv->objects[i].id == obj_id) {
            return &srv->objects[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Protocol Message Dispatch
 * ========================================================================= */

static int dispatch_display(kira_wl_server_t *srv,
                            kira_wl_reader_t *r,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_pos) {
    if (r->opcode == KIRA_WL_DISPLAY_REQ_SYNC) {
        uint32_t cb_id = 0U;
        int rc = kira_wl_read_u32(r, &cb_id);
        if (rc != KIRA_WL_OK || cb_id == KIRA_WL_NULL_ID || kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed wl_display::sync", out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }
        if (find_object_mut(srv, cb_id) != NULL) {
            (void)emit_display_error(srv, cb_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "duplicate callback id", out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_DUPLICATE_ID;
        }

        uint32_t serial = srv->serial++;
        rc = emit_callback_done(cb_id, serial, out_buf, out_cap, out_pos);
        if (rc != KIRA_WL_OK) {
            return rc;
        }
        return emit_display_delete_id(cb_id, out_buf, out_cap, out_pos);
    }

    if (r->opcode == KIRA_WL_DISPLAY_REQ_GET_REGISTRY) {
        uint32_t reg_id = 0U;
        int rc = kira_wl_read_u32(r, &reg_id);
        if (rc != KIRA_WL_OK || reg_id == KIRA_WL_NULL_ID || kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed wl_display::get_registry", out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }

        rc = register_object(srv, reg_id, KIRA_WL_IFACE_REGISTRY, KIRA_WL_VER_REGISTRY, 0U,
                             KIRA_WL_DISPLAY_ID);
        if (rc != KIRA_WL_OK) {
            (void)emit_display_error(srv, reg_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "failed to allocate wl_registry", out_buf, out_cap, out_pos);
            return rc;
        }

        /* Advertise all currently active globals */
        for (size_t i = 0U; i < KIRA_WL_MAX_GLOBALS; i++) {
            if (srv->globals[i].active) {
                rc = emit_registry_global(reg_id, &srv->globals[i], out_buf, out_cap, out_pos);
                if (rc != KIRA_WL_OK) {
                    return rc;
                }
            }
        }
        return KIRA_WL_OK;
    }

    (void)emit_display_error(srv, KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                             "unknown wl_display opcode", out_buf, out_cap, out_pos);
    return KIRA_WL_ERR_METHOD;
}

static int dispatch_registry(kira_wl_server_t *srv,
                             kira_wl_reader_t *r,
                             uint8_t *out_buf,
                             size_t out_cap,
                             size_t *out_pos) {
    if (r->opcode != KIRA_WL_REGISTRY_REQ_BIND) {
        (void)emit_display_error(srv, r->obj_id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                 "unknown wl_registry opcode", out_buf, out_cap, out_pos);
        return KIRA_WL_ERR_METHOD;
    }

    uint32_t global_name = 0U;
    char iface[KIRA_WL_INTERFACE_MAX];
    bool is_null = false;
    uint32_t version = 0U;
    uint32_t new_id = 0U;

    if (kira_wl_read_u32(r, &global_name) != KIRA_WL_OK ||
        kira_wl_read_string(r, iface, sizeof(iface), &is_null, NULL) != KIRA_WL_OK ||
        is_null ||
        kira_wl_read_u32(r, &version) != KIRA_WL_OK ||
        kira_wl_read_u32(r, &new_id) != KIRA_WL_OK ||
        kira_wl_reader_remaining(r) != 0U) {
        (void)emit_display_error(srv, r->obj_id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                 "malformed wl_registry::bind", out_buf, out_cap, out_pos);
        return KIRA_WL_ERR_MALFORMED;
    }

    const kira_wl_global_t *g = kira_wl_server_find_global_by_name(srv, global_name);
    if (g == NULL || strcmp(g->interface, iface) != 0) {
        (void)emit_display_error(srv, r->obj_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                 "unknown global or interface mismatch", out_buf, out_cap, out_pos);
        return KIRA_WL_ERR_NO_GLOBAL;
    }

    if (version == 0U || version > g->version) {
        (void)emit_display_error(srv, r->obj_id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                 "unsupported interface version", out_buf, out_cap, out_pos);
        return KIRA_WL_ERR_VERSION;
    }

    if (new_id == KIRA_WL_NULL_ID) {
        (void)emit_display_error(srv, r->obj_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                 "null new_id in wl_registry::bind", out_buf, out_cap, out_pos);
        return KIRA_WL_ERR_MALFORMED;
    }

    int rc = register_object(srv, new_id, g->interface, version, g->name, r->obj_id);
    if (rc != KIRA_WL_OK) {
        (void)emit_display_error(srv, new_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                 "failed to bind global object", out_buf, out_cap, out_pos);
        return rc;
    }
    return KIRA_WL_OK;
}

static int dispatch_compositor(kira_wl_server_t *srv,
                               const kira_wl_object_t *obj,
                               kira_wl_reader_t *r,
                               uint8_t *out_buf,
                               size_t out_cap,
                               size_t *out_pos) {
    if (r->opcode == KIRA_WL_COMPOSITOR_REQ_CREATE_SURFACE) {
        uint32_t surface_id = 0U;
        if (kira_wl_read_u32(r, &surface_id) != KIRA_WL_OK ||
            surface_id == KIRA_WL_NULL_ID ||
            kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed wl_compositor::create_surface",
                                     out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }
        int rc = register_object(srv, surface_id, KIRA_WL_IFACE_SURFACE, obj->version, 0U, obj->id);
        if (rc != KIRA_WL_OK) {
            (void)emit_display_error(srv, surface_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "failed to create wl_surface", out_buf, out_cap, out_pos);
        }
        return rc;
    }

    if (r->opcode == KIRA_WL_COMPOSITOR_REQ_CREATE_REGION) {
        uint32_t region_id = 0U;
        if (kira_wl_read_u32(r, &region_id) != KIRA_WL_OK ||
            region_id == KIRA_WL_NULL_ID ||
            kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed wl_compositor::create_region",
                                     out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }
        int rc = register_object(srv, region_id, KIRA_WL_IFACE_REGION, obj->version, 0U, obj->id);
        if (rc != KIRA_WL_OK) {
            (void)emit_display_error(srv, region_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "failed to create wl_region", out_buf, out_cap, out_pos);
        }
        return rc;
    }

    (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                             "unknown wl_compositor opcode", out_buf, out_cap, out_pos);
    return KIRA_WL_ERR_METHOD;
}

static int dispatch_surface(kira_wl_server_t *srv,
                            const kira_wl_object_t *obj,
                            kira_wl_reader_t *r,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_pos) {
    if (r->opcode == KIRA_WL_SURFACE_REQ_DESTROY) {
        if (kira_wl_reader_remaining(r) != 0U) {
            return KIRA_WL_ERR_MALFORMED;
        }
        uint32_t id = obj->id;
        remove_object(srv, id);
        return emit_display_delete_id(id, out_buf, out_cap, out_pos);
    }

    if (r->opcode == KIRA_WL_SURFACE_REQ_ATTACH) {
        uint32_t buf_id = 0U;
        int32_t x = 0;
        int32_t y = 0;
        if (kira_wl_read_u32(r, &buf_id) != KIRA_WL_OK ||
            kira_wl_read_i32(r, &x) != KIRA_WL_OK ||
            kira_wl_read_i32(r, &y) != KIRA_WL_OK ||
            kira_wl_reader_remaining(r) != 0U) {
            return KIRA_WL_ERR_MALFORMED;
        }
        (void)buf_id;
        (void)x;
        (void)y;
        return KIRA_WL_OK;
    }

    if (r->opcode == KIRA_WL_SURFACE_REQ_DAMAGE) {
        int32_t x = 0, y = 0, w = 0, h = 0;
        if (kira_wl_read_i32(r, &x) != KIRA_WL_OK ||
            kira_wl_read_i32(r, &y) != KIRA_WL_OK ||
            kira_wl_read_i32(r, &w) != KIRA_WL_OK ||
            kira_wl_read_i32(r, &h) != KIRA_WL_OK ||
            kira_wl_reader_remaining(r) != 0U) {
            return KIRA_WL_ERR_MALFORMED;
        }
        (void)x;
        (void)y;
        (void)w;
        (void)h;
        return KIRA_WL_OK;
    }

    if (r->opcode == KIRA_WL_SURFACE_REQ_COMMIT) {
        if (kira_wl_reader_remaining(r) != 0U) {
            return KIRA_WL_ERR_MALFORMED;
        }
        srv->surface_commit_count++;
        return KIRA_WL_OK;
    }

    (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                             "unknown wl_surface opcode", out_buf, out_cap, out_pos);
    return KIRA_WL_ERR_METHOD;
}

static int dispatch_xdg_wm_base(kira_wl_server_t *srv,
                                const kira_wl_object_t *obj,
                                kira_wl_reader_t *r,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_pos) {
    if (r->opcode == KIRA_WL_XDG_WM_BASE_REQ_DESTROY) {
        if (kira_wl_reader_remaining(r) != 0U) {
            return KIRA_WL_ERR_MALFORMED;
        }
        uint32_t id = obj->id;
        remove_object(srv, id);
        return emit_display_delete_id(id, out_buf, out_cap, out_pos);
    }

    if (r->opcode == KIRA_WL_XDG_WM_BASE_REQ_GET_XDG_SURFACE) {
        uint32_t xdg_surface_id = 0U;
        uint32_t surface_id = 0U;
        if (kira_wl_read_u32(r, &xdg_surface_id) != KIRA_WL_OK ||
            kira_wl_read_u32(r, &surface_id) != KIRA_WL_OK ||
            xdg_surface_id == KIRA_WL_NULL_ID ||
            kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed xdg_wm_base::get_xdg_surface",
                                     out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }

        const kira_wl_object_t *surf = kira_wl_server_find_object(srv, surface_id);
        if (surf == NULL || strcmp(surf->interface, KIRA_WL_IFACE_SURFACE) != 0) {
            (void)emit_display_error(srv, surface_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "surface argument is not a wl_surface",
                                     out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_NO_OBJECT;
        }

        int rc = register_object(srv, xdg_surface_id, KIRA_WL_IFACE_XDG_SURFACE,
                                 obj->version, 0U, surface_id);
        if (rc != KIRA_WL_OK) {
            (void)emit_display_error(srv, xdg_surface_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                     "failed to create xdg_surface", out_buf, out_cap, out_pos);
        }
        return rc;
    }

    if (r->opcode == KIRA_WL_XDG_WM_BASE_REQ_PONG) {
        uint32_t serial = 0U;
        if (kira_wl_read_u32(r, &serial) != KIRA_WL_OK || kira_wl_reader_remaining(r) != 0U) {
            (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                     "malformed xdg_wm_base::pong", out_buf, out_cap, out_pos);
            return KIRA_WL_ERR_MALFORMED;
        }
        srv->last_pong_serial = serial;
        return KIRA_WL_OK;
    }

    (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                             "unknown xdg_wm_base opcode", out_buf, out_cap, out_pos);
    return KIRA_WL_ERR_METHOD;
}

int kira_wl_server_dispatch(kira_wl_server_t *srv,
                            const uint8_t *in_pkt,
                            size_t in_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (srv == NULL || in_pkt == NULL) {
        return KIRA_WL_ERR_ARGS;
    }
    if (out_len != NULL) {
        *out_len = 0U;
    }

    kira_wl_reader_t r;
    int rc = kira_wl_reader_init(&r, in_pkt, in_len);
    if (rc != KIRA_WL_OK) {
        return rc;
    }

    size_t out_pos = 0U;
    const kira_wl_object_t *obj = kira_wl_server_find_object(srv, r.obj_id);
    if (obj == NULL) {
        (void)emit_display_error(srv, r.obj_id, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT,
                                 "unknown object id", out_buf, out_cap, &out_pos);
        if (out_len != NULL) {
            *out_len = out_pos;
        }
        return KIRA_WL_ERR_NO_OBJECT;
    }

    if (strcmp(obj->interface, KIRA_WL_IFACE_DISPLAY) == 0) {
        rc = dispatch_display(srv, &r, out_buf, out_cap, &out_pos);
    } else if (strcmp(obj->interface, KIRA_WL_IFACE_REGISTRY) == 0) {
        rc = dispatch_registry(srv, &r, out_buf, out_cap, &out_pos);
    } else if (strcmp(obj->interface, KIRA_WL_IFACE_COMPOSITOR) == 0) {
        rc = dispatch_compositor(srv, obj, &r, out_buf, out_cap, &out_pos);
    } else if (strcmp(obj->interface, KIRA_WL_IFACE_SURFACE) == 0) {
        rc = dispatch_surface(srv, obj, &r, out_buf, out_cap, &out_pos);
    } else if (strcmp(obj->interface, KIRA_WL_IFACE_XDG_WM_BASE) == 0) {
        rc = dispatch_xdg_wm_base(srv, obj, &r, out_buf, out_cap, &out_pos);
    } else {
        (void)emit_display_error(srv, obj->id, KIRA_WL_DISPLAY_ERR_INVALID_METHOD,
                                 "interface has no registered handler",
                                 out_buf, out_cap, &out_pos);
        rc = KIRA_WL_ERR_METHOD;
    }

    if (out_len != NULL) {
        *out_len = out_pos;
    }
    return rc;
}

int kira_wl_server_process_stream(kira_wl_server_t *srv,
                                  const uint8_t *stream,
                                  size_t stream_len,
                                  size_t *consumed,
                                  uint8_t *out_buf,
                                  size_t out_cap,
                                  size_t *out_len) {
    if (srv == NULL || stream == NULL) {
        return KIRA_WL_ERR_ARGS;
    }

    size_t offset = 0U;
    size_t total_out = 0U;

    while (offset < stream_len) {
        kira_wl_packet_t pkt;
        int rc = kira_wl_next_packet(stream, stream_len, &offset, &pkt);
        if (rc == KIRA_WL_ERR_INCOMPLETE) {
            break;
        }
        if (rc != KIRA_WL_OK) {
            if (consumed != NULL) {
                *consumed = offset;
            }
            if (out_len != NULL) {
                *out_len = total_out;
            }
            return rc;
        }

        size_t step_out = 0U;
        uint8_t *step_buf = (out_buf != NULL && total_out <= out_cap) ? (out_buf + total_out) : NULL;
        size_t step_cap = (out_buf != NULL && total_out <= out_cap) ? (out_cap - total_out) : 0U;

        rc = kira_wl_server_dispatch(srv, pkt.raw, pkt.size, step_buf, step_cap, &step_out);
        total_out += step_out;
        if (rc != KIRA_WL_OK) {
            if (consumed != NULL) {
                *consumed = offset;
            }
            if (out_len != NULL) {
                *out_len = total_out;
            }
            return rc;
        }
    }

    if (consumed != NULL) {
        *consumed = offset;
    }
    if (out_len != NULL) {
        *out_len = total_out;
    }
    return KIRA_WL_OK;
}

/* =========================================================================
 * Convenience Encoders
 * ========================================================================= */

int kira_wl_encode_display_sync(uint8_t *buf, size_t cap, uint32_t callback_id, size_t *out_len) {
    if (callback_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_REQ_SYNC);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, callback_id);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_display_get_registry(uint8_t *buf,
                                        size_t cap,
                                        uint32_t registry_id,
                                        size_t *out_len) {
    if (registry_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, KIRA_WL_DISPLAY_ID, KIRA_WL_DISPLAY_REQ_GET_REGISTRY);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, registry_id);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_registry_bind(uint8_t *buf,
                                 size_t cap,
                                 uint32_t registry_id,
                                 uint32_t global_name,
                                 const char *interface,
                                 uint32_t version,
                                 uint32_t new_id,
                                 size_t *out_len) {
    if (registry_id == KIRA_WL_NULL_ID || interface == NULL || new_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, registry_id, KIRA_WL_REGISTRY_REQ_BIND);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, global_name);
    (void)kira_wl_write_string(&w, interface);
    (void)kira_wl_write_u32(&w, version);
    (void)kira_wl_write_u32(&w, new_id);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_compositor_create_surface(uint8_t *buf,
                                             size_t cap,
                                             uint32_t compositor_id,
                                             uint32_t surface_id,
                                             size_t *out_len) {
    if (compositor_id == KIRA_WL_NULL_ID || surface_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, compositor_id,
                                 KIRA_WL_COMPOSITOR_REQ_CREATE_SURFACE);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, surface_id);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_xdg_get_surface(uint8_t *buf,
                                   size_t cap,
                                   uint32_t xdg_wm_base_id,
                                   uint32_t xdg_surface_id,
                                   uint32_t wl_surface_id,
                                   size_t *out_len) {
    if (xdg_wm_base_id == KIRA_WL_NULL_ID ||
        xdg_surface_id == KIRA_WL_NULL_ID ||
        wl_surface_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, xdg_wm_base_id,
                                 KIRA_WL_XDG_WM_BASE_REQ_GET_XDG_SURFACE);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, xdg_surface_id);
    (void)kira_wl_write_u32(&w, wl_surface_id);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_xdg_pong(uint8_t *buf,
                            size_t cap,
                            uint32_t xdg_wm_base_id,
                            uint32_t serial,
                            size_t *out_len) {
    if (xdg_wm_base_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, xdg_wm_base_id, KIRA_WL_XDG_WM_BASE_REQ_PONG);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, serial);
    return kira_wl_writer_finish(&w, out_len);
}

int kira_wl_encode_xdg_ping(uint8_t *buf,
                            size_t cap,
                            uint32_t xdg_wm_base_id,
                            uint32_t serial,
                            size_t *out_len) {
    if (xdg_wm_base_id == KIRA_WL_NULL_ID) {
        return KIRA_WL_ERR_ARGS;
    }
    kira_wl_writer_t w;
    int rc = kira_wl_writer_init(&w, buf, cap, xdg_wm_base_id, KIRA_WL_XDG_WM_BASE_EVT_PING);
    if (rc != KIRA_WL_OK) {
        return rc;
    }
    (void)kira_wl_write_u32(&w, serial);
    return kira_wl_writer_finish(&w, out_len);
}

/* =========================================================================
 * Diagnostics
 * ========================================================================= */

const char *kira_wl_strerror(int err) {
    switch (err) {
    case KIRA_WL_OK:               return "ok";
    case KIRA_WL_ERR_ARGS:         return "invalid arguments";
    case KIRA_WL_ERR_BUFFER_SMALL: return "buffer too small";
    case KIRA_WL_ERR_INCOMPLETE:   return "incomplete wire packet";
    case KIRA_WL_ERR_MALFORMED:    return "malformed wire packet";
    case KIRA_WL_ERR_BOUNDS:       return "wire read out of bounds";
    case KIRA_WL_ERR_OVERFLOW:     return "wire message size overflow";
    case KIRA_WL_ERR_NO_OBJECT:    return "unknown object id";
    case KIRA_WL_ERR_DUPLICATE_ID: return "duplicate object id";
    case KIRA_WL_ERR_NO_GLOBAL:    return "unknown global interface";
    case KIRA_WL_ERR_VERSION:      return "unsupported interface version";
    case KIRA_WL_ERR_METHOD:       return "unknown interface opcode";
    case KIRA_WL_ERR_FULL:         return "registry or object table full";
    default:                       return "unknown error";
    }
}
