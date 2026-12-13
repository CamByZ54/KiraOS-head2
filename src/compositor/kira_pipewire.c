#include "kira_pipewire.h"

#include <string.h>

/* =========================================================================
 * Internal Helpers (Endian-safe, Alignment-safe C11 primitives)
 * ========================================================================= */

static void kira_pw_put_u32(uint8_t *dst, uint32_t v) {
    memcpy(dst, &v, sizeof(v));
}

static uint32_t kira_pw_get_u32(const uint8_t *src) {
    uint32_t v = 0;
    memcpy(&v, src, sizeof(v));
    return v;
}

static int32_t kira_pw_get_i32(const uint8_t *src) {
    int32_t v = 0;
    memcpy(&v, src, sizeof(v));
    return v;
}

static int64_t kira_pw_get_i64(const uint8_t *src) {
    int64_t v = 0;
    memcpy(&v, src, sizeof(v));
    return v;
}

static float kira_pw_get_f32(const uint8_t *src) {
    float v = 0.0f;
    memcpy(&v, src, sizeof(v));
    return v;
}

static double kira_pw_get_f64(const uint8_t *src) {
    double v = 0.0;
    memcpy(&v, src, sizeof(v));
    return v;
}

size_t kira_pw_pod_align8(size_t n) {
    return (n + (KIRA_PW_POD_ALIGN - 1U)) & ~(size_t)(KIRA_PW_POD_ALIGN - 1U);
}

const char *kira_pw_pod_type_name(kira_pw_spa_type_t type) {
    switch (type) {
    case KIRA_PW_SPA_TYPE_None:      return "SPA_TYPE_None";
    case KIRA_PW_SPA_TYPE_Bool:      return "SPA_TYPE_Bool";
    case KIRA_PW_SPA_TYPE_Id:        return "SPA_TYPE_Id";
    case KIRA_PW_SPA_TYPE_Int:       return "SPA_TYPE_Int";
    case KIRA_PW_SPA_TYPE_Long:      return "SPA_TYPE_Long";
    case KIRA_PW_SPA_TYPE_Float:     return "SPA_TYPE_Float";
    case KIRA_PW_SPA_TYPE_Double:    return "SPA_TYPE_Double";
    case KIRA_PW_SPA_TYPE_String:    return "SPA_TYPE_String";
    case KIRA_PW_SPA_TYPE_Rectangle: return "SPA_TYPE_Rectangle";
    case KIRA_PW_SPA_TYPE_Fraction:  return "SPA_TYPE_Fraction";
    case KIRA_PW_SPA_TYPE_Object:    return "SPA_TYPE_Object";
    default:                         return "SPA_TYPE_Unknown";
    }
}

/* =========================================================================
 * SPA-POD Builder Implementation
 * ========================================================================= */

void kira_pw_pod_builder_init(kira_pw_pod_builder_t *b, uint8_t *buf, size_t cap) {
    if (!b) {
        return;
    }
    b->buf = buf;
    b->cap = cap;
    b->offset = 0;
    b->overflow = false;
}

size_t kira_pw_pod_builder_size(const kira_pw_pod_builder_t *b) {
    return b ? b->offset : 0U;
}

static kira_pw_status_t kira_pw_pod_reserve(kira_pw_pod_builder_t *b, size_t bytes) {
    if (!b || !b->buf) {
        return KIRA_PW_ERR_INVALID;
    }
    if (b->overflow || bytes > b->cap || b->offset > b->cap - bytes) {
        b->overflow = true;
        return KIRA_PW_ERR_NO_SPACE;
    }
    return KIRA_PW_OK;
}

static kira_pw_status_t kira_pw_pod_write_raw(kira_pw_pod_builder_t *b,
                                              kira_pw_spa_type_t type,
                                              const void *payload,
                                              uint32_t payload_size) {
    size_t padded = kira_pw_pod_align8((size_t)payload_size);
    if (padded < (size_t)payload_size) {
        return KIRA_PW_ERR_NO_SPACE;
    }
    if (padded > SIZE_MAX - KIRA_PW_POD_HEADER_SIZE) {
        return KIRA_PW_ERR_NO_SPACE;
    }
    size_t total = KIRA_PW_POD_HEADER_SIZE + padded;
    kira_pw_status_t st = kira_pw_pod_reserve(b, total);
    if (st != KIRA_PW_OK) {
        return st;
    }

    uint8_t *p = b->buf + b->offset;
    kira_pw_put_u32(p, payload_size);
    kira_pw_put_u32(p + 4U, (uint32_t)type);
    if (payload_size > 0U && payload) {
        memcpy(p + KIRA_PW_POD_HEADER_SIZE, payload, payload_size);
    }
    if (padded > (size_t)payload_size) {
        memset(p + KIRA_PW_POD_HEADER_SIZE + payload_size, 0, padded - (size_t)payload_size);
    }
    b->offset += total;
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_pod_write_bool(kira_pw_pod_builder_t *b, bool val) {
    int32_t v = val ? 1 : 0;
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Bool, &v, 4U);
}

kira_pw_status_t kira_pw_pod_write_id(kira_pw_pod_builder_t *b, uint32_t val) {
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Id, &val, 4U);
}

kira_pw_status_t kira_pw_pod_write_int(kira_pw_pod_builder_t *b, int32_t val) {
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Int, &val, 4U);
}

kira_pw_status_t kira_pw_pod_write_long(kira_pw_pod_builder_t *b, int64_t val) {
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Long, &val, 8U);
}

kira_pw_status_t kira_pw_pod_write_float(kira_pw_pod_builder_t *b, float val) {
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Float, &val, 4U);
}

kira_pw_status_t kira_pw_pod_write_string(kira_pw_pod_builder_t *b, const char *str) {
    if (!str) {
        return KIRA_PW_ERR_INVALID;
    }
    size_t slen = strlen(str);
    if (slen >= (size_t)UINT32_MAX) {
        return KIRA_PW_ERR_NO_SPACE;
    }
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_String, str, (uint32_t)(slen + 1U));
}

kira_pw_status_t kira_pw_pod_write_rectangle(kira_pw_pod_builder_t *b, kira_pw_rectangle_t rect) {
    uint8_t raw[8];
    kira_pw_put_u32(raw, rect.width);
    kira_pw_put_u32(raw + 4U, rect.height);
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Rectangle, raw, 8U);
}

kira_pw_status_t kira_pw_pod_write_fraction(kira_pw_pod_builder_t *b, kira_pw_fraction_t frac) {
    uint8_t raw[8];
    kira_pw_put_u32(raw, frac.num);
    kira_pw_put_u32(raw + 4U, frac.denom);
    return kira_pw_pod_write_raw(b, KIRA_PW_SPA_TYPE_Fraction, raw, 8U);
}

kira_pw_status_t kira_pw_pod_object_begin(kira_pw_pod_builder_t *b,
                                          kira_pw_pod_frame_t *frame,
                                          uint32_t object_type,
                                          uint32_t object_id) {
    if (!b || !frame) {
        return KIRA_PW_ERR_INVALID;
    }
    kira_pw_status_t st = kira_pw_pod_reserve(b, KIRA_PW_POD_HEADER_SIZE + KIRA_PW_POD_OBJ_BODY_HDR);
    if (st != KIRA_PW_OK) {
        return st;
    }
    frame->header_offset = b->offset;
    frame->active = true;

    uint8_t *p = b->buf + b->offset;
    kira_pw_put_u32(p, KIRA_PW_POD_OBJ_BODY_HDR);
    kira_pw_put_u32(p + 4U, (uint32_t)KIRA_PW_SPA_TYPE_Object);
    kira_pw_put_u32(p + 8U, object_type);
    kira_pw_put_u32(p + 12U, object_id);
    b->offset += KIRA_PW_POD_HEADER_SIZE + KIRA_PW_POD_OBJ_BODY_HDR;
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_pod_write_prop_header(kira_pw_pod_builder_t *b,
                                               uint32_t key,
                                               uint32_t flags) {
    kira_pw_status_t st = kira_pw_pod_reserve(b, KIRA_PW_POD_PROP_HDR_SIZE);
    if (st != KIRA_PW_OK) {
        return st;
    }
    uint8_t *p = b->buf + b->offset;
    kira_pw_put_u32(p, key);
    kira_pw_put_u32(p + 4U, flags);
    b->offset += KIRA_PW_POD_PROP_HDR_SIZE;
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_pod_object_end(kira_pw_pod_builder_t *b,
                                        kira_pw_pod_frame_t *frame) {
    if (!b || !frame || !frame->active) {
        return KIRA_PW_ERR_INVALID;
    }
    if (b->overflow || b->offset < frame->header_offset + KIRA_PW_POD_HEADER_SIZE) {
        frame->active = false;
        return KIRA_PW_ERR_MALFORMED;
    }
    size_t body_len = b->offset - (frame->header_offset + KIRA_PW_POD_HEADER_SIZE);
    if (body_len > (size_t)UINT32_MAX) {
        frame->active = false;
        return KIRA_PW_ERR_NO_SPACE;
    }
    size_t padded = kira_pw_pod_align8(body_len);
    size_t pad_bytes = padded - body_len;
    if (pad_bytes > 0U) {
        kira_pw_status_t st = kira_pw_pod_reserve(b, pad_bytes);
        if (st != KIRA_PW_OK) {
            frame->active = false;
            return st;
        }
        memset(b->buf + b->offset, 0, pad_bytes);
        b->offset += pad_bytes;
    }
    kira_pw_put_u32(b->buf + frame->header_offset, (uint32_t)body_len);
    frame->active = false;
    return KIRA_PW_OK;
}

/* =========================================================================
 * SPA-POD Parser & Object Iterator Implementation
 * ========================================================================= */

void kira_pw_pod_parser_init(kira_pw_pod_parser_t *p, const uint8_t *buf, size_t len) {
    if (!p) {
        return;
    }
    p->buf = buf;
    p->len = len;
    p->offset = 0;
}

bool kira_pw_pod_parser_eof(const kira_pw_pod_parser_t *p) {
    return (!p || p->offset >= p->len);
}

static kira_pw_status_t kira_pw_pod_decode_at(const uint8_t *buf,
                                              size_t len,
                                              size_t *io_offset,
                                              kira_pw_pod_value_t *out) {
    if (!buf || !io_offset || !out) {
        return KIRA_PW_ERR_INVALID;
    }
    size_t off = *io_offset;
    if (off > len || (len - off) < KIRA_PW_POD_HEADER_SIZE) {
        return KIRA_PW_ERR_TRUNCATED;
    }

    uint32_t raw_size = kira_pw_get_u32(buf + off);
    uint32_t raw_type = kira_pw_get_u32(buf + off + 4U);

    size_t padded = kira_pw_pod_align8((size_t)raw_size);
    if (padded < (size_t)raw_size || padded > SIZE_MAX - KIRA_PW_POD_HEADER_SIZE) {
        return KIRA_PW_ERR_MALFORMED;
    }
    size_t total = KIRA_PW_POD_HEADER_SIZE + padded;
    if (total > (len - off)) {
        return KIRA_PW_ERR_TRUNCATED;
    }

    const uint8_t *payload = buf + off + KIRA_PW_POD_HEADER_SIZE;
    memset(out, 0, sizeof(*out));
    out->type = (kira_pw_spa_type_t)raw_type;
    out->raw_size = raw_size;

    switch (out->type) {
    case KIRA_PW_SPA_TYPE_None:
        if (raw_size != 0U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        break;
    case KIRA_PW_SPA_TYPE_Bool:
        if (raw_size != 4U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.b = (kira_pw_get_i32(payload) != 0);
        break;
    case KIRA_PW_SPA_TYPE_Id:
        if (raw_size != 4U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.id = kira_pw_get_u32(payload);
        break;
    case KIRA_PW_SPA_TYPE_Int:
        if (raw_size != 4U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.i32 = kira_pw_get_i32(payload);
        break;
    case KIRA_PW_SPA_TYPE_Long:
        if (raw_size != 8U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.i64 = kira_pw_get_i64(payload);
        break;
    case KIRA_PW_SPA_TYPE_Float:
        if (raw_size != 4U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.f32 = kira_pw_get_f32(payload);
        break;
    case KIRA_PW_SPA_TYPE_Double:
        if (raw_size != 8U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.f64 = kira_pw_get_f64(payload);
        break;
    case KIRA_PW_SPA_TYPE_String:
        if (raw_size == 0U || payload[raw_size - 1U] != '\0') {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.str.ptr = (const char *)payload;
        out->v.str.len = (size_t)raw_size - 1U;
        break;
    case KIRA_PW_SPA_TYPE_Rectangle:
        if (raw_size != 8U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.rect.width = kira_pw_get_u32(payload);
        out->v.rect.height = kira_pw_get_u32(payload + 4U);
        break;
    case KIRA_PW_SPA_TYPE_Fraction:
        if (raw_size != 8U) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.frac.num = kira_pw_get_u32(payload);
        out->v.frac.denom = kira_pw_get_u32(payload + 4U);
        break;
    case KIRA_PW_SPA_TYPE_Object:
        if (raw_size < KIRA_PW_POD_OBJ_BODY_HDR) {
            return KIRA_PW_ERR_MALFORMED;
        }
        out->v.obj.object_type = kira_pw_get_u32(payload);
        out->v.obj.object_id = kira_pw_get_u32(payload + 4U);
        out->v.obj.body = payload + KIRA_PW_POD_OBJ_BODY_HDR;
        out->v.obj.body_size = (size_t)raw_size - KIRA_PW_POD_OBJ_BODY_HDR;
        break;
    default:
        return KIRA_PW_ERR_MALFORMED;
    }

    *io_offset = off + total;
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_pod_read_next(kira_pw_pod_parser_t *p, kira_pw_pod_value_t *out) {
    if (!p) {
        return KIRA_PW_ERR_INVALID;
    }
    return kira_pw_pod_decode_at(p->buf, p->len, &p->offset, out);
}

void kira_pw_pod_object_iter_init(kira_pw_pod_object_iter_t *it,
                                  const kira_pw_pod_object_view_t *obj) {
    if (!it) {
        return;
    }
    if (!obj) {
        it->buf = NULL;
        it->len = 0;
        it->offset = 0;
        return;
    }
    it->buf = obj->body;
    it->len = obj->body_size;
    it->offset = 0;
}

bool kira_pw_pod_object_iter_eof(const kira_pw_pod_object_iter_t *it) {
    return (!it || it->offset >= it->len);
}

kira_pw_status_t kira_pw_pod_object_iter_next(kira_pw_pod_object_iter_t *it,
                                              kira_pw_pod_prop_t *out_prop) {
    if (!it || !it->buf || !out_prop) {
        return KIRA_PW_ERR_INVALID;
    }
    if (it->offset > it->len || (it->len - it->offset) < KIRA_PW_POD_PROP_HDR_SIZE) {
        return KIRA_PW_ERR_TRUNCATED;
    }
    size_t cursor = it->offset;
    uint32_t key = kira_pw_get_u32(it->buf + cursor);
    uint32_t flags = kira_pw_get_u32(it->buf + cursor + 4U);
    cursor += KIRA_PW_POD_PROP_HDR_SIZE;

    kira_pw_pod_value_t val;
    kira_pw_status_t st = kira_pw_pod_decode_at(it->buf, it->len, &cursor, &val);
    if (st != KIRA_PW_OK) {
        return st;
    }
    out_prop->key = key;
    out_prop->flags = flags;
    out_prop->value = val;
    it->offset = cursor;
    return KIRA_PW_OK;
}

/* =========================================================================
 * PipeWire Audio Graph Routing Planner Implementation
 * ========================================================================= */

void kira_pw_graph_init(kira_pw_graph_t *g) {
    if (!g) {
        return;
    }
    memset(g, 0, sizeof(*g));
    g->next_node_id = 1U;
    g->next_link_id = 1U;
    g->default_sink_id = 0U;
    g->default_source_id = 0U;
}

static int kira_pw_find_node_index(const kira_pw_graph_t *g, uint32_t node_id) {
    if (!g || node_id == 0U) {
        return -1;
    }
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        if (g->nodes[i].active && g->nodes[i].id == node_id) {
            return (int)i;
        }
    }
    return -1;
}

const kira_pw_node_t *kira_pw_graph_find_node(const kira_pw_graph_t *g, uint32_t node_id) {
    int idx = kira_pw_find_node_index(g, node_id);
    return (idx >= 0) ? &g->nodes[idx] : NULL;
}

const kira_pw_link_t *kira_pw_graph_find_link(const kira_pw_graph_t *g,
                                              uint32_t src_node,
                                              uint32_t dst_node) {
    if (!g || src_node == 0U || dst_node == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (g->links[i].active &&
            g->links[i].src_node == src_node &&
            g->links[i].dst_node == dst_node) {
            return &g->links[i];
        }
    }
    return NULL;
}

size_t kira_pw_graph_node_count(const kira_pw_graph_t *g) {
    if (!g) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        if (g->nodes[i].active) {
            ++count;
        }
    }
    return count;
}

size_t kira_pw_graph_link_count(const kira_pw_graph_t *g) {
    if (!g) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (g->links[i].active) {
            ++count;
        }
    }
    return count;
}

static uint32_t kira_pw_pick_best_node_of_type(const kira_pw_graph_t *g,
                                               kira_pw_node_type_t type) {
    uint32_t best_id = 0U;
    int32_t best_prio = INT32_MIN;
    bool found = false;

    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        const kira_pw_node_t *n = &g->nodes[i];
        if (!n->active || n->type != type) {
            continue;
        }
        if (!found || n->priority > best_prio ||
            (n->priority == best_prio && n->id > best_id)) {
            best_id = n->id;
            best_prio = n->priority;
            found = true;
        }
    }
    return best_id;
}

kira_pw_status_t kira_pw_graph_add_node(kira_pw_graph_t *g,
                                        const char *name,
                                        kira_pw_node_type_t type,
                                        kira_pw_transport_t transport,
                                        int32_t priority,
                                        uint32_t sample_rate,
                                        uint32_t channels,
                                        uint32_t *out_node_id) {
    if (!g || !name || name[0] == '\0') {
        return KIRA_PW_ERR_INVALID;
    }
    if (type < KIRA_PW_NODE_AUDIO_SINK || type > KIRA_PW_NODE_STREAM_INPUT) {
        return KIRA_PW_ERR_INVALID;
    }
    if (sample_rate == 0U || channels == 0U) {
        return KIRA_PW_ERR_INVALID;
    }

    int free_slot = -1;
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        if (!g->nodes[i].active) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0) {
        return KIRA_PW_ERR_NO_SPACE;
    }

    kira_pw_node_t *n = &g->nodes[free_slot];
    memset(n, 0, sizeof(*n));
    n->id = g->next_node_id++;
    if (g->next_node_id == 0U) {
        g->next_node_id = 1U;
    }
    strncpy(n->name, name, KIRA_PW_NAME_MAX - 1U);
    n->name[KIRA_PW_NAME_MAX - 1U] = '\0';
    n->type = type;
    n->transport = transport;
    n->priority = priority;
    n->sample_rate = sample_rate;
    n->channels = channels;
    n->latency_frames = 256U;
    n->volume = 1.0f;
    n->muted = false;
    n->follow_default = (type == KIRA_PW_NODE_STREAM_OUTPUT ||
                         type == KIRA_PW_NODE_STREAM_INPUT);
    n->active = true;

    if (type == KIRA_PW_NODE_AUDIO_SINK && g->default_sink_id == 0U) {
        g->default_sink_id = n->id;
    } else if (type == KIRA_PW_NODE_AUDIO_SOURCE && g->default_source_id == 0U) {
        g->default_source_id = n->id;
    }

    if (out_node_id) {
        *out_node_id = n->id;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_set_node_follow_default(kira_pw_graph_t *g,
                                                       uint32_t node_id,
                                                       bool follow_default) {
    int idx = kira_pw_find_node_index(g, node_id);
    if (idx < 0) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    g->nodes[idx].follow_default = follow_default;
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_remove_links_for_node(kira_pw_graph_t *g,
                                                     uint32_t node_id,
                                                     size_t *out_removed) {
    if (!g || node_id == 0U) {
        return KIRA_PW_ERR_INVALID;
    }
    size_t removed = 0U;
    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (g->links[i].active &&
            (g->links[i].src_node == node_id || g->links[i].dst_node == node_id)) {
            g->links[i].active = false;
            ++removed;
        }
    }
    if (out_removed) {
        *out_removed = removed;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_remove_node(kira_pw_graph_t *g, uint32_t node_id) {
    int idx = kira_pw_find_node_index(g, node_id);
    if (idx < 0) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    kira_pw_node_type_t type = g->nodes[idx].type;
    kira_pw_graph_remove_links_for_node(g, node_id, NULL);
    g->nodes[idx].active = false;

    if (type == KIRA_PW_NODE_AUDIO_SINK && g->default_sink_id == node_id) {
        g->default_sink_id = kira_pw_pick_best_node_of_type(g, KIRA_PW_NODE_AUDIO_SINK);
    } else if (type == KIRA_PW_NODE_AUDIO_SOURCE && g->default_source_id == node_id) {
        g->default_source_id = kira_pw_pick_best_node_of_type(g, KIRA_PW_NODE_AUDIO_SOURCE);
    }
    return KIRA_PW_OK;
}

/* =========================================================================
 * DFS Cycle Detection & Topological Sort
 * ========================================================================= */

static bool kira_pw_dfs_reaches(const kira_pw_graph_t *g,
                                int current_idx,
                                int target_idx,
                                uint8_t visited[KIRA_PW_MAX_NODES]) {
    if (current_idx == target_idx) {
        return true;
    }
    visited[current_idx] = 1U;
    uint32_t cur_id = g->nodes[current_idx].id;

    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (!g->links[i].active || g->links[i].src_node != cur_id) {
            continue;
        }
        int next_idx = kira_pw_find_node_index(g, g->links[i].dst_node);
        if (next_idx < 0 || visited[next_idx]) {
            continue;
        }
        if (kira_pw_dfs_reaches(g, next_idx, target_idx, visited)) {
            return true;
        }
    }
    return false;
}

bool kira_pw_graph_would_create_cycle(const kira_pw_graph_t *g,
                                      uint32_t src_node,
                                      uint32_t dst_node) {
    if (!g || src_node == 0U || dst_node == 0U) {
        return false;
    }
    if (src_node == dst_node) {
        return true;
    }
    int src_idx = kira_pw_find_node_index(g, src_node);
    int dst_idx = kira_pw_find_node_index(g, dst_node);
    if (src_idx < 0 || dst_idx < 0) {
        return false;
    }
    uint8_t visited[KIRA_PW_MAX_NODES];
    memset(visited, 0, sizeof(visited));
    return kira_pw_dfs_reaches(g, dst_idx, src_idx, visited);
}

static bool kira_pw_dfs_cycle_visit(const kira_pw_graph_t *g,
                                    int idx,
                                    uint8_t color[KIRA_PW_MAX_NODES]) {
    color[idx] = 1U; /* GRAY: currently on recursion stack */
    uint32_t cur_id = g->nodes[idx].id;

    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (!g->links[i].active || g->links[i].src_node != cur_id) {
            continue;
        }
        int next_idx = kira_pw_find_node_index(g, g->links[i].dst_node);
        if (next_idx < 0) {
            continue;
        }
        if (color[next_idx] == 1U) {
            return true; /* Back-edge found -> cycle */
        }
        if (color[next_idx] == 0U && kira_pw_dfs_cycle_visit(g, next_idx, color)) {
            return true;
        }
    }

    color[idx] = 2U; /* BLACK: fully explored */
    return false;
}

bool kira_pw_graph_has_cycle(const kira_pw_graph_t *g) {
    if (!g) {
        return false;
    }
    uint8_t color[KIRA_PW_MAX_NODES];
    memset(color, 0, sizeof(color));

    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        if (g->nodes[i].active && color[i] == 0U) {
            if (kira_pw_dfs_cycle_visit(g, (int)i, color)) {
                return true;
            }
        }
    }
    return false;
}

kira_pw_status_t kira_pw_graph_add_link(kira_pw_graph_t *g,
                                        uint32_t src_node,
                                        uint32_t dst_node,
                                        uint32_t *out_link_id) {
    if (!g || src_node == 0U || dst_node == 0U) {
        return KIRA_PW_ERR_INVALID;
    }
    if (kira_pw_find_node_index(g, src_node) < 0 ||
        kira_pw_find_node_index(g, dst_node) < 0) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (kira_pw_graph_find_link(g, src_node, dst_node) != NULL) {
        return KIRA_PW_ERR_DUPLICATE;
    }
    if (kira_pw_graph_would_create_cycle(g, src_node, dst_node)) {
        return KIRA_PW_ERR_CYCLE;
    }

    int free_slot = -1;
    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (!g->links[i].active) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0) {
        return KIRA_PW_ERR_NO_SPACE;
    }

    kira_pw_link_t *l = &g->links[free_slot];
    l->id = g->next_link_id++;
    if (g->next_link_id == 0U) {
        g->next_link_id = 1U;
    }
    l->src_node = src_node;
    l->dst_node = dst_node;
    l->active = true;

    if (out_link_id) {
        *out_link_id = l->id;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_remove_link(kira_pw_graph_t *g, uint32_t link_id) {
    if (!g || link_id == 0U) {
        return KIRA_PW_ERR_INVALID;
    }
    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (g->links[i].active && g->links[i].id == link_id) {
            g->links[i].active = false;
            return KIRA_PW_OK;
        }
    }
    return KIRA_PW_ERR_NOT_FOUND;
}

kira_pw_status_t kira_pw_graph_topo_sort(const kira_pw_graph_t *g,
                                         uint32_t *out_node_ids,
                                         size_t max_nodes,
                                         size_t *out_count) {
    if (!g || !out_node_ids || !out_count) {
        return KIRA_PW_ERR_INVALID;
    }
    if (kira_pw_graph_has_cycle(g)) {
        return KIRA_PW_ERR_CYCLE;
    }

    uint32_t indegree[KIRA_PW_MAX_NODES];
    bool emitted[KIRA_PW_MAX_NODES];
    memset(indegree, 0, sizeof(indegree));
    memset(emitted, 0, sizeof(emitted));

    size_t active_total = 0U;
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        if (g->nodes[i].active) {
            ++active_total;
        }
    }
    if (active_total > max_nodes) {
        return KIRA_PW_ERR_NO_SPACE;
    }

    for (size_t i = 0; i < KIRA_PW_MAX_LINKS; ++i) {
        if (!g->links[i].active) {
            continue;
        }
        int dst_idx = kira_pw_find_node_index(g, g->links[i].dst_node);
        if (dst_idx >= 0) {
            indegree[dst_idx]++;
        }
    }

    size_t count = 0U;
    while (count < active_total) {
        int next_idx = -1;
        for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
            if (g->nodes[i].active && !emitted[i] && indegree[i] == 0U) {
                next_idx = (int)i;
                break;
            }
        }
        if (next_idx < 0) {
            return KIRA_PW_ERR_CYCLE;
        }
        emitted[next_idx] = true;
        uint32_t nid = g->nodes[next_idx].id;
        out_node_ids[count++] = nid;

        for (size_t l = 0; l < KIRA_PW_MAX_LINKS; ++l) {
            if (g->links[l].active && g->links[l].src_node == nid) {
                int dst_idx = kira_pw_find_node_index(g, g->links[l].dst_node);
                if (dst_idx >= 0 && indegree[dst_idx] > 0U) {
                    indegree[dst_idx]--;
                }
            }
        }
    }

    *out_count = count;
    return KIRA_PW_OK;
}

/* =========================================================================
 * Default-Sink Switching & Hot-Plug Auto-Rerouting
 * ========================================================================= */

uint32_t kira_pw_graph_get_default_sink(const kira_pw_graph_t *g) {
    return g ? g->default_sink_id : 0U;
}

uint32_t kira_pw_graph_get_default_source(const kira_pw_graph_t *g) {
    return g ? g->default_source_id : 0U;
}

static size_t kira_pw_reroute_output_streams_to_sink(kira_pw_graph_t *g,
                                                     uint32_t target_sink_id,
                                                     bool only_unlinked_or_following) {
    if (!g || target_sink_id == 0U) {
        return 0U;
    }
    size_t rerouted = 0U;

    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        const kira_pw_node_t *n = &g->nodes[i];
        if (!n->active || n->type != KIRA_PW_NODE_STREAM_OUTPUT) {
            continue;
        }
        if (only_unlinked_or_following && !n->follow_default) {
            continue;
        }
        /* Already linked solely to target_sink_id? */
        bool already_target = false;
        bool had_other_sink = false;
        for (size_t l = 0; l < KIRA_PW_MAX_LINKS; ++l) {
            if (!g->links[l].active || g->links[l].src_node != n->id) {
                continue;
            }
            const kira_pw_node_t *dst = kira_pw_graph_find_node(g, g->links[l].dst_node);
            if (dst && dst->type == KIRA_PW_NODE_AUDIO_SINK) {
                if (dst->id == target_sink_id) {
                    already_target = true;
                } else {
                    g->links[l].active = false;
                    had_other_sink = true;
                }
            }
        }

        if (!already_target) {
            if (kira_pw_graph_add_link(g, n->id, target_sink_id, NULL) == KIRA_PW_OK) {
                ++rerouted;
            }
        } else if (had_other_sink) {
            ++rerouted;
        }
    }
    return rerouted;
}

kira_pw_status_t kira_pw_graph_set_default_sink(kira_pw_graph_t *g,
                                                uint32_t sink_id,
                                                size_t *out_rerouted) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    const kira_pw_node_t *sink = kira_pw_graph_find_node(g, sink_id);
    if (!sink) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (sink->type != KIRA_PW_NODE_AUDIO_SINK) {
        return KIRA_PW_ERR_WRONG_TYPE;
    }
    g->default_sink_id = sink_id;
    size_t rerouted = kira_pw_reroute_output_streams_to_sink(g, sink_id, true);
    if (out_rerouted) {
        *out_rerouted = rerouted;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_set_default_source(kira_pw_graph_t *g,
                                                  uint32_t source_id,
                                                  size_t *out_rerouted) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    const kira_pw_node_t *src = kira_pw_graph_find_node(g, source_id);
    if (!src) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (src->type != KIRA_PW_NODE_AUDIO_SOURCE) {
        return KIRA_PW_ERR_WRONG_TYPE;
    }
    g->default_source_id = source_id;

    size_t rerouted = 0U;
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        const kira_pw_node_t *n = &g->nodes[i];
        if (!n->active || n->type != KIRA_PW_NODE_STREAM_INPUT || !n->follow_default) {
            continue;
        }
        bool already_target = false;
        for (size_t l = 0; l < KIRA_PW_MAX_LINKS; ++l) {
            if (!g->links[l].active || g->links[l].dst_node != n->id) {
                continue;
            }
            const kira_pw_node_t *snode = kira_pw_graph_find_node(g, g->links[l].src_node);
            if (snode && snode->type == KIRA_PW_NODE_AUDIO_SOURCE) {
                if (snode->id == source_id) {
                    already_target = true;
                } else {
                    g->links[l].active = false;
                }
            }
        }
        if (!already_target) {
            if (kira_pw_graph_add_link(g, source_id, n->id, NULL) == KIRA_PW_OK) {
                ++rerouted;
            }
        }
    }

    if (out_rerouted) {
        *out_rerouted = rerouted;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_route_stream_to_default(kira_pw_graph_t *g,
                                                       uint32_t stream_node_id,
                                                       uint32_t *out_link_id) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    const kira_pw_node_t *stream = kira_pw_graph_find_node(g, stream_node_id);
    if (!stream) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (stream->type == KIRA_PW_NODE_STREAM_OUTPUT) {
        if (g->default_sink_id == 0U) {
            return KIRA_PW_ERR_NOT_FOUND;
        }
        return kira_pw_graph_add_link(g, stream_node_id, g->default_sink_id, out_link_id);
    }
    if (stream->type == KIRA_PW_NODE_STREAM_INPUT) {
        if (g->default_source_id == 0U) {
            return KIRA_PW_ERR_NOT_FOUND;
        }
        return kira_pw_graph_add_link(g, g->default_source_id, stream_node_id, out_link_id);
    }
    return KIRA_PW_ERR_WRONG_TYPE;
}

kira_pw_status_t kira_pw_graph_hotplug_sink_connect(kira_pw_graph_t *g,
                                                    const char *name,
                                                    kira_pw_transport_t transport,
                                                    int32_t priority,
                                                    uint32_t sample_rate,
                                                    uint32_t channels,
                                                    uint32_t *out_sink_id,
                                                    size_t *out_rerouted) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    uint32_t new_sink_id = 0U;
    kira_pw_status_t st = kira_pw_graph_add_node(g, name, KIRA_PW_NODE_AUDIO_SINK,
                                                 transport, priority, sample_rate,
                                                 channels, &new_sink_id);
    if (st != KIRA_PW_OK) {
        return st;
    }

    const kira_pw_node_t *cur_def = kira_pw_graph_find_node(g, g->default_sink_id);
    bool is_hotplug_external = (transport == KIRA_PW_TRANSPORT_BLUETOOTH ||
                                transport == KIRA_PW_TRANSPORT_USBC);
    bool should_switch = (!cur_def || cur_def->id == new_sink_id ||
                          is_hotplug_external || priority >= cur_def->priority);

    size_t rerouted = 0U;
    if (should_switch) {
        st = kira_pw_graph_set_default_sink(g, new_sink_id, &rerouted);
        if (st != KIRA_PW_OK) {
            return st;
        }
    }

    if (out_sink_id) {
        *out_sink_id = new_sink_id;
    }
    if (out_rerouted) {
        *out_rerouted = rerouted;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_hotplug_sink_disconnect(kira_pw_graph_t *g,
                                                       uint32_t sink_id,
                                                       uint32_t *out_new_default_sink,
                                                       size_t *out_rerouted) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    const kira_pw_node_t *sink = kira_pw_graph_find_node(g, sink_id);
    if (!sink) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (sink->type != KIRA_PW_NODE_AUDIO_SINK) {
        return KIRA_PW_ERR_WRONG_TYPE;
    }

    /* Record which STREAM_OUTPUT nodes were feeding this sink before removal */
    bool displaced[KIRA_PW_MAX_NODES];
    memset(displaced, 0, sizeof(displaced));
    for (size_t l = 0; l < KIRA_PW_MAX_LINKS; ++l) {
        if (g->links[l].active && g->links[l].dst_node == sink_id) {
            int sidx = kira_pw_find_node_index(g, g->links[l].src_node);
            if (sidx >= 0 && g->nodes[sidx].type == KIRA_PW_NODE_STREAM_OUTPUT) {
                displaced[sidx] = true;
            }
        }
    }

    kira_pw_status_t st = kira_pw_graph_remove_node(g, sink_id);
    if (st != KIRA_PW_OK) {
        return st;
    }

    uint32_t fallback_sink = g->default_sink_id;
    size_t rerouted = 0U;

    if (fallback_sink == 0U) {
        uint32_t null_sink_id = 0U;
        st = kira_pw_graph_ensure_null_sink(g, &null_sink_id);
        if (st == KIRA_PW_OK) {
            g->default_sink_id = null_sink_id;
            fallback_sink = null_sink_id;
        }
    }

    if (fallback_sink != 0U) {
        for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
            if (!displaced[i] || !g->nodes[i].active) {
                continue;
            }
            if (kira_pw_graph_add_link(g, g->nodes[i].id, fallback_sink, NULL) == KIRA_PW_OK) {
                ++rerouted;
            }
        }
    }

    if (out_new_default_sink) {
        *out_new_default_sink = fallback_sink;
    }
    if (out_rerouted) {
        *out_rerouted = rerouted;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_ensure_null_sink(kira_pw_graph_t *g,
                                                uint32_t *out_sink_id) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
        const kira_pw_node_t *n = &g->nodes[i];
        if (n->active && n->type == KIRA_PW_NODE_AUDIO_SINK &&
            n->transport == KIRA_PW_TRANSPORT_VIRTUAL) {
            if (g->default_sink_id == 0U) {
                g->default_sink_id = n->id;
            }
            if (out_sink_id) {
                *out_sink_id = n->id;
            }
            return KIRA_PW_OK;
        }
    }

    uint32_t null_sink_id = 0U;
    kira_pw_status_t st = kira_pw_graph_add_node(g, "KiraOS Null Sink",
                                                 KIRA_PW_NODE_AUDIO_SINK,
                                                 KIRA_PW_TRANSPORT_VIRTUAL,
                                                 -1000, 48000U, 2U,
                                                 &null_sink_id);
    if (st != KIRA_PW_OK) {
        return st;
    }
    if (out_sink_id) {
        *out_sink_id = null_sink_id;
    }
    return KIRA_PW_OK;
}

kira_pw_status_t kira_pw_graph_hotplug_source_disconnect(kira_pw_graph_t *g,
                                                         uint32_t source_id,
                                                         uint32_t *out_new_default_source,
                                                         size_t *out_rerouted) {
    if (!g) {
        return KIRA_PW_ERR_INVALID;
    }
    const kira_pw_node_t *src = kira_pw_graph_find_node(g, source_id);
    if (!src) {
        return KIRA_PW_ERR_NOT_FOUND;
    }
    if (src->type != KIRA_PW_NODE_AUDIO_SOURCE) {
        return KIRA_PW_ERR_WRONG_TYPE;
    }

    /* Record which STREAM_INPUT nodes were receiving from this source before removal */
    bool displaced[KIRA_PW_MAX_NODES];
    memset(displaced, 0, sizeof(displaced));
    for (size_t l = 0; l < KIRA_PW_MAX_LINKS; ++l) {
        if (g->links[l].active && g->links[l].src_node == source_id) {
            int didx = kira_pw_find_node_index(g, g->links[l].dst_node);
            if (didx >= 0 && g->nodes[didx].type == KIRA_PW_NODE_STREAM_INPUT) {
                displaced[didx] = true;
            }
        }
    }

    kira_pw_status_t st = kira_pw_graph_remove_node(g, source_id);
    if (st != KIRA_PW_OK) {
        return st;
    }

    uint32_t fallback_source = g->default_source_id;
    size_t rerouted = 0U;

    if (fallback_source != 0U) {
        for (size_t i = 0; i < KIRA_PW_MAX_NODES; ++i) {
            if (!displaced[i] || !g->nodes[i].active) {
                continue;
            }
            if (kira_pw_graph_add_link(g, fallback_source, g->nodes[i].id, NULL) == KIRA_PW_OK) {
                ++rerouted;
            }
        }
    }

    if (out_new_default_source) {
        *out_new_default_source = fallback_source;
    }
    if (out_rerouted) {
        *out_rerouted = rerouted;
    }
    return KIRA_PW_OK;
}

/* =========================================================================
 * Node SPA-POD Property Serializer
 * ========================================================================= */

kira_pw_status_t kira_pw_node_encode_pod(const kira_pw_node_t *node,
                                         uint8_t *buf,
                                         size_t cap,
                                         size_t *out_len) {
    if (!node || !buf || !out_len) {
        return KIRA_PW_ERR_INVALID;
    }

    kira_pw_pod_builder_t b;
    kira_pw_pod_frame_t frame;
    kira_pw_pod_builder_init(&b, buf, cap);

    kira_pw_status_t st = kira_pw_pod_object_begin(&b, &frame,
                                                   KIRA_PW_SPA_OBJECT_Props,
                                                   KIRA_PW_SPA_PARAM_Props);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_deviceName, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_string(&b, node->name);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_nodeType, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_id(&b, (uint32_t)node->type);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_rate, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_int(&b, (int32_t)node->sample_rate);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_channels, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_int(&b, (int32_t)node->channels);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_volume, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_float(&b, node->volume);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_mute, 0U);
    if (st != KIRA_PW_OK) return st;
    st = kira_pw_pod_write_bool(&b, node->muted);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_write_prop_header(&b, KIRA_PW_SPA_PROP_latency, 0U);
    if (st != KIRA_PW_OK) return st;
    uint32_t lat_frames = node->latency_frames ? node->latency_frames : 256U;
    kira_pw_fraction_t lat = { lat_frames, node->sample_rate };
    st = kira_pw_pod_write_fraction(&b, lat);
    if (st != KIRA_PW_OK) return st;

    st = kira_pw_pod_object_end(&b, &frame);
    if (st != KIRA_PW_OK) return st;

    *out_len = kira_pw_pod_builder_size(&b);
    return KIRA_PW_OK;
}

/* =========================================================================
 * Bluetooth LE Audio (BAP/LC3 Duplex), Split-Route Mic-Badge Policy &
 * Quantum Clamping (RFC-W23-T2 Y6)
 * ========================================================================= */

kira_bt_audio_route_t kira_pw_select_bt_route(int has_bap_lc3_duplex,
                                              int user_hfp_optin,
                                              int *show_mic_badge_out) {
    if (has_bap_lc3_duplex != 0) {
        if (show_mic_badge_out) {
            *show_mic_badge_out = 0;
        }
        return KIRA_BT_ROUTE_BAP_LC3_DUPLEX;
    }
    if (user_hfp_optin != 0) {
        if (show_mic_badge_out) {
            *show_mic_badge_out = 0;
        }
        return KIRA_BT_ROUTE_HFP_MSBC_OPTIN;
    }
    if (show_mic_badge_out) {
        *show_mic_badge_out = 1;
    }
    return KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC;
}

uint32_t kira_pw_clamp_quantum(uint32_t q) {
    if (q < KIRA_PW_MIN_QUANTUM) {
        return KIRA_PW_MIN_QUANTUM;
    }
    if (q > KIRA_PW_MAX_QUANTUM) {
        return KIRA_PW_MAX_QUANTUM;
    }
    return q;
}
