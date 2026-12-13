#include "kira_h2.h"

#include <string.h>

/*
 * KiraOS v1.8.0 RFC 7540 HTTP/2 Frame Header & RFC 7541 HPACK Static Table Codec
 * Pure C11, 100% self-contained, zero external libraries.
 */

/* -------------------------------------------------------------------------
 * Internal Big-Endian Helpers
 * ------------------------------------------------------------------------- */

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/* -------------------------------------------------------------------------
 * Diagnostics & Utilities
 * ------------------------------------------------------------------------- */

const char *kira_h2_strerror(int status) {
    switch (status) {
        case KIRA_H2_OK:                 return "OK";
        case KIRA_H2_ERR_ARGS:           return "Invalid arguments";
        case KIRA_H2_ERR_BUF_TOO_SMALL:  return "Output buffer too small";
        case KIRA_H2_ERR_INCOMPLETE:     return "Incomplete input buffer";
        case KIRA_H2_ERR_FRAME_SIZE:     return "Invalid frame size";
        case KIRA_H2_ERR_PROTOCOL:       return "HTTP/2 protocol error";
        case KIRA_H2_ERR_FLOW_CONTROL:   return "Flow control error";
        case KIRA_H2_ERR_OUT_OF_RANGE:   return "Index or value out of range";
        case KIRA_H2_ERR_OVERFLOW:       return "Integer overflow";
        case KIRA_H2_ERR_INVALID_PREFIX: return "Invalid HPACK prefix bit width";
        default:                         return "Unknown error";
    }
}

const char *kira_h2_frame_type_name(uint8_t type) {
    switch (type) {
        case KIRA_H2_FRAME_DATA:          return "DATA";
        case KIRA_H2_FRAME_HEADERS:       return "HEADERS";
        case KIRA_H2_FRAME_PRIORITY:      return "PRIORITY";
        case KIRA_H2_FRAME_RST_STREAM:    return "RST_STREAM";
        case KIRA_H2_FRAME_SETTINGS:      return "SETTINGS";
        case KIRA_H2_FRAME_PUSH_PROMISE:  return "PUSH_PROMISE";
        case KIRA_H2_FRAME_PING:          return "PING";
        case KIRA_H2_FRAME_GOAWAY:        return "GOAWAY";
        case KIRA_H2_FRAME_WINDOW_UPDATE: return "WINDOW_UPDATE";
        case KIRA_H2_FRAME_CONTINUATION:  return "CONTINUATION";
        default:                          return "UNKNOWN";
    }
}

const char *kira_h2_setting_name(uint16_t id) {
    switch (id) {
        case KIRA_H2_SETTINGS_HEADER_TABLE_SIZE:      return "SETTINGS_HEADER_TABLE_SIZE";
        case KIRA_H2_SETTINGS_ENABLE_PUSH:            return "SETTINGS_ENABLE_PUSH";
        case KIRA_H2_SETTINGS_MAX_CONCURRENT_STREAMS: return "SETTINGS_MAX_CONCURRENT_STREAMS";
        case KIRA_H2_SETTINGS_INITIAL_WINDOW_SIZE:    return "SETTINGS_INITIAL_WINDOW_SIZE";
        case KIRA_H2_SETTINGS_MAX_FRAME_SIZE:         return "SETTINGS_MAX_FRAME_SIZE";
        case KIRA_H2_SETTINGS_MAX_HEADER_LIST_SIZE:   return "SETTINGS_MAX_HEADER_LIST_SIZE";
        default:                                      return "UNKNOWN";
    }
}

bool kira_h2_check_preface(const uint8_t *buf, size_t buf_len) {
    if (buf == NULL || buf_len < KIRA_H2_PREFACE_SIZE) {
        return false;
    }
    return memcmp(buf, KIRA_H2_CONNECTION_PREFACE, KIRA_H2_PREFACE_SIZE) == 0;
}

/* -------------------------------------------------------------------------
 * HTTP/2 Frame Header Codec (RFC 7540 Section 4.1 & Section 6)
 * ------------------------------------------------------------------------- */

int kira_h2_frame_header_encode(const kira_h2_frame_header_t *hdr,
                                uint8_t *out, size_t out_cap) {
    if (hdr == NULL || out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (out_cap < KIRA_H2_FRAME_HEADER_SIZE) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }
    if (hdr->length > KIRA_H2_MAX_LENGTH || hdr->stream_id > KIRA_H2_MAX_STREAM_ID) {
        return KIRA_H2_ERR_OUT_OF_RANGE;
    }

    write_be24(out, hdr->length);
    out[3] = hdr->type;
    out[4] = hdr->flags;
    /* Reserved bit (MSB) is always 0 on send per RFC 7540 Section 4.1 */
    write_be32(out + 5, hdr->stream_id & KIRA_H2_MAX_STREAM_ID);
    return KIRA_H2_OK;
}

int kira_h2_frame_header_decode(const uint8_t *buf, size_t buf_len,
                                kira_h2_frame_header_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (buf_len < KIRA_H2_FRAME_HEADER_SIZE) {
        return KIRA_H2_ERR_INCOMPLETE;
    }

    out->length    = read_be24(buf);
    out->type      = buf[3];
    out->flags     = buf[4];
    /* Reserved bit (MSB) MUST be ignored on receive per RFC 7540 Section 4.1 */
    out->stream_id = read_be32(buf + 5) & KIRA_H2_MAX_STREAM_ID;
    return KIRA_H2_OK;
}

int kira_h2_frame_header_validate(const kira_h2_frame_header_t *hdr,
                                  uint32_t max_frame_size) {
    if (hdr == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (hdr->length > KIRA_H2_MAX_LENGTH || hdr->stream_id > KIRA_H2_MAX_STREAM_ID) {
        return KIRA_H2_ERR_OUT_OF_RANGE;
    }
    if (max_frame_size > 0 && hdr->length > max_frame_size) {
        return KIRA_H2_ERR_FRAME_SIZE;
    }

    switch (hdr->type) {
        case KIRA_H2_FRAME_DATA:
        case KIRA_H2_FRAME_HEADERS:
        case KIRA_H2_FRAME_PUSH_PROMISE:
        case KIRA_H2_FRAME_CONTINUATION:
            if (hdr->stream_id == 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            break;

        case KIRA_H2_FRAME_PRIORITY:
            if (hdr->stream_id == 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            if (hdr->length != KIRA_H2_PRIORITY_SIZE) {
                return KIRA_H2_ERR_FRAME_SIZE;
            }
            break;

        case KIRA_H2_FRAME_RST_STREAM:
            if (hdr->stream_id == 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            if (hdr->length != KIRA_H2_RST_STREAM_SIZE) {
                return KIRA_H2_ERR_FRAME_SIZE;
            }
            break;

        case KIRA_H2_FRAME_SETTINGS:
            if (hdr->stream_id != 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            if ((hdr->flags & KIRA_H2_FLAG_ACK) != 0U) {
                if (hdr->length != 0U) {
                    return KIRA_H2_ERR_FRAME_SIZE;
                }
            } else {
                if ((hdr->length % KIRA_H2_SETTING_ENTRY_SIZE) != 0U) {
                    return KIRA_H2_ERR_FRAME_SIZE;
                }
            }
            break;

        case KIRA_H2_FRAME_PING:
            if (hdr->stream_id != 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            if (hdr->length != KIRA_H2_PING_PAYLOAD_SIZE) {
                return KIRA_H2_ERR_FRAME_SIZE;
            }
            break;

        case KIRA_H2_FRAME_GOAWAY:
            if (hdr->stream_id != 0U) {
                return KIRA_H2_ERR_PROTOCOL;
            }
            if (hdr->length < KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE) {
                return KIRA_H2_ERR_FRAME_SIZE;
            }
            break;

        case KIRA_H2_FRAME_WINDOW_UPDATE:
            if (hdr->length != KIRA_H2_WINDOW_UPDATE_SIZE) {
                return KIRA_H2_ERR_FRAME_SIZE;
            }
            break;

        default:
            /* RFC 7540 Section 4.1: unknown extension frame types MUST be ignored */
            break;
    }

    return KIRA_H2_OK;
}

/* -------------------------------------------------------------------------
 * SETTINGS, PING, GOAWAY & WINDOW_UPDATE Payload Codecs
 * ------------------------------------------------------------------------- */

void kira_h2_settings_init_defaults(kira_h2_settings_t *settings) {
    if (settings == NULL) {
        return;
    }
    settings->header_table_size          = KIRA_H2_DEFAULT_HEADER_TABLE_SZ;
    settings->enable_push                = 1U;
    settings->max_concurrent_streams     = 0U;
    settings->initial_window_size        = KIRA_H2_DEFAULT_WINDOW_SIZE;
    settings->max_frame_size             = KIRA_H2_DEFAULT_MAX_FRAME_SIZE;
    settings->max_header_list_size       = 0U;
    settings->has_max_concurrent_streams = false;
    settings->has_max_header_list_size   = false;
}

int kira_h2_settings_parse(const uint8_t *payload, size_t payload_len,
                           kira_h2_setting_t *out_pairs, size_t max_pairs,
                           size_t *out_count) {
    if (out_count == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (payload_len > 0U && payload == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if ((payload_len % KIRA_H2_SETTING_ENTRY_SIZE) != 0U) {
        return KIRA_H2_ERR_FRAME_SIZE;
    }

    size_t count = payload_len / KIRA_H2_SETTING_ENTRY_SIZE;
    if (count > max_pairs) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }
    if (count > 0U && out_pairs == NULL) {
        return KIRA_H2_ERR_ARGS;
    }

    for (size_t i = 0; i < count; i++) {
        const uint8_t *entry = payload + (i * KIRA_H2_SETTING_ENTRY_SIZE);
        out_pairs[i].id    = read_be16(entry);
        out_pairs[i].value = read_be32(entry + 2);
    }

    *out_count = count;
    return KIRA_H2_OK;
}

int kira_h2_settings_encode(const kira_h2_setting_t *pairs, size_t count,
                            uint8_t *out, size_t out_cap, size_t *out_len) {
    if (out_len == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (count > 0U && (pairs == NULL || out == NULL)) {
        return KIRA_H2_ERR_ARGS;
    }
    if (count > (SIZE_MAX / KIRA_H2_SETTING_ENTRY_SIZE)) {
        return KIRA_H2_ERR_OVERFLOW;
    }

    size_t needed = count * KIRA_H2_SETTING_ENTRY_SIZE;
    if (out_cap < needed) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }

    for (size_t i = 0; i < count; i++) {
        uint8_t *entry = out + (i * KIRA_H2_SETTING_ENTRY_SIZE);
        write_be16(entry, pairs[i].id);
        write_be32(entry + 2, pairs[i].value);
    }

    *out_len = needed;
    return KIRA_H2_OK;
}

int kira_h2_settings_apply(kira_h2_settings_t *settings,
                           const kira_h2_setting_t *pairs, size_t count) {
    if (settings == NULL || (count > 0U && pairs == NULL)) {
        return KIRA_H2_ERR_ARGS;
    }

    kira_h2_settings_t next = *settings;

    for (size_t i = 0; i < count; i++) {
        uint16_t id  = pairs[i].id;
        uint32_t val = pairs[i].value;

        switch (id) {
            case KIRA_H2_SETTINGS_HEADER_TABLE_SIZE:
                next.header_table_size = val;
                break;

            case KIRA_H2_SETTINGS_ENABLE_PUSH:
                if (val > 1U) {
                    return KIRA_H2_ERR_PROTOCOL;
                }
                next.enable_push = val;
                break;

            case KIRA_H2_SETTINGS_MAX_CONCURRENT_STREAMS:
                next.max_concurrent_streams     = val;
                next.has_max_concurrent_streams = true;
                break;

            case KIRA_H2_SETTINGS_INITIAL_WINDOW_SIZE:
                if (val > KIRA_H2_MAX_WINDOW_SIZE) {
                    return KIRA_H2_ERR_FLOW_CONTROL;
                }
                next.initial_window_size = val;
                break;

            case KIRA_H2_SETTINGS_MAX_FRAME_SIZE:
                if (val < KIRA_H2_MIN_MAX_FRAME_SIZE || val > KIRA_H2_MAX_MAX_FRAME_SIZE) {
                    return KIRA_H2_ERR_PROTOCOL;
                }
                next.max_frame_size = val;
                break;

            case KIRA_H2_SETTINGS_MAX_HEADER_LIST_SIZE:
                next.max_header_list_size     = val;
                next.has_max_header_list_size = true;
                break;

            default:
                /* RFC 7540 Section 6.5.2: unknown setting identifiers MUST be ignored */
                break;
        }
    }

    *settings = next;
    return KIRA_H2_OK;
}

int kira_h2_window_update_encode(uint32_t increment, uint8_t *out, size_t out_cap) {
    if (out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (out_cap < KIRA_H2_WINDOW_UPDATE_SIZE) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }
    if (increment == 0U || increment > KIRA_H2_MAX_WINDOW_SIZE) {
        return KIRA_H2_ERR_PROTOCOL;
    }
    write_be32(out, increment & KIRA_H2_MAX_WINDOW_SIZE);
    return KIRA_H2_OK;
}

int kira_h2_window_update_decode(const uint8_t *payload, size_t payload_len,
                                 uint32_t *out_increment) {
    if (payload == NULL || out_increment == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (payload_len != KIRA_H2_WINDOW_UPDATE_SIZE) {
        return KIRA_H2_ERR_FRAME_SIZE;
    }
    uint32_t inc = read_be32(payload) & KIRA_H2_MAX_WINDOW_SIZE;
    if (inc == 0U) {
        return KIRA_H2_ERR_PROTOCOL;
    }
    *out_increment = inc;
    return KIRA_H2_OK;
}

int kira_h2_goaway_encode(const kira_h2_goaway_t *goaway,
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    if (goaway == NULL || out == NULL || out_len == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (goaway->last_stream_id > KIRA_H2_MAX_STREAM_ID) {
        return KIRA_H2_ERR_OUT_OF_RANGE;
    }
    if (goaway->debug_len > 0U && goaway->debug_data == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (goaway->debug_len > (SIZE_MAX - KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE)) {
        return KIRA_H2_ERR_OVERFLOW;
    }

    size_t needed = KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE + goaway->debug_len;
    if (out_cap < needed) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }

    write_be32(out, goaway->last_stream_id & KIRA_H2_MAX_STREAM_ID);
    write_be32(out + 4, goaway->error_code);
    if (goaway->debug_len > 0U) {
        memcpy(out + 8, goaway->debug_data, goaway->debug_len);
    }

    *out_len = needed;
    return KIRA_H2_OK;
}

int kira_h2_goaway_decode(const uint8_t *payload, size_t payload_len,
                          kira_h2_goaway_t *out) {
    if (payload == NULL || out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (payload_len < KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE) {
        return KIRA_H2_ERR_FRAME_SIZE;
    }

    out->last_stream_id = read_be32(payload) & KIRA_H2_MAX_STREAM_ID;
    out->error_code     = read_be32(payload + 4);
    out->debug_len      = payload_len - KIRA_H2_GOAWAY_MIN_PAYLOAD_SIZE;
    out->debug_data     = (out->debug_len > 0U) ? (payload + 8) : NULL;
    return KIRA_H2_OK;
}

int kira_h2_ping_encode(const uint8_t opaque[KIRA_H2_PING_PAYLOAD_SIZE],
                        uint8_t *out, size_t out_cap) {
    if (opaque == NULL || out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (out_cap < KIRA_H2_PING_PAYLOAD_SIZE) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }
    memcpy(out, opaque, KIRA_H2_PING_PAYLOAD_SIZE);
    return KIRA_H2_OK;
}

int kira_h2_ping_decode(const uint8_t *payload, size_t payload_len,
                        uint8_t out_opaque[KIRA_H2_PING_PAYLOAD_SIZE]) {
    if (payload == NULL || out_opaque == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (payload_len != KIRA_H2_PING_PAYLOAD_SIZE) {
        return KIRA_H2_ERR_FRAME_SIZE;
    }
    memcpy(out_opaque, payload, KIRA_H2_PING_PAYLOAD_SIZE);
    return KIRA_H2_OK;
}

/* -------------------------------------------------------------------------
 * RFC 7541 Appendix A: HPACK Static Table (Entries 1..61)
 * ------------------------------------------------------------------------- */

static const kira_hpack_header_t g_hpack_static_table[KIRA_HPACK_STATIC_TABLE_SIZE] = {
    { ":authority",                  ""              }, /*  1 */
    { ":method",                     "GET"           }, /*  2 */
    { ":method",                     "POST"          }, /*  3 */
    { ":path",                       "/"             }, /*  4 */
    { ":path",                       "/index.html"   }, /*  5 */
    { ":scheme",                     "http"          }, /*  6 */
    { ":scheme",                     "https"         }, /*  7 */
    { ":status",                     "200"           }, /*  8 */
    { ":status",                     "204"           }, /*  9 */
    { ":status",                     "206"           }, /* 10 */
    { ":status",                     "304"           }, /* 11 */
    { ":status",                     "400"           }, /* 12 */
    { ":status",                     "404"           }, /* 13 */
    { ":status",                     "500"           }, /* 14 */
    { "accept-charset",              ""              }, /* 15 */
    { "accept-encoding",             "gzip, deflate" }, /* 16 */
    { "accept-language",             ""              }, /* 17 */
    { "accept-ranges",               ""              }, /* 18 */
    { "accept",                      ""              }, /* 19 */
    { "access-control-allow-origin", ""              }, /* 20 */
    { "age",                         ""              }, /* 21 */
    { "allow",                       ""              }, /* 22 */
    { "authorization",               ""              }, /* 23 */
    { "cache-control",               ""              }, /* 24 */
    { "content-disposition",         ""              }, /* 25 */
    { "content-encoding",            ""              }, /* 26 */
    { "content-language",            ""              }, /* 27 */
    { "content-length",              ""              }, /* 28 */
    { "content-location",            ""              }, /* 29 */
    { "content-range",               ""              }, /* 30 */
    { "content-type",                ""              }, /* 31 */
    { "cookie",                      ""              }, /* 32 */
    { "date",                        ""              }, /* 33 */
    { "etag",                        ""              }, /* 34 */
    { "expect",                      ""              }, /* 35 */
    { "expires",                     ""              }, /* 36 */
    { "from",                        ""              }, /* 37 */
    { "host",                        ""              }, /* 38 */
    { "if-match",                    ""              }, /* 39 */
    { "if-modified-since",           ""              }, /* 40 */
    { "if-none-match",               ""              }, /* 41 */
    { "if-range",                    ""              }, /* 42 */
    { "if-unmodified-since",         ""              }, /* 43 */
    { "last-modified",               ""              }, /* 44 */
    { "link",                        ""              }, /* 45 */
    { "location",                    ""              }, /* 46 */
    { "max-forwards",                ""              }, /* 47 */
    { "proxy-authenticate",          ""              }, /* 48 */
    { "proxy-authorization",         ""              }, /* 49 */
    { "range",                       ""              }, /* 50 */
    { "referer",                     ""              }, /* 51 */
    { "refresh",                     ""              }, /* 52 */
    { "retry-after",                 ""              }, /* 53 */
    { "server",                      ""              }, /* 54 */
    { "set-cookie",                  ""              }, /* 55 */
    { "strict-transport-security",   ""              }, /* 56 */
    { "transfer-encoding",           ""              }, /* 57 */
    { "user-agent",                  ""              }, /* 58 */
    { "vary",                        ""              }, /* 59 */
    { "via",                         ""              }, /* 60 */
    { "www-authenticate",            ""              }  /* 61 */
};

int kira_hpack_static_get(size_t index, kira_hpack_header_t *out) {
    if (out == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (index < 1U || index > KIRA_HPACK_STATIC_TABLE_SIZE) {
        return KIRA_H2_ERR_OUT_OF_RANGE;
    }
    *out = g_hpack_static_table[index - 1U];
    return KIRA_H2_OK;
}

size_t kira_hpack_static_find(const char *name, const char *value,
                              bool *exact_match) {
    if (exact_match != NULL) {
        *exact_match = false;
    }
    if (name == NULL) {
        return 0U;
    }

    size_t first_name_match = 0U;
    for (size_t i = 0; i < KIRA_HPACK_STATIC_TABLE_SIZE; i++) {
        if (strcmp(g_hpack_static_table[i].name, name) == 0) {
            if (first_name_match == 0U) {
                first_name_match = i + 1U;
            }
            if (value != NULL && strcmp(g_hpack_static_table[i].value, value) == 0) {
                if (exact_match != NULL) {
                    *exact_match = true;
                }
                return i + 1U;
            }
        }
    }

    return first_name_match;
}

/* -------------------------------------------------------------------------
 * RFC 7541 Section 5.1: HPACK Integer Prefix Codec
 * ------------------------------------------------------------------------- */

int kira_hpack_int_encode(uint64_t value, uint8_t prefix_bits,
                          uint8_t prefix_flags, uint8_t *out, size_t out_cap,
                          size_t *out_len) {
    if (out == NULL || out_len == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (prefix_bits < 1U || prefix_bits > 8U) {
        return KIRA_H2_ERR_INVALID_PREFIX;
    }
    if (out_cap < 1U) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }

    uint8_t max_prefix = (uint8_t)((1U << prefix_bits) - 1U);
    uint8_t upper_mask = (uint8_t)(~max_prefix);

    if (value < (uint64_t)max_prefix) {
        out[0]   = (uint8_t)((prefix_flags & upper_mask) | (uint8_t)value);
        *out_len = 1U;
        return KIRA_H2_OK;
    }

    out[0] = (uint8_t)((prefix_flags & upper_mask) | max_prefix);
    size_t   pos = 1U;
    uint64_t rem = value - (uint64_t)max_prefix;

    while (rem >= 128U) {
        if (pos >= out_cap) {
            return KIRA_H2_ERR_BUF_TOO_SMALL;
        }
        out[pos++] = (uint8_t)((rem & 0x7FU) | 0x80U);
        rem >>= 7;
    }

    if (pos >= out_cap) {
        return KIRA_H2_ERR_BUF_TOO_SMALL;
    }
    out[pos++] = (uint8_t)rem;

    *out_len = pos;
    return KIRA_H2_OK;
}

int kira_hpack_int_decode(const uint8_t *buf, size_t buf_len,
                          uint8_t prefix_bits, uint64_t *out_value,
                          size_t *out_consumed) {
    if (buf == NULL || out_value == NULL) {
        return KIRA_H2_ERR_ARGS;
    }
    if (prefix_bits < 1U || prefix_bits > 8U) {
        return KIRA_H2_ERR_INVALID_PREFIX;
    }
    if (buf_len == 0U) {
        return KIRA_H2_ERR_INCOMPLETE;
    }

    uint8_t  max_prefix = (uint8_t)((1U << prefix_bits) - 1U);
    uint64_t value      = (uint64_t)(buf[0] & max_prefix);

    if (value < (uint64_t)max_prefix) {
        *out_value = value;
        if (out_consumed != NULL) {
            *out_consumed = 1U;
        }
        return KIRA_H2_OK;
    }

    size_t       pos   = 1U;
    unsigned int shift = 0U;

    for (;;) {
        if (pos >= buf_len) {
            return KIRA_H2_ERR_INCOMPLETE;
        }
        /* Guard against overlong continuation sequences (>10 continuation bytes) */
        if (shift >= 64U) {
            return KIRA_H2_ERR_OVERFLOW;
        }

        uint8_t  b    = buf[pos++];
        uint64_t part = (uint64_t)(b & 0x7FU);

        if (part > (UINT64_MAX >> shift)) {
            return KIRA_H2_ERR_OVERFLOW;
        }
        uint64_t term = part << shift;
        if (value > (UINT64_MAX - term)) {
            return KIRA_H2_ERR_OVERFLOW;
        }

        value += term;
        if ((b & 0x80U) == 0U) {
            break;
        }
        shift += 7U;
    }

    *out_value = value;
    if (out_consumed != NULL) {
        *out_consumed = pos;
    }
    return KIRA_H2_OK;
}
