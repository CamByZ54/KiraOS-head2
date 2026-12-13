#include "kira_sse.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* BOM state machine values */
#define BOM_EXPECT_0 0U /* Expecting 0xEF */
#define BOM_EXPECT_1 1U /* Saw 0xEF, expecting 0xBB */
#define BOM_EXPECT_2 2U /* Saw 0xEF 0xBB, expecting 0xBF */
#define BOM_DONE     3U /* BOM check complete */

/* Shrink idle buffers larger than 64 KiB on reset to prevent memory pinning */
#define KIRA_SSE_BUF_SHRINK_THRESHOLD (64U * 1024U)

/* -------------------------------------------------------------------------
 * Internal buffer helpers
 * ------------------------------------------------------------------------- */

static void buf_reset(kira_sse_buf_t *b) {
    if (b->cap > KIRA_SSE_BUF_SHRINK_THRESHOLD) {
        free(b->data);
        b->data = NULL;
        b->len  = 0U;
        b->cap  = 0U;
        return;
    }
    b->len = 0U;
    if (b->data != NULL && b->cap > 0U) {
        b->data[0] = '\0';
    }
}

static void buf_free(kira_sse_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len  = 0U;
    b->cap  = 0U;
}

static void latch_fault(kira_sse_parser_t *p) {
    p->faulted    = true;
    p->has_data   = false;
    p->pending_cr = false;
    buf_reset(&p->line_buf);
    buf_reset(&p->data_buf);
    buf_reset(&p->event_buf);
}

static bool sse_is_fatal_rc(int rc) {
    return rc == KIRA_SSE_ERR_LINE_TOO_LONG ||
           rc == KIRA_SSE_ERR_DATA_TOO_LARGE ||
           rc == KIRA_SSE_ERR_NOMEM;
}

static int buf_reserve(kira_sse_buf_t *b, size_t needed) {
    /* Need space for `needed` bytes plus NUL terminator */
    if (needed >= SIZE_MAX) {
        return KIRA_SSE_ERR_NOMEM;
    }
    size_t req = needed + 1U;
    if (req <= b->cap) {
        return KIRA_SSE_OK;
    }

    size_t new_cap = (b->cap == 0U) ? 64U : b->cap;
    while (new_cap < req) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = req;
            break;
        }
        new_cap *= 2U;
    }

    char *p = (char *)realloc(b->data, new_cap);
    if (p == NULL) {
        return KIRA_SSE_ERR_NOMEM;
    }
    b->data = p;
    b->cap  = new_cap;
    return KIRA_SSE_OK;
}

static int buf_append(kira_sse_buf_t *b, const char *src, size_t len, size_t max_limit, int err_code) {
    if (len > max_limit || b->len > max_limit - len) {
        return err_code;
    }
    int rc = buf_reserve(b, b->len + len);
    if (rc != KIRA_SSE_OK) {
        return rc;
    }
    if (len > 0U) {
        memcpy(b->data + b->len, src, len);
        b->len += len;
    }
    b->data[b->len] = '\0';
    return KIRA_SSE_OK;
}

static int buf_append_char(kira_sse_buf_t *b, char c, size_t max_limit, int err_code) {
    return buf_append(b, &c, 1U, max_limit, err_code);
}

static int buf_set(kira_sse_buf_t *b, const char *src, size_t len) {
    int rc = buf_reserve(b, len);
    if (rc != KIRA_SSE_OK) {
        return rc;
    }
    if (len > 0U) {
        memcpy(b->data, src, len);
    }
    b->len = len;
    b->data[len] = '\0';
    return KIRA_SSE_OK;
}

static int map_callback_rc(int cb_rc) {
    if (cb_rc == 0) {
        return KIRA_SSE_OK;
    }
    return (cb_rc > 0) ? KIRA_SSE_STOP : KIRA_SSE_ERR_ABORTED;
}

static int fmt_append_bytes(char *out, size_t out_cap, size_t *pos,
                            const char *src, size_t len) {
    if (len == 0U) {
        return KIRA_SSE_OK;
    }
    if (out_cap == 0U || *pos >= out_cap - 1U || len > (out_cap - 1U - *pos)) {
        return KIRA_SSE_ERR_BUF_TOO_SMALL;
    }
    memcpy(out + *pos, src, len);
    *pos += len;
    return KIRA_SSE_OK;
}

static int fmt_append_char(char *out, size_t out_cap, size_t *pos, char c) {
    return fmt_append_bytes(out, out_cap, pos, &c, 1U);
}

/* -------------------------------------------------------------------------
 * Event dispatch & line processing
 * ------------------------------------------------------------------------- */

static int dispatch_event(kira_sse_parser_t *p) {
    if (!p->has_data) {
        /* Per WHATWG SSE: empty data buffer -> reset event type, do not dispatch */
        buf_reset(&p->event_buf);
        return KIRA_SSE_OK;
    }

    /* Strip single trailing '\n' added by data: field handler */
    if (p->data_buf.len > 0U && p->data_buf.data != NULL &&
        p->data_buf.data[p->data_buf.len - 1U] == '\n') {
        p->data_buf.len--;
        p->data_buf.data[p->data_buf.len] = '\0';
    }

    const char *ev_name = (p->event_buf.len > 0U && p->event_buf.data != NULL)
                              ? p->event_buf.data
                              : "message";
    size_t      ev_len  = (p->event_buf.len > 0U && p->event_buf.data != NULL)
                              ? p->event_buf.len
                              : 7U;
    const char *data    = (p->data_buf.data != NULL) ? p->data_buf.data : "";
    size_t      data_len = p->data_buf.len;
    const char *last_id = (p->id_buf.data != NULL) ? p->id_buf.data : "";
    size_t      id_len  = p->id_buf.len;

    bool is_default_ev = (p->event_buf.len == 0U) ||
                         (p->event_buf.len == 7U && p->event_buf.data != NULL &&
                          memcmp(p->event_buf.data, "message", 7U) == 0);
    bool is_done = ((p->config.options & KIRA_SSE_OPT_DETECT_DONE) != 0U) &&
                   is_default_ev &&
                   (data_len == 6U) &&
                   (memcmp(data, "[DONE]", 6U) == 0);

    int rc = KIRA_SSE_OK;

    if (is_done) {
        p->done = true;
        p->stats.done_seen++;

        bool suppress = ((p->config.options & KIRA_SSE_OPT_SUPPRESS_DONE_EVENT) != 0U);
        if (!suppress) {
            p->stats.events_dispatched++;
            if (p->config.callbacks.on_event != NULL) {
                kira_sse_event_t ev;
                ev.event             = ev_name;
                ev.event_len         = ev_len;
                ev.data              = data;
                ev.data_len          = data_len;
                ev.last_event_id     = last_id;
                ev.last_event_id_len = id_len;
                ev.retry_ms          = p->retry_ms;
                ev.has_retry         = p->has_retry;
                rc = map_callback_rc(p->config.callbacks.on_event(&ev, p->config.callbacks.user_data));
            }
        }

        if (rc == KIRA_SSE_OK && p->config.callbacks.on_done != NULL) {
            rc = map_callback_rc(p->config.callbacks.on_done(p->config.callbacks.user_data));
        }
    } else {
        p->stats.events_dispatched++;
        if (p->config.callbacks.on_event != NULL) {
            kira_sse_event_t ev;
            ev.event             = ev_name;
            ev.event_len         = ev_len;
            ev.data              = data;
            ev.data_len          = data_len;
            ev.last_event_id     = last_id;
            ev.last_event_id_len = id_len;
            ev.retry_ms          = p->retry_ms;
            ev.has_retry         = p->has_retry;
            rc = map_callback_rc(p->config.callbacks.on_event(&ev, p->config.callbacks.user_data));
        }
    }

    /* Reset per-event buffers (Last-Event-ID and retry_ms persist) */
    buf_reset(&p->data_buf);
    buf_reset(&p->event_buf);
    p->has_data = false;

    return rc;
}

static bool parse_uint64_strict(const char *s, size_t len, uint64_t *out) {
    if (len == 0U) {
        return false;
    }
    uint64_t val = 0U;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
    }
    *out = val;
    return true;
}

static int process_line(kira_sse_parser_t *p) {
    const char *line = (p->line_buf.data != NULL) ? p->line_buf.data : "";
    size_t      len  = p->line_buf.len;

    p->stats.lines_parsed++;

    /* Empty line -> dispatch accumulated event (guard before any indexing or len-1) */
    if (len == 0U) {
        buf_reset(&p->line_buf);
        return dispatch_event(p);
    }

    /* Comment line (starts with ':') */
    if (line[0] == ':') {
        p->stats.comments_seen++;
        int rc = KIRA_SSE_OK;
        if (p->config.callbacks.on_comment != NULL) {
            const char *comment = line + 1U;
            size_t      clen    = len - 1U;
            rc = map_callback_rc(p->config.callbacks.on_comment(comment, clen, p->config.callbacks.user_data));
        }
        buf_reset(&p->line_buf);
        return rc;
    }

    /* Split on first ':' */
    const char *colon = (const char *)memchr(line, ':', len);
    const char *field = line;
    size_t      field_len;
    const char *value;
    size_t      value_len;

    if (colon != NULL) {
        field_len = (size_t)(colon - line);
        value     = colon + 1U;
        value_len = len - field_len - 1U;
        /* Strip at most one leading U+0020 SPACE */
        if (value_len > 0U && value[0] == ' ') {
            value++;
            value_len--;
        }
    } else {
        field_len = len;
        value     = "";
        value_len = 0U;
    }

    int rc = KIRA_SSE_OK;

    if (field_len == 4U && memcmp(field, "data", 4U) == 0) {
        /* Atomic bounds check for value + trailing '\n' before mutating data_buf */
        if (p->config.max_data_size == 0U ||
            value_len > p->config.max_data_size - 1U ||
            p->data_buf.len > p->config.max_data_size - 1U - value_len) {
            rc = KIRA_SSE_ERR_DATA_TOO_LARGE;
        } else {
            rc = buf_append(&p->data_buf, value, value_len, p->config.max_data_size, KIRA_SSE_ERR_DATA_TOO_LARGE);
            if (rc == KIRA_SSE_OK) {
                rc = buf_append_char(&p->data_buf, '\n', p->config.max_data_size, KIRA_SSE_ERR_DATA_TOO_LARGE);
            }
            if (rc == KIRA_SSE_OK) {
                p->has_data = true;
            }
        }
    } else if (field_len == 5U && memcmp(field, "event", 5U) == 0) {
        /* Reject NUL/control bytes or oversized event type */
        if (value_len <= p->config.max_event_name_size &&
            kira_sse_field_is_safe(value, value_len)) {
            rc = buf_set(&p->event_buf, value, value_len);
        }
    } else if (field_len == 2U && memcmp(field, "id", 2U) == 0) {
        /* Per WHATWG SSE + injection hardening: ignore id containing NUL/control bytes or exceeding cap */
        if (value_len <= p->config.max_id_size &&
            kira_sse_field_is_safe(value, value_len)) {
            rc = buf_set(&p->id_buf, value, value_len);
        }
    } else if (field_len == 5U && memcmp(field, "retry", 5U) == 0) {
        uint64_t retry_val = 0U;
        if (parse_uint64_strict(value, value_len, &retry_val)) {
            p->retry_ms  = retry_val;
            p->has_retry = true;
            p->stats.retry_updates++;
            if (p->config.callbacks.on_retry != NULL) {
                rc = map_callback_rc(p->config.callbacks.on_retry(retry_val, p->config.callbacks.user_data));
            }
        }
    } else {
        /* Unknown field: ignore per WHATWG SSE */
    }

    buf_reset(&p->line_buf);
    return rc;
}

/* Feed a single logical byte (after BOM handling) into the line framer */
static int feed_byte(kira_sse_parser_t *p, char ch) {
    if (p->pending_cr) {
        p->pending_cr = false;
        if (ch == '\n') {
            return KIRA_SSE_OK;
        }
    }

    if (ch == '\r') {
        p->pending_cr = true;
        return process_line(p);
    }

    if (ch == '\n') {
        return process_line(p);
    }

    return buf_append_char(&p->line_buf, ch, p->config.max_line_size, KIRA_SSE_ERR_LINE_TOO_LONG);
}

/* Flush any partially matched UTF-8 BOM prefix bytes into the line framer */
static int flush_partial_bom(kira_sse_parser_t *p) {
    int rc = KIRA_SSE_OK;
    if (p->bom_state == BOM_EXPECT_1) {
        p->bom_state = BOM_DONE;
        rc = feed_byte(p, (char)0xEF);
    } else if (p->bom_state == BOM_EXPECT_2) {
        p->bom_state = BOM_DONE;
        rc = feed_byte(p, (char)0xEF);
        if (rc == KIRA_SSE_OK) {
            rc = feed_byte(p, (char)0xBB);
        }
    } else {
        p->bom_state = BOM_DONE;
    }
    return rc;
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

const char *kira_sse_strerror(int err) {
    switch (err) {
        case KIRA_SSE_OK:                 return "OK";
        case KIRA_SSE_STOP:               return "Stopped by callback";
        case KIRA_SSE_ERR_ARGS:           return "Invalid arguments";
        case KIRA_SSE_ERR_NOMEM:          return "Out of memory";
        case KIRA_SSE_ERR_LINE_TOO_LONG:  return "Line exceeds max_line_size";
        case KIRA_SSE_ERR_DATA_TOO_LARGE: return "Event data exceeds max_data_size";
        case KIRA_SSE_ERR_ABORTED:        return "Aborted by callback";
        case KIRA_SSE_ERR_INVALID_FIELD:  return "Invalid CR, LF, NUL, or control byte in SSE field";
        case KIRA_SSE_ERR_BUF_TOO_SMALL:  return "Output buffer too small";
        default:                          return "Unknown error";
    }
}

void kira_sse_config_default(kira_sse_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->options             = KIRA_SSE_OPT_DEFAULT;
    cfg->max_line_size       = KIRA_SSE_DEFAULT_MAX_LINE;
    cfg->max_data_size       = KIRA_SSE_DEFAULT_MAX_DATA;
    cfg->max_event_name_size = KIRA_SSE_DEFAULT_MAX_EVENT_NAME;
    cfg->max_id_size         = KIRA_SSE_DEFAULT_MAX_ID;
}

int kira_sse_init(kira_sse_parser_t *parser, const kira_sse_config_t *cfg) {
    if (parser == NULL) {
        return KIRA_SSE_ERR_ARGS;
    }
    memset(parser, 0, sizeof(*parser));

    if (cfg != NULL) {
        parser->config = *cfg;
    } else {
        kira_sse_config_default(&parser->config);
    }

    if (parser->config.max_line_size == 0U) {
        parser->config.max_line_size = KIRA_SSE_DEFAULT_MAX_LINE;
    }
    if (parser->config.max_data_size == 0U) {
        parser->config.max_data_size = KIRA_SSE_DEFAULT_MAX_DATA;
    }
    if (parser->config.max_event_name_size == 0U) {
        parser->config.max_event_name_size = KIRA_SSE_DEFAULT_MAX_EVENT_NAME;
    }
    if (parser->config.max_id_size == 0U) {
        parser->config.max_id_size = KIRA_SSE_DEFAULT_MAX_ID;
    }

    parser->bom_state = BOM_EXPECT_0;
    return KIRA_SSE_OK;
}

void kira_sse_reset(kira_sse_parser_t *parser, bool preserve_last_id) {
    if (parser == NULL) {
        return;
    }
    buf_reset(&parser->line_buf);
    buf_reset(&parser->data_buf);
    buf_reset(&parser->event_buf);
    if (!preserve_last_id) {
        buf_reset(&parser->id_buf);
        parser->retry_ms  = 0U;
        parser->has_retry = false;
    }
    parser->has_data   = false;
    parser->pending_cr = false;
    parser->done       = false;
    parser->faulted    = false;
    parser->bom_state  = BOM_EXPECT_0;
    memset(&parser->stats, 0, sizeof(parser->stats));
}

void kira_sse_free(kira_sse_parser_t *parser) {
    if (parser == NULL) {
        return;
    }
    buf_free(&parser->line_buf);
    buf_free(&parser->data_buf);
    buf_free(&parser->event_buf);
    buf_free(&parser->id_buf);
    memset(parser, 0, sizeof(*parser));
}

int kira_sse_feed_ex(kira_sse_parser_t *parser, const char *chunk, size_t len,
                     size_t *out_consumed) {
    if (out_consumed != NULL) {
        *out_consumed = 0U;
    }
    if (parser == NULL) {
        return KIRA_SSE_ERR_ARGS;
    }
    if (len > 0U && chunk == NULL) {
        return KIRA_SSE_ERR_ARGS;
    }
    if (parser->faulted) {
        return KIRA_SSE_ERR_ABORTED;
    }
    if (len == 0U) {
        return KIRA_SSE_OK;
    }

    size_t consumed = 0U;

    for (size_t i = 0U; i < len; i++) {
        unsigned char uc = (unsigned char)chunk[i];

        if (parser->bom_state != BOM_DONE) {
            if (parser->bom_state == BOM_EXPECT_0) {
                if (uc == 0xEFU) {
                    parser->bom_state = BOM_EXPECT_1;
                    consumed++;
                    parser->stats.bytes_fed++;
                    continue;
                }
                parser->bom_state = BOM_DONE;
            } else if (parser->bom_state == BOM_EXPECT_1) {
                if (uc == 0xBBU) {
                    parser->bom_state = BOM_EXPECT_2;
                    consumed++;
                    parser->stats.bytes_fed++;
                    continue;
                }
                int rc = flush_partial_bom(parser);
                if (rc != KIRA_SSE_OK) {
                    if (sse_is_fatal_rc(rc)) {
                        latch_fault(parser);
                    }
                    if (out_consumed != NULL) {
                        *out_consumed = consumed;
                    }
                    return rc;
                }
            } else if (parser->bom_state == BOM_EXPECT_2) {
                if (uc == 0xBFU) {
                    parser->bom_state = BOM_DONE;
                    consumed++;
                    parser->stats.bytes_fed++;
                    continue;
                }
                int rc = flush_partial_bom(parser);
                if (rc != KIRA_SSE_OK) {
                    if (sse_is_fatal_rc(rc)) {
                        latch_fault(parser);
                    }
                    if (out_consumed != NULL) {
                        *out_consumed = consumed;
                    }
                    return rc;
                }
            }
        }

        int rc = feed_byte(parser, (char)uc);
        consumed++;
        parser->stats.bytes_fed++;
        if (rc != KIRA_SSE_OK) {
            if (sse_is_fatal_rc(rc)) {
                latch_fault(parser);
            }
            if (out_consumed != NULL) {
                *out_consumed = consumed;
            }
            return rc;
        }
    }

    if (out_consumed != NULL) {
        *out_consumed = consumed;
    }
    return KIRA_SSE_OK;
}

int kira_sse_feed(kira_sse_parser_t *parser, const char *chunk, size_t len) {
    return kira_sse_feed_ex(parser, chunk, len, NULL);
}

int kira_sse_feed_str(kira_sse_parser_t *parser, const char *str) {
    if (parser == NULL || str == NULL) {
        return KIRA_SSE_ERR_ARGS;
    }
    return kira_sse_feed_ex(parser, str, strlen(str), NULL);
}

int kira_sse_finish(kira_sse_parser_t *parser) {
    if (parser == NULL) {
        return KIRA_SSE_ERR_ARGS;
    }
    if (parser->faulted) {
        return KIRA_SSE_ERR_ABORTED;
    }

    int rc = KIRA_SSE_OK;
    if (parser->bom_state != BOM_DONE) {
        rc = flush_partial_bom(parser);
        if (rc != KIRA_SSE_OK) {
            if (sse_is_fatal_rc(rc)) {
                latch_fault(parser);
            }
            return rc;
        }
    }

    parser->pending_cr = false;

    if (parser->line_buf.len > 0U) {
        rc = process_line(parser);
        if (rc != KIRA_SSE_OK) {
            if (sse_is_fatal_rc(rc)) {
                latch_fault(parser);
            }
            return rc;
        }
    }

    if ((parser->config.options & KIRA_SSE_OPT_FLUSH_EOF) != 0U && parser->has_data) {
        rc = dispatch_event(parser);
        if (rc != KIRA_SSE_OK) {
            return rc;
        }
    } else {
        /* Per WHATWG SSE: discard incomplete event without terminating blank line */
        buf_reset(&parser->data_buf);
        buf_reset(&parser->event_buf);
        parser->has_data = false;
    }

    return KIRA_SSE_OK;
}

const char *kira_sse_last_event_id(const kira_sse_parser_t *parser) {
    if (parser == NULL || parser->id_buf.data == NULL) {
        return "";
    }
    return parser->id_buf.data;
}

bool kira_sse_retry_ms(const kira_sse_parser_t *parser, uint64_t *out_ms) {
    if (parser == NULL || !parser->has_retry) {
        return false;
    }
    if (out_ms != NULL) {
        *out_ms = parser->retry_ms;
    }
    return true;
}

bool kira_sse_is_done(const kira_sse_parser_t *parser) {
    if (parser == NULL) {
        return false;
    }
    return parser->done;
}

void kira_sse_get_stats(const kira_sse_parser_t *parser, kira_sse_stats_t *out_stats) {
    if (parser == NULL || out_stats == NULL) {
        return;
    }
    *out_stats = parser->stats;
}

bool kira_sse_field_is_safe(const char *val, size_t len) {
    if (val == NULL) {
        return (len == 0U);
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        /* Reject NUL (0x00), LF (0x0A), CR (0x0D), all C0 controls (< 0x20), and DEL (0x7F) */
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
    }
    return true;
}

int kira_sse_format_event_n(char *out, size_t out_cap, size_t *out_len,
                            const char *event, size_t event_len,
                            const char *id, size_t id_len,
                            const char *data, size_t data_len,
                            uint64_t retry_ms, bool has_retry) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (out == NULL || out_cap == 0U) {
        return KIRA_SSE_ERR_ARGS;
    }
    out[0] = '\0';

    if ((event == NULL && event_len > 0U) ||
        (id == NULL && id_len > 0U) ||
        (data == NULL && data_len > 0U)) {
        return KIRA_SSE_ERR_ARGS;
    }

    if (event_len > 0U && !kira_sse_field_is_safe(event, event_len)) {
        return KIRA_SSE_ERR_INVALID_FIELD;
    }
    if (id_len > 0U && !kira_sse_field_is_safe(id, id_len)) {
        return KIRA_SSE_ERR_INVALID_FIELD;
    }
    if (data_len > 0U && memchr(data, '\0', data_len) != NULL) {
        return KIRA_SSE_ERR_INVALID_FIELD;
    }

    size_t pos = 0U;
    int rc = KIRA_SSE_OK;

    if (event_len > 0U) {
        rc = fmt_append_bytes(out, out_cap, &pos, "event: ", 7U);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_bytes(out, out_cap, &pos, event, event_len);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_char(out, out_cap, &pos, '\n');
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
    }

    if (id_len > 0U) {
        rc = fmt_append_bytes(out, out_cap, &pos, "id: ", 4U);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_bytes(out, out_cap, &pos, id, id_len);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_char(out, out_cap, &pos, '\n');
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
    }

    if (has_retry) {
        char num_buf[24];
        size_t nlen = 0U;
        uint64_t v = retry_ms;
        do {
            num_buf[nlen++] = (char)('0' + (v % 10U));
            v /= 10U;
        } while (v > 0U);
        for (size_t l = 0U, r = nlen - 1U; l < r; l++, r--) {
            char tmp = num_buf[l];
            num_buf[l] = num_buf[r];
            num_buf[r] = tmp;
        }
        rc = fmt_append_bytes(out, out_cap, &pos, "retry: ", 7U);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_bytes(out, out_cap, &pos, num_buf, nlen);
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
        rc = fmt_append_char(out, out_cap, &pos, '\n');
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
    }

    if (data != NULL) {
        size_t i = 0U;
        for (;;) {
            size_t line_start = i;
            while (i < data_len && data[i] != '\r' && data[i] != '\n') {
                i++;
            }
            size_t line_len = i - line_start;

            rc = fmt_append_bytes(out, out_cap, &pos, "data: ", 6U);
            if (rc != KIRA_SSE_OK) {
                goto fail;
            }
            rc = fmt_append_bytes(out, out_cap, &pos, data + line_start, line_len);
            if (rc != KIRA_SSE_OK) {
                goto fail;
            }
            rc = fmt_append_char(out, out_cap, &pos, '\n');
            if (rc != KIRA_SSE_OK) {
                goto fail;
            }

            if (i >= data_len) {
                break;
            }
            if (data[i] == '\r' && (i + 1U) < data_len && data[i + 1U] == '\n') {
                i += 2U;
            } else {
                i += 1U;
            }
        }
    }

    rc = fmt_append_char(out, out_cap, &pos, '\n');
    if (rc != KIRA_SSE_OK) {
        goto fail;
    }

    out[pos] = '\0';
    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_SSE_OK;

fail:
    out[0] = '\0';
    if (out_len != NULL) {
        *out_len = 0U;
    }
    return rc;
}

int kira_sse_format_event(char *out, size_t out_cap, size_t *out_len,
                          const char *event, const char *id,
                          const char *data, size_t data_len,
                          uint64_t retry_ms, bool has_retry) {
    size_t event_len = (event != NULL) ? strlen(event) : 0U;
    size_t id_len    = (id != NULL) ? strlen(id) : 0U;
    return kira_sse_format_event_n(out, out_cap, out_len,
                                   event, event_len,
                                   id, id_len,
                                   data, data_len,
                                   retry_ms, has_retry);
}

/* -------------------------------------------------------------------------
 * Epoch-Gated Chunked Prefill Gate & RFC 8259 JSON-Escaped SSE Token Emitter
 * ------------------------------------------------------------------------- */

void kira_sse_gate_init(kira_sse_stream_gate_t *g, uint32_t seq_id, uint32_t chunk_tokens) {
    if (g == NULL) {
        return;
    }
    atomic_init(&g->cancel_epoch, 0U);
    g->active_epoch = 0U;
    g->chunk_tokens = (chunk_tokens == 0U) ? KIRA_SSE_DEFAULT_CHUNK_TOKENS : chunk_tokens;
    g->seq_id       = seq_id;
}

uint64_t kira_sse_gate_cancel(kira_sse_stream_gate_t *g) {
    if (g == NULL) {
        return 0U;
    }
    return atomic_fetch_add_explicit(&g->cancel_epoch, 1U, memory_order_release) + 1U;
}

bool kira_sse_gate_is_canceled(const kira_sse_stream_gate_t *g) {
    if (g == NULL) {
        return false;
    }
    return atomic_load_explicit(&g->cancel_epoch, memory_order_acquire) != g->active_epoch;
}

int kira_sse_format_json_token(char *out, size_t cap, size_t *out_len,
                               const char *tok, size_t tok_len) {
    static const char hex_digits[] = "0123456789abcdef";

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (out == NULL || cap == 0U) {
        return KIRA_SSE_ERR_ARGS;
    }
    out[0] = '\0';

    if (tok == NULL && tok_len > 0U) {
        return KIRA_SSE_ERR_ARGS;
    }

    size_t pos = 0U;
    int rc = fmt_append_bytes(out, cap, &pos, "data: {\"token\":\"", 16U);
    if (rc != KIRA_SSE_OK) {
        goto fail;
    }

    for (size_t i = 0U; i < tok_len; i++) {
        unsigned char c = (unsigned char)tok[i];
        switch (c) {
            case '"':
                rc = fmt_append_bytes(out, cap, &pos, "\\\"", 2U);
                break;
            case '\\':
                rc = fmt_append_bytes(out, cap, &pos, "\\\\", 2U);
                break;
            case '\n':
                rc = fmt_append_bytes(out, cap, &pos, "\\n", 2U);
                break;
            case '\r':
                rc = fmt_append_bytes(out, cap, &pos, "\\r", 2U);
                break;
            case '\t':
                rc = fmt_append_bytes(out, cap, &pos, "\\t", 2U);
                break;
            default:
                if (c < 0x20U) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex_digits[(c >> 4U) & 0x0FU];
                    esc[5] = hex_digits[c & 0x0FU];
                    rc = fmt_append_bytes(out, cap, &pos, esc, 6U);
                } else {
                    rc = fmt_append_char(out, cap, &pos, (char)c);
                }
                break;
        }
        if (rc != KIRA_SSE_OK) {
            goto fail;
        }
    }

    rc = fmt_append_bytes(out, cap, &pos, "\"}\n\n", 4U);
    if (rc != KIRA_SSE_OK) {
        goto fail;
    }

    out[pos] = '\0';
    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_SSE_OK;

fail:
    out[0] = '\0';
    if (out_len != NULL) {
        *out_len = 0U;
    }
    return rc;
}
