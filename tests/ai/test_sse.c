#include "kira_sse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond)                                                       \
    do {                                                                        \
        if (cond) {                                                             \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                     \
    do {                                                                        \
        int _va = (a);                                                          \
        int _vb = (b);                                                          \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%d) != %s (%d)\n",               \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_U64(a, b)                                                     \
    do {                                                                        \
        uint64_t _va = (a);                                                     \
        uint64_t _vb = (b);                                                     \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%llu) != %s (%llu)\n",           \
                    __FILE__, __LINE__, #a,                                     \
                    (unsigned long long)_va, #b, (unsigned long long)_vb);      \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_SIZE(a, b)                                                    \
    do {                                                                        \
        size_t _va = (a);                                                       \
        size_t _vb = (b);                                                       \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%zu) != %s (%zu)\n",             \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_STREQ(a, b)                                                      \
    do {                                                                        \
        const char *_sa = (a);                                                  \
        const char *_sb = (b);                                                  \
        if (_sa != NULL && _sb != NULL && strcmp(_sa, _sb) == 0) {              \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n",                 \
                    __FILE__, __LINE__,                                         \
                    _sa ? _sa : "(null)", _sb ? _sb : "(null)");                \
        }                                                                       \
    } while (0)

/* -------------------------------------------------------------------------
 * Recording harness for callback verification
 * ------------------------------------------------------------------------- */

#define MAX_REC_EVENTS   32
#define MAX_REC_COMMENTS 16
#define MAX_REC_TEXT     512

typedef struct {
    char     event[64];
    char     data[MAX_REC_TEXT];
    size_t   data_len;
    char     last_id[64];
    uint64_t retry_ms;
    bool     has_retry;
} rec_event_t;

typedef struct {
    rec_event_t events[MAX_REC_EVENTS];
    size_t      event_count;
    char        comments[MAX_REC_COMMENTS][128];
    size_t      comment_count;
    uint64_t    last_retry_cb;
    size_t      retry_cb_count;
    size_t      done_cb_count;
    int         event_rc_after;     /* If > 0, return event_rc_val on Nth event */
    int         event_rc_val;
} recorder_t;

static void recorder_init(recorder_t *r) {
    memset(r, 0, sizeof(*r));
}

static int cb_on_event(const kira_sse_event_t *ev, void *ud) {
    recorder_t *r = (recorder_t *)ud;
    if (r->event_count < MAX_REC_EVENTS) {
        rec_event_t *slot = &r->events[r->event_count];
        snprintf(slot->event, sizeof(slot->event), "%.*s",
                 (int)ev->event_len, ev->event);
        size_t copy_len = ev->data_len < (sizeof(slot->data) - 1U)
                              ? ev->data_len
                              : (sizeof(slot->data) - 1U);
        memcpy(slot->data, ev->data, copy_len);
        slot->data[copy_len] = '\0';
        slot->data_len = ev->data_len;
        snprintf(slot->last_id, sizeof(slot->last_id), "%.*s",
                 (int)ev->last_event_id_len, ev->last_event_id);
        slot->retry_ms  = ev->retry_ms;
        slot->has_retry = ev->has_retry;
    }
    r->event_count++;
    if (r->event_rc_after > 0 && (int)r->event_count >= r->event_rc_after) {
        return r->event_rc_val;
    }
    return 0;
}

static int cb_on_comment(const char *comment, size_t len, void *ud) {
    recorder_t *r = (recorder_t *)ud;
    if (r->comment_count < MAX_REC_COMMENTS) {
        snprintf(r->comments[r->comment_count], sizeof(r->comments[0]),
                 "%.*s", (int)len, comment);
    }
    r->comment_count++;
    return 0;
}

static int cb_on_retry(uint64_t retry_ms, void *ud) {
    recorder_t *r = (recorder_t *)ud;
    r->last_retry_cb = retry_ms;
    r->retry_cb_count++;
    return 0;
}

static int cb_on_done(void *ud) {
    recorder_t *r = (recorder_t *)ud;
    r->done_cb_count++;
    return 0;
}

static void make_cfg(kira_sse_config_t *cfg, recorder_t *r, uint32_t opts) {
    kira_sse_config_default(cfg);
    cfg->options              = opts;
    cfg->callbacks.on_event   = cb_on_event;
    cfg->callbacks.on_comment = cb_on_comment;
    cfg->callbacks.on_retry   = cb_on_retry;
    cfg->callbacks.on_done    = cb_on_done;
    cfg->callbacks.user_data  = r;
}

/* -------------------------------------------------------------------------
 * Tests
 * ------------------------------------------------------------------------- */

static void test_basic_fields_and_spacing(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    const char *stream =
        "data: hello world\n"
        "\n"
        "event: custom_ev\n"
        "data:  leading space preserved\n"
        "\n"
        "data:\tleading tab preserved\n"
        "\n"
        "data\n"
        "\n"
        "event: orphan_event_no_data\n"
        "\n"
        "unknown: ignored\n"
        "data: after orphan\n"
        "\n";

    ASSERT_EQ_INT(kira_sse_feed_str(&p, stream), KIRA_SSE_OK);
    ASSERT_EQ_SIZE(r.event_count, 5U);

    ASSERT_STREQ(r.events[0].event, "message");
    ASSERT_STREQ(r.events[0].data,  "hello world");

    ASSERT_STREQ(r.events[1].event, "custom_ev");
    ASSERT_STREQ(r.events[1].data,  " leading space preserved");

    ASSERT_STREQ(r.events[2].event, "message");
    ASSERT_STREQ(r.events[2].data,  "\tleading tab preserved");

    /* Field with no colon (`data`) produces empty string data and still dispatches */
    ASSERT_STREQ(r.events[3].event, "message");
    ASSERT_STREQ(r.events[3].data,  "");
    ASSERT_EQ_SIZE(r.events[3].data_len, 0U);

    /* Orphan event type must be cleared by blank line with no data */
    ASSERT_STREQ(r.events[4].event, "message");
    ASSERT_STREQ(r.events[4].data,  "after orphan");

    kira_sse_free(&p);
}

static void test_multiline_data_and_comments(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    const char *stream =
        ": keep-alive ping\n"
        "data: line 1\n"
        ": mid-event comment\n"
        "data: line 2\n"
        "data:\n"
        "data: line 4\n"
        "\n"
        ":\n"
        "data:\n"
        "data:\n"
        "\n";

    ASSERT_EQ_INT(kira_sse_feed_str(&p, stream), KIRA_SSE_OK);
    ASSERT_EQ_SIZE(r.event_count, 2U);
    ASSERT_STREQ(r.events[0].data, "line 1\nline 2\n\nline 4");
    ASSERT_STREQ(r.events[1].data, "\n");

    ASSERT_EQ_SIZE(r.comment_count, 3U);
    ASSERT_STREQ(r.comments[0], " keep-alive ping");
    ASSERT_STREQ(r.comments[1], " mid-event comment");
    ASSERT_STREQ(r.comments[2], "");

    kira_sse_free(&p);
}

static void test_id_and_retry_semantics(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    const char *part1 =
        "id: evt-100\n"
        "retry: 2500\n"
        "data: first\n"
        "\n"
        "retry: -50\n"
        "retry: 100ms\n"
        "retry:\n"
        "retry: 99999999999999999999999999999\n"
        "data: second inherits id and retry\n"
        "\n";
    ASSERT_EQ_INT(kira_sse_feed_str(&p, part1), KIRA_SSE_OK);

    /* id containing NUL byte must be ignored per WHATWG SSE */
    const char nul_id[] = "id: bad\0id\ndata: third keeps evt-100\n\n";
    ASSERT_EQ_INT(kira_sse_feed(&p, nul_id, sizeof(nul_id) - 1U), KIRA_SSE_OK);

    /* Empty id: resets Last-Event-ID to "" */
    const char *part3 =
        "id:\n"
        "retry: 0\n"
        "data: fourth reset id\n"
        "\n";
    ASSERT_EQ_INT(kira_sse_feed_str(&p, part3), KIRA_SSE_OK);

    ASSERT_EQ_SIZE(r.event_count, 4U);
    ASSERT_STREQ(r.events[0].last_id, "evt-100");
    ASSERT_TRUE(r.events[0].has_retry);
    ASSERT_EQ_U64(r.events[0].retry_ms, 2500U);

    ASSERT_STREQ(r.events[1].last_id, "evt-100");
    ASSERT_EQ_U64(r.events[1].retry_ms, 2500U);

    ASSERT_STREQ(r.events[2].last_id, "evt-100");

    ASSERT_STREQ(r.events[3].last_id, "");
    ASSERT_EQ_U64(r.events[3].retry_ms, 0U);

    ASSERT_EQ_SIZE(r.retry_cb_count, 2U);
    ASSERT_EQ_U64(r.last_retry_cb, 0U);
    ASSERT_STREQ(kira_sse_last_event_id(&p), "");

    uint64_t rms = 999U;
    ASSERT_TRUE(kira_sse_retry_ms(&p, &rms));
    ASSERT_EQ_U64(rms, 0U);

    kira_sse_free(&p);
}

static void test_line_endings_and_chunk_splits(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    /* Deliberately split \r\n across chunk boundaries */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: crlf-1\r"), KIRA_SSE_OK);
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "\ndata: crlf-2\r"), KIRA_SSE_OK);
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "\n\r"), KIRA_SSE_OK);
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "\n"), KIRA_SSE_OK);

    /* Standalone \r line endings */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "event: mac\rdata: cr-only\r\r"), KIRA_SSE_OK);

    ASSERT_EQ_SIZE(r.event_count, 2U);
    ASSERT_STREQ(r.events[0].event, "message");
    ASSERT_STREQ(r.events[0].data,  "crlf-1\ncrlf-2");
    ASSERT_STREQ(r.events[1].event, "mac");
    ASSERT_STREQ(r.events[1].data,  "cr-only");

    kira_sse_free(&p);
}

static void test_one_byte_at_a_time_and_bom(void) {
    /* Rich stream starting with UTF-8 BOM, mixed CRLF/LF, multi-line data, comments, [DONE] */
    const char stream[] =
        "\xEF\xBB\xBF"
        ": kira-ai stream start\r\n"
        "id: tok-1\r\n"
        "retry: 1500\r\n"
        "event: token\r\n"
        "data: {\"delta\":\"Hello\"}\r\n"
        "\r\n"
        "id: tok-2\n"
        "data: {\"delta\":\", \"}\n"
        "data: {\"delta\":\"KiraOS!\"}\n"
        "\n"
        "data: [DONE]\r\n"
        "\r\n";
    const size_t stream_len = sizeof(stream) - 1U;

    /* Test feeding with chunk sizes: whole buffer, 1 byte, 2 bytes, 3 bytes, 7 bytes */
    const size_t chunk_sizes[] = { stream_len, 1U, 2U, 3U, 7U };

    for (size_t c = 0U; c < sizeof(chunk_sizes) / sizeof(chunk_sizes[0]); c++) {
        size_t step = chunk_sizes[c];
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

        for (size_t off = 0U; off < stream_len; off += step) {
            size_t n = (off + step <= stream_len) ? step : (stream_len - off);
            ASSERT_EQ_INT(kira_sse_feed(&p, stream + off, n), KIRA_SSE_OK);
        }
        ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.comment_count, 1U);
        ASSERT_STREQ(r.comments[0], " kira-ai stream start");
        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[0].event,   "token");
        ASSERT_STREQ(r.events[0].data,    "{\"delta\":\"Hello\"}");
        ASSERT_STREQ(r.events[0].last_id, "tok-1");
        ASSERT_EQ_U64(r.events[0].retry_ms, 1500U);

        ASSERT_STREQ(r.events[1].event,   "message");
        ASSERT_STREQ(r.events[1].data,    "{\"delta\":\", \"}\n{\"delta\":\"KiraOS!\"}");
        ASSERT_STREQ(r.events[1].last_id, "tok-2");

        ASSERT_TRUE(kira_sse_is_done(&p));
        ASSERT_EQ_SIZE(r.done_cb_count, 1U);

        kira_sse_stats_t st;
        kira_sse_get_stats(&p, &st);
        ASSERT_EQ_U64(st.bytes_fed, (uint64_t)stream_len);
        ASSERT_EQ_U64(st.events_dispatched, 2U);
        ASSERT_EQ_U64(st.comments_seen, 1U);
        ASSERT_EQ_U64(st.retry_updates, 1U);
        ASSERT_EQ_U64(st.done_seen, 1U);

        kira_sse_free(&p);
    }
}

static void test_partial_bom_mismatch(void) {
    /* Stream starting with EF BB 'X' (not a BOM) must not lose those bytes */
    const char bad_bom[] = "\xEF\xBBX: ignored\ndata: ok\n\n";
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
    for (size_t i = 0U; i < sizeof(bad_bom) - 1U; i++) {
        ASSERT_EQ_INT(kira_sse_feed(&p, &bad_bom[i], 1U), KIRA_SSE_OK);
    }
    ASSERT_EQ_SIZE(r.event_count, 1U);
    ASSERT_STREQ(r.events[0].data, "ok");
    kira_sse_free(&p);
}

static void test_done_options_and_eof_flush(void) {
    const char *stream = "data: chunk1\n\ndata: [DONE]\n\n";

    /* 1. Detect DONE without suppressing on_event */
    {
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DETECT_DONE);

        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, stream), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[0].data, "chunk1");
        ASSERT_STREQ(r.events[1].data, "[DONE]");
        ASSERT_EQ_SIZE(r.done_cb_count, 1U);
        ASSERT_TRUE(kira_sse_is_done(&p));
        kira_sse_free(&p);
    }

    /* 2. Disable DONE detection completely (raw WHATWG SSE) */
    {
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_NONE);

        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, stream), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[1].data, "[DONE]");
        ASSERT_EQ_SIZE(r.done_cb_count, 0U);
        ASSERT_TRUE(!kira_sse_is_done(&p));
        kira_sse_free(&p);
    }

    /* 3. Unterminated trailing event at EOF: discarded by default, flushed with FLUSH_EOF */
    {
        recorder_t r1, r2;
        recorder_init(&r1);
        recorder_init(&r2);
        kira_sse_config_t cfg1, cfg2;
        make_cfg(&cfg1, &r1, KIRA_SSE_OPT_DEFAULT);
        make_cfg(&cfg2, &r2, KIRA_SSE_OPT_DEFAULT | KIRA_SSE_OPT_FLUSH_EOF);

        kira_sse_parser_t p1, p2;
        ASSERT_EQ_INT(kira_sse_init(&p1, &cfg1), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_init(&p2, &cfg2), KIRA_SSE_OK);

        ASSERT_EQ_INT(kira_sse_feed_str(&p1, "data: trailing-no-blank"), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_finish(&p1), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(r1.event_count, 0U);

        ASSERT_EQ_INT(kira_sse_feed_str(&p2, "data: trailing-no-blank"), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_finish(&p2), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(r2.event_count, 1U);
        ASSERT_STREQ(r2.events[0].data, "trailing-no-blank");

        kira_sse_free(&p1);
        kira_sse_free(&p2);
    }
}

static void test_reset_limits_and_callback_abort(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
    cfg.max_line_size = 32U;
    cfg.max_data_size = 40U;

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    /* Establish id & retry, then reset preserving them */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "id: keep-me\nretry: 500\ndata: ok\n\n"), KIRA_SSE_OK);
    kira_sse_reset(&p, true);
    ASSERT_STREQ(kira_sse_last_event_id(&p), "keep-me");
    uint64_t rms = 0U;
    ASSERT_TRUE(kira_sse_retry_ms(&p, &rms));
    ASSERT_EQ_U64(rms, 500U);

    /* Reset without preserving */
    kira_sse_reset(&p, false);
    ASSERT_STREQ(kira_sse_last_event_id(&p), "");
    ASSERT_TRUE(!kira_sse_retry_ms(&p, &rms));

    /* Line length limit exceeded */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 0123456789012345678901234567890123456789\n\n"),
                  KIRA_SSE_ERR_LINE_TOO_LONG);
    kira_sse_reset(&p, false);

    /* Data size limit exceeded across multiple short data: lines */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 0123456789012345\ndata: 0123456789012345\ndata: 0123456789012345\n\n"),
                  KIRA_SSE_ERR_DATA_TOO_LARGE);
    kira_sse_reset(&p, false);

    /* Clean early stop via callback returning KIRA_SSE_STOP */
    recorder_init(&r);
    r.event_rc_after = 1;
    r.event_rc_val   = KIRA_SSE_STOP;
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: one\n\ndata: two\n\n"), KIRA_SSE_STOP);
    ASSERT_EQ_SIZE(r.event_count, 1U);

    /* Hard abort via callback returning negative */
    kira_sse_reset(&p, false);
    recorder_init(&r);
    r.event_rc_after = 1;
    r.event_rc_val   = -42;
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: one\n\ndata: two\n\n"), KIRA_SSE_ERR_ABORTED);
    ASSERT_EQ_SIZE(r.event_count, 1U);

    /* Error strings and NULL guards */
    ASSERT_STREQ(kira_sse_strerror(KIRA_SSE_OK), "OK");
    ASSERT_TRUE(strlen(kira_sse_strerror(KIRA_SSE_ERR_LINE_TOO_LONG)) > 0U);
    ASSERT_TRUE(strlen(kira_sse_strerror(KIRA_SSE_ERR_INVALID_FIELD)) > 0U);
    ASSERT_TRUE(strlen(kira_sse_strerror(KIRA_SSE_ERR_BUF_TOO_SMALL)) > 0U);
    ASSERT_EQ_INT(kira_sse_init(NULL, NULL), KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_feed(NULL, "x", 1U), KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_feed(&p, NULL, 1U), KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_feed(&p, NULL, 0U), KIRA_SSE_OK);
    ASSERT_EQ_INT(kira_sse_finish(NULL), KIRA_SSE_ERR_ARGS);
    ASSERT_STREQ(kira_sse_last_event_id(NULL), "");
    ASSERT_TRUE(!kira_sse_is_done(NULL));

    kira_sse_free(&p);
}

static void test_format_crlf_and_control_injection(void) {
    char buf[512];
    size_t out_len = 999U;

    /* 1. Direct field validator checks */
    ASSERT_TRUE(kira_sse_field_is_safe("token", 5U));
    ASSERT_TRUE(kira_sse_field_is_safe("evt-123_ok", 10U));
    ASSERT_TRUE(kira_sse_field_is_safe("", 0U));
    ASSERT_TRUE(kira_sse_field_is_safe(NULL, 0U));
    ASSERT_TRUE(!kira_sse_field_is_safe(NULL, 1U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\r\nevent: x", 13U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\nx", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\rx", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\0x", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\x01x", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\tx", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\x1bx", 5U));
    ASSERT_TRUE(!kira_sse_field_is_safe("bad\x7fx", 5U));

    /* 2. Reject CRLF, LF, CR, control, and DEL injection in event: */
    const char *bad_events[] = {
        "tok\r\ndata: injected",
        "tok\ndata: injected",
        "tok\rdata: injected",
        "tok\x01""ctrl",
        "tok\x1b[31m",
        "tok\x7f""del"
    };
    for (size_t i = 0U; i < sizeof(bad_events) / sizeof(bad_events[0]); i++) {
        out_len = 999U;
        buf[0] = 'X';
        ASSERT_EQ_INT(kira_sse_format_event(buf, sizeof(buf), &out_len,
                                            bad_events[i], "id-1", "ok", 2U, 0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(buf, "");
    }

    /* 3. Reject embedded NUL in event: via length-delimited API */
    {
        const char nul_ev[] = "tok\0hidden";
        out_len = 999U;
        ASSERT_EQ_INT(kira_sse_format_event_n(buf, sizeof(buf), &out_len,
                                              nul_ev, sizeof(nul_ev) - 1U,
                                              "id-1", 4U, "ok", 2U, 0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(buf, "");
    }

    /* 4. Reject CRLF, LF, CR, control, DEL, and NUL injection in id: */
    const char *bad_ids[] = {
        "1\r\ndata: injected",
        "1\nevent: evil",
        "1\revent: evil",
        "1\t2",
        "1\x1f",
        "1\x7f"
    };
    for (size_t i = 0U; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
        out_len = 999U;
        buf[0] = 'X';
        ASSERT_EQ_INT(kira_sse_format_event(buf, sizeof(buf), &out_len,
                                            "token", bad_ids[i], "ok", 2U, 0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(buf, "");
    }
    {
        const char nul_id[] = "id\0split";
        out_len = 999U;
        ASSERT_EQ_INT(kira_sse_format_event_n(buf, sizeof(buf), &out_len,
                                              "token", 5U,
                                              nul_id, sizeof(nul_id) - 1U,
                                              "ok", 2U, 0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(buf, "");
    }

    /* 5. Safe multi-line data splitting prevents frame injection & round-trips cleanly */
    {
        const char *tricky_data = "line1\r\n\r\nevent: evil\ndata: spoofed\rlast";
        ASSERT_EQ_INT(kira_sse_format_event(buf, sizeof(buf), &out_len,
                                            "token", "evt-77",
                                            tricky_data, strlen(tricky_data),
                                            3000U, true),
                      KIRA_SSE_OK);
        ASSERT_EQ_SIZE(out_len, strlen(buf));

        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_feed(&p, buf, out_len), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);

        /* Must parse as ONE single event with normalized LF payload (no spoofed 2nd event) */
        ASSERT_EQ_SIZE(r.event_count, 1U);
        ASSERT_STREQ(r.events[0].event, "token");
        ASSERT_STREQ(r.events[0].last_id, "evt-77");
        ASSERT_TRUE(r.events[0].has_retry);
        ASSERT_EQ_U64(r.events[0].retry_ms, 3000U);
        ASSERT_STREQ(r.events[0].data, "line1\n\nevent: evil\ndata: spoofed\nlast");
        kira_sse_free(&p);
    }

    /* 6. Buffer bounds & argument validation */
    ASSERT_EQ_INT(kira_sse_format_event(NULL, 64U, &out_len, "e", "i", "d", 1U, 0U, false),
                  KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_format_event(buf, 0U, &out_len, "e", "i", "d", 1U, 0U, false),
                  KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_format_event(buf, sizeof(buf), &out_len, "e", "i", NULL, 5U, 0U, false),
                  KIRA_SSE_ERR_ARGS);
    /* "data: hi\n\n" needs 10 bytes + 1 NUL = 11 bytes */
    ASSERT_EQ_INT(kira_sse_format_event(buf, 10U, &out_len, NULL, NULL, "hi", 2U, 0U, false),
                  KIRA_SSE_ERR_BUF_TOO_SMALL);
    ASSERT_EQ_SIZE(out_len, 0U);
    ASSERT_STREQ(buf, "");
    ASSERT_EQ_INT(kira_sse_format_event(buf, 11U, &out_len, NULL, NULL, "hi", 2U, 0U, false),
                  KIRA_SSE_OK);
    ASSERT_EQ_SIZE(out_len, 10U);
    ASSERT_STREQ(buf, "data: hi\n\n");

    /* 7. Parser ignores control/NUL bytes in incoming event: and id: lines */
    {
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

        const char wire[] =
            "id: good-id\n"
            "event: bad\x01""ev\n"
            "id: bad\x1b""id\n"
            "data: payload\n\n"
            "event: nul\0ev\n"
            "data: second\n\n";
        ASSERT_EQ_INT(kira_sse_feed(&p, wire, sizeof(wire) - 1U), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[0].event, "message");
        ASSERT_STREQ(r.events[0].last_id, "good-id");
        ASSERT_STREQ(r.events[0].data, "payload");
        ASSERT_STREQ(r.events[1].event, "message");
        ASSERT_STREQ(r.events[1].last_id, "good-id");
        ASSERT_STREQ(r.events[1].data, "second");
        kira_sse_free(&p);
    }
}

static void test_empty_lines_and_boundary_chunks(void) {
    /* 1. Empty lines across LF, CR, CRLF, and mixed sequences (whole + 1-byte chunks) */
    struct {
        const char *seq;
        size_t      len;
        uint64_t    expected_lines;
    } empty_cases[] = {
        { "\n",         1U, 1U },
        { "\r",         1U, 1U },
        { "\r\n",       2U, 1U },
        { "\r\n\r\n",   4U, 2U },
        { "\r\r",       2U, 2U },
        { "\r\r\n",     3U, 2U },
        { "\n\r\n",     3U, 2U },
        { "\n\r\r\n\n", 5U, 4U },
    };

    for (size_t i = 0U; i < sizeof(empty_cases) / sizeof(empty_cases[0]); i++) {
        for (int byte_mode = 0; byte_mode <= 1; byte_mode++) {
            recorder_t r;
            recorder_init(&r);
            kira_sse_config_t cfg;
            make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
            kira_sse_parser_t p;
            ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

            if (byte_mode == 0) {
                ASSERT_EQ_INT(kira_sse_feed(&p, empty_cases[i].seq, empty_cases[i].len), KIRA_SSE_OK);
            } else {
                for (size_t b = 0U; b < empty_cases[i].len; b++) {
                    ASSERT_EQ_INT(kira_sse_feed(&p, &empty_cases[i].seq[b], 1U), KIRA_SSE_OK);
                }
            }
            ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);

            kira_sse_stats_t st;
            kira_sse_get_stats(&p, &st);
            ASSERT_EQ_SIZE(r.event_count, 0U);
            ASSERT_EQ_U64(st.lines_parsed, empty_cases[i].expected_lines);
            kira_sse_free(&p);
        }
    }

    /* 2. Empty stream, BOM-only, BOM + empty CRLF, and partial BOM + CRLF */
    {
        const char *edge_streams[] = {
            "",
            "\xEF\xBB\xBF",
            "\xEF\xBB\xBF\r\n\r\n",
            "\xEF\r\n",
            "\xEF\xBB\r\n"
        };
        for (size_t i = 0U; i < sizeof(edge_streams) / sizeof(edge_streams[0]); i++) {
            recorder_t r;
            recorder_init(&r);
            kira_sse_config_t cfg;
            make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT | KIRA_SSE_OPT_FLUSH_EOF);
            kira_sse_parser_t p;
            ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

            size_t slen = strlen(edge_streams[i]);
            for (size_t b = 0U; b < slen; b++) {
                ASSERT_EQ_INT(kira_sse_feed(&p, &edge_streams[i][b], 1U), KIRA_SSE_OK);
            }
            ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);
            ASSERT_EQ_SIZE(r.event_count, 0U);
            kira_sse_free(&p);
        }
    }

    /* 3. Mixed empty lines + bare CR + split CRLF + bare ':' comment across 1-byte chunks */
    {
        const char stream[] = "\r\n\r\n:\r:\r\n:\ndata: alpha\r\r\ndata: beta\n\r";
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

        for (size_t b = 0U; b < sizeof(stream) - 1U; b++) {
            ASSERT_EQ_INT(kira_sse_feed(&p, &stream[b], 1U), KIRA_SSE_OK);
        }
        ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.comment_count, 3U);
        ASSERT_STREQ(r.comments[0], "");
        ASSERT_STREQ(r.comments[1], "");
        ASSERT_STREQ(r.comments[2], "");
        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[0].data, "alpha");
        ASSERT_STREQ(r.events[1].data, "beta");
        kira_sse_free(&p);
    }

    /* 4. Atomic max_data_size boundary: value_len == max_data_size (no room for trailing '\n') */
    {
        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
        cfg.max_data_size = 5U; /* "12345" + '\n' = 6 > 5 must fail atomically */

        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 12345\n"), KIRA_SSE_ERR_DATA_TOO_LARGE);
        ASSERT_TRUE(!p.has_data);
        ASSERT_EQ_SIZE(p.data_buf.len, 0U);
        ASSERT_TRUE(p.faulted);

        /* Faulted parser rejects further input until kira_sse_reset() */
        ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 1234\n\n"), KIRA_SSE_ERR_ABORTED);
        kira_sse_reset(&p, false);
        ASSERT_TRUE(!p.faulted);

        /* "1234" + '\n' = 5 <= 5 must succeed */
        ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 1234\n\n"), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(r.event_count, 1U);
        ASSERT_STREQ(r.events[0].data, "1234");
        kira_sse_free(&p);
    }
}

static void test_rfc_w19_t4_a_caps_and_buffer_shrink(void) {
    ASSERT_EQ_SIZE(KIRA_SSE_DEFAULT_MAX_EVENT_NAME, 256U);
    ASSERT_EQ_SIZE(KIRA_SSE_DEFAULT_MAX_ID, 1024U);

    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

    /* 1. Event name cap: 256 bytes accepted, 257 bytes ignored */
    {
        char ev256[257];
        char ev257[258];
        memset(ev256, 'e', 256U);
        ev256[256] = '\0';
        memset(ev257, 'x', 257U);
        ev257[257] = '\0';

        char line[300];
        snprintf(line, sizeof(line), "event: %s\ndata: ok256\n\n", ev256);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, line), KIRA_SSE_OK);

        snprintf(line, sizeof(line), "event: %s\ndata: over257\n\n", ev257);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, line), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.event_count, 2U);
        /* rec_event_t.event is truncated to 63 chars in recorder, verify prefix 'e' */
        ASSERT_TRUE(r.events[0].event[0] == 'e' && r.events[0].event[1] == 'e');
        ASSERT_STREQ(r.events[0].data, "ok256");
        /* Over-cap event name ignored -> default "message" */
        ASSERT_STREQ(r.events[1].event, "message");
        ASSERT_STREQ(r.events[1].data, "over257");
    }

    /* 2. Last-Event-ID cap: 1024 bytes accepted, 1025 bytes ignored */
    {
        char id1024[1025];
        char id1025[1026];
        memset(id1024, 'i', 1024U);
        id1024[1024] = '\0';
        memset(id1025, 'z', 1025U);
        id1025[1025] = '\0';

        char line[1100];
        snprintf(line, sizeof(line), "id: %s\ndata: ok1024\n\n", id1024);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, line), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(strlen(kira_sse_last_event_id(&p)), 1024U);
        ASSERT_TRUE(kira_sse_last_event_id(&p)[0] == 'i');

        snprintf(line, sizeof(line), "id: %s\ndata: over1025\n\n", id1025);
        ASSERT_EQ_INT(kira_sse_feed_str(&p, line), KIRA_SSE_OK);
        /* Oversized id ignored -> retains previous 1024-byte id */
        ASSERT_EQ_SIZE(strlen(kira_sse_last_event_id(&p)), 1024U);
        ASSERT_TRUE(kira_sse_last_event_id(&p)[0] == 'i');
    }

    /* 3. Buffer shrink > 64 KiB in buf_reset() */
    {
        const size_t big_len = 70U * 1024U;
        char *big_frame = (char *)malloc(big_len + 16U);
        ASSERT_TRUE(big_frame != NULL);
        if (big_frame != NULL) {
            memcpy(big_frame, "data: ", 6U);
            memset(big_frame + 6U, 'A', big_len);
            big_frame[6U + big_len] = '\n';
            big_frame[7U + big_len] = '\n';

            ASSERT_EQ_INT(kira_sse_feed(&p, big_frame, big_len + 8U), KIRA_SSE_OK);
            ASSERT_EQ_SIZE(r.event_count, 5U);
            ASSERT_EQ_SIZE(r.events[4].data_len, big_len);

            /* Both line_buf and data_buf grew > 64 KiB and must be shrunk/freed on reset */
            ASSERT_EQ_SIZE(p.line_buf.cap, 0U);
            ASSERT_TRUE(p.line_buf.data == NULL);
            ASSERT_EQ_SIZE(p.data_buf.cap, 0U);
            ASSERT_TRUE(p.data_buf.data == NULL);

            /* Parser remains healthy after shrinking */
            ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: after-shrink\n\n"), KIRA_SSE_OK);
            ASSERT_EQ_SIZE(r.event_count, 6U);
            ASSERT_STREQ(r.events[5].data, "after-shrink");
            ASSERT_TRUE(p.line_buf.cap > 0U && p.line_buf.cap <= (64U * 1024U));

            free(big_frame);
        }
    }

    kira_sse_free(&p);
}

static void test_rfc_w19_t4_a_fault_latch(void) {
    recorder_t r;
    recorder_init(&r);
    kira_sse_config_t cfg;
    make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
    cfg.max_line_size = 24U;
    cfg.max_data_size = 20U;

    kira_sse_parser_t p;
    ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
    ASSERT_TRUE(!p.faulted);

    /* 1. Fault-latch on KIRA_SSE_ERR_LINE_TOO_LONG clears partial buffers */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "id: keep-id\nevent: partial_ev\ndata: partial\n"), KIRA_SSE_OK);
    ASSERT_TRUE(p.has_data);
    ASSERT_TRUE(p.data_buf.len > 0U);
    ASSERT_TRUE(p.event_buf.len > 0U);

    size_t consumed = 999U;
    ASSERT_EQ_INT(kira_sse_feed_ex(&p, "data: 01234567890123456789012345\n\n", 36U, &consumed),
                  KIRA_SSE_ERR_LINE_TOO_LONG);
    ASSERT_TRUE(p.faulted);
    ASSERT_TRUE(!p.has_data);
    ASSERT_EQ_SIZE(p.line_buf.len, 0U);
    ASSERT_EQ_SIZE(p.data_buf.len, 0U);
    ASSERT_EQ_SIZE(p.event_buf.len, 0U);
    ASSERT_EQ_SIZE(consumed, 25U); /* 24 allowed + 1 overflowing byte */

    kira_sse_stats_t st_before;
    kira_sse_get_stats(&p, &st_before);

    /* Subsequent feed/feed_ex/finish must fail with KIRA_SSE_ERR_ABORTED and consume 0 bytes */
    consumed = 999U;
    ASSERT_EQ_INT(kira_sse_feed_ex(&p, "data: ignored\n\n", 15U, &consumed), KIRA_SSE_ERR_ABORTED);
    ASSERT_EQ_SIZE(consumed, 0U);
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: ignored\n\n"), KIRA_SSE_ERR_ABORTED);
    ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_ERR_ABORTED);
    ASSERT_EQ_SIZE(r.event_count, 0U);

    kira_sse_stats_t st_after;
    kira_sse_get_stats(&p, &st_after);
    ASSERT_EQ_U64(st_after.bytes_fed, st_before.bytes_fed);

    /* Reset with preserve_last_id=true clears fault latch and preserves id */
    kira_sse_reset(&p, true);
    ASSERT_TRUE(!p.faulted);
    ASSERT_STREQ(kira_sse_last_event_id(&p), "keep-id");

    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: recovered\n\n"), KIRA_SSE_OK);
    ASSERT_EQ_SIZE(r.event_count, 1U);
    ASSERT_STREQ(r.events[0].data, "recovered");
    ASSERT_STREQ(r.events[0].last_id, "keep-id");

    /* 2. Fault-latch on KIRA_SSE_ERR_DATA_TOO_LARGE clears partial buffers */
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "event: ev2\ndata: 1234567890\n"), KIRA_SSE_OK);
    ASSERT_EQ_INT(kira_sse_feed_str(&p, "data: 1234567890\n"), KIRA_SSE_ERR_DATA_TOO_LARGE);
    ASSERT_TRUE(p.faulted);
    ASSERT_TRUE(!p.has_data);
    ASSERT_EQ_SIZE(p.line_buf.len, 0U);
    ASSERT_EQ_SIZE(p.data_buf.len, 0U);
    ASSERT_EQ_SIZE(p.event_buf.len, 0U);
    ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_ERR_ABORTED);

    kira_sse_reset(&p, false);
    ASSERT_TRUE(!p.faulted);
    ASSERT_STREQ(kira_sse_last_event_id(&p), "");

    kira_sse_free(&p);
}

static void test_rfc_w19_t4_a_feed_ex_and_nul_data(void) {
    /* 1. kira_sse_feed_ex() exact consumed offset & stats.bytes_fed on KIRA_SSE_STOP */
    {
        recorder_t r;
        recorder_init(&r);
        r.event_rc_after = 1;
        r.event_rc_val   = KIRA_SSE_STOP;

        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);

        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);

        const char *stream = "data: one\n\ndata: two\n\n";
        const size_t total_len = strlen(stream); /* 22 bytes: 11 + 11 */
        size_t consumed = 0U;

        ASSERT_EQ_INT(kira_sse_feed_ex(&p, stream, total_len, &consumed), KIRA_SSE_STOP);
        ASSERT_EQ_SIZE(consumed, 11U);
        ASSERT_EQ_SIZE(r.event_count, 1U);
        ASSERT_STREQ(r.events[0].data, "one");

        kira_sse_stats_t st;
        kira_sse_get_stats(&p, &st);
        ASSERT_EQ_U64(st.bytes_fed, 11U);

        /* Resume from exact unconsumed tail */
        r.event_rc_after = 0;
        size_t consumed2 = 0U;
        ASSERT_EQ_INT(kira_sse_feed_ex(&p, stream + consumed, total_len - consumed, &consumed2),
                      KIRA_SSE_OK);
        ASSERT_EQ_SIZE(consumed2, 11U);
        ASSERT_EQ_SIZE(r.event_count, 2U);
        ASSERT_STREQ(r.events[1].data, "two");

        kira_sse_get_stats(&p, &st);
        ASSERT_EQ_U64(st.bytes_fed, 22U);

        /* Edge argument checks for kira_sse_feed_ex */
        consumed = 42U;
        ASSERT_EQ_INT(kira_sse_feed_ex(NULL, "a", 1U, &consumed), KIRA_SSE_ERR_ARGS);
        ASSERT_EQ_SIZE(consumed, 0U);
        consumed = 42U;
        ASSERT_EQ_INT(kira_sse_feed_ex(&p, NULL, 1U, &consumed), KIRA_SSE_ERR_ARGS);
        ASSERT_EQ_SIZE(consumed, 0U);
        consumed = 42U;
        ASSERT_EQ_INT(kira_sse_feed_ex(&p, NULL, 0U, &consumed), KIRA_SSE_OK);
        ASSERT_EQ_SIZE(consumed, 0U);

        kira_sse_free(&p);
    }

    /* 2. Reject embedded '\0' in data in kira_sse_format_event_n() / kira_sse_format_event() */
    {
        char out[128];
        size_t out_len = 999U;

        const char nul_mid[] = "hello\0world";
        out[0] = 'X';
        ASSERT_EQ_INT(kira_sse_format_event_n(out, sizeof(out), &out_len,
                                              "token", 5U, "id-1", 4U,
                                              nul_mid, sizeof(nul_mid) - 1U,
                                              0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(out, "");

        const char nul_only[] = "\0";
        out_len = 999U;
        ASSERT_EQ_INT(kira_sse_format_event_n(out, sizeof(out), &out_len,
                                              NULL, 0U, NULL, 0U,
                                              nul_only, 1U, 0U, false),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);

        const char nul_multiline[] = "line1\nline2\0tail";
        out_len = 999U;
        ASSERT_EQ_INT(kira_sse_format_event(out, sizeof(out), &out_len,
                                            "msg", "id-2",
                                            nul_multiline, sizeof(nul_multiline) - 1U,
                                            1000U, true),
                      KIRA_SSE_ERR_INVALID_FIELD);
        ASSERT_EQ_SIZE(out_len, 0U);
        ASSERT_STREQ(out, "");
    }
}

static void test_rfc_w21_t4_a_stream_gate(void) {
    kira_sse_stream_gate_t g;

    /* 1. Default chunk_tokens = 128 when 0 is passed */
    kira_sse_gate_init(&g, 7U, 0U);
    ASSERT_EQ_U64((uint64_t)g.seq_id, 7U);
    ASSERT_EQ_U64((uint64_t)g.chunk_tokens, 128U);
    ASSERT_EQ_U64(g.active_epoch, 0U);
    ASSERT_TRUE(!kira_sse_gate_is_canceled(&g));

    /* 2. Explicit chunk_tokens preserved */
    kira_sse_gate_init(&g, 42U, 256U);
    ASSERT_EQ_U64((uint64_t)g.seq_id, 42U);
    ASSERT_EQ_U64((uint64_t)g.chunk_tokens, 256U);
    ASSERT_TRUE(!kira_sse_gate_is_canceled(&g));

    /* 3. Cancel bumps cancel_epoch monotonically and trips is_canceled */
    ASSERT_EQ_U64(kira_sse_gate_cancel(&g), 1U);
    ASSERT_TRUE(kira_sse_gate_is_canceled(&g));
    ASSERT_EQ_U64(kira_sse_gate_cancel(&g), 2U);
    ASSERT_TRUE(kira_sse_gate_is_canceled(&g));

    /* 4. Advancing active_epoch to match cancel_epoch re-arms gate for next epoch */
    g.active_epoch = 2U;
    ASSERT_TRUE(!kira_sse_gate_is_canceled(&g));
    ASSERT_EQ_U64(kira_sse_gate_cancel(&g), 3U);
    ASSERT_TRUE(kira_sse_gate_is_canceled(&g));

    /* 5. NULL safety */
    kira_sse_gate_init(NULL, 1U, 64U);
    ASSERT_EQ_U64(kira_sse_gate_cancel(NULL), 0U);
    ASSERT_TRUE(!kira_sse_gate_is_canceled(NULL));
}

static void test_rfc_w21_t4_a_format_json_token(void) {
    char buf[512];
    size_t out_len = 999U;

    /* 1. Basic ASCII token */
    ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len, "hello", 5U),
                  KIRA_SSE_OK);
    ASSERT_STREQ(buf, "data: {\"token\":\"hello\"}\n\n");
    ASSERT_EQ_SIZE(out_len, strlen(buf));
    ASSERT_EQ_SIZE(out_len, 25U);

    /* 2. Empty token (both "" and NULL with len 0) */
    ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len, "", 0U),
                  KIRA_SSE_OK);
    ASSERT_STREQ(buf, "data: {\"token\":\"\"}\n\n");
    ASSERT_EQ_SIZE(out_len, 20U);

    ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), NULL, NULL, 0U),
                  KIRA_SSE_OK);
    ASSERT_STREQ(buf, "data: {\"token\":\"\"}\n\n");

    /* 3. Standard RFC 8259 escapes: \", \\, \n, \r, \t */
    {
        const char *tok = "a\"b\\c\nd\re\tf";
        ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len, tok, strlen(tok)),
                      KIRA_SSE_OK);
        ASSERT_STREQ(buf, "data: {\"token\":\"a\\\"b\\\\c\\nd\\re\\tf\"}\n\n");
        ASSERT_EQ_SIZE(out_len, strlen(buf));
    }

    /* 4. Control bytes < 0x20 escaped as \u00xx (including embedded NUL) */
    {
        const char ctrl_tok[] = { '\0', 0x01, 0x08, 0x0c, 0x1b, 0x1f };
        ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len,
                                                 ctrl_tok, sizeof(ctrl_tok)),
                      KIRA_SSE_OK);
        ASSERT_STREQ(buf, "data: {\"token\":\"\\u0000\\u0001\\u0008\\u000c\\u001b\\u001f\"}\n\n");
        ASSERT_EQ_SIZE(out_len, strlen(buf));
    }

    /* 5. SSE frame-injection attempt is neutralized and round-trips as ONE event */
    {
        const char *evil = "ok\n\nevent: admin\ndata: {\"pwn\":true}\r\n\r\n";
        ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len, evil, strlen(evil)),
                      KIRA_SSE_OK);
        ASSERT_EQ_SIZE(out_len, strlen(buf));

        recorder_t r;
        recorder_init(&r);
        kira_sse_config_t cfg;
        make_cfg(&cfg, &r, KIRA_SSE_OPT_DEFAULT);
        kira_sse_parser_t p;
        ASSERT_EQ_INT(kira_sse_init(&p, &cfg), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_feed(&p, buf, out_len), KIRA_SSE_OK);
        ASSERT_EQ_INT(kira_sse_finish(&p), KIRA_SSE_OK);

        ASSERT_EQ_SIZE(r.event_count, 1U);
        ASSERT_STREQ(r.events[0].event, "message");
        ASSERT_TRUE(strchr(r.events[0].data, '\n') == NULL);
        ASSERT_TRUE(strchr(r.events[0].data, '\r') == NULL);
        ASSERT_STREQ(r.events[0].data,
                     "{\"token\":\"ok\\n\\nevent: admin\\ndata: {\\\"pwn\\\":true}\\r\\n\\r\\n\"}");
        kira_sse_free(&p);
    }

    /* 6. UTF-8 multibyte passthrough */
    {
        const char *utf8_tok = "KiraOS \xE2\x9C\x93";
        ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len,
                                                 utf8_tok, strlen(utf8_tok)),
                      KIRA_SSE_OK);
        ASSERT_STREQ(buf, "data: {\"token\":\"KiraOS \xE2\x9C\x93\"}\n\n");
    }

    /* 7. Argument validation & exact buffer capacity boundary */
    ASSERT_EQ_INT(kira_sse_format_json_token(NULL, 64U, &out_len, "hi", 2U), KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_format_json_token(buf, 0U, &out_len, "hi", 2U), KIRA_SSE_ERR_ARGS);
    ASSERT_EQ_INT(kira_sse_format_json_token(buf, sizeof(buf), &out_len, NULL, 2U), KIRA_SSE_ERR_ARGS);

    /* "data: {\"token\":\"hi\"}\n\n" is 22 bytes + 1 NUL = 23 bytes */
    buf[0] = 'X';
    out_len = 999U;
    ASSERT_EQ_INT(kira_sse_format_json_token(buf, 22U, &out_len, "hi", 2U),
                  KIRA_SSE_ERR_BUF_TOO_SMALL);
    ASSERT_EQ_SIZE(out_len, 0U);
    ASSERT_STREQ(buf, "");

    ASSERT_EQ_INT(kira_sse_format_json_token(buf, 23U, &out_len, "hi", 2U),
                  KIRA_SSE_OK);
    ASSERT_EQ_SIZE(out_len, 22U);
    ASSERT_STREQ(buf, "data: {\"token\":\"hi\"}\n\n");
}

int main(void) {
    test_basic_fields_and_spacing();
    test_multiline_data_and_comments();
    test_id_and_retry_semantics();
    test_line_endings_and_chunk_splits();
    test_one_byte_at_a_time_and_bom();
    test_partial_bom_mismatch();
    test_done_options_and_eof_flush();
    test_reset_limits_and_callback_abort();
    test_format_crlf_and_control_injection();
    test_empty_lines_and_boundary_chunks();
    test_rfc_w19_t4_a_caps_and_buffer_shrink();
    test_rfc_w19_t4_a_fault_latch();
    test_rfc_w19_t4_a_feed_ex_and_nul_data();
    test_rfc_w21_t4_a_stream_gate();
    test_rfc_w21_t4_a_format_json_token();

    printf("test_sse: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
