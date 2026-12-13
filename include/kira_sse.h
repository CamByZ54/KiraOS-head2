#ifndef KIRA_SSE_H
#define KIRA_SSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Streaming SSE (Server-Sent Events) Incremental Parser & Formatter
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - WHATWG HTML Living Standard Server-Sent Events (text/event-stream)
 *   - Incremental chunked feeding down to 1 byte at a time
 *   - Leading UTF-8 BOM (EF BB BF) stripping across arbitrary chunk boundaries
 *   - LF (\n), CRLF (\r\n), and standalone CR (\r) line endings across chunks
 *   - Fields: event:, multi-line data:, id: (NUL/control-byte checked), retry: (strict digits)
 *   - Comments (lines starting with ':') with optional callback
 *   - Single optional leading U+0020 space stripping after ':'
 *   - Persistent Last-Event-ID and retry interval across events
 *   - OpenAI / kira-ai `[DONE]` stream termination detection & callback
 *   - Configurable line/data/event/id size caps, fault-latching, idle buffer shrinking,
 *     and exact consumed byte reporting
 *   - Injection-hardened SSE frame formatting (rejects CR/LF/NUL/control bytes in event/id
 *     and embedded NUL in data)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Default safety caps (0 in config selects these defaults) */
#define KIRA_SSE_DEFAULT_MAX_LINE       (1024U * 1024U)       /* 1 MiB per line */
#define KIRA_SSE_DEFAULT_MAX_DATA       (4U * 1024U * 1024U)  /* 4 MiB per event data */
#define KIRA_SSE_DEFAULT_MAX_EVENT_NAME (256U)                /* 256 B per event name */
#define KIRA_SSE_DEFAULT_MAX_ID         (1024U)               /* 1 KiB per Last-Event-ID */
#define KIRA_SSE_DEFAULT_CHUNK_TOKENS   (128U)                /* Default prefill chunk size */

/* Status / error codes */
#define KIRA_SSE_OK                 0
#define KIRA_SSE_STOP               1   /* Callback requested clean early stop */
#define KIRA_SSE_ERR_ARGS          -1
#define KIRA_SSE_ERR_NOMEM         -2
#define KIRA_SSE_ERR_LINE_TOO_LONG -3
#define KIRA_SSE_ERR_DATA_TOO_LARGE -4
#define KIRA_SSE_ERR_ABORTED       -5   /* Callback returned negative error */
#define KIRA_SSE_ERR_INVALID_FIELD -6   /* CR, LF, NUL, or control byte in SSE field */
#define KIRA_SSE_ERR_BUF_TOO_SMALL -7   /* Output buffer too small for formatted SSE frame */

/* Parser option bitflags */
#define KIRA_SSE_OPT_NONE                0U
#define KIRA_SSE_OPT_DETECT_DONE         (1U << 0) /* Fire on_done for `data: [DONE]` */
#define KIRA_SSE_OPT_SUPPRESS_DONE_EVENT (1U << 1) /* Suppress on_event for `[DONE]` sentinel */
#define KIRA_SSE_OPT_FLUSH_EOF           (1U << 2) /* Dispatch pending event on kira_sse_finish() */
#define KIRA_SSE_OPT_DEFAULT             (KIRA_SSE_OPT_DETECT_DONE | KIRA_SSE_OPT_SUPPRESS_DONE_EVENT)

/* Dispatched SSE event view (pointers valid only for the duration of on_event) */
typedef struct {
    const char *event;              /* Event type ("message" if omitted), NUL-terminated */
    size_t      event_len;
    const char *data;               /* Joined multi-line data payload, NUL-terminated */
    size_t      data_len;
    const char *last_event_id;      /* Persistent Last-Event-ID ("" if unset), NUL-terminated */
    size_t      last_event_id_len;
    uint64_t    retry_ms;           /* Last parsed retry interval in ms (0 if unset) */
    bool        has_retry;
} kira_sse_event_t;

/*
 * Callback table.
 * Returning 0 continues parsing.
 * Returning KIRA_SSE_STOP (> 0) halts parsing cleanly and kira_sse_feed returns KIRA_SSE_STOP.
 * Returning a negative value aborts parsing and kira_sse_feed returns KIRA_SSE_ERR_ABORTED.
 */
typedef struct {
    int  (*on_event)(const kira_sse_event_t *ev, void *user_data);
    int  (*on_comment)(const char *comment, size_t len, void *user_data);
    int  (*on_retry)(uint64_t retry_ms, void *user_data);
    int  (*on_done)(void *user_data);
    void  *user_data;
} kira_sse_callbacks_t;

/* Parser configuration */
typedef struct {
    uint32_t             options;
    size_t               max_line_size;
    size_t               max_data_size;
    kira_sse_callbacks_t callbacks;
    size_t               max_event_name_size;
    size_t               max_id_size;
} kira_sse_config_t;

/* Cumulative parser statistics */
typedef struct {
    uint64_t bytes_fed;
    uint64_t lines_parsed;
    uint64_t events_dispatched;
    uint64_t comments_seen;
    uint64_t retry_updates;
    uint64_t done_seen;
} kira_sse_stats_t;

/* Internal growable byte buffer */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} kira_sse_buf_t;

/* Incremental SSE parser state */
typedef struct {
    kira_sse_config_t config;
    kira_sse_buf_t    line_buf;
    kira_sse_buf_t    data_buf;
    kira_sse_buf_t    event_buf;
    kira_sse_buf_t    id_buf;
    uint64_t          retry_ms;
    bool              has_retry;
    bool              has_data;
    bool              pending_cr;
    bool              done;
    bool              faulted;
    uint8_t           bom_state;
    kira_sse_stats_t  stats;
} kira_sse_parser_t;

/* -------------------------------------------------------------------------
 * Lifecycle & Configuration
 * ------------------------------------------------------------------------- */

/* Return a human-readable static string for a KIRA_SSE_* status code. */
const char *kira_sse_strerror(int err);

/* Populate cfg with default options and limits (callbacks zeroed). */
void kira_sse_config_default(kira_sse_config_t *cfg);

/* Initialize parser. If cfg == NULL, defaults are used. */
int kira_sse_init(kira_sse_parser_t *parser, const kira_sse_config_t *cfg);

/*
 * Reset parser state for a new stream while keeping allocated buffers
 * (buffers larger than 64 KiB are shrunk/freed). Clears any fault latch.
 * If preserve_last_id is true, Last-Event-ID and retry_ms are retained
 * (useful across HTTP reconnection attempts).
 */
void kira_sse_reset(kira_sse_parser_t *parser, bool preserve_last_id);

/* Free all internal buffers and zero out parser state. */
void kira_sse_free(kira_sse_parser_t *parser);

/* -------------------------------------------------------------------------
 * Incremental Feeding & Stream Completion
 * ------------------------------------------------------------------------- */

/*
 * Feed an arbitrary byte chunk (len may be 0, 1, or any size) into the parser.
 * Invokes registered callbacks synchronously as events, comments, retry values,
 * or `[DONE]` sentinels complete.
 * If out_consumed is non-NULL, writes the exact number of bytes consumed from
 * `chunk` (useful on KIRA_SSE_STOP, abort, or fault).
 */
int kira_sse_feed_ex(kira_sse_parser_t *parser, const char *chunk, size_t len,
                     size_t *out_consumed);

/*
 * Feed an arbitrary byte chunk (len may be 0, 1, or any size) into the parser.
 * Invokes registered callbacks synchronously as events, comments, retry values,
 * or `[DONE]` sentinels complete.
 */
int kira_sse_feed(kira_sse_parser_t *parser, const char *chunk, size_t len);

/* Convenience wrapper around kira_sse_feed() for NUL-terminated C strings. */
int kira_sse_feed_str(kira_sse_parser_t *parser, const char *str);

/*
 * Signal end-of-stream (EOF).
 * Processes any unterminated trailing line; if KIRA_SSE_OPT_FLUSH_EOF is set,
 * also dispatches any buffered event without a trailing blank line.
 */
int kira_sse_finish(kira_sse_parser_t *parser);

/* -------------------------------------------------------------------------
 * State Inspection
 * ------------------------------------------------------------------------- */

/* Return persistent Last-Event-ID (never NULL; returns "" if unset). */
const char *kira_sse_last_event_id(const kira_sse_parser_t *parser);

/* Retrieve parsed retry interval in ms; returns true if a retry field was seen. */
bool kira_sse_retry_ms(const kira_sse_parser_t *parser, uint64_t *out_ms);

/* Return true if `[DONE]` stream termination has been observed. */
bool kira_sse_is_done(const kira_sse_parser_t *parser);

/* Copy cumulative parser statistics into out_stats. */
void kira_sse_get_stats(const kira_sse_parser_t *parser, kira_sse_stats_t *out_stats);

/* -------------------------------------------------------------------------
 * Hardened SSE Frame Validation & Formatting
 * ------------------------------------------------------------------------- */

/*
 * Return true if `val[0..len-1]` is safe for an SSE `event:` or `id:` field:
 * rejects CR ('\r'), LF ('\n'), NUL ('\0'), C0 control bytes (< 0x20), and DEL (0x7F).
 */
bool kira_sse_field_is_safe(const char *val, size_t len);

/*
 * Format an SSE event frame into `out` (NUL-terminated) with length-delimited
 * fields. Rejects CR, LF, NUL, or control bytes in `event` or `id`, as well as
 * embedded NUL ('\0') bytes in `data`, with KIRA_SSE_ERR_INVALID_FIELD.
 * Multi-line `data` is split across separate `data: ` lines on CRLF, CR, and LF
 * to prevent frame splitting.
 * Writes formatted byte count (excluding NUL) to `*out_len` if non-NULL.
 */
int kira_sse_format_event_n(char *out, size_t out_cap, size_t *out_len,
                            const char *event, size_t event_len,
                            const char *id, size_t id_len,
                            const char *data, size_t data_len,
                            uint64_t retry_ms, bool has_retry);

/*
 * Convenience wrapper around kira_sse_format_event_n() for NUL-terminated
 * `event` and `id` strings (NULL or "" omits the respective field).
 */
int kira_sse_format_event(char *out, size_t out_cap, size_t *out_len,
                          const char *event, const char *id,
                          const char *data, size_t data_len,
                          uint64_t retry_ms, bool has_retry);

/* -------------------------------------------------------------------------
 * Epoch-Gated Chunked Prefill Gate & RFC 8259 JSON-Escaped SSE Token Emitter
 * ------------------------------------------------------------------------- */

/* Lock-free epoch-gated cancellation state for chunked prefill / SSE streams */
typedef struct {
    _Atomic uint64_t cancel_epoch;
    uint64_t         active_epoch;
    uint32_t         chunk_tokens;
    uint32_t         seq_id;
} kira_sse_stream_gate_t;

/*
 * Initialize a stream cancellation gate.
 * If chunk_tokens == 0, defaults to KIRA_SSE_DEFAULT_CHUNK_TOKENS (128).
 */
void kira_sse_gate_init(kira_sse_stream_gate_t *g, uint32_t seq_id, uint32_t chunk_tokens);

/*
 * Atomically increment cancel_epoch with memory_order_release and return
 * the new epoch value (0 if g == NULL).
 */
uint64_t kira_sse_gate_cancel(kira_sse_stream_gate_t *g);

/*
 * Return true if cancel_epoch (loaded with memory_order_acquire) differs
 * from active_epoch (false if g == NULL).
 */
bool kira_sse_gate_is_canceled(const kira_sse_stream_gate_t *g);

/*
 * Format a single SSE JSON token frame:
 *   data: {"token":"..."}\n\n
 * Escapes `tok[0..tok_len-1]` per RFC 8259 (\", \\, \n, \r, \t, and \u00xx
 * for all other control bytes < 0x20, including NUL) so raw newlines or
 * control bytes in tokens can never inject fake SSE events.
 * Writes formatted byte count (excluding NUL) to `*out_len` if non-NULL.
 */
int kira_sse_format_json_token(char *out, size_t cap, size_t *out_len,
                               const char *tok, size_t tok_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SSE_H */
