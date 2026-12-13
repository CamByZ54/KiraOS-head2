/*
 * kira_logq.h — KiraOS v1.9.0 Structured Log Query & Filter Engine
 *
 * Pure C11, 100% self-contained structured log store and query engine with zero
 * external dependencies and zero dynamic memory allocation.
 *
 * Capabilities:
 * - Structured log entries with sequence ID, monotonic millisecond timestamp,
 *   severity level (DEBUG/INFO/WARN/ERROR), PID, unit/tag, and message.
 * - Fixed-capacity ring-buffer store backed by caller-provided storage.
 * - Multi-criteria filtering:
 *     * Minimum severity level (and optional maximum severity level)
 *     * Unit/tag prefix match (case-sensitive or case-insensitive)
 *     * Inclusive monotonic time range [since_ms, until_ms]
 *     * ASCII case-insensitive message substring search
 *     * Limit/offset pagination with total match count, per-level histogram,
 *       and forward or reverse chronological ordering
 * - Query-string parser (e.g., "level=WARN unit=net. since=1000 msg=\"link\"")
 * - Human-readable journal line and JSON object formatters
 */
#ifndef KIRA_LOGQ_H
#define KIRA_LOGQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_LOGQ_UNIT_MAX       64u
#define KIRA_LOGQ_MSG_MAX        256u
#define KIRA_LOGQ_LINE_MAX       384u
#define KIRA_LOGQ_LEVEL_COUNT    4u

/* Status / error codes */
typedef enum {
    KIRA_LOGQ_OK         =  0,
    KIRA_LOGQ_ERR_INVAL  = -1,
    KIRA_LOGQ_ERR_RANGE  = -2,
    KIRA_LOGQ_ERR_NOMEM  = -3,
    KIRA_LOGQ_ERR_SYNTAX = -4
} kira_logq_err_t;

/* Structured log severity levels (ordered from least to most severe) */
typedef enum {
    KIRA_LOGQ_DEBUG = 0,
    KIRA_LOGQ_INFO  = 1,
    KIRA_LOGQ_WARN  = 2,
    KIRA_LOGQ_ERROR = 3
} kira_logq_level_t;

/* Single structured log record */
typedef struct {
    uint64_t          seq;
    uint64_t          mono_ms;
    kira_logq_level_t level;
    uint32_t          pid;
    char              unit[KIRA_LOGQ_UNIT_MAX];
    char              message[KIRA_LOGQ_MSG_MAX];
} kira_logq_entry_t;

/*
 * Query filter criteria. Zero-initialization (or kira_logq_filter_init) yields
 * a match-all filter in chronological order with no pagination cap.
 *
 * Time range [since_ms, until_ms] is inclusive on both ends:
 * - since_ms: entry->mono_ms >= since_ms (0 matches all timestamps >= 0).
 * - until_ms: if until_ms > 0 OR has_until_ms is true, requires
 *             entry->mono_ms <= until_ms; otherwise unbounded above.
 *
 * Pagination:
 * - offset: number of matching entries to skip before collecting output.
 * - limit:  maximum number of matching entries to collect (0 = unlimited,
 *           bounded only by the caller's out_cap).
 */
typedef struct {
    kira_logq_level_t min_level;
    bool              has_max_level;
    kira_logq_level_t max_level;
    const char       *unit_prefix;
    bool              unit_case_insensitive;
    uint64_t          since_ms;
    uint64_t          until_ms;
    bool              has_until_ms;
    const char       *msg_substr;
    size_t            offset;
    size_t            limit;
    bool              reverse;
} kira_logq_filter_t;

/* Query execution metadata */
typedef struct {
    size_t total_matched;
    size_t returned;
    size_t skipped;
    bool   has_more;
    size_t matched_by_level[KIRA_LOGQ_LEVEL_COUNT];
} kira_logq_result_t;

/* Fixed-capacity ring-buffer store backed by caller-owned memory */
typedef struct {
    kira_logq_entry_t *entries;
    size_t             capacity;
    size_t             write_idx;
    size_t             count;
    uint64_t           next_seq;
    uint64_t           total_pushed;
    uint64_t           total_evicted;
} kira_logq_store_t;

/* Store snapshot statistics */
typedef struct {
    size_t   capacity;
    size_t   count;
    uint64_t total_pushed;
    uint64_t total_evicted;
    uint64_t oldest_ms;
    uint64_t newest_ms;
    size_t   active_by_level[KIRA_LOGQ_LEVEL_COUNT];
} kira_logq_stats_t;

/* -------------------------------------------------------------------------
 * Level & Filter Utilities
 * ------------------------------------------------------------------------- */

/* Initializes a filter to match-all defaults. */
void kira_logq_filter_init(kira_logq_filter_t *filter);

/* Validates filter severity bounds and time range. Returns KIRA_LOGQ_OK or error. */
int kira_logq_validate_filter(const kira_logq_filter_t *filter);

/* Converts a severity level to its canonical uppercase string ("DEBUG".."ERROR"). */
const char *kira_logq_level_to_str(kira_logq_level_t level);

/* Parses a severity string case-insensitively (e.g. "debug", "WARN", "warning", "err"). */
int kira_logq_level_from_str(const char *str, kira_logq_level_t *out_level);

/* Returns true if a single entry satisfies all predicates in filter (NULL matches all). */
bool kira_logq_entry_matches(const kira_logq_entry_t *entry,
                             const kira_logq_filter_t *filter);

/*
 * Parses a whitespace-delimited query string into a kira_logq_filter_t.
 * Supported keys (case-insensitive):
 *   level=<lvl> | min_level=<lvl>
 *   max_level=<lvl>
 *   unit=<prefix> | tag=<prefix>
 *   unit_ci=<0|1|true|false>
 *   since=<ms> | since_ms=<ms>
 *   until=<ms> | until_ms=<ms>
 *   msg=<substr> | contains=<substr>
 *   limit=<n>
 *   offset=<n>
 *   reverse=<0|1|true|false> | order=<asc|desc>
 *
 * Values may be double-quoted to include spaces (with \" and \\ escapes).
 * Extracted string slices (unit_prefix, msg_substr) are stored inside `scratch`,
 * which must outlive `out_filter`.
 * Returns KIRA_LOGQ_OK on success or negative kira_logq_err_t on failure.
 */
int kira_logq_parse_query(const char *query_str,
                          kira_logq_filter_t *out_filter,
                          char *scratch,
                          size_t scratch_size);

/* -------------------------------------------------------------------------
 * Ring Store API
 * ------------------------------------------------------------------------- */

/* Initializes a store using caller-supplied backing array of `capacity` entries. */
int kira_logq_store_init(kira_logq_store_t *store,
                         kira_logq_entry_t *backing,
                         size_t capacity);

/* Clears buffered entries while preserving monotonic sequence continuity. */
void kira_logq_store_clear(kira_logq_store_t *store);

/* Appends a structured log entry (evicting the oldest entry if full). */
int kira_logq_store_push(kira_logq_store_t *store,
                         uint64_t mono_ms,
                         kira_logq_level_t level,
                         uint32_t pid,
                         const char *unit,
                         const char *message);

/* Returns the number of entries currently stored (0..capacity). */
size_t kira_logq_store_count(const kira_logq_store_t *store);

/* Returns read-only pointer to entry at chronological index (0 = oldest), or NULL. */
const kira_logq_entry_t *kira_logq_store_get(const kira_logq_store_t *store,
                                             size_t index);

/* Populates store snapshot statistics. */
int kira_logq_store_stats(const kira_logq_store_t *store,
                          kira_logq_stats_t *out_stats);

/* -------------------------------------------------------------------------
 * Query & Pagination API
 * ------------------------------------------------------------------------- */

/*
 * Queries a contiguous slice of structured log entries.
 * - `filter` may be NULL (matches all entries, forward order, no limit).
 * - `out_entries` may be NULL (with `out_cap == 0`) for count/histogram queries.
 * - `out_result` may be NULL if the caller only needs the copied entries.
 * Returns KIRA_LOGQ_OK on success, or negative kira_logq_err_t on invalid args.
 */
int kira_logq_query_slice(const kira_logq_entry_t *entries,
                          size_t count,
                          const kira_logq_filter_t *filter,
                          kira_logq_entry_t *out_entries,
                          size_t out_cap,
                          kira_logq_result_t *out_result);

/*
 * Queries all entries currently buffered in `store` in chronological order
 * (or reverse chronological order when `filter->reverse` is true).
 */
int kira_logq_store_query(const kira_logq_store_t *store,
                          const kira_logq_filter_t *filter,
                          kira_logq_entry_t *out_entries,
                          size_t out_cap,
                          kira_logq_result_t *out_result);

/* -------------------------------------------------------------------------
 * Formatting API
 * ------------------------------------------------------------------------- */

/*
 * Formats a single entry into a human-readable structured journal line:
 *   [    12.345] #000001 [WARN ] [net.wifi] (pid=42) message
 * Returns formatted length (excluding NUL) on success, or negative kira_logq_err_t.
 */
int kira_logq_format_entry(const kira_logq_entry_t *entry,
                           char *buf,
                           size_t buf_size);

/*
 * Formats a single entry as a single-line JSON object with proper string escaping.
 * Returns formatted length (excluding NUL) on success, or negative kira_logq_err_t.
 */
int kira_logq_format_json(const kira_logq_entry_t *entry,
                          char *buf,
                          size_t buf_size);

/* -------------------------------------------------------------------------
 * Wave 47 / N199 Kira-EventLog — Tamper-Evident Structured Event Chain
 * ------------------------------------------------------------------------- */

#define KIRA_W47_EVENT_MSG_MAX   256u
#define KIRA_W47_EVENT_HASH_IV   UINT64_C(0xcbf29ce484222325)

/* Caller-allocated tamper-evident event chain state (0 B .bss) */
typedef struct {
    uint64_t seq;
    uint64_t chain_hash;
    uint32_t dropped;
} kira_w47_event_chain_t;

/*
 * Initializes a caller-allocated event chain to seq=0, dropped=0, and
 * chain_hash=seed (or KIRA_W47_EVENT_HASH_IV when seed == 0).
 */
void kira_w47_event_chain_init(kira_w47_event_chain_t *ch, uint64_t seed);

/*
 * Appends a structured event record to `ch`, sanitizing control characters
 * and newlines in `msg` to prevent log injection, formatting a bounded `%.*s`
 * line into `out_line[out_sz]`, and advancing `ch->seq` and `ch->chain_hash`.
 *
 * On truncation (`out_sz` too small for the complete line), `out_line` is
 * safely NUL-terminated, `ch->dropped` is incremented, chain state is left
 * unchanged, and KIRA_LOGQ_ERR_NOMEM is returned.
 *
 * Returns formatted byte length (excluding NUL) on success, or negative
 * kira_logq_err_t on invalid arguments or truncation.
 */
int kira_w47_event_append(kira_w47_event_chain_t *ch,
                          uint32_t facility,
                          uint8_t severity,
                          const char *msg,
                          char *out_line,
                          size_t out_sz);

/*
 * Recomputes the deterministic 64-bit keyed chain digest for a single step
 * and compares it against `expected_hash`.
 * Returns 0 on match, -1 on tamper or invalid arguments.
 */
int kira_w47_event_verify_step(uint64_t prev_hash,
                               uint64_t seq,
                               uint32_t facility,
                               uint8_t severity,
                               const char *sanitized_msg,
                               uint64_t expected_hash);

/*
 * Built-in self-test exercising multi-record chaining, CRLF/control-character
 * log-injection neutralization, truncation guard, and tamper detection.
 * Returns 0 on pass, negative error code on failure.
 */
int kira_w47_eventlog_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LOGQ_H */
