/*
 * kira_log.h — KiraOS v0.7.0 Zero-Systemd Structured Ring Logger (kira-journal)
 *
 * Pure C11 + POSIX in-memory fixed-capacity ring logger with zero external
 * dependencies. Provides structured severity levels (DEBUG, INFO, WARN, ERROR),
 * subsystem tagging, monotonic nanosecond timestamps (CLOCK_MONOTONIC),
 * chronological query/filtering by severity, tag, timestamp, or sequence, and
 * formatted file dumping with size-based log rotation.
 */
#ifndef KIRA_LOG_H
#define KIRA_LOG_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_LOG_RING_CAPACITY         256u
#define KIRA_LOG_TAG_MAX               32u
#define KIRA_LOG_MSG_MAX               256u
#define KIRA_LOG_LINE_MAX              384u
#define KIRA_LOG_DEFAULT_ROTATE_BYTES  (64u * 1024u)
#define KIRA_LOG_DEFAULT_MAX_ROTATIONS 3u

#if defined(__GNUC__) || defined(__clang__)
#define KIRA_LOG_PRINTF_FMT(fmt_idx, arg_idx) \
    __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define KIRA_LOG_PRINTF_FMT(fmt_idx, arg_idx)
#endif

typedef enum {
    KIRA_LOG_DEBUG = 0,
    KIRA_LOG_INFO  = 1,
    KIRA_LOG_WARN  = 2,
    KIRA_LOG_ERROR = 3
} kira_log_level_t;

typedef struct {
    uint64_t         seq;
    uint64_t         mono_ns;
    kira_log_level_t level;
    char             tag[KIRA_LOG_TAG_MAX];
    char             message[KIRA_LOG_MSG_MAX];
} kira_log_entry_t;

typedef struct {
    kira_log_entry_t entries[KIRA_LOG_RING_CAPACITY];
    size_t           head;
    size_t           count;
    uint64_t         next_seq;
    uint64_t         total_logged;
    uint64_t         total_dropped;
    uint64_t         total_filtered;
    kira_log_level_t min_level;
} kira_log_t;

/*
 * Query/dump filter criteria.
 * - min_level:     minimum severity level to include (inclusive).
 * - tag:           if non-NULL and non-empty, exact subsystem tag match.
 * - since_mono_ns: if non-zero, only entries with mono_ns >= since_mono_ns.
 * - since_seq:     if non-zero, only entries with seq >= since_seq.
 */
typedef struct {
    kira_log_level_t min_level;
    const char      *tag;
    uint64_t         since_mono_ns;
    uint64_t         since_seq;
} kira_log_filter_t;

typedef struct {
    size_t   capacity;
    size_t   count;
    uint64_t total_logged;
    uint64_t total_dropped;
    uint64_t total_filtered;
    uint64_t active_by_level[4];
} kira_log_stats_t;

/* Initializes a ring logger to an empty state (min_level = KIRA_LOG_DEBUG). */
void kira_log_init(kira_log_t *log);

/* Clears all buffered entries while preserving min_level and sequence continuity. */
void kira_log_clear(kira_log_t *log);

/* Sets or queries the minimum ingestion severity level. */
int kira_log_set_min_level(kira_log_t *log, kira_log_level_t level);
kira_log_level_t kira_log_get_min_level(const kira_log_t *log);

/* Converts severity levels to/from canonical uppercase strings. */
const char *kira_log_level_str(kira_log_level_t level);
int kira_log_parse_level(const char *str, kira_log_level_t *out_level);

/* Returns the current CLOCK_MONOTONIC timestamp in nanoseconds. */
uint64_t kira_log_now_ns(void);

/*
 * Appends a formatted entry to the ring buffer.
 * - If tag is NULL or empty, defaults to "core".
 * - Embedded CR/LF characters in the formatted message are normalized to spaces.
 * - If level < log->min_level, increments total_filtered and returns 0.
 * Returns 1 if an entry was recorded, 0 if filtered out, or negative errno on error.
 */
int kira_log_write(kira_log_t *log,
                   kira_log_level_t level,
                   const char *tag,
                   const char *fmt,
                   ...) KIRA_LOG_PRINTF_FMT(4, 5);

int kira_log_vwrite(kira_log_t *log,
                    kira_log_level_t level,
                    const char *tag,
                    const char *fmt,
                    va_list ap);

/* Returns the number of entries currently stored in the ring (0..KIRA_LOG_RING_CAPACITY). */
size_t kira_log_count(const kira_log_t *log);

/*
 * Returns a read-only pointer to entry `index` in chronological order
 * (0 = oldest, kira_log_count(log) - 1 = newest), or NULL if out of range.
 */
const kira_log_entry_t *kira_log_get(const kira_log_t *log, size_t index);

/*
 * Queries buffered entries in chronological order matching `filter` (NULL matches all).
 * - Copies up to `max_entries` matching entries into `out_entries` (when non-NULL).
 * - Always returns the total number of matching entries in the ring, allowing
 *   callers to pass out_entries = NULL, max_entries = 0 to count matches.
 */
size_t kira_log_query(const kira_log_t *log,
                      const kira_log_filter_t *filter,
                      kira_log_entry_t *out_entries,
                      size_t max_entries);

/*
 * Formats a single entry into a structured journal line (without trailing newline):
 *   [   12.345678] #000001 [INFO ] [init] message...
 * Returns the formatted length (excluding NUL) on success, or negative errno.
 */
int kira_log_format_entry(const kira_log_entry_t *entry,
                          char *buf,
                          size_t buf_size);

/*
 * Dumps entries matching `filter` (NULL matches all) to `path`, performing
 * size-based rotation whenever appending the next line would exceed `max_file_bytes`
 * (when `max_file_bytes > 0` and the current file is non-empty).
 *
 * Rotation scheme:
 * - If max_rotations > 0: shifts <path>.<N-1> -> <path>.<N>, ..., <path> -> <path>.1.
 * - If max_rotations == 0: truncates <path> in place before writing.
 *
 * Returns the number of entries written (>= 0) on success, or negative errno.
 */
int kira_log_dump_file(const kira_log_t *log,
                       const char *path,
                       const kira_log_filter_t *filter,
                       size_t max_file_bytes,
                       unsigned int max_rotations);

/* Populates snapshot statistics for the ring logger. Returns 0 or -EINVAL. */
int kira_log_get_stats(const kira_log_t *log, kira_log_stats_t *out_stats);

#define KIRA_LOG_D(log, tag, ...) \
    kira_log_write((log), KIRA_LOG_DEBUG, (tag), __VA_ARGS__)
#define KIRA_LOG_I(log, tag, ...) \
    kira_log_write((log), KIRA_LOG_INFO, (tag), __VA_ARGS__)
#define KIRA_LOG_W(log, tag, ...) \
    kira_log_write((log), KIRA_LOG_WARN, (tag), __VA_ARGS__)
#define KIRA_LOG_E(log, tag, ...) \
    kira_log_write((log), KIRA_LOG_ERROR, (tag), __VA_ARGS__)

#endif /* KIRA_LOG_H */
