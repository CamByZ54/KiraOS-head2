#ifndef KIRA_TELEMETRY_H
#define KIRA_TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TELEM_VERSION   "1.8.0"
#define KIRA_TELEM_TAG_MAX   64

/* --------------------------------------------------------------------------
 * Status Codes
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_TELEM_OK                   =  0,
    KIRA_TELEM_ERR_INVALID          = -1,
    KIRA_TELEM_ERR_NOMEM            = -2,
    KIRA_TELEM_ERR_EMPTY            = -3,
    KIRA_TELEM_ERR_OUT_OF_RANGE     = -4,
    KIRA_TELEM_ERR_BUFFER_TOO_SMALL = -5,
    KIRA_TELEM_ERR_IO               = -6
} kira_telem_err_t;

/* --------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------- */

/* Single point-in-time system telemetry sample. */
typedef struct {
    uint64_t timestamp_ms;            /* Unix/monotonic epoch timestamp in ms */
    double   cpu_pct;                 /* CPU utilization percentage (>= 0.0) */
    uint64_t ram_used_mb;             /* Used RAM in MiB/MB */
    double   gpu_temp_c;              /* GPU temperature in Celsius (>= -273.15) */
    double   fps;                     /* Frames per second (>= 0.0) */
    uint32_t power_mw;                /* Power draw in milliwatts */
    char     tag[KIRA_TELEM_TAG_MAX]; /* Optional NUL-terminated workload tag */
} kira_telem_frame_t;

/* Aggregate statistics over frames currently in a ring buffer. */
typedef struct {
    size_t   sample_count;
    uint64_t first_ts_ms;
    uint64_t last_ts_ms;

    double   cpu_min;
    double   cpu_max;
    double   cpu_avg;

    uint64_t ram_min_mb;
    uint64_t ram_max_mb;
    double   ram_avg_mb;

    double   gpu_temp_min_c;
    double   gpu_temp_max_c;
    double   gpu_temp_avg_c;

    double   fps_min;
    double   fps_max;
    double   fps_avg;

    uint32_t power_min_mw;
    uint32_t power_max_mw;
    double   power_avg_mw;
} kira_telem_stats_t;

/* Fixed-capacity circular buffer of telemetry frames. */
typedef struct {
    kira_telem_frame_t *frames;
    size_t              capacity;
    size_t              head;           /* Index of oldest valid frame */
    size_t              count;          /* Number of valid frames stored */
    uint64_t            total_recorded; /* Monotonic total frames pushed */
    uint64_t            dropped_count;  /* Frames overwritten on wrap-around */
    bool                owns_buffer;    /* True if allocated by _create() */
} kira_telem_ring_t;

/* Options for RFC 4180 CSV export. */
typedef struct {
    bool     include_header; /* Emit CSV header row (default: true) */
    bool     use_crlf;       /* Use RFC 4180 CRLF ("\r\n") line endings (default: true) */
    bool     include_tag;    /* Include optional "tag" column (default: true) */
    uint64_t start_ts_ms;    /* Inclusive lower bound; 0 = unbounded */
    uint64_t end_ts_ms;      /* Inclusive upper bound; 0 = unbounded */
} kira_telem_csv_opts_t;

/* Options for JSONL (NDJSON) export. */
typedef struct {
    bool     include_tag;    /* Include "tag" key (default: true) */
    bool     omit_empty_tag; /* Omit "tag" key when tag is empty (default: false) */
    uint64_t start_ts_ms;    /* Inclusive lower bound; 0 = unbounded */
    uint64_t end_ts_ms;      /* Inclusive upper bound; 0 = unbounded */
} kira_telem_jsonl_opts_t;

/* --------------------------------------------------------------------------
 * Diagnostics & Defaults
 * -------------------------------------------------------------------------- */

const char *kira_telem_err_str(kira_telem_err_t err);

void kira_telem_csv_opts_default(kira_telem_csv_opts_t *opts);
void kira_telem_jsonl_opts_default(kira_telem_jsonl_opts_t *opts);

/* --------------------------------------------------------------------------
 * Ring Buffer Lifecycle & Recording
 * -------------------------------------------------------------------------- */

/* Initialize ring buffer using caller-owned storage (zero heap allocation). */
kira_telem_err_t kira_telem_ring_init(kira_telem_ring_t *ring,
                                      kira_telem_frame_t *storage,
                                      size_t capacity);

/* Allocate and initialize a heap-backed ring buffer. */
kira_telem_err_t kira_telem_ring_create(kira_telem_ring_t *ring,
                                        size_t capacity);

/* Release resources owned by the ring buffer and zero the struct. */
void kira_telem_ring_destroy(kira_telem_ring_t *ring);

/* Reset stored frames while keeping capacity and backing storage intact. */
kira_telem_err_t kira_telem_ring_clear(kira_telem_ring_t *ring);

/* Validate and append a telemetry frame, overwriting oldest if full. */
kira_telem_err_t kira_telem_ring_push(kira_telem_ring_t *ring,
                                      const kira_telem_frame_t *frame);

/* Convenience helper to construct and push a frame by fields. */
kira_telem_err_t kira_telem_ring_record(kira_telem_ring_t *ring,
                                        uint64_t timestamp_ms,
                                        double cpu_pct,
                                        uint64_t ram_used_mb,
                                        double gpu_temp_c,
                                        double fps,
                                        uint32_t power_mw,
                                        const char *tag);

/* Accessors (safe to call with NULL ring; return 0). */
size_t   kira_telem_ring_count(const kira_telem_ring_t *ring);
size_t   kira_telem_ring_capacity(const kira_telem_ring_t *ring);
uint64_t kira_telem_ring_total(const kira_telem_ring_t *ring);
uint64_t kira_telem_ring_dropped(const kira_telem_ring_t *ring);

/* Read frame at logical chronological index (0 = oldest, count-1 = newest). */
kira_telem_err_t kira_telem_ring_get(const kira_telem_ring_t *ring,
                                     size_t index,
                                     kira_telem_frame_t *out_frame);

/* Read the most recently recorded frame. */
kira_telem_err_t kira_telem_ring_latest(const kira_telem_ring_t *ring,
                                        kira_telem_frame_t *out_frame);

/* Compute summary statistics across all frames currently in the ring. */
kira_telem_err_t kira_telem_ring_stats(const kira_telem_ring_t *ring,
                                       kira_telem_stats_t *out_stats);

/* Copy frames matching [start_ts_ms, end_ts_ms] (0 = unbounded) in chronological order. */
kira_telem_err_t kira_telem_ring_query_range(const kira_telem_ring_t *ring,
                                             uint64_t start_ts_ms,
                                             uint64_t end_ts_ms,
                                             kira_telem_frame_t *out_frames,
                                             size_t max_frames,
                                             size_t *out_count);

/* --------------------------------------------------------------------------
 * Escaping & Single-Frame Formatting
 * -------------------------------------------------------------------------- */

/*
 * Escape a field according to RFC 4180.
 * If dst is NULL or dst_size == 0, computes required length (excluding NUL)
 * into *out_len and returns KIRA_TELEM_ERR_BUFFER_TOO_SMALL (or OK if empty
 * and dst != NULL && dst_size >= 1).
 */
kira_telem_err_t kira_telem_csv_escape_field(const char *src,
                                             char *dst,
                                             size_t dst_size,
                                             size_t *out_len);

/*
 * Escape a string for JSON (RFC 8259) without surrounding double quotes.
 * Supports two-pass size query with dst == NULL, dst_size == 0.
 */
kira_telem_err_t kira_telem_json_escape_string(const char *src,
                                               char *dst,
                                               size_t dst_size,
                                               size_t *out_len);

/* Format a single frame as an RFC 4180 CSV row (including line ending). */
kira_telem_err_t kira_telem_format_frame_csv(const kira_telem_frame_t *frame,
                                             bool use_crlf,
                                             bool include_tag,
                                             char *buf,
                                             size_t buf_size,
                                             size_t *out_len);

/* Format a single frame as a single JSONL line (terminated with '\n'). */
kira_telem_err_t kira_telem_format_frame_jsonl(const kira_telem_frame_t *frame,
                                               bool include_tag,
                                               bool omit_empty_tag,
                                               char *buf,
                                               size_t buf_size,
                                               size_t *out_len);

/* --------------------------------------------------------------------------
 * Ring Export: Strings & Files
 * -------------------------------------------------------------------------- */

/*
 * Export ring frames as RFC 4180 CSV into caller-provided buffer.
 * Pass opts == NULL for defaults.
 * If buf is NULL or buf_size is insufficient, *out_len (if non-NULL) is set
 * to the exact required byte length (excluding NUL terminator) and
 * KIRA_TELEM_ERR_BUFFER_TOO_SMALL is returned.
 */
kira_telem_err_t kira_telem_export_csv_string(const kira_telem_ring_t *ring,
                                              const kira_telem_csv_opts_t *opts,
                                              char *buf,
                                              size_t buf_size,
                                              size_t *out_len);

/* Export ring frames as RFC 4180 CSV to a file path. */
kira_telem_err_t kira_telem_export_csv_file(const kira_telem_ring_t *ring,
                                            const kira_telem_csv_opts_t *opts,
                                            const char *filepath);

/*
 * Export ring frames as JSONL (one JSON object per line, '\n'-terminated)
 * into caller-provided buffer. Supports two-pass size query via buf == NULL.
 */
kira_telem_err_t kira_telem_export_jsonl_string(const kira_telem_ring_t *ring,
                                                const kira_telem_jsonl_opts_t *opts,
                                                char *buf,
                                                size_t buf_size,
                                                size_t *out_len);

/* Export ring frames as JSONL to a file path. */
kira_telem_err_t kira_telem_export_jsonl_file(const kira_telem_ring_t *ring,
                                              const kira_telem_jsonl_opts_t *opts,
                                              const char *filepath);

/* --------------------------------------------------------------------------
 * Rotating 0600 JSONL Audit Ring
 * -------------------------------------------------------------------------- */

/*
 * Append a newline-terminated JSON line to an audit JSONL file opened with
 * O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC (mode 0600).
 * Rotates path -> "<path>.1" when file size exceeds max_bytes (capped
 * 2-file rotating 0600 ring).
 * Returns KIRA_TELEM_OK (0) on success or a negative kira_telem_err_t code.
 */
int kira_telem_audit_append_jsonl(const char *path,
                                  size_t max_bytes,
                                  const char *json_line);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TELEMETRY_H */
