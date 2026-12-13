#ifndef KIRA_CRASH_H
#define KIRA_CRASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * KiraOS v0.1.0-alpha Crash Report & Stack Trace Diagnostics Collector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Provides:
 *   - Stack frame capture via <execinfo.h> backtrace() with symbol resolution
 *   - POSIX crash signal mapping (SIGSEGV, SIGABRT, SIGFPE, SIGBUS, SIGILL, etc.)
 *     to canonical names, human-readable descriptions, and round-trip lookup
 *   - Process and system metadata collection (PID, PPID, UID, kernel release,
 *     machine architecture, UTC ISO-8601 timestamp, component name, fault address)
 *   - Structured crash report serialization and deserialization
 *   - Atomic on-disk crash report persistence (O_CREAT|O_EXCL temp file + fsync
 *     + atomic rename + parent directory fsync)
 *   - Async-signal-safe POSIX crash signal handler registration & teardown
 */

#define KIRA_CRASH_OS_VERSION      "KiraOS v0.1.0-alpha"
#define KIRA_CRASH_REPORT_FORMAT   1U

#define KIRA_CRASH_MAX_FRAMES      64U
#define KIRA_CRASH_SYMBOL_MAX      256U
#define KIRA_CRASH_STR_MAX         128U
#define KIRA_CRASH_TIMESTAMP_MAX   32U
#define KIRA_CRASH_PATH_MAX        512U
#define KIRA_CRASH_REPORT_BUF_MAX  32768U

/* Status / error codes */
#define KIRA_CRASH_OK               0
#define KIRA_CRASH_ERR_ARGS        -1
#define KIRA_CRASH_ERR_BUF_SMALL   -2
#define KIRA_CRASH_ERR_IO          -3
#define KIRA_CRASH_ERR_PARSE       -4
#define KIRA_CRASH_ERR_SIGNAL      -5
#define KIRA_CRASH_ERR_UNSUPPORTED -6

/* Captured stack frame entry */
typedef struct {
    uintptr_t address;
    char      symbol[KIRA_CRASH_SYMBOL_MAX];
} kira_crash_frame_t;

/* Complete structured crash report */
typedef struct {
    uint32_t           format_version;
    char               os_version[KIRA_CRASH_STR_MAX];
    char               component[KIRA_CRASH_STR_MAX];
    char               reason[KIRA_CRASH_STR_MAX];

    int                signal_num;
    char               signal_name[32];
    char               signal_desc[KIRA_CRASH_STR_MAX];
    uintptr_t          fault_addr;

    int32_t            pid;
    int32_t            ppid;
    uint32_t           uid;

    char               sysname[KIRA_CRASH_STR_MAX];
    char               kernel_release[KIRA_CRASH_STR_MAX];
    char               machine[KIRA_CRASH_STR_MAX];

    int64_t            timestamp_epoch;
    char               timestamp_utc[KIRA_CRASH_TIMESTAMP_MAX];

    size_t             frame_count;
    kira_crash_frame_t frames[KIRA_CRASH_MAX_FRAMES];
} kira_crash_report_t;

/* Configuration for automatic POSIX crash signal handler installation */
typedef struct {
    char   output_dir[KIRA_CRASH_PATH_MAX];
    char   component[KIRA_CRASH_STR_MAX];
    size_t skip_frames;
} kira_crash_config_t;

/*
 * Signal mapping utilities.
 */
const char *kira_crash_signal_name(int sig);
const char *kira_crash_signal_desc(int sig);
bool        kira_crash_signal_is_fatal(int sig);
int         kira_crash_signal_from_name(const char *name);

/*
 * Timestamp formatting (UTC ISO-8601: YYYY-MM-DDTHH:MM:SSZ).
 */
int kira_crash_format_utc(int64_t epoch_sec, char *out_buf, size_t out_size);

/*
 * Stack trace capture via <execinfo.h> backtrace().
 * Captures up to max_frames frames after skipping skip_frames inner frames.
 * Writes the number of captured frames to *out_count.
 */
int kira_crash_capture_stack(kira_crash_frame_t *out_frames,
                             size_t max_frames,
                             size_t skip_frames,
                             size_t *out_count);

/*
 * Collect a full crash report for the current process, populating PID, PPID,
 * UID, kernel release, machine architecture, UTC timestamp, signal metadata,
 * and live stack frames.
 * component and reason are optional (may be NULL).
 */
int kira_crash_collect(kira_crash_report_t *out_report,
                       int sig,
                       uintptr_t fault_addr,
                       const char *component,
                       const char *reason,
                       size_t skip_frames);

/*
 * Serialize a crash report into a structured plain-text representation.
 * If out_written is non-NULL, stores the number of bytes written (excluding NUL).
 */
int kira_crash_format_report(const kira_crash_report_t *report,
                             char *out_buf,
                             size_t out_size,
                             size_t *out_written);

/*
 * Parse a structured crash report buffer back into a kira_crash_report_t.
 */
int kira_crash_parse_report(const char *text,
                            size_t text_len,
                            kira_crash_report_t *out_report);

/*
 * Atomically write a crash report to dest_path using a sibling temp file,
 * fsync(), and atomic rename(). Cleans up the temp file on any failure.
 */
int kira_crash_write_report_atomic(const kira_crash_report_t *report,
                                   const char *dest_path);

/*
 * Atomically write a crash report into dir_path with an auto-generated
 * filename (kira-crash-<epoch>-pid<pid>-<signal>.log).
 * If out_path is non-NULL, writes the final file path into out_path.
 */
int kira_crash_write_report_dir(const kira_crash_report_t *report,
                                const char *dir_path,
                                char *out_path,
                                size_t out_path_size);

/*
 * Read and parse a crash report from disk.
 */
int kira_crash_read_report_fd(int fd,
                              kira_crash_report_t *out_report);
int kira_crash_read_report_file(const char *path,
                                kira_crash_report_t *out_report);

/*
 * Install / uninstall async-signal-safe POSIX crash handlers for
 * SIGSEGV, SIGABRT, SIGFPE, SIGBUS, and SIGILL.
 */
int  kira_crash_install_handlers(const kira_crash_config_t *config);
int  kira_crash_uninstall_handlers(void);
bool kira_crash_handlers_installed(void);

/*
 * Secret-safe environment line redaction.
 * Inspects a "KEY=VALUE" line and replaces VALUE with "[REDACTED]" whenever
 * KEY (case-insensitive) contains TOKEN, SECRET, KEY, PASS, AUTH, or COOKIE.
 * Benign keys (e.g. PATH, HOME, TERM) are copied intact.
 */
int kira_crash_redact_env_line(const char *env_line,
                               char *out,
                               size_t out_cap);

/*
 * KiraFlightRec (RFC-W23-T1 N18) — 256 KiB Typed-ID Lock-Free Crash Ring.
 * STRICT GUARDRAIL: allowlisted typed numeric IDs ONLY — zero raw strings.
 */
#define KIRA_FREC_SLOTS 8192U

typedef struct {
    uint32_t seq;
    uint16_t event_id;
    uint16_t subsys_id;
    uint64_t ts_ns;
    uint64_t arg0;
    uint64_t arg1;
} kira_frec_slot_t;

typedef struct {
    uint32_t         write_idx;
    uint32_t         dropped;
    kira_frec_slot_t slots[KIRA_FREC_SLOTS];
} kira_frec_ring_t;

/*
 * Initialize a KiraFlightRec ring to all-zero empty state.
 */
void kira_frec_init(kira_frec_ring_t *r);

/*
 * Emit a typed numeric event into the lock-free power-of-two ring.
 * Rejects event_id == 0 or subsys_id == 0 with KIRA_CRASH_ERR_ARGS.
 * Writes a monotonically increasing sequence number and wraps cleanly.
 */
int kira_frec_emit(kira_frec_ring_t *r,
                   uint16_t event_id,
                   uint16_t subsys_id,
                   uint64_t ts_ns,
                   uint64_t arg0,
                   uint64_t arg1);

/*
 * Volatile byte-wise wipe of the entire ring for pmsg0 post-read hygiene.
 */
void kira_frec_wipe(kira_frec_ring_t *r);

#endif /* KIRA_CRASH_H */
