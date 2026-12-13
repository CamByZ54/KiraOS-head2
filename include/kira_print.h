#ifndef KIRA_PRINT_H
#define KIRA_PRINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * KiraOS v1.2.0 IPP Print Job Queue & Spooler Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Provides:
 *   - Printer registry (name, IPP/IPPS URI, DPI, duplex, color, online/paused)
 *   - Priority-ordered FIFO job queue (RFC 8011 priority 1..100)
 *   - Strict job state machine:
 *       PENDING -> PRINTING -> COMPLETED | CANCELED | ERROR
 *       PENDING -> CANCELED
 *       ERROR   -> PENDING (explicit retry)
 *   - Printer pause/resume, online/offline control, job cancellation,
 *     page-progress tracking, finished-job purging, and aggregate stats
 *   - Lightweight RFC 8010 big-endian IPP binary header encode/decode helpers
 */

#define KIRA_PRINT_MAX_PRINTERS     32U
#define KIRA_PRINT_MAX_JOBS         128U
#define KIRA_PRINT_NAME_MAX         64U
#define KIRA_PRINT_URI_MAX          256U
#define KIRA_PRINT_TITLE_MAX        128U
#define KIRA_PRINT_USER_MAX         64U
#define KIRA_PRINT_MIME_MAX         64U
#define KIRA_PRINT_ERRMSG_MAX       128U

#define KIRA_PRINT_DPI_MIN          72U
#define KIRA_PRINT_DPI_MAX          9600U
#define KIRA_PRINT_PRIO_MIN         1U
#define KIRA_PRINT_PRIO_DEFAULT     50U
#define KIRA_PRINT_PRIO_MAX         100U
#define KIRA_PRINT_IPP_HEADER_SIZE  8U

/* Status / error codes */
#define KIRA_PRINT_OK                0
#define KIRA_PRINT_ERR_ARGS         -1
#define KIRA_PRINT_ERR_FULL         -2
#define KIRA_PRINT_ERR_NOT_FOUND    -3
#define KIRA_PRINT_ERR_DUPLICATE    -4
#define KIRA_PRINT_ERR_STATE        -5
#define KIRA_PRINT_ERR_CAPABILITY   -6
#define KIRA_PRINT_ERR_URI          -7
#define KIRA_PRINT_ERR_EMPTY        -8

/* Printer operational state */
typedef enum {
    KIRA_PRINTER_ONLINE  = 0,
    KIRA_PRINTER_PAUSED  = 1,
    KIRA_PRINTER_OFFLINE = 2
} kira_printer_state_t;

/* Print job lifecycle state */
typedef enum {
    KIRA_JOB_PENDING   = 0,
    KIRA_JOB_PRINTING  = 1,
    KIRA_JOB_COMPLETED = 2,
    KIRA_JOB_CANCELED  = 3,
    KIRA_JOB_ERROR     = 4
} kira_job_state_t;

/* Duplex printing mode */
typedef enum {
    KIRA_DUPLEX_NONE       = 0,
    KIRA_DUPLEX_LONG_EDGE  = 1,
    KIRA_DUPLEX_SHORT_EDGE = 2
} kira_duplex_mode_t;

/* Standard RFC 8011 IPP operation IDs */
typedef enum {
    KIRA_IPP_OP_PRINT_JOB              = 0x0002,
    KIRA_IPP_OP_CANCEL_JOB             = 0x0008,
    KIRA_IPP_OP_GET_JOB_ATTRIBUTES     = 0x0009,
    KIRA_IPP_OP_GET_JOBS               = 0x000A,
    KIRA_IPP_OP_GET_PRINTER_ATTRIBUTES = 0x000B,
    KIRA_IPP_OP_PAUSE_PRINTER          = 0x0010,
    KIRA_IPP_OP_RESUME_PRINTER         = 0x0011
} kira_ipp_op_t;

/* Printer registration specification */
typedef struct {
    const char *name;
    const char *uri;
    uint32_t    dpi;
    bool        duplex_supported;
    bool        color_supported;
    bool        online;
    bool        paused;
} kira_printer_spec_t;

/* Registered printer record */
typedef struct {
    uint32_t             id;
    bool                 in_use;
    char                 name[KIRA_PRINT_NAME_MAX];
    char                 uri[KIRA_PRINT_URI_MAX];
    uint32_t             dpi;
    bool                 duplex_supported;
    bool                 color_supported;
    kira_printer_state_t state;
    uint32_t             active_job_id;
    uint64_t             completed_jobs;
    uint64_t             failed_jobs;
    uint64_t             canceled_jobs;
    uint64_t             total_pages_printed;
} kira_printer_t;

/* Job submission request */
typedef struct {
    uint32_t           printer_id;   /* 0 = use spooler default printer */
    const char        *title;
    const char        *owner;        /* optional; defaults to "anonymous" */
    const char        *mime_type;    /* optional; defaults to "application/pdf" */
    uint8_t            priority;     /* 0 = default (50), else 1..100 */
    uint32_t           copies;       /* >= 1 */
    uint32_t           total_pages;  /* >= 1 (per copy) */
    bool               use_color;
    kira_duplex_mode_t duplex;
    uint32_t           dpi;          /* 0 = inherit printer max DPI */
    uint64_t           payload_bytes;
} kira_job_submit_t;

/* Print job record */
typedef struct {
    uint32_t           id;
    uint32_t           printer_id;
    bool               in_use;
    kira_job_state_t   state;
    uint8_t            priority;
    uint32_t           copies;
    uint32_t           total_pages;
    uint64_t           pages_printed;
    bool               use_color;
    kira_duplex_mode_t duplex;
    uint32_t           dpi;
    uint64_t           payload_bytes;
    uint64_t           submit_seq;
    time_t             created_at;
    time_t             started_at;
    time_t             finished_at;
    char               title[KIRA_PRINT_TITLE_MAX];
    char               owner[KIRA_PRINT_USER_MAX];
    char               mime_type[KIRA_PRINT_MIME_MAX];
    char               error_message[KIRA_PRINT_ERRMSG_MAX];
} kira_print_job_t;

/* Optional notification callback invoked on job state transitions */
typedef void (*kira_print_event_cb_t)(const kira_print_job_t *job,
                                      kira_job_state_t old_state,
                                      kira_job_state_t new_state,
                                      void *user_data);

/* Aggregate spooler statistics */
typedef struct {
    size_t   printer_count;
    size_t   online_printers;
    size_t   paused_printers;
    size_t   offline_printers;
    size_t   total_jobs;
    size_t   pending_jobs;
    size_t   printing_jobs;
    size_t   completed_jobs;
    size_t   canceled_jobs;
    size_t   error_jobs;
    uint64_t total_pages_printed;
} kira_print_stats_t;

/* Self-contained IPP print spooler instance */
typedef struct {
    kira_printer_t        printers[KIRA_PRINT_MAX_PRINTERS];
    kira_print_job_t      jobs[KIRA_PRINT_MAX_JOBS];
    uint32_t              next_printer_id;
    uint32_t              next_job_id;
    uint64_t              next_submit_seq;
    uint32_t              default_printer_id;
    kira_print_event_cb_t event_cb;
    void                 *event_user_data;
} kira_print_spooler_t;

/* Lifecycle & callback registration */
int  kira_print_init(kira_print_spooler_t *spooler);
void kira_print_set_event_callback(kira_print_spooler_t *spooler,
                                   kira_print_event_cb_t cb,
                                   void *user_data);

/* Validation & stringification helpers */
bool        kira_print_uri_valid(const char *uri);
const char *kira_printer_state_str(kira_printer_state_t state);
const char *kira_job_state_str(kira_job_state_t state);
const char *kira_duplex_mode_str(kira_duplex_mode_t mode);

/* Printer registry management */
int kira_print_register_printer(kira_print_spooler_t *spooler,
                                const kira_printer_spec_t *spec,
                                uint32_t *out_printer_id);
int kira_print_unregister_printer(kira_print_spooler_t *spooler,
                                  uint32_t printer_id);
const kira_printer_t *kira_print_get_printer(const kira_print_spooler_t *spooler,
                                             uint32_t printer_id);
const kira_printer_t *kira_print_find_printer_by_name(const kira_print_spooler_t *spooler,
                                                      const char *name);
int      kira_print_set_default_printer(kira_print_spooler_t *spooler,
                                        uint32_t printer_id);
uint32_t kira_print_get_default_printer(const kira_print_spooler_t *spooler);
int      kira_print_pause_printer(kira_print_spooler_t *spooler,
                                  uint32_t printer_id);
int      kira_print_resume_printer(kira_print_spooler_t *spooler,
                                   uint32_t printer_id);
int      kira_print_set_printer_online(kira_print_spooler_t *spooler,
                                       uint32_t printer_id,
                                       bool online);
size_t   kira_print_list_printers(const kira_print_spooler_t *spooler,
                                  uint32_t *out_ids,
                                  size_t max_ids);

/* Job submission, priority queue, state transitions & cancellation */
int kira_print_submit_job(kira_print_spooler_t *spooler,
                          const kira_job_submit_t *req,
                          time_t now,
                          uint32_t *out_job_id);
const kira_print_job_t *kira_print_get_job(const kira_print_spooler_t *spooler,
                                           uint32_t job_id);
int kira_print_set_job_priority(kira_print_spooler_t *spooler,
                                uint32_t job_id,
                                uint8_t priority);
int kira_print_dispatch_next(kira_print_spooler_t *spooler,
                             uint32_t printer_id,
                             time_t now,
                             uint32_t *out_job_id);
int kira_print_advance_job(kira_print_spooler_t *spooler,
                           uint32_t job_id,
                           uint32_t pages_delta,
                           time_t now);
int kira_print_complete_job(kira_print_spooler_t *spooler,
                            uint32_t job_id,
                            time_t now);
int kira_print_fail_job(kira_print_spooler_t *spooler,
                        uint32_t job_id,
                        const char *reason,
                        time_t now);
int kira_print_cancel_job(kira_print_spooler_t *spooler,
                          uint32_t job_id,
                          time_t now);
int kira_print_retry_job(kira_print_spooler_t *spooler,
                         uint32_t job_id);
size_t kira_print_purge_finished(kira_print_spooler_t *spooler,
                                 uint32_t printer_id);
size_t kira_print_list_jobs(const kira_print_spooler_t *spooler,
                            uint32_t printer_id,
                            int state_filter,
                            uint32_t *out_ids,
                            size_t max_ids);
int kira_print_get_stats(const kira_print_spooler_t *spooler,
                         kira_print_stats_t *out_stats);

/* RFC 8010 big-endian IPP binary header framing */
int kira_print_encode_ipp_header(uint8_t major_ver,
                                 uint8_t minor_ver,
                                 uint16_t op_or_status,
                                 uint32_t request_id,
                                 uint8_t *out_buf,
                                 size_t buf_len);
int kira_print_decode_ipp_header(const uint8_t *buf,
                                 size_t buf_len,
                                 uint8_t *major_ver,
                                 uint8_t *minor_ver,
                                 uint16_t *op_or_status,
                                 uint32_t *request_id);

#endif /* KIRA_PRINT_H */
