#include "kira_print.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

typedef struct {
    uint32_t         job_id;
    kira_job_state_t old_state;
    kira_job_state_t new_state;
} transition_record_t;

typedef struct {
    transition_record_t records[32];
    size_t              count;
} transition_log_t;

static void on_job_transition(const kira_print_job_t *job,
                              kira_job_state_t old_state,
                              kira_job_state_t new_state,
                              void *user_data) {
    transition_log_t *log = (transition_log_t *)user_data;
    if (!log || log->count >= 32U) {
        return;
    }
    log->records[log->count].job_id    = job->id;
    log->records[log->count].old_state = old_state;
    log->records[log->count].new_state = new_state;
    log->count++;
}

static void test_uri_and_strings(void) {
    CHECK(kira_print_uri_valid("ipp://192.168.1.50:631/ipp/print"),
          "valid ipp URI");
    CHECK(kira_print_uri_valid("ipps://printer.kiraos.local/ipp/print"),
          "valid ipps URI");
    CHECK(!kira_print_uri_valid("http://192.168.1.50:631/ipp/print"),
          "reject http scheme");
    CHECK(!kira_print_uri_valid("ipp://"), "reject empty host");
    CHECK(!kira_print_uri_valid("ipp:///ipp/print"), "reject leading slash host");
    CHECK(!kira_print_uri_valid("ipp://bad host/print"), "reject whitespace in URI");
    CHECK(!kira_print_uri_valid(NULL), "reject NULL URI");

    CHECK(strcmp(kira_printer_state_str(KIRA_PRINTER_ONLINE), "ONLINE") == 0,
          "ONLINE string");
    CHECK(strcmp(kira_printer_state_str(KIRA_PRINTER_PAUSED), "PAUSED") == 0,
          "PAUSED string");
    CHECK(strcmp(kira_printer_state_str(KIRA_PRINTER_OFFLINE), "OFFLINE") == 0,
          "OFFLINE string");
    CHECK(strcmp(kira_job_state_str(KIRA_JOB_PENDING), "PENDING") == 0,
          "PENDING string");
    CHECK(strcmp(kira_job_state_str(KIRA_JOB_PRINTING), "PRINTING") == 0,
          "PRINTING string");
    CHECK(strcmp(kira_job_state_str(KIRA_JOB_COMPLETED), "COMPLETED") == 0,
          "COMPLETED string");
    CHECK(strcmp(kira_job_state_str(KIRA_JOB_CANCELED), "CANCELED") == 0,
          "CANCELED string");
    CHECK(strcmp(kira_job_state_str(KIRA_JOB_ERROR), "ERROR") == 0,
          "ERROR string");
    CHECK(strcmp(kira_duplex_mode_str(KIRA_DUPLEX_LONG_EDGE),
                 "two-sided-long-edge") == 0,
          "duplex long edge string");
}

static void test_printer_registry_and_states(void) {
    kira_print_spooler_t spooler;
    CHECK(kira_print_init(&spooler) == KIRA_PRINT_OK, "spooler init");

    kira_printer_spec_t laser = {
        .name             = "Office-LaserJet-Pro",
        .uri              = "ipps://laser.office.local:631/ipp/print",
        .dpi              = 1200U,
        .duplex_supported = true,
        .color_supported  = true,
        .online           = true,
        .paused           = false
    };
    uint32_t laser_id = 0U;
    CHECK(kira_print_register_printer(&spooler, &laser, &laser_id) == KIRA_PRINT_OK,
          "register color duplex laser printer");
    CHECK(laser_id == 1U, "first printer ID is 1");
    CHECK(kira_print_get_default_printer(&spooler) == laser_id,
          "first printer becomes default");

    /* Duplicate name rejected */
    CHECK(kira_print_register_printer(&spooler, &laser, NULL) ==
              KIRA_PRINT_ERR_DUPLICATE,
          "duplicate printer name rejected");

    /* Invalid DPI and URI rejected */
    kira_printer_spec_t bad_dpi = laser;
    bad_dpi.name = "Bad-DPI";
    bad_dpi.dpi  = 10U;
    CHECK(kira_print_register_printer(&spooler, &bad_dpi, NULL) == KIRA_PRINT_ERR_ARGS,
          "out-of-range DPI rejected");

    kira_printer_spec_t bad_uri = laser;
    bad_uri.name = "Bad-URI";
    bad_uri.uri  = "ftp://printer.local/queue";
    CHECK(kira_print_register_printer(&spooler, &bad_uri, NULL) == KIRA_PRINT_ERR_URI,
          "invalid URI rejected");

    /* Register mono simplex paused printer */
    kira_printer_spec_t mono = {
        .name             = "Receipt-Thermal",
        .uri              = "ipp://10.0.0.42:631/ipp/print",
        .dpi              = 300U,
        .duplex_supported = false,
        .color_supported  = false,
        .online           = true,
        .paused           = true
    };
    uint32_t mono_id = 0U;
    CHECK(kira_print_register_printer(&spooler, &mono, &mono_id) == KIRA_PRINT_OK,
          "register paused mono printer");

    const kira_printer_t *p_mono = kira_print_find_printer_by_name(&spooler,
                                                                   "Receipt-Thermal");
    CHECK(p_mono != NULL && p_mono->id == mono_id, "find printer by name");
    CHECK(p_mono->state == KIRA_PRINTER_PAUSED, "initial paused state preserved");
    CHECK(p_mono->dpi == 300U && !p_mono->color_supported && !p_mono->duplex_supported,
          "printer capabilities stored accurately");

    /* Pause / resume / offline transitions */
    CHECK(kira_print_resume_printer(&spooler, mono_id) == KIRA_PRINT_OK,
          "resume paused printer");
    CHECK(kira_print_get_printer(&spooler, mono_id)->state == KIRA_PRINTER_ONLINE,
          "printer now ONLINE");

    CHECK(kira_print_set_printer_online(&spooler, mono_id, false) == KIRA_PRINT_OK,
          "take printer offline");
    CHECK(kira_print_get_printer(&spooler, mono_id)->state == KIRA_PRINTER_OFFLINE,
          "printer now OFFLINE");
    CHECK(kira_print_pause_printer(&spooler, mono_id) == KIRA_PRINT_ERR_STATE,
          "cannot pause offline printer");
    CHECK(kira_print_resume_printer(&spooler, mono_id) == KIRA_PRINT_ERR_STATE,
          "cannot resume offline printer");

    CHECK(kira_print_set_printer_online(&spooler, mono_id, true) == KIRA_PRINT_OK,
          "bring printer back online");
    CHECK(kira_print_get_printer(&spooler, mono_id)->state == KIRA_PRINTER_ONLINE,
          "printer back ONLINE");

    /* Default printer reassignment and listing */
    CHECK(kira_print_set_default_printer(&spooler, mono_id) == KIRA_PRINT_OK,
          "set default printer");
    CHECK(kira_print_get_default_printer(&spooler) == mono_id,
          "default printer updated");

    uint32_t ids[8];
    CHECK(kira_print_list_printers(&spooler, ids, 8U) == 2U, "list 2 printers");
    CHECK(kira_print_unregister_printer(&spooler, mono_id) == KIRA_PRINT_OK,
          "unregister idle printer");
    CHECK(kira_print_get_default_printer(&spooler) == laser_id,
          "default falls back to remaining printer");
}

static void test_priority_queue_and_lifecycle(void) {
    kira_print_spooler_t spooler;
    transition_log_t log;
    memset(&log, 0, sizeof(log));

    CHECK(kira_print_init(&spooler) == KIRA_PRINT_OK, "init spooler");
    kira_print_set_event_callback(&spooler, on_job_transition, &log);

    kira_printer_spec_t spec = {
        .name             = "Studio-Color",
        .uri              = "ipps://studio.local:631/ipp/print",
        .dpi              = 600U,
        .duplex_supported = true,
        .color_supported  = true,
        .online           = true,
        .paused           = false
    };
    uint32_t pid = 0U;
    CHECK(kira_print_register_printer(&spooler, &spec, &pid) == KIRA_PRINT_OK,
          "register studio printer");

    /* Submit 4 jobs with mixed priorities and FIFO tie-breakers */
    kira_job_submit_t j1 = {
        .printer_id = 0U, /* default */
        .title = "Low-Priority Draft",
        .owner = "alice",
        .mime_type = "application/pdf",
        .priority = 20U,
        .copies = 1U,
        .total_pages = 3U,
        .use_color = false,
        .duplex = KIRA_DUPLEX_NONE,
        .dpi = 300U,
        .payload_bytes = 4096U
    };
    kira_job_submit_t j2 = {
        .printer_id = pid,
        .title = "Urgent Contract A",
        .owner = "bob",
        .mime_type = "application/pdf",
        .priority = 90U,
        .copies = 2U,
        .total_pages = 2U, /* 4 total pages across 2 copies */
        .use_color = true,
        .duplex = KIRA_DUPLEX_LONG_EDGE,
        .dpi = 600U,
        .payload_bytes = 16384U
    };
    kira_job_submit_t j3 = {
        .printer_id = pid,
        .title = "Urgent Contract B",
        .owner = "carol",
        .mime_type = "image/pwg-raster",
        .priority = 90U, /* ties j2; must dispatch after j2 (FIFO) */
        .copies = 1U,
        .total_pages = 5U,
        .use_color = true,
        .duplex = KIRA_DUPLEX_SHORT_EDGE,
        .dpi = 0U, /* inherits 600 DPI */
        .payload_bytes = 8192U
    };
    kira_job_submit_t j4 = {
        .printer_id = pid,
        .title = "Default Priority Report",
        .owner = NULL,
        .mime_type = NULL,
        .priority = 0U, /* defaults to 50 */
        .copies = 1U,
        .total_pages = 2U,
        .use_color = false,
        .duplex = KIRA_DUPLEX_NONE,
        .dpi = 600U,
        .payload_bytes = 2048U
    };

    uint32_t id1 = 0U, id2 = 0U, id3 = 0U, id4 = 0U;
    CHECK(kira_print_submit_job(&spooler, &j1, 1000, &id1) == KIRA_PRINT_OK, "submit j1");
    CHECK(kira_print_submit_job(&spooler, &j2, 1001, &id2) == KIRA_PRINT_OK, "submit j2");
    CHECK(kira_print_submit_job(&spooler, &j3, 1002, &id3) == KIRA_PRINT_OK, "submit j3");
    CHECK(kira_print_submit_job(&spooler, &j4, 1003, &id4) == KIRA_PRINT_OK, "submit j4");

    /* Check defaults filled on j4 */
    const kira_print_job_t *job4 = kira_print_get_job(&spooler, id4);
    CHECK(job4 != NULL && job4->priority == KIRA_PRINT_PRIO_DEFAULT,
          "default priority 50 applied");
    CHECK(strcmp(job4->owner, "anonymous") == 0 &&
          strcmp(job4->mime_type, "application/pdf") == 0,
          "default owner and mime applied");

    /* Verify queue order: id2 (90, seq 2), id3 (90, seq 3), id4 (50), id1 (20) */
    uint32_t ordered[8];
    size_t n = kira_print_list_jobs(&spooler, pid, KIRA_JOB_PENDING, ordered, 8U);
    CHECK(n == 4U, "4 pending jobs");
    CHECK(ordered[0] == id2 && ordered[1] == id3 &&
          ordered[2] == id4 && ordered[3] == id1,
          "priority + FIFO ordering verified");

    /* Reprioritize j1 to 95 so it jumps to the front */
    CHECK(kira_print_set_job_priority(&spooler, id1, 95U) == KIRA_PRINT_OK,
          "raise j1 priority to 95");
    n = kira_print_list_jobs(&spooler, pid, KIRA_JOB_PENDING, ordered, 8U);
    CHECK(n == 4U && ordered[0] == id1, "j1 moved to head of queue");

    /* Dispatch #1 -> id1 (PENDING -> PRINTING) */
    uint32_t dispatched = 0U;
    CHECK(kira_print_dispatch_next(&spooler, pid, 1010, &dispatched) == KIRA_PRINT_OK,
          "dispatch highest priority job");
    CHECK(dispatched == id1, "id1 dispatched first");
    CHECK(kira_print_get_job(&spooler, id1)->state == KIRA_JOB_PRINTING,
          "id1 state is PRINTING");

    /* Cannot dispatch second job while printer is busy */
    CHECK(kira_print_dispatch_next(&spooler, pid, 1011, NULL) == KIRA_PRINT_ERR_STATE,
          "busy printer refuses concurrent dispatch");

    /* Cannot change priority of PRINTING job */
    CHECK(kira_print_set_job_priority(&spooler, id1, 10U) == KIRA_PRINT_ERR_STATE,
          "cannot reprioritize active PRINTING job");

    /* Pause printer mid-job: page progress blocked until resumed */
    CHECK(kira_print_pause_printer(&spooler, pid) == KIRA_PRINT_OK,
          "pause printer during PRINTING");
    CHECK(kira_print_advance_job(&spooler, id1, 1U, 1012) == KIRA_PRINT_ERR_STATE,
          "advance blocked while printer paused");
    CHECK(kira_print_resume_printer(&spooler, pid) == KIRA_PRINT_OK,
          "resume printer");

    /* Advance 2 pages, then 1 page -> auto-completes id1 (3 pages) */
    CHECK(kira_print_advance_job(&spooler, id1, 2U, 1015) == KIRA_PRINT_OK,
          "advance 2 pages");
    CHECK(kira_print_get_job(&spooler, id1)->state == KIRA_JOB_PRINTING &&
          kira_print_get_job(&spooler, id1)->pages_printed == 2U,
          "id1 still PRINTING at 2/3 pages");
    CHECK(kira_print_advance_job(&spooler, id1, 1U, 1020) == KIRA_PRINT_OK,
          "advance final page");
    CHECK(kira_print_get_job(&spooler, id1)->state == KIRA_JOB_COMPLETED &&
          kira_print_get_job(&spooler, id1)->finished_at == 1020,
          "id1 transitioned PRINTING -> COMPLETED");

    /* Terminal COMPLETED job cannot be canceled */
    CHECK(kira_print_cancel_job(&spooler, id1, 1021) == KIRA_PRINT_ERR_STATE,
          "cannot cancel COMPLETED job");

    /* Dispatch #2 -> id2, complete directly */
    CHECK(kira_print_dispatch_next(&spooler, pid, 1030, &dispatched) == KIRA_PRINT_OK &&
          dispatched == id2,
          "id2 dispatched next");
    CHECK(kira_print_complete_job(&spooler, id2, 1040) == KIRA_PRINT_OK,
          "complete id2 directly");
    CHECK(kira_print_get_job(&spooler, id2)->pages_printed == 4U,
          "id2 accounted all 4 pages (2 pages x 2 copies)");

    /* Dispatch #3 -> id3, fail with paper jam, then retry and cancel */
    CHECK(kira_print_dispatch_next(&spooler, pid, 1050, &dispatched) == KIRA_PRINT_OK &&
          dispatched == id3,
          "id3 dispatched next");
    CHECK(kira_print_fail_job(&spooler, id3, "tray-2 paper jam", 1055) == KIRA_PRINT_OK,
          "fail id3 with reason");
    CHECK(kira_print_get_job(&spooler, id3)->state == KIRA_JOB_ERROR &&
          strcmp(kira_print_get_job(&spooler, id3)->error_message,
                 "tray-2 paper jam") == 0,
          "id3 state ERROR with message");

    /* Retry id3 (ERROR -> PENDING), dispatch again, then cancel mid-print */
    CHECK(kira_print_retry_job(&spooler, id3) == KIRA_PRINT_OK, "retry ERROR job");
    CHECK(kira_print_get_job(&spooler, id3)->state == KIRA_JOB_PENDING &&
          kira_print_get_job(&spooler, id3)->error_message[0] == '\0',
          "retried job back to PENDING with cleared error");
    CHECK(kira_print_dispatch_next(&spooler, pid, 1060, &dispatched) == KIRA_PRINT_OK &&
          dispatched == id3,
          "id3 dispatched again after retry");
    CHECK(kira_print_cancel_job(&spooler, id3, 1065) == KIRA_PRINT_OK,
          "cancel active PRINTING job id3");
    CHECK(kira_print_get_job(&spooler, id3)->state == KIRA_JOB_CANCELED,
          "id3 transitioned PRINTING -> CANCELED");

    /* Cancel pending job id4 directly (PENDING -> CANCELED) */
    CHECK(kira_print_cancel_job(&spooler, id4, 1070) == KIRA_PRINT_OK,
          "cancel PENDING job id4");
    CHECK(kira_print_get_job(&spooler, id4)->state == KIRA_JOB_CANCELED,
          "id4 transitioned PENDING -> CANCELED");

    /* Queue is now empty */
    CHECK(kira_print_dispatch_next(&spooler, pid, 1080, NULL) == KIRA_PRINT_ERR_EMPTY,
          "empty queue returns ERR_EMPTY");

    /* Verify stats and transition callback log */
    kira_print_stats_t stats;
    CHECK(kira_print_get_stats(&spooler, &stats) == KIRA_PRINT_OK, "get stats");
    CHECK(stats.printer_count == 1U && stats.online_printers == 1U, "1 online printer");
    CHECK(stats.total_jobs == 4U && stats.completed_jobs == 2U &&
          stats.canceled_jobs == 2U && stats.error_jobs == 0U &&
          stats.pending_jobs == 0U && stats.printing_jobs == 0U,
          "aggregate job counts match");
    CHECK(stats.total_pages_printed == 7U, "total pages printed == 3 + 4 = 7");
    CHECK(log.count == 10U, "all 10 state transitions logged via callback");

    /* Purge finished jobs and verify unregister succeeds afterward */
    CHECK(kira_print_purge_finished(&spooler, pid) == 4U, "purged 4 finished jobs");
    CHECK(kira_print_unregister_printer(&spooler, pid) == KIRA_PRINT_OK,
          "unregister printer once queue is clear");
}

static void test_capabilities_pause_and_ipp_framing(void) {
    kira_print_spooler_t spooler;
    CHECK(kira_print_init(&spooler) == KIRA_PRINT_OK, "init spooler");

    kira_printer_spec_t mono = {
        .name             = "Mono-Simplex-300",
        .uri              = "ipp://127.0.0.1:631/printers/mono",
        .dpi              = 300U,
        .duplex_supported = false,
        .color_supported  = false,
        .online           = true,
        .paused           = true
    };
    uint32_t pid = 0U;
    CHECK(kira_print_register_printer(&spooler, &mono, &pid) == KIRA_PRINT_OK,
          "register mono simplex printer");

    kira_job_submit_t req = {
        .printer_id = pid,
        .title = "Color Flyer",
        .owner = "dev",
        .mime_type = "application/pdf",
        .priority = 50U,
        .copies = 1U,
        .total_pages = 1U,
        .use_color = true,
        .duplex = KIRA_DUPLEX_NONE,
        .dpi = 300U,
        .payload_bytes = 512U
    };
    CHECK(kira_print_submit_job(&spooler, &req, 2000, NULL) ==
              KIRA_PRINT_ERR_CAPABILITY,
          "color job rejected on mono printer");

    req.use_color = false;
    req.duplex    = KIRA_DUPLEX_LONG_EDGE;
    CHECK(kira_print_submit_job(&spooler, &req, 2000, NULL) ==
              KIRA_PRINT_ERR_CAPABILITY,
          "duplex job rejected on simplex printer");

    req.duplex = KIRA_DUPLEX_NONE;
    req.dpi    = 600U;
    CHECK(kira_print_submit_job(&spooler, &req, 2000, NULL) ==
              KIRA_PRINT_ERR_CAPABILITY,
          "excessive DPI rejected");

    req.dpi = 300U;
    uint32_t jid = 0U;
    CHECK(kira_print_submit_job(&spooler, &req, 2000, &jid) == KIRA_PRINT_OK,
          "valid job queued on paused printer");

    /* Dispatch fails while paused, unregister also blocked by pending job */
    CHECK(kira_print_dispatch_next(&spooler, pid, 2005, NULL) == KIRA_PRINT_ERR_STATE,
          "paused printer refuses dispatch");
    CHECK(kira_print_unregister_printer(&spooler, pid) == KIRA_PRINT_ERR_STATE,
          "cannot unregister printer with pending job");

    /* Resume and dispatch succeeds */
    CHECK(kira_print_resume_printer(&spooler, pid) == KIRA_PRINT_OK, "resume printer");
    uint32_t out_id = 0U;
    CHECK(kira_print_dispatch_next(&spooler, pid, 2010, &out_id) == KIRA_PRINT_OK &&
          out_id == jid,
          "dispatch succeeds after resume");

    /* IPP RFC 8010 big-endian header encode/decode roundtrip */
    uint8_t frame[KIRA_PRINT_IPP_HEADER_SIZE];
    CHECK(kira_print_encode_ipp_header(2U, 0U, KIRA_IPP_OP_PRINT_JOB, 0x12345678U,
                                       frame, sizeof(frame)) == KIRA_PRINT_OK,
          "encode IPP v2.0 Print-Job header");
    CHECK(frame[0] == 2U && frame[1] == 0U && frame[2] == 0x00U && frame[3] == 0x02U &&
          frame[4] == 0x12U && frame[5] == 0x34U && frame[6] == 0x56U && frame[7] == 0x78U,
          "big-endian IPP wire bytes exact");

    uint8_t maj = 0U, min = 0U;
    uint16_t op = 0U;
    uint32_t req_id = 0U;
    CHECK(kira_print_decode_ipp_header(frame, sizeof(frame),
                                       &maj, &min, &op, &req_id) == KIRA_PRINT_OK,
          "decode IPP header");
    CHECK(maj == 2U && min == 0U && op == KIRA_IPP_OP_PRINT_JOB && req_id == 0x12345678U,
          "decoded IPP header matches");
    CHECK(kira_print_encode_ipp_header(2U, 0U, KIRA_IPP_OP_PRINT_JOB, 0U,
                                       frame, sizeof(frame)) == KIRA_PRINT_ERR_ARGS,
          "request_id 0 rejected per RFC 8010");
}

int main(void) {
    test_uri_and_strings();
    test_printer_registry_and_states();
    test_priority_queue_and_lifecycle();
    test_capabilities_pause_and_ipp_framing();

    printf("kira_print tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
