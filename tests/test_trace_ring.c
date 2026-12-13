#include "kira_trace_ring.h"

#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg));  \
            g_tests_failed++;                                                  \
            return;                                                            \
        }                                                                      \
    } while (0)

#define RUN_TEST(fn)                                                           \
    do {                                                                       \
        int before_fail = g_tests_failed;                                      \
        g_tests_run++;                                                         \
        fn();                                                                  \
        if (g_tests_failed == before_fail) {                                   \
            printf("PASS %s\n", #fn);                                          \
        }                                                                      \
    } while (0)

static bool bytes_contain(const uint8_t *haystack, size_t hlen,
                          const uint8_t *needle, size_t nlen) {
    if (nlen == 0U || nlen > hlen) {
        return false;
    }
    for (size_t i = 0U; i <= hlen - nlen; ++i) {
        if (memcmp(haystack + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static void test_layout_and_init_validation(void) {
    EXPECT(sizeof(kira_trace_record_hdr_t) == 32U, "record header must be 32 bytes");
    EXPECT(alignof(kira_trace_cpu_ring_t) == 64U, "cpu ring must be 64-byte aligned");
    EXPECT(offsetof(kira_trace_cpu_ring_t, read_pos) >= 64U,
           "consumer line must be >= 64B from producer line");
    EXPECT(offsetof(kira_trace_cpu_ring_t, storage) >= 128U,
           "immutable line must be >= 128B from producer line");

    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[2];
    _Alignas(64) uint8_t storage[512];

    /* NULL and invalid geometry checks */
    EXPECT(kira_trace_recorder_init(NULL, rings, 2U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "NULL recorder rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 0U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "zero cpu_count rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 192U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "non-pow2 capacity rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 64U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "sub-minimum capacity rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage + 1, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "misaligned storage rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    (kira_trace_mode_t)99U, 0U) ==
               KIRA_TRACE_ERR_INVALID,
           "invalid mode rejected");
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL, 0x8000U) ==
               KIRA_TRACE_ERR_INVALID,
           "unknown flags rejected");
}

static void test_two_phase_reserve_commit_read_and_discard(void) {
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[2];
    _Alignas(64) uint8_t storage[2U * 256U];

    EXPECT(kira_trace_recorder_init(&rec, rings, 2U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                    KIRA_TRACE_FLAG_GLOBAL_SEQ) == KIRA_TRACE_OK,
           "recorder init");

    kira_trace_record_view_t view;
    char out_buf[64];
    uint16_t out_len = 0U;

    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_ERR_EMPTY,
           "empty ring returns EMPTY");

    /* Reserve without committing yet */
    kira_trace_reservation_t res0;
    const char payload0[] = "sched_switch";
    EXPECT(kira_trace_reserve(&rec, 0U, 10U, 10000U, KIRA_TRACE_PRIV_PUBLIC,
                              (uint16_t)(sizeof(payload0) - 1U), &res0) == KIRA_TRACE_OK,
           "reserve0");
    EXPECT(res0.payload != NULL, "payload pointer valid");
    EXPECT(res0.payload_len == sizeof(payload0) - 1U, "payload_len matches");
    EXPECT(res0.total_len == 64U, "aligned total_len is 64B");

    /* Consumer must see UNCOMMITTED before commit */
    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_ERR_UNCOMMITTED,
           "uncommitted record blocks consumer read");

    memcpy(res0.payload, payload0, res0.payload_len);
    EXPECT(kira_trace_commit(&res0) == KIRA_TRACE_OK, "commit0");
    /* Double commit rejected */
    EXPECT(kira_trace_commit(&res0) == KIRA_TRACE_ERR_INVALID, "double commit rejected");

    /* Reserve and discard a second record */
    kira_trace_reservation_t res1;
    EXPECT(kira_trace_reserve(&rec, 0U, 11U, 10050U, KIRA_TRACE_PRIV_PUBLIC,
                              16U, &res1) == KIRA_TRACE_OK,
           "reserve1");
    EXPECT(kira_trace_discard(&res1) == KIRA_TRACE_OK, "discard1");

    /* Write a third record on CPU 0 and one on CPU 1 */
    const char payload2[] = "ipc_send";
    EXPECT(kira_trace_write(&rec, 0U, 12U, 10100U, KIRA_TRACE_PRIV_METADATA,
                            payload2, (uint16_t)(sizeof(payload2) - 1U)) == KIRA_TRACE_OK,
           "write2 cpu0");
    const char payload_c1[] = "irq_exit";
    EXPECT(kira_trace_write(&rec, 1U, 20U, 10150U, KIRA_TRACE_PRIV_PUBLIC,
                            payload_c1, (uint16_t)(sizeof(payload_c1) - 1U)) == KIRA_TRACE_OK,
           "write cpu1");

    /* Buffer-too-small check should report needed size without advancing read_pos */
    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, 4U, &out_len) ==
               KIRA_TRACE_ERR_BUF_SMALL,
           "small buffer rejected");
    EXPECT(out_len == sizeof(payload0) - 1U, "reports required payload_len");

    /* Read record 0 */
    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read0");
    EXPECT(view.event_id == 10U && view.cpu_id == 0U && view.timestamp_ns == 10000U,
           "record0 header fields match");
    EXPECT(view.seq == 1U && (view.rec_flags & KIRA_TRACE_REC_FLAG_GLOBAL_SEQ) != 0U,
           "global seq 1");
    EXPECT(out_len == sizeof(payload0) - 1U && memcmp(out_buf, payload0, out_len) == 0,
           "record0 payload matches");

    /* Next read on CPU 0 skips discarded record 1 and returns record 2 */
    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read2 after skipping discarded slot");
    EXPECT(view.event_id == 12U && view.seq == 3U, "record2 id and global seq match");
    EXPECT(out_len == sizeof(payload2) - 1U && memcmp(out_buf, payload2, out_len) == 0,
           "record2 payload matches");

    /* CPU 1 record has global seq 4 */
    EXPECT(kira_trace_read(&rec, 1U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read cpu1");
    EXPECT(view.event_id == 20U && view.cpu_id == 1U && view.seq == 4U,
           "cpu1 record fields match");
    EXPECT(out_len == sizeof(payload_c1) - 1U && memcmp(out_buf, payload_c1, out_len) == 0,
           "cpu1 payload matches");

    kira_trace_stats_t agg;
    EXPECT(kira_trace_recorder_stats(&rec, &agg) == KIRA_TRACE_OK, "aggregate stats");
    EXPECT(agg.events_written == 3U && agg.events_read == 3U && agg.used_bytes == 0U,
           "aggregate counters match");
}

static void test_wrap_around_padding_contiguous(void) {
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[1];
    _Alignas(64) uint8_t storage[256];

    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                    KIRA_TRACE_FLAG_NONE) == KIRA_TRACE_OK,
           "init 256B ring");

    /*
     * Write 7 header-only (32B) records -> advances write_pos to 224 (32B tail left).
     * Drain first 4 records (128B freed) so read_pos = 128.
     */
    for (uint32_t i = 0U; i < 7U; ++i) {
        EXPECT(kira_trace_write(&rec, 0U, 100U + i, 1000U + i,
                                KIRA_TRACE_PRIV_PUBLIC, NULL, 0U) == KIRA_TRACE_OK,
               "write 32B record");
    }

    kira_trace_record_view_t view;
    uint8_t out_buf[128];
    uint16_t out_len = 0U;

    for (uint32_t i = 0U; i < 4U; ++i) {
        EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
                   KIRA_TRACE_OK,
               "drain initial 4");
        EXPECT(view.event_id == 100U + i && out_len == 0U, "drained id matches");
    }

    /*
     * Now write_pos == 224 (tail_avail = 32B).
     * Write a record with 48B payload -> total_len = 96B (32 + 48 rounded up to 96).
     * It cannot fit in the 32B tail, so a 32B WRAP_PAD must be emitted at pos 224,
     * and the record must land contiguously at pos 256 (physical offset 0).
     */
    uint8_t pattern[48];
    for (size_t i = 0U; i < sizeof(pattern); ++i) {
        pattern[i] = (uint8_t)(0xA0U + i);
    }

    kira_trace_reservation_t wrap_res;
    EXPECT(kira_trace_reserve(&rec, 0U, 777U, 9999U, KIRA_TRACE_PRIV_PUBLIC,
                              (uint16_t)sizeof(pattern), &wrap_res) == KIRA_TRACE_OK,
           "reserve wrapped contiguous record");
    EXPECT(wrap_res.record_pos == 256U, "record starts at wrapped boundary pos 256");
    EXPECT(wrap_res.payload == (void *)(storage + sizeof(kira_trace_record_hdr_t)),
           "payload is contiguous at physical offset 32");
    memcpy(wrap_res.payload, pattern, sizeof(pattern));
    EXPECT(kira_trace_commit(&wrap_res) == KIRA_TRACE_OK, "commit wrapped record");

    /* Inspect the WRAP_PAD header at pos 224 directly */
    EXPECT(kira_trace_peek_at(&rec, 0U, 224U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "peek WRAP_PAD at 224");
    EXPECT(view.state == KIRA_TRACE_STATE_WRAP_PAD && view.total_len == 32U,
           "WRAP_PAD state and length verified");

    /* Drain remaining 3 pre-wrap records (104, 105, 106) */
    for (uint32_t i = 4U; i < 7U; ++i) {
        EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
                   KIRA_TRACE_OK,
               "drain pre-wrap records");
        EXPECT(view.event_id == 100U + i, "pre-wrap id matches");
    }

    /* Next read transparently skips WRAP_PAD at 224 and returns event 777 at 256 */
    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read wrapped contiguous record");
    EXPECT(view.event_id == 777U && view.record_pos == 256U && out_len == sizeof(pattern),
           "wrapped record metadata matches");
    EXPECT(memcmp(out_buf, pattern, sizeof(pattern)) == 0,
           "wrapped record payload intact");
}

static void test_stop_when_full_loss_accounting(void) {
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[1];
    _Alignas(64) uint8_t storage[256];

    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                    KIRA_TRACE_FLAG_NONE) == KIRA_TRACE_OK,
           "init STOP_WHEN_FULL ring");

    /* 4 records of 64B each (32B hdr + 20B payload -> 64B aligned) fill 256B exactly */
    uint8_t data[20];
    for (uint32_t i = 0U; i < 4U; ++i) {
        memset(data, (int)(0x10U + i), sizeof(data));
        EXPECT(kira_trace_write(&rec, 0U, 500U + i, 2000U + i,
                                KIRA_TRACE_PRIV_PUBLIC, data,
                                (uint16_t)sizeof(data)) == KIRA_TRACE_OK,
               "fill slot");
    }

    /* Next 3 writes must fail with FULL and account exact events_lost & bytes_lost */
    for (uint32_t i = 0U; i < 3U; ++i) {
        EXPECT(kira_trace_write(&rec, 0U, 600U + i, 3000U + i,
                                KIRA_TRACE_PRIV_PUBLIC, data,
                                (uint16_t)sizeof(data)) == KIRA_TRACE_ERR_FULL,
               "overflow rejected in STOP_WHEN_FULL");
    }

    kira_trace_stats_t st;
    EXPECT(kira_trace_cpu_stats(&rec, 0U, &st) == KIRA_TRACE_OK, "cpu stats");
    EXPECT(st.events_written == 4U, "4 events written");
    EXPECT(st.events_lost == 3U, "3 events lost");
    EXPECT(st.bytes_lost == 3U * 64U, "192 aligned bytes lost");
    EXPECT(st.used_bytes == 256U, "ring is 100% full");

    /* Verify all 4 oldest events were preserved intact */
    kira_trace_record_view_t view;
    uint8_t out_buf[64];
    uint16_t out_len = 0U;
    for (uint32_t i = 0U; i < 4U; ++i) {
        EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
                   KIRA_TRACE_OK,
               "read preserved event");
        EXPECT(view.event_id == 500U + i && out_len == sizeof(data),
               "preserved event id and len");
        memset(data, (int)(0x10U + i), sizeof(data));
        EXPECT(memcmp(out_buf, data, sizeof(data)) == 0, "preserved payload intact");
    }

    /* After draining, new writes succeed again */
    EXPECT(kira_trace_write(&rec, 0U, 700U, 4000U, KIRA_TRACE_PRIV_PUBLIC,
                            data, (uint16_t)sizeof(data)) == KIRA_TRACE_OK,
           "write succeeds after drain");
}

static void test_overwrite_mode_laps_and_seqlock(void) {
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[1];
    _Alignas(64) uint8_t storage[256];

    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_OVERWRITE,
                                    KIRA_TRACE_FLAG_NONE) == KIRA_TRACE_OK,
           "init OVERWRITE ring");

    /*
     * Write 24 variable-sized records (cycling 8B, 40B, 0B payloads ->
     * 64B, 96B, 32B aligned records) into a 256B ring, forcing multiple
     * full laps and WRAP_PAD boundaries.
     */
    const uint16_t lens[3] = {8U, 40U, 0U};
    uint64_t first_record_pos = 0U;

    for (uint32_t i = 0U; i < 24U; ++i) {
        uint8_t payload[64];
        uint16_t plen = lens[i % 3U];
        for (uint16_t j = 0U; j < plen; ++j) {
            payload[j] = (uint8_t)((i * 13U + j) & 0xFFU);
        }

        kira_trace_reservation_t res;
        EXPECT(kira_trace_reserve(&rec, 0U, 1000U + i, 50000U + i,
                                  KIRA_TRACE_PRIV_PUBLIC, plen, &res) == KIRA_TRACE_OK,
               "overwrite reserve never fails");
        if (i == 0U) {
            first_record_pos = res.record_pos;
        }
        if (plen > 0U) {
            memcpy(res.payload, payload, plen);
        }
        EXPECT(kira_trace_commit(&res) == KIRA_TRACE_OK, "overwrite commit");
    }

    kira_trace_stats_t st;
    EXPECT(kira_trace_cpu_stats(&rec, 0U, &st) == KIRA_TRACE_OK, "stats after laps");
    EXPECT(st.events_written == 24U, "all 24 events written");
    EXPECT(st.events_lost == 0U, "zero events_lost in OVERWRITE mode");
    EXPECT(st.overwrites >= 18U, "producer recorded overwrites across laps");
    EXPECT(st.used_bytes <= 256U, "read_pos kept within capacity of write_pos");

    /* Seqlock check: peeking at the lapped first_record_pos must be rejected */
    kira_trace_record_view_t view;
    uint8_t out_buf[64];
    memset(out_buf, 0xCC, sizeof(out_buf));
    uint16_t out_len = 0U;

    EXPECT(kira_trace_peek_at(&rec, 0U, first_record_pos, &view,
                              out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_ERR_OVERWRITTEN,
           "seqlock rejects lapped record_pos");

    /* Drain all surviving records and verify strict monotonic sequence & payload integrity */
    uint32_t surviving = 0U;
    uint64_t prev_seq = 0U;
    uint32_t last_event_id = 0U;

    for (;;) {
        kira_trace_err_t err = kira_trace_read(&rec, 0U, &view, out_buf,
                                               sizeof(out_buf), &out_len);
        if (err == KIRA_TRACE_ERR_EMPTY) {
            break;
        }
        EXPECT(err == KIRA_TRACE_OK, "surviving record reads cleanly");
        EXPECT(view.event_id >= 1000U && view.event_id < 1024U, "event_id in range");
        if (surviving > 0U) {
            EXPECT(view.seq == prev_seq + 1U, "surviving records are contiguous in seq");
            EXPECT(view.event_id == last_event_id + 1U, "event_ids contiguous");
        }
        uint32_t idx = view.event_id - 1000U;
        uint16_t expected_len = lens[idx % 3U];
        EXPECT(out_len == expected_len, "surviving payload len matches");
        for (uint16_t j = 0U; j < expected_len; ++j) {
            uint8_t exp_byte = (uint8_t)((idx * 13U + j) & 0xFFU);
            EXPECT(out_buf[j] == exp_byte, "surviving payload byte matches");
        }
        prev_seq = view.seq;
        last_event_id = view.event_id;
        surviving++;
    }

    EXPECT(surviving >= 2U, "at least 2 newest records survived");
    EXPECT(last_event_id == 1023U, "most recent event survived");

    EXPECT(kira_trace_cpu_stats(&rec, 0U, &st) == KIRA_TRACE_OK, "final stats");
    EXPECT(st.torn_reads == 1U, "torn_reads accounted for lapped peek");
}

static void test_privacy_redaction_enforcement(void) {
    kira_trace_recorder_t rec;
    kira_trace_cpu_ring_t rings[1];
    _Alignas(64) uint8_t storage[256];

    const char secret[] = "Bearer_sk_live_9876543210_PRIVATE";
    const uint16_t secret_len = (uint16_t)(sizeof(secret) - 1U);

    /* Case 1: Default privacy-first mode (ALLOW_REDACTED = 0) */
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                    KIRA_TRACE_FLAG_NONE) == KIRA_TRACE_OK,
           "init privacy-default recorder");

    /* Direct reserve API must clamp payload_len to 0 and return payload == NULL */
    kira_trace_reservation_t res;
    EXPECT(kira_trace_reserve(&rec, 0U, 900U, 7000U, KIRA_TRACE_PRIV_REDACTED,
                              secret_len, &res) == KIRA_TRACE_OK,
           "reserve REDACTED");
    EXPECT(res.payload_len == 0U, "REDACTED payload_len clamped to 0");
    EXPECT(res.payload == NULL, "REDACTED payload pointer is NULL");
    EXPECT(res.total_len == 32U, "REDACTED record consumes only 32B header");
    EXPECT(res.redacted_clamped == 1U, "redacted_clamped flag set on reservation");
    EXPECT(kira_trace_commit(&res) == KIRA_TRACE_OK, "commit clamped REDACTED");

    /* One-shot write API with non-NULL secret must never copy secret into ring RAM */
    EXPECT(kira_trace_write(&rec, 0U, 901U, 7001U, KIRA_TRACE_PRIV_REDACTED,
                            secret, secret_len) == KIRA_TRACE_OK,
           "write REDACTED");

    EXPECT(!bytes_contain(storage, sizeof(storage),
                          (const uint8_t *)secret, secret_len),
           "sensitive bytes must NEVER reside in ring RAM");

    kira_trace_record_view_t view;
    char out_buf[64];
    uint16_t out_len = 99U;

    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read clamped record 900");
    EXPECT(view.event_id == 900U && out_len == 0U &&
               (view.rec_flags & KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED) != 0U,
           "record 900 clamped metadata");

    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read clamped record 901");
    EXPECT(view.event_id == 901U && out_len == 0U &&
               (view.rec_flags & KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED) != 0U,
           "record 901 clamped metadata");

    kira_trace_stats_t st;
    EXPECT(kira_trace_cpu_stats(&rec, 0U, &st) == KIRA_TRACE_OK, "stats privacy default");
    EXPECT(st.redacted_clamps == 2U, "2 redacted clamps recorded");

    /* Case 2: Explicit local developer session (ALLOW_REDACTED = 1) */
    EXPECT(kira_trace_recorder_init(&rec, rings, 1U, storage, 256U,
                                    KIRA_TRACE_MODE_STOP_WHEN_FULL,
                                    KIRA_TRACE_FLAG_ALLOW_REDACTED) == KIRA_TRACE_OK,
           "init ALLOW_REDACTED recorder");

    EXPECT(kira_trace_write(&rec, 0U, 902U, 7002U, KIRA_TRACE_PRIV_REDACTED,
                            secret, secret_len) == KIRA_TRACE_OK,
           "write REDACTED with ALLOW_REDACTED");

    EXPECT(kira_trace_read(&rec, 0U, &view, out_buf, sizeof(out_buf), &out_len) ==
               KIRA_TRACE_OK,
           "read unredacted record 902");
    EXPECT(view.event_id == 902U && out_len == secret_len &&
               (view.rec_flags & KIRA_TRACE_REC_FLAG_REDACTED_CLAMPED) == 0U &&
               memcmp(out_buf, secret, secret_len) == 0,
           "ALLOW_REDACTED preserves payload intact");

    EXPECT(kira_trace_cpu_stats(&rec, 0U, &st) == KIRA_TRACE_OK, "stats ALLOW_REDACTED");
    EXPECT(st.redacted_clamps == 0U, "zero clamps when ALLOW_REDACTED enabled");
}

static void test_builtin_selftest(void) {
    EXPECT(kira_trace_ring_selftest() == 0, "kira_trace_ring_selftest() returned 0");
}

int main(void) {
    RUN_TEST(test_layout_and_init_validation);
    RUN_TEST(test_two_phase_reserve_commit_read_and_discard);
    RUN_TEST(test_wrap_around_padding_contiguous);
    RUN_TEST(test_stop_when_full_loss_accounting);
    RUN_TEST(test_overwrite_mode_laps_and_seqlock);
    RUN_TEST(test_privacy_redaction_enforcement);
    RUN_TEST(test_builtin_selftest);

    printf("RESULT: %d/%d tests passed, %d failed\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
