#include "kira_bbr_cc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/* -------------------------------------------------------------------------
 * 1. Initialization, Defaults & Null-Safety Tests
 * ------------------------------------------------------------------------- */
static void test_init_and_defaults(void) {
    kira_bbr_cc_t cc;
    CHECK(kira_bbr_init(NULL, 1200U, 0ULL) == KIRA_BBR_ERR_INVALID_ARG);
    CHECK(kira_bbr_on_ack(NULL, NULL) == KIRA_BBR_ERR_INVALID_ARG);

    CHECK(kira_bbr_init(&cc, 0U, 1000ULL) == KIRA_BBR_OK);
    CHECK(cc.mss == KIRA_BBR_DEFAULT_MSS);
    CHECK(cc.state == KIRA_BBR_STATE_STARTUP);
    CHECK(cc.pacing_gain_milli == KIRA_BBR_HIGH_GAIN_MILLI);
    CHECK(cc.cwnd_gain_milli == KIRA_BBR_HIGH_GAIN_MILLI);
    CHECK(kira_bbr_cwnd_bytes(&cc) == (uint64_t)KIRA_BBR_INIT_CWND_PACKETS * 1200ULL);
    CHECK(kira_bbr_bdp_bytes(&cc) == 0ULL);
    CHECK(strcmp(kira_bbr_state_name(KIRA_BBR_STATE_STARTUP), "STARTUP") == 0);
    CHECK(strcmp(kira_bbr_state_name(KIRA_BBR_STATE_DRAIN), "DRAIN") == 0);
    CHECK(strcmp(kira_bbr_state_name(KIRA_BBR_STATE_PROBE_BW), "PROBE_BW") == 0);
    CHECK(strcmp(kira_bbr_state_name(KIRA_BBR_STATE_PROBE_RTT), "PROBE_RTT") == 0);

    CHECK(kira_bbr_on_ack(&cc, NULL) == KIRA_BBR_ERR_INVALID_ARG);
}

/* -------------------------------------------------------------------------
 * 2. Windowed Max Delivery-Rate Filter (btl_bw_bps) & App-Limited Guard
 * ------------------------------------------------------------------------- */
static void test_windowed_max_bw_filter(void) {
    kira_bbr_cc_t cc;
    CHECK(kira_bbr_init(&cc, 1200U, 0ULL) == KIRA_BBR_OK);

    /* Round 1: 100 Mbps (125,000 bytes in 10,000 us = 100,000,000 bps) */
    uint64_t t = 10000ULL;
    kira_bbr_ack_sample_t s = {
        .now_us                = t,
        .delivered_delta_bytes = 125000ULL,
        .delivery_interval_us  = 10000ULL,
        .rtt_us                = 20000ULL,
        .inflight_bytes        = 1200ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.btl_bw_bps == 100000000ULL);
    CHECK(cc.rt_prop_us == 20000ULL);

    /* App-limited low sample (10 Mbps) must not pollute filter */
    s.now_us                = (t += 20000ULL);
    s.delivered_delta_bytes = 12500ULL;
    s.delivery_interval_us  = 10000ULL;
    s.is_app_limited        = true;
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.btl_bw_bps == 100000000ULL);

    /* Feed 50 Mbps (62,500 B / 10,000 us) for 10 rounds: peak 100 Mbps stays
     * within the 10-round window, then expires after >10 rounds. */
    s.is_app_limited        = false;
    s.delivered_delta_bytes = 62500ULL;
    s.delivery_interval_us  = 10000ULL;
    for (int i = 0; i < 9; ++i) {
        s.now_us = (t += 20000ULL);
        CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
        CHECK(cc.btl_bw_bps == 100000000ULL);
    }

    /* Round 12 (dt = 11 > 10): 100 Mbps expires, filter drops to 50 Mbps */
    s.now_us = (t += 20000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.btl_bw_bps == 50000000ULL);
}

/* -------------------------------------------------------------------------
 * 3. STARTUP (2.89x) -> DRAIN (<25% growth for 3 rounds) -> PROBE_BW
 * ------------------------------------------------------------------------- */
static void test_startup_drain_probe_bw_transitions(void) {
    kira_bbr_cc_t cc;
    CHECK(kira_bbr_init(&cc, 1200U, 0ULL) == KIRA_BBR_OK);

    uint64_t t = 0ULL;
    /* Round 1: 10 Mbps (12,500 B / 10,000 us), RTT = 40 ms */
    kira_bbr_ack_sample_t s = {
        .now_us                = (t += 40000ULL),
        .delivered_delta_bytes = 12500ULL,
        .delivery_interval_us  = 10000ULL,
        .rtt_us                = 40000ULL,
        .inflight_bytes        = 1200ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_STARTUP);
    CHECK(cc.pacing_gain_milli == 2890U);
    CHECK(cc.cwnd_gain_milli == 2890U);
    CHECK(cc.full_bw_bps == 10000000ULL);
    CHECK(cc.full_bw_count == 0U);

    /* Round 2: 20 Mbps (+100% >= 25%) -> stays in STARTUP, resets count */
    s.now_us                = (t += 40000ULL);
    s.delivered_delta_bytes = 25000ULL;
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_STARTUP);
    CHECK(cc.full_bw_bps == 20000000ULL);
    CHECK(cc.full_bw_count == 0U);

    /* Rounds 3, 4, 5: plateau at 22 Mbps (+10% < 25%) for 3 consecutive rounds */
    s.delivered_delta_bytes = 27500ULL; /* 22 Mbps */
    s.inflight_bytes        = 300000ULL; /* > BDP so DRAIN does not immediately exit */

    /* Plateau round 1 */
    s.now_us = (t += 40000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_STARTUP);
    CHECK(cc.full_bw_count == 1U);

    /* Plateau round 2 (need enough delivered_delta to advance round) */
    s.delivered_delta_bytes = 300000ULL;
    s.delivery_interval_us  = 109091ULL; /* ~22 Mbps */
    s.now_us                = (t += 40000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_STARTUP);
    CHECK(cc.full_bw_count == 2U);

    /* Plateau round 3 -> transitions to DRAIN */
    s.now_us = (t += 40000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.filled_pipe == true);
    CHECK(cc.state == KIRA_BBR_STATE_DRAIN);
    CHECK(cc.pacing_gain_milli == KIRA_BBR_DRAIN_GAIN_MILLI);
    CHECK(cc.cwnd_gain_milli == KIRA_BBR_HIGH_GAIN_MILLI);

    /* Still above BDP -> stays in DRAIN */
    uint64_t bdp = kira_bbr_bdp_bytes(&cc);
    CHECK(bdp > 0ULL);
    s.inflight_bytes = bdp + 12000ULL;
    s.now_us         = (t += 40000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_DRAIN);

    /* Inflight drains to <= BDP -> transitions to PROBE_BW */
    s.inflight_bytes = bdp;
    s.now_us         = (t += 40000ULL);
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_BW);
    CHECK(cc.cycle_index == 0U);
    CHECK(cc.pacing_gain_milli == 1250U);
    CHECK(cc.cwnd_gain_milli == 2000U);

    /* Verify all 8 phases of PROBE_BW pacing gain cycle */
    const uint32_t expected_gains[8] = {
        1250U, 750U, 1000U, 1000U, 1000U, 1000U, 1000U, 1000U
    };
    for (uint32_t phase = 0U; phase < 8U; ++phase) {
        CHECK(cc.cycle_index == phase);
        CHECK(cc.pacing_gain_milli == expected_gains[phase]);
        CHECK(kira_bbr_probe_bw_gain_milli(phase) == expected_gains[phase]);
        s.now_us         = (t += cc.rt_prop_us);
        s.inflight_bytes = bdp + 2400ULL; /* Keep > BDP so phase 1 runs full RTT */
        CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    }
    /* Wraps back to phase 0 (1.25x) */
    CHECK(cc.cycle_index == 0U);
    CHECK(cc.pacing_gain_milli == 1250U);
}

/* -------------------------------------------------------------------------
 * 4. PROBE_RTT after 10s without fresh min-RTT & Recovery
 * ------------------------------------------------------------------------- */
static void test_probe_rtt_after_10s(void) {
    kira_bbr_cc_t cc;
    CHECK(kira_bbr_init(&cc, 1460U, 0ULL) == KIRA_BBR_OK);

    /* Establish 10 Mbps, 50 ms RTT, reach PROBE_BW */
    uint64_t t = 50000ULL;
    kira_bbr_ack_sample_t s = {
        .now_us                = t,
        .delivered_delta_bytes = 62500ULL,
        .delivery_interval_us  = 50000ULL, /* 10 Mbps */
        .rtt_us                = 50000ULL, /* 50 ms */
        .inflight_bytes        = 1460ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    /* 1 initial + 3 plateau rounds -> DRAIN -> PROBE_BW */
    for (int i = 0; i < 6; ++i) {
        s.now_us = (t += 50000ULL);
        CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    }
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_BW);
    CHECK(cc.rt_prop_us == 50000ULL);
    uint64_t last_fresh_stamp = cc.rt_prop_stamp_us;

    /* Advance 9.9 seconds with higher RTT (60 ms): must NOT enter PROBE_RTT yet */
    s.rtt_us = 60000ULL;
    s.now_us = last_fresh_stamp + 9900000ULL;
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_BW);

    /* Advance past 10 seconds (> 10,000,000 us) with 60 ms RTT -> enters PROBE_RTT */
    s.now_us         = last_fresh_stamp + KIRA_BBR_RTPROP_FILTER_LEN_US + 1000ULL;
    s.inflight_bytes = 20000ULL; /* > 4 * 1460 */
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_RTT);
    CHECK(kira_bbr_cwnd_bytes(&cc) == 4ULL * 1460ULL);
    CHECK(cc.probe_rtt_done_stamp_us == 0ULL);

    /* Inflight drains to 4 * MSS -> starts 200 ms dwell timer */
    s.now_us         += 50000ULL;
    s.inflight_bytes  = 4ULL * 1460ULL;
    s.rtt_us          = 42000ULL; /* Fresh lower min-RTT observed during PROBE_RTT */
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_RTT);
    CHECK(cc.rt_prop_us == 42000ULL);
    CHECK(cc.probe_rtt_done_stamp_us == s.now_us + KIRA_BBR_PROBE_RTT_DURATION_US);

    /* After 100 ms (halfway): still in PROBE_RTT */
    s.now_us += 100000ULL;
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_RTT);

    /* After >= 200 ms and >= 1 round: exits PROBE_RTT back to PROBE_BW */
    s.now_us += 150000ULL;
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.state == KIRA_BBR_STATE_PROBE_BW);
    CHECK(cc.rt_prop_expired == false);
    CHECK(cc.rt_prop_us == 42000ULL);
}

/* -------------------------------------------------------------------------
 * 5. Exact cwnd = max(4 * mss, cwnd_gain * BDP) & Per-Packet Pacing Delay
 * ------------------------------------------------------------------------- */
static void test_exact_cwnd_and_pacing(void) {
    kira_bbr_cc_t cc;
    CHECK(kira_bbr_init(&cc, 1200U, 0ULL) == KIRA_BBR_OK);

    /* 10 Mbps (10,000,000 bps) & 80 ms RTT (80,000 us)
     * Exact BDP = 10,000,000 * 80,000 / 8,000,000 = 100,000 bytes.
     * In STARTUP (cwnd_gain = 2.89x): cwnd = 289,000 bytes.
     */
    kira_bbr_ack_sample_t s = {
        .now_us                = 80000ULL,
        .delivered_delta_bytes = 100000ULL,
        .delivery_interval_us  = 80000ULL, /* 10,000,000 bps exact */
        .rtt_us                = 80000ULL, /* 80,000 us exact */
        .inflight_bytes        = 1200ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    CHECK(kira_bbr_on_ack(&cc, &s) == KIRA_BBR_OK);
    CHECK(cc.btl_bw_bps == 10000000ULL);
    CHECK(cc.rt_prop_us == 80000ULL);
    CHECK(kira_bbr_bdp_bytes(&cc) == 100000ULL);
    CHECK(kira_bbr_target_cwnd(&cc, 2890U) == 289000ULL);
    CHECK(kira_bbr_target_cwnd(&cc, 2000U) == 200000ULL);
    CHECK(kira_bbr_cwnd_bytes(&cc) == 289000ULL);

    /* Pacing rate in STARTUP = 10,000,000 * 2.89 = 28,900,000 bps.
     * For 1445 bytes (= 11,560 bits): delay_us = 11,560 * 1,000,000 / 28,900,000 = 400 us exact.
     */
    CHECK(kira_bbr_pacing_rate_bps(&cc) == 28900000ULL);
    CHECK(kira_bbr_pacing_delay_us(&cc, 1445U) == 400ULL);

    /* Pacer schedule & can_send enforcement */
    uint64_t next_t = kira_bbr_pacer_on_send(&cc, 1445U, 100000ULL);
    CHECK(next_t == 100400ULL);
    CHECK(kira_bbr_can_send(&cc, 0ULL, 1200U, 100200ULL) == false);
    CHECK(kira_bbr_can_send(&cc, 0ULL, 1200U, 100400ULL) == true);
    CHECK(kira_bbr_can_send(&cc, 288500ULL, 1200U, 100400ULL) == false);
    CHECK(kira_bbr_can_send(&cc, 287800ULL, 1200U, 100400ULL) == true);

    /* Verify 4 * mss floor on tiny BDP (100 kbps, 1 ms RTT -> BDP = 12 bytes) */
    kira_bbr_cc_t tiny;
    CHECK(kira_bbr_init(&tiny, 1200U, 0ULL) == KIRA_BBR_OK);
    kira_bbr_ack_sample_t st = {
        .now_us                = 1000ULL,
        .delivered_delta_bytes = 125ULL,
        .delivery_interval_us  = 10000ULL, /* 100,000 bps */
        .rtt_us                = 1000ULL,  /* 1 ms */
        .inflight_bytes        = 1200ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    CHECK(kira_bbr_on_ack(&tiny, &st) == KIRA_BBR_OK);
    CHECK(kira_bbr_bdp_bytes(&tiny) == 12ULL);
    CHECK(kira_bbr_target_cwnd(&tiny, 2000U) == 4800ULL);
    CHECK(kira_bbr_cwnd_bytes(&tiny) == 4800ULL); /* 4 * 1200 */

    /* High-bandwidth 100 Gbps overflow-safety check */
    kira_bbr_cc_t fast;
    CHECK(kira_bbr_init(&fast, 1200U, 0ULL) == KIRA_BBR_OK);
    kira_bbr_ack_sample_t sf = {
        .now_us                = 100000ULL,
        .delivered_delta_bytes = 125000000ULL, /* 125 MB in 10 ms = 100 Gbps */
        .delivery_interval_us  = 10000ULL,
        .rtt_us                = 100000ULL,    /* 100 ms */
        .inflight_bytes        = 1200ULL,
        .lost_bytes            = 0ULL,
        .is_app_limited        = false
    };
    CHECK(kira_bbr_on_ack(&fast, &sf) == KIRA_BBR_OK);
    CHECK(fast.btl_bw_bps == 100000000000ULL);
    /* BDP = 100 Gbps * 0.1 s / 8 = 1,250,000,000 bytes */
    CHECK(kira_bbr_bdp_bytes(&fast) == 1250000000ULL);
    CHECK(kira_bbr_target_cwnd(&fast, 2000U) == 2500000000ULL);
}

int main(void) {
    test_init_and_defaults();
    test_windowed_max_bw_filter();
    test_startup_drain_probe_bw_transitions();
    test_probe_rtt_after_10s();
    test_exact_cwnd_and_pacing();

    printf("PASS: test_bbr_cc (%d checks passed)\n", g_checks);
    return 0;
}
