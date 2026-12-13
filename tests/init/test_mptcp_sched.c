#include "kira_mptcp_sched.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_capacity_and_validation(void)
{
    kira_mptcp_scheduler_t sched;
    assert(kira_mptcp_init(NULL, KIRA_MPTCP_MINRTT) == KIRA_MPTCP_ERR_INVALID_ARG);
    assert(kira_mptcp_init(&sched, (kira_mptcp_policy_t)99) == KIRA_MPTCP_ERR_INVALID_ARG);
    assert(kira_mptcp_init(&sched, KIRA_MPTCP_MINRTT) == KIRA_MPTCP_OK);
    assert(kira_mptcp_get_policy(&sched) == KIRA_MPTCP_MINRTT);

    /* Add max 8 concurrent subflows */
    for (uint32_t i = 1U; i <= KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "eth%u", i - 1U);
        assert(kira_mptcp_add_subflow(&sched, i, name, 10000U + i * 1000U,
                                      14600U, false, false) == KIRA_MPTCP_OK);
    }
    assert(kira_mptcp_count_subflows(&sched) == 8U);
    assert(kira_mptcp_count_up_subflows(&sched) == 8U);

    /* 9th subflow must fail with FULL, duplicate ID must fail with DUPLICATE_ID */
    assert(kira_mptcp_add_subflow(&sched, 9U, "wwan0", 30000U, 14600U, true, true) ==
           KIRA_MPTCP_ERR_FULL);
    assert(kira_mptcp_add_subflow(&sched, 1U, "dup0", 10000U, 14600U, false, false) ==
           KIRA_MPTCP_ERR_DUPLICATE_ID);

    /* Remove one and re-add */
    assert(kira_mptcp_remove_subflow(&sched, 8U) == KIRA_MPTCP_OK);
    assert(kira_mptcp_count_subflows(&sched) == 7U);
    assert(kira_mptcp_remove_subflow(&sched, 8U) == KIRA_MPTCP_ERR_NOT_FOUND);
    assert(kira_mptcp_add_subflow(&sched, 9U, "wwan0", 30000U, 14600U, true, true) ==
           KIRA_MPTCP_OK);
    assert(kira_mptcp_count_subflows(&sched) == 8U);
}

static void test_minrtt_and_cwnd_saturation(void)
{
    kira_mptcp_scheduler_t sched;
    assert(kira_mptcp_init(&sched, KIRA_MPTCP_MINRTT) == KIRA_MPTCP_OK);

    /* Ethernet (5ms), Wi-Fi (18ms), 5G backup (12ms, backup + metered) */
    assert(kira_mptcp_add_subflow(&sched, 1U, "eth0",  5000U, 2400U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 2U, "wlan0", 18000U, 3600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 3U, "wwan0", 12000U, 14600U, true, true) == KIRA_MPTCP_OK);

    /* Lowest-SRTT primary is eth0 (id=1) even though backup wwan0 has lower SRTT than wlan0 */
    uint32_t chosen = 0U;
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 1U);
    assert(kira_mptcp_on_packet_sent(&sched, 1U, 1200U, 1000ULL) == KIRA_MPTCP_OK);

    /* Still room for 1 more 1200-byte packet on eth0 (in_flight=1200 < cwnd=2400) */
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 1U);
    assert(kira_mptcp_on_packet_sent(&sched, 1U, 1200U, 2000ULL) == KIRA_MPTCP_OK);

    /* Now eth0 CWND is saturated (2400/2400); scheduler spills over to wlan0 (id=2), NOT backup 5G */
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 2U);
    assert(kira_mptcp_on_packet_sent(&sched, 2U, 3600U, 3000ULL) == KIRA_MPTCP_OK);

    /* Both primary subflows saturated -> automatic fallback to backup 5G (id=3) */
    kira_mptcp_selection_t sel;
    assert(kira_mptcp_schedule(&sched, 1200U, &sel) == KIRA_MPTCP_OK);
    assert(sel.count == 1U);
    assert(sel.subflow_ids[0] == 3U);
    assert(sel.used_backup);
    assert(sel.used_metered);

    /* ACK on eth0 frees CWND -> scheduler immediately returns to eth0 */
    assert(kira_mptcp_on_packet_acked(&sched, 1U, 2400U, 5000U, 8000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 1U);
}

static void test_ewma_rtt_smoothing(void)
{
    kira_mptcp_scheduler_t sched;
    assert(kira_mptcp_init(&sched, KIRA_MPTCP_MINRTT) == KIRA_MPTCP_OK);

    /* Seeded SRTT = 8000 us */
    assert(kira_mptcp_add_subflow(&sched, 1U, "wlan0", 8000U, 14600U, false, false) == KIRA_MPTCP_OK);

    /* Sample = 16000 us -> srtt = (7 * 8000 + 16000) / 8 = 9000 us */
    assert(kira_mptcp_update_rtt(&sched, 1U, 16000U, 10000ULL) == KIRA_MPTCP_OK);
    const kira_mptcp_subflow_t *sf = kira_mptcp_get_subflow(&sched, 1U);
    assert(sf != NULL);
    assert(sf->srtt_us == 9000U);

    /* Sample = 1000 us -> srtt = (7 * 9000 + 1000) / 8 = 8000 us */
    assert(kira_mptcp_update_rtt(&sched, 1U, 1000U, 20000ULL) == KIRA_MPTCP_OK);
    assert(sf->srtt_us == 8000U);
    assert(sf->min_rtt_us == 1000U);

    /* Cold-start subflow (initial_srtt_us = 0) takes first sample directly */
    assert(kira_mptcp_add_subflow(&sched, 2U, "eth0", 0U, 14600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_update_rtt(&sched, 2U, 4000U, 25000ULL) == KIRA_MPTCP_OK);
    const kira_mptcp_subflow_t *eth = kira_mptcp_get_subflow(&sched, 2U);
    assert(eth != NULL);
    assert(eth->srtt_us == 4000U);
}

static void test_redundant_policy(void)
{
    kira_mptcp_scheduler_t sched;
    assert(kira_mptcp_init(&sched, KIRA_MPTCP_REDUNDANT) == KIRA_MPTCP_OK);

    assert(kira_mptcp_add_subflow(&sched, 1U, "wlan0", 22000U, 14600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 2U, "eth0",   4000U, 14600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 3U, "wwan0", 15000U, 14600U, false, true)  == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 4U, "wwan1", 35000U, 14600U, true,  true)  == KIRA_MPTCP_OK);

    /* Redundant selects all 3 primary up subflows sorted by lowest SRTT: eth0(2), wwan0(3), wlan0(1) */
    kira_mptcp_selection_t sel;
    assert(kira_mptcp_schedule(&sched, 1200U, &sel) == KIRA_MPTCP_OK);
    assert(sel.count == 3U);
    assert(sel.subflow_ids[0] == 2U);
    assert(sel.subflow_ids[1] == 3U);
    assert(sel.subflow_ids[2] == 1U);
    assert(!sel.used_backup);

    /* If all primaries go down, redundant falls back to backup wwan1(4) */
    assert(kira_mptcp_set_link_state(&sched, 1U, false, 1000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_set_link_state(&sched, 2U, false, 1000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_set_link_state(&sched, 3U, false, 1000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_schedule(&sched, 1200U, &sel) == KIRA_MPTCP_OK);
    assert(sel.count == 1U);
    assert(sel.subflow_ids[0] == 4U);
    assert(sel.used_backup);
}

static void test_prefer_unmetered_lowcost_and_failover_recovery(void)
{
    kira_mptcp_scheduler_t sched;
    assert(kira_mptcp_init(&sched, KIRA_MPTCP_PREFER_UNMETERED) == KIRA_MPTCP_OK);
    assert(kira_mptcp_set_fail_threshold(&sched, 3U) == KIRA_MPTCP_OK);

    /* 5G (metered, fast 8ms) vs Wi-Fi (unmetered, 20ms) vs Ethernet (unmetered, 12ms) vs 5G backup (metered, backup) */
    assert(kira_mptcp_add_subflow(&sched, 1U, "wwan0",  8000U, 14600U, false, true)  == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 2U, "wlan0", 20000U, 14600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 3U, "eth0",  12000U, 14600U, false, false) == KIRA_MPTCP_OK);
    assert(kira_mptcp_add_subflow(&sched, 4U, "wwan1",  6000U, 14600U, true,  true)  == KIRA_MPTCP_OK);

    /* Must pick lowest-SRTT unmetered primary: eth0 (id=3) over faster metered wwan0 (id=1) */
    uint32_t chosen = 0U;
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 3U);

    /* 3 consecutive timeouts on eth0 trigger automatic failover -> picks unmetered wlan0 (id=2) */
    assert(kira_mptcp_on_timeout(&sched, 3U, 10000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_on_timeout(&sched, 3U, 20000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_get_subflow(&sched, 3U)->is_up);
    assert(kira_mptcp_on_timeout(&sched, 3U, 30000ULL) == KIRA_MPTCP_OK);
    assert(!kira_mptcp_get_subflow(&sched, 3U)->is_up);
    assert(kira_mptcp_get_subflow(&sched, 3U)->state == KIRA_MPTCP_SF_FAILED);
    assert(kira_mptcp_get_subflow(&sched, 3U)->failover_count == 1U);

    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 2U);

    /* Wi-Fi drops -> automatically fails over to metered primary 5G (id=1) */
    assert(kira_mptcp_set_link_state(&sched, 2U, false, 40000ULL) == KIRA_MPTCP_OK);
    kira_mptcp_selection_t sel;
    assert(kira_mptcp_schedule(&sched, 1200U, &sel) == KIRA_MPTCP_OK);
    assert(sel.count == 1U);
    assert(sel.subflow_ids[0] == 1U);
    assert(!sel.used_backup);
    assert(sel.used_metered);

    /* Primary 5G drops -> automatically fails over to backup metered 5G (id=4) */
    assert(kira_mptcp_set_link_state(&sched, 1U, false, 50000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_schedule(&sched, 1200U, &sel) == KIRA_MPTCP_OK);
    assert(sel.count == 1U);
    assert(sel.subflow_ids[0] == 4U);
    assert(sel.used_backup);
    assert(sel.used_metered);

    /* Backup drops too -> returns KIRA_MPTCP_ERR_NO_SUBFLOW */
    assert(kira_mptcp_set_link_state(&sched, 4U, false, 60000ULL) == KIRA_MPTCP_OK);
    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_ERR_NO_SUBFLOW);

    /* Probe ACK on failed eth0 (id=3) automatically recovers it and restores primary traffic */
    assert(kira_mptcp_on_packet_acked(&sched, 3U, 1200U, 11000U, 70000ULL) == KIRA_MPTCP_OK);
    const kira_mptcp_subflow_t *eth = kira_mptcp_get_subflow(&sched, 3U);
    assert(eth != NULL && eth->is_up && eth->state == KIRA_MPTCP_SF_UP);
    assert(eth->recovery_count == 1U);
    assert(eth->loss_ppm == 750000U); /* 3 lost / (1 acked + 3 lost) */

    assert(kira_mptcp_select_subflow(&sched, 1200U, &chosen) == KIRA_MPTCP_OK);
    assert(chosen == 3U);

    kira_mptcp_stats_t stats;
    assert(kira_mptcp_get_stats(&sched, &stats) == KIRA_MPTCP_OK);
    assert(stats.total_failovers == 4ULL);
    assert(stats.total_recoveries == 1ULL);
    assert(stats.no_subflow_errors == 1ULL);
    assert(stats.subflow_switches >= 4U);
    assert(strcmp(kira_mptcp_policy_name(KIRA_MPTCP_LOWCOST), "PreferUnmetered") == 0);
    assert(strcmp(kira_mptcp_status_str(KIRA_MPTCP_OK), "OK") == 0);
}

int main(void)
{
    test_capacity_and_validation();
    test_minrtt_and_cwnd_saturation();
    test_ewma_rtt_smoothing();
    test_redundant_policy();
    test_prefer_unmetered_lowcost_and_failover_recovery();

    printf("PASS: test_mptcp_sched (MinRTT, Redundant, PreferUnmetered/LowCost, EWMA RTT, 8-subflow failover & recovery)\n");
    return 0;
}
