#include "kira_mptcp_sched.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static bool kira_mptcp_valid_policy(kira_mptcp_policy_t policy)
{
    return (policy == KIRA_MPTCP_MINRTT ||
            policy == KIRA_MPTCP_REDUNDANT ||
            policy == KIRA_MPTCP_PREFER_UNMETERED);
}

static kira_mptcp_subflow_t *kira_mptcp_find_mut(kira_mptcp_scheduler_t *sched,
                                                 uint32_t id)
{
    if (sched == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        if (sched->subflows[i].in_use && sched->subflows[i].id == id) {
            return &sched->subflows[i];
        }
    }
    return NULL;
}

static const kira_mptcp_subflow_t *kira_mptcp_find_const(const kira_mptcp_scheduler_t *sched,
                                                         uint32_t id)
{
    if (sched == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        if (sched->subflows[i].in_use && sched->subflows[i].id == id) {
            return &sched->subflows[i];
        }
    }
    return NULL;
}

static void kira_mptcp_recalc_loss_ppm(kira_mptcp_subflow_t *sf)
{
    uint64_t total = sf->packets_acked + sf->packets_lost;
    if (total == 0ULL) {
        sf->loss_ppm = 0U;
        return;
    }
    uint64_t ppm = (sf->packets_lost * (uint64_t)KIRA_MPTCP_PPM_SCALE) / total;
    if (ppm > (uint64_t)KIRA_MPTCP_PPM_SCALE) {
        ppm = (uint64_t)KIRA_MPTCP_PPM_SCALE;
    }
    sf->loss_ppm = (uint32_t)ppm;
}

static void kira_mptcp_apply_rtt_ewma(kira_mptcp_subflow_t *sf,
                                      uint32_t sample_rtt_us,
                                      uint64_t now_us)
{
    if (!sf->rtt_initialized) {
        sf->srtt_us = sample_rtt_us;
        sf->rttvar_us = sample_rtt_us / 2U;
        sf->min_rtt_us = sample_rtt_us;
        sf->rtt_initialized = true;
    } else {
        uint32_t prev_srtt = sf->srtt_us;
        uint32_t abs_diff = (sample_rtt_us >= prev_srtt)
                                ? (sample_rtt_us - prev_srtt)
                                : (prev_srtt - sample_rtt_us);
        /* RFC 6298 style rttvar: 3/4 * rttvar + 1/4 * |srtt - sample| */
        sf->rttvar_us = (uint32_t)(((uint64_t)sf->rttvar_us * 3ULL + (uint64_t)abs_diff) / 4ULL);
        /* EWMA RTT smoothing: srtt = 7/8 * srtt + 1/8 * sample_rtt */
        sf->srtt_us = (uint32_t)(((uint64_t)prev_srtt * 7ULL + (uint64_t)sample_rtt_us) / 8ULL);
        if (sf->min_rtt_us == 0U || sample_rtt_us < sf->min_rtt_us) {
            sf->min_rtt_us = sample_rtt_us;
        }
    }
    if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }
}

/*
 * Return true if candidate `a` is strictly preferred over `b` within the same
 * eligibility tier:
 *   1. Lower srtt_us
 *   2. Lower loss_ppm
 *   3. Larger available CWND headroom
 *   4. Lower subflow id (deterministic tie-breaker)
 */
static bool kira_mptcp_is_better_candidate(const kira_mptcp_subflow_t *a,
                                           const kira_mptcp_subflow_t *b)
{
    if (a->srtt_us != b->srtt_us) {
        return a->srtt_us < b->srtt_us;
    }
    if (a->loss_ppm != b->loss_ppm) {
        return a->loss_ppm < b->loss_ppm;
    }
    uint32_t avail_a = (a->cwnd_bytes > a->in_flight_bytes)
                           ? (a->cwnd_bytes - a->in_flight_bytes)
                           : 0U;
    uint32_t avail_b = (b->cwnd_bytes > b->in_flight_bytes)
                           ? (b->cwnd_bytes - b->in_flight_bytes)
                           : 0U;
    if (avail_a != avail_b) {
        return avail_a > avail_b;
    }
    return a->id < b->id;
}

/*
 * Compute policy priority tier (lower is better):
 *   - MINRTT / REDUNDANT:
 *       tier 0: non-backup
 *       tier 1: backup
 *   - PREFER_UNMETERED (LowCost):
 *       tier 0: non-backup, unmetered (Ethernet / Wi-Fi)
 *       tier 1: non-backup, metered   (active 5G)
 *       tier 2: backup,     unmetered (standby Wi-Fi)
 *       tier 3: backup,     metered   (standby 5G)
 */
static uint32_t kira_mptcp_subflow_tier(kira_mptcp_policy_t policy,
                                        const kira_mptcp_subflow_t *sf)
{
    if (policy == KIRA_MPTCP_PREFER_UNMETERED) {
        uint32_t tier = sf->is_backup ? 2U : 0U;
        if (sf->is_metered) {
            tier += 1U;
        }
        return tier;
    }
    return sf->is_backup ? 1U : 0U;
}

static void kira_mptcp_record_active_switch(kira_mptcp_scheduler_t *sched,
                                            uint32_t chosen_id)
{
    if (sched->stats.active_subflow_id != 0U &&
        sched->stats.active_subflow_id != chosen_id) {
        sched->stats.subflow_switches += 1ULL;
    }
    sched->stats.active_subflow_id = chosen_id;
}

/* -------------------------------------------------------------------------
 * Lifecycle & configuration
 * ------------------------------------------------------------------------- */

int kira_mptcp_init(kira_mptcp_scheduler_t *sched, kira_mptcp_policy_t policy)
{
    if (sched == NULL || !kira_mptcp_valid_policy(policy)) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    memset(sched, 0, sizeof(*sched));
    sched->policy = policy;
    sched->fail_threshold = KIRA_MPTCP_DEFAULT_FAIL_THRESHOLD;
    return KIRA_MPTCP_OK;
}

int kira_mptcp_set_policy(kira_mptcp_scheduler_t *sched, kira_mptcp_policy_t policy)
{
    if (sched == NULL || !kira_mptcp_valid_policy(policy)) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    sched->policy = policy;
    return KIRA_MPTCP_OK;
}

kira_mptcp_policy_t kira_mptcp_get_policy(const kira_mptcp_scheduler_t *sched)
{
    if (sched == NULL) {
        return KIRA_MPTCP_MINRTT;
    }
    return sched->policy;
}

int kira_mptcp_set_fail_threshold(kira_mptcp_scheduler_t *sched, uint32_t threshold)
{
    if (sched == NULL || threshold == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    sched->fail_threshold = threshold;
    return KIRA_MPTCP_OK;
}

/* -------------------------------------------------------------------------
 * Subflow management
 * ------------------------------------------------------------------------- */

int kira_mptcp_add_subflow(kira_mptcp_scheduler_t *sched,
                           uint32_t id,
                           const char *ifname,
                           uint32_t initial_srtt_us,
                           uint32_t cwnd_bytes,
                           bool is_backup,
                           bool is_metered)
{
    if (sched == NULL || id == 0U || ifname == NULL || ifname[0] == '\0') {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    if (kira_mptcp_find_const(sched, id) != NULL) {
        return KIRA_MPTCP_ERR_DUPLICATE_ID;
    }

    size_t slot = KIRA_MPTCP_MAX_SUBFLOWS;
    for (size_t i = 0U; i < KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        if (!sched->subflows[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == KIRA_MPTCP_MAX_SUBFLOWS) {
        return KIRA_MPTCP_ERR_FULL;
    }

    kira_mptcp_subflow_t *sf = &sched->subflows[slot];
    memset(sf, 0, sizeof(*sf));
    sf->id = id;

    size_t name_len = strlen(ifname);
    if (name_len >= KIRA_MPTCP_IFNAME_MAX) {
        name_len = KIRA_MPTCP_IFNAME_MAX - 1U;
    }
    memcpy(sf->ifname, ifname, name_len);
    sf->ifname[name_len] = '\0';

    if (initial_srtt_us > 0U) {
        sf->srtt_us = initial_srtt_us;
        sf->min_rtt_us = initial_srtt_us;
        sf->rttvar_us = initial_srtt_us / 2U;
        sf->rtt_initialized = true;
    } else {
        sf->srtt_us = KIRA_MPTCP_DEFAULT_INIT_SRTT_US;
        sf->min_rtt_us = 0U;
        sf->rttvar_us = KIRA_MPTCP_DEFAULT_INIT_SRTT_US / 2U;
        sf->rtt_initialized = false;
    }

    sf->cwnd_bytes = (cwnd_bytes > 0U) ? cwnd_bytes : KIRA_MPTCP_DEFAULT_CWND_BYTES;
    sf->in_flight_bytes = 0U;
    sf->loss_ppm = 0U;
    sf->is_up = true;
    sf->is_backup = is_backup;
    sf->is_metered = is_metered;
    sf->in_use = true;
    sf->state = KIRA_MPTCP_SF_UP;

    sched->subflow_count += 1U;
    return KIRA_MPTCP_OK;
}

int kira_mptcp_remove_subflow(kira_mptcp_scheduler_t *sched, uint32_t id)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }
    memset(sf, 0, sizeof(*sf));
    if (sched->subflow_count > 0U) {
        sched->subflow_count -= 1U;
    }
    if (sched->stats.active_subflow_id == id) {
        sched->stats.active_subflow_id = 0U;
    }
    return KIRA_MPTCP_OK;
}

const kira_mptcp_subflow_t *kira_mptcp_get_subflow(const kira_mptcp_scheduler_t *sched,
                                                   uint32_t id)
{
    if (sched == NULL || id == 0U) {
        return NULL;
    }
    return kira_mptcp_find_const(sched, id);
}

size_t kira_mptcp_count_subflows(const kira_mptcp_scheduler_t *sched)
{
    if (sched == NULL) {
        return 0U;
    }
    return (size_t)sched->subflow_count;
}

size_t kira_mptcp_count_up_subflows(const kira_mptcp_scheduler_t *sched)
{
    if (sched == NULL) {
        return 0U;
    }
    size_t up = 0U;
    for (size_t i = 0U; i < KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        if (sched->subflows[i].in_use && sched->subflows[i].is_up) {
            up += 1U;
        }
    }
    return up;
}

/* -------------------------------------------------------------------------
 * Subflow state, RTT, congestion, and failover/recovery updates
 * ------------------------------------------------------------------------- */

int kira_mptcp_set_link_state(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              bool is_up,
                              uint64_t now_us)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }

    if (sf->is_up && !is_up) {
        sf->is_up = false;
        sf->state = KIRA_MPTCP_SF_DOWN;
        sf->failover_count += 1U;
        sched->stats.total_failovers += 1ULL;
    } else if (!sf->is_up && is_up) {
        sf->is_up = true;
        sf->state = KIRA_MPTCP_SF_UP;
        sf->consecutive_failures = 0U;
        sf->recovery_count += 1U;
        sched->stats.total_recoveries += 1ULL;
    }

    if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }
    return KIRA_MPTCP_OK;
}

int kira_mptcp_set_flags(kira_mptcp_scheduler_t *sched,
                         uint32_t id,
                         bool is_backup,
                         bool is_metered)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }
    sf->is_backup = is_backup;
    sf->is_metered = is_metered;
    return KIRA_MPTCP_OK;
}

int kira_mptcp_update_cwnd(kira_mptcp_scheduler_t *sched,
                           uint32_t id,
                           uint32_t cwnd_bytes)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }
    sf->cwnd_bytes = cwnd_bytes;
    return KIRA_MPTCP_OK;
}

int kira_mptcp_update_rtt(kira_mptcp_scheduler_t *sched,
                          uint32_t id,
                          uint32_t sample_rtt_us,
                          uint64_t now_us)
{
    if (sched == NULL || id == 0U || sample_rtt_us == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }
    kira_mptcp_apply_rtt_ewma(sf, sample_rtt_us, now_us);
    return KIRA_MPTCP_OK;
}

int kira_mptcp_on_packet_sent(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              uint32_t packet_bytes,
                              uint64_t now_us)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }
    uint64_t next_inflight = (uint64_t)sf->in_flight_bytes + (uint64_t)packet_bytes;
    sf->in_flight_bytes = (next_inflight > UINT32_MAX) ? UINT32_MAX : (uint32_t)next_inflight;
    sf->packets_scheduled += 1ULL;
    sf->bytes_scheduled += (uint64_t)packet_bytes;
    if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }
    return KIRA_MPTCP_OK;
}

int kira_mptcp_on_packet_acked(kira_mptcp_scheduler_t *sched,
                               uint32_t id,
                               uint32_t acked_bytes,
                               uint32_t sample_rtt_us,
                               uint64_t now_us)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }

    if (acked_bytes >= sf->in_flight_bytes) {
        sf->in_flight_bytes = 0U;
    } else {
        sf->in_flight_bytes -= acked_bytes;
    }

    sf->packets_acked += 1ULL;
    sf->bytes_acked += (uint64_t)acked_bytes;
    sf->consecutive_failures = 0U;

    /* Automatic recovery if this subflow had previously failed on timeouts */
    if (!sf->is_up && sf->state == KIRA_MPTCP_SF_FAILED) {
        sf->is_up = true;
        sf->state = KIRA_MPTCP_SF_UP;
        sf->recovery_count += 1U;
        sched->stats.total_recoveries += 1ULL;
    }

    if (sample_rtt_us > 0U) {
        kira_mptcp_apply_rtt_ewma(sf, sample_rtt_us, now_us);
    } else if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }

    kira_mptcp_recalc_loss_ppm(sf);
    return KIRA_MPTCP_OK;
}

int kira_mptcp_on_packet_lost(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              uint32_t lost_bytes,
                              uint64_t now_us)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }

    if (lost_bytes >= sf->in_flight_bytes) {
        sf->in_flight_bytes = 0U;
    } else {
        sf->in_flight_bytes -= lost_bytes;
    }

    sf->packets_lost += 1ULL;
    kira_mptcp_recalc_loss_ppm(sf);

    if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }
    return KIRA_MPTCP_OK;
}

int kira_mptcp_on_timeout(kira_mptcp_scheduler_t *sched,
                          uint32_t id,
                          uint64_t now_us)
{
    if (sched == NULL || id == 0U) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    kira_mptcp_subflow_t *sf = kira_mptcp_find_mut(sched, id);
    if (sf == NULL) {
        return KIRA_MPTCP_ERR_NOT_FOUND;
    }

    sf->consecutive_failures += 1U;
    sf->packets_lost += 1ULL;
    kira_mptcp_recalc_loss_ppm(sf);

    if (sf->is_up && sf->consecutive_failures >= sched->fail_threshold) {
        sf->is_up = false;
        sf->state = KIRA_MPTCP_SF_FAILED;
        sf->failover_count += 1U;
        sched->stats.total_failovers += 1ULL;
    }

    if (now_us > 0ULL) {
        sf->last_activity_us = now_us;
    }
    return KIRA_MPTCP_OK;
}

/* -------------------------------------------------------------------------
 * Packet scheduling
 * ------------------------------------------------------------------------- */

bool kira_mptcp_has_cwnd_space(const kira_mptcp_subflow_t *sf, uint32_t packet_bytes)
{
    if (sf == NULL || !sf->in_use || !sf->is_up) {
        return false;
    }
    if (sf->in_flight_bytes >= sf->cwnd_bytes) {
        return false;
    }
    if (packet_bytes > 0U) {
        uint64_t projected = (uint64_t)sf->in_flight_bytes + (uint64_t)packet_bytes;
        if (projected > (uint64_t)sf->cwnd_bytes) {
            return false;
        }
    }
    return true;
}

int kira_mptcp_schedule(kira_mptcp_scheduler_t *sched,
                        uint32_t packet_bytes,
                        kira_mptcp_selection_t *out_sel)
{
    if (sched == NULL || out_sel == NULL) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    memset(out_sel, 0, sizeof(*out_sel));

    const kira_mptcp_subflow_t *eligible[KIRA_MPTCP_MAX_SUBFLOWS];
    uint32_t tiers[KIRA_MPTCP_MAX_SUBFLOWS];
    size_t n_eligible = 0U;
    uint32_t best_tier = UINT32_MAX;

    for (size_t i = 0U; i < KIRA_MPTCP_MAX_SUBFLOWS; ++i) {
        const kira_mptcp_subflow_t *sf = &sched->subflows[i];
        if (!kira_mptcp_has_cwnd_space(sf, packet_bytes)) {
            continue;
        }
        uint32_t tier = kira_mptcp_subflow_tier(sched->policy, sf);
        eligible[n_eligible] = sf;
        tiers[n_eligible] = tier;
        n_eligible += 1U;
        if (tier < best_tier) {
            best_tier = tier;
        }
    }

    if (n_eligible == 0U) {
        sched->stats.no_subflow_errors += 1ULL;
        return KIRA_MPTCP_ERR_NO_SUBFLOW;
    }

    /* Filter to the highest-priority (lowest tier) eligible candidates */
    const kira_mptcp_subflow_t *tier_cands[KIRA_MPTCP_MAX_SUBFLOWS];
    size_t n_tier = 0U;
    for (size_t i = 0U; i < n_eligible; ++i) {
        if (tiers[i] == best_tier) {
            tier_cands[n_tier++] = eligible[i];
        }
    }

    /* Sort tier candidates by lowest SRTT (and tie-breakers) using insertion sort */
    for (size_t i = 1U; i < n_tier; ++i) {
        const kira_mptcp_subflow_t *key = tier_cands[i];
        size_t j = i;
        while (j > 0U && kira_mptcp_is_better_candidate(key, tier_cands[j - 1U])) {
            tier_cands[j] = tier_cands[j - 1U];
            j -= 1U;
        }
        tier_cands[j] = key;
    }

    if (sched->policy == KIRA_MPTCP_REDUNDANT) {
        for (size_t i = 0U; i < n_tier; ++i) {
            out_sel->subflow_ids[i] = tier_cands[i]->id;
            if (tier_cands[i]->is_backup) {
                out_sel->used_backup = true;
            }
            if (tier_cands[i]->is_metered) {
                out_sel->used_metered = true;
            }
        }
        out_sel->count = n_tier;
        sched->stats.redundant_dispatches += 1ULL;
    } else {
        const kira_mptcp_subflow_t *best = tier_cands[0];
        out_sel->subflow_ids[0] = best->id;
        out_sel->count = 1U;
        out_sel->used_backup = best->is_backup;
        out_sel->used_metered = best->is_metered;
    }

    sched->stats.total_selections += 1ULL;
    if (out_sel->used_backup) {
        sched->stats.backup_fallbacks += 1ULL;
    } else {
        sched->stats.primary_selections += 1ULL;
    }
    if (out_sel->used_metered) {
        sched->stats.metered_fallbacks += 1ULL;
    }

    kira_mptcp_record_active_switch(sched, out_sel->subflow_ids[0]);
    return KIRA_MPTCP_OK;
}

int kira_mptcp_select_subflow(kira_mptcp_scheduler_t *sched,
                              uint32_t packet_bytes,
                              uint32_t *out_subflow_id)
{
    if (sched == NULL || out_subflow_id == NULL) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    *out_subflow_id = 0U;

    kira_mptcp_selection_t sel;
    int rc = kira_mptcp_schedule(sched, packet_bytes, &sel);
    if (rc != KIRA_MPTCP_OK) {
        return rc;
    }

    if (sched->policy == KIRA_MPTCP_REDUNDANT && sel.count > 1U) {
        /* Distribute single-target calls across redundant candidates */
        size_t idx = (size_t)(sched->rr_cursor % (uint32_t)sel.count);
        sched->rr_cursor += 1U;
        *out_subflow_id = sel.subflow_ids[idx];
    } else {
        *out_subflow_id = sel.subflow_ids[0];
    }
    return KIRA_MPTCP_OK;
}

/* -------------------------------------------------------------------------
 * Telemetry & string helpers
 * ------------------------------------------------------------------------- */

int kira_mptcp_get_stats(const kira_mptcp_scheduler_t *sched,
                         kira_mptcp_stats_t *out_stats)
{
    if (sched == NULL || out_stats == NULL) {
        return KIRA_MPTCP_ERR_INVALID_ARG;
    }
    *out_stats = sched->stats;
    return KIRA_MPTCP_OK;
}

const char *kira_mptcp_policy_name(kira_mptcp_policy_t policy)
{
    switch (policy) {
    case KIRA_MPTCP_MINRTT:
        return "MinRTT";
    case KIRA_MPTCP_REDUNDANT:
        return "Redundant";
    case KIRA_MPTCP_PREFER_UNMETERED:
        return "PreferUnmetered";
    default:
        return "Unknown";
    }
}

const char *kira_mptcp_status_str(int status)
{
    switch (status) {
    case KIRA_MPTCP_OK:
        return "OK";
    case KIRA_MPTCP_ERR_INVALID_ARG:
        return "INVALID_ARG";
    case KIRA_MPTCP_ERR_FULL:
        return "FULL";
    case KIRA_MPTCP_ERR_NOT_FOUND:
        return "NOT_FOUND";
    case KIRA_MPTCP_ERR_DUPLICATE_ID:
        return "DUPLICATE_ID";
    case KIRA_MPTCP_ERR_NO_SUBFLOW:
        return "NO_SUBFLOW";
    default:
        return "UNKNOWN";
    }
}
