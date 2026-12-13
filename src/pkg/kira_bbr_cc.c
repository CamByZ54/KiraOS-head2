#include "kira_bbr_cc.h"

#include <string.h>

/*
 * Standard BBRv1 8-phase PROBE_BW pacing gain cycle in milli-units (1000 == 1.0x):
 *   Phase 0: 1.25x (probe for more bandwidth)
 *   Phase 1: 0.75x (drain any queue created during probe)
 *   Phases 2..7: 1.00x (cruise at estimated bottleneck bandwidth)
 */
static const uint32_t k_probe_bw_gains_milli[KIRA_BBR_CYCLE_LEN] = {
    1250U, 750U, 1000U, 1000U, 1000U, 1000U, 1000U, 1000U
};

/*
 * Overflow-safe pure C11 floor((a * b) / d) without 128-bit compiler extensions.
 * Saturates to UINT64_MAX if the exact quotient exceeds UINT64_MAX.
 */
static uint64_t kira_bbr_mul_div_u64(uint64_t a, uint64_t b, uint64_t d) {
    if (a == 0ULL || b == 0ULL || d == 0ULL) {
        return 0ULL;
    }
    if (a <= UINT64_MAX / b) {
        return (a * b) / d;
    }

    /* Compute exact 128-bit product (hi, lo) = a * b via 32-bit limbs */
    uint64_t a_lo = a & 0xFFFFFFFFULL;
    uint64_t a_hi = a >> 32U;
    uint64_t b_lo = b & 0xFFFFFFFFULL;
    uint64_t b_hi = b >> 32U;

    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;

    uint64_t mid = (p0 >> 32U) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    uint64_t lo  = (p0 & 0xFFFFFFFFULL) | (mid << 32U);
    uint64_t hi  = p3 + (p1 >> 32U) + (p2 >> 32U) + (mid >> 32U);

    if (hi >= d) {
        return UINT64_MAX;
    }

    /* Binary long division of (hi, lo) by d */
    uint64_t q = 0ULL;
    uint64_t r = hi;
    for (int i = 63; i >= 0; --i) {
        bool msb_r = (r >> 63U) != 0ULL;
        r = (r << 1U) | ((lo >> (unsigned)i) & 1ULL);
        if (msb_r || r >= d) {
            r -= d;
            q |= (1ULL << (unsigned)i);
        }
    }
    return q;
}

static uint64_t kira_bbr_min_cwnd_bytes(const kira_bbr_cc_t *cc) {
    return (uint64_t)KIRA_BBR_MIN_CWND_PACKETS * (uint64_t)cc->mss;
}

/*
 * Kathleen Nichols 3-sample windowed-max filter (Linux minmax_running_max).
 */
static void kira_bbr_minmax_reset(kira_bbr_minmax_t *m, uint64_t bw_bps, uint64_t round) {
    m->s[0].bw_bps = bw_bps;
    m->s[0].round  = round;
    m->s[1]        = m->s[0];
    m->s[2]        = m->s[0];
}

static uint64_t kira_bbr_minmax_update(kira_bbr_minmax_t *m, uint64_t bw_bps, uint64_t round) {
    if (m->s[0].bw_bps == 0ULL ||
        bw_bps >= m->s[0].bw_bps ||
        (round >= m->s[2].round && (round - m->s[2].round) > m->window_rounds)) {
        kira_bbr_minmax_reset(m, bw_bps, round);
        return m->s[0].bw_bps;
    }

    if (bw_bps >= m->s[1].bw_bps) {
        m->s[1].bw_bps = bw_bps;
        m->s[1].round  = round;
        m->s[2]        = m->s[1];
    } else if (bw_bps >= m->s[2].bw_bps) {
        m->s[2].bw_bps = bw_bps;
        m->s[2].round  = round;
    }

    uint64_t dt = (round >= m->s[0].round) ? (round - m->s[0].round) : 0ULL;
    if (dt > m->window_rounds) {
        m->s[0]        = m->s[1];
        m->s[1]        = m->s[2];
        m->s[2].bw_bps = bw_bps;
        m->s[2].round  = round;
        if (round >= m->s[0].round && (round - m->s[0].round) > m->window_rounds) {
            m->s[0]        = m->s[1];
            m->s[1]        = m->s[2];
            m->s[2].bw_bps = bw_bps;
            m->s[2].round  = round;
        }
    } else if (m->s[1].round == m->s[0].round && dt > (m->window_rounds / 4ULL)) {
        m->s[2].bw_bps = bw_bps;
        m->s[2].round  = round;
        m->s[1]        = m->s[2];
    } else if (m->s[2].round == m->s[1].round && dt > (m->window_rounds / 2ULL)) {
        m->s[2].bw_bps = bw_bps;
        m->s[2].round  = round;
    }

    return m->s[0].bw_bps;
}

static void kira_bbr_update_pacing_rate(kira_bbr_cc_t *cc) {
    uint64_t base_bw_bps = cc->btl_bw_bps;
    if (base_bw_bps == 0ULL) {
        /* Fallback before first delivery-rate sample: cwnd / rtt */
        uint64_t rtt_us = (cc->has_rt_prop && cc->rt_prop_us > 0ULL)
                              ? cc->rt_prop_us
                              : KIRA_BBR_DEFAULT_INIT_RTT_US;
        uint64_t cwnd_bits = (cc->cwnd_bytes <= UINT64_MAX / 8ULL)
                                 ? (cc->cwnd_bytes * 8ULL)
                                 : UINT64_MAX;
        base_bw_bps = kira_bbr_mul_div_u64(cwnd_bits, 1000000ULL, rtt_us);
    }
    cc->pacing_rate_bps = kira_bbr_mul_div_u64(base_bw_bps,
                                               (uint64_t)cc->pacing_gain_milli,
                                               (uint64_t)KIRA_BBR_GAIN_SCALE);
}

static void kira_bbr_update_cwnd(kira_bbr_cc_t *cc) {
    uint64_t min_cwnd = kira_bbr_min_cwnd_bytes(cc);
    if (cc->state == KIRA_BBR_STATE_PROBE_RTT) {
        cc->cwnd_bytes = min_cwnd;
        return;
    }

    if (cc->btl_bw_bps == 0ULL || !cc->has_rt_prop || cc->rt_prop_us == 0ULL) {
        uint64_t init_cwnd = (uint64_t)KIRA_BBR_INIT_CWND_PACKETS * (uint64_t)cc->mss;
        cc->cwnd_bytes = (init_cwnd > min_cwnd) ? init_cwnd : min_cwnd;
        return;
    }

    cc->cwnd_bytes = kira_bbr_target_cwnd(cc, cc->cwnd_gain_milli);
}

static void kira_bbr_enter_startup(kira_bbr_cc_t *cc) {
    if (cc->state != KIRA_BBR_STATE_STARTUP) {
        cc->state_transitions++;
    }
    cc->state             = KIRA_BBR_STATE_STARTUP;
    cc->pacing_gain_milli = KIRA_BBR_HIGH_GAIN_MILLI;
    cc->cwnd_gain_milli   = KIRA_BBR_HIGH_GAIN_MILLI;
}

static void kira_bbr_enter_drain(kira_bbr_cc_t *cc) {
    if (cc->state != KIRA_BBR_STATE_DRAIN) {
        cc->state_transitions++;
    }
    cc->state             = KIRA_BBR_STATE_DRAIN;
    cc->pacing_gain_milli = KIRA_BBR_DRAIN_GAIN_MILLI;
    cc->cwnd_gain_milli   = KIRA_BBR_HIGH_GAIN_MILLI;
}

static void kira_bbr_enter_probe_bw(kira_bbr_cc_t *cc, uint64_t now_us) {
    if (cc->state != KIRA_BBR_STATE_PROBE_BW) {
        cc->state_transitions++;
    }
    cc->state             = KIRA_BBR_STATE_PROBE_BW;
    cc->cycle_index       = 0U;
    cc->cycle_stamp_us    = now_us;
    cc->pacing_gain_milli = k_probe_bw_gains_milli[0];
    cc->cwnd_gain_milli   = KIRA_BBR_CWND_GAIN_MILLI;
}

static void kira_bbr_enter_probe_rtt(kira_bbr_cc_t *cc) {
    if (cc->state != KIRA_BBR_STATE_PROBE_RTT) {
        cc->prior_cwnd_bytes = cc->cwnd_bytes;
        cc->state_transitions++;
    }
    cc->state                   = KIRA_BBR_STATE_PROBE_RTT;
    cc->pacing_gain_milli       = KIRA_BBR_UNIT_GAIN_MILLI;
    cc->cwnd_gain_milli         = KIRA_BBR_UNIT_GAIN_MILLI;
    cc->probe_rtt_done_stamp_us = 0ULL;
    cc->probe_rtt_round_done    = false;
}

static void kira_bbr_update_bw(kira_bbr_cc_t *cc, const kira_bbr_ack_sample_t *sample) {
    cc->round_start = false;
    cc->delivered_total_bytes += sample->delivered_delta_bytes;

    if (cc->delivered_total_bytes >= cc->next_round_delivered) {
        cc->round_count++;
        cc->round_start = true;
        uint64_t round_step = (sample->inflight_bytes > (uint64_t)cc->mss)
                                  ? sample->inflight_bytes
                                  : (uint64_t)cc->mss;
        cc->next_round_delivered = cc->delivered_total_bytes + round_step;
    }

    if (sample->delivered_delta_bytes > 0ULL && sample->delivery_interval_us > 0ULL) {
        /* bw_bps = delivered_delta_bytes * 8 * 1,000,000 / delivery_interval_us */
        uint64_t bw_bps = kira_bbr_mul_div_u64(sample->delivered_delta_bytes,
                                               8000000ULL,
                                               sample->delivery_interval_us);
        if (!sample->is_app_limited || bw_bps >= cc->btl_bw_bps) {
            cc->btl_bw_bps = kira_bbr_minmax_update(&cc->bw_filter, bw_bps, cc->round_count);
        }
    }
}

static void kira_bbr_check_full_bw_reached(kira_bbr_cc_t *cc,
                                           const kira_bbr_ack_sample_t *sample) {
    if (cc->filled_pipe || !cc->round_start || sample->is_app_limited) {
        return;
    }

    if (cc->btl_bw_bps == 0ULL) {
        return;
    }

    if (cc->full_bw_bps == 0ULL) {
        cc->full_bw_bps   = cc->btl_bw_bps;
        cc->full_bw_count = 0U;
        return;
    }

    /* Require >= 25% bandwidth increase (btl_bw_bps >= 1.25 * full_bw_bps) */
    uint64_t threshold_bps = kira_bbr_mul_div_u64(cc->full_bw_bps,
                                                  KIRA_BBR_FULL_BW_THRESH_NUM,
                                                  KIRA_BBR_FULL_BW_THRESH_DEN);
    if (cc->btl_bw_bps >= threshold_bps) {
        cc->full_bw_bps   = cc->btl_bw_bps;
        cc->full_bw_count = 0U;
    } else {
        cc->full_bw_count++;
        if (cc->full_bw_count >= KIRA_BBR_FULL_BW_ROUNDS) {
            cc->filled_pipe = true;
        }
    }
}

static void kira_bbr_update_cycle_phase(kira_bbr_cc_t *cc,
                                        const kira_bbr_ack_sample_t *sample) {
    if (cc->state != KIRA_BBR_STATE_PROBE_BW) {
        return;
    }

    uint64_t elapsed_us = (sample->now_us >= cc->cycle_stamp_us)
                              ? (sample->now_us - cc->cycle_stamp_us)
                              : 0ULL;
    uint64_t phase_len_us = (cc->has_rt_prop && cc->rt_prop_us > 0ULL)
                                ? cc->rt_prop_us
                                : KIRA_BBR_DEFAULT_INIT_RTT_US;

    bool advance = (elapsed_us >= phase_len_us);
    if (!advance) {
        if (cc->pacing_gain_milli > KIRA_BBR_UNIT_GAIN_MILLI && sample->lost_bytes > 0ULL) {
            /* Cut probe-up phase short if loss occurs */
            advance = true;
        } else if (cc->pacing_gain_milli < KIRA_BBR_UNIT_GAIN_MILLI &&
                   sample->inflight_bytes <= kira_bbr_bdp_bytes(cc)) {
            /* Drain phase done early once inflight drops to BDP */
            advance = true;
        }
    }

    if (advance) {
        cc->cycle_index       = (cc->cycle_index + 1U) % KIRA_BBR_CYCLE_LEN;
        cc->cycle_stamp_us    = sample->now_us;
        cc->pacing_gain_milli = k_probe_bw_gains_milli[cc->cycle_index];
    }
}

static void kira_bbr_update_min_rtt(kira_bbr_cc_t *cc, const kira_bbr_ack_sample_t *sample) {
    bool expired = cc->has_rt_prop &&
                   (sample->now_us >= cc->rt_prop_stamp_us) &&
                   ((sample->now_us - cc->rt_prop_stamp_us) > KIRA_BBR_RTPROP_FILTER_LEN_US);

    if (sample->rtt_us > 0ULL) {
        if (!cc->has_rt_prop) {
            cc->rt_prop_us       = sample->rtt_us;
            cc->rt_prop_stamp_us = sample->now_us;
            cc->has_rt_prop      = true;
            cc->rt_prop_expired  = false;
        } else if (sample->rtt_us <= cc->rt_prop_us) {
            cc->rt_prop_us       = sample->rtt_us;
            cc->rt_prop_stamp_us = sample->now_us;
            if (expired && cc->state != KIRA_BBR_STATE_PROBE_RTT) {
                cc->rt_prop_expired = true;
            } else {
                cc->rt_prop_expired = false;
            }
        } else if (expired) {
            cc->rt_prop_expired = true;
            if (cc->state == KIRA_BBR_STATE_PROBE_RTT) {
                cc->rt_prop_us       = sample->rtt_us;
                cc->rt_prop_stamp_us = sample->now_us;
            }
        }
    } else if (expired) {
        cc->rt_prop_expired = true;
    }

    if (cc->rt_prop_expired && cc->state != KIRA_BBR_STATE_PROBE_RTT) {
        kira_bbr_enter_probe_rtt(cc);
        return;
    }

    if (cc->state == KIRA_BBR_STATE_PROBE_RTT) {
        uint64_t min_cwnd = kira_bbr_min_cwnd_bytes(cc);
        if (cc->probe_rtt_done_stamp_us == 0ULL) {
            if (sample->inflight_bytes <= min_cwnd) {
                cc->probe_rtt_done_stamp_us = sample->now_us + KIRA_BBR_PROBE_RTT_DURATION_US;
                cc->probe_rtt_round_done    = false;
                uint64_t step = (sample->inflight_bytes > (uint64_t)cc->mss)
                                    ? sample->inflight_bytes
                                    : (uint64_t)cc->mss;
                cc->next_round_delivered = cc->delivered_total_bytes + step;
            }
        } else {
            if (cc->round_start) {
                cc->probe_rtt_round_done = true;
            }
            if (cc->probe_rtt_round_done && sample->now_us >= cc->probe_rtt_done_stamp_us) {
                cc->rt_prop_stamp_us = sample->now_us;
                cc->rt_prop_expired  = false;
                if (cc->filled_pipe) {
                    kira_bbr_enter_probe_bw(cc, sample->now_us);
                } else {
                    kira_bbr_enter_startup(cc);
                }
            }
        }
    }
}

kira_bbr_status_t kira_bbr_init(kira_bbr_cc_t *cc, uint32_t mss, uint64_t now_us) {
    if (cc == NULL) {
        return KIRA_BBR_ERR_INVALID_ARG;
    }
    memset(cc, 0, sizeof(*cc));
    cc->mss = (mss > 0U) ? mss : KIRA_BBR_DEFAULT_MSS;
    kira_bbr_reset(cc, now_us);
    return KIRA_BBR_OK;
}

void kira_bbr_reset(kira_bbr_cc_t *cc, uint64_t now_us) {
    if (cc == NULL) {
        return;
    }
    uint32_t saved_mss = (cc->mss > 0U) ? cc->mss : KIRA_BBR_DEFAULT_MSS;
    memset(cc, 0, sizeof(*cc));

    cc->mss                     = saved_mss;
    cc->state                   = KIRA_BBR_STATE_STARTUP;
    cc->rt_prop_stamp_us        = now_us;
    cc->bw_filter.window_rounds = KIRA_BBR_BW_WINDOW_ROUNDS;
    cc->next_round_delivered    = (uint64_t)saved_mss;
    cc->pacing_gain_milli       = KIRA_BBR_HIGH_GAIN_MILLI;
    cc->cwnd_gain_milli         = KIRA_BBR_HIGH_GAIN_MILLI;
    cc->cycle_stamp_us          = now_us;
    cc->next_send_time_us       = now_us;

    kira_bbr_update_cwnd(cc);
    kira_bbr_update_pacing_rate(cc);
}

kira_bbr_status_t kira_bbr_on_ack(kira_bbr_cc_t *cc, const kira_bbr_ack_sample_t *sample) {
    if (cc == NULL || sample == NULL) {
        return KIRA_BBR_ERR_INVALID_ARG;
    }

    cc->total_acks++;
    cc->total_lost_bytes += sample->lost_bytes;

    /* 1. Update delivery-rate windowed max filter & round counter */
    kira_bbr_update_bw(cc, sample);

    /* 2. Check STARTUP -> DRAIN -> PROBE_BW transitions */
    if (cc->state == KIRA_BBR_STATE_STARTUP) {
        kira_bbr_check_full_bw_reached(cc, sample);
        if (cc->filled_pipe) {
            kira_bbr_enter_drain(cc);
        }
    } else if (cc->state == KIRA_BBR_STATE_DRAIN) {
        if (sample->inflight_bytes <= kira_bbr_bdp_bytes(cc)) {
            kira_bbr_enter_probe_bw(cc, sample->now_us);
        }
    } else if (cc->state == KIRA_BBR_STATE_PROBE_BW) {
        kira_bbr_update_cycle_phase(cc, sample);
    }

    /* 3. Update min-RTT filter & handle PROBE_RTT entry / exit */
    kira_bbr_update_min_rtt(cc, sample);

    /* 4. Recompute congestion window and pacing rate */
    kira_bbr_update_cwnd(cc);
    kira_bbr_update_pacing_rate(cc);

    return KIRA_BBR_OK;
}

uint64_t kira_bbr_bdp_bytes(const kira_bbr_cc_t *cc) {
    if (cc == NULL || cc->btl_bw_bps == 0ULL || !cc->has_rt_prop || cc->rt_prop_us == 0ULL) {
        return 0ULL;
    }
    /* BDP (bytes) = btl_bw_bps * rt_prop_us / (8 bits/byte * 1,000,000 us/s) */
    return kira_bbr_mul_div_u64(cc->btl_bw_bps, cc->rt_prop_us, 8000000ULL);
}

uint64_t kira_bbr_target_cwnd(const kira_bbr_cc_t *cc, uint32_t cwnd_gain_milli) {
    if (cc == NULL) {
        return 0ULL;
    }
    uint64_t min_cwnd = kira_bbr_min_cwnd_bytes(cc);
    uint64_t bdp      = kira_bbr_bdp_bytes(cc);
    uint64_t scaled   = kira_bbr_mul_div_u64(bdp,
                                             (uint64_t)cwnd_gain_milli,
                                             (uint64_t)KIRA_BBR_GAIN_SCALE);
    return (scaled > min_cwnd) ? scaled : min_cwnd;
}

uint64_t kira_bbr_cwnd_bytes(const kira_bbr_cc_t *cc) {
    return (cc != NULL) ? cc->cwnd_bytes : 0ULL;
}

uint64_t kira_bbr_pacing_rate_bps(const kira_bbr_cc_t *cc) {
    return (cc != NULL) ? cc->pacing_rate_bps : 0ULL;
}

uint64_t kira_bbr_pacing_delay_us(const kira_bbr_cc_t *cc, uint32_t packet_bytes) {
    if (cc == NULL || packet_bytes == 0U) {
        return 0ULL;
    }
    uint64_t rate_bps = cc->pacing_rate_bps;
    if (rate_bps == 0ULL) {
        return 0ULL;
    }
    /* delay_us = packet_bytes * 8 * 1,000,000 / pacing_rate_bps */
    return kira_bbr_mul_div_u64((uint64_t)packet_bytes, 8000000ULL, rate_bps);
}

uint64_t kira_bbr_pacer_on_send(kira_bbr_cc_t *cc, uint32_t packet_bytes, uint64_t now_us) {
    if (cc == NULL) {
        return now_us;
    }
    uint64_t delay_us = kira_bbr_pacing_delay_us(cc, packet_bytes);
    uint64_t base_us  = (now_us > cc->next_send_time_us) ? now_us : cc->next_send_time_us;
    cc->next_send_time_us = base_us + delay_us;
    cc->total_packets_paced++;
    cc->total_bytes_paced += (uint64_t)packet_bytes;
    return cc->next_send_time_us;
}

bool kira_bbr_can_send(const kira_bbr_cc_t *cc,
                       uint64_t inflight_bytes,
                       uint32_t packet_bytes,
                       uint64_t now_us) {
    if (cc == NULL) {
        return false;
    }
    if (now_us < cc->next_send_time_us) {
        return false;
    }
    if (inflight_bytes > cc->cwnd_bytes) {
        return false;
    }
    return (uint64_t)packet_bytes <= (cc->cwnd_bytes - inflight_bytes);
}

const char *kira_bbr_state_name(kira_bbr_state_t state) {
    switch (state) {
        case KIRA_BBR_STATE_STARTUP:   return "STARTUP";
        case KIRA_BBR_STATE_DRAIN:     return "DRAIN";
        case KIRA_BBR_STATE_PROBE_BW:  return "PROBE_BW";
        case KIRA_BBR_STATE_PROBE_RTT: return "PROBE_RTT";
        default:                       return "UNKNOWN";
    }
}

uint32_t kira_bbr_probe_bw_gain_milli(uint32_t cycle_index) {
    return k_probe_bw_gains_milli[cycle_index % KIRA_BBR_CYCLE_LEN];
}
