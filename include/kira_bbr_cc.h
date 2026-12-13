#ifndef KIRA_BBR_CC_H
#define KIRA_BBR_CC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.7.0 BBR-style Bottleneck-Bandwidth & Min-RTT Congestion Controller
 * and Per-Packet Pacer for QUIC / TCP networking.
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - Kathleen Nichols windowed-max delivery-rate filter (btl_bw_bps, 10 RTT rounds)
 *   - Windowed min-RTT propagation delay filter (rt_prop_us, 10s expiry window)
 *   - BBR state machine:
 *       STARTUP   (2.89x pacing & cwnd gain; exits on <25% bw growth for 3 rounds)
 *       DRAIN     (0.346x pacing gain; exits when inflight <= BDP)
 *       PROBE_BW  (8-phase pacing gain cycle: 1.25, 0.75, 1, 1, 1, 1, 1, 1; 2.0x cwnd)
 *       PROBE_RTT (entered after 10s without fresh min-RTT; caps cwnd to 4*MSS for 200ms)
 *   - Exact cwnd calculation: max(4 * mss, cwnd_gain * BDP)
 *   - Per-packet pacing interval: kira_bbr_pacing_delay_us(cc, packet_bytes)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Version & protocol defaults */
#define KIRA_BBR_VERSION_MAJOR          2U
#define KIRA_BBR_VERSION_MINOR          7U
#define KIRA_BBR_VERSION_PATCH          0U

#define KIRA_BBR_DEFAULT_MSS            1200U       /* RFC 9000 QUIC default max datagram */
#define KIRA_BBR_MIN_CWND_PACKETS       4U          /* Minimum cwnd = 4 * MSS */
#define KIRA_BBR_INIT_CWND_PACKETS      10U         /* Initial cwnd = 10 * MSS (RFC 6928) */

/* Fixed-point milli-gain scale (1000 == 1.000x) */
#define KIRA_BBR_GAIN_SCALE             1000U
#define KIRA_BBR_HIGH_GAIN_MILLI        2890U       /* 2.89x STARTUP gain */
#define KIRA_BBR_DRAIN_GAIN_MILLI       346U        /* 1 / 2.89 ~= 0.346x DRAIN pacing gain */
#define KIRA_BBR_CWND_GAIN_MILLI        2000U       /* 2.00x PROBE_BW cwnd gain */
#define KIRA_BBR_UNIT_GAIN_MILLI        1000U       /* 1.00x steady gain */

/* Filter & state-machine constants */
#define KIRA_BBR_BW_WINDOW_ROUNDS       10ULL       /* Windowed max BtlBw length in RTT rounds */
#define KIRA_BBR_FULL_BW_THRESH_NUM     5ULL        /* 1.25x (+25%) growth threshold numerator */
#define KIRA_BBR_FULL_BW_THRESH_DEN     4ULL        /* 1.25x (+25%) growth threshold denominator */
#define KIRA_BBR_FULL_BW_ROUNDS         3U          /* Plateau rounds before STARTUP -> DRAIN */
#define KIRA_BBR_CYCLE_LEN              8U          /* PROBE_BW 8-phase pacing gain cycle */
#define KIRA_BBR_RTPROP_FILTER_LEN_US   10000000ULL /* 10 seconds without fresh min-RTT */
#define KIRA_BBR_PROBE_RTT_DURATION_US  200000ULL   /* 200 ms PROBE_RTT dwell duration */
#define KIRA_BBR_DEFAULT_INIT_RTT_US    100000ULL   /* 100 ms fallback RTT before first sample */

typedef enum kira_bbr_state {
    KIRA_BBR_STATE_STARTUP   = 0,
    KIRA_BBR_STATE_DRAIN     = 1,
    KIRA_BBR_STATE_PROBE_BW  = 2,
    KIRA_BBR_STATE_PROBE_RTT = 3
} kira_bbr_state_t;

typedef enum kira_bbr_status {
    KIRA_BBR_OK              = 0,
    KIRA_BBR_ERR_INVALID_ARG = -1
} kira_bbr_status_t;

/* Single sample in the Kathleen Nichols 3-point windowed-max filter */
typedef struct kira_bbr_bw_sample {
    uint64_t bw_bps;
    uint64_t round;
} kira_bbr_bw_sample_t;

typedef struct kira_bbr_minmax {
    kira_bbr_bw_sample_t s[3];
    uint64_t window_rounds;
} kira_bbr_minmax_t;

/* Input telemetry supplied on each ACK / delivery-rate update */
typedef struct kira_bbr_ack_sample {
    uint64_t now_us;                /* Monotonic timestamp in microseconds */
    uint64_t delivered_delta_bytes; /* Bytes newly delivered over delivery_interval_us */
    uint64_t delivery_interval_us;  /* Delivery rate measurement interval in microseconds */
    uint64_t rtt_us;                /* Measured RTT sample in microseconds (0 if unavailable) */
    uint64_t inflight_bytes;        /* Bytes currently in flight after this ACK */
    uint64_t lost_bytes;            /* Bytes newly marked lost on this ACK */
    bool     is_app_limited;        /* True if sender was application-limited */
} kira_bbr_ack_sample_t;

/* BBR Congestion Controller & Packet Pacer state */
typedef struct kira_bbr_cc {
    kira_bbr_state_t  state;
    uint32_t          mss;

    /* Core bottleneck model */
    uint64_t          btl_bw_bps;       /* Windowed max delivery rate (bits/sec) */
    uint64_t          rt_prop_us;       /* Windowed min RTT (microseconds) */
    uint64_t          rt_prop_stamp_us; /* Timestamp when rt_prop_us was last refreshed */
    bool              has_rt_prop;
    bool              rt_prop_expired;
    kira_bbr_minmax_t bw_filter;

    /* Round tracking */
    uint64_t          round_count;
    uint64_t          delivered_total_bytes;
    uint64_t          next_round_delivered;
    bool              round_start;

    /* STARTUP full-pipe detection */
    uint64_t          full_bw_bps;
    uint32_t          full_bw_count;
    bool              filled_pipe;

    /* Active gains (milli-units, 1000 == 1.0x) */
    uint32_t          pacing_gain_milli;
    uint32_t          cwnd_gain_milli;

    /* PROBE_BW 8-phase cycle */
    uint32_t          cycle_index;
    uint64_t          cycle_stamp_us;

    /* PROBE_RTT dwell state */
    uint64_t          probe_rtt_done_stamp_us;
    bool              probe_rtt_round_done;
    uint64_t          prior_cwnd_bytes;

    /* Derived congestion window & pacing state */
    uint64_t          cwnd_bytes;
    uint64_t          pacing_rate_bps;
    uint64_t          next_send_time_us;

    /* Telemetry counters */
    uint64_t          total_acks;
    uint64_t          total_packets_paced;
    uint64_t          total_bytes_paced;
    uint64_t          total_lost_bytes;
    uint64_t          state_transitions;
} kira_bbr_cc_t;

/*
 * Initialize a BBR congestion controller instance.
 * If mss == 0, defaults to KIRA_BBR_DEFAULT_MSS (1200 bytes).
 */
kira_bbr_status_t kira_bbr_init(kira_bbr_cc_t *cc, uint32_t mss, uint64_t now_us);

/*
 * Reset controller state to STARTUP while preserving the configured MSS.
 */
void kira_bbr_reset(kira_bbr_cc_t *cc, uint64_t now_us);

/*
 * Process an ACK / delivery-rate sample, updating filters, state machine,
 * cwnd_bytes, and pacing_rate_bps.
 */
kira_bbr_status_t kira_bbr_on_ack(kira_bbr_cc_t *cc, const kira_bbr_ack_sample_t *sample);

/*
 * Return the current estimated Bandwidth-Delay Product (BDP) in bytes:
 *   floor(btl_bw_bps * rt_prop_us / 8,000,000)
 */
uint64_t kira_bbr_bdp_bytes(const kira_bbr_cc_t *cc);

/*
 * Compute target congestion window in bytes for an arbitrary cwnd_gain_milli:
 *   max(4 * mss, floor(cwnd_gain_milli * BDP / 1000))
 */
uint64_t kira_bbr_target_cwnd(const kira_bbr_cc_t *cc, uint32_t cwnd_gain_milli);

/*
 * Return the current active congestion window in bytes.
 */
uint64_t kira_bbr_cwnd_bytes(const kira_bbr_cc_t *cc);

/*
 * Return the current active pacing rate in bits per second.
 */
uint64_t kira_bbr_pacing_rate_bps(const kira_bbr_cc_t *cc);

/*
 * Compute the per-packet pacing interval in microseconds for a packet of
 * packet_bytes bytes at the current pacing rate.
 */
uint64_t kira_bbr_pacing_delay_us(const kira_bbr_cc_t *cc, uint32_t packet_bytes);

/*
 * Advance the packet pacer schedule when transmitting a packet of packet_bytes
 * at now_us. Returns the next earliest send timestamp in microseconds.
 */
uint64_t kira_bbr_pacer_on_send(kira_bbr_cc_t *cc, uint32_t packet_bytes, uint64_t now_us);

/*
 * Return true if sending packet_bytes at now_us satisfies both the cwnd budget
 * (inflight_bytes + packet_bytes <= cwnd_bytes) and pacer schedule.
 */
bool kira_bbr_can_send(const kira_bbr_cc_t *cc,
                       uint64_t inflight_bytes,
                       uint32_t packet_bytes,
                       uint64_t now_us);

/*
 * Return a human-readable string for a BBR state enum value.
 */
const char *kira_bbr_state_name(kira_bbr_state_t state);

/*
 * Return the PROBE_BW pacing gain (in milli-units) for cycle_index % 8.
 */
uint32_t kira_bbr_probe_bw_gain_milli(uint32_t cycle_index);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BBR_CC_H */
