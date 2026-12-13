#ifndef KIRA_MPTCP_SCHED_H
#define KIRA_MPTCP_SCHED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.9.0 Multi-Path Network Subflow Scheduler (MPTCP / MP-QUIC)
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Designed for seamless Wi-Fi + Ethernet + 5G multi-path scheduling and failover:
 *   - Up to 8 concurrent subflows per connection
 *   - Policies:
 *       * KIRA_MPTCP_MINRTT           : Lowest-SRTT primary subflow with CWND space,
 *                                       automatic fallback to backup subflows
 *       * KIRA_MPTCP_REDUNDANT        : Replicates traffic across all eligible up
 *                                       subflows for ultra-low-latency / zero-drop failover
 *       * KIRA_MPTCP_PREFER_UNMETERED : LowCost policy preferring unmetered primary
 *                                       (Ethernet/Wi-Fi) -> metered primary -> unmetered
 *                                       backup -> metered backup (5G)
 *   - EWMA RTT smoothing: srtt = 7/8 * srtt + 1/8 * sample_rtt
 *   - Automatic subflow failover on consecutive timeouts or link-down events,
 *     and automatic recovery on probe ACK or link-up restoration.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Version & capacity limits */
#define KIRA_MPTCP_VERSION_MAJOR            2U
#define KIRA_MPTCP_VERSION_MINOR            9U
#define KIRA_MPTCP_VERSION_PATCH            0U

#define KIRA_MPTCP_MAX_SUBFLOWS             8U
#define KIRA_MPTCP_IFNAME_MAX               32U
#define KIRA_MPTCP_DEFAULT_INIT_SRTT_US     50000U  /* 50 ms initial estimate */
#define KIRA_MPTCP_DEFAULT_CWND_BYTES       14600U  /* 10 * 1460 bytes */
#define KIRA_MPTCP_DEFAULT_FAIL_THRESHOLD   3U      /* Consecutive timeouts before failover */
#define KIRA_MPTCP_PPM_SCALE                1000000U

/* Return status codes */
typedef enum kira_mptcp_status {
    KIRA_MPTCP_OK               = 0,
    KIRA_MPTCP_ERR_INVALID_ARG  = -1,
    KIRA_MPTCP_ERR_FULL         = -2,
    KIRA_MPTCP_ERR_NOT_FOUND    = -3,
    KIRA_MPTCP_ERR_DUPLICATE_ID = -4,
    KIRA_MPTCP_ERR_NO_SUBFLOW   = -5
} kira_mptcp_status_t;

/* Subflow scheduler policies */
typedef enum kira_mptcp_policy {
    KIRA_MPTCP_MINRTT           = 0,
    KIRA_MPTCP_REDUNDANT        = 1,
    KIRA_MPTCP_PREFER_UNMETERED = 2,
    KIRA_MPTCP_LOWCOST          = KIRA_MPTCP_PREFER_UNMETERED
} kira_mptcp_policy_t;

/* Subflow operational state */
typedef enum kira_mptcp_subflow_state {
    KIRA_MPTCP_SF_DOWN   = 0,
    KIRA_MPTCP_SF_UP     = 1,
    KIRA_MPTCP_SF_FAILED = 2
} kira_mptcp_subflow_state_t;

/* Per-subflow descriptor and telemetry */
typedef struct kira_mptcp_subflow {
    uint32_t                    id;
    char                        ifname[KIRA_MPTCP_IFNAME_MAX];
    uint32_t                    srtt_us;
    uint32_t                    cwnd_bytes;
    uint32_t                    in_flight_bytes;
    uint32_t                    loss_ppm;
    bool                        is_up;
    bool                        is_backup;
    bool                        is_metered;

    /* Internal state & failover/recovery tracking */
    bool                        in_use;
    bool                        rtt_initialized;
    kira_mptcp_subflow_state_t  state;
    uint32_t                    min_rtt_us;
    uint32_t                    rttvar_us;
    uint32_t                    consecutive_failures;
    uint32_t                    failover_count;
    uint32_t                    recovery_count;
    uint64_t                    packets_scheduled;
    uint64_t                    bytes_scheduled;
    uint64_t                    packets_acked;
    uint64_t                    bytes_acked;
    uint64_t                    packets_lost;
    uint64_t                    last_activity_us;
} kira_mptcp_subflow_t;

/* Aggregate scheduler telemetry */
typedef struct kira_mptcp_stats {
    uint64_t total_selections;
    uint64_t primary_selections;
    uint64_t backup_fallbacks;
    uint64_t metered_fallbacks;
    uint64_t redundant_dispatches;
    uint64_t no_subflow_errors;
    uint64_t total_failovers;
    uint64_t total_recoveries;
    uint32_t active_subflow_id;
    uint32_t subflow_switches;
} kira_mptcp_stats_t;

/* Multi-path scheduling decision (1 subflow for MinRTT/LowCost, 1..8 for Redundant) */
typedef struct kira_mptcp_selection {
    uint32_t subflow_ids[KIRA_MPTCP_MAX_SUBFLOWS];
    size_t   count;
    bool     used_backup;
    bool     used_metered;
} kira_mptcp_selection_t;

/* Scheduler instance */
typedef struct kira_mptcp_scheduler {
    kira_mptcp_policy_t  policy;
    uint32_t             fail_threshold;
    uint32_t             subflow_count;
    uint32_t             rr_cursor;
    kira_mptcp_subflow_t subflows[KIRA_MPTCP_MAX_SUBFLOWS];
    kira_mptcp_stats_t   stats;
} kira_mptcp_scheduler_t;

/* Lifecycle & policy configuration */
int kira_mptcp_init(kira_mptcp_scheduler_t *sched, kira_mptcp_policy_t policy);
int kira_mptcp_set_policy(kira_mptcp_scheduler_t *sched, kira_mptcp_policy_t policy);
kira_mptcp_policy_t kira_mptcp_get_policy(const kira_mptcp_scheduler_t *sched);
int kira_mptcp_set_fail_threshold(kira_mptcp_scheduler_t *sched, uint32_t threshold);

/* Subflow management */
int kira_mptcp_add_subflow(kira_mptcp_scheduler_t *sched,
                           uint32_t id,
                           const char *ifname,
                           uint32_t initial_srtt_us,
                           uint32_t cwnd_bytes,
                           bool is_backup,
                           bool is_metered);
int kira_mptcp_remove_subflow(kira_mptcp_scheduler_t *sched, uint32_t id);
const kira_mptcp_subflow_t *kira_mptcp_get_subflow(const kira_mptcp_scheduler_t *sched,
                                                   uint32_t id);
size_t kira_mptcp_count_subflows(const kira_mptcp_scheduler_t *sched);
size_t kira_mptcp_count_up_subflows(const kira_mptcp_scheduler_t *sched);

/* Subflow link, congestion, RTT, and failover/recovery updates */
int kira_mptcp_set_link_state(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              bool is_up,
                              uint64_t now_us);
int kira_mptcp_set_flags(kira_mptcp_scheduler_t *sched,
                         uint32_t id,
                         bool is_backup,
                         bool is_metered);
int kira_mptcp_update_cwnd(kira_mptcp_scheduler_t *sched,
                           uint32_t id,
                           uint32_t cwnd_bytes);
int kira_mptcp_update_rtt(kira_mptcp_scheduler_t *sched,
                          uint32_t id,
                          uint32_t sample_rtt_us,
                          uint64_t now_us);
int kira_mptcp_on_packet_sent(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              uint32_t packet_bytes,
                              uint64_t now_us);
int kira_mptcp_on_packet_acked(kira_mptcp_scheduler_t *sched,
                               uint32_t id,
                               uint32_t acked_bytes,
                               uint32_t sample_rtt_us,
                               uint64_t now_us);
int kira_mptcp_on_packet_lost(kira_mptcp_scheduler_t *sched,
                              uint32_t id,
                              uint32_t lost_bytes,
                              uint64_t now_us);
int kira_mptcp_on_timeout(kira_mptcp_scheduler_t *sched,
                          uint32_t id,
                          uint64_t now_us);

/* Packet scheduling */
bool kira_mptcp_has_cwnd_space(const kira_mptcp_subflow_t *sf, uint32_t packet_bytes);
int kira_mptcp_select_subflow(kira_mptcp_scheduler_t *sched,
                              uint32_t packet_bytes,
                              uint32_t *out_subflow_id);
int kira_mptcp_schedule(kira_mptcp_scheduler_t *sched,
                        uint32_t packet_bytes,
                        kira_mptcp_selection_t *out_sel);

/* Telemetry & string helpers */
int kira_mptcp_get_stats(const kira_mptcp_scheduler_t *sched,
                         kira_mptcp_stats_t *out_stats);
const char *kira_mptcp_policy_name(kira_mptcp_policy_t policy);
const char *kira_mptcp_status_str(int status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MPTCP_SCHED_H */
