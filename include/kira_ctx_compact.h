#ifndef KIRA_CTX_COMPACT_H
#define KIRA_CTX_COMPACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Turn state & classification bitflags (uint16_t) */
enum {
    KIRA_TURN_PINNED        = 1u << 0, /* Immutable invariant; never masked or evicted */
    KIRA_TURN_HAS_OBS       = 1u << 1, /* Turn carries a tool/env observation payload */
    KIRA_TURN_MASKED        = 1u << 2, /* Observation replaced with deterministic stub */
    KIRA_TURN_EVICTED       = 1u << 3, /* Whole turn folded into evicted-epoch digest */
    KIRA_TURN_RETRY_FAIL    = 1u << 4, /* Flagged by kira_loop_breaker.c; excluded from M */
    KIRA_TURN_TOOL_EXCLUDED = 1u << 5  /* Host-pinned tool class (never set by untrusted obs) */
};

/* Compaction epoch flags (kira_ctx_compact_result_t.epoch_flags) */
enum {
    KIRA_EPOCH_STAGE1_RAN = 1u << 0, /* Stage-1 observation masking executed */
    KIRA_EPOCH_STAGE2_RAN = 1u << 1, /* Stage-2 Ebbinghaus decay eviction executed */
    KIRA_EPOCH_CAP_UNMET  = 1u << 2  /* C1/C2 fix: active_tokens > hard_cap with 0 evictable turns */
};

/* Per-turn metadata descriptor: exactly 48 bytes (8-byte aligned, 0 padding) */
typedef struct {
    uint64_t tool_hash;        /* +0:  Hash of tool name + canonical args */
    uint32_t turn_id;          /* +8:  Monotonic turn sequence number */
    uint32_t obs_tokens;       /* +12: Original observation token count */
    uint32_t action_tokens;    /* +16: Reasoning + tool_use token count */
    uint32_t stub_tokens;      /* +20: Latched stub token cost at mask time */
    uint32_t last_access_turn; /* +24: Most recent turn referencing this entry */
    uint32_t obs_offset;       /* +28: Caller arena byte offset of raw obs */
    uint32_t obs_len;          /* +32: Caller arena byte length of raw obs */
    int32_t  tool_rc;          /* +36: Exit/return code preserved in mask stub */
    uint16_t salience_q15;     /* +40: Base importance [0..32768] (Q15 fixed) */
    uint16_t access_count;     /* +42: Reinforcement count for Ebbinghaus decay */
    uint16_t flags;            /* +44: KIRA_TURN_* bitmask */
    uint16_t reserved;         /* +46: Zeroed */
} kira_ctx_turn_t;

_Static_assert(sizeof(kira_ctx_turn_t) == 48, "kira_ctx_turn_t must be 48 bytes");

/* Deterministic evicted-epoch summary header (no LLM call): exactly 32 bytes */
typedef struct {
    uint64_t tool_digest;      /* +0:  Non-cancelling rotate-multiply digest of evicted tool_hashes */
    uint32_t evicted_count;    /* +8:  Number of evicted turns */
    uint32_t first_evicted_id; /* +12: Earliest evicted turn_id */
    uint32_t last_evicted_id;  /* +16: Latest evicted turn_id */
    int32_t  last_err_rc;      /* +20: Most recent non-zero rc among evicted */
    uint32_t reclaimed_tokens; /* +24: Total tokens freed by Stage-2 eviction */
    uint32_t header_tokens;    /* +28: Fixed token cost of digest header (default 16) */
} kira_ctx_digest_t;

_Static_assert(sizeof(kira_ctx_digest_t) == 32, "kira_ctx_digest_t must be 32 bytes");

/* Compaction policy configuration: exactly 32 bytes */
typedef struct {
    uint32_t soft_trigger_tokens;  /* +0:  Start Stage-1 masking (e.g., 3072) */
    uint32_t hard_cap_tokens;      /* +4:  Force Stage-2 decay eviction (e.g., 3840) */
    uint32_t min_reclaim_tokens;   /* +8:  Hysteresis floor for KV-cache stability */
    uint32_t stub_token_cost;      /* +12: Cost of deterministic mask stub (default 12) */
    float    decay_tau_turns;      /* +16: Ebbinghaus time constant tau (clamped >= 1.0f) */
    uint16_t keep_recent_ok_turns; /* +20: JetBrains M window (non-retry turns, e.g., 8) */
    uint16_t keep_recent_err_obs;  /* +22: Max unmasked failed-retry obs (default 1) */
    uint16_t max_pinned_turns;     /* +24: Hard guardrail on pinned invariant slots */
    uint16_t reserved;             /* +26: Zeroed */
    uint32_t pad;                  /* +28: Explicit alignment */
} kira_ctx_policy_t;

_Static_assert(sizeof(kira_ctx_policy_t) == 32, "kira_ctx_policy_t must be 32 bytes");

/* Caller-owned compactor state (0 B .bss): exactly 80 bytes */
typedef struct {
    kira_ctx_turn_t  *turns;          /* +0:  Caller-owned turn array */
    kira_ctx_policy_t policy;         /* +8:  Active compaction policy (32 B) */
    kira_ctx_digest_t digest;         /* +40: Evicted-epoch digest (32 B) */
    uint32_t          active_tokens;  /* +72: Current live context token count (saturating) */
    uint16_t          turn_count;     /* +76: Active entries in turns[] */
    uint16_t          turn_cap;       /* +78: Capacity of turns[] */
} kira_ctx_compact_t;

_Static_assert(sizeof(kira_ctx_compact_t) == 80, "kira_ctx_compact_t must be 80 bytes");

/* Compaction pass result for kira_radix_sink_kv.c coordination: 16 bytes */
typedef struct {
    uint32_t kv_invalidate_from_turn; /* UINT32_MAX if KV cache remains 100% valid */
    uint32_t tokens_reclaimed;        /* Total tokens freed in this pass */
    uint16_t turns_masked;            /* Count of observations masked in Stage 1 */
    uint16_t turns_evicted;           /* Count of turns evicted in Stage 2 */
    uint32_t epoch_flags;             /* KIRA_EPOCH_* bitmask */
} kira_ctx_compact_result_t;

_Static_assert(sizeof(kira_ctx_compact_result_t) == 16, "result must be 16 bytes");

/* ==================== Bounded Execution Quota & Thermal/Battery Breaker ==================== */

typedef enum {
    KIRA_BUDGET_OK       = 0,
    KIRA_BUDGET_THROTTLE = 1, /* Soft limit: shrink M, cap max_output_tokens */
    KIRA_BUDGET_TRIPPED  = 2  /* Hard limit: halt session & emit checkpoint */
} kira_budget_state_t;

enum {
    KIRA_TRIP_NONE          = 0u,
    KIRA_TRIP_INPUT_TOKENS  = 1u << 0,
    KIRA_TRIP_OUTPUT_TOKENS = 1u << 1,
    KIRA_TRIP_TOOL_CALLS    = 1u << 2,
    KIRA_TRIP_WALL_CLOCK    = 1u << 3,
    KIRA_TRIP_THERMAL_HARD  = 1u << 4,
    KIRA_TRIP_BATTERY_LOW   = 1u << 5,
    KIRA_TRIP_POWER_WATTAGE = 1u << 6,
    KIRA_TRIP_KILL_SWITCH   = 1u << 7
};

/* Quota & hardware breaker policy: 48 bytes */
typedef struct {
    uint64_t max_session_in_tokens;  /* +0:  Hard cumulative input token cap */
    uint64_t max_session_out_tokens; /* +8:  Hard cumulative output token cap */
    uint32_t max_tool_calls;         /* +16: Hard tool invocation cap */
    uint32_t max_wall_ms;            /* +20: Hard monotonic wall-clock budget (ms) */
    uint32_t soft_temp_mc;           /* +24: Soft thermal throttle (e.g., 78000 mC) */
    uint32_t hard_temp_mc;           /* +28: Hard thermal trip (e.g., 88000 mC) */
    uint32_t max_bat_uw;             /* +32: Max battery discharge power (e.g., 28000000 uW) */
    uint32_t poll_interval_ms;       /* +36: Min sysfs poll interval (e.g., 2000 ms) */
    uint16_t soft_bat_pct;           /* +40: Soft battery throttle % (e.g., 25) */
    uint16_t hard_bat_pct;           /* +42: Hard battery trip % (e.g., 12) */
    uint16_t throttle_out_cap;       /* +44: Output token cap while throttled (256) */
    uint16_t throttle_keep_m;        /* +46: Tightened masking window M while throttled (4) */
} kira_quota_policy_t;

_Static_assert(sizeof(kira_quota_policy_t) == 48, "kira_quota_policy_t must be 48 bytes");

/* Per-session quota & telemetry ledger (0 B .bss): 112 bytes */
typedef struct {
    kira_quota_policy_t policy;          /* +0:   Active limits (48 B) */
    uint64_t            start_mono_ms;   /* +48:  Session start CLOCK_MONOTONIC (ms) */
    uint64_t            last_poll_ms;    /* +56:  Last sysfs poll timestamp (ms) */
    uint64_t            used_in_tokens;  /* +64:  Cumulative input tokens charged (saturating) */
    uint64_t            used_out_tokens; /* +72:  Cumulative output tokens charged (saturating) */
    uint64_t            last_rapl_uj;    /* +80:  Optional RAPL microjoule counter */
    uint32_t            used_tool_calls; /* +88:  Cumulative tool invocations (saturating) */
    uint32_t            last_temp_mc;    /* +92:  Last thermal_zone reading (mC) */
    uint32_t            last_power_uw;   /* +96:  Last battery or RAPL wattage (uW) */
    uint32_t            trip_reasons;    /* +100: KIRA_TRIP_* bitmask */
    uint16_t            last_bat_pct;    /* +104: Last battery capacity (0..100, 0xFFFF=AC) */
    uint8_t             on_battery;      /* +106: 1 if Discharging, 0 if AC/unknown */
    uint8_t             state;           /* +107: kira_budget_state_t */
    uint8_t             kill_flag;       /* +108: External emergency kill switch */
    uint8_t             rapl_ok;         /* +109: 1 if RAPL sysfs readable, else 0 */
    uint16_t            reserved;        /* +110: Zeroed */
} kira_quota_ledger_t;

_Static_assert(sizeof(kira_quota_ledger_t) == 112, "kira_quota_ledger_t must be 112 bytes");

/* Public API */
void kira_ctx_init(kira_ctx_compact_t *ctx, kira_ctx_turn_t *buf,
                   uint16_t cap, const kira_ctx_policy_t *pol);

/* Appends turn; reclaims EVICTED slots if full; returns 0 or -EINVAL / -ENOSPC. */
int  kira_ctx_record_turn(kira_ctx_compact_t *ctx, const kira_ctx_turn_t *turn);

void kira_ctx_touch_turn(kira_ctx_compact_t *ctx, uint32_t turn_id, uint32_t cur_turn);

void kira_ctx_compact_step(kira_ctx_compact_t *ctx, uint32_t cur_turn,
                           kira_ctx_compact_result_t *out);

void kira_quota_init(kira_quota_ledger_t *led, const kira_quota_policy_t *pol);

kira_budget_state_t kira_quota_charge_and_check(
    kira_quota_ledger_t *led,
    uint32_t add_in_tokens,
    uint32_t add_out_tokens,
    uint32_t add_tool_calls,
    const char *thermal_path,   /* NULL -> "/sys/class/thermal/thermal_zone0/temp" */
    const char *bat_dir_path);  /* NULL -> "/sys/class/power_supply/BAT0" */

/* C1/C3 cross-module bridge: export battery_pct & thermal_level (0/1/2) to U6 Kira-BargeUX */
void kira_quota_export_barge_hints(const kira_quota_ledger_t *led,
                                   uint8_t *out_battery_pct,
                                   uint8_t *out_thermal_level);

/* Built-in selftest returning 0 on pass, negative errno on failure */
int  kira_ctx_compact_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CTX_COMPACT_H */
