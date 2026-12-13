#define _POSIX_C_SOURCE 200809L

#include "kira_ctx_compact.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Read-only path defaults (.rodata only; 0 B static .bss) */
static const char KIRA_DEFAULT_THERMAL_PATH[] = "/sys/class/thermal/thermal_zone0/temp";
static const char KIRA_DEFAULT_BAT_DIR[]      = "/sys/class/power_supply/BAT0";
static const char KIRA_DEFAULT_RAPL_PATH[]    = "/sys/class/powercap/intel-rapl:0/energy_uj";

/* ==================== Saturating Arithmetic & Digest Helpers ==================== */

static inline uint32_t sat_add_u32(uint32_t a, uint32_t b) {
    return (b > UINT32_MAX - a) ? UINT32_MAX : (a + b);
}

static inline uint32_t sat_sub_u32(uint32_t a, uint32_t b) {
    return (b >= a) ? 0u : (a - b);
}

static inline uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (b > UINT64_MAX - a) ? UINT64_MAX : (a + b);
}

static inline uint64_t mix_tool_digest(uint64_t acc, uint64_t tool_hash) {
    uint64_t rot = (acc << 13) | (acc >> 51);
    return rot ^ (tool_hash * 0x9E3779B97F4A7C15ULL) ^ 0x517CC1B727220A95ULL;
}

static inline uint64_t u64_abs_i64(int64_t v) {
    return (v < 0) ? ((uint64_t)(-(v + 1)) + 1ULL) : (uint64_t)v;
}

static uint32_t turn_live_tokens(const kira_ctx_turn_t *t) {
    if ((t->flags & KIRA_TURN_EVICTED) != 0u) {
        return 0u;
    }
    uint32_t obs = 0u;
    if ((t->flags & KIRA_TURN_HAS_OBS) != 0u) {
        obs = ((t->flags & KIRA_TURN_MASKED) != 0u) ? t->stub_tokens : t->obs_tokens;
    }
    return sat_add_u32(t->action_tokens, obs);
}

static uint64_t calc_bat_power_uw(int64_t c_now, int64_t v_now) {
    uint64_t ua = u64_abs_i64(c_now);
    uint64_t uv = u64_abs_i64(v_now);
    /* Overflow-safe (ua * uv) / 1,000,000 in uint64_t */
    uint64_t hi_ua = ua / 1000ULL;
    uint64_t lo_ua = ua % 1000ULL;
    uint64_t hi_uv = uv / 1000ULL;
    uint64_t lo_uv = uv % 1000ULL;
    if (hi_ua > 0ULL && hi_uv > UINT64_MAX / hi_ua) {
        return UINT64_MAX;
    }
    uint64_t term0 = hi_ua * hi_uv;
    uint64_t mid_a = (hi_uv > 0ULL && lo_ua > UINT64_MAX / hi_uv) ? UINT64_MAX : (lo_ua * hi_uv);
    uint64_t mid_b = (hi_ua > 0ULL && lo_uv > UINT64_MAX / hi_ua) ? UINT64_MAX : (hi_ua * lo_uv);
    uint64_t term1 = sat_add_u64(mid_a, mid_b) / 1000ULL;
    uint64_t term2 = (lo_ua * lo_uv) / 1000000ULL;
    return sat_add_u64(sat_add_u64(term0, term1), term2);
}

static uint64_t mono_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0ULL;
    }
    uint64_t sec  = (uint64_t)ts.tv_sec;
    uint64_t nsec = (uint64_t)ts.tv_nsec;
    if (sec > UINT64_MAX / 1000ULL) {
        return UINT64_MAX;
    }
    return sat_add_u64(sec * 1000ULL, nsec / 1000000ULL);
}

/* ==================== Unprivileged Hardened Sysfs Readers ==================== */

static ssize_t read_sysfs_buf(const char *path, char *buf, size_t cap, int *out_errno) {
    if (path == NULL || buf == NULL || cap < 2u) {
        if (out_errno != NULL) {
            *out_errno = EINVAL;
        }
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (out_errno != NULL) {
            *out_errno = errno;
        }
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1u);
    int saved_err = (n < 0) ? errno : 0;
    (void)close(fd);
    if (n <= 0) {
        if (out_errno != NULL) {
            *out_errno = (n < 0) ? saved_err : EIO;
        }
        return -1;
    }
    if ((size_t)n >= cap) {
        n = (ssize_t)(cap - 1u);
    }
    buf[n] = '\0';
    if (out_errno != NULL) {
        *out_errno = 0;
    }
    return n;
}

static bool read_sysfs_i64(const char *path, int64_t *out, int *out_errno) {
    char buf[64];
    if (out == NULL) {
        return false;
    }
    if (read_sysfs_buf(path, buf, sizeof(buf), out_errno) <= 0) {
        return false;
    }
    size_t idx = 0u;
    while (buf[idx] == ' ' || buf[idx] == '\t') {
        idx++;
    }
    bool neg = false;
    if (buf[idx] == '-') {
        neg = true;
        idx++;
    } else if (buf[idx] == '+') {
        idx++;
    }
    if (buf[idx] < '0' || buf[idx] > '9') {
        return false;
    }
    uint64_t acc = 0ULL;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    while (buf[idx] >= '0' && buf[idx] <= '9') {
        uint64_t digit = (uint64_t)(buf[idx] - '0');
        if (acc > (limit - digit) / 10ULL) {
            return false;
        }
        acc = acc * 10ULL + digit;
        idx++;
    }
    while (buf[idx] == ' ' || buf[idx] == '\t' || buf[idx] == '\n' || buf[idx] == '\r') {
        idx++;
    }
    if (buf[idx] != '\0') {
        return false;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1ULL) {
            *out = INT64_MIN;
        } else {
            *out = -(int64_t)acc;
        }
    } else {
        *out = (int64_t)acc;
    }
    return true;
}

static bool join_sysfs_path(char *dst, size_t dst_cap, const char *base, const char *leaf) {
    if (dst == NULL || dst_cap == 0u || base == NULL || leaf == NULL) {
        return false;
    }
    int n = snprintf(dst, dst_cap, "%s/%s", base, leaf);
    return (n > 0 && (size_t)n < dst_cap);
}

/* ==================== Context Compaction Engine ==================== */

void kira_ctx_init(kira_ctx_compact_t *ctx, kira_ctx_turn_t *buf,
                   uint16_t cap, const kira_ctx_policy_t *pol) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->turns = buf;
    ctx->turn_cap = (buf != NULL) ? cap : 0u;
    if (pol != NULL) {
        ctx->policy = *pol;
    } else {
        ctx->policy.soft_trigger_tokens  = 3072u;
        ctx->policy.hard_cap_tokens      = 3840u;
        ctx->policy.min_reclaim_tokens   = 256u;
        ctx->policy.stub_token_cost      = 12u;
        ctx->policy.decay_tau_turns      = 16.0f;
        ctx->policy.keep_recent_ok_turns = 8u;
        ctx->policy.keep_recent_err_obs  = 1u;
        ctx->policy.max_pinned_turns     = 8u;
    }
    if (!isfinite(ctx->policy.decay_tau_turns) || ctx->policy.decay_tau_turns < 1.0f) {
        ctx->policy.decay_tau_turns = 1.0f;
    }
    ctx->policy.reserved = 0u;
    ctx->policy.pad = 0u;
    ctx->digest.header_tokens = 16u;
}

int kira_ctx_record_turn(kira_ctx_compact_t *ctx, const kira_ctx_turn_t *turn) {
    if (ctx == NULL || turn == NULL || ctx->turns == NULL ||
        ctx->turn_cap == 0u || ctx->turn_count > ctx->turn_cap) {
        return -EINVAL;
    }

    /* C2 fix: reclaim EVICTED slots in-place preserving PINNED & live order; never clobber slot 0 */
    if (ctx->turn_count >= ctx->turn_cap) {
        uint16_t dst = 0u;
        for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
            if ((ctx->turns[i].flags & KIRA_TURN_EVICTED) == 0u) {
                if (dst != i) {
                    ctx->turns[dst] = ctx->turns[i];
                }
                dst++;
            }
        }
        ctx->turn_count = dst;
        if (ctx->turn_count >= ctx->turn_cap) {
            return -ENOSPC;
        }
    }

    kira_ctx_turn_t entry = *turn;
    entry.reserved = 0u;
    if (entry.salience_q15 > 32768u) {
        entry.salience_q15 = 32768u;
    }

    /* C2 fix: enforce max_pinned_turns guardrail against untrusted pin exhaustion */
    if ((entry.flags & KIRA_TURN_PINNED) != 0u) {
        uint16_t pinned_count = 0u;
        for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
            if ((ctx->turns[i].flags & (KIRA_TURN_PINNED | KIRA_TURN_EVICTED)) == KIRA_TURN_PINNED) {
                pinned_count++;
            }
        }
        if (pinned_count >= ctx->policy.max_pinned_turns) {
            entry.flags = (uint16_t)(entry.flags & (uint16_t)(~KIRA_TURN_PINNED));
        }
    }

    /* C2 fix: latch stub_tokens from active policy at record time */
    entry.stub_tokens = ctx->policy.stub_token_cost;

    ctx->turns[ctx->turn_count++] = entry;
    ctx->active_tokens = sat_add_u32(ctx->active_tokens, turn_live_tokens(&entry));
    return 0;
}

void kira_ctx_touch_turn(kira_ctx_compact_t *ctx, uint32_t turn_id, uint32_t cur_turn) {
    if (ctx == NULL || ctx->turns == NULL || ctx->turn_count > ctx->turn_cap) {
        return;
    }
    for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
        kira_ctx_turn_t *t = &ctx->turns[i];
        if ((t->flags & KIRA_TURN_EVICTED) != 0u) {
            continue;
        }
        if (t->turn_id == turn_id) {
            if (cur_turn > t->last_access_turn) {
                t->last_access_turn = cur_turn;
            }
            if (t->access_count < UINT16_MAX) {
                t->access_count++;
            }
            break;
        }
    }
}

void kira_ctx_compact_step(kira_ctx_compact_t *ctx, uint32_t cur_turn,
                           kira_ctx_compact_result_t *out) {
    kira_ctx_compact_result_t local_res;
    kira_ctx_compact_result_t *res = (out != NULL) ? out : &local_res;

    memset(res, 0, sizeof(*res));
    res->kv_invalidate_from_turn = UINT32_MAX;

    if (ctx == NULL || ctx->turns == NULL ||
        ctx->turn_count == 0u || ctx->turn_count > ctx->turn_cap) {
        return;
    }

    /* O(N), 0-heap protected tail identification */
    uint16_t ok_kept = 0u;
    uint16_t err_kept = 0u;
    uint16_t ok_cutoff_idx = ctx->turn_count;
    uint16_t err_cutoff_idx = ctx->turn_count;

    for (uint16_t k = ctx->turn_count; k > 0u; --k) {
        uint16_t i = (uint16_t)(k - 1u);
        const kira_ctx_turn_t *t = &ctx->turns[i];
        if ((t->flags & KIRA_TURN_EVICTED) != 0u) {
            continue;
        }
        if ((t->flags & KIRA_TURN_RETRY_FAIL) == 0u) {
            if (ok_kept < ctx->policy.keep_recent_ok_turns) {
                ok_kept++;
                ok_cutoff_idx = i;
            }
        } else {
            if (((t->flags & (KIRA_TURN_HAS_OBS | KIRA_TURN_MASKED)) == KIRA_TURN_HAS_OBS) &&
                err_kept < ctx->policy.keep_recent_err_obs) {
                err_kept++;
                err_cutoff_idx = i;
            }
        }
    }

    /* Stage 1: Observation Masking with KV-cache hysteresis gate */
    if (ctx->active_tokens >= ctx->policy.soft_trigger_tokens) {
        uint32_t candidate_reclaim = 0u;
        const uint32_t stub_cost = ctx->policy.stub_token_cost;

        for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
            const kira_ctx_turn_t *t = &ctx->turns[i];
            if ((t->flags & (KIRA_TURN_PINNED | KIRA_TURN_TOOL_EXCLUDED |
                             KIRA_TURN_MASKED | KIRA_TURN_EVICTED)) != 0u) {
                continue;
            }
            if ((t->flags & KIRA_TURN_HAS_OBS) == 0u) {
                continue;
            }
            bool is_retry = ((t->flags & KIRA_TURN_RETRY_FAIL) != 0u);
            if ((!is_retry && i >= ok_cutoff_idx) || (is_retry && i >= err_cutoff_idx)) {
                continue;
            }
            if (t->obs_tokens > stub_cost) {
                candidate_reclaim = sat_add_u32(candidate_reclaim, t->obs_tokens - stub_cost);
            }
        }

        if (candidate_reclaim > 0u &&
            (candidate_reclaim >= ctx->policy.min_reclaim_tokens ||
             ctx->active_tokens >= ctx->policy.hard_cap_tokens)) {
            for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
                kira_ctx_turn_t *t = &ctx->turns[i];
                if ((t->flags & (KIRA_TURN_PINNED | KIRA_TURN_TOOL_EXCLUDED |
                                 KIRA_TURN_MASKED | KIRA_TURN_EVICTED)) != 0u) {
                    continue;
                }
                if ((t->flags & KIRA_TURN_HAS_OBS) == 0u) {
                    continue;
                }
                bool is_retry = ((t->flags & KIRA_TURN_RETRY_FAIL) != 0u);
                if ((!is_retry && i >= ok_cutoff_idx) || (is_retry && i >= err_cutoff_idx)) {
                    continue;
                }
                if (t->obs_tokens > stub_cost) {
                    t->flags = (uint16_t)(t->flags | KIRA_TURN_MASKED);
                    t->stub_tokens = stub_cost;
                    uint32_t delta = t->obs_tokens - t->stub_tokens;
                    ctx->active_tokens = sat_sub_u32(ctx->active_tokens, delta);
                    if (t->turn_id < res->kv_invalidate_from_turn) {
                        res->kv_invalidate_from_turn = t->turn_id;
                    }
                    if (res->turns_masked < UINT16_MAX) {
                        res->turns_masked++;
                    }
                    res->tokens_reclaimed = sat_add_u32(res->tokens_reclaimed, delta);
                    res->epoch_flags |= KIRA_EPOCH_STAGE1_RAN;
                }
            }
        }
    }

    /* Stage 2: Ebbinghaus-ACT-R Decay Eviction (infinite-loop guarded) */
    float tau = ctx->policy.decay_tau_turns;
    if (!isfinite(tau) || tau < 1.0f) {
        tau = 1.0f;
    }

    while (ctx->active_tokens > ctx->policy.hard_cap_tokens) {
        int32_t best_idx = -1;
        float best_score = 0.0f;
        uint32_t best_turn_id = UINT32_MAX;

        for (uint16_t i = 0u; i < ctx->turn_count; ++i) {
            const kira_ctx_turn_t *t = &ctx->turns[i];
            if ((t->flags & (KIRA_TURN_PINNED | KIRA_TURN_EVICTED)) != 0u) {
                continue;
            }
            /* Protected M-turn non-retry tail is excluded from eviction */
            if (((t->flags & KIRA_TURN_RETRY_FAIL) == 0u) && i >= ok_cutoff_idx) {
                continue;
            }

            uint32_t age_u32 = (cur_turn > t->last_access_turn)
                                   ? (cur_turn - t->last_access_turn)
                                   : 0u;
            float base_sal = (float)t->salience_q15 * (1.0f / 32768.0f);
            float reinf = 1.0f + 0.5f * log1pf((float)t->access_count);
            float decay = expf(-(float)age_u32 / tau);
            float score = base_sal * reinf * decay;
            if (!isfinite(score)) {
                score = 0.0f;
            }

            if (best_idx < 0 || score < best_score ||
                (score == best_score && t->turn_id < best_turn_id)) {
                best_idx = (int32_t)i;
                best_score = score;
                best_turn_id = t->turn_id;
            }
        }

        /* Guard against no remaining evictable turns or out-of-range index */
        if (best_idx < 0 || (uint32_t)best_idx >= (uint32_t)ctx->turn_count) {
            res->epoch_flags |= KIRA_EPOCH_CAP_UNMET;
            break;
        }

        kira_ctx_turn_t *victim = &ctx->turns[best_idx];
        uint32_t freed = sat_add_u32(
            victim->action_tokens,
            ((victim->flags & KIRA_TURN_HAS_OBS) != 0u)
                ? (((victim->flags & KIRA_TURN_MASKED) != 0u) ? victim->stub_tokens
                                                              : victim->obs_tokens)
                : 0u);

        victim->flags = (uint16_t)(victim->flags | KIRA_TURN_EVICTED);

        uint32_t header_add = 0u;
        if (ctx->digest.evicted_count == 0u) {
            ctx->digest.first_evicted_id = victim->turn_id;
            header_add = ctx->digest.header_tokens;
        }
        ctx->digest.tool_digest = mix_tool_digest(ctx->digest.tool_digest, victim->tool_hash);
        ctx->digest.evicted_count = sat_add_u32(ctx->digest.evicted_count, 1u);
        ctx->digest.last_evicted_id = victim->turn_id;
        if (victim->tool_rc != 0) {
            ctx->digest.last_err_rc = victim->tool_rc;
        }
        ctx->digest.reclaimed_tokens = sat_add_u32(ctx->digest.reclaimed_tokens, freed);

        uint64_t next_active = (uint64_t)ctx->active_tokens + (uint64_t)header_add;
        next_active = (next_active > (uint64_t)freed) ? (next_active - (uint64_t)freed) : 0ULL;
        ctx->active_tokens = (next_active > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)next_active;

        if (victim->turn_id < res->kv_invalidate_from_turn) {
            res->kv_invalidate_from_turn = victim->turn_id;
        }
        if (res->turns_evicted < UINT16_MAX) {
            res->turns_evicted++;
        }
        res->tokens_reclaimed = sat_add_u32(res->tokens_reclaimed, freed);
        res->epoch_flags |= KIRA_EPOCH_STAGE2_RAN;
    }
}

/* ==================== Bounded Execution Quota & Hardware Breaker ==================== */

void kira_quota_init(kira_quota_ledger_t *led, const kira_quota_policy_t *pol) {
    if (led == NULL) {
        return;
    }
    memset(led, 0, sizeof(*led));
    if (pol != NULL) {
        led->policy = *pol;
    } else {
        led->policy.max_session_in_tokens  = 250000ULL;
        led->policy.max_session_out_tokens = 64000ULL;
        led->policy.max_tool_calls         = 128u;
        led->policy.max_wall_ms            = 300000u;
        led->policy.soft_temp_mc           = 78000u;
        led->policy.hard_temp_mc           = 88000u;
        led->policy.max_bat_uw             = 28000000u;
        led->policy.poll_interval_ms       = 2000u;
        led->policy.soft_bat_pct           = 25u;
        led->policy.hard_bat_pct           = 12u;
        led->policy.throttle_out_cap       = 256u;
        led->policy.throttle_keep_m        = 4u;
    }
    led->start_mono_ms = mono_now_ms();
    led->last_poll_ms  = 0ULL;
    led->last_bat_pct  = 0xFFFFu; /* AC / unknown */
    led->on_battery    = 0u;
    led->state         = (uint8_t)KIRA_BUDGET_OK;
    led->kill_flag     = 0u;
    led->rapl_ok       = 1u; /* Latched to 0 permanently on EACCES/ENOENT */
    led->reserved      = 0u;
}

static void poll_hardware_telemetry(kira_quota_ledger_t *led,
                                    uint64_t now_ms,
                                    const char *thermal_path,
                                    const char *bat_dir_path) {
    const char *tpath = (thermal_path != NULL) ? thermal_path : KIRA_DEFAULT_THERMAL_PATH;
    const char *bdir  = (bat_dir_path != NULL) ? bat_dir_path : KIRA_DEFAULT_BAT_DIR;

    int64_t temp_mc = 0;
    if (read_sysfs_i64(tpath, &temp_mc, NULL)) {
        if (temp_mc <= 0) {
            led->last_temp_mc = 0u;
        } else if (temp_mc > (int64_t)UINT32_MAX) {
            led->last_temp_mc = UINT32_MAX;
        } else {
            led->last_temp_mc = (uint32_t)temp_mc;
        }
    }

    char pbuf[256];
    char sbuf[32];
    if (join_sysfs_path(pbuf, sizeof(pbuf), bdir, "status") &&
        read_sysfs_buf(pbuf, sbuf, sizeof(sbuf), NULL) > 0) {
        led->on_battery = (strncmp(sbuf, "Discharging", 11u) == 0) ? 1u : 0u;
    } else {
        led->on_battery = 0u;
    }

    int64_t cap_val = 0;
    if (join_sysfs_path(pbuf, sizeof(pbuf), bdir, "capacity") &&
        read_sysfs_i64(pbuf, &cap_val, NULL) &&
        cap_val >= 0 && cap_val <= 100) {
        led->last_bat_pct = (uint16_t)cap_val;
    }

    bool got_power = false;
    int64_t p_now = 0;
    if (join_sysfs_path(pbuf, sizeof(pbuf), bdir, "power_now") &&
        read_sysfs_i64(pbuf, &p_now, NULL)) {
        uint64_t uw = u64_abs_i64(p_now);
        led->last_power_uw = (uw > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)uw;
        got_power = true;
    } else {
        char cur_path[256];
        char volt_path[256];
        int64_t c_now = 0;
        int64_t v_now = 0;
        if (join_sysfs_path(cur_path, sizeof(cur_path), bdir, "current_now") &&
            join_sysfs_path(volt_path, sizeof(volt_path), bdir, "voltage_now") &&
            read_sysfs_i64(cur_path, &c_now, NULL) &&
            read_sysfs_i64(volt_path, &v_now, NULL)) {
            uint64_t uw = calc_bat_power_uw(c_now, v_now);
            led->last_power_uw = (uw > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)uw;
            got_power = true;
        }
    }

    if (!got_power && led->rapl_ok != 0u) {
        int rapl_err = 0;
        int64_t rapl_uj = 0;
        if (read_sysfs_i64(KIRA_DEFAULT_RAPL_PATH, &rapl_uj, &rapl_err) && rapl_uj >= 0) {
            uint64_t cur_uj = (uint64_t)rapl_uj;
            if (led->last_poll_ms != 0ULL && now_ms > led->last_poll_ms &&
                led->last_rapl_uj != 0ULL && cur_uj >= led->last_rapl_uj) {
                uint64_t delta_uj = cur_uj - led->last_rapl_uj;
                uint64_t delta_ms = now_ms - led->last_poll_ms;
                uint64_t uw = (delta_uj > UINT64_MAX / 1000ULL)
                                  ? UINT64_MAX
                                  : ((delta_uj * 1000ULL) / delta_ms);
                led->last_power_uw = (uw > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)uw;
            }
            led->last_rapl_uj = cur_uj;
        } else if (rapl_err == EACCES || rapl_err == ENOENT || rapl_err == EPERM) {
            /* C1/C2 fix: permanently latch rapl_ok = 0 on EACCES/ENOENT */
            led->rapl_ok = 0u;
        }
    }

    led->last_poll_ms = (now_ms != 0ULL) ? now_ms : 1ULL;
}

kira_budget_state_t kira_quota_charge_and_check(
    kira_quota_ledger_t *led,
    uint32_t add_in_tokens,
    uint32_t add_out_tokens,
    uint32_t add_tool_calls,
    const char *thermal_path,
    const char *bat_dir_path) {
    if (led == NULL) {
        return KIRA_BUDGET_TRIPPED;
    }

    led->used_in_tokens  = sat_add_u64(led->used_in_tokens, (uint64_t)add_in_tokens);
    led->used_out_tokens = sat_add_u64(led->used_out_tokens, (uint64_t)add_out_tokens);
    led->used_tool_calls = sat_add_u32(led->used_tool_calls, add_tool_calls);

    uint64_t now_ms = mono_now_ms();
    uint64_t elapsed_ms = (now_ms >= led->start_mono_ms) ? (now_ms - led->start_mono_ms) : 0ULL;

    bool should_poll = (led->last_poll_ms == 0ULL) ||
                       (led->policy.poll_interval_ms == 0u) ||
                       (now_ms >= led->last_poll_ms &&
                        (now_ms - led->last_poll_ms) >= (uint64_t)led->policy.poll_interval_ms);
    if (should_poll) {
        poll_hardware_telemetry(led, now_ms, thermal_path, bat_dir_path);
    }

    uint32_t trips = led->trip_reasons;
    if (led->kill_flag != 0u) {
        trips |= KIRA_TRIP_KILL_SWITCH;
    }
    if (led->policy.max_session_in_tokens > 0ULL &&
        led->used_in_tokens > led->policy.max_session_in_tokens) {
        trips |= KIRA_TRIP_INPUT_TOKENS;
    }
    if (led->policy.max_session_out_tokens > 0ULL &&
        led->used_out_tokens > led->policy.max_session_out_tokens) {
        trips |= KIRA_TRIP_OUTPUT_TOKENS;
    }
    if (led->policy.max_tool_calls > 0u &&
        led->used_tool_calls > led->policy.max_tool_calls) {
        trips |= KIRA_TRIP_TOOL_CALLS;
    }
    if (led->policy.max_wall_ms > 0u &&
        elapsed_ms > (uint64_t)led->policy.max_wall_ms) {
        trips |= KIRA_TRIP_WALL_CLOCK;
    }
    if (led->policy.hard_temp_mc > 0u &&
        led->last_temp_mc >= led->policy.hard_temp_mc) {
        trips |= KIRA_TRIP_THERMAL_HARD;
    }
    if (led->on_battery != 0u &&
        led->last_bat_pct != 0xFFFFu &&
        led->policy.hard_bat_pct > 0u &&
        led->last_bat_pct <= led->policy.hard_bat_pct) {
        trips |= KIRA_TRIP_BATTERY_LOW;
    }
    if (led->on_battery != 0u &&
        led->policy.max_bat_uw > 0u &&
        led->last_power_uw >= led->policy.max_bat_uw) {
        trips |= KIRA_TRIP_POWER_WATTAGE;
    }

    led->trip_reasons = trips;
    if (trips != KIRA_TRIP_NONE) {
        led->state = (uint8_t)KIRA_BUDGET_TRIPPED;
        return KIRA_BUDGET_TRIPPED;
    }

    bool soft_thermal = (led->policy.soft_temp_mc > 0u &&
                         led->last_temp_mc >= led->policy.soft_temp_mc);
    bool soft_battery = (led->on_battery != 0u &&
                         led->last_bat_pct != 0xFFFFu &&
                         led->policy.soft_bat_pct > 0u &&
                         led->last_bat_pct <= led->policy.soft_bat_pct);
    if (soft_thermal || soft_battery) {
        led->state = (uint8_t)KIRA_BUDGET_THROTTLE;
        return KIRA_BUDGET_THROTTLE;
    }

    led->state = (uint8_t)KIRA_BUDGET_OK;
    return KIRA_BUDGET_OK;
}

void kira_quota_export_barge_hints(const kira_quota_ledger_t *led,
                                   uint8_t *out_battery_pct,
                                   uint8_t *out_thermal_level) {
    uint8_t bat = 100u;
    uint8_t therm = 0u;
    if (led != NULL) {
        if (led->last_bat_pct != 0xFFFFu) {
            bat = (led->last_bat_pct > 100u) ? 100u : (uint8_t)led->last_bat_pct;
        }
        if (led->policy.hard_temp_mc > 0u && led->last_temp_mc >= led->policy.hard_temp_mc) {
            therm = 2u;
        } else if (led->policy.soft_temp_mc > 0u && led->last_temp_mc >= led->policy.soft_temp_mc) {
            therm = 1u;
        }
    }
    if (out_battery_pct != NULL) {
        *out_battery_pct = bat;
    }
    if (out_thermal_level != NULL) {
        *out_thermal_level = therm;
    }
}

/* ==================== Built-in Self-Test ==================== */

int kira_ctx_compact_selftest(void) {
    /* 1. C1/C2 NaN & <= 0 decay_tau_turns clamp */
    kira_ctx_turn_t buf[16];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.soft_trigger_tokens  = 400u;
    pol.hard_cap_tokens      = 600u;
    pol.min_reclaim_tokens   = 150u;
    pol.stub_token_cost      = 12u;
    pol.decay_tau_turns      = NAN;
    pol.keep_recent_ok_turns = 2u;
    pol.keep_recent_err_obs  = 1u;
    pol.max_pinned_turns     = 2u;

    kira_ctx_init(&ctx, buf, 16u, &pol);
    if (!isfinite(ctx.policy.decay_tau_turns) || ctx.policy.decay_tau_turns < 1.0f) {
        return -1;
    }

    /* 2. Stage-1 hysteresis skip + Stage-1 masking + M-tail protection */
    kira_ctx_turn_t t;
    memset(&t, 0, sizeof(t));
    t.turn_id = 0u;
    t.action_tokens = 100u;
    t.salience_q15 = 32768u;
    t.flags = KIRA_TURN_PINNED;
    if (kira_ctx_record_turn(&ctx, &t) != 0) {
        return -2;
    }

    /* Unprotected turn whose reclaimable obs (100 - 12 = 88) < min_reclaim_tokens (150) */
    memset(&t, 0, sizeof(t));
    t.turn_id = 1u;
    t.tool_hash = 0x1111ULL;
    t.action_tokens = 50u;
    t.obs_tokens = 100u;
    t.last_access_turn = 1u;
    t.salience_q15 = 16384u;
    t.flags = KIRA_TURN_HAS_OBS;
    if (kira_ctx_record_turn(&ctx, &t) != 0) {
        return -3;
    }

    /* Two recent OK turns forming the protected M=2 tail (total 550 >= soft_trigger 400) */
    for (uint32_t id = 2u; id <= 3u; ++id) {
        memset(&t, 0, sizeof(t));
        t.turn_id = id;
        t.tool_hash = 0x2000ULL + id;
        t.action_tokens = 100u;
        t.obs_tokens = 50u;
        t.last_access_turn = id;
        t.salience_q15 = 16384u;
        t.flags = KIRA_TURN_HAS_OBS;
        if (kira_ctx_record_turn(&ctx, &t) != 0) {
            return -4;
        }
    }

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 4u, &res);
    if (res.turns_masked != 0u || res.kv_invalidate_from_turn != UINT32_MAX) {
        return -5; /* Hysteresis gate failed to preserve KV prefix */
    }

    /* Append turns 4 and 5 so turns 1..3 are unprotected (total 950 > hard_cap 600;
       protected tail 400 + pinned 100 + digest header 16 = 516 <= 600) */
    memset(&t, 0, sizeof(t));
    t.turn_id = 4u;
    t.tool_hash = 0x3333ULL;
    t.action_tokens = 40u;
    t.obs_tokens = 160u;
    t.last_access_turn = 4u;
    t.salience_q15 = 16384u;
    t.flags = KIRA_TURN_HAS_OBS;
    if (kira_ctx_record_turn(&ctx, &t) != 0) {
        return -6;
    }

    memset(&t, 0, sizeof(t));
    t.turn_id = 5u;
    t.tool_hash = 0x1111ULL;
    t.action_tokens = 50u;
    t.obs_tokens = 150u;
    t.last_access_turn = 5u;
    t.salience_q15 = 4096u;
    t.flags = KIRA_TURN_HAS_OBS;
    if (kira_ctx_record_turn(&ctx, &t) != 0) {
        return -7;
    }

    kira_ctx_touch_turn(&ctx, 2u, 6u);
    kira_ctx_compact_step(&ctx, 10u, &res);
    if ((res.epoch_flags & KIRA_EPOCH_STAGE1_RAN) == 0u || res.turns_masked != 3u) {
        return -8;
    }
    if ((res.epoch_flags & KIRA_EPOCH_STAGE2_RAN) == 0u || res.turns_evicted == 0u) {
        return -9;
    }
    if (ctx.active_tokens > ctx.policy.hard_cap_tokens) {
        return -10;
    }
    if ((ctx.turns[0].flags & KIRA_TURN_PINNED) == 0u ||
        (ctx.turns[0].flags & KIRA_TURN_EVICTED) != 0u) {
        return -11;
    }

    /* Verify non-cancelling digest on identical duplicate hashes */
    uint64_t dup_d = mix_tool_digest(mix_tool_digest(0ULL, 0xCAFEBABEULL), 0xCAFEBABEULL);
    if (dup_d == 0ULL) {
        return -12;
    }

    /* 3. C1/C2 Stage-2 infinite-loop proof: all turns PINNED & active > hard_cap */
    kira_ctx_turn_t pin_buf[4];
    kira_ctx_compact_t pin_ctx;
    pol.soft_trigger_tokens = 50u;
    pol.hard_cap_tokens = 100u;
    pol.max_pinned_turns = 4u;
    kira_ctx_init(&pin_ctx, pin_buf, 4u, &pol);
    for (uint32_t i = 0u; i < 2u; ++i) {
        memset(&t, 0, sizeof(t));
        t.turn_id = i;
        t.action_tokens = 80u;
        t.salience_q15 = 32768u;
        t.flags = KIRA_TURN_PINNED;
        if (kira_ctx_record_turn(&pin_ctx, &t) != 0) {
            return -13;
        }
    }
    kira_ctx_compact_step(&pin_ctx, 20u, &res);
    if ((res.epoch_flags & KIRA_EPOCH_CAP_UNMET) == 0u || res.turns_evicted != 0u) {
        return -14;
    }

    /* 4. C2 buffer-full eviction reclamation + -ENOSPC + max_pinned_turns cap */
    kira_ctx_turn_t small_buf[2];
    kira_ctx_compact_t small_ctx;
    pol.max_pinned_turns = 1u;
    kira_ctx_init(&small_ctx, small_buf, 2u, &pol);

    memset(&t, 0, sizeof(t));
    t.turn_id = 0u;
    t.action_tokens = 20u;
    t.salience_q15 = 40000u; /* Must clamp to 32768 */
    t.flags = KIRA_TURN_PINNED;
    if (kira_ctx_record_turn(&small_ctx, &t) != 0) {
        return -15;
    }
    if (small_ctx.turns[0].salience_q15 != 32768u) {
        return -16;
    }

    memset(&t, 0, sizeof(t));
    t.turn_id = 1u;
    t.action_tokens = 20u;
    t.flags = KIRA_TURN_PINNED; /* Exceeds max_pinned_turns=1 -> stripped */
    if (kira_ctx_record_turn(&small_ctx, &t) != 0) {
        return -17;
    }
    if ((small_ctx.turns[1].flags & KIRA_TURN_PINNED) != 0u) {
        return -18;
    }
    /* Full of live turns -> must return -ENOSPC without clobbering slot 0 */
    if (kira_ctx_record_turn(&small_ctx, &t) != -ENOSPC) {
        return -19;
    }
    /* Mark slot 1 evicted -> next record reclaims slot 1 while keeping slot 0 PINNED */
    small_ctx.turns[1].flags |= KIRA_TURN_EVICTED;
    t.turn_id = 2u;
    t.flags = 0u;
    if (kira_ctx_record_turn(&small_ctx, &t) != 0 ||
        small_ctx.turns[0].turn_id != 0u ||
        small_ctx.turns[1].turn_id != 2u) {
        return -20;
    }

    /* 5. C2 saturating arithmetic & 64-bit battery power math */
    if (sat_add_u32(UINT32_MAX - 5u, 10u) != UINT32_MAX ||
        sat_sub_u32(10u, 25u) != 0u ||
        sat_add_u64(UINT64_MAX - 1ULL, 5ULL) != UINT64_MAX ||
        u64_abs_i64(INT64_MIN) != ((uint64_t)INT64_MAX + 1ULL)) {
        return -21;
    }
    if (calc_bat_power_uw(-3000000LL, 12000000LL) != 36000000ULL) {
        return -22;
    }

    /* 6. Quota ledger & U6 barge hint bridge */
    kira_quota_ledger_t led;
    kira_quota_policy_t qpol;
    memset(&qpol, 0, sizeof(qpol));
    qpol.max_session_in_tokens  = 1000ULL;
    qpol.max_session_out_tokens = 500ULL;
    qpol.max_tool_calls         = 5u;
    qpol.max_wall_ms            = 60000u;
    qpol.soft_temp_mc           = 75000u;
    qpol.hard_temp_mc           = 85000u;
    qpol.soft_bat_pct           = 25u;
    qpol.hard_bat_pct           = 12u;
    qpol.poll_interval_ms       = 60000u;

    kira_quota_init(&led, &qpol);
    kira_budget_state_t st = kira_quota_charge_and_check(
        &led, 100u, 50u, 1u, "/nonexistent/kira/temp", "/nonexistent/kira/bat");
    if (st != KIRA_BUDGET_OK) {
        return -23;
    }

    led.last_temp_mc = 78000u;
    led.last_bat_pct = 42u;
    uint8_t hint_bat = 0u;
    uint8_t hint_therm = 0u;
    kira_quota_export_barge_hints(&led, &hint_bat, &hint_therm);
    if (hint_bat != 42u || hint_therm != 1u) {
        return -24;
    }

    st = kira_quota_charge_and_check(
        &led, 0u, 0u, 0u, "/nonexistent/kira/temp", "/nonexistent/kira/bat");
    if (st != KIRA_BUDGET_THROTTLE) {
        return -25;
    }

    st = kira_quota_charge_and_check(
        &led, 1000u, 0u, 0u, "/nonexistent/kira/temp", "/nonexistent/kira/bat");
    if (st != KIRA_BUDGET_TRIPPED || (led.trip_reasons & KIRA_TRIP_INPUT_TOKENS) == 0u) {
        return -26;
    }

    return 0;
}
