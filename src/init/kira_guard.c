/*
 * KiraOS v1.9.0 — System Resource Alert & Health Watchdog Policy Engine
 *
 * Pure C11 implementation with zero external library dependencies.
 */

#include "kira_guard.h"

#include <stdio.h>
#include <string.h>

static bool is_finite_double(double x) {
    uint64_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return ((bits >> 52U) & 0x7FFULL) != 0x7FFULL;
}

static bool valid_metric(kira_guard_metric_t m) {
    return (int)m >= 0 && m < KIRA_GUARD_METRIC_COUNT;
}

static uint32_t metric_to_mask(kira_guard_metric_t m) {
    return 1U << (unsigned int)m;
}

static bool validate_policy(const kira_guard_policy_t *p) {
    if (!p) {
        return false;
    }
    if (!is_finite_double(p->warn_threshold) ||
        !is_finite_double(p->crit_threshold) ||
        !is_finite_double(p->hysteresis)) {
        return false;
    }
    if (p->hysteresis < 0.0) {
        return false;
    }
    if (p->sustain_samples == 0U) {
        return false;
    }
    if (p->direction == KIRA_GUARD_DIR_HIGH_IS_BAD) {
        if (!(p->warn_threshold < p->crit_threshold)) {
            return false;
        }
    } else if (p->direction == KIRA_GUARD_DIR_LOW_IS_BAD) {
        if (!(p->warn_threshold > p->crit_threshold)) {
            return false;
        }
    } else {
        return false;
    }
    return true;
}

void kira_guard_default_policy(kira_guard_metric_t metric, kira_guard_policy_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->enabled = true;
    out->sustain_samples = 1U;
    out->notify_on_recovery = true;
    out->notify_on_deescalation = false;
    out->repeat_while_active = true;
    out->bypass_cooldown_on_escalation = true;

    switch (metric) {
    case KIRA_GUARD_METRIC_CPU_TEMP_C:
        out->direction      = KIRA_GUARD_DIR_HIGH_IS_BAD;
        out->warn_threshold = KIRA_GUARD_DEF_CPU_WARN_C;
        out->crit_threshold = KIRA_GUARD_DEF_CPU_CRIT_C;
        out->hysteresis     = KIRA_GUARD_DEF_CPU_HYST_C;
        out->cooldown_ms    = KIRA_GUARD_DEF_CPU_COOLDOWN_MS;
        break;
    case KIRA_GUARD_METRIC_RAM_USED_PCT:
        out->direction      = KIRA_GUARD_DIR_HIGH_IS_BAD;
        out->warn_threshold = KIRA_GUARD_DEF_RAM_WARN_PCT;
        out->crit_threshold = KIRA_GUARD_DEF_RAM_CRIT_PCT;
        out->hysteresis     = KIRA_GUARD_DEF_RAM_HYST_PCT;
        out->cooldown_ms    = KIRA_GUARD_DEF_RAM_COOLDOWN_MS;
        break;
    case KIRA_GUARD_METRIC_DISK_FREE_MB:
        out->direction      = KIRA_GUARD_DIR_LOW_IS_BAD;
        out->warn_threshold = KIRA_GUARD_DEF_DISK_WARN_MB;
        out->crit_threshold = KIRA_GUARD_DEF_DISK_CRIT_MB;
        out->hysteresis     = KIRA_GUARD_DEF_DISK_HYST_MB;
        out->cooldown_ms    = KIRA_GUARD_DEF_DISK_COOLDOWN_MS;
        break;
    case KIRA_GUARD_METRIC_SWAP_USED_PCT:
        out->direction      = KIRA_GUARD_DIR_HIGH_IS_BAD;
        out->warn_threshold = KIRA_GUARD_DEF_SWAP_WARN_PCT;
        out->crit_threshold = KIRA_GUARD_DEF_SWAP_CRIT_PCT;
        out->hysteresis     = KIRA_GUARD_DEF_SWAP_HYST_PCT;
        out->cooldown_ms    = KIRA_GUARD_DEF_SWAP_COOLDOWN_MS;
        break;
    case KIRA_GUARD_METRIC_ZOMBIE_COUNT:
        out->direction      = KIRA_GUARD_DIR_HIGH_IS_BAD;
        out->warn_threshold = KIRA_GUARD_DEF_ZOMBIE_WARN_CNT;
        out->crit_threshold = KIRA_GUARD_DEF_ZOMBIE_CRIT_CNT;
        out->hysteresis     = KIRA_GUARD_DEF_ZOMBIE_HYST_CNT;
        out->cooldown_ms    = KIRA_GUARD_DEF_ZOMBIE_COOLDOWN_MS;
        break;
    default:
        out->enabled = false;
        break;
    }
}

void kira_guard_reset_state(kira_guard_engine_t *engine) {
    if (!engine) {
        return;
    }
    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        memset(&engine->states[i], 0, sizeof(engine->states[i]));
        engine->states[i].metric = (kira_guard_metric_t)i;
        engine->states[i].severity = KIRA_GUARD_SEV_OK;
        engine->states[i].pending_target_severity = KIRA_GUARD_SEV_OK;
    }
    engine->has_eval = false;
    engine->last_eval_ms = 0U;
    engine->eval_count = 0U;
    engine->next_seq_id = 0U;
    engine->total_alerts_emitted = 0U;
    engine->total_alerts_suppressed = 0U;
    memset(engine->history, 0, sizeof(engine->history));
    engine->history_head = 0U;
    engine->history_count = 0U;
}

void kira_guard_init(kira_guard_engine_t *engine) {
    if (!engine) {
        return;
    }
    memset(engine, 0, sizeof(*engine));
    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        kira_guard_default_policy((kira_guard_metric_t)i, &engine->policies[i]);
    }
    engine->stale_timeout_ms = KIRA_GUARD_DEF_STALE_MS;
    kira_guard_reset_state(engine);
}

int kira_guard_set_policy(kira_guard_engine_t *engine,
                          kira_guard_metric_t metric,
                          const kira_guard_policy_t *policy) {
    if (!engine || !policy) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    if (!validate_policy(policy)) {
        return KIRA_GUARD_ERR_POLICY;
    }
    engine->policies[metric] = *policy;
    return KIRA_GUARD_OK;
}

int kira_guard_get_policy(const kira_guard_engine_t *engine,
                          kira_guard_metric_t metric,
                          kira_guard_policy_t *out) {
    if (!engine || !out) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    *out = engine->policies[metric];
    return KIRA_GUARD_OK;
}

int kira_guard_set_stale_timeout(kira_guard_engine_t *engine, uint64_t stale_timeout_ms) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    engine->stale_timeout_ms = stale_timeout_ms;
    return KIRA_GUARD_OK;
}

int kira_guard_set_callback(kira_guard_engine_t *engine,
                            kira_guard_alert_cb_t cb,
                            void *user_data) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    engine->callback = cb;
    engine->callback_user_data = user_data;
    return KIRA_GUARD_OK;
}

static kira_guard_severity_t compute_target_severity(const kira_guard_policy_t *pol,
                                                     kira_guard_severity_t cur,
                                                     double val) {
    const double warn = pol->warn_threshold;
    const double crit = pol->crit_threshold;
    const double hyst = pol->hysteresis;

    if (pol->direction == KIRA_GUARD_DIR_HIGH_IS_BAD) {
        const bool below_warn_recover = (hyst > 0.0) ? (val <= (warn - hyst)) : (val < warn);
        const bool below_crit_recover = (hyst > 0.0) ? (val <= (crit - hyst)) : (val < crit);

        switch (cur) {
        case KIRA_GUARD_SEV_OK:
            if (val >= crit) {
                return KIRA_GUARD_SEV_CRITICAL;
            }
            if (val >= warn) {
                return KIRA_GUARD_SEV_WARNING;
            }
            return KIRA_GUARD_SEV_OK;

        case KIRA_GUARD_SEV_WARNING:
            if (val >= crit) {
                return KIRA_GUARD_SEV_CRITICAL;
            }
            if (below_warn_recover) {
                return KIRA_GUARD_SEV_OK;
            }
            return KIRA_GUARD_SEV_WARNING;

        case KIRA_GUARD_SEV_CRITICAL:
            if (below_warn_recover) {
                return KIRA_GUARD_SEV_OK;
            }
            if (below_crit_recover) {
                return KIRA_GUARD_SEV_WARNING;
            }
            return KIRA_GUARD_SEV_CRITICAL;
        }
    } else {
        const bool above_warn_recover = (hyst > 0.0) ? (val >= (warn + hyst)) : (val > warn);
        const bool above_crit_recover = (hyst > 0.0) ? (val >= (crit + hyst)) : (val > crit);

        switch (cur) {
        case KIRA_GUARD_SEV_OK:
            if (val <= crit) {
                return KIRA_GUARD_SEV_CRITICAL;
            }
            if (val <= warn) {
                return KIRA_GUARD_SEV_WARNING;
            }
            return KIRA_GUARD_SEV_OK;

        case KIRA_GUARD_SEV_WARNING:
            if (val <= crit) {
                return KIRA_GUARD_SEV_CRITICAL;
            }
            if (above_warn_recover) {
                return KIRA_GUARD_SEV_OK;
            }
            return KIRA_GUARD_SEV_WARNING;

        case KIRA_GUARD_SEV_CRITICAL:
            if (above_warn_recover) {
                return KIRA_GUARD_SEV_OK;
            }
            if (above_crit_recover) {
                return KIRA_GUARD_SEV_WARNING;
            }
            return KIRA_GUARD_SEV_CRITICAL;
        }
    }
    return cur;
}

static void record_history(kira_guard_engine_t *engine, const kira_guard_alert_t *alert) {
    engine->history[engine->history_head] = *alert;
    engine->history_head = (engine->history_head + 1U) % KIRA_GUARD_HISTORY_MAX;
    if (engine->history_count < KIRA_GUARD_HISTORY_MAX) {
        engine->history_count++;
    }
}

static void format_alert_message(const kira_guard_policy_t *pol,
                                 kira_guard_alert_t *alert) {
    const char *name = kira_guard_metric_name(alert->metric);
    const char *unit = kira_guard_metric_unit(alert->metric);
    const char *ev   = kira_guard_event_str(alert->event);
    const char *sev  = kira_guard_severity_str(alert->new_severity);
    const char *op   = (pol->direction == KIRA_GUARD_DIR_HIGH_IS_BAD) ? ">=" : "<=";

    if (alert->event == KIRA_GUARD_EVENT_RECOVERED) {
        snprintf(alert->message, sizeof(alert->message),
                 "%s %s (%s): %.1f %s (recovered beyond hysteresis)",
                 name, ev, sev, alert->value, unit);
    } else {
        snprintf(alert->message, sizeof(alert->message),
                 "%s %s (%s): %.1f %s (threshold %s %.1f %s)",
                 name, ev, sev, alert->value, unit, op, alert->threshold, unit);
    }
}

static int eval_single_internal(kira_guard_engine_t *engine,
                                kira_guard_metric_t metric,
                                double value,
                                uint64_t now_ms,
                                bool *out_emitted,
                                bool *out_suppressed,
                                kira_guard_alert_t *out_alert) {
    kira_guard_policy_t *pol = &engine->policies[metric];
    kira_guard_metric_state_t *st = &engine->states[metric];

    if (out_emitted) {
        *out_emitted = false;
    }
    if (out_suppressed) {
        *out_suppressed = false;
    }

    if (!pol->enabled) {
        st->last_suppress_reason = KIRA_GUARD_SUPPRESS_DISABLED;
        return KIRA_GUARD_OK;
    }

    /* Update sample tracking & worst-observed peak */
    if (!st->has_sample) {
        st->has_sample = true;
        st->peak_value = value;
        st->state_since_ms = now_ms;
    } else {
        if (pol->direction == KIRA_GUARD_DIR_HIGH_IS_BAD) {
            if (value > st->peak_value) {
                st->peak_value = value;
            }
        } else {
            if (value < st->peak_value) {
                st->peak_value = value;
            }
        }
    }
    st->last_value = value;
    st->last_sample_ms = now_ms;

    /* Clear expired snooze */
    if (st->snooze_until_ms > 0U && now_ms >= st->snooze_until_ms) {
        st->snooze_until_ms = 0U;
    }

    const kira_guard_severity_t prev_sev = st->severity;
    const kira_guard_severity_t target_sev = compute_target_severity(pol, prev_sev, value);
    kira_guard_severity_t new_sev = prev_sev;

    if (target_sev > prev_sev) {
        if (pol->sustain_samples <= 1U) {
            new_sev = target_sev;
            st->pending_escalate_count = 0U;
            st->pending_target_severity = new_sev;
        } else {
            st->pending_escalate_count++;
            st->pending_target_severity = target_sev;
            if (st->pending_escalate_count >= pol->sustain_samples) {
                new_sev = target_sev;
                st->pending_escalate_count = 0U;
            }
        }
    } else {
        st->pending_escalate_count = 0U;
        st->pending_target_severity = target_sev;
        new_sev = target_sev;
    }

    if (new_sev != prev_sev) {
        st->severity = new_sev;
        st->state_since_ms = now_ms;
    }

    /* Determine candidate event */
    kira_guard_event_t ev = KIRA_GUARD_EVENT_NONE;
    if (prev_sev == KIRA_GUARD_SEV_OK && new_sev > KIRA_GUARD_SEV_OK) {
        ev = KIRA_GUARD_EVENT_TRIGGERED;
    } else if (prev_sev == KIRA_GUARD_SEV_WARNING && new_sev == KIRA_GUARD_SEV_CRITICAL) {
        ev = KIRA_GUARD_EVENT_ESCALATED;
        st->acknowledged = false; /* Critical escalation overrides warning ack */
    } else if (prev_sev == KIRA_GUARD_SEV_CRITICAL && new_sev == KIRA_GUARD_SEV_WARNING) {
        if (pol->notify_on_deescalation) {
            ev = KIRA_GUARD_EVENT_DEESCALATED;
        }
    } else if (prev_sev > KIRA_GUARD_SEV_OK && new_sev == KIRA_GUARD_SEV_OK) {
        st->acknowledged = false;
        if (pol->notify_on_recovery) {
            ev = KIRA_GUARD_EVENT_RECOVERED;
        }
    } else if (prev_sev == new_sev && new_sev > KIRA_GUARD_SEV_OK) {
        if (pol->repeat_while_active) {
            ev = KIRA_GUARD_EVENT_REMINDER;
        }
    }

    if (ev == KIRA_GUARD_EVENT_NONE) {
        return KIRA_GUARD_OK;
    }

    /* Evaluate suppression rules: snooze -> ack -> cooldown */
    kira_guard_suppress_reason_t suppress = KIRA_GUARD_SUPPRESS_NONE;

    if (st->snooze_until_ms > 0U && now_ms < st->snooze_until_ms) {
        suppress = KIRA_GUARD_SUPPRESS_SNOOZED;
    } else if (ev == KIRA_GUARD_EVENT_REMINDER && st->acknowledged) {
        suppress = KIRA_GUARD_SUPPRESS_ACKNOWLEDGED;
    } else if (ev != KIRA_GUARD_EVENT_RECOVERED) {
        const bool in_cooldown = st->has_notified_alert &&
                                 pol->cooldown_ms > 0U &&
                                 (now_ms - st->last_alert_notify_ms) < pol->cooldown_ms;
        if (in_cooldown) {
            const bool bypass = (ev == KIRA_GUARD_EVENT_ESCALATED) &&
                                pol->bypass_cooldown_on_escalation;
            if (!bypass) {
                suppress = KIRA_GUARD_SUPPRESS_COOLDOWN;
            }
        }
    }

    if (suppress != KIRA_GUARD_SUPPRESS_NONE) {
        st->alerts_suppressed++;
        st->last_suppress_reason = suppress;
        engine->total_alerts_suppressed++;
        if (out_suppressed) {
            *out_suppressed = true;
        }
        return KIRA_GUARD_OK;
    }

    /* Emit alert */
    kira_guard_alert_t alert;
    memset(&alert, 0, sizeof(alert));
    alert.seq_id        = ++engine->next_seq_id;
    alert.timestamp_ms  = now_ms;
    alert.metric        = metric;
    alert.event         = ev;
    alert.prev_severity = prev_sev;
    alert.new_severity  = new_sev;
    alert.value         = value;
    if (new_sev == KIRA_GUARD_SEV_CRITICAL) {
        alert.threshold = pol->crit_threshold;
    } else {
        alert.threshold = pol->warn_threshold;
    }
    format_alert_message(pol, &alert);

    st->alerts_emitted++;
    st->last_suppress_reason = KIRA_GUARD_SUPPRESS_NONE;
    if (ev == KIRA_GUARD_EVENT_RECOVERED) {
        st->last_recovery_notify_ms = now_ms;
    } else {
        st->has_notified_alert = true;
        st->last_alert_notify_ms = now_ms;
    }

    engine->total_alerts_emitted++;
    record_history(engine, &alert);

    if (engine->callback) {
        engine->callback(&alert, engine->callback_user_data);
    }

    if (out_emitted) {
        *out_emitted = true;
    }
    if (out_alert) {
        *out_alert = alert;
    }
    return KIRA_GUARD_OK;
}

static void compute_overall_health(const kira_guard_engine_t *engine,
                                   kira_guard_severity_t *out_sev,
                                   uint32_t *out_score,
                                   uint32_t *out_warns,
                                   uint32_t *out_crits) {
    kira_guard_severity_t worst = KIRA_GUARD_SEV_OK;
    uint32_t warns = 0U;
    uint32_t crits = 0U;
    int score = 100;

    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        if (!engine->policies[i].enabled) {
            continue;
        }
        kira_guard_severity_t s = engine->states[i].severity;
        if (s > worst) {
            worst = s;
        }
        if (s == KIRA_GUARD_SEV_WARNING) {
            warns++;
            score -= 12;
        } else if (s == KIRA_GUARD_SEV_CRITICAL) {
            crits++;
            score -= 30;
        }
    }
    if (score < 0) {
        score = 0;
    }
    if (out_sev) {
        *out_sev = worst;
    }
    if (out_score) {
        *out_score = (uint32_t)score;
    }
    if (out_warns) {
        *out_warns = warns;
    }
    if (out_crits) {
        *out_crits = crits;
    }
}

int kira_guard_evaluate_metric(kira_guard_engine_t *engine,
                               kira_guard_metric_t metric,
                               double value,
                               uint64_t now_ms,
                               bool *out_emitted,
                               kira_guard_alert_t *out_alert) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    if (!is_finite_double(value)) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (engine->states[metric].has_sample && now_ms < engine->states[metric].last_sample_ms) {
        return KIRA_GUARD_ERR_TIME_REWIND;
    }

    int rc = eval_single_internal(engine, metric, value, now_ms, out_emitted, NULL, out_alert);
    if (rc == KIRA_GUARD_OK) {
        if (!engine->has_eval || now_ms >= engine->last_eval_ms) {
            engine->last_eval_ms = now_ms;
            engine->has_eval = true;
        }
        engine->eval_count++;
    }
    return rc;
}

int kira_guard_evaluate(kira_guard_engine_t *engine,
                        const kira_guard_sample_t *sample,
                        kira_guard_eval_result_t *result) {
    if (!engine || !sample) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (engine->has_eval && sample->timestamp_ms < engine->last_eval_ms) {
        return KIRA_GUARD_ERR_TIME_REWIND;
    }

    const uint32_t mask = (sample->valid_mask == 0U) ? KIRA_GUARD_MASK_ALL : sample->valid_mask;
    const double values[KIRA_GUARD_METRIC_COUNT] = {
        sample->cpu_temp_c,
        sample->ram_used_pct,
        sample->disk_free_mb,
        sample->swap_used_pct,
        (double)sample->zombie_count
    };

    /* Pre-validate all present metric values before mutating engine state */
    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        if ((mask & metric_to_mask((kira_guard_metric_t)i)) == 0U) {
            continue;
        }
        if (!is_finite_double(values[i])) {
            return KIRA_GUARD_ERR_ARGS;
        }
        if (engine->states[i].has_sample &&
            sample->timestamp_ms < engine->states[i].last_sample_ms) {
            return KIRA_GUARD_ERR_TIME_REWIND;
        }
    }

    kira_guard_eval_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));
    local_res.timestamp_ms = sample->timestamp_ms;

    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        if ((mask & metric_to_mask((kira_guard_metric_t)i)) == 0U) {
            continue;
        }
        bool emitted = false;
        bool suppressed = false;
        kira_guard_alert_t alert;
        int rc = eval_single_internal(engine,
                                      (kira_guard_metric_t)i,
                                      values[i],
                                      sample->timestamp_ms,
                                      &emitted,
                                      &suppressed,
                                      &alert);
        if (rc != KIRA_GUARD_OK) {
            return rc;
        }
        if (emitted && local_res.alert_count < KIRA_GUARD_METRIC_COUNT) {
            local_res.alerts[local_res.alert_count++] = alert;
        }
        if (suppressed) {
            local_res.suppressed_in_step++;
        }
    }

    engine->has_eval = true;
    engine->last_eval_ms = sample->timestamp_ms;
    engine->eval_count++;

    compute_overall_health(engine, &local_res.overall_severity, &local_res.health_score, NULL, NULL);

    if (result) {
        *result = local_res;
    }
    return KIRA_GUARD_OK;
}

int kira_guard_acknowledge(kira_guard_engine_t *engine, kira_guard_metric_t metric) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    if (engine->states[metric].severity > KIRA_GUARD_SEV_OK) {
        engine->states[metric].acknowledged = true;
    }
    return KIRA_GUARD_OK;
}

int kira_guard_snooze(kira_guard_engine_t *engine,
                      kira_guard_metric_t metric,
                      uint64_t now_ms,
                      uint64_t duration_ms) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    if (duration_ms == 0U) {
        engine->states[metric].snooze_until_ms = 0U;
    } else if (UINT64_MAX - now_ms < duration_ms) {
        engine->states[metric].snooze_until_ms = UINT64_MAX;
    } else {
        engine->states[metric].snooze_until_ms = now_ms + duration_ms;
    }
    return KIRA_GUARD_OK;
}

int kira_guard_unsnooze(kira_guard_engine_t *engine, kira_guard_metric_t metric) {
    if (!engine) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    engine->states[metric].snooze_until_ms = 0U;
    return KIRA_GUARD_OK;
}

int kira_guard_get_metric_state(const kira_guard_engine_t *engine,
                                kira_guard_metric_t metric,
                                kira_guard_metric_state_t *out) {
    if (!engine || !out) {
        return KIRA_GUARD_ERR_ARGS;
    }
    if (!valid_metric(metric)) {
        return KIRA_GUARD_ERR_METRIC;
    }
    *out = engine->states[metric];
    return KIRA_GUARD_OK;
}

bool kira_guard_is_stale(const kira_guard_engine_t *engine, uint64_t now_ms) {
    if (!engine || engine->stale_timeout_ms == 0U) {
        return false;
    }
    if (!engine->has_eval) {
        return true;
    }
    if (now_ms < engine->last_eval_ms) {
        return false;
    }
    return (now_ms - engine->last_eval_ms) >= engine->stale_timeout_ms;
}

int kira_guard_get_summary(const kira_guard_engine_t *engine,
                           uint64_t now_ms,
                           kira_guard_summary_t *out) {
    if (!engine || !out) {
        return KIRA_GUARD_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    compute_overall_health(engine,
                           &out->overall_severity,
                           &out->health_score,
                           &out->active_warnings,
                           &out->active_criticals);
    out->eval_count              = engine->eval_count;
    out->last_eval_ms            = engine->last_eval_ms;
    out->total_alerts_emitted    = engine->total_alerts_emitted;
    out->total_alerts_suppressed = engine->total_alerts_suppressed;
    out->watchdog_stale          = kira_guard_is_stale(engine, now_ms);
    return KIRA_GUARD_OK;
}

size_t kira_guard_get_history(const kira_guard_engine_t *engine,
                              kira_guard_alert_t *out_alerts,
                              size_t max_alerts) {
    if (!engine || !out_alerts || max_alerts == 0U || engine->history_count == 0U) {
        return 0U;
    }
    size_t count = engine->history_count;
    if (count > max_alerts) {
        count = max_alerts;
    }
    /* Return oldest-to-newest among the most recent `count` entries */
    size_t oldest_idx = (engine->history_head + KIRA_GUARD_HISTORY_MAX - count) % KIRA_GUARD_HISTORY_MAX;
    for (size_t i = 0U; i < count; ++i) {
        size_t idx = (oldest_idx + i) % KIRA_GUARD_HISTORY_MAX;
        out_alerts[i] = engine->history[idx];
    }
    return count;
}

int kira_guard_format_report(const kira_guard_engine_t *engine,
                             uint64_t now_ms,
                             char *buf,
                             size_t buf_size) {
    if (!engine || !buf || buf_size == 0U) {
        return KIRA_GUARD_ERR_ARGS;
    }
    kira_guard_summary_t sum;
    kira_guard_get_summary(engine, now_ms, &sum);

    size_t off = 0U;
    int n = snprintf(buf + off, buf_size - off,
                     "KiraOS Guard v%s | Status: %s | Score: %u/100 | Stale: %s | Emitted: %llu | Suppressed: %llu\n",
                     KIRA_GUARD_VERSION,
                     kira_guard_severity_str(sum.overall_severity),
                     sum.health_score,
                     sum.watchdog_stale ? "YES" : "NO",
                     (unsigned long long)sum.total_alerts_emitted,
                     (unsigned long long)sum.total_alerts_suppressed);
    if (n < 0 || (size_t)n >= buf_size - off) {
        return KIRA_GUARD_ERR_BUFFER;
    }
    off += (size_t)n;

    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        const kira_guard_metric_state_t *st = &engine->states[i];
        const kira_guard_policy_t *pol = &engine->policies[i];
        n = snprintf(buf + off, buf_size - off,
                     "  %-12s %-8s val=%.1f %s (warn=%.1f crit=%.1f hyst=%.1f) alerts=%llu suppressed=%llu%s\n",
                     kira_guard_metric_name((kira_guard_metric_t)i),
                     kira_guard_severity_str(st->severity),
                     st->has_sample ? st->last_value : 0.0,
                     kira_guard_metric_unit((kira_guard_metric_t)i),
                     pol->warn_threshold,
                     pol->crit_threshold,
                     pol->hysteresis,
                     (unsigned long long)st->alerts_emitted,
                     (unsigned long long)st->alerts_suppressed,
                     st->acknowledged ? " [ACK]" : "");
        if (n < 0 || (size_t)n >= buf_size - off) {
            return KIRA_GUARD_ERR_BUFFER;
        }
        off += (size_t)n;
    }
    return KIRA_GUARD_OK;
}

int kira_guard_format_json(const kira_guard_engine_t *engine,
                           uint64_t now_ms,
                           char *buf,
                           size_t buf_size) {
    if (!engine || !buf || buf_size == 0U) {
        return KIRA_GUARD_ERR_ARGS;
    }
    kira_guard_summary_t sum;
    kira_guard_get_summary(engine, now_ms, &sum);

    size_t off = 0U;
    int n = snprintf(buf + off, buf_size - off,
                     "{\"version\":\"%s\",\"overall\":\"%s\",\"health_score\":%u,"
                     "\"stale\":%s,\"active_warnings\":%u,\"active_criticals\":%u,"
                     "\"emitted\":%llu,\"suppressed\":%llu,\"metrics\":[",
                     KIRA_GUARD_VERSION,
                     kira_guard_severity_str(sum.overall_severity),
                     sum.health_score,
                     sum.watchdog_stale ? "true" : "false",
                     sum.active_warnings,
                     sum.active_criticals,
                     (unsigned long long)sum.total_alerts_emitted,
                     (unsigned long long)sum.total_alerts_suppressed);
    if (n < 0 || (size_t)n >= buf_size - off) {
        return KIRA_GUARD_ERR_BUFFER;
    }
    off += (size_t)n;

    for (int i = 0; i < KIRA_GUARD_METRIC_COUNT; ++i) {
        const kira_guard_metric_state_t *st = &engine->states[i];
        n = snprintf(buf + off, buf_size - off,
                     "%s{\"name\":\"%s\",\"unit\":\"%s\",\"severity\":\"%s\","
                     "\"value\":%.2f,\"acknowledged\":%s,\"emitted\":%llu,\"suppressed\":%llu}",
                     (i > 0) ? "," : "",
                     kira_guard_metric_name((kira_guard_metric_t)i),
                     kira_guard_metric_unit((kira_guard_metric_t)i),
                     kira_guard_severity_str(st->severity),
                     st->has_sample ? st->last_value : 0.0,
                     st->acknowledged ? "true" : "false",
                     (unsigned long long)st->alerts_emitted,
                     (unsigned long long)st->alerts_suppressed);
        if (n < 0 || (size_t)n >= buf_size - off) {
            return KIRA_GUARD_ERR_BUFFER;
        }
        off += (size_t)n;
    }

    n = snprintf(buf + off, buf_size - off, "]}");
    if (n < 0 || (size_t)n >= buf_size - off) {
        return KIRA_GUARD_ERR_BUFFER;
    }
    return KIRA_GUARD_OK;
}

const char *kira_guard_metric_name(kira_guard_metric_t metric) {
    switch (metric) {
    case KIRA_GUARD_METRIC_CPU_TEMP_C:    return "cpu_temp";
    case KIRA_GUARD_METRIC_RAM_USED_PCT:  return "ram_used";
    case KIRA_GUARD_METRIC_DISK_FREE_MB:  return "disk_free";
    case KIRA_GUARD_METRIC_SWAP_USED_PCT: return "swap_used";
    case KIRA_GUARD_METRIC_ZOMBIE_COUNT:  return "zombies";
    default:                              return "unknown";
    }
}

const char *kira_guard_metric_unit(kira_guard_metric_t metric) {
    switch (metric) {
    case KIRA_GUARD_METRIC_CPU_TEMP_C:    return "C";
    case KIRA_GUARD_METRIC_RAM_USED_PCT:  return "%";
    case KIRA_GUARD_METRIC_DISK_FREE_MB:  return "MB";
    case KIRA_GUARD_METRIC_SWAP_USED_PCT: return "%";
    case KIRA_GUARD_METRIC_ZOMBIE_COUNT:  return "procs";
    default:                              return "";
    }
}

const char *kira_guard_severity_str(kira_guard_severity_t sev) {
    switch (sev) {
    case KIRA_GUARD_SEV_OK:       return "OK";
    case KIRA_GUARD_SEV_WARNING:  return "WARNING";
    case KIRA_GUARD_SEV_CRITICAL: return "CRITICAL";
    default:                      return "UNKNOWN";
    }
}

const char *kira_guard_event_str(kira_guard_event_t ev) {
    switch (ev) {
    case KIRA_GUARD_EVENT_NONE:        return "NONE";
    case KIRA_GUARD_EVENT_TRIGGERED:   return "TRIGGERED";
    case KIRA_GUARD_EVENT_ESCALATED:   return "ESCALATED";
    case KIRA_GUARD_EVENT_DEESCALATED: return "DEESCALATED";
    case KIRA_GUARD_EVENT_REMINDER:    return "REMINDER";
    case KIRA_GUARD_EVENT_RECOVERED:   return "RECOVERED";
    default:                           return "UNKNOWN";
    }
}

const char *kira_guard_suppress_str(kira_guard_suppress_reason_t reason) {
    switch (reason) {
    case KIRA_GUARD_SUPPRESS_NONE:         return "NONE";
    case KIRA_GUARD_SUPPRESS_COOLDOWN:     return "COOLDOWN";
    case KIRA_GUARD_SUPPRESS_SNOOZED:      return "SNOOZED";
    case KIRA_GUARD_SUPPRESS_ACKNOWLEDGED: return "ACKNOWLEDGED";
    case KIRA_GUARD_SUPPRESS_DISABLED:     return "DISABLED";
    default:                               return "UNKNOWN";
    }
}

const char *kira_guard_strerror(int err) {
    switch (err) {
    case KIRA_GUARD_OK:              return "ok";
    case KIRA_GUARD_ERR_ARGS:        return "invalid arguments";
    case KIRA_GUARD_ERR_METRIC:      return "invalid metric id";
    case KIRA_GUARD_ERR_POLICY:      return "invalid policy configuration";
    case KIRA_GUARD_ERR_TIME_REWIND: return "timestamp moved backwards";
    case KIRA_GUARD_ERR_BUFFER:      return "output buffer too small";
    default:                         return "unknown error";
    }
}
