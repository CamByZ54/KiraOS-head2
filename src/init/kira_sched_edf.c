#include "kira_sched_edf.h"

#include <limits.h>
#include <string.h>

static uint64_t kira_edf_gcd_u64(uint64_t a, uint64_t b) {
    while (b != 0ULL) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/*
 * Conservative ceiling utilization in parts per million:
 *   ceil((runtime_us * KIRA_EDF_UTIL_SCALE) / period_us)
 * Guaranteed never to underestimate utilization or overflow uint64_t.
 */
static uint64_t kira_edf_calc_util_ppm_ceil(uint64_t runtime_us,
                                            uint64_t period_us) {
    uint64_t g = kira_edf_gcd_u64(runtime_us, period_us);
    uint64_t num = runtime_us / g;
    uint64_t den = period_us / g;

    /* Shrink proportionally if multiplication by KIRA_EDF_UTIL_SCALE could overflow. */
    while (num > (UINT64_MAX - den) / KIRA_EDF_UTIL_SCALE && den > 1ULL) {
        num = (num + 1ULL) >> 1;
        den >>= 1;
        if (den == 0ULL) {
            den = 1ULL;
        }
    }

    return (num * KIRA_EDF_UTIL_SCALE + (den - 1ULL)) / den;
}

/*
 * Conservative floor bandwidth cap in parts per million:
 *   floor((rt_runtime_us * KIRA_EDF_UTIL_SCALE) / rt_period_us)
 */
static uint64_t kira_edf_calc_cap_ppm_floor(uint64_t rt_runtime_us,
                                            uint64_t rt_period_us) {
    uint64_t g = kira_edf_gcd_u64(rt_runtime_us, rt_period_us);
    uint64_t num = rt_runtime_us / g;
    uint64_t den = rt_period_us / g;

    while (num > UINT64_MAX / KIRA_EDF_UTIL_SCALE && den > 1ULL) {
        num >>= 1;
        den = (den + 1ULL) >> 1;
        if (den == 0ULL) {
            den = 1ULL;
        }
    }

    return (num * KIRA_EDF_UTIL_SCALE) / den;
}

static kira_edf_task_t *kira_edf_find_task_mut(kira_edf_scheduler_t *sched,
                                               uint32_t task_id) {
    if (!sched || task_id == KIRA_EDF_INVALID_ID) {
        return NULL;
    }
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        if (sched->tasks[i].state != KIRA_EDF_STATE_FREE &&
            sched->tasks[i].id == task_id) {
            return &sched->tasks[i];
        }
    }
    return NULL;
}

static int64_t kira_edf_signed_diff_u64(uint64_t a, uint64_t b) {
    if (a >= b) {
        uint64_t d = a - b;
        return (d > (uint64_t)INT64_MAX) ? INT64_MAX : (int64_t)d;
    }
    uint64_t d = b - a;
    if (d >= (uint64_t)INT64_MAX) {
        return INT64_MIN;
    }
    return -(int64_t)d;
}

static void kira_edf_record_slack(kira_edf_scheduler_t *sched,
                                  kira_edf_task_t *task,
                                  int64_t slack_us) {
    task->last_slack_us = slack_us;
    if (slack_us < task->min_slack_us) {
        task->min_slack_us = slack_us;
    }
    if (slack_us < sched->min_slack_us) {
        sched->min_slack_us = slack_us;
    }
}

static void kira_edf_check_deadlines_and_replenish(kira_edf_scheduler_t *sched) {
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        kira_edf_task_t *t = &sched->tasks[i];
        if (t->state == KIRA_EDF_STATE_FREE) {
            continue;
        }

        /*
         * Detect deadline miss if an unfinished job reaches or passes its
         * absolute deadline with remaining runtime still > 0.
         */
        if ((t->state == KIRA_EDF_STATE_READY || t->state == KIRA_EDF_STATE_RUNNING) &&
            t->remaining_runtime_us > 0ULL &&
            sched->now_us >= t->abs_deadline_us &&
            !t->deadline_missed_this_job) {
            t->deadline_missed_this_job = true;
            t->deadline_misses++;
            sched->total_deadline_misses++;

            /* Worst-case slack at the moment of deadline expiry is <= -remaining_runtime. */
            int64_t lateness = kira_edf_signed_diff_u64(t->abs_deadline_us,
                                                        sched->now_us + t->remaining_runtime_us);
            kira_edf_record_slack(sched, t, lateness);
        }

        /* Replenish at period boundary (supports catch-up across multiple periods if needed). */
        while (sched->now_us >= t->next_release_us) {
            if ((t->state == KIRA_EDF_STATE_READY || t->state == KIRA_EDF_STATE_RUNNING) &&
                t->remaining_runtime_us > 0ULL &&
                !t->deadline_missed_this_job) {
                t->deadline_missed_this_job = true;
                t->deadline_misses++;
                sched->total_deadline_misses++;
                int64_t slack = kira_edf_signed_diff_u64(t->abs_deadline_us, t->next_release_us);
                kira_edf_record_slack(sched, t, slack);
            }

            if (sched->current_task_id == t->id) {
                sched->current_task_id = KIRA_EDF_INVALID_ID;
            }

            t->last_release_us = t->next_release_us;
            t->abs_deadline_us = t->last_release_us + t->deadline_us;
            t->next_release_us = t->last_release_us + t->period_us;
            t->remaining_runtime_us = t->runtime_us;
            t->state = KIRA_EDF_STATE_READY;
            t->deadline_missed_this_job = false;
            t->jobs_released++;
        }
    }
}

void kira_edf_init(kira_edf_scheduler_t *sched, uint64_t start_us) {
    if (!sched) {
        return;
    }
    memset(sched, 0, sizeof(*sched));
    sched->now_us = start_us;
    sched->bw_runtime_us = KIRA_EDF_DEFAULT_RT_RUNTIME_US;
    sched->bw_period_us = KIRA_EDF_DEFAULT_RT_PERIOD_US;
    sched->bw_cap_ppm = kira_edf_calc_cap_ppm_floor(sched->bw_runtime_us,
                                                    sched->bw_period_us);
    sched->next_task_id = 1U;
    sched->current_task_id = KIRA_EDF_INVALID_ID;
    sched->min_slack_us = INT64_MAX;
}

kira_edf_status_t kira_edf_set_bandwidth_cap(kira_edf_scheduler_t *sched,
                                             uint64_t rt_runtime_us,
                                             uint64_t rt_period_us) {
    if (!sched) {
        return KIRA_EDF_ERR_INVALID_ARG;
    }
    if (rt_period_us == 0ULL || rt_runtime_us == 0ULL || rt_runtime_us > rt_period_us) {
        return KIRA_EDF_ERR_INVALID_PARAMS;
    }

    uint64_t new_cap_ppm = kira_edf_calc_cap_ppm_floor(rt_runtime_us, rt_period_us);
    if (new_cap_ppm < sched->total_util_ppm) {
        return KIRA_EDF_ERR_BANDWIDTH_EXCEEDED;
    }

    sched->bw_runtime_us = rt_runtime_us;
    sched->bw_period_us = rt_period_us;
    sched->bw_cap_ppm = new_cap_ppm;
    return KIRA_EDF_OK;
}

kira_edf_status_t kira_edf_admit_task(kira_edf_scheduler_t *sched,
                                      const kira_edf_task_params_t *params,
                                      uint32_t *out_task_id) {
    if (!sched || !params) {
        return KIRA_EDF_ERR_INVALID_ARG;
    }

    /* Strict SCHED_DEADLINE parameter invariants: 0 < runtime <= deadline <= period. */
    if (params->runtime_us == 0ULL ||
        params->deadline_us == 0ULL ||
        params->period_us == 0ULL ||
        params->runtime_us > params->deadline_us ||
        params->deadline_us > params->period_us) {
        return KIRA_EDF_ERR_INVALID_PARAMS;
    }

    if (sched->active_count >= KIRA_EDF_MAX_TASKS) {
        return KIRA_EDF_ERR_TABLE_FULL;
    }

    /* Strict Liu-Layland admission control: sum(runtime_i / period_i) <= bw_cap. */
    uint64_t task_util_ppm = kira_edf_calc_util_ppm_ceil(params->runtime_us,
                                                         params->period_us);
    if (task_util_ppm > sched->bw_cap_ppm ||
        sched->total_util_ppm > sched->bw_cap_ppm - task_util_ppm) {
        return KIRA_EDF_ERR_BANDWIDTH_EXCEEDED;
    }

    /* Locate a free slot in the fixed 32-task table. */
    kira_edf_task_t *slot = NULL;
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        if (sched->tasks[i].state == KIRA_EDF_STATE_FREE) {
            slot = &sched->tasks[i];
            break;
        }
    }
    if (!slot) {
        return KIRA_EDF_ERR_TABLE_FULL;
    }

    uint32_t id = sched->next_task_id++;
    if (sched->next_task_id == KIRA_EDF_INVALID_ID) {
        sched->next_task_id = 1U;
    }

    memset(slot, 0, sizeof(*slot));
    slot->id = id;
    if (params->name && params->name[0] != '\0') {
        size_t len = strlen(params->name);
        if (len >= KIRA_EDF_NAME_MAX) {
            len = KIRA_EDF_NAME_MAX - 1U;
        }
        memcpy(slot->name, params->name, len);
        slot->name[len] = '\0';
    } else {
        memcpy(slot->name, "rt-task", 8U);
    }

    slot->domain = params->domain;
    slot->runtime_us = params->runtime_us;
    slot->deadline_us = params->deadline_us;
    slot->period_us = params->period_us;
    slot->util_ppm = task_util_ppm;

    slot->remaining_runtime_us = params->runtime_us;
    slot->last_release_us = sched->now_us;
    slot->abs_deadline_us = sched->now_us + params->deadline_us;
    slot->next_release_us = sched->now_us + params->period_us;
    slot->state = KIRA_EDF_STATE_READY;
    slot->deadline_missed_this_job = false;
    slot->jobs_released = 1ULL;
    slot->min_slack_us = INT64_MAX;

    sched->active_count++;
    sched->total_util_ppm += task_util_ppm;

    if (out_task_id) {
        *out_task_id = id;
    }
    return KIRA_EDF_OK;
}

kira_edf_status_t kira_edf_remove_task(kira_edf_scheduler_t *sched,
                                       uint32_t task_id) {
    kira_edf_task_t *task = kira_edf_find_task_mut(sched, task_id);
    if (!task) {
        return KIRA_EDF_ERR_NOT_FOUND;
    }

    if (sched->current_task_id == task_id) {
        sched->current_task_id = KIRA_EDF_INVALID_ID;
    }
    if (sched->total_util_ppm >= task->util_ppm) {
        sched->total_util_ppm -= task->util_ppm;
    } else {
        sched->total_util_ppm = 0ULL;
    }
    if (sched->active_count > 0U) {
        sched->active_count--;
    }

    memset(task, 0, sizeof(*task));
    task->state = KIRA_EDF_STATE_FREE;
    return KIRA_EDF_OK;
}

uint32_t kira_edf_pick_next(kira_edf_scheduler_t *sched) {
    if (!sched) {
        return KIRA_EDF_INVALID_ID;
    }

    kira_edf_task_t *best = NULL;
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        kira_edf_task_t *t = &sched->tasks[i];
        if ((t->state != KIRA_EDF_STATE_READY && t->state != KIRA_EDF_STATE_RUNNING) ||
            t->remaining_runtime_us == 0ULL) {
            continue;
        }
        if (!best ||
            t->abs_deadline_us < best->abs_deadline_us ||
            (t->abs_deadline_us == best->abs_deadline_us && t->period_us < best->period_us) ||
            (t->abs_deadline_us == best->abs_deadline_us && t->period_us == best->period_us &&
             t->id < best->id)) {
            best = t;
        }
    }

    if (!best) {
        if (sched->current_task_id != KIRA_EDF_INVALID_ID) {
            kira_edf_task_t *prev = kira_edf_find_task_mut(sched, sched->current_task_id);
            if (prev && prev->state == KIRA_EDF_STATE_RUNNING) {
                prev->state = KIRA_EDF_STATE_READY;
            }
            sched->current_task_id = KIRA_EDF_INVALID_ID;
        }
        return KIRA_EDF_INVALID_ID;
    }

    if (sched->current_task_id != best->id) {
        if (sched->current_task_id != KIRA_EDF_INVALID_ID) {
            kira_edf_task_t *prev = kira_edf_find_task_mut(sched, sched->current_task_id);
            if (prev && prev->state == KIRA_EDF_STATE_RUNNING) {
                prev->state = KIRA_EDF_STATE_READY;
                if (prev->remaining_runtime_us > 0ULL) {
                    sched->total_preemptions++;
                }
            }
        }
        best->state = KIRA_EDF_STATE_RUNNING;
        sched->current_task_id = best->id;
        sched->total_dispatches++;
    } else {
        best->state = KIRA_EDF_STATE_RUNNING;
    }

    return best->id;
}

kira_edf_status_t kira_edf_advance_us(kira_edf_scheduler_t *sched,
                                      uint64_t delta_us) {
    if (!sched) {
        return KIRA_EDF_ERR_INVALID_ARG;
    }

    kira_edf_check_deadlines_and_replenish(sched);

    uint64_t remaining = delta_us;
    while (remaining > 0ULL) {
        uint32_t running_id = kira_edf_pick_next(sched);
        kira_edf_task_t *running = (running_id != KIRA_EDF_INVALID_ID)
                                       ? kira_edf_find_task_mut(sched, running_id)
                                       : NULL;

        uint64_t step = remaining;

        if (running && running->remaining_runtime_us < step) {
            step = running->remaining_runtime_us;
        }

        for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
            const kira_edf_task_t *t = &sched->tasks[i];
            if (t->state == KIRA_EDF_STATE_FREE) {
                continue;
            }
            if (t->next_release_us > sched->now_us) {
                uint64_t to_release = t->next_release_us - sched->now_us;
                if (to_release < step) {
                    step = to_release;
                }
            }
            if ((t->state == KIRA_EDF_STATE_READY || t->state == KIRA_EDF_STATE_RUNNING) &&
                t->remaining_runtime_us > 0ULL &&
                !t->deadline_missed_this_job &&
                t->abs_deadline_us > sched->now_us) {
                uint64_t to_deadline = t->abs_deadline_us - sched->now_us;
                if (to_deadline < step) {
                    step = to_deadline;
                }
            }
        }

        if (step == 0ULL) {
            step = 1ULL;
        }

        sched->now_us += step;
        remaining -= step;

        if (running) {
            running->remaining_runtime_us -= step;
            running->total_exec_us += step;
            sched->total_busy_us += step;

            if (running->remaining_runtime_us == 0ULL) {
                int64_t slack = kira_edf_signed_diff_u64(running->abs_deadline_us, sched->now_us);
                kira_edf_record_slack(sched, running, slack);

                if (sched->now_us > running->abs_deadline_us && !running->deadline_missed_this_job) {
                    running->deadline_missed_this_job = true;
                    running->deadline_misses++;
                    sched->total_deadline_misses++;
                }

                running->state = KIRA_EDF_STATE_THROTTLED;
                running->throttle_events++;
                sched->total_throttle_events++;
                running->jobs_completed++;
                sched->current_task_id = KIRA_EDF_INVALID_ID;
            }
        } else {
            sched->total_idle_us += step;
        }

        kira_edf_check_deadlines_and_replenish(sched);
    }

    return KIRA_EDF_OK;
}

kira_edf_status_t kira_edf_complete_job(kira_edf_scheduler_t *sched,
                                        uint32_t task_id) {
    kira_edf_task_t *task = kira_edf_find_task_mut(sched, task_id);
    if (!task) {
        return KIRA_EDF_ERR_NOT_FOUND;
    }
    if (task->state != KIRA_EDF_STATE_READY && task->state != KIRA_EDF_STATE_RUNNING) {
        return KIRA_EDF_ERR_INVALID_PARAMS;
    }

    int64_t slack = kira_edf_signed_diff_u64(task->abs_deadline_us, sched->now_us);
    kira_edf_record_slack(sched, task, slack);

    if (sched->now_us > task->abs_deadline_us && !task->deadline_missed_this_job) {
        task->deadline_missed_this_job = true;
        task->deadline_misses++;
        sched->total_deadline_misses++;
    }

    task->remaining_runtime_us = 0ULL;
    task->state = KIRA_EDF_STATE_COMPLETED;
    task->jobs_completed++;
    if (sched->current_task_id == task_id) {
        sched->current_task_id = KIRA_EDF_INVALID_ID;
    }
    return KIRA_EDF_OK;
}

const kira_edf_task_t *kira_edf_get_task(const kira_edf_scheduler_t *sched,
                                         uint32_t task_id) {
    if (!sched || task_id == KIRA_EDF_INVALID_ID) {
        return NULL;
    }
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        if (sched->tasks[i].state != KIRA_EDF_STATE_FREE &&
            sched->tasks[i].id == task_id) {
            return &sched->tasks[i];
        }
    }
    return NULL;
}

void kira_edf_get_stats(const kira_edf_scheduler_t *sched,
                        kira_edf_stats_t *out_stats) {
    if (!sched || !out_stats) {
        return;
    }
    out_stats->now_us = sched->now_us;
    out_stats->active_tasks = sched->active_count;
    out_stats->total_util_ppm = sched->total_util_ppm;
    out_stats->bw_cap_ppm = sched->bw_cap_ppm;
    out_stats->total_dispatches = sched->total_dispatches;
    out_stats->total_preemptions = sched->total_preemptions;
    out_stats->total_idle_us = sched->total_idle_us;
    out_stats->total_busy_us = sched->total_busy_us;
    out_stats->total_throttle_events = sched->total_throttle_events;
    out_stats->total_deadline_misses = sched->total_deadline_misses;
    out_stats->min_slack_us = sched->min_slack_us;
}

uint64_t kira_edf_total_utilization_ppm(const kira_edf_scheduler_t *sched) {
    return sched ? sched->total_util_ppm : 0ULL;
}

uint64_t kira_edf_frame_period_us(uint32_t refresh_hz) {
    if (refresh_hz == 0U) {
        return 0ULL;
    }
    return (1000000ULL + (uint64_t)(refresh_hz / 2U)) / (uint64_t)refresh_hz;
}

uint64_t kira_edf_audio_period_us(uint32_t sample_rate_hz,
                                  uint32_t frames_per_period) {
    if (sample_rate_hz == 0U || frames_per_period == 0U) {
        return 0ULL;
    }
    return ((uint64_t)frames_per_period * 1000000ULL + (uint64_t)(sample_rate_hz / 2U)) /
           (uint64_t)sample_rate_hz;
}

const char *kira_edf_status_str(kira_edf_status_t status) {
    switch (status) {
        case KIRA_EDF_OK:
            return "OK";
        case KIRA_EDF_ERR_INVALID_ARG:
            return "INVALID_ARG";
        case KIRA_EDF_ERR_INVALID_PARAMS:
            return "INVALID_PARAMS";
        case KIRA_EDF_ERR_BANDWIDTH_EXCEEDED:
            return "BANDWIDTH_EXCEEDED";
        case KIRA_EDF_ERR_TABLE_FULL:
            return "TABLE_FULL";
        case KIRA_EDF_ERR_NOT_FOUND:
            return "NOT_FOUND";
        default:
            return "UNKNOWN";
    }
}

int kira_sched_validate_eevdf_slice(uint64_t slice_ns, int nice_val) {
    if (slice_ns < KIRA_EEVDF_MIN_SLICE_NS ||
        slice_ns > KIRA_EEVDF_MAX_SLICE_NS) {
        return -1;
    }
    if (nice_val < KIRA_EEVDF_MIN_NICE ||
        nice_val > KIRA_EEVDF_MAX_NICE) {
        return -1;
    }
    return 0;
}

int kira_sched_validate_deadline_cap(uint64_t runtime_ns, uint64_t period_ns) {
    if (runtime_ns == 0ULL ||
        period_ns < KIRA_SCHED_DEADLINE_MIN_PERIOD_NS) {
        return -1;
    }
    if (runtime_ns > period_ns / KIRA_SCHED_DEADLINE_CAP_DIVISOR) {
        return -1;
    }
    return 0;
}

uint32_t kira_sched_cgroup_weight_for_slice(const char *slice_name) {
    if (!slice_name) {
        return 0U;
    }
    if (strcmp(slice_name, "game.slice") == 0) {
        return KIRA_CGROUP_WEIGHT_GAME;
    }
    if (strcmp(slice_name, "compositor.slice") == 0) {
        return KIRA_CGROUP_WEIGHT_COMPOSITOR;
    }
    if (strcmp(slice_name, "default.slice") == 0) {
        return KIRA_CGROUP_WEIGHT_DEFAULT;
    }
    if (strcmp(slice_name, "bg.slice") == 0) {
        return KIRA_CGROUP_WEIGHT_BG;
    }
    return 0U;
}
