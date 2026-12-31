/*
 * KiraOS Gaming Performance Governor, CPU Affinity & Compositor Policy
 *
 * Pure ISO C11, zero heap allocations, zero floating-point hot paths,
 * zero >= 64 KiB stack frames, 0 B .bss, and fail-closed input validation.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_gamemode.h"
#include "kira_hugepage.h"
#include "kira_scx_guard.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Sensor plausibility bounds in millidegrees Celsius (-50 C to +200 C) */
#define KIRA_GM_TEMP_MIN_MC (-50000)
#define KIRA_GM_TEMP_MAX_MC (200000)

/* Mask of all valid compositor & session inhibit flags */
#define KIRA_GM_COMP_ALL_MASK (KIRA_GM_COMP_UNREDIRECT |         \
                               KIRA_GM_COMP_INHIBIT_IDLE |       \
                               KIRA_GM_COMP_INHIBIT_SCREENSAVER |\
                               KIRA_GM_COMP_INHIBIT_NOTIFS |     \
                               KIRA_GM_COMP_ALLOW_TEARING)

/* Linux UAPI struct sched_attr (SCHED_ATTR_SIZE_VER1 = 56 bytes), defined
 * locally to avoid <linux/sched/types.h> vs <sched.h> struct sched_param
 * redefinition conflicts in pure C11 builds. */
typedef struct kira_gm_sched_attr {
    uint32_t size;
    uint32_t sched_policy;
    uint64_t sched_flags;
    int32_t  sched_nice;
    uint32_t sched_priority;
    uint64_t sched_runtime;
    uint64_t sched_deadline;
    uint64_t sched_period;
    uint32_t sched_util_min;
    uint32_t sched_util_max;
} kira_sched_attr_t;

_Static_assert(sizeof(kira_sched_attr_t) == 56u,
               "kira_sched_attr_t must match Linux SCHED_ATTR_SIZE_VER1");

#ifndef SCHED_FLAG_KEEP_POLICY
#define SCHED_FLAG_KEEP_POLICY    0x08ULL
#endif
#ifndef SCHED_FLAG_KEEP_PARAMS
#define SCHED_FLAG_KEEP_PARAMS    0x10ULL
#endif
#ifndef SCHED_FLAG_KEEP_ALL
#define SCHED_FLAG_KEEP_ALL       (SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS)
#endif
#ifndef SCHED_FLAG_UTIL_CLAMP_MIN
#define SCHED_FLAG_UTIL_CLAMP_MIN 0x20ULL
#endif
#ifndef SCHED_FLAG_UTIL_CLAMP_MAX
#define SCHED_FLAG_UTIL_CLAMP_MAX 0x40ULL
#endif

#ifndef SYS_pidfd_open
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_pidfd_open 434
#endif
#endif

#ifndef SCHED_EXT
#define SCHED_EXT 7
#endif
_Static_assert(SCHED_EXT == 7, "SCHED_EXT must equal Linux policy 7");

_Static_assert(sizeof(kira_gm_manager_t) < 65536u,
               "kira_gm_manager_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_gm_plan_t) < 65536u,
               "kira_gm_plan_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_gm_cpu_topo_t) < 65536u,
               "kira_gm_cpu_topo_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_gm_apply_report_t) < 65536u,
               "kira_gm_apply_report_t must stay below 64 KiB stack guard");
_Static_assert(sizeof(kira_gm_target_report_t) < 65536u,
               "kira_gm_target_report_t must stay below 64 KiB stack guard");

/*
 * Contract: kira_gm_full_core_mask
 *   requires:   total_cores >= 0.
 *   ensures:    returns bitmask with min(total_cores, KIRA_GM_MAX_CORES) low bits set, or 0 if 0.
 *   terminates: constant time.
 *   effects:    none.
 */
static uint64_t kira_gm_full_core_mask(uint32_t total_cores) {
    if (total_cores == 0u) {
        return 0u;
    }
    if (total_cores >= KIRA_GM_MAX_CORES) {
        return UINT64_MAX;
    }
    return (1ULL << total_cores) - 1ULL;
}

/*
 * Contract: kira_gm_copy_name
 *   requires:   dst != NULL and dst_size > 0 to write; src may be NULL.
 *   ensures:    dst is NUL-terminated and holds at most dst_size - 1 bytes of src.
 *   terminates: bounded by strlen(src) or dst_size.
 *   effects:    mutates dst[0..dst_size-1] only.
 */
static void kira_gm_copy_name(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0u) {
        return;
    }
    if (src == NULL || src[0] == '\0') {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1u;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/*
 * Contract: kira_gm_validate_plan
 *   requires:   plan != NULL.
 *   ensures:    returns true iff governor, ioprio class/level/encoding, gpu_profile,
 *               nice, affinity_core_count, eevdf_slice_ns, cgroup_weight, and
 *               compositor flags are within valid bounds and consistent.
 *   terminates: constant time.
 *   effects:    none (read-only validation).
 */
static bool kira_gm_validate_plan(const kira_gm_plan_t *plan) {
    if (plan == NULL) {
        return false;
    }
    if (plan->cpu_governor != KIRA_GM_GOV_SCHEDUTIL &&
        plan->cpu_governor != KIRA_GM_GOV_PERFORMANCE &&
        plan->cpu_governor != KIRA_GM_GOV_POWERSAVE) {
        return false;
    }
    if (plan->affinity_core_count > KIRA_GM_MAX_CORES) {
        return false;
    }
    if (plan->affinity_core_count > 0u && plan->cpu_affinity_mask == 0ULL) {
        return false;
    }
    if (plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_NONE &&
        plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_RT &&
        plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_BE &&
        plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_IDLE) {
        return false;
    }
    if (plan->ioprio_level > 7u) {
        return false;
    }
    if ((plan->ioprio_encoded & 0x1FF8u) != 0u ||
        ((plan->ioprio_encoded >> 13) & 0x07u) > (uint16_t)KIRA_GM_IOPRIO_CLASS_IDLE) {
        return false;
    }
    if (plan->ioprio_encoded != 0u &&
        plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_NONE &&
        plan->ioprio_encoded != kira_gm_ioprio_encode(plan->ioprio_class, plan->ioprio_level)) {
        return false;
    }
    if (plan->gpu_profile != KIRA_GM_GPU_AUTO &&
        plan->gpu_profile != KIRA_GM_GPU_HIGH &&
        plan->gpu_profile != KIRA_GM_GPU_LOW) {
        return false;
    }
    if (plan->renice_value < -20 || plan->renice_value > 19) {
        return false;
    }
    if ((plan->compositor_flags & ~KIRA_GM_COMP_ALL_MASK) != 0u) {
        return false;
    }
    if (plan->eevdf_slice_ns != KIRA_GM_EEVDF_SLICE_IDLE_NS &&
        (plan->eevdf_slice_ns < KIRA_GM_EEVDF_SLICE_MIN_NS ||
         plan->eevdf_slice_ns > KIRA_GM_EEVDF_SLICE_MAX_NS)) {
        return false;
    }
    if (plan->cgroup_weight > KIRA_GM_CGROUP_WEIGHT_MAX) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_gm_verify_topo
 *   requires:   topo != NULL.
 *   ensures:    returns true iff 1 <= topo->total_cores <= KIRA_GM_MAX_CORES and
 *               p_core_mask/ccd0_mask contain no bits outside the online core mask.
 *   terminates: constant time (O(1)).
 *   effects:    none (pure read-only validation).
 */
static bool kira_gm_verify_topo(const kira_gm_cpu_topo_t *topo) {
    if (topo == NULL || topo->total_cores == 0u || topo->total_cores > KIRA_GM_MAX_CORES) {
        return false;
    }
    uint64_t full_mask = kira_gm_full_core_mask(topo->total_cores);
    if ((topo->p_core_mask & ~full_mask) != 0ULL ||
        (topo->ccd0_mask & ~full_mask) != 0ULL) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_gm_verify_invariants
 *   requires:   mgr may be NULL; plan may be NULL (at least one non-NULL).
 *   ensures:    deterministically checks manager client-table invariants (bounded active_count,
 *               exact in_use count, pid > 1, uniqueness, active/thermal coherence, valid stored plan)
 *               and optional plan bounds via kira_gm_validate_plan.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS^2 (at most 256 iterations).
 *   effects:    none (pure read-only validation).
 */
static bool kira_gm_verify_invariants(const kira_gm_manager_t *mgr,
                                      const kira_gm_plan_t *plan) {
    if (mgr == NULL && plan == NULL) {
        return false;
    }
    if (mgr != NULL) {
        if (mgr->active_count > KIRA_GM_MAX_CLIENTS) {
            return false;
        }
        if (mgr->active && (mgr->active_count == 0u || mgr->thermal_guard_tripped)) {
            return false;
        }
        size_t in_use = 0u;
        for (size_t i = 0u; i < KIRA_GM_MAX_CLIENTS; ++i) {
            if (!mgr->clients[i].in_use) {
                continue;
            }
            if (mgr->clients[i].pid <= 1) {
                return false;
            }
            for (size_t j = i + 1u; j < KIRA_GM_MAX_CLIENTS; ++j) {
                if (mgr->clients[j].in_use &&
                    mgr->clients[j].pid == mgr->clients[i].pid) {
                    return false;
                }
            }
            in_use++;
        }
        if (in_use != mgr->active_count) {
            return false;
        }
        if (mgr->has_plan && !kira_gm_validate_plan(&mgr->current_plan)) {
            return false;
        }
    }
    if (plan != NULL && !kira_gm_validate_plan(plan)) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_gm_init
 *   requires:   mgr != NULL.
 *   ensures:    zero-initializes *mgr and returns KIRA_GM_OK, or KIRA_GM_ERR_INVALID on NULL.
 *   terminates: constant time.
 *   effects:    mutates *mgr only.
 */
int kira_gm_init(kira_gm_manager_t *mgr) {
    if (mgr == NULL) {
        return KIRA_GM_ERR_INVALID;
    }
    memset(mgr, 0, sizeof(*mgr));
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_reset
 *   requires:   mgr may be NULL.
 *   ensures:    zero-initializes *mgr when non-NULL; no-op on NULL.
 *   terminates: constant time.
 *   effects:    mutates *mgr only.
 */
void kira_gm_reset(kira_gm_manager_t *mgr) {
    if (mgr == NULL) {
        return;
    }
    memset(mgr, 0, sizeof(*mgr));
}

/*
 * Contract: kira_gm_register_pid
 *   requires:   mgr != NULL, pid > 1, mgr->active_count <= KIRA_GM_MAX_CLIENTS,
 *               and mgr->active_count equals the count of in_use client slots
 *               (each having pid > 1).
 *   ensures:    registers unique PID up to KIRA_GM_MAX_CLIENTS and updates active state;
 *               fails closed with KIRA_GM_ERR_INVALID on corrupted slot state.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS.
 *   effects:    mutates *mgr only.
 */
int kira_gm_register_pid(kira_gm_manager_t *mgr,
                         int32_t pid,
                         const char *app_name,
                         uint64_t timestamp_ms) {
    if (mgr == NULL || pid <= 1 || mgr->active_count > KIRA_GM_MAX_CLIENTS) {
        return KIRA_GM_ERR_INVALID;
    }

    size_t free_idx = KIRA_GM_MAX_CLIENTS;
    size_t actual_in_use = 0u;
    for (size_t i = 0; i < KIRA_GM_MAX_CLIENTS; ++i) {
        if (mgr->clients[i].in_use) {
            if (mgr->clients[i].pid <= 1) {
                return KIRA_GM_ERR_INVALID;
            }
            actual_in_use++;
            if (mgr->clients[i].pid == pid) {
                return KIRA_GM_ERR_EXISTS;
            }
        } else if (free_idx == KIRA_GM_MAX_CLIENTS) {
            free_idx = i;
        }
    }

    if (actual_in_use != mgr->active_count) {
        return KIRA_GM_ERR_INVALID;
    }

    if (free_idx == KIRA_GM_MAX_CLIENTS || mgr->active_count >= KIRA_GM_MAX_CLIENTS) {
        return KIRA_GM_ERR_FULL;
    }

    bool was_active = mgr->active;

    mgr->clients[free_idx].in_use = true;
    mgr->clients[free_idx].pid = pid;
    mgr->clients[free_idx].registered_ms = timestamp_ms;
    kira_gm_copy_name(mgr->clients[free_idx].app_name,
                      sizeof(mgr->clients[free_idx].app_name),
                      app_name);

    mgr->active_count++;
    if (mgr->total_registrations < UINT64_MAX) {
        mgr->total_registrations++;
    }
    mgr->active = (mgr->active_count > 0u) && !mgr->thermal_guard_tripped;

    if (!was_active && mgr->active && mgr->activation_count < UINT64_MAX) {
        mgr->activation_count++;
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_unregister_pid
 *   requires:   mgr != NULL and pid > 1.
 *   ensures:    removes matching PID slot and deactivates manager when active_count reaches 0.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS.
 *   effects:    mutates *mgr; resets process timer slack on transition to idle.
 */
int kira_gm_unregister_pid(kira_gm_manager_t *mgr, int32_t pid) {
    if (mgr == NULL || pid <= 1 || !kira_gm_verify_invariants(mgr, NULL)) {
        return KIRA_GM_ERR_INVALID;
    }

    for (size_t i = 0; i < KIRA_GM_MAX_CLIENTS; ++i) {
        if (mgr->clients[i].in_use && mgr->clients[i].pid == pid) {
            memset(&mgr->clients[i], 0, sizeof(mgr->clients[i]));
            if (mgr->active_count > 0u) {
                mgr->active_count--;
            }
            if (mgr->active_count == 0u && mgr->active) {
                mgr->active = false;
                if (mgr->deactivation_count < UINT64_MAX) {
                    mgr->deactivation_count++;
                }
                (void)prctl(PR_SET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL);
            }
            return KIRA_GM_OK;
        }
    }

    return KIRA_GM_ERR_NOT_FOUND;
}

/*
 * Contract: kira_gm_is_active
 *   requires:   mgr may be NULL.
 *   ensures:    returns true iff mgr != NULL, active, active_count > 0, and thermal guard not tripped.
 *   terminates: constant time.
 *   effects:    none.
 */
bool kira_gm_is_active(const kira_gm_manager_t *mgr) {
    if (mgr == NULL) {
        return false;
    }
    return mgr->active && (mgr->active_count > 0u) && !mgr->thermal_guard_tripped;
}

/*
 * Contract: kira_gm_active_count
 *   requires:   mgr may be NULL.
 *   ensures:    returns active_count, or 0 if mgr == NULL.
 *   terminates: constant time.
 *   effects:    none.
 */
size_t kira_gm_active_count(const kira_gm_manager_t *mgr) {
    if (mgr == NULL) {
        return 0u;
    }
    return (mgr->active_count > KIRA_GM_MAX_CLIENTS)
        ? (size_t)KIRA_GM_MAX_CLIENTS
        : mgr->active_count;
}

/*
 * Contract: kira_gm_find_pid
 *   requires:   mgr != NULL and pid > 1.
 *   ensures:    returns pointer to matching active client slot, or NULL if absent/invalid.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS.
 *   effects:    none.
 */
const kira_gm_client_t *kira_gm_find_pid(const kira_gm_manager_t *mgr,
                                         int32_t pid) {
    if (mgr == NULL || pid <= 1) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_GM_MAX_CLIENTS; ++i) {
        if (mgr->clients[i].in_use && mgr->clients[i].pid == pid) {
            return &mgr->clients[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_gm_prune_dead_pids
 *   requires:   mgr != NULL and is_alive != NULL.
 *   ensures:    removes any slot with pid <= 1 or !is_alive(pid, user_data); returns pruned count.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS calls to is_alive.
 *   effects:    mutates *mgr; resets process timer slack if active_count reaches 0.
 */
int kira_gm_prune_dead_pids(kira_gm_manager_t *mgr,
                            kira_gm_pid_alive_fn is_alive,
                            void *user_data) {
    if (mgr == NULL || is_alive == NULL || mgr->active_count > KIRA_GM_MAX_CLIENTS) {
        return KIRA_GM_ERR_INVALID;
    }

    int pruned = 0;
    for (size_t i = 0; i < KIRA_GM_MAX_CLIENTS; ++i) {
        if (mgr->clients[i].in_use) {
            if (mgr->clients[i].pid <= 1 ||
                !is_alive(mgr->clients[i].pid, user_data)) {
                memset(&mgr->clients[i], 0, sizeof(mgr->clients[i]));
                if (mgr->active_count > 0u) {
                    mgr->active_count--;
                }
                pruned++;
            }
        }
    }

    if (mgr->active_count == 0u && mgr->active) {
        mgr->active = false;
        if (mgr->deactivation_count < UINT64_MAX) {
            mgr->deactivation_count++;
        }
        (void)prctl(PR_SET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL);
    }

    return pruned;
}

/*
 * Contract: kira_gm_mask_popcount
 *   requires:   none.
 *   ensures:    returns exact count of set bits in mask in [0, 64].
 *   terminates: constant time.
 *   effects:    none.
 */
uint32_t kira_gm_mask_popcount(uint64_t mask) {
    mask -= (mask >> 1) & 0x5555555555555555ULL;
    mask = (mask & 0x3333333333333333ULL) + ((mask >> 2) & 0x3333333333333333ULL);
    mask = (mask + (mask >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (uint32_t)((mask * 0x0101010101010101ULL) >> 56);
}

/*
 * Contract: kira_gm_ioprio_encode
 *   requires:   none.
 *   ensures:    encodes Linux ioprio value ((cls & 7) << 13) | (level & 7), failing closed to NONE on invalid class.
 *   terminates: constant time.
 *   effects:    none.
 */
uint16_t kira_gm_ioprio_encode(kira_gm_ioprio_class_t cls, uint8_t level) {
    kira_gm_ioprio_class_t safe_cls = cls;
    if (safe_cls != KIRA_GM_IOPRIO_CLASS_NONE &&
        safe_cls != KIRA_GM_IOPRIO_CLASS_RT &&
        safe_cls != KIRA_GM_IOPRIO_CLASS_BE &&
        safe_cls != KIRA_GM_IOPRIO_CLASS_IDLE) {
        safe_cls = KIRA_GM_IOPRIO_CLASS_NONE;
    }
    uint16_t c = (uint16_t)((unsigned int)safe_cls & 0x07u);
    uint16_t l = (uint16_t)(level & 0x07u);
    return (uint16_t)((c << 13) | l);
}

/*
 * Contract: kira_gm_compute_plan
 *   requires:   topo != NULL, out_plan != NULL, and 1 <= topo->total_cores <= KIRA_GM_MAX_CORES.
 *   ensures:    synthesizes deterministic CPU/IO/GPU/compositor plan for active or idle state.
 *   terminates: constant time (bounded by KIRA_GM_MAX_CORES).
 *   effects:    writes *out_plan only.
 */
int kira_gm_compute_plan(const kira_gm_cpu_topo_t *topo,
                         bool active,
                         kira_gm_plan_t *out_plan) {
    if (topo == NULL || out_plan == NULL) {
        return KIRA_GM_ERR_INVALID;
    }
    if (topo->total_cores == 0u || topo->total_cores > KIRA_GM_MAX_CORES) {
        return KIRA_GM_ERR_INVALID;
    }

    memset(out_plan, 0, sizeof(*out_plan));

    uint64_t full_mask = kira_gm_full_core_mask(topo->total_cores);
    uint64_t valid_p_mask = topo->p_core_mask & full_mask;
    uint64_t valid_ccd0_mask = topo->ccd0_mask & full_mask;

    out_plan->active = active;

    if (!active) {
        /* Baseline / restored desktop state */
        out_plan->cpu_governor = KIRA_GM_GOV_SCHEDUTIL;
        out_plan->cpu_affinity_mask = full_mask;
        out_plan->background_affinity_mask = full_mask;
        out_plan->affinity_core_count = kira_gm_mask_popcount(full_mask);
        out_plan->ioprio_class = KIRA_GM_IOPRIO_CLASS_BE;
        out_plan->ioprio_level = 4u;
        out_plan->ioprio_encoded = kira_gm_ioprio_encode(out_plan->ioprio_class,
                                                         out_plan->ioprio_level);
        out_plan->renice_value = 0;
        out_plan->split_lock_mitigate_off = false;
        out_plan->gpu_profile = KIRA_GM_GPU_AUTO;
        out_plan->compositor_flags = KIRA_GM_COMP_NONE;
        out_plan->compositor_unredirect = false;
        out_plan->inhibit_idle = false;
        out_plan->inhibit_screensaver = false;
        out_plan->inhibit_notifications = false;
        out_plan->allow_tearing_vrr = false;
        out_plan->eevdf_slice_ns = KIRA_GM_EEVDF_SLICE_IDLE_NS;
        out_plan->cgroup_weight = KIRA_GM_CGROUP_WEIGHT_IDLE;
        return KIRA_GM_OK;
    }

    /* Active AAA gaming state */
    bool constrained_power = topo->on_battery || topo->thermal_throttled;

    /* 1. CPU frequency governor */
    out_plan->cpu_governor = constrained_power
        ? KIRA_GM_GOV_SCHEDUTIL
        : KIRA_GM_GOV_PERFORMANCE;

    /* 2. CPU affinity pinning:
     *    - Hybrid (P+E cores): pin games to P-cores; move housekeeping to E-cores
     *    - Multi-CCD (e.g. Ryzen X3D): pin games to CCD0; housekeeping to CCD1+
     *    - Explicit P-core mask even if hybrid flag unset: honor valid mask
     *    - Homogeneous single-CCD: use all available cores */
    uint64_t game_mask = full_mask;
    if (topo->is_hybrid && valid_p_mask != 0u) {
        game_mask = valid_p_mask;
    } else if (valid_ccd0_mask != 0u) {
        game_mask = valid_ccd0_mask;
    } else if (valid_p_mask != 0u) {
        game_mask = valid_p_mask;
    }

    if (game_mask == 0u) {
        game_mask = full_mask;
    }

    uint64_t bg_mask = full_mask & ~game_mask;
    if (bg_mask == 0u) {
        bg_mask = full_mask;
    }

    out_plan->cpu_affinity_mask = game_mask;
    out_plan->background_affinity_mask = bg_mask;
    out_plan->affinity_core_count = kira_gm_mask_popcount(game_mask);

    /* 3. I/O priority class & level */
    if (constrained_power) {
        out_plan->ioprio_class = KIRA_GM_IOPRIO_CLASS_BE;
        out_plan->ioprio_level = 0u;
    } else {
        out_plan->ioprio_class = KIRA_GM_IOPRIO_CLASS_RT;
        out_plan->ioprio_level = 0u;
    }
    out_plan->ioprio_encoded = kira_gm_ioprio_encode(out_plan->ioprio_class,
                                                     out_plan->ioprio_level);

    /* 4. Scheduler niceness & split-lock mitigation */
    out_plan->renice_value = constrained_power ? -4 : -10;
    out_plan->split_lock_mitigate_off = !constrained_power;

    /* 5. GPU power / DPM profile */
    out_plan->gpu_profile = constrained_power
        ? KIRA_GM_GPU_AUTO
        : KIRA_GM_GPU_HIGH;

    /* 6. Compositor unredirect & idle/screensaver/notification inhibit */
    uint32_t comp_flags = KIRA_GM_COMP_UNREDIRECT
                        | KIRA_GM_COMP_INHIBIT_IDLE
                        | KIRA_GM_COMP_INHIBIT_SCREENSAVER
                        | KIRA_GM_COMP_INHIBIT_NOTIFS;
    if (!topo->on_battery) {
        comp_flags |= KIRA_GM_COMP_ALLOW_TEARING;
    }

    out_plan->compositor_flags = comp_flags;
    out_plan->compositor_unredirect = true;
    out_plan->inhibit_idle = true;
    out_plan->inhibit_screensaver = true;
    out_plan->inhibit_notifications = true;
    out_plan->allow_tearing_vrr = !topo->on_battery;

    /* 7. EEVDF 2ms scheduler slice & game.slice cgroup v2 cpu.weight */
    out_plan->eevdf_slice_ns = KIRA_GM_EEVDF_SLICE_ACTIVE_NS;
    out_plan->cgroup_weight = KIRA_GM_CGROUP_WEIGHT_ACTIVE;

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_sync_plan
 *   requires:   mgr != NULL, topo != NULL, and 1 <= topo->total_cores <= KIRA_GM_MAX_CORES.
 *   ensures:    recomputes mgr->current_plan for current active state and copies to out_plan if non-NULL.
 *   terminates: constant time.
 *   effects:    mutates *mgr and optional *out_plan.
 */
int kira_gm_sync_plan(kira_gm_manager_t *mgr,
                      const kira_gm_cpu_topo_t *topo,
                      kira_gm_plan_t *out_plan) {
    if (mgr == NULL || topo == NULL) {
        return KIRA_GM_ERR_INVALID;
    }

    kira_gm_plan_t plan;
    int rc = kira_gm_compute_plan(topo, kira_gm_is_active(mgr), &plan);
    if (rc != KIRA_GM_OK) {
        return rc;
    }
    if (!kira_gm_verify_invariants(mgr, &plan)) {
        return KIRA_GM_ERR_INVALID;
    }

    mgr->current_plan = plan;
    mgr->has_plan = true;

    if (out_plan != NULL) {
        *out_plan = plan;
    }
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_governor_str
 *   requires:   none.
 *   ensures:    returns static NUL-terminated governor string; defaults to "schedutil" on unknown enum.
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_gm_governor_str(kira_gm_governor_t gov) {
    switch (gov) {
        case KIRA_GM_GOV_PERFORMANCE: return "performance";
        case KIRA_GM_GOV_POWERSAVE:   return "powersave";
        case KIRA_GM_GOV_SCHEDUTIL:
        default:                      return "schedutil";
    }
}

/*
 * Contract: kira_gm_ioprio_str
 *   requires:   none.
 *   ensures:    returns static NUL-terminated ioprio class string; defaults to "IOPRIO_CLASS_NONE".
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_gm_ioprio_str(kira_gm_ioprio_class_t cls) {
    switch (cls) {
        case KIRA_GM_IOPRIO_CLASS_RT:   return "IOPRIO_CLASS_RT";
        case KIRA_GM_IOPRIO_CLASS_BE:   return "IOPRIO_CLASS_BE";
        case KIRA_GM_IOPRIO_CLASS_IDLE: return "IOPRIO_CLASS_IDLE";
        case KIRA_GM_IOPRIO_CLASS_NONE:
        default:                        return "IOPRIO_CLASS_NONE";
    }
}

/*
 * Contract: kira_gm_gpu_profile_str
 *   requires:   none.
 *   ensures:    returns static NUL-terminated GPU profile string; defaults to "AUTO".
 *   terminates: constant time.
 *   effects:    none.
 */
const char *kira_gm_gpu_profile_str(kira_gm_gpu_profile_t prof) {
    switch (prof) {
        case KIRA_GM_GPU_HIGH: return "HIGH";
        case KIRA_GM_GPU_LOW:  return "LOW";
        case KIRA_GM_GPU_AUTO:
        default:               return "AUTO";
    }
}

/*
 * Contract: kira_gm_format_cpulist
 *   requires:   buf != NULL and buf_size > 0.
 *   ensures:    formats 64-bit CPU mask as Linux cpulist (e.g. "0-3,8") or returns KIRA_GM_ERR_TRUNCATED.
 *   terminates: bounded by KIRA_GM_MAX_CORES (64).
 *   effects:    mutates buf[0..buf_size-1] only.
 */
int kira_gm_format_cpulist(uint64_t mask, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0u) {
        return KIRA_GM_ERR_INVALID;
    }
    buf[0] = '\0';

    if (mask == 0u) {
        return KIRA_GM_OK;
    }

    size_t pos = 0u;
    bool first = true;
    uint32_t bit = 0u;

    while (bit < KIRA_GM_MAX_CORES) {
        if (((mask >> bit) & 1ULL) == 0ULL) {
            bit++;
            continue;
        }
        uint32_t start = bit;
        while ((bit + 1u) < KIRA_GM_MAX_CORES &&
               (((mask >> (bit + 1u)) & 1ULL) != 0ULL)) {
            bit++;
        }
        uint32_t end = bit;

        int written;
        if (start == end) {
            written = snprintf(buf + pos, buf_size - pos, "%s%u",
                               first ? "" : ",", start);
        } else {
            written = snprintf(buf + pos, buf_size - pos, "%s%u-%u",
                               first ? "" : ",", start, end);
        }

        if (written < 0 || (size_t)written >= (buf_size - pos)) {
            buf[0] = '\0';
            return KIRA_GM_ERR_TRUNCATED;
        }
        pos += (size_t)written;
        first = false;
        bit++;
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_format_plan
 *   requires:   plan != NULL, buf != NULL, and buf_size > 0.
 *   ensures:    writes single-line diagnostic summary into buf or returns KIRA_GM_ERR_TRUNCATED.
 *   terminates: constant time.
 *   effects:    mutates buf[0..buf_size-1] only.
 */
int kira_gm_format_plan(const kira_gm_plan_t *plan, char *buf, size_t buf_size) {
    if (plan == NULL || buf == NULL || buf_size == 0u) {
        return KIRA_GM_ERR_INVALID;
    }

    char cpulist[96];
    if (kira_gm_format_cpulist(plan->cpu_affinity_mask, cpulist, sizeof(cpulist)) != KIRA_GM_OK) {
        snprintf(cpulist, sizeof(cpulist), "0x%llx",
                 (unsigned long long)plan->cpu_affinity_mask);
    }

    int written = snprintf(
        buf, buf_size,
        "state=%s gov=%s cpus=%s(%u) ioprio=%s/%u gpu=%s unredirect=%s inhibit_idle=%s nice=%d slice_ns=%llu cg_weight=%u",
        plan->active ? "ACTIVE" : "IDLE",
        kira_gm_governor_str(plan->cpu_governor),
        cpulist,
        plan->affinity_core_count,
        kira_gm_ioprio_str(plan->ioprio_class),
        (unsigned int)plan->ioprio_level,
        kira_gm_gpu_profile_str(plan->gpu_profile),
        plan->compositor_unredirect ? "yes" : "no",
        plan->inhibit_idle ? "yes" : "no",
        (int)plan->renice_value,
        (unsigned long long)plan->eevdf_slice_ns,
        (unsigned int)plan->cgroup_weight);

    if (written < 0 || (size_t)written >= buf_size) {
        buf[0] = '\0';
        return KIRA_GM_ERR_TRUNCATED;
    }
    return KIRA_GM_OK;
}

/* --- Live Linux topology & self-apply helpers --- */

/*
 * Contract: kira_gm_parse_cpulist
 *   requires:   out_mask != NULL; s may be NULL; max_cores > 0.
 *   ensures:    parses Linux cpulist syntax into *out_mask clamped to min(max_cores, KIRA_GM_MAX_CORES)
 *               and returns KIRA_GM_OK; reversed ranges (end < start, e.g. "3-0") are normalized
 *               by swapping bounds per existing selftest behavior. On NULL/empty/malformed input,
 *               CPU index > 1000000u (no silent saturation), or trailing invalid characters,
 *               sets *out_mask = 0 and returns KIRA_GM_ERR_INVALID (fail-closed).
 *   terminates: bounded by strlen(s) and at most KIRA_GM_MAX_CORES bits per range.
 *   effects:    mutates *out_mask only.
 */
static int kira_gm_parse_cpulist(const char *s, uint32_t max_cores, uint64_t *out_mask) {
    if (out_mask != NULL) {
        *out_mask = 0u;
    }
    if (s == NULL || out_mask == NULL || max_cores == 0u) {
        return KIRA_GM_ERR_INVALID;
    }

    uint32_t limit = max_cores;
    if (limit > KIRA_GM_MAX_CORES) {
        limit = KIRA_GM_MAX_CORES;
    }

    uint64_t mask = 0u;
    const char *p = s;
    bool parsed_any = false;
    bool expect_token = false;

    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (*p < '0' || *p > '9') {
            *out_mask = 0u;
            return KIRA_GM_ERR_INVALID;
        }

        uint32_t start = 0u;
        while (*p >= '0' && *p <= '9') {
            uint32_t digit = (uint32_t)(*p - '0');
            if (start > (1000000u - digit) / 10u) {
                *out_mask = 0u;
                return KIRA_GM_ERR_INVALID;
            }
            start = start * 10u + digit;
            p++;
        }

        uint32_t end = start;
        if (*p == '-') {
            p++;
            if (*p < '0' || *p > '9') {
                *out_mask = 0u;
                return KIRA_GM_ERR_INVALID;
            }
            end = 0u;
            while (*p >= '0' && *p <= '9') {
                uint32_t digit = (uint32_t)(*p - '0');
                if (end > (1000000u - digit) / 10u) {
                    *out_mask = 0u;
                    return KIRA_GM_ERR_INVALID;
                }
                end = end * 10u + digit;
                p++;
            }
        }

        /* Intentionally normalize reversed ranges (tested by selftest "3-0" -> 0x000FULL). */
        if (end < start) {
            uint32_t tmp = start;
            start = end;
            end = tmp;
        }

        for (uint32_t cpu = start; cpu <= end && cpu < limit; ++cpu) {
            mask |= (1ULL << cpu);
        }

        parsed_any = true;
        expect_token = false;

        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
            p++;
        }
        if (*p == ',') {
            p++;
            expect_token = true;
        } else if (*p != '\0') {
            *out_mask = 0u;
            return KIRA_GM_ERR_INVALID;
        }
    }

    if (!parsed_any || expect_token) {
        *out_mask = 0u;
        return KIRA_GM_ERR_INVALID;
    }

    *out_mask = mask;
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_is_unpriv_errno
 *   requires:   none.
 *   ensures:    returns true iff err is EPERM, EACCES, ENOSYS, or EOPNOTSUPP.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static bool kira_gm_is_unpriv_errno(int err) {
    return (err == EPERM || err == EACCES || err == ENOSYS || err == EOPNOTSUPP);
}

/*
 * Contract: kira_gm_read_sysfs_file
 *   requires:   path != NULL, path[0] != '\0', buf != NULL, buf_sz >= 2.
 *   ensures:    reads up to buf_sz - 1 bytes from regular file without following symlinks;
 *               rejects embedded NUL bytes and clears buf[0] on failure; NUL-terminates buf.
 *   terminates: bounded by buf_sz - 1 bytes (retries only on EINTR).
 *   effects:    read-only sysfs/procfs probe; mutates buf[0..buf_sz-1] only.
 */
static bool kira_gm_read_sysfs_file(const char *path, char *buf, size_t buf_sz) {
    if (buf != NULL && buf_sz > 0u) {
        buf[0] = '\0';
    }
    if (path == NULL || path[0] == '\0' || buf == NULL || buf_sz < 2u) {
        return false;
    }
    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    size_t total = 0u;
    while (total + 1u < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            buf[0] = '\0';
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (total == 0u || memchr(buf, '\0', total) != NULL) {
        buf[0] = '\0';
        return false;
    }
    buf[total] = '\0';
    return true;
}

/*
 * Contract: kira_gm_detect_topo
 *   requires:   out != NULL (returns KIRA_GM_ERR_INVALID otherwise without side effects).
 *   ensures:    populates *out with total_cores in [1, KIRA_GM_MAX_CORES], p_core_mask/ccd0_mask
 *               masked to full online core mask, and on_battery iff exact "Battery"/"Discharging"
 *               sysfs tokens are observed.
 *   terminates: bounded by sysfs read sizes, at most 64 readdir entries, and 16 power_supply probes.
 *   effects:    read-only sysfs/sysconf probes; mutates *out only.
 */
int kira_gm_detect_topo(kira_gm_cpu_topo_t *out) {
    if (out == NULL) {
        return KIRA_GM_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    if (nprocs < 1L) {
        out->total_cores = 1u;
    } else if ((unsigned long)nprocs > (unsigned long)KIRA_GM_MAX_CORES) {
        out->total_cores = KIRA_GM_MAX_CORES;
    } else {
        out->total_cores = (uint32_t)nprocs;
    }

    uint64_t full_mask = kira_gm_full_core_mask(out->total_cores);

    /* Optional Intel hybrid P-core sysfs probe (O_NOFOLLOW + S_ISREG) */
    char buf[256];
    if (kira_gm_read_sysfs_file("/sys/devices/cpu_core/cpus", buf, sizeof(buf))) {
        uint64_t p_mask = 0u;
        if (kira_gm_parse_cpulist(buf, out->total_cores, &p_mask) == KIRA_GM_OK) {
            p_mask &= full_mask;
            if (p_mask != 0u) {
                out->p_core_mask = p_mask;
                out->is_hybrid = (p_mask != full_mask);
            }
        }
    }

    /* Optional AMD CCD0 / L3 cache domain sysfs probe (O_NOFOLLOW + S_ISREG) */
    if (!out->is_hybrid &&
        kira_gm_read_sysfs_file("/sys/devices/system/cpu/cpu0/cache/index3/shared_cpu_list",
                                buf, sizeof(buf))) {
        uint64_t ccd0_mask = 0u;
        if (kira_gm_parse_cpulist(buf, out->total_cores, &ccd0_mask) == KIRA_GM_OK) {
            ccd0_mask &= full_mask;
            if (ccd0_mask != 0u && ccd0_mask != full_mask) {
                out->ccd0_mask = ccd0_mask;
            }
        }
    }

    /* Bounded battery power-supply presence probe (O_DIRECTORY + O_NOFOLLOW + O_CLOEXEC) */
    int ps_fd;
    do {
        ps_fd = open("/sys/class/power_supply", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (ps_fd < 0 && errno == EINTR);
    DIR *ps_dir = (ps_fd >= 0) ? fdopendir(ps_fd) : NULL;
    if (ps_fd >= 0 && ps_dir == NULL) {
        (void)close(ps_fd);
    }
    if (ps_dir != NULL) {
        struct dirent *ent = NULL;
        unsigned int checked = 0u;
        unsigned int scanned = 0u;
        while ((ent = readdir(ps_dir)) != NULL && checked < 16u && scanned < 64u) {
            scanned++;
            if (ent->d_name[0] == '\0' || ent->d_name[0] == '.' ||
                strchr(ent->d_name, '/') != NULL) {
                continue;
            }
            checked++;
            char type_path[256];
            char status_path[256];
            int nt = snprintf(type_path, sizeof(type_path),
                              "/sys/class/power_supply/%s/type", ent->d_name);
            int ns = snprintf(status_path, sizeof(status_path),
                              "/sys/class/power_supply/%s/status", ent->d_name);
            if (nt < 0 || (size_t)nt >= sizeof(type_path) ||
                ns < 0 || (size_t)ns >= sizeof(status_path)) {
                continue;
            }
            char type_buf[64];
            char status_buf[64];
            if (kira_gm_read_sysfs_file(type_path, type_buf, sizeof(type_buf)) &&
                strncmp(type_buf, "Battery", 7u) == 0 &&
                (type_buf[7] == '\0' || type_buf[7] == '\n' || type_buf[7] == '\r') &&
                kira_gm_read_sysfs_file(status_path, status_buf, sizeof(status_buf)) &&
                strncmp(status_buf, "Discharging", 11u) == 0 &&
                (status_buf[11] == '\0' || status_buf[11] == '\n' || status_buf[11] == '\r')) {
                out->on_battery = true;
                break;
            }
        }
        closedir(ps_dir);
    }

    if (!kira_gm_verify_topo(out)) {
        return KIRA_GM_ERR_INVALID;
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_probe_sched_ext
 *   requires:   out_enabled != NULL.
 *   ensures:    probes /sys/kernel/sched_ext/state via kira_gm_read_sysfs_file
 *               (O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK + S_ISREG);
 *               sets *out_enabled = true iff state begins with "enabled", else
 *               false. Never hard-fails on kernels without sched_ext.
 *   terminates: O(1) (single open/fstat/read/close <= 32 bytes).
 *   effects:    mutates *out_enabled.
 */
static int kira_gm_probe_sched_ext(bool *out_enabled) {
    if (out_enabled == NULL) {
        return KIRA_GM_ERR_INVALID;
    }
    *out_enabled = false;

    char buf[32];
    if (kira_gm_read_sysfs_file("/sys/kernel/sched_ext/state", buf, sizeof(buf)) &&
        strncmp(buf, "enabled", 7u) == 0 &&
        (buf[7] == '\0' || buf[7] == '\n' || buf[7] == '\r')) {
        *out_enabled = true;
    }
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_apply_sched_pid
 *   requires:   pid >= 0, pid != 1, plan != NULL, rep != NULL.
 *   ensures:    probes SCHED_EXT (policy 7) when active and falls back gracefully
 *               to SCHED_OTHER EEVDF sched_setattr or setpriority() on
 *               EPERM/EACCES/ENOSYS/EINVAL/EOPNOTSUPP.
 *   terminates: constant time (at most three syscalls).
 *   effects:    mutates target process scheduler attributes and *rep.
 */
static void kira_gm_apply_sched_pid(pid_t pid,
                                    const kira_gm_plan_t *plan,
                                    kira_gm_apply_report_t *rep) {
    if (pid < 0 || pid == 1 || plan == NULL || rep == NULL) {
        return;
    }
    if (plan->renice_value < -20 || plan->renice_value > 19) {
        rep->last_errno = EINVAL;
        return;
    }

#ifdef SYS_sched_setattr
    if (plan->eevdf_slice_ns >= KIRA_GM_EEVDF_SLICE_MIN_NS &&
        plan->eevdf_slice_ns <= KIRA_GM_EEVDF_SLICE_MAX_NS) {
        bool scx_enabled = false;
        (void)kira_gm_probe_sched_ext(&scx_enabled);

        struct kira_gm_sched_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.size = (uint32_t)sizeof(attr);
        attr.sched_policy = scx_enabled ? (uint32_t)SCHED_EXT : (uint32_t)SCHED_OTHER;
        attr.sched_flags = 0u;
        attr.sched_nice = (int32_t)plan->renice_value;
        attr.sched_runtime = plan->eevdf_slice_ns;

        errno = 0;
        if (syscall(SYS_sched_setattr, pid, &attr, 0U) == 0) {
            rep->eevdf_slice_applied = true;
            rep->nice_applied = true;
            return;
        }

        int err = errno;
        if (scx_enabled &&
            (err == EPERM || err == EACCES || err == ENOSYS ||
             err == EINVAL || err == EOPNOTSUPP)) {
            attr.sched_policy = (uint32_t)SCHED_OTHER;
            errno = 0;
            if (syscall(SYS_sched_setattr, pid, &attr, 0U) == 0) {
                rep->eevdf_slice_applied = true;
                rep->nice_applied = true;
                return;
            }
            err = errno;
        }

        if (err != EPERM && err != EACCES && err != ENOSYS &&
            err != EINVAL && err != EOPNOTSUPP) {
            rep->last_errno = err;
            return;
        }
        /* Graceful fallback to setpriority() below */
    }
#endif

    errno = 0;
    if (setpriority(PRIO_PROCESS, (id_t)pid, (int)plan->renice_value) == 0) {
        rep->nice_applied = true;
    } else {
        int err = errno;
        rep->last_errno = err;
    }
}

/*
 * Contract: kira_gm_apply_sched_self
 *   requires:   plan != NULL and rep != NULL.
 *   ensures:    applies EEVDF sched_setattr on current process with setpriority() fallback on unprivileged kernels.
 *   terminates: constant time (at most three syscalls).
 *   effects:    mutates current process scheduler attributes and *rep.
 */
static void kira_gm_apply_sched_self(const kira_gm_plan_t *plan,
                                     kira_gm_apply_report_t *rep) {
    kira_gm_apply_sched_pid(0, plan, rep);
}

/*
 * Contract: kira_gm_apply_plan_self
 *   requires:   plan != NULL and kira_gm_validate_plan(plan) == true.
 *   ensures:    validates plan fail-closed, snapshots prior timerslack/affinity/nice/ioprio,
 *               applies best-effort self-process policy, rolls back applied attributes if
 *               a non-unprivileged error occurs, and records report in *out if non-NULL.
 *   terminates: bounded by min(KIRA_GM_MAX_CORES, CPU_SETSIZE).
 *   effects:    mutates current process timerslack, affinity, nice/EEVDF slice, ioprio, and *out.
 */
int kira_gm_apply_plan_self(const kira_gm_plan_t *plan, kira_gm_apply_report_t *out) {
    if (!kira_gm_validate_plan(plan)) {
        return KIRA_GM_ERR_INVALID;
    }

    kira_gm_apply_report_t rep;
    memset(&rep, 0, sizeof(rep));

    /* Snapshot current process state for rollback on partial non-unprivileged failure */
    bool have_prev_slack = false;
    unsigned long prev_slack = 0UL;
    errno = 0;
    long cur_slack = prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL);
    if (cur_slack >= 0L) {
        have_prev_slack = true;
        prev_slack = (unsigned long)cur_slack;
    }

    bool have_prev_affinity = false;
    cpu_set_t prev_cpuset;
    CPU_ZERO(&prev_cpuset);
    if (sched_getaffinity(0, sizeof(prev_cpuset), &prev_cpuset) == 0) {
        have_prev_affinity = true;
    }

    bool have_prev_nice = false;
    errno = 0;
    int prev_nice = getpriority(PRIO_PROCESS, 0);
    if (errno == 0) {
        have_prev_nice = true;
    }

#ifdef SYS_ioprio_get
    bool have_prev_ioprio = false;
    errno = 0;
    long prev_ioprio = syscall(SYS_ioprio_get, 1, 0);
    if (prev_ioprio >= 0L) {
        have_prev_ioprio = true;
    }
#endif

    bool hard_fail = false;

    /* 1. Low-latency timer slack (1 ns when active; 0UL resets to kernel default on deactivate) */
    unsigned long slack_ns = plan->active ? 1UL : 0UL;
    errno = 0;
    if (prctl(PR_SET_TIMERSLACK, slack_ns, 0UL, 0UL, 0UL) == 0) {
        rep.timerslack_applied = true;
    } else {
        int err = errno;
        rep.last_errno = err;
        if (!kira_gm_is_unpriv_errno(err)) {
            hard_fail = true;
        }
    }

    /* 2. CPU affinity pinning (if plan specifies a non-zero mask) */
    if (!hard_fail && plan->cpu_affinity_mask != 0u) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        bool any_cpu = false;
        for (uint32_t cpu = 0u; cpu < KIRA_GM_MAX_CORES && cpu < (uint32_t)CPU_SETSIZE; ++cpu) {
            if (((plan->cpu_affinity_mask >> cpu) & 1ULL) != 0ULL) {
                CPU_SET(cpu, &cpuset);
                any_cpu = true;
            }
        }
        if (any_cpu) {
            errno = 0;
            if (sched_setaffinity(0, sizeof(cpuset), &cpuset) == 0) {
                rep.affinity_applied = true;
            } else {
                int err = errno;
                rep.last_errno = err;
                if (!kira_gm_is_unpriv_errno(err)) {
                    hard_fail = true;
                }
            }
        }
    }

    /* 3. Best-effort EEVDF slice via SYS_sched_setattr with graceful fallback
     *    to setpriority(PRIO_PROCESS, 0, renice_value) on EPERM/ENOSYS/EINVAL */
    if (!hard_fail) {
        int prev_err = rep.last_errno;
        rep.last_errno = 0;
        kira_gm_apply_sched_self(plan, &rep);
        if (rep.last_errno != 0 && !kira_gm_is_unpriv_errno(rep.last_errno)) {
            hard_fail = true;
        } else if (rep.last_errno == 0) {
            rep.last_errno = prev_err;
        }
    }

    /* 4. Best-effort Linux I/O priority (EPERM/EACCES is non-fatal) */
#ifdef SYS_ioprio_set
    if (!hard_fail) {
        uint16_t ioprio_val = plan->ioprio_encoded;
        if (ioprio_val == 0u && plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_NONE) {
            ioprio_val = kira_gm_ioprio_encode(plan->ioprio_class, plan->ioprio_level);
        }
        if (ioprio_val != 0u) {
            /* IOPRIO_WHO_PROCESS = 1, who = 0 (current process) */
            errno = 0;
            if (syscall(SYS_ioprio_set, 1, 0, (int)ioprio_val) == 0) {
                rep.ioprio_applied = true;
            } else {
                int err = errno;
                rep.last_errno = err;
                if (!kira_gm_is_unpriv_errno(err)) {
                    hard_fail = true;
                }
            }
        }
    }
#endif

    /* Roll back any applied attributes on partial hard failure */
    if (hard_fail) {
#ifdef SYS_ioprio_get
        if (rep.ioprio_applied && have_prev_ioprio) {
            (void)syscall(SYS_ioprio_set, 1, 0, (int)prev_ioprio);
            rep.ioprio_applied = false;
        }
#endif
        if ((rep.nice_applied || rep.eevdf_slice_applied) && have_prev_nice) {
            (void)setpriority(PRIO_PROCESS, 0, prev_nice);
            rep.nice_applied = false;
            rep.eevdf_slice_applied = false;
        }
        if (rep.affinity_applied && have_prev_affinity) {
            (void)sched_setaffinity(0, sizeof(prev_cpuset), &prev_cpuset);
            rep.affinity_applied = false;
        }
        if (rep.timerslack_applied && have_prev_slack) {
            (void)prctl(PR_SET_TIMERSLACK, prev_slack, 0UL, 0UL, 0UL);
            rep.timerslack_applied = false;
        }
    }

    if (out != NULL) {
        *out = rep;
    }
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_pidfd_open
 *   requires:   pid > 1.
 *   ensures:    returns non-negative pidfd in [0, INT_MAX] on success, or negative -errno on failure/unsupported.
 *   terminates: constant time (single syscall).
 *   effects:    opens a pidfd in the kernel process table.
 */
static int kira_gm_pidfd_open(pid_t pid) {
    if (pid <= 1) {
        return -EINVAL;
    }
#ifdef SYS_pidfd_open
    errno = 0;
    long fd = syscall(SYS_pidfd_open, pid, 0U);
    if (fd >= 0L) {
        if (fd > (long)INT_MAX) {
            return -EINVAL;
        }
        return (int)fd;
    }
    int err = errno;
    return (err > 0) ? -err : -EINVAL;
#else
    (void)pid;
    return -ENOSYS;
#endif
}

/*
 * Contract: kira_gm_read_sysfs_file_at
 *   requires:   dir_fd >= 0, name != NULL, name[0] != '\0', buf != NULL, buf_sz >= 2.
 *   ensures:    reads up to buf_sz - 1 bytes from regular file dir_fd/name without following symlinks;
 *               rejects '/', '.', and '..' path components, rejects embedded NUL bytes,
 *               clears buf[0] on failure, and NUL-terminates buf.
 *   terminates: bounded by buf_sz - 1 bytes (retries only on EINTR).
 *   effects:    read-only sysfs/cgroup probe; mutates buf[0..buf_sz-1] only.
 */
static bool kira_gm_read_sysfs_file_at(int dir_fd,
                                       const char *name,
                                       char *buf,
                                       size_t buf_sz) {
    if (buf != NULL && buf_sz > 0u) {
        buf[0] = '\0';
    }
    if (dir_fd < 0 || name == NULL || name[0] == '\0' || buf == NULL || buf_sz < 2u ||
        strcmp(name, ".") == 0 || strchr(name, '/') != NULL || strstr(name, "..") != NULL) {
        return false;
    }
    int fd;
    do {
        fd = openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return false;
    }
    size_t total = 0u;
    while (total + 1u < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            buf[0] = '\0';
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);
    if (total == 0u || memchr(buf, '\0', total) != NULL) {
        buf[0] = '\0';
        return false;
    }
    buf[total] = '\0';
    return true;
}

/*
 * Contract: kira_gm_write_sysfs_file_at
 *   requires:   dir_fd >= 0, name != NULL, data != NULL, len > 0.
 *   ensures:    writes len bytes to regular file at dir_fd/name via openat(O_NOFOLLOW);
 *               rejects '/', '.', and '..' path components and records errno on write/close failure.
 *   terminates: bounded by len bytes (retries only on EINTR).
 *   effects:    mutates target sysfs/cgroup file on success; mutates *out_errno if non-NULL.
 */
static bool kira_gm_write_sysfs_file_at(int dir_fd,
                                        const char *name,
                                        const char *data,
                                        size_t len,
                                        int *out_errno) {
    if (dir_fd < 0 || name == NULL || name[0] == '\0' || data == NULL || len == 0u ||
        strcmp(name, ".") == 0 || strchr(name, '/') != NULL || strstr(name, "..") != NULL) {
        if (out_errno != NULL) {
            *out_errno = EINVAL;
        }
        return false;
    }

    int fd;
    do {
        fd = openat(dir_fd, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        if (out_errno != NULL) {
            *out_errno = errno;
        }
        return false;
    }

    struct stat st;
    errno = 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int err = (errno != 0) ? errno : EINVAL;
        (void)close(fd);
        if (out_errno != NULL) {
            *out_errno = err;
        }
        return false;
    }

    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            (void)close(fd);
            if (out_errno != NULL) {
                *out_errno = err;
            }
            return false;
        }
        if (n == 0) {
            (void)close(fd);
            if (out_errno != NULL) {
                *out_errno = EIO;
            }
            return false;
        }
        written += (size_t)n;
    }

    errno = 0;
    if (close(fd) != 0 && errno != EINTR) {
        if (out_errno != NULL) {
            *out_errno = errno;
        }
        return false;
    }
    return true;
}

/*
 * Contract: kira_gm_read_cgroup_v2_path
 *   requires:   pid > 1, out_rel != NULL, out_cap >= 2.
 *   ensures:    extracts unified cgroup v2 relative path from /proc/<pid>/cgroup, rejecting '..', NUL, and control chars.
 *   terminates: bounded by 1024-byte procfs read.
 *   effects:    read-only procfs probe; mutates out_rel[0..out_cap-1] only.
 */
static bool kira_gm_read_cgroup_v2_path(pid_t pid, char *out_rel, size_t out_cap) {
    if (pid <= 1 || out_rel == NULL || out_cap < 2u) {
        return false;
    }
    out_rel[0] = '\0';

    char proc_path[64];
    int np = snprintf(proc_path, sizeof(proc_path), "/proc/%ld/cgroup", (long)pid);
    if (np <= 0 || (size_t)np >= sizeof(proc_path)) {
        return false;
    }

    char buf[1024];
    if (!kira_gm_read_sysfs_file(proc_path, buf, sizeof(buf))) {
        return false;
    }

    const char *p = buf;
    while (*p != '\0') {
        const char *line_end = strchr(p, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - p) : strlen(p);
        while (line_len > 0u && p[line_len - 1u] == '\r') {
            line_len--;
        }

        if (line_len >= 4u && p[0] == '0' && p[1] == ':' && p[2] == ':' && p[3] == '/') {
            const char *rel = p + 3;
            size_t rel_len = line_len - 3u;
            if (rel_len == 0u || rel_len >= out_cap || rel[0] != '/') {
                return false;
            }
            for (size_t i = 0u; i < rel_len; ++i) {
                unsigned char ch = (unsigned char)rel[i];
                if (ch < 0x20u || ch == 0x7Fu || ch == '\\') {
                    return false;
                }
                if (i + 1u < rel_len && rel[i] == '.' && rel[i + 1u] == '.') {
                    return false;
                }
            }
            memcpy(out_rel, rel, rel_len);
            out_rel[rel_len] = '\0';
            if (strlen(out_rel) != rel_len) {
                out_rel[0] = '\0';
                return false;
            }
            return true;
        }

        if (line_end == NULL) {
            break;
        }
        p = line_end + 1;
    }

    return false;
}

/*
 * Contract: kira_gm_format_uclamp_pct
 *   requires:   uclamp_val <= KIRA_GM_UCLAMP_MAX, buf != NULL, buf_cap >= 8.
 *   ensures:    formats 0-float fixed-point percentage ("0\n", "XX.YY\n", or "max\n") for cgroup v2 uclamp.
 *   terminates: constant time.
 *   effects:    mutates buf[0..buf_cap-1] only.
 */
static int kira_gm_format_uclamp_pct(uint32_t uclamp_val, char *buf, size_t buf_cap) {
    if (buf != NULL && buf_cap > 0u) {
        buf[0] = '\0';
    }
    if (buf == NULL || buf_cap < 8u || uclamp_val > KIRA_GM_UCLAMP_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    int n;
    if (uclamp_val >= KIRA_GM_UCLAMP_MAX) {
        n = snprintf(buf, buf_cap, "max\n");
    } else if (uclamp_val == 0u) {
        n = snprintf(buf, buf_cap, "0\n");
    } else {
        uint32_t bp = (uclamp_val * 10000u + (KIRA_GM_UCLAMP_MAX / 2u)) / KIRA_GM_UCLAMP_MAX;
        n = snprintf(buf, buf_cap, "%u.%02u\n", (unsigned int)(bp / 100u), (unsigned int)(bp % 100u));
    }
    if (n < 0 || (size_t)n >= buf_cap) {
        buf[0] = '\0';
        return KIRA_GM_ERR_TRUNCATED;
    }
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_apply_cgroup_v2_target
 *   requires:   rep != NULL (no-op otherwise), pid > 1, uclamp_min <= uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *   ensures:    clamps non-zero cgroup_weight to [KIRA_GM_CGROUP_WEIGHT_MIN, KIRA_GM_CGROUP_WEIGHT_MAX]
 *               (0 maps to KIRA_GM_CGROUP_WEIGHT_IDLE), rejects invalid/traversal/control-char cgroup paths
 *               fail-closed with fallback_unprivileged=true and last_errno=EINVAL, snapshots prior
 *               cgroup values, writes cpu.weight and cpu.uclamp.{min,max} under an
 *               O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC fd when permitted, and rolls back partial writes
 *               when a subsequent write fails.
 *   terminates: bounded by fixed procfs/sysfs file I/O (at most 1 procfs read, 1 openat dir, 3 reads, 6 writes).
 *   effects:    mutates cgroup v2 control files if writable and updates *rep.
 */
static void kira_gm_apply_cgroup_v2_target(pid_t pid,
                                           uint32_t cgroup_weight,
                                           uint32_t uclamp_min,
                                           uint32_t uclamp_max,
                                           kira_gm_target_report_t *rep) {
    if (rep == NULL) {
        return;
    }
    if (pid <= 1 || uclamp_min > uclamp_max || uclamp_max > KIRA_GM_UCLAMP_MAX) {
        rep->fallback_unprivileged = true;
        rep->last_errno = EINVAL;
        return;
    }

    char rel[256];
    if (!kira_gm_read_cgroup_v2_path(pid, rel, sizeof(rel)) ||
        rel[0] != '/') {
        rep->fallback_unprivileged = true;
        rep->last_errno = EINVAL;
        return;
    }

    const char *sub = (strcmp(rel, "/") == 0) ? "" : rel;

    uint32_t weight = cgroup_weight;
    if (weight == 0u) {
        weight = KIRA_GM_CGROUP_WEIGHT_IDLE;
    } else if (weight < KIRA_GM_CGROUP_WEIGHT_MIN) {
        weight = KIRA_GM_CGROUP_WEIGHT_MIN;
    } else if (weight > KIRA_GM_CGROUP_WEIGHT_MAX) {
        weight = KIRA_GM_CGROUP_WEIGHT_MAX;
    }

    char cg_dir[320];
    int n_dir = snprintf(cg_dir, sizeof(cg_dir), "/sys/fs/cgroup%s", sub);
    if (n_dir <= 0 || (size_t)n_dir >= sizeof(cg_dir)) {
        rep->fallback_unprivileged = true;
        rep->last_errno = EINVAL;
        return;
    }

    int cg_dir_fd;
    do {
        cg_dir_fd = open(cg_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (cg_dir_fd < 0 && errno == EINTR);
    if (cg_dir_fd < 0) {
        rep->fallback_unprivileged = true;
        rep->last_errno = errno;
        return;
    }

    /* Snapshot prior values for rollback on partial write failure */
    char prev_weight[32];
    char prev_umax[32];
    char prev_umin[32];
    bool have_prev_weight = kira_gm_read_sysfs_file_at(cg_dir_fd, "cpu.weight",
                                                       prev_weight, sizeof(prev_weight));
    bool have_prev_umax = kira_gm_read_sysfs_file_at(cg_dir_fd, "cpu.uclamp.max",
                                                     prev_umax, sizeof(prev_umax));
    bool have_prev_umin = kira_gm_read_sysfs_file_at(cg_dir_fd, "cpu.uclamp.min",
                                                     prev_umin, sizeof(prev_umin));

    char val_buf[32];
    int n_val = snprintf(val_buf, sizeof(val_buf), "%u\n", (unsigned int)weight);
    if (n_val > 0 && (size_t)n_val < sizeof(val_buf)) {
        int err = 0;
        if (kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.weight", val_buf, (size_t)n_val, &err)) {
            rep->cgroup_weight_applied = true;
        } else {
            rep->fallback_unprivileged = true;
            if (err != 0) {
                rep->last_errno = err;
            }
        }
    } else {
        rep->fallback_unprivileged = true;
        rep->last_errno = EINVAL;
    }

    char umax_buf[16];
    char umin_buf[16];
    if (kira_gm_format_uclamp_pct(uclamp_max, umax_buf, sizeof(umax_buf)) == KIRA_GM_OK &&
        kira_gm_format_uclamp_pct(uclamp_min, umin_buf, sizeof(umin_buf)) == KIRA_GM_OK) {
        int err_max = 0;
        int err_min = 0;
        bool ok_max = kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.uclamp.max",
                                                  umax_buf, strlen(umax_buf), &err_max);
        bool ok_min = kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.uclamp.min",
                                                  umin_buf, strlen(umin_buf), &err_min);

        if (ok_max && ok_min) {
            rep->uclamp_applied = true;
        } else {
            /* Roll back partial uclamp write so min/max stay coherent */
            if (ok_max && have_prev_umax) {
                (void)kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.uclamp.max",
                                                  prev_umax, strlen(prev_umax), NULL);
            }
            if (ok_min && have_prev_umin) {
                (void)kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.uclamp.min",
                                                  prev_umin, strlen(prev_umin), NULL);
            }
            int eff_err = (err_max != 0) ? err_max : err_min;
            if (eff_err != 0 && !kira_gm_is_unpriv_errno(eff_err) &&
                rep->cgroup_weight_applied && have_prev_weight) {
                (void)kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.weight",
                                                  prev_weight, strlen(prev_weight), NULL);
                rep->cgroup_weight_applied = false;
            }
            rep->fallback_unprivileged = true;
            if (eff_err != 0) {
                rep->last_errno = eff_err;
            }
        }
    } else {
        if (rep->cgroup_weight_applied && have_prev_weight) {
            (void)kira_gm_write_sysfs_file_at(cg_dir_fd, "cpu.weight",
                                              prev_weight, strlen(prev_weight), NULL);
            rep->cgroup_weight_applied = false;
        }
        rep->fallback_unprivileged = true;
        rep->last_errno = EINVAL;
    }

    (void)close(cg_dir_fd);
}

/*
 * Contract: kira_gm_apply_plan_target
 *   requires:   pid >= 0, pid != 1, kira_gm_validate_plan(plan), uclamp_min <= uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *   ensures:    pins target via pidfd_open, snapshots prior affinity/nice/ioprio, enforces
 *               affinity/sched/ioprio/uclamp/cgroup v2 cpu.weight, rolls back applied attributes
 *               on non-unprivileged failure while keeping target alive, and falls back safely
 *               when unprivileged; returns KIRA_GM_ERR_NOT_FOUND if pid is dead.
 *   terminates: bounded by min(KIRA_GM_MAX_CORES, CPU_SETSIZE) and fixed sysfs/procfs I/O.
 *   effects:    mutates target process/cgroup scheduling state and *out (if non-NULL).
 */
int kira_gm_apply_plan_target(pid_t pid,
                              const kira_gm_plan_t *plan,
                              uint32_t uclamp_min,
                              uint32_t uclamp_max,
                              kira_gm_target_report_t *out) {
    if (pid < 0 || pid == 1 || !kira_gm_validate_plan(plan) ||
        uclamp_min > uclamp_max || uclamp_max > KIRA_GM_UCLAMP_MAX) {
        return KIRA_GM_ERR_INVALID;
    }

    pid_t target_pid = (pid == 0) ? getpid() : pid;
    if (target_pid <= 1) {
        return KIRA_GM_ERR_INVALID;
    }

    kira_gm_target_report_t rep;
    memset(&rep, 0, sizeof(rep));

    int pidfd = kira_gm_pidfd_open(target_pid);
    if (pidfd >= 0) {
        rep.pidfd_opened = true;
    } else {
        int err = -pidfd;
        if (err == ESRCH) {
            return KIRA_GM_ERR_NOT_FOUND;
        }
        rep.fallback_unprivileged = true;
        rep.last_errno = err;
        errno = 0;
        if (kill(target_pid, 0) != 0 && errno == ESRCH) {
            return KIRA_GM_ERR_NOT_FOUND;
        }
    }

    /* Snapshot prior target state for rollback on partial non-unprivileged failure */
    bool have_prev_affinity = false;
    cpu_set_t prev_cpuset;
    CPU_ZERO(&prev_cpuset);
    if (sched_getaffinity(target_pid, sizeof(prev_cpuset), &prev_cpuset) == 0) {
        have_prev_affinity = true;
    }

    bool have_prev_nice = false;
    errno = 0;
    int prev_nice = getpriority(PRIO_PROCESS, (id_t)target_pid);
    if (errno == 0) {
        have_prev_nice = true;
    }

#ifdef SYS_ioprio_get
    bool have_prev_ioprio = false;
    errno = 0;
    long prev_ioprio = syscall(SYS_ioprio_get, 1, (int)target_pid);
    if (prev_ioprio >= 0L) {
        have_prev_ioprio = true;
    }
#endif

    bool hard_fail = false;

    /* 1. CPU affinity pinning */
    if (plan->cpu_affinity_mask != 0u) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        bool any_cpu = false;
        for (uint32_t cpu = 0u; cpu < KIRA_GM_MAX_CORES && cpu < (uint32_t)CPU_SETSIZE; ++cpu) {
            if (((plan->cpu_affinity_mask >> cpu) & 1ULL) != 0ULL) {
                CPU_SET(cpu, &cpuset);
                any_cpu = true;
            }
        }
        if (any_cpu) {
            errno = 0;
            if (sched_setaffinity(target_pid, sizeof(cpuset), &cpuset) == 0) {
                rep.affinity_applied = true;
            } else {
                int err = errno;
                if (err == ESRCH) {
                    if (pidfd >= 0) {
                        (void)close(pidfd);
                    }
                    return KIRA_GM_ERR_NOT_FOUND;
                }
                rep.last_errno = err;
                if (kira_gm_is_unpriv_errno(err)) {
                    rep.fallback_unprivileged = true;
                } else {
                    hard_fail = true;
                }
            }
        }
    }

    /* 2. EEVDF slice / nice enforcement */
    if (!hard_fail) {
        kira_gm_apply_report_t sched_rep;
        memset(&sched_rep, 0, sizeof(sched_rep));
        kira_gm_apply_sched_pid(target_pid, plan, &sched_rep);
        rep.eevdf_slice_applied = sched_rep.eevdf_slice_applied;
        rep.nice_applied = sched_rep.nice_applied;
        if (sched_rep.last_errno != 0) {
            if (sched_rep.last_errno == ESRCH) {
                if (pidfd >= 0) {
                    (void)close(pidfd);
                }
                return KIRA_GM_ERR_NOT_FOUND;
            }
            rep.last_errno = sched_rep.last_errno;
            if (kira_gm_is_unpriv_errno(sched_rep.last_errno)) {
                rep.fallback_unprivileged = true;
            } else {
                hard_fail = true;
            }
        }
    }

    /* 3. Linux I/O priority */
#ifdef SYS_ioprio_set
    if (!hard_fail) {
        uint16_t ioprio_val = plan->ioprio_encoded;
        if (ioprio_val == 0u && plan->ioprio_class != KIRA_GM_IOPRIO_CLASS_NONE) {
            ioprio_val = kira_gm_ioprio_encode(plan->ioprio_class, plan->ioprio_level);
        }
        if (ioprio_val != 0u) {
            errno = 0;
            if (syscall(SYS_ioprio_set, 1, (int)target_pid, (int)ioprio_val) == 0) {
                rep.ioprio_applied = true;
            } else {
                int err = errno;
                if (err == ESRCH) {
                    if (pidfd >= 0) {
                        (void)close(pidfd);
                    }
                    return KIRA_GM_ERR_NOT_FOUND;
                }
                rep.last_errno = err;
                if (kira_gm_is_unpriv_errno(err)) {
                    rep.fallback_unprivileged = true;
                } else {
                    hard_fail = true;
                }
            }
        }
    }
#endif

    /* 4. Per-task uclamp via SYS_sched_setattr */
    if (!hard_fail) {
        int rc_uclamp = kira_gm_apply_uclamp(target_pid, uclamp_min, uclamp_max);
        if (rc_uclamp == 0) {
            rep.uclamp_applied = true;
        } else if (rc_uclamp == 1) {
            rep.fallback_unprivileged = true;
        } else if (rc_uclamp == -ESRCH) {
            if (pidfd >= 0) {
                (void)close(pidfd);
            }
            return KIRA_GM_ERR_NOT_FOUND;
        } else if (rc_uclamp < 0) {
            rep.last_errno = -rc_uclamp;
            if (!kira_gm_is_unpriv_errno(rep.last_errno)) {
                hard_fail = true;
            }
        }
    }

    if (hard_fail) {
#ifdef SYS_ioprio_get
        if (rep.ioprio_applied && have_prev_ioprio) {
            (void)syscall(SYS_ioprio_set, 1, (int)target_pid, (int)prev_ioprio);
            rep.ioprio_applied = false;
        }
#endif
        if ((rep.nice_applied || rep.eevdf_slice_applied) && have_prev_nice) {
            (void)setpriority(PRIO_PROCESS, (id_t)target_pid, prev_nice);
            rep.nice_applied = false;
            rep.eevdf_slice_applied = false;
        }
        if (rep.affinity_applied && have_prev_affinity) {
            (void)sched_setaffinity(target_pid, sizeof(prev_cpuset), &prev_cpuset);
            rep.affinity_applied = false;
        }
    } else {
        /* 5. Cgroup v2 cpu.weight & cpu.uclamp.{min,max} */
        kira_gm_apply_cgroup_v2_target(target_pid, plan->cgroup_weight,
                                       uclamp_min, uclamp_max, &rep);
    }

    if (pidfd >= 0) {
        (void)close(pidfd);
    }

    if (out != NULL) {
        *out = rep;
    }
    return KIRA_GM_OK;
}

/* --- Thermal guardrail & AI GPU-yield signal --- */

/*
 * Contract: kira_gamemode_apply_thermal_guard
 *   requires:   ctx != NULL, ctx->active_count <= KIRA_GM_MAX_CLIENTS,
 *               and temp_mc in [KIRA_GM_TEMP_MIN_MC, KIRA_GM_TEMP_MAX_MC].
 *   ensures:    fails closed with KIRA_GM_ERR_INVALID on corrupted active_count or
 *               out-of-range temperature; trips thermal guard and restores idle plan
 *               when temp_mc >= cutoff; clears below cutoff.
 *   terminates: constant time.
 *   effects:    mutates *ctx; resets process timer slack when tripping active session.
 */
int kira_gamemode_apply_thermal_guard(kira_gamemode_t *ctx, int32_t temp_mc) {
    if (ctx == NULL || ctx->active_count > KIRA_GM_MAX_CLIENTS ||
        temp_mc < KIRA_GM_TEMP_MIN_MC || temp_mc > KIRA_GM_TEMP_MAX_MC) {
        return KIRA_GM_ERR_INVALID;
    }

    ctx->last_temp_mc = temp_mc;

    if (temp_mc >= KIRA_GAMEMODE_THERMAL_CUTOFF_MC) {
        if (!ctx->thermal_guard_tripped) {
            ctx->thermal_guard_tripped = true;
            if (ctx->thermal_trip_count < UINT64_MAX) {
                ctx->thermal_trip_count++;
            }
        }
        if (ctx->active) {
            ctx->active = false;
            if (ctx->deactivation_count < UINT64_MAX) {
                ctx->deactivation_count++;
            }
            (void)prctl(PR_SET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL);
        }
        if (ctx->has_plan) {
            ctx->current_plan.active = false;
            ctx->current_plan.cpu_governor = KIRA_GM_GOV_SCHEDUTIL;
            ctx->current_plan.ioprio_class = KIRA_GM_IOPRIO_CLASS_BE;
            ctx->current_plan.ioprio_level = 4u;
            ctx->current_plan.ioprio_encoded = kira_gm_ioprio_encode(
                KIRA_GM_IOPRIO_CLASS_BE, 4u);
            ctx->current_plan.renice_value = 0;
            ctx->current_plan.split_lock_mitigate_off = false;
            ctx->current_plan.gpu_profile = KIRA_GM_GPU_AUTO;
            ctx->current_plan.compositor_flags = KIRA_GM_COMP_NONE;
            ctx->current_plan.compositor_unredirect = false;
            ctx->current_plan.inhibit_idle = false;
            ctx->current_plan.inhibit_screensaver = false;
            ctx->current_plan.inhibit_notifications = false;
            ctx->current_plan.allow_tearing_vrr = false;
            ctx->current_plan.eevdf_slice_ns = KIRA_GM_EEVDF_SLICE_IDLE_NS;
            ctx->current_plan.cgroup_weight = KIRA_GM_CGROUP_WEIGHT_IDLE;
        }
        return KIRA_GM_OK;
    }

    /* Below thermal cutoff: clear thermal guard and re-engage if games are active */
    ctx->thermal_guard_tripped = false;
    if (ctx->active_count > 0u && !ctx->active) {
        ctx->active = true;
        if (ctx->activation_count < UINT64_MAX) {
            ctx->activation_count++;
        }
    }
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gamemode_should_yield_ai_gpu
 *   requires:   ctx may be NULL.
 *   ensures:    returns true iff GameMode is active and thermal guard is not tripped.
 *   terminates: constant time.
 *   effects:    none.
 */
bool kira_gamemode_should_yield_ai_gpu(const kira_gamemode_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    return kira_gm_is_active(ctx);
}

/* --- Shader-cache & launch-env policy helpers --- */

/*
 * Contract: kira_gamemode_validate_shader_cache
 *   requires:   dir != NULL and max_gb in [KIRA_GM_SHADER_CACHE_MIN_GB, KIRA_GM_SHADER_CACHE_MAX_GB].
 *   ensures:    rejects relative paths, control/DEL bytes, oversized paths, '..', and /tmp segments.
 *   terminates: bounded by 4096 characters.
 *   effects:    none (read-only validation).
 */
int kira_gamemode_validate_shader_cache(const char *dir, uint32_t max_gb) {
    if (dir == NULL || dir[0] != '/' || dir[1] == '\0') {
        return KIRA_GM_ERR_INVALID;
    }
    if (max_gb < KIRA_GM_SHADER_CACHE_MIN_GB ||
        max_gb > KIRA_GM_SHADER_CACHE_MAX_GB) {
        return KIRA_GM_ERR_INVALID;
    }

    size_t len = 0u;
    for (const char *p = dir; *p != '\0'; ++p) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x20u || ch == 0x7Fu ||
            ch == ';' || ch == '|' || ch == '&' ||
            ch == '$' || ch == '`' || ch == '\\') {
            return KIRA_GM_ERR_INVALID;
        }
        len++;
        if (len >= 4096u) {
            return KIRA_GM_ERR_INVALID;
        }
    }

    if (strstr(dir, "..") != NULL) {
        return KIRA_GM_ERR_INVALID;
    }

    const char *scan = dir;
    while ((scan = strstr(scan, "/tmp")) != NULL) {
        if (scan[4] == '\0' || scan[4] == '/') {
            return KIRA_GM_ERR_INVALID;
        }
        scan += 4;
    }
    if (strncmp(dir, "/dev/shm", 8u) == 0 && (dir[8] == '\0' || dir[8] == '/')) {
        return KIRA_GM_ERR_INVALID;
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gamemode_format_mesa_cache_env
 *   requires:   dir != NULL, max_gb valid, out != NULL, out_cap > 0.
 *   ensures:    validates cache dir/size and writes Mesa env lines into out, or clears out on error.
 *   terminates: bounded by 4096 characters.
 *   effects:    mutates out[0..out_cap-1] only.
 */
int kira_gamemode_format_mesa_cache_env(const char *dir,
                                        uint32_t max_gb,
                                        char *out,
                                        size_t out_cap) {
    if (out == NULL || out_cap == 0u) {
        return KIRA_GM_ERR_INVALID;
    }
    out[0] = '\0';

    if (kira_gamemode_validate_shader_cache(dir, max_gb) != KIRA_GM_OK) {
        return KIRA_GM_ERR_INVALID;
    }

    int written = snprintf(out, out_cap,
                           "MESA_SHADER_CACHE_DIR=%s\nMESA_SHADER_CACHE_MAX_SIZE=%uG",
                           dir, (unsigned int)max_gb);
    if (written < 0 || (size_t)written >= out_cap) {
        out[0] = '\0';
        return KIRA_GM_ERR_TRUNCATED;
    }

    return KIRA_GM_OK;
}

/* --- Closed-loop ADPF -> SYS_sched_setattr uclamp (0-float integer fixed-point) --- */

/*
 * Contract: kira_gm_adpf_init
 *   requires:   s may be NULL.
 *   ensures:    initializes ADPF state with target_ns, uclamp_min=0, uclamp_max=KIRA_GM_UCLAMP_MAX.
 *   terminates: constant time.
 *   effects:    mutates *s only.
 */
void kira_gm_adpf_init(kira_gm_adpf_t *s, uint64_t target_ns) {
    if (s == NULL) {
        return;
    }
    s->target_ns = target_ns;
    s->uclamp_min = 0u;
    s->uclamp_max = KIRA_GM_UCLAMP_MAX;
    s->thermal_throttled = false;
    s->frames_reported = 0u;
}

/*
 * Contract: kira_gm_adpf_report_frame
 *   requires:   s != NULL and s->uclamp_min <= s->uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *   ensures:    updates uclamp_min/uclamp_max within [0, KIRA_GM_UCLAMP_MAX] using 0-float fixed-point math;
 *               saturates frames_reported at UINT64_MAX.
 *   terminates: constant time.
 *   effects:    mutates *s only.
 */
int kira_gm_adpf_report_frame(kira_gm_adpf_t *s,
                              uint64_t actual_ns,
                              bool thermal_throttled) {
    if (s == NULL) {
        return KIRA_GM_ERR_INVALID;
    }
    if (s->uclamp_max > KIRA_GM_UCLAMP_MAX || s->uclamp_min > s->uclamp_max) {
        return KIRA_GM_ERR_INVALID;
    }

    s->thermal_throttled = thermal_throttled;
    if (s->frames_reported < UINT64_MAX) {
        s->frames_reported++;
    }

    if (thermal_throttled) {
        s->uclamp_min = 0u;
        s->uclamp_max = 512u;
        return KIRA_GM_OK;
    }

    s->uclamp_max = KIRA_GM_UCLAMP_MAX;

    if (s->target_ns > 0u) {
        uint64_t q = s->target_ns / 20ULL;
        uint64_t r = s->target_ns % 20ULL;
        uint64_t thresh_hi = q * 17ULL + (r * 17ULL) / 20ULL;
        uint64_t thresh_lo = q * 11ULL + (r * 11ULL + 19ULL) / 20ULL;
        if (actual_ns > thresh_hi) {
            if (s->uclamp_min >= 768u - 64u) {
                s->uclamp_min = 768u;
            } else {
                s->uclamp_min += 64u;
            }
        } else if (actual_ns < thresh_lo) {
            if (s->uclamp_min > 32u) {
                s->uclamp_min -= 32u;
            } else {
                s->uclamp_min = 0u;
            }
        }
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_apply_uclamp
 *   requires:   pid >= 0, pid != 1, uclamp_min <= uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *   ensures:    applies sched_setattr uclamp or returns 1 on unprivileged/unsupported kernels.
 *   terminates: constant time.
 *   effects:    invokes SYS_sched_setattr for target pid.
 */
int kira_gm_apply_uclamp(pid_t pid, uint32_t uclamp_min, uint32_t uclamp_max) {
    if (pid < 0 || pid == 1 || uclamp_min > uclamp_max || uclamp_max > KIRA_GM_UCLAMP_MAX) {
        return -EINVAL;
    }

    kira_sched_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.size = (uint32_t)sizeof(attr);
    attr.sched_flags = (uint64_t)(SCHED_FLAG_KEEP_ALL |
                                  SCHED_FLAG_UTIL_CLAMP_MIN |
                                  SCHED_FLAG_UTIL_CLAMP_MAX);
    attr.sched_util_min = uclamp_min;
    attr.sched_util_max = uclamp_max;

#ifdef SYS_sched_setattr
    errno = 0;
    if (syscall(SYS_sched_setattr, pid, &attr, 0U) == 0) {
        return 0;
    }
    int err = errno;
    if (err == EPERM || err == EACCES || err == ENOSYS || err == EOPNOTSUPP) {
        return 1;
    }
    return (err > 0) ? -err : -EINVAL;
#else
    (void)attr;
    return 1;
#endif
}


/*
 * Contract: kira_gm_thermal_headroom_i8
 *   requires:   none.
 *   ensures:    computes 0-float INT8 Q7 thermal pressure score in [0, 127]
 *               (0 = cool, >= 64 = throttle, 127 = cutoff/invalid sensor).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
_Static_assert(KIRA_GAMEMODE_THERMAL_CUTOFF_MC > 72000 &&
               (int64_t)(KIRA_GAMEMODE_THERMAL_CUTOFF_MC - 72000) * 80 <= INT32_MAX,
               "thermal headroom intermediate product must not overflow int32_t");

int8_t kira_gm_thermal_headroom_i8(int32_t temp_mc,
                                   bool on_battery,
                                   uint32_t active_clients) {
    if (temp_mc < KIRA_GM_TEMP_MIN_MC || temp_mc > KIRA_GM_TEMP_MAX_MC ||
        temp_mc >= KIRA_GAMEMODE_THERMAL_CUTOFF_MC) {
        return (int8_t)127;
    }

    int32_t score = 0;
    if (temp_mc >= 72000) {
        score += ((temp_mc - 72000) * 80) / (KIRA_GAMEMODE_THERMAL_CUTOFF_MC - 72000);
    }
    if (on_battery) {
        score += 16;
    }
    if (active_clients > 1u) {
        uint32_t extra = active_clients - 1u;
        if (extra > 8u) {
            extra = 8u;
        }
        score += (int32_t)(extra * 2u);
    }

    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_gm_apply_plan_batch_l3
 *   requires:   pids != NULL, pid_count > 0, pids[i] >= 0 && pids[i] != 1,
 *               kira_gm_validate_plan(plan), uclamp_min <= uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *   ensures:    applies plan across pids[0..pid_count), selecting the staging arena tier
 *               via kira_huge_select_tier(bytes) (preserving KIRA_HUGE_TIER_2M whenever
 *               bytes >= KIRA_MTHP_2M_SIZE, no 4 MiB cap), and returning
 *               count of successfully targeted PIDs, or KIRA_GM_ERR_INVALID on invalid input.
 *   terminates: bounded by pid_count.
 *   effects:    may allocate/free HugePage arena; mutates target processes and out_reports.
 */
int kira_gm_apply_plan_batch_l3(const pid_t *pids,
                                size_t pid_count,
                                const kira_gm_plan_t *plan,
                                uint32_t uclamp_min,
                                uint32_t uclamp_max,
                                kira_gm_target_report_t *out_reports) {
    if (pids == NULL || pid_count == 0u || !kira_gm_validate_plan(plan) ||
        uclamp_min > uclamp_max || uclamp_max > KIRA_GM_UCLAMP_MAX) {
        return KIRA_GM_ERR_INVALID;
    }

    if (pid_count > (size_t)INT_MAX || pid_count > SIZE_MAX / sizeof(kira_gm_target_report_t)) {
        return KIRA_GM_ERR_INVALID;
    }

    for (size_t i = 0u; i < pid_count; ++i) {
        if (pids[i] < 0 || pids[i] == 1) {
            return KIRA_GM_ERR_INVALID;
        }
    }

    kira_huge_buf_t arena = { 0 };
    kira_gm_target_report_t *reps = out_reports;
    if (reps == NULL) {
        size_t bytes = pid_count * sizeof(kira_gm_target_report_t);
        kira_huge_tier_t tier = kira_huge_select_tier(bytes);
        if (bytes >= KIRA_MTHP_2M_SIZE) {
            tier = KIRA_HUGE_TIER_2M;
        }
        if (!kira_huge_alloc_tier(bytes, tier, true, &arena) ||
            !kira_huge_truss_buf_valid(&arena, bytes)) {
            kira_huge_free(&arena);
            return KIRA_GM_ERR_INVALID;
        }
        reps = (kira_gm_target_report_t *)arena.ptr;
    }

    int applied_count = 0;
    for (size_t i = 0u; i < pid_count; ++i) {
        if (out_reports != NULL) {
            memset(&reps[i], 0, sizeof(reps[i]));
        }
        if (kira_gm_apply_plan_target(pids[i], plan, uclamp_min, uclamp_max, &reps[i]) == KIRA_GM_OK) {
            if (applied_count < INT_MAX) {
                applied_count++;
            }
        }
    }

    kira_huge_free(&arena);
    return applied_count;
}

/* --- Flat 0-float INT8 LSM deadline/affinity step contract --- */

#define KIRA_GM_SLOT_BOOST_MAX ((int8_t)15) /* strictly below realtime cap (16) */
_Static_assert(KIRA_GM_SLOT_BOOST_MAX >= 0 && KIRA_GM_SLOT_BOOST_MAX < 16,
               "dyn_boost cap must remain strictly below realtime cap");
_Static_assert(INT8_MAX == 127 && (INT8_MAX + (16 * 2) + KIRA_GM_SLOT_BOOST_MAX) <= INT32_MAX,
               "INT8 lsm_score intermediate sum must not overflow int32_t");

typedef struct kira_gm_slot {
    uint64_t affinity_mask;
    uint64_t soft_mask;
    uint64_t p_core_mask;
    uint64_t seq;
    int8_t   base_prio;
    int8_t   dyn_boost;
    int8_t   lsm_score;
    uint8_t  missed_deadlines;
} kira_gm_slot_t;

_Static_assert(sizeof(kira_gm_slot_t) < 65536u,
               "kira_gm_slot_t must stay below 64 KiB stack guard");

/*
 * Contract: kira_gm_step_contract
 *   requires:   slot != NULL, slot->affinity_mask != 0, slot->dyn_boost in [0, KIRA_GM_SLOT_BOOST_MAX],
 *               slot->seq < UINT64_MAX (returns KIRA_GM_ERR_INVALID without mutation otherwise).
 *               thermal_pressure_i8 is total over [INT8_MIN, INT8_MAX] (< 0 clamped to 0, >= 64 suppresses boost).
 *   ensures:    preserves non-zero affinity_mask, clamps dyn_boost to [0, KIRA_GM_SLOT_BOOST_MAX],
 *               steers soft_mask toward (affinity_mask & p_core_mask) on missed deadlines when non-zero,
 *               saturates missed_deadlines in [0, UINT8_MAX], clamps 0-float INT8 lsm_score to [0, 127],
 *               and increments slot->seq by exactly 1.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *slot only on KIRA_GM_OK.
 */
int kira_gm_step_contract(kira_gm_slot_t *slot,
                          bool missed_deadline,
                          int8_t thermal_pressure_i8) {
    if (slot == NULL || slot->affinity_mask == 0u || slot->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (slot->dyn_boost < 0 || slot->dyn_boost > KIRA_GM_SLOT_BOOST_MAX) {
        return KIRA_GM_ERR_INVALID;
    }

    int32_t tp = (thermal_pressure_i8 < 0) ? 0 : (int32_t)thermal_pressure_i8;
    int32_t boost = (int32_t)slot->dyn_boost;

    if (missed_deadline) {
        if (slot->missed_deadlines < UINT8_MAX) {
            slot->missed_deadlines++;
        }
        uint64_t p_target = slot->affinity_mask & slot->p_core_mask;
        slot->soft_mask = (p_target != 0u) ? p_target : slot->affinity_mask;
        if (tp < 64 && boost < (int32_t)KIRA_GM_SLOT_BOOST_MAX) {
            boost += 1;
        }
    } else {
        if (slot->missed_deadlines > 0u) {
            slot->missed_deadlines--;
        }
        if (boost > 0) {
            boost -= 1;
        }
        if (slot->soft_mask == 0u || (slot->soft_mask & slot->affinity_mask) == 0u) {
            slot->soft_mask = slot->affinity_mask;
        }
    }

    if (boost < 0) {
        boost = 0;
    } else if (boost > (int32_t)KIRA_GM_SLOT_BOOST_MAX) {
        boost = (int32_t)KIRA_GM_SLOT_BOOST_MAX;
    }
    slot->dyn_boost = (int8_t)boost;

    int32_t miss_term = (slot->missed_deadlines > 16u) ? 16 : (int32_t)slot->missed_deadlines;
    int32_t score = tp + miss_term * 2 + boost;
    if (score > 127) {
        score = 127;
    } else if (score < 0) {
        score = 0;
    }
    slot->lsm_score = (int8_t)score;
    slot->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- QoS class policy & thermal dwell hysteresis --- */

#define KIRA_GM_THERMAL_TRIP_MC   92000
#define KIRA_GM_THERMAL_CLEAR_MC  87000
#define KIRA_GM_THERMAL_DWELL_MS  2000ULL
#define KIRA_GM_BOOST_CEIL        15u
#define KIRA_GM_ECO_UCLAMP_MAX    384u
#define KIRA_GM_ECO_CGROUP_WEIGHT 50u
#define KIRA_GM_FNV1A64_OFFSET    14695981039346656037ULL
#define KIRA_GM_FNV1A64_PRIME     1099511628211ULL

typedef enum kira_gm_qos_class {
    KIRA_GM_QOS_BACKGROUND_ECO = 0,
    KIRA_GM_QOS_NORMAL         = 1,
    KIRA_GM_QOS_INTERACTIVE    = 2,
    KIRA_GM_QOS_GAME_REALTIME  = 3
} kira_gm_qos_class_t;

typedef struct kira_gm_qos_state {
    uint64_t proof_digest;
    uint64_t seq;
    uint64_t thermal_trip_ms;
    uint64_t cool_since_ms;
    uint32_t fg_quantum_ns;
    int32_t  last_temp_mc;
    uint16_t uclamp_max;
    uint16_t cgroup_weight;
    uint16_t ioprio_encoded;
    uint8_t  qos_class;
    uint8_t  quantum_sep;
    uint8_t  dyn_boost;
    uint8_t  thermal_latched;
    uint8_t  cool_pending;
    uint8_t  ioprio_class;
    uint8_t  reserved[4];
} kira_gm_qos_state_t;

_Static_assert(sizeof(kira_gm_qos_state_t) <= 64u,
               "kira_gm_qos_state_t must fit in <= 64 bytes");

/*
 * Contract: kira_gm_fnv1a64_byte
 *   requires:   none (all uint64_t h and uint8_t b values are valid).
 *   ensures:    returns (h ^ (uint64_t)b) * KIRA_GM_FNV1A64_PRIME modulo 2^64.
 *   terminates: constant time O(1).
 *   effects:    none (pure function).
 */
static uint64_t kira_gm_fnv1a64_byte(uint64_t h, uint8_t b) {
    h ^= (uint64_t)b;
    h *= KIRA_GM_FNV1A64_PRIME;
    return h;
}

/*
 * Contract: kira_gm_fnv1a64_u64
 *   requires:   none (all uint64_t h and uint64_t v values are valid).
 *   ensures:    returns the result of folding all 8 bytes of v (little-endian)
 *               into h via kira_gm_fnv1a64_byte.
 *   terminates: constant time (exactly 8 iterations).
 *   effects:    none (pure function).
 */
static uint64_t kira_gm_fnv1a64_u64(uint64_t h, uint64_t v) {
    for (unsigned int i = 0u; i < 8u; ++i) {
        h = kira_gm_fnv1a64_byte(h, (uint8_t)((v >> (i * 8u)) & 0xFFu));
    }
    return h;
}

/*
 * Contract: kira_gm_fnv1a64_u32
 *   requires:   none (all uint64_t h and uint32_t v values are valid).
 *   ensures:    returns the result of folding all 4 bytes of v (little-endian)
 *               into h via kira_gm_fnv1a64_byte.
 *   terminates: constant time (exactly 4 iterations).
 *   effects:    none (pure function).
 */
static uint64_t kira_gm_fnv1a64_u32(uint64_t h, uint32_t v) {
    for (unsigned int i = 0u; i < 4u; ++i) {
        h = kira_gm_fnv1a64_byte(h, (uint8_t)((v >> (i * 8u)) & 0xFFu));
    }
    return h;
}

/*
 * Contract: kira_gm_fnv1a64_u16
 *   requires:   none (all uint64_t h and uint16_t v values are valid).
 *   ensures:    returns the result of folding both bytes of v (little-endian)
 *               into h via kira_gm_fnv1a64_byte.
 *   terminates: constant time O(1).
 *   effects:    none (pure function).
 */
static uint64_t kira_gm_fnv1a64_u16(uint64_t h, uint16_t v) {
    h = kira_gm_fnv1a64_byte(h, (uint8_t)(v & 0xFFu));
    h = kira_gm_fnv1a64_byte(h, (uint8_t)((v >> 8u) & 0xFFu));
    return h;
}

/*
 * Contract: kira_gm_qos_step_l3
 *   requires:   st != NULL, st->seq < UINT64_MAX,
 *               qos_class in [KIRA_GM_QOS_BACKGROUND_ECO, KIRA_GM_QOS_GAME_REALTIME],
 *               temp_mc in [KIRA_GM_TEMP_MIN_MC, KIRA_GM_TEMP_MAX_MC],
 *               quantum_sep in {0, 1, 2}.
 *   ensures:    pure ISO C11 (0 heap, 0 float, 0 syscalls, < 128 B stack);
 *               applies NT5-style thermal dwell hysteresis (trip >= 92000 mC,
 *               clear <= 87000 mC AND dwell >= 2000 ms), selects
 *               fg_quantum_ns from {2ms, 3ms, 4ms} by quantum_sep, enforces
 *               dyn_boost <= KIRA_GM_BOOST_CEIL (15), enforces EcoQoS tuple
 *               (uclamp_max <= 384, cgroup_weight <= 50, IOPRIO_CLASS_IDLE),
 *               and chains deterministic FNV-1a proof_digest with seq + 1.
 *   terminates: constant time O(1).
 *   effects:    mutates *st only.
 */
int kira_gm_qos_step_l3(kira_gm_qos_state_t *st,
                        kira_gm_qos_class_t qos_class,
                        int32_t temp_mc,
                        uint64_t now_ms,
                        uint8_t quantum_sep,
                        uint8_t requested_boost,
                        bool on_battery) {
    static const uint32_t k_fg_quantum_ns[3] = {
        2000000u, /* 2 ms */
        3000000u, /* 3 ms */
        4000000u  /* 4 ms */
    };

    if (st == NULL || st->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if ((unsigned int)qos_class > (unsigned int)KIRA_GM_QOS_GAME_REALTIME) {
        return KIRA_GM_ERR_INVALID;
    }
    if (temp_mc < KIRA_GM_TEMP_MIN_MC || temp_mc > KIRA_GM_TEMP_MAX_MC) {
        return KIRA_GM_ERR_INVALID;
    }
    if (quantum_sep > 2u) {
        return KIRA_GM_ERR_INVALID;
    }

    /* Thermal dwell hysteresis mirroring NT5 po/thermal.c */
    if (temp_mc >= KIRA_GM_THERMAL_TRIP_MC) {
        if (st->thermal_latched == 0u) {
            st->thermal_latched = 1u;
            st->thermal_trip_ms = now_ms;
        }
        st->cool_pending = 0u;
        st->cool_since_ms = 0ULL;
    } else if (st->thermal_latched != 0u) {
        if (temp_mc <= KIRA_GM_THERMAL_CLEAR_MC) {
            if (st->cool_pending == 0u || now_ms < st->cool_since_ms) {
                st->cool_pending = 1u;
                st->cool_since_ms = now_ms;
            } else if ((now_ms - st->cool_since_ms) >= KIRA_GM_THERMAL_DWELL_MS) {
                st->thermal_latched = 0u;
                st->cool_pending = 0u;
                st->cool_since_ms = 0ULL;
            }
        } else {
            st->cool_pending = 0u;
            st->cool_since_ms = 0ULL;
        }
    }

    st->last_temp_mc = temp_mc;
    st->qos_class = (uint8_t)qos_class;
    st->quantum_sep = quantum_sep;
    st->fg_quantum_ns = k_fg_quantum_ns[quantum_sep];

    /* Dynamic boost strictly < 16 (KIRA_GM_BOOST_CEIL = 15) */
    uint8_t boost = requested_boost;
    if (boost > KIRA_GM_BOOST_CEIL) {
        boost = KIRA_GM_BOOST_CEIL;
    }
    int8_t pressure = kira_gm_thermal_headroom_i8(temp_mc, on_battery, 1u);
    if (st->thermal_latched != 0u || qos_class == KIRA_GM_QOS_BACKGROUND_ECO) {
        boost = 0u;
    } else if (pressure >= 64 && boost > 4u) {
        boost = 4u;
    }
    st->dyn_boost = boost;

    switch (qos_class) {
        case KIRA_GM_QOS_BACKGROUND_ECO:
            st->uclamp_max = KIRA_GM_ECO_UCLAMP_MAX;
            st->cgroup_weight = KIRA_GM_ECO_CGROUP_WEIGHT;
            st->ioprio_class = (uint8_t)KIRA_GM_IOPRIO_CLASS_IDLE;
            st->ioprio_encoded = kira_gm_ioprio_encode(KIRA_GM_IOPRIO_CLASS_IDLE, 7u);
            break;
        case KIRA_GM_QOS_NORMAL:
            st->uclamp_max = st->thermal_latched ? 640u : 896u;
            st->cgroup_weight = st->thermal_latched ? 100u : 150u;
            st->ioprio_class = (uint8_t)KIRA_GM_IOPRIO_CLASS_BE;
            st->ioprio_encoded = kira_gm_ioprio_encode(KIRA_GM_IOPRIO_CLASS_BE, 4u);
            break;
        case KIRA_GM_QOS_INTERACTIVE:
            st->uclamp_max = st->thermal_latched ? 768u : 1024u;
            st->cgroup_weight = st->thermal_latched ? 150u : 250u;
            st->ioprio_class = (uint8_t)KIRA_GM_IOPRIO_CLASS_BE;
            st->ioprio_encoded = kira_gm_ioprio_encode(KIRA_GM_IOPRIO_CLASS_BE, 2u);
            break;
        case KIRA_GM_QOS_GAME_REALTIME:
        default:
            st->uclamp_max = st->thermal_latched ? 768u : 1024u;
            st->cgroup_weight = st->thermal_latched
                ? 200u
                : (uint16_t)KIRA_GM_CGROUP_WEIGHT_ACTIVE;
            st->ioprio_class = st->thermal_latched
                ? (uint8_t)KIRA_GM_IOPRIO_CLASS_BE
                : (uint8_t)KIRA_GM_IOPRIO_CLASS_RT;
            st->ioprio_encoded = kira_gm_ioprio_encode(
                (kira_gm_ioprio_class_t)st->ioprio_class,
                st->thermal_latched ? 4u : 0u);
            break;
    }

    uint64_t h = (st->seq == 0ULL && st->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : st->proof_digest;
    h = kira_gm_fnv1a64_u64(h, st->seq);
    h = kira_gm_fnv1a64_byte(h, st->qos_class);
    h = kira_gm_fnv1a64_byte(h, st->quantum_sep);
    h = kira_gm_fnv1a64_byte(h, st->dyn_boost);
    h = kira_gm_fnv1a64_byte(h, st->thermal_latched);
    h = kira_gm_fnv1a64_byte(h, st->cool_pending);
    h = kira_gm_fnv1a64_u32(h, (uint32_t)st->last_temp_mc);
    h = kira_gm_fnv1a64_u32(h, st->fg_quantum_ns);
    h = kira_gm_fnv1a64_u16(h, st->uclamp_max);
    h = kira_gm_fnv1a64_u16(h, st->cgroup_weight);
    h = kira_gm_fnv1a64_u16(h, st->ioprio_encoded);
    h = kira_gm_fnv1a64_byte(h, st->ioprio_class);
    st->proof_digest = h;
    st->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- Job-class batch scheduling & FNV-1a replay proof --- */

typedef enum kira_gm_job_role {
    KIRA_GM_ROLE_GAME_FG    = 0,
    KIRA_GM_ROLE_HELPER_ECO = 1
} kira_gm_job_role_t;

typedef struct kira_gm_job_contract {
    pid_t              pid;
    kira_gm_job_role_t role;
    uint64_t           affinity_mask;
    uint32_t           ideal_cpu;
    uint32_t           uclamp_min;
    uint32_t           uclamp_max;
    uint16_t           ioprio_encoded;
    uint8_t            ioprio_class;
    uint8_t            ioprio_level;
    bool               missed_deadline;
    kira_gm_slot_t     slot;
    int                apply_rc;
} kira_gm_job_contract_t;

_Static_assert(sizeof(kira_gm_job_contract_t) < 65536u,
               "kira_gm_job_contract_t must stay below 64 KiB stack guard");

/*
 * Contract: kira_gm_lowest_set_bit
 *   requires:   mask != 0 (returns 0 otherwise).
 *   ensures:    returns lowest bit index in [0, KIRA_GM_MAX_CORES - 1] such that ((mask >> idx) & 1ULL) == 1ULL.
 *   terminates: bounded by KIRA_GM_MAX_CORES (64 iterations).
 *   effects:    none (pure).
 */
static uint32_t kira_gm_lowest_set_bit(uint64_t mask) {
    for (uint32_t bit = 0u; bit < KIRA_GM_MAX_CORES; ++bit) {
        if (((mask >> bit) & 1ULL) != 0ULL) {
            return bit;
        }
    }
    return 0u;
}

/*
 * Contract: kira_gm_apply_job_batch_l3
 *   requires:   pids != NULL, roles != NULL, job_count > 0, job_count <= INT_MAX,
 *               pids[i] >= 0 && pids[i] != 1, roles[i] in {KIRA_GM_ROLE_GAME_FG, KIRA_GM_ROLE_HELPER_ECO},
 *               kira_gm_validate_plan(plan), base_uclamp_min <= base_uclamp_max <= KIRA_GM_UCLAMP_MAX.
 *               out_contracts and out_proof_digest may be NULL.
 *   ensures:    stages per-PID role contracts in a kira_huge_select_tier(bytes) arena
 *               (preserving KIRA_HUGE_TIER_2M whenever bytes >= KIRA_MTHP_2M_SIZE, safe fallback/cleanup),
 *               separates latency-critical KIRA_GM_ROLE_GAME_FG from efficiency-capped
 *               KIRA_GM_ROLE_HELPER_ECO across (affinity_mask, ideal_cpu, uclamp_min, uclamp_max, ioprio),
 *               steps each contract via 0-float INT8 kira_gm_step_contract, chains deterministic
 *               FNV-1a replay proof digest into *out_proof_digest when non-NULL, copies staged
 *               entries into out_contracts when non-NULL, and returns count of contracts applied
 *               (or KIRA_GM_ERR_INVALID on invalid input or arena allocation failure).
 *               Zero floating point, zero VLAs, zero >= 64 KiB stack frames, no 4 MiB cap.
 *   terminates: bounded by job_count (O(job_count)).
 *   effects:    allocates and frees a kira_huge_buf_t arena; mutates out_contracts/out_proof_digest when non-NULL.
 */
int kira_gm_apply_job_batch_l3(const pid_t *pids,
                               const kira_gm_job_role_t *roles,
                               size_t job_count,
                               const kira_gm_plan_t *plan,
                               uint32_t base_uclamp_min,
                               uint32_t base_uclamp_max,
                               int8_t thermal_pressure_i8,
                               bool missed_deadline,
                               kira_gm_job_contract_t *out_contracts,
                               uint64_t *out_proof_digest) {
    if (pids == NULL || roles == NULL || job_count == 0u || !kira_gm_validate_plan(plan) ||
        base_uclamp_min > base_uclamp_max || base_uclamp_max > KIRA_GM_UCLAMP_MAX) {
        return KIRA_GM_ERR_INVALID;
    }

    if (job_count > (size_t)INT_MAX || job_count > SIZE_MAX / sizeof(kira_gm_job_contract_t)) {
        return KIRA_GM_ERR_INVALID;
    }

    for (size_t i = 0u; i < job_count; ++i) {
        if (pids[i] < 0 || pids[i] == 1) {
            return KIRA_GM_ERR_INVALID;
        }
        if (roles[i] != KIRA_GM_ROLE_GAME_FG && roles[i] != KIRA_GM_ROLE_HELPER_ECO) {
            return KIRA_GM_ERR_INVALID;
        }
    }

    size_t bytes = job_count * sizeof(kira_gm_job_contract_t);
    kira_huge_buf_t arena = { 0 };
    kira_huge_tier_t tier = kira_huge_select_tier(bytes);
    if (bytes >= KIRA_MTHP_2M_SIZE) {
        tier = KIRA_HUGE_TIER_2M;
    }
    if (!kira_huge_alloc_tier(bytes, tier, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, bytes)) {
        kira_huge_free(&arena);
        return KIRA_GM_ERR_INVALID;
    }

    kira_gm_job_contract_t *entries = (kira_gm_job_contract_t *)arena.ptr;
    bool thermal_throttled = (thermal_pressure_i8 >= 64);

    uint64_t fg_mask = plan->cpu_affinity_mask;
    if (fg_mask == 0u) {
        fg_mask = UINT64_MAX;
    }
    uint64_t eco_mask = plan->background_affinity_mask;
    if (eco_mask == 0u) {
        eco_mask = fg_mask;
    }

    const uint32_t fg_ideal_cpu = kira_gm_lowest_set_bit(fg_mask);
    const uint32_t eco_ideal_cpu = kira_gm_lowest_set_bit(eco_mask);

    uint32_t fg_umax = thermal_throttled ? 768u : KIRA_GM_UCLAMP_MAX;
    if (fg_umax > base_uclamp_max) {
        fg_umax = base_uclamp_max;
    }
    uint32_t fg_umin = thermal_throttled ? 0u : base_uclamp_min;
    if (fg_umin > 768u) {
        fg_umin = 768u;
    }
    if (fg_umin > fg_umax) {
        fg_umin = fg_umax;
    }
    const kira_gm_ioprio_class_t fg_cls = thermal_throttled
        ? KIRA_GM_IOPRIO_CLASS_BE
        : KIRA_GM_IOPRIO_CLASS_RT;
    const uint8_t fg_lvl = thermal_throttled ? 2u : 0u;
    const uint16_t fg_ioprio_enc = kira_gm_ioprio_encode(fg_cls, fg_lvl);
    const int8_t fg_base_prio = (int8_t)(thermal_throttled ? -4 : -10);

    uint32_t eco_umax = KIRA_GM_ECO_UCLAMP_MAX;
    if (eco_umax > base_uclamp_max) {
        eco_umax = base_uclamp_max;
    }
    const uint16_t eco_ioprio_enc = kira_gm_ioprio_encode(KIRA_GM_IOPRIO_CLASS_IDLE, 7u);

    uint64_t digest = KIRA_GM_FNV1A64_OFFSET;
    int applied_count = 0;

    for (size_t i = 0u; i < job_count; ++i) {
        kira_gm_job_contract_t *c = &entries[i];
        c->pid = pids[i];
        c->role = roles[i];

        if (roles[i] == KIRA_GM_ROLE_GAME_FG) {
            c->affinity_mask = fg_mask;
            c->ideal_cpu = fg_ideal_cpu;
            c->uclamp_min = fg_umin;
            c->uclamp_max = fg_umax;
            c->ioprio_class = (uint8_t)fg_cls;
            c->ioprio_level = fg_lvl;
            c->ioprio_encoded = fg_ioprio_enc;
            c->missed_deadline = missed_deadline;

            c->slot.affinity_mask = fg_mask;
            c->slot.soft_mask = fg_mask;
            c->slot.p_core_mask = fg_mask;
            c->slot.seq = (uint64_t)i;
            c->slot.base_prio = fg_base_prio;
            c->slot.dyn_boost = 0;
            c->slot.lsm_score = 0;
            c->slot.missed_deadlines = 0u;

            c->apply_rc = kira_gm_step_contract(&c->slot, missed_deadline, thermal_pressure_i8);
        } else {
            c->affinity_mask = eco_mask;
            c->ideal_cpu = eco_ideal_cpu;
            c->uclamp_min = 0u;
            c->uclamp_max = eco_umax;
            c->ioprio_class = (uint8_t)KIRA_GM_IOPRIO_CLASS_IDLE;
            c->ioprio_level = 7u;
            c->ioprio_encoded = eco_ioprio_enc;
            c->missed_deadline = false;

            c->slot.affinity_mask = eco_mask;
            c->slot.soft_mask = eco_mask;
            c->slot.p_core_mask = 0u;
            c->slot.seq = (uint64_t)i;
            c->slot.base_prio = 10;
            c->slot.dyn_boost = 0;
            c->slot.lsm_score = 0;
            c->slot.missed_deadlines = 0u;

            c->apply_rc = kira_gm_step_contract(&c->slot, false, thermal_pressure_i8);
            c->slot.dyn_boost = 0;
        }

        if (c->apply_rc == KIRA_GM_OK && applied_count < INT_MAX) {
            applied_count++;
        }

        digest = kira_gm_fnv1a64_u64(digest, (uint64_t)i);
        digest = kira_gm_fnv1a64_u32(digest, (uint32_t)c->pid);
        digest = kira_gm_fnv1a64_byte(digest, (uint8_t)c->role);
        digest = kira_gm_fnv1a64_u64(digest, c->affinity_mask);
        digest = kira_gm_fnv1a64_u32(digest, c->ideal_cpu);
        digest = kira_gm_fnv1a64_u32(digest, c->uclamp_min);
        digest = kira_gm_fnv1a64_u32(digest, c->uclamp_max);
        digest = kira_gm_fnv1a64_u16(digest, c->ioprio_encoded);
        digest = kira_gm_fnv1a64_byte(digest, (uint8_t)c->slot.dyn_boost);
        digest = kira_gm_fnv1a64_byte(digest, (uint8_t)c->slot.lsm_score);
        digest = kira_gm_fnv1a64_byte(digest, c->slot.missed_deadlines);
        digest = kira_gm_fnv1a64_u64(digest, c->slot.seq);
    }

    if (out_contracts != NULL) {
        memcpy(out_contracts, entries, bytes);
    }
    if (out_proof_digest != NULL) {
        *out_proof_digest = digest;
    }

    kira_huge_free(&arena);
    return applied_count;
}

/* --- IdealProcessor / SoftAffinity / idle-SMT intersection & replay ledger --- */

#define KIRA_GM_L3_LEDGER_CAP       16u
#define KIRA_GM_L3_STARVE_THRESHOLD 3u
#define KIRA_GM_L3_BOOST_DECAY_STEP 1u
#define KIRA_GM_L3_NICE_FLOOR       (-10)
#define KIRA_GM_L3_UCLAMP_STEP      64u
#define KIRA_GM_L3_UCLAMP_BOOST_CAP 768u

_Static_assert(KIRA_GM_L3_LEDGER_CAP > 0u && KIRA_GM_L3_LEDGER_CAP <= 32u,
               "KIRA_GM_L3_LEDGER_CAP must remain compact");
_Static_assert(KIRA_GM_L3_STARVE_THRESHOLD > 0u,
               "KIRA_GM_L3_STARVE_THRESHOLD must be positive");
_Static_assert(INT8_MAX == 127 &&
               (INT8_MAX + (16 * 2) + (int32_t)KIRA_GM_BOOST_CEIL) <= INT32_MAX,
               "L3 affinity guard_score intermediate sum must not overflow int32_t");
_Static_assert((uint64_t)KIRA_GM_BOOST_CEIL * (uint64_t)KIRA_GM_L3_UCLAMP_STEP <= UINT32_MAX,
               "L3 affinity uclamp boost increment must not overflow uint32_t");

typedef struct kira_gm_l3_affinity_req {
    uint64_t soft_affinity_mask;
    uint64_t idle_smt_mask;
    uint64_t allowed_mask;
    uint32_t ideal_processor;
    uint32_t starve_ticks;
    uint32_t base_uclamp_min;
    uint32_t base_uclamp_max;
    int32_t  base_nice;
    int8_t   thermal_pressure_i8;
    bool     on_battery;
} kira_gm_l3_affinity_req_t;

typedef struct kira_gm_l3_ledger_entry {
    uint64_t seq;
    uint64_t chosen_mask;
    uint32_t chosen_cpu;
    uint32_t uclamp_min;
    uint32_t digest32;
    int8_t   dyn_boost;
    int8_t   nice_value;
    int8_t   lsm_guard_i8;
    uint8_t  fallback_tier;
} kira_gm_l3_ledger_entry_t;

_Static_assert(sizeof(kira_gm_l3_ledger_entry_t) <= 32u,
               "kira_gm_l3_ledger_entry_t must fit in <= 32 bytes");

typedef struct kira_gm_l3_affinity_state {
    uint64_t                   ledger_digest;
    uint64_t                   seq;
    uint64_t                   last_mask;
    uint32_t                   last_cpu;
    uint32_t                   last_uclamp_min;
    uint32_t                   last_uclamp_max;
    int8_t                     dyn_boost;
    int8_t                     last_nice;
    int8_t                     last_guard_i8;
    uint8_t                    fallback_tier;
    uint8_t                    ledger_head;
    uint8_t                    ledger_count;
    uint8_t                    starve_events;
    uint8_t                    reserved[1];
    kira_gm_l3_ledger_entry_t  ledger[KIRA_GM_L3_LEDGER_CAP];
} kira_gm_l3_affinity_state_t;

_Static_assert(sizeof(kira_gm_l3_affinity_state_t) < 4096u,
               "kira_gm_l3_affinity_state_t must stay strictly below 4 KiB");

/*
 * Contract: kira_gm_apply_affinity_boost_l3
 *   requires:   st != NULL, req != NULL, st->seq < UINT64_MAX,
 *               st->dyn_boost in [0, KIRA_GM_BOOST_CEIL],
 *               req->allowed_mask != 0, req->ideal_processor < KIRA_GM_MAX_CORES,
 *               req->base_uclamp_min <= req->base_uclamp_max <= KIRA_GM_UCLAMP_MAX,
 *               req->base_nice in [-20, 19].
 *               req->thermal_pressure_i8 is total over [INT8_MIN, INT8_MAX]
 *               (< 0 clamped to 0, >= 64 suppresses boost).
 *   ensures:    pure ISO C11 (0 heap, 0 float, 0 syscalls, < 4 KiB state, no 4 MiB cap);
 *               selects a non-empty subset of req->allowed_mask by intersecting
 *               IdealProcessor ∩ SoftAffinity ∩ idle-SMT with deterministic fallback
 *               tiers 0..4, applies bounded starvation-boost recovery via uclamp_min
 *               and nice (dyn_boost in [0, KIRA_GM_BOOST_CEIL], clamped uclamp_min <=
 *               req->base_uclamp_max), computes 0-float INT8 guard score in [0, 127],
 *               and appends a chained FNV-1a replay entry to st->ledger while bumping
 *               st->seq by exactly 1. Leaves *st unchanged on KIRA_GM_ERR_INVALID.
 *   terminates: constant time (O(KIRA_GM_MAX_CORES) = O(64)).
 *   effects:    mutates *st only on KIRA_GM_OK.
 */
int kira_gm_apply_affinity_boost_l3(kira_gm_l3_affinity_state_t *st,
                                    const kira_gm_l3_affinity_req_t *req) {
    if (st == NULL || req == NULL || st->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (st->dyn_boost < 0 || st->dyn_boost > (int8_t)KIRA_GM_BOOST_CEIL) {
        return KIRA_GM_ERR_INVALID;
    }
    if (req->allowed_mask == 0ULL || req->ideal_processor >= KIRA_GM_MAX_CORES) {
        return KIRA_GM_ERR_INVALID;
    }
    if (req->base_uclamp_min > req->base_uclamp_max ||
        req->base_uclamp_max > KIRA_GM_UCLAMP_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (req->base_nice < -20 || req->base_nice > 19) {
        return KIRA_GM_ERR_INVALID;
    }

    /* 1. Hierarchical affinity intersection: IdealProcessor ∩ SoftAffinity ∩ idle-SMT */
    uint64_t ideal_bit = (1ULL << req->ideal_processor) & req->allowed_mask;
    uint64_t eff_soft = req->soft_affinity_mask & req->allowed_mask;
    uint64_t eff_smt = req->idle_smt_mask & req->allowed_mask;

    uint64_t chosen_mask = ideal_bit & eff_soft & eff_smt;
    uint8_t tier = 0u;
    if (chosen_mask == 0ULL) {
        chosen_mask = eff_soft & eff_smt;
        tier = 1u;
    }
    if (chosen_mask == 0ULL) {
        chosen_mask = ideal_bit & eff_soft;
        tier = 2u;
    }
    if (chosen_mask == 0ULL) {
        chosen_mask = eff_soft;
        tier = 3u;
    }
    if (chosen_mask == 0ULL) {
        chosen_mask = req->allowed_mask;
        tier = 4u;
    }
    uint32_t chosen_cpu = kira_gm_lowest_set_bit(chosen_mask);

    /* 2. 0-float INT8 pressure guard & bounded starvation-boost recovery */
    int32_t tp = (req->thermal_pressure_i8 < 0) ? 0 : (int32_t)req->thermal_pressure_i8;
    if (req->on_battery) {
        tp += 16;
        if (tp > 127) {
            tp = 127;
        }
    }

    int32_t boost = (int32_t)st->dyn_boost;
    bool starve_triggered = false;
    if (tp >= 64) {
        boost = 0;
    } else if (req->starve_ticks >= KIRA_GM_L3_STARVE_THRESHOLD) {
        int32_t delta = (req->starve_ticks >= (KIRA_GM_L3_STARVE_THRESHOLD * 2u)) ? 2 : 1;
        boost += delta;
        if (boost > (int32_t)KIRA_GM_BOOST_CEIL) {
            boost = (int32_t)KIRA_GM_BOOST_CEIL;
        }
        starve_triggered = true;
    } else if (boost > 0) {
        boost -= (int32_t)KIRA_GM_L3_BOOST_DECAY_STEP;
        if (boost < 0) {
            boost = 0;
        }
    }

    uint32_t umin = req->base_uclamp_min;
    if (tp < 64 && boost > 0) {
        uint32_t add = (uint32_t)boost * KIRA_GM_L3_UCLAMP_STEP;
        uint32_t boost_cap = (req->base_uclamp_max < KIRA_GM_L3_UCLAMP_BOOST_CAP)
            ? req->base_uclamp_max
            : KIRA_GM_L3_UCLAMP_BOOST_CAP;
        if (add >= boost_cap || umin >= (boost_cap - add)) {
            if (umin < boost_cap) {
                umin = boost_cap;
            }
        } else {
            umin += add;
        }
    }
    if (umin > req->base_uclamp_max) {
        umin = req->base_uclamp_max;
    }

    int32_t nice_val = req->base_nice;
    if (tp < 64 && boost > 0) {
        int32_t target_nice = req->base_nice - (boost / 2);
        if (target_nice < KIRA_GM_L3_NICE_FLOOR) {
            target_nice = (req->base_nice < KIRA_GM_L3_NICE_FLOOR)
                ? req->base_nice
                : KIRA_GM_L3_NICE_FLOOR;
        }
        nice_val = target_nice;
    }

    int32_t starve_term = (req->starve_ticks > 16u) ? 16 : (int32_t)req->starve_ticks;
    int32_t guard_score = tp + starve_term * 2 + boost;
    if (guard_score > 127) {
        guard_score = 127;
    } else if (guard_score < 0) {
        guard_score = 0;
    }

    /* 3. Chain deterministic FNV-1a digest & append compact replay ledger entry */
    uint64_t h = (st->seq == 0ULL && st->ledger_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : st->ledger_digest;
    h = kira_gm_fnv1a64_u64(h, st->seq);
    h = kira_gm_fnv1a64_u64(h, chosen_mask);
    h = kira_gm_fnv1a64_u32(h, chosen_cpu);
    h = kira_gm_fnv1a64_u32(h, umin);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)boost);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)nice_val);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)guard_score);
    h = kira_gm_fnv1a64_byte(h, tier);

    uint8_t idx = (uint8_t)(st->ledger_head % KIRA_GM_L3_LEDGER_CAP);
    kira_gm_l3_ledger_entry_t *ent = &st->ledger[idx];
    ent->seq = st->seq;
    ent->chosen_mask = chosen_mask;
    ent->chosen_cpu = chosen_cpu;
    ent->uclamp_min = umin;
    ent->digest32 = (uint32_t)(h ^ (h >> 32));
    ent->dyn_boost = (int8_t)boost;
    ent->nice_value = (int8_t)nice_val;
    ent->lsm_guard_i8 = (int8_t)guard_score;
    ent->fallback_tier = tier;

    st->ledger_head = (uint8_t)((idx + 1u) % KIRA_GM_L3_LEDGER_CAP);
    if (st->ledger_count < KIRA_GM_L3_LEDGER_CAP) {
        st->ledger_count++;
    }
    if (starve_triggered && st->starve_events < UINT8_MAX) {
        st->starve_events++;
    }

    st->ledger_digest = h;
    st->last_mask = chosen_mask;
    st->last_cpu = chosen_cpu;
    st->last_uclamp_min = umin;
    st->last_uclamp_max = req->base_uclamp_max;
    st->dyn_boost = (int8_t)boost;
    st->last_nice = (int8_t)nice_val;
    st->last_guard_i8 = (int8_t)guard_score;
    st->fallback_tier = tier;
    st->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- EEVDF quantum hold, thermal fallback & decay --- */

#define KIRA_GM_SCHED_CLASS_MAX           9u
#define KIRA_GM_QSTEP_THERMAL_THROTTLE_I8 64

static const uint32_t k_kira_gm_eevdf_slice_ms[KIRA_GM_SCHED_CLASS_MAX + 1u] = {
    1u, 2u, 3u, 4u, 6u, 8u, 10u, 12u, 14u, 16u
};

_Static_assert(KIRA_GM_QSTEP_THERMAL_THROTTLE_I8 >= 0 &&
               KIRA_GM_QSTEP_THERMAL_THROTTLE_I8 <= INT8_MAX,
               "KIRA_GM_QSTEP_THERMAL_THROTTLE_I8 must fit in [0, 127]");
_Static_assert(16u <= (UINT32_MAX / 1000000u),
               "max EEVDF slice ms-to-ns scaling must not overflow uint32_t");

typedef struct kira_gm_quantum_slot {
    uint64_t seq;
    uint64_t replay_digest;
    uint64_t job_time_ns;
    uint64_t job_budget_ns;
    uint32_t eevdf_slice_ns;
    uint32_t uclamp_min;
    uint32_t base_uclamp_min;
    uint32_t uclamp_max;
    int32_t  nice_value;
    int32_t  base_nice;
    uint8_t  scheduling_class; /* 0..9 */
    uint8_t  role;             /* KIRA_GM_ROLE_GAME_FG / KIRA_GM_ROLE_HELPER_ECO */
    bool     disable_quantum;
    bool     quantum_held;
    bool     quantum_expired;
    bool     budget_exceeded;
} kira_gm_quantum_slot_t;

_Static_assert(sizeof(kira_gm_quantum_slot_t) < 4096u,
               "kira_gm_quantum_slot_t must stay strictly below 4 KiB");

/*
 * Contract: kira_gm_quantum_step_l3
 *   requires:   slot != NULL, slot->seq < UINT64_MAX,
 *               slot->scheduling_class <= KIRA_GM_SCHED_CLASS_MAX (0..9),
 *               slot->role in {KIRA_GM_ROLE_GAME_FG, KIRA_GM_ROLE_HELPER_ECO},
 *               slot->base_nice and slot->nice_value in [-20, 19],
 *               slot->base_uclamp_min <= slot->uclamp_max <= KIRA_GM_UCLAMP_MAX,
 *               slot->uclamp_min <= slot->uclamp_max.
 *   ensures:    pure ISO C11 (0 heap, 0 float, stack < 4 KiB, no 4 MiB cap);
 *               maps scheduling_class (0..9) to EEVDF slice in [1ms, 16ms];
 *               honors disable_quantum only for unthrottled GAME_FG
 *               (thermal_i8 < 64) within budget; otherwise applies
 *               PriorityDecrement-style decay toward base_nice and
 *               base_uclamp_min on quantum_expired or job_time_ns > job_budget_ns;
 *               chains deterministic FNV-1a replay_digest and bumps seq by 1.
 *               Leaves *slot unchanged on KIRA_GM_ERR_INVALID.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *slot only on KIRA_GM_OK.
 */
int kira_gm_quantum_step_l3(kira_gm_quantum_slot_t *slot,
                            int8_t thermal_i8,
                            bool quantum_expired) {
    if (slot == NULL || slot->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (slot->scheduling_class > KIRA_GM_SCHED_CLASS_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (slot->role != (uint8_t)KIRA_GM_ROLE_GAME_FG &&
        slot->role != (uint8_t)KIRA_GM_ROLE_HELPER_ECO) {
        return KIRA_GM_ERR_INVALID;
    }
    if (slot->base_nice < -20 || slot->base_nice > 19 ||
        slot->nice_value < -20 || slot->nice_value > 19) {
        return KIRA_GM_ERR_INVALID;
    }
    if (slot->uclamp_max > KIRA_GM_UCLAMP_MAX ||
        slot->base_uclamp_min > slot->uclamp_max ||
        slot->uclamp_min > slot->uclamp_max) {
        return KIRA_GM_ERR_INVALID;
    }

    uint32_t slice_ns = k_kira_gm_eevdf_slice_ms[slot->scheduling_class] * 1000000u;
    bool unthrottled_fg = (slot->role == (uint8_t)KIRA_GM_ROLE_GAME_FG) &&
                          (thermal_i8 < (int8_t)KIRA_GM_QSTEP_THERMAL_THROTTLE_I8);
    bool budget_exceeded = (slot->job_budget_ns > 0ULL) &&
                           (slot->job_time_ns > slot->job_budget_ns);
    bool hold_quantum = slot->disable_quantum && unthrottled_fg && !budget_exceeded;

    int32_t next_nice = slot->nice_value;
    uint32_t next_umin = slot->uclamp_min;
    if (!hold_quantum && (quantum_expired || budget_exceeded)) {
        if (next_nice < slot->base_nice) {
            next_nice += 1;
        }
        if (next_umin > slot->base_uclamp_min) {
            uint32_t drop = next_umin - slot->base_uclamp_min;
            next_umin -= (drop > KIRA_GM_L3_UCLAMP_STEP) ? KIRA_GM_L3_UCLAMP_STEP : drop;
        }
    }

    uint64_t h = (slot->seq == 0ULL && slot->replay_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : slot->replay_digest;
    h = kira_gm_fnv1a64_u64(h, slot->seq);
    h = kira_gm_fnv1a64_byte(h, slot->scheduling_class);
    h = kira_gm_fnv1a64_byte(h, slot->role);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)thermal_i8);
    h = kira_gm_fnv1a64_byte(h, slot->disable_quantum ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, hold_quantum ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, quantum_expired ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, budget_exceeded ? 1u : 0u);
    h = kira_gm_fnv1a64_u32(h, slice_ns);
    h = kira_gm_fnv1a64_u32(h, (uint32_t)next_nice);
    h = kira_gm_fnv1a64_u32(h, next_umin);
    h = kira_gm_fnv1a64_u64(h, slot->job_time_ns);
    h = kira_gm_fnv1a64_u64(h, slot->job_budget_ns);

    slot->eevdf_slice_ns = slice_ns;
    slot->nice_value = next_nice;
    slot->uclamp_min = next_umin;
    slot->quantum_held = hold_quantum;
    slot->quantum_expired = quantum_expired;
    slot->budget_exceeded = budget_exceeded;
    slot->replay_digest = h;
    slot->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- Wait-completion boost, decay & anti-starvation --- */

#define KIRA_GM_WB_BOOST_CAP          15u
#define KIRA_GM_WB_STARVE_CEIL        14u
#define KIRA_GM_WB_ROUND_TRIP_RESET   4u
#define KIRA_GM_WB_QUANTUM_WAIT_COST  1u
#define KIRA_GM_WB_DEFAULT_SCHED_CLS  5u

typedef struct kira_gm_wait_boost_state {
    uint64_t seq;
    uint64_t proof_digest;
    uint32_t quantum_rem;
    uint32_t quantum_reset;
    uint8_t  base_prio;
    uint8_t  cur_prio;
    uint8_t  prio_decrement;
    uint8_t  starve_ticks_rem;
    uint8_t  scheduling_class;
    int8_t   lsm_guard_i8;
    bool     has_boost_priv;
    bool     boost_suppressed;
    bool     round_trip_active;
    uint8_t  reserved[7];
} kira_gm_wait_boost_state_t;

_Static_assert(sizeof(kira_gm_wait_boost_state_t) <= 64u,
               "kira_gm_wait_boost_state_t must fit in a single 64-byte cache line");
_Static_assert(KIRA_GM_WB_BOOST_CAP <= KIRA_GM_BOOST_CEIL,
               "KIRA_GM_WB_BOOST_CAP must not exceed KIRA_GM_BOOST_CEIL");
_Static_assert((int64_t)INT8_MAX + (int64_t)KIRA_GM_WB_BOOST_CAP * 2 + (int64_t)UINT8_MAX <= INT32_MAX,
               "wait boost guard_i32 intermediate sum must not overflow int32_t");

/*
 * Contract: kira_gm_wait_boost_step_l3
 *   requires:   st != NULL, st->seq < UINT64_MAX,
 *               st->scheduling_class <= KIRA_GM_SCHED_CLASS_MAX (0..9),
 *               st->base_prio <= KIRA_GM_WB_BOOST_CAP,
 *               st->cur_prio <= KIRA_GM_WB_BOOST_CAP,
 *               (st->scheduling_class <= KIRA_GM_WB_DEFAULT_SCHED_CLS || st->has_boost_priv).
 *   ensures:    pure ISO C11 (0 heap, 0 float, sizeof(*st) <= 64, stack < 4 KiB, no 4 MiB cap);
 *               fail-closed privilege gate returns KIRA_GM_ERR_INVALID with *st unmodified;
 *               suppresses boosts when thermal_i8 >= KIRA_GM_QSTEP_THERMAL_THROTTLE_I8 (64);
 *               applies NT waitsup.c wait-completion boost capped at KIRA_GM_WB_BOOST_CAP,
 *               charges KIRA_GM_WB_QUANTUM_WAIT_COST on wait_completed, and decays by
 *               (prio_decrement + 1) toward base_prio on quantum exhaustion;
 *               on round_trip_starve (when unthrottled), snaps to KIRA_GM_WB_STARVE_CEIL (14)
 *               with 2x saturating quantum for KIRA_GM_WB_ROUND_TRIP_RESET (4) ticks before
 *               resetting to base_prio; computes INT8 lsm_guard_i8 in [0, 127], chains
 *               FNV-1a64 proof_digest, and increments seq by 1.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *st only on KIRA_GM_OK.
 */
int kira_gm_wait_boost_step_l3(kira_gm_wait_boost_state_t *st,
                               uint8_t wait_boost_inc,
                               bool wait_completed,
                               bool round_trip_starve,
                               int8_t thermal_i8) {
    if (st == NULL || st->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (st->scheduling_class > KIRA_GM_SCHED_CLASS_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (st->base_prio > KIRA_GM_WB_BOOST_CAP ||
        st->cur_prio > KIRA_GM_WB_BOOST_CAP) {
        return KIRA_GM_ERR_INVALID;
    }
    if (st->scheduling_class > KIRA_GM_WB_DEFAULT_SCHED_CLS &&
        !st->has_boost_priv) {
        return KIRA_GM_ERR_INVALID;
    }

    uint32_t base_q = (st->quantum_reset > 0u) ? st->quantum_reset : 1u;
    uint32_t next_q = st->quantum_rem;
    uint8_t next_prio = st->cur_prio;
    uint8_t next_dec = st->prio_decrement;
    uint8_t next_starve_rem = st->starve_ticks_rem;
    bool next_rt_active = st->round_trip_active;
    bool suppressed = (thermal_i8 >= (int8_t)KIRA_GM_QSTEP_THERMAL_THROTTLE_I8);

    if (next_rt_active) {
        if (next_starve_rem > 1u) {
            next_starve_rem -= 1u;
        } else {
            next_starve_rem = 0u;
            next_rt_active = false;
            next_prio = st->base_prio;
            next_dec = 0u;
            next_q = base_q;
        }
    } else if (round_trip_starve && !suppressed) {
        next_prio = (st->base_prio > KIRA_GM_WB_STARVE_CEIL)
            ? st->base_prio
            : (uint8_t)KIRA_GM_WB_STARVE_CEIL;
        next_q = (base_q > (UINT32_MAX / 2u)) ? UINT32_MAX : (base_q * 2u);
        next_starve_rem = (uint8_t)KIRA_GM_WB_ROUND_TRIP_RESET;
        next_rt_active = true;
        next_dec = 0u;
    }

    if (wait_completed) {
        if (next_q > KIRA_GM_WB_QUANTUM_WAIT_COST) {
            next_q -= KIRA_GM_WB_QUANTUM_WAIT_COST;
        } else {
            next_q = 0u;
        }

        if (!suppressed && !next_rt_active && wait_boost_inc > 0u) {
            uint32_t cand = (uint32_t)st->base_prio + (uint32_t)wait_boost_inc;
            if (cand > KIRA_GM_WB_BOOST_CAP) {
                cand = KIRA_GM_WB_BOOST_CAP;
            }
            if ((uint8_t)cand > next_prio) {
                next_prio = (uint8_t)cand;
            }
        }

        if (next_q == 0u) {
            next_q = base_q;
            if (!next_rt_active && next_prio > st->base_prio) {
                uint32_t dec = (uint32_t)next_dec + 1u;
                uint32_t avail = (uint32_t)(next_prio - st->base_prio);
                if (dec >= avail) {
                    next_prio = st->base_prio;
                    next_dec = 0u;
                } else {
                    next_prio = (uint8_t)(next_prio - (uint8_t)dec);
                    next_dec = (uint8_t)dec;
                }
            }
        }
    }

    int32_t tp = (thermal_i8 < 0) ? 0 : (int32_t)thermal_i8;
    int32_t guard_i32 = tp + (int32_t)next_prio * 2 + (int32_t)next_dec;
    if (suppressed && guard_i32 < (int32_t)KIRA_GM_QSTEP_THERMAL_THROTTLE_I8) {
        guard_i32 = (int32_t)KIRA_GM_QSTEP_THERMAL_THROTTLE_I8;
    }
    if (guard_i32 > 127) {
        guard_i32 = 127;
    } else if (guard_i32 < 0) {
        guard_i32 = 0;
    }

    uint64_t h = (st->seq == 0ULL && st->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : st->proof_digest;
    h = kira_gm_fnv1a64_u64(h, st->seq);
    h = kira_gm_fnv1a64_byte(h, st->scheduling_class);
    h = kira_gm_fnv1a64_byte(h, st->has_boost_priv ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)thermal_i8);
    h = kira_gm_fnv1a64_byte(h, wait_boost_inc);
    h = kira_gm_fnv1a64_byte(h, wait_completed ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, round_trip_starve ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, next_prio);
    h = kira_gm_fnv1a64_byte(h, next_dec);
    h = kira_gm_fnv1a64_byte(h, next_starve_rem);
    h = kira_gm_fnv1a64_byte(h, suppressed ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, next_rt_active ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)guard_i32);
    h = kira_gm_fnv1a64_u32(h, next_q);

    st->quantum_rem = next_q;
    st->cur_prio = next_prio;
    st->prio_decrement = next_dec;
    st->starve_ticks_rem = next_starve_rem;
    st->lsm_guard_i8 = (int8_t)guard_i32;
    st->boost_suppressed = suppressed;
    st->round_trip_active = next_rt_active;
    st->proof_digest = h;
    st->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- Aggregate Job-Object Scheduling Ledger --- */

#define KIRA_GM_JOB_DEFAULT_SCHED_CLS   5u
#define KIRA_GM_JOB_SCAN_BUDGET_DEFAULT 16u
#define KIRA_GM_JOB_SCAN_BUDGET_MAX     64u
#define KIRA_GM_JOB_PRIO_CLASS_IDLE     1u

typedef struct kira_gm_job_ledger {
    uint64_t seq;
    uint64_t proof_digest;
    uint64_t job_time_ns;
    uint64_t job_time_limit_ns;
    uint64_t proc_time_limit_ns;
    uint64_t last_proc_time_ns;
    uint32_t active_process_count;
    uint32_t active_process_limit;
    uint32_t total_processes_seen;
    uint32_t scan_budget_used;
    uint32_t scan_budget_cap;
    uint32_t eevdf_slice_ns;
    uint8_t  scheduling_class;
    uint8_t  prio_class;
    int8_t   lsm_guard_i8;
    bool     has_sched_priv;
    bool     disable_quantum_req;
    bool     disable_quantum_eff;
    bool     job_limit_hit;
    bool     proc_limit_hit;
    bool     active_limit_hit;
    bool     scan_exhausted;
    uint8_t  reserved[6];
} kira_gm_job_ledger_t;

_Static_assert(sizeof(kira_gm_job_ledger_t) <= 128u,
               "kira_gm_job_ledger_t must fit within 128 bytes");

/*
 * Contract: kira_gm_job_ledger_step_l3
 *   requires:   ledger != NULL, ledger->seq < UINT64_MAX,
 *               ledger->scheduling_class <= KIRA_GM_SCHED_CLASS_MAX (0..9),
 *               (ledger->scheduling_class <= KIRA_GM_JOB_DEFAULT_SCHED_CLS || ledger->has_sched_priv),
 *               ledger->scan_budget_cap <= KIRA_GM_JOB_SCAN_BUDGET_MAX,
 *               (ledger->active_process_limit == 0 || ledger->active_process_count <= ledger->active_process_limit),
 *               proc_delta >= 0 or (uint64_t)(-(int64_t)proc_delta) <= ledger->active_process_count.
 *   ensures:    pure ISO C11 (0 heap, 0 float, sizeof(*ledger) <= 128, stack < 4 KiB, no 4 MiB cap);
 *               leaves *ledger unchanged on KIRA_GM_ERR_INVALID;
 *               enforces ActiveProcessLimit (refuses admission beyond limit with active_limit_hit = true);
 *               performs saturating folded JobTime/ProcessTime accounting (including exited_proc_time_ns);
 *               prohibits disable_quantum_eff for IDLE priority class, thermal_i8 >= 64, or exceeded time limits;
 *               bounds ready-queue scan work to scan_budget_cap (default KIRA_GM_JOB_SCAN_BUDGET_DEFAULT);
 *               computes 0-float INT8 lsm_guard_i8 in [0, 127], chains FNV-1a64 proof_digest, and bumps seq.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *ledger only on KIRA_GM_OK.
 */
int kira_gm_job_ledger_step_l3(kira_gm_job_ledger_t *ledger,
                               int32_t proc_delta,
                               uint64_t proc_time_delta_ns,
                               uint64_t exited_proc_time_ns,
                               uint32_t pending_ready_count,
                               int8_t thermal_i8) {
    if (ledger == NULL || ledger->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (ledger->scheduling_class > KIRA_GM_SCHED_CLASS_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (ledger->scheduling_class > KIRA_GM_JOB_DEFAULT_SCHED_CLS &&
        !ledger->has_sched_priv) {
        return KIRA_GM_ERR_INVALID;
    }
    if (ledger->scan_budget_cap > KIRA_GM_JOB_SCAN_BUDGET_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (ledger->active_process_limit > 0u &&
        ledger->active_process_count > ledger->active_process_limit) {
        return KIRA_GM_ERR_INVALID;
    }
    if (proc_delta < 0 &&
        (uint64_t)(-(int64_t)proc_delta) > (uint64_t)ledger->active_process_count) {
        return KIRA_GM_ERR_INVALID;
    }

    /* ActiveProcessLimit enforcement */
    uint32_t next_active = ledger->active_process_count;
    uint32_t next_total_seen = ledger->total_processes_seen;
    bool active_hit = false;

    if (proc_delta > 0) {
        uint64_t add = (uint64_t)proc_delta;
        uint64_t cand = (uint64_t)ledger->active_process_count + add;
        if (ledger->active_process_limit > 0u &&
            cand > (uint64_t)ledger->active_process_limit) {
            active_hit = true;
        } else if (cand > (uint64_t)UINT32_MAX) {
            next_active = UINT32_MAX;
            active_hit = true;
        } else {
            next_active = (uint32_t)cand;
            if ((uint64_t)next_total_seen > (uint64_t)UINT32_MAX - add) {
                next_total_seen = UINT32_MAX;
            } else {
                next_total_seen += (uint32_t)add;
            }
        }
    } else if (proc_delta < 0) {
        uint64_t sub = (uint64_t)(-(int64_t)proc_delta);
        next_active = (uint32_t)((uint64_t)ledger->active_process_count - sub);
    }

    /* Saturating folded JobTime / ProcessTime accounting */
    uint64_t next_proc_time =
        (ledger->last_proc_time_ns > UINT64_MAX - proc_time_delta_ns)
            ? UINT64_MAX
            : (ledger->last_proc_time_ns + proc_time_delta_ns);

    uint64_t folded_delta =
        (proc_time_delta_ns > UINT64_MAX - exited_proc_time_ns)
            ? UINT64_MAX
            : (proc_time_delta_ns + exited_proc_time_ns);

    uint64_t next_job_time =
        (ledger->job_time_ns > UINT64_MAX - folded_delta)
            ? UINT64_MAX
            : (ledger->job_time_ns + folded_delta);

    bool job_hit = (ledger->job_time_limit_ns > 0ULL) &&
                   (next_job_time > ledger->job_time_limit_ns);
    bool proc_hit = (ledger->proc_time_limit_ns > 0ULL) &&
                    (next_proc_time > ledger->proc_time_limit_ns);

    /* IDLE-class disable_quantum_eff prohibition (and throttle/limit guards) */
    bool is_idle_class = (ledger->prio_class == KIRA_GM_JOB_PRIO_CLASS_IDLE);
    bool thermal_throttled = (thermal_i8 >= (int8_t)KIRA_GM_QSTEP_THERMAL_THROTTLE_I8);
    bool disable_eff = ledger->disable_quantum_req &&
                       !is_idle_class &&
                       !thermal_throttled &&
                       !job_hit &&
                       !proc_hit;

    /* Bounded ready-queue scan budget */
    uint32_t scan_cap = (ledger->scan_budget_cap > 0u)
        ? ledger->scan_budget_cap
        : KIRA_GM_JOB_SCAN_BUDGET_DEFAULT;
    uint32_t scan_used = (pending_ready_count > scan_cap)
        ? scan_cap
        : pending_ready_count;
    bool scan_exhausted = (pending_ready_count > scan_cap);

    uint32_t slice_ns = k_kira_gm_eevdf_slice_ms[ledger->scheduling_class] * 1000000u;

    /* 0-float INT8 LSM guard score in [0, 127] */
    int32_t tp = (thermal_i8 < 0) ? 0 : (int32_t)thermal_i8;
    int32_t guard_i32 = tp
        + (job_hit ? 32 : 0)
        + (proc_hit ? 24 : 0)
        + (active_hit ? 16 : 0)
        + (scan_exhausted ? 8 : 0)
        + ((is_idle_class && ledger->disable_quantum_req) ? 16 : 0);
    if (guard_i32 > 127) {
        guard_i32 = 127;
    } else if (guard_i32 < 0) {
        guard_i32 = 0;
    }

    uint64_t h = (ledger->seq == 0ULL && ledger->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : ledger->proof_digest;
    h = kira_gm_fnv1a64_u64(h, ledger->seq);
    h = kira_gm_fnv1a64_u32(h, (uint32_t)proc_delta);
    h = kira_gm_fnv1a64_u32(h, next_active);
    h = kira_gm_fnv1a64_u32(h, next_total_seen);
    h = kira_gm_fnv1a64_u64(h, next_job_time);
    h = kira_gm_fnv1a64_u64(h, next_proc_time);
    h = kira_gm_fnv1a64_u64(h, exited_proc_time_ns);
    h = kira_gm_fnv1a64_u32(h, slice_ns);
    h = kira_gm_fnv1a64_u32(h, scan_used);
    h = kira_gm_fnv1a64_byte(h, ledger->scheduling_class);
    h = kira_gm_fnv1a64_byte(h, ledger->prio_class);
    h = kira_gm_fnv1a64_byte(h, ledger->has_sched_priv ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, ledger->disable_quantum_req ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, disable_eff ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, job_hit ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, proc_hit ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, active_hit ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, scan_exhausted ? 1u : 0u);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)thermal_i8);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)guard_i32);

    ledger->job_time_ns = next_job_time;
    ledger->last_proc_time_ns = next_proc_time;
    ledger->active_process_count = next_active;
    ledger->total_processes_seen = next_total_seen;
    ledger->scan_budget_used = scan_used;
    ledger->eevdf_slice_ns = slice_ns;
    ledger->lsm_guard_i8 = (int8_t)guard_i32;
    ledger->disable_quantum_eff = disable_eff;
    ledger->job_limit_hit = job_hit;
    ledger->proc_limit_hit = proc_hit;
    ledger->active_limit_hit = active_hit;
    ledger->scan_exhausted = scan_exhausted;
    ledger->proof_digest = h;
    ledger->seq += 1ULL;
    return KIRA_GM_OK;
}

/* --- Sample-rate-gated PD thermal hysteresis & slew limit --- */

#define KIRA_GM_THYST_SAMPLE_MS       100ULL
#define KIRA_GM_THYST_SLEW_STEP       64u
#define KIRA_GM_THYST_UCLAMP_FLOOR    384u
#define KIRA_GM_THYST_TARGET_MC       78000
#define KIRA_GM_THYST_DERIV_CAP_MC_PS 20000
#define KIRA_GM_THYST_DERIV_GAIN_NUM  16
#define KIRA_GM_THYST_DERIV_GAIN_DEN  1000

typedef struct kira_gm_thermal_hyst_state {
    uint64_t proof_digest;   /* Chained FNV-1a64 replay proof */
    uint64_t seq;            /* Monotonic update counter */
    uint64_t last_sample_ms; /* Timestamp of last accepted sample */
    int32_t  last_temp_mc;   /* Last validated sensor reading (mC) */
    int32_t  last_dt_mc_ps;  /* Last computed dT/dt (mC/s) */
    uint16_t uclamp_max;     /* Slew-limited uclamp_max [384..1024] */
    uint16_t target_uclamp;  /* Un-slewed target uclamp_max [384..1024] */
    int8_t   risk_i8;        /* 0-float INT8 thermal risk [0..126], 127 on fault */
    uint8_t  tripped;        /* 1 iff latched in critical thermal trip (>= 92 C) */
    uint8_t  sensor_fault;   /* 1 iff last step observed out-of-range sensor */
    uint8_t  gated_skips;    /* Saturating count of sample-rate-gated skips */
    uint8_t  initialized;    /* 1 after first sample initializes baseline */
    uint8_t  reserved[23];
} kira_gm_thermal_hyst_state_t;

_Static_assert(sizeof(kira_gm_thermal_hyst_state_t) <= 64u,
               "kira_gm_thermal_hyst_state_t must fit in <= 64 bytes");

/*
 * Contract: kira_gm_thermal_hyst_step_l3
 *   requires:   st != NULL, st->seq < UINT64_MAX, and (st->initialized == 0 ||
 *               now_ms >= st->last_sample_ms).
 *   ensures:    pure ISO C11 (0 heap, 0 float, sizeof(*st) <= 64, stack < 128 B);
 *               rejects NULL, seq overflow, or non-monotonic now_ms without
 *               mutating *st; bypasses the 100 ms sample-rate gate on urgent
 *               thermal trip (>= 92000 mC) or invalid sensor reading (outside
 *               [KIRA_GM_TEMP_MIN_MC, KIRA_GM_TEMP_MAX_MC]); applies dT/dt
 *               derivative dampening (guarding dt_ms <= INT64_MAX against signed
 *               wrap) and slew-limits uclamp_max by at most 64 units per sample
 *               with floor 384; sets risk_i8 in [0, 126] (127 fail-closed on fault);
 *               chains FNV-1a64 proof_digest.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *st only.
 */
int kira_gm_thermal_hyst_step_l3(kira_gm_thermal_hyst_state_t *st,
                                 int32_t temp_mc,
                                 uint64_t now_ms,
                                 bool on_battery) {
    if (st == NULL || st->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (st->initialized != 0u && now_ms < st->last_sample_ms) {
        return KIRA_GM_ERR_INVALID;
    }

    bool sensor_invalid = (temp_mc < KIRA_GM_TEMP_MIN_MC ||
                           temp_mc > KIRA_GM_TEMP_MAX_MC);
    bool urgent_trip = (!sensor_invalid && temp_mc >= KIRA_GM_THERMAL_TRIP_MC);

    /* Sample-rate gate (100 ms) bypassed on urgent trip (>= 92 C) or invalid sensor */
    if (st->initialized != 0u && !sensor_invalid && !urgent_trip &&
        (now_ms - st->last_sample_ms) < KIRA_GM_THYST_SAMPLE_MS) {
        if (st->gated_skips < UINT8_MAX) {
            st->gated_skips++;
        }
        return KIRA_GM_OK;
    }

    uint32_t cur_uclamp = (st->initialized != 0u)
        ? (uint32_t)st->uclamp_max
        : KIRA_GM_UCLAMP_MAX;
    if (cur_uclamp < KIRA_GM_THYST_UCLAMP_FLOOR) {
        cur_uclamp = KIRA_GM_THYST_UCLAMP_FLOOR;
    } else if (cur_uclamp > KIRA_GM_UCLAMP_MAX) {
        cur_uclamp = KIRA_GM_UCLAMP_MAX;
    }

    int32_t dt_mc_ps = 0;
    uint32_t target = KIRA_GM_THYST_UCLAMP_FLOOR;
    uint32_t next_uclamp = KIRA_GM_THYST_UCLAMP_FLOOR;
    uint8_t next_tripped = st->tripped;
    uint8_t next_fault = 0u;
    int32_t risk = 127;

    if (sensor_invalid) {
        /* Fail-closed: latch fault and drop to safe uclamp floor immediately */
        next_fault = 1u;
        next_tripped = 1u;
        target = KIRA_GM_THYST_UCLAMP_FLOOR;
        next_uclamp = KIRA_GM_THYST_UCLAMP_FLOOR;
        risk = 127;
    } else {
        if (st->initialized != 0u && st->sensor_fault == 0u &&
            now_ms > st->last_sample_ms) {
            uint64_t dt_ms = now_ms - st->last_sample_ms;
            if (dt_ms <= (uint64_t)INT64_MAX) {
                int64_t dtemp = (int64_t)temp_mc - (int64_t)st->last_temp_mc;
                int64_t rate = (dtemp * 1000) / (int64_t)dt_ms;
                if (rate > KIRA_GM_THYST_DERIV_CAP_MC_PS) {
                    rate = KIRA_GM_THYST_DERIV_CAP_MC_PS;
                } else if (rate < -KIRA_GM_THYST_DERIV_CAP_MC_PS) {
                    rate = -KIRA_GM_THYST_DERIV_CAP_MC_PS;
                }
                dt_mc_ps = (int32_t)rate;
            }
        }

        if (urgent_trip) {
            next_tripped = 1u;
        } else if (st->tripped != 0u && temp_mc <= KIRA_GM_THERMAL_CLEAR_MC) {
            next_tripped = 0u;
        }

        int32_t prop_target = (int32_t)KIRA_GM_UCLAMP_MAX;
        if (next_tripped != 0u) {
            prop_target = (int32_t)KIRA_GM_THYST_UCLAMP_FLOOR;
        } else if (temp_mc > KIRA_GM_THYST_TARGET_MC) {
            int64_t span = (int64_t)(KIRA_GM_THERMAL_TRIP_MC - KIRA_GM_THYST_TARGET_MC);
            int64_t excess = (int64_t)(temp_mc - KIRA_GM_THYST_TARGET_MC);
            int64_t uclamp_span = (int64_t)(KIRA_GM_UCLAMP_MAX - KIRA_GM_THYST_UCLAMP_FLOOR);
            int64_t drop = (excess * uclamp_span) / span;
            prop_target = (int32_t)((int64_t)KIRA_GM_UCLAMP_MAX - drop);
        }

        /* dT/dt derivative dampening (pure integer fixed-point) */
        int32_t deriv_adj = (dt_mc_ps * KIRA_GM_THYST_DERIV_GAIN_NUM) /
                            KIRA_GM_THYST_DERIV_GAIN_DEN;
        int32_t pd_target = prop_target - deriv_adj;
        if (pd_target < (int32_t)KIRA_GM_THYST_UCLAMP_FLOOR) {
            pd_target = (int32_t)KIRA_GM_THYST_UCLAMP_FLOOR;
        } else if (pd_target > (int32_t)KIRA_GM_UCLAMP_MAX) {
            pd_target = (int32_t)KIRA_GM_UCLAMP_MAX;
        }
        target = (uint32_t)pd_target;

        /* Slew-rate limit: at most 64 uclamp units per sample, floor 384 */
        if (target < cur_uclamp) {
            uint32_t diff = cur_uclamp - target;
            next_uclamp = (diff > KIRA_GM_THYST_SLEW_STEP)
                ? (cur_uclamp - KIRA_GM_THYST_SLEW_STEP)
                : target;
        } else if (target > cur_uclamp) {
            uint32_t diff = target - cur_uclamp;
            next_uclamp = (diff > KIRA_GM_THYST_SLEW_STEP)
                ? (cur_uclamp + KIRA_GM_THYST_SLEW_STEP)
                : target;
        } else {
            next_uclamp = cur_uclamp;
        }
        if (next_uclamp < KIRA_GM_THYST_UCLAMP_FLOOR) {
            next_uclamp = KIRA_GM_THYST_UCLAMP_FLOOR;
        } else if (next_uclamp > KIRA_GM_UCLAMP_MAX) {
            next_uclamp = KIRA_GM_UCLAMP_MAX;
        }

        risk = (int32_t)kira_gm_thermal_headroom_i8(temp_mc, on_battery, 1u);
        if (dt_mc_ps > 0) {
            risk += dt_mc_ps / 1000;
        }
        if (next_tripped != 0u && risk < 120) {
            risk = 120;
        }
        if (risk < 0) {
            risk = 0;
        } else if (risk > 126) {
            risk = 126;
        }
    }

    uint64_t h = (st->seq == 0ULL && st->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : st->proof_digest;
    h = kira_gm_fnv1a64_u64(h, st->seq);
    h = kira_gm_fnv1a64_u64(h, now_ms);
    h = kira_gm_fnv1a64_u32(h, (uint32_t)temp_mc);
    h = kira_gm_fnv1a64_u32(h, (uint32_t)dt_mc_ps);
    h = kira_gm_fnv1a64_u16(h, (uint16_t)next_uclamp);
    h = kira_gm_fnv1a64_u16(h, (uint16_t)target);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)risk);
    h = kira_gm_fnv1a64_byte(h, next_tripped);
    h = kira_gm_fnv1a64_byte(h, next_fault);
    h = kira_gm_fnv1a64_byte(h, on_battery ? 1u : 0u);

    st->proof_digest = h;
    st->seq += 1ULL;
    st->last_sample_ms = now_ms;
    if (!sensor_invalid) {
        st->last_temp_mc = temp_mc;
    }
    st->last_dt_mc_ps = dt_mc_ps;
    st->uclamp_max = (uint16_t)next_uclamp;
    st->target_uclamp = (uint16_t)target;
    st->risk_i8 = (int8_t)risk;
    st->tripped = next_tripped;
    st->sensor_fault = next_fault;
    st->initialized = 1u;
    return KIRA_GM_OK;
}

/*
 * Study 161 Lane 9: Job-class boost admission gate with integer quota,
 * monotonic cooldown windows, anti-starvation denial, and replayable proof.
 */
#define KIRA_GM_SCHED_CLASS_MAX          9u
#define KIRA_GM_ADMIT_PRIO_MAX           31u
#define KIRA_GM_ADMIT_REASON_OK          0u
#define KIRA_GM_ADMIT_REASON_INVALID     1u
#define KIRA_GM_ADMIT_REASON_CLASS_QUOTA 2u
#define KIRA_GM_ADMIT_REASON_COOLDOWN    3u
#define KIRA_GM_ADMIT_REASON_STARVATION  4u
#define KIRA_GM_ADMIT_REASON_CLOCK_REGR  5u
#define KIRA_GM_ADMIT_REASON_LSM_GUARD   6u

typedef struct {
    uint64_t job_id;
    uint64_t window_start_ns;
    uint64_t window_ns;
    uint64_t cooldown_ns;
    uint64_t last_boost_ns;
    uint64_t last_now_ns;
    uint64_t seq;
    uint64_t proof_digest;
    uint32_t boosts_in_window;
    uint32_t boost_quota;
    uint32_t peer_waiting_count;
    uint32_t peer_starve_limit;
    uint8_t  sched_class;
    uint8_t  has_boosted;
    uint8_t  has_clock;
    int8_t   lsm_guard_i8;
} KiraGmJob;

typedef struct {
    uint64_t thread_id;
    uint64_t last_boost_ns;
    uint64_t cooldown_ns;
    uint64_t wait_time_ns;
    uint8_t  base_prio;
    uint8_t  cur_prio;
    uint8_t  requested_boost;
    uint8_t  has_boosted;
    uint8_t  is_interactive;
    int8_t   starve_risk_i8;
} KiraGmThread;

typedef struct {
    uint64_t seq;
    uint64_t job_id;
    uint64_t thread_id;
    uint64_t now_ns;
    uint64_t proof_digest;
    uint32_t boosts_in_window;
    uint32_t boost_quota;
    uint8_t  sched_class;
    uint8_t  granted_boost;
    uint8_t  admitted;
    uint8_t  reason;
    int8_t   lsm_guard_i8;
} KiraGmProof;

_Static_assert(sizeof(KiraGmJob) < 65536u,
               "KiraGmJob must stay below 64 KiB stack guard");
_Static_assert(sizeof(KiraGmThread) < 65536u,
               "KiraGmThread must stay below 64 KiB stack guard");
_Static_assert(sizeof(KiraGmProof) < 65536u,
               "KiraGmProof must stay below 64 KiB stack guard");

/*
 * Contract: kira_gm_admit_boost
 *   requires:   job != NULL, t != NULL, out != NULL, job->window_ns > 0,
 *               job->sched_class <= KIRA_GM_SCHED_CLASS_MAX,
 *               t->base_prio <= KIRA_GM_ADMIT_PRIO_MAX,
 *               t->cur_prio <= KIRA_GM_ADMIT_PRIO_MAX, job->seq < UINT64_MAX.
 *   ensures:    enforces integer job-class boost ceiling, per-window quota,
 *               job/thread cooldown windows via uint64_t now_ns, fail-closed
 *               INT8 LSM guard, and peer-starvation denial; records the
 *               deterministic decision and FNV-1a64 proof digest in *out.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *job and *out only; zero heap, zero float.
 */
int kira_gm_admit_boost(KiraGmJob *job,
                        const KiraGmThread *t,
                        uint64_t now_ns,
                        KiraGmProof *out) {
    static const uint8_t k_class_boost_cap[KIRA_GM_SCHED_CLASS_MAX + 1u] = {
        0u, 1u, 2u, 3u, 4u, 5u, 7u, 9u, 12u, 15u
    };

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
        out->reason = KIRA_GM_ADMIT_REASON_INVALID;
    }
    if (job == NULL || t == NULL || out == NULL ||
        job->window_ns == 0ULL ||
        job->sched_class > KIRA_GM_SCHED_CLASS_MAX ||
        t->base_prio > KIRA_GM_ADMIT_PRIO_MAX ||
        t->cur_prio > KIRA_GM_ADMIT_PRIO_MAX ||
        job->seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (job->has_clock != 0u && now_ns < job->last_now_ns) {
        out->seq = job->seq;
        out->job_id = job->job_id;
        out->thread_id = t->thread_id;
        out->now_ns = now_ns;
        out->proof_digest = job->proof_digest;
        out->boosts_in_window = job->boosts_in_window;
        out->boost_quota = job->boost_quota;
        out->sched_class = job->sched_class;
        out->reason = KIRA_GM_ADMIT_REASON_CLOCK_REGR;
        out->lsm_guard_i8 = job->lsm_guard_i8;
        return KIRA_GM_ERR_INVALID;
    }

    if (job->has_clock == 0u) {
        job->window_start_ns = now_ns;
        job->has_clock = 1u;
    } else if (now_ns >= job->window_start_ns &&
               (now_ns - job->window_start_ns) >= job->window_ns) {
        job->window_start_ns = now_ns;
        job->boosts_in_window = 0u;
    }

    uint8_t class_cap = k_class_boost_cap[job->sched_class];
    uint8_t granted = 0u;
    uint8_t admitted = 0u;
    uint8_t reason = KIRA_GM_ADMIT_REASON_OK;

    int8_t eff_lsm = job->lsm_guard_i8;
    if (t->starve_risk_i8 > eff_lsm) {
        eff_lsm = t->starve_risk_i8;
    }

    if (eff_lsm < 0 || job->lsm_guard_i8 < 0 || t->starve_risk_i8 < 0 || eff_lsm >= 127) {
        if (eff_lsm < 0) {
            eff_lsm = 127;
        }
        reason = KIRA_GM_ADMIT_REASON_LSM_GUARD;
    } else if (class_cap == 0u ||
               (job->peer_starve_limit > 0u &&
                job->peer_waiting_count > job->peer_starve_limit)) {
        reason = KIRA_GM_ADMIT_REASON_STARVATION;
    } else if (job->has_boosted != 0u && job->cooldown_ns > 0ULL &&
               (now_ns < job->last_boost_ns ||
                (now_ns - job->last_boost_ns) < job->cooldown_ns)) {
        reason = KIRA_GM_ADMIT_REASON_COOLDOWN;
    } else if (t->has_boosted != 0u && t->cooldown_ns > 0ULL &&
               (now_ns < t->last_boost_ns ||
                (now_ns - t->last_boost_ns) < t->cooldown_ns)) {
        reason = KIRA_GM_ADMIT_REASON_COOLDOWN;
    } else if (job->boosts_in_window >= job->boost_quota) {
        reason = KIRA_GM_ADMIT_REASON_CLASS_QUOTA;
    } else {
        uint8_t req = t->requested_boost;
        if (req > class_cap) {
            req = class_cap;
        }
        if (req > KIRA_GM_BOOST_CEIL) {
            req = KIRA_GM_BOOST_CEIL;
        }
        if (req == 0u) {
            reason = KIRA_GM_ADMIT_REASON_STARVATION;
        } else {
            admitted = 1u;
            granted = req;
            job->boosts_in_window += 1u;
            job->last_boost_ns = now_ns;
            job->has_boosted = 1u;
        }
    }

    uint64_t next_seq = job->seq + 1ULL;
    uint64_t h = (job->seq == 0ULL && job->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : job->proof_digest;
    h = kira_gm_fnv1a64_u64(h, next_seq);
    h = kira_gm_fnv1a64_u64(h, job->job_id);
    h = kira_gm_fnv1a64_u64(h, t->thread_id);
    h = kira_gm_fnv1a64_u64(h, now_ns);
    h = kira_gm_fnv1a64_u32(h, job->boosts_in_window);
    h = kira_gm_fnv1a64_u32(h, job->boost_quota);
    h = kira_gm_fnv1a64_byte(h, job->sched_class);
    h = kira_gm_fnv1a64_byte(h, granted);
    h = kira_gm_fnv1a64_byte(h, admitted);
    h = kira_gm_fnv1a64_byte(h, reason);
    h = kira_gm_fnv1a64_byte(h, (uint8_t)eff_lsm);

    job->last_now_ns = now_ns;
    job->seq = next_seq;
    job->proof_digest = h;

    out->seq = next_seq;
    out->job_id = job->job_id;
    out->thread_id = t->thread_id;
    out->now_ns = now_ns;
    out->proof_digest = h;
    out->boosts_in_window = job->boosts_in_window;
    out->boost_quota = job->boost_quota;
    out->sched_class = job->sched_class;
    out->granted_boost = granted;
    out->admitted = admitted;
    out->reason = reason;
    out->lsm_guard_i8 = eff_lsm;
    return KIRA_GM_OK;
}

#ifdef KIRA_GAMEMODE_SELFTEST

/*
 * Study 162 Lane 10: Atomic two-resource job quota commit, O(1) 64-bit CPU
 * selector with wake hint, 0-float INT8xINT8 batch scorer, and FNV-1a64
 * proof chain replay verifier.
 */
#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define KIRA_GM_CPU_PICK_NONE         0u
#define KIRA_GM_CPU_PICK_IDLE_IDEAL   1u
#define KIRA_GM_CPU_PICK_IDLE_LAST    2u
#define KIRA_GM_CPU_PICK_IDLE_CURRENT 3u
#define KIRA_GM_CPU_PICK_IDLE_ANY     4u
#define KIRA_GM_CPU_PICK_FALLBACK     5u
#define KIRA_GM_SKIP_QUANTUM_MAX      4u

typedef struct kira_gm_job_quota {
    uint64_t cpu_ns_used;
    uint64_t cpu_ns_limit;
    uint64_t mem_pages_used;
    uint64_t mem_pages_limit;
    uint64_t commit_seq;
    uint64_t proof_digest;
    uint32_t denied_count;
    uint32_t sched_class;
} kira_gm_job_quota_t;

_Static_assert(sizeof(kira_gm_job_quota_t) <= 128U,
               "kira_gm_job_quota_t must remain <= 128 bytes");

typedef struct kira_gm_cpu_pick {
    uint32_t cpu;
    uint8_t  reason;
    uint8_t  wake_ipi;
    uint8_t  starve_forced;
    uint8_t  reserved;
} kira_gm_cpu_pick_t;

/*
 * Contract: kira_gm_job_quota_commit_l3
 *   requires:   q != NULL, q->sched_class <= KIRA_GM_SCHED_CLASS_MAX,
 *               q->commit_seq < UINT64_MAX.
 *   ensures:    atomically checks uint64_t wrap and limit bounds for both
 *               cpu_ns_delta and mem_pages_delta; on failure returns error
 *               with zero partial mutation to *q; on success updates both
 *               counters, increments commit_seq, and chains proof_digest.
 *   terminates: constant time (O(1)).
 *   effects:    mutates *q only on success; zero heap, zero float.
 */
static int kira_gm_job_quota_commit_l3(kira_gm_job_quota_t *q,
                                       uint64_t cpu_ns_delta,
                                       uint64_t mem_pages_delta) {
    if (q == NULL ||
        q->sched_class > KIRA_GM_SCHED_CLASS_MAX ||
        q->commit_seq == UINT64_MAX) {
        return KIRA_GM_ERR_INVALID;
    }
    if (cpu_ns_delta > (UINT64_MAX - q->cpu_ns_used) ||
        mem_pages_delta > (UINT64_MAX - q->mem_pages_used)) {
        return KIRA_GM_ERR_INVALID;
    }

    uint64_t next_cpu = q->cpu_ns_used + cpu_ns_delta;
    uint64_t next_mem = q->mem_pages_used + mem_pages_delta;
    if (next_cpu > q->cpu_ns_limit || next_mem > q->mem_pages_limit) {
        return KIRA_GM_ERR_FULL;
    }

    uint64_t next_seq = q->commit_seq + 1ULL;
    uint64_t h = (q->commit_seq == 0ULL && q->proof_digest == 0ULL)
        ? KIRA_GM_FNV1A64_OFFSET
        : q->proof_digest;
    h = kira_gm_fnv1a64_u64(h, next_seq);
    h = kira_gm_fnv1a64_u64(h, next_cpu);
    h = kira_gm_fnv1a64_u64(h, next_mem);
    h = kira_gm_fnv1a64_u32(h, q->sched_class);

    q->cpu_ns_used = next_cpu;
    q->mem_pages_used = next_mem;
    q->commit_seq = next_seq;
    q->proof_digest = h;
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_ctz64
 *   requires:   none.
 *   ensures:    returns index [0, 63] of the lowest set bit in x, or 64 if x == 0.
 *   terminates: constant time (O(1)).
 *   effects:    none (pure).
 */
static uint32_t kira_gm_ctz64(uint64_t x) {
    if (x == 0ULL) {
        return 64u;
    }
    uint32_t n = 0u;
    if ((x & 0x00000000FFFFFFFFULL) == 0ULL) { n += 32u; x >>= 32; }
    if ((x & 0x000000000000FFFFULL) == 0ULL) { n += 16u; x >>= 16; }
    if ((x & 0x00000000000000FFULL) == 0ULL) { n +=  8u; x >>=  8; }
    if ((x & 0x000000000000000FULL) == 0ULL) { n +=  4u; x >>=  4; }
    if ((x & 0x0000000000000003ULL) == 0ULL) { n +=  2u; x >>=  2; }
    if ((x & 0x0000000000000001ULL) == 0ULL) { n +=  1u; }
    return n;
}

/*
 * Contract: kira_gm_select_cpu_l3
 *   requires:   out != NULL, allowed_mask != 0, and ideal_cpu, last_cpu,
 *               current_cpu are each < KIRA_GM_MAX_CORES (64).
 *   ensures:    selects target CPU in O(1) using IDLE_IDEAL -> IDLE_LAST ->
 *               IDLE_CURRENT -> IDLE_ANY priority, enforces skip_quantum
 *               starvation bound fallback, and sets wake_ipi when chosen CPU
 *               is sleeping or starvation-forced off current_cpu.
 *   terminates: constant time (O(1)).
 *   effects:    writes *out only; zero heap, zero float.
 */
static int kira_gm_select_cpu_l3(uint64_t allowed_mask,
                                 uint64_t idle_mask,
                                 uint64_t sleeping_mask,
                                 uint32_t ideal_cpu,
                                 uint32_t last_cpu,
                                 uint32_t current_cpu,
                                 uint32_t skip_quantum,
                                 kira_gm_cpu_pick_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (out == NULL ||
        allowed_mask == 0ULL ||
        ideal_cpu >= KIRA_GM_MAX_CORES ||
        last_cpu >= KIRA_GM_MAX_CORES ||
        current_cpu >= KIRA_GM_MAX_CORES) {
        return KIRA_GM_ERR_INVALID;
    }

    uint64_t avail_idle = allowed_mask & idle_mask;
    uint32_t chosen = 0u;
    uint8_t reason = KIRA_GM_CPU_PICK_NONE;
    uint8_t starve_forced = 0u;

    if (((avail_idle >> ideal_cpu) & 1ULL) != 0ULL) {
        chosen = ideal_cpu;
        reason = KIRA_GM_CPU_PICK_IDLE_IDEAL;
    } else if (((avail_idle >> last_cpu) & 1ULL) != 0ULL) {
        chosen = last_cpu;
        reason = KIRA_GM_CPU_PICK_IDLE_LAST;
    } else if (((avail_idle >> current_cpu) & 1ULL) != 0ULL) {
        chosen = current_cpu;
        reason = KIRA_GM_CPU_PICK_IDLE_CURRENT;
    } else if (avail_idle != 0ULL) {
        chosen = kira_gm_ctz64(avail_idle);
        reason = KIRA_GM_CPU_PICK_IDLE_ANY;
    } else if (skip_quantum >= KIRA_GM_SKIP_QUANTUM_MAX) {
        chosen = (((allowed_mask >> ideal_cpu) & 1ULL) != 0ULL)
            ? ideal_cpu
            : kira_gm_ctz64(allowed_mask);
        reason = KIRA_GM_CPU_PICK_FALLBACK;
        starve_forced = 1u;
    } else if (((allowed_mask >> last_cpu) & 1ULL) != 0ULL) {
        chosen = last_cpu;
        reason = KIRA_GM_CPU_PICK_FALLBACK;
    } else if (((allowed_mask >> current_cpu) & 1ULL) != 0ULL) {
        chosen = current_cpu;
        reason = KIRA_GM_CPU_PICK_FALLBACK;
    } else if (((allowed_mask >> ideal_cpu) & 1ULL) != 0ULL) {
        chosen = ideal_cpu;
        reason = KIRA_GM_CPU_PICK_FALLBACK;
    } else {
        chosen = kira_gm_ctz64(allowed_mask);
        reason = KIRA_GM_CPU_PICK_FALLBACK;
    }

    uint8_t wake_ipi = 0u;
    if (((sleeping_mask >> chosen) & 1ULL) != 0ULL ||
        (starve_forced != 0u && chosen != current_cpu)) {
        wake_ipi = 1u;
    }

    out->cpu = chosen;
    out->reason = reason;
    out->wake_ipi = wake_ipi;
    out->starve_forced = starve_forced;
    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_score_batch_i8_l3
 *   requires:   features != NULL, weights != NULL, out_scores != NULL,
 *               batch_count > 0, dim > 0, batch_count <= SIZE_MAX / dim.
 *   ensures:    computes bit-exact 0-float INT8xINT8 dot product per row
 *               clamped to [0, 126], or sentinel 127 fail-closed if any
 *               element in the row or weight vector equals 127. No 4 MiB cap.
 *   terminates: bounded by batch_count * dim.
 *   effects:    writes out_scores[0..batch_count-1] only; zero heap, zero float.
 */
static int kira_gm_score_batch_i8_l3(const int8_t *features,
                                     const int8_t *weights,
                                     size_t batch_count,
                                     size_t dim,
                                     int8_t *out_scores) {
    if (features == NULL || weights == NULL || out_scores == NULL ||
        batch_count == 0u || dim == 0u ||
        batch_count > (SIZE_MAX / dim)) {
        return KIRA_GM_ERR_INVALID;
    }

    for (size_t r = 0u; r < batch_count; ++r) {
        const int8_t *row = features + (r * dim);
        int32_t acc = 0;
        bool fail_closed = false;
        size_t k = 0u;

#if defined(__AVX2__)
        const __m256i v_sentinel = _mm256_set1_epi8(127);
        __m256i v_acc = _mm256_setzero_si256();
        while ((k + 32u) <= dim) {
            __m256i vf = _mm256_loadu_si256((const __m256i *)(const void *)(row + k));
            __m256i vw = _mm256_loadu_si256((const __m256i *)(const void *)(weights + k));
            __m256i bad = _mm256_or_si256(_mm256_cmpeq_epi8(vf, v_sentinel),
                                          _mm256_cmpeq_epi8(vw, v_sentinel));
            if (_mm256_movemask_epi8(bad) != 0) {
                fail_closed = true;
                break;
            }
            __m256i f_lo = _mm256_cvtepi8_epi16(_mm256_castsi256_si128(vf));
            __m256i w_lo = _mm256_cvtepi8_epi16(_mm256_castsi256_si128(vw));
            __m256i f_hi = _mm256_cvtepi8_epi16(_mm256_extracti128_si256(vf, 1));
            __m256i w_hi = _mm256_cvtepi8_epi16(_mm256_extracti128_si256(vw, 1));
            v_acc = _mm256_add_epi32(v_acc, _mm256_madd_epi16(f_lo, w_lo));
            v_acc = _mm256_add_epi32(v_acc, _mm256_madd_epi16(f_hi, w_hi));
            k += 32u;
        }
        if (!fail_closed) {
            __m128i lo = _mm256_castsi256_si128(v_acc);
            __m128i hi = _mm256_extracti128_si256(v_acc, 1);
            __m128i sum4 = _mm_add_epi32(lo, hi);
            __m128i shuf = _mm_shuffle_epi32(sum4, _MM_SHUFFLE(1, 0, 3, 2));
            sum4 = _mm_add_epi32(sum4, shuf);
            shuf = _mm_shuffle_epi32(sum4, _MM_SHUFFLE(2, 3, 0, 1));
            sum4 = _mm_add_epi32(sum4, shuf);
            acc = _mm_cvtsi128_si32(sum4);
        }
#endif

        if (!fail_closed) {
            for (; k < dim; ++k) {
                int8_t fv = row[k];
                int8_t wv = weights[k];
                if (fv == 127 || wv == 127) {
                    fail_closed = true;
                    break;
                }
                acc += (int32_t)fv * (int32_t)wv;
            }
        }

        if (fail_closed) {
            out_scores[r] = 127;
        } else if (acc < 0) {
            out_scores[r] = 0;
        } else if (acc > 126) {
            out_scores[r] = 126;
        } else {
            out_scores[r] = (int8_t)acc;
        }
    }

    return KIRA_GM_OK;
}

/*
 * Contract: kira_gm_verify_proof_chain_l3
 *   requires:   entries != NULL, count > 0, out_bad_index != NULL.
 *   ensures:    replays FNV-1a64 proof chain matching kira_gm_admit_boost,
 *               verifies strictly monotonic seq (+1), non-decreasing now_ns,
 *               and per-class boost ceilings; returns KIRA_GM_OK with
 *               *out_bad_index == count, or KIRA_GM_ERR_INVALID with
 *               *out_bad_index set to the first offending entry index.
 *   terminates: bounded by count.
 *   effects:    writes *out_bad_index only; pure read-only verification.
 */
static int kira_gm_verify_proof_chain_l3(const KiraGmProof *entries,
                                         size_t count,
                                         uint64_t initial_digest,
                                         size_t *out_bad_index) {
    static const uint8_t k_class_boost_cap[KIRA_GM_SCHED_CLASS_MAX + 1u] = {
        0u, 1u, 2u, 3u, 4u, 5u, 7u, 9u, 12u, 15u
    };

    if (entries == NULL || count == 0u || out_bad_index == NULL) {
        return KIRA_GM_ERR_INVALID;
    }

    *out_bad_index = count;
    uint64_t chain_h = initial_digest;
    uint64_t prev_seq = 0ULL;
    uint64_t prev_now_ns = 0ULL;

    for (size_t i = 0u; i < count; ++i) {
        const KiraGmProof *e = &entries[i];
        if (e->sched_class > KIRA_GM_SCHED_CLASS_MAX ||
            e->granted_boost > k_class_boost_cap[e->sched_class] ||
            e->granted_boost > KIRA_GM_BOOST_CEIL) {
            *out_bad_index = i;
            return KIRA_GM_ERR_INVALID;
        }
        if (i == 0u) {
            if (e->seq == 0ULL) {
                *out_bad_index = i;
                return KIRA_GM_ERR_INVALID;
            }
        } else {
            if (e->seq != (prev_seq + 1ULL) || e->now_ns < prev_now_ns) {
                *out_bad_index = i;
                return KIRA_GM_ERR_INVALID;
            }
        }

        uint64_t h = (i == 0u && e->seq == 1ULL && initial_digest == 0ULL)
            ? KIRA_GM_FNV1A64_OFFSET
            : chain_h;
        h = kira_gm_fnv1a64_u64(h, e->seq);
        h = kira_gm_fnv1a64_u64(h, e->job_id);
        h = kira_gm_fnv1a64_u64(h, e->thread_id);
        h = kira_gm_fnv1a64_u64(h, e->now_ns);
        h = kira_gm_fnv1a64_u32(h, e->boosts_in_window);
        h = kira_gm_fnv1a64_u32(h, e->boost_quota);
        h = kira_gm_fnv1a64_byte(h, e->sched_class);
        h = kira_gm_fnv1a64_byte(h, e->granted_boost);
        h = kira_gm_fnv1a64_byte(h, e->admitted);
        h = kira_gm_fnv1a64_byte(h, e->reason);
        h = kira_gm_fnv1a64_byte(h, (uint8_t)e->lsm_guard_i8);

        if (h != e->proof_digest) {
            *out_bad_index = i;
            return KIRA_GM_ERR_INVALID;
        }

        chain_h = h;
        prev_seq = e->seq;
        prev_now_ns = e->now_ns;
    }

    return KIRA_GM_OK;
}



#define GM_ST_ASSERT(cond) do {                                             \
    if (!(cond)) {                                                          \
        fprintf(stderr, "SELFTEST FAIL %s:%d: %s\n",                      \
                __FILE__, __LINE__, #cond);                                 \
        return 1;                                                           \
    }                                                                       \
} while (0)

/*
 * Contract: kira_gm_selftest_alive_cb
 *   requires:   pid >= 0.
 *   ensures:    returns true iff pid != 4242.
 *   terminates: constant time.
 *   effects:    none.
 */
static bool kira_gm_selftest_alive_cb(int32_t pid, void *user_data) {
    (void)user_data;
    return pid != 4242;
}

/*
 * Contract: main (KIRA_GAMEMODE_SELFTEST)
 *   requires:   none.
 *   ensures:    exercises cpulist parsing, ADPF 0-float uclamp, thermal guard, and pidfd/cgroup v2 target apply.
 *   terminates: bounded by fixed test iterations.
 *   effects:    probes/applies non-destructive self-process scheduling attributes and writes PASS/FAIL to stdio.
 */
int main(void) {
    /* 1. cpulist parser hardening */
    uint64_t parsed_mask = 0xDEADULL;
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-3", 16u, NULL) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_parse_cpulist(NULL, 16u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-3", 0u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("", 16u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("   \n", 16u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-3,8\n", 16u, &parsed_mask) == KIRA_GM_OK && parsed_mask == 0x010FULL);
    GM_ST_ASSERT(kira_gm_parse_cpulist("3-0", 16u, &parsed_mask) == KIRA_GM_OK && parsed_mask == 0x000FULL);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-127", 8u, &parsed_mask) == KIRA_GM_OK && parsed_mask == 0x00FFULL);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-1;bad", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-1,bad", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-1 bad", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-1,", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist(",0-1", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);
    GM_ST_ASSERT(kira_gm_parse_cpulist("0-1-2", 8u, &parsed_mask) == KIRA_GM_ERR_INVALID && parsed_mask == 0u);

    /* 2. uclamp percentage formatter (0-float fixed-point) */
    char pct[16];
    GM_ST_ASSERT(kira_gm_format_uclamp_pct(0u, pct, sizeof(pct)) == KIRA_GM_OK);
    GM_ST_ASSERT(strcmp(pct, "0\n") == 0);
    GM_ST_ASSERT(kira_gm_format_uclamp_pct(512u, pct, sizeof(pct)) == KIRA_GM_OK);
    GM_ST_ASSERT(strcmp(pct, "50.00\n") == 0);
    GM_ST_ASSERT(kira_gm_format_uclamp_pct(1024u, pct, sizeof(pct)) == KIRA_GM_OK);
    GM_ST_ASSERT(strcmp(pct, "max\n") == 0);
    GM_ST_ASSERT(kira_gm_format_uclamp_pct(1025u, pct, sizeof(pct)) == KIRA_GM_ERR_INVALID);

    /* 3. Session lifecycle & plan synthesis */
    kira_gm_manager_t mgr;
    GM_ST_ASSERT(kira_gm_init(&mgr) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_register_pid(&mgr, 4242, "selftest_dead", 10u) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_register_pid(&mgr, 4243, "selftest_live", 20u) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_is_active(&mgr));
    GM_ST_ASSERT(kira_gm_prune_dead_pids(&mgr, kira_gm_selftest_alive_cb, NULL) == 1);
    GM_ST_ASSERT(kira_gm_active_count(&mgr) == 1u);

    kira_gm_cpu_topo_t topo;
    GM_ST_ASSERT(kira_gm_detect_topo(&topo) == KIRA_GM_OK);
    GM_ST_ASSERT(topo.total_cores >= 1u && topo.total_cores <= KIRA_GM_MAX_CORES);

    kira_gm_plan_t plan;
    GM_ST_ASSERT(kira_gm_sync_plan(&mgr, &topo, &plan) == KIRA_GM_OK);
    GM_ST_ASSERT(plan.active);
    GM_ST_ASSERT(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);
    GM_ST_ASSERT(kira_gm_verify_topo(&topo));
    GM_ST_ASSERT(kira_gm_verify_invariants(&mgr, &plan));
    {
        kira_gm_plan_t bad_plan = plan;
        bad_plan.affinity_core_count = 1u;
        bad_plan.cpu_affinity_mask = 0ULL;
        GM_ST_ASSERT(!kira_gm_validate_plan(&bad_plan));
        kira_gm_manager_t bad_mgr = mgr;
        bad_mgr.active_count = KIRA_GM_MAX_CLIENTS + 1u;
        GM_ST_ASSERT(!kira_gm_verify_invariants(&bad_mgr, NULL));
        GM_ST_ASSERT(kira_gm_active_count(&bad_mgr) == KIRA_GM_MAX_CLIENTS);
        GM_ST_ASSERT(kira_gm_unregister_pid(&bad_mgr, 4243) == KIRA_GM_ERR_INVALID);
    }

    /* 4. Self-apply & target-process pidfd/cgroup v2 enforcement */
    kira_gm_apply_report_t self_rep;
    GM_ST_ASSERT(kira_gm_apply_plan_self(&plan, &self_rep) == KIRA_GM_OK);

    kira_gm_target_report_t tgt_rep;
    GM_ST_ASSERT(kira_gm_apply_plan_target(-1, &plan, 0u, 1024u, &tgt_rep) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_apply_plan_target(1, &plan, 0u, 1024u, &tgt_rep) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_apply_plan_target(0, NULL, 0u, 1024u, &tgt_rep) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_apply_plan_target(0, &plan, 600u, 500u, &tgt_rep) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_apply_plan_target(0, &plan, 0u, 1025u, &tgt_rep) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_apply_plan_target(9999999, &plan, 0u, 1024u, &tgt_rep) == KIRA_GM_ERR_NOT_FOUND);

    GM_ST_ASSERT(kira_gm_apply_plan_target(0, &plan, 128u, 1024u, &tgt_rep) == KIRA_GM_OK);
    GM_ST_ASSERT(tgt_rep.pidfd_opened || tgt_rep.fallback_unprivileged);

    kira_gm_plan_t idle_plan;
    GM_ST_ASSERT(kira_gm_compute_plan(&topo, false, &idle_plan) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_apply_plan_target(getpid(), &idle_plan, 0u, 1024u, &tgt_rep) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_apply_plan_self(&idle_plan, &self_rep) == KIRA_GM_OK);

    /* 5. ADPF 0-float fixed-point & thermal guard */
    kira_gm_adpf_t adpf;
    kira_gm_adpf_init(&adpf, 10000000ULL);
    GM_ST_ASSERT(kira_gm_adpf_report_frame(&adpf, 9000000ULL, false) == KIRA_GM_OK);
    GM_ST_ASSERT(adpf.uclamp_min == 64u);
    GM_ST_ASSERT(kira_gm_adpf_report_frame(&adpf, 9000000ULL, true) == KIRA_GM_OK);
    GM_ST_ASSERT(adpf.uclamp_min == 0u && adpf.uclamp_max == 512u);

    GM_ST_ASSERT(kira_gamemode_apply_thermal_guard(&mgr, KIRA_GAMEMODE_THERMAL_CUTOFF_MC) == KIRA_GM_OK);
    GM_ST_ASSERT(!kira_gamemode_should_yield_ai_gpu(&mgr));
    {
        kira_gm_manager_t bad_tg = mgr;
        bad_tg.active_count = KIRA_GM_MAX_CLIENTS + 1u;
        GM_ST_ASSERT(kira_gamemode_apply_thermal_guard(&bad_tg, 50000) == KIRA_GM_ERR_INVALID);
    }
    GM_ST_ASSERT(kira_gamemode_validate_shader_cache("/var/cache/kira/shaders", 8u) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gamemode_validate_shader_cache("/var/cache/../etc", 8u) == KIRA_GM_ERR_INVALID);

    bool scx_enabled = true;
    GM_ST_ASSERT(kira_gm_probe_sched_ext(NULL) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_probe_sched_ext(&scx_enabled) == KIRA_GM_OK);

    /* 6. Flat 0-float INT8 LSM deadline/affinity step contract */
    kira_gm_slot_t slot = {
        .affinity_mask = 0xFFULL,
        .soft_mask = 0xFFULL,
        .p_core_mask = 0x0FULL,
        .seq = 0ULL,
        .base_prio = 0,
        .dyn_boost = 0,
        .lsm_score = 0,
        .missed_deadlines = 0u
    };
    GM_ST_ASSERT(kira_gm_step_contract(NULL, false, 0) == KIRA_GM_ERR_INVALID);
    slot.affinity_mask = 0ULL;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, true, 0) == KIRA_GM_ERR_INVALID);
    slot.affinity_mask = 0xFFULL;
    slot.seq = UINT64_MAX;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, false, 0) == KIRA_GM_ERR_INVALID);
    slot.seq = 0ULL;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, true, 10) == KIRA_GM_OK);
    GM_ST_ASSERT(slot.soft_mask == 0x0FULL && slot.dyn_boost == 1 &&
                 slot.missed_deadlines == 1u && slot.seq == 1ULL &&
                 slot.lsm_score >= 0 && slot.lsm_score <= 127);
    for (int i = 0; i < 20; ++i) {
        GM_ST_ASSERT(kira_gm_step_contract(&slot, true, 0) == KIRA_GM_OK);
    }
    GM_ST_ASSERT(slot.dyn_boost == KIRA_GM_SLOT_BOOST_MAX && slot.seq == 21ULL);
    GM_ST_ASSERT(kira_gm_step_contract(&slot, false, 0) == KIRA_GM_OK);
    GM_ST_ASSERT(slot.dyn_boost == KIRA_GM_SLOT_BOOST_MAX - 1 && slot.seq == 22ULL);

    /* Out-of-range telemetry & fail-closed dyn_boost bounds */
    slot.dyn_boost = (int8_t)-1;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, false, 0) == KIRA_GM_ERR_INVALID && slot.seq == 22ULL);
    slot.dyn_boost = (int8_t)(KIRA_GM_SLOT_BOOST_MAX + 1);
    GM_ST_ASSERT(kira_gm_step_contract(&slot, true, 0) == KIRA_GM_ERR_INVALID && slot.seq == 22ULL);
    slot.dyn_boost = 0;
    slot.missed_deadlines = 0u;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, false, INT8_MIN) == KIRA_GM_OK);
    GM_ST_ASSERT(slot.lsm_score == 0 && slot.dyn_boost == 0 && slot.seq == 23ULL);
    slot.missed_deadlines = UINT8_MAX;
    GM_ST_ASSERT(kira_gm_step_contract(&slot, true, INT8_MAX) == KIRA_GM_OK);
    GM_ST_ASSERT(slot.missed_deadlines == UINT8_MAX && slot.dyn_boost == 0 &&
                 slot.lsm_score == 127 && slot.seq == 24ULL);

    /* 7. QoS class, thermal dwell hysteresis & proof_digest replay */
    kira_gm_qos_state_t qs;
    memset(&qs, 0, sizeof(qs));
    GM_ST_ASSERT(kira_gm_qos_step_l3(NULL, KIRA_GM_QOS_NORMAL, 50000, 0ULL, 0u, 0u, false) == KIRA_GM_ERR_INVALID);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_NORMAL, 50000, 0ULL, 3u, 0u, false) == KIRA_GM_ERR_INVALID);

    /* Quantum table {2ms, 3ms, 4ms} and boost ceiling <= 15 */
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 55000, 100ULL, 0u, 99u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.fg_quantum_ns == 2000000u && qs.dyn_boost == KIRA_GM_BOOST_CEIL && qs.seq == 1ULL);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_INTERACTIVE, 55000, 200ULL, 1u, 16u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.fg_quantum_ns == 3000000u && qs.dyn_boost == KIRA_GM_BOOST_CEIL && qs.seq == 2ULL);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_NORMAL, 55000, 300ULL, 2u, 15u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.fg_quantum_ns == 4000000u && qs.dyn_boost == 15u && qs.seq == 3ULL);

    /* EcoQoS demotion tuple */
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_BACKGROUND_ECO, 55000, 400ULL, 0u, 15u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.uclamp_max <= 384u && qs.cgroup_weight <= 50u &&
                 qs.ioprio_class == (uint8_t)KIRA_GM_IOPRIO_CLASS_IDLE &&
                 qs.ioprio_encoded == kira_gm_ioprio_encode(KIRA_GM_IOPRIO_CLASS_IDLE, 7u) &&
                 qs.dyn_boost == 0u && qs.seq == 4ULL);

    /* Thermal dwell hysteresis: trip >= 92000, doesn't clear at 91000 or < 2000 ms dwell */
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 92000, 1000ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 1u && qs.dyn_boost == 0u);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 91000, 5000ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 1u);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 87000, 6000ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 1u && qs.cool_pending == 1u);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 87000, 5000ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 1u && qs.cool_since_ms == 5000ULL);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 87000, 6999ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 1u);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&qs, KIRA_GM_QOS_GAME_REALTIME, 87000, 7000ULL, 0u, 10u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(qs.thermal_latched == 0u && qs.dyn_boost == 10u);

    /* Deterministic proof_digest replay */
    kira_gm_qos_state_t ra, rb;
    memset(&ra, 0, sizeof(ra));
    memset(&rb, 0, sizeof(rb));
    GM_ST_ASSERT(kira_gm_qos_step_l3(&ra, KIRA_GM_QOS_GAME_REALTIME, 55000, 100ULL, 0u, 12u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&ra, KIRA_GM_QOS_BACKGROUND_ECO, 93000, 200ULL, 1u, 15u, true) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&rb, KIRA_GM_QOS_GAME_REALTIME, 55000, 100ULL, 0u, 12u, false) == KIRA_GM_OK);
    GM_ST_ASSERT(kira_gm_qos_step_l3(&rb, KIRA_GM_QOS_BACKGROUND_ECO, 93000, 200ULL, 1u, 15u, true) == KIRA_GM_OK);
    GM_ST_ASSERT(ra.proof_digest == rb.proof_digest && ra.seq == rb.seq && ra.proof_digest != 0ULL);

    /* 8. Job-class batch scheduling & deterministic replay digest */
    {
        kira_gm_cpu_topo_t hyb_topo = { 0 };
        hyb_topo.total_cores = 16u;
        hyb_topo.is_hybrid = true;
        hyb_topo.p_core_mask = 0x00FFULL;
        kira_gm_plan_t hyb_plan;
        GM_ST_ASSERT(kira_gm_compute_plan(&hyb_topo, true, &hyb_plan) == KIRA_GM_OK);

        const pid_t job_pids[2] = { 1001, 1002 };
        const kira_gm_job_role_t job_roles[2] = {
            KIRA_GM_ROLE_GAME_FG,
            KIRA_GM_ROLE_HELPER_ECO
        };
        const kira_gm_job_role_t alt_roles[2] = {
            KIRA_GM_ROLE_HELPER_ECO,
            KIRA_GM_ROLE_HELPER_ECO
        };
        kira_gm_job_contract_t contracts_a[2];
        kira_gm_job_contract_t contracts_b[2];
        uint64_t digest_a = 0ULL;
        uint64_t digest_b = 0ULL;
        uint64_t digest_alt = 0ULL;

        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(NULL, job_roles, 2u, &hyb_plan, 256u, 1024u, 0, true, contracts_a, &digest_a) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(job_pids, job_roles, 0u, &hyb_plan, 256u, 1024u, 0, true, contracts_a, &digest_a) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(job_pids, job_roles, 2u, &hyb_plan, 900u, 800u, 0, true, contracts_a, &digest_a) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(job_pids, job_roles, 2u, &hyb_plan, 256u, 1024u, 0, true, contracts_a, &digest_a) == 2);
        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(job_pids, job_roles, 2u, &hyb_plan, 256u, 1024u, 0, true, contracts_b, &digest_b) == 2);
        GM_ST_ASSERT(kira_gm_apply_job_batch_l3(job_pids, alt_roles, 2u, &hyb_plan, 256u, 1024u, 0, true, NULL, &digest_alt) == 2);

        /* GAME_FG vs HELPER_ECO separation */
        GM_ST_ASSERT(contracts_a[0].affinity_mask == 0x00FFULL && contracts_a[1].affinity_mask == 0xFF00ULL);
        GM_ST_ASSERT(contracts_a[0].ideal_cpu == 0u && contracts_a[1].ideal_cpu == 8u);
        GM_ST_ASSERT(contracts_a[0].uclamp_min == 256u && contracts_a[0].uclamp_max == 1024u);
        GM_ST_ASSERT(contracts_a[1].uclamp_min == 0u && contracts_a[1].uclamp_max == KIRA_GM_ECO_UCLAMP_MAX);
        GM_ST_ASSERT(contracts_a[0].ioprio_class == (uint8_t)KIRA_GM_IOPRIO_CLASS_RT);
        GM_ST_ASSERT(contracts_a[1].ioprio_class == (uint8_t)KIRA_GM_IOPRIO_CLASS_IDLE);
        GM_ST_ASSERT(contracts_a[0].slot.dyn_boost == 1 && contracts_a[1].slot.dyn_boost == 0);
        /* Deterministic replay digest */
        GM_ST_ASSERT(digest_a != 0ULL && digest_a == digest_b && digest_a != digest_alt);
    }

    /* 9. IdealProcessor / SoftAffinity / idle-SMT intersection & replay ledger */
    {
        kira_gm_l3_affinity_state_t sa;
        kira_gm_l3_affinity_state_t sb;
        memset(&sa, 0, sizeof(sa));
        memset(&sb, 0, sizeof(sb));

        kira_gm_l3_affinity_req_t req = {
            .soft_affinity_mask = 0x0FULL,
            .idle_smt_mask = 0x05ULL,
            .allowed_mask = 0xFFULL,
            .ideal_processor = 2u,
            .starve_ticks = 0u,
            .base_uclamp_min = 128u,
            .base_uclamp_max = 1024u,
            .base_nice = 0,
            .thermal_pressure_i8 = 0,
            .on_battery = false
        };

        /* Fail-closed validation (no mutation) */
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(NULL, &req) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, NULL) == KIRA_GM_ERR_INVALID);
        req.allowed_mask = 0ULL;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_ERR_INVALID && sa.seq == 0ULL);
        req.allowed_mask = 0xFFULL;
        req.ideal_processor = KIRA_GM_MAX_CORES;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_ERR_INVALID && sa.seq == 0ULL);
        req.ideal_processor = 2u;
        req.base_uclamp_min = 900u;
        req.base_uclamp_max = 800u;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_ERR_INVALID && sa.seq == 0ULL);
        req.base_uclamp_min = 128u;
        req.base_uclamp_max = 1024u;
        req.base_nice = 20;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_ERR_INVALID && sa.seq == 0ULL);
        req.base_nice = 0;

        /* Tier 0: Ideal ∩ Soft ∩ IdleSMT -> CPU 2 */
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.fallback_tier == 0u && sa.last_mask == 0x04ULL && sa.last_cpu == 2u);

        /* Tier 1: Soft ∩ IdleSMT (ideal not idle) -> CPU 0 */
        req.ideal_processor = 1u;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.fallback_tier == 1u && sa.last_mask == 0x05ULL && sa.last_cpu == 0u);

        /* Tier 2: Ideal ∩ Soft (no idle SMT in Soft) -> CPU 1 */
        req.idle_smt_mask = 0xF0ULL;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.fallback_tier == 2u && sa.last_mask == 0x02ULL && sa.last_cpu == 1u);

        /* Tier 3: Soft ∩ Allowed -> 0x0F */
        req.ideal_processor = 7u;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.fallback_tier == 3u && sa.last_mask == 0x0FULL && sa.last_cpu == 0u);

        /* Tier 4: Allowed fallback -> 0xF0 */
        req.allowed_mask = 0xF0ULL;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.fallback_tier == 4u && sa.last_mask == 0xF0ULL && sa.last_cpu == 4u);

        /* Starvation boost recovery (+1/+2, capped at 15), decay & thermal suppression */
        req.allowed_mask = 0xFFULL;
        req.ideal_processor = 2u;
        req.idle_smt_mask = 0x05ULL;
        req.starve_ticks = KIRA_GM_L3_STARVE_THRESHOLD;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.dyn_boost == 1 && sa.last_uclamp_min == 192u && sa.starve_events == 1u);

        req.starve_ticks = KIRA_GM_L3_STARVE_THRESHOLD * 2u;
        for (int i = 0; i < 12; ++i) {
            GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        }
        GM_ST_ASSERT(sa.dyn_boost == (int8_t)KIRA_GM_BOOST_CEIL &&
                     sa.last_uclamp_min == KIRA_GM_L3_UCLAMP_BOOST_CAP &&
                     sa.last_nice == -7 &&
                     sa.ledger_count == KIRA_GM_L3_LEDGER_CAP);

        /* Decay step */
        req.starve_ticks = 0u;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.dyn_boost == (int8_t)(KIRA_GM_BOOST_CEIL - 1u));

        /* Thermal suppression (50 + 16 battery >= 64) */
        req.thermal_pressure_i8 = 50;
        req.on_battery = true;
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sa, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(sa.dyn_boost == 0 && sa.last_uclamp_min == req.base_uclamp_min);

        /* Deterministic replay digest on two fresh states */
        req.thermal_pressure_i8 = 0;
        req.on_battery = false;
        req.starve_ticks = KIRA_GM_L3_STARVE_THRESHOLD;
        kira_gm_l3_affinity_state_t ra;
        memset(&ra, 0, sizeof(ra));
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&ra, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_apply_affinity_boost_l3(&sb, &req) == KIRA_GM_OK);
        GM_ST_ASSERT(ra.ledger_digest != 0ULL && ra.ledger_digest == sb.ledger_digest);
    }

    /* 10. EEVDF quantum hold, thermal fallback, budget decay & digest */
    {
        kira_gm_quantum_slot_t base = {
            .seq = 0ULL,
            .replay_digest = 0ULL,
            .job_time_ns = 2000000ULL,
            .job_budget_ns = 8000000ULL,
            .eevdf_slice_ns = 0u,
            .uclamp_min = 320u,
            .base_uclamp_min = 128u,
            .uclamp_max = 1024u,
            .nice_value = -4,
            .base_nice = 0,
            .scheduling_class = 9u,
            .role = (uint8_t)KIRA_GM_ROLE_GAME_FG,
            .disable_quantum = true
        };
        kira_gm_quantum_slot_t s = base;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(NULL, 40, true) == KIRA_GM_ERR_INVALID);
        s.scheduling_class = 10u;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, true) == KIRA_GM_ERR_INVALID && s.seq == 0ULL);
        s = base;
        s.role = 99u;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, true) == KIRA_GM_ERR_INVALID && s.seq == 0ULL);
        s = base;
        s.uclamp_min = 1025u;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, true) == KIRA_GM_ERR_INVALID && s.seq == 0ULL);
        s = base;
        s.seq = UINT64_MAX;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, true) == KIRA_GM_ERR_INVALID && s.seq == UINT64_MAX);

        /* Unthrottled FG quantum hold */
        s = base;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, true) == KIRA_GM_OK);
        GM_ST_ASSERT(s.quantum_held && !s.budget_exceeded &&
                     s.eevdf_slice_ns == 16000000u &&
                     s.nice_value == -4 && s.uclamp_min == 320u && s.seq == 1ULL);

        /* Thermal throttle fallback (thermal_i8 >= 64) */
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 64, true) == KIRA_GM_OK);
        GM_ST_ASSERT(!s.quantum_held &&
                     s.nice_value == -3 && s.uclamp_min == 256u && s.seq == 2ULL);

        /* Budget-exceeded decay even for unthrottled FG */
        s.job_time_ns = 9000000ULL;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&s, 40, false) == KIRA_GM_OK);
        GM_ST_ASSERT(!s.quantum_held && s.budget_exceeded &&
                     s.nice_value == -2 && s.uclamp_min == 192u && s.seq == 3ULL);

        /* Replay digest determinism */
        kira_gm_quantum_slot_t da = base, db = base, dc = base;
        dc.scheduling_class = 0u;
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&da, 40, true) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&db, 40, true) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_quantum_step_l3(&dc, 40, true) == KIRA_GM_OK);
        GM_ST_ASSERT(dc.eevdf_slice_ns == 1000000u);
        GM_ST_ASSERT(da.replay_digest != 0ULL &&
                     da.replay_digest == db.replay_digest &&
                     da.replay_digest != dc.replay_digest);
    }

    /* 11. Wait-completion boost, decay, anti-starvation & thermal clamp */
    {
        kira_gm_wait_boost_state_t base = {
            .seq = 0ULL,
            .proof_digest = 0ULL,
            .quantum_rem = 2u,
            .quantum_reset = 2u,
            .base_prio = 8u,
            .cur_prio = 8u,
            .prio_decrement = 0u,
            .starve_ticks_rem = 0u,
            .scheduling_class = KIRA_GM_WB_DEFAULT_SCHED_CLS,
            .lsm_guard_i8 = 0,
            .has_boost_priv = false,
            .boost_suppressed = false,
            .round_trip_active = false
        };
        kira_gm_wait_boost_state_t st = base;

        /* Fail-closed privilege gate */
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(NULL, 2u, true, false, 20) == KIRA_GM_ERR_INVALID);
        st.scheduling_class = KIRA_GM_WB_DEFAULT_SCHED_CLS + 1u;
        kira_gm_wait_boost_state_t snap = st;
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&st, 4u, true, false, 20) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(memcmp(&st, &snap, sizeof(st)) == 0);

        /* Wait-completion boost + WAIT_QUANTUM_DECREMENT charge + PriorityDecrement + 1 decay */
        st = base;
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&st, 4u, true, false, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(st.cur_prio == 12u && st.quantum_rem == 1u &&
                     st.prio_decrement == 0u && !st.boost_suppressed &&
                     st.lsm_guard_i8 >= 0 && st.lsm_guard_i8 <= 127 &&
                     st.seq == 1ULL && st.proof_digest != 0ULL);

        /* Quantum exhaustion: 1 - 1 == 0 -> reload quantum_reset and decay by (0 + 1) */
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&st, 0u, true, false, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(st.cur_prio == 11u && st.quantum_rem == 2u &&
                     st.prio_decrement == 1u && st.seq == 2ULL);

        /* Second exhaustion: decay by (1 + 1) = 2 */
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&st, 0u, true, false, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(st.cur_prio == 11u && st.quantum_rem == 1u);
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&st, 0u, true, false, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(st.cur_prio == 9u && st.quantum_rem == 2u &&
                     st.prio_decrement == 2u && st.seq == 4ULL);

        /* Round-trip anti-starvation snap to 14 with 2x quantum for 4 ticks, then reset */
        kira_gm_wait_boost_state_t rt = base;
        rt.quantum_reset = UINT32_MAX - 1u;
        rt.quantum_rem = rt.quantum_reset;
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&rt, 0u, false, true, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(rt.round_trip_active && rt.cur_prio == KIRA_GM_WB_STARVE_CEIL &&
                     rt.quantum_rem == UINT32_MAX &&
                     rt.starve_ticks_rem == KIRA_GM_WB_ROUND_TRIP_RESET);
        for (uint32_t t = 0u; t < 3u; ++t) {
            GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&rt, 0u, false, false, 20) == KIRA_GM_OK);
            GM_ST_ASSERT(rt.round_trip_active && rt.cur_prio == KIRA_GM_WB_STARVE_CEIL);
        }
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&rt, 0u, false, false, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(!rt.round_trip_active && rt.cur_prio == rt.base_prio &&
                     rt.starve_ticks_rem == 0u && rt.quantum_rem == rt.quantum_reset);

        /* Thermal suppression (thermal_i8 >= 64) */
        kira_gm_wait_boost_state_t th = base;
        GM_ST_ASSERT(kira_gm_wait_boost_step_l3(&th, 6u, true, true, 64) == KIRA_GM_OK);
        GM_ST_ASSERT(th.boost_suppressed && !th.round_trip_active &&
                     th.cur_prio == th.base_prio &&
                     th.lsm_guard_i8 >= 64 && th.lsm_guard_i8 <= 127);
    }

    /* 12. Aggregate Job-Object scheduling ledger */
    {
        kira_gm_job_ledger_t base = {
            .seq = 0ULL,
            .proof_digest = 0ULL,
            .job_time_ns = 0ULL,
            .job_time_limit_ns = 10000000ULL,
            .proc_time_limit_ns = 6000000ULL,
            .last_proc_time_ns = 0ULL,
            .active_process_count = 0u,
            .active_process_limit = 2u,
            .total_processes_seen = 0u,
            .scan_budget_used = 0u,
            .scan_budget_cap = 8u,
            .eevdf_slice_ns = 0u,
            .scheduling_class = KIRA_GM_JOB_DEFAULT_SCHED_CLS,
            .prio_class = 2u,
            .lsm_guard_i8 = 0,
            .has_sched_priv = false,
            .disable_quantum_req = true,
            .disable_quantum_eff = false,
            .job_limit_hit = false,
            .proc_limit_hit = false,
            .active_limit_hit = false,
            .scan_exhausted = false
        };
        kira_gm_job_ledger_t jb = base;

        /* Fail-closed validation & scheduling_class > 5 privilege gate */
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(NULL, 1, 0ULL, 0ULL, 0u, 20) == KIRA_GM_ERR_INVALID);
        jb.scheduling_class = KIRA_GM_JOB_DEFAULT_SCHED_CLS + 1u;
        kira_gm_job_ledger_t snap = jb;
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&jb, 1, 0ULL, 0ULL, 0u, 20) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(memcmp(&jb, &snap, sizeof(jb)) == 0);

        /* Normal admit + folded time + allowed disable_quantum_eff + bounded scan_budget */
        jb = base;
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&jb, 2, 4000000ULL, 2000000ULL, 12u, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(jb.active_process_count == 2u && jb.total_processes_seen == 2u &&
                     !jb.active_limit_hit &&
                     jb.job_time_ns == 6000000ULL && jb.last_proc_time_ns == 4000000ULL &&
                     !jb.job_limit_hit && !jb.proc_limit_hit &&
                     jb.disable_quantum_eff &&
                     jb.scan_budget_used == 8u && jb.scan_exhausted &&
                     jb.seq == 1ULL && jb.proof_digest != 0ULL);

        /* ActiveProcessLimit rejects admission beyond limit */
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&jb, 1, 0ULL, 0ULL, 4u, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(jb.active_process_count == 2u && jb.active_limit_hit &&
                     jb.scan_budget_used == 4u && !jb.scan_exhausted && jb.seq == 2ULL);

        /* IDLE-class prohibits disable_quantum_eff */
        kira_gm_job_ledger_t idle_jb = base;
        idle_jb.prio_class = KIRA_GM_JOB_PRIO_CLASS_IDLE;
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&idle_jb, 1, 1000ULL, 0ULL, 1u, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(!idle_jb.disable_quantum_eff && idle_jb.lsm_guard_i8 >= 0 &&
                     idle_jb.lsm_guard_i8 <= 127);

        /* Saturating JobTime/ProcessTime overflow + limit-hit blocks disable_quantum_eff */
        kira_gm_job_ledger_t sat = base;
        sat.job_time_ns = UINT64_MAX - 10ULL;
        sat.last_proc_time_ns = UINT64_MAX - 5ULL;
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&sat, 1, 100ULL, 50ULL, 0u, 20) == KIRA_GM_OK);
        GM_ST_ASSERT(sat.job_time_ns == UINT64_MAX && sat.last_proc_time_ns == UINT64_MAX &&
                     sat.job_limit_hit && sat.proc_limit_hit && !sat.disable_quantum_eff);

        /* Deterministic FNV-1a64 replay digest */
        kira_gm_job_ledger_t ra = base, rb = base;
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&ra, 1, 2500000ULL, 500000ULL, 3u, 15) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_job_ledger_step_l3(&rb, 1, 2500000ULL, 500000ULL, 3u, 15) == KIRA_GM_OK);
        GM_ST_ASSERT(ra.proof_digest == rb.proof_digest && ra.proof_digest != 0ULL);
    }

    /* 13. Sample-rate-gated PD thermal hysteresis & slew limit */
    {
        kira_gm_thermal_hyst_state_t th;
        memset(&th, 0, sizeof(th));
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(NULL, 60000, 0ULL, false) == KIRA_GM_ERR_INVALID);

        /* Baseline sample */
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 75000, 1000ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.initialized == 1u && th.seq == 1ULL &&
                     th.uclamp_max == KIRA_GM_UCLAMP_MAX && th.tripped == 0u &&
                     th.sensor_fault == 0u && th.proof_digest != 0ULL);

        /* Non-monotonic now_ms fails closed without mutation */
        kira_gm_thermal_hyst_state_t snap = th;
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 76000, 999ULL, false) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(memcmp(&th, &snap, sizeof(th)) == 0);

        /* 100 ms sample-rate gate skips intermediate nominal update */
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 80000, 1050ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.seq == 1ULL && th.gated_skips == 1u && th.last_sample_ms == 1000ULL);

        /* Rising temperature at >= 100 ms applies dT/dt dampening and <= 64 slew step */
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 85000, 1200ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.seq == 2ULL && th.last_dt_mc_ps == 20000 &&
                     th.uclamp_max == KIRA_GM_UCLAMP_MAX - KIRA_GM_THYST_SLEW_STEP &&
                     th.uclamp_max >= KIRA_GM_THYST_UCLAMP_FLOOR &&
                     th.tripped == 0u && th.risk_i8 >= 0 && th.risk_i8 <= 126);

        /* Urgent trip (>= 92 C) bypasses 100 ms gate, latches trip, slews down by 64 */
        uint32_t prev_uclamp = th.uclamp_max;
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 92000, 1210ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.seq == 3ULL && th.tripped == 1u &&
                     th.uclamp_max == prev_uclamp - KIRA_GM_THYST_SLEW_STEP &&
                     th.risk_i8 >= 120 && th.risk_i8 <= 126);

        /* Slew never drops below floor 384 */
        for (int i = 0; i < 16; ++i) {
            GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(
                &th, 93000, 1300ULL + (uint64_t)i * 100ULL, true) == KIRA_GM_OK);
        }
        GM_ST_ASSERT(th.uclamp_max == KIRA_GM_THYST_UCLAMP_FLOOR && th.tripped == 1u);

        /* Invalid sensor bypasses 100 ms gate and fails closed to floor with risk 127 */
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 250000, 2810ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.sensor_fault == 1u && th.tripped == 1u &&
                     th.uclamp_max == KIRA_GM_THYST_UCLAMP_FLOOR && th.risk_i8 == 127);

        /* Recovery clears sensor fault and hysteresis latch once <= 87 C */
        GM_ST_ASSERT(kira_gm_thermal_hyst_step_l3(&th, 87000, 3000ULL, false) == KIRA_GM_OK);
        GM_ST_ASSERT(th.sensor_fault == 0u && th.tripped == 0u &&
                     th.uclamp_max == KIRA_GM_THYST_UCLAMP_FLOOR + KIRA_GM_THYST_SLEW_STEP);
    }

    /* 14. Job-class boost admission gate, cooldowns, quota & proof */
    {
        KiraGmJob job = {
            .job_id = 77ULL,
            .window_ns = 10000000ULL,
            .cooldown_ns = 2000000ULL,
            .boost_quota = 2u,
            .peer_waiting_count = 1u,
            .peer_starve_limit = 4u,
            .sched_class = 5u, /* cap = 5 */
            .lsm_guard_i8 = 10
        };
        KiraGmThread thr = {
            .thread_id = 901ULL,
            .cooldown_ns = 3000000ULL,
            .base_prio = 8u,
            .cur_prio = 8u,
            .requested_boost = 12u,
            .is_interactive = 1u,
            .starve_risk_i8 = 8
        };
        KiraGmProof pf;

        /* Fail-closed argument validation */
        GM_ST_ASSERT(kira_gm_admit_boost(NULL, &thr, 1000ULL, &pf) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_admit_boost(&job, NULL, 1000ULL, &pf) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 1000ULL, NULL) == KIRA_GM_ERR_INVALID);
        job.sched_class = KIRA_GM_SCHED_CLASS_MAX + 1u;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 1000ULL, &pf) == KIRA_GM_ERR_INVALID &&
                     pf.reason == KIRA_GM_ADMIT_REASON_INVALID);
        job.sched_class = 5u;

        /* First admission succeeds and clamps boost to sched_class 5 cap (5) */
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 1000000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 1u && pf.granted_boost == 5u &&
                     pf.reason == KIRA_GM_ADMIT_REASON_OK &&
                     pf.boosts_in_window == 1u && pf.seq == 1ULL &&
                     pf.proof_digest != 0ULL);

        /* Non-monotonic clock rejected */
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 999999ULL, &pf) == KIRA_GM_ERR_INVALID &&
                     pf.reason == KIRA_GM_ADMIT_REASON_CLOCK_REGR);

        /* Job cooldown blocks boost within 2 ms */
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 2500000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.granted_boost == 0u &&
                     pf.reason == KIRA_GM_ADMIT_REASON_COOLDOWN);

        /* Thread cooldown blocks boost within 3 ms */
        thr.has_boosted = 1u;
        thr.last_boost_ns = 1000000ULL;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 3500000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.reason == KIRA_GM_ADMIT_REASON_COOLDOWN);

        /* Second admission succeeds once both cooldowns expire */
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 4500000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 1u && pf.granted_boost == 5u &&
                     pf.boosts_in_window == 2u);

        /* Quota exhausted (2/2) denies boost inside same window */
        thr.last_boost_ns = 4500000ULL;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 8000000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.reason == KIRA_GM_ADMIT_REASON_CLASS_QUOTA);

        /* Window rollover resets quota and admits boost again */
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 11500000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 1u && pf.boosts_in_window == 1u);

        /* Starvation denial when waiting peers exceed peer_starve_limit */
        job.peer_waiting_count = 5u;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 16000000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.reason == KIRA_GM_ADMIT_REASON_STARVATION);
        job.peer_waiting_count = 1u;

        /* Class 0 denies boosts deterministically to prevent starvation */
        job.sched_class = 0u;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 20000000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.reason == KIRA_GM_ADMIT_REASON_STARVATION);
        job.sched_class = 5u;

        /* INT8 LSM guard fail-closed at 127 */
        thr.starve_risk_i8 = 127;
        GM_ST_ASSERT(kira_gm_admit_boost(&job, &thr, 25000000ULL, &pf) == KIRA_GM_OK);
        GM_ST_ASSERT(pf.admitted == 0u && pf.reason == KIRA_GM_ADMIT_REASON_LSM_GUARD);
    }

    /* 15. Study 162 Lane 10: quota rollback, CPU selector, INT8 scorer, proof replay */
    {
        /* Atomic two-resource job quota commit & zero-mutation rollback */
        kira_gm_job_quota_t q = {
            .cpu_ns_used = 100ULL,
            .cpu_ns_limit = 500ULL,
            .mem_pages_used = 10u,
            .mem_pages_limit = 32u,
            .commit_seq = 0ULL,
            .proof_digest = 0ULL,
            .denied_count = 0u,
            .sched_class = 5u
        };
        GM_ST_ASSERT(kira_gm_job_quota_commit_l3(NULL, 10ULL, 1ULL) == KIRA_GM_ERR_INVALID);
        kira_gm_job_quota_t snap = q;
        GM_ST_ASSERT(kira_gm_job_quota_commit_l3(&q, 500ULL, 1ULL) == KIRA_GM_ERR_FULL);
        GM_ST_ASSERT(memcmp(&q, &snap, sizeof(q)) == 0);
        GM_ST_ASSERT(kira_gm_job_quota_commit_l3(&q, 10ULL, 25ULL) == KIRA_GM_ERR_FULL);
        GM_ST_ASSERT(memcmp(&q, &snap, sizeof(q)) == 0);
        GM_ST_ASSERT(kira_gm_job_quota_commit_l3(&q, UINT64_MAX - 50ULL, 1ULL) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(memcmp(&q, &snap, sizeof(q)) == 0);
        GM_ST_ASSERT(kira_gm_job_quota_commit_l3(&q, 150ULL, 12ULL) == KIRA_GM_OK);
        GM_ST_ASSERT(q.cpu_ns_used == 250ULL && q.mem_pages_used == 22u &&
                     q.commit_seq == 1ULL && q.proof_digest != 0ULL);

        /* O(1) CPU selector: IDLE_IDEAL -> IDLE_LAST -> IDLE_CURRENT -> IDLE_ANY + wake_ipi */
        kira_gm_cpu_pick_t pick;
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0ULL, 0xFFULL, 0ULL, 2u, 1u, 0u, 0u, &pick) == KIRA_GM_ERR_INVALID);
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0xFFULL, 0x0FULL, 0x04ULL, 2u, 1u, 0u, 0u, &pick) == KIRA_GM_OK);
        GM_ST_ASSERT(pick.cpu == 2u && pick.reason == KIRA_GM_CPU_PICK_IDLE_IDEAL && pick.wake_ipi == 1u);
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0xFFULL, 0x0BULL, 0ULL, 2u, 1u, 0u, 0u, &pick) == KIRA_GM_OK);
        GM_ST_ASSERT(pick.cpu == 1u && pick.reason == KIRA_GM_CPU_PICK_IDLE_LAST && pick.wake_ipi == 0u);
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0xFFULL, 0x09ULL, 0ULL, 2u, 1u, 0u, 0u, &pick) == KIRA_GM_OK);
        GM_ST_ASSERT(pick.cpu == 0u && pick.reason == KIRA_GM_CPU_PICK_IDLE_CURRENT);
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0xFFULL, 0x40ULL, 0x40ULL, 2u, 1u, 0u, 0u, &pick) == KIRA_GM_OK);
        GM_ST_ASSERT(pick.cpu == 6u && pick.reason == KIRA_GM_CPU_PICK_IDLE_ANY && pick.wake_ipi == 1u);
        GM_ST_ASSERT(kira_gm_select_cpu_l3(0xFFULL, 0ULL, 0ULL, 2u, 1u, 0u, KIRA_GM_SKIP_QUANTUM_MAX, &pick) == KIRA_GM_OK);
        GM_ST_ASSERT(pick.cpu == 2u && pick.reason == KIRA_GM_CPU_PICK_FALLBACK &&
                     pick.starve_forced == 1u && pick.wake_ipi == 1u);

        /* 0-float INT8xINT8 batch scorer (nominal, clamp, sentinel 127) */
        int8_t feat[3 * 36];
        int8_t wts[36];
        int8_t scores[3];
        memset(feat, 0, sizeof(feat));
        memset(wts, 0, sizeof(wts));
        for (size_t k = 0u; k < 36u; ++k) {
            feat[k] = 1;
            wts[k] = 2;
            feat[36u + k] = 10;
            feat[72u + k] = 1;
        }
        feat[72u + 33u] = 127; /* tail sentinel */
        GM_ST_ASSERT(kira_gm_score_batch_i8_l3(feat, wts, 3u, 36u, scores) == KIRA_GM_OK);
        GM_ST_ASSERT(scores[0] == 72 && scores[1] == 126 && scores[2] == 127);
        GM_ST_ASSERT(kira_gm_score_batch_i8_l3(NULL, wts, 1u, 36u, scores) == KIRA_GM_ERR_INVALID);

        /* FNV-1a64 proof chain replay verifier */
        KiraGmJob vj = {
            .job_id = 42ULL,
            .window_ns = 10000000ULL,
            .cooldown_ns = 0ULL,
            .boost_quota = 4u,
            .peer_waiting_count = 0u,
            .peer_starve_limit = 4u,
            .sched_class = 5u,
            .lsm_guard_i8 = 5
        };
        KiraGmThread vt = {
            .thread_id = 77ULL,
            .cooldown_ns = 0ULL,
            .base_prio = 8u,
            .cur_prio = 8u,
            .requested_boost = 4u,
            .starve_risk_i8 = 5
        };
        KiraGmProof chain[3];
        size_t bad_idx = 0u;
        GM_ST_ASSERT(kira_gm_admit_boost(&vj, &vt, 100ULL, &chain[0]) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_admit_boost(&vj, &vt, 200ULL, &chain[1]) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_admit_boost(&vj, &vt, 300ULL, &chain[2]) == KIRA_GM_OK);
        GM_ST_ASSERT(kira_gm_verify_proof_chain_l3(chain, 3u, 0ULL, &bad_idx) == KIRA_GM_OK && bad_idx == 3u);
        chain[1].granted_boost = 6u; /* exceeds class 5 cap (5) */
        GM_ST_ASSERT(kira_gm_verify_proof_chain_l3(chain, 3u, 0ULL, &bad_idx) == KIRA_GM_ERR_INVALID && bad_idx == 1u);
        chain[1].granted_boost = 4u;
        chain[2].now_ns = 150ULL; /* non-monotonic clock */
        GM_ST_ASSERT(kira_gm_verify_proof_chain_l3(chain, 3u, 0ULL, &bad_idx) == KIRA_GM_ERR_INVALID && bad_idx == 2u);
    }

    printf("PASS: kira_gamemode selftest (pidfd=%s cg_weight=%s uclamp=%s fallback=%s scx=%s)\n",
           tgt_rep.pidfd_opened ? "yes" : "no",
           tgt_rep.cgroup_weight_applied ? "yes" : "no",
           tgt_rep.uclamp_applied ? "yes" : "no",
           tgt_rep.fallback_unprivileged ? "yes" : "no",
           scx_enabled ? "yes" : "no");
    return 0;
}

#endif /* KIRA_GAMEMODE_SELFTEST */
