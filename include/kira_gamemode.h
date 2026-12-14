#ifndef KIRA_GAMEMODE_H
#define KIRA_GAMEMODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * KiraOS v2.4.0 AAA Gaming Performance Governor, CPU Affinity &
 * Compositor Unredirect Manager
 *
 * Pure C11, 100% self-contained, zero heap allocations, zero external deps.
 *
 * Provides:
 *   - Multi-client game session tracker supporting up to 16 concurrent game
 *     PIDs with automatic activation on first registration and automatic
 *     deactivation when the last game exits (or is pruned).
 *   - Deterministic performance profile synthesizer (`kira_gm_compute_plan`)
 *     mapping CPU topology (total cores, P-core mask, CCD0 mask, hybrid flag,
 *     battery/AC and thermal state) to:
 *       * CPU frequency governor (`performance` vs `schedutil`)
 *       * CPU affinity bitmask (P-core / CCD0 pinning + background mask)
 *       * Linux I/O priority class & level (`IOPRIO_CLASS_RT` / `BE`)
 *       * GPU power profile (`HIGH` / `AUTO`)
 *       * Compositor unredirect, idle-inhibit, screensaver, notification,
 *         and VRR/tearing control flags
 *       * EEVDF 2ms scheduler slice (`eevdf_slice_ns`) and `game.slice`
 *         cgroup v2 weight (`cgroup_weight`)
 *   - Linux cpulist formatter and diagnostic plan formatter.
 *   - Live Linux topology detection and self-apply helpers.
 *   - Thermal cutoff guardrail (92.0°C / 92000 mC) and AI GPU-yield signal.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity & limits */
#define KIRA_GM_MAX_CLIENTS        16u
#define KIRA_GM_MAX_CORES          64u
#define KIRA_GM_APP_NAME_MAX       64u

/* Thermal cutoff guardrail (92.0°C in millidegrees Celsius) */
#define KIRA_GAMEMODE_THERMAL_CUTOFF_MC (92000)

/* EEVDF 2ms slice & game.slice cgroup v2 cpu.weight defaults */
#define KIRA_GM_EEVDF_SLICE_ACTIVE_NS   2000000ULL
#define KIRA_GM_EEVDF_SLICE_IDLE_NS     0ULL
#define KIRA_GM_EEVDF_SLICE_MIN_NS      100000ULL
#define KIRA_GM_EEVDF_SLICE_MAX_NS      100000000ULL
#define KIRA_GM_CGROUP_WEIGHT_ACTIVE    400U
#define KIRA_GM_CGROUP_WEIGHT_IDLE      100U

/* Status / error codes */
#define KIRA_GM_OK                  0
#define KIRA_GM_ERR_INVALID        -1
#define KIRA_GM_ERR_FULL           -2
#define KIRA_GM_ERR_NOT_FOUND      -3
#define KIRA_GM_ERR_EXISTS         -4
#define KIRA_GM_ERR_TRUNCATED      -5

/* Compositor & session inhibit flags */
#define KIRA_GM_COMP_NONE                 0u
#define KIRA_GM_COMP_UNREDIRECT           (1u << 0)
#define KIRA_GM_COMP_INHIBIT_IDLE         (1u << 1)
#define KIRA_GM_COMP_INHIBIT_SCREENSAVER  (1u << 2)
#define KIRA_GM_COMP_INHIBIT_NOTIFS       (1u << 3)
#define KIRA_GM_COMP_ALLOW_TEARING        (1u << 4)

/* Linux IOPRIO class values (matching linux/ioprio.h ABI) */
typedef enum {
    KIRA_GM_IOPRIO_CLASS_NONE = 0,
    KIRA_GM_IOPRIO_CLASS_RT   = 1,
    KIRA_GM_IOPRIO_CLASS_BE   = 2,
    KIRA_GM_IOPRIO_CLASS_IDLE = 3
} kira_gm_ioprio_class_t;

/* CPU frequency scaling governor */
typedef enum {
    KIRA_GM_GOV_SCHEDUTIL   = 0,
    KIRA_GM_GOV_PERFORMANCE = 1,
    KIRA_GM_GOV_POWERSAVE   = 2
} kira_gm_governor_t;

/* GPU power / DPM performance level */
typedef enum {
    KIRA_GM_GPU_AUTO = 0,
    KIRA_GM_GPU_HIGH = 1,
    KIRA_GM_GPU_LOW  = 2
} kira_gm_gpu_profile_t;

/* Single tracked game client session */
typedef struct {
    bool     in_use;
    int32_t  pid;
    uint64_t registered_ms;
    char     app_name[KIRA_GM_APP_NAME_MAX];
} kira_gm_client_t;

/* Hardware & power topology input for profile synthesis */
typedef struct {
    uint32_t total_cores;      /* Logical CPU count (1..64) */
    uint64_t p_core_mask;      /* Bitmask of Performance cores (0 if homogeneous) */
    uint64_t ccd0_mask;        /* Optional CCD0 / 3D V-Cache bitmask (0 if N/A) */
    bool     is_hybrid;        /* True on hybrid big.LITTLE / P+E architectures */
    bool     on_battery;       /* True when running on battery power, false on AC */
    bool     thermal_throttled;/* True if platform thermal headroom is exhausted */
} kira_gm_cpu_topo_t;

/* Synthesized AAA gaming performance plan */
typedef struct {
    bool                   active;
    kira_gm_governor_t     cpu_governor;
    uint64_t               cpu_affinity_mask;
    uint64_t               background_affinity_mask;
    uint32_t               affinity_core_count;
    kira_gm_ioprio_class_t ioprio_class;
    uint8_t                ioprio_level;       /* 0 (highest) .. 7 (lowest) */
    uint16_t               ioprio_encoded;     /* Linux IOPRIO_PRIO_VALUE */
    int8_t                 renice_value;       /* Target process nice value */
    bool                   split_lock_mitigate_off;
    kira_gm_gpu_profile_t  gpu_profile;
    uint32_t               compositor_flags;
    bool                   compositor_unredirect;
    bool                   inhibit_idle;
    bool                   inhibit_screensaver;
    bool                   inhibit_notifications;
    bool                   allow_tearing_vrr;
    uint64_t               eevdf_slice_ns;     /* 2ms EEVDF slice when active, 0 default */
    uint32_t               cgroup_weight;      /* game.slice cpu.weight (400 active, 100 idle) */
} kira_gm_plan_t;

/* Multi-client GameMode session manager */
typedef struct {
    kira_gm_client_t clients[KIRA_GM_MAX_CLIENTS];
    size_t           active_count;
    bool             active;
    uint64_t         activation_count;
    uint64_t         deactivation_count;
    uint64_t         total_registrations;
    kira_gm_plan_t   current_plan;
    bool             has_plan;
    bool             thermal_guard_tripped;
    int32_t          last_temp_mc;
    uint64_t         thermal_trip_count;
} kira_gm_manager_t;

typedef kira_gm_manager_t kira_gamemode_t;

/* Callback used by kira_gm_prune_dead_pids to test if a PID is still alive */
typedef bool (*kira_gm_pid_alive_fn)(int32_t pid, void *user_data);

/* --- Session manager lifecycle & multi-client tracking --- */

/*
 * Contract: kira_gm_init / reset / register_pid / unregister_pid / reap_dead / is_active / active_count
 *   requires:   mgr != NULL; pid > 0 for register/unregister.
 *   ensures:    maintains bounded active PID table (<= KIRA_GM_MAX_CLIENTS) without duplicates or leaks.
 *   terminates: bounded by KIRA_GM_MAX_CLIENTS.
 *   effects:    mutates *mgr.
 */
int    kira_gm_init(kira_gm_manager_t *mgr);
void   kira_gm_reset(kira_gm_manager_t *mgr);

int    kira_gm_register_pid(kira_gm_manager_t *mgr,
                            int32_t pid,
                            const char *app_name,
                            uint64_t timestamp_ms);

int    kira_gm_unregister_pid(kira_gm_manager_t *mgr, int32_t pid);

bool   kira_gm_is_active(const kira_gm_manager_t *mgr);
size_t kira_gm_active_count(const kira_gm_manager_t *mgr);

const kira_gm_client_t *kira_gm_find_pid(const kira_gm_manager_t *mgr,
                                         int32_t pid);

/* Removes all PIDs for which is_alive(pid, user_data) returns false.
 * Returns number of pruned entries, or negative error code on invalid args. */
int    kira_gm_prune_dead_pids(kira_gm_manager_t *mgr,
                               kira_gm_pid_alive_fn is_alive,
                               void *user_data);

/* --- Performance profile synthesizer --- */

/*
 * Contract: kira_gm_compute_plan / mask_popcount / ioprio_encode / *_str / format_* / detect_topo / apply_*
 *   requires:   non-NULL input/output pointers; buf_size > 0 for formatters.
 *   ensures:    builds bounded CPU/IO/GPU/scheduler plan, formats without truncation overflow, and
 *               validates cache paths against '..' traversal and control/shell chars.
 *   terminates: bounded by fixed CPU/client/path limits.
 *   effects:    mutates output structs/buffers (detect_topo/apply_plan_self read/apply OS state).
 */
int    kira_gm_compute_plan(const kira_gm_cpu_topo_t *topo,
                            bool active,
                            kira_gm_plan_t *out_plan);

int    kira_gm_sync_plan(kira_gm_manager_t *mgr,
                         const kira_gm_cpu_topo_t *topo,
                         kira_gm_plan_t *out_plan);

/* --- Helpers & formatting --- */

uint32_t    kira_gm_mask_popcount(uint64_t mask);
uint16_t    kira_gm_ioprio_encode(kira_gm_ioprio_class_t cls, uint8_t level);
const char *kira_gm_governor_str(kira_gm_governor_t gov);
const char *kira_gm_ioprio_str(kira_gm_ioprio_class_t cls);
const char *kira_gm_gpu_profile_str(kira_gm_gpu_profile_t prof);

int kira_gm_format_cpulist(uint64_t mask, char *buf, size_t buf_size);
int kira_gm_format_plan(const kira_gm_plan_t *plan, char *buf, size_t buf_size);

/* --- Live Linux topology & self-apply helpers --- */

typedef struct {
    bool affinity_applied;
    bool ioprio_applied;
    bool nice_applied;
    bool timerslack_applied;
    int  last_errno;
    bool eevdf_slice_applied;
} kira_gm_apply_report_t;

int kira_gm_detect_topo(kira_gm_cpu_topo_t *out);
int kira_gm_apply_plan_self(const kira_gm_plan_t *plan, kira_gm_apply_report_t *out);

/* --- Thermal guardrail & AI GPU-yield signal (C16 groundwork) --- */

int  kira_gamemode_apply_thermal_guard(kira_gamemode_t *ctx, int32_t temp_mc);
bool kira_gamemode_should_yield_ai_gpu(const kira_gamemode_t *ctx);

/* --- Shader-cache & launch-env policy helpers --- */

#define KIRA_GM_SHADER_CACHE_MIN_GB 1u
#define KIRA_GM_SHADER_CACHE_MAX_GB 64u

int kira_gamemode_validate_shader_cache(const char *dir, uint32_t max_gb);
int kira_gamemode_format_mesa_cache_env(const char *dir,
                                        uint32_t max_gb,
                                        char *out,
                                        size_t out_cap);

/* --- Closed-loop ADPF -> SYS_sched_setattr uclamp --- */

#define KIRA_GM_UCLAMP_MAX 1024u

typedef struct {
    uint64_t target_ns;
    uint32_t uclamp_min;
    uint32_t uclamp_max;
    bool     thermal_throttled;
    uint64_t frames_reported;
} kira_gm_adpf_t;

void kira_gm_adpf_init(kira_gm_adpf_t *s, uint64_t target_ns);
int  kira_gm_adpf_report_frame(kira_gm_adpf_t *s,
                               uint64_t actual_ns,
                               bool thermal_throttled);
int  kira_gm_apply_uclamp(pid_t pid,
                          uint32_t uclamp_min,
                          uint32_t uclamp_max);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GAMEMODE_H */
