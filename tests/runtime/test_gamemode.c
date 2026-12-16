#include "kira_gamemode.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>

static int g_checks = 0;

#define CHECK(cond) do {                                                \
    g_checks++;                                                         \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);\
        return 1;                                                       \
    }                                                                   \
} while (0)

typedef struct {
    int32_t dead_pid_a;
    int32_t dead_pid_b;
} mock_liveness_t;

static bool mock_pid_alive(int32_t pid, void *user_data) {
    const mock_liveness_t *ctx = (const mock_liveness_t *)user_data;
    if (pid == ctx->dead_pid_a || pid == ctx->dead_pid_b) {
        return false;
    }
    return true;
}

static int test_session_lifecycle_and_capacity(void) {
    kira_gm_manager_t mgr;
    CHECK(kira_gm_init(&mgr) == KIRA_GM_OK);
    CHECK(!kira_gm_is_active(&mgr));
    CHECK(kira_gm_active_count(&mgr) == 0u);

    /* Invalid argument checks */
    CHECK(kira_gm_init(NULL) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gm_register_pid(&mgr, 0, "bad", 100u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gm_register_pid(&mgr, -42, "bad", 100u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gm_unregister_pid(&mgr, 0) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gm_unregister_pid(&mgr, 9999) == KIRA_GM_ERR_NOT_FOUND);
    CHECK(!kira_gm_is_active(NULL));
    CHECK(kira_gm_active_count(NULL) == 0u);

    /* Register up to KIRA_GM_MAX_CLIENTS (16) concurrent game PIDs */
    for (int32_t i = 0; i < (int32_t)KIRA_GM_MAX_CLIENTS; ++i) {
        char name[32];
        snprintf(name, sizeof(name), "aaa_game_%d", (int)i);
        CHECK(kira_gm_register_pid(&mgr, 1000 + i, name, (uint64_t)(1000 + i)) == KIRA_GM_OK);
        CHECK(kira_gm_is_active(&mgr));
        CHECK(kira_gm_active_count(&mgr) == (size_t)(i + 1));
    }

    CHECK(mgr.activation_count == 1u);
    CHECK(mgr.deactivation_count == 0u);
    CHECK(mgr.total_registrations == KIRA_GM_MAX_CLIENTS);

    /* Duplicate PID and 17th client rejection */
    CHECK(kira_gm_register_pid(&mgr, 1005, "dup", 2000u) == KIRA_GM_ERR_EXISTS);
    CHECK(kira_gm_register_pid(&mgr, 2000, "overflow", 2001u) == KIRA_GM_ERR_FULL);

    /* Lookup verification */
    const kira_gm_client_t *c = kira_gm_find_pid(&mgr, 1007);
    CHECK(c != NULL);
    CHECK(c->pid == 1007);
    CHECK(strcmp(c->app_name, "aaa_game_7") == 0);
    CHECK(kira_gm_find_pid(&mgr, 4242) == NULL);

    /* Unregister first 15 clients -> must remain active */
    for (int32_t i = 0; i < (int32_t)KIRA_GM_MAX_CLIENTS - 1; ++i) {
        CHECK(kira_gm_unregister_pid(&mgr, 1000 + i) == KIRA_GM_OK);
        CHECK(kira_gm_is_active(&mgr));
        CHECK(kira_gm_active_count(&mgr) == (size_t)(KIRA_GM_MAX_CLIENTS - 1u - (size_t)i));
    }

    /* Unregister last remaining game -> automatic deactivation */
    CHECK(kira_gm_unregister_pid(&mgr, 1000 + (int32_t)KIRA_GM_MAX_CLIENTS - 1) == KIRA_GM_OK);
    CHECK(!kira_gm_is_active(&mgr));
    CHECK(kira_gm_active_count(&mgr) == 0u);
    CHECK(mgr.deactivation_count == 1u);

    /* Re-activation and dead PID pruning */
    CHECK(kira_gm_register_pid(&mgr, 5001, "cyberpunk2077", 3000u) == KIRA_GM_OK);
    CHECK(kira_gm_register_pid(&mgr, 5002, "eldenring", 3010u) == KIRA_GM_OK);
    CHECK(mgr.activation_count == 2u);
    CHECK(kira_gm_is_active(&mgr));

    mock_liveness_t live_ctx = { .dead_pid_a = 5001, .dead_pid_b = 9999 };
    CHECK(kira_gm_prune_dead_pids(&mgr, mock_pid_alive, &live_ctx) == 1);
    CHECK(kira_gm_is_active(&mgr));
    CHECK(kira_gm_active_count(&mgr) == 1u);
    CHECK(kira_gm_find_pid(&mgr, 5001) == NULL);
    CHECK(kira_gm_find_pid(&mgr, 5002) != NULL);

    live_ctx.dead_pid_b = 5002;
    CHECK(kira_gm_prune_dead_pids(&mgr, mock_pid_alive, &live_ctx) == 1);
    CHECK(!kira_gm_is_active(&mgr));
    CHECK(kira_gm_active_count(&mgr) == 0u);
    CHECK(mgr.deactivation_count == 2u);

    return 0;
}

static int test_hybrid_ac_and_battery_plans(void) {
    /* Hybrid desktop/laptop CPU: 16 logical CPUs, 8 P-cores (0..7), 8 E-cores (8..15) */
    kira_gm_cpu_topo_t topo = {
        .total_cores = 16u,
        .p_core_mask = 0x00FFULL,
        .ccd0_mask = 0u,
        .is_hybrid = true,
        .on_battery = false,
        .thermal_throttled = false
    };
    kira_gm_plan_t plan;

    /* Active on AC: performance governor, P-core affinity, RT I/O, GPU HIGH, unredirect+inhibit */
    CHECK(kira_gm_compute_plan(&topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(strcmp(kira_gm_governor_str(plan.cpu_governor), "performance") == 0);
    CHECK(plan.cpu_affinity_mask == 0x00FFULL);
    CHECK(plan.background_affinity_mask == 0xFF00ULL);
    CHECK(plan.affinity_core_count == 8u);
    CHECK(plan.ioprio_class == KIRA_GM_IOPRIO_CLASS_RT);
    CHECK(plan.ioprio_level == 0u);
    CHECK(plan.ioprio_encoded == (uint16_t)(1u << 13));
    CHECK(strcmp(kira_gm_ioprio_str(plan.ioprio_class), "IOPRIO_CLASS_RT") == 0);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_HIGH);
    CHECK(strcmp(kira_gm_gpu_profile_str(plan.gpu_profile), "HIGH") == 0);
    CHECK(plan.compositor_unredirect);
    CHECK(plan.inhibit_idle);
    CHECK(plan.inhibit_screensaver);
    CHECK(plan.inhibit_notifications);
    CHECK(plan.allow_tearing_vrr);
    CHECK((plan.compositor_flags & KIRA_GM_COMP_UNREDIRECT) != 0u);
    CHECK((plan.compositor_flags & KIRA_GM_COMP_INHIBIT_IDLE) != 0u);
    CHECK(plan.renice_value == -10);
    CHECK(plan.split_lock_mitigate_off);
    CHECK(plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_ACTIVE_NS);
    CHECK(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);

    /* Active on Battery: schedutil governor, P-core affinity kept, BE/0 I/O, GPU AUTO */
    topo.on_battery = true;
    CHECK(kira_gm_compute_plan(&topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_SCHEDUTIL);
    CHECK(plan.cpu_affinity_mask == 0x00FFULL);
    CHECK(plan.background_affinity_mask == 0xFF00ULL);
    CHECK(plan.ioprio_class == KIRA_GM_IOPRIO_CLASS_BE);
    CHECK(plan.ioprio_level == 0u);
    CHECK(plan.ioprio_encoded == (uint16_t)(2u << 13));
    CHECK(plan.gpu_profile == KIRA_GM_GPU_AUTO);
    CHECK(plan.compositor_unredirect);
    CHECK(plan.inhibit_idle);
    CHECK(!plan.allow_tearing_vrr);
    CHECK(plan.renice_value == -4);
    CHECK(!plan.split_lock_mitigate_off);
    CHECK(plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_ACTIVE_NS);
    CHECK(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);

    /* Inactive / Restored desktop state */
    topo.on_battery = false;
    CHECK(kira_gm_compute_plan(&topo, false, &plan) == KIRA_GM_OK);
    CHECK(!plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_SCHEDUTIL);
    CHECK(plan.cpu_affinity_mask == 0xFFFFULL);
    CHECK(plan.background_affinity_mask == 0xFFFFULL);
    CHECK(plan.affinity_core_count == 16u);
    CHECK(plan.ioprio_class == KIRA_GM_IOPRIO_CLASS_BE);
    CHECK(plan.ioprio_level == 4u);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_AUTO);
    CHECK(plan.compositor_flags == KIRA_GM_COMP_NONE);
    CHECK(!plan.compositor_unredirect);
    CHECK(!plan.inhibit_idle);
    CHECK(plan.renice_value == 0);
    CHECK(plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_IDLE_NS);
    CHECK(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_IDLE);

    return 0;
}

static int test_dual_ccd_homogeneous_and_sync(void) {
    /* Dual-CCD Ryzen X3D: 32 threads, CCD0 = 0..15 */
    kira_gm_cpu_topo_t ccd_topo = {
        .total_cores = 32u,
        .p_core_mask = 0u,
        .ccd0_mask = 0x0000FFFFULL,
        .is_hybrid = false,
        .on_battery = false,
        .thermal_throttled = false
    };
    kira_gm_plan_t plan;
    CHECK(kira_gm_compute_plan(&ccd_topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.cpu_affinity_mask == 0x0000FFFFULL);
    CHECK(plan.background_affinity_mask == 0xFFFF0000ULL);
    CHECK(plan.affinity_core_count == 16u);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_HIGH);
    CHECK(plan.eevdf_slice_ns == 2000000ULL);
    CHECK(plan.cgroup_weight == 400U);

    /* 64-core homogeneous CPU (edge case: full 64-bit mask without UB shift) */
    kira_gm_cpu_topo_t big_topo = {
        .total_cores = 64u,
        .p_core_mask = 0u,
        .ccd0_mask = 0u,
        .is_hybrid = false,
        .on_battery = false,
        .thermal_throttled = false
    };
    CHECK(kira_gm_compute_plan(&big_topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.cpu_affinity_mask == UINT64_MAX);
    CHECK(plan.affinity_core_count == 64u);

    /* Invalid topology rejected */
    kira_gm_cpu_topo_t bad_topo = { .total_cores = 0u };
    CHECK(kira_gm_compute_plan(&bad_topo, true, &plan) == KIRA_GM_ERR_INVALID);
    bad_topo.total_cores = 65u;
    CHECK(kira_gm_compute_plan(&bad_topo, true, &plan) == KIRA_GM_ERR_INVALID);

    /* Sync manager with topology across register/unregister transitions */
    kira_gm_manager_t mgr;
    CHECK(kira_gm_init(&mgr) == KIRA_GM_OK);
    CHECK(kira_gm_sync_plan(&mgr, &ccd_topo, &plan) == KIRA_GM_OK);
    CHECK(!plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_SCHEDUTIL);
    CHECK(plan.eevdf_slice_ns == 0ULL);
    CHECK(plan.cgroup_weight == 100U);

    CHECK(kira_gm_register_pid(&mgr, 7777, "baldur3", 5000u) == KIRA_GM_OK);
    CHECK(kira_gm_sync_plan(&mgr, &ccd_topo, &plan) == KIRA_GM_OK);
    CHECK(plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(plan.cpu_affinity_mask == 0x0000FFFFULL);
    CHECK(plan.eevdf_slice_ns == 2000000ULL);
    CHECK(plan.cgroup_weight == 400U);

    CHECK(kira_gm_unregister_pid(&mgr, 7777) == KIRA_GM_OK);
    CHECK(kira_gm_sync_plan(&mgr, &ccd_topo, &plan) == KIRA_GM_OK);
    CHECK(!plan.active);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_AUTO);
    CHECK(plan.eevdf_slice_ns == 0ULL);
    CHECK(plan.cgroup_weight == 100U);

    /* Formatting checks */
    char cpulist[64];
    CHECK(kira_gm_format_cpulist(0x00000F0FULL, cpulist, sizeof(cpulist)) == KIRA_GM_OK);
    CHECK(strcmp(cpulist, "0-3,8-11") == 0);

    char summary[256];
    CHECK(kira_gm_compute_plan(&ccd_topo, true, &plan) == KIRA_GM_OK);
    CHECK(kira_gm_format_plan(&plan, summary, sizeof(summary)) == KIRA_GM_OK);
    CHECK(strstr(summary, "state=ACTIVE") != NULL);
    CHECK(strstr(summary, "gov=performance") != NULL);
    CHECK(strstr(summary, "cpus=0-15(16)") != NULL);
    CHECK(strstr(summary, "ioprio=IOPRIO_CLASS_RT/0") != NULL);
    CHECK(strstr(summary, "gpu=HIGH") != NULL);
    CHECK(strstr(summary, "unredirect=yes") != NULL);
    CHECK(strstr(summary, "inhibit_idle=yes") != NULL);
    CHECK(strstr(summary, "slice_ns=2000000") != NULL);
    CHECK(strstr(summary, "cg_weight=400") != NULL);

    return 0;
}

static int test_live_topo_and_self_apply(void) {
    /* Invalid argument checks */
    CHECK(kira_gm_detect_topo(NULL) == KIRA_GM_ERR_INVALID);
    kira_gm_apply_report_t rep;
    CHECK(kira_gm_apply_plan_self(NULL, &rep) == KIRA_GM_ERR_INVALID);

    /* Live Linux topology detection */
    kira_gm_cpu_topo_t topo;
    CHECK(kira_gm_detect_topo(&topo) == KIRA_GM_OK);
    CHECK(topo.total_cores >= 1u);
    CHECK(topo.total_cores <= KIRA_GM_MAX_CORES);
    if (topo.is_hybrid) {
        CHECK(topo.p_core_mask != 0u);
    }
    if (topo.ccd0_mask != 0u) {
        uint64_t full = (topo.total_cores >= KIRA_GM_MAX_CORES)
                            ? UINT64_MAX
                            : ((1ULL << topo.total_cores) - 1ULL);
        CHECK((topo.ccd0_mask & ~full) == 0u);
        CHECK(topo.ccd0_mask != full);
    }

    /* Compute active plan from live topology and self-apply */
    kira_gm_plan_t plan;
    CHECK(kira_gm_compute_plan(&topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.eevdf_slice_ns == 2000000ULL);
    CHECK(plan.cgroup_weight == 400U);
    CHECK(kira_gm_apply_plan_self(&plan, &rep) == KIRA_GM_OK);
    CHECK(rep.timerslack_applied);
    CHECK(rep.affinity_applied);
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) == 1L);

    /* Non-fatal EPERM/EACCES handling on privileged nice (-10) and RT ioprio */
    if (!rep.nice_applied || !rep.ioprio_applied) {
        CHECK(rep.last_errno == EPERM || rep.last_errno == EACCES);
    }

    /* Restore desktop/idle plan: PR_SET_TIMERSLACK(0UL) resets to kernel default */
    kira_gm_plan_t idle_plan;
    CHECK(kira_gm_compute_plan(&topo, false, &idle_plan) == KIRA_GM_OK);
    CHECK(idle_plan.eevdf_slice_ns == 0ULL);
    CHECK(idle_plan.cgroup_weight == 100U);
    CHECK(kira_gm_apply_plan_self(&idle_plan, &rep) == KIRA_GM_OK);
    CHECK(rep.timerslack_applied);
    CHECK(rep.affinity_applied);
    CHECK(rep.nice_applied);
    CHECK(!rep.eevdf_slice_applied);
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) > 1L);
    CHECK(kira_gm_apply_plan_self(&idle_plan, NULL) == KIRA_GM_OK);

    /* Verify manager deactivation also resets timerslack to kernel default */
    kira_gm_manager_t mgr;
    CHECK(kira_gm_init(&mgr) == KIRA_GM_OK);
    CHECK(kira_gm_register_pid(&mgr, 9001, "test_game", 100u) == KIRA_GM_OK);
    CHECK(prctl(PR_SET_TIMERSLACK, 1UL, 0UL, 0UL, 0UL) == 0);
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) == 1L);
    CHECK(kira_gm_unregister_pid(&mgr, 9001) == KIRA_GM_OK);
    CHECK(!kira_gm_is_active(&mgr));
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) > 1L);

    return 0;
}

static int test_thermal_guard_and_ai_gpu_yield(void) {
    CHECK(KIRA_GAMEMODE_THERMAL_CUTOFF_MC == 92000);

    /* NULL safety */
    CHECK(kira_gamemode_apply_thermal_guard(NULL, 95000) == KIRA_GM_ERR_INVALID);
    CHECK(!kira_gamemode_should_yield_ai_gpu(NULL));

    kira_gamemode_t ctx;
    CHECK(kira_gm_init(&ctx) == KIRA_GM_OK);
    CHECK(!kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(!ctx.thermal_guard_tripped);
    CHECK(ctx.thermal_trip_count == 0u);

    kira_gm_cpu_topo_t topo = {
        .total_cores = 16u,
        .p_core_mask = 0x00FFULL,
        .ccd0_mask = 0u,
        .is_hybrid = true,
        .on_battery = false,
        .thermal_throttled = false
    };
    kira_gm_plan_t plan;

    /* Engage GameMode -> AI must yield Vulkan GPU compute */
    CHECK(kira_gm_register_pid(&ctx, 8100, "witcher4", 1000u) == KIRA_GM_OK);
    CHECK(kira_gm_sync_plan(&ctx, &topo, &plan) == KIRA_GM_OK);
    CHECK(kira_gm_is_active(&ctx));
    CHECK(kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(ctx.current_plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(ctx.current_plan.gpu_profile == KIRA_GM_GPU_HIGH);
    CHECK(ctx.current_plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_ACTIVE_NS);
    CHECK(ctx.current_plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);

    /* Just below cutoff (91.999 C): boost remains engaged */
    CHECK(prctl(PR_SET_TIMERSLACK, 1UL, 0UL, 0UL, 0UL) == 0);
    CHECK(kira_gamemode_apply_thermal_guard(&ctx, 91999) == KIRA_GM_OK);
    CHECK(!ctx.thermal_guard_tripped);
    CHECK(ctx.thermal_trip_count == 0u);
    CHECK(ctx.last_temp_mc == 91999);
    CHECK(kira_gm_is_active(&ctx));
    CHECK(kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(ctx.current_plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(ctx.current_plan.gpu_profile == KIRA_GM_GPU_HIGH);
    CHECK(ctx.current_plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_ACTIVE_NS);
    CHECK(ctx.current_plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);

    /* At exact cutoff (92.0 C = 92000 mC): automatically disengage performance boost */
    CHECK(kira_gamemode_apply_thermal_guard(&ctx, KIRA_GAMEMODE_THERMAL_CUTOFF_MC) == KIRA_GM_OK);
    CHECK(ctx.thermal_guard_tripped);
    CHECK(ctx.thermal_trip_count == 1u);
    CHECK(ctx.last_temp_mc == 92000);
    CHECK(!kira_gm_is_active(&ctx));
    CHECK(!kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(ctx.active_count == 1u);
    CHECK(!ctx.current_plan.active);
    CHECK(ctx.current_plan.cpu_governor == KIRA_GM_GOV_SCHEDUTIL);
    CHECK(ctx.current_plan.gpu_profile == KIRA_GM_GPU_AUTO);
    CHECK(ctx.current_plan.ioprio_class == KIRA_GM_IOPRIO_CLASS_BE);
    CHECK(ctx.current_plan.ioprio_level == 4u);
    CHECK(ctx.current_plan.renice_value == 0);
    CHECK(!ctx.current_plan.split_lock_mitigate_off);
    CHECK(!ctx.current_plan.compositor_unredirect);
    CHECK(ctx.current_plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_IDLE_NS);
    CHECK(ctx.current_plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_IDLE);
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) > 1L);

    /* Above cutoff (96.5 C): stays disengaged, trip counter stays 1, new PID cannot re-engage */
    CHECK(kira_gamemode_apply_thermal_guard(&ctx, 96500) == KIRA_GM_OK);
    CHECK(ctx.thermal_guard_tripped);
    CHECK(ctx.thermal_trip_count == 1u);
    CHECK(kira_gm_register_pid(&ctx, 8101, "helper_game", 2000u) == KIRA_GM_OK);
    CHECK(!kira_gm_is_active(&ctx));
    CHECK(!kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(kira_gm_sync_plan(&ctx, &topo, &plan) == KIRA_GM_OK);
    CHECK(!plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_SCHEDUTIL);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_AUTO);
    CHECK(plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_IDLE_NS);
    CHECK(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_IDLE);

    /* Cooldown below cutoff (85.0 C): guard clears and GameMode re-engages */
    CHECK(kira_gamemode_apply_thermal_guard(&ctx, 85000) == KIRA_GM_OK);
    CHECK(!ctx.thermal_guard_tripped);
    CHECK(kira_gm_is_active(&ctx));
    CHECK(kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(kira_gm_sync_plan(&ctx, &topo, &plan) == KIRA_GM_OK);
    CHECK(plan.active);
    CHECK(plan.cpu_governor == KIRA_GM_GOV_PERFORMANCE);
    CHECK(plan.gpu_profile == KIRA_GM_GPU_HIGH);
    CHECK(plan.eevdf_slice_ns == KIRA_GM_EEVDF_SLICE_ACTIVE_NS);
    CHECK(plan.cgroup_weight == KIRA_GM_CGROUP_WEIGHT_ACTIVE);

    /* Unregister all games -> AI GPU yield returns false */
    CHECK(kira_gm_unregister_pid(&ctx, 8100) == KIRA_GM_OK);
    CHECK(kira_gamemode_should_yield_ai_gpu(&ctx));
    CHECK(kira_gm_unregister_pid(&ctx, 8101) == KIRA_GM_OK);
    CHECK(!kira_gm_is_active(&ctx));
    CHECK(!kira_gamemode_should_yield_ai_gpu(&ctx));

    return 0;
}

static int test_eevdf_slice_and_cgroup_weight(void) {
    /* Verify RFC-W23-T3 Y1 default constants */
    CHECK(KIRA_GM_EEVDF_SLICE_ACTIVE_NS == 2000000ULL);
    CHECK(KIRA_GM_EEVDF_SLICE_IDLE_NS == 0ULL);
    CHECK(KIRA_GM_CGROUP_WEIGHT_ACTIVE == 400U);
    CHECK(KIRA_GM_CGROUP_WEIGHT_IDLE == 100U);

    kira_gm_cpu_topo_t topo;
    CHECK(kira_gm_detect_topo(&topo) == KIRA_GM_OK);

    /* Active plan under thermal throttling still requests 2ms EEVDF slice & weight 400 */
    kira_gm_cpu_topo_t throttled_topo = topo;
    throttled_topo.thermal_throttled = true;
    kira_gm_plan_t plan;
    CHECK(kira_gm_compute_plan(&throttled_topo, true, &plan) == KIRA_GM_OK);
    CHECK(plan.eevdf_slice_ns == 2000000ULL);
    CHECK(plan.cgroup_weight == 400U);

    /* Idle plan format reports slice_ns=0 and cg_weight=100 */
    kira_gm_plan_t idle_plan;
    CHECK(kira_gm_compute_plan(&topo, false, &idle_plan) == KIRA_GM_OK);
    CHECK(idle_plan.eevdf_slice_ns == 0ULL);
    CHECK(idle_plan.cgroup_weight == 100U);
    char summary[256];
    CHECK(kira_gm_format_plan(&idle_plan, summary, sizeof(summary)) == KIRA_GM_OK);
    CHECK(strstr(summary, "state=IDLE") != NULL);
    CHECK(strstr(summary, "slice_ns=0") != NULL);
    CHECK(strstr(summary, "cg_weight=100") != NULL);

    /* Unprivileged-safe EEVDF self-apply with renice_value = 0 and 2ms slice:
     * Either SYS_sched_setattr succeeds directly (eevdf_slice_applied=true,
     * nice_applied=true), or it gracefully falls back to setpriority(0)
     * (nice_applied=true) without failing. */
    kira_gm_plan_t unpriv_eevdf_plan = idle_plan;
    unpriv_eevdf_plan.active = true;
    unpriv_eevdf_plan.renice_value = 0;
    unpriv_eevdf_plan.eevdf_slice_ns = KIRA_GM_EEVDF_SLICE_ACTIVE_NS;
    unpriv_eevdf_plan.cgroup_weight = KIRA_GM_CGROUP_WEIGHT_ACTIVE;
    kira_gm_apply_report_t rep;
    CHECK(kira_gm_apply_plan_self(&unpriv_eevdf_plan, &rep) == KIRA_GM_OK);
    CHECK(rep.nice_applied);
    CHECK(rep.timerslack_applied);

    /* Invalid/huge sched_runtime triggers kernel EINVAL on SYS_sched_setattr
     * and must gracefully fall back to setpriority(PRIO_PROCESS, 0, 0). */
    kira_gm_plan_t fallback_plan = idle_plan;
    fallback_plan.renice_value = 0;
    fallback_plan.eevdf_slice_ns = UINT64_MAX;
    CHECK(kira_gm_apply_plan_self(&fallback_plan, &rep) == KIRA_GM_OK);
    CHECK(!rep.eevdf_slice_applied);
    CHECK(rep.nice_applied);

    /* Restore default idle state cleanly */
    CHECK(kira_gm_apply_plan_self(&idle_plan, &rep) == KIRA_GM_OK);
    CHECK(!rep.eevdf_slice_applied);
    CHECK(rep.nice_applied);
    CHECK(prctl(PR_GET_TIMERSLACK, 0UL, 0UL, 0UL, 0UL) > 1L);

    return 0;
}

static int test_shader_cache_and_mesa_env_policy(void) {
    /* Valid paths and boundary cache sizes */
    CHECK(KIRA_GM_SHADER_CACHE_MIN_GB == 1u);
    CHECK(KIRA_GM_SHADER_CACHE_MAX_GB == 64u);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/kira/shaders", 1u) == KIRA_GM_OK);
    CHECK(kira_gamemode_validate_shader_cache("/home/kira/.cache/mesa_shader_cache", 16u) == KIRA_GM_OK);
    CHECK(kira_gamemode_validate_shader_cache("/mnt/games/shader_cache", 64u) == KIRA_GM_OK);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/tmp_custom/shaders", 8u) == KIRA_GM_OK);

    /* Invalid NULL, empty, root-only, and relative paths */
    CHECK(kira_gamemode_validate_shader_cache(NULL, 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("var/cache/shaders", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("./shaders", 8u) == KIRA_GM_ERR_INVALID);

    /* Invalid path traversal ('..') */
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/../etc/shaders", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/..", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/..", 8u) == KIRA_GM_ERR_INVALID);

    /* Invalid '/tmp' paths (direct, nested, double-slash, /var/tmp) */
    CHECK(kira_gamemode_validate_shader_cache("/tmp", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/tmp/", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/tmp/mesa_cache", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("//tmp/mesa_cache", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/tmp", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/tmp/shaders", 8u) == KIRA_GM_ERR_INVALID);

    /* Invalid control characters / newline env injection */
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/mesa\nLD_PRELOAD=/evil.so", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/mesa\rfoo", 8u) == KIRA_GM_ERR_INVALID);

    /* Shell metacharacters and backslashes on non-/tmp paths */
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm;rm", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm|cat", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm&id", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm$HOME", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm`id`", 8u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/gm\\evil", 8u) == KIRA_GM_ERR_INVALID);

    /* Invalid max_gb bounds */
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/kira/shaders", 0u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/kira/shaders", 65u) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_validate_shader_cache("/var/cache/kira/shaders", UINT32_MAX) == KIRA_GM_ERR_INVALID);

    /* Format Mesa shader cache env: valid cases */
    char out[256];
    CHECK(kira_gamemode_format_mesa_cache_env("/var/cache/kira/shaders", 16u, out, sizeof(out)) == KIRA_GM_OK);
    CHECK(strcmp(out, "MESA_SHADER_CACHE_DIR=/var/cache/kira/shaders\nMESA_SHADER_CACHE_MAX_SIZE=16G") == 0);

    CHECK(kira_gamemode_format_mesa_cache_env("/mnt/nvme/shaders", 1u, out, sizeof(out)) == KIRA_GM_OK);
    CHECK(strcmp(out, "MESA_SHADER_CACHE_DIR=/mnt/nvme/shaders\nMESA_SHADER_CACHE_MAX_SIZE=1G") == 0);

    CHECK(kira_gamemode_format_mesa_cache_env("/mnt/nvme/shaders", 64u, out, sizeof(out)) == KIRA_GM_OK);
    CHECK(strcmp(out, "MESA_SHADER_CACHE_DIR=/mnt/nvme/shaders\nMESA_SHADER_CACHE_MAX_SIZE=64G") == 0);

    /* Exact-fit buffer capacity check */
    const char *expected = "MESA_SHADER_CACHE_DIR=/opt/sc\nMESA_SHADER_CACHE_MAX_SIZE=8G";
    size_t exact_cap = strlen(expected) + 1u;
    char exact_buf[128];
    CHECK(kira_gamemode_format_mesa_cache_env("/opt/sc", 8u, exact_buf, exact_cap) == KIRA_GM_OK);
    CHECK(strcmp(exact_buf, expected) == 0);

    /* Off-by-one truncation must fail cleanly and clear output buffer */
    CHECK(kira_gamemode_format_mesa_cache_env("/opt/sc", 8u, exact_buf, exact_cap - 1u) == KIRA_GM_ERR_TRUNCATED);
    CHECK(exact_buf[0] == '\0');

    /* Invalid output buffer or invalid policy parameters */
    CHECK(kira_gamemode_format_mesa_cache_env("/opt/sc", 8u, NULL, sizeof(out)) == KIRA_GM_ERR_INVALID);
    CHECK(kira_gamemode_format_mesa_cache_env("/opt/sc", 8u, out, 0u) == KIRA_GM_ERR_INVALID);
    strcpy(out, "sentinel");
    CHECK(kira_gamemode_format_mesa_cache_env("/tmp/mesa", 8u, out, sizeof(out)) == KIRA_GM_ERR_INVALID);
    CHECK(out[0] == '\0');
    strcpy(out, "sentinel");
    CHECK(kira_gamemode_format_mesa_cache_env("/var/cache/../mesa", 8u, out, sizeof(out)) == KIRA_GM_ERR_INVALID);
    CHECK(out[0] == '\0');
    strcpy(out, "sentinel");
    CHECK(kira_gamemode_format_mesa_cache_env("/var/cache/mesa", 0u, out, sizeof(out)) == KIRA_GM_ERR_INVALID);
    CHECK(out[0] == '\0');
    strcpy(out, "sentinel");
    CHECK(kira_gamemode_format_mesa_cache_env("/var/cache/mesa", 65u, out, sizeof(out)) == KIRA_GM_ERR_INVALID);
    CHECK(out[0] == '\0');

    return 0;
}

static int test_adpf_closed_loop_and_uclamp(void) {
    /* NULL safety */
    kira_gm_adpf_init(NULL, 16666667ULL);
    CHECK(kira_gm_adpf_report_frame(NULL, 10000000ULL, false) == KIRA_GM_ERR_INVALID);

    /* Init defaults */
    kira_gm_adpf_t adpf;
    const uint64_t target_ns = 10000000ULL; /* 10ms = 100 FPS budget */
    kira_gm_adpf_init(&adpf, target_ns);
    CHECK(adpf.target_ns == target_ns);
    CHECK(adpf.uclamp_min == 0u);
    CHECK(adpf.uclamp_max == 1024u);
    CHECK(!adpf.thermal_throttled);
    CHECK(adpf.frames_reported == 0u);

    /* Deadband [55%, 85%] holds uclamp_min steady */
    CHECK(kira_gm_adpf_report_frame(&adpf, 8500000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 0u);
    CHECK(adpf.uclamp_max == 1024u);
    CHECK(adpf.frames_reported == 1u);

    CHECK(kira_gm_adpf_report_frame(&adpf, 5500000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 0u);
    CHECK(adpf.frames_reported == 2u);

    /* >85% budget ramp: +64 per frame up to cap 768 (12 steps = 768) */
    for (uint32_t step = 1u; step <= 12u; ++step) {
        CHECK(kira_gm_adpf_report_frame(&adpf, 8600000ULL, false) == KIRA_GM_OK);
        CHECK(adpf.uclamp_min == step * 64u);
        CHECK(adpf.uclamp_max == 1024u);
        CHECK(!adpf.thermal_throttled);
    }
    CHECK(adpf.uclamp_min == 768u);

    /* Further >85% frames stay capped at 768 */
    CHECK(kira_gm_adpf_report_frame(&adpf, 15000000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 768u);
    CHECK(adpf.uclamp_max == 1024u);

    /* Deadband at 768 holds steady */
    CHECK(kira_gm_adpf_report_frame(&adpf, 7000000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 768u);

    /* <55% budget decay: -32 per frame down to floor 0 (24 steps from 768) */
    for (uint32_t step = 1u; step <= 24u; ++step) {
        CHECK(kira_gm_adpf_report_frame(&adpf, 5400000ULL, false) == KIRA_GM_OK);
        CHECK(adpf.uclamp_min == 768u - step * 32u);
        CHECK(adpf.uclamp_max == 1024u);
    }
    CHECK(adpf.uclamp_min == 0u);

    /* Further <55% frames stay floored at 0 (no underflow) */
    CHECK(kira_gm_adpf_report_frame(&adpf, 1000000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 0u);

    /* Ramp up partially, then trigger thermal throttle: clamps min=0, max=512 */
    CHECK(kira_gm_adpf_report_frame(&adpf, 9000000ULL, false) == KIRA_GM_OK);
    CHECK(kira_gm_adpf_report_frame(&adpf, 9000000ULL, false) == KIRA_GM_OK);
    CHECK(adpf.uclamp_min == 128u);
    CHECK(adpf.uclamp_max == 1024u);

    CHECK(kira_gm_adpf_report_frame(&adpf, 9500000ULL, true) == KIRA_GM_OK);
    CHECK(adpf.thermal_throttled);
    CHECK(adpf.uclamp_min == 0u);
    CHECK(adpf.uclamp_max == 512u);

    /* Thermal clears: uclamp_max resets to 1024 and normal ramp resumes */
    uint64_t prev_frames = adpf.frames_reported;
    CHECK(kira_gm_adpf_report_frame(&adpf, 9500000ULL, false) == KIRA_GM_OK);
    CHECK(!adpf.thermal_throttled);
    CHECK(adpf.uclamp_max == 1024u);
    CHECK(adpf.uclamp_min == 64u);
    CHECK(adpf.frames_reported == prev_frames + 1u);

    /* kira_gm_apply_uclamp argument validation */
    CHECK(kira_gm_apply_uclamp(-1, 0u, 1024u) == -EINVAL);
    CHECK(kira_gm_apply_uclamp(0, 513u, 512u) == -EINVAL);
    CHECK(kira_gm_apply_uclamp(0, 0u, 1025u) == -EINVAL);
    CHECK(kira_gm_apply_uclamp(0, 1025u, 1025u) == -EINVAL);

    /* Valid call on self (pid=0): succeeds (0) or degrades gracefully (1) */
    int rc_self = kira_gm_apply_uclamp(0, adpf.uclamp_min, adpf.uclamp_max);
    CHECK(rc_self == 0 || rc_self == 1);

    /* Restore default full range (0..1024) on self */
    int rc_restore = kira_gm_apply_uclamp(0, 0u, 1024u);
    CHECK(rc_restore == 0 || rc_restore == 1);

    return 0;
}

int main(void) {
    if (test_session_lifecycle_and_capacity() != 0) {
        return 1;
    }
    if (test_hybrid_ac_and_battery_plans() != 0) {
        return 1;
    }
    if (test_dual_ccd_homogeneous_and_sync() != 0) {
        return 1;
    }
    if (test_live_topo_and_self_apply() != 0) {
        return 1;
    }
    if (test_thermal_guard_and_ai_gpu_yield() != 0) {
        return 1;
    }
    if (test_eevdf_slice_and_cgroup_weight() != 0) {
        return 1;
    }
    if (test_shader_cache_and_mesa_env_policy() != 0) {
        return 1;
    }
    if (test_adpf_closed_loop_and_uclamp() != 0) {
        return 1;
    }

    printf("PASS: test_gamemode (%d assertions passed)\n", g_checks);
    return 0;
}
