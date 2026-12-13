/*
 * KiraOS v1.8.0 Parallel Boot-Wave Service Dependency DAG Planner Test Suite
 */

#include "kira_dag.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static int approx_eq(double a, double b, double tol) {
    double d = a - b;
    if (d < 0.0) {
        d = -d;
    }
    return d <= tol;
}

/* 1. Empty graph and single-service graph */
static void test_empty_and_single(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_cycle_t cyc;

    kira_dag_init(&dag);
    check_cond("Empty DAG detect_cycle returns OK",
               kira_dag_detect_cycle(&dag, &cyc) == KIRA_DAG_OK && !cyc.has_cycle);
    check_cond("Empty DAG plan returns OK with 0 waves",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               plan.wave_count == 0U &&
               plan.critical_path_ms == 0U &&
               approx_eq(plan.speedup_factor, 1.0, 1e-6));

    uint16_t idx = 99U;
    check_cond("Add single service init-fs",
               kira_dag_add_service(&dag, "init-fs", 45U, KIRA_DAG_FLAG_CRITICAL, &idx) == KIRA_DAG_OK &&
               idx == 0U);
    check_cond("Plan single service",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               plan.wave_count == 1U &&
               plan.waves[0].count == 1U &&
               plan.critical_path_ms == 45U &&
               plan.wave_barrier_boot_ms == 45U &&
               plan.sequential_boot_ms == 45U &&
               plan.critical_path_len == 1U &&
               plan.critical_path[0] == 0U &&
               plan.timings[0].is_critical &&
               plan.timings[0].slack_ms == 0U);
}

/* 2. Input validation, duplicates, self-dependency, and capacity limits */
static void test_validation_and_errors(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    check_cond("Reject NULL dag in add_service",
               kira_dag_add_service(NULL, "a", 10U, 0U, NULL) == KIRA_DAG_ERR_ARGS);
    check_cond("Reject empty service name",
               kira_dag_add_service(&dag, "", 10U, 0U, NULL) == KIRA_DAG_ERR_ARGS);

    char long_name[KIRA_DAG_NAME_MAX + 8U];
    memset(long_name, 'x', sizeof(long_name) - 1U);
    long_name[sizeof(long_name) - 1U] = '\0';
    check_cond("Reject overlong service name",
               kira_dag_add_service(&dag, long_name, 10U, 0U, NULL) == KIRA_DAG_ERR_ARGS);

    check_cond("Add svc-a", kira_dag_add_service(&dag, "svc-a", 10U, 0U, NULL) == KIRA_DAG_OK);
    check_cond("Reject duplicate svc-a",
               kira_dag_add_service(&dag, "svc-a", 20U, 0U, NULL) == KIRA_DAG_ERR_DUP_SERVICE);
    check_cond("Add svc-b", kira_dag_add_service(&dag, "svc-b", 20U, 0U, NULL) == KIRA_DAG_OK);

    check_cond("Reject self-dependency",
               kira_dag_add_dependency(&dag, "svc-a", "svc-a") == KIRA_DAG_ERR_SELF_DEP);
    check_cond("Reject unknown dependency target",
               kira_dag_add_dependency(&dag, "svc-a", "missing") == KIRA_DAG_ERR_NOT_FOUND);
    check_cond("Add valid edge svc-b -> svc-a",
               kira_dag_add_dependency(&dag, "svc-b", "svc-a") == KIRA_DAG_OK);
    check_cond("Reject duplicate edge svc-b -> svc-a",
               kira_dag_add_dependency(&dag, "svc-b", "svc-a") == KIRA_DAG_ERR_DUP_EDGE);

    check_cond("Reject NULL plan pointer",
               kira_dag_plan(&dag, NULL) == KIRA_DAG_ERR_ARGS);
    check_cond("Reject 0 workers in simulate_workers",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               kira_dag_simulate_workers(&dag, &plan, 0U, &(uint32_t){0U}) == KIRA_DAG_ERR_ARGS);
    check_cond("strerror returns non-empty strings",
               strcmp(kira_dag_strerror(KIRA_DAG_OK), "ok") == 0 &&
               strcmp(kira_dag_strerror(KIRA_DAG_ERR_CYCLE), "dependency cycle detected") == 0);
}

/* 3. Diamond DAG: parallel waves, CPM slack, and critical-path selection */
static void test_diamond_dag(void) {
    /*
     *       udev (50ms)
     *      /           \
     *  net (120ms)    audio (40ms)
     *      \           /
     *      compositor (80ms)
     *
     * Wave 0: udev (50ms)
     * Wave 1: net (120ms), audio (40ms) -> wave duration 120ms
     * Wave 2: compositor (80ms)
     * Critical path: udev -> net -> compositor = 250ms
     * audio slack: LS = 130, ES = 50 -> slack = 80ms
     * Sequential: 50 + 120 + 40 + 80 = 290ms
     */
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    uint16_t udev = 0U, net = 0U, audio = 0U, comp = 0U;
    check_cond("Add diamond services",
               kira_dag_add_service(&dag, "udev", 50U, KIRA_DAG_FLAG_CRITICAL, &udev) == KIRA_DAG_OK &&
               kira_dag_add_service(&dag, "net", 120U, KIRA_DAG_FLAG_DAEMON, &net) == KIRA_DAG_OK &&
               kira_dag_add_service(&dag, "audio", 40U, KIRA_DAG_FLAG_DAEMON, &audio) == KIRA_DAG_OK &&
               kira_dag_add_service(&dag, "compositor", 80U, KIRA_DAG_FLAG_CRITICAL, &comp) == KIRA_DAG_OK);

    check_cond("Add diamond edges",
               kira_dag_add_dependency(&dag, "net", "udev") == KIRA_DAG_OK &&
               kira_dag_add_dependency(&dag, "audio", "udev") == KIRA_DAG_OK &&
               kira_dag_add_dependency(&dag, "compositor", "net") == KIRA_DAG_OK &&
               kira_dag_add_dependency(&dag, "compositor", "audio") == KIRA_DAG_OK);

    check_cond("Diamond plan succeeds", kira_dag_plan(&dag, &plan) == KIRA_DAG_OK);
    check_cond("Diamond has 3 waves and max_parallelism 2",
               plan.wave_count == 3U && plan.max_parallelism == 2U);
    check_cond("Wave 1 orders slowest first (net before audio)",
               plan.waves[1].count == 2U &&
               plan.waves[1].service_indices[0] == net &&
               plan.waves[1].service_indices[1] == audio &&
               plan.waves[1].wave_duration_ms == 120U);
    check_cond("Diamond critical_path_ms == 250 and sequential == 290",
               plan.critical_path_ms == 250U &&
               plan.wave_barrier_boot_ms == 250U &&
               plan.sequential_boot_ms == 290U);
    check_cond("Diamond critical path is udev -> net -> compositor",
               plan.critical_path_len == 3U &&
               plan.critical_path[0] == udev &&
               plan.critical_path[1] == net &&
               plan.critical_path[2] == comp);
    check_cond("Audio has 80ms slack and is non-critical",
               !plan.timings[audio].is_critical &&
               plan.timings[audio].earliest_start_ms == 50U &&
               plan.timings[audio].earliest_finish_ms == 90U &&
               plan.timings[audio].latest_start_ms == 130U &&
               plan.timings[audio].latest_finish_ms == 170U &&
               plan.timings[audio].slack_ms == 80U);
}

/* 4. Difference between event-driven critical path and wave-barrier boot time */
static void test_critical_path_vs_wave_barrier(void) {
    /*
     * Wave 0: slow-root (200ms), fast-root (10ms)
     * Wave 1: child (50ms) depends_on fast-root ONLY
     *
     * Event-driven critical path: max(200, 10 + 50) = 200ms (just slow-root)
     * Wave-barrier boot time: Wave 0 (200ms) + Wave 1 (50ms) = 250ms
     * Sequential boot time: 260ms
     */
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    uint16_t slow = 0U, fast = 0U, child = 0U;
    check_cond("Add asymmetric services",
               kira_dag_add_service(&dag, "slow-root", 200U, 0U, &slow) == KIRA_DAG_OK &&
               kira_dag_add_service(&dag, "fast-root", 10U, 0U, &fast) == KIRA_DAG_OK &&
               kira_dag_add_service(&dag, "child", 50U, 0U, &child) == KIRA_DAG_OK &&
               kira_dag_add_dependency(&dag, "child", "fast-root") == KIRA_DAG_OK);

    check_cond("Asymmetric plan succeeds", kira_dag_plan(&dag, &plan) == KIRA_DAG_OK);
    check_cond("Critical path (200ms) < wave barrier (250ms) < sequential (260ms)",
               plan.critical_path_ms == 200U &&
               plan.wave_barrier_boot_ms == 250U &&
               plan.sequential_boot_ms == 260U);
    check_cond("Critical path is solely slow-root",
               plan.critical_path_len == 1U &&
               plan.critical_path[0] == slow &&
               plan.timings[slow].is_critical &&
               !plan.timings[fast].is_critical &&
               plan.timings[child].slack_ms == 140U);

    uint32_t sim1 = 0U, sim2 = 0U;
    check_cond("Simulate 1 worker == 260ms, 2 workers == 200ms",
               kira_dag_simulate_workers(&dag, &plan, 1U, &sim1) == KIRA_DAG_OK &&
               sim1 == 260U &&
               kira_dag_simulate_workers(&dag, &plan, 2U, &sim2) == KIRA_DAG_OK &&
               sim2 == 200U);
}

/* 5. Cycle detection: 2-node, 3-node, and cycle attached to acyclic prefix */
static void test_cycle_detection(void) {
    /* 5a. 2-node cycle A <-> B */
    {
        kira_dag_t dag;
        kira_dag_plan_t plan;
        kira_dag_cycle_t cyc;
        kira_dag_init(&dag);
        (void)kira_dag_add_service(&dag, "svc-a", 10U, 0U, NULL);
        (void)kira_dag_add_service(&dag, "svc-b", 20U, 0U, NULL);
        (void)kira_dag_add_dependency(&dag, "svc-a", "svc-b");
        (void)kira_dag_add_dependency(&dag, "svc-b", "svc-a");

        check_cond("2-node cycle detected by detect_cycle",
                   kira_dag_detect_cycle(&dag, &cyc) == KIRA_DAG_ERR_CYCLE &&
                   cyc.has_cycle && cyc.length == 2U);
        check_cond("2-node cycle rejected by plan with cycle metadata",
                   kira_dag_plan(&dag, &plan) == KIRA_DAG_ERR_CYCLE &&
                   plan.cycle.has_cycle && plan.cycle.length == 2U);
    }

    /* 5b. 3-node cycle with acyclic root prefix: root <- A <- B <- C <- A */
    {
        kira_dag_t dag;
        kira_dag_plan_t plan;
        kira_dag_init(&dag);
        uint16_t root = 0U, a = 0U, b = 0U, c = 0U;
        (void)kira_dag_add_service(&dag, "root", 5U, 0U, &root);
        (void)kira_dag_add_service(&dag, "A", 10U, 0U, &a);
        (void)kira_dag_add_service(&dag, "B", 15U, 0U, &b);
        (void)kira_dag_add_service(&dag, "C", 20U, 0U, &c);
        (void)kira_dag_add_dependency_by_index(&dag, a, root);
        (void)kira_dag_add_dependency_by_index(&dag, a, b);
        (void)kira_dag_add_dependency_by_index(&dag, b, c);
        (void)kira_dag_add_dependency_by_index(&dag, c, a);

        check_cond("3-node cycle with acyclic root rejected",
                   kira_dag_plan(&dag, &plan) == KIRA_DAG_ERR_CYCLE &&
                   plan.cycle.has_cycle &&
                   plan.cycle.length == 3U);

        /* Verify every consecutive pair in cycle has a valid depends_on edge */
        bool valid_cycle_edges = true;
        for (uint16_t i = 0U; i < plan.cycle.length; i++) {
            uint16_t from = plan.cycle.node_indices[i];
            uint16_t to   = plan.cycle.node_indices[(i + 1U) % plan.cycle.length];
            bool found_edge = false;
            for (uint16_t k = 0U; k < dag.services[from].dep_count; k++) {
                if (dag.services[from].dep_indices[k] == to) {
                    found_edge = true;
                    break;
                }
            }
            if (!found_edge || from == root) {
                valid_cycle_edges = false;
            }
        }
        check_cond("Extracted 3-node cycle contains exact cycle edges (excluding root)",
                   valid_cycle_edges);
    }
}

/* 6. Realistic KiraOS v1.8.0 PID 1 boot graph (12 services, 4 waves) */
static void test_kiraos_realistic_boot(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    /* Wave 0: early kernel/fs mounts */
    (void)kira_dag_add_service(&dag, "tmpfs",      15U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_ONESHOT, NULL);
    (void)kira_dag_add_service(&dag, "udev",       60U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_DAEMON,  NULL);
    (void)kira_dag_add_service(&dag, "cgroups",    25U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_ONESHOT, NULL);
    (void)kira_dag_add_service(&dag, "rtc-sync",   10U, KIRA_DAG_FLAG_ONESHOT,                          NULL);

    /* Wave 1: core OS infrastructure */
    (void)kira_dag_add_service(&dag, "fstab",      40U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_ONESHOT, NULL);
    (void)kira_dag_add_service(&dag, "zram",       30U, KIRA_DAG_FLAG_ONESHOT,                          NULL);
    (void)kira_dag_add_service(&dag, "kira-bus",   35U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_DAEMON,  NULL);

    /* Wave 2: networking, audio, display */
    (void)kira_dag_add_service(&dag, "network",    90U, KIRA_DAG_FLAG_DAEMON,                           NULL);
    (void)kira_dag_add_service(&dag, "audio",      50U, KIRA_DAG_FLAG_DAEMON,                           NULL);
    (void)kira_dag_add_service(&dag, "compositor", 110U, KIRA_DAG_FLAG_CRITICAL | KIRA_DAG_FLAG_DAEMON, NULL);

    /* Wave 3: high-level daemons */
    (void)kira_dag_add_service(&dag, "dns-sink",   20U, KIRA_DAG_FLAG_DAEMON,                           NULL);
    (void)kira_dag_add_service(&dag, "kira-ai",    140U, KIRA_DAG_FLAG_DAEMON,                          NULL);

    /* Dependencies */
    (void)kira_dag_add_dependency(&dag, "fstab",      "udev");
    (void)kira_dag_add_dependency(&dag, "fstab",      "tmpfs");
    (void)kira_dag_add_dependency(&dag, "zram",       "cgroups");
    (void)kira_dag_add_dependency(&dag, "kira-bus",   "tmpfs");
    (void)kira_dag_add_dependency(&dag, "kira-bus",   "cgroups");

    (void)kira_dag_add_dependency(&dag, "network",    "udev");
    (void)kira_dag_add_dependency(&dag, "network",    "kira-bus");
    (void)kira_dag_add_dependency(&dag, "audio",      "udev");
    (void)kira_dag_add_dependency(&dag, "audio",      "kira-bus");
    (void)kira_dag_add_dependency(&dag, "compositor", "fstab");
    (void)kira_dag_add_dependency(&dag, "compositor", "kira-bus");

    (void)kira_dag_add_dependency(&dag, "dns-sink",   "network");
    (void)kira_dag_add_dependency(&dag, "kira-ai",    "fstab");
    (void)kira_dag_add_dependency(&dag, "kira-ai",    "zram");
    (void)kira_dag_add_dependency(&dag, "kira-ai",    "network");

    check_cond("KiraOS 12-service boot plan succeeds",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK);

    /*
     * Verify exact timing:
     * Critical paths (tied at 290ms):
     *   udev(60) -> network(90, ES=60, EF=150) -> kira-ai(140, ES=150, EF=290)
     *   cgroups(25) -> kira-bus(35, EF=60) -> network(90, EF=150) -> kira-ai(140, EF=290)
     * Sequential = 15+60+25+10+40+30+35+90+50+110+20+140 = 625ms
     * Wave-barrier = 60 + 40 + 110 + 140 = 350ms
     */
    check_cond("KiraOS critical_path_ms == 290, wave_barrier == 350, sequential == 625",
               plan.critical_path_ms == 290U &&
               plan.wave_barrier_boot_ms == 350U &&
               plan.sequential_boot_ms == 625U &&
               plan.wave_count == 4U &&
               plan.max_parallelism == 4U);
    check_cond("KiraOS speedup_factor == 625/290 (~2.16x)",
               approx_eq(plan.speedup_factor, 625.0 / 290.0, 1e-4));

    /* Verify topological invariant: every service appears after all its dependencies */
    uint16_t pos[KIRA_DAG_MAX_SERVICES];
    for (uint16_t i = 0U; i < plan.topo_count; i++) {
        pos[plan.topo_order[i]] = i;
    }
    bool topo_valid = true;
    for (uint16_t u = 0U; u < dag.service_count; u++) {
        for (uint16_t k = 0U; k < dag.services[u].dep_count; k++) {
            uint16_t dep = dag.services[u].dep_indices[k];
            if (pos[dep] >= pos[u] ||
                plan.timings[dep].wave_index >= plan.timings[u].wave_index) {
                topo_valid = false;
            }
        }
    }
    check_cond("All wave and topological ordering invariants hold", topo_valid);

    /* Verify bounded-worker simulation monotonicity */
    uint32_t t1 = 0U, t2 = 0U, t4 = 0U, t12 = 0U;
    check_cond("Bounded-worker simulations succeed",
               kira_dag_simulate_workers(&dag, &plan, 1U,  &t1)  == KIRA_DAG_OK &&
               kira_dag_simulate_workers(&dag, &plan, 2U,  &t2)  == KIRA_DAG_OK &&
               kira_dag_simulate_workers(&dag, &plan, 4U,  &t4)  == KIRA_DAG_OK &&
               kira_dag_simulate_workers(&dag, &plan, 12U, &t12) == KIRA_DAG_OK);
    check_cond("Worker boot times satisfy t1 == 625 >= t2 >= t4 >= t12 == 290",
               t1 == 625U && t1 >= t2 && t2 >= t4 && t4 >= t12 && t12 == 290U);

    /* Verify formatting & small-buffer rejection */
    char small_buf[16];
    check_cond("Format rejects tiny buffer",
               kira_dag_format_plan(&dag, &plan, small_buf, sizeof(small_buf), NULL) ==
               KIRA_DAG_ERR_BUFSIZE);

    char report[2048];
    size_t report_len = 0U;
    check_cond("Format produces complete boot-wave report",
               kira_dag_format_plan(&dag, &plan, report, sizeof(report), &report_len) == KIRA_DAG_OK &&
               report_len > 100U &&
               strstr(report, "Wave 0") != NULL &&
               strstr(report, "kira-ai") != NULL &&
               strstr(report, "Critical path") != NULL);
    printf("\n%s\n", report);
}

/* 7. Zero-duration (0ms) virtual target milestones */
static void test_zero_ms_milestones(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    (void)kira_dag_add_service(&dag, "sysinit.target", 0U, KIRA_DAG_FLAG_ONESHOT, NULL);
    (void)kira_dag_add_service(&dag, "network.target", 0U, KIRA_DAG_FLAG_ONESHOT, NULL);
    (void)kira_dag_add_dependency(&dag, "network.target", "sysinit.target");

    uint32_t sim = 99U;
    check_cond("Zero-ms milestone DAG plans cleanly with 0ms critical path",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               plan.wave_count == 2U &&
               plan.critical_path_ms == 0U &&
               approx_eq(plan.speedup_factor, 1.0, 1e-6) &&
               kira_dag_simulate_workers(&dag, &plan, 1U, &sim) == KIRA_DAG_OK &&
               sim == 0U);
}


/* 8. Regression: UINT32_MAX startup saturation must not trigger false cycle */
static void test_uint32_max_saturation_no_false_cycle(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    (void)kira_dag_add_service(&dag, "slow-init", UINT32_MAX, KIRA_DAG_FLAG_CRITICAL, NULL);
    check_cond("Plan single UINT32_MAX service succeeds",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               plan.critical_path_ms == UINT32_MAX);

    uint32_t sim_single = 0U;
    check_cond("Simulate single UINT32_MAX service returns OK (not ERR_CYCLE)",
               kira_dag_simulate_workers(&dag, &plan, 1U, &sim_single) == KIRA_DAG_OK &&
               sim_single == UINT32_MAX);

    /* Dependent chain saturating at UINT32_MAX */
    (void)kira_dag_add_service(&dag, "post-init", 50U, KIRA_DAG_FLAG_DAEMON, NULL);
    (void)kira_dag_add_dependency(&dag, "post-init", "slow-init");
    check_cond("Plan UINT32_MAX -> 50ms chain succeeds",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK &&
               plan.critical_path_ms == UINT32_MAX);

    uint32_t sim1 = 0U, sim2 = 0U;
    check_cond("Simulate UINT32_MAX chain with 1 and 2 workers returns OK",
               kira_dag_simulate_workers(&dag, &plan, 1U, &sim1) == KIRA_DAG_OK &&
               sim1 == UINT32_MAX &&
               kira_dag_simulate_workers(&dag, &plan, 2U, &sim2) == KIRA_DAG_OK &&
               sim2 == UINT32_MAX);

    /* Addition saturation across two finite durations */
    kira_dag_t dag2;
    kira_dag_plan_t plan2;
    kira_dag_init(&dag2);
    (void)kira_dag_add_service(&dag2, "step-a", UINT32_MAX - 10U, 0U, NULL);
    (void)kira_dag_add_service(&dag2, "step-b", 100U, 0U, NULL);
    (void)kira_dag_add_dependency(&dag2, "step-b", "step-a");

    uint32_t sim_sat = 0U;
    check_cond("Simulate saturating sum (UINT32_MAX-10 + 100) returns OK",
               kira_dag_plan(&dag2, &plan2) == KIRA_DAG_OK &&
               kira_dag_simulate_workers(&dag2, &plan2, 2U, &sim_sat) == KIRA_DAG_OK &&
               sim_sat == UINT32_MAX);
}

/* 9. Regression: OOB dep_indices, dep_count, and plan indices rejected cleanly */
static void test_oob_dep_indices_rejection(void) {
    kira_dag_t dag;
    kira_dag_plan_t plan;
    kira_dag_init(&dag);

    (void)kira_dag_add_service(&dag, "svc-0", 10U, 0U, NULL);
    (void)kira_dag_add_service(&dag, "svc-1", 20U, 0U, NULL);
    (void)kira_dag_add_dependency(&dag, "svc-1", "svc-0");
    check_cond("Baseline 2-service plan succeeds",
               kira_dag_plan(&dag, &plan) == KIRA_DAG_OK);

    /* Corrupt dep_indices[0] >= service_count */
    kira_dag_t bad_idx_dag = dag;
    bad_idx_dag.services[1].dep_indices[0] = 99U;
    uint32_t boot_ms = 0U;
    check_cond("simulate_workers rejects OOB dep_indices[0] >= n",
               kira_dag_simulate_workers(&bad_idx_dag, &plan, 2U, &boot_ms) == KIRA_DAG_ERR_NOT_FOUND);

    /* Corrupt dep_count > KIRA_DAG_MAX_DEPS */
    kira_dag_t bad_cnt_dag = dag;
    bad_cnt_dag.services[1].dep_count = (uint16_t)(KIRA_DAG_MAX_DEPS + 1U);
    check_cond("simulate_workers rejects dep_count > KIRA_DAG_MAX_DEPS",
               kira_dag_simulate_workers(&bad_cnt_dag, &plan, 2U, &boot_ms) == KIRA_DAG_ERR_ARGS);

    /* Corrupt service_count > KIRA_DAG_MAX_SERVICES */
    kira_dag_t bad_n_dag = dag;
    bad_n_dag.service_count = (uint16_t)(KIRA_DAG_MAX_SERVICES + 1U);
    check_cond("simulate_workers rejects service_count > KIRA_DAG_MAX_SERVICES",
               kira_dag_simulate_workers(&bad_n_dag, &plan, 2U, &boot_ms) == KIRA_DAG_ERR_ARGS);

    /* Corrupt plan indices in format_plan */
    char buf[512];
    kira_dag_plan_t bad_wave_plan = plan;
    bad_wave_plan.waves[0].service_indices[0] = 99U;
    check_cond("format_plan rejects OOB wave service_indices",
               kira_dag_format_plan(&dag, &bad_wave_plan, buf, sizeof(buf), NULL) == KIRA_DAG_ERR_NOT_FOUND);

    kira_dag_plan_t bad_cp_plan = plan;
    bad_cp_plan.critical_path[0] = 99U;
    check_cond("format_plan rejects OOB critical_path index",
               kira_dag_format_plan(&dag, &bad_cp_plan, buf, sizeof(buf), NULL) == KIRA_DAG_ERR_NOT_FOUND);

    kira_dag_plan_t bad_wc_plan = plan;
    bad_wc_plan.wave_count = (uint16_t)(KIRA_DAG_MAX_WAVES + 1U);
    check_cond("format_plan rejects wave_count > KIRA_DAG_MAX_WAVES",
               kira_dag_format_plan(&dag, &bad_wc_plan, buf, sizeof(buf), NULL) == KIRA_DAG_ERR_ARGS);
}

int main(void) {
    printf("=== KiraOS v1.8.0 Parallel Boot-Wave Service DAG Planner Tests ===\n");
    test_empty_and_single();
    test_validation_and_errors();
    test_diamond_dag();
    test_critical_path_vs_wave_barrier();
    test_cycle_detection();
    test_kiraos_realistic_boot();
    test_zero_ms_milestones();
    test_uint32_max_saturation_no_false_cycle();
    test_oob_dep_indices_rejection();

    printf("\nResult: %d/%d checks passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
