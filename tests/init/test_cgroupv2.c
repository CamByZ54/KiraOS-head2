#include "kira_cgroupv2.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond, msg) do {                                                \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
        return 1;                                                            \
    }                                                                        \
} while (0)

static bool approx_eq(double a, double b, double eps) {
    double diff = a - b;
    if (diff < 0.0) {
        diff = -diff;
    }
    return diff <= eps;
}

static int test_parse_psi(void) {
    kira_cg2_psi_t psi;

    /* 1. Standard two-line memory/io PSI */
    const char *mem_psi =
        "some avg10=1.25 avg60=0.50 avg300=0.10 total=123456\n"
        "full avg10=0.40 avg60=0.15 avg300=0.02 total=45678\n";
    CHECK(kira_cg2_parse_psi(mem_psi, &psi) == KIRA_CG2_OK, "parse 2-line PSI");
    CHECK(psi.some.present, "some line present");
    CHECK(approx_eq(psi.some.avg10, 1.25, 1e-6), "some avg10");
    CHECK(approx_eq(psi.some.avg60, 0.50, 1e-6), "some avg60");
    CHECK(approx_eq(psi.some.avg300, 0.10, 1e-6), "some avg300");
    CHECK(psi.some.total_us == 123456ULL, "some total");
    CHECK(psi.full.present, "full line present");
    CHECK(approx_eq(psi.full.avg10, 0.40, 1e-6), "full avg10");
    CHECK(approx_eq(psi.full.avg60, 0.15, 1e-6), "full avg60");
    CHECK(approx_eq(psi.full.avg300, 0.02, 1e-6), "full avg300");
    CHECK(psi.full.total_us == 45678ULL, "full total");

    /* 2. Single-line CPU PSI (no 'full' line) with CRLF */
    const char *cpu_psi = "some avg10=12.50 avg60=4.25 avg300=1.00 total=999999999\r\n";
    CHECK(kira_cg2_parse_psi(cpu_psi, &psi) == KIRA_CG2_OK, "parse 1-line CPU PSI");
    CHECK(psi.some.present && !psi.full.present, "only some line present");
    CHECK(approx_eq(psi.some.avg10, 12.50, 1e-6), "cpu some avg10");
    CHECK(psi.some.total_us == 999999999ULL, "cpu some total");

    /* 3. Error handling on invalid inputs */
    CHECK(kira_cg2_parse_psi(NULL, &psi) == KIRA_CG2_ERR_INVALID, "NULL psi text");
    CHECK(kira_cg2_parse_psi(mem_psi, NULL) == KIRA_CG2_ERR_INVALID, "NULL psi out");
    CHECK(kira_cg2_parse_psi("", &psi) == KIRA_CG2_ERR_PARSE, "empty PSI");
    CHECK(kira_cg2_parse_psi("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n", &psi) == KIRA_CG2_ERR_PARSE,
          "PSI missing some line");
    CHECK(kira_cg2_parse_psi("some avg10=101.00 avg60=0.00 avg300=0.00 total=0\n", &psi) == KIRA_CG2_ERR_PARSE,
          "PSI avg10 > 100");
    CHECK(kira_cg2_parse_psi("some avg10=-1.00 avg60=0.00 avg300=0.00 total=0\n", &psi) == KIRA_CG2_ERR_PARSE,
          "PSI negative avg10");
    CHECK(kira_cg2_parse_psi("some avg10=1.00 avg60=0.00 total=0\n", &psi) == KIRA_CG2_ERR_PARSE,
          "PSI missing avg300");

    return 0;
}

static int test_parse_cpu_max(void) {
    kira_cg2_cpu_quota_t q;

    /* 1. Unlimited quota */
    CHECK(kira_cg2_parse_cpu_max("max 100000\n", &q) == KIRA_CG2_OK, "parse max 100000");
    CHECK(q.unlimited, "unlimited flag set");
    CHECK(q.quota_us == 0, "quota_us 0 when unlimited");
    CHECK(q.period_us == 100000ULL, "period_us 100000");
    CHECK(q.cpu_percent < 0.0, "cpu_percent sentinel when unlimited");

    /* 2. 50% single-core quota */
    CHECK(kira_cg2_parse_cpu_max("50000 100000\n", &q) == KIRA_CG2_OK, "parse 50000 100000");
    CHECK(!q.unlimited, "limited flag");
    CHECK(q.quota_us == 50000ULL, "quota_us 50000");
    CHECK(q.period_us == 100000ULL, "period_us 100000");
    CHECK(approx_eq(q.cpu_percent, 50.0, 1e-6), "effective 50% CPU");

    /* 3. Multi-core 250% quota */
    CHECK(kira_cg2_parse_cpu_max("250000 100000", &q) == KIRA_CG2_OK, "parse 250000 100000");
    CHECK(approx_eq(q.cpu_percent, 250.0, 1e-6), "effective 250% CPU");

    /* 4. Error cases */
    CHECK(kira_cg2_parse_cpu_max(NULL, &q) == KIRA_CG2_ERR_INVALID, "NULL cpu.max");
    CHECK(kira_cg2_parse_cpu_max("50000 0", &q) == KIRA_CG2_ERR_PARSE, "zero period");
    CHECK(kira_cg2_parse_cpu_max("max", &q) == KIRA_CG2_ERR_PARSE, "missing period");
    CHECK(kira_cg2_parse_cpu_max("-50000 100000", &q) == KIRA_CG2_ERR_PARSE, "negative quota");
    CHECK(kira_cg2_parse_cpu_max("50000 100000 extra", &q) == KIRA_CG2_ERR_PARSE, "trailing junk");

    return 0;
}

static int test_parse_mem_stat(void) {
    kira_cg2_mem_stat_t st;

    const char *sample =
        "anon 536870912\n"
        "file 268435456\n"
        "kernel 67108864\n"
        "kernel_stack 8388608\n"
        "pagetables 4194304\n"
        "slab 33554432\n"
        "slab_reclaimable 16777216\n"
        "sock 0\n"
        "pgfault 1234567\n"
        "pgmajfault 42\n"
        "pgrefill 9001\n";

    CHECK(kira_cg2_parse_mem_stat(sample, &st) == KIRA_CG2_OK, "parse memory.stat");
    CHECK(st.fields_found == KIRA_CG2_MEMSTAT_ALL, "all 6 target fields found");
    CHECK(st.anon == 536870912ULL, "anon bytes");
    CHECK(st.file == 268435456ULL, "file bytes");
    CHECK(st.kernel == 67108864ULL, "kernel bytes");
    CHECK(st.slab == 33554432ULL, "slab bytes");
    CHECK(st.pgfault == 1234567ULL, "pgfault count");
    CHECK(st.pgmajfault == 42ULL, "pgmajfault count");

    /* Partial memory.stat */
    const char *partial = "anon 4096\npgmajfault 7\n";
    CHECK(kira_cg2_parse_mem_stat(partial, &st) == KIRA_CG2_OK, "parse partial memory.stat");
    CHECK(st.fields_found == (KIRA_CG2_MEMSTAT_ANON | KIRA_CG2_MEMSTAT_PGMAJFAULT), "partial mask");
    CHECK(st.anon == 4096ULL && st.pgmajfault == 7ULL, "partial values");

    /* Invalid inputs */
    CHECK(kira_cg2_parse_mem_stat(NULL, &st) == KIRA_CG2_ERR_INVALID, "NULL mem_stat");
    CHECK(kira_cg2_parse_mem_stat("", &st) == KIRA_CG2_ERR_PARSE, "empty mem_stat");
    CHECK(kira_cg2_parse_mem_stat("anon notanumber\n", &st) == KIRA_CG2_ERR_PARSE, "bad number");
    CHECK(kira_cg2_parse_mem_stat("anon 4096 extra\n", &st) == KIRA_CG2_ERR_PARSE, "extra token");

    return 0;
}

static int test_eval_pressure(void) {
    kira_cg2_psi_t psi;
    kira_cg2_decision_t dec;

    /* 1. NOMINAL */
    CHECK(kira_cg2_parse_psi(
              "some avg10=0.50 avg60=0.20 avg300=0.05 total=100\n"
              "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
              &psi) == KIRA_CG2_OK,
          "parse nominal PSI");
    CHECK(kira_cg2_eval_pressure(&psi, NULL, &dec) == KIRA_CG2_HEALTH_NOMINAL, "classify NOMINAL");
    CHECK(strcmp(kira_cg2_health_name(dec.health), "NOMINAL") == 0, "name NOMINAL");
    CHECK(!dec.should_throttle && !dec.should_reclaim && !dec.should_kill_lowest_prio, "nominal actions");
    CHECK(approx_eq(dec.recommended_cpu_scale, 1.0, 1e-6), "nominal cpu scale");

    /* 2. ELEVATED */
    CHECK(kira_cg2_parse_psi(
              "some avg10=8.50 avg60=3.10 avg300=1.00 total=50000\n"
              "full avg10=1.20 avg60=0.50 avg300=0.10 total=10000\n",
              &psi) == KIRA_CG2_OK,
          "parse elevated PSI");
    CHECK(kira_cg2_eval_pressure(&psi, NULL, &dec) == KIRA_CG2_HEALTH_ELEVATED, "classify ELEVATED");
    CHECK(strcmp(kira_cg2_health_name(dec.health), "ELEVATED") == 0, "name ELEVATED");
    CHECK(!dec.should_throttle && dec.should_reclaim && !dec.should_kill_lowest_prio, "elevated actions");
    CHECK(approx_eq(dec.recommended_cpu_scale, 0.75, 1e-6), "elevated cpu scale");

    /* 3. CRITICAL_THROTTLE */
    CHECK(kira_cg2_parse_psi(
              "some avg10=32.00 avg60=18.50 avg300=9.00 total=500000\n"
              "full avg10=12.00 avg60=6.00 avg300=2.00 total=150000\n",
              &psi) == KIRA_CG2_OK,
          "parse critical PSI");
    CHECK(kira_cg2_eval_pressure(&psi, NULL, &dec) == KIRA_CG2_HEALTH_CRITICAL_THROTTLE,
          "classify CRITICAL_THROTTLE");
    CHECK(strcmp(kira_cg2_health_name(dec.health), "CRITICAL_THROTTLE") == 0, "name CRITICAL_THROTTLE");
    CHECK(dec.should_throttle && dec.should_reclaim && !dec.should_kill_lowest_prio, "critical actions");
    CHECK(approx_eq(dec.recommended_cpu_scale, 0.40, 1e-6), "critical cpu scale");

    /* 4. OOM_IMMINENT */
    CHECK(kira_cg2_parse_psi(
              "some avg10=85.00 avg60=55.00 avg300=20.00 total=9000000\n"
              "full avg10=48.00 avg60=30.00 avg300=10.00 total=4000000\n",
              &psi) == KIRA_CG2_OK,
          "parse oom PSI");
    CHECK(kira_cg2_eval_pressure(&psi, NULL, &dec) == KIRA_CG2_HEALTH_OOM_IMMINENT,
          "classify OOM_IMMINENT");
    CHECK(strcmp(kira_cg2_health_name(dec.health), "OOM_IMMINENT") == 0, "name OOM_IMMINENT");
    CHECK(dec.should_throttle && dec.should_reclaim && dec.should_kill_lowest_prio, "oom actions");
    CHECK(approx_eq(dec.recommended_cpu_scale, 0.15, 1e-6), "oom cpu scale");

    return 0;
}

static int test_path_hardening(void) {
    char joined[256];
    kira_cg2_psi_t psi;

    /* Valid relative cgroup paths */
    CHECK(kira_cg2_validate_relpath("kira.slice/app-1") == KIRA_CG2_OK,
          "valid relpath kira.slice/app-1");
    CHECK(kira_cg2_validate_relpath("kira.slice") == KIRA_CG2_OK,
          "valid single-component relpath");
    CHECK(kira_cg2_build_path(NULL, "kira.slice/app-1", joined, sizeof(joined)) == KIRA_CG2_OK,
          "build_path valid relpath");
    CHECK(strcmp(joined, "/sys/fs/cgroup/kira.slice/app-1") == 0,
          "build_path output matches /sys/fs/cgroup/kira.slice/app-1");

    /* Traversal, absolute, backslash, whitespace, and control-char rejections */
    CHECK(kira_cg2_validate_relpath(NULL) == KIRA_CG2_ERR_INVALID, "reject NULL relpath");
    CHECK(kira_cg2_validate_relpath("") == KIRA_CG2_ERR_INVALID, "reject empty relpath");
    CHECK(kira_cg2_validate_relpath("../escape") == KIRA_CG2_ERR_INVALID, "reject ../escape");
    CHECK(kira_cg2_validate_relpath("/etc/passwd") == KIRA_CG2_ERR_INVALID, "reject /etc/passwd");
    CHECK(kira_cg2_validate_relpath("a/../b") == KIRA_CG2_ERR_INVALID, "reject a/../b");
    CHECK(kira_cg2_validate_relpath("a/./b") == KIRA_CG2_ERR_INVALID, "reject a/./b");
    CHECK(kira_cg2_validate_relpath("a//b") == KIRA_CG2_ERR_INVALID, "reject double slash");
    CHECK(kira_cg2_validate_relpath("kira.slice/") == KIRA_CG2_ERR_INVALID, "reject trailing slash");
    CHECK(kira_cg2_validate_relpath("kira.slice\\app-1") == KIRA_CG2_ERR_INVALID, "reject backslash");
    CHECK(kira_cg2_validate_relpath("kira.slice/app 1") == KIRA_CG2_ERR_INVALID, "reject space");
    CHECK(kira_cg2_validate_relpath("kira.slice/app\t1") == KIRA_CG2_ERR_INVALID, "reject tab");
    CHECK(kira_cg2_validate_relpath("kira.slice/app\n1") == KIRA_CG2_ERR_INVALID, "reject newline");
    CHECK(kira_cg2_validate_relpath("kira.slice/app\x01" "1") == KIRA_CG2_ERR_INVALID, "reject ctrl 0x01");
    CHECK(kira_cg2_validate_relpath("kira.slice/app\x7f" "1") == KIRA_CG2_ERR_INVALID, "reject DEL 0x7f");
    CHECK(kira_cg2_validate_relpath("kira.slice/app\x80" "1") == KIRA_CG2_ERR_INVALID, "reject non-ASCII 0x80");

    /* Enforcement in build_path and probe_live_psi */
    CHECK(kira_cg2_build_path(NULL, "../escape", joined, sizeof(joined)) == KIRA_CG2_ERR_INVALID,
          "build_path rejects ../escape");
    CHECK(kira_cg2_build_path(NULL, "/etc/passwd", joined, sizeof(joined)) == KIRA_CG2_ERR_INVALID,
          "build_path rejects /etc/passwd");
    CHECK(kira_cg2_build_path(NULL, "a/../b", joined, sizeof(joined)) == KIRA_CG2_ERR_INVALID,
          "build_path rejects a/../b");
    CHECK(kira_cg2_probe_live_psi("/proc/pressure/../../etc/passwd", &psi) == KIRA_CG2_ERR_INVALID,
          "probe_live_psi rejects traversal path");
    CHECK(kira_cg2_probe_live_psi("kira.slice/app\x01" "1", &psi) == KIRA_CG2_ERR_INVALID,
          "probe_live_psi rejects control-char path");

    return 0;
}

static int test_jetsam_bands(void) {
    const uint64_t ram_16g = 16ULL * 1024ULL * 1024ULL * 1024ULL;
    uint64_t mem_high = 0;
    int32_t oom_adj = 0;

    /* 1. Compute tier: oom_score_adj mapping FOCAL (-200) -> SUSPENDED (+800) */
    uint64_t focal_nom = 0, vis_nom = 0, bg_nom = 0, susp_nom = 0;
    int32_t focal_adj = 0, vis_adj = 0, bg_adj = 0, susp_adj = 0;

    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &focal_nom, &focal_adj) == KIRA_CG2_OK,
          "compute_tier FOCAL NOMINAL");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_VISIBLE, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &vis_nom, &vis_adj) == KIRA_CG2_OK,
          "compute_tier VISIBLE NOMINAL");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_BACKGROUND, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &bg_nom, &bg_adj) == KIRA_CG2_OK,
          "compute_tier BACKGROUND NOMINAL");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_SUSPENDED, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &susp_nom, &susp_adj) == KIRA_CG2_OK,
          "compute_tier SUSPENDED NOMINAL");

    CHECK(focal_adj == -200, "FOCAL oom_score_adj is -200");
    CHECK(vis_adj == 0, "VISIBLE oom_score_adj is 0");
    CHECK(bg_adj == 400, "BACKGROUND oom_score_adj is 400");
    CHECK(susp_adj == 800, "SUSPENDED oom_score_adj is +800");
    CHECK(focal_nom > vis_nom && vis_nom > bg_nom && bg_nom > susp_nom && susp_nom > 0,
          "memory.high decreases monotonically from FOCAL to SUSPENDED");

    /* 2. memory.high tightens under elevated/critical/oom PSI */
    uint64_t bg_elev = 0, bg_crit = 0, bg_oom = 0;
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_BACKGROUND, KIRA_CG2_HEALTH_ELEVATED,
                                       ram_16g, &bg_elev, &oom_adj) == KIRA_CG2_OK,
          "compute_tier BACKGROUND ELEVATED");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_BACKGROUND, KIRA_CG2_HEALTH_CRITICAL_THROTTLE,
                                       ram_16g, &bg_crit, &oom_adj) == KIRA_CG2_OK,
          "compute_tier BACKGROUND CRITICAL");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_BACKGROUND, KIRA_CG2_HEALTH_OOM_IMMINENT,
                                       ram_16g, &bg_oom, &oom_adj) == KIRA_CG2_OK,
          "compute_tier BACKGROUND OOM_IMMINENT");
    CHECK(bg_nom > bg_elev && bg_elev > bg_crit && bg_crit > bg_oom && bg_oom > 0,
          "memory.high tightens monotonically across PSI health states");

    /* 3. Overflow-safe and tiny total_ram edge cases + invalid args */
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, KIRA_CG2_HEALTH_NOMINAL,
                                       UINT64_MAX, &mem_high, &oom_adj) == KIRA_CG2_OK,
          "compute_tier handles UINT64_MAX without overflow");
    CHECK(mem_high > (UINT64_MAX / 2ULL) && mem_high < UINT64_MAX,
          "UINT64_MAX mem_high in expected range");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_SUSPENDED, KIRA_CG2_HEALTH_OOM_IMMINENT,
                                       10ULL, &mem_high, &oom_adj) == KIRA_CG2_OK,
          "compute_tier handles tiny total_ram");
    CHECK(mem_high == 1ULL, "tiny total_ram clamps mem_high floor to 1");

    CHECK(kira_cg2_jetsam_compute_tier((kira_cg2_focus_band_t)99, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &mem_high, &oom_adj) == KIRA_CG2_ERR_INVALID,
          "compute_tier rejects invalid band");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, (kira_cg2_health_t)99,
                                       ram_16g, &mem_high, &oom_adj) == KIRA_CG2_ERR_INVALID,
          "compute_tier rejects invalid health");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, KIRA_CG2_HEALTH_NOMINAL,
                                       0ULL, &mem_high, &oom_adj) == KIRA_CG2_ERR_INVALID,
          "compute_tier rejects zero total_ram");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, NULL, &oom_adj) == KIRA_CG2_ERR_INVALID,
          "compute_tier rejects NULL out_mem_high");
    CHECK(kira_cg2_jetsam_compute_tier(KIRA_CG2_FOCUS_FOCAL, KIRA_CG2_HEALTH_NOMINAL,
                                       ram_16g, &mem_high, NULL) == KIRA_CG2_ERR_INVALID,
          "compute_tier rejects NULL out_oom_adj");

    /* 4. Victim selection: picks highest band, then largest rss_bytes */
    kira_cg2_jetsam_entry_t apps[5] = {
        { "kira.slice/app-focal",   KIRA_CG2_FOCUS_FOCAL,      8000000000ULL, 0, -200 },
        { "kira.slice/app-vis",     KIRA_CG2_FOCUS_VISIBLE,    4000000000ULL, 0,    0 },
        { "kira.slice/app-bg-big",  KIRA_CG2_FOCUS_BACKGROUND, 3000000000ULL, 0,  400 },
        { "kira.slice/app-susp-sm", KIRA_CG2_FOCUS_SUSPENDED,   200000000ULL, 0,  800 },
        { "kira.slice/app-susp-lg", KIRA_CG2_FOCUS_SUSPENDED,   900000000ULL, 0,  800 }
    };
    size_t victim = 999;

    CHECK(kira_cg2_jetsam_select_victim(apps, 5, KIRA_CG2_HEALTH_NOMINAL, &victim) == KIRA_CG2_ERR_UNAVAIL,
          "NOMINAL pressure selects no victim");
    CHECK(kira_cg2_jetsam_select_victim(apps, 5, KIRA_CG2_HEALTH_ELEVATED, &victim) == KIRA_CG2_OK,
          "ELEVATED selects victim");
    CHECK(victim == 4U, "picks SUSPENDED with largest RSS (index 4)");

    /* Without SUSPENDED apps, picks BACKGROUND even though VISIBLE/FOCAL have larger RSS */
    CHECK(kira_cg2_jetsam_select_victim(apps, 3, KIRA_CG2_HEALTH_CRITICAL_THROTTLE, &victim) == KIRA_CG2_OK,
          "CRITICAL selects BACKGROUND over larger VISIBLE/FOCAL");
    CHECK(victim == 2U, "picks BACKGROUND app (index 2)");

    /* With only FOCAL and VISIBLE: ELEVATED spares VISIBLE, CRITICAL/OOM selects VISIBLE */
    CHECK(kira_cg2_jetsam_select_victim(apps, 2, KIRA_CG2_HEALTH_ELEVATED, &victim) == KIRA_CG2_ERR_UNAVAIL,
          "ELEVATED spares VISIBLE and FOCAL");
    CHECK(kira_cg2_jetsam_select_victim(apps, 2, KIRA_CG2_HEALTH_CRITICAL_THROTTLE, &victim) == KIRA_CG2_OK,
          "CRITICAL selects VISIBLE when no lower-prio apps exist");
    CHECK(victim == 1U, "picks VISIBLE app (index 1)");

    /* Never selects FOCAL even under OOM_IMMINENT */
    CHECK(kira_cg2_jetsam_select_victim(apps, 1, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_UNAVAIL,
          "never selects FOCAL even under OOM_IMMINENT");

    /* 5. relpath validation and error handling in select_victim */
    kira_cg2_jetsam_entry_t bad_path_apps[2] = {
        { "kira.slice/app-ok", KIRA_CG2_FOCUS_BACKGROUND, 100000ULL, 0, 400 },
        { "../escape",         KIRA_CG2_FOCUS_SUSPENDED,  200000ULL, 0, 800 }
    };
    CHECK(kira_cg2_jetsam_select_victim(bad_path_apps, 2, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects traversal relpath");

    kira_cg2_jetsam_entry_t abs_path_app = { "/etc/passwd", KIRA_CG2_FOCUS_SUSPENDED, 200000ULL, 0, 800 };
    CHECK(kira_cg2_jetsam_select_victim(&abs_path_app, 1, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects absolute relpath");

    kira_cg2_jetsam_entry_t unterminated;
    memset(&unterminated, 'a', sizeof(unterminated.relpath));
    unterminated.band = KIRA_CG2_FOCUS_SUSPENDED;
    unterminated.rss_bytes = 1000ULL;
    CHECK(kira_cg2_jetsam_select_victim(&unterminated, 1, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects non-NUL-terminated relpath");

    CHECK(kira_cg2_jetsam_select_victim(NULL, 1, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects NULL apps");
    CHECK(kira_cg2_jetsam_select_victim(apps, 0, KIRA_CG2_HEALTH_OOM_IMMINENT, &victim) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects n == 0");
    CHECK(kira_cg2_jetsam_select_victim(apps, 5, KIRA_CG2_HEALTH_OOM_IMMINENT, NULL) == KIRA_CG2_ERR_INVALID,
          "select_victim rejects NULL out_idx");

    return 0;
}

static int test_mem_budget_and_psi_tiers(void) {
    const uint64_t ram_16g = 16ULL * 1024ULL * 1024ULL * 1024ULL;
    const uint64_t gib = 1024ULL * 1024ULL * 1024ULL;

    /* 1. Valid budgets */
    kira_cg2_mem_budget_t valid_strict = { 1ULL * gib, 4ULL * gib, 8ULL * gib, 1U };
    CHECK(kira_cg2_validate_mem_budget(&valid_strict, ram_16g) == KIRA_CG2_OK,
          "valid strict ascending budget");

    kira_cg2_mem_budget_t valid_equal = { 4ULL * gib, 4ULL * gib, 4ULL * gib, 0U };
    CHECK(kira_cg2_validate_mem_budget(&valid_equal, ram_16g) == KIRA_CG2_OK,
          "valid equal min == high == max budget");

    kira_cg2_mem_budget_t valid_zero_min = { 0ULL, 0ULL, ram_16g, 1U };
    CHECK(kira_cg2_validate_mem_budget(&valid_zero_min, ram_16g) == KIRA_CG2_OK,
          "valid zero min/high and max == total_ram_bytes");

    /* 2. Invalid budgets */
    CHECK(kira_cg2_validate_mem_budget(NULL, ram_16g) == KIRA_CG2_ERR_INVALID,
          "reject NULL budget");

    kira_cg2_mem_budget_t zero_max = { 0ULL, 0ULL, 0ULL, 1U };
    CHECK(kira_cg2_validate_mem_budget(&zero_max, ram_16g) == KIRA_CG2_ERR_INVALID,
          "reject mem_max_bytes == 0");

    kira_cg2_mem_budget_t exceeds_ram = { 1ULL * gib, 8ULL * gib, ram_16g + 1ULL, 1U };
    CHECK(kira_cg2_validate_mem_budget(&exceeds_ram, ram_16g) == KIRA_CG2_ERR_INVALID,
          "reject mem_max_bytes > total_ram_bytes");

    CHECK(kira_cg2_validate_mem_budget(&valid_strict, 0ULL) == KIRA_CG2_ERR_INVALID,
          "reject zero total_ram_bytes");

    kira_cg2_mem_budget_t min_gt_high = { 5ULL * gib, 4ULL * gib, 8ULL * gib, 1U };
    CHECK(kira_cg2_validate_mem_budget(&min_gt_high, ram_16g) == KIRA_CG2_ERR_INVALID,
          "reject mem_min_bytes > mem_high_bytes");

    kira_cg2_mem_budget_t high_gt_max = { 1ULL * gib, 9ULL * gib, 8ULL * gib, 1U };
    CHECK(kira_cg2_validate_mem_budget(&high_gt_max, ram_16g) == KIRA_CG2_ERR_INVALID,
          "reject mem_high_bytes > mem_max_bytes");

    /* 3. PSI avg10 tier classification: OK, THROTTLE, CRITICAL boundaries */
    CHECK(kira_cg2_classify_psi_avg10(0.0, 0.0) == KIRA_PSI_OK,
          "psi (0, 0) -> OK");
    CHECK(kira_cg2_classify_psi_avg10(-0.0, -0.0) == KIRA_PSI_OK,
          "psi (-0.0, -0.0) -> OK");
    CHECK(kira_cg2_classify_psi_avg10(14.99, 9.99) == KIRA_PSI_OK,
          "psi (14.99, 9.99) -> OK");

    CHECK(kira_cg2_classify_psi_avg10(15.0, 0.0) == KIRA_PSI_THROTTLE,
          "psi (15.0, 0.0) -> THROTTLE");
    CHECK(kira_cg2_classify_psi_avg10(39.99, 9.99) == KIRA_PSI_THROTTLE,
          "psi (39.99, 9.99) -> THROTTLE");

    CHECK(kira_cg2_classify_psi_avg10(40.0, 0.0) == KIRA_PSI_CRITICAL,
          "psi (40.0, 0.0) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(0.0, 10.0) == KIRA_PSI_CRITICAL,
          "psi (0.0, 10.0) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(20.0, 10.0) == KIRA_PSI_CRITICAL,
          "psi (20.0, 10.0) -> CRITICAL (full overrides throttle)");
    CHECK(kira_cg2_classify_psi_avg10(100.0, 100.0) == KIRA_PSI_CRITICAL,
          "psi (100.0, 100.0) -> CRITICAL");

    /* 4. NaN, Inf, and negative inputs safely fail closed to CRITICAL */
    CHECK(kira_cg2_classify_psi_avg10(NAN, 0.0) == KIRA_PSI_CRITICAL,
          "psi (NAN, 0.0) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(0.0, NAN) == KIRA_PSI_CRITICAL,
          "psi (0.0, NAN) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(NAN, NAN) == KIRA_PSI_CRITICAL,
          "psi (NAN, NAN) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(-0.01, 0.0) == KIRA_PSI_CRITICAL,
          "psi (-0.01, 0.0) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(0.0, -0.01) == KIRA_PSI_CRITICAL,
          "psi (0.0, -0.01) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(INFINITY, 0.0) == KIRA_PSI_CRITICAL,
          "psi (+INF, 0.0) -> CRITICAL");
    CHECK(kira_cg2_classify_psi_avg10(0.0, -INFINITY) == KIRA_PSI_CRITICAL,
          "psi (0.0, -INF) -> CRITICAL");

    return 0;
}

static int test_live_probe(bool *live_ok, kira_cg2_health_t *live_health) {
    kira_cg2_psi_t psi;
    kira_cg2_decision_t dec;

    int rc = kira_cg2_probe_live_memory_pressure(NULL, &psi, &dec);
    if (rc == KIRA_CG2_OK) {
        CHECK(psi.some.present, "live /proc/pressure/memory has 'some'");
        CHECK(psi.some.avg10 >= 0.0 && psi.some.avg10 <= 100.0, "live avg10 in range");
        CHECK(dec.reason[0] != '\0', "live decision reason populated");
        *live_ok = true;
        *live_health = dec.health;
    } else {
        CHECK(rc == KIRA_CG2_ERR_UNAVAIL, "unavailable live PSI returns KIRA_CG2_ERR_UNAVAIL");
        *live_ok = false;
        *live_health = KIRA_CG2_HEALTH_NOMINAL;
    }

    /* Missing path must cleanly return KIRA_CG2_ERR_UNAVAIL */
    CHECK(kira_cg2_probe_live_psi("/proc/pressure/__nonexistent_kira__", &psi) == KIRA_CG2_ERR_UNAVAIL,
          "missing PSI path returns UNAVAIL");

    return 0;
}

int main(void) {
    if (test_parse_psi() != 0) {
        return 1;
    }
    if (test_parse_cpu_max() != 0) {
        return 1;
    }
    if (test_parse_mem_stat() != 0) {
        return 1;
    }
    if (test_eval_pressure() != 0) {
        return 1;
    }
    if (test_path_hardening() != 0) {
        return 1;
    }
    if (test_jetsam_bands() != 0) {
        return 1;
    }
    if (test_mem_budget_and_psi_tiers() != 0) {
        return 1;
    }

    bool live_ok = false;
    kira_cg2_health_t live_health = KIRA_CG2_HEALTH_NOMINAL;
    if (test_live_probe(&live_ok, &live_health) != 0) {
        return 1;
    }

    printf("PASS: test_cgroupv2 (%d checks, live /proc/pressure/memory=%s [%s])\n",
           g_checks,
           live_ok ? "probed" : "unavailable",
           live_ok ? kira_cg2_health_name(live_health) : "N/A");
    return 0;
}
