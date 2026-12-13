/*
 * KiraOS v2.0.0 OTA & KiraStore Mirror Ranker & Release Channel Manager Test Suite
 */

#include "kira_mirror.h"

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

/* 1. Mirror pool CRUD, URL normalization, capacity & TLS enforcement */
static void test_pool_crud_and_tls(void) {
    kira_mirror_pool_t pool;
    kira_mirror_pool_init(&pool);

    size_t idx0 = 99U, idx1 = 99U;
    check_cond("Add HTTPS mirror with trailing slash & uppercase scheme",
               kira_mirror_add(&pool, "HTTPS://cdn-in.kiraos.dev///", "ap-south", 22U, true, &idx0) == KIRA_MIRROR_OK &&
               idx0 == 0U &&
               strcmp(pool.entries[0].url, "https://cdn-in.kiraos.dev") == 0);

    check_cond("Duplicate mirror URL (different trailing slash) rejected",
               kira_mirror_add(&pool, "https://cdn-in.kiraos.dev/", "ap-south", 20U, true, NULL) == KIRA_MIRROR_ERR_DUPLICATE);

    check_cond("Find mirror by URL succeeds with trailing slash",
               kira_mirror_find_by_url(&pool, "https://cdn-in.kiraos.dev/", &idx1) == KIRA_MIRROR_OK &&
               idx1 == 0U);

    check_cond("Reject plain HTTP when global TLS enforcement is active",
               kira_mirror_add(&pool, "http://insecure.kiraos.dev", "us-east", 10U, false, NULL) == KIRA_MIRROR_ERR_TLS_REQUIRED);

    check_cond("Reject malformed / non-HTTP schemes",
               kira_mirror_add(&pool, "ftp://files.kiraos.dev", "eu-west", 15U, false, NULL) == KIRA_MIRROR_ERR_INVALID_URL &&
               kira_mirror_add(&pool, "https://", "eu-west", 15U, true, NULL) == KIRA_MIRROR_ERR_INVALID_URL &&
               kira_mirror_add(&pool, "https://bad host.dev", "eu-west", 15U, true, NULL) == KIRA_MIRROR_ERR_INVALID_URL);

    /* Disable global TLS enforcement to test per-mirror tls_required */
    kira_mirror_policy_t pol = pool.policy;
    pol.enforce_tls_global = false;
    check_cond("Update pool policy to disable global TLS",
               kira_mirror_pool_set_policy(&pool, &pol) == KIRA_MIRROR_OK);

    check_cond("Per-mirror tls_required=true still rejects http://",
               kira_mirror_add(&pool, "http://cdn-strict.kiraos.dev", "us-west", 12U, true, NULL) == KIRA_MIRROR_ERR_TLS_REQUIRED);

    size_t http_idx = 99U;
    check_cond("Per-mirror tls_required=false allows http:// when global TLS is off",
               kira_mirror_add(&pool, "http://lan-cache.local", "local", 4U, false, &http_idx) == KIRA_MIRROR_OK &&
               kira_mirror_is_healthy(&pool, http_idx, 1000ULL));

    /* Re-enable global TLS: existing http:// mirror must immediately become unhealthy */
    pol.enforce_tls_global = true;
    kira_mirror_pool_set_policy(&pool, &pol);
    check_cond("Re-enabling global TLS marks existing http:// mirror unhealthy",
               !kira_mirror_is_healthy(&pool, http_idx, 1000ULL));

    check_cond("Remove mirror compacts pool cleanly",
               kira_mirror_remove(&pool, http_idx) == KIRA_MIRROR_OK && pool.count == 1U);

    /* Fill pool to capacity */
    char urlbuf[64];
    int fill_ok = 1;
    for (size_t i = 1U; i < KIRA_MIRROR_MAX_POOL; ++i) {
        snprintf(urlbuf, sizeof(urlbuf), "https://m%zu.kiraos.dev", i);
        if (kira_mirror_add(&pool, urlbuf, "global", (uint32_t)(10U + i), true, NULL) != KIRA_MIRROR_OK) {
            fill_ok = 0;
        }
    }
    check_cond("Fill pool to KIRA_MIRROR_MAX_POOL (32) succeeds",
               fill_ok && pool.count == KIRA_MIRROR_MAX_POOL);
    check_cond("Adding 33rd mirror returns KIRA_MIRROR_ERR_FULL",
               kira_mirror_add(&pool, "https://overflow.kiraos.dev", "global", 5U, true, NULL) == KIRA_MIRROR_ERR_FULL);
}

/* 2. Latency ranking, regional affinity & unmeasured mirror handling */
static void test_ranking_and_region_affinity(void) {
    kira_mirror_pool_t pool;
    kira_mirror_pool_init(&pool);

    size_t idx_us = 0U, idx_eu = 0U, idx_in = 0U, idx_unk = 0U;
    kira_mirror_add(&pool, "https://us.cdn.kiraos.dev", "us-east", 95U, true, &idx_us);
    kira_mirror_add(&pool, "https://eu.cdn.kiraos.dev", "eu-central", 30U, true, &idx_eu);
    kira_mirror_add(&pool, "https://in.cdn.kiraos.dev", "ap-south", 40U, true, &idx_in);
    kira_mirror_add(&pool, "https://new.cdn.kiraos.dev", "ap-south", KIRA_MIRROR_RTT_UNKNOWN, true, &idx_unk);

    size_t best = 99U;
    check_cond("Without region preference, lowest RTT (eu: 30ms) wins",
               kira_mirror_select(&pool, 1000ULL, &best) == KIRA_MIRROR_OK && best == idx_eu);

    /* Set preferred region ap-south with default 15ms bonus: in(40 - 15 = 25) beats eu(30) */
    check_cond("Set preferred region to ap-south",
               kira_mirror_pool_set_preferred_region(&pool, "ap-south") == KIRA_MIRROR_OK);
    check_cond("With ap-south preference (15ms bonus), in(40->25) beats eu(30)",
               kira_mirror_select(&pool, 1000ULL, &best) == KIRA_MIRROR_OK && best == idx_in);

    size_t order[8];
    size_t count = 0U;
    check_cond("kira_mirror_rank returns all 4 healthy mirrors in exact order [in, eu, us, unk]",
               kira_mirror_rank(&pool, 1000ULL, order, 8U, &count) == KIRA_MIRROR_OK &&
               count == 4U &&
               order[0] == idx_in && order[1] == idx_eu && order[2] == idx_us && order[3] == idx_unk);

    /* Disabling idx_in falls back cleanly to idx_eu */
    kira_mirror_set_enabled(&pool, idx_in, false);
    check_cond("Disabling top mirror falls back to eu",
               kira_mirror_select(&pool, 1000ULL, &best) == KIRA_MIRROR_OK && best == idx_eu);
}

/* 3. Automatic failover, exponential backoff cooldowns, recovery & EWMA RTT */
static void test_failover_backoff_and_recovery(void) {
    kira_mirror_pool_t pool;
    kira_mirror_pool_init(&pool);

    kira_mirror_policy_t pol = pool.policy;
    pol.fail_threshold   = 2U;
    pol.base_cooldown_ms = 5000ULL;
    pol.max_cooldown_ms  = 20000ULL;
    kira_mirror_pool_set_policy(&pool, &pol);

    size_t m0 = 0U, m1 = 0U, m2 = 0U;
    kira_mirror_add(&pool, "https://m0.kiraos.dev", "ap-south", 15U, true, &m0);
    kira_mirror_add(&pool, "https://m1.kiraos.dev", "ap-south", 35U, true, &m1);
    kira_mirror_add(&pool, "https://m2.kiraos.dev", "eu-west",  80U, true, &m2);

    size_t sel = 99U;
    check_cond("Initial selection picks fastest mirror m0 (15ms)",
               kira_mirror_select(&pool, 10000ULL, &sel) == KIRA_MIRROR_OK && sel == m0);

    /* First failure via failover: m0 has 1 failure (< threshold 2), yet failover switches to m1 */
    size_t next = 99U;
    check_cond("1st failover on m0 switches immediately to m1",
               kira_mirror_failover(&pool, m0, 10000ULL, &next) == KIRA_MIRROR_OK &&
               next == m1 &&
               pool.entries[m0].consecutive_failures == 1U &&
               pool.entries[m0].cooldown_until_ms == 0ULL);

    /* Second failure on m0 triggers base cooldown (5000ms -> until 16000ms) */
    check_cond("2nd failure on m0 enters 5000ms cooldown",
               kira_mirror_report_failure(&pool, m0, 11000ULL) == KIRA_MIRROR_OK &&
               pool.entries[m0].consecutive_failures == 2U &&
               pool.entries[m0].cooldown_until_ms == 16000ULL &&
               !kira_mirror_is_healthy(&pool, m0, 15999ULL));

    /* Fail m1 twice -> enters cooldown until 16500ms; failover selects m2 */
    kira_mirror_report_failure(&pool, m1, 11200ULL);
    check_cond("Failover on m1 (2nd failure) switches to m2",
               kira_mirror_failover(&pool, m1, 11500ULL, &next) == KIRA_MIRROR_OK &&
               next == m2 &&
               !kira_mirror_is_healthy(&pool, m1, 12000ULL));

    /* Fail m2 twice -> all mirrors in cooldown */
    kira_mirror_report_failure(&pool, m2, 12000ULL);
    kira_mirror_report_failure(&pool, m2, 12100ULL);
    check_cond("All mirrors in cooldown returns KIRA_MIRROR_ERR_NO_HEALTHY",
               kira_mirror_select(&pool, 12500ULL, &sel) == KIRA_MIRROR_ERR_NO_HEALTHY);

    /* Advance clock to 16000ms: m0 exits cooldown first */
    check_cond("At t=16000ms m0 exits cooldown and is selectable again",
               kira_mirror_is_healthy(&pool, m0, 16000ULL) &&
               kira_mirror_select(&pool, 16000ULL, &sel) == KIRA_MIRROR_OK &&
               sel == m0);

    /* Another failure on m0 doubles cooldown: 5000 -> 10000ms */
    kira_mirror_report_failure(&pool, m0, 16000ULL);
    check_cond("3rd consecutive failure doubles cooldown to 10000ms (until 26000ms)",
               pool.entries[m0].consecutive_failures == 3U &&
               pool.entries[m0].cooldown_until_ms == 26000ULL);

    /* 4th failure doubles to 20000ms; 5th failure caps at max_cooldown_ms (20000ms) */
    kira_mirror_report_failure(&pool, m0, 26000ULL);
    check_cond("4th consecutive failure doubles cooldown to 20000ms (until 46000ms)",
               pool.entries[m0].cooldown_until_ms == 46000ULL);
    kira_mirror_report_failure(&pool, m0, 46000ULL);
    check_cond("5th consecutive failure caps cooldown at max_cooldown_ms=20000ms",
               pool.entries[m0].cooldown_until_ms == 66000ULL);

    /* Report success on m0 at t=66000ms with observed_rtt=55ms:
       EWMA = (3*15 + 55 + 2) / 4 = 102 / 4 = 25ms, failures & cooldown reset */
    check_cond("Success resets failures/cooldown and updates EWMA RTT (15 -> 25ms)",
               kira_mirror_report_success(&pool, m0, 55U, 66000ULL) == KIRA_MIRROR_OK &&
               pool.entries[m0].consecutive_failures == 0U &&
               pool.entries[m0].cooldown_until_ms == 0ULL &&
               pool.entries[m0].rtt_ms == 25U &&
               pool.entries[m0].total_successes == 1U);
}

/* 4. SemVer 2.0.0 parsing & comparison */
static void test_semver_parse_and_compare(void) {
    kira_mirror_semver_t a, b;

    check_cond("Parse 2.0.0 and v2.0.0 equal",
               kira_mirror_semver_parse("2.0.0", &a) == KIRA_MIRROR_OK &&
               kira_mirror_semver_parse("v2.0.0", &b) == KIRA_MIRROR_OK &&
               kira_mirror_semver_compare(&a, &b) == 0);

    check_cond("Release 2.0.0 > prerelease 2.0.0-beta.1",
               kira_mirror_semver_parse("2.0.0", &a) == KIRA_MIRROR_OK &&
               kira_mirror_semver_parse("2.0.0-beta.1", &b) == KIRA_MIRROR_OK &&
               kira_mirror_semver_compare(&a, &b) > 0);

    check_cond("Numeric prerelease precedence: 2.0.0-beta.2 < 2.0.0-beta.10",
               kira_mirror_semver_parse("2.0.0-beta.2", &a) == KIRA_MIRROR_OK &&
               kira_mirror_semver_parse("2.0.0-beta.10", &b) == KIRA_MIRROR_OK &&
               kira_mirror_semver_compare(&a, &b) < 0);

    check_cond("Build metadata ignored in precedence: 2.0.0+001 == 2.0.0+20261207",
               kira_mirror_semver_parse("2.0.0+001", &a) == KIRA_MIRROR_OK &&
               kira_mirror_semver_parse("2.0.0+20261207", &b) == KIRA_MIRROR_OK &&
               kira_mirror_semver_compare(&a, &b) == 0);

    check_cond("Reject invalid semver strings",
               kira_mirror_semver_parse("01.2.3", &a) == KIRA_MIRROR_ERR_INVALID_SEMVER &&
               kira_mirror_semver_parse("2.0", &a) == KIRA_MIRROR_ERR_INVALID_SEMVER &&
               kira_mirror_semver_parse("2.0.0-", &a) == KIRA_MIRROR_ERR_INVALID_SEMVER &&
               kira_mirror_semver_parse("2.0.0-beta..1", &a) == KIRA_MIRROR_ERR_INVALID_SEMVER);
}

static const char *SAMPLE_MANIFEST =
    "# KiraOS v2.0.0 OTA & KiraStore Channel Manifest\r\n"
    "manifest_version = 1\r\n"
    "generated_at = 2026-12-07T00:00:00Z\r\n"
    "min_updater_version = 1.8.0\r\n"
    "\r\n"
    "[channel:stable]\r\n"
    "version = 2.0.0\r\n"
    "build_id = 20261207.1\r\n"
    "artifact_url = /ota/stable/kiraos-2.0.0.img\r\n"
    "delta_url = /ota/stable/kiraos-1.9.0-to-2.0.0.kdlt\r\n"
    "sha256 = A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556677889900AABBCCDDEEFF\r\n"
    "size_bytes = 524288000\r\n"
    "min_from_version = 1.9.0\r\n"
    "rollout_percent = 100\r\n"
    "mandatory = false\r\n"
    "released_at = 2026-12-07T00:00:00Z\r\n"
    "\r\n"
    "[channel:beta]\r\n"
    "version = 2.1.0-beta.1\r\n"
    "build_id = 20261207.beta1\r\n"
    "artifact_url = /ota/beta/kiraos-2.1.0-beta.1.img\r\n"
    "sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n"
    "size_bytes = 536870912\r\n"
    "rollout_percent = 25\r\n"
    "mandatory = false\r\n"
    "released_at = 2026-12-07T01:00:00Z\r\n"
    "\r\n"
    "[channel:nightly]\r\n"
    "version = 2.1.0-nightly.20261207\r\n"
    "build_id = 20261207.nightly\r\n"
    "artifact_url = /ota/nightly/kiraos-2.1.0-nightly.20261207.img\r\n"
    "sha256 = ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\r\n"
    "size_bytes = 540000000\r\n"
    "rollout_percent = 10\r\n"
    "mandatory = true\r\n"
    "released_at = 2026-12-07T02:00:00Z\r\n"
    "\r\n"
    "; Bootstrap CDN mirrors\r\n"
    "[mirror]\r\n"
    "url = https://ap-south.cdn.kiraos.dev/\r\n"
    "region = ap-south\r\n"
    "rtt_ms = 18\r\n"
    "tls_required = true\r\n"
    "\r\n"
    "[mirror]\r\n"
    "url = https://eu-central.cdn.kiraos.dev\r\n"
    "region = eu-central\r\n"
    "rtt_ms = 42\r\n"
    "tls_required = true\r\n";

/* 5. Channel manifest parsing, validation & mirror import */
static void test_manifest_parsing(void) {
    kira_channel_manifest_t m;
    int rc = kira_manifest_parse(SAMPLE_MANIFEST, strlen(SAMPLE_MANIFEST), &m);
    check_cond("Parse valid multi-channel manifest with CRLF & comments",
               rc == KIRA_MIRROR_OK &&
               m.manifest_version == 1U &&
               strcmp(m.generated_at, "2026-12-07T00:00:00Z") == 0 &&
               m.has_min_updater &&
               m.min_updater_version.major == 1U && m.min_updater_version.minor == 8U);

    check_cond("Stable channel parsed with lowercase-normalized SHA-256",
               m.channels[KIRA_CHANNEL_STABLE].present &&
               strcmp(m.channels[KIRA_CHANNEL_STABLE].version_str, "2.0.0") == 0 &&
               strcmp(m.channels[KIRA_CHANNEL_STABLE].sha256,
                      "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff") == 0 &&
               m.channels[KIRA_CHANNEL_STABLE].size_bytes == 524288000ULL &&
               m.channels[KIRA_CHANNEL_STABLE].rollout_percent == 100U);

    check_cond("Beta & Nightly channels parsed accurately",
               m.channels[KIRA_CHANNEL_BETA].present &&
               m.channels[KIRA_CHANNEL_BETA].rollout_percent == 25U &&
               m.channels[KIRA_CHANNEL_NIGHTLY].present &&
               m.channels[KIRA_CHANNEL_NIGHTLY].mandatory == true);

    check_cond("Parsed 2 bootstrap mirrors from manifest",
               m.manifest_mirror_count == 2U &&
               strcmp(m.manifest_mirrors[0].url, "https://ap-south.cdn.kiraos.dev") == 0 &&
               m.manifest_mirrors[0].rtt_ms == 18U);

    /* Import into mirror pool */
    kira_mirror_pool_t pool;
    kira_mirror_pool_init(&pool);
    size_t imported = kira_mirror_import_from_manifest(&pool, &m);
    check_cond("Import manifest mirrors into pool returns 2",
               imported == 2U && pool.count == 2U);

    /* Malformed manifest tests */
    const char *bad_hash =
        "manifest_version = 1\n"
        "[channel:stable]\n"
        "version = 2.0.0\n"
        "artifact_url = /ota/kira.img\n"
        "sha256 = deadbeef\n"
        "size_bytes = 1024\n";
    check_cond("Reject manifest with invalid SHA-256 length",
               kira_manifest_parse(bad_hash, strlen(bad_hash), &m) == KIRA_MIRROR_ERR_INVALID_HASH);

    const char *bad_tls_mirror =
        "manifest_version = 1\n"
        "[channel:stable]\n"
        "version = 2.0.0\n"
        "artifact_url = /ota/kira.img\n"
        "sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "size_bytes = 1024\n"
        "[mirror]\n"
        "url = http://insecure.cdn.kiraos.dev\n"
        "tls_required = true\n";
    check_cond("Reject manifest with http:// mirror when tls_required=true",
               kira_manifest_parse(bad_tls_mirror, strlen(bad_tls_mirror), &m) == KIRA_MIRROR_ERR_TLS_REQUIRED);

    const char *dup_chan =
        "manifest_version = 1\n"
        "[channel:stable]\n"
        "version = 2.0.0\n"
        "artifact_url = /a.img\n"
        "sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "size_bytes = 100\n"
        "[channel:stable]\n"
        "version = 2.0.1\n";
    check_cond("Reject manifest with duplicate [channel:stable] section",
               kira_manifest_parse(dup_chan, strlen(dup_chan), &m) == KIRA_MIRROR_ERR_PARSE);

    const char *bad_rollout =
        "manifest_version = 1\n"
        "[channel:beta]\n"
        "version = 2.1.0-beta.1\n"
        "artifact_url = /b.img\n"
        "sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "size_bytes = 100\n"
        "rollout_percent = 105\n";
    check_cond("Reject manifest with rollout_percent > 100",
               kira_manifest_parse(bad_rollout, strlen(bad_rollout), &m) == KIRA_MIRROR_ERR_PARSE);
}

/* 6. End-to-end Release Channel Manager & Mirror Failover Update Planning */
static void test_channel_manager_and_update_plan(void) {
    kira_channel_manager_t mgr;
    kira_mirror_pool_t pool;
    kira_mirror_pool_init(&pool);

    check_cond("Initialize channel manager on stable v1.9.0 (bucket 50)",
               kira_channel_manager_init(&mgr, KIRA_CHANNEL_STABLE, "1.9.0", 50U) == KIRA_MIRROR_OK);

    check_cond("Load manifest into channel manager",
               kira_channel_manager_load_manifest(&mgr, SAMPLE_MANIFEST, strlen(SAMPLE_MANIFEST)) == KIRA_MIRROR_OK);

    kira_mirror_import_from_manifest(&pool, &mgr.manifest);

    kira_update_plan_t plan;
    check_cond("Plan stable update 1.9.0 -> 2.0.0 picks ap-south mirror & resolves full + delta URLs",
               kira_channel_plan_update(&mgr, &pool, 1000ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_AVAILABLE &&
               strcmp(plan.target_version, "2.0.0") == 0 &&
               strcmp(plan.download_url, "https://ap-south.cdn.kiraos.dev/ota/stable/kiraos-2.0.0.img") == 0 &&
               strcmp(plan.delta_url, "https://ap-south.cdn.kiraos.dev/ota/stable/kiraos-1.9.0-to-2.0.0.kdlt") == 0 &&
               plan.mirror_index == 0U);

    /* Fail ap-south mirror twice -> enters cooldown -> update planner automatically uses eu-central */
    kira_mirror_report_failure(&pool, 0U, 1000ULL);
    kira_mirror_report_failure(&pool, 0U, 1100ULL);
    check_cond("After ap-south cooldown, update planner automatically fails over to eu-central",
               kira_channel_plan_update(&mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_AVAILABLE &&
               plan.mirror_index == 1U &&
               strcmp(plan.download_url, "https://eu-central.cdn.kiraos.dev/ota/stable/kiraos-2.0.0.img") == 0);

    /* Switch to beta (rollout_percent=25): bucket 50 is deferred */
    kira_channel_manager_set_channel(&mgr, KIRA_CHANNEL_BETA);
    check_cond("Beta channel defers update for rollout_bucket=50 (rollout_percent=25)",
               kira_channel_plan_update(&mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_DEFERRED_ROLLOUT);

    /* Device in bucket 10 receives beta update */
    mgr.rollout_bucket = 10U;
    check_cond("Beta channel delivers update for rollout_bucket=10 (rollout_percent=25)",
               kira_channel_plan_update(&mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_AVAILABLE &&
               strcmp(plan.target_version, "2.1.0-beta.1") == 0);

    /* Nightly is mandatory=true so even bucket 95 receives it */
    mgr.rollout_bucket = 95U;
    kira_channel_manager_set_channel(&mgr, KIRA_CHANNEL_NIGHTLY);
    check_cond("Nightly mandatory update bypasses rollout gate for bucket 95",
               kira_channel_plan_update(&mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_AVAILABLE &&
               plan.mandatory == true);

    /* min_from_version gate: v1.8.0 cannot jump directly to stable v2.0.0 (requires >= 1.9.0) */
    kira_channel_manager_t old_mgr;
    kira_channel_manager_init(&old_mgr, KIRA_CHANNEL_STABLE, "1.8.0", 0U);
    kira_channel_manager_load_manifest(&old_mgr, SAMPLE_MANIFEST, strlen(SAMPLE_MANIFEST));
    check_cond("min_from_version blocks direct upgrade from 1.8.0 to 2.0.0",
               kira_channel_plan_update(&old_mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_BLOCKED_MIN_VERSION);

    /* Downgrade policy: installed 2.1.0-nightly.20261207 switching back to stable 2.0.0 */
    kira_channel_manager_t dg_mgr;
    kira_channel_manager_init(&dg_mgr, KIRA_CHANNEL_STABLE, "2.1.0-nightly.20261207", 0U);
    kira_channel_manager_load_manifest(&dg_mgr, SAMPLE_MANIFEST, strlen(SAMPLE_MANIFEST));
    check_cond("Downgrade blocked by default (reports UP_TO_DATE)",
               kira_channel_plan_update(&dg_mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_UP_TO_DATE);

    kira_channel_manager_set_allow_downgrade(&dg_mgr, true);
    check_cond("Downgrade allowed when allow_downgrade=true (reports DOWNGRADE_AVAILABLE)",
               kira_channel_plan_update(&dg_mgr, &pool, 1500ULL, &plan) == KIRA_MIRROR_OK &&
               plan.status == KIRA_UPDATE_DOWNGRADE_AVAILABLE &&
               strcmp(plan.target_version, "2.0.0") == 0);

    /* Channel string round-trip */
    kira_release_channel_t ch = KIRA_CHANNEL_STABLE;
    check_cond("Channel enum/string conversions work for stable/beta/nightly",
               strcmp(kira_channel_to_str(KIRA_CHANNEL_STABLE), "stable") == 0 &&
               strcmp(kira_channel_to_str(KIRA_CHANNEL_BETA), "beta") == 0 &&
               strcmp(kira_channel_to_str(KIRA_CHANNEL_NIGHTLY), "nightly") == 0 &&
               kira_channel_parse("BETA", &ch) == KIRA_MIRROR_OK && ch == KIRA_CHANNEL_BETA &&
               kira_channel_parse("invalid", &ch) == KIRA_MIRROR_ERR_NOT_FOUND);
}

int main(void) {
    printf("=== KiraOS v2.0.0 OTA & KiraStore Mirror Ranker & Channel Manager Tests ===\n");
    test_pool_crud_and_tls();
    test_ranking_and_region_affinity();
    test_failover_backoff_and_recovery();
    test_semver_parse_and_compare();
    test_manifest_parsing();
    test_channel_manager_and_update_plan();

    printf("\nResult: %d/%d passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
