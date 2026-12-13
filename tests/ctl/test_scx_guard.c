#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "kira_scx_guard.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); g_fail++; } \
} while (0)

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_sysfs_parser(void) {
    kira_scx_sysfs_state_t st = KIRA_SCX_SYSFS_INVALID;

    CHECK(kira_scx_parse_sysfs_state("enabled\n", 8u, &st) == KIRA_SCX_OK &&
          st == KIRA_SCX_SYSFS_ENABLED, "parse enabled");
    CHECK(kira_scx_parse_sysfs_state("  disabled\r\n", 12u, &st) == KIRA_SCX_OK &&
          st == KIRA_SCX_SYSFS_DISABLED, "parse disabled with ws");
    CHECK(kira_scx_parse_sysfs_state("\tenabling ", 10u, &st) == KIRA_SCX_OK &&
          st == KIRA_SCX_SYSFS_ENABLING, "parse enabling");
    CHECK(kira_scx_parse_sysfs_state("disabling", 9u, &st) == KIRA_SCX_OK &&
          st == KIRA_SCX_SYSFS_DISABLING, "parse disabling");

    /* Malformed / adversarial buffers */
    CHECK(kira_scx_parse_sysfs_state(NULL, 5u, &st) == KIRA_SCX_ERR_MALFORMED, "NULL buf");
    CHECK(kira_scx_parse_sysfs_state("enabled", 7u, NULL) == KIRA_SCX_ERR_ARG, "NULL out");
    CHECK(kira_scx_parse_sysfs_state("", 0u, &st) == KIRA_SCX_ERR_MALFORMED, "empty buf");
    CHECK(kira_scx_parse_sysfs_state("   \t\r\n", 6u, &st) == KIRA_SCX_ERR_MALFORMED, "ws only");
    CHECK(kira_scx_parse_sysfs_state("enabled\0foo", 11u, &st) == KIRA_SCX_ERR_MALFORMED, "embedded NUL");
    CHECK(kira_scx_parse_sysfs_state("enabled\x01", 8u, &st) == KIRA_SCX_ERR_MALFORMED, "control char");
    CHECK(kira_scx_parse_sysfs_state("enabled\x7f", 8u, &st) == KIRA_SCX_ERR_MALFORMED, "DEL char");
    CHECK(kira_scx_parse_sysfs_state("enabled\x80", 8u, &st) == KIRA_SCX_ERR_MALFORMED, "high byte");
    CHECK(kira_scx_parse_sysfs_state("ENABLED", 7u, &st) == KIRA_SCX_ERR_MALFORMED, "uppercase rejected");
    CHECK(kira_scx_parse_sysfs_state("enabled_x", 9u, &st) == KIRA_SCX_ERR_MALFORMED, "suffix smuggling");
    CHECK(kira_scx_parse_sysfs_state("enable", 6u, &st) == KIRA_SCX_ERR_MALFORMED, "truncated token");

    char huge[80];
    memset(huge, ' ', sizeof(huge));
    memcpy(huge, "enabled", 7u);
    CHECK(kira_scx_parse_sysfs_state(huge, 65u, &st) == KIRA_SCX_ERR_MALFORMED, "len > KIRA_SCX_SYSFS_MAX_LEN");
    CHECK(kira_scx_parse_sysfs_state(huge, SIZE_MAX, &st) == KIRA_SCX_ERR_MALFORMED, "SIZE_MAX len");

    /* Real filesystem read + O_NOFOLLOW symlink rejection */
    CHECK(kira_scx_guard_read_sysfs("/tmp/kira_nonexistent_scx_root_99", &st) == KIRA_SCX_ERR_IO,
          "missing sysfs root returns ERR_IO");

    char dir[] = "/tmp/kira_scx_guard_t_XXXXXX";
    char p[256], sym_target[256];
    CHECK(mkdtemp(dir) != NULL, "mkdtemp");
    snprintf(p, sizeof(p), "%s/kernel", dir);
    CHECK(mkdir(p, 0700) == 0, "mkdir kernel");
    snprintf(p, sizeof(p), "%s/kernel/sched_ext", dir);
    CHECK(mkdir(p, 0700) == 0, "mkdir sched_ext");
    snprintf(p, sizeof(p), "%s/kernel/sched_ext/state", dir);

    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "create state file");
    if (fd >= 0) {
        ssize_t w = write(fd, "enabled\n", 8u);
        (void)w;
        close(fd);
    }
    CHECK(kira_scx_guard_read_sysfs(dir, &st) == KIRA_SCX_OK &&
          st == KIRA_SCX_SYSFS_ENABLED, "read_sysfs valid enabled");

    /* Overlong file > 64 bytes rejected */
    fd = open(p, O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t w = write(fd, huge, 70u);
        (void)w;
        close(fd);
    }
    CHECK(kira_scx_guard_read_sysfs(dir, &st) == KIRA_SCX_ERR_MALFORMED,
          "read_sysfs rejects oversized sysfs file");

    /* Symlink rejected via O_NOFOLLOW */
    unlink(p);
    snprintf(sym_target, sizeof(sym_target), "%s/target", dir);
    fd = open(sym_target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t w = write(fd, "enabled\n", 8u);
        (void)w;
        close(fd);
    }
    CHECK(symlink(sym_target, p) == 0, "create symlink");
    CHECK(kira_scx_guard_read_sysfs(dir, &st) == KIRA_SCX_ERR_IO,
          "read_sysfs rejects symlink with O_NOFOLLOW");

    unlink(p);
    unlink(sym_target);
    snprintf(p, sizeof(p), "%s/kernel/sched_ext", dir); rmdir(p);
    snprintf(p, sizeof(p), "%s/kernel", dir); rmdir(p);
    rmdir(dir);
}

static void test_watchdog_state_machine(void) {
    kira_scx_guard_t g;
    kira_scx_guard_cfg_t bad;
    kira_scx_action_t act = KIRA_SCX_ACTION_NONE;

    /* Invalid init args */
    CHECK(kira_scx_guard_init(NULL, NULL) == KIRA_SCX_ERR_ARG, "init NULL guard");
    kira_scx_guard_default_cfg(&bad);
    bad.max_rss_bytes = 0u;
    CHECK(kira_scx_guard_init(&g, &bad) == KIRA_SCX_ERR_ARG, "init zero max_rss");
    kira_scx_guard_default_cfg(&bad);
    bad.spin_cpu_permille = 1001u;
    CHECK(kira_scx_guard_init(&g, &bad) == KIRA_SCX_ERR_ARG, "init cpu > 1000");

    /* Valid default init */
    CHECK(kira_scx_guard_init(&g, NULL) == KIRA_SCX_OK, "default init");
    CHECK(g.state == KIRA_SCX_STATE_IDLE, "starts IDLE");

    /* NULL / invalid step args */
    kira_scx_sample_t s = { 100u, 1024u * 1024u, 100u, 10u, KIRA_SCX_SYSFS_ENABLED };
    CHECK(kira_scx_guard_step(NULL, &s, &act) == KIRA_SCX_ERR_ARG, "step NULL guard");
    CHECK(kira_scx_guard_step(&g, NULL, &act) == KIRA_SCX_ERR_ARG, "step NULL sample");
    CHECK(kira_scx_guard_step(&g, &s, NULL) == KIRA_SCX_ERR_ARG, "step NULL out");
    s.cpu_permille = 1001u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_ERR_ARG, "step cpu > 1000");
    s.cpu_permille = 100u;
    s.sysfs_state = KIRA_SCX_SYSFS_INVALID;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_ERR_MALFORMED, "step invalid sysfs");

    /* Exact boundary: rss == max_rss is allowed, rss == max_rss + 1 trips immediately */
    s.sysfs_state = KIRA_SCX_SYSFS_ENABLED;
    s.rss_bytes = KIRA_SCX_DEFAULT_MAX_RSS_BYTES;
    s.timestamp_ms = 1000u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_ACTION_KEEP_SCX && g.state == KIRA_SCX_STATE_HEALTHY,
          "exact 64 MiB ceiling allowed");

    /* Backwards timestamp rejected */
    s.timestamp_ms = 999u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_ERR_ARG, "backwards timestamp rejected");

    /* RSS shrink does not underflow */
    s.timestamp_ms = 2000u;
    s.rss_bytes = 4u * 1024u * 1024u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK && g.last_rss_delta == 0u,
          "rss shrink yields 0 delta");

    /* Sustained per-window RSS leak delta (3 ticks > 8 MiB each) */
    s.timestamp_ms = 3000u; s.rss_bytes = 14u * 1024u * 1024u; /* +10 MiB */
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_ACTION_WARN && g.rss_growth_streak == 1u, "leak tick 1 -> WARN");
    s.timestamp_ms = 4000u; s.rss_bytes = 24u * 1024u * 1024u; /* +10 MiB */
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_ACTION_WARN && g.rss_growth_streak == 2u, "leak tick 2 -> WARN");
    /* One calm tick decays streak by 1 (hysteresis) */
    s.timestamp_ms = 5000u; s.rss_bytes = 25u * 1024u * 1024u; /* +1 MiB */
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_ACTION_WARN && g.rss_growth_streak == 1u, "hysteresis decay to 1");
    /* Two more leak ticks reach threshold 3 -> KIRA_SCX_FALLBACK_EEVDF */
    s.timestamp_ms = 6000u; s.rss_bytes = 35u * 1024u * 1024u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK && act == KIRA_SCX_ACTION_WARN, "leak tick 2b");
    s.timestamp_ms = 7000u; s.rss_bytes = 45u * 1024u * 1024u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_FALLBACK_EEVDF &&
          g.last_reason == KIRA_SCX_REASON_RSS_LEAK_DELTA &&
          g.trip_count == 1u && g.cooldown_target == 6u,
          "sustained RSS leak trips KIRA_SCX_FALLBACK_EEVDF");

    /* Hysteresis recovery: 5 clean ticks + 1 dirty tick resets healthy_streak */
    s.rss_bytes = 8u * 1024u * 1024u;
    for (int i = 0; i < 5; i++) {
        s.timestamp_ms += 1000u;
        CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_FALLBACK_EEVDF, "still in cooldown");
    }
    CHECK(g.healthy_streak == 5u, "healthy streak == 5");
    /* Interrupt cooldown with a spinloop spike */
    s.timestamp_ms += 1000u; s.cpu_permille = 990u; s.dispatch_delta = 0u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_FALLBACK_EEVDF && g.healthy_streak == 0u,
          "dirty sample resets recovery streak");

    /* Now 6 consecutive clean ticks complete recovery */
    s.cpu_permille = 150u; s.dispatch_delta = 40u;
    for (int i = 0; i < 5; i++) {
        s.timestamp_ms += 1000u;
        CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_FALLBACK_EEVDF, "cooldown tick");
    }
    s.timestamp_ms += 1000u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_ACTION_ALLOW_REENABLE &&
          g.state == KIRA_SCX_STATE_HEALTHY,
          "6 clean ticks allow re-enable");

    /* 100% CPU WITH dispatch progress must NOT trip spinloop */
    s.cpu_permille = 1000u; s.dispatch_delta = 5u;
    for (int i = 0; i < 10; i++) {
        s.timestamp_ms += 1000u;
        CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_ACTION_KEEP_SCX, "busy CPU with progress stays healthy");
    }

    /* Sustained spinloop (5 ticks >= 950 permille with dispatch_delta == 0) */
    s.cpu_permille = 960u; s.dispatch_delta = 0u;
    for (int i = 0; i < 4; i++) {
        s.timestamp_ms += 1000u;
        CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_ACTION_WARN, "spinloop warn tick");
    }
    s.timestamp_ms += 1000u;
    CHECK(kira_scx_guard_step(&g, &s, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_FALLBACK_EEVDF &&
          g.last_reason == KIRA_SCX_REASON_SPINLOOP_STALL &&
          g.trip_count == 2u && g.cooldown_target == 12u,
          "5th spinloop tick trips fallback with 2x backoff cooldown (12)");
}

static void test_flap_storm_and_fuzz(void) {
    kira_scx_guard_t g;
    kira_scx_guard_cfg_t cfg;
    kira_scx_action_t act = KIRA_SCX_ACTION_NONE;
    char json[256];

    kira_scx_guard_default_cfg(&cfg);
    cfg.recovery_ticks = 2u;
    cfg.max_cooldown_ticks = 16u;
    cfg.max_flaps_before_lockout = 4u;
    CHECK(kira_scx_guard_init(&g, &cfg) == KIRA_SCX_OK, "flap test init");

    uint64_t ts = 1000u;
    /* Drive 4 trips to trigger permanent EEVDF flap lockout */
    for (uint32_t trip = 1u; trip <= 4u; trip++) {
        kira_scx_sample_t bad = { ts += 100u, cfg.max_rss_bytes + 4096u, 500u, 10u, KIRA_SCX_SYSFS_ENABLED };
        CHECK(kira_scx_guard_step(&g, &bad, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_FALLBACK_EEVDF && g.trip_count == trip,
              "flap storm trip");
        if (trip < 4u) {
            uint32_t need = g.cooldown_target;
            for (uint32_t k = 0u; k < need; k++) {
                kira_scx_sample_t ok = { ts += 100u, 1024u, 100u, 20u, KIRA_SCX_SYSFS_ENABLED };
                CHECK(kira_scx_guard_step(&g, &ok, &act) == KIRA_SCX_OK, "recover step");
            }
            CHECK(act == KIRA_SCX_ACTION_ALLOW_REENABLE, "recovered before lockout");
        }
    }
    CHECK(g.latched_eevdf && g.last_reason == KIRA_SCX_REASON_FLAP_LOCKOUT,
          "4th trip latches EEVDF permanently");

    /* 50 clean samples must NOT break the flap-storm latch */
    for (int i = 0; i < 50; i++) {
        kira_scx_sample_t ok = { ts += 100u, 1024u, 50u, 100u, KIRA_SCX_SYSFS_ENABLED };
        CHECK(kira_scx_guard_step(&g, &ok, &act) == KIRA_SCX_OK &&
              act == KIRA_SCX_FALLBACK_EEVDF, "latch stays engaged");
    }

    CHECK(kira_scx_guard_format_fallback(&g, json, sizeof(json)) > 0 &&
          strstr(json, "\"reason\":\"flap_lockout\"") != NULL &&
          strstr(json, "\"latched\":true") != NULL,
          "format_fallback reports flap_lockout");
    CHECK(kira_scx_guard_format_fallback(&g, json, 10u) == KIRA_SCX_ERR_BUF_SMALL,
          "format_fallback rejects tiny buffer");

    /* Explicit reset clears latch while preserving config */
    kira_scx_guard_reset(&g);
    CHECK(!g.latched_eevdf && g.trip_count == 0u && g.cfg.max_flaps_before_lockout == 4u,
          "reset clears latch and keeps cfg");

    /* Integer boundary: UINT64_MAX RSS & timestamp */
    kira_scx_sample_t umax = { UINT64_MAX, UINT64_MAX, 1000u, 0u, KIRA_SCX_SYSFS_ENABLED };
    CHECK(kira_scx_guard_step(&g, &umax, &act) == KIRA_SCX_OK &&
          act == KIRA_SCX_FALLBACK_EEVDF, "UINT64_MAX RSS triggers fallback cleanly");

    /* Deterministic PRNG adversarial fuzz (2,000 iterations) */
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    CHECK(kira_scx_guard_init(&g, NULL) == KIRA_SCX_OK, "fuzz init");
    uint64_t fts = 0u;
    int fuzz_ok = 1;
    for (int i = 0; i < 2000; i++) {
        uint64_t r1 = xorshift64(&rng);
        uint64_t r2 = xorshift64(&rng);
        fts += (r1 & 0xFFu);
        kira_scx_sample_t fs;
        fs.timestamp_ms   = fts;
        fs.rss_bytes      = r2 % (96u * 1024u * 1024u);
        fs.cpu_permille   = (uint32_t)(r1 % 1050u);
        fs.dispatch_delta = (uint32_t)((r1 >> 16) & 3u);
        fs.sysfs_state    = (kira_scx_sysfs_state_t)((r1 >> 24) % 5u);
        bool was_latched  = g.latched_eevdf;
        int rc = kira_scx_guard_step(&g, &fs, &act);
        if (fs.cpu_permille > 1000u) {
            if (rc != KIRA_SCX_ERR_ARG) fuzz_ok = 0;
        } else if (fs.sysfs_state == KIRA_SCX_SYSFS_INVALID) {
            if (rc != KIRA_SCX_ERR_MALFORMED) fuzz_ok = 0;
        } else {
            if (rc != KIRA_SCX_OK) fuzz_ok = 0;
            if (was_latched && act != KIRA_SCX_FALLBACK_EEVDF) fuzz_ok = 0;
        }

        /* Fuzz sysfs parser with arbitrary bytes */
        char fbuf[72];
        size_t flen = (size_t)(r1 % sizeof(fbuf));
        for (size_t j = 0u; j < flen; j++) fbuf[j] = (char)(xorshift64(&rng) & 0xFFu);
        kira_scx_sysfs_state_t fst;
        int prc = kira_scx_parse_sysfs_state(fbuf, flen, &fst);
        if (prc == KIRA_SCX_OK && fst == KIRA_SCX_SYSFS_INVALID) fuzz_ok = 0;
    }
    CHECK(fuzz_ok == 1, "2000-iteration deterministic state-machine + sysfs fuzz invariants");
}

int main(void) {
    CHECK(kira_scx_guard_selftest() == 0, "built-in kira_scx_guard_selftest");
    test_sysfs_parser();
    test_watchdog_state_machine();
    test_flap_storm_and_fuzz();

    printf("test_scx_guard: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
