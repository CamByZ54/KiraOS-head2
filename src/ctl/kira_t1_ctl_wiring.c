#include "kira_t1_ctl_wiring.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_rundown.h"
#include "kira_scx_guard.h"
#include "kira_scx_watch.h"

/* Declared extern to avoid header coupling with concurrent Team 1 work. */
extern int kira_mach_cap_selftest(void);
extern int kira_w41_t1_ctl_run_all(void);
extern int kira_w41_t1_ctl_format_json(char *buf, size_t cap);
extern int kira_w45_t1_ctl_run_all(void);
extern int kira_w45_t1_ctl_status_json(char *buf, size_t cap);

/* Cross-OS core subsystems selftests. */
extern int kira_proc_sandbox_selftest(void);
extern int kira_dev_tree_selftest(void);
extern int kira_trace_ring_selftest(void);
extern int kira_utf_nls_selftest(void);
extern int kira_boot_handoff_selftest(void);
extern int kira_pki_trust_selftest(void);
extern int kira_clock_sched_selftest(void);
extern int kira_blk_cache_selftest(void);

typedef struct {
    bool scx_guard_ok;
    bool scx_watch_ok;
    bool rundown_ok;
    bool mach_cap_ok;
    bool fallback_valid;
    bool all_ok;
    char fallback_json[256];
} kira_w39_probe_t;

typedef struct {
    bool proc_sandbox_ok;
    bool dev_tree_ok;
    bool trace_ring_ok;
    bool utf_nls_ok;
    bool boot_handoff_ok;
    bool pki_trust_ok;
    bool clock_sched_ok;
    bool blk_cache_ok;
    bool all_ok;
} kira_core_probe_t;

static bool probe_scx_guard(char *fb_buf, size_t fb_sz, bool *fb_valid_out) {
    kira_scx_guard_cfg_t cfg;
    kira_scx_guard_t guard;
    kira_scx_action_t action = KIRA_SCX_ACTION_NONE;

    if (fb_valid_out) {
        *fb_valid_out = false;
    }
    if (fb_buf && fb_sz > 0U) {
        fb_buf[0] = '\0';
    }

    kira_scx_guard_default_cfg(&cfg);
    if (kira_scx_guard_init(&guard, &cfg) != KIRA_SCX_OK) {
        return false;
    }

    kira_scx_sample_t healthy = {
        1000U,
        8U * 1024U * 1024U,
        200U,
        50U,
        KIRA_SCX_SYSFS_ENABLED
    };
    if (kira_scx_guard_step(&guard, &healthy, &action) != KIRA_SCX_OK ||
        action != KIRA_SCX_ACTION_KEEP_SCX) {
        return false;
    }

    kira_scx_sample_t breach = {
        2000U,
        cfg.max_rss_bytes + 1U,
        250U,
        40U,
        KIRA_SCX_SYSFS_ENABLED
    };
    if (kira_scx_guard_step(&guard, &breach, &action) != KIRA_SCX_OK ||
        action != KIRA_SCX_FALLBACK_EEVDF ||
        guard.last_reason != KIRA_SCX_REASON_RSS_CEILING) {
        return false;
    }

    int n = kira_scx_guard_format_fallback(&guard, fb_buf, fb_sz);
    if (n <= 0 || (size_t)n >= fb_sz ||
        strstr(fb_buf, "KIRA_SCX_FALLBACK_EEVDF") == NULL) {
        return false;
    }
    if (fb_valid_out) {
        *fb_valid_out = true;
    }

    return (kira_scx_guard_selftest() == 0);
}

static bool probe_rundown(void) {
    kira_rundown_ref_t ref;

    kira_rundown_init(&ref);
    if (kira_rundown_is_active(&ref) || kira_rundown_active_count(&ref) != 0U) {
        return false;
    }
    if (!kira_rundown_acquire(&ref)) {
        return false;
    }
    if (kira_rundown_active_count(&ref) != 1U) {
        (void)kira_rundown_release(&ref);
        return false;
    }
    if (kira_rundown_release(&ref) != KIRA_RUNDOWN_OK) {
        return false;
    }
    if (kira_rundown_wait_for_release(&ref) != KIRA_RUNDOWN_OK) {
        return false;
    }
    if (!kira_rundown_is_active(&ref) || kira_rundown_acquire(&ref)) {
        return false;
    }
    if (kira_rundown_reinit(&ref) != KIRA_RUNDOWN_OK) {
        return false;
    }

    return (kira_rundown_selftest() == 0);
}

static void run_w39_probe(kira_w39_probe_t *out) {
    memset(out, 0, sizeof(*out));
    out->scx_guard_ok = probe_scx_guard(out->fallback_json,
                                        sizeof(out->fallback_json),
                                        &out->fallback_valid);
    out->scx_watch_ok = (kira_scx_watch_selftest() == 0);
    out->rundown_ok   = probe_rundown();
    out->mach_cap_ok  = (kira_mach_cap_selftest() == 0);
    out->all_ok       = out->scx_guard_ok &&
                        out->scx_watch_ok &&
                        out->rundown_ok &&
                        out->mach_cap_ok;
}

static void run_core_probe(kira_core_probe_t *out) {
    memset(out, 0, sizeof(*out));
    out->proc_sandbox_ok = (kira_proc_sandbox_selftest() == 0);
    out->dev_tree_ok     = (kira_dev_tree_selftest() == 0);
    out->trace_ring_ok   = (kira_trace_ring_selftest() == 0);
    out->utf_nls_ok      = (kira_utf_nls_selftest() == 0);
    out->boot_handoff_ok = (kira_boot_handoff_selftest() == 0);
    out->pki_trust_ok    = (kira_pki_trust_selftest() == 0);
    out->clock_sched_ok  = (kira_clock_sched_selftest() == 0);
    out->blk_cache_ok    = (kira_blk_cache_selftest() == 0);
    out->all_ok = out->proc_sandbox_ok && out->dev_tree_ok &&
                  out->trace_ring_ok   && out->utf_nls_ok &&
                  out->boot_handoff_ok && out->pki_trust_ok &&
                  out->clock_sched_ok  && out->blk_cache_ok;
}

int kira_ctl_cmd_w39_status(int argc, char **argv) {
    (void)argc;
    (void)argv;

    kira_w39_probe_t res;
    run_w39_probe(&res);

    printf("{\"ok\":%s,\"wave\":\"W39-T1\","
           "\"scx_guard\":{\"pass\":%s,\"fallback\":%s},"
           "\"scx_watch\":{\"pass\":%s},"
           "\"rundown\":{\"pass\":%s},"
           "\"mach_cap\":{\"pass\":%s}}\n",
           res.all_ok ? "true" : "false",
           res.scx_guard_ok ? "true" : "false",
           res.fallback_valid ? res.fallback_json : "null",
           res.scx_watch_ok ? "true" : "false",
           res.rundown_ok ? "true" : "false",
           res.mach_cap_ok ? "true" : "false");

    return res.all_ok ? 0 : 1;
}

int kira_ctl_cmd_core_status(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") != 0) {
            fprintf(stderr, "[kira-ctl] Unknown option for core-status: %s\n", argv[i]);
            return 1;
        }
    }

    kira_core_probe_t res;
    run_core_probe(&res);

    printf("{\"subsystem\":\"core\",\"modules\":8,"
           "\"proc_sandbox\":%s,\"dev_tree\":%s,"
           "\"trace_ring\":%s,\"utf_nls\":%s,"
           "\"boot_handoff\":%s,\"pki_trust\":%s,"
           "\"clock_sched\":%s,\"blk_cache\":%s,"
           "\"all_ok\":%s}\n",
           res.proc_sandbox_ok ? "true" : "false",
           res.dev_tree_ok     ? "true" : "false",
           res.trace_ring_ok   ? "true" : "false",
           res.utf_nls_ok      ? "true" : "false",
           res.boot_handoff_ok ? "true" : "false",
           res.pki_trust_ok    ? "true" : "false",
           res.clock_sched_ok  ? "true" : "false",
           res.blk_cache_ok    ? "true" : "false",
           res.all_ok          ? "true" : "false");

    return res.all_ok ? 0 : 1;
}

int kira_ctl_w39_selftest(void) {
    kira_w39_probe_t res;
    run_w39_probe(&res);

    if (!res.all_ok) {
        fprintf(stderr,
                "[kira-ctl] SELFTEST FAIL: W39-T1 wiring "
                "(scx_guard=%d scx_watch=%d rundown=%d mach_cap=%d)\n",
                res.scx_guard_ok ? 1 : 0,
                res.scx_watch_ok ? 1 : 0,
                res.rundown_ok ? 1 : 0,
                res.mach_cap_ok ? 1 : 0);
        return -1;
    }

    if (kira_w41_t1_ctl_run_all() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: W41-T1 wiring failed\n");
        return -2;
    }
    if (kira_w45_t1_ctl_run_all() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: W45-T1 wiring failed\n");
        return -3;
    }

    kira_core_probe_t core_res;
    run_core_probe(&core_res);
    if (!core_res.all_ok) {
        fprintf(stderr,
                "[kira-ctl] SELFTEST FAIL: core subsystems "
                "(proc_sandbox=%d dev_tree=%d trace_ring=%d utf_nls=%d "
                "boot_handoff=%d pki_trust=%d clock_sched=%d blk_cache=%d)\n",
                core_res.proc_sandbox_ok ? 1 : 0,
                core_res.dev_tree_ok ? 1 : 0,
                core_res.trace_ring_ok ? 1 : 0,
                core_res.utf_nls_ok ? 1 : 0,
                core_res.boot_handoff_ok ? 1 : 0,
                core_res.pki_trust_ok ? 1 : 0,
                core_res.clock_sched_ok ? 1 : 0,
                core_res.blk_cache_ok ? 1 : 0);
        return -4;
    }
    printf("[kira-ctl] CORE-SUBSYSTEMS PASS "
           "(proc_sandbox+dev_tree+trace_ring+utf_nls+boot_handoff+pki_trust+clock_sched+blk_cache)\n");
    printf("[kira-ctl] RFC-W39+W41+W45-T1 WIRING PASS (scx_guard+scx_watch+rundown+mach_cap+w41_t1+w45_t1)\n");
    return 0;
}

int kira_ctl_cmd_w41_status(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char buf[256];
    int rc = kira_w41_t1_ctl_format_json(buf, sizeof(buf));
    if (rc <= 0) {
        printf("{\"wave\":41,\"team\":1,\"all_ok\":false}\n");
        return 1;
    }
    printf("%s\n", buf);
    return 0;
}

int kira_ctl_cmd_w45_status(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char buf[256];
    int rc = kira_w45_t1_ctl_status_json(buf, sizeof(buf));
    if (rc <= 0) {
        printf("{\"wave\":45,\"team\":1,\"all_ok\":false}\n");
        return 1;
    }
    printf("%s\n", buf);
    return 0;
}
