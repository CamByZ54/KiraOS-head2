#define _POSIX_C_SOURCE 200809L

#include "kira_acpi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define RUN_TEST(fn)                              \
    do {                                          \
        g_tests_run++;                            \
        if ((fn)() == 0) {                        \
            g_tests_passed++;                     \
            printf("  [PASS] %s\n", #fn);         \
        } else {                                  \
            printf("  [FAIL] %s\n", #fn);         \
        }                                         \
    } while (0)

static int write_text_file(const char *path, const char *content) {
    FILE  *fp = fopen(path, "wb");
    size_t len;
    if (!fp) {
        return -1;
    }
    len = strlen(content);
    if (len > 0U && fwrite(content, 1U, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int read_text_file(const char *path, char *buf, size_t buf_sz) {
    FILE  *fp = fopen(path, "rb");
    size_t n;
    if (!fp || buf_sz < 2U) {
        if (fp) {
            fclose(fp);
        }
        return -1;
    }
    n = fread(buf, 1U, buf_sz - 1U, fp);
    fclose(fp);
    buf[n] = '\0';
    return 0;
}

static int test_parse_lid_state_strings(void) {
    kira_acpi_lid_state_t st = KIRA_ACPI_LID_UNKNOWN;

    TEST_ASSERT(kira_acpi_parse_lid_state_str("state:      open\n", &st) == KIRA_ACPI_OK,
                "parse procfs open");
    TEST_ASSERT(st == KIRA_ACPI_LID_OPEN, "state is OPEN");

    TEST_ASSERT(kira_acpi_parse_lid_state_str("state:      closed\n", &st) == KIRA_ACPI_OK,
                "parse procfs closed");
    TEST_ASSERT(st == KIRA_ACPI_LID_CLOSED, "state is CLOSED");

    TEST_ASSERT(kira_acpi_parse_lid_state_str("  STATE :  OPEN \r\n", &st) == KIRA_ACPI_OK,
                "parse case-insensitive with CRLF");
    TEST_ASSERT(st == KIRA_ACPI_LID_OPEN, "case-insensitive OPEN");

    TEST_ASSERT(kira_acpi_parse_lid_state_str("closed", &st) == KIRA_ACPI_OK,
                "parse bare closed");
    TEST_ASSERT(st == KIRA_ACPI_LID_CLOSED, "bare CLOSED");

    TEST_ASSERT(kira_acpi_parse_lid_state_str("state: ajar\n", &st) == KIRA_ACPI_ERR_PARSE,
                "reject unknown state");
    TEST_ASSERT(st == KIRA_ACPI_LID_UNKNOWN, "unknown on parse failure");

    TEST_ASSERT(kira_acpi_parse_lid_state_str("state: open extra\n", &st) == KIRA_ACPI_ERR_PARSE,
                "reject trailing garbage");
    TEST_ASSERT(kira_acpi_parse_lid_state_str("   \n", &st) == KIRA_ACPI_ERR_PARSE,
                "reject whitespace-only");
    TEST_ASSERT(kira_acpi_parse_lid_state_str(NULL, &st) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL text");
    TEST_ASSERT(kira_acpi_parse_lid_state_str("state: open", NULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL out");
    return 0;
}

static int test_parse_power_state_strings(void) {
    uint32_t caps = 0U;

    TEST_ASSERT(kira_acpi_parse_power_states_str("freeze mem disk\n", &caps) == KIRA_ACPI_OK,
                "parse standard /sys/power/state");
    TEST_ASSERT(caps == (KIRA_ACPI_SLEEP_CAP_FREEZE |
                         KIRA_ACPI_SLEEP_CAP_MEM |
                         KIRA_ACPI_SLEEP_CAP_DISK),
                "freeze + mem + disk bits");

    TEST_ASSERT(kira_acpi_parse_power_states_str("freeze standby mem disk", &caps) == KIRA_ACPI_OK,
                "parse all 4 sleep states");
    TEST_ASSERT(caps == (KIRA_ACPI_SLEEP_CAP_FREEZE |
                         KIRA_ACPI_SLEEP_CAP_STANDBY |
                         KIRA_ACPI_SLEEP_CAP_MEM |
                         KIRA_ACPI_SLEEP_CAP_DISK),
                "all 4 bits set");

    TEST_ASSERT(kira_acpi_parse_power_states_str("  FREEZE  future_state \n", &caps) == KIRA_ACPI_OK,
                "ignore unknown token when valid token present");
    TEST_ASSERT(caps == KIRA_ACPI_SLEEP_CAP_FREEZE, "freeze bit only");

    TEST_ASSERT(kira_acpi_parse_power_states_str("unknown_only\n", &caps) == KIRA_ACPI_ERR_PARSE,
                "reject unrecognized only");
    TEST_ASSERT(caps == KIRA_ACPI_SLEEP_CAP_NONE, "caps reset to NONE");
    TEST_ASSERT(kira_acpi_parse_power_states_str("", &caps) == KIRA_ACPI_ERR_PARSE,
                "reject empty");
    TEST_ASSERT(kira_acpi_parse_power_states_str(NULL, &caps) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL text");
    TEST_ASSERT(kira_acpi_parse_power_states_str("mem", NULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL out");
    return 0;
}

static int test_filesystem_fixtures_and_write(void) {
    char tmpl[] = "/tmp/kira_acpi_test_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char lid_dir[160];
    char lid0_dir[192];
    char lid1_dir[192];
    char empty_dir[192];
    char lid0_state[224];
    char lid1_state[224];
    char power_state[192];
    char write_target[192];
    char readback[64];

    kira_acpi_paths_t   paths;
    kira_acpi_manager_t mgr;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");

    snprintf(lid_dir, sizeof(lid_dir), "%s/lid", root);
    snprintf(lid0_dir, sizeof(lid0_dir), "%s/LID0", lid_dir);
    snprintf(lid1_dir, sizeof(lid1_dir), "%s/LID1", lid_dir);
    snprintf(empty_dir, sizeof(empty_dir), "%s/AAA_EMPTY", lid_dir);
    snprintf(lid0_state, sizeof(lid0_state), "%s/state", lid0_dir);
    snprintf(lid1_state, sizeof(lid1_state), "%s/state", lid1_dir);
    snprintf(power_state, sizeof(power_state), "%s/power_state", root);
    snprintf(write_target, sizeof(write_target), "%s/power_write", root);

    TEST_ASSERT(mkdir(lid_dir, 0700) == 0, "mkdir lid_dir");
    TEST_ASSERT(mkdir(empty_dir, 0700) == 0, "mkdir empty_dir");
    TEST_ASSERT(mkdir(lid0_dir, 0700) == 0, "mkdir LID0");
    TEST_ASSERT(mkdir(lid1_dir, 0700) == 0, "mkdir LID1");
    TEST_ASSERT(write_text_file(lid0_state, "state:      open\n") == 0, "write LID0 state");
    TEST_ASSERT(write_text_file(lid1_state, "state:      closed\n") == 0, "write LID1 state");
    TEST_ASSERT(write_text_file(power_state, "freeze mem disk\n") == 0, "write power/state");

    kira_acpi_paths_default(&paths);
    snprintf(paths.lid_dir, sizeof(paths.lid_dir), "%s", lid_dir);
    snprintf(paths.power_state_path, sizeof(paths.power_state_path), "%s", power_state);

    TEST_ASSERT(kira_acpi_manager_init(&mgr, &paths, NULL) == KIRA_ACPI_OK, "init manager");
    TEST_ASSERT(kira_acpi_refresh(&mgr) == KIRA_ACPI_OK, "refresh from fixtures");
    TEST_ASSERT(mgr.lid.state == KIRA_ACPI_LID_OPEN, "LID0 open selected deterministically");
    TEST_ASSERT(strcmp(mgr.lid.device_name, "LID0") == 0, "skipped AAA_EMPTY and picked LID0");
    TEST_ASSERT(strcmp(mgr.lid.resolved_path, lid0_state) == 0, "resolved path matches LID0/state");
    TEST_ASSERT(mgr.sleep_caps_loaded, "sleep_caps_loaded set");
    TEST_ASSERT(mgr.sleep_caps == (KIRA_ACPI_SLEEP_CAP_FREEZE |
                                   KIRA_ACPI_SLEEP_CAP_MEM |
                                   KIRA_ACPI_SLEEP_CAP_DISK),
                "loaded freeze+mem+disk");

    /* Direct lid_state_file override -> points to LID1 (closed) */
    snprintf(mgr.paths.lid_state_file, sizeof(mgr.paths.lid_state_file), "%s", lid1_state);
    TEST_ASSERT(kira_acpi_refresh(&mgr) == KIRA_ACPI_OK, "refresh with direct file override");
    TEST_ASSERT(mgr.lid.state == KIRA_ACPI_LID_CLOSED, "direct file reads CLOSED");

    /* Write sleep target to configurable existing regular file (no O_CREAT TOCTOU) */
    TEST_ASSERT(write_text_file(write_target, "") == 0, "pre-create write_target");
    TEST_ASSERT(kira_acpi_write_power_state(write_target, KIRA_ACPI_SLEEP_MEM) == KIRA_ACPI_OK,
                "write mem target");
    TEST_ASSERT(read_text_file(write_target, readback, sizeof(readback)) == 0, "read back mem");
    TEST_ASSERT(strcmp(readback, "mem\n") == 0, "file contains mem\\n");

    TEST_ASSERT(kira_acpi_write_power_state(write_target, KIRA_ACPI_SLEEP_DISK) == KIRA_ACPI_OK,
                "write disk target");
    TEST_ASSERT(read_text_file(write_target, readback, sizeof(readback)) == 0, "read back disk");
    TEST_ASSERT(strcmp(readback, "disk\n") == 0, "file contains disk\\n");

    TEST_ASSERT(kira_acpi_write_power_state(write_target, KIRA_ACPI_SLEEP_FREEZE) == KIRA_ACPI_OK,
                "write freeze target");
    TEST_ASSERT(read_text_file(write_target, readback, sizeof(readback)) == 0, "read back freeze");
    TEST_ASSERT(strcmp(readback, "freeze\n") == 0, "file contains freeze\\n");

    TEST_ASSERT(kira_acpi_write_power_state(write_target, KIRA_ACPI_SLEEP_NONE) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NONE write");

    /* Cleanup temp files */
    unlink(lid0_state);
    unlink(lid1_state);
    unlink(power_state);
    unlink(write_target);
    rmdir(lid0_dir);
    rmdir(lid1_dir);
    rmdir(empty_dir);
    rmdir(lid_dir);
    rmdir(root);
    return 0;
}

static int test_lid_close_policy_and_docked_external_display(void) {
    kira_acpi_manager_t  mgr;
    kira_acpi_policy_t   pol;
    kira_acpi_env_t      env;
    kira_acpi_decision_t dec;

    kira_acpi_policy_default(&pol);
    pol.lid_close_on_battery = KIRA_ACPI_ACTION_SUSPEND;
    pol.lid_close_on_ac      = KIRA_ACPI_ACTION_LOCK;
    pol.lid_close_when_docked = KIRA_ACPI_ACTION_IGNORE;

    TEST_ASSERT(kira_acpi_manager_init(&mgr, NULL, &pol) == KIRA_ACPI_OK, "init");
    kira_acpi_set_sleep_caps(&mgr, KIRA_ACPI_SLEEP_CAP_FREEZE |
                                   KIRA_ACPI_SLEEP_CAP_MEM |
                                   KIRA_ACPI_SLEEP_CAP_DISK);

    /* 1. On battery, undocked -> SUSPEND (mem) with lock-before-sleep */
    kira_acpi_env_default(&env);
    env.power_source = KIRA_ACPI_POWER_BATTERY;
    env.battery_pct  = 65U;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval battery lid close");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "battery -> SUSPEND");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_MEM, "mem selected");
    TEST_ASSERT(dec.should_lock_first, "lock before sleep enabled");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_DEFAULT_POLICY, "default policy reason");

    /* 2. On AC, undocked -> LOCK */
    env.power_source = KIRA_ACPI_POWER_AC;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval AC lid close");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_LOCK, "AC -> LOCK");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_NONE, "no sleep target for LOCK");
    TEST_ASSERT(!dec.should_lock_first, "should_lock_first false for LOCK");

    /* 3. Docked + external display -> IGNORE (clamshell mode) */
    env.power_source               = KIRA_ACPI_POWER_BATTERY;
    env.docked                     = true;
    env.external_display_connected = true;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval docked + ext display");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_IGNORE, "docked + ext -> IGNORE");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_NONE, "no sleep target");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY,
                "docked_external_display reason");

    /* 4. External display WITHOUT dock (require_dock_for_external_ignore == true) -> SUSPEND */
    env.docked                     = false;
    env.external_display_connected = true;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval ext display without dock");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "undocked ext -> SUSPEND");

    /* 5. Relax require_dock_for_external_ignore -> external display alone -> IGNORE */
    mgr.policy.require_dock_for_external_ignore = false;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval ext display alone allowed");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_IGNORE, "ext display alone -> IGNORE");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY, "reason docked_ext");

    /* 6. Docked WITHOUT external display -> still SUSPEND */
    mgr.policy.require_dock_for_external_ignore = true;
    env.docked                                  = true;
    env.external_display_connected              = false;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval docked without ext display");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "docked no ext -> SUSPEND");

    /* 7. Critical battery override (<= 5% on battery) upgrades SUSPEND -> HIBERNATE (disk) */
    env.docked       = false;
    env.battery_pct  = 4U;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval critical battery lid close");
    TEST_ASSERT(dec.requested_action == KIRA_ACPI_ACTION_SUSPEND, "requested was SUSPEND");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE, "upgraded to HIBERNATE");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_DISK, "disk target selected");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_CRITICAL_BATTERY_OVERRIDE, "critical battery reason");

    return 0;
}

static int test_power_button_and_sleep_fallbacks(void) {
    kira_acpi_manager_t  mgr;
    kira_acpi_policy_t   pol;
    kira_acpi_env_t      env;
    kira_acpi_decision_t dec;

    kira_acpi_policy_default(&pol);
    kira_acpi_env_default(&env);

    TEST_ASSERT(kira_acpi_manager_init(&mgr, NULL, &pol) == KIRA_ACPI_OK, "init");

    /* Full capabilities: short press -> SUSPEND (mem), long press -> HIBERNATE (disk) */
    kira_acpi_set_sleep_caps(&mgr, KIRA_ACPI_SLEEP_CAP_FREEZE |
                                   KIRA_ACPI_SLEEP_CAP_MEM |
                                   KIRA_ACPI_SLEEP_CAP_DISK);

    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_POWER_BUTTON_SHORT, &env, &dec) == KIRA_ACPI_OK,
                "short power press");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "short -> SUSPEND");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_MEM, "prefers mem over freeze");

    /* Switch preference to freeze (S0ix) */
    mgr.policy.prefer_mem_over_freeze = false;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_POWER_BUTTON_SHORT, &env, &dec) == KIRA_ACPI_OK,
                "short power press prefer freeze");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_FREEZE, "prefers freeze");

    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_POWER_BUTTON_LONG, &env, &dec) == KIRA_ACPI_OK,
                "long power press");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_HIBERNATE, "long -> HIBERNATE");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_DISK, "disk selected");

    /* S0ix-only machine (freeze only, no mem, no disk):
       HIBERNATE falls back to SUSPEND (freeze) */
    kira_acpi_set_sleep_caps(&mgr, KIRA_ACPI_SLEEP_CAP_FREEZE);
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_POWER_BUTTON_LONG, &env, &dec) == KIRA_ACPI_OK,
                "long power press on freeze-only");
    TEST_ASSERT(dec.requested_action == KIRA_ACPI_ACTION_HIBERNATE, "requested HIBERNATE");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "fell back to SUSPEND");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_FREEZE, "selected freeze");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK, "fallback reason");

    /* No sleep states supported at all -> falls back to LOCK */
    kira_acpi_set_sleep_caps(&mgr, KIRA_ACPI_SLEEP_CAP_NONE);
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_POWER_BUTTON_SHORT, &env, &dec) == KIRA_ACPI_OK,
                "short press with no sleep caps");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_LOCK, "fallback to LOCK");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_NONE, "no sleep target");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK, "fallback reason");

    /* Disable lock fallback -> falls back to IGNORE */
    mgr.policy.fallback_to_lock_if_sleep_unsupported = false;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_SLEEP_BUTTON, &env, &dec) == KIRA_ACPI_OK,
                "sleep button with no caps and no lock fallback");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_IGNORE, "fallback to IGNORE");

    return 0;
}

static int test_inhibitors(void) {
    kira_acpi_manager_t  mgr;
    kira_acpi_env_t      env;
    kira_acpi_decision_t dec;
    uint32_t             i;

    TEST_ASSERT(kira_acpi_manager_init(&mgr, NULL, NULL) == KIRA_ACPI_OK, "init");
    kira_acpi_set_sleep_caps(&mgr, KIRA_ACPI_SLEEP_CAP_MEM | KIRA_ACPI_SLEEP_CAP_DISK);
    kira_acpi_env_default(&env);

    /* Add inhibitor (idempotent) */
    TEST_ASSERT(kira_acpi_add_inhibitor(&mgr, "media-player") == KIRA_ACPI_OK, "add inhibitor");
    TEST_ASSERT(kira_acpi_add_inhibitor(&mgr, "media-player") == KIRA_ACPI_OK, "duplicate idempotent");
    TEST_ASSERT(kira_acpi_inhibitor_count(&mgr) == 1U, "count is 1");

    /* Sleep inhibited -> downgrades SUSPEND to LOCK (since lock_before_sleep=true) */
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval lid close while inhibited");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_LOCK, "inhibited -> LOCK");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_INHIBITED, "inhibited reason");

    /* Explicit lid-switch inhibitor -> IGNORE */
    env.inhibit_lid_switch = true;
    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval lid close with lid inhibitor");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_IGNORE, "lid inhibited -> IGNORE");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_INHIBITED, "inhibited reason");
    env.inhibit_lid_switch = false;

    /* Remove inhibitor -> SUSPEND restored */
    TEST_ASSERT(kira_acpi_remove_inhibitor(&mgr, "media-player") == KIRA_ACPI_OK, "remove inhibitor");
    TEST_ASSERT(kira_acpi_remove_inhibitor(&mgr, "missing") == KIRA_ACPI_ERR_NOT_FOUND, "missing err");
    TEST_ASSERT(kira_acpi_inhibitor_count(&mgr) == 0U, "count is 0");

    TEST_ASSERT(kira_acpi_evaluate_event(&mgr, KIRA_ACPI_EVENT_LID_CLOSE, &env, &dec) == KIRA_ACPI_OK,
                "eval lid close after removal");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "SUSPEND restored");

    /* Fill inhibitor table to capacity */
    for (i = 0U; i < KIRA_ACPI_INHIBITOR_MAX; i++) {
        char name[24];
        snprintf(name, sizeof(name), "inh_%u", i);
        TEST_ASSERT(kira_acpi_add_inhibitor(&mgr, name) == KIRA_ACPI_OK, "fill inhibitor slot");
    }
    TEST_ASSERT(kira_acpi_add_inhibitor(&mgr, "overflow") == KIRA_ACPI_ERR_FULL, "reject overflow");

    return 0;
}

static int test_poll_lid_transitions_and_debounce(void) {
    char tmpl[] = "/tmp/kira_acpi_poll_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char lid_dir[160];
    char lid0_dir[192];
    char lid0_state[224];
    char power_state[192];

    kira_acpi_paths_t    paths;
    kira_acpi_policy_t   pol;
    kira_acpi_env_t      env;
    kira_acpi_manager_t  mgr;
    kira_acpi_decision_t dec;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(lid_dir, sizeof(lid_dir), "%s/lid", root);
    snprintf(lid0_dir, sizeof(lid0_dir), "%s/LID0", lid_dir);
    snprintf(lid0_state, sizeof(lid0_state), "%s/state", lid0_dir);
    snprintf(power_state, sizeof(power_state), "%s/power_state", root);

    TEST_ASSERT(mkdir(lid_dir, 0700) == 0, "mkdir lid");
    TEST_ASSERT(mkdir(lid0_dir, 0700) == 0, "mkdir LID0");
    TEST_ASSERT(write_text_file(lid0_state, "state:      open\n") == 0, "initial open");
    TEST_ASSERT(write_text_file(power_state, "freeze mem disk\n") == 0, "power state");

    kira_acpi_paths_default(&paths);
    snprintf(paths.lid_dir, sizeof(paths.lid_dir), "%s", lid_dir);
    snprintf(paths.power_state_path, sizeof(paths.power_state_path), "%s", power_state);

    kira_acpi_policy_default(&pol);
    pol.lock_on_lid_open = true;
    pol.lid_debounce_ms  = 200U;

    TEST_ASSERT(kira_acpi_manager_init(&mgr, &paths, &pol) == KIRA_ACPI_OK, "init");
    TEST_ASSERT(kira_acpi_read_power_states(power_state, &mgr.sleep_caps) == KIRA_ACPI_OK,
                "read power states");
    mgr.sleep_caps_loaded = true;

    kira_acpi_env_default(&env);
    env.timestamp_ms = 1000ULL;

    /* First poll establishes baseline OPEN -> no event */
    TEST_ASSERT(kira_acpi_poll_lid(&mgr, &env, &dec) == KIRA_ACPI_OK, "initial poll");
    TEST_ASSERT(dec.event == KIRA_ACPI_EVENT_NONE, "no event on baseline");
    TEST_ASSERT(mgr.lid.state == KIRA_ACPI_LID_OPEN, "baseline OPEN");

    /* Close lid at t=1500 -> LID_CLOSE -> SUSPEND */
    TEST_ASSERT(write_text_file(lid0_state, "state:      closed\n") == 0, "set closed");
    env.timestamp_ms = 1500ULL;
    TEST_ASSERT(kira_acpi_poll_lid(&mgr, &env, &dec) == KIRA_ACPI_OK, "poll close");
    TEST_ASSERT(dec.event == KIRA_ACPI_EVENT_LID_CLOSE, "detected LID_CLOSE");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "close -> SUSPEND");
    TEST_ASSERT(dec.sleep_target == KIRA_ACPI_SLEEP_MEM, "target mem");

    /* Rapid bounce back to OPEN at t=1550 (50ms < 200ms) -> DEBOUNCED */
    TEST_ASSERT(write_text_file(lid0_state, "state:      open\n") == 0, "bounce open");
    env.timestamp_ms = 1550ULL;
    TEST_ASSERT(kira_acpi_poll_lid(&mgr, &env, &dec) == KIRA_ACPI_OK, "poll debounced open");
    TEST_ASSERT(dec.event == KIRA_ACPI_EVENT_LID_OPEN, "event is LID_OPEN");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_IGNORE, "debounced -> IGNORE");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_DEBOUNCED, "reason DEBOUNCED");

    /* Real close at t=2000 (500ms >= 200ms), then open at t=2500 -> LOCK */
    TEST_ASSERT(write_text_file(lid0_state, "state:      closed\n") == 0, "close again");
    env.timestamp_ms = 2000ULL;
    TEST_ASSERT(kira_acpi_poll_lid(&mgr, &env, &dec) == KIRA_ACPI_OK, "poll close 2");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_SUSPEND, "close 2 -> SUSPEND");

    TEST_ASSERT(write_text_file(lid0_state, "state:      open\n") == 0, "open cleanly");
    env.timestamp_ms = 2500ULL;
    TEST_ASSERT(kira_acpi_poll_lid(&mgr, &env, &dec) == KIRA_ACPI_OK, "poll clean open");
    TEST_ASSERT(dec.event == KIRA_ACPI_EVENT_LID_OPEN, "detected LID_OPEN");
    TEST_ASSERT(dec.effective_action == KIRA_ACPI_ACTION_LOCK, "lock_on_lid_open -> LOCK");
    TEST_ASSERT(dec.reason == KIRA_ACPI_REASON_LID_OPEN_WAKE, "reason LID_OPEN_WAKE");

    /* Check manager counters */
    TEST_ASSERT(mgr.total_lid_closes == 2ULL, "2 lid closes recorded");
    TEST_ASSERT(mgr.total_lid_opens == 1ULL, "1 non-debounced lid open recorded");
    TEST_ASSERT(mgr.total_suspends == 2ULL, "2 suspends recorded");
    TEST_ASSERT(mgr.total_locks == 1ULL, "1 lock recorded");
    TEST_ASSERT(mgr.total_ignores == 1ULL, "1 debounced ignore recorded");

    unlink(lid0_state);
    unlink(power_state);
    rmdir(lid0_dir);
    rmdir(lid_dir);
    rmdir(root);
    return 0;
}

static int test_string_helpers_and_null_safety(void) {
    TEST_ASSERT(strcmp(kira_acpi_lid_state_str(KIRA_ACPI_LID_OPEN), "open") == 0, "lid open str");
    TEST_ASSERT(strcmp(kira_acpi_lid_state_str(KIRA_ACPI_LID_CLOSED), "closed") == 0, "lid closed str");
    TEST_ASSERT(strcmp(kira_acpi_sleep_target_str(KIRA_ACPI_SLEEP_FREEZE), "freeze") == 0, "freeze str");
    TEST_ASSERT(strcmp(kira_acpi_sleep_target_str(KIRA_ACPI_SLEEP_MEM), "mem") == 0, "mem str");
    TEST_ASSERT(strcmp(kira_acpi_sleep_target_str(KIRA_ACPI_SLEEP_DISK), "disk") == 0, "disk str");
    TEST_ASSERT(strcmp(kira_acpi_action_str(KIRA_ACPI_ACTION_SUSPEND), "SUSPEND") == 0, "SUSPEND str");
    TEST_ASSERT(strcmp(kira_acpi_action_str(KIRA_ACPI_ACTION_LOCK), "LOCK") == 0, "LOCK str");
    TEST_ASSERT(strcmp(kira_acpi_action_str(KIRA_ACPI_ACTION_HIBERNATE), "HIBERNATE") == 0, "HIBERNATE str");
    TEST_ASSERT(strcmp(kira_acpi_action_str(KIRA_ACPI_ACTION_IGNORE), "IGNORE") == 0, "IGNORE str");
    TEST_ASSERT(strcmp(kira_acpi_event_str(KIRA_ACPI_EVENT_LID_CLOSE), "LID_CLOSE") == 0, "LID_CLOSE str");
    TEST_ASSERT(strcmp(kira_acpi_reason_str(KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY),
                       "docked_external_display") == 0,
                "reason str");

    TEST_ASSERT(kira_acpi_manager_init(NULL, NULL, NULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "init NULL mgr");
    TEST_ASSERT(kira_acpi_refresh(NULL) == KIRA_ACPI_ERR_INVALID_ARG, "refresh NULL");
    TEST_ASSERT(kira_acpi_poll_lid(NULL, NULL, NULL) == KIRA_ACPI_ERR_INVALID_ARG, "poll NULL");
    TEST_ASSERT(kira_acpi_evaluate_event(NULL, KIRA_ACPI_EVENT_LID_CLOSE, NULL, NULL) ==
                    KIRA_ACPI_ERR_INVALID_ARG,
                "eval NULL");
    TEST_ASSERT(kira_acpi_inhibitor_count(NULL) == 0U, "inhibitor count NULL");
    return 0;
}


static int test_parse_mem_sleep_strings(void) {
    uint32_t              mask   = 0U;
    kira_acpi_mem_sleep_t active = KIRA_ACPI_MEM_SLEEP_UNKNOWN;

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("[s2idle] deep\n", &mask, &active) == KIRA_ACPI_OK,
                "parse [s2idle] deep");
    TEST_ASSERT(mask == (KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE | KIRA_ACPI_MEM_SLEEP_MASK_DEEP),
                "mask has s2idle + deep");
    TEST_ASSERT(active == KIRA_ACPI_MEM_SLEEP_S2IDLE, "active is s2idle");

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("s2idle [deep]\n", &mask, &active) == KIRA_ACPI_OK,
                "parse s2idle [deep]");
    TEST_ASSERT(mask == (KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE | KIRA_ACPI_MEM_SLEEP_MASK_DEEP),
                "mask has s2idle + deep");
    TEST_ASSERT(active == KIRA_ACPI_MEM_SLEEP_DEEP, "active is deep");

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("s2idle [shallow] deep", &mask, &active) == KIRA_ACPI_OK,
                "parse s2idle [shallow] deep");
    TEST_ASSERT(mask == (KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE |
                         KIRA_ACPI_MEM_SLEEP_MASK_SHALLOW |
                         KIRA_ACPI_MEM_SLEEP_MASK_DEEP),
                "mask has all 3 modes");
    TEST_ASSERT(active == KIRA_ACPI_MEM_SLEEP_SHALLOW, "active is shallow");

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("  [S2IDLE]  \r\n", &mask, &active) == KIRA_ACPI_OK,
                "parse case-insensitive [S2IDLE]");
    TEST_ASSERT(mask == KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE, "mask has s2idle only");
    TEST_ASSERT(active == KIRA_ACPI_MEM_SLEEP_S2IDLE, "active is s2idle");

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("s2idle deep", &mask, &active) == KIRA_ACPI_OK,
                "parse without active brackets");
    TEST_ASSERT(mask == (KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE | KIRA_ACPI_MEM_SLEEP_MASK_DEEP),
                "mask has s2idle + deep");
    TEST_ASSERT(active == KIRA_ACPI_MEM_SLEEP_UNKNOWN, "active is UNKNOWN without brackets");

    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("[s2idle] [deep]", &mask, &active) == KIRA_ACPI_ERR_PARSE,
                "reject multiple active brackets");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("[s2idle", &mask, &active) == KIRA_ACPI_ERR_PARSE,
                "reject unclosed bracket");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("unknown_only", &mask, &active) == KIRA_ACPI_ERR_PARSE,
                "reject unrecognized only");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("", &mask, &active) == KIRA_ACPI_ERR_PARSE,
                "reject empty string");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str(NULL, &mask, &active) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL text");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("[s2idle]", NULL, &active) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL out_mask");
    TEST_ASSERT(kira_acpi_parse_mem_sleep_str("[s2idle]", &mask, NULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL out_active");

    TEST_ASSERT(strcmp(kira_acpi_mem_sleep_str(KIRA_ACPI_MEM_SLEEP_S2IDLE), "s2idle") == 0,
                "mem_sleep s2idle str");
    TEST_ASSERT(strcmp(kira_acpi_mem_sleep_str(KIRA_ACPI_MEM_SLEEP_SHALLOW), "shallow") == 0,
                "mem_sleep shallow str");
    TEST_ASSERT(strcmp(kira_acpi_mem_sleep_str(KIRA_ACPI_MEM_SLEEP_DEEP), "deep") == 0,
                "mem_sleep deep str");
    TEST_ASSERT(strcmp(kira_acpi_mem_sleep_str(KIRA_ACPI_MEM_SLEEP_UNKNOWN), "unknown") == 0,
                "mem_sleep unknown str");
    return 0;
}

static int test_s0ix_telemetry_mocked_sysfs(void) {
    char tmpl[] = "/tmp/kira_acpi_s0ix_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char stats_dir[192];
    char mem_sleep_path[192];
    char success_path[224];
    char fail_path[224];
    char real_file[192];
    kira_acpi_s0ix_telemetry_t tel;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(stats_dir, sizeof(stats_dir), "%s/suspend_stats", root);
    snprintf(mem_sleep_path, sizeof(mem_sleep_path), "%s/mem_sleep", root);
    snprintf(success_path, sizeof(success_path), "%s/success", stats_dir);
    snprintf(fail_path, sizeof(fail_path), "%s/fail", stats_dir);
    snprintf(real_file, sizeof(real_file), "%s/real_mem_sleep", root);

    TEST_ASSERT(mkdir(stats_dir, 0700) == 0, "mkdir suspend_stats");
    TEST_ASSERT(write_text_file(mem_sleep_path, "[s2idle] deep\n") == 0, "write mem_sleep");
    TEST_ASSERT(write_text_file(success_path, "42\n") == 0, "write suspend_stats/success");
    TEST_ASSERT(write_text_file(fail_path, "3\n") == 0, "write suspend_stats/fail");

    TEST_ASSERT(kira_acpi_read_s0ix_telemetry(root, &tel) == KIRA_ACPI_OK,
                "read mocked sysfs s0ix telemetry");
    TEST_ASSERT(tel.supported_mask == (KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE | KIRA_ACPI_MEM_SLEEP_MASK_DEEP),
                "telemetry supported_mask");
    TEST_ASSERT(tel.active == KIRA_ACPI_MEM_SLEEP_S2IDLE, "telemetry active is s2idle");
    TEST_ASSERT(tel.suspend_success_count == 42ULL, "suspend_success_count == 42");
    TEST_ASSERT(tel.suspend_fail_count == 3ULL, "suspend_fail_count == 3");

    /* Missing suspend_stats directory still succeeds with 0 counts */
    unlink(success_path);
    unlink(fail_path);
    rmdir(stats_dir);
    TEST_ASSERT(write_text_file(mem_sleep_path, "s2idle [deep]\n") == 0, "update mem_sleep");
    TEST_ASSERT(kira_acpi_read_s0ix_telemetry(root, &tel) == KIRA_ACPI_OK,
                "read s0ix telemetry without suspend_stats");
    TEST_ASSERT(tel.active == KIRA_ACPI_MEM_SLEEP_DEEP, "telemetry active is deep");
    TEST_ASSERT(tel.suspend_success_count == 0ULL, "default success count 0");
    TEST_ASSERT(tel.suspend_fail_count == 0ULL, "default fail count 0");

    /* Verify O_NOFOLLOW rejects symlinked mem_sleep */
    TEST_ASSERT(write_text_file(real_file, "[s2idle] deep\n") == 0, "write real_file");
    unlink(mem_sleep_path);
    TEST_ASSERT(symlink(real_file, mem_sleep_path) == 0, "create mem_sleep symlink");
    TEST_ASSERT(kira_acpi_read_s0ix_telemetry(root, &tel) == KIRA_ACPI_ERR_IO,
                "O_NOFOLLOW rejects symlinked mem_sleep");

    /* Invalid arguments */
    TEST_ASSERT(kira_acpi_read_s0ix_telemetry(NULL, &tel) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL sys_power_dir");
    TEST_ASSERT(kira_acpi_read_s0ix_telemetry("", &tel) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject empty sys_power_dir");
    TEST_ASSERT(kira_acpi_read_s0ix_telemetry(root, NULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL out_tel");

    unlink(mem_sleep_path);
    unlink(real_file);
    rmdir(root);
    return 0;
}

static int test_lidless_host_refresh_fallback(void) {
    char tmpl[] = "/tmp/kira_acpi_lidless_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char missing_lid_dir[192];
    char empty_lid_dir[192];
    char power_state[192];
    char missing_power_state[192];

    kira_acpi_paths_t   paths;
    kira_acpi_manager_t mgr;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(missing_lid_dir, sizeof(missing_lid_dir), "%s/no_such_lid_dir", root);
    snprintf(empty_lid_dir, sizeof(empty_lid_dir), "%s/empty_lid_dir", root);
    snprintf(power_state, sizeof(power_state), "%s/power_state", root);
    snprintf(missing_power_state, sizeof(missing_power_state), "%s/no_power_state", root);

    TEST_ASSERT(mkdir(empty_lid_dir, 0700) == 0, "mkdir empty_lid_dir");
    TEST_ASSERT(write_text_file(power_state, "freeze mem\n") == 0, "write power_state");

    /* 1. Missing /proc/acpi/button/lid directory (lidless host / container) */
    kira_acpi_paths_default(&paths);
    snprintf(paths.lid_dir, sizeof(paths.lid_dir), "%s", missing_lid_dir);
    snprintf(paths.power_state_path, sizeof(paths.power_state_path), "%s", power_state);

    TEST_ASSERT(kira_acpi_manager_init(&mgr, &paths, NULL) == KIRA_ACPI_OK, "init lidless mgr");
    TEST_ASSERT(kira_acpi_refresh(&mgr) == KIRA_ACPI_OK,
                "refresh succeeds on lidless host with missing lid_dir");
    TEST_ASSERT(mgr.lid.state == KIRA_ACPI_LID_UNKNOWN,
                "lid state degraded to UNKNOWN");
    TEST_ASSERT(mgr.lid.device_name[0] == '\0', "lid device_name cleared");
    TEST_ASSERT(mgr.sleep_caps_loaded, "sleep_caps_loaded is true");
    TEST_ASSERT(mgr.sleep_caps == (KIRA_ACPI_SLEEP_CAP_FREEZE | KIRA_ACPI_SLEEP_CAP_MEM),
                "power/state caps still discovered on lidless host");

    /* 2. Empty lid directory clears stale lid state to UNKNOWN and succeeds */
    snprintf(mgr.paths.lid_dir, sizeof(mgr.paths.lid_dir), "%s", empty_lid_dir);
    mgr.lid.state = KIRA_ACPI_LID_OPEN;
    TEST_ASSERT(kira_acpi_refresh(&mgr) == KIRA_ACPI_OK,
                "refresh succeeds with empty lid_dir");
    TEST_ASSERT(mgr.lid.state == KIRA_ACPI_LID_UNKNOWN,
                "stale lid state degraded to UNKNOWN");
    TEST_ASSERT(mgr.sleep_caps_loaded, "sleep_caps_loaded remains true");

    /* 3. Missing /sys/power/state still returns KIRA_ACPI_ERR_IO */
    snprintf(mgr.paths.power_state_path, sizeof(mgr.paths.power_state_path), "%s", missing_power_state);
    TEST_ASSERT(kira_acpi_refresh(&mgr) == KIRA_ACPI_ERR_IO,
                "missing power_state still reports KIRA_ACPI_ERR_IO");

    unlink(power_state);
    rmdir(empty_lid_dir);
    rmdir(root);
    return 0;
}

static int test_write_power_state_rejects_symlink(void) {
    char tmpl[] = "/tmp/kira_acpi_symlink_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char real_file[192];
    char link_path[192];
    char missing_target[192];
    char dangling_link[192];
    char readback[64];
    struct stat st;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(real_file, sizeof(real_file), "%s/real_power_state", root);
    snprintf(link_path, sizeof(link_path), "%s/symlink_power_state", root);
    snprintf(missing_target, sizeof(missing_target), "%s/nonexistent_target", root);
    snprintf(dangling_link, sizeof(dangling_link), "%s/dangling_power_state", root);

    TEST_ASSERT(write_text_file(real_file, "sentinel\n") == 0, "write sentinel target");
    TEST_ASSERT(symlink(real_file, link_path) == 0, "create symlink to real file");
    TEST_ASSERT(kira_acpi_write_power_state(link_path, KIRA_ACPI_SLEEP_MEM) == KIRA_ACPI_ERR_IO,
                "O_NOFOLLOW rejects symlink write target");
    TEST_ASSERT(read_text_file(real_file, readback, sizeof(readback)) == 0,
                "read back sentinel file");
    TEST_ASSERT(strcmp(readback, "sentinel\n") == 0,
                "symlink target file remains unmodified");

    TEST_ASSERT(symlink(missing_target, dangling_link) == 0, "create dangling symlink");
    TEST_ASSERT(kira_acpi_write_power_state(dangling_link, KIRA_ACPI_SLEEP_FREEZE) ==
                    KIRA_ACPI_ERR_IO,
                "O_NOFOLLOW rejects dangling symlink write target");
    TEST_ASSERT(lstat(missing_target, &st) != 0,
                "dangling symlink target was not created");

    unlink(dangling_link);
    unlink(link_path);
    unlink(real_file);
    rmdir(root);
    return 0;
}

static int test_read_nofollow_and_no_creat_write(void) {
    char tmpl[] = "/tmp/kira_acpi_nofollow_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char real_lid[192];
    char link_lid[192];
    char real_pwr[192];
    char link_pwr[192];
    char missing_write[192];
    kira_acpi_lid_state_t lid_st = KIRA_ACPI_LID_OPEN;
    uint32_t caps = 0xFFU;
    struct stat st;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(real_lid, sizeof(real_lid), "%s/real_lid", root);
    snprintf(link_lid, sizeof(link_lid), "%s/link_lid", root);
    snprintf(real_pwr, sizeof(real_pwr), "%s/real_pwr", root);
    snprintf(link_pwr, sizeof(link_pwr), "%s/link_pwr", root);
    snprintf(missing_write, sizeof(missing_write), "%s/must_not_create", root);

    TEST_ASSERT(write_text_file(real_lid, "state: open\n") == 0, "write real_lid");
    TEST_ASSERT(symlink(real_lid, link_lid) == 0, "symlink lid");
    TEST_ASSERT(kira_acpi_read_lid_state_file(link_lid, &lid_st) == KIRA_ACPI_ERR_IO,
                "read_lid_state_file rejects symlink via O_NOFOLLOW");
    TEST_ASSERT(lid_st == KIRA_ACPI_LID_UNKNOWN, "lid state reset to UNKNOWN");

    TEST_ASSERT(write_text_file(real_pwr, "freeze mem disk\n") == 0, "write real_pwr");
    TEST_ASSERT(symlink(real_pwr, link_pwr) == 0, "symlink pwr");
    TEST_ASSERT(kira_acpi_read_power_states(link_pwr, &caps) == KIRA_ACPI_ERR_IO,
                "read_power_states rejects symlink via O_NOFOLLOW");
    TEST_ASSERT(caps == KIRA_ACPI_SLEEP_CAP_NONE, "caps reset to NONE");

    TEST_ASSERT(kira_acpi_write_power_state(missing_write, KIRA_ACPI_SLEEP_MEM) == KIRA_ACPI_ERR_IO,
                "write_power_state rejects nonexistent path without O_CREAT");
    TEST_ASSERT(lstat(missing_write, &st) != 0, "nonexistent write target was not created");

    unlink(link_lid);
    unlink(real_lid);
    unlink(link_pwr);
    unlink(real_pwr);
    rmdir(root);
    return 0;
}

static int test_write_wakeup_count(void) {
    char tmpl[] = "/tmp/kira_acpi_wakeup_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char wakeup_file[192];
    char link_file[192];
    char missing_file[192];
    char readback[64];
    struct stat st;

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(wakeup_file, sizeof(wakeup_file), "%s/wakeup_count", root);
    snprintf(link_file, sizeof(link_file), "%s/wakeup_link", root);
    snprintf(missing_file, sizeof(missing_file), "%s/no_wakeup", root);

    TEST_ASSERT(write_text_file(wakeup_file, "") == 0, "pre-create wakeup_count");
    TEST_ASSERT(kira_acpi_write_wakeup_count(wakeup_file, 0ULL) == KIRA_ACPI_OK,
                "write wakeup_count 0");
    TEST_ASSERT(read_text_file(wakeup_file, readback, sizeof(readback)) == 0, "read back 0");
    TEST_ASSERT(strcmp(readback, "0\n") == 0, "wakeup_count is 0\n");

    TEST_ASSERT(kira_acpi_write_wakeup_count(wakeup_file, 12345ULL) == KIRA_ACPI_OK,
                "write wakeup_count 12345");
    TEST_ASSERT(read_text_file(wakeup_file, readback, sizeof(readback)) == 0, "read back 12345");
    TEST_ASSERT(strcmp(readback, "12345\n") == 0, "wakeup_count is 12345\n");

    TEST_ASSERT(symlink(wakeup_file, link_file) == 0, "create wakeup symlink");
    TEST_ASSERT(kira_acpi_write_wakeup_count(link_file, 99ULL) == KIRA_ACPI_ERR_IO,
                "reject symlink wakeup_count");
    TEST_ASSERT(read_text_file(wakeup_file, readback, sizeof(readback)) == 0, "read back unchanged");
    TEST_ASSERT(strcmp(readback, "12345\n") == 0, "target unmodified");

    TEST_ASSERT(kira_acpi_write_wakeup_count(missing_file, 7ULL) == KIRA_ACPI_ERR_IO,
                "reject missing wakeup_count");
    TEST_ASSERT(lstat(missing_file, &st) != 0, "missing wakeup_count not created");

    TEST_ASSERT(kira_acpi_write_wakeup_count(NULL, 1ULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject NULL path");
    TEST_ASSERT(kira_acpi_write_wakeup_count("", 1ULL) == KIRA_ACPI_ERR_INVALID_ARG,
                "reject empty path");

    unlink(link_file);
    unlink(wakeup_file);
    rmdir(root);
    return 0;
}

static int test_s4_precondition_ok(void) {
    char tmpl[] = "/tmp/kira_acpi_s4_XXXXXX";
    char *root  = mkdtemp(tmpl);
    char state_path[192];
    char disk_path[192];
    char resume_path[192];
    char real_state[192];

    TEST_ASSERT(root != NULL, "mkdtemp succeeded");
    snprintf(state_path, sizeof(state_path), "%s/state", root);
    snprintf(disk_path, sizeof(disk_path), "%s/disk", root);
    snprintf(resume_path, sizeof(resume_path), "%s/resume", root);
    snprintf(real_state, sizeof(real_state), "%s/real_state", root);

    TEST_ASSERT(write_text_file(state_path, "freeze mem disk\n") == 0, "write state");
    TEST_ASSERT(write_text_file(disk_path, "[platform] shutdown reboot\n") == 0, "write disk");
    TEST_ASSERT(write_text_file(resume_path, "253:2\n") == 0, "write resume");

    /* Valid S4 preconditions */
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, false) == true,
                "S4 allowed with disk+dm-crypt+no-lockdown+resume");
    /* Unencrypted swap blocked */
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, false, false) == false,
                "S4 blocked without dm-crypt swap");
    /* Kernel lockdown blocked */
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, true) == false,
                "S4 blocked when kernel lockdown active");

    /* [disabled] in /sys/power/disk blocks S4 */
    TEST_ASSERT(write_text_file(disk_path, "[disabled]\n") == 0, "set disk disabled");
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, false) == false,
                "S4 blocked when disk is [disabled]");
    TEST_ASSERT(write_text_file(disk_path, "[platform] shutdown\n") == 0, "restore disk");

    /* 0:0 in /sys/power/resume blocks S4 */
    TEST_ASSERT(write_text_file(resume_path, "0:0\n") == 0, "set resume 0:0");
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, false) == false,
                "S4 blocked when resume is 0:0");
    TEST_ASSERT(write_text_file(resume_path, "253:2\n") == 0, "restore resume");

    /* Missing disk capability in /sys/power/state blocks S4 */
    TEST_ASSERT(write_text_file(state_path, "freeze mem\n") == 0, "remove disk from state");
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, false) == false,
                "S4 blocked when state lacks disk");

    /* Symlinked state rejected */
    TEST_ASSERT(write_text_file(real_state, "freeze mem disk\n") == 0, "write real_state");
    unlink(state_path);
    TEST_ASSERT(symlink(real_state, state_path) == 0, "symlink state");
    TEST_ASSERT(kira_acpi_s4_precondition_ok(root, true, false) == false,
                "S4 rejects symlinked state");

    /* NULL / empty path */
    TEST_ASSERT(kira_acpi_s4_precondition_ok(NULL, true, false) == false, "reject NULL dir");
    TEST_ASSERT(kira_acpi_s4_precondition_ok("", true, false) == false, "reject empty dir");

    unlink(state_path);
    unlink(real_state);
    unlink(disk_path);
    unlink(resume_path);
    rmdir(root);
    return 0;
}

static int test_epp_and_platform_profile_policy(void) {
    const char *epp;

    /* Low-power profile: always "power" on AC and battery */
    epp = kira_acpi_epp_for_profile(KIRA_PWR_LOW_POWER, 1);
    TEST_ASSERT(strcmp(epp, "power") == 0, "LOW_POWER on AC -> power");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate LOW_POWER AC EPP");

    epp = kira_acpi_epp_for_profile(KIRA_PWR_LOW_POWER, 0);
    TEST_ASSERT(strcmp(epp, "power") == 0, "LOW_POWER on battery -> power");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate LOW_POWER battery EPP");

    /* Balanced profile: balance_performance on AC, balance_power on battery */
    epp = kira_acpi_epp_for_profile(KIRA_PWR_BALANCED, 1);
    TEST_ASSERT(strcmp(epp, "balance_performance") == 0, "BALANCED on AC -> balance_performance");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate BALANCED AC EPP");

    epp = kira_acpi_epp_for_profile(KIRA_PWR_BALANCED, 0);
    TEST_ASSERT(strcmp(epp, "balance_power") == 0, "BALANCED on battery -> balance_power");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate BALANCED battery EPP");

    /* Performance profile: performance on AC, capped to balance_performance on battery */
    epp = kira_acpi_epp_for_profile(KIRA_PWR_PERFORMANCE, 1);
    TEST_ASSERT(strcmp(epp, "performance") == 0, "PERFORMANCE on AC -> performance");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate PERFORMANCE AC EPP");

    epp = kira_acpi_epp_for_profile(KIRA_PWR_PERFORMANCE, 0);
    TEST_ASSERT(strcmp(epp, "balance_performance") == 0,
                "PERFORMANCE on battery capped to balance_performance");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate PERFORMANCE battery EPP");

    /* Out-of-range enum falls back safely to valid balanced EPP strings */
    epp = kira_acpi_epp_for_profile((kira_pwr_profile_t)99, 1);
    TEST_ASSERT(strcmp(epp, "balance_performance") == 0, "unknown profile AC fallback");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate unknown profile AC EPP");

    epp = kira_acpi_epp_for_profile((kira_pwr_profile_t)-1, 0);
    TEST_ASSERT(strcmp(epp, "balance_power") == 0, "unknown profile battery fallback");
    TEST_ASSERT(kira_acpi_validate_epp_str(epp) == 0, "validate unknown profile battery EPP");

    /* ACPI platform_profile strings */
    TEST_ASSERT(strcmp(kira_acpi_platform_profile_str(KIRA_PWR_LOW_POWER), "low-power") == 0,
                "platform_profile low-power");
    TEST_ASSERT(strcmp(kira_acpi_platform_profile_str(KIRA_PWR_BALANCED), "balanced") == 0,
                "platform_profile balanced");
    TEST_ASSERT(strcmp(kira_acpi_platform_profile_str(KIRA_PWR_PERFORMANCE), "performance") == 0,
                "platform_profile performance");
    TEST_ASSERT(strcmp(kira_acpi_platform_profile_str((kira_pwr_profile_t)42), "balanced") == 0,
                "platform_profile unknown fallback -> balanced");

    /* Strict allowlist EPP validator */
    TEST_ASSERT(kira_acpi_validate_epp_str("power") == 0, "allow power");
    TEST_ASSERT(kira_acpi_validate_epp_str("balance_power") == 0, "allow balance_power");
    TEST_ASSERT(kira_acpi_validate_epp_str("balance_performance") == 0, "allow balance_performance");
    TEST_ASSERT(kira_acpi_validate_epp_str("performance") == 0, "allow performance");

    TEST_ASSERT(kira_acpi_validate_epp_str(NULL) != 0, "reject NULL");
    TEST_ASSERT(kira_acpi_validate_epp_str("") != 0, "reject empty");
    TEST_ASSERT(kira_acpi_validate_epp_str("default") != 0, "reject default");
    TEST_ASSERT(kira_acpi_validate_epp_str("POWER") != 0, "reject uppercase POWER");
    TEST_ASSERT(kira_acpi_validate_epp_str("performance\n") != 0, "reject trailing newline");
    TEST_ASSERT(kira_acpi_validate_epp_str(" power") != 0, "reject leading space");
    TEST_ASSERT(kira_acpi_validate_epp_str("balance-power") != 0, "reject hyphenated");
    TEST_ASSERT(kira_acpi_validate_epp_str("0") != 0, "reject numeric string");
    TEST_ASSERT(kira_acpi_validate_epp_str("performance;rm") != 0, "reject injection");

    return 0;
}

int main(void) {
    printf("=== KiraOS ACPI Lid Switch & Sleep-State Policy Manager Tests ===\n");
    RUN_TEST(test_parse_lid_state_strings);
    RUN_TEST(test_parse_power_state_strings);
    RUN_TEST(test_filesystem_fixtures_and_write);
    RUN_TEST(test_lid_close_policy_and_docked_external_display);
    RUN_TEST(test_power_button_and_sleep_fallbacks);
    RUN_TEST(test_inhibitors);
    RUN_TEST(test_poll_lid_transitions_and_debounce);
    RUN_TEST(test_string_helpers_and_null_safety);
    RUN_TEST(test_parse_mem_sleep_strings);
    RUN_TEST(test_s0ix_telemetry_mocked_sysfs);
    RUN_TEST(test_lidless_host_refresh_fallback);
    RUN_TEST(test_write_power_state_rejects_symlink);
    RUN_TEST(test_read_nofollow_and_no_creat_write);
    RUN_TEST(test_write_wakeup_count);
    RUN_TEST(test_s4_precondition_ok);
    RUN_TEST(test_epp_and_platform_profile_policy);

    printf("Results: %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
