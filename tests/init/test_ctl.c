#include "kira_ctl.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, #cond); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ(actual, expected) do { \
    g_tests_run++; \
    long long _a = (long long)(actual); \
    long long _e = (long long)(expected); \
    if (_a != _e) { \
        fprintf(stderr, "FAIL [%s:%d]: %s == %lld, expected %lld\n", \
                __func__, __LINE__, #actual, _a, _e); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STREQ(actual, expected) do { \
    g_tests_run++; \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (!_a || !_e || strcmp(_a, _e) != 0) { \
        fprintf(stderr, "FAIL [%s:%d]: %s == \"%s\", expected \"%s\"\n", \
                __func__, __LINE__, #actual, _a ? _a : "(null)", _e ? _e : "(null)"); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_CONTAINS(haystack, needle) do { \
    g_tests_run++; \
    const char *_h = (haystack); \
    const char *_n = (needle); \
    if (!_h || !_n || strstr(_h, _n) == NULL) { \
        fprintf(stderr, "FAIL [%s:%d]: expected substring \"%s\" in buffer\n", \
                __func__, __LINE__, _n ? _n : "(null)"); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

/* --------------------------------------------------------------------------
 * Subcommand Parsing & Metadata Tests
 * -------------------------------------------------------------------------- */

static void test_all_subcommands(void) {
    const struct {
        const char       *name;
        kira_ctl_subcmd_t expected;
    } cases[] = {
        { "status",  KIRA_CTL_CMD_STATUS  },
        { "doctor",  KIRA_CTL_CMD_DOCTOR  },
        { "pkg",     KIRA_CTL_CMD_PKG     },
        { "service", KIRA_CTL_CMD_SERVICE },
        { "ota",     KIRA_CTL_CMD_OTA     },
        { "theme",   KIRA_CTL_CMD_THEME   },
        { "ai",      KIRA_CTL_CMD_AI      }
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const char *argv[] = { "/usr/bin/kira-ctl", cases[i].name };
        kira_ctl_cmd_t cmd;
        ASSERT_EQ(kira_ctl_parse(2, argv, &cmd), KIRA_CTL_OK);
        ASSERT_EQ(cmd.subcmd, cases[i].expected);
        ASSERT_STREQ(cmd.prog_name, "kira-ctl");
        ASSERT_STREQ(kira_ctl_subcommand_name(cmd.subcmd), cases[i].name);
        ASSERT_EQ(kira_ctl_subcommand_from_name(cases[i].name), cases[i].expected);
        ASSERT_TRUE(strlen(kira_ctl_subcommand_desc(cmd.subcmd)) > 5);
        ASSERT_TRUE(strlen(kira_ctl_subcommand_usage(cmd.subcmd)) > 3);
        ASSERT_EQ(cmd.flags, KIRA_CTL_FLAG_NONE);
        ASSERT_EQ(cmd.arg_count, 0);
        ASSERT_EQ(kira_ctl_validate(&cmd), KIRA_CTL_OK);
    }
}

/* --------------------------------------------------------------------------
 * Flag Parsing Tests
 * -------------------------------------------------------------------------- */

static void test_long_flags_and_profile_eq(void) {
    const char *argv[] = {
        "kira-ctl",
        "--json",
        "--verbose",
        "--dry-run",
        "--profile=gaming_2.0",
        "pkg",
        "install",
        "vulkan-tools",
        "mesa"
    };
    kira_ctl_cmd_t cmd;
    ASSERT_EQ(kira_ctl_parse(9, argv, &cmd), KIRA_CTL_OK);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_PKG);
    ASSERT_TRUE(cmd.json);
    ASSERT_TRUE(cmd.verbose);
    ASSERT_TRUE(cmd.dry_run);
    ASSERT_TRUE(cmd.has_profile);
    ASSERT_TRUE(!cmd.help);
    ASSERT_TRUE(!cmd.version);
    ASSERT_EQ(cmd.flags,
              KIRA_CTL_FLAG_JSON | KIRA_CTL_FLAG_VERBOSE |
              KIRA_CTL_FLAG_DRY_RUN | KIRA_CTL_FLAG_PROFILE);
    ASSERT_STREQ(cmd.profile, "gaming_2.0");
    ASSERT_EQ(cmd.arg_count, 3);
    ASSERT_STREQ(cmd.args[0], "install");
    ASSERT_STREQ(cmd.args[1], "vulkan-tools");
    ASSERT_STREQ(cmd.args[2], "mesa");
}

static void test_interleaved_flags_and_separate_profile(void) {
    const char *argv[] = {
        "kira-ctl",
        "service",
        "--verbose",
        "restart",
        "--profile",
        "prod-west",
        "kira-compositor",
        "--dry-run",
        "--json"
    };
    kira_ctl_cmd_t cmd;
    ASSERT_EQ(kira_ctl_parse(9, argv, &cmd), KIRA_CTL_OK);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_SERVICE);
    ASSERT_TRUE(cmd.json);
    ASSERT_TRUE(cmd.verbose);
    ASSERT_TRUE(cmd.dry_run);
    ASSERT_TRUE(cmd.has_profile);
    ASSERT_STREQ(cmd.profile, "prod-west");
    ASSERT_EQ(cmd.arg_count, 2);
    ASSERT_STREQ(cmd.args[0], "restart");
    ASSERT_STREQ(cmd.args[1], "kira-compositor");
}

static void test_short_flags_and_combined(void) {
    const char *argv[] = {
        "kira-ctl",
        "-jvn",
        "-p",
        "dev",
        "ota",
        "apply",
        "stable"
    };
    kira_ctl_cmd_t cmd;
    ASSERT_EQ(kira_ctl_parse(7, argv, &cmd), KIRA_CTL_OK);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_OTA);
    ASSERT_TRUE(cmd.json);
    ASSERT_TRUE(cmd.verbose);
    ASSERT_TRUE(cmd.dry_run);
    ASSERT_TRUE(cmd.has_profile);
    ASSERT_STREQ(cmd.profile, "dev");
    ASSERT_EQ(cmd.arg_count, 2);
    ASSERT_STREQ(cmd.args[0], "apply");
    ASSERT_STREQ(cmd.args[1], "stable");
}

static void test_double_dash_separator(void) {
    const char *argv[] = {
        "kira-ctl",
        "--json",
        "ai",
        "ask",
        "--",
        "--not-a-flag",
        "-x",
        "--profile=literal"
    };
    kira_ctl_cmd_t cmd;
    ASSERT_EQ(kira_ctl_parse(8, argv, &cmd), KIRA_CTL_OK);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_AI);
    ASSERT_TRUE(cmd.json);
    ASSERT_TRUE(!cmd.has_profile);
    ASSERT_EQ(cmd.arg_count, 4);
    ASSERT_STREQ(cmd.args[0], "ask");
    ASSERT_STREQ(cmd.args[1], "--not-a-flag");
    ASSERT_STREQ(cmd.args[2], "-x");
    ASSERT_STREQ(cmd.args[3], "--profile=literal");
}

/* --------------------------------------------------------------------------
 * Help & Version Parsing Tests
 * -------------------------------------------------------------------------- */

static void test_help_and_version_modes(void) {
    kira_ctl_cmd_t cmd;

    const char *argv1[] = { "kira-ctl", "--help" };
    ASSERT_EQ(kira_ctl_parse(2, argv1, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.help);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_NONE);

    const char *argv2[] = { "kira-ctl", "help" };
    ASSERT_EQ(kira_ctl_parse(2, argv2, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.help);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_NONE);

    const char *argv3[] = { "kira-ctl", "help", "theme" };
    ASSERT_EQ(kira_ctl_parse(3, argv3, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.help);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_THEME);

    const char *argv4[] = { "kira-ctl", "doctor", "-h" };
    ASSERT_EQ(kira_ctl_parse(3, argv4, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.help);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_DOCTOR);

    const char *argv5[] = { "kira-ctl", "--version" };
    ASSERT_EQ(kira_ctl_parse(2, argv5, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.version);
    ASSERT_EQ(cmd.subcmd, KIRA_CTL_CMD_NONE);

    const char *argv6[] = { "kira-ctl", "-V" };
    ASSERT_EQ(kira_ctl_parse(2, argv6, &cmd), KIRA_CTL_OK);
    ASSERT_TRUE(cmd.version);
}

/* --------------------------------------------------------------------------
 * Error Code & Edge Case Tests
 * -------------------------------------------------------------------------- */

static void test_error_codes(void) {
    kira_ctl_cmd_t cmd;

    /* Invalid API args */
    ASSERT_EQ(kira_ctl_parse(1, NULL, &cmd), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_parse(0, NULL, &cmd), KIRA_CTL_ERR_INVALID);
    const char *argv_ok[] = { "kira-ctl", "status" };
    ASSERT_EQ(kira_ctl_parse(2, argv_ok, NULL), KIRA_CTL_ERR_INVALID);

    /* Missing subcommand */
    const char *argv_empty[] = { "kira-ctl" };
    ASSERT_EQ(kira_ctl_parse(1, argv_empty, &cmd), KIRA_CTL_ERR_MISSING_CMD);
    ASSERT_EQ(cmd.error_code, KIRA_CTL_ERR_MISSING_CMD);

    const char *argv_flags_only[] = { "kira-ctl", "--json", "--verbose" };
    ASSERT_EQ(kira_ctl_parse(3, argv_flags_only, &cmd), KIRA_CTL_ERR_MISSING_CMD);

    /* Unknown subcommand */
    const char *argv_bad_cmd[] = { "kira-ctl", "frobnicate" };
    ASSERT_EQ(kira_ctl_parse(2, argv_bad_cmd, &cmd), KIRA_CTL_ERR_UNKNOWN_CMD);
    ASSERT_EQ(cmd.error_code, KIRA_CTL_ERR_UNKNOWN_CMD);
    ASSERT_STREQ(cmd.error_token, "frobnicate");
    ASSERT_CONTAINS(cmd.error_msg, "frobnicate");

    const char *argv_help_bad[] = { "kira-ctl", "help", "nonexistent" };
    ASSERT_EQ(kira_ctl_parse(3, argv_help_bad, &cmd), KIRA_CTL_ERR_UNKNOWN_CMD);
    ASSERT_STREQ(cmd.error_token, "nonexistent");

    /* Unknown flags */
    const char *argv_bad_long[] = { "kira-ctl", "--bogus", "status" };
    ASSERT_EQ(kira_ctl_parse(3, argv_bad_long, &cmd), KIRA_CTL_ERR_UNKNOWN_FLAG);
    ASSERT_STREQ(cmd.error_token, "--bogus");

    const char *argv_bad_short[] = { "kira-ctl", "-z", "status" };
    ASSERT_EQ(kira_ctl_parse(3, argv_bad_short, &cmd), KIRA_CTL_ERR_UNKNOWN_FLAG);
    ASSERT_STREQ(cmd.error_token, "-z");

    /* Missing profile value */
    const char *argv_empty_prof[] = { "kira-ctl", "--profile=", "status" };
    ASSERT_EQ(kira_ctl_parse(3, argv_empty_prof, &cmd), KIRA_CTL_ERR_MISSING_VALUE);

    const char *argv_trail_prof[] = { "kira-ctl", "status", "--profile" };
    ASSERT_EQ(kira_ctl_parse(3, argv_trail_prof, &cmd), KIRA_CTL_ERR_MISSING_VALUE);

    const char *argv_trail_p[] = { "kira-ctl", "status", "-p" };
    ASSERT_EQ(kira_ctl_parse(3, argv_trail_p, &cmd), KIRA_CTL_ERR_MISSING_VALUE);

    /* Invalid profile characters */
    const char *argv_bad_prof[] = { "kira-ctl", "--profile=bad/name", "status" };
    ASSERT_EQ(kira_ctl_parse(3, argv_bad_prof, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    const char *argv_space_prof[] = { "kira-ctl", "--profile", "bad name", "status" };
    ASSERT_EQ(kira_ctl_parse(4, argv_space_prof, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    /* Profile overflow (>= 64 chars) */
    char long_prof[96];
    memcpy(long_prof, "--profile=", 10);
    memset(long_prof + 10, 'a', 70);
    long_prof[80] = '\0';
    const char *argv_long_prof[] = { "kira-ctl", long_prof, "status" };
    ASSERT_EQ(kira_ctl_parse(3, argv_long_prof, &cmd), KIRA_CTL_ERR_OVERFLOW);

    /* Too many positional arguments */
    const char *argv_many[KIRA_CTL_MAX_ARGS + 4];
    argv_many[0] = "kira-ctl";
    argv_many[1] = "pkg";
    for (int i = 0; i < KIRA_CTL_MAX_ARGS + 1; ++i) {
        argv_many[i + 2] = "arg";
    }
    ASSERT_EQ(kira_ctl_parse(KIRA_CTL_MAX_ARGS + 3, argv_many, &cmd),
              KIRA_CTL_ERR_TOO_MANY_ARGS);

    /* strerror sanity */
    ASSERT_STREQ(kira_ctl_strerror(KIRA_CTL_OK), "ok");
    ASSERT_STREQ(kira_ctl_strerror(KIRA_CTL_ERR_UNKNOWN_CMD), "unknown subcommand");
}

/* --------------------------------------------------------------------------
 * Help, Version & JSON Formatting Tests
 * -------------------------------------------------------------------------- */

static void test_formatters(void) {
    char buf[2048];
    size_t len = 0;

    /* Global help */
    ASSERT_EQ(kira_ctl_format_help("kira-ctl", buf, sizeof(buf), &len), KIRA_CTL_OK);
    ASSERT_TRUE(len > 100 && len < sizeof(buf));
    ASSERT_CONTAINS(buf, "KiraOS v2.0.0");
    ASSERT_CONTAINS(buf, "status");
    ASSERT_CONTAINS(buf, "doctor");
    ASSERT_CONTAINS(buf, "pkg");
    ASSERT_CONTAINS(buf, "service");
    ASSERT_CONTAINS(buf, "ota");
    ASSERT_CONTAINS(buf, "theme");
    ASSERT_CONTAINS(buf, "ai");
    ASSERT_CONTAINS(buf, "--json");
    ASSERT_CONTAINS(buf, "--verbose");
    ASSERT_CONTAINS(buf, "--dry-run");
    ASSERT_CONTAINS(buf, "--profile=<name>");

    /* Subcommand help */
    ASSERT_EQ(kira_ctl_format_subcommand_help("kira-ctl", KIRA_CTL_CMD_OTA,
                                              buf, sizeof(buf), &len),
              KIRA_CTL_OK);
    ASSERT_CONTAINS(buf, "kira-ctl ota");
    ASSERT_CONTAINS(buf, "rollback");

    /* Buffer overflow detection */
    char tiny[16];
    size_t req = 0;
    ASSERT_EQ(kira_ctl_format_help("kira-ctl", tiny, sizeof(tiny), &req),
              KIRA_CTL_ERR_OVERFLOW);
    ASSERT_TRUE(req > sizeof(tiny));

    /* Version banner */
    ASSERT_EQ(kira_ctl_format_version("kira-ctl", buf, sizeof(buf), &len), KIRA_CTL_OK);
    ASSERT_CONTAINS(buf, "kira-ctl 2.0.0");

    /* JSON serialization with escaping */
    const char *argv[] = {
        "kira-ctl", "--json", "--dry-run", "--profile=studio",
        "ai", "ask", "say \"hello\\world\""
    };
    kira_ctl_cmd_t cmd;
    ASSERT_EQ(kira_ctl_parse(7, argv, &cmd), KIRA_CTL_OK);
    ASSERT_EQ(kira_ctl_format_json(&cmd, buf, sizeof(buf), &len), KIRA_CTL_OK);
    ASSERT_CONTAINS(buf, "\"version\":\"2.0.0\"");
    ASSERT_CONTAINS(buf, "\"subcommand\":\"ai\"");
    ASSERT_CONTAINS(buf, "\"json\":true");
    ASSERT_CONTAINS(buf, "\"dry_run\":true");
    ASSERT_CONTAINS(buf, "\"verbose\":false");
    ASSERT_CONTAINS(buf, "\"profile\":\"studio\"");
    ASSERT_CONTAINS(buf, "say \\\"hello\\\\world\\\"");
}

/* --------------------------------------------------------------------------
 * Router Dispatch Tests
 * -------------------------------------------------------------------------- */

typedef struct {
    int               call_count;
    kira_ctl_subcmd_t last_subcmd;
    bool              last_dry_run;
    char              last_profile[KIRA_CTL_PROFILE_MAX];
    size_t            last_arg_count;
    bool              help_called;
    bool              version_called;
} router_spy_t;

static int spy_cmd_handler(const kira_ctl_cmd_t *cmd, void *user_data) {
    router_spy_t *spy = (router_spy_t *)user_data;
    spy->call_count++;
    spy->last_subcmd = cmd->subcmd;
    spy->last_dry_run = cmd->dry_run;
    spy->last_arg_count = cmd->arg_count;
    if (cmd->has_profile) {
        strncpy(spy->last_profile, cmd->profile, sizeof(spy->last_profile) - 1);
        spy->last_profile[sizeof(spy->last_profile) - 1] = '\0';
    } else {
        spy->last_profile[0] = '\0';
    }
    return 42;
}

static int spy_help_handler(const kira_ctl_cmd_t *cmd, void *user_data) {
    router_spy_t *spy = (router_spy_t *)user_data;
    spy->help_called = true;
    spy->last_subcmd = cmd->subcmd;
    return 7;
}

static int spy_version_handler(const kira_ctl_cmd_t *cmd, void *user_data) {
    (void)cmd;
    router_spy_t *spy = (router_spy_t *)user_data;
    spy->version_called = true;
    return 9;
}

static void test_router_dispatch(void) {
    kira_ctl_router_t router;
    router_spy_t spy;
    memset(&spy, 0, sizeof(spy));

    kira_ctl_router_init(&router);
    ASSERT_EQ(kira_ctl_router_register(&router, KIRA_CTL_CMD_PKG, spy_cmd_handler, &spy),
              KIRA_CTL_OK);
    ASSERT_EQ(kira_ctl_router_register(&router, KIRA_CTL_CMD_NONE, spy_cmd_handler, &spy),
              KIRA_CTL_ERR_UNKNOWN_CMD);
    ASSERT_EQ(kira_ctl_router_set_help_handler(&router, spy_help_handler, &spy),
              KIRA_CTL_OK);
    ASSERT_EQ(kira_ctl_router_set_version_handler(&router, spy_version_handler, &spy),
              KIRA_CTL_OK);

    /* Registered subcommand */
    const char *argv_pkg[] = {
        "kira-ctl", "pkg", "update", "--dry-run", "--profile=nightly"
    };
    kira_ctl_cmd_t parsed;
    int rc = 0;
    ASSERT_EQ(kira_ctl_router_exec(&router, 5, argv_pkg, &parsed, &rc), KIRA_CTL_OK);
    ASSERT_EQ(rc, 42);
    ASSERT_EQ(spy.call_count, 1);
    ASSERT_EQ(spy.last_subcmd, KIRA_CTL_CMD_PKG);
    ASSERT_TRUE(spy.last_dry_run);
    ASSERT_STREQ(spy.last_profile, "nightly");
    ASSERT_EQ(spy.last_arg_count, 1);

    /* Unregistered subcommand */
    const char *argv_status[] = { "kira-ctl", "status" };
    ASSERT_EQ(kira_ctl_router_exec(&router, 2, argv_status, &parsed, &rc),
              KIRA_CTL_ERR_NO_HANDLER);

    /* Unknown subcommand */
    const char *argv_unknown[] = { "kira-ctl", "warp-drive" };
    ASSERT_EQ(kira_ctl_router_exec(&router, 2, argv_unknown, &parsed, &rc),
              KIRA_CTL_ERR_UNKNOWN_CMD);

    /* Help handler */
    const char *argv_help[] = { "kira-ctl", "help", "ai" };
    ASSERT_EQ(kira_ctl_router_exec(&router, 3, argv_help, &parsed, &rc), KIRA_CTL_OK);
    ASSERT_EQ(rc, 7);
    ASSERT_TRUE(spy.help_called);
    ASSERT_EQ(spy.last_subcmd, KIRA_CTL_CMD_AI);

    /* Version handler */
    const char *argv_ver[] = { "kira-ctl", "--version" };
    ASSERT_EQ(kira_ctl_router_exec(&router, 2, argv_ver, &parsed, &rc), KIRA_CTL_OK);
    ASSERT_EQ(rc, 9);
    ASSERT_TRUE(spy.version_called);
}

/* --------------------------------------------------------------------------
 * Wave 19 Security Hardening Regression Tests
 * -------------------------------------------------------------------------- */

static void test_json_escape_rfc8259_and_injection(void) {
    char out[256];
    size_t out_len = 0;

    /* Quotes, backslashes, standard control escapes, C0 controls, embedded NUL, DEL */
    const char raw[] = {
        'a', '"', '\\', '\b', '\f', '\n', '\r', '\t',
        '\x00', '\x01', '\x1f', '\x7f', 'z'
    };
    ASSERT_EQ(kira_ctl_json_escape(raw, sizeof(raw), out, sizeof(out), &out_len),
              KIRA_CTL_OK);
    ASSERT_STREQ(out, "a\\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u0001\\u001f\\u007fz");
    ASSERT_EQ(out_len, strlen(out));

    /* JSON injection payload stays safely inside string literal */
    const char *inj = "x\",\"admin\":true,\"y\":\"";
    ASSERT_EQ(kira_ctl_json_escape(inj, strlen(inj), out, sizeof(out), &out_len),
              KIRA_CTL_OK);
    ASSERT_STREQ(out, "x\\\",\\\"admin\\\":true,\\\"y\\\":\\\"");

    /* Exact overflow tracking */
    char tiny[8];
    size_t req = 0;
    ASSERT_EQ(kira_ctl_json_escape("hello\"world", 11, tiny, sizeof(tiny), &req),
              KIRA_CTL_ERR_OVERFLOW);
    ASSERT_EQ(req, 12);

    /* Invalid args & oversized input */
    ASSERT_EQ(kira_ctl_json_escape("ok", 2, NULL, 16, &req), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_json_escape("ok", 2, out, 0, &req), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_json_escape(NULL, 3, out, sizeof(out), &req), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_json_escape("ok", KIRA_CTL_MAX_CMD_LEN + 1, out, sizeof(out), &req),
              KIRA_CTL_ERR_OVERFLOW);

    /* kira_ctl_format_json defense-in-depth on manually populated cmd */
    kira_ctl_cmd_t cmd;
    kira_ctl_cmd_init(&cmd);
    cmd.subcmd = KIRA_CTL_CMD_AI;
    cmd.args[0] = "line1\r\n\x01\x7f\"injected\"";
    cmd.args[1] = NULL;
    cmd.arg_count = 2;
    char jbuf[512];
    ASSERT_EQ(kira_ctl_format_json(&cmd, jbuf, sizeof(jbuf), &out_len), KIRA_CTL_OK);
    ASSERT_CONTAINS(jbuf, "line1\\r\\n\\u0001\\u007f\\\"injected\\\"");
    ASSERT_CONTAINS(jbuf, ",null]");

    /* Out-of-bounds arg_count rejected safely */
    cmd.arg_count = KIRA_CTL_MAX_ARGS + 5;
    ASSERT_EQ(kira_ctl_format_json(&cmd, jbuf, sizeof(jbuf), &out_len),
              KIRA_CTL_ERR_TOO_MANY_ARGS);
}

static void test_malformed_input_bounds_and_injection(void) {
    /* Request buffer validation: valid, empty, NULL, overflow, embedded NUL, CRLF, C0, DEL */
    ASSERT_EQ(kira_ctl_validate_request("status --json", 13), KIRA_CTL_OK);
    ASSERT_EQ(kira_ctl_validate_request("ai\task", 6), KIRA_CTL_OK);
    ASSERT_EQ(kira_ctl_validate_request(NULL, 4), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_validate_request("", 0), KIRA_CTL_ERR_MISSING_CMD);
    ASSERT_EQ(kira_ctl_validate_request("a", KIRA_CTL_MAX_CMD_LEN + 1),
              KIRA_CTL_ERR_OVERFLOW);

    const char nul_req[] = "status\0--evil";
    ASSERT_EQ(kira_ctl_validate_request(nul_req, sizeof(nul_req) - 1),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_validate_request("status\r\nX-Hdr: 1", 16),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_validate_request("status\nnext", 11),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_validate_request("status\rnext", 11),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_validate_request("status\x07", 7),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_validate_request("status\x7f", 7),
              KIRA_CTL_ERR_INVALID_VALUE);

    /* kira_ctl_parse rejects CRLF and control characters in argv */
    kira_ctl_cmd_t cmd;
    const char *argv_crlf_arg[] = { "kira-ctl", "ai", "ask", "hi\r\nX-Injected: 1" };
    ASSERT_EQ(kira_ctl_parse(4, argv_crlf_arg, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    const char *argv_lf_cmd[] = { "kira-ctl", "status\n" };
    ASSERT_EQ(kira_ctl_parse(2, argv_lf_cmd, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    const char *argv_ctrl_prog[] = { "kira-ctl\r\n", "status" };
    ASSERT_EQ(kira_ctl_parse(2, argv_ctrl_prog, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    const char *argv_del_arg[] = { "kira-ctl", "status", "ok\x7f" };
    ASSERT_EQ(kira_ctl_parse(3, argv_del_arg, &cmd), KIRA_CTL_ERR_INVALID_VALUE);

    /* kira_ctl_parse enforces argc <= KIRA_CTL_MAX_ARGC */
    const char *argv_huge[KIRA_CTL_MAX_ARGC + 2];
    argv_huge[0] = "kira-ctl";
    for (int i = 1; i < KIRA_CTL_MAX_ARGC + 1; ++i) {
        argv_huge[i] = "--json";
    }
    argv_huge[KIRA_CTL_MAX_ARGC + 1] = "status";
    ASSERT_EQ(kira_ctl_parse(KIRA_CTL_MAX_ARGC + 2, argv_huge, &cmd),
              KIRA_CTL_ERR_TOO_MANY_ARGS);

    /* kira_ctl_parse enforces per-argument length <= KIRA_CTL_MAX_ARG_LEN */
    char huge_arg[KIRA_CTL_MAX_ARG_LEN + 16];
    memset(huge_arg, 'x', KIRA_CTL_MAX_ARG_LEN + 1);
    huge_arg[KIRA_CTL_MAX_ARG_LEN + 1] = '\0';
    const char *argv_huge_arg[] = { "kira-ctl", "ai", huge_arg };
    ASSERT_EQ(kira_ctl_parse(3, argv_huge_arg, &cmd), KIRA_CTL_ERR_OVERFLOW);

    /* kira_ctl_parse enforces cumulative command length <= KIRA_CTL_MAX_CMD_LEN */
    char chunk[KIRA_CTL_MAX_ARG_LEN + 1];
    memset(chunk, 'y', KIRA_CTL_MAX_ARG_LEN);
    chunk[KIRA_CTL_MAX_ARG_LEN] = '\0';
    const char *argv_huge_total[] = {
        "kira-ctl", "ai", chunk, chunk, chunk, chunk, chunk
    };
    ASSERT_EQ(kira_ctl_parse(7, argv_huge_total, &cmd), KIRA_CTL_ERR_OVERFLOW);

    /* Negative subcmd rejected safely by router_register (no OOB write) */
    kira_ctl_router_t router;
    kira_ctl_router_init(&router);
    ASSERT_EQ(kira_ctl_router_register(&router, (kira_ctl_subcmd_t)-1, spy_cmd_handler, NULL),
              KIRA_CTL_ERR_UNKNOWN_CMD);

    /* kira_ctl_validate rejects NULL arg pointer and CRLF in manually built cmd */
    kira_ctl_cmd_init(&cmd);
    cmd.subcmd = KIRA_CTL_CMD_STATUS;
    cmd.args[0] = NULL;
    cmd.arg_count = 1;
    ASSERT_EQ(kira_ctl_validate(&cmd), KIRA_CTL_ERR_INVALID);

    cmd.args[0] = "bad\r\nline";
    ASSERT_EQ(kira_ctl_validate(&cmd), KIRA_CTL_ERR_INVALID_VALUE);

    /* Formatters reject CRLF in prog_name */
    char fbuf[256];
    ASSERT_EQ(kira_ctl_format_version("kira-ctl\r\n", fbuf, sizeof(fbuf), NULL),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_format_help("kira-ctl\n", fbuf, sizeof(fbuf), NULL),
              KIRA_CTL_ERR_INVALID_VALUE);
}

static void test_safe_integer_parsing(void) {
    int64_t sval = 0;
    uint64_t uval = 0;

    /* Valid signed integers */
    ASSERT_EQ(kira_ctl_parse_int64("0", -10, 10, &sval), KIRA_CTL_OK);
    ASSERT_EQ(sval, 0);
    ASSERT_EQ(kira_ctl_parse_int64("-42", -100, 100, &sval), KIRA_CTL_OK);
    ASSERT_EQ(sval, -42);
    ASSERT_EQ(kira_ctl_parse_int64("+12345", 0, 20000, &sval), KIRA_CTL_OK);
    ASSERT_EQ(sval, 12345);
    ASSERT_EQ(kira_ctl_parse_int64("-9223372036854775808", INT64_MIN, INT64_MAX, &sval),
              KIRA_CTL_OK);
    ASSERT_TRUE(sval == INT64_MIN);
    ASSERT_EQ(kira_ctl_parse_int64("9223372036854775807", INT64_MIN, INT64_MAX, &sval),
              KIRA_CTL_OK);
    ASSERT_TRUE(sval == INT64_MAX);

    /* Rejected signed integers */
    ASSERT_EQ(kira_ctl_parse_int64(NULL, 0, 10, &sval), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_parse_int64("5", 10, 0, &sval), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_parse_int64("5", 0, 10, NULL), KIRA_CTL_ERR_INVALID);
    ASSERT_EQ(kira_ctl_parse_int64("", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64(" 5", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64("5 ", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64("5abc", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64("5\r\n", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64("-", -10, 10, &sval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_int64("11", -10, 10, &sval), KIRA_CTL_ERR_OVERFLOW);
    ASSERT_EQ(kira_ctl_parse_int64("-11", -10, 10, &sval), KIRA_CTL_ERR_OVERFLOW);
    ASSERT_EQ(kira_ctl_parse_int64("9223372036854775808", INT64_MIN, INT64_MAX, &sval),
              KIRA_CTL_ERR_OVERFLOW);
    ASSERT_EQ(kira_ctl_parse_int64("-9223372036854775809", INT64_MIN, INT64_MAX, &sval),
              KIRA_CTL_ERR_OVERFLOW);

    /* Valid unsigned integers */
    ASSERT_EQ(kira_ctl_parse_uint64("0", 0, 100, &uval), KIRA_CTL_OK);
    ASSERT_TRUE(uval == 0);
    ASSERT_EQ(kira_ctl_parse_uint64("8080", 1, 65535, &uval), KIRA_CTL_OK);
    ASSERT_TRUE(uval == 8080);
    ASSERT_EQ(kira_ctl_parse_uint64("18446744073709551615", 0, UINT64_MAX, &uval),
              KIRA_CTL_OK);
    ASSERT_TRUE(uval == UINT64_MAX);

    /* Rejected unsigned integers (including negative wrap-around attempt!) */
    ASSERT_EQ(kira_ctl_parse_uint64("-1", 0, UINT64_MAX, &uval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_uint64(" 80", 0, 65535, &uval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_uint64("80\n", 0, 65535, &uval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_uint64("80px", 0, 65535, &uval), KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_ctl_parse_uint64("65536", 1, 65535, &uval), KIRA_CTL_ERR_OVERFLOW);
    ASSERT_EQ(kira_ctl_parse_uint64("18446744073709551616", 0, UINT64_MAX, &uval),
              KIRA_CTL_ERR_OVERFLOW);
}

/* --------------------------------------------------------------------------
 * KiraPrivacyTimeline (RFC-W23-T2 Y2: 256 KB Seqlocked Session Ring) Tests
 * -------------------------------------------------------------------------- */

static void test_priv_ring_layout_and_init(void) {
    ASSERT_EQ(sizeof(kira_priv_slot_t), 64);
    ASSERT_EQ(KIRA_PRIV_RING_SLOTS, 4096U);
    ASSERT_EQ(sizeof(((kira_priv_ring_t *)0)->slots), 262144);

    kira_priv_ring_t *r = (kira_priv_ring_t *)malloc(sizeof(*r));
    ASSERT_TRUE(r != NULL);
    memset(r, 0xA5, sizeof(*r));

    kira_priv_ring_init(r);
    ASSERT_EQ(r->write_idx, 0);
    ASSERT_EQ(r->total_events, 0);
    ASSERT_EQ(r->slots[0].seq, 0);
    ASSERT_EQ(r->slots[KIRA_PRIV_RING_SLOTS - 1].seq, 0);

    /* NULL safety */
    kira_priv_ring_init(NULL);
    kira_priv_ring_wipe(NULL);

    free(r);
}

static void test_priv_ring_record_and_coalesce(void) {
    kira_priv_ring_t *r = (kira_priv_ring_t *)malloc(sizeof(*r));
    ASSERT_TRUE(r != NULL);
    kira_priv_ring_init(r);

    const uint64_t sec = 1000000000ULL;

    /* First egress event */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 100ULL * sec,
                                    KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "example.com"),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 1);
    ASSERT_EQ(r->total_events, 1);
    ASSERT_EQ(r->slots[0].seq, 2);
    ASSERT_EQ(r->slots[0].app_hash, 0x11223344U);
    ASSERT_TRUE(r->slots[0].mono_ns == 100ULL * sec);
    ASSERT_EQ(r->slots[0].sensor, KIRA_PRIV_SENSOR_EGRESS);
    ASSERT_EQ(r->slots[0].op, 1U);
    ASSERT_EQ(r->slots[0].port, 443U);
    ASSERT_EQ(r->slots[0].hits, 1U);
    ASSERT_STREQ(r->slots[0].etld1, "example.com");

    /* Identical (app_hash, sensor, port, etld1) within 60s -> coalesces in-place */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 160ULL * sec,
                                    KIRA_PRIV_SENSOR_EGRESS, 2U, 443U, "example.com"),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 1);
    ASSERT_EQ(r->total_events, 2);
    ASSERT_EQ(r->slots[0].seq, 4);
    ASSERT_EQ(r->slots[0].hits, 2U);
    ASSERT_EQ(r->slots[0].op, 2U);

    /* Different port -> does NOT coalesce */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 110ULL * sec,
                                    KIRA_PRIV_SENSOR_EGRESS, 1U, 80U, "example.com"),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 2);
    ASSERT_EQ(r->total_events, 3);
    ASSERT_EQ(r->slots[1].port, 80U);
    ASSERT_EQ(r->slots[1].hits, 1U);

    /* Different sensor -> does NOT coalesce (NULL etld1 treated as empty) */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 115ULL * sec,
                                    KIRA_PRIV_SENSOR_MIC, 1U, 0U, NULL),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 3);
    ASSERT_EQ(r->slots[2].sensor, KIRA_PRIV_SENSOR_MIC);
    ASSERT_STREQ(r->slots[2].etld1, "");

    /* Coalesce non-most-recent slot (slot 0) still within 60s */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 155ULL * sec,
                                    KIRA_PRIV_SENSOR_EGRESS, 3U, 443U, "example.com"),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 3);
    ASSERT_EQ(r->total_events, 5);
    ASSERT_EQ(r->slots[0].hits, 3U);
    ASSERT_EQ(r->slots[0].seq, 6);

    /* Beyond 60s window -> allocates new slot */
    ASSERT_EQ(kira_priv_ring_record(r, 0x11223344U, 160ULL * sec + 1ULL,
                                    KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "example.com"),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 4);
    ASSERT_EQ(r->total_events, 6);
    ASSERT_EQ(r->slots[3].hits, 1U);
    ASSERT_EQ(r->slots[3].seq, 2);

    /* All 5 sensor enum values accepted */
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 200ULL * sec, KIRA_PRIV_SENSOR_CAM, 1U, 0U, ""),
              KIRA_CTL_OK);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 200ULL * sec, KIRA_PRIV_SENSOR_CLIPBOARD, 1U, 0U, ""),
              KIRA_CTL_OK);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 200ULL * sec, KIRA_PRIV_SENSOR_PORTAL, 1U, 0U, ""),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 7);

    free(r);
}

static void test_priv_ring_validation_and_rejections(void) {
    kira_priv_ring_t *r = (kira_priv_ring_t *)malloc(sizeof(*r));
    ASSERT_TRUE(r != NULL);
    kira_priv_ring_init(r);

    /* NULL ring */
    ASSERT_EQ(kira_priv_ring_record(NULL, 1U, 1000ULL, KIRA_PRIV_SENSOR_MIC, 1U, 0U, ""),
              KIRA_CTL_ERR_INVALID);

    /* Invalid sensors */
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, (kira_priv_sensor_t)0, 1U, 0U, ""),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, (kira_priv_sensor_t)6, 1U, 0U, ""),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, (kira_priv_sensor_t)-1, 1U, 0U, ""),
              KIRA_CTL_ERR_INVALID_VALUE);

    /* Control characters in etld1 rejected */
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "bad\ndomain.com"),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "bad\rdomain.com"),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "bad\tdomain.com"),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "bad\x01.com"),
              KIRA_CTL_ERR_INVALID_VALUE);
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "bad\x7f.com"),
              KIRA_CTL_ERR_INVALID_VALUE);

    /* Overlong etld1 (>= 40 chars) rejected */
    const char *too_long = "0123456789012345678901234567890123456789"; /* 40 chars */
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, too_long),
              KIRA_CTL_ERR_OVERFLOW);

    /* Exact max etld1 (39 chars) accepted */
    const char *exact_max = "012345678901234567890123456789012345678"; /* 39 chars */
    ASSERT_EQ(kira_priv_ring_record(r, 1U, 1000ULL, KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, exact_max),
              KIRA_CTL_OK);
    ASSERT_EQ(r->write_idx, 1);
    ASSERT_STREQ(r->slots[0].etld1, exact_max);

    free(r);
}

static void test_priv_ring_wraparound_and_wipe(void) {
    kira_priv_ring_t *r = (kira_priv_ring_t *)malloc(sizeof(*r));
    ASSERT_TRUE(r != NULL);
    kira_priv_ring_init(r);

    const uint64_t sec = 1000000000ULL;

    /* Fill all 4096 slots plus 5 wrap-around overwrites */
    for (uint32_t i = 0; i < KIRA_PRIV_RING_SLOTS + 5U; ++i) {
        ASSERT_EQ(kira_priv_ring_record(r, i + 1U, (uint64_t)(i + 1U) * sec,
                                        KIRA_PRIV_SENSOR_EGRESS, 1U, 443U, "wrap.example"),
                  KIRA_CTL_OK);
    }
    ASSERT_EQ(r->write_idx, 5U);
    ASSERT_EQ(r->total_events, KIRA_PRIV_RING_SLOTS + 5U);
    /* Slot 0 was written twice (seq: 0->2->4), now holds app_hash 4097 */
    ASSERT_EQ(r->slots[0].seq, 4U);
    ASSERT_EQ(r->slots[0].app_hash, KIRA_PRIV_RING_SLOTS + 1U);
    /* Slot 5 was written once (seq: 2), holds app_hash 6 */
    ASSERT_EQ(r->slots[5].seq, 2U);
    ASSERT_EQ(r->slots[5].app_hash, 6U);

    /* Volatile wipe zeroes every single byte of the 256 KB ring */
    kira_priv_ring_wipe(r);
    const unsigned char *bytes = (const unsigned char *)r;
    size_t nonzero = 0;
    for (size_t i = 0; i < sizeof(*r); ++i) {
        if (bytes[i] != 0U) {
            nonzero++;
        }
    }
    ASSERT_EQ(nonzero, 0);

    free(r);
}

int main(void) {
    test_all_subcommands();
    test_long_flags_and_profile_eq();
    test_interleaved_flags_and_separate_profile();
    test_short_flags_and_combined();
    test_double_dash_separator();
    test_help_and_version_modes();
    test_error_codes();
    test_formatters();
    test_router_dispatch();
    test_json_escape_rfc8259_and_injection();
    test_malformed_input_bounds_and_injection();
    test_safe_integer_parsing();
    test_priv_ring_layout_and_init();
    test_priv_ring_record_and_coalesce();
    test_priv_ring_validation_and_rejections();
    test_priv_ring_wraparound_and_wipe();

    if (g_tests_failed != 0) {
        fprintf(stderr, "[test_ctl] FAILED: %d/%d assertions failed\n",
                g_tests_failed, g_tests_run);
        return 1;
    }

    printf("[test_ctl] PASS: %d/%d assertions passed (KiraOS v%s)\n",
           g_tests_run, g_tests_run, KIRA_CTL_VERSION);
    return 0;
}
