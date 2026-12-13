#define _POSIX_C_SOURCE 200809L

#include "kira_pwa.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define EXPECT(cond, msg) do {                                                \
    if (cond) {                                                               \
        g_passed++;                                                           \
    } else {                                                                  \
        g_failed++;                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

static void test_valid_full_manifest(void) {
    const char *json =
        "{\n"
        "  \"name\": \"Kira Notes Pro\",\n"
        "  \"short_name\": \"KiraNotes\",\n"
        "  \"start_url\": \"https://notes.kiraos.dev/app?mode=1\",\n"
        "  \"scope\": \"https://notes.kiraos.dev/\",\n"
        "  \"display\": \"standalone\",\n"
        "  \"theme_color\": \"#1A73E8\",\n"
        "  \"background_color\": \"#FFFFFF\",\n"
        "  \"prefer_related_applications\": false,\n"
        "  \"icons\": [\n"
        "    { \"src\": \"/icons/192.png\", \"sizes\": \"192x192\", \"type\": \"image/png\" },\n"
        "    { \"src\": \"/icons/512.png\", \"sizes\": \"512x512\", \"purpose\": \"any maskable\" }\n"
        "  ],\n"
        "  \"version\": 2.5,\n"
        "  \"extra_null\": null\n"
        "}\n";

    kira_pwa_manifest_t m;
    int rc = kira_pwa_parse_json(json, strlen(json), &m);
    EXPECT(rc == KIRA_PWA_OK, "valid full manifest parses cleanly");
    EXPECT(m.has_name && strcmp(m.name, "Kira Notes Pro") == 0, "name matches");
    EXPECT(m.has_short_name && strcmp(m.short_name, "KiraNotes") == 0, "short_name matches");
    EXPECT(m.has_start_url && strcmp(m.start_url, "https://notes.kiraos.dev/app?mode=1") == 0, "start_url matches");
    EXPECT(m.has_scope && strcmp(m.scope, "https://notes.kiraos.dev/") == 0, "scope matches");
    EXPECT(m.has_display && m.display == KIRA_PWA_DISPLAY_STANDALONE, "display is standalone");
    EXPECT(strcmp(kira_pwa_display_to_string(m.display), "standalone") == 0, "display_to_string standalone");
    EXPECT(m.has_theme_color && strcmp(m.theme_color, "#1A73E8") == 0, "theme_color matches");
}

static void test_display_modes(void) {
    const char *fs_json = "{\"name\":\"Arcade\",\"start_url\":\"https://game.example/\",\"display\":\"fullscreen\"}";
    const char *min_json = "{\"name\":\"Docs\",\"start_url\":\"https://docs.example/\",\"display\":\"minimal-ui\"}";
    const char *def_json = "{\"name\":\"Default\",\"start_url\":\"https://def.example/\"}";
    const char *bad_json = "{\"name\":\"Bad\",\"start_url\":\"https://bad.example/\",\"display\":\"popup\"}";

    kira_pwa_manifest_t m;
    EXPECT(kira_pwa_parse_json(fs_json, strlen(fs_json), &m) == KIRA_PWA_OK, "fullscreen parses");
    EXPECT(m.display == KIRA_PWA_DISPLAY_FULLSCREEN, "display is fullscreen");
    EXPECT(strcmp(kira_pwa_display_to_string(m.display), "fullscreen") == 0, "display_to_string fullscreen");

    EXPECT(kira_pwa_parse_json(min_json, strlen(min_json), &m) == KIRA_PWA_OK, "minimal-ui parses");
    EXPECT(m.display == KIRA_PWA_DISPLAY_MINIMAL_UI, "display is minimal-ui");
    EXPECT(strcmp(kira_pwa_display_to_string(m.display), "minimal-ui") == 0, "display_to_string minimal-ui");

    EXPECT(kira_pwa_parse_json(def_json, strlen(def_json), &m) == KIRA_PWA_OK, "default display parses");
    EXPECT(!m.has_display && m.display == KIRA_PWA_DISPLAY_BROWSER, "omitted display defaults to browser");

    EXPECT(kira_pwa_parse_json(bad_json, strlen(bad_json), &m) == KIRA_PWA_ERR_INVALID_MANIFEST,
           "unknown display mode rejected");
}

static void test_escaped_strings(void) {
    const char *json =
        "{"
        "\"name\": \"Kira \\\"Studio\\\" \\\\ Caf\\u00E9 \\u2603 \\uD83D\\uDE80\","
        "\"short_name\": \"Line1\\tTab\\/Slash\","
        "\"start_url\": \"https:\\/\\/example.com\\/app?q=a\\u0026b=1\","
        "\"display\": \"STANDALONE\","
        "\"theme_color\": \"\\u00230f0f0f\""
        "}";

    kira_pwa_manifest_t m;
    int rc = kira_pwa_parse_json(json, strlen(json), &m);
    EXPECT(rc == KIRA_PWA_OK, "escaped string manifest parses");
    EXPECT(strcmp(m.name, "Kira \"Studio\" \\ Caf\xC3\xA9 \xE2\x98\x83 \xF0\x9F\x9A\x80") == 0,
           "quotes, backslash, BMP unicode, and UTF-16 surrogate pair decoded");
    EXPECT(strcmp(m.short_name, "Line1\tTab/Slash") == 0, "tab and slash escapes decoded");
    EXPECT(strcmp(m.start_url, "https://example.com/app?q=a&b=1") == 0, "escaped URL decoded");
    EXPECT(m.display == KIRA_PWA_DISPLAY_STANDALONE, "case-insensitive display parsed");
    EXPECT(strcmp(m.theme_color, "#0f0f0f") == 0, "unicode # escape decoded");

    /* Embedded NUL escape in extracted field must be rejected */
    const char *nul_json = "{\"name\":\"Bad\\u0000Name\"}";
    EXPECT(kira_pwa_parse_json(nul_json, strlen(nul_json), &m) == KIRA_PWA_ERR_INVALID_MANIFEST,
           "embedded NUL escape rejected");
}

static void test_malformed_json_rejection(void) {
    const char *cases[] = {
        "   ",
        "[]",
        "\"just a string\"",
        "123",
        "{",
        "{\"name\": \"unterminated}",
        "{\"name\": \"trailing comma\",}",
        "{\"icons\": [1, 2,]}",
        "{name: \"unquoted key\"}",
        "{\"name\" \"missing colon\"}",
        "{\"name\": \"a\" \"short_name\": \"b\"}",
        "{\"name\": \"raw\nnewline\"}",
        "{\"name\": \"bad\\xescape\"}",
        "{\"name\": \"bad\\u123G\"}",
        "{\"name\": \"lone high\\uD800\"}",
        "{\"name\": \"lone low\\uDC00\"}",
        "{\"name\": \"bad pair\\uD800\\u0041\"}",
        "{\"num\": 01}",
        "{\"num\": 1.}",
        "{\"num\": -}",
        "{\"num\": 1e+}",
        "{\"flag\": tru}",
        "{\"flag\": fals}",
        "{\"flag\": nul}",
        "{\"name\": \"ok\"} trailing",
        "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":{\"j\":"
        "{\"k\":{\"l\":{\"m\":{\"n\":{\"o\":{\"p\":{\"q\":{\"r\":{\"s\":{\"t\":"
        "{\"u\":{\"v\":{\"w\":{\"x\":{\"y\":{\"z\":{\"1\":{\"2\":{\"3\":{\"4\":"
        "{\"5\":{\"6\":{\"7\":1}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}"
    };

    kira_pwa_manifest_t m;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int rc = kira_pwa_parse_json(cases[i], strlen(cases[i]), &m);
        EXPECT(rc == KIRA_PWA_ERR_MALFORMED_JSON, cases[i]);
    }

    /* Wrong type for known manifest fields */
    const char *wrong_type = "{\"name\": 42}";
    EXPECT(kira_pwa_parse_json(wrong_type, strlen(wrong_type), &m) == KIRA_PWA_ERR_INVALID_MANIFEST,
           "non-string value for known field rejected");
}

static void test_bounds_checking(void) {
    char big_name[256];
    memset(big_name, 'A', sizeof(big_name) - 1U);
    big_name[sizeof(big_name) - 1U] = '\0';

    char json[512];
    snprintf(json, sizeof(json), "{\"name\":\"%s\"}", big_name);

    kira_pwa_manifest_t m;
    EXPECT(kira_pwa_parse_json(json, strlen(json), &m) == KIRA_PWA_ERR_OVERFLOW,
           "oversized name rejected with overflow");

    /* Unknown long key should still parse cleanly without overflowing */
    char long_key_json[512];
    snprintf(long_key_json, sizeof(long_key_json), "{\"%s\":\"ignored\",\"name\":\"OK\"}", big_name);
    EXPECT(kira_pwa_parse_json(long_key_json, strlen(long_key_json), &m) == KIRA_PWA_OK,
           "long unknown key skipped safely");
    EXPECT(m.has_name && strcmp(m.name, "OK") == 0, "name extracted after long unknown key");
}

static void test_file_parsing(void) {
    const char *tmp_path = "build/test_manifest.webmanifest";
    FILE *fp = fopen(tmp_path, "wb");
    EXPECT(fp != NULL, "created temp manifest file");
    if (fp != NULL) {
        const char *content =
            "{\n"
            "  \"name\": \"Kira Terminal\",\n"
            "  \"short_name\": \"Term\",\n"
            "  \"start_url\": \"/terminal/index.html\",\n"
            "  \"display\": \"minimal-ui\",\n"
            "  \"theme_color\": \"#121212\"\n"
            "}\n";
        fwrite(content, 1U, strlen(content), fp);
        fclose(fp);
    }

    kira_pwa_manifest_t m;
    EXPECT(kira_pwa_parse_file(tmp_path, &m) == KIRA_PWA_OK, "parsed manifest from file");
    EXPECT(strcmp(m.name, "Kira Terminal") == 0, "file manifest name");
    EXPECT(strcmp(m.short_name, "Term") == 0, "file manifest short_name");
    EXPECT(strcmp(m.start_url, "/terminal/index.html") == 0, "file manifest start_url");
    EXPECT(m.display == KIRA_PWA_DISPLAY_MINIMAL_UI, "file manifest display");
    EXPECT(strcmp(m.theme_color, "#121212") == 0, "file manifest theme_color");

    /* RFC-W17-T3-A: symlink manifest rejection */
    const char *sym_path = "build/test_manifest_symlink.webmanifest";
    unlink(sym_path);
    EXPECT(symlink("test_manifest.webmanifest", sym_path) == 0, "created symlink manifest");
    EXPECT(kira_pwa_parse_file(sym_path, &m) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "symlink manifest rejected with O_NOFOLLOW");
    unlink(sym_path);

    /* RFC-W17-T3-A: directory rejection */
    EXPECT(kira_pwa_parse_file("build", &m) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "directory rejected by S_ISREG check");

    /* RFC-W17-T3-A: FIFO rejection (must not block) */
    const char *fifo_path = "build/test_manifest.fifo";
    unlink(fifo_path);
    EXPECT(mkfifo(fifo_path, 0600) == 0, "created test FIFO");
    EXPECT(kira_pwa_parse_file(fifo_path, &m) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "FIFO rejected without blocking");
    unlink(fifo_path);

    /* RFC-W17-T3-A: oversized manifest rejection */
    const char *big_path = "build/test_manifest_big.webmanifest";
    FILE *bfp = fopen(big_path, "wb");
    EXPECT(bfp != NULL, "created oversized manifest file");
    if (bfp != NULL) {
        char chunk[4096];
        memset(chunk, ' ', sizeof(chunk));
        for (size_t written = 0U; written < KIRA_PWA_MAX_FILE_SIZE + 16U; written += sizeof(chunk)) {
            fwrite(chunk, 1U, sizeof(chunk), bfp);
        }
        fclose(bfp);
    }
    EXPECT(kira_pwa_parse_file(big_path, &m) == KIRA_PWA_ERR_OVERFLOW,
           "oversized manifest file rejected with overflow");
    unlink(big_path);

    remove(tmp_path);

    EXPECT(kira_pwa_parse_file("build/nonexistent_manifest_xyz.webmanifest", &m) == KIRA_PWA_ERR_IO,
           "missing manifest file returns IO error");
}

static void test_launch_command_formatting(void) {
    kira_pwa_manifest_t m;
    const char *json =
        "{"
        "\"name\": \"Kira Mail\","
        "\"short_name\": \"Mail\","
        "\"start_url\": \"/inbox\","
        "\"scope\": \"/\","
        "\"display\": \"fullscreen\","
        "\"theme_color\": \"#202124\""
        "}";
    EXPECT(kira_pwa_parse_json(json, strlen(json), &m) == KIRA_PWA_OK, "manifest parsed for launch");

    kira_pwa_launch_opts_t opts = {
        .browser_bin = "/usr/bin/kira-browser",
        .profile_dir = "/home/kira/.local/share/pwa/mail",
        .origin_url = "https://mail.kiraos.dev/",
        .no_first_run = true,
        .isolate_class = true
    };

    char cmd[KIRA_PWA_CMD_MAX];
    int rc = kira_pwa_format_launch_cmd(&m, &opts, cmd, sizeof(cmd));
    EXPECT(rc == KIRA_PWA_OK, "launch command formatted");
    EXPECT(strstr(cmd, "'/usr/bin/kira-browser'") != NULL, "browser binary quoted");
    EXPECT(strstr(cmd, "'--app=https://mail.kiraos.dev/inbox'") != NULL, "relative start_url resolved");
    EXPECT(strstr(cmd, "'--user-data-dir=/home/kira/.local/share/pwa/mail'") != NULL, "isolated profile dir");
    EXPECT(strstr(cmd, "'--class=kira-pwa-mail'") != NULL, "compositor class isolation");
    EXPECT(strstr(cmd, "--start-fullscreen") != NULL, "fullscreen display flag");
    EXPECT(strstr(cmd, "--no-first-run --no-default-browser-check") != NULL, "first-run suppressed");
    EXPECT(strstr(cmd, "--disable-default-apps") != NULL, "default apps disabled");
    EXPECT(strstr(cmd, "'--kira-theme-color=#202124'") != NULL, "theme_color propagated");

    /* Too-small command buffer rejected */
    char tiny[16];
    EXPECT(kira_pwa_format_launch_cmd(&m, &opts, tiny, sizeof(tiny)) == KIRA_PWA_ERR_OVERFLOW,
           "small command buffer returns overflow");

    /* Single quotes in safe URL are still escaped safely */
    const char *quoted_json =
        "{"
        "\"name\": \"Test'App\","
        "\"start_url\": \"https://example.com/?x='hello'&y=1\","
        "\"display\": \"standalone\""
        "}";
    EXPECT(kira_pwa_parse_json(quoted_json, strlen(quoted_json), &m) == KIRA_PWA_OK, "quoted URL parsed");
    rc = kira_pwa_format_launch_cmd(&m, NULL, cmd, sizeof(cmd));
    EXPECT(rc == KIRA_PWA_OK, "quoted URL formatted safely");
    EXPECT(strstr(cmd, "'\\''hello'\\''") != NULL, "single quotes escaped safely");

    /* RFC-W17-T3-A: shell metacharacters like $ in URL are rejected outright */
    const char *shell_json =
        "{"
        "\"name\": \"TestApp\","
        "\"start_url\": \"https://example.com/?x='$(whoami)'&y=1\","
        "\"display\": \"standalone\""
        "}";
    EXPECT(kira_pwa_parse_json(shell_json, strlen(shell_json), &m) == KIRA_PWA_OK, "shell URL JSON parsed");
    EXPECT(kira_pwa_format_launch_cmd(&m, NULL, cmd, sizeof(cmd)) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "shell metacharacters in start_url rejected");
}

static void test_strict_url_and_scope_validation(void) {
    /* Valid secure-context URLs */
    const char *valid_urls[] = {
        "https://notes.kiraos.dev/app?mode=1",
        "https://example.com:8443/path#frag",
        "https://[::1]:8443/secure",
        "http://localhost",
        "http://localhost/",
        "http://localhost:8080/dashboard?v=2",
        "http://127.0.0.1:3000/",
        "http://127.0.0.1/app",
        "http://[::1]:5173/dev"
    };
    for (size_t i = 0; i < sizeof(valid_urls) / sizeof(valid_urls[0]); i++) {
        EXPECT(kira_pwa_validate_url(valid_urls[i]) == KIRA_PWA_OK, valid_urls[i]);
    }

    /* Unsafe / disallowed URLs */
    const char *invalid_urls[] = {
        "",
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "chrome://settings",
        "http://example.com/",
        "http://evil.com/phish",
        "http://localhost.evil.com/",
        "http://127.0.0.1.evil.com/",
        "http://localhost@evil.com/",
        "https://good.com@evil.com/",
        "https://",
        "https:///etc/passwd",
        "//evil.com/app",
        "https://example.com/has space",
        "https://example.com/has\ttab",
        "https://example.com/crlf\r\nX-Injected:1",
        "https://example.com/lf\n--load-extension=/evil",
        "https://example.com/cr\rfoo",
        "https://example.com/ctrl\x1b[31m",
        "https://example.com/del\x7f",
        "https://example.com/high\x80",
        "https://example.com\\@evil.com",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "http://127.0.0.1:abc/",
        /* RFC-W17-T3-A: .. path segments and shell metacharacters in absolute URLs */
        "https://example.com/app/../admin",
        "https://example.com/..",
        "http://127.0.0.1:3000/a/../../etc/passwd",
        "http://localhost/foo/../bar",
        "https://example.com/app;id",
        "https://example.com/app|cat",
        "https://example.com/app`id`",
        "https://example.com/app$(id)",
        "https://example.com/app<in",
        "https://example.com/app>out"
    };
    for (size_t i = 0; i < sizeof(invalid_urls) / sizeof(invalid_urls[0]); i++) {
        EXPECT(kira_pwa_validate_url(invalid_urls[i]) == KIRA_PWA_ERR_UNSAFE_VALUE, invalid_urls[i]);
    }
    EXPECT(kira_pwa_validate_url(NULL) == KIRA_PWA_ERR_INVALID_ARG, "NULL URL returns invalid arg");

    /* Verify launcher rejects unsafe start_url and unsafe scope in manifests */
    kira_pwa_manifest_t m;
    kira_pwa_argv_t av;
    char cmd[KIRA_PWA_CMD_MAX];

    const char *bad_manifests[] = {
        "{\"name\":\"XSS\",\"start_url\":\"javascript:alert(1)\"}",
        "{\"name\":\"Local\",\"start_url\":\"file:///etc/passwd\"}",
        "{\"name\":\"Data\",\"start_url\":\"data:text/html,<script>alert(1)</script>\"}",
        "{\"name\":\"Chrome\",\"start_url\":\"chrome://settings\"}",
        "{\"name\":\"PlainHTTP\",\"start_url\":\"http://evil.com/app\"}",
        "{\"name\":\"CRLF\",\"start_url\":\"https://example.com/a\\r\\nb\"}",
        "{\"name\":\"Space\",\"start_url\":\"https://example.com/a b\"}",
        "{\"name\":\"BadScope\",\"start_url\":\"https://example.com/app\",\"scope\":\"javascript:alert(1)\"}",
        "{\"name\":\"BadScopeHTTP\",\"start_url\":\"https://example.com/app\",\"scope\":\"http://evil.com/\"}",
        "{\"name\":\"DotDotURL\",\"start_url\":\"https://example.com/app/../admin\"}",
        "{\"name\":\"ShellScope\",\"start_url\":\"https://example.com/app\",\"scope\":\"https://example.com/;id\"}"
    };
    for (size_t i = 0; i < sizeof(bad_manifests) / sizeof(bad_manifests[0]); i++) {
        EXPECT(kira_pwa_parse_json(bad_manifests[i], strlen(bad_manifests[i]), &m) == KIRA_PWA_OK,
               "manifest JSON parses before security check");
        EXPECT(kira_pwa_build_argv(&m, NULL, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
               "build_argv rejects unsafe start_url or scope");
        EXPECT(kira_pwa_format_launch_cmd(&m, NULL, cmd, sizeof(cmd)) == KIRA_PWA_ERR_UNSAFE_VALUE,
               "format_launch_cmd rejects unsafe start_url or scope");
    }
}

static void test_scope_match_and_theme_color_hardening(void) {
    /* RFC-W17-T3-A: kira_pwa_validate_scope_match() */
    EXPECT(kira_pwa_validate_scope_match("https://notes.kiraos.dev/app?mode=1",
                                         "https://notes.kiraos.dev/"),
           "same origin root scope matches");
    EXPECT(kira_pwa_validate_scope_match("https://notes.kiraos.dev:443/app/edit",
                                         "https://NOTES.KIRAOS.DEV/app/"),
           "default port and case-insensitive host match");
    EXPECT(kira_pwa_validate_scope_match("https://notes.kiraos.dev/app/edit",
                                         "https://notes.kiraos.dev/app"),
           "path prefix without trailing slash matches subpath");
    EXPECT(kira_pwa_validate_scope_match("https://notes.kiraos.dev/app",
                                         "https://notes.kiraos.dev/app"),
           "exact path matches");
    EXPECT(kira_pwa_validate_scope_match("http://127.0.0.1:3000/dev/index.html",
                                         "http://127.0.0.1:3000/dev/"),
           "loopback same port and prefix matches");

    /* Cross-origin and out-of-scope rejections */
    EXPECT(!kira_pwa_validate_scope_match("https://evil.example/app",
                                          "https://notes.kiraos.dev/"),
           "cross-origin host rejected");
    EXPECT(!kira_pwa_validate_scope_match("https://localhost/app",
                                          "http://localhost/"),
           "scheme mismatch rejected");
    EXPECT(!kira_pwa_validate_scope_match("http://localhost:3000/app",
                                          "http://localhost:8080/"),
           "port mismatch rejected");
    EXPECT(!kira_pwa_validate_scope_match("https://notes.kiraos.dev/other",
                                          "https://notes.kiraos.dev/app/"),
           "out-of-scope path rejected");
    EXPECT(!kira_pwa_validate_scope_match("https://notes.kiraos.dev/app-evil/index.html",
                                          "https://notes.kiraos.dev/app"),
           "partial segment prefix bypass rejected");
    EXPECT(!kira_pwa_validate_scope_match(NULL, "https://notes.kiraos.dev/"),
           "NULL start_url rejected");
    EXPECT(!kira_pwa_validate_scope_match("https://notes.kiraos.dev/app", NULL),
           "NULL scope rejected");

    /* End-to-end cross-origin scope rejection in build_argv / format_launch_cmd */
    kira_pwa_manifest_t m;
    kira_pwa_argv_t av;
    char cmd[KIRA_PWA_CMD_MAX];
    const char *xorigin_json =
        "{\"name\":\"CrossOrigin\",\"start_url\":\"https://app.example/home\","
        "\"scope\":\"https://other.example/\"}";
    EXPECT(kira_pwa_parse_json(xorigin_json, strlen(xorigin_json), &m) == KIRA_PWA_OK,
           "cross-origin manifest JSON parses");
    EXPECT(kira_pwa_build_argv(&m, NULL, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "build_argv rejects cross-origin scope");
    EXPECT(kira_pwa_format_launch_cmd(&m, NULL, cmd, sizeof(cmd)) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "format_launch_cmd rejects cross-origin scope");

    /* RFC-W17-T3-A: kira_pwa_validate_theme_color() */
    EXPECT(kira_pwa_validate_theme_color("#fff"), "#RGB accepted");
    EXPECT(kira_pwa_validate_theme_color("#0f0f"), "#RGBA accepted");
    EXPECT(kira_pwa_validate_theme_color("#1A73E8"), "#RRGGBB accepted");
    EXPECT(kira_pwa_validate_theme_color("#1A73E8FF"), "#RRGGBBAA accepted");

    const char *bad_colors[] = {
        "",
        "--user-data-dir=/tmp/evil",
        "#1A73E8 --no-sandbox",
        "#12",
        "#12345",
        "#1234567",
        "#123456789",
        "#GGGGGG",
        "red",
        "rgb(0,0,0)",
        "#112233;id",
        "#112233\n--evil"
    };
    for (size_t i = 0; i < sizeof(bad_colors) / sizeof(bad_colors[0]); i++) {
        EXPECT(!kira_pwa_validate_theme_color(bad_colors[i]), bad_colors[i]);
    }
    EXPECT(!kira_pwa_validate_theme_color(NULL), "NULL theme_color rejected");

    /* Theme color flag injection rejected during JSON parse and build_argv */
    const char *flag_color_json =
        "{\"name\":\"FlagColor\",\"start_url\":\"https://example.com/\","
        "\"theme_color\":\"--user-data-dir=/tmp/evil\"}";
    EXPECT(kira_pwa_parse_json(flag_color_json, strlen(flag_color_json), &m) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "parse_json rejects flag injection in theme_color");

    kira_pwa_manifest_init(&m);
    snprintf(m.name, sizeof(m.name), "DirectStruct");
    m.has_name = true;
    snprintf(m.start_url, sizeof(m.start_url), "https://example.com/");
    m.has_start_url = true;
    snprintf(m.theme_color, sizeof(m.theme_color), "--user-data-dir=/tmp/evil");
    m.has_theme_color = true;
    EXPECT(kira_pwa_build_argv(&m, NULL, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "build_argv rejects flag injection in direct struct theme_color");

    /* Shell/control metacharacters in name rejected in parse_json and build_argv */
    const char *bad_names[] = {
        "{\"name\":\"Bad;Name\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad|Name\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad`id`\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad$(id)\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad<Name\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad>Name\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad\\nName\",\"start_url\":\"https://example.com/\"}",
        "{\"name\":\"Bad\\rName\",\"start_url\":\"https://example.com/\"}"
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        EXPECT(kira_pwa_parse_json(bad_names[i], strlen(bad_names[i]), &m) == KIRA_PWA_ERR_UNSAFE_VALUE,
               bad_names[i]);
    }
}

static void test_profile_id_containment(void) {
    /* Verify aligned default profile root constant */
    EXPECT(strcmp(KIRA_PWA_DEFAULT_PROFILES, "/var/lib/kira/pwa/profiles") == 0,
           "KIRA_PWA_DEFAULT_PROFILES aligned to /var/lib/kira/pwa/profiles");

    /* Valid profile IDs */
    EXPECT(kira_pwa_validate_profile_id("kiranotes") == KIRA_PWA_OK, "simple profile_id valid");
    EXPECT(kira_pwa_validate_profile_id("dev-local_v2") == KIRA_PWA_OK, "alnum dash underscore valid");
    EXPECT(kira_pwa_validate_profile_id("App_01-Prod") == KIRA_PWA_OK, "mixed-case alnum dash underscore valid");
    EXPECT(kira_pwa_validate_profile_id("dev-local_v2.1") == KIRA_PWA_ERR_UNSAFE_VALUE, "dot in profile_id rejected");

    /* Unsafe profile IDs that attempt directory escape or flag/control/shell injection */
    const char *bad_ids[] = {
        "",
        ".",
        "..",
        "../escape",
        "foo/../bar",
        "a..b",
        "sub/dir",
        "sub\\dir",
        "-flag",
        "has space",
        "ctrl\nid",
        "ctrl\rid",
        "del\x7fid",
        "high\x80id",
        "bad;id",
        "bad|id",
        "bad`id`",
        "bad$id",
        "bad<id",
        "bad>id"
    };
    for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
        EXPECT(kira_pwa_validate_profile_id(bad_ids[i]) == KIRA_PWA_ERR_UNSAFE_VALUE, bad_ids[i]);
    }
    EXPECT(kira_pwa_validate_profile_id(NULL) == KIRA_PWA_ERR_INVALID_ARG, "NULL profile_id invalid arg");

    /* Contained profile directory resolution */
    char dir[256];
    EXPECT(kira_pwa_resolve_profile_dir(NULL, "dev-local", dir, sizeof(dir)) == KIRA_PWA_OK,
           "default profile root resolution succeeds");
    EXPECT(strcmp(dir, "/var/lib/kira/pwa/profiles/dev-local") == 0,
           "resolved under default sandboxed root /var/lib/kira/pwa/profiles");

    EXPECT(kira_pwa_resolve_profile_dir("/var/lib/kira/pwa/profiles/", "notes", dir, sizeof(dir)) == KIRA_PWA_OK,
           "trailing slash stripped cleanly");
    EXPECT(strcmp(dir, "/var/lib/kira/pwa/profiles/notes") == 0,
           "no double slash in resolved dir");

    EXPECT(kira_pwa_resolve_profile_dir(NULL, "../escape", dir, sizeof(dir)) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "../escape profile_id rejected");
    EXPECT(kira_pwa_resolve_profile_dir("/var/lib/kira/pwa/../etc", "notes", dir, sizeof(dir)) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "traversal in profile_root rejected");
    EXPECT(kira_pwa_resolve_profile_dir("/", "notes", dir, sizeof(dir)) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "bare root / rejected as profile_root");

    /* End-to-end rejection via kira_pwa_build_argv */
    kira_pwa_manifest_t m;
    const char *json = "{\"name\":\"Safe\",\"start_url\":\"https://notes.kiraos.dev/app\"}";
    EXPECT(kira_pwa_parse_json(json, strlen(json), &m) == KIRA_PWA_OK, "safe manifest parsed");

    kira_pwa_argv_t av;
    kira_pwa_launch_opts_t bad_id_opts = {
        .profile_id = "../escape",
        .no_first_run = true
    };
    EXPECT(kira_pwa_build_argv(&m, &bad_id_opts, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "build_argv rejects ../escape profile_id");

    kira_pwa_launch_opts_t bad_dir_opts = {
        .profile_dir = "/var/lib/kira/pwa/profiles/../../etc",
        .no_first_run = true
    };
    EXPECT(kira_pwa_build_argv(&m, &bad_dir_opts, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "build_argv rejects traversal in profile_dir");

    kira_pwa_launch_opts_t escaped_root_opts = {
        .profile_root = "/var/lib/kira/pwa/profiles",
        .profile_dir = "/tmp/outside",
        .no_first_run = true
    };
    EXPECT(kira_pwa_build_argv(&m, &escaped_root_opts, &av) == KIRA_PWA_ERR_UNSAFE_VALUE,
           "build_argv rejects profile_dir outside profile_root");
}

static void test_execve_argv_builder(void) {
    /* 1. Valid https:// PWA with default options */
    kira_pwa_manifest_t m_https;
    const char *https_json =
        "{"
        "\"name\": \"Kira Notes\","
        "\"short_name\": \"KiraNotes\","
        "\"start_url\": \"https://notes.kiraos.dev/app\","
        "\"scope\": \"https://notes.kiraos.dev/\","
        "\"display\": \"standalone\","
        "\"theme_color\": \"#1A73E8\""
        "}";
    EXPECT(kira_pwa_parse_json(https_json, strlen(https_json), &m_https) == KIRA_PWA_OK,
           "https manifest parsed");

    kira_pwa_argv_t av;
    int rc = kira_pwa_build_argv(&m_https, NULL, &av);
    EXPECT(rc == KIRA_PWA_OK, "https build_argv succeeds");
    EXPECT(av.argc == 9U, "https argv has exact expected argc (9)");
    EXPECT(av.argv[av.argc] == NULL, "https argv is NULL-terminated for execve");
    EXPECT(strcmp(av.argv[0], "/usr/bin/chromium") == 0, "argv[0] is default chromium binary");
    EXPECT(strcmp(av.argv[1], "--app=https://notes.kiraos.dev/app") == 0, "argv[1] is --app=<url>");
    EXPECT(strcmp(av.argv[2], "--user-data-dir=/var/lib/kira/pwa/profiles/kiranotes") == 0,
           "argv[2] is --user-data-dir=<isolated_dir>");
    EXPECT(strcmp(av.argv[3], "--class=kira-pwa-kiranotes") == 0, "argv[3] is compositor class");
    EXPECT(strcmp(av.argv[4], "--new-window") == 0, "argv[4] is --new-window");
    EXPECT(strcmp(av.argv[5], "--no-first-run") == 0, "argv[5] is --no-first-run");
    EXPECT(strcmp(av.argv[6], "--no-default-browser-check") == 0, "argv[6] is --no-default-browser-check");
    EXPECT(strcmp(av.argv[7], "--disable-default-apps") == 0, "argv[7] is --disable-default-apps");
    EXPECT(strcmp(av.argv[8], "--kira-theme-color=#1A73E8") == 0, "argv[8] is theme color");

    /* 2. Valid http://127.0.0.1:3000/ loopback PWA with explicit profile_id */
    kira_pwa_manifest_t m_local;
    const char *local_json =
        "{"
        "\"name\": \"Local Dev Dashboard\","
        "\"start_url\": \"http://127.0.0.1:3000/\","
        "\"scope\": \"http://127.0.0.1:3000/\","
        "\"display\": \"standalone\""
        "}";
    EXPECT(kira_pwa_parse_json(local_json, strlen(local_json), &m_local) == KIRA_PWA_OK,
           "loopback manifest parsed");

    kira_pwa_launch_opts_t local_opts = {
        .browser_bin = "/usr/bin/chromium",
        .profile_root = "/var/lib/kira/pwa/profiles",
        .profile_id = "dev-local",
        .no_first_run = true,
        .isolate_class = false
    };

    rc = kira_pwa_build_argv(&m_local, &local_opts, &av);
    EXPECT(rc == KIRA_PWA_OK, "http://127.0.0.1:3000/ build_argv succeeds");
    EXPECT(av.argc == 7U, "loopback argv has exact expected argc (7)");
    EXPECT(av.argv[av.argc] == NULL, "loopback argv is NULL-terminated for execve");
    EXPECT(strcmp(av.argv[0], "/usr/bin/chromium") == 0, "loopback argv[0] is chromium");
    EXPECT(strcmp(av.argv[1], "--app=http://127.0.0.1:3000/") == 0, "loopback argv[1] is --app=http://127.0.0.1:3000/");
    EXPECT(strcmp(av.argv[2], "--user-data-dir=/var/lib/kira/pwa/profiles/dev-local") == 0,
           "loopback argv[2] is isolated profile dir");
    EXPECT(strcmp(av.argv[3], "--new-window") == 0, "loopback argv[3] is --new-window");
    EXPECT(strcmp(av.argv[4], "--no-first-run") == 0, "loopback argv[4] is --no-first-run");
    EXPECT(strcmp(av.argv[5], "--no-default-browser-check") == 0, "loopback argv[5] is --no-default-browser-check");
    EXPECT(strcmp(av.argv[6], "--disable-default-apps") == 0, "loopback argv[6] is --disable-default-apps");
}

static void test_app_url_and_profile_id_hardening(void) {
    /* Valid --app=<url> targets: https:// and local dev http://127.0.0.1 / http://localhost */
    const char *valid_app_urls[] = {
        "https://app.kiraos.dev/",
        "https://notes.kiraos.dev:8443/workspace?id=42#top",
        "http://127.0.0.1",
        "http://127.0.0.1:3000/dev",
        "http://localhost",
        "http://localhost:5173/index.html"
    };
    for (size_t i = 0; i < sizeof(valid_app_urls) / sizeof(valid_app_urls[0]); i++) {
        EXPECT(kira_pwa_validate_app_url(valid_app_urls[i]) == KIRA_PWA_OK, valid_app_urls[i]);
    }

    /* Rejected --app=<url> targets: unsafe schemes, whitespace, control chars, flag injection */
    const char *invalid_app_urls[] = {
        "",
        "file:///etc/passwd",
        "FILE:///etc/shadow",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "chrome://settings",
        "http://example.com/",
        "--no-sandbox",
        "--app=file:///etc/passwd",
        "--user-data-dir=/tmp/evil",
        "-disable-gpu",
        " https://app.kiraos.dev/",
        "https://app.kiraos.dev/ --no-sandbox",
        "https://app.kiraos.dev/\t--evil",
        "https://app.kiraos.dev/\n--evil",
        "https://app.kiraos.dev/\r--evil",
        "https://app.kiraos.dev/\x01" "ctrl",
        "https://app.kiraos.dev/\x7f" "del"
    };
    for (size_t i = 0; i < sizeof(invalid_app_urls) / sizeof(invalid_app_urls[0]); i++) {
        EXPECT(kira_pwa_validate_app_url(invalid_app_urls[i]) == KIRA_PWA_ERR_UNSAFE_VALUE,
               invalid_app_urls[i]);
    }
    EXPECT(kira_pwa_validate_app_url(NULL) == KIRA_PWA_ERR_INVALID_ARG,
           "NULL app URL returns invalid arg");

    /* Profile ID strict [a-zA-Z0-9_-]{1,64} boundary & rejection tests */
    char max_id[KIRA_PWA_PROFILE_ID_MAX + 1U];
    memset(max_id, 'a', KIRA_PWA_PROFILE_ID_MAX);
    max_id[KIRA_PWA_PROFILE_ID_MAX] = '\0';
    EXPECT(kira_pwa_validate_profile_id(max_id) == KIRA_PWA_OK, "64-char profile_id accepted");

    char over_id[KIRA_PWA_PROFILE_ID_MAX + 2U];
    memset(over_id, 'b', KIRA_PWA_PROFILE_ID_MAX + 1U);
    over_id[KIRA_PWA_PROFILE_ID_MAX + 1U] = '\0';
    EXPECT(kira_pwa_validate_profile_id(over_id) == KIRA_PWA_ERR_OVERFLOW,
           "65-char profile_id rejected with overflow");

    EXPECT(kira_pwa_validate_profile_id("a") == KIRA_PWA_OK, "1-char profile_id accepted");
    EXPECT(kira_pwa_validate_profile_id("_profile-09_AZ") == KIRA_PWA_OK,
           "underscore/dash/alnum profile_id accepted");

    const char *strict_bad_ids[] = {
        "--user-data-dir=/tmp/evil",
        "app.v1",
        "app@prod",
        "app:1",
        "app=1",
        "app/sub",
        "..",
        "a b",
        "a\tb"
    };
    for (size_t i = 0; i < sizeof(strict_bad_ids) / sizeof(strict_bad_ids[0]); i++) {
        EXPECT(kira_pwa_validate_profile_id(strict_bad_ids[i]) == KIRA_PWA_ERR_UNSAFE_VALUE,
               strict_bad_ids[i]);
    }
}

static void test_build_chromium_cmd(void) {
    char buf[KIRA_PWA_CMD_MAX];

    /* Valid HTTPS URLs and isolated absolute profile directories */
    int rc = kira_pwa_build_chromium_cmd(
        "https://notes.kiraos.dev/app?mode=1",
        "/var/lib/kira/pwa/profiles/notes",
        buf, sizeof(buf));
    EXPECT(rc == 0, "valid https URL and profile dir succeed");
    EXPECT(strcmp(buf,
                  "chromium --app=https://notes.kiraos.dev/app?mode=1 "
                  "--user-data-dir=/var/lib/kira/pwa/profiles/notes "
                  "--no-first-run --disable-background-networking") == 0,
           "hardened chromium command formatted exactly");

    rc = kira_pwa_build_chromium_cmd(
        "https://[::1]:8443/secure#top",
        "/home/kira/.local/share/kira-pwa/dev_01",
        buf, sizeof(buf));
    EXPECT(rc == 0, "valid IPv6 https URL and dot-dir profile path succeed");
    EXPECT(strstr(buf, "--app=https://[::1]:8443/secure#top") != NULL, "IPv6 --app flag present");
    EXPECT(strstr(buf, "--user-data-dir=/home/kira/.local/share/kira-pwa/dev_01") != NULL,
           "dot-dir --user-data-dir flag present");
    EXPECT(strstr(buf, "--no-first-run") != NULL, "--no-first-run present");
    EXPECT(strstr(buf, "--disable-background-networking") != NULL,
           "--disable-background-networking present");

    /* NULL / zero-capacity arguments rejected */
    EXPECT(kira_pwa_build_chromium_cmd(NULL, "/var/lib/kira/pwa/p1", buf, sizeof(buf)) == -1,
           "NULL https_url rejected");
    EXPECT(kira_pwa_build_chromium_cmd("https://example.com/", NULL, buf, sizeof(buf)) == -1,
           "NULL profile_dir rejected");
    EXPECT(kira_pwa_build_chromium_cmd("https://example.com/", "/var/lib/kira/pwa/p1", NULL, sizeof(buf)) == -1,
           "NULL out_buf rejected");
    EXPECT(kira_pwa_build_chromium_cmd("https://example.com/", "/var/lib/kira/pwa/p1", buf, 0U) == -1,
           "zero out_cap rejected");

    /* Non-HTTPS schemes and unsafe URLs strictly rejected */
    const char *bad_urls[] = {
        "",
        "http://example.com/app",
        "http://localhost:3000/app",
        "http://127.0.0.1:8080/app",
        "HTTPS://example.com/app",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "chrome://settings",
        "https://",
        "https://good.com@evil.com/",
        "https://example.com/app/../admin",
        "https://example.com/has space",
        "https://example.com/has\ttab",
        "https://example.com/has\nnewline",
        "https://example.com/has\rcr",
        "https://example.com/'single'",
        "https://example.com/\"double\"",
        "https://example.com/a;id",
        "https://example.com/a|cat",
        "https://example.com/a&id",
        "https://example.com/a`id`",
        "https://example.com/a$(id)",
        "https://example.com/a<in",
        "https://example.com/a>out",
        "https://example.com/a\\b",
        "https://example.com/a*b",
        "https://example.com/a{b}"
    };
    for (size_t i = 0; i < sizeof(bad_urls) / sizeof(bad_urls[0]); i++) {
        buf[0] = 'X';
        rc = kira_pwa_build_chromium_cmd(bad_urls[i], "/var/lib/kira/pwa/profiles/ok", buf, sizeof(buf));
        EXPECT(rc == -1, bad_urls[i]);
        EXPECT(buf[0] == '\0', "out_buf cleared on invalid URL");
    }

    /* Unsafe profile_dir values strictly rejected */
    const char *bad_dirs[] = {
        "",
        "/",
        "relative/path",
        "./relative",
        "/var/lib/kira/../etc",
        "/var/lib/kira/..",
        "/var/lib/kira/foo..bar",
        "/var/lib/kira/has space",
        "/var/lib/kira/has\ttab",
        "/var/lib/kira/has\nnewline",
        "/var/lib/kira/'quoted'",
        "/var/lib/kira/\"quoted\"",
        "/var/lib/kira/p;id",
        "/var/lib/kira/p|cat",
        "/var/lib/kira/p&id",
        "/var/lib/kira/p`id`",
        "/var/lib/kira/p$(id)",
        "/var/lib/kira/p<in",
        "/var/lib/kira/p>out",
        "/var/lib/kira/p\\x",
        "/var/lib/kira/p*glob",
        "/var/lib/kira/p?glob",
        "/var/lib/kira/p~tilde"
    };
    for (size_t i = 0; i < sizeof(bad_dirs) / sizeof(bad_dirs[0]); i++) {
        buf[0] = 'X';
        rc = kira_pwa_build_chromium_cmd("https://notes.kiraos.dev/app", bad_dirs[i], buf, sizeof(buf));
        EXPECT(rc == -1, bad_dirs[i]);
        EXPECT(buf[0] == '\0', "out_buf cleared on invalid profile_dir");
    }

    /* Exact buffer capacity vs 1-byte-too-small overflow boundary */
    const char *exact_expected =
        "chromium --app=https://a.io/ --user-data-dir=/p/a "
        "--no-first-run --disable-background-networking";
    size_t exact_len = strlen(exact_expected);
    char exact_buf[256];
    EXPECT(kira_pwa_build_chromium_cmd("https://a.io/", "/p/a", exact_buf, exact_len + 1U) == 0,
           "exact capacity succeeds");
    EXPECT(strcmp(exact_buf, exact_expected) == 0, "exact capacity output matches");

    exact_buf[0] = 'X';
    EXPECT(kira_pwa_build_chromium_cmd("https://a.io/", "/p/a", exact_buf, exact_len) == -1,
           "1 byte short returns -1 overflow");
    EXPECT(exact_buf[0] == '\0', "out_buf cleared on overflow");

    char tiny[16];
    EXPECT(kira_pwa_build_chromium_cmd("https://a.io/", "/p/a", tiny, sizeof(tiny)) == -1,
           "tiny buffer returns -1 overflow");
}

static void test_w28_fscrypt_v2_locking(void) {
    kira_pwa_fscrypt_status_t st;
    EXPECT(kira_pwa_probe_fscrypt_v2(NULL, &st) == -EINVAL,
           "probe rejects NULL profile_dir with -EINVAL");
    EXPECT(kira_pwa_probe_fscrypt_v2("", &st) == -EINVAL,
           "probe rejects empty profile_dir with -EINVAL");
    EXPECT(kira_pwa_probe_fscrypt_v2("/tmp", NULL) == -EINVAL,
           "probe rejects NULL out with -EINVAL");
    EXPECT(kira_pwa_probe_fscrypt_v2("/nonexistent_kira_pwa_w28_dir_xyz", &st) == -ENOENT,
           "probe returns -ENOENT for nonexistent dir");

    EXPECT(kira_pwa_probe_fscrypt_v2("/tmp", &st) == 0,
           "probe succeeds on /tmp");
    EXPECT(st.lacros_disabled, "lacros_disabled is always true");
    EXPECT(st.crosvm_disabled, "crosvm_disabled is always true");
    EXPECT(st.fs_magic != 0U, "fs_magic populated from statfs");
    EXPECT(st.fs_name[0] != '\0', "fs_name populated");
    bool expected_v2 = (st.fs_magic == 0xEF53U || st.fs_magic == 0xF2F52010U);
    EXPECT(st.fs_supports_fscrypt_v2 == expected_v2,
           "fs_supports_fscrypt_v2 honestly matches ext4/f2fs");
    EXPECT(st.fallback_warn == !expected_v2,
           "fallback_warn is true whenever fscrypt v2 is unsupported");
    if (st.fs_magic == 0xEF53U) {
        EXPECT(strcmp(st.fs_name, "ext4") == 0, "ext4 fs_name matches");
    } else if (st.fs_magic == 0xF2F52010U) {
        EXPECT(strcmp(st.fs_name, "f2fs") == 0, "f2fs fs_name matches");
    }

    kira_pwa_lock_plan_t plan;
    EXPECT(kira_pwa_build_lock_plan(true, NULL) == -EINVAL,
           "build_lock_plan rejects NULL out with -EINVAL");
    EXPECT(kira_pwa_build_lock_plan(true, &plan) == 0,
           "build_lock_plan succeeds with fscrypt_active=true");
    EXPECT(plan.cgroup_kill_first, "lock plan always sets cgroup_kill_first");
    EXPECT(plan.evict_fscrypt_v2_key, "lock plan sets evict_fscrypt_v2_key when active");
    EXPECT(plan.require_populated_zero, "lock plan always sets require_populated_zero");

    EXPECT(kira_pwa_build_lock_plan(false, &plan) == 0,
           "build_lock_plan succeeds with fscrypt_active=false");
    EXPECT(plan.cgroup_kill_first, "fallback lock plan sets cgroup_kill_first");
    EXPECT(!plan.evict_fscrypt_v2_key, "fallback lock plan does not evict key");
    EXPECT(plan.require_populated_zero, "fallback lock plan sets require_populated_zero");

    EXPECT(kira_pwa_w28_selftest() == 0, "kira_pwa_w28_selftest passes");
}

int main(void) {
    test_valid_full_manifest();
    test_display_modes();
    test_escaped_strings();
    test_malformed_json_rejection();
    test_bounds_checking();
    test_file_parsing();
    test_launch_command_formatting();
    test_strict_url_and_scope_validation();
    test_scope_match_and_theme_color_hardening();
    test_profile_id_containment();
    test_execve_argv_builder();
    test_app_url_and_profile_id_hardening();
    test_build_chromium_cmd();
    test_w28_fscrypt_v2_locking();

    printf("test_pwa: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
