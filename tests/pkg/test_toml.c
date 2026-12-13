/*
 * KiraOS v1.6.0 Zero-Dependency TOML Config Parser Test Suite
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_toml.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

/* 1. Full KiraOS system config with root keys, sections, dotted sections, comments, all value types */
static void test_full_config(void) {
    const char *cfg =
        "# KiraOS v1.6.0 System Configuration\n"
        "os_name = \"KiraOS\"\n"
        "build_id = 1600 # inline comment\n"
        "debug = false\n"
        "\n"
        "[display]\n"
        "width = 2560\n"
        "height = 1440\n"
        "hdr = true\n"
        "driver = 'drm-kms' # literal string\n"
        "\n"
        "[ network . dns ]\n"
        "primary = \"1.1.1.1\"\n"
        "timeout_ms = +2500\n"
        "retries = 3\n"
        "use_doh = true\n"
        "cache.max_entries = 10_000\n";

    kira_toml_table_t tbl;
    kira_toml_init(&tbl);
    int rc = kira_toml_parse_str(&tbl, cfg);
    check_cond("Parse full KiraOS config succeeds", rc == KIRA_TOML_OK);
    check_cond("Entry count == 12", kira_toml_count(&tbl) == 12U);

    const char *s = NULL;
    int64_t iv = 0;
    bool bv = false;

    check_cond("Root string os_name (NULL section)",
               kira_toml_get_str(&tbl, NULL, "os_name", &s) == KIRA_TOML_OK
               && strcmp(s, "KiraOS") == 0);
    check_cond("Root string os_name (\"\" section)",
               kira_toml_get_str(&tbl, "", "os_name", &s) == KIRA_TOML_OK
               && strcmp(s, "KiraOS") == 0);
    check_cond("Root i64 build_id == 1600",
               kira_toml_get_i64(&tbl, NULL, "build_id", &iv) == KIRA_TOML_OK
               && iv == 1600);
    check_cond("Root bool debug == false",
               kira_toml_get_bool(&tbl, NULL, "debug", &bv) == KIRA_TOML_OK
               && bv == false);

    check_cond("[display] width == 2560",
               kira_toml_get_i64(&tbl, "display", "width", &iv) == KIRA_TOML_OK
               && iv == 2560);
    check_cond("[display] hdr == true",
               kira_toml_get_bool(&tbl, "display", "hdr", &bv) == KIRA_TOML_OK
               && bv == true);
    check_cond("[display] driver literal string == 'drm-kms'",
               kira_toml_get_str(&tbl, "display", "driver", &s) == KIRA_TOML_OK
               && strcmp(s, "drm-kms") == 0);

    check_cond("[network.dns] normalized section primary == 1.1.1.1",
               kira_toml_get_str(&tbl, "network.dns", "primary", &s) == KIRA_TOML_OK
               && strcmp(s, "1.1.1.1") == 0);
    check_cond("[network.dns] signed positive +2500",
               kira_toml_get_i64(&tbl, "network.dns", "timeout_ms", &iv) == KIRA_TOML_OK
               && iv == 2500);
    check_cond("[network.dns] dotted key cache.max_entries == 10000",
               kira_toml_get_i64(&tbl, "network.dns.cache", "max_entries", &iv) == KIRA_TOML_OK
               && iv == 10000);

    /* Type mismatch & missing key checks */
    check_cond("Type mismatch: get_i64 on string returns KIRA_TOML_ERR_TYPE",
               kira_toml_get_i64(&tbl, "display", "driver", &iv) == KIRA_TOML_ERR_TYPE);
    check_cond("Type mismatch: get_bool on i64 returns KIRA_TOML_ERR_TYPE",
               kira_toml_get_bool(&tbl, "display", "width", &bv) == KIRA_TOML_ERR_TYPE);
    check_cond("Type mismatch: get_str on bool returns KIRA_TOML_ERR_TYPE",
               kira_toml_get_str(&tbl, "display", "hdr", &s) == KIRA_TOML_ERR_TYPE);
    check_cond("Missing key returns KIRA_TOML_ERR_NOT_FOUND",
               kira_toml_get_str(&tbl, "display", "nonexistent", &s) == KIRA_TOML_ERR_NOT_FOUND);
    check_cond("has_key true for existing, false for missing",
               kira_toml_has_key(&tbl, "display", "width")
               && !kira_toml_has_key(&tbl, "display", "missing"));

    kira_toml_free(&tbl);
}

/* 2. String escapes, Unicode (\u, \U), literal strings, and '#' inside strings */
static void test_strings_and_escapes(void) {
    const char *cfg =
        "[strings]\n"
        "empty = \"\"\n"
        "escapes = \"line1\\nline2\\t\\\"quoted\\\"\\\\\\b\\f\\r\"\n"
        "hash_inside = \"color = #FF00AA # not a comment\"\n"
        "unicode_bmp = \"\\u0041\\u03A9\\u20AC\"\n"
        "unicode_sup = \"\\U0001F680\"\n"
        "literal = 'C:\\Users\\kira\\#raw\\n'\n"
        "\"quoted key\" = \"val\"\n";

    kira_toml_table_t tbl;
    kira_toml_init(&tbl);
    int rc = kira_toml_parse_str(&tbl, cfg);
    check_cond("Parse string escapes config succeeds", rc == KIRA_TOML_OK);

    const char *s = NULL;
    check_cond("Empty string",
               kira_toml_get_str(&tbl, "strings", "empty", &s) == KIRA_TOML_OK
               && strcmp(s, "") == 0);
    check_cond("Standard escapes (\\n, \\t, \\\", \\\\, \\b, \\f, \\r)",
               kira_toml_get_str(&tbl, "strings", "escapes", &s) == KIRA_TOML_OK
               && strcmp(s, "line1\nline2\t\"quoted\"\\\b\f\r") == 0);
    check_cond("'#' inside double-quoted string preserved",
               kira_toml_get_str(&tbl, "strings", "hash_inside", &s) == KIRA_TOML_OK
               && strcmp(s, "color = #FF00AA # not a comment") == 0);
    /* U+0041='A', U+03A9=0xCE 0xA9, U+20AC=0xE2 0x82 0xAC */
    check_cond("\\uXXXX BMP UTF-8 encoding (A, Omega, Euro)",
               kira_toml_get_str(&tbl, "strings", "unicode_bmp", &s) == KIRA_TOML_OK
               && strcmp(s, "A\xCE\xA9\xE2\x82\xAC") == 0);
    /* U+1F680 (rocket) = 0xF0 0x9F 0x9A 0x80 */
    check_cond("\\UXXXXXXXX 4-byte UTF-8 encoding (U+1F680)",
               kira_toml_get_str(&tbl, "strings", "unicode_sup", &s) == KIRA_TOML_OK
               && strcmp(s, "\xF0\x9F\x9A\x80") == 0);
    check_cond("Single-quoted literal string preserves backslashes and '#'",
               kira_toml_get_str(&tbl, "strings", "literal", &s) == KIRA_TOML_OK
               && strcmp(s, "C:\\Users\\kira\\#raw\\n") == 0);
    check_cond("Quoted key with space",
               kira_toml_get_str(&tbl, "strings", "quoted key", &s) == KIRA_TOML_OK
               && strcmp(s, "val") == 0);

    kira_toml_free(&tbl);
}

/* 3. Signed 64-bit integers: limits, signs, underscores, hex/octal/binary */
static void test_integers(void) {
    const char *cfg =
        "[ints]\n"
        "zero = 0\n"
        "pos_zero = +0\n"
        "neg_zero = -0\n"
        "neg = -42_000\n"
        "max_i64 = 9223372036854775807\n"
        "min_i64 = -9223372036854775808\n"
        "hex_val = 0xDEAD_BEEF\n"
        "oct_val = 0o755\n"
        "bin_val = 0b1101_0110\n";

    kira_toml_table_t tbl;
    kira_toml_init(&tbl);
    int rc = kira_toml_parse_str(&tbl, cfg);
    check_cond("Parse integer suite succeeds", rc == KIRA_TOML_OK);

    int64_t v = 0;
    check_cond("zero == 0",
               kira_toml_get_i64(&tbl, "ints", "zero", &v) == KIRA_TOML_OK && v == 0);
    check_cond("pos_zero == 0",
               kira_toml_get_i64(&tbl, "ints", "pos_zero", &v) == KIRA_TOML_OK && v == 0);
    check_cond("neg_zero == 0",
               kira_toml_get_i64(&tbl, "ints", "neg_zero", &v) == KIRA_TOML_OK && v == 0);
    check_cond("neg == -42000",
               kira_toml_get_i64(&tbl, "ints", "neg", &v) == KIRA_TOML_OK && v == -42000);
    check_cond("max_i64 == INT64_MAX",
               kira_toml_get_i64(&tbl, "ints", "max_i64", &v) == KIRA_TOML_OK && v == INT64_MAX);
    check_cond("min_i64 == INT64_MIN",
               kira_toml_get_i64(&tbl, "ints", "min_i64", &v) == KIRA_TOML_OK && v == INT64_MIN);
    check_cond("hex 0xDEAD_BEEF == 3735928559",
               kira_toml_get_i64(&tbl, "ints", "hex_val", &v) == KIRA_TOML_OK && v == 0xDEADBEEFLL);
    check_cond("octal 0o755 == 493",
               kira_toml_get_i64(&tbl, "ints", "oct_val", &v) == KIRA_TOML_OK && v == 493);
    check_cond("binary 0b1101_0110 == 214",
               kira_toml_get_i64(&tbl, "ints", "bin_val", &v) == KIRA_TOML_OK && v == 214);

    kira_toml_free(&tbl);
}

/* 4. CRLF line endings, UTF-8 BOM, empty input, and file parsing */
static void test_crlf_bom_and_file(void) {
    const char *bom_crlf = "\xEF\xBB\xBF# BOM + CRLF\r\n[sec]\r\nk = \"v\"\r\nn = 7\r\n";
    kira_toml_table_t tbl;
    kira_toml_init(&tbl);

    int rc = kira_toml_parse_str(&tbl, bom_crlf);
    const char *s = NULL;
    int64_t n = 0;
    check_cond("Parse UTF-8 BOM + CRLF succeeds",
               rc == KIRA_TOML_OK
               && kira_toml_get_str(&tbl, "sec", "k", &s) == KIRA_TOML_OK && strcmp(s, "v") == 0
               && kira_toml_get_i64(&tbl, "sec", "n", &n) == KIRA_TOML_OK && n == 7);

    /* Empty / comment-only input */
    rc = kira_toml_parse_str(&tbl, "  # only a comment\n\n");
    check_cond("Empty/comment-only TOML parses cleanly with 0 entries",
               rc == KIRA_TOML_OK && kira_toml_count(&tbl) == 0U);

    /* Parse from temp file */
    const char *tmp_path = "build/test_toml_sample.toml";
    FILE *fp = fopen(tmp_path, "wb");
    if (fp) {
        fputs("[audio]\nsample_rate = 48000\nmute = false\n", fp);
        fclose(fp);
        rc = kira_toml_parse_file(&tbl, tmp_path);
        bool mute = true;
        check_cond("kira_toml_parse_file parses file on disk",
                   rc == KIRA_TOML_OK
                   && kira_toml_get_i64(&tbl, "audio", "sample_rate", &n) == KIRA_TOML_OK && n == 48000
                   && kira_toml_get_bool(&tbl, "audio", "mute", &mute) == KIRA_TOML_OK && mute == false);
        remove(tmp_path);
    } else {
        check_cond("Create temp TOML file for parse_file test", 0);
    }

    check_cond("Missing file returns KIRA_TOML_ERR_IO",
               kira_toml_parse_file(&tbl, "build/does_not_exist_12345.toml") == KIRA_TOML_ERR_IO);

    kira_toml_free(&tbl);
}

/* 5. Clean rejection of malformed TOML syntax, escapes, overflows, duplicates */
static void test_malformed_rejection(void) {
    struct {
        const char *label;
        const char *input;
        int         expected_rc;
    } cases[] = {
        { "Reject empty section []",                 "[]\n",                               KIRA_TOML_ERR_SYNTAX    },
        { "Reject unterminated section [sec",        "[sec\na = 1\n",                      KIRA_TOML_ERR_SYNTAX    },
        { "Reject trailing garbage after ]",         "[sec] extra\n",                      KIRA_TOML_ERR_SYNTAX    },
        { "Reject missing '='",                      "key 123\n",                          KIRA_TOML_ERR_SYNTAX    },
        { "Reject missing value",                    "key =\n",                            KIRA_TOML_ERR_SYNTAX    },
        { "Reject unquoted string value",            "host = localhost\n",                 KIRA_TOML_ERR_SYNTAX    },
        { "Reject capitalized boolean True",         "flag = True\n",                      KIRA_TOML_ERR_SYNTAX    },
        { "Reject trailing chars after bool",        "flag = true1\n",                     KIRA_TOML_ERR_SYNTAX    },
        { "Reject trailing chars after int",         "num = 123abc\n",                     KIRA_TOML_ERR_SYNTAX    },
        { "Reject trailing chars after string",      "s = \"ok\" junk\n",                  KIRA_TOML_ERR_SYNTAX    },
        { "Reject unterminated basic string",        "s = \"unterminated\n",               KIRA_TOML_ERR_SYNTAX    },
        { "Reject unterminated literal string",      "s = 'unterminated\n",                KIRA_TOML_ERR_SYNTAX    },
        { "Reject unknown escape \\q",               "s = \"bad\\q\"\n",                   KIRA_TOML_ERR_ESCAPE    },
        { "Reject surrogate \\uD800",                "s = \"\\uD800\"\n",                  KIRA_TOML_ERR_ESCAPE    },
        { "Reject out-of-range \\U00110000",         "s = \"\\U00110000\"\n",              KIRA_TOML_ERR_ESCAPE    },
        { "Reject leading zero 007",                 "n = 007\n",                          KIRA_TOML_ERR_SYNTAX    },
        { "Reject double underscore 1__2",           "n = 1__2\n",                         KIRA_TOML_ERR_SYNTAX    },
        { "Reject trailing underscore 12_",          "n = 12_\n",                          KIRA_TOML_ERR_SYNTAX    },
        { "Reject int64 overflow INT64_MAX+1",       "n = 9223372036854775808\n",          KIRA_TOML_ERR_OVERFLOW  },
        { "Reject int64 underflow INT64_MIN-1",      "n = -9223372036854775809\n",         KIRA_TOML_ERR_OVERFLOW  },
        { "Reject duplicate key in same section",    "[s]\na = 1\na = 2\n",                KIRA_TOML_ERR_DUPLICATE },
        { "Reject duplicate section header",         "[s]\na = 1\n[s]\nb = 2\n",           KIRA_TOML_ERR_DUPLICATE },
        { "Reject bare CR line ending",              "a = 1\rb = 2\n",                     KIRA_TOML_ERR_SYNTAX    },
        { "Reject control char in basic string",     "s = \"a\x01""b\"\n",                 KIRA_TOML_ERR_SYNTAX    },
    };

    kira_toml_table_t tbl;
    kira_toml_init(&tbl);

    size_t ncases = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0U; i < ncases; i++) {
        int rc = kira_toml_parse_str(&tbl, cases[i].input);
        int ok = (rc == cases[i].expected_rc)
              && (tbl.err.code == cases[i].expected_rc)
              && (tbl.err.line >= 1U)
              && (kira_toml_count(&tbl) == 0U);
        check_cond(cases[i].label, ok);
    }

    /* Embedded NUL byte via length-aware API */
    const char nul_cfg[7] = {'a', '=', '1', '\0', 'b', '=', '2'};
    int rc = kira_toml_parse(&tbl, nul_cfg, sizeof(nul_cfg));
    check_cond("Reject embedded NUL byte", rc == KIRA_TOML_ERR_SYNTAX);

    /* NULL argument guards */
    const char *s = NULL;
    int64_t iv = 0;
    bool bv = false;
    check_cond("NULL args rejected cleanly",
               kira_toml_parse_str(NULL, "a=1") == KIRA_TOML_ERR_ARGS
               && kira_toml_get_str(&tbl, NULL, NULL, &s) == KIRA_TOML_ERR_ARGS
               && kira_toml_get_i64(&tbl, NULL, "a", NULL) == KIRA_TOML_ERR_ARGS
               && kira_toml_get_bool(NULL, NULL, "a", &bv) == KIRA_TOML_ERR_ARGS
               && kira_toml_get_i64(NULL, NULL, "a", &iv) == KIRA_TOML_ERR_ARGS);

    kira_toml_free(&tbl);
}


/* 6. Regression tests: control-char rejection in bare keys & section headers (Wave 15 / Study 10) */
static void test_control_char_guards(void) {
    struct {
        const char *label;
        const char *input;
    } ctrl_cases[] = {
        { "Reject 0x01 SOH in section header",       "[sec\x01]\na = 1\n"       },
        { "Reject 0x07 BEL in section header",       "[sec\x07]\na = 1\n"       },
        { "Reject 0x1B ESC leading section header",  "[\x1bsec]\na = 1\n"       },
        { "Reject 0x7F DEL in section header",       "[sec\x7f]\na = 1\n"       },
        { "Reject 0x02 STX in dotted section",       "[a.\x02b]\na = 1\n"       },
        { "Reject 0x01 SOH in quoted section",       "[\"sec\x01\"]\na = 1\n"   },
        { "Reject 0x7F DEL in literal section",      "['sec\x7f']\na = 1\n"     },
        { "Reject 0x08 BS in bare key",              "key\x08name = 1\n"        },
        { "Reject 0x0B VT leading bare key",         "\x0bkey = 1\n"            },
        { "Reject 0x1F US trailing bare key",        "key\x1f = 1\n"            },
        { "Reject 0x7F DEL in bare key",             "key\x7f = 1\n"            },
        { "Reject 0x03 ETX in dotted key",           "a.\x03b = 1\n"            },
        { "Reject 0x07 BEL trailing EOL",            "a = 1 \x07\n"             },
    };

    kira_toml_table_t tbl;
    kira_toml_init(&tbl);

    size_t ncases = sizeof(ctrl_cases) / sizeof(ctrl_cases[0]);
    for (size_t i = 0U; i < ncases; i++) {
        int rc = kira_toml_parse_str(&tbl, ctrl_cases[i].input);
        int ok = (rc == KIRA_TOML_ERR_SYNTAX)
              && (tbl.err.code == KIRA_TOML_ERR_SYNTAX)
              && (tbl.err.line >= 1U)
              && (kira_toml_count(&tbl) == 0U);
        check_cond(ctrl_cases[i].label, ok);
    }

    /* Verify valid horizontal tab (\t) and CRLF remain accepted */
    const char *valid_tabs = "[\tsec\t.\tsub\t]\r\n\tkey\t=\t42\t\r\n";
    int64_t v = 0;
    int rc = kira_toml_parse_str(&tbl, valid_tabs);
    check_cond("Valid tabs and CRLF in section header and key accepted",
               rc == KIRA_TOML_OK
               && kira_toml_get_i64(&tbl, "sec.sub", "key", &v) == KIRA_TOML_OK
               && v == 42);

    kira_toml_free(&tbl);
}

/* 7. Regression tests: nested bracket & dotted key depth/length caps (Wave 15 / Study 10) */
static void test_nesting_and_length_guards(void) {
    kira_toml_table_t tbl;
    kira_toml_init(&tbl);

    /* Nested section brackets: [[sec]] and [a[b]] */
    int rc = kira_toml_parse_str(&tbl, "[[sec]]\na = 1\n");
    check_cond("Reject nested section brackets [[sec]] with ERR_DEPTH",
               rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);

    rc = kira_toml_parse_str(&tbl, "[a[b]]\na = 1\n");
    check_cond("Reject embedded bracket [a[b]] with ERR_DEPTH",
               rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);

    /* Deeply nested malicious brackets: 2048 '[' + 'a' + 2048 ']' */
    {
        size_t n = 2048U;
        char *buf = (char *)malloc(n * 2U + 4U);
        if (buf) {
            memset(buf, '[', n);
            buf[n] = 'a';
            memset(buf + n + 1U, ']', n);
            buf[n * 2U + 1U] = '\n';
            buf[n * 2U + 2U] = '\0';
            rc = kira_toml_parse_str(&tbl, buf);
            check_cond("Reject 2048-deep nested brackets with ERR_DEPTH",
                       rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
            free(buf);
        } else {
            check_cond("Allocate 2048-deep bracket test buffer", 0);
        }
    }

    /* Dotted section header at exact KIRA_TOML_MAX_KEY_DEPTH (16) passes; 17 fails */
    {
        char sec_ok[256];
        char sec_bad[256];
        size_t pos = 0U;
        sec_ok[pos++] = '[';
        for (size_t i = 0U; i < KIRA_TOML_MAX_KEY_DEPTH; i++) {
            if (i > 0U) sec_ok[pos++] = '.';
            sec_ok[pos++] = 's';
        }
        memcpy(sec_ok + pos, "]\n", 3U);

        rc = kira_toml_parse_str(&tbl, sec_ok);
        check_cond("Dotted section header at exact MAX_KEY_DEPTH (16) succeeds",
                   rc == KIRA_TOML_OK);

        pos = 0U;
        sec_bad[pos++] = '[';
        for (size_t i = 0U; i < KIRA_TOML_MAX_KEY_DEPTH + 1U; i++) {
            if (i > 0U) sec_bad[pos++] = '.';
            sec_bad[pos++] = 's';
        }
        memcpy(sec_bad + pos, "]\n", 3U);

        rc = kira_toml_parse_str(&tbl, sec_bad);
        check_cond("Reject dotted section header at MAX_KEY_DEPTH+1 (17) with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
    }

    /* Malicious 2000-segment dotted key */
    {
        size_t segs = 2000U;
        char *buf = (char *)malloc(segs * 2U + 16U);
        if (buf) {
            size_t pos = 0U;
            for (size_t i = 0U; i < segs; i++) {
                if (i > 0U) buf[pos++] = '.';
                buf[pos++] = 'k';
            }
            memcpy(buf + pos, " = 1\n", 6U);
            rc = kira_toml_parse_str(&tbl, buf);
            check_cond("Reject 2000-segment malicious dotted key with ERR_DEPTH",
                       rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
            free(buf);
        } else {
            check_cond("Allocate 2000-segment dotted key buffer", 0);
        }
    }

    /* Combined section depth (8) + dotted key depth (8 vs 9) */
    {
        const char *comb_ok =
            "[a.b.c.d.e.f.g.h]\n"
            "i.j.k.l.m.n.o.p = 7\n";
        int64_t v = 0;
        rc = kira_toml_parse_str(&tbl, comb_ok);
        check_cond("Combined section(8) + dotted key(8) == MAX_KEY_DEPTH succeeds",
                   rc == KIRA_TOML_OK
                   && kira_toml_get_i64(&tbl, "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o", "p", &v) == KIRA_TOML_OK
                   && v == 7);

        const char *comb_bad =
            "[a.b.c.d.e.f.g.h]\n"
            "i.j.k.l.m.n.o.p.q = 7\n";
        rc = kira_toml_parse_str(&tbl, comb_bad);
        check_cond("Reject combined section(8) + dotted key(9) > MAX_KEY_DEPTH with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
    }

    /* Single key length cap: 256 passes, 257 fails (bare, basic quoted, literal quoted) */
    {
        char key_ok[KIRA_TOML_MAX_KEY_LEN + 16U];
        memset(key_ok, 'a', KIRA_TOML_MAX_KEY_LEN);
        memcpy(key_ok + KIRA_TOML_MAX_KEY_LEN, " = 1\n", 6U);
        rc = kira_toml_parse_str(&tbl, key_ok);
        check_cond("Bare key at exact MAX_KEY_LEN (256) succeeds",
                   rc == KIRA_TOML_OK && kira_toml_count(&tbl) == 1U);

        char key_bad[KIRA_TOML_MAX_KEY_LEN + 16U];
        memset(key_bad, 'a', KIRA_TOML_MAX_KEY_LEN + 1U);
        memcpy(key_bad + KIRA_TOML_MAX_KEY_LEN + 1U, " = 1\n", 6U);
        rc = kira_toml_parse_str(&tbl, key_bad);
        check_cond("Reject bare key > MAX_KEY_LEN (257) with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);

        char qkey_bad[KIRA_TOML_MAX_KEY_LEN + 16U];
        qkey_bad[0] = '"';
        memset(qkey_bad + 1U, 'b', KIRA_TOML_MAX_KEY_LEN + 1U);
        memcpy(qkey_bad + 1U + KIRA_TOML_MAX_KEY_LEN + 1U, "\" = 1\n", 7U);
        rc = kira_toml_parse_str(&tbl, qkey_bad);
        check_cond("Reject basic quoted key > MAX_KEY_LEN (257) with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);

        char lkey_bad[KIRA_TOML_MAX_KEY_LEN + 16U];
        lkey_bad[0] = '\'';
        memset(lkey_bad + 1U, 'c', KIRA_TOML_MAX_KEY_LEN + 1U);
        memcpy(lkey_bad + 1U + KIRA_TOML_MAX_KEY_LEN + 1U, "' = 1\n", 7U);
        rc = kira_toml_parse_str(&tbl, lkey_bad);
        check_cond("Reject literal quoted key > MAX_KEY_LEN (257) with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
    }

    /* Full dotted path length cap: 5 segments x 210 bytes (> 1024) fails */
    {
        char path_bad[1200];
        size_t pos = 0U;
        path_bad[pos++] = '[';
        for (size_t s = 0U; s < 5U; s++) {
            if (s > 0U) path_bad[pos++] = '.';
            memset(path_bad + pos, 'x', 210U);
            pos += 210U;
        }
        memcpy(path_bad + pos, "]\n", 3U);
        rc = kira_toml_parse_str(&tbl, path_bad);
        check_cond("Reject dotted section path > MAX_PATH_LEN (1024) with ERR_DEPTH",
                   rc == KIRA_TOML_ERR_DEPTH && kira_toml_count(&tbl) == 0U);
    }

    check_cond("kira_toml_strerror(KIRA_TOML_ERR_DEPTH) returns descriptive string",
               strcmp(kira_toml_strerror(KIRA_TOML_ERR_DEPTH), "unknown error") != 0);

    kira_toml_free(&tbl);
}

/* 8. Regression tests: O_NOFOLLOW, >1 MiB cap, and kira_toml_load_layered() (RFC-W15-T1-B) */
static void test_file_hardening_and_layered(void) {
    kira_toml_table_t tbl;
    kira_toml_init(&tbl);

    const char *real_path     = "build/test_toml_real_w16.toml";
    const char *sym_path      = "build/test_toml_sym_w16.toml";
    const char *exact_path    = "build/test_toml_exact_1m_w16.toml";
    const char *oversize_path = "build/test_toml_over_1m_w16.toml";
    const char *lower_path    = "build/test_toml_lower_w16.toml";
    const char *upper_path    = "build/test_toml_upper_w16.toml";
    const char *bad_upper     = "build/test_toml_bad_upper_w16.toml";
    const char *missing_upper = "build/test_toml_missing_upper_w16.toml";

    unlink(sym_path);
    remove(real_path);
    remove(exact_path);
    remove(oversize_path);
    remove(lower_path);
    remove(upper_path);
    remove(bad_upper);
    remove(missing_upper);

    /* 8a. Symlink rejection via O_NOFOLLOW */
    {
        FILE *fp = fopen(real_path, "wb");
        if (fp) {
            fputs("[sec]\nk = 42\n", fp);
            fclose(fp);
        }
        int sym_rc = symlink("test_toml_real_w16.toml", sym_path);
        check_cond("Create symlink fixture for O_NOFOLLOW test", fp != NULL && sym_rc == 0);

        int64_t v = 0;
        int rc = kira_toml_parse_file(&tbl, real_path);
        check_cond("Regular TOML target parses cleanly",
                   rc == KIRA_TOML_OK
                   && kira_toml_get_i64(&tbl, "sec", "k", &v) == KIRA_TOML_OK
                   && v == 42);

        rc = kira_toml_parse_file(&tbl, sym_path);
        check_cond("kira_toml_parse_file rejects symlink with KIRA_TOML_ERR_IO",
                   rc == KIRA_TOML_ERR_IO && kira_toml_count(&tbl) == 0U);

        rc = kira_toml_parse_file(&tbl, "build");
        check_cond("kira_toml_parse_file rejects directory (non-regular file) with KIRA_TOML_ERR_IO",
                   rc == KIRA_TOML_ERR_IO && kira_toml_count(&tbl) == 0U);
    }

    /* 8b. Exact 1 MiB accepted; >1 MiB rejected */
    {
        const char *hdr = "ok = 1\n# ";
        size_t hdr_len = strlen(hdr);
        size_t pad_exact = (size_t)KIRA_TOML_MAX_FILE_BYTES - hdr_len;
        char *buf = (char *)malloc((size_t)KIRA_TOML_MAX_FILE_BYTES + 1U);
        if (buf) {
            memcpy(buf, hdr, hdr_len);
            memset(buf + hdr_len, 'x', pad_exact);
            FILE *fp = fopen(exact_path, "wb");
            if (fp) {
                fwrite(buf, 1U, (size_t)KIRA_TOML_MAX_FILE_BYTES, fp);
                fclose(fp);
            }
            int64_t v = 0;
            int rc = kira_toml_parse_file(&tbl, exact_path);
            check_cond("Exact KIRA_TOML_MAX_FILE_BYTES (1 MiB) file accepted",
                       rc == KIRA_TOML_OK
                       && kira_toml_get_i64(&tbl, NULL, "ok", &v) == KIRA_TOML_OK
                       && v == 1);

            buf[KIRA_TOML_MAX_FILE_BYTES] = 'y';
            fp = fopen(oversize_path, "wb");
            if (fp) {
                fwrite(buf, 1U, (size_t)KIRA_TOML_MAX_FILE_BYTES + 1U, fp);
                fclose(fp);
            }
            rc = kira_toml_parse_file(&tbl, oversize_path);
            check_cond("Reject >1 MiB file (KIRA_TOML_MAX_FILE_BYTES + 1) with KIRA_TOML_ERR_IO",
                       rc == KIRA_TOML_ERR_IO && kira_toml_count(&tbl) == 0U);
            free(buf);
        } else {
            check_cond("Allocate 1 MiB test buffer", 0);
        }
    }

    /* 8c. kira_toml_load_layered(): override, merge, and missing-upper fallback */
    {
        FILE *fp = fopen(lower_path, "wb");
        if (fp) {
            fputs("env = \"default\"\n"
                  "workers = 4\n"
                  "[display]\n"
                  "width = 1920\n"
                  "height = 1080\n"
                  "hdr = false\n"
                  "[network]\n"
                  "dns = \"1.1.1.1\"\n",
                  fp);
            fclose(fp);
        }
        fp = fopen(upper_path, "wb");
        if (fp) {
            fputs("env = \"production\"\n"
                  "[display]\n"
                  "width = 3840\n"
                  "hdr = true\n"
                  "refresh_hz = 120\n"
                  "[override_only]\n"
                  "tag = \"user-layer\"\n",
                  fp);
            fclose(fp);
        }
        fp = fopen(bad_upper, "wb");
        if (fp) {
            fputs("[broken\n", fp);
            fclose(fp);
        }

        const char *s = NULL;
        int64_t iv = 0;
        bool bv = false;

        int rc = kira_toml_load_layered(&tbl, lower_path, upper_path);
        check_cond("kira_toml_load_layered merges lower + upper cleanly",
                   rc == KIRA_TOML_OK && kira_toml_count(&tbl) == 8U);
        check_cond("Layered override: root string env == production",
                   kira_toml_get_str(&tbl, NULL, "env", &s) == KIRA_TOML_OK
                   && strcmp(s, "production") == 0);
        check_cond("Layered preserve: untouched root i64 workers == 4",
                   kira_toml_get_i64(&tbl, NULL, "workers", &iv) == KIRA_TOML_OK
                   && iv == 4);
        check_cond("Layered override: [display] width == 3840 & hdr == true",
                   kira_toml_get_i64(&tbl, "display", "width", &iv) == KIRA_TOML_OK && iv == 3840
                   && kira_toml_get_bool(&tbl, "display", "hdr", &bv) == KIRA_TOML_OK && bv == true);
        check_cond("Layered preserve: untouched [display] height == 1080 & [network] dns == 1.1.1.1",
                   kira_toml_get_i64(&tbl, "display", "height", &iv) == KIRA_TOML_OK && iv == 1080
                   && kira_toml_get_str(&tbl, "network", "dns", &s) == KIRA_TOML_OK
                   && strcmp(s, "1.1.1.1") == 0);
        check_cond("Layered append: new upper keys [display] refresh_hz & [override_only] tag",
                   kira_toml_get_i64(&tbl, "display", "refresh_hz", &iv) == KIRA_TOML_OK && iv == 120
                   && kira_toml_get_str(&tbl, "override_only", "tag", &s) == KIRA_TOML_OK
                   && strcmp(s, "user-layer") == 0);

        /* Missing upper (ENOENT) falls back to lower defaults */
        rc = kira_toml_load_layered(&tbl, lower_path, missing_upper);
        check_cond("kira_toml_load_layered succeeds with lower defaults when upper is ENOENT",
                   rc == KIRA_TOML_OK
                   && kira_toml_count(&tbl) == 6U
                   && kira_toml_get_str(&tbl, NULL, "env", &s) == KIRA_TOML_OK
                   && strcmp(s, "default") == 0
                   && kira_toml_get_i64(&tbl, "display", "width", &iv) == KIRA_TOML_OK
                   && iv == 1920);

        /* NULL upper succeeds with lower defaults */
        rc = kira_toml_load_layered(&tbl, lower_path, NULL);
        check_cond("kira_toml_load_layered succeeds with lower defaults when upper is NULL",
                   rc == KIRA_TOML_OK && kira_toml_count(&tbl) == 6U);

        /* Symlink upper is rejected (not silently ignored as missing) */
        rc = kira_toml_load_layered(&tbl, lower_path, sym_path);
        check_cond("kira_toml_load_layered rejects symlink upper with KIRA_TOML_ERR_IO",
                   rc == KIRA_TOML_ERR_IO && kira_toml_count(&tbl) == 0U);

        /* Malformed upper fails with KIRA_TOML_ERR_SYNTAX */
        rc = kira_toml_load_layered(&tbl, lower_path, bad_upper);
        check_cond("kira_toml_load_layered propagates syntax error in upper",
                   rc == KIRA_TOML_ERR_SYNTAX && kira_toml_count(&tbl) == 0U);

        /* Missing lower fails with KIRA_TOML_ERR_IO; NULL args fail with ERR_ARGS */
        check_cond("kira_toml_load_layered rejects missing lower and NULL args",
                   kira_toml_load_layered(&tbl, missing_upper, upper_path) == KIRA_TOML_ERR_IO
                   && kira_toml_load_layered(NULL, lower_path, upper_path) == KIRA_TOML_ERR_ARGS
                   && kira_toml_load_layered(&tbl, NULL, upper_path) == KIRA_TOML_ERR_ARGS);
    }

    unlink(sym_path);
    remove(real_path);
    remove(exact_path);
    remove(oversize_path);
    remove(lower_path);
    remove(upper_path);
    remove(bad_upper);
    remove(missing_upper);

    kira_toml_free(&tbl);
}

int main(void) {
    test_full_config();
    test_strings_and_escapes();
    test_integers();
    test_crlf_bom_and_file();
    test_malformed_rejection();
    test_control_char_guards();
    test_nesting_and_length_guards();
    test_file_hardening_and_layered();

    printf("\n=== KiraOS TOML Parser Tests: %d/%d passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
