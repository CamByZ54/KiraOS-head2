#include "kira_schema.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond)                                                       \
    do {                                                                        \
        if (cond) {                                                             \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                     \
    do {                                                                        \
        int _va = (int)(a);                                                     \
        int _vb = (int)(b);                                                     \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%d) != %s (%d)\n",               \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_I64(a, b)                                                     \
    do {                                                                        \
        int64_t _va = (a);                                                      \
        int64_t _vb = (b);                                                      \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n",           \
                    __FILE__, __LINE__, #a,                                     \
                    (long long)_va, #b, (long long)_vb);                        \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_SIZE(a, b)                                                    \
    do {                                                                        \
        size_t _va = (a);                                                       \
        size_t _vb = (b);                                                       \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%zu) != %s (%zu)\n",             \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_STREQ(a, b)                                                      \
    do {                                                                        \
        const char *_sa = (a);                                                  \
        const char *_sb = (b);                                                  \
        if (_sa != NULL && _sb != NULL && strcmp(_sa, _sb) == 0) {              \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n",                 \
                    __FILE__, __LINE__,                                         \
                    _sa ? _sa : "(null)", _sb ? _sb : "(null)");                \
        }                                                                       \
    } while (0)

#define ASSERT_CONTAINS(haystack, needle)                                       \
    do {                                                                        \
        const char *_h = (haystack);                                            \
        const char *_n = (needle);                                              \
        if (_h != NULL && _n != NULL && strstr(_h, _n) != NULL) {               \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" does not contain \"%s\"\n",   \
                    __FILE__, __LINE__,                                         \
                    _h ? _h : "(null)", _n ? _n : "(null)");                    \
        }                                                                       \
    } while (0)

/* -------------------------------------------------------------------------
 * Helper: Build a representative KiraMCP v2 tool schema
 * ------------------------------------------------------------------------- */

static kira_schema_t make_fs_read_schema(void) {
    kira_schema_t s;
    ASSERT_EQ_INT(kira_schema_init(&s, "fs.read_file", "Read lines from a file"), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_string_bounded(&s, "path", true, 1U, 256U), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_int(&s, "max_lines", false, true, 1, true, 1000), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_int(&s, "offset", false, true, -50, true, 50000), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_bool(&s, "follow_symlinks", false), KIRA_SCHEMA_OK);
    return s;
}

/* -------------------------------------------------------------------------
 * 1. Schema Construction & Self-Validation
 * ------------------------------------------------------------------------- */

static void test_schema_construction(void) {
    kira_schema_t s;
    kira_schema_result_t res;

    ASSERT_EQ_INT(kira_schema_init(NULL, "t", NULL), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_schema_init(&s, NULL, NULL), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_schema_init(&s, "", NULL), KIRA_SCHEMA_ERR_ARGS);

    ASSERT_EQ_INT(kira_schema_init(&s, "tool.alpha", "Alpha tool"), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_string(&s, "name", true, 32U), KIRA_SCHEMA_OK);
    /* Duplicate param name rejected */
    ASSERT_EQ_INT(kira_schema_add_string(&s, "name", false, 16U), KIRA_SCHEMA_ERR_INVALID_SCHEMA);
    /* Invalid int bounds min > max rejected */
    ASSERT_EQ_INT(kira_schema_add_int(&s, "bad_int", false, true, 100, true, 50),
                  KIRA_SCHEMA_ERR_INVALID_SCHEMA);
    /* Invalid string bounds min_len > max_len rejected */
    ASSERT_EQ_INT(kira_schema_add_string_bounded(&s, "bad_str", false, 20U, 10U),
                  KIRA_SCHEMA_ERR_INVALID_SCHEMA);
    /* Empty param name rejected */
    ASSERT_EQ_INT(kira_schema_add_bool(&s, "", true), KIRA_SCHEMA_ERR_ARGS);

    ASSERT_EQ_INT(kira_schema_check(&s, &res), KIRA_SCHEMA_OK);
    ASSERT_STREQ(kira_schema_status_str(KIRA_SCHEMA_OK), "OK");
    ASSERT_STREQ(kira_schema_type_str(KIRA_SCHEMA_STRING), "string");
    ASSERT_STREQ(kira_schema_type_str(KIRA_SCHEMA_INT), "integer");
    ASSERT_STREQ(kira_schema_type_str(KIRA_SCHEMA_BOOL), "boolean");

    /* Capacity limit check */
    kira_schema_t big;
    ASSERT_EQ_INT(kira_schema_init(&big, "big", NULL), KIRA_SCHEMA_OK);
    for (size_t i = 0U; i < KIRA_SCHEMA_MAX_PARAMS; i++) {
        char pname[32];
        snprintf(pname, sizeof(pname), "p%zu", i);
        ASSERT_EQ_INT(kira_schema_add_bool(&big, pname, false), KIRA_SCHEMA_OK);
    }
    ASSERT_EQ_INT(kira_schema_add_bool(&big, "overflow", false), KIRA_SCHEMA_ERR_CAPACITY);

    /* Manual invalid struct detected by kira_schema_check */
    kira_schema_t bad;
    memset(&bad, 0, sizeof(bad));
    strcpy(bad.tool_name, "broken");
    bad.param_count = 1U;
    strcpy(bad.params[0].name, "x");
    bad.params[0].type = KIRA_SCHEMA_TYPE_INVALID;
    ASSERT_EQ_INT(kira_schema_check(&bad, &res), KIRA_SCHEMA_ERR_INVALID_SCHEMA);
    ASSERT_STREQ(res.error_field, "x");
}

/* -------------------------------------------------------------------------
 * 2. Valid Flat JSON Objects & Value Extraction
 * ------------------------------------------------------------------------- */

static void test_valid_arguments_and_extraction(void) {
    kira_schema_t s = make_fs_read_schema();
    kira_schema_values_t vals;
    kira_schema_result_t res;

    const char *json =
        "  { \n"
        "    \"follow_symlinks\" : true ,\r\n"
        "    \"path\" : \"/etc/kira/config.toml\" ,\n"
        "    \"max_lines\" : 250 ,\n"
        "    \"offset\" : -10 \n"
        "  } \t";

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, json, &vals, &res), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(res.status, KIRA_SCHEMA_OK);

    const char *path = NULL;
    size_t path_len = 0U;
    int64_t max_lines = 0;
    int64_t offset = 0;
    bool follow = false;

    ASSERT_TRUE(kira_schema_has_value(&vals, "path"));
    ASSERT_TRUE(kira_schema_get_string(&vals, "path", &path, &path_len));
    ASSERT_STREQ(path, "/etc/kira/config.toml");
    ASSERT_EQ_SIZE(path_len, strlen("/etc/kira/config.toml"));

    ASSERT_TRUE(kira_schema_get_int(&vals, "max_lines", &max_lines));
    ASSERT_EQ_I64(max_lines, 250);

    ASSERT_TRUE(kira_schema_get_int(&vals, "offset", &offset));
    ASSERT_EQ_I64(offset, -10);

    ASSERT_TRUE(kira_schema_get_bool(&vals, "follow_symlinks", &follow));
    ASSERT_TRUE(follow == true);

    /* Type-safe accessors return false for mismatched type or unknown name */
    ASSERT_TRUE(!kira_schema_get_int(&vals, "path", &max_lines));
    ASSERT_TRUE(!kira_schema_get_bool(&vals, "max_lines", &follow));
    ASSERT_TRUE(!kira_schema_get_string(&vals, "follow_symlinks", &path, NULL));
    ASSERT_TRUE(!kira_schema_has_value(&vals, "nonexistent"));

    kira_schema_values_free(&vals);

    /* Optional fields omitted */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/tmp/a\"}", &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_has_value(&vals, "path"));
    ASSERT_TRUE(!kira_schema_has_value(&vals, "max_lines"));
    ASSERT_TRUE(!kira_schema_has_value(&vals, "offset"));
    ASSERT_TRUE(!kira_schema_has_value(&vals, "follow_symlinks"));
    kira_schema_values_free(&vals);

    /* Validate-only mode (values_out == NULL, result_out == NULL) */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/tmp/a\",\"follow_symlinks\":false}",
                                            NULL, NULL),
                  KIRA_SCHEMA_OK);

    /* Empty object valid when all parameters are optional */
    kira_schema_t opt_only;
    ASSERT_EQ_INT(kira_schema_init(&opt_only, "sys.ping", NULL), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_bool(&opt_only, "verbose", false), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&opt_only, " { } ", &vals, &res), KIRA_SCHEMA_OK);
    ASSERT_TRUE(!kira_schema_has_value(&vals, "verbose"));
    kira_schema_values_free(&vals);
}

/* -------------------------------------------------------------------------
 * 3. String Escapes, Unicode Surrogates & Length Bounds
 * ------------------------------------------------------------------------- */

static void test_strings_and_unicode(void) {
    kira_schema_t s;
    ASSERT_EQ_INT(kira_schema_init(&s, "msg.send", NULL), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_string_bounded(&s, "text", true, 2U, 12U), KIRA_SCHEMA_OK);

    kira_schema_values_t vals;
    kira_schema_result_t res;
    const char *out = NULL;
    size_t len = 0U;

    /* Standard escapes + decoded length check ("a\nb\tc\"\\" = 7 bytes <= 12) */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"a\\nb\\tc\\\"\\\\\"}", &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_string(&vals, "text", &out, &len));
    ASSERT_EQ_SIZE(len, 7U);
    ASSERT_STREQ(out, "a\nb\tc\"\\");
    kira_schema_values_free(&vals);

    /* Unicode BMP + UTF-16 surrogate pair (\u00E9 = é [2B], \u20AC = € [3B], \uD83D\uDE80 = 🚀 [4B] => 9 bytes) */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"\\u00E9\\u20AC\\uD83D\\uDE80\"}",
                                            &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_string(&vals, "text", &out, &len));
    ASSERT_EQ_SIZE(len, 9U);
    ASSERT_STREQ(out, "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x9A\x80");
    kira_schema_values_free(&vals);

    /* Escaped key name (\u0074 = 't') */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"\\u0074ext\":\"ok\"}", &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_string(&vals, "text", &out, &len));
    ASSERT_STREQ(out, "ok");
    kira_schema_values_free(&vals);

    /* Too short (< min_len = 2) */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"a\"}", &vals, &res),
                  KIRA_SCHEMA_ERR_STRING_TOO_SHORT);
    ASSERT_STREQ(res.error_field, "text");
    ASSERT_CONTAINS(res.error_msg, "minimum length 2");

    /* Too long (> max_len = 12) */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"1234567890123\"}", &vals, &res),
                  KIRA_SCHEMA_ERR_STRING_TOO_LONG);
    ASSERT_STREQ(res.error_field, "text");
    ASSERT_CONTAINS(res.error_msg, "exceeds maximum length 12");

    /* Unescaped control char, invalid escape, \u0000, unpaired surrogates */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"hi\nthere\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"bad\\x20\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"nul\\u0000byte\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"\\uD83D\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"\\uDC00\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"text\":\"\\uD83D\\u0041\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
}

/* -------------------------------------------------------------------------
 * 4. Integer Bounds, INT64 Extremes & Overflow
 * ------------------------------------------------------------------------- */

static void test_integers_bounds_and_overflow(void) {
    kira_schema_t s;
    ASSERT_EQ_INT(kira_schema_init(&s, "math.range", NULL), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_int(&s, "bounded", false, true, -10, true, 10), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_int(&s, "unbounded", false, false, 0, false, 0), KIRA_SCHEMA_OK);

    kira_schema_values_t vals;
    kira_schema_result_t res;
    int64_t v = 0;

    /* Exact min, max, and -0 */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"bounded\":-10}", &vals, &res), KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_int(&vals, "bounded", &v));
    ASSERT_EQ_I64(v, -10);
    kira_schema_values_free(&vals);

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"bounded\":10}", &vals, &res), KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_int(&vals, "bounded", &v));
    ASSERT_EQ_I64(v, 10);
    kira_schema_values_free(&vals);

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"bounded\":-0}", &vals, &res), KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_int(&vals, "bounded", &v));
    ASSERT_EQ_I64(v, 0);
    kira_schema_values_free(&vals);

    /* Out of bounds */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"bounded\":-11}", &vals, &res),
                  KIRA_SCHEMA_ERR_INT_RANGE);
    ASSERT_STREQ(res.error_field, "bounded");
    ASSERT_CONTAINS(res.error_msg, "below minimum -10");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"bounded\":11}", &vals, &res),
                  KIRA_SCHEMA_ERR_INT_RANGE);
    ASSERT_STREQ(res.error_field, "bounded");
    ASSERT_CONTAINS(res.error_msg, "exceeds maximum 10");

    /* Exact INT64_MAX and INT64_MIN */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":9223372036854775807}",
                                            &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_int(&vals, "unbounded", &v));
    ASSERT_EQ_I64(v, INT64_MAX);
    kira_schema_values_free(&vals);

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":-9223372036854775808}",
                                            &vals, &res),
                  KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_schema_get_int(&vals, "unbounded", &v));
    ASSERT_EQ_I64(v, INT64_MIN);
    kira_schema_values_free(&vals);

    /* Overflow INT64_MAX + 1 and INT64_MIN - 1 */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":9223372036854775808}",
                                            NULL, &res),
                  KIRA_SCHEMA_ERR_INT_OVERFLOW);
    ASSERT_STREQ(res.error_field, "unbounded");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":-9223372036854775809}",
                                            NULL, &res),
                  KIRA_SCHEMA_ERR_INT_OVERFLOW);

    /* Floating-point literals rejected for INT */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":3.14}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_CONTAINS(res.error_msg, "floating-point");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"unbounded\":1e3}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
}

/* -------------------------------------------------------------------------
 * 5. Required Fields, Type Mismatches & Nested Rejection
 * ------------------------------------------------------------------------- */

static void test_required_types_and_nesting(void) {
    kira_schema_t s = make_fs_read_schema();
    kira_schema_result_t res;

    /* Missing required field */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"max_lines\":10}", NULL, &res),
                  KIRA_SCHEMA_ERR_MISSING_REQUIRED);
    ASSERT_STREQ(res.error_field, "path");
    ASSERT_CONTAINS(res.error_msg, "missing required string parameter 'path'");

    /* Type mismatches */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":123}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_STREQ(res.error_field, "path");
    ASSERT_CONTAINS(res.error_msg, "expects string, got number");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":true}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_CONTAINS(res.error_msg, "expects string, got boolean");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":null}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_CONTAINS(res.error_msg, "expects string, got null");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":\"10\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_STREQ(res.error_field, "max_lines");
    ASSERT_CONTAINS(res.error_msg, "expects integer, got string");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":false}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_CONTAINS(res.error_msg, "expects integer, got boolean");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"follow_symlinks\":1}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_STREQ(res.error_field, "follow_symlinks");
    ASSERT_CONTAINS(res.error_msg, "expects boolean, got number");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"follow_symlinks\":\"true\"}", NULL, &res),
                  KIRA_SCHEMA_ERR_TYPE_MISMATCH);
    ASSERT_CONTAINS(res.error_msg, "expects boolean, got string");

    /* Nested object & array rejected */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":{\"nested\":1}}", NULL, &res),
                  KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED);
    ASSERT_STREQ(res.error_field, "path");
    ASSERT_CONTAINS(res.error_msg, "nested object");

    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":[\"/a\"]}", NULL, &res),
                  KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED);
    ASSERT_STREQ(res.error_field, "path");
    ASSERT_CONTAINS(res.error_msg, "nested array");
}

/* -------------------------------------------------------------------------
 * 6. Unknown-Field Rejection & Duplicate Keys
 * ------------------------------------------------------------------------- */

static void test_unknown_fields_and_duplicates(void) {
    kira_schema_t s = make_fs_read_schema();
    kira_schema_values_t vals;
    kira_schema_result_t res;

    /* Strict default rejects unknown fields */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"inject\":\"rm -rf /\"}",
                                            &vals, &res),
                  KIRA_SCHEMA_ERR_UNKNOWN_FIELD);
    ASSERT_STREQ(res.error_field, "inject");
    ASSERT_CONTAINS(res.error_msg, "unknown field 'inject'");

    /* Duplicate known key rejected */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"path\":\"/b\"}",
                                            &vals, &res),
                  KIRA_SCHEMA_ERR_DUPLICATE_KEY);
    ASSERT_STREQ(res.error_field, "path");
    ASSERT_CONTAINS(res.error_msg, "duplicate field 'path'");

    /* Opt-in allow_unknown skips unknown fields (including nested) while validating known ones */
    s.allow_unknown = true;
    ASSERT_EQ_INT(kira_schema_validate_cstr(
                      &s,
                      "{\"extra_str\":\"hi\",\"path\":\"/var/log/kira.log\","
                      "\"extra_obj\":{\"a\":[1,2,true,null]},\"max_lines\":42}",
                      &vals, &res),
                  KIRA_SCHEMA_OK);
    const char *p = NULL;
    int64_t ml = 0;
    ASSERT_TRUE(kira_schema_get_string(&vals, "path", &p, NULL));
    ASSERT_STREQ(p, "/var/log/kira.log");
    ASSERT_TRUE(kira_schema_get_int(&vals, "max_lines", &ml));
    ASSERT_EQ_I64(ml, 42);
    kira_schema_values_free(&vals);

    /* Duplicate unknown key still rejected even when allow_unknown == true */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"x\":1,\"x\":2}", NULL, &res),
                  KIRA_SCHEMA_ERR_DUPLICATE_KEY);
    ASSERT_STREQ(res.error_field, "x");

    /* Syntax error inside skipped unknown field still caught */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"x\":[1,2,]}", NULL, &res),
                  KIRA_SCHEMA_ERR_SYNTAX);
}

/* -------------------------------------------------------------------------
 * 7. Strict JSON Syntax Errors & Edge Cases
 * ------------------------------------------------------------------------- */

static void test_json_syntax_errors(void) {
    kira_schema_t s = make_fs_read_schema();
    kira_schema_result_t res;

    /* NULL arguments */
    ASSERT_EQ_INT(kira_schema_validate(NULL, "{}", 2U, NULL, &res), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_schema_validate(&s, NULL, 0U, NULL, &res), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, NULL, NULL, &res), KIRA_SCHEMA_ERR_ARGS);

    /* Empty & non-object roots */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "   \t\n ", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "[]", NULL, &res), KIRA_SCHEMA_ERR_NOT_OBJECT);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "\"hello\"", NULL, &res), KIRA_SCHEMA_ERR_NOT_OBJECT);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "42", NULL, &res), KIRA_SCHEMA_ERR_NOT_OBJECT);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "true", NULL, &res), KIRA_SCHEMA_ERR_NOT_OBJECT);

    /* Malformed object & token syntax */
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{path:\"/a\"}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\" \"/a\"}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\" \"max_lines\":5}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\"} trailing", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\"", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":01}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":-01}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":+5}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":1.}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"max_lines\":1e}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_schema_validate_cstr(&s, "{\"path\":\"/a\",\"follow_symlinks\":truefalse}", NULL, &res), KIRA_SCHEMA_ERR_SYNTAX);
}

/* -------------------------------------------------------------------------
 * 8. RFC-W17-T4-B: Unknown-Key Cap (>256) & Decode-Time max_len Enforcement
 * ------------------------------------------------------------------------- */

static char *build_unknown_keys_json(size_t num_unknown) {
    /* Each entry: ,"u999":1 (at most 12 bytes) + {"path":"/a"} + NUL */
    size_t cap = 64U + num_unknown * 16U;
    char *buf = (char *)malloc(cap);
    if (buf == NULL) {
        return NULL;
    }
    size_t pos = 0U;
    pos += (size_t)snprintf(buf + pos, cap - pos, "{\"path\":\"/a\"");
    for (size_t i = 0U; i < num_unknown; i++) {
        pos += (size_t)snprintf(buf + pos, cap - pos, ",\"u%zu\":%zu", i, i);
    }
    pos += (size_t)snprintf(buf + pos, cap - pos, "}");
    return buf;
}

static void test_w17_unknown_key_cap_and_decode_max_len(void) {
    /* 1. Unknown-key cap: 256 succeeds, 257 (>256) fails with KIRA_SCHEMA_ERR_CAPACITY */
    kira_schema_t s = make_fs_read_schema();
    s.allow_unknown = true;
    kira_schema_values_t vals;
    kira_schema_result_t res;

    char *json_256 = build_unknown_keys_json(256U);
    ASSERT_TRUE(json_256 != NULL);
    if (json_256 != NULL) {
        ASSERT_EQ_INT(kira_schema_validate_cstr(&s, json_256, &vals, &res), KIRA_SCHEMA_OK);
        const char *path = NULL;
        ASSERT_TRUE(kira_schema_get_string(&vals, "path", &path, NULL));
        ASSERT_STREQ(path, "/a");
        kira_schema_values_free(&vals);
        free(json_256);
    }

    char *json_257 = build_unknown_keys_json(257U);
    ASSERT_TRUE(json_257 != NULL);
    if (json_257 != NULL) {
        ASSERT_EQ_INT(kira_schema_validate_cstr(&s, json_257, &vals, &res),
                      KIRA_SCHEMA_ERR_CAPACITY);
        ASSERT_STREQ(res.error_field, "u256");
        ASSERT_CONTAINS(res.error_msg, "256");
        free(json_257);
    }

    /* 2. Decode-time max_len enforcement (max_len = 32) on a large string */
    kira_schema_t slim;
    ASSERT_EQ_INT(kira_schema_init(&slim, "net.send", "Bounded payload"), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_schema_add_string(&slim, "payload", true, 32U), KIRA_SCHEMA_OK);

    /* Exact boundary (32 bytes) succeeds */
    ASSERT_EQ_INT(kira_schema_validate_cstr(
                      &slim,
                      "{\"payload\":\"0123456789abcdef0123456789abcdef\"}",
                      &vals, &res),
                  KIRA_SCHEMA_OK);
    const char *payload = NULL;
    size_t payload_len = 0U;
    ASSERT_TRUE(kira_schema_get_string(&vals, "payload", &payload, &payload_len));
    ASSERT_EQ_SIZE(payload_len, 32U);
    kira_schema_values_free(&vals);

    /* Large 1 MiB string with invalid escape deep in tail: must abort early at byte 33 */
    const size_t huge_str_len = 1024U * 1024U;
    const char *prefix = "{\"payload\":\"";
    const char *suffix = "\"}";
    size_t prefix_len = strlen(prefix);
    size_t suffix_len = strlen(suffix);
    size_t total_len = prefix_len + huge_str_len + suffix_len;
    char *huge_json = (char *)malloc(total_len + 1U);
    ASSERT_TRUE(huge_json != NULL);
    if (huge_json != NULL) {
        memcpy(huge_json, prefix, prefix_len);
        memset(huge_json + prefix_len, 'A', huge_str_len);
        /* Place a syntax error at 512 KiB; early abort must return STRING_TOO_LONG, not SYNTAX */
        huge_json[prefix_len + 512U * 1024U] = '\\';
        huge_json[prefix_len + 512U * 1024U + 1U] = 'x';
        memcpy(huge_json + prefix_len + huge_str_len, suffix, suffix_len);
        huge_json[total_len] = '\0';

        ASSERT_EQ_INT(kira_schema_validate(&slim, huge_json, total_len, &vals, &res),
                      KIRA_SCHEMA_ERR_STRING_TOO_LONG);
        ASSERT_STREQ(res.error_field, "payload");
        ASSERT_CONTAINS(res.error_msg, "exceeds maximum length 32");
        ASSERT_EQ_SIZE(res.error_offset, prefix_len + 32U);
        free(huge_json);
    }

    /* Multi-byte UTF-8 escape pushing decoded length from 30 -> 34 (> 32) aborts immediately */
    ASSERT_EQ_INT(kira_schema_validate_cstr(
                      &slim,
                      "{\"payload\":\"012345678901234567890123456789\\uD83D\\uDE80\"}",
                      &vals, &res),
                  KIRA_SCHEMA_ERR_STRING_TOO_LONG);
    ASSERT_STREQ(res.error_field, "payload");
    ASSERT_CONTAINS(res.error_msg, "exceeds maximum length 32");
}

/* -------------------------------------------------------------------------
 * 9. Study 34 A4: GaaD 1-Choice Compile-Time Static Schema Span Detector
 * ------------------------------------------------------------------------- */

static void test_gaad_static_schema_span_detector(void) {
    kira_schema_forced_span_t span;

    /* Invalid / out-of-bounds inputs fail closed */
    ASSERT_TRUE(!kira_schema_next_static_span(NULL, 0U, &span));
    ASSERT_TRUE(!span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 0U);
    ASSERT_TRUE(!kira_schema_next_static_span("{}", 0U, NULL));
    ASSERT_TRUE(!kira_schema_next_static_span("", 0U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("}", 1U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("}", 99U, &span));

    /* Canonical JSON punctuation/key framing primitives: {"  ":  ,"  } */
    ASSERT_TRUE(kira_schema_next_static_span("{\"", 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 2U);
    ASSERT_STREQ(span.bytes, "{\"");

    ASSERT_TRUE(kira_schema_next_static_span("\":", 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 2U);
    ASSERT_STREQ(span.bytes, "\":");

    ASSERT_TRUE(kira_schema_next_static_span(",\"", 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 2U);
    ASSERT_STREQ(span.bytes, ",\"");

    ASSERT_TRUE(kira_schema_next_static_span("}", 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 1U);
    ASSERT_STREQ(span.bytes, "}");

    /* Full tool-call schema template walk: static spans separated by dynamic '$' slots */
    const char *tpl = "{\"path\":\"$path\",\"max_lines\":$max_lines}";
    /* Offset 0: {"path":" */
    ASSERT_TRUE(kira_schema_next_static_span(tpl, 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 9U);
    ASSERT_STREQ(span.bytes, "{\"path\":\"");

    /* Offset 9: $path -> dynamic slot MUST return false (never bypass safety logits) */
    ASSERT_TRUE(!kira_schema_next_static_span(tpl, 9U, &span));
    ASSERT_TRUE(!span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 0U);
    ASSERT_STREQ(span.bytes, "");

    /* Offset 10: inside $path (untrusted/dynamic identifier) -> MUST return false */
    ASSERT_TRUE(!kira_schema_next_static_span(tpl, 10U, &span));
    ASSERT_TRUE(!span.is_static_syntax);

    /* Offset 14: ","max_lines": */
    ASSERT_TRUE(kira_schema_next_static_span(tpl, 14U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 14U);
    ASSERT_STREQ(span.bytes, "\",\"max_lines\":");

    /* Offset 28: $max_lines -> dynamic slot MUST return false */
    ASSERT_TRUE(!kira_schema_next_static_span(tpl, 28U, &span));
    ASSERT_TRUE(!span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 0U);

    /* Offset 38: } */
    ASSERT_TRUE(kira_schema_next_static_span(tpl, 38U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 1U);
    ASSERT_STREQ(span.bytes, "}");

    /* Offset 39: EOF */
    ASSERT_TRUE(!kira_schema_next_static_span(tpl, 39U, &span));
    ASSERT_TRUE(!span.is_static_syntax);

    /* Untrusted / literal value data MUST NEVER be treated as static syntax */
    const char *untrusted_str = "{\"cmd\":\"rm -rf /\"}";
    ASSERT_TRUE(kira_schema_next_static_span(untrusted_str, 0U, &span));
    ASSERT_STREQ(span.bytes, "{\"cmd\":");
    ASSERT_EQ_SIZE(span.len, 7U);
    /* Value slot starting at '"rm -rf /"' MUST return false */
    ASSERT_TRUE(!kira_schema_next_static_span(untrusted_str, 7U, &span));
    ASSERT_TRUE(!span.is_static_syntax);
    ASSERT_TRUE(!kira_schema_next_static_span(untrusted_str, 8U, &span));
    ASSERT_TRUE(!span.is_static_syntax);

    /* Raw untrusted text & numeric/boolean literals MUST return false */
    ASSERT_TRUE(!kira_schema_next_static_span("rm -rf /", 0U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("$payload", 0U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("${injection}", 0U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("{\"n\":42}", 5U, &span));
    ASSERT_TRUE(!kira_schema_next_static_span("{\"ok\":true}", 6U, &span));

    /* Untrusted characters inside a key name MUST NOT be skipped */
    const char *bad_key = "{\"bad;key\":1}";
    ASSERT_TRUE(kira_schema_next_static_span(bad_key, 0U, &span));
    ASSERT_STREQ(span.bytes, "{");
    ASSERT_EQ_SIZE(span.len, 1U);
    ASSERT_TRUE(!kira_schema_next_static_span(bad_key, 1U, &span));
    ASSERT_TRUE(!span.is_static_syntax);

    /* Capacity cap: static span never exceeds sizeof(span.bytes) - 1 (31 bytes) */
    const char *long_punct = "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{";
    ASSERT_TRUE(kira_schema_next_static_span(long_punct, 0U, &span));
    ASSERT_TRUE(span.is_static_syntax);
    ASSERT_EQ_SIZE(span.len, 31U);
    ASSERT_EQ_INT(span.bytes[31], '\0');

    /* Oversized key (>31 bytes with quotes) fails closed without partial key emission */
    const char *long_key = "{\"abcdefghijklmnopqrstuvwxyz012345\":$v}";
    ASSERT_TRUE(kira_schema_next_static_span(long_key, 0U, &span));
    ASSERT_STREQ(span.bytes, "{");
    ASSERT_EQ_SIZE(span.len, 1U);
    ASSERT_TRUE(!kira_schema_next_static_span(long_key, 1U, &span));
    ASSERT_TRUE(!span.is_static_syntax);
}

/* -------------------------------------------------------------------------
 * 10. E7 Pure-C11 Flat DFA Decode-Time Logit Bitmask Cache (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

static void test_e7_grammar_mask_cache(void) {
    kira_grammar_mask_cache_t *cache =
        (kira_grammar_mask_cache_t *)calloc(1U, sizeof(*cache));
    ASSERT_TRUE(cache != NULL);
    if (cache == NULL) {
        return;
    }

    float dummy_logits[4] = { 1.0f, 2.0f, 3.0f, 4.0f };

    /* 1. Uninitialized cache and OOB init rejection */
    ASSERT_TRUE(!kira_grammar_mask_is_trigger(NULL, 0U));
    ASSERT_TRUE(!kira_grammar_mask_is_trigger(cache, 0U));
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(NULL, 0U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 0U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(NULL, 0U, true, dummy_logits, 4U),
                  KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, true, dummy_logits, 4U),
                  KIRA_SCHEMA_ERR_ARGS);

    ASSERT_EQ_INT(kira_grammar_mask_init(NULL, 4U, 128U, 1U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 0U, 128U, 1U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 4U, 0U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, KIRA_GRAMMAR_MAX_STATES + 1U, 128U, 1U),
                  KIRA_SCHEMA_ERR_CAPACITY);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 4U, KIRA_GRAMMAR_MAX_VOCAB + 1U, 1U),
                  KIRA_SCHEMA_ERR_CAPACITY);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 4U, 130U, 130U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 4U, 130U, 999U), KIRA_SCHEMA_ERR_ARGS);

    /* 2. Valid initialization (non-multiple-of-64 vocab = 130, 4 states, trigger = 129) */
    const size_t vocab = 130U;
    const uint32_t trigger_id = 129U;
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, 4U, vocab, trigger_id), KIRA_SCHEMA_OK);
    ASSERT_TRUE(kira_grammar_mask_is_trigger(cache, trigger_id));
    ASSERT_TRUE(!kira_grammar_mask_is_trigger(cache, 0U));
    ASSERT_TRUE(!kira_grammar_mask_is_trigger(cache, 128U));

    /* OOB state & token_id rejection on set_allowed */
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 4U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 99U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 0U, 130U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 0U, 65535U), KIRA_SCHEMA_ERR_ARGS);

    /* Configure allowed tokens across word boundaries (word 0, word 1, remainder word 2) */
    const uint32_t state0_allowed[] = { 0U, 5U, 63U, 64U, 127U, 128U, 129U };
    const size_t state0_allowed_n = sizeof(state0_allowed) / sizeof(state0_allowed[0]);
    for (size_t i = 0U; i < state0_allowed_n; i++) {
        ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 0U, state0_allowed[i]),
                      KIRA_SCHEMA_OK);
    }
    /* State 1 allows only token 42; State 2 allows nothing (all-masked fast path) */
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 1U, 42U), KIRA_SCHEMA_OK);

    /* OOB rejection on apply_logits */
    float logits[130];
    float snapshot[130];
    for (size_t i = 0U; i < vocab; i++) {
        logits[i] = (float)i * 0.25f - 10.0f;
        snapshot[i] = logits[i];
    }
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, true, NULL, vocab),
                  KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 4U, true, logits, vocab),
                  KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 4U, false, logits, vocab),
                  KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, true, logits, 0U),
                  KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, true, logits, vocab + 1U),
                  KIRA_SCHEMA_ERR_ARGS);
    /* Verify logits remained untouched after rejected calls */
    ASSERT_EQ_INT(memcmp(logits, snapshot, sizeof(logits)), 0);

    /* 3. Zero-overhead passthrough when trigger_active == false */
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, false, logits, vocab),
                  KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(memcmp(logits, snapshot, sizeof(logits)), 0);
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 2U, false, logits, vocab),
                  KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(memcmp(logits, snapshot, sizeof(logits)), 0);

    /* 4. Active masking (trigger_active == true): 0 invalid tokens survive in state 0 */
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 0U, true, logits, vocab),
                  KIRA_SCHEMA_OK);
    size_t unmasked_count = 0U;
    size_t invalid_unmasked = 0U;
    for (size_t tok = 0U; tok < vocab; tok++) {
        bool is_allowed = false;
        for (size_t j = 0U; j < state0_allowed_n; j++) {
            if (state0_allowed[j] == (uint32_t)tok) {
                is_allowed = true;
                break;
            }
        }
        if (is_allowed) {
            ASSERT_TRUE(logits[tok] == snapshot[tok]);
            ASSERT_TRUE(!isinf(logits[tok]));
            unmasked_count++;
        } else {
            if (!(isinf(logits[tok]) && signbit(logits[tok]))) {
                invalid_unmasked++;
            }
        }
    }
    ASSERT_EQ_SIZE(unmasked_count, state0_allowed_n);
    ASSERT_EQ_SIZE(invalid_unmasked, 0U);

    /* Active masking on state 2 (empty allowed set): all 130 tokens become -INFINITY */
    memcpy(logits, snapshot, sizeof(logits));
    ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 2U, true, logits, vocab),
                  KIRA_SCHEMA_OK);
    size_t state2_non_neginf = 0U;
    for (size_t tok = 0U; tok < vocab; tok++) {
        if (!(isinf(logits[tok]) && signbit(logits[tok]))) {
            state2_non_neginf++;
        }
    }
    ASSERT_EQ_SIZE(state2_non_neginf, 0U);

    /* 5. Max-capacity boundary: 64 states x 65536 vocab (state 63, tokens 0 & 65535) */
    ASSERT_EQ_INT(kira_grammar_mask_init(cache, KIRA_GRAMMAR_MAX_STATES,
                                         KIRA_GRAMMAR_MAX_VOCAB, 65535U),
                  KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 63U, 0U), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 63U, 65535U), KIRA_SCHEMA_OK);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 64U, 0U), KIRA_SCHEMA_ERR_ARGS);
    ASSERT_EQ_INT(kira_grammar_mask_set_allowed(cache, 63U, 65536U), KIRA_SCHEMA_ERR_ARGS);

    float *max_logits = (float *)malloc(KIRA_GRAMMAR_MAX_VOCAB * sizeof(float));
    ASSERT_TRUE(max_logits != NULL);
    if (max_logits != NULL) {
        for (size_t i = 0U; i < KIRA_GRAMMAR_MAX_VOCAB; i++) {
            max_logits[i] = 1.5f;
        }
        ASSERT_EQ_INT(kira_grammar_mask_apply_logits(cache, 63U, true,
                                                     max_logits, KIRA_GRAMMAR_MAX_VOCAB),
                      KIRA_SCHEMA_OK);
        ASSERT_TRUE(max_logits[0] == 1.5f);
        ASSERT_TRUE(max_logits[65535] == 1.5f);
        size_t max_invalid_unmasked = 0U;
        for (size_t i = 1U; i < KIRA_GRAMMAR_MAX_VOCAB - 1U; i++) {
            if (!(isinf(max_logits[i]) && signbit(max_logits[i]))) {
                max_invalid_unmasked++;
            }
        }
        ASSERT_EQ_SIZE(max_invalid_unmasked, 0U);
        free(max_logits);
    }

    free(cache);
}

int main(void) {
    test_schema_construction();
    test_valid_arguments_and_extraction();
    test_strings_and_unicode();
    test_integers_bounds_and_overflow();
    test_required_types_and_nesting();
    test_unknown_fields_and_duplicates();
    test_json_syntax_errors();
    test_w17_unknown_key_cap_and_decode_max_len();
    test_gaad_static_schema_span_detector();
    test_e7_grammar_mask_cache();

    printf("test_schema: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
