#include "kira_android_selinux.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_parse_and_format_ctx(void) {
    kira_selinux_ctx_t ctx;
    char buf[KIRA_SELINUX_MAX_CTX_STR];

    /* 1. Standard Android context with comma-separated categories */
    assert(kira_selinux_parse_ctx("u:object_r:system_file:s0:c512,c768", &ctx) == KIRA_SELINUX_OK);
    assert(strcmp(ctx.user, "u") == 0);
    assert(strcmp(ctx.role, "object_r") == 0);
    assert(strcmp(ctx.type, "system_file") == 0);
    assert(ctx.low.sens == 0);
    assert(!ctx.has_range);
    assert(kira_selinux_cat_has(&ctx.low, 512));
    assert(kira_selinux_cat_has(&ctx.low, 768));
    assert(!kira_selinux_cat_has(&ctx.low, 511));
    assert(kira_selinux_cat_count(&ctx.low) == 2);

    int n = kira_selinux_format_ctx(&ctx, buf, sizeof(buf));
    assert(n > 0);
    assert(strcmp(buf, "u:object_r:system_file:s0:c512,c768") == 0);

    /* 2. Category range c0.c255 + mixed list */
    assert(kira_selinux_parse_ctx("u:r:untrusted_app:s0:c0.c255,c512,c768", &ctx) == KIRA_SELINUX_OK);
    assert(ctx.low.sens == 0);
    assert(kira_selinux_cat_has(&ctx.low, 0));
    assert(kira_selinux_cat_has(&ctx.low, 128));
    assert(kira_selinux_cat_has(&ctx.low, 255));
    assert(!kira_selinux_cat_has(&ctx.low, 256));
    assert(kira_selinux_cat_has(&ctx.low, 512));
    assert(kira_selinux_cat_has(&ctx.low, 768));
    assert(kira_selinux_cat_count(&ctx.low) == 258);

    n = kira_selinux_format_ctx(&ctx, buf, sizeof(buf));
    assert(n > 0);
    assert(strcmp(buf, "u:r:untrusted_app:s0:c0.c255,c512,c768") == 0);

    /* 3. MLS clearance range low-high (e.g. init / zygote) */
    assert(kira_selinux_parse_ctx("u:r:init:s0-s15:c0.c1023", &ctx) == KIRA_SELINUX_OK);
    assert(ctx.has_range);
    assert(ctx.low.sens == 0);
    assert(kira_selinux_cat_count(&ctx.low) == 0);
    assert(ctx.high.sens == 15);
    assert(kira_selinux_cat_count(&ctx.high) == 1024);
    assert(kira_selinux_cat_has(&ctx.high, 0));
    assert(kira_selinux_cat_has(&ctx.high, 1023));

    n = kira_selinux_format_ctx(&ctx, buf, sizeof(buf));
    assert(n > 0);
    assert(strcmp(buf, "u:r:init:s0-s15:c0.c1023") == 0);

    /* 4. Simple sensitivity without categories */
    assert(kira_selinux_parse_ctx("u:object_r:vendor_file:s3", &ctx) == KIRA_SELINUX_OK);
    assert(ctx.low.sens == 3);
    assert(kira_selinux_cat_count(&ctx.low) == 0);
    assert(kira_selinux_format_ctx(&ctx, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "u:object_r:vendor_file:s3") == 0);

    /* 5. Adjacent two-category formatting c1,c2 vs 3+ range c1.c3 */
    assert(kira_selinux_parse_ctx("u:r:app:s1:c1,c2,c10.c12", &ctx) == KIRA_SELINUX_OK);
    assert(kira_selinux_format_ctx(&ctx, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "u:r:app:s1:c1,c2,c10.c12") == 0);

    /* 6. Error handling: invalid syntax, out-of-range sensitivity/category, inverted range */
    assert(kira_selinux_parse_ctx(NULL, &ctx) == KIRA_SELINUX_ERR_INVAL);
    assert(kira_selinux_parse_ctx("u:object_r:system_file", &ctx) == KIRA_SELINUX_ERR_SYNTAX);
    assert(kira_selinux_parse_ctx("u:object_r:system_file:s16", &ctx) == KIRA_SELINUX_ERR_RANGE);
    assert(kira_selinux_parse_ctx("u:object_r:system_file:s0:c1024", &ctx) == KIRA_SELINUX_ERR_RANGE);
    assert(kira_selinux_parse_ctx("u:object_r:system_file:s0:c20.c10", &ctx) == KIRA_SELINUX_ERR_RANGE);
    assert(kira_selinux_parse_ctx("u:object_r:system_file:s0:c5,", &ctx) == KIRA_SELINUX_ERR_SYNTAX);
    assert(kira_selinux_parse_ctx("u:r:bad:s5:c1-s2:c1", &ctx) == KIRA_SELINUX_ERR_RANGE);
    assert(kira_selinux_format_ctx(&ctx, buf, 8) == KIRA_SELINUX_ERR_OVERFLOW);
}

static void test_mls_dominance(void) {
    kira_selinux_mls_level_t s0, s0_c1, s0_c1_c2, s0_c2_c3, s2_c0_c255, s2_c512;

    assert(kira_selinux_parse_mls_level("s0", &s0) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_mls_level("s0:c1", &s0_c1) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_mls_level("s0:c1,c2", &s0_c1_c2) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_mls_level("s0:c2,c3", &s0_c2_c3) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_mls_level("s2:c0.c255", &s2_c0_c255) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_mls_level("s2:c512", &s2_c512) == KIRA_SELINUX_OK);

    /* Reflexivity */
    assert(kira_selinux_mls_dominates(&s0_c1, &s0_c1));
    assert(kira_selinux_mls_equals(&s0_c1, &s0_c1));

    /* Sensitivity + category subset dominance */
    assert(kira_selinux_mls_dominates(&s0_c1, &s0));
    assert(!kira_selinux_mls_dominates(&s0, &s0_c1));
    assert(kira_selinux_mls_dominates(&s0_c1_c2, &s0_c1));
    assert(!kira_selinux_mls_dominates(&s0_c1, &s0_c1_c2));

    assert(kira_selinux_mls_dominates(&s2_c0_c255, &s0_c1_c2));
    assert(!kira_selinux_mls_dominates(&s0_c1_c2, &s2_c0_c255));

    /* Incomparable levels: disjoint/overlapping non-subset categories */
    assert(!kira_selinux_mls_dominates(&s0_c1_c2, &s0_c2_c3));
    assert(!kira_selinux_mls_dominates(&s0_c2_c3, &s0_c1_c2));
    assert(kira_selinux_mls_incomparable(&s0_c1_c2, &s0_c2_c3));

    /* Higher sensitivity does NOT dominate if category subset fails */
    assert(!kira_selinux_mls_dominates(&s2_c512, &s0_c1));
    assert(kira_selinux_mls_incomparable(&s2_c512, &s0_c1));

    /* Range containment */
    kira_selinux_ctx_t zygote, app_ctx, secret_ctx;
    assert(kira_selinux_parse_ctx("u:r:zygote:s0-s0:c0.c1023", &zygote) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_ctx("u:r:untrusted_app:s0:c512,c768", &app_ctx) == KIRA_SELINUX_OK);
    assert(kira_selinux_parse_ctx("u:r:top_secret:s3:c512", &secret_ctx) == KIRA_SELINUX_OK);
    assert(kira_selinux_mls_range_contains(&zygote, &app_ctx));
    assert(!kira_selinux_mls_range_contains(&zygote, &secret_ctx));
    assert(kira_selinux_ctx_dominates(&secret_ctx, &zygote));
}

static void test_waydroid_file_contexts(void) {
    kira_selinux_fc_db_t *db = calloc(1, sizeof(*db));
    assert(db != NULL);
    kira_selinux_fc_init(db);
    assert(kira_selinux_fc_load_waydroid_defaults(db) == KIRA_SELINUX_OK);

    kira_selinux_ctx_t out;

    /* /system prefix & exact overrides */
    assert(kira_selinux_match_file_context(db, "/system/framework/framework.jar",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "system_file") == 0);

    assert(kira_selinux_match_file_context(db, "/system/bin/sh",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "shell_exec") == 0);

    /* File-type sensitivity: directory /system/bin/sh won't match -- rule */
    assert(kira_selinux_match_file_context(db, "/system/bin/sh",
                                           KIRA_SELINUX_FTYPE_DIR, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "system_file") == 0);

    assert(kira_selinux_match_file_context(db, "/system/lib64/libc.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "system_lib_file") == 0);

    /* /vendor prefix, lib64 override, and wildcard HAL rule */
    assert(kira_selinux_match_file_context(db, "/vendor/etc/fstab.waydroid",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_file") == 0);

    assert(kira_selinux_match_file_context(db, "/vendor/lib64/libEGL_mesa.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "same_process_hal_file") == 0);

    assert(kira_selinux_match_file_context(db, "/vendor/bin/hw/android.hardware.graphics.composer@2.1-service",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "hal_exec") == 0);

    /* /data/app prefix and wildcard base.apk with MLS categories */
    assert(kira_selinux_match_file_context(db, "/data/app/com.example.demo",
                                           KIRA_SELINUX_FTYPE_DIR, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "apk_data_file") == 0);
    assert(kira_selinux_cat_count(&out.low) == 0);

    assert(kira_selinux_match_file_context(db, "/data/app/com.example.demo/base.apk",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "apk_data_file") == 0);
    assert(kira_selinux_cat_has(&out.low, 512));
    assert(kira_selinux_cat_has(&out.low, 768));

    /* /dev/binder character device */
    assert(kira_selinux_match_file_context(db, "/dev/binder",
                                           KIRA_SELINUX_FTYPE_CHR, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "binder_device") == 0);

    /* Path normalization (collapsing //) and traversal rejection (..) */
    assert(kira_selinux_match_file_context(db, "//vendor///lib64/libvulkan.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "same_process_hal_file") == 0);

    assert(kira_selinux_match_file_context(db, "/system/../data/app/evil.apk",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_ERR_INVAL);

    /* Last-match-wins tie-breaker for identical patterns */
    assert(kira_selinux_fc_add_rule(db, "/data/app(/.*)?", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:custom_apk_file:s0:c10") == KIRA_SELINUX_OK);
    assert(kira_selinux_match_file_context(db, "/data/app/com.example.other",
                                           KIRA_SELINUX_FTYPE_DIR, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "custom_apk_file") == 0);
    assert(kira_selinux_cat_has(&out.low, 10));
    free(db);
}

static void test_redos_cap_and_validation(void) {
    kira_selinux_fc_db_t *db = calloc(1, sizeof(*db));
    assert(db != NULL);
    kira_selinux_fc_init(db);
    kira_selinux_ctx_t out;

    /* 1. Unclosed '[' character classes must be rejected */
    assert(kira_selinux_fc_add_rule(db, "/vendor/[a-z", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_ERR_SYNTAX);
    assert(kira_selinux_fc_add_rule(db, "/vendor/[^/", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_ERR_SYNTAX);
    assert(kira_selinux_fc_add_rule(db, "/vendor/[", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_ERR_SYNTAX);

    /* 2. Trailing dangling backslash must be rejected */
    assert(kira_selinux_fc_add_rule(db, "/vendor/lib\\\\", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_OK);
    assert(kira_selinux_fc_add_rule(db, "/vendor/lib\\", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_ERR_SYNTAX);
    assert(kira_selinux_fc_add_rule(db, "/vendor/lib\\\\\\", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_ERR_SYNTAX);

    /* Escaped literal '[' is valid and not an unclosed character class */
    assert(kira_selinux_fc_add_rule(db, "/vendor/\\[literal", KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_OK);
    assert(kira_selinux_match_file_context(db, "/vendor/[literal",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_file") == 0);

    /* 3. ReDoS cap: pathological backtracking & deep recursion terminate quickly */
    kira_selinux_fc_init(db);
    assert(kira_selinux_fc_add_rule(db, "/a.*.*.*.*.*.*.*.*.*.*.*.*z",
                                    KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_OK);
    assert(kira_selinux_fc_add_rule(db, "/[a-z]+[a-z]+[a-z]+[a-z]+[a-z]+[a-z]+z",
                                    KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_OK);
    /* Deep wildcard chain exceeding KIRA_SELINUX_MAX_MATCH_DEPTH (64) */
    char deep_pat[KIRA_SELINUX_MAX_PATTERN];
    size_t pos = 0;
    deep_pat[pos++] = '/';
    for (unsigned int i = 0; i < KIRA_SELINUX_MAX_MATCH_DEPTH + 4U; i++) {
        deep_pat[pos++] = '.';
        deep_pat[pos++] = '*';
    }
    deep_pat[pos++] = 'z';
    deep_pat[pos] = '\0';
    assert(kira_selinux_fc_add_rule(db, deep_pat, KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_file:s0") == KIRA_SELINUX_OK);

    char evil_path[128];
    evil_path[0] = '/';
    memset(evil_path + 1, 'a', 96);
    evil_path[97] = '\0';
    assert(kira_selinux_match_file_context(db, evil_path,
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_ERR_NO_MATCH);
    free(db);
}

static void test_escaped_prefix_and_count_clamp(void) {
    kira_selinux_fc_db_t *db = calloc(1, sizeof(*db));
    assert(db != NULL);
    kira_selinux_fc_init(db);
    kira_selinux_ctx_t out;

    /* Escaped literal '.' in prefix rules: (/.*)?, /.*, and slash-star */
    assert(kira_selinux_fc_add_rule(db, "/vendor/lib\\.64(/.*)?",
                                    KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_lib64_file:s0") == KIRA_SELINUX_OK);
    assert(db->rules[0].kind == KIRA_SELINUX_MATCH_PREFIX);

    assert(kira_selinux_match_file_context(db, "/vendor/lib.64/foo.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_lib64_file") == 0);

    assert(kira_selinux_match_file_context(db, "/vendor/lib.64",
                                           KIRA_SELINUX_FTYPE_DIR, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_lib64_file") == 0);

    assert(kira_selinux_match_file_context(db, "/vendor/lib.640/foo.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_ERR_NO_MATCH);
    assert(kira_selinux_match_file_context(db, "/vendor/libX64/foo.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_ERR_NO_MATCH);

    assert(kira_selinux_fc_add_rule(db, "/vendor/ext\\.d/.*",
                                    KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_ext_file:s0") == KIRA_SELINUX_OK);
    assert(kira_selinux_match_file_context(db, "/vendor/ext.d/bar.conf",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_ext_file") == 0);
    assert(kira_selinux_match_file_context(db, "/vendor/ext.d",
                                           KIRA_SELINUX_FTYPE_DIR, &out) == KIRA_SELINUX_ERR_NO_MATCH);

    assert(kira_selinux_fc_add_rule(db, "/vendor/opt\\.v1/*",
                                    KIRA_SELINUX_FTYPE_ANY,
                                    "u:object_r:vendor_opt_file:s0") == KIRA_SELINUX_OK);
    assert(kira_selinux_match_file_context(db, "/vendor/opt.v1/app.bin",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_opt_file") == 0);

    /* db->count clamping to KIRA_SELINUX_MAX_RULES prevents OOB reads */
    db->count = KIRA_SELINUX_MAX_RULES + 64U;
    assert(kira_selinux_match_file_context(db, "/vendor/lib.64/foo.so",
                                           KIRA_SELINUX_FTYPE_REG, &out) == KIRA_SELINUX_OK);
    assert(strcmp(out.type, "vendor_lib64_file") == 0);
    free(db);
}

int main(void) {
    test_parse_and_format_ctx();
    test_mls_dominance();
    test_waydroid_file_contexts();
    test_redos_cap_and_validation();
    test_escaped_prefix_and_count_clamp();
    printf("PASS: test_android_selinux (ctx parser/formatter, Bell-LaPadula MLS dominance, Waydroid file_contexts matcher, ReDoS cap, escaped prefix & pattern validation)\n");
    return 0;
}
