#include "kira_android_aab.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool selection_has_file(const kira_aab_selection_t *sel, const char *filename) {
    for (size_t i = 0U; i < sel->count; i++) {
        if (strcmp(sel->splits[i].filename, filename) == 0) {
            return true;
        }
    }
    return false;
}

static void test_waydroid_x86_64_native_selection(void) {
    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 320U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86_64, false) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86, false) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_ARM64_V8A, true) == KIRA_AAB_OK);
    assert(kira_aab_device_add_locale(&dev, "hi") == KIRA_AAB_OK);
    assert(kira_aab_device_add_locale(&dev, "en") == KIRA_AAB_OK);

    kira_aab_catalog_t cat;
    assert(kira_aab_catalog_init(&cat, "org.kiraos.sample", 2700U, 26U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "base.apk", 12000000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.x86_64.apk", 4200000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.arm64_v8a.apk", 4100000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.xhdpi.apk", 1800000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.xxhdpi.apk", 2900000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.hi.apk", 350000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.en.apk", 300000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.fr.apk", 310000U) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &cat, &sel) == KIRA_AAB_OK);

    assert(sel.count == 5U);
    assert(strcmp(sel.splits[0].filename, "base.apk") == 0);
    assert(selection_has_file(&sel, "split_config.x86_64.apk"));
    assert(!selection_has_file(&sel, "split_config.arm64_v8a.apk"));
    assert(selection_has_file(&sel, "split_config.xhdpi.apk"));
    assert(!selection_has_file(&sel, "split_config.xxhdpi.apk"));
    assert(selection_has_file(&sel, "split_config.hi.apk"));
    assert(selection_has_file(&sel, "split_config.en.apk"));
    assert(!selection_has_file(&sel, "split_config.fr.apk"));

    assert(sel.selected_abi == KIRA_AAB_ABI_X86_64);
    assert(sel.used_binary_translation == false);
    assert(sel.selected_dpi_bucket == KIRA_AAB_DPI_BUCKET_XHDPI);
    assert(sel.selected_dpi_value == KIRA_AAB_DPI_XHDPI);
    assert(sel.matched_locale_count == 2U);
    assert(sel.total_bytes == 12000000U + 4200000U + 1800000U + 350000U + 300000U);

    char cmd[512];
    assert(kira_aab_format_waydroid_install_cmd(&sel, "/tmp/aab", cmd, sizeof(cmd)) == KIRA_AAB_OK);
    assert(strstr(cmd, "waydroid app install /tmp/aab/base.apk") != NULL);
    assert(strstr(cmd, "/tmp/aab/split_config.x86_64.apk") != NULL);
    assert(strstr(cmd, "/tmp/aab/split_config.xhdpi.apk") != NULL);
    assert(strstr(cmd, "/tmp/aab/split_config.hi.apk") != NULL);
    assert(strstr(cmd, "/tmp/aab/split_config.en.apk") != NULL);
}

static void test_binary_translation_fallback_and_native_preference(void) {
    /* Even if translated arm64-v8a is registered before native x86_64, native must win */
    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 480U, 33U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_ARM64_V8A, true) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86_64, false) == KIRA_AAB_OK);

    kira_aab_catalog_t cat;
    assert(kira_aab_catalog_init(&cat, "com.example.game", 10U, 24U, 33U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "base.apk", 5000000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.arm64_v8a.apk", 3000000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.x86_64.apk", 3100000U) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &cat, &sel) == KIRA_AAB_OK);
    assert(sel.selected_abi == KIRA_AAB_ABI_X86_64);
    assert(sel.used_binary_translation == false);

    /* Now test ARM-only bundle falling back cleanly to libhoudini/libndk_translation */
    kira_aab_catalog_t arm_only;
    assert(kira_aab_catalog_init(&arm_only, "com.example.armonly", 11U, 24U, 33U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&arm_only, "base.apk", 5000000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&arm_only, "split_config.arm64_v8a.apk", 3000000U) == KIRA_AAB_OK);

    assert(kira_aab_select_splits(&dev, &arm_only, &sel) == KIRA_AAB_OK);
    assert(sel.selected_abi == KIRA_AAB_ABI_ARM64_V8A);
    assert(sel.used_binary_translation == true);
    assert(selection_has_file(&sel, "split_config.arm64_v8a.apk"));
}

static void test_dpi_buckets_and_tiebreak(void) {
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_LDPI) == 120U);
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_MDPI) == 160U);
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_HDPI) == 240U);
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_XHDPI) == 320U);
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_XXHDPI) == 480U);
    assert(kira_aab_dpi_bucket_value(KIRA_AAB_DPI_BUCKET_XXXHDPI) == 640U);

    /* Standard closest bucket checks */
    assert(kira_aab_dpi_closest_bucket(110U) == KIRA_AAB_DPI_BUCKET_LDPI);
    assert(kira_aab_dpi_closest_bucket(160U) == KIRA_AAB_DPI_BUCKET_MDPI);
    assert(kira_aab_dpi_closest_bucket(245U) == KIRA_AAB_DPI_BUCKET_HDPI);
    assert(kira_aab_dpi_closest_bucket(320U) == KIRA_AAB_DPI_BUCKET_XHDPI);
    /* Equidistant tie: 400 is 80 away from xhdpi(320) and xxhdpi(480) -> higher density wins */
    assert(kira_aab_dpi_closest_bucket(400U) == KIRA_AAB_DPI_BUCKET_XXHDPI);
    assert(kira_aab_dpi_closest_bucket(600U) == KIRA_AAB_DPI_BUCKET_XXXHDPI);

    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 400U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86_64, false) == KIRA_AAB_OK);

    kira_aab_catalog_t cat;
    assert(kira_aab_catalog_init(&cat, "com.example.dpi", 1U, 21U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "base.apk", 1000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.ldpi.apk", 100U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.mdpi.apk", 150U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.hdpi.apk", 200U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.xhdpi.apk", 300U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.xxhdpi.apk", 400U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.xxxhdpi.apk", 500U) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &cat, &sel) == KIRA_AAB_OK);
    assert(sel.selected_dpi_bucket == KIRA_AAB_DPI_BUCKET_XXHDPI);
    assert(sel.selected_dpi_value == 480U);
    assert(selection_has_file(&sel, "split_config.xxhdpi.apk"));
}

static void test_locale_regional_fallback_and_dedup(void) {
    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 320U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_locale(&dev, "hi-IN") == KIRA_AAB_OK);
    assert(kira_aab_device_add_locale(&dev, "en-US") == KIRA_AAB_OK);
    assert(kira_aab_device_add_locale(&dev, "en-GB") == KIRA_AAB_OK);

    kira_aab_catalog_t cat;
    assert(kira_aab_catalog_init(&cat, "com.example.i18n", 3U, 21U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "base.apk", 1000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.hi.apk", 200U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.en.apk", 200U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "split_config.en_rUS.apk", 50U) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &cat, &sel) == KIRA_AAB_OK);
    /* hi-IN -> hi, en-US -> en_rUS (exact), en-GB -> en (primary language) */
    assert(sel.matched_locale_count == 3U);
    assert(selection_has_file(&sel, "split_config.hi.apk"));
    assert(selection_has_file(&sel, "split_config.en_rUS.apk"));
    assert(selection_has_file(&sel, "split_config.en.apk"));
}

static void test_sdk_rejection_and_error_cases(void) {
    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 320U, 30U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86_64, false) == KIRA_AAB_OK);

    /* Reject min_sdk > device.sdk_version */
    kira_aab_catalog_t newer_app;
    assert(kira_aab_catalog_init(&newer_app, "com.example.android14", 1U, 34U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&newer_app, "base.apk", 1000U) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &newer_app, &sel) == KIRA_AAB_ERR_MIN_SDK);

    /* Reject missing base.apk */
    kira_aab_catalog_t no_base;
    assert(kira_aab_catalog_init(&no_base, "com.example.nobase", 1U, 26U, 30U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&no_base, "split_config.x86_64.apk", 1000U) == KIRA_AAB_OK);
    assert(kira_aab_select_splits(&dev, &no_base, &sel) == KIRA_AAB_ERR_NO_BASE);

    /* Reject incompatible ABI when no device ABI matches */
    kira_aab_catalog_t incompat_abi;
    assert(kira_aab_catalog_init(&incompat_abi, "com.example.riscv", 1U, 26U, 30U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&incompat_abi, "base.apk", 1000U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&incompat_abi, "split_config.riscv64.apk", 1000U) == KIRA_AAB_OK);
    assert(kira_aab_select_splits(&dev, &incompat_abi, &sel) == KIRA_AAB_ERR_NO_ABI);

    /* Reject invalid args / filename */
    assert(kira_aab_select_splits(NULL, &newer_app, &sel) == KIRA_AAB_ERR_ARGS);
    assert(kira_aab_catalog_add_filename(&incompat_abi, "not_an_apk.txt", 10U) == KIRA_AAB_ERR_FORMAT);
    assert(kira_aab_strerror(KIRA_AAB_ERR_MIN_SDK) != NULL);
    assert(strcmp(kira_aab_abi_name(KIRA_AAB_ABI_X86_64), "x86_64") == 0);
    assert(strcmp(kira_aab_dpi_bucket_name(KIRA_AAB_DPI_BUCKET_XHDPI), "xhdpi") == 0);
}

static void test_adversarial_path_injection_and_overflow(void) {
    /* 1. Direct kira_aab_path_is_safe() checks */
    assert(kira_aab_path_is_safe("base.apk"));
    assert(kira_aab_path_is_safe("split_config.x86_64.apk"));
    assert(kira_aab_path_is_safe("/tmp/aab"));
    assert(kira_aab_path_is_safe("/var/lib/waydroid/apks/base.apk"));

    assert(!kira_aab_path_is_safe(NULL));
    assert(!kira_aab_path_is_safe(""));
    assert(!kira_aab_path_is_safe("$(id).apk"));
    assert(!kira_aab_path_is_safe("../evil.apk"));
    assert(!kira_aab_path_is_safe("dir/../evil.apk"));
    assert(!kira_aab_path_is_safe("-evil.apk"));
    assert(!kira_aab_path_is_safe("base.apk;id"));
    assert(!kira_aab_path_is_safe("base.apk|id"));
    assert(!kira_aab_path_is_safe("base.apk&id"));
    assert(!kira_aab_path_is_safe("`id`.apk"));
    assert(!kira_aab_path_is_safe("a(b).apk"));
    assert(!kira_aab_path_is_safe("a>b.apk"));
    assert(!kira_aab_path_is_safe("a<b.apk"));
    assert(!kira_aab_path_is_safe("a'b.apk"));
    assert(!kira_aab_path_is_safe("a\"b.apk"));
    assert(!kira_aab_path_is_safe("a\nb.apk"));
    assert(!kira_aab_path_is_safe("a\rb.apk"));
    assert(!kira_aab_path_is_safe("a\x01b.apk"));
    assert(kira_aab_strerror(KIRA_AAB_ERR_UNSAFE_INPUT) != NULL);

    /* 2. Reject $(id).apk and ../evil.apk in filename parser & catalog builders */
    kira_aab_split_t sp;
    assert(kira_aab_parse_split_filename("$(id).apk", &sp) == KIRA_AAB_ERR_UNSAFE_INPUT);
    assert(kira_aab_parse_split_filename("../evil.apk", &sp) == KIRA_AAB_ERR_UNSAFE_INPUT);
    assert(kira_aab_parse_split_filename("-flag.apk", &sp) == KIRA_AAB_ERR_UNSAFE_INPUT);

    kira_aab_catalog_t cat;
    assert(kira_aab_catalog_init(&cat, "com.example.sec", 1U, 26U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&cat, "$(id).apk", 1024U) == KIRA_AAB_ERR_UNSAFE_INPUT);
    assert(kira_aab_catalog_add_filename(&cat, "../evil.apk", 1024U) == KIRA_AAB_ERR_UNSAFE_INPUT);

    memset(&sp, 0, sizeof(sp));
    strcpy(sp.filename, "$(id).apk");
    sp.kind = KIRA_AAB_SPLIT_BASE;
    assert(kira_aab_catalog_add_split(&cat, &sp) == KIRA_AAB_ERR_UNSAFE_INPUT);

    /* 3. Reject unsafe dir_prefix or tampered split filename in waydroid install formatter */
    assert(kira_aab_catalog_add_filename(&cat, "base.apk", 1024U) == KIRA_AAB_OK);
    kira_aab_device_t dev;
    assert(kira_aab_device_init(&dev, 320U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_X86_64, false) == KIRA_AAB_OK);

    kira_aab_selection_t sel;
    assert(kira_aab_select_splits(&dev, &cat, &sel) == KIRA_AAB_OK);

    char cmd[256];
    assert(kira_aab_format_waydroid_install_cmd(&sel, "/tmp/$(id)", cmd, sizeof(cmd)) == KIRA_AAB_ERR_UNSAFE_INPUT);
    assert(kira_aab_format_waydroid_install_cmd(&sel, "/tmp/../etc", cmd, sizeof(cmd)) == KIRA_AAB_ERR_UNSAFE_INPUT);
    assert(kira_aab_format_waydroid_install_cmd(&sel, "-o", cmd, sizeof(cmd)) == KIRA_AAB_ERR_UNSAFE_INPUT);

    /* Tamper selection filename directly */
    kira_aab_selection_t tampered = sel;
    strcpy(tampered.splits[0].filename, "$(id).apk");
    assert(kira_aab_format_waydroid_install_cmd(&tampered, "/tmp/aab", cmd, sizeof(cmd)) == KIRA_AAB_ERR_UNSAFE_INPUT);
    strcpy(tampered.splits[0].filename, "../evil.apk");
    assert(kira_aab_format_waydroid_install_cmd(&tampered, "/tmp/aab", cmd, sizeof(cmd)) == KIRA_AAB_ERR_UNSAFE_INPUT);

    /* Tamper selection count past KIRA_AAB_MAX_SPLITS */
    tampered = sel;
    tampered.count = KIRA_AAB_MAX_SPLITS + 1U;
    assert(kira_aab_format_waydroid_install_cmd(&tampered, "/tmp/aab", cmd, sizeof(cmd)) == KIRA_AAB_ERR_CAPACITY);

    /* 4. Overflow-checked uint64_t total_bytes addition */
    kira_aab_catalog_t ovf_cat;
    assert(kira_aab_catalog_init(&ovf_cat, "com.example.ovf", 1U, 26U, 34U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&ovf_cat, "base.apk", UINT64_MAX - 10U) == KIRA_AAB_OK);
    assert(kira_aab_catalog_add_filename(&ovf_cat, "split_config.x86_64.apk", 100U) == KIRA_AAB_OK);
    assert(kira_aab_select_splits(&dev, &ovf_cat, &sel) == KIRA_AAB_ERR_CAPACITY);

    /* 5. Array bounds guard on catalog->split_count */
    kira_aab_catalog_t oob_cat = cat;
    oob_cat.split_count = KIRA_AAB_MAX_SPLITS + 1U;
    assert(kira_aab_select_splits(&dev, &oob_cat, &sel) == KIRA_AAB_ERR_CAPACITY);
}

int main(void) {
    test_waydroid_x86_64_native_selection();
    test_binary_translation_fallback_and_native_preference();
    test_dpi_buckets_and_tiebreak();
    test_locale_regional_fallback_and_dedup();
    test_sdk_rejection_and_error_cases();
    test_adversarial_path_injection_and_overflow();

    printf("PASS: test_android_aab (Waydroid ABI native/translated, DPI buckets, locales, min_sdk, adversarial hardening)\n");
    return 0;
}
