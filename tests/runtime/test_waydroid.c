#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_waydroid.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond)                                                          \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, #cond);      \
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                        \
    do {                                                                           \
        long long _va = (long long)(a);                                            \
        long long _vb = (long long)(b);                                            \
        if (_va != _vb) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n",              \
                    __func__, __LINE__, #a, _va, #b, _vb);                         \
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define ASSERT_STREQ(a, b)                                                         \
    do {                                                                           \
        const char *_sa = (a);                                                     \
        const char *_sb = (b);                                                     \
        if (!_sa || !_sb || strcmp(_sa, _sb) != 0) {                               \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n",                    \
                    __func__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)");\
            return 0;                                                              \
        }                                                                          \
    } while (0)

#define RUN_TEST(fn)                                                               \
    do {                                                                           \
        g_tests_run++;                                                             \
        if (fn()) {                                                                \
            g_tests_passed++;                                                      \
            printf("  [PASS] %s\n", #fn);                                          \
        } else {                                                                   \
            printf("  [FAIL] %s\n", #fn);                                          \
        }                                                                          \
    } while (0)

/* -------------------------------------------------------------------------
 * Minimal Stored-ZIP Builder Helper (for real APK pre-flight tests)
 * ------------------------------------------------------------------------- */

typedef struct {
    const uint8_t *name;
    size_t         name_len;
    const uint8_t *data;
    size_t         data_len;
} test_zip_entry_t;

static void put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static int write_minimal_zip(const char *path,
                             const test_zip_entry_t *entries,
                             size_t entry_count) {
    FILE *fp = fopen(path, "wb");
    uint32_t *offsets = NULL;
    uint32_t cursor = 0U;
    uint32_t cd_offset = 0U;
    uint32_t cd_size = 0U;
    uint8_t eocd[22];

    if (!fp) {
        return 0;
    }
    if (entry_count > 0U) {
        offsets = (uint32_t *)calloc(entry_count, sizeof(uint32_t));
        if (!offsets) {
            fclose(fp);
            return 0;
        }
    }

    /* Local File Headers + stored payloads */
    for (size_t i = 0U; i < entry_count; i++) {
        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        lfh[0] = 0x50U;
        lfh[1] = 0x4BU;
        lfh[2] = 0x03U;
        lfh[3] = 0x04U;
        put_le16(lfh + 4U, 20U); /* version needed */
        put_le32(lfh + 18U, (uint32_t)entries[i].data_len);
        put_le32(lfh + 22U, (uint32_t)entries[i].data_len);
        put_le16(lfh + 26U, (uint16_t)entries[i].name_len);

        offsets[i] = cursor;
        if (fwrite(lfh, 1U, sizeof(lfh), fp) != sizeof(lfh) ||
            fwrite(entries[i].name, 1U, entries[i].name_len, fp) != entries[i].name_len ||
            (entries[i].data_len > 0U &&
             fwrite(entries[i].data, 1U, entries[i].data_len, fp) != entries[i].data_len)) {
            free(offsets);
            fclose(fp);
            return 0;
        }
        cursor += (uint32_t)(sizeof(lfh) + entries[i].name_len + entries[i].data_len);
    }

    cd_offset = cursor;

    /* Central Directory File Headers */
    for (size_t i = 0U; i < entry_count; i++) {
        uint8_t cdfh[46];
        memset(cdfh, 0, sizeof(cdfh));
        cdfh[0] = 0x50U;
        cdfh[1] = 0x4BU;
        cdfh[2] = 0x01U;
        cdfh[3] = 0x02U;
        put_le16(cdfh + 4U, 20U);
        put_le16(cdfh + 6U, 20U);
        put_le32(cdfh + 20U, (uint32_t)entries[i].data_len);
        put_le32(cdfh + 24U, (uint32_t)entries[i].data_len);
        put_le16(cdfh + 28U, (uint16_t)entries[i].name_len);
        put_le32(cdfh + 42U, offsets[i]);

        if (fwrite(cdfh, 1U, sizeof(cdfh), fp) != sizeof(cdfh) ||
            fwrite(entries[i].name, 1U, entries[i].name_len, fp) != entries[i].name_len) {
            free(offsets);
            fclose(fp);
            return 0;
        }
        cd_size += (uint32_t)(sizeof(cdfh) + entries[i].name_len);
    }

    /* End of Central Directory Record */
    memset(eocd, 0, sizeof(eocd));
    eocd[0] = 0x50U;
    eocd[1] = 0x4BU;
    eocd[2] = 0x05U;
    eocd[3] = 0x06U;
    put_le16(eocd + 8U, (uint16_t)entry_count);
    put_le16(eocd + 10U, (uint16_t)entry_count);
    put_le32(eocd + 12U, cd_size);
    put_le32(eocd + 16U, cd_offset);

    if (fwrite(eocd, 1U, sizeof(eocd), fp) != sizeof(eocd)) {
        free(offsets);
        fclose(fp);
        return 0;
    }

    free(offsets);
    return fclose(fp) == 0;
}

static int test_cfg_parse_valid_ini(void) {
    const char *ini =
        "# KiraOS Waydroid container configuration\r\n"
        "[waydroid]\r\n"
        "arch = x86_64\r\n"
        "images_path = /usr/share/waydroid-extra/images\r\n"
        "binder = anbox-binder\r\n"
        "vendor_type = MAINLINE\r\n"
        "; Optional runtime properties\r\n"
        "[properties]\r\n"
        "persist.waydroid.multi_windows = true\r\n"
        "persist.waydroid.cursor_on_subsurface = true\r\n"
        "persist.waydroid.width = 1280\r\n"
        "persist.waydroid.height = 720\r\n"
        "[other]\r\n"
        "ignored_key = ignored_value\r\n";

    kira_waydroid_cfg_t cfg;
    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, ini, strlen(ini)), KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(kira_waydroid_cfg_validate(&cfg), KIRA_WAYDROID_OK);

    ASSERT_TRUE(cfg.has_arch && cfg.has_images_path && cfg.has_binder && cfg.has_vendor_type);
    ASSERT_STREQ(cfg.arch, "x86_64");
    ASSERT_STREQ(cfg.images_path, "/usr/share/waydroid-extra/images");
    ASSERT_STREQ(cfg.binder, "anbox-binder");
    ASSERT_STREQ(cfg.vendor_type, "MAINLINE");

    ASSERT_EQ_INT(cfg.prop_count, 4);
    ASSERT_STREQ(kira_waydroid_cfg_get_prop(&cfg, KIRA_WAYDROID_PROP_MULTI_WINDOWS), "true");
    ASSERT_STREQ(kira_waydroid_cfg_get_prop(&cfg, KIRA_WAYDROID_PROP_WIDTH), "1280");
    ASSERT_STREQ(kira_waydroid_cfg_get_prop(&cfg, KIRA_WAYDROID_PROP_HEIGHT), "720");
    ASSERT_TRUE(kira_waydroid_cfg_get_prop(&cfg, "nonexistent.prop") == NULL);
    return 1;
}

static int test_cfg_parse_quotes_and_errors(void) {
    const char *quoted_ini =
        "[waydroid]\n"
        "arch = \"arm64\"\n"
        "images_path = '/var/lib/waydroid/images'\n"
        "binder = binder\n"
        "vendor_type = HALIUM_11\n";

    const char *missing_field_ini =
        "[waydroid]\n"
        "arch = x86_64\n"
        "images_path = /var/lib/waydroid/images\n";

    const char *malformed_ini =
        "[waydroid\n"
        "arch = x86_64\n";

    const char *traversal_ini =
        "[waydroid]\n"
        "arch = x86_64\n"
        "images_path = /var/lib/../etc/passwd\n"
        "binder = binder\n"
        "vendor_type = MAINLINE\n";

    const char nul_ini[] = "[waydroid]\narch = x86_64\0;id\n";

    kira_waydroid_cfg_t cfg;
    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, quoted_ini, strlen(quoted_ini)), KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(kira_waydroid_cfg_validate(&cfg), KIRA_WAYDROID_OK);
    ASSERT_STREQ(cfg.arch, "arm64");
    ASSERT_STREQ(cfg.images_path, "/var/lib/waydroid/images");
    ASSERT_STREQ(cfg.vendor_type, "HALIUM_11");

    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, missing_field_ini, strlen(missing_field_ini)),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(kira_waydroid_cfg_validate(&cfg), KIRA_WAYDROID_ERR_MISSING_FIELD);

    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, malformed_ini, strlen(malformed_ini)),
                  KIRA_WAYDROID_ERR_PARSE);

    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, traversal_ini, strlen(traversal_ini)),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(kira_waydroid_cfg_validate(&cfg), KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Reject embedded NUL byte in INI buffer */
    ASSERT_EQ_INT(kira_waydroid_cfg_parse(&cfg, nul_ini, sizeof(nul_ini) - 1U),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    return 1;
}

static int test_session_state_machine(void) {
    kira_waydroid_ctrl_t ctrl;
    kira_waydroid_state_t parsed;

    kira_waydroid_ctrl_init(&ctrl);
    ASSERT_EQ_INT(ctrl.state, KIRA_WAYDROID_STATE_STOPPED);
    ASSERT_STREQ(kira_waydroid_state_str(ctrl.state), "STOPPED");

    /* Illegal direct jumps from STOPPED */
    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_RUNNING),
                  KIRA_WAYDROID_ERR_INVALID_STATE);
    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_FROZEN),
                  KIRA_WAYDROID_ERR_INVALID_STATE);

    /* Valid lifecycle: STOPPED -> STARTING -> RUNNING -> FROZEN -> RUNNING -> STOPPED */
    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_STARTING),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(kira_waydroid_state_str(ctrl.state), "STARTING");

    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_RUNNING),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(kira_waydroid_state_str(ctrl.state), "RUNNING");

    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_FROZEN),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(kira_waydroid_state_str(ctrl.state), "FROZEN");

    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_RUNNING),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(kira_waydroid_ctrl_set_state(&ctrl, KIRA_WAYDROID_STATE_STOPPED),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(ctrl.transition_count, 5);

    /* State string parsing */
    ASSERT_EQ_INT(kira_waydroid_state_parse("running", &parsed), KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(parsed, KIRA_WAYDROID_STATE_RUNNING);
    ASSERT_EQ_INT(kira_waydroid_state_parse("FROZEN", &parsed), KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(parsed, KIRA_WAYDROID_STATE_FROZEN);
    ASSERT_EQ_INT(kira_waydroid_state_parse("CRASHED", &parsed), KIRA_WAYDROID_ERR_PARSE);
    return 1;
}

static int test_package_validation_and_app_launch(void) {
    char cmd[KIRA_WAYDROID_CMD_MAX];

    ASSERT_TRUE(kira_waydroid_validate_package("com.android.settings"));
    ASSERT_TRUE(kira_waydroid_validate_package("org.mozilla.firefox_beta"));
    ASSERT_TRUE(kira_waydroid_validate_package("io.kiraos.app1"));

    /* Reject malformed, non-ASCII, and shell-injection payloads */
    ASSERT_TRUE(!kira_waydroid_validate_package(""));
    ASSERT_TRUE(!kira_waydroid_validate_package("nodot"));
    ASSERT_TRUE(!kira_waydroid_validate_package(".leading.dot"));
    ASSERT_TRUE(!kira_waydroid_validate_package("trailing.dot."));
    ASSERT_TRUE(!kira_waydroid_validate_package("com..double"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.1digit.start"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.dash-name"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.app\xC3\xA9"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.app;rm -rf /"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.app$(whoami)"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.app|id"));
    ASSERT_TRUE(!kira_waydroid_validate_package("com.app && echo pwn"));

    ASSERT_EQ_INT(kira_waydroid_format_app_launch("com.android.settings", cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid app launch com.android.settings");

    ASSERT_EQ_INT(kira_waydroid_format_app_launch("com.evil;id", cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Buffer too small */
    ASSERT_EQ_INT(kira_waydroid_format_app_launch("com.android.settings", cmd, 10U),
                  KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL);

    /* Safe APK install command formatting */
    ASSERT_EQ_INT(kira_waydroid_format_app_install("/var/lib/waydroid/apps/demo.apk",
                                                   cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid app install /var/lib/waydroid/apps/demo.apk");
    ASSERT_EQ_INT(kira_waydroid_format_app_install("/var/lib/waydroid/../evil.apk",
                                                   cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    ASSERT_EQ_INT(kira_waydroid_format_app_install("/var/lib/waydroid/not_an_apk.zip",
                                                   cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    ASSERT_EQ_INT(kira_waydroid_format_app_install("/var/lib/waydroid/a;id.apk",
                                                   cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    return 1;
}

static int test_multi_window_and_property_commands(void) {
    char cmd[KIRA_WAYDROID_CMD_MAX];
    char w_cmd[KIRA_WAYDROID_CMD_MAX];
    char h_cmd[KIRA_WAYDROID_CMD_MAX];

    ASSERT_EQ_INT(kira_waydroid_format_multi_window(true, cmd, sizeof(cmd)), KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid prop set persist.waydroid.multi_windows true");

    ASSERT_EQ_INT(kira_waydroid_format_multi_window(false, cmd, sizeof(cmd)), KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid prop set persist.waydroid.multi_windows false");

    ASSERT_EQ_INT(kira_waydroid_format_prop_get(KIRA_WAYDROID_PROP_MULTI_WINDOWS, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid prop get persist.waydroid.multi_windows");

    ASSERT_EQ_INT(kira_waydroid_format_window_size(1920U, 1080U,
                                                   w_cmd, sizeof(w_cmd),
                                                   h_cmd, sizeof(h_cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(w_cmd, "waydroid prop set persist.waydroid.width 1920");
    ASSERT_STREQ(h_cmd, "waydroid prop set persist.waydroid.height 1080");

    /* Reject out-of-range dimensions and unsafe prop inputs */
    ASSERT_EQ_INT(kira_waydroid_format_window_size(100U, 1080U,
                                                   w_cmd, sizeof(w_cmd),
                                                   h_cmd, sizeof(h_cmd)),
                  KIRA_WAYDROID_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_waydroid_format_prop_set("persist.waydroid.test;id", "true",
                                                cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    ASSERT_EQ_INT(kira_waydroid_format_prop_set("persist.waydroid.test", "true && reboot",
                                                cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    return 1;
}

static int test_intent_bridge_formatting(void) {
    kira_waydroid_intent_t intent;
    char cmd[KIRA_WAYDROID_CMD_MAX];

    /* Simple URI intent -> waydroid app intent <uri> */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.uri, "https://kiraos.dev/docs/v1.6.0");
    ASSERT_EQ_INT(kira_waydroid_format_intent_cmd(&intent, cmd, sizeof(cmd)), KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid app intent https://kiraos.dev/docs/v1.6.0");

    /* Full explicit Android intent with action, URI, MIME, and target package */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.action, "android.intent.action.VIEW");
    strcpy(intent.uri, "content://org.kiraos.files/doc/42");
    strcpy(intent.mime_type, "application/pdf");
    strcpy(intent.package_name, "com.kiraos.viewer");
    ASSERT_EQ_INT(kira_waydroid_format_intent_cmd(&intent, cmd, sizeof(cmd)), KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd,
                 "waydroid shell am start -a android.intent.action.VIEW "
                 "-d content://org.kiraos.files/doc/42 -t application/pdf "
                 "-p com.kiraos.viewer");

    /* Reject shell injection in URI */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.uri, "https://example.com/$(reboot)");
    ASSERT_EQ_INT(kira_waydroid_format_intent_cmd(&intent, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Reject shell injection in action */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.action, "android.intent.action.VIEW;id");
    ASSERT_EQ_INT(kira_waydroid_format_intent_cmd(&intent, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Reject malformed MIME starting with '-' */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.action, "android.intent.action.VIEW");
    strcpy(intent.mime_type, "-text/plain");
    ASSERT_EQ_INT(kira_waydroid_format_intent_cmd(&intent, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    return 1;
}

static int test_controller_end_to_end_and_status_sync(void) {
    const char *ini =
        "[waydroid]\n"
        "arch = x86_64\n"
        "images_path = /var/lib/waydroid/images\n"
        "binder = binder\n"
        "vendor_type = MAINLINE\n"
        "[properties]\n"
        "persist.waydroid.multi_windows = false\n"
        "persist.waydroid.width = 1440\n"
        "persist.waydroid.height = 900\n";

    const char *status_running =
        "Session:\tRUNNING\n"
        "Container:\tRUNNING\n"
        "Vendor type:\tMAINLINE\n"
        "IP address:\t192.168.240.112\n";

    const char *status_frozen =
        "Session:\tRUNNING\n"
        "Container:\tFROZEN\n";

    kira_waydroid_ctrl_t ctrl;
    kira_waydroid_intent_t intent;
    char cmd[KIRA_WAYDROID_CMD_MAX];

    kira_waydroid_ctrl_init(&ctrl);
    ASSERT_EQ_INT(kira_waydroid_ctrl_load_cfg(&ctrl, ini, strlen(ini)), KIRA_WAYDROID_OK);
    ASSERT_TRUE(!ctrl.multi_windows);
    ASSERT_EQ_INT(ctrl.window_width, 1440);
    ASSERT_EQ_INT(ctrl.window_height, 900);

    /* Launch fails while STOPPED */
    ASSERT_EQ_INT(kira_waydroid_ctrl_launch_app(&ctrl, "com.android.calculator2",
                                                cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_INVALID_STATE);

    /* Sync status -> RUNNING */
    ASSERT_EQ_INT(kira_waydroid_ctrl_sync_status(&ctrl, status_running, strlen(status_running)),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(ctrl.state, KIRA_WAYDROID_STATE_RUNNING);
    ASSERT_STREQ(ctrl.ip_address, "192.168.240.112");

    /* Enable multi-window via controller */
    ASSERT_EQ_INT(kira_waydroid_ctrl_set_multi_window(&ctrl, true, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_TRUE(ctrl.multi_windows);
    ASSERT_STREQ(cmd, "waydroid prop set persist.waydroid.multi_windows true");

    /* Launch app while RUNNING */
    ASSERT_EQ_INT(kira_waydroid_ctrl_launch_app(&ctrl, "com.android.calculator2",
                                                cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid app launch com.android.calculator2");
    ASSERT_EQ_INT(ctrl.launch_count, 1);

    /* Send intent while RUNNING */
    memset(&intent, 0, sizeof(intent));
    strcpy(intent.uri, "https://kiraos.dev/apps");
    ASSERT_EQ_INT(kira_waydroid_ctrl_send_intent(&ctrl, &intent, cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid app intent https://kiraos.dev/apps");
    ASSERT_EQ_INT(ctrl.intent_count, 1);

    /* Container freezes -> launch blocked */
    ASSERT_EQ_INT(kira_waydroid_ctrl_sync_status(&ctrl, status_frozen, strlen(status_frozen)),
                  KIRA_WAYDROID_OK);
    ASSERT_EQ_INT(ctrl.state, KIRA_WAYDROID_STATE_FROZEN);
    ASSERT_EQ_INT(kira_waydroid_ctrl_launch_app(&ctrl, "com.android.calculator2",
                                                cmd, sizeof(cmd)),
                  KIRA_WAYDROID_ERR_INVALID_STATE);

    /* Lifecycle command formatting */
    ASSERT_EQ_INT(kira_waydroid_format_session_cmd(KIRA_WAYDROID_CMD_CONTAINER_UNFREEZE,
                                                   cmd, sizeof(cmd)),
                  KIRA_WAYDROID_OK);
    ASSERT_STREQ(cmd, "waydroid container unfreeze");
    return 1;
}

static int test_apk_preflight_valid_archive(void) {
    const char *apk_path = "./build/test_valid_waydroid.apk";
    const uint8_t manifest_data[] = { 0x03U, 0x00U, 0x08U, 0x00U, 'A', 'X', 'M', 'L' };
    const uint8_t dex_data[]      = { 'd', 'e', 'x', '\n', '0', '3', '5', '\0' };
    const uint8_t lib_data[]      = { 0x7FU, 'E', 'L', 'F' };
    const test_zip_entry_t entries[] = {
        { (const uint8_t *)"AndroidManifest.xml", 19U, manifest_data, sizeof(manifest_data) },
        { (const uint8_t *)"classes.dex",         11U, dex_data,      sizeof(dex_data) },
        { (const uint8_t *)"classes2.dex",        12U, dex_data,      sizeof(dex_data) },
        { (const uint8_t *)"lib/x86_64/libkira.so", 21U, lib_data,    sizeof(lib_data) }
    };
    kira_waydroid_apk_check_t chk;
    kira_waydroid_err_t err;

    ASSERT_TRUE(write_minimal_zip(apk_path, entries, 4U));
    err = kira_waydroid_validate_apk_file(apk_path, &chk);
    (void)unlink(apk_path);

    ASSERT_EQ_INT(err, KIRA_WAYDROID_OK);
    ASSERT_TRUE(chk.file_size > 0U);
    ASSERT_TRUE(chk.has_manifest);
    ASSERT_TRUE(!chk.has_zip_slip);
    ASSERT_EQ_INT(chk.entry_count, 4);
    ASSERT_EQ_INT(chk.dex_count, 2);
    ASSERT_EQ_INT(chk.native_lib_count, 1);
    return 1;
}

static int test_apk_preflight_zip_slip_and_security(void) {
    const char *slip_path      = "./build/test_zipslip_waydroid.apk";
    const char *abs_path       = "./build/test_absslip_waydroid.apk";
    const char *nul_path       = "./build/test_nulslip_waydroid.apk";
    const char *nomanifest_path = "./build/test_nomanifest_waydroid.apk";
    const char *garbage_path   = "./build/test_garbage_waydroid.apk";
    const char *valid_path     = "./build/test_symlink_target_waydroid.apk";
    const char *symlink_path   = "./build/test_symlink_waydroid.apk";
    const uint8_t dummy[]      = { 'A', 'B', 'C', 'D' };
    const uint8_t nul_entry_name[] = { 'r', 'e', 's', '/', 'a', '\0', 'b', '.', 'p', 'n', 'g' };
    kira_waydroid_apk_check_t chk;
    kira_waydroid_err_t err;

    /* 1. Zip-slip traversal: ../../etc/passwd */
    {
        const test_zip_entry_t entries[] = {
            { (const uint8_t *)"AndroidManifest.xml", 19U, dummy, sizeof(dummy) },
            { (const uint8_t *)"../../etc/passwd",    16U, dummy, sizeof(dummy) }
        };
        ASSERT_TRUE(write_minimal_zip(slip_path, entries, 2U));
        err = kira_waydroid_validate_apk_file(slip_path, &chk);
        (void)unlink(slip_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_ZIP_SLIP);
        ASSERT_TRUE(chk.has_zip_slip);
        ASSERT_STREQ(chk.offending_entry, "../../etc/passwd");
    }

    /* 2. Zip-slip leading slash: /etc/shadow */
    {
        const test_zip_entry_t entries[] = {
            { (const uint8_t *)"AndroidManifest.xml", 19U, dummy, sizeof(dummy) },
            { (const uint8_t *)"/etc/shadow",         11U, dummy, sizeof(dummy) }
        };
        ASSERT_TRUE(write_minimal_zip(abs_path, entries, 2U));
        err = kira_waydroid_validate_apk_file(abs_path, &chk);
        (void)unlink(abs_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_ZIP_SLIP);
        ASSERT_TRUE(chk.has_zip_slip);
        ASSERT_STREQ(chk.offending_entry, "/etc/shadow");
    }

    /* 3. Embedded NUL byte in Central Directory entry name */
    {
        const test_zip_entry_t entries[] = {
            { (const uint8_t *)"AndroidManifest.xml", 19U, dummy, sizeof(dummy) },
            { nul_entry_name, sizeof(nul_entry_name), dummy, sizeof(dummy) }
        };
        ASSERT_TRUE(write_minimal_zip(nul_path, entries, 2U));
        err = kira_waydroid_validate_apk_file(nul_path, &chk);
        (void)unlink(nul_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_ZIP_SLIP);
        ASSERT_TRUE(chk.has_zip_slip);
    }

    /* 4. Valid ZIP but missing AndroidManifest.xml */
    {
        const test_zip_entry_t entries[] = {
            { (const uint8_t *)"classes.dex", 11U, dummy, sizeof(dummy) }
        };
        ASSERT_TRUE(write_minimal_zip(nomanifest_path, entries, 1U));
        err = kira_waydroid_validate_apk_file(nomanifest_path, &chk);
        (void)unlink(nomanifest_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_BAD_APK);
        ASSERT_TRUE(!chk.has_manifest);
    }

    /* 5. Non-ZIP garbage file */
    {
        FILE *fp = fopen(garbage_path, "wb");
        ASSERT_TRUE(fp != NULL);
        ASSERT_EQ_INT(fwrite("NOT_A_ZIP_FILE_CONTENT_1234567890", 1U, 33U, fp), 33);
        ASSERT_EQ_INT(fclose(fp), 0);
        err = kira_waydroid_validate_apk_file(garbage_path, &chk);
        (void)unlink(garbage_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_BAD_APK);
    }

    /* 6. Symlink rejection via O_NOFOLLOW */
    {
        const test_zip_entry_t entries[] = {
            { (const uint8_t *)"AndroidManifest.xml", 19U, dummy, sizeof(dummy) },
            { (const uint8_t *)"classes.dex",         11U, dummy, sizeof(dummy) }
        };
        ASSERT_TRUE(write_minimal_zip(valid_path, entries, 2U));
        (void)unlink(symlink_path);
        ASSERT_EQ_INT(symlink("test_symlink_target_waydroid.apk", symlink_path), 0);
        err = kira_waydroid_validate_apk_file(symlink_path, &chk);
        (void)unlink(symlink_path);
        (void)unlink(valid_path);
        ASSERT_EQ_INT(err, KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    }

    /* 7. Missing file */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_file("./build/does_not_exist_waydroid.apk", &chk),
                  KIRA_WAYDROID_ERR_NOT_FOUND);

    return 1;
}

static int test_isolation_binderfs_and_wayland_socket(void) {
    const char *sock_path    = "./build/test_waydroid_iso_wl.sock";
    const char *symlink_path = "./build/test_waydroid_iso_wl_link.sock";
    const char *reg_path     = "./build/test_waydroid_iso_wl_reg.sock";
    kira_waydroid_isolation_t iso;
    struct sockaddr_un addr;
    int srv_fd = -1;
    uint32_t my_uid = (uint32_t)getuid();

    /* NULL argument rejected */
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(NULL), KIRA_WAYDROID_ERR_INVALID_ARG);

    /* Valid baseline without Wayland socket path */
    memset(&iso, 0, sizeof(iso));
    iso.binderfs_max_nodes = 1U;
    iso.session_uid = my_uid;
    iso.split_privilege = true;
    iso.allow_privileged_lxc_in_session = false;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_OK);

    iso.binderfs_max_nodes = 8U;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_OK);

    /* Reject binderfs_max_nodes == 0 and > 8 */
    iso.binderfs_max_nodes = 0U;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_INVALID_ARG);
    iso.binderfs_max_nodes = 9U;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_INVALID_ARG);
    iso.binderfs_max_nodes = 255U;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_INVALID_ARG);

    /* Reject privilege mixing when split_privilege == true */
    iso.binderfs_max_nodes = 4U;
    iso.split_privilege = true;
    iso.allow_privileged_lxc_in_session = true;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Non-split mode allows allow_privileged_lxc_in_session == true */
    iso.split_privilege = false;
    iso.allow_privileged_lxc_in_session = true;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_OK);

    /* Reset to strict split-privilege mode for socket tests */
    iso.split_privilege = true;
    iso.allow_privileged_lxc_in_session = false;

    /* Reject path traversal and control characters in wl_socket_path */
    strcpy(iso.wl_socket_path, "/run/user/1000/../wayland-0");
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    strcpy(iso.wl_socket_path, "../build/test_waydroid_iso_wl.sock");
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    strcpy(iso.wl_socket_path, "./build/test_wl\nsock");
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    strcpy(iso.wl_socket_path, "./build/test_wl\x07sock");
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Create a real AF_UNIX socket inside ./build/ owned by getuid() */
    (void)unlink(sock_path);
    (void)unlink(symlink_path);
    (void)unlink(reg_path);

    srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_TRUE(srv_fd >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    ASSERT_TRUE(strlen(sock_path) < sizeof(addr.sun_path));
    strcpy(addr.sun_path, sock_path);
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(srv_fd);
        (void)unlink(sock_path);
        ASSERT_TRUE(0);
    }

    /* Accept real AF_UNIX socket owned by session_uid == getuid() */
    strcpy(iso.wl_socket_path, sock_path);
    iso.session_uid = my_uid;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_OK);

    /* Reject UID mismatch on real AF_UNIX socket */
    iso.session_uid = my_uid + 1U;
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);
    iso.session_uid = my_uid;

    /* Reject symlinked Wayland socket */
    ASSERT_EQ_INT(symlink("test_waydroid_iso_wl.sock", symlink_path), 0);
    strcpy(iso.wl_socket_path, symlink_path);
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Reject regular file instead of socket */
    {
        FILE *fp = fopen(reg_path, "wb");
        ASSERT_TRUE(fp != NULL);
        ASSERT_EQ_INT(fclose(fp), 0);
    }
    strcpy(iso.wl_socket_path, reg_path);
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_UNSAFE_INPUT);

    /* Reject missing socket path */
    strcpy(iso.wl_socket_path, "./build/does_not_exist_wl_iso.sock");
    ASSERT_EQ_INT(kira_waydroid_validate_isolation(&iso), KIRA_WAYDROID_ERR_NOT_FOUND);

    /* Cleanup */
    close(srv_fd);
    (void)unlink(sock_path);
    (void)unlink(symlink_path);
    (void)unlink(reg_path);
    return 1;
}

static int test_valid_pkg_name_strict(void) {
    char max_pkg[129];
    char over_pkg[130];

    /* Valid Android package names matching [a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+ */
    ASSERT_TRUE(kira_waydroid_valid_pkg_name("com.android.settings"));
    ASSERT_TRUE(kira_waydroid_valid_pkg_name("org.mozilla.firefox_beta"));
    ASSERT_TRUE(kira_waydroid_valid_pkg_name("a.b"));
    ASSERT_TRUE(kira_waydroid_valid_pkg_name("com.123.app_2"));
    ASSERT_TRUE(kira_waydroid_valid_pkg_name("io._internal.v1"));

    /* Exact 128-char boundary accepted; 129-char rejected */
    memset(max_pkg, 'a', 128U);
    memcpy(max_pkg, "com.", 4U);
    max_pkg[128] = '\0';
    ASSERT_TRUE(kira_waydroid_valid_pkg_name(max_pkg));

    memset(over_pkg, 'a', 129U);
    memcpy(over_pkg, "com.", 4U);
    over_pkg[129] = '\0';
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name(over_pkg));

    /* Reject NULL, empty, single-segment, dots, spaces, shell metachars, non-ASCII */
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name(NULL));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name(""));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("nodot"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("1com.app"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("_com.app"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name(".com.app"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app."));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com..app"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app name"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app;rm -rf /"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app$(whoami)"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app|id"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app&id"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app`id`"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app\nid"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app-dash"));
    ASSERT_TRUE(!kira_waydroid_valid_pkg_name("com.app\xC3\xA9"));
    return 1;
}

static int test_valid_apk_path_strict(void) {
    char long_path[KIRA_WAYDROID_PATH_MAX + 8U];

    /* Valid .apk paths */
    ASSERT_TRUE(kira_waydroid_valid_apk_path("demo.apk"));
    ASSERT_TRUE(kira_waydroid_valid_apk_path("./build/demo.apk"));
    ASSERT_TRUE(kira_waydroid_valid_apk_path("/var/lib/waydroid/apps/demo.apk"));
    ASSERT_TRUE(kira_waydroid_valid_apk_path("/var/lib/waydroid/apps/DEMO_v2.APK"));

    /* Reject NULL, empty, missing stem, traversal, control chars, metachars, wrong ext */
    ASSERT_TRUE(!kira_waydroid_valid_apk_path(NULL));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path(""));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path(".apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("../evil.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/../evil.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("foo/bar..baz.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo.zip"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo.apk.tar"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo.ap"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo\n.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo\x07.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/demo\x7f.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/a;id.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("/var/lib/waydroid/my app.apk"));
    ASSERT_TRUE(!kira_waydroid_valid_apk_path("-evil.apk"));

    /* Oversized path (>= KIRA_WAYDROID_PATH_MAX) rejected */
    memset(long_path, 'a', sizeof(long_path) - 5U);
    long_path[0] = '/';
    memcpy(long_path + sizeof(long_path) - 5U, ".apk", 5U);
    ASSERT_TRUE(!kira_waydroid_valid_apk_path(long_path));
    return 1;
}

static int test_apk_bridge_valid_configs(void) {
    /* Native x86_64 and x86 ABIs allowed without NDK translation */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/anbox-binder",
                                                    "x86_64", 0, "/data/app"), 0);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/binder",
                                                    "x86", 0, "/data/app/com.kiraos.demo"), 0);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder",
                                                    "x86_64", 1, "/var/lib/waydroid/data/app"), 0);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder0",
                                                    "x86", 1, "/data/app"), 0);

    /* ARM ABIs allowed ONLY when has_ndk_translation == 1 */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/vndbinder",
                                                    "arm64-v8a", 1, "/data/app"), 0);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder",
                                                    "armeabi-v7a", 1, "/data/app/stage"), 0);
    return 1;
}

static int test_apk_bridge_rejections_and_hardening(void) {
    char long_path[KIRA_WAYDROID_PATH_MAX + 8U];

    /* NULL arguments rejected */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge(NULL, "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", NULL, 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0, NULL), -1);

    /* Invalid binder_node prefixes, directory-only paths, traversal, and injection */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/hwbinder", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/tmp/binder", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder/", "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/../kmem",
                                                    "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder/../mem",
                                                    "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binderfs/foo..bar",
                                                    "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder;id",
                                                    "x86_64", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder\n",
                                                    "x86_64", 0, "/data/app"), -1);

    /* ARM ABIs rejected without exact has_ndk_translation == 1 */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "arm64-v8a", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "armeabi-v7a", 0, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "arm64-v8a", 2, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "armeabi-v7a", -1, "/data/app"), -1);

    /* Unknown / unsupported ABIs rejected */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "", 1, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "mips64", 1, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "riscv64", 1, "/data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "X86_64", 1, "/data/app"), -1);

    /* Unsafe install_dir: /data/local/tmp, traversal, relative, shell metachars, control chars */
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/local/tmp"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/local/tmp/stage"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/var/lib/waydroid/data/local/tmp"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/app/../system"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/app/foo..bar"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "data/app"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0, ""), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/app;rm -rf /"), -1);
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0,
                                                    "/data/app\x07"), -1);

    /* Oversized binder_node or install_dir rejected */
    memset(long_path, 'a', sizeof(long_path) - 1U);
    memcpy(long_path, "/dev/binderfs/", 14U);
    long_path[sizeof(long_path) - 1U] = '\0';
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge(long_path, "x86_64", 0, "/data/app"), -1);

    memset(long_path, 'b', sizeof(long_path) - 1U);
    memcpy(long_path, "/data/app/", 10U);
    long_path[sizeof(long_path) - 1U] = '\0';
    ASSERT_EQ_INT(kira_waydroid_validate_apk_bridge("/dev/binder", "x86_64", 0, long_path), -1);

    return 1;
}

static int test_w28_zero_idle_teardown_plan(void) {
    kira_wd_idle_teardown_plan_t plan;

    /* NULL out rejected with -EINVAL */
    ASSERT_EQ_INT(kira_wd_plan_zero_idle_teardown(90U, false, NULL), -EINVAL);

    /* Active window defers teardown even when idle_sec >= 90 */
    memset(&plan, 0, sizeof(plan));
    ASSERT_EQ_INT(kira_wd_plan_zero_idle_teardown(180U, true, &plan), 0);
    ASSERT_EQ_INT(plan.grace_sec, 90);
    ASSERT_TRUE(!plan.should_teardown);
    ASSERT_TRUE(plan.use_cgroup_kill);
    ASSERT_TRUE(plan.wait_populated_zero);
    ASSERT_TRUE(plan.forbid_mnt_detach);
    ASSERT_EQ_INT(plan.est_reclaim_mib, 0);

    /* Below 90s grace period defers teardown */
    memset(&plan, 0, sizeof(plan));
    ASSERT_EQ_INT(kira_wd_plan_zero_idle_teardown(89U, false, &plan), 0);
    ASSERT_EQ_INT(plan.grace_sec, 90);
    ASSERT_TRUE(!plan.should_teardown);
    ASSERT_TRUE(plan.forbid_mnt_detach);
    ASSERT_EQ_INT(plan.est_reclaim_mib, 0);

    /* >=90s idle with no active windows triggers 0 MiB teardown without MNT_DETACH */
    memset(&plan, 0, sizeof(plan));
    ASSERT_EQ_INT(kira_wd_plan_zero_idle_teardown(90U, false, &plan), 0);
    ASSERT_EQ_INT(plan.grace_sec, 90);
    ASSERT_TRUE(plan.should_teardown);
    ASSERT_TRUE(plan.use_cgroup_kill);
    ASSERT_TRUE(plan.wait_populated_zero);
    ASSERT_TRUE(plan.forbid_mnt_detach);
    ASSERT_EQ_INT(plan.est_reclaim_mib, 480);

    memset(&plan, 0, sizeof(plan));
    ASSERT_EQ_INT(kira_wd_plan_zero_idle_teardown(600U, false, &plan), 0);
    ASSERT_TRUE(plan.should_teardown);
    ASSERT_TRUE(plan.forbid_mnt_detach);
    ASSERT_EQ_INT(plan.est_reclaim_mib, 480);
    return 1;
}

static int test_w28_binderfs_probe_and_selftest(void) {
    const char *tmp_dir  = "./build/test_w28_binderfs_features";
    const char *rust_bin = "./build/test_w28_binderfs_features/rust_binder";
    kira_wd_binderfs_probe_t probe;

    /* NULL out rejected with -EINVAL */
    ASSERT_EQ_INT(kira_wd_probe_binderfs(NULL, NULL), -EINVAL);
    ASSERT_EQ_INT(kira_wd_probe_binderfs(tmp_dir, NULL), -EINVAL);

    /* NULL features_dir still enforces memfd and suspend_action=none */
    memset(&probe, 0, sizeof(probe));
    ASSERT_EQ_INT(kira_wd_probe_binderfs(NULL, &probe), 0);
    ASSERT_TRUE(probe.memfd_enforced);
    ASSERT_TRUE(probe.suspend_action_none);
    ASSERT_TRUE(!probe.binderfs_present);
    ASSERT_TRUE(!probe.rust_binder_ready);

    /* Missing features_dir reports absent cleanly */
    (void)unlink(rust_bin);
    (void)rmdir(tmp_dir);
    memset(&probe, 0, sizeof(probe));
    ASSERT_EQ_INT(kira_wd_probe_binderfs(tmp_dir, &probe), 0);
    ASSERT_TRUE(probe.memfd_enforced);
    ASSERT_TRUE(probe.suspend_action_none);
    ASSERT_TRUE(!probe.binderfs_present);
    ASSERT_TRUE(!probe.rust_binder_ready);

    /* Existing features_dir without rust_binder */
    ASSERT_EQ_INT(mkdir(tmp_dir, 0755), 0);
    memset(&probe, 0, sizeof(probe));
    ASSERT_EQ_INT(kira_wd_probe_binderfs(tmp_dir, &probe), 0);
    ASSERT_TRUE(probe.memfd_enforced);
    ASSERT_TRUE(probe.suspend_action_none);
    ASSERT_TRUE(probe.binderfs_present);
    ASSERT_TRUE(!probe.rust_binder_ready);

    /* Existing features_dir with rust_binder */
    {
        FILE *fp = fopen(rust_bin, "wb");
        ASSERT_TRUE(fp != NULL);
        ASSERT_EQ_INT(fclose(fp), 0);
    }
    memset(&probe, 0, sizeof(probe));
    ASSERT_EQ_INT(kira_wd_probe_binderfs(tmp_dir, &probe), 0);
    ASSERT_TRUE(probe.memfd_enforced);
    ASSERT_TRUE(probe.suspend_action_none);
    ASSERT_TRUE(probe.binderfs_present);
    ASSERT_TRUE(probe.rust_binder_ready);

    (void)unlink(rust_bin);
    (void)rmdir(tmp_dir);

    /* Built-in Wave 28 selftest passes */
    ASSERT_EQ_INT(kira_wd_w28_selftest(), 0);
    return 1;
}

static int test_w29_validate_binder_name(void) {
    char boundary_name[KIRA_WD_BINDER_NAME_MAX + 2U];

    /* Valid strict [a-zA-Z0-9_-] names */
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder"), 0);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("kira-binder0"), 0);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("anbox_hwbinder"), 0);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("A_z-09"), 0);

    /* Exact 31-char boundary (< 32) accepted; 32-char rejected */
    memset(boundary_name, 'k', KIRA_WD_BINDER_NAME_MAX - 1U);
    boundary_name[KIRA_WD_BINDER_NAME_MAX - 1U] = '\0';
    ASSERT_EQ_INT(kira_wd_validate_binder_name(boundary_name), 0);

    boundary_name[KIRA_WD_BINDER_NAME_MAX - 1U] = 'z';
    boundary_name[KIRA_WD_BINDER_NAME_MAX] = '\0';
    ASSERT_EQ_INT(kira_wd_validate_binder_name(boundary_name), -EINVAL);

    /* Reject NULL, empty, traversal, slash, dot, shell metachars, whitespace, non-ASCII */
    ASSERT_EQ_INT(kira_wd_validate_binder_name(NULL), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name(""), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name(".."), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("../binder"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder/sub"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("/binder"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("foo..bar"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder.0"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder;id"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder name"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("binder\n"), -EINVAL);
    ASSERT_EQ_INT(kira_wd_validate_binder_name("bind\xC3\xA9r"), -EINVAL);
    return 1;
}

static int test_w29_binder_ctl_add_and_selftest(void) {
    const char *reg_path     = "./build/test_w29_binder_ctl_reg";
    const char *symlink_path = "./build/test_w29_binder_ctl_link";
    uint32_t major = 0U;
    uint32_t minor = 0U;

    /* ABI layout verification */
    ASSERT_EQ_INT(sizeof(kira_wd_binderfs_dev_t), 264);

    /* Invalid arguments and traversal rejections */
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(NULL, "kira-binder0", &major, &minor), -EINVAL);
    ASSERT_EQ_INT(kira_wd_binder_ctl_add("", "kira-binder0", &major, &minor), -EINVAL);
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(reg_path, NULL, &major, &minor), -EINVAL);
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(reg_path, "../evil", &major, &minor), -EINVAL);
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(reg_path, "a/b", &major, &minor), -EINVAL);
    ASSERT_EQ_INT(kira_wd_binder_ctl_add("./build/../etc/passwd", "kira-binder0",
                                         &major, &minor), -EINVAL);

    /* Missing binder-control path -> -ENOENT */
    ASSERT_EQ_INT(kira_wd_binder_ctl_add("./build/does_not_exist_w29_binder_ctl",
                                         "kira-binder0", &major, &minor), -ENOENT);

    /* Create a regular file and a symlink to it */
    (void)unlink(symlink_path);
    (void)unlink(reg_path);
    {
        FILE *fp = fopen(reg_path, "wb");
        ASSERT_TRUE(fp != NULL);
        ASSERT_EQ_INT(fclose(fp), 0);
    }
    ASSERT_EQ_INT(symlink("test_w29_binder_ctl_reg", symlink_path), 0);

    /* Symlink rejected via O_NOFOLLOW -> -ELOOP */
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(symlink_path, "kira-binder0", &major, &minor), -ELOOP);

    /* Non-binder regular file fails ioctl cleanly -> -ENOTTY */
    ASSERT_EQ_INT(kira_wd_binder_ctl_add(reg_path, "kira-binder0", &major, &minor), -ENOTTY);

    (void)unlink(symlink_path);
    (void)unlink(reg_path);

    /* Built-in Wave 29 selftest passes */
    ASSERT_EQ_INT(kira_wd_w29_selftest(), 0);
    return 1;
}

int main(void) {
    printf("KiraOS v%s Waydroid Controller Tests:\n", KIRA_WAYDROID_VERSION);
    RUN_TEST(test_cfg_parse_valid_ini);
    RUN_TEST(test_cfg_parse_quotes_and_errors);
    RUN_TEST(test_session_state_machine);
    RUN_TEST(test_package_validation_and_app_launch);
    RUN_TEST(test_multi_window_and_property_commands);
    RUN_TEST(test_intent_bridge_formatting);
    RUN_TEST(test_controller_end_to_end_and_status_sync);
    RUN_TEST(test_apk_preflight_valid_archive);
    RUN_TEST(test_apk_preflight_zip_slip_and_security);
    RUN_TEST(test_isolation_binderfs_and_wayland_socket);
    RUN_TEST(test_valid_pkg_name_strict);
    RUN_TEST(test_valid_apk_path_strict);
    RUN_TEST(test_apk_bridge_valid_configs);
    RUN_TEST(test_apk_bridge_rejections_and_hardening);
    RUN_TEST(test_w28_zero_idle_teardown_plan);
    RUN_TEST(test_w28_binderfs_probe_and_selftest);
    RUN_TEST(test_w29_validate_binder_name);
    RUN_TEST(test_w29_binder_ctl_add_and_selftest);

    printf("Result: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
