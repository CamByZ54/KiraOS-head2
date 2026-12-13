#define _POSIX_C_SOURCE 200809L

#include "kira_apk.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TEST_APK_PATH     "/tmp/kira_test.apk"
#define TEST_ARM_APK_PATH "/tmp/kira_test_arm.apk"
#define TEST_LFH_APK_PATH "/tmp/kira_test_lfh.apk"
#define TEST_BAD_APK_PATH "/tmp/kira_test_bad.apk"

typedef struct {
    const char *name;
    const char *data;
} synthetic_entry_t;

static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t crc32_calc(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            if (crc & 1u) {
                crc = (crc >> 1) ^ 0xedb88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

static int write_synthetic_zip(const char *path,
                               const synthetic_entry_t *entries,
                               size_t count,
                               bool include_central_dir) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }

    uint32_t *lfh_offsets = (uint32_t *)calloc(count, sizeof(uint32_t));
    uint32_t *crcs        = (uint32_t *)calloc(count, sizeof(uint32_t));
    if (!lfh_offsets || !crcs) {
        free(lfh_offsets);
        free(crcs);
        fclose(fp);
        return -1;
    }

    for (size_t i = 0; i < count; ++i) {
        long off = ftell(fp);
        assert(off >= 0);
        lfh_offsets[i] = (uint32_t)off;

        size_t name_len = strlen(entries[i].name);
        size_t data_len = strlen(entries[i].data);
        crcs[i] = crc32_calc((const uint8_t *)entries[i].data, data_len);

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        write_u32_le(lfh + 0,  0x04034b50u); /* Local File Header signature */
        write_u16_le(lfh + 4,  20u);         /* Version needed */
        write_u16_le(lfh + 6,  0u);          /* Flags */
        write_u16_le(lfh + 8,  0u);          /* Method: stored */
        write_u32_le(lfh + 14, crcs[i]);     /* CRC-32 */
        write_u32_le(lfh + 18, (uint32_t)data_len); /* Compressed size */
        write_u32_le(lfh + 22, (uint32_t)data_len); /* Uncompressed size */
        write_u16_le(lfh + 26, (uint16_t)name_len); /* Name length */
        write_u16_le(lfh + 28, 0u);          /* Extra length */

        assert(fwrite(lfh, 1, sizeof(lfh), fp) == sizeof(lfh));
        assert(fwrite(entries[i].name, 1, name_len, fp) == name_len);
        assert(fwrite(entries[i].data, 1, data_len, fp) == data_len);
    }

    if (include_central_dir) {
        long cd_start = ftell(fp);
        assert(cd_start >= 0);

        for (size_t i = 0; i < count; ++i) {
            size_t name_len = strlen(entries[i].name);
            size_t data_len = strlen(entries[i].data);

            uint8_t cdfh[46];
            memset(cdfh, 0, sizeof(cdfh));
            write_u32_le(cdfh + 0,  0x02014b50u); /* Central Directory signature */
            write_u16_le(cdfh + 4,  20u);         /* Version made by */
            write_u16_le(cdfh + 6,  20u);         /* Version needed */
            write_u16_le(cdfh + 8,  0u);          /* Flags */
            write_u16_le(cdfh + 10, 0u);          /* Method: stored */
            write_u32_le(cdfh + 16, crcs[i]);     /* CRC-32 */
            write_u32_le(cdfh + 20, (uint32_t)data_len);
            write_u32_le(cdfh + 24, (uint32_t)data_len);
            write_u16_le(cdfh + 28, (uint16_t)name_len);
            write_u16_le(cdfh + 30, 0u);          /* Extra len */
            write_u16_le(cdfh + 32, 0u);          /* Comment len */
            write_u32_le(cdfh + 42, lfh_offsets[i]);

            assert(fwrite(cdfh, 1, sizeof(cdfh), fp) == sizeof(cdfh));
            assert(fwrite(entries[i].name, 1, name_len, fp) == name_len);
        }

        long cd_end = ftell(fp);
        assert(cd_end >= cd_start);

        uint8_t eocd[22];
        memset(eocd, 0, sizeof(eocd));
        write_u32_le(eocd + 0,  0x06054b50u); /* EOCD signature */
        write_u16_le(eocd + 8,  (uint16_t)count);
        write_u16_le(eocd + 10, (uint16_t)count);
        write_u32_le(eocd + 12, (uint32_t)(cd_end - cd_start));
        write_u32_le(eocd + 16, (uint32_t)cd_start);
        write_u16_le(eocd + 20, 0u);          /* Comment len */

        assert(fwrite(eocd, 1, sizeof(eocd), fp) == sizeof(eocd));
    }

    free(lfh_offsets);
    free(crcs);
    fclose(fp);
    return 0;
}

static void test_full_synthetic_apk(void) {
    const synthetic_entry_t entries[] = {
        { "AndroidManifest.xml",           "<manifest package=\"org.kiraos.demo\"/>" },
        { "classes.dex",                   "dex\n039\0PRIMARY_DEX_PAYLOAD" },
        { "classes2.dex",                  "dex\n039\0SECONDARY_DEX_PAYLOAD" },
        { "resources.arsc",                "ARSC_TABLE_BYTES" },
        { "META-INF/CERT.RSA",             "PKCS7_CERT_STUB" },
        { "lib/x86_64/libkira_native.so",  "ELF_X86_64_STUB" },
        { "lib/arm64-v8a/libkira_native.so", "ELF_ARM64_STUB" }
    };
    const size_t count = sizeof(entries) / sizeof(entries[0]);

    assert(write_synthetic_zip(TEST_APK_PATH, entries, count, true) == 0);

    kira_apk_info_t info;
    assert(kira_apk_inspect(TEST_APK_PATH, &info) == KIRA_APK_OK);

    assert(info.valid_zip == true);
    assert(info.valid_apk == true);
    assert(info.used_central_dir == true);
    assert(info.has_manifest == true);
    assert(info.has_dex == true);
    assert(info.has_resources == true);
    assert(info.has_signature == true);
    assert(info.has_abi_x86_64 == true);
    assert(info.has_abi_arm64_v8a == true);
    assert(info.has_abi_armeabi_v7a == false);
    assert(info.has_abi_x86 == false);
    assert(info.abi_flags == (KIRA_ABI_X86_64 | KIRA_ABI_ARM64_V8A));
    assert(info.entry_count == (uint32_t)count);
    assert(info.dex_count == 2u);
    assert(info.native_lib_count == 2u);
    assert(info.total_compressed_bytes > 0);
    assert(info.total_compressed_bytes == info.total_uncompressed_bytes);
    assert(info.file_size > info.total_compressed_bytes);
    assert(strcmp(info.apk_path, TEST_APK_PATH) == 0);
    assert(kira_apk_needs_houdini(&info) == false);

    char abi_buf[128];
    assert(kira_apk_abi_summary(&info, abi_buf, sizeof(abi_buf)) == KIRA_APK_OK);
    assert(strcmp(abi_buf, "x86_64, arm64-v8a") == 0);

    assert(remove(TEST_APK_PATH) == 0);
}

static void test_arm_only_and_lfh_fallback(void) {
    const synthetic_entry_t arm_entries[] = {
        { "AndroidManifest.xml",            "MANIFEST" },
        { "classes.dex",                    "DEX" },
        { "lib/arm64-v8a/libengine.so",     "ARM64" }
    };
    assert(write_synthetic_zip(TEST_ARM_APK_PATH, arm_entries, 3, true) == 0);

    kira_apk_info_t arm_info;
    assert(kira_apk_inspect(TEST_ARM_APK_PATH, &arm_info) == KIRA_APK_OK);
    assert(arm_info.valid_apk == true);
    assert(arm_info.has_abi_arm64_v8a == true);
    assert(arm_info.has_abi_x86_64 == false);
    assert(arm_info.entry_count == 3u);
    assert(kira_apk_needs_houdini(&arm_info) == true);
    assert(remove(TEST_ARM_APK_PATH) == 0);

    /* LFH-only ZIP (no EOCD / Central Directory) */
    assert(write_synthetic_zip(TEST_LFH_APK_PATH, arm_entries, 3, false) == 0);
    kira_apk_info_t lfh_info;
    assert(kira_apk_inspect(TEST_LFH_APK_PATH, &lfh_info) == KIRA_APK_OK);
    assert(lfh_info.valid_zip == true);
    assert(lfh_info.valid_apk == true);
    assert(lfh_info.used_central_dir == false);
    assert(lfh_info.entry_count == 3u);
    assert(lfh_info.has_manifest == true);
    assert(lfh_info.has_dex == true);
    assert(lfh_info.has_abi_arm64_v8a == true);
    assert(remove(TEST_LFH_APK_PATH) == 0);
}

static void test_error_handling(void) {
    kira_apk_info_t info;
    assert(kira_apk_inspect(NULL, &info) == KIRA_APK_ERR_ARGS);
    assert(kira_apk_inspect("", &info) == KIRA_APK_ERR_ARGS);
    assert(kira_apk_inspect(TEST_APK_PATH, NULL) == KIRA_APK_ERR_ARGS);
    assert(kira_apk_inspect("/tmp/kira_nonexistent_file_12345.apk", &info) == KIRA_APK_ERR_IO);

    FILE *fp = fopen(TEST_BAD_APK_PATH, "wb");
    assert(fp != NULL);
    const char *junk = "NOT_A_ZIP_ARCHIVE_DATA";
    assert(fwrite(junk, 1, strlen(junk), fp) == strlen(junk));
    fclose(fp);

    assert(kira_apk_inspect(TEST_BAD_APK_PATH, &info) == KIRA_APK_ERR_FORMAT);
    assert(remove(TEST_BAD_APK_PATH) == 0);
}

static void test_security_hardening(void) {
    kira_apk_info_t info;

    /* 1. Control chars in apk_path rejected */
    assert(kira_apk_inspect("./build/evil\n.apk", &info) == KIRA_APK_ERR_ARGS);

    /* 2. Non-regular file (directory) rejected by S_ISREG */
    assert(kira_apk_inspect("./build", &info) == KIRA_APK_ERR_IO);

    /* 3. Symlink rejected by O_NOFOLLOW */
    const synthetic_entry_t good_entries[] = {
        { "AndroidManifest.xml", "MANIFEST" },
        { "classes.dex",         "DEX" }
    };
    const char *real_path = "./build/kira_apk_sec_real.apk";
    const char *link_path = "./build/kira_apk_sec_link.apk";
    assert(write_synthetic_zip(real_path, good_entries, 2, true) == 0);
    (void)unlink(link_path);
    assert(symlink("kira_apk_sec_real.apk", link_path) == 0);
    assert(kira_apk_inspect(link_path, &info) == KIRA_APK_ERR_IO);
    assert(unlink(link_path) == 0);
    assert(remove(real_path) == 0);

    /* 4. Entry names with path traversal ('..'), control chars, leading '/', or '\\' rejected */
    const char *bad_names[] = {
        "../evil.so",
        "lib/../../escape.so",
        "classes\n.dex",
        "lib/x86_64/\x1b.so",
        "/etc/passwd",
        "lib\\x86_64\\evil.so"
    };
    const char *sec_zip = "./build/kira_apk_sec_entry.apk";
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); ++i) {
        synthetic_entry_t bad_entries[2] = {
            { "AndroidManifest.xml", "MANIFEST" },
            { bad_names[i],          "PAYLOAD" }
        };
        /* Reject in Central Directory mode */
        assert(write_synthetic_zip(sec_zip, bad_entries, 2, true) == 0);
        assert(kira_apk_inspect(sec_zip, &info) == KIRA_APK_ERR_FORMAT);
        assert(remove(sec_zip) == 0);

        /* Reject in LFH fallback mode */
        assert(write_synthetic_zip(sec_zip, bad_entries, 2, false) == 0);
        assert(kira_apk_inspect(sec_zip, &info) == KIRA_APK_ERR_FORMAT);
        assert(remove(sec_zip) == 0);
    }

    /* 5. Overflowing / out-of-bounds EOCD Central Directory offset+size rejected */
    const char *eocd_zip = "./build/kira_apk_sec_eocd.apk";
    FILE *fp = fopen(eocd_zip, "wb");
    assert(fp != NULL);
    uint8_t bad_eocd[22];
    memset(bad_eocd, 0, sizeof(bad_eocd));
    write_u32_le(bad_eocd + 0,  0x06054b50u);
    write_u16_le(bad_eocd + 8,  1u);
    write_u16_le(bad_eocd + 10, 1u);
    write_u32_le(bad_eocd + 12, 0x00000040u); /* cd_size */
    write_u32_le(bad_eocd + 16, 0xFFFFFFF0u); /* cd_offset wraps 32-bit addition */
    write_u16_le(bad_eocd + 20, 0u);
    assert(fwrite(bad_eocd, 1, sizeof(bad_eocd), fp) == sizeof(bad_eocd));
    fclose(fp);
    assert(kira_apk_inspect(eocd_zip, &info) == KIRA_APK_ERR_FORMAT);
    assert(remove(eocd_zip) == 0);
}

static void test_package_id_validation(void) {
    /* Valid reverse-DNS Android package IDs */
    assert(kira_apk_validate_package_id("com.example") == KIRA_APK_OK);
    assert(kira_apk_validate_package_id("org.kiraos.demo") == KIRA_APK_OK);
    assert(kira_apk_validate_package_id("com.KiraOS.App_v2.main_1") == KIRA_APK_OK);
    assert(kira_apk_validate_package_id("a.b") == KIRA_APK_OK);

    /* Exact max length (128 chars) accepted; 129 chars rejected */
    char max_pkg[KIRA_APK_PKG_ID_MAX + 2];
    memset(max_pkg, 'a', KIRA_APK_PKG_ID_MAX);
    max_pkg[3] = '.';
    max_pkg[KIRA_APK_PKG_ID_MAX] = '\0';
    assert(strlen(max_pkg) == KIRA_APK_PKG_ID_MAX);
    assert(kira_apk_validate_package_id(max_pkg) == KIRA_APK_OK);

    max_pkg[KIRA_APK_PKG_ID_MAX] = 'b';
    max_pkg[KIRA_APK_PKG_ID_MAX + 1] = '\0';
    assert(strlen(max_pkg) == KIRA_APK_PKG_ID_MAX + 1);
    assert(kira_apk_validate_package_id(max_pkg) == KIRA_APK_ERR_ARGS);

    /* Invalid package IDs rejected */
    assert(kira_apk_validate_package_id(NULL) == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("single") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id(".com.example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.example.") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com..example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("1com.example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.2example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("_com.example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com._example") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.my-app") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.app;rm -rf /") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.app\n") == KIRA_APK_ERR_ARGS);
    assert(kira_apk_validate_package_id("com.app/evil") == KIRA_APK_ERR_ARGS);
}

static void test_zip_entry_safety(void) {
    /* Safe relative APK entry paths */
    assert(kira_apk_is_safe_zip_entry("AndroidManifest.xml") == 1);
    assert(kira_apk_is_safe_zip_entry("classes.dex") == 1);
    assert(kira_apk_is_safe_zip_entry("lib/arm64-v8a/libgame.so") == 1);
    assert(kira_apk_is_safe_zip_entry("res/drawable-xhdpi/ic_launcher.png") == 1);
    assert(kira_apk_is_safe_zip_entry("META-INF/CERT.RSA") == 1);

    /* Unsafe Zip-Slip & malformed entry names rejected */
    assert(kira_apk_is_safe_zip_entry(NULL) == 0);
    assert(kira_apk_is_safe_zip_entry("") == 0);
    assert(kira_apk_is_safe_zip_entry("/") == 0);
    assert(kira_apk_is_safe_zip_entry("/etc/passwd") == 0);
    assert(kira_apk_is_safe_zip_entry("..") == 0);
    assert(kira_apk_is_safe_zip_entry("../evil.so") == 0);
    assert(kira_apk_is_safe_zip_entry("lib/../../escape.so") == 0);
    assert(kira_apk_is_safe_zip_entry("res/foo/..") == 0);
    assert(kira_apk_is_safe_zip_entry("lib\\x86_64\\evil.so") == 0);
    assert(kira_apk_is_safe_zip_entry("\\Windows\\System32\\evil.dll") == 0);
    assert(kira_apk_is_safe_zip_entry("classes\n.dex") == 0);
    assert(kira_apk_is_safe_zip_entry("classes\r.dex") == 0);
    assert(kira_apk_is_safe_zip_entry("lib/x86_64/\x1b.so") == 0);
    assert(kira_apk_is_safe_zip_entry("lib/x86_64/\x7f.so") == 0);
}

static void test_waydroid_commands(void) {
    char cmd[256];

    assert(kira_waydroid_install_cmd(TEST_APK_PATH, cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid app install '/tmp/kira_test.apk'") == 0);

    /* Single-quote escaping safety */
    assert(kira_waydroid_install_cmd("/tmp/my'app.apk", cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid app install '/tmp/my'\\''app.apk'") == 0);

    /* Control char rejected */
    assert(kira_waydroid_install_cmd("/tmp/bad\n.apk", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);

    /* Buffer overflow check */
    assert(kira_waydroid_install_cmd(TEST_APK_PATH, cmd, 10) == KIRA_APK_ERR_OVERFLOW);

    /* Launch command */
    assert(kira_waydroid_launch_cmd("org.kiraos.demo", cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid app launch org.kiraos.demo") == 0);
    assert(kira_waydroid_launch_cmd("org.kira;rm -rf /", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
    assert(kira_waydroid_launch_cmd("nodotpackage", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
    assert(kira_waydroid_launch_cmd("org._bad.demo", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);

    /* Session command */
    assert(kira_waydroid_session_cmd("start", cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid session start") == 0);
    assert(kira_waydroid_session_cmd("stop", cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid session stop") == 0);
    assert(kira_waydroid_session_cmd("status", cmd, sizeof(cmd)) == KIRA_APK_OK);
    assert(strcmp(cmd, "waydroid session status") == 0);
    assert(kira_waydroid_session_cmd("destroy", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
}

int main(void) {
    test_full_synthetic_apk();
    test_arm_only_and_lfh_fallback();
    test_error_handling();
    test_security_hardening();
    test_package_id_validation();
    test_zip_entry_safety();
    test_waydroid_commands();

    printf("[PASS] test_apk: all APK inspector & Waydroid bridge assertions passed.\n");
    return 0;
}
