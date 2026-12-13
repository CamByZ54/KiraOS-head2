#define _POSIX_C_SOURCE 200809L

#include "kira_efivar.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U32(a, b) do { \
    unsigned long _va = (unsigned long)(a); \
    unsigned long _vb = (unsigned long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (0x%lx) != %s (0x%lx)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    const char *_sa = (a); \
    const char *_sb = (b); \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

/* Write a synthetic Linux efivarfs file: 4-byte LE attrs + payload */
static int write_mock_efivar(const char *dir, const char *name, const char *guid,
                             uint32_t attrs, const uint8_t *payload, size_t payload_len) {
    char path[KIRA_EFIVAR_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s-%s", dir, name, guid);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }

    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }

    uint8_t hdr[4] = {
        (uint8_t)(attrs & 0xFFu),
        (uint8_t)((attrs >> 8) & 0xFFu),
        (uint8_t)((attrs >> 16) & 0xFFu),
        (uint8_t)((attrs >> 24) & 0xFFu)
    };

    if (fwrite(hdr, 1u, 4u, fp) != 4u) {
        fclose(fp);
        return -1;
    }
    if (payload_len > 0u && fwrite(payload, 1u, payload_len, fp) != payload_len) {
        fclose(fp);
        return -1;
    }

    fclose(fp);
    return 0;
}

/* Write raw bytes to a file in dir (for malformed/truncated efivar tests) */
static int write_raw_file(const char *dir, const char *filename,
                          const uint8_t *data, size_t len) {
    char path[KIRA_EFIVAR_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    if (len > 0u && fwrite(data, 1u, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

/* Build an EFI_LOAD_OPTION payload from ASCII description and dummy file path */
static size_t build_load_option(uint8_t *out, size_t cap,
                                uint32_t attrs, const char *ascii_desc,
                                uint16_t fp_len) {
    size_t desc_chars = strlen(ascii_desc) + 1u;
    size_t needed = 6u + desc_chars * 2u + fp_len;
    if (needed > cap) {
        return 0u;
    }
    out[0] = (uint8_t)(attrs & 0xFFu);
    out[1] = (uint8_t)((attrs >> 8) & 0xFFu);
    out[2] = (uint8_t)((attrs >> 16) & 0xFFu);
    out[3] = (uint8_t)((attrs >> 24) & 0xFFu);
    out[4] = (uint8_t)(fp_len & 0xFFu);
    out[5] = (uint8_t)((fp_len >> 8) & 0xFFu);

    size_t pos = 6u;
    for (size_t i = 0; i < desc_chars; i++) {
        out[pos++] = (uint8_t)ascii_desc[i];
        out[pos++] = 0x00u;
    }
    for (uint16_t i = 0; i < fp_len; i++) {
        out[pos++] = 0xAAu;
    }
    return pos;
}

static void cleanup_dir(const char *dir) {
    DIR *dp = opendir(dir);
    if (dp != NULL) {
        struct dirent *ent = NULL;
        while ((ent = readdir(dp)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            char path[KIRA_EFIVAR_PATH_MAX];
            snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
            unlink(path);
        }
        closedir(dp);
    }
    rmdir(dir);
}

static void test_guid_and_filename_parsing(void) {
    ASSERT_TRUE(kira_efivar_is_valid_guid(KIRA_EFIVAR_GLOBAL_GUID));
    ASSERT_TRUE(kira_efivar_is_valid_guid("8BE4DF61-93CA-11D2-AA0D-00E098032B8C"));
    ASSERT_TRUE(!kira_efivar_is_valid_guid(NULL));
    ASSERT_TRUE(!kira_efivar_is_valid_guid("8be4df61-93ca-11d2-aa0d-00e098032b8"));   /* short */
    ASSERT_TRUE(!kira_efivar_is_valid_guid("8be4df61-93ca-11d2-aa0d-00e098032b8g"));  /* non-hex */
    ASSERT_TRUE(!kira_efivar_is_valid_guid("8be4df61_93ca-11d2-aa0d-00e098032b8c"));  /* bad dash */

    char name[KIRA_EFIVAR_NAME_MAX];
    char guid[KIRA_EFIVAR_GUID_STR_LEN];
    ASSERT_EQ_INT(kira_efivar_parse_filename("SecureBoot-8BE4DF61-93CA-11D2-AA0D-00E098032B8C",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_OK);
    ASSERT_STR_EQ(name, "SecureBoot");
    ASSERT_STR_EQ(guid, KIRA_EFIVAR_GLOBAL_GUID);

    /* Variable name containing hyphens */
    ASSERT_EQ_INT(kira_efivar_parse_filename("Kira-Boot-Config-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_OK);
    ASSERT_STR_EQ(name, "Kira-Boot-Config");
    ASSERT_STR_EQ(guid, KIRA_EFIVAR_GLOBAL_GUID);

    /* Malformed filenames */
    ASSERT_EQ_INT(kira_efivar_parse_filename("NoGuidHere", name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
}

static void test_buffer_and_primitive_parsers(void) {
    /* 4-byte attrs (0x00000006 = BS|RT) + 1-byte payload (0x01) */
    const uint8_t raw_sb[] = { 0x06, 0x00, 0x00, 0x00, 0x01 };
    uint32_t attrs = 0u;
    uint8_t payload[16];
    size_t plen = 0u;

    ASSERT_EQ_INT(kira_efivar_parse_buffer(raw_sb, sizeof(raw_sb),
                                           &attrs, payload, sizeof(payload), &plen),
                  KIRA_EFIVAR_OK);
    ASSERT_EQ_U32(attrs, KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS | KIRA_EFIVAR_ATTR_RUNTIME_ACCESS);
    ASSERT_EQ_INT(plen, 1);

    bool sb = false;
    ASSERT_EQ_INT(kira_efivar_parse_bool_u8(payload, plen, &sb), KIRA_EFIVAR_OK);
    ASSERT_TRUE(sb);

    /* Truncated header (< 4 bytes) must fail */
    const uint8_t short_buf[] = { 0x06, 0x00, 0x00 };
    ASSERT_EQ_INT(kira_efivar_parse_buffer(short_buf, sizeof(short_buf),
                                           &attrs, payload, sizeof(payload), &plen),
                  KIRA_EFIVAR_ERR_FORMAT);

    /* Invalid boolean payload (> 1 or wrong size) */
    const uint8_t bad_bool[] = { 0x02 };
    ASSERT_EQ_INT(kira_efivar_parse_bool_u8(bad_bool, 1u, &sb), KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_bool_u8(raw_sb, 2u, &sb), KIRA_EFIVAR_ERR_FORMAT);

    /* BootCurrent (little-endian uint16) */
    const uint8_t bc_bytes[] = { 0x03, 0x00 };
    uint16_t bc = 0u;
    ASSERT_EQ_INT(kira_efivar_parse_u16(bc_bytes, sizeof(bc_bytes), &bc), KIRA_EFIVAR_OK);
    ASSERT_EQ_U32(bc, 0x0003u);
    ASSERT_EQ_INT(kira_efivar_parse_u16(bc_bytes, 1u, &bc), KIRA_EFIVAR_ERR_FORMAT);

    /* BootOrder (array of LE uint16) */
    const uint8_t bo_bytes[] = { 0x03, 0x00, 0x01, 0x00, 0x0A, 0x00 };
    uint16_t order[8];
    size_t count = 0u;
    ASSERT_EQ_INT(kira_efivar_parse_boot_order(bo_bytes, sizeof(bo_bytes), order, 8u, &count),
                  KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(count, 3);
    ASSERT_EQ_U32(order[0], 0x0003u);
    ASSERT_EQ_U32(order[1], 0x0001u);
    ASSERT_EQ_U32(order[2], 0x000Au);

    /* Odd-length BootOrder must fail */
    ASSERT_EQ_INT(kira_efivar_parse_boot_order(bo_bytes, 5u, order, 8u, &count),
                  KIRA_EFIVAR_ERR_FORMAT);
    /* Capacity overflow */
    ASSERT_EQ_INT(kira_efivar_parse_boot_order(bo_bytes, sizeof(bo_bytes), order, 2u, &count),
                  KIRA_EFIVAR_ERR_OVERFLOW);
}

static void test_bios_vm_fallback_absent_and_empty_dir(void) {
    /* Case 1: Non-existent efivarfs directory -> graceful BIOS/VM fallback */
    kira_efivar_report_t report;
    ASSERT_EQ_INT(kira_efivar_inspect("/tmp/kira_nonexistent_efivarfs_xyz_12345", &report),
                  KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.firmware_mode, KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM);
    ASSERT_TRUE(!report.efivarfs_accessible);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_UNAVAILABLE);
    ASSERT_TRUE(!report.has_secure_boot);
    ASSERT_TRUE(!report.has_setup_mode);
    ASSERT_TRUE(!report.has_boot_current);
    ASSERT_TRUE(!report.has_boot_order);
    ASSERT_TRUE(strstr(report.fallback_reason, "absent") != NULL);
    ASSERT_TRUE(!kira_efivar_is_uefi_dir("/tmp/kira_nonexistent_efivarfs_xyz_12345"));

    char text[1024];
    ASSERT_EQ_INT(kira_efivar_format_report(&report, text, sizeof(text)), KIRA_EFIVAR_OK);
    ASSERT_TRUE(strstr(text, "BIOS/VM") != NULL);

    /* Case 2: Existing but empty efivarfs directory -> graceful BIOS/VM fallback */
    char tmpl[] = "/tmp/kira_efivar_empty_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.firmware_mode, KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM);
    ASSERT_TRUE(report.efivarfs_accessible);
    ASSERT_EQ_INT(report.total_efivars, 0);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_UNAVAILABLE);
    ASSERT_TRUE(strstr(report.fallback_reason, "empty") != NULL);
    ASSERT_TRUE(!kira_efivar_is_uefi_dir(dir));

    cleanup_dir(dir);
}

static void test_full_uefi_secure_boot_enabled(void) {
    char tmpl[] = "/tmp/kira_efivar_sb_on_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    const uint32_t bs_rt    = KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS | KIRA_EFIVAR_ATTR_RUNTIME_ACCESS;
    const uint32_t nv_bs_rt = KIRA_EFIVAR_ATTR_NON_VOLATILE | bs_rt;

    const uint8_t sb_on[1]    = { 0x01 };
    const uint8_t sm_off[1]   = { 0x00 };
    const uint8_t bc_val[2]   = { 0x02, 0x00 }; /* Boot0002 */
    const uint8_t bo_val[6]   = { 0x02, 0x00, 0x00, 0x00, 0x05, 0x00 }; /* 0002, 0000, 0005 */

    ASSERT_EQ_INT(write_mock_efivar(dir, "SecureBoot",  KIRA_EFIVAR_GLOBAL_GUID, bs_rt,    sb_on,  1u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "SetupMode",   KIRA_EFIVAR_GLOBAL_GUID, bs_rt,    sm_off, 1u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "BootCurrent", KIRA_EFIVAR_GLOBAL_GUID, bs_rt,    bc_val, 2u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "BootOrder",   KIRA_EFIVAR_GLOBAL_GUID, nv_bs_rt, bo_val, 6u), 0);

    /* Add EFI_LOAD_OPTION for Boot0002 and Boot0000 */
    uint8_t lo_buf[256];
    size_t lo_len = build_load_option(lo_buf, sizeof(lo_buf),
                                      KIRA_EFIVAR_LOAD_OPT_ACTIVE, "KiraOS v1.5", 4u);
    ASSERT_TRUE(lo_len > 0u);
    ASSERT_EQ_INT(write_mock_efivar(dir, "Boot0002", KIRA_EFIVAR_GLOBAL_GUID, nv_bs_rt, lo_buf, lo_len), 0);

    lo_len = build_load_option(lo_buf, sizeof(lo_buf),
                               KIRA_EFIVAR_LOAD_OPT_ACTIVE | KIRA_EFIVAR_LOAD_OPT_HIDDEN,
                               "UEFI Shell", 2u);
    ASSERT_TRUE(lo_len > 0u);
    ASSERT_EQ_INT(write_mock_efivar(dir, "Boot0000", KIRA_EFIVAR_GLOBAL_GUID, nv_bs_rt, lo_buf, lo_len), 0);

    ASSERT_TRUE(kira_efivar_is_uefi_dir(dir));

    kira_efivar_report_t report;
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.firmware_mode, KIRA_EFIVAR_FW_UEFI);
    ASSERT_TRUE(report.efivarfs_accessible);
    ASSERT_EQ_INT(report.total_efivars, 6);

    ASSERT_TRUE(report.has_secure_boot);
    ASSERT_TRUE(report.secure_boot);
    ASSERT_EQ_U32(report.secure_boot_attrs, bs_rt);

    ASSERT_TRUE(report.has_setup_mode);
    ASSERT_TRUE(!report.setup_mode);
    ASSERT_EQ_U32(report.setup_mode_attrs, bs_rt);

    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_ENABLED);

    ASSERT_TRUE(report.has_boot_current);
    ASSERT_EQ_U32(report.boot_current, 0x0002u);
    ASSERT_TRUE(report.boot_current_entry.present);
    ASSERT_TRUE(report.boot_current_entry.active);
    ASSERT_TRUE(!report.boot_current_entry.hidden);
    ASSERT_STR_EQ(report.boot_current_entry.description, "KiraOS v1.5");

    ASSERT_TRUE(report.has_boot_order);
    ASSERT_EQ_INT(report.boot_order_count, 3);
    ASSERT_EQ_U32(report.boot_order_attrs, nv_bs_rt);
    ASSERT_EQ_U32(report.boot_order[0], 0x0002u);
    ASSERT_EQ_U32(report.boot_order[1], 0x0000u);
    ASSERT_EQ_U32(report.boot_order[2], 0x0005u);
    ASSERT_STR_EQ(report.boot_order_entries[0].description, "KiraOS v1.5");
    ASSERT_STR_EQ(report.boot_order_entries[1].description, "UEFI Shell");
    ASSERT_TRUE(report.boot_order_entries[1].hidden);
    ASSERT_TRUE(!report.boot_order_entries[2].present);

    char formatted[2048];
    ASSERT_EQ_INT(kira_efivar_format_report(&report, formatted, sizeof(formatted)), KIRA_EFIVAR_OK);
    ASSERT_TRUE(strstr(formatted, "UEFI") != NULL);
    ASSERT_TRUE(strstr(formatted, "Enabled (User Mode)") != NULL);
    ASSERT_TRUE(strstr(formatted, "Boot0002 (KiraOS v1.5)") != NULL);
    ASSERT_TRUE(strstr(formatted, "NV|BS|RT") != NULL);

    cleanup_dir(dir);
}

static void test_setup_mode_disabled_and_inconsistent_states(void) {
    char tmpl[] = "/tmp/kira_efivar_modes_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    const uint32_t bs_rt = KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS | KIRA_EFIVAR_ATTR_RUNTIME_ACCESS;
    const uint8_t zero[1] = { 0x00 };
    const uint8_t one[1]  = { 0x01 };

    /* 1. SetupMode=1, SecureBoot=0 -> SETUP_MODE */
    ASSERT_EQ_INT(write_mock_efivar(dir, "SecureBoot", KIRA_EFIVAR_GLOBAL_GUID, bs_rt, zero, 1u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "SetupMode",  KIRA_EFIVAR_GLOBAL_GUID, bs_rt, one,  1u), 0);

    kira_efivar_report_t report;
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_SETUP_MODE);

    /* 2. SetupMode=0, SecureBoot=0 -> DISABLED */
    ASSERT_EQ_INT(write_mock_efivar(dir, "SetupMode", KIRA_EFIVAR_GLOBAL_GUID, bs_rt, zero, 1u), 0);
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_DISABLED);

    /* 3. SetupMode=0, SecureBoot=0, AuditMode=1 -> AUDIT_MODE */
    ASSERT_EQ_INT(write_mock_efivar(dir, "AuditMode", KIRA_EFIVAR_GLOBAL_GUID, bs_rt, one, 1u), 0);
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_AUDIT_MODE);

    /* 4. SetupMode=1, SecureBoot=1 -> INCONSISTENT */
    ASSERT_EQ_INT(write_mock_efivar(dir, "SecureBoot", KIRA_EFIVAR_GLOBAL_GUID, bs_rt, one, 1u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "SetupMode",  KIRA_EFIVAR_GLOBAL_GUID, bs_rt, one, 1u), 0);
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_INCONSISTENT);

    cleanup_dir(dir);
}

static void test_malformed_efivars_and_security_guards(void) {
    char tmpl[] = "/tmp/kira_efivar_bad_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    /* Truncated SecureBoot (only 2 bytes), odd BootOrder (3 bytes payload), non-EFI noise file */
    const uint8_t trunc[2] = { 0x06, 0x00 };
    const uint8_t odd_bo[3] = { 0x01, 0x00, 0x02 };
    const uint8_t good_sm[1] = { 0x00 };

    ASSERT_EQ_INT(write_raw_file(dir, "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", trunc, 2u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "BootOrder", KIRA_EFIVAR_GLOBAL_GUID, 0x7u, odd_bo, 3u), 0);
    ASSERT_EQ_INT(write_mock_efivar(dir, "SetupMode", KIRA_EFIVAR_GLOBAL_GUID, 0x6u, good_sm, 1u), 0);
    ASSERT_EQ_INT(write_raw_file(dir, "not_an_efivar.txt", trunc, 2u), 0);

    kira_efivar_report_t report;
    ASSERT_EQ_INT(kira_efivar_inspect(dir, &report), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(report.firmware_mode, KIRA_EFIVAR_FW_UEFI);
    ASSERT_EQ_INT(report.total_efivars, 3); /* noise file ignored */
    ASSERT_TRUE(!report.has_secure_boot);   /* truncated rejected cleanly */
    ASSERT_TRUE(!report.has_boot_order);    /* odd-length rejected cleanly */
    ASSERT_TRUE(report.has_setup_mode);     /* valid var still parsed */
    ASSERT_EQ_INT(report.sb_state, KIRA_EFIVAR_SB_UNAVAILABLE);

    /* Path traversal rejection */
    kira_efivar_raw_t raw;
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "../etc/passwd", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "SecureBoot", "not-a-guid", &raw),
                  KIRA_EFIVAR_ERR_INVALID);

    cleanup_dir(dir);
}

static void test_traversal_and_invalid_var_name_rejection(void) {
    char name[KIRA_EFIVAR_NAME_MAX];
    char guid[KIRA_EFIVAR_GUID_STR_LEN];

    /* Filename parser must reject traversal, path separators, control chars, and oversized names */
    ASSERT_EQ_INT(kira_efivar_parse_filename("..-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename(".-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("../SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("foo/bar-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("foo\\bar-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("foo..bar-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_filename("Bad\x01Name-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                             name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);

    /* Variable name exceeding KIRA_EFIVAR_NAME_MAX - 1 */
    char long_fname[KIRA_EFIVAR_NAME_MAX + KIRA_EFIVAR_GUID_STR_LEN + 8u];
    memset(long_fname, 'A', KIRA_EFIVAR_NAME_MAX);
    snprintf(long_fname + KIRA_EFIVAR_NAME_MAX,
             sizeof(long_fname) - KIRA_EFIVAR_NAME_MAX,
             "-%s", KIRA_EFIVAR_GLOBAL_GUID);
    ASSERT_EQ_INT(kira_efivar_parse_filename(long_fname, name, sizeof(name), guid, sizeof(guid)),
                  KIRA_EFIVAR_ERR_FORMAT);

    /* read_raw must reject traversal/invalid variable names and invalid GUIDs */
    char tmpl[] = "/tmp/kira_efivar_trav_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    kira_efivar_raw_t raw;
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, ".", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "..", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "foo..bar", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "sub/var", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "sub\\var", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "Bad\x07Var", KIRA_EFIVAR_GLOBAL_GUID, &raw), KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "SecureBoot", "../4df61-93ca-11d2-aa0d-00e098032b8c", &raw),
                  KIRA_EFIVAR_ERR_INVALID);

    cleanup_dir(dir);
}

static void test_symlink_fifo_and_truncated_oversized_payloads(void) {
    char tmpl[] = "/tmp/kira_efivar_hard_XXXXXX";
    char *dir = mkdtemp(tmpl);
    ASSERT_TRUE(dir != NULL);

    /* 1. Symlink rejection in both read_raw (O_NOFOLLOW) and list_vars (AT_SYMLINK_NOFOLLOW) */
    const uint8_t sb_on[1] = { 0x01 };
    ASSERT_EQ_INT(write_mock_efivar(dir, "RealTarget", KIRA_EFIVAR_GLOBAL_GUID, 0x6u, sb_on, 1u), 0);

    char target_path[KIRA_EFIVAR_PATH_MAX];
    char link_path[KIRA_EFIVAR_PATH_MAX];
    snprintf(target_path, sizeof(target_path), "%s/RealTarget-%s", dir, KIRA_EFIVAR_GLOBAL_GUID);
    snprintf(link_path, sizeof(link_path), "%s/SecureBoot-%s", dir, KIRA_EFIVAR_GLOBAL_GUID);
    ASSERT_EQ_INT(symlink(target_path, link_path), 0);

    kira_efivar_raw_t raw;
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "SecureBoot", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_IO);

    /* 2. FIFO rejection (must not block, must return KIRA_EFIVAR_ERR_IO) */
    char fifo_path[KIRA_EFIVAR_PATH_MAX];
    snprintf(fifo_path, sizeof(fifo_path), "%s/SetupMode-%s", dir, KIRA_EFIVAR_GLOBAL_GUID);
    ASSERT_EQ_INT(mkfifo(fifo_path, 0600), 0);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "SetupMode", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_IO);

    /* list_vars must skip both symlink and FIFO, counting only RealTarget */
    kira_efivar_list_t list;
    ASSERT_EQ_INT(kira_efivar_list_vars(dir, &list), KIRA_EFIVAR_OK);
    ASSERT_EQ_INT(list.total_seen, 1);
    ASSERT_EQ_INT(list.count, 1);
    ASSERT_STR_EQ(list.entries[0].name, "RealTarget");

    /* 3. Truncated files (0 bytes and 3 bytes) -> KIRA_EFIVAR_ERR_FORMAT */
    const uint8_t three_bytes[3] = { 0x06, 0x00, 0x00 };
    ASSERT_EQ_INT(write_raw_file(dir, "EmptyVar-8be4df61-93ca-11d2-aa0d-00e098032b8c", NULL, 0u), 0);
    ASSERT_EQ_INT(write_raw_file(dir, "ShortVar-8be4df61-93ca-11d2-aa0d-00e098032b8c", three_bytes, 3u), 0);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "EmptyVar", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "ShortVar", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_FORMAT);

    /* 4. Exact max payload (4 + 4096 bytes) succeeds; oversized (4 + 4097 bytes) rejected */
    uint8_t max_payload[KIRA_EFIVAR_MAX_PAYLOAD];
    memset(max_payload, 0x5Au, sizeof(max_payload));
    ASSERT_EQ_INT(write_mock_efivar(dir, "MaxVar", KIRA_EFIVAR_GLOBAL_GUID,
                                    0x7u, max_payload, sizeof(max_payload)), 0);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "MaxVar", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_OK);
    ASSERT_EQ_U32(raw.attributes, 0x7u);
    ASSERT_EQ_INT(raw.payload_len, KIRA_EFIVAR_MAX_PAYLOAD);

    uint8_t over_buf[KIRA_EFIVAR_HEADER_SIZE + KIRA_EFIVAR_MAX_PAYLOAD + 1u];
    memset(over_buf, 0xA5u, sizeof(over_buf));
    ASSERT_EQ_INT(write_raw_file(dir, "OverVar-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                                 over_buf, sizeof(over_buf)), 0);
    ASSERT_EQ_INT(kira_efivar_read_raw(dir, "OverVar", KIRA_EFIVAR_GLOBAL_GUID, &raw),
                  KIRA_EFIVAR_ERR_OVERFLOW);

    /* 5. Pure buffer parser bounds: oversized, small cap, and atomic output on failure */
    uint32_t attrs = 0xDEADBEEFu;
    size_t plen = 999u;
    uint8_t out_small[4];
    ASSERT_EQ_INT(kira_efivar_parse_buffer(over_buf, sizeof(over_buf),
                                           &attrs, max_payload, sizeof(max_payload), &plen),
                  KIRA_EFIVAR_ERR_OVERFLOW);
    ASSERT_EQ_U32(attrs, 0xDEADBEEFu);
    ASSERT_EQ_INT(plen, 999);

    ASSERT_EQ_INT(kira_efivar_parse_buffer(over_buf, KIRA_EFIVAR_HEADER_SIZE + 8u,
                                           &attrs, out_small, sizeof(out_small), &plen),
                  KIRA_EFIVAR_ERR_OVERFLOW);
    ASSERT_EQ_U32(attrs, 0xDEADBEEFu);
    ASSERT_EQ_INT(plen, 999);

    ASSERT_EQ_INT(kira_efivar_parse_buffer(over_buf, KIRA_EFIVAR_HEADER_SIZE + 4u,
                                           &attrs, NULL, 0u, &plen),
                  KIRA_EFIVAR_ERR_INVALID);
    ASSERT_EQ_U32(attrs, 0xDEADBEEFu);
    ASSERT_EQ_INT(plen, 999);

    /* 6. EFI_LOAD_OPTION truncated / out-of-bounds file_path_len / oversized */
    kira_efivar_boot_entry_t entry;
    uint8_t bad_lo[10] = { 0x01, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00 };
    ASSERT_EQ_INT(kira_efivar_parse_load_option(1u, bad_lo, 6u, &entry), KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_load_option(1u, bad_lo, sizeof(bad_lo), &entry), KIRA_EFIVAR_ERR_FORMAT);
    ASSERT_EQ_INT(kira_efivar_parse_load_option(1u, over_buf, sizeof(over_buf), &entry), KIRA_EFIVAR_ERR_OVERFLOW);

    /* 7. Format report guard against out-of-range boot_order_count */
    kira_efivar_report_t bad_report;
    memset(&bad_report, 0, sizeof(bad_report));
    bad_report.firmware_mode = KIRA_EFIVAR_FW_UEFI;
    bad_report.has_boot_order = true;
    bad_report.boot_order_count = KIRA_EFIVAR_MAX_BOOT_ORDER + 1u;
    char fmt_buf[512];
    ASSERT_EQ_INT(kira_efivar_format_report(&bad_report, fmt_buf, sizeof(fmt_buf)),
                  KIRA_EFIVAR_ERR_INVALID);

    cleanup_dir(dir);
}

static void test_attr_formatting_and_live_host_probe(void) {
    char buf[64];
    ASSERT_EQ_INT(kira_efivar_format_attrs(
                      KIRA_EFIVAR_ATTR_NON_VOLATILE |
                      KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS |
                      KIRA_EFIVAR_ATTR_RUNTIME_ACCESS |
                      KIRA_EFIVAR_ATTR_TIME_BASED_AUTH_WRITE_ACCESS,
                      buf, sizeof(buf)),
                  KIRA_EFIVAR_OK);
    ASSERT_STR_EQ(buf, "NV|BS|RT|TAW");

    ASSERT_EQ_INT(kira_efivar_format_attrs(0u, buf, sizeof(buf)), KIRA_EFIVAR_OK);
    ASSERT_STR_EQ(buf, "NONE");

    /* Live host probe (NULL => /sys/firmware/efi/efivars) must succeed on both UEFI and BIOS/VM */
    kira_efivar_report_t live;
    ASSERT_EQ_INT(kira_efivar_inspect(NULL, &live), KIRA_EFIVAR_OK);
    ASSERT_STR_EQ(live.efivarfs_dir, KIRA_EFIVAR_DEFAULT_DIR);
    ASSERT_TRUE(live.firmware_mode == KIRA_EFIVAR_FW_UEFI ||
                live.firmware_mode == KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM);
}

int main(void) {
    RUN_TEST(test_guid_and_filename_parsing);
    RUN_TEST(test_buffer_and_primitive_parsers);
    RUN_TEST(test_bios_vm_fallback_absent_and_empty_dir);
    RUN_TEST(test_full_uefi_secure_boot_enabled);
    RUN_TEST(test_setup_mode_disabled_and_inconsistent_states);
    RUN_TEST(test_malformed_efivars_and_security_guards);
    RUN_TEST(test_traversal_and_invalid_var_name_rejection);
    RUN_TEST(test_symlink_fifo_and_truncated_oversized_payloads);
    RUN_TEST(test_attr_formatting_and_live_host_probe);

    printf("\nEfivar Inspector tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
