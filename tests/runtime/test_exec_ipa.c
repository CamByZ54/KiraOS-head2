#include "kira_exec_ipa.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Minimal in-memory ZIP archive builder for tests (STORED entries)           */
/* -------------------------------------------------------------------------- */

typedef struct {
    const char    *name;
    size_t         name_len;
    const uint8_t *data;
    size_t         data_len;
} test_zip_entry_t;

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} test_buf_t;

static void buf_init(test_buf_t *b, size_t initial_cap) {
    b->buf = (uint8_t *)calloc(1u, initial_cap);
    assert(b->buf != NULL);
    b->len = 0u;
    b->cap = initial_cap;
}

static void buf_free(test_buf_t *b) {
    free(b->buf);
    b->buf = NULL;
    b->len = 0u;
    b->cap = 0u;
}

static void buf_reserve(test_buf_t *b, size_t extra) {
    if (b->len + extra <= b->cap) {
        return;
    }
    size_t new_cap = b->cap ? b->cap * 2u : 1024u;
    while (new_cap < b->len + extra) {
        new_cap *= 2u;
    }
    uint8_t *p = (uint8_t *)realloc(b->buf, new_cap);
    assert(p != NULL);
    b->buf = p;
    b->cap = new_cap;
}

static void buf_put_bytes(test_buf_t *b, const void *src, size_t n) {
    if (n == 0u) {
        return;
    }
    buf_reserve(b, n);
    memcpy(b->buf + b->len, src, n);
    b->len += n;
}

static void buf_put_u16_le(test_buf_t *b, uint16_t v) {
    uint8_t tmp[2];
    tmp[0] = (uint8_t)(v & 0xFFu);
    tmp[1] = (uint8_t)((v >> 8) & 0xFFu);
    buf_put_bytes(b, tmp, 2u);
}

static void buf_put_u32_le(test_buf_t *b, uint32_t v) {
    uint8_t tmp[4];
    tmp[0] = (uint8_t)(v & 0xFFu);
    tmp[1] = (uint8_t)((v >> 8) & 0xFFu);
    tmp[2] = (uint8_t)((v >> 16) & 0xFFu);
    tmp[3] = (uint8_t)((v >> 24) & 0xFFu);
    buf_put_bytes(b, tmp, 4u);
}

static void build_synthetic_zip(const test_zip_entry_t *entries,
                                size_t count,
                                test_buf_t *out) {
    buf_init(out, 4096u);

    uint32_t *lfh_offsets = (uint32_t *)calloc(count ? count : 1u, sizeof(uint32_t));
    assert(lfh_offsets != NULL);

    /* Write Local File Headers + STORED payloads */
    for (size_t i = 0u; i < count; ++i) {
        lfh_offsets[i] = (uint32_t)out->len;
        buf_put_u32_le(out, KIRA_EXEC_IPA_ZIP_SIG_LFH);
        buf_put_u16_le(out, 20u); /* version needed */
        buf_put_u16_le(out, 0u);  /* flags */
        buf_put_u16_le(out, 0u);  /* compression = STORED */
        buf_put_u16_le(out, 0u);  /* mod time */
        buf_put_u16_le(out, 0u);  /* mod date */
        buf_put_u32_le(out, 0u);  /* crc32 */
        buf_put_u32_le(out, (uint32_t)entries[i].data_len);
        buf_put_u32_le(out, (uint32_t)entries[i].data_len);
        buf_put_u16_le(out, (uint16_t)entries[i].name_len);
        buf_put_u16_le(out, 0u);  /* extra len */
        buf_put_bytes(out, entries[i].name, entries[i].name_len);
        buf_put_bytes(out, entries[i].data, entries[i].data_len);
    }

    uint32_t cd_offset = (uint32_t)out->len;

    /* Write Central Directory File Headers */
    for (size_t i = 0u; i < count; ++i) {
        buf_put_u32_le(out, KIRA_EXEC_IPA_ZIP_SIG_CDFH);
        buf_put_u16_le(out, 20u); /* version made by */
        buf_put_u16_le(out, 20u); /* version needed */
        buf_put_u16_le(out, 0u);  /* flags */
        buf_put_u16_le(out, 0u);  /* compression = STORED */
        buf_put_u16_le(out, 0u);  /* mod time */
        buf_put_u16_le(out, 0u);  /* mod date */
        buf_put_u32_le(out, 0u);  /* crc32 */
        buf_put_u32_le(out, (uint32_t)entries[i].data_len);
        buf_put_u32_le(out, (uint32_t)entries[i].data_len);
        buf_put_u16_le(out, (uint16_t)entries[i].name_len);
        buf_put_u16_le(out, 0u);  /* extra len */
        buf_put_u16_le(out, 0u);  /* comment len */
        buf_put_u16_le(out, 0u);  /* disk number */
        buf_put_u16_le(out, 0u);  /* internal attrs */
        buf_put_u32_le(out, 0u);  /* external attrs */
        buf_put_u32_le(out, lfh_offsets[i]);
        buf_put_bytes(out, entries[i].name, entries[i].name_len);
    }

    uint32_t cd_size = (uint32_t)out->len - cd_offset;

    /* Write End of Central Directory (EOCD) */
    buf_put_u32_le(out, KIRA_EXEC_IPA_ZIP_SIG_EOCD);
    buf_put_u16_le(out, 0u);
    buf_put_u16_le(out, 0u);
    buf_put_u16_le(out, (uint16_t)count);
    buf_put_u16_le(out, (uint16_t)count);
    buf_put_u32_le(out, cd_size);
    buf_put_u32_le(out, cd_offset);
    buf_put_u16_le(out, 0u); /* comment len */

    free(lfh_offsets);
}

static void make_macho64_stub(uint8_t out_hdr[64]) {
    memset(out_hdr, 0, 64u);
    /* magic = MH_MAGIC_64 (0xFEEDFACF) */
    out_hdr[0] = 0xCFu;
    out_hdr[1] = 0xFAu;
    out_hdr[2] = 0xEDu;
    out_hdr[3] = 0xFEu;
    /* cputype = CPU_TYPE_ARM64 (0x0100000C) */
    out_hdr[4] = 0x0Cu;
    out_hdr[5] = 0x00u;
    out_hdr[6] = 0x00u;
    out_hdr[7] = 0x01u;
    /* cpusubtype = CPU_SUBTYPE_ARM64_ALL (0) */
    /* filetype = MH_EXECUTE (2) */
    out_hdr[12] = 0x02u;
    /* ncmds = 0, sizeofcmds = 0, flags = MH_PIE (0x200000) */
    out_hdr[26] = 0x20u;
}

/* -------------------------------------------------------------------------- */
/* Test cases                                                                 */
/* -------------------------------------------------------------------------- */

static const char k_valid_info_plist[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n"
    "<dict>\n"
    "  <!-- KiraNotes metadata -->\n"
    "  <key>CFBundleIdentifier</key>\n"
    "  <string>org.kiraos.KiraNotes</string>\n"
    "  <key>CFBundleExecutable</key>\n"
    "  <string>KiraNotes</string>\n"
    "  <key>CFBundleShortVersionString</key>\n"
    "  <string>2.4.1</string>\n"
    "  <key>MinimumOSVersion</key>\n"
    "  <string>16.0</string>\n"
    "  <key>UIRequiredDeviceCapabilities</key>\n"
    "  <array>\n"
    "    <string>arm64</string>\n"
    "    <string>metal</string>\n"
    "  </array>\n"
    "  <key>LSRequiresIPhoneOS</key>\n"
    "  <true/>\n"
    "</dict>\n"
    "</plist>\n";

static const char k_entitlements_plist[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<plist version=\"1.0\">\n"
    "<dict>\n"
    "  <key>com.apple.security.network.client</key>\n"
    "  <true/>\n"
    "  <key>com.apple.security.files.user-selected.read-write</key>\n"
    "  <true/>\n"
    "  <key>com.apple.security.device.camera</key>\n"
    "  <true/>\n"
    "  <key>com.apple.security.device.bluetooth</key>\n"
    "  <false/>\n"
    "</dict>\n"
    "</plist>\n";

static void test_valid_ipa_inspect_extract_and_sandbox(void) {
    uint8_t macho_bin[64];
    make_macho64_stub(macho_bin);

    const test_zip_entry_t entries[] = {
        {
            "Payload/KiraNotes.app/Info.plist",
            strlen("Payload/KiraNotes.app/Info.plist"),
            (const uint8_t *)k_valid_info_plist,
            strlen(k_valid_info_plist)
        },
        {
            "Payload/KiraNotes.app/KiraNotes",
            strlen("Payload/KiraNotes.app/KiraNotes"),
            macho_bin,
            sizeof(macho_bin)
        },
        {
            "Payload/KiraNotes.app/archived-expanded-entitlements.xcent",
            strlen("Payload/KiraNotes.app/archived-expanded-entitlements.xcent"),
            (const uint8_t *)k_entitlements_plist,
            strlen(k_entitlements_plist)
        }
    };

    test_buf_t ipa;
    build_synthetic_zip(entries, 3u, &ipa);

    kira_ipa_inspect_result_t res;
    kira_exec_ipa_status_t st = kira_ipa_inspect_zip(ipa.buf, ipa.len, &res);
    assert(st == KIRA_EXEC_IPA_OK);
    assert(res.total_entries == 3u);
    assert(strcmp(res.app_name, "KiraNotes") == 0);
    assert(strcmp(res.app_dir_prefix, "Payload/KiraNotes.app/") == 0);

    /* Verify parsed Info.plist fields */
    assert(res.info_plist.has_bundle_identifier);
    assert(strcmp(res.info_plist.bundle_identifier, "org.kiraos.KiraNotes") == 0);
    assert(res.info_plist.has_bundle_executable);
    assert(strcmp(res.info_plist.bundle_executable, "KiraNotes") == 0);
    assert(res.info_plist.has_short_version);
    assert(strcmp(res.info_plist.short_version, "2.4.1") == 0);
    assert(res.info_plist.has_minimum_os_version);
    assert(strcmp(res.info_plist.minimum_os_version, "16.0") == 0);
    assert(res.info_plist.has_required_device_caps);
    assert(res.info_plist.required_device_cap_count == 2u);
    assert(strcmp(res.info_plist.required_device_caps[0], "arm64") == 0);
    assert(strcmp(res.info_plist.required_device_caps[1], "metal") == 0);

    /* Verify Mach-O 64-bit header */
    assert(res.macho_valid);
    assert(res.macho_is_64bit);
    assert(res.macho_magic == KIRA_EXEC_IPA_MACHO_MH_MAGIC_64);
    assert(res.macho_cputype == 0x0100000Cu);
    assert(res.macho_filetype == 2u);

    /* Verify sandboxed extraction of executable and entitlements */
    uint8_t extracted_exec[128];
    size_t exec_written = 0u;
    st = kira_ipa_extract_entry(ipa.buf, ipa.len, &res.executable_entry,
                                extracted_exec, sizeof(extracted_exec), &exec_written);
    assert(st == KIRA_EXEC_IPA_OK);
    assert(exec_written == sizeof(macho_bin));
    assert(memcmp(extracted_exec, macho_bin, sizeof(macho_bin)) == 0);

    assert(res.entitlements_entry.present);
    uint8_t extracted_ent[1024];
    size_t ent_written = 0u;
    st = kira_ipa_extract_entry(ipa.buf, ipa.len, &res.entitlements_entry,
                                extracted_ent, sizeof(extracted_ent), &ent_written);
    assert(st == KIRA_EXEC_IPA_OK);
    assert(ent_written == strlen(k_entitlements_plist));

    /* Default-deny check 1: unaudited => all capabilities OFF even if allow mask is non-zero */
    kira_ipa_sandbox_policy_t pol_default;
    st = kira_ipa_build_sandbox_policy(res.info_plist.bundle_identifier,
                                       extracted_ent, ent_written,
                                       KIRA_IPA_CAP_ALL_KNOWN, false,
                                       &pol_default);
    assert(st == KIRA_EXEC_IPA_OK);
    assert(pol_default.default_deny == true);
    assert(pol_default.read_only_bundle_root == true);
    assert(pol_default.requested_caps ==
           (KIRA_IPA_CAP_NETWORK | KIRA_IPA_CAP_FILES | KIRA_IPA_CAP_CAMERA));
    assert(pol_default.effective_caps == KIRA_IPA_CAP_NONE);
    assert(pol_default.denied_caps == pol_default.requested_caps);
    assert(pol_default.granted_count == 0u);
    assert(pol_default.denied_count == 3u);

    /* Default-deny check 2: audited with explicit FILES allowlist only */
    kira_ipa_sandbox_policy_t pol_audited;
    st = kira_ipa_build_sandbox_policy(res.info_plist.bundle_identifier,
                                       extracted_ent, ent_written,
                                       KIRA_IPA_CAP_FILES, true,
                                       &pol_audited);
    assert(st == KIRA_EXEC_IPA_OK);
    assert(pol_audited.default_deny == true);
    assert(pol_audited.audited == true);
    assert(pol_audited.effective_caps == KIRA_IPA_CAP_FILES);
    assert((pol_audited.effective_caps & KIRA_IPA_CAP_NETWORK) == 0u);
    assert((pol_audited.effective_caps & KIRA_IPA_CAP_CAMERA) == 0u);
    assert(pol_audited.denied_caps == (KIRA_IPA_CAP_NETWORK | KIRA_IPA_CAP_CAMERA));
    assert(pol_audited.granted_count == 1u);
    assert(pol_audited.denied_count == 2u);

    buf_free(&ipa);
    printf("[PASS] test_valid_ipa_inspect_extract_and_sandbox\n");
}

static void test_reject_zip_slip_and_path_attacks(void) {
    uint8_t macho_bin[64];
    make_macho64_stub(macho_bin);
    static const uint8_t dummy[] = "root:x:0:0";

    /* Archive containing Payload/../../etc/passwd */
    const test_zip_entry_t slip_entries[] = {
        {
            "Payload/KiraNotes.app/Info.plist",
            strlen("Payload/KiraNotes.app/Info.plist"),
            (const uint8_t *)k_valid_info_plist,
            strlen(k_valid_info_plist)
        },
        {
            "Payload/KiraNotes.app/KiraNotes",
            strlen("Payload/KiraNotes.app/KiraNotes"),
            macho_bin,
            sizeof(macho_bin)
        },
        {
            "Payload/../../etc/passwd",
            strlen("Payload/../../etc/passwd"),
            dummy,
            sizeof(dummy) - 1u
        }
    };

    test_buf_t ipa;
    build_synthetic_zip(slip_entries, 3u, &ipa);

    kira_ipa_inspect_result_t res;
    kira_exec_ipa_status_t st = kira_ipa_inspect_zip(ipa.buf, ipa.len, &res);
    assert(st == KIRA_EXEC_IPA_ERR_ZIP_SLIP);
    buf_free(&ipa);

    /* Direct path validator edge cases: leading '/', NUL byte, backslash, overflow */
    assert(kira_ipa_validate_zip_path("/etc/passwd", 11u) == KIRA_EXEC_IPA_ERR_ZIP_SLIP);
    assert(kira_ipa_validate_zip_path("Payload/foo\0bar", 15u) == KIRA_EXEC_IPA_ERR_ZIP_SLIP);
    assert(kira_ipa_validate_zip_path("Payload\\..\\evil", 15u) == KIRA_EXEC_IPA_ERR_ZIP_SLIP);

    char long_path[KIRA_EXEC_IPA_MAX_PATH + 16u];
    memset(long_path, 'a', sizeof(long_path) - 1u);
    long_path[sizeof(long_path) - 1u] = '\0';
    assert(kira_ipa_validate_zip_path(long_path, KIRA_EXEC_IPA_MAX_PATH) ==
           KIRA_EXEC_IPA_ERR_PATH_OVERFLOW);

    printf("[PASS] test_reject_zip_slip_and_path_attacks\n");
}

static void test_reject_missing_info_plist(void) {
    uint8_t macho_bin[64];
    make_macho64_stub(macho_bin);

    const test_zip_entry_t entries[] = {
        {
            "Payload/KiraNotes.app/KiraNotes",
            strlen("Payload/KiraNotes.app/KiraNotes"),
            macho_bin,
            sizeof(macho_bin)
        }
    };

    test_buf_t ipa;
    build_synthetic_zip(entries, 1u, &ipa);

    kira_ipa_inspect_result_t res;
    kira_exec_ipa_status_t st = kira_ipa_inspect_zip(ipa.buf, ipa.len, &res);
    assert(st == KIRA_EXEC_IPA_ERR_NO_INFO_PLIST);

    buf_free(&ipa);
    printf("[PASS] test_reject_missing_info_plist\n");
}

static void test_reject_truncated_zip_archives(void) {
    uint8_t macho_bin[64];
    make_macho64_stub(macho_bin);

    const test_zip_entry_t entries[] = {
        {
            "Payload/KiraNotes.app/Info.plist",
            strlen("Payload/KiraNotes.app/Info.plist"),
            (const uint8_t *)k_valid_info_plist,
            strlen(k_valid_info_plist)
        },
        {
            "Payload/KiraNotes.app/KiraNotes",
            strlen("Payload/KiraNotes.app/KiraNotes"),
            macho_bin,
            sizeof(macho_bin)
        }
    };

    test_buf_t ipa;
    build_synthetic_zip(entries, 2u, &ipa);

    kira_ipa_inspect_result_t res;

    /* Truncated mid-EOCD */
    assert(kira_ipa_inspect_zip(ipa.buf, ipa.len - 5u, &res) == KIRA_EXEC_IPA_ERR_TRUNCATED);
    /* Truncated mid-Central Directory */
    assert(kira_ipa_inspect_zip(ipa.buf, ipa.len / 2u, &res) == KIRA_EXEC_IPA_ERR_TRUNCATED);
    /* Truncated below minimum ZIP size (22 bytes) */
    assert(kira_ipa_inspect_zip(ipa.buf, 12u, &res) == KIRA_EXEC_IPA_ERR_TRUNCATED);

    buf_free(&ipa);
    printf("[PASS] test_reject_truncated_zip_archives\n");
}

static void test_reject_bad_macho_and_plist_traversal(void) {
    static const uint8_t bad_exec[64] = { 0x7Fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u };

    const test_zip_entry_t bad_macho_entries[] = {
        {
            "Payload/KiraNotes.app/Info.plist",
            strlen("Payload/KiraNotes.app/Info.plist"),
            (const uint8_t *)k_valid_info_plist,
            strlen(k_valid_info_plist)
        },
        {
            "Payload/KiraNotes.app/KiraNotes",
            strlen("Payload/KiraNotes.app/KiraNotes"),
            bad_exec,
            sizeof(bad_exec)
        }
    };

    test_buf_t ipa;
    build_synthetic_zip(bad_macho_entries, 2u, &ipa);

    kira_ipa_inspect_result_t res;
    assert(kira_ipa_inspect_zip(ipa.buf, ipa.len, &res) == KIRA_EXEC_IPA_ERR_BAD_MACHO);
    buf_free(&ipa);

    /* Malicious CFBundleExecutable with path traversal */
    static const char evil_plist[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.Evil</string>"
        "<key>CFBundleExecutable</key><string>../../bin/sh</string>"
        "</dict></plist>";
    kira_ipa_info_plist_t parsed;
    assert(kira_ipa_parse_info_plist((const uint8_t *)evil_plist,
                                     strlen(evil_plist), &parsed) ==
           KIRA_EXEC_IPA_ERR_ZIP_SLIP);

    printf("[PASS] test_reject_bad_macho_and_plist_traversal\n");
}

int main(void) {
    test_valid_ipa_inspect_extract_and_sandbox();
    test_reject_zip_slip_and_path_attacks();
    test_reject_missing_info_plist();
    test_reject_truncated_zip_archives();
    test_reject_bad_macho_and_plist_traversal();
    printf("ALL test_exec_ipa TESTS PASSED (5/5)\n");
    return 0;
}
