#define _POSIX_C_SOURCE 200809L

#include "kira_mac_bundle.h"
#include "kira_plist.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, name) do { \
    if (cond) { \
        g_pass++; \
        printf("  [PASS] %s\n", (name)); \
    } else { \
        g_fail++; \
        printf("  [FAIL] %s (line %d)\n", (name), __LINE__); \
    } \
} while (0)

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static int write_file_bytes(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, data, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static void test_xml_plist(void) {
    static const char xml_ok[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n"
        "<dict>\n"
        "  <key>CFBundleIdentifier</key>\n"
        "  <string>com.kiraos.StudioApp</string>\n"
        "  <key>CFBundleExecutable</key>\n"
        "  <string>StudioApp</string>\n"
        "  <key>CFBundleShortVersionString</key>\n"
        "  <string>2.5.1</string>\n"
        "  <key>LSMinimumSystemVersion</key>\n"
        "  <string>13.0</string>\n"
        "  <key>NSHighResolutionCapable</key>\n"
        "  <true/>\n"
        "  <key>Nested</key>\n"
        "  <array><dict><key>k</key><string>v</string></dict></array>\n"
        "</dict>\n"
        "</plist>\n";

    kira_plist_info_t info;
    int rc = kira_plist_parse_buf((const uint8_t *)xml_ok, sizeof(xml_ok) - 1u, &info);
    CHECK(rc == KIRA_PLIST_OK, "xml_plist_positive_parse");
    CHECK(!info.is_binary && info.entry_count == 6u, "xml_plist_positive_meta");
    CHECK(strcmp(info.bundle_id, "com.kiraos.StudioApp") == 0 &&
          strcmp(info.executable, "StudioApp") == 0 &&
          strcmp(info.short_version, "2.5.1") == 0 &&
          strcmp(info.min_os_version, "13.0") == 0,
          "xml_plist_positive_fields");

    /* Truncated XML */
    rc = kira_plist_parse_buf((const uint8_t *)xml_ok, 48u, &info);
    CHECK(rc != KIRA_PLIST_OK, "xml_plist_truncated_rejected");

    /* Nesting depth > 32 */
    char deep[4096];
    size_t pos = 0;
    pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "<plist><dict><key>x</key>");
    for (int i = 0; i < 35; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "<array>");
    }
    for (int i = 0; i < 35; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "</array>");
    }
    pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "</dict></plist>");
    rc = kira_plist_parse_buf((const uint8_t *)deep, pos, &info);
    CHECK(rc == KIRA_PLIST_ERR_DEPTH, "xml_plist_depth_exceeded_rejected");
}

static void test_bplist00(void) {
    /* Build a valid bplist00 with 4 key-value pairs (9 objects: 1 dict + 4 keys + 4 vals) */
    uint8_t buf[512];
    uint16_t offs[9];
    size_t pos = 0;
    memcpy(buf + pos, "bplist00", 8u); pos += 8u;

    /* obj 0: dict with 4 entries */
    offs[0] = (uint16_t)pos;
    buf[pos++] = 0xD4;
    buf[pos++] = 1; buf[pos++] = 2; buf[pos++] = 3; buf[pos++] = 4; /* keys */
    buf[pos++] = 5; buf[pos++] = 6; buf[pos++] = 7; buf[pos++] = 8; /* vals */

    const char *strs[8] = {
        "CFBundleIdentifier",
        "CFBundleExecutable",
        "CFBundleShortVersionString",
        "MinimumOSVersion",
        "com.kiraos.ios.Demo",
        "DemoBin",
        "3.1.0",
        "16.4"
    };
    for (int i = 0; i < 8; i++) {
        offs[i + 1] = (uint16_t)pos;
        size_t slen = strlen(strs[i]);
        if (slen < 15u) {
            buf[pos++] = (uint8_t)(0x50u | slen);
        } else {
            buf[pos++] = 0x5Fu;
            buf[pos++] = 0x10u;
            buf[pos++] = (uint8_t)slen;
        }
        memcpy(buf + pos, strs[i], slen);
        pos += slen;
    }

    uint64_t off_table = (uint64_t)pos;
    for (int i = 0; i < 9; i++) {
        buf[pos++] = (uint8_t)(offs[i] >> 8);
        buf[pos++] = (uint8_t)(offs[i] & 0xFFu);
    }

    memset(buf + pos, 0, 32u);
    buf[pos + 6] = 2u; /* offset_int_size */
    buf[pos + 7] = 1u; /* object_ref_size */
    put_be64(buf + pos + 8,  9u);
    put_be64(buf + pos + 16, 0u);
    put_be64(buf + pos + 24, off_table);
    pos += 32u;

    kira_plist_info_t info;
    int rc = kira_plist_parse_buf(buf, pos, &info);
    CHECK(rc == KIRA_PLIST_OK, "bplist00_positive_parse");
    CHECK(info.is_binary && info.entry_count == 4u, "bplist00_positive_meta");
    CHECK(strcmp(info.bundle_id, "com.kiraos.ios.Demo") == 0 &&
          strcmp(info.executable, "DemoBin") == 0 &&
          strcmp(info.short_version, "3.1.0") == 0 &&
          strcmp(info.min_os_version, "16.4") == 0,
          "bplist00_positive_fields");

    /* Adversarial 1: truncated bplist00 */
    rc = kira_plist_parse_buf(buf, 30u, &info);
    CHECK(rc == KIRA_PLIST_ERR_TRUNCATED, "bplist00_truncated_rejected");

    /* Adversarial 2: overflow num_objects in trailer */
    uint8_t bad_ovf[512];
    memcpy(bad_ovf, buf, pos);
    put_be64(bad_ovf + (pos - 32u) + 8u, UINT64_MAX);
    rc = kira_plist_parse_buf(bad_ovf, pos, &info);
    CHECK(rc == KIRA_PLIST_ERR_OVERFLOW, "bplist00_num_objects_overflow_rejected");

    /* Adversarial 3: cyclic/infinite depth bplist00 (dict references itself) */
    static const uint8_t cyc[] = {
        'b','p','l','i','s','t','0','0',
        0xD1, 0x00, 0x00, /* obj 0 @ 8: dict(1) pointing to self */
        0x08,             /* offset table @ 11 */
        0,0,0,0,0,0, 1, 1,
        0,0,0,0,0,0,0,1,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,11
    };
    rc = kira_plist_parse_buf(cyc, sizeof(cyc), &info);
    CHECK(rc == KIRA_PLIST_ERR_DEPTH, "bplist00_cycle_depth_rejected");
}

static void test_app_bundle(void) {
    char tmpdir[] = "/tmp/kira_w33_bundle_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL, "bundle_mkdtemp");

    char app_dir[256], contents_dir[256], macos_dir[256], cs_dir[256];
    char plist_path[256], exec_path[256], cr_path[256], outside_path[256];

    snprintf(app_dir, sizeof(app_dir), "%s/Demo.app", tmpdir);
    snprintf(contents_dir, sizeof(contents_dir), "%s/Demo.app/Contents", tmpdir);
    snprintf(macos_dir, sizeof(macos_dir), "%s/Demo.app/Contents/MacOS", tmpdir);
    snprintf(cs_dir, sizeof(cs_dir), "%s/Demo.app/Contents/_CodeSignature", tmpdir);
    snprintf(plist_path, sizeof(plist_path), "%s/Demo.app/Contents/Info.plist", tmpdir);
    snprintf(exec_path, sizeof(exec_path), "%s/Demo.app/Contents/MacOS/DemoExec", tmpdir);
    snprintf(cr_path, sizeof(cr_path), "%s/Demo.app/Contents/_CodeSignature/CodeResources", tmpdir);
    snprintf(outside_path, sizeof(outside_path), "%s/outside_secret", tmpdir);

    mkdir(app_dir, 0755);
    mkdir(contents_dir, 0755);
    mkdir(macos_dir, 0755);
    mkdir(cs_dir, 0755);

    static const char good_plist[] =
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.DemoApp</string>"
        "<key>CFBundleExecutable</key><string>DemoExec</string>"
        "<key>CFBundleShortVersionString</key><string>1.0.0</string>"
        "<key>LSMinimumSystemVersion</key><string>14.2</string>"
        "</dict></plist>";
    static const uint8_t fake_macho[16] = { 0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    static const char fake_cr[] = "<plist><dict/></plist>";

    write_file_bytes(plist_path, good_plist, sizeof(good_plist) - 1u);
    write_file_bytes(exec_path, fake_macho, sizeof(fake_macho));
    write_file_bytes(cr_path, fake_cr, sizeof(fake_cr) - 1u);
    write_file_bytes(outside_path, "SECRET", 6u);

    /* 1. Positive signed, non-quarantined bundle -> ALLOW */
    kira_mac_bundle_info_t binfo;
    int rc = kira_mac_bundle_verify(app_dir, false, &binfo);
    CHECK(rc == KIRA_BUNDLE_OK, "bundle_positive_verify");
    CHECK(binfo.has_code_signature && !binfo.is_quarantined &&
          binfo.exec_size == 16u && binfo.gk_decision == KIRA_GK_ALLOW,
          "bundle_positive_gk_allow");

    /* 2. Signed + quarantined -> QUARANTINE */
    rc = kira_mac_bundle_verify(app_dir, true, &binfo);
    CHECK(rc == KIRA_BUNDLE_OK && binfo.gk_decision == KIRA_GK_QUARANTINE,
          "bundle_signed_quarantined_gk_quarantine");

    /* 3. Unsigned + quarantined -> DENY */
    unlink(cr_path);
    rc = kira_mac_bundle_verify(app_dir, true, &binfo);
    CHECK(rc == KIRA_BUNDLE_OK && !binfo.has_code_signature &&
          binfo.gk_decision == KIRA_GK_DENY,
          "bundle_unsigned_quarantined_gk_deny");

    /* 4. Adversarial: symlink escaping bundle for executable */
    unlink(exec_path);
    CHECK(symlink(outside_path, exec_path) == 0, "bundle_create_escape_symlink");
    rc = kira_mac_bundle_verify(app_dir, false, &binfo);
    CHECK(rc == KIRA_BUNDLE_ERR_SYMLINK, "bundle_symlink_escape_rejected");

    /* 5. Adversarial: path traversal in CFBundleExecutable */
    static const char trav_plist[] =
        "<plist><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.Evil</string>"
        "<key>CFBundleExecutable</key><string>../../outside_secret</string>"
        "</dict></plist>";
    write_file_bytes(plist_path, trav_plist, sizeof(trav_plist) - 1u);
    rc = kira_mac_bundle_verify(app_dir, false, &binfo);
    CHECK(rc == KIRA_BUNDLE_ERR_TRAVERSAL, "bundle_exec_traversal_rejected");

    /* 6. Adversarial: missing Info.plist */
    unlink(plist_path);
    rc = kira_mac_bundle_verify(app_dir, false, &binfo);
    CHECK(rc == KIRA_BUNDLE_ERR_MISSING, "bundle_missing_plist_rejected");

    /* Cleanup */
    unlink(exec_path);
    unlink(outside_path);
    rmdir(cs_dir);
    rmdir(macos_dir);
    rmdir(contents_dir);
    rmdir(app_dir);
    rmdir(tmpdir);
}

static void test_dmg_koly(void) {
    uint8_t koly[KIRA_DMG_KOLY_SIZE];
    memset(koly, 0, sizeof(koly));
    put_be32(koly + 0,   KIRA_DMG_KOLY_MAGIC);
    put_be32(koly + 4,   KIRA_DMG_KOLY_VERSION);
    put_be32(koly + 8,   KIRA_DMG_KOLY_SIZE);
    put_be32(koly + 12,  1u);
    put_be64(koly + 24,  0u);
    put_be64(koly + 32,  65536u);
    put_be64(koly + 40,  0u);
    put_be64(koly + 48,  0u);
    put_be32(koly + 56,  1u);
    put_be32(koly + 60,  1u);
    put_be64(koly + 216, 65536u);
    put_be64(koly + 224, 4096u);
    put_be64(koly + 492, 2048u);

    uint64_t fsize = 65536u + 4096u + 512u;
    kira_dmg_koly_t parsed;
    int rc = kira_dmg_parse_koly(koly, fsize, &parsed);
    CHECK(rc == KIRA_BUNDLE_OK, "dmg_koly_positive_parse");
    CHECK(parsed.signature == KIRA_DMG_KOLY_MAGIC &&
          parsed.version == 4u &&
          parsed.data_fork_length == 65536u &&
          parsed.xml_offset == 65536u &&
          parsed.xml_length == 4096u &&
          parsed.sector_count == 2048u,
          "dmg_koly_positive_fields");

    /* Adversarial: bad magic */
    koly[0] = 'X';
    CHECK(kira_dmg_parse_koly(koly, fsize, &parsed) == KIRA_BUNDLE_ERR_FORMAT,
          "dmg_koly_bad_magic_rejected");
    koly[0] = 'k';

    /* Adversarial: xml_offset + xml_length exceeds trailer */
    put_be64(koly + 224, 4097u);
    CHECK(kira_dmg_parse_koly(koly, fsize, &parsed) == KIRA_BUNDLE_ERR_OVERFLOW,
          "dmg_koly_xml_overflow_rejected");
    put_be64(koly + 224, 4096u);

    /* Adversarial: sector_count overflow */
    put_be64(koly + 492, UINT64_MAX);
    CHECK(kira_dmg_parse_koly(koly, fsize, &parsed) == KIRA_BUNDLE_ERR_OVERFLOW,
          "dmg_koly_sector_overflow_rejected");
}

static void put_le32_local(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void test_macho_slice_error_zeroing(void) {
    /* Fat Mach-O with valid ARM64 slice 0 followed by overlapping X86_64 slice 1 */
    uint8_t fat[192];
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0u,  0xCAFEBABEu); /* FAT_MAGIC */
    put_be32(fat + 4u,  2u);          /* nfat_arch */
    put_be32(fat + 8u,  KIRA_MACHO_CPU_ARM64);
    put_be32(fat + 16u, 64u);
    put_be32(fat + 20u, 80u);
    put_be32(fat + 28u, KIRA_MACHO_CPU_X86_64);
    put_be32(fat + 36u, 80u);         /* overlaps slice 0 [64..144) */
    put_be32(fat + 40u, 48u);

    /* Valid ARM64 Mach-O header + LC_CODE_SIGNATURE at offset 64 */
    put_le32_local(fat + 64u,  0xFEEDFACFu);
    put_le32_local(fat + 68u,  KIRA_MACHO_CPU_ARM64);
    put_le32_local(fat + 80u,  1u);         /* ncmds */
    put_le32_local(fat + 84u,  16u);        /* sizeofcmds */
    put_le32_local(fat + 96u,  0x1Du);      /* LC_CODE_SIGNATURE */
    put_le32_local(fat + 100u, 16u);
    put_le32_local(fat + 104u, 48u);
    put_le32_local(fat + 108u, 16u);

    kira_mac_macho_slice_t sl;
    memset(&sl, 0xA5, sizeof(sl));
    int rc = kira_mac_bundle_select_macho_slice(fat, sizeof(fat),
                                                KIRA_MACHO_CPU_ARM64, true, &sl);
    CHECK(rc == KIRA_BUNDLE_ERR_FORMAT, "fat_overlap_after_valid_slice_rejected");
    CHECK(sl.cputype == 0u && sl.offset == 0u && sl.size == 0u && !sl.has_code_signature,
          "fat_overlap_zeroes_out_slice");

    /* Unsigned single-arch Mach-O rejected when require_codesign == true */
    uint8_t single[64];
    memset(single, 0, sizeof(single));
    put_le32_local(single + 0u, 0xFEEDFACFu);
    put_le32_local(single + 4u, KIRA_MACHO_CPU_ARM64);
    memset(&sl, 0x5A, sizeof(sl));
    rc = kira_mac_bundle_select_macho_slice(single, sizeof(single),
                                            KIRA_MACHO_CPU_ARM64, true, &sl);
    CHECK(rc == KIRA_BUNDLE_ERR_FORMAT, "unsigned_slice_require_codesign_rejected");
    CHECK(sl.cputype == 0u && sl.offset == 0u && sl.size == 0u && !sl.has_code_signature,
          "unsigned_slice_zeroes_out_slice");
}

int main(void) {
    printf("=== Wave 33 Team 3A: macOS/iOS Plist & Bundle Tests ===\n");
    CHECK(kira_plist_selftest() == 0, "kira_plist_selftest");
    CHECK(kira_mac_bundle_selftest() == 0, "kira_mac_bundle_selftest");

    test_xml_plist();
    test_bplist00();
    test_app_bundle();
    test_dmg_koly();
    test_macho_slice_error_zeroing();

    printf("Summary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
