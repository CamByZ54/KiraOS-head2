#define _GNU_SOURCE

#include "kira_abi_contract.h"
#include "kira_shader.h"
#include "kira_shot.h"
#include "kira_uad.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* Helper: build a minimal valid ZIP local file header with one filename entry. */
static size_t build_zip_entry(uint8_t *buf, size_t cap, const char *name) {
    size_t nlen = strlen(name);
    if (30U + nlen > cap) {
        return 0U;
    }
    memset(buf, 0, 30U + nlen);
    buf[0] = 'P';
    buf[1] = 'K';
    buf[2] = 0x03U;
    buf[3] = 0x04U;
    buf[4] = 20U; /* version needed */
    buf[26] = (uint8_t)(nlen & 0xFFU);
    buf[27] = (uint8_t)((nlen >> 8) & 0xFFU);
    memcpy(buf + 30U, name, nlen);
    return 30U + nlen;
}

/* Helper: build a minimal valid PE32+ (x86_64) header in memory. */
static size_t build_pe64_buf(uint8_t *buf, size_t cap) {
    if (cap < 128U) {
        return 0U;
    }
    memset(buf, 0, 128U);
    buf[0] = 'M';
    buf[1] = 'Z';
    buf[0x3CU] = 0x40U; /* e_lfanew = 64 */
    buf[0x40U] = 'P';
    buf[0x41U] = 'E';
    buf[0x42U] = 0x00U;
    buf[0x43U] = 0x00U;
    buf[0x44U] = 0x64U; /* IMAGE_FILE_MACHINE_AMD64 (0x8664) */
    buf[0x45U] = 0x86U;
    return 128U;
}

/* Helper: build a minimal ELF64 header (optionally AppImage Type 2). */
static size_t build_elf64_buf(uint8_t *buf, size_t cap, bool appimage) {
    if (cap < 64U) {
        return 0U;
    }
    memset(buf, 0, 64U);
    buf[0] = 0x7FU;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2U; /* ELFCLASS64 */
    buf[5] = 1U; /* ELFDATA2LSB */
    buf[6] = 1U; /* EV_CURRENT */
    if (appimage) {
        buf[8] = 'A';
        buf[9] = 'I';
        buf[10] = 0x02U;
    }
    buf[16] = 2U;    /* ET_EXEC */
    buf[18] = 0x3EU; /* EM_X86_64 */
    return 64U;
}

/* =========================================================================
 * Suite 1: N94 (CST-UAD) — 14-Format Universal App Dispatcher
 * ========================================================================= */
static void test_n94_uad(void) {
    uint8_t buf[1024];

    /* 1. .kira native container */
    memset(buf, 0, 64U);
    memcpy(buf, "KIRA\x01\x00\x00\x00", 8U);
    CHECK(kira_uad_classify_buf(buf, 64U, "hello.kira") == KIRA_FMT_KIRA,
          "N94: classify .kira native magic");

    /* 2. ELF64 */
    size_t elf_len = build_elf64_buf(buf, sizeof(buf), false);
    CHECK(kira_uad_classify_buf(buf, elf_len, "app") == KIRA_FMT_ELF64,
          "N94: classify ELF64 binary");

    /* 3. AppImage Type 2 */
    size_t ai_len = build_elf64_buf(buf, sizeof(buf), true);
    CHECK(kira_uad_classify_buf(buf, ai_len, "tool.AppImage") == KIRA_FMT_APPIMAGE,
          "N94: classify .AppImage (ELF + AI\\x02)");

    /* 4. .deb (ar archive) */
    memset(buf, 0, 64U);
    memcpy(buf, "!<arch>\ndebian-binary", 21U);
    CHECK(kira_uad_classify_buf(buf, 64U, "pkg.deb") == KIRA_FMT_DEB,
          "N94: classify .deb archive");

    /* 5. .rpm */
    memset(buf, 0, 64U);
    buf[0] = 0xEDU; buf[1] = 0xABU; buf[2] = 0xEEU; buf[3] = 0xDBU;
    CHECK(kira_uad_classify_buf(buf, 64U, "pkg.rpm") == KIRA_FMT_RPM,
          "N94: classify .rpm package");

    /* 6. Windows .exe (PE/MZ) */
    size_t pe_len = build_pe64_buf(buf, sizeof(buf));
    CHECK(kira_uad_classify_buf(buf, pe_len, "setup.exe") == KIRA_FMT_WIN_EXE,
          "N94: classify Windows .exe");

    /* 7. Windows .msi (OLE2 CFB) */
    memset(buf, 0, 64U);
    const uint8_t ole2[8] = {0xD0U, 0xCFU, 0x11U, 0xE0U, 0xA1U, 0xB1U, 0x1AU, 0xE1U};
    memcpy(buf, ole2, sizeof(ole2));
    CHECK(kira_uad_classify_buf(buf, 64U, "installer.msi") == KIRA_FMT_WIN_MSI,
          "N94: classify Windows .msi");

    /* 8. Windows .msix (ZIP + AppxManifest.xml) */
    size_t zlen = build_zip_entry(buf, sizeof(buf), "AppxManifest.xml");
    CHECK(kira_uad_classify_buf(buf, zlen, "app.msix") == KIRA_FMT_WIN_MSIX,
          "N94: classify Windows .msix");

    /* 9. Android .apk (ZIP + AndroidManifest.xml) */
    zlen = build_zip_entry(buf, sizeof(buf), "AndroidManifest.xml");
    CHECK(kira_uad_classify_buf(buf, zlen, "game.apk") == KIRA_FMT_ANDROID_APK,
          "N94: classify Android .apk");

    /* 10. Android .aab (ZIP + BundleConfig.pb) */
    zlen = build_zip_entry(buf, sizeof(buf), "BundleConfig.pb");
    CHECK(kira_uad_classify_buf(buf, zlen, "release.aab") == KIRA_FMT_ANDROID_AAB,
          "N94: classify Android .aab");

    /* 11. Android .xapk (ZIP + manifest.json + .apk entry) */
    zlen = build_zip_entry(buf, sizeof(buf), "manifest.json");
    memcpy(buf + zlen, "base.apk", 8U);
    zlen += 8U;
    CHECK(kira_uad_classify_buf(buf, zlen, "bundle.xapk") == KIRA_FMT_ANDROID_XAPK,
          "N94: classify Android .xapk");

    /* 12. macOS .dmg (512-byte UDIF koly trailer) */
    memset(buf, 0, 1024U);
    memcpy(buf + 512U, "koly", 4U);
    CHECK(kira_uad_classify_buf(buf, 1024U, "disk.dmg") == KIRA_FMT_MAC_DMG,
          "N94: classify macOS .dmg (koly trailer)");

    /* 13. macOS .pkg (xar!) */
    memset(buf, 0, 64U);
    memcpy(buf, "xar!", 4U);
    CHECK(kira_uad_classify_buf(buf, 64U, "installer.pkg") == KIRA_FMT_MAC_PKG,
          "N94: classify macOS .pkg (xar!)");

    /* 14. macOS .app (Mach-O 64-bit 0xFEEDFACF) */
    memset(buf, 0, 64U);
    buf[0] = 0xCFU; buf[1] = 0xFAU; buf[2] = 0xEDU; buf[3] = 0xFEU;
    CHECK(kira_uad_classify_buf(buf, 64U, "Editor.app") == KIRA_FMT_MAC_APP,
          "N94: classify macOS .app (Mach-O 64)");

    /* 15. iOS .ipa (ZIP + Payload/) */
    zlen = build_zip_entry(buf, sizeof(buf), "Payload/App.app/Info.plist");
    CHECK(kira_uad_classify_buf(buf, zlen, "mobile.ipa") == KIRA_FMT_IOS_IPA,
          "N94: classify iOS .ipa");

    /* 16. Unknown / NULL / empty buffer */
    CHECK(kira_uad_classify_buf(NULL, 0U, NULL) == KIRA_FMT_UNKNOWN &&
          kira_uad_classify_buf((const uint8_t *)"PLAIN", 5U, "readme.txt") == KIRA_FMT_UNKNOWN,
          "N94: unknown and NULL buffers classify as KIRA_FMT_UNKNOWN");

    /* 17. Format & runtime name accessors */
    CHECK(kira_uad_format_name(KIRA_FMT_ANDROID_APK) != NULL &&
          kira_uad_format_name(KIRA_FMT_ANDROID_APK)[0] != '\0' &&
          kira_uad_runtime_name(KIRA_FMT_WIN_EXE) != NULL &&
          kira_uad_runtime_name(KIRA_FMT_WIN_EXE)[0] != '\0',
          "N94: format_name and runtime_name return non-empty labels");

    /* 18. Zero-TOCTOU classify_fd with UDIF .dmg trailer & preserved offset */
    char tmpl[] = "/tmp/kira_w32_uad_XXXXXX";
    int fd = mkstemp(tmpl);
    CHECK(fd >= 0, "N94: create temp file for classify_fd");
    if (fd >= 0) {
        unlink(tmpl);
        memset(buf, 0, 1024U);
        memcpy(buf + 512U, "koly", 4U);
        ssize_t nw = write(fd, buf, 1024U);
        off_t pos_before = lseek(fd, 17, SEEK_SET);
        kira_uad_format_t fd_fmt = kira_uad_classify_fd(fd, "image.dmg");
        off_t pos_after = lseek(fd, 0, SEEK_CUR);
        CHECK(nw == 1024 && fd_fmt == KIRA_FMT_MAC_DMG &&
              pos_before == 17 && pos_after == 17,
              "N94: classify_fd detects DMG koly trailer without mutating fd offset");
        close(fd);
    }
    CHECK(kira_uad_classify_fd(-1, "bad.elf") == KIRA_FMT_UNKNOWN,
          "N94: classify_fd rejects negative fd");

    /* 19. Monotonic capability attenuation: Cap_eff cannot exceed ceiling */
    kira_exec_envelope_t env;
    int rc = kira_uad_build_envelope(KIRA_FMT_IOS_IPA, true, false,
                                     UINT64_MAX, UINT64_MAX, UINT64_MAX, &env);
    CHECK(rc == 0 &&
          (env.cap_effective & ~env.cap_format_ceiling) == 0ULL &&
          (env.cap_effective & KIRA_UAD_CAP_SYS_HOST_ADMIN) == 0ULL &&
          (env.cap_effective & KIRA_UAD_CAP_EXEC_SUBPROC) == 0ULL,
          "N94: monotonic attenuation clamps Cap_eff to format ceiling and strips HOST_ADMIN");

    /* 20. Exact intersection of profile & ceiling & manifest & user_grant */
    uint64_t prof = KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_AUDIO | KIRA_UAD_CAP_NET_OUTBOUND;
    uint64_t man  = KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY | KIRA_UAD_CAP_NET_OUTBOUND;
    uint64_t usr  = KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_AUDIO | KIRA_UAD_CAP_NET_OUTBOUND;
    rc = kira_uad_build_envelope(KIRA_FMT_ELF64, true, false, prof, man, usr, &env);
    uint64_t expected_eff = prof & env.cap_format_ceiling & man & usr;
    CHECK(rc == 0 && env.cap_effective == expected_eff &&
          env.cap_effective == (KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_NET_OUTBOUND),
          "N94: Cap_eff equals exact 4-way bitwise intersection");

    /* 21. block_foreign_postinst == true for .deb/.rpm/.msi/.pkg */
    kira_exec_envelope_t e_deb, e_rpm, e_msi, e_pkg;
    CHECK(kira_uad_build_envelope(KIRA_FMT_DEB, false, false, prof, man, usr, &e_deb) == 0 &&
          e_deb.block_foreign_postinst &&
          kira_uad_build_envelope(KIRA_FMT_RPM, false, false, prof, man, usr, &e_rpm) == 0 &&
          e_rpm.block_foreign_postinst &&
          kira_uad_build_envelope(KIRA_FMT_WIN_MSI, false, false, prof, man, usr, &e_msi) == 0 &&
          e_msi.block_foreign_postinst &&
          kira_uad_build_envelope(KIRA_FMT_MAC_PKG, false, false, prof, man, usr, &e_pkg) == 0 &&
          e_pkg.block_foreign_postinst,
          "N94: block_foreign_postinst is true for .deb, .rpm, .msi, .pkg");

    /* 22. block_foreign_postinst == false for .kira and ELF64 */
    kira_exec_envelope_t e_kira, e_elf;
    CHECK(kira_uad_build_envelope(KIRA_FMT_KIRA, true, false, prof, man, usr, &e_kira) == 0 &&
          !e_kira.block_foreign_postinst &&
          kira_uad_build_envelope(KIRA_FMT_ELF64, true, false, prof, man, usr, &e_elf) == 0 &&
          !e_elf.block_foreign_postinst,
          "N94: block_foreign_postinst is false for .kira and ELF64");

    /* 23. Hybrid tiering: trusted native -> Disposable Capsule */
    CHECK(e_kira.tier == KIRA_TIER_CAPSULE_DISPOSABLE &&
          e_elf.tier == KIRA_TIER_CAPSULE_DISPOSABLE,
          "N94: trusted native .kira/ELF64 routes to Disposable Capsule");

    /* 24. Hybrid tiering: force_microvm == true -> Disposable MicroVM */
    kira_exec_envelope_t e_forced;
    CHECK(kira_uad_build_envelope(KIRA_FMT_KIRA, true, true, prof, man, usr, &e_forced) == 0 &&
          e_forced.tier == KIRA_TIER_MICROVM_DISPOSABLE,
          "N94: force_microvm routes even trusted .kira to Disposable MicroVM");

    /* 25. Hybrid tiering: untrusted foreign binary -> Disposable MicroVM */
    kira_exec_envelope_t e_exe;
    CHECK(kira_uad_build_envelope(KIRA_FMT_WIN_EXE, false, false, prof, man, usr, &e_exe) == 0 &&
          e_exe.tier == KIRA_TIER_MICROVM_DISPOSABLE,
          "N94: untrusted foreign .exe routes to Disposable MicroVM");

    /* 26. Invalid envelope arguments return -EINVAL */
    CHECK(kira_uad_build_envelope(KIRA_FMT_UNKNOWN, true, false, prof, man, usr, &env) == -EINVAL &&
          kira_uad_build_envelope(KIRA_FMT_KIRA, true, false, prof, man, usr, NULL) == -EINVAL,
          "N94: build_envelope rejects KIRA_FMT_UNKNOWN and NULL out with -EINVAL");

    /* 27. Built-in Wave 32 self-test */
    CHECK(kira_uad_w32_selftest() == 0,
          "N94: kira_uad_w32_selftest() passes");
}

/* =========================================================================
 * Suite 2: N98 (Kira-Shot) — Zero-Execution Binary Inspector
 * ========================================================================= */
static void test_n98_shot(void) {
    uint8_t buf[1024];
    kira_shot_card_t card;

    /* 28. Valid PE inspection */
    size_t pe_len = build_pe64_buf(buf, sizeof(buf));
    int rc = kira_shot_inspect_buf(buf, pe_len, "app.exe", &card);
    CHECK(rc == 0 && card.magic == KIRA_SHOT_MAGIC &&
          strcmp(card.format_label, "pe-exe") == 0 &&
          card.file_size == pe_len &&
          !card.polyglot_detected && !card.path_traversal_detected,
          "N98: valid PE64 inspection succeeds cleanly");

    /* 29. Valid ELF64 inspection */
    size_t elf_len = build_elf64_buf(buf, sizeof(buf), false);
    rc = kira_shot_inspect_buf(buf, elf_len, "daemon", &card);
    CHECK(rc == 0 && card.magic == KIRA_SHOT_MAGIC &&
          strcmp(card.format_label, "elf") == 0 &&
          !card.polyglot_detected && !card.recommended_microvm,
          "N98: valid ELF64 inspection succeeds cleanly");

    /* 30. Valid APK inspection */
    size_t apk_len = build_zip_entry(buf, sizeof(buf), "AndroidManifest.xml");
    rc = kira_shot_inspect_buf(buf, apk_len, "client.apk", &card);
    CHECK(rc == 0 && strcmp(card.format_label, "apk") == 0 &&
          !card.polyglot_detected && !card.path_traversal_detected,
          "N98: valid APK inspection succeeds cleanly");

    /* 31. Valid DMG inspection */
    memset(buf, 0, 1024U);
    memcpy(buf + 512U, "koly", 4U);
    rc = kira_shot_inspect_buf(buf, 1024U, "installer.dmg", &card);
    CHECK(rc == 0 && strcmp(card.format_label, "dmg") == 0 &&
          !card.polyglot_detected && !card.path_traversal_detected,
          "N98: valid DMG inspection succeeds cleanly");

    /* 32. Valid PDF inspection */
    const char *pdf = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    rc = kira_shot_inspect_buf((const uint8_t *)pdf, strlen(pdf), "invoice.pdf", &card);
    CHECK(rc == 0 && strcmp(card.format_label, "pdf") == 0 &&
          !card.polyglot_detected && !card.recommended_microvm,
          "N98: valid PDF inspection succeeds cleanly");

    /* 33. Polyglot trap: .pdf filename with MZ executable header */
    pe_len = build_pe64_buf(buf, sizeof(buf));
    rc = kira_shot_inspect_buf(buf, pe_len, "quarterly_report.pdf", &card);
    CHECK(rc == 0 && card.polyglot_detected &&
          card.recommended_microvm && card.risk_score >= 90U,
          "N98: polyglot .pdf-with-MZ trap flags polyglot and recommends MicroVM");

    /* 34. Path traversal trap: ZIP containing ../ entry */
    size_t trav_len = build_zip_entry(buf, sizeof(buf), "../../etc/passwd");
    rc = kira_shot_inspect_buf(buf, trav_len, "archive.zip", &card);
    CHECK(rc == 0 && card.path_traversal_detected &&
          card.recommended_microvm && card.risk_score >= 90U,
          "N98: ZIP '../' path traversal trap flagged and recommends MicroVM");

    /* 35. Combined polyglot (.pdf hint) + ZIP path traversal -> risk_score == 100 */
    rc = kira_shot_inspect_buf(buf, trav_len, "tricky.pdf", &card);
    CHECK(rc == 0 && card.polyglot_detected && card.path_traversal_detected &&
          card.risk_score == 100U && card.recommended_microvm,
          "N98: combined polyglot + path traversal escalates risk_score to 100");

    /* 36. > 4 MiB buffer rejection returns -EFBIG */
    rc = kira_shot_inspect_buf(buf, (size_t)KIRA_SHOT_MAX_INSPECT_BYTES + 1U,
                               "huge.bin", &card);
    CHECK(rc == -EFBIG,
          "N98: buffer > 4 MiB rejected with -EFBIG");

    /* 37. Invalid arguments return -EINVAL */
    CHECK(kira_shot_inspect_buf(NULL, 16U, "a.bin", &card) == -EINVAL &&
          kira_shot_inspect_buf(buf, 0U, "a.bin", &card) == -EINVAL &&
          kira_shot_inspect_buf(buf, 16U, "a.bin", NULL) == -EINVAL &&
          kira_shot_inspect_fd(-1, "a.bin", &card) == -EINVAL,
          "N98: NULL/zero/negative-fd arguments return -EINVAL");

    /* 38. Valid inspect_fd on temp ELF file */
    char tmpl[] = "/tmp/kira_w32_shot_XXXXXX";
    int fd = mkstemp(tmpl);
    CHECK(fd >= 0, "N98: create temp file for inspect_fd");
    if (fd >= 0) {
        unlink(tmpl);
        elf_len = build_elf64_buf(buf, sizeof(buf), false);
        ssize_t nw = write(fd, buf, elf_len);
        rc = kira_shot_inspect_fd(fd, "sample.elf", &card);
        CHECK(nw == (ssize_t)elf_len && rc == 0 &&
              strcmp(card.format_label, "elf") == 0 &&
              card.file_size == elf_len,
              "N98: inspect_fd inspects ELF64 file accurately");

        /* 39. inspect_fd > 4 MiB returns -EFBIG */
        int trc = ftruncate(fd, (off_t)KIRA_SHOT_MAX_INSPECT_BYTES + 1);
        rc = kira_shot_inspect_fd(fd, "oversized.bin", &card);
        CHECK(trc == 0 && rc == -EFBIG,
              "N98: inspect_fd > 4 MiB rejected with -EFBIG");
        close(fd);
    }

    /* 40. Built-in Wave 32 self-test */
    CHECK(kira_shot_w32_selftest() == 0,
          "N98: kira_shot_w32_selftest() passes");
}

/* =========================================================================
 * Suite 3: N100 (CAP-ICD / MNSV) — Multi-API GPU ICD Policy & Vault Keys
 * ========================================================================= */
static void test_n100_shader(void) {
    /* 41-43. New Wave 32 graphics API enum labels */
    const char *s_and = kira_shader_api_str(KIRA_SHADER_API_ANDROID_VK);
    const char *s_mtl = kira_shader_api_str(KIRA_SHADER_API_METAL_VK);
    const char *s_znk = kira_shader_api_str(KIRA_SHADER_API_ZINK_GL);
    CHECK(s_and != NULL && s_and[0] != '\0' && strcmp(s_and, "unknown") != 0,
          "N100: KIRA_SHADER_API_ANDROID_VK has valid canonical string");
    CHECK(s_mtl != NULL && s_mtl[0] != '\0' && strcmp(s_mtl, "unknown") != 0,
          "N100: KIRA_SHADER_API_METAL_VK has valid canonical string");
    CHECK(s_znk != NULL && s_znk[0] != '\0' && strcmp(s_znk, "unknown") != 0,
          "N100: KIRA_SHADER_API_ZINK_GL has valid canonical string");
    CHECK(strcmp(s_and, s_mtl) != 0 && strcmp(s_mtl, s_znk) != 0 &&
          strcmp(s_and, s_znk) != 0,
          "N100: ANDROID_VK, METAL_VK, ZINK_GL string labels are pairwise distinct");

    /* 44. Deterministic 256-bit vault key derivation */
    uint8_t k_a1[32], k_a2[32], k_cap2[32];
    uint8_t k_mtl[32], k_znk[32], k_vk[32];
    uint8_t k_drv[32], k_spirv[32];
    int rc1 = kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ANDROID_VK,
                                            0x1002U, 240200U,
                                            0xAAAABBBBCCCCDDDDULL,
                                            0x1122334455667788ULL, k_a1);
    int rc2 = kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ANDROID_VK,
                                            0x1002U, 240200U,
                                            0xAAAABBBBCCCCDDDDULL,
                                            0x1122334455667788ULL, k_a2);
    CHECK(rc1 == 0 && rc2 == 0 && memcmp(k_a1, k_a2, 32U) == 0,
          "N100: vault key derivation is deterministic");

    /* 45. Cross-capsule isolation: different capsule IDs never collide */
    CHECK(kira_shader_compute_vault_key(102U, KIRA_SHADER_API_ANDROID_VK,
                                        0x1002U, 240200U,
                                        0xAAAABBBBCCCCDDDDULL,
                                        0x1122334455667788ULL, k_cap2) == 0 &&
          memcmp(k_a1, k_cap2, 32U) != 0,
          "N100: distinct capsule_ids produce domain-separated 256-bit vault keys");

    /* 46. Cross-API isolation: ANDROID_VK vs METAL_VK vs ZINK_GL vs VULKAN */
    CHECK(kira_shader_compute_vault_key(101U, KIRA_SHADER_API_METAL_VK,
                                        0x1002U, 240200U,
                                        0xAAAABBBBCCCCDDDDULL,
                                        0x1122334455667788ULL, k_mtl) == 0 &&
          kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ZINK_GL,
                                        0x1002U, 240200U,
                                        0xAAAABBBBCCCCDDDDULL,
                                        0x1122334455667788ULL, k_znk) == 0 &&
          kira_shader_compute_vault_key(101U, KIRA_SHADER_API_VULKAN,
                                        0x1002U, 240200U,
                                        0xAAAABBBBCCCCDDDDULL,
                                        0x1122334455667788ULL, k_vk) == 0 &&
          memcmp(k_a1, k_mtl, 32U) != 0 &&
          memcmp(k_a1, k_znk, 32U) != 0 &&
          memcmp(k_a1, k_vk, 32U) != 0 &&
          memcmp(k_mtl, k_znk, 32U) != 0 &&
          memcmp(k_mtl, k_vk, 32U) != 0 &&
          memcmp(k_znk, k_vk, 32U) != 0,
          "N100: distinct API origins (ANDROID_VK/METAL_VK/ZINK_GL/VULKAN) never collide");

    /* 47. Driver version & SPIR-V hash sensitivity */
    CHECK(kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ANDROID_VK,
                                        0x1002U, 240201U,
                                        0xAAAABBBBCCCCDDDDULL,
                                        0x1122334455667788ULL, k_drv) == 0 &&
          memcmp(k_a1, k_drv, 32U) != 0 &&
          kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ANDROID_VK,
                                        0x1002U, 240200U,
                                        0xAAAABBBBCCCCDDDEULL,
                                        0x1122334455667788ULL, k_spirv) == 0 &&
          memcmp(k_a1, k_spirv, 32U) != 0,
          "N100: driver_ver and spirv_hash changes alter 256-bit vault key");

    /* 48. NULL out_key returns -EINVAL */
    CHECK(kira_shader_compute_vault_key(101U, KIRA_SHADER_API_ANDROID_VK,
                                        0x1002U, 240200U, 1ULL, 2ULL, NULL) == -EINVAL,
          "N100: compute_vault_key rejects NULL out_key with -EINVAL");

    /* 49. Hardware ICD within VRAM cap succeeds */
    kira_icd_policy_t pol = {
        .capsule_id              = 101U,
        .api_origin              = KIRA_SHADER_API_METAL_VK,
        .vendor_id               = 0x1002U,
        .driver_ver              = 240200U,
        .allow_software_fallback = false,
        .max_vram_mb             = 2048U
    };
    CHECK(kira_shader_icd_policy_check(&pol, false, 1024U) == 0 &&
          kira_shader_icd_policy_check(&pol, false, 2048U) == 0,
          "N100: hardware ICD within and at exact VRAM cap passes");

    /* 50. Silent llvmpipe (software ICD) rejected with -EPERM */
    CHECK(kira_shader_icd_policy_check(&pol, true, 256U) == -EPERM,
          "N100: silent llvmpipe software fallback rejected with -EPERM");

    /* 51. Explicit software fallback allowed when policy permits it */
    kira_icd_policy_t sw_pol = pol;
    sw_pol.allow_software_fallback = true;
    CHECK(kira_shader_icd_policy_check(&sw_pol, true, 512U) == 0,
          "N100: software ICD allowed when allow_software_fallback == true");

    /* 52. VRAM cap overflow rejected with -ENOMEM */
    CHECK(kira_shader_icd_policy_check(&pol, false, 2049U) == -ENOMEM &&
          kira_shader_icd_policy_check(&sw_pol, true, 4096U) == -ENOMEM,
          "N100: VRAM cap overflow rejected with -ENOMEM");

    /* 53. NULL ICD policy returns -EINVAL */
    CHECK(kira_shader_icd_policy_check(NULL, false, 256U) == -EINVAL,
          "N100: icd_policy_check rejects NULL policy with -EINVAL");

    /* 54. Built-in Wave 32 self-test */
    CHECK(kira_shader_w32_selftest() == 0,
          "N100: kira_shader_w32_selftest() passes");
}

/* =========================================================================
 * Suite 4: N102 (Kira-ABIContract) — 128-Byte Binary ABI Contract
 * ========================================================================= */
_Static_assert(sizeof(kira_abi_contract_t) == 128U,
               "test_w32: kira_abi_contract_t must be exactly 128 bytes");

static void test_n102_abi_contract(void) {
    /* 55. Runtime sizeof and note type check */
    CHECK(sizeof(kira_abi_contract_t) == 128U &&
          KIRA_ABICONT_NOTE_TYPE == 0x4B495241U,
          "N102: kira_abi_contract_t is 128 bytes with note type 0x4B495241");

    /* 56. Distinct hardening flag bits */
    uint32_t all_flags = KIRA_ABI_FLAG_BIND_NOW |
                         KIRA_ABI_FLAG_CET_IBT |
                         KIRA_ABI_FLAG_CET_SHSTK |
                         KIRA_ABI_FLAG_STACK_CLASH |
                         KIRA_ABI_FLAG_AUTO_ZERO_INIT |
                         KIRA_ABI_FLAG_GC_SECTIONS;
    CHECK(all_flags == 0x3FU,
          "N102: all 6 ABI hardening flags occupy distinct low bits 0..5");

    kira_abi_contract_t c;
    memset(&c, 0, sizeof(c));
    memcpy(c.magic, KIRA_ABICONT_MAGIC, 8U);
    memcpy(c.binary_id, "kira-run", 8U);
    c.contract_ver    = 1U;
    c.hardening_flags = all_flags;
    c.max_elf_bytes   = 2097152U;
    c.max_bss_bytes   = 65536U;
    c.max_und_dynsyms = 128U;

    /* 57. Valid contract passes */
    CHECK(kira_abi_contract_validate(&c, 1000000U, 8192U, 42U) == 0,
          "N102: valid contract within budgets passes");

    /* 58. Exact budget boundaries pass */
    CHECK(kira_abi_contract_validate(&c, c.max_elf_bytes,
                                     c.max_bss_bytes,
                                     c.max_und_dynsyms) == 0,
          "N102: exact ELF/BSS/dynsym budget boundary passes");

    /* 59. NULL contract fails with -EINVAL */
    CHECK(kira_abi_contract_validate(NULL, 0U, 0U, 0U) == -EINVAL,
          "N102: NULL contract fails with -EINVAL");

    /* 60. Bad magic fails with -EINVAL */
    kira_abi_contract_t bad_magic = c;
    bad_magic.magic[7] = '2';
    CHECK(kira_abi_contract_validate(&bad_magic, 1024U, 1024U, 1U) == -EINVAL,
          "N102: bad magic fails with -EINVAL");

    /* 61. Missing BIND_NOW fails with -EPERM */
    kira_abi_contract_t no_bind = c;
    no_bind.hardening_flags &= ~KIRA_ABI_FLAG_BIND_NOW;
    CHECK(kira_abi_contract_validate(&no_bind, 1024U, 1024U, 1U) == -EPERM,
          "N102: missing BIND_NOW fails with -EPERM");

    /* 62. ELF byte budget overflow fails with -E2BIG */
    CHECK(kira_abi_contract_validate(&c, c.max_elf_bytes + 1U, 0U, 0U) == -E2BIG,
          "N102: ELF byte budget overflow fails with -E2BIG");

    /* 63. BSS byte budget overflow fails with -E2BIG */
    CHECK(kira_abi_contract_validate(&c, 0U, c.max_bss_bytes + 1U, 0U) == -E2BIG,
          "N102: BSS byte budget overflow fails with -E2BIG");

    /* 64. Undefined dynsym budget overflow fails with -E2BIG */
    CHECK(kira_abi_contract_validate(&c, 0U, 0U, c.max_und_dynsyms + 1U) == -E2BIG,
          "N102: undefined dynsym budget overflow fails with -E2BIG");

    /* 65. Built-in Wave 32 self-test */
    CHECK(kira_abi_contract_w32_selftest() == 0,
          "N102: kira_abi_contract_w32_selftest() passes");
}

int main(void) {
    printf("=== KiraOS Wave 32 (RFC-W32: N94/N98/N100/N102) Unit Test Suite ===\n");
    test_n94_uad();
    test_n98_shot();
    test_n100_shader();
    test_n102_abi_contract();
    printf("\nSummary: %d passed, %d failed (total %d)\n",
           g_pass, g_fail, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
