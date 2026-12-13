#include "kira_mime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do {                                              \
    if (!(cond)) {                                                          \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
        g_failed++;                                                         \
        return;                                                             \
    }                                                                       \
} while (0)

#define ASSERT_EQ_INT(a, b) do {                                            \
    int _va = (int)(a), _vb = (int)(b);                                     \
    if (_va != _vb) {                                                       \
        fprintf(stderr, "FAIL [%s:%d]: %s (%d) != %s (%d)\n",               \
                __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        g_failed++;                                                         \
        return;                                                             \
    }                                                                       \
} while (0)

#define ASSERT_EQ_STR(a, b) do {                                            \
    const char *_sa = (a), *_sb = (b);                                      \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) {              \
        fprintf(stderr, "FAIL [%s:%d]: %s (\"%s\") != %s (\"%s\")\n",       \
                __FILE__, __LINE__, #a, _sa ? _sa : "(null)",               \
                #b, _sb ? _sb : "(null)");                                  \
        g_failed++;                                                         \
        return;                                                             \
    }                                                                       \
} while (0)

#define RUN_TEST(fn) do {                                                   \
    int _before = g_failed;                                                 \
    fn();                                                                   \
    if (g_failed == _before) {                                              \
        g_passed++;                                                         \
        printf("  [PASS] %s\n", #fn);                                       \
    }                                                                       \
} while (0)

/* -------------------------------------------------------------------------
 * Individual format tests
 * ------------------------------------------------------------------------- */
static void test_elf64_and_elf32(void) {
    uint8_t elf64[16] = {
        0x7F, 'E', 'L', 'F', 2, 1, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0
    };
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(elf64, sizeof(elf64), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_ELF64);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_EXECUTABLE);
    ASSERT_EQ_STR(r.mime, "application/x-elf");
    ASSERT_EQ_STR(r.extension, "elf");
    ASSERT_EQ_INT(r.confidence, 100);
    ASSERT_TRUE(!r.is_text);

    uint8_t elf32[8] = { 0x7F, 'E', 'L', 'F', 1, 1, 1, 0 };
    ASSERT_EQ_INT(kira_mime_sniff(elf32, sizeof(elf32), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_ELF32);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_EXECUTABLE);
    ASSERT_EQ_STR(r.mime, "application/x-elf");
}

static void test_windows_pe(void) {
    /* Full DOS header + PE\0\0 signature at offset 0x80 */
    uint8_t pe[140];
    memset(pe, 0, sizeof(pe));
    pe[0] = 'M';
    pe[1] = 'Z';
    pe[2] = 0x90;
    pe[0x3C] = 0x80; /* e_lfanew = 128 */
    pe[0x80] = 'P';
    pe[0x81] = 'E';
    pe[0x82] = 0x00;
    pe[0x83] = 0x00;

    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(pe, sizeof(pe), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_PE);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_EXECUTABLE);
    ASSERT_EQ_STR(r.mime, "application/vnd.microsoft.portable-executable");
    ASSERT_EQ_STR(r.extension, "exe");
    ASSERT_EQ_INT(r.confidence, 100);

    /* Short MZ binary stub */
    uint8_t mz_short[4] = { 'M', 'Z', 0x90, 0x00 };
    ASSERT_EQ_INT(kira_mime_sniff(mz_short, sizeof(mz_short), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_PE);
    ASSERT_EQ_INT(r.confidence, 85);

    /* Plain UTF-8 text starting with "MZ" must NOT false-positive as PE */
    const char *text = "MZ is a plain text note.\n";
    ASSERT_EQ_INT(kira_mime_sniff((const uint8_t *)text, strlen(text), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TEXT_UTF8);
}

static void test_png_and_jpeg(void) {
    uint8_t png[16] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'
    };
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(png, sizeof(png), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_PNG);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_IMAGE);
    ASSERT_EQ_STR(r.mime, "image/png");
    ASSERT_EQ_STR(r.extension, "png");

    uint8_t jpeg[12] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01
    };
    ASSERT_EQ_INT(kira_mime_sniff(jpeg, sizeof(jpeg), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_JPEG);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_IMAGE);
    ASSERT_EQ_STR(r.mime, "image/jpeg");
    ASSERT_EQ_STR(r.extension, "jpg");
}

static void test_pdf(void) {
    const char *pdf = "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n";
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff((const uint8_t *)pdf, strlen(pdf), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_PDF);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_DOCUMENT);
    ASSERT_EQ_STR(r.mime, "application/pdf");
    ASSERT_EQ_STR(r.extension, "pdf");
}

static void test_zip_and_apk(void) {
    /* Generic ZIP local file header with entry "readme.txt" */
    uint8_t zip[48];
    memset(zip, 0, sizeof(zip));
    zip[0] = 'P'; zip[1] = 'K'; zip[2] = 0x03; zip[3] = 0x04;
    zip[26] = 10; /* filename length = 10 */
    memcpy(zip + 30, "readme.txt", 10);

    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(zip, sizeof(zip), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_ZIP);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_ARCHIVE);
    ASSERT_EQ_STR(r.mime, "application/zip");
    ASSERT_EQ_STR(r.extension, "zip");

    /* Android APK local file header with entry "AndroidManifest.xml" */
    uint8_t apk[64];
    memset(apk, 0, sizeof(apk));
    apk[0] = 'P'; apk[1] = 'K'; apk[2] = 0x03; apk[3] = 0x04;
    apk[26] = 19; /* filename length = 19 */
    memcpy(apk + 30, "AndroidManifest.xml", 19);

    ASSERT_EQ_INT(kira_mime_sniff(apk, sizeof(apk), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_APK);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_PACKAGE);
    ASSERT_EQ_STR(r.mime, "application/vnd.android.package-archive");
    ASSERT_EQ_STR(r.extension, "apk");

    /* APK where AndroidManifest.xml is the second entry */
    uint8_t apk2[128];
    memset(apk2, 0, sizeof(apk2));
    /* Entry 1: "META-INF/MANIFEST.MF" (20 bytes), comp_size = 4 */
    apk2[0] = 'P'; apk2[1] = 'K'; apk2[2] = 0x03; apk2[3] = 0x04;
    apk2[18] = 4;  /* compressed size = 4 */
    apk2[26] = 20; /* filename length */
    memcpy(apk2 + 30, "META-INF/MANIFEST.MF", 20);
    /* Entry 2 starts at 30 + 20 + 4 = 54 */
    size_t off2 = 54;
    apk2[off2 + 0] = 'P'; apk2[off2 + 1] = 'K'; apk2[off2 + 2] = 0x03; apk2[off2 + 3] = 0x04;
    apk2[off2 + 26] = 11;
    memcpy(apk2 + off2 + 30, "classes.dex", 11);

    ASSERT_EQ_INT(kira_mime_sniff(apk2, sizeof(apk2), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_APK);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_PACKAGE);
}

static void test_gguf_and_squashfs(void) {
    /* GGUF v3 header */
    uint8_t gguf[16] = {
        'G', 'G', 'U', 'F',
        3, 0, 0, 0,          /* version = 3 (LE) */
        0, 0, 0, 0, 0, 0, 0, 0
    };
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(gguf, sizeof(gguf), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_GGUF);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_AI_MODEL);
    ASSERT_EQ_STR(r.mime, "application/x-gguf");
    ASSERT_EQ_STR(r.extension, "gguf");
    ASSERT_EQ_INT(r.confidence, 100);

    /* Plain text starting with "GGUF" should remain UTF-8 text */
    const char *gguf_txt = "GGUF format documentation\n";
    ASSERT_EQ_INT(kira_mime_sniff((const uint8_t *)gguf_txt, strlen(gguf_txt), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TEXT_UTF8);

    /* SquashFS little-endian ("hsqs") */
    uint8_t sqfs[96];
    memset(sqfs, 0, sizeof(sqfs));
    memcpy(sqfs, "hsqs", 4);
    sqfs[28] = 4; /* major version 4 */
    ASSERT_EQ_INT(kira_mime_sniff(sqfs, sizeof(sqfs), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_SQUASHFS);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_FILESYSTEM);
    ASSERT_EQ_STR(r.mime, "application/vnd.squashfs");
    ASSERT_EQ_STR(r.extension, "sqfs");
    ASSERT_EQ_INT(r.confidence, 100);
}

static void test_wav_and_ustar_tar(void) {
    /* RIFF WAVE header */
    uint8_t wav[16] = {
        'R', 'I', 'F', 'F',
        0x24, 0x08, 0x00, 0x00,
        'W', 'A', 'V', 'E',
        'f', 'm', 't', ' '
    };
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff(wav, sizeof(wav), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_WAV);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_AUDIO);
    ASSERT_EQ_STR(r.mime, "audio/wav");
    ASSERT_EQ_STR(r.extension, "wav");

    /* Non-WAVE RIFF (e.g., AVI) must NOT match WAV */
    uint8_t avi[16] = {
        'R', 'I', 'F', 'F',
        0x24, 0x08, 0x00, 0x00,
        'A', 'V', 'I', ' ',
        0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ_INT(kira_mime_sniff(avi, sizeof(avi), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);

    /* POSIX USTAR TAR (512-byte header with "ustar\0" at offset 257) */
    uint8_t tar[512];
    memset(tar, 0, sizeof(tar));
    memcpy(tar, "kiraos/README.md", 16);
    memcpy(tar + 257, "ustar\0", 6);
    ASSERT_EQ_INT(kira_mime_sniff(tar, sizeof(tar), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TAR);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_ARCHIVE);
    ASSERT_EQ_STR(r.mime, "application/x-tar");
    ASSERT_EQ_STR(r.extension, "tar");
    ASSERT_EQ_INT(r.matched_offset, 257);
}

static void test_utf8_text_vs_binary(void) {
    kira_mime_result_t r;

    /* Valid multi-byte UTF-8 (ASCII + accented + Hindi Devanagari + Emoji) */
    const uint8_t utf8_text[] =
        "KiraOS v1.6.0 \xC3\xA9 \xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87 \xF0\x9F\x9A\x80\n\tOK\r\n";
    ASSERT_EQ_INT(kira_mime_sniff(utf8_text, sizeof(utf8_text) - 1, &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TEXT_UTF8);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_TEXT);
    ASSERT_EQ_STR(r.mime, "text/plain; charset=utf-8");
    ASSERT_TRUE(r.is_text);
    ASSERT_TRUE(!r.has_utf8_bom);

    /* UTF-8 with BOM */
    const uint8_t utf8_bom[] = { 0xEF, 0xBB, 0xBF, 'H', 'i', '\n' };
    ASSERT_EQ_INT(kira_mime_sniff(utf8_bom, sizeof(utf8_bom), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TEXT_UTF8);
    ASSERT_TRUE(r.has_utf8_bom);

    /* Overlong 2-byte UTF-8 (C0 AF) -> generic binary */
    const uint8_t overlong[] = { 'a', 'b', 0xC0, 0xAF, 'c' };
    ASSERT_EQ_INT(kira_mime_sniff(overlong, sizeof(overlong), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_BINARY);
    ASSERT_EQ_STR(r.mime, "application/octet-stream");

    /* UTF-16 surrogate in UTF-8 (ED A0 80 = U+D800) -> generic binary */
    const uint8_t surrogate[] = { 0xED, 0xA0, 0x80 };
    ASSERT_EQ_INT(kira_mime_sniff(surrogate, sizeof(surrogate), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);

    /* Out-of-range code point > U+10FFFF (F4 90 80 80) -> generic binary */
    const uint8_t too_high[] = { 0xF4, 0x90, 0x80, 0x80 };
    ASSERT_EQ_INT(kira_mime_sniff(too_high, sizeof(too_high), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);

    /* NUL byte inside ASCII -> generic binary */
    const uint8_t with_nul[] = { 'h', 'e', 'l', 0x00, 'o' };
    ASSERT_EQ_INT(kira_mime_sniff(with_nul, sizeof(with_nul), &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);
}

static void test_edge_cases_and_helpers(void) {
    kira_mime_result_t r;

    /* Invalid args */
    ASSERT_EQ_INT(kira_mime_sniff(NULL, 10, &r), KIRA_MIME_ERR_ARGS);
    ASSERT_EQ_INT(kira_mime_sniff((const uint8_t *)"a", 1, NULL), KIRA_MIME_ERR_ARGS);
    ASSERT_EQ_INT(kira_mime_sniff_file(NULL, &r), KIRA_MIME_ERR_ARGS);
    ASSERT_EQ_INT(kira_mime_sniff_file("", &r), KIRA_MIME_ERR_ARGS);
    ASSERT_EQ_INT(kira_mime_sniff_file("/nonexistent/kira_mime_file.bin", &r), KIRA_MIME_ERR_IO);

    /* Empty buffer */
    ASSERT_EQ_INT(kira_mime_sniff(NULL, 0, &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_BINARY);
    ASSERT_EQ_STR(r.mime, "application/octet-stream");
    ASSERT_EQ_INT(r.confidence, 0);

    /* Helpers */
    ASSERT_EQ_STR(kira_mime_type_name(KIRA_MIME_GGUF), "GGUF");
    ASSERT_EQ_STR(kira_mime_category_name(KIRA_MIME_CAT_AI_MODEL), "ai_model");
    ASSERT_EQ_STR(kira_mime_default_string(KIRA_MIME_PDF), "application/pdf");
    ASSERT_EQ_STR(kira_mime_default_string(KIRA_MIME_TYPE_COUNT), "application/octet-stream");
}

static void test_sniff_file_self(void) {
    /* Sniff this very test source file as UTF-8 text */
    kira_mime_result_t r;
    ASSERT_EQ_INT(kira_mime_sniff_file("tests/pkg/test_mime.c", &r), KIRA_MIME_OK);
    ASSERT_EQ_INT(r.type, KIRA_MIME_TEXT_UTF8);
    ASSERT_EQ_INT(r.category, KIRA_MIME_CAT_TEXT);
    ASSERT_TRUE(r.is_text);
}

int main(void) {
    printf("Running KiraOS v1.6.0 Magic-Byte MIME Sniffer tests...\n");
    RUN_TEST(test_elf64_and_elf32);
    RUN_TEST(test_windows_pe);
    RUN_TEST(test_png_and_jpeg);
    RUN_TEST(test_pdf);
    RUN_TEST(test_zip_and_apk);
    RUN_TEST(test_gguf_and_squashfs);
    RUN_TEST(test_wav_and_ustar_tar);
    RUN_TEST(test_utf8_text_vs_binary);
    RUN_TEST(test_edge_cases_and_helpers);
    RUN_TEST(test_sniff_file_self);

    printf("Results: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
