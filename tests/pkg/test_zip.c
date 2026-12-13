/*
 * KiraOS v0.1.0-alpha Pure-C11 ZIP Archive Builder & Reader Test Suite
 */

#include "kira_zip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/* 1. IEEE 802.3 CRC-32 standard vectors & streaming equivalence */
static void test_crc32(void) {
    const uint8_t check_vec[] = "123456789";
    uint32_t crc = kira_zip_crc32(check_vec, 9U);
    check_cond("CRC-32 IEEE standard vector '123456789' == 0xCBF43926",
               crc == 0xCBF43926U);

    check_cond("CRC-32 empty buffer == 0x00000000",
               kira_zip_crc32(NULL, 0U) == 0x00000000U);

    uint32_t inc = 0U;
    inc = kira_zip_crc32_update(inc, check_vec, 4U);
    inc = kira_zip_crc32_update(inc, check_vec + 4U, 5U);
    check_cond("CRC-32 incremental update matches one-shot", inc == crc);
}

/* 2. Path traversal and absolute path validation */
static void test_path_safety(void) {
    /* Valid relative paths */
    check_cond("Safe path: 'hello.txt'",          kira_zip_path_is_safe("hello.txt", 9U) == 1);
    check_cond("Safe path: 'dir/sub/file.bin'",   kira_zip_path_is_safe("dir/sub/file.bin", 16U) == 1);
    check_cond("Safe path: 'dir/file..txt'",      kira_zip_path_is_safe("dir/file..txt", 13U) == 1);
    check_cond("Safe path: '..hidden/a'",         kira_zip_path_is_safe("..hidden/a", 10U) == 1);
    check_cond("Safe path: 'logs/'",              kira_zip_path_is_safe("logs/", 5U) == 1);

    /* Unsafe / traversal / absolute paths */
    check_cond("Reject empty path",               kira_zip_path_is_safe("", 0U) == 0);
    check_cond("Reject NULL path",                kira_zip_path_is_safe(NULL, 5U) == 0);
    check_cond("Reject absolute '/etc/passwd'",   kira_zip_path_is_safe("/etc/passwd", 11U) == 0);
    check_cond("Reject UNC '\\\\server\\share'",  kira_zip_path_is_safe("\\\\server\\share", 14U) == 0);
    check_cond("Reject drive 'C:/Windows/win.ini'", kira_zip_path_is_safe("C:/Windows/win.ini", 18U) == 0);
    check_cond("Reject '..'",                     kira_zip_path_is_safe("..", 2U) == 0);
    check_cond("Reject '../secret.txt'",          kira_zip_path_is_safe("../secret.txt", 13U) == 0);
    check_cond("Reject 'a/../../etc/shadow'",     kira_zip_path_is_safe("a/../../etc/shadow", 18U) == 0);
    check_cond("Reject 'a/b/..'",                 kira_zip_path_is_safe("a/b/..", 6U) == 0);
    check_cond("Reject 'a\\..\\b'",               kira_zip_path_is_safe("a\\..\\b", 6U) == 0);

    /* Embedded NUL */
    const char nul_path[7] = {'a', '/', 'b', '\0', 'c', '.', 't'};
    check_cond("Reject embedded NUL byte",        kira_zip_path_is_safe(nul_path, 7U) == 0);
}

/* 3. Round-trip creation, signature verification, parsing & extraction */
static void test_roundtrip_mem(void) {
    kira_zip_writer_t w;
    check_cond("Writer init", kira_zip_writer_init(&w) == KIRA_ZIP_OK);

    const char *msg1 = "Hello from KiraOS v0.1.0-alpha ZIP archive!";
    uint8_t bin2[256];
    for (size_t i = 0U; i < sizeof(bin2); i++) {
        bin2[i] = (uint8_t)(i ^ 0xA5U);
    }

    check_cond("Writer rejects '../evil.txt'",
               kira_zip_writer_add(&w, "../evil.txt", (const uint8_t *)"x", 1U) == KIRA_ZIP_ERR_UNSAFE_PATH);
    check_cond("Writer rejects '/abs/file'",
               kira_zip_writer_add(&w, "/abs/file", (const uint8_t *)"x", 1U) == KIRA_ZIP_ERR_UNSAFE_PATH);

    check_cond("Add text entry",
               kira_zip_writer_add(&w, "docs/readme.txt", (const uint8_t *)msg1, strlen(msg1)) == KIRA_ZIP_OK);
    check_cond("Add binary entry",
               kira_zip_writer_add(&w, "data/blob.bin", bin2, sizeof(bin2)) == KIRA_ZIP_OK);
    check_cond("Add empty entry",
               kira_zip_writer_add(&w, "empty.dat", NULL, 0U) == KIRA_ZIP_OK);
    check_cond("Add directory entry",
               kira_zip_writer_add(&w, "logs/", NULL, 0U) == KIRA_ZIP_OK);
    check_cond("Finish archive with comment",
               kira_zip_writer_finish(&w, "KiraOS v0.1.0-alpha Archive") == KIRA_ZIP_OK);
    check_cond("Adding after finish returns ERR_STATE",
               kira_zip_writer_add(&w, "late.txt", (const uint8_t *)"a", 1U) == KIRA_ZIP_ERR_STATE);

    size_t arc_len = 0U;
    const uint8_t *arc = kira_zip_writer_data(&w, &arc_len);
    check_cond("Archive buffer non-NULL and > EOCD size", arc != NULL && arc_len > KIRA_ZIP_EOCD_SIZE);
    check_cond("Archive starts with LFH signature 0x04034b50",
               arc != NULL && rd_le32(arc) == KIRA_ZIP_SIG_LFH);

    /* Parse with reader */
    kira_zip_reader_t r;
    check_cond("Reader open_mem succeeds", kira_zip_reader_open_mem(&r, arc, arc_len) == KIRA_ZIP_OK);
    check_cond("Entry count == 4", kira_zip_reader_count(&r) == 4U);
    check_cond("Archive comment preserved",
               r.comment != NULL && strcmp(r.comment, "KiraOS v0.1.0-alpha Archive") == 0);
    check_cond("Verify all entries pass CRC32", kira_zip_reader_verify_all(&r) == KIRA_ZIP_OK);

    /* Extract text entry by name */
    uint8_t out[512];
    size_t out_len = 0U;
    check_cond("Extract docs/readme.txt",
               kira_zip_reader_extract_by_name(&r, "docs/readme.txt", out, sizeof(out), &out_len) == KIRA_ZIP_OK);
    check_cond("Extracted text matches byte-for-byte",
               out_len == strlen(msg1) && memcmp(out, msg1, out_len) == 0);

    /* Extract binary entry */
    check_cond("Extract data/blob.bin",
               kira_zip_reader_extract_by_name(&r, "data/blob.bin", out, sizeof(out), &out_len) == KIRA_ZIP_OK);
    check_cond("Extracted binary matches byte-for-byte",
               out_len == sizeof(bin2) && memcmp(out, bin2, sizeof(bin2)) == 0);

    /* Extract empty entry */
    check_cond("Extract empty.dat",
               kira_zip_reader_extract_by_name(&r, "empty.dat", NULL, 0U, &out_len) == KIRA_ZIP_OK && out_len == 0U);

    /* Buffer too small */
    check_cond("Extract with undersized buffer returns ERR_BUFSIZE",
               kira_zip_reader_extract_by_name(&r, "data/blob.bin", out, 10U, &out_len) == KIRA_ZIP_ERR_BUFSIZE);

    /* Missing entry */
    check_cond("Extract nonexistent entry returns ERR_NOT_FOUND",
               kira_zip_reader_extract_by_name(&r, "nope.txt", out, sizeof(out), &out_len) == KIRA_ZIP_ERR_NOT_FOUND);

    kira_zip_reader_close(&r);
    kira_zip_writer_free(&w);
}

/* 4. Empty archive (0 entries) */
static void test_empty_archive(void) {
    kira_zip_writer_t w;
    check_cond("Empty archive writer init", kira_zip_writer_init(&w) == KIRA_ZIP_OK);
    check_cond("Empty archive finish", kira_zip_writer_finish(&w, NULL) == KIRA_ZIP_OK);

    size_t len = 0U;
    const uint8_t *arc = kira_zip_writer_data(&w, &len);
    check_cond("Empty archive length == 22 (EOCD only)", len == KIRA_ZIP_EOCD_SIZE);
    check_cond("Empty archive starts with EOCD 0x06054b50",
               arc != NULL && rd_le32(arc) == KIRA_ZIP_SIG_EOCD);

    kira_zip_reader_t r;
    check_cond("Empty archive reader open", kira_zip_reader_open_mem(&r, arc, len) == KIRA_ZIP_OK);
    check_cond("Empty archive entry count == 0", kira_zip_reader_count(&r) == 0U);
    check_cond("Empty archive verify_all OK", kira_zip_reader_verify_all(&r) == KIRA_ZIP_OK);

    kira_zip_reader_close(&r);
    kira_zip_writer_free(&w);
}

/* 5. Corruption detection: CRC-32 tampering, path-traversal injection, unsupported method */
static void test_tampering_and_security(void) {
    kira_zip_writer_t w;
    kira_zip_writer_init(&w);
    const char *payload = "Integrity-protected kernel module bytes";
    kira_zip_writer_add(&w, "safe/file.txt", (const uint8_t *)payload, strlen(payload));
    kira_zip_writer_finish(&w, NULL);

    size_t arc_len = 0U;
    const uint8_t *orig = kira_zip_writer_data(&w, &arc_len);
    uint8_t *mut = (uint8_t *)malloc(arc_len);
    check_cond("Allocated mutable archive copy", mut != NULL);
    if (mut == NULL) {
        kira_zip_writer_free(&w);
        return;
    }

    /* 5a. Flip 1 bit in stored payload -> CRC-32 mismatch on extract */
    memcpy(mut, orig, arc_len);
    size_t payload_offset = KIRA_ZIP_LFH_SIZE + strlen("safe/file.txt");
    mut[payload_offset] ^= 0x01U;

    kira_zip_reader_t r;
    check_cond("Open archive with bit-flipped payload succeeds (metadata intact)",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_OK);
    uint8_t out[128];
    size_t out_len = 0U;
    check_cond("Extract detects CRC-32 mismatch (KIRA_ZIP_ERR_CRC)",
               kira_zip_reader_extract(&r, 0U, out, sizeof(out), &out_len) == KIRA_ZIP_ERR_CRC);
    check_cond("verify_all detects CRC-32 mismatch",
               kira_zip_reader_verify_all(&r) == KIRA_ZIP_ERR_CRC);
    kira_zip_reader_close(&r);

    /* 5b. Craft malicious path traversal ("../pwned.txt") in both LFH and CD */
    memcpy(mut, orig, arc_len);
    const char *evil = "../pwned!.txt";
    memcpy(mut + KIRA_ZIP_LFH_SIZE, evil, 13U);
    size_t cd_offset = KIRA_ZIP_LFH_SIZE + 13U + strlen(payload);
    memcpy(mut + cd_offset + KIRA_ZIP_CDFH_SIZE, evil, 13U);

    check_cond("Reader rejects crafted path-traversal archive (KIRA_ZIP_ERR_UNSAFE_PATH)",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_UNSAFE_PATH);

    /* 5c. Craft LFH-vs-CD filename mismatch (Zip-slip spoofing) */
    memcpy(mut, orig, arc_len);
    mut[KIRA_ZIP_LFH_SIZE] = 'x';
    check_cond("Reader rejects LFH-vs-CD filename mismatch (KIRA_ZIP_ERR_CORRUPT)",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_CORRUPT);

    /* 5d. Unsupported compression method (e.g. Deflate = 8) */
    memcpy(mut, orig, arc_len);
    wr_le16(mut + 8U, 8U);              /* LFH method */
    wr_le16(mut + cd_offset + 10U, 8U); /* CD method */
    check_cond("Reader rejects non-stored method 8 (KIRA_ZIP_ERR_UNSUPPORTED)",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_UNSUPPORTED);

    /* 5e. Truncated / garbage input */
    const uint8_t garbage[32] = {0};
    check_cond("Reader rejects garbage buffer (KIRA_ZIP_ERR_FORMAT)",
               kira_zip_reader_open_mem(&r, garbage, sizeof(garbage)) == KIRA_ZIP_ERR_FORMAT);

    free(mut);
    kira_zip_writer_free(&w);
}

/* 6. Disk file write & read round-trip */
static void test_file_io(void) {
    const char *tmp_path = "build/test_zip_tmp.zip";
    kira_zip_writer_t w;
    kira_zip_writer_init(&w);
    const char *content = "KiraOS filesystem persistence check\n";
    check_cond("Add file-IO test entry",
               kira_zip_writer_add(&w, "manifest.txt", (const uint8_t *)content, strlen(content)) == KIRA_ZIP_OK);
    check_cond("Finish file-IO archive", kira_zip_writer_finish(&w, NULL) == KIRA_ZIP_OK);
    check_cond("Write archive to disk", kira_zip_writer_write_file(&w, tmp_path) == KIRA_ZIP_OK);
    kira_zip_writer_free(&w);

    kira_zip_reader_t r;
    check_cond("Open archive from disk", kira_zip_reader_open_file(&r, tmp_path) == KIRA_ZIP_OK);
    uint8_t out[128];
    size_t out_len = 0U;
    check_cond("Extract manifest.txt from disk archive",
               kira_zip_reader_extract_by_name(&r, "manifest.txt", out, sizeof(out), &out_len) == KIRA_ZIP_OK);
    check_cond("Disk archive content matches",
               out_len == strlen(content) && memcmp(out, content, out_len) == 0);
    kira_zip_reader_close(&r);

    (void)remove(tmp_path);
}

/* 7. RFC-W18-T4-A: Overlapping-LFH ZIP bomb detection */
static void test_overlapping_lfh_bomb(void) {
    /* 7a. Identical-offset overlapping LFH bomb (two CD entries -> same LFH at offset 0) */
    {
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        const char *data = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        kira_zip_writer_add(&w, "bomb.bin", (const uint8_t *)data, strlen(data));
        kira_zip_writer_add(&w, "bomb.bin", (const uint8_t *)data, strlen(data));
        kira_zip_writer_finish(&w, NULL);

        size_t arc_len = 0U;
        const uint8_t *orig = kira_zip_writer_data(&w, &arc_len);
        uint8_t *mut = (uint8_t *)malloc(arc_len);
        check_cond("Alloc identical-LFH bomb buffer", mut != NULL);
        if (mut != NULL) {
            memcpy(mut, orig, arc_len);
            /* Point 2nd CDFH's local_header_offset to 0 (overlapping entry 0) */
            size_t entry_span = KIRA_ZIP_LFH_SIZE + strlen("bomb.bin") + strlen(data);
            size_t cd0_off = entry_span * 2U;
            size_t cd1_off = cd0_off + KIRA_ZIP_CDFH_SIZE + strlen("bomb.bin");
            wr_le32(mut + cd1_off + 42U, 0U);

            kira_zip_reader_t r;
            int rc = kira_zip_reader_open_mem(&r, mut, arc_len);
            check_cond("Identical-offset overlapping-LFH bomb rejected with KIRA_ZIP_ERR_BOMB",
                       rc == KIRA_ZIP_ERR_BOMB);
            free(mut);
        }
        kira_zip_writer_free(&w);
    }

    /* 7b. Nested / partially-overlapping LFH bomb with distinct filenames */
    {
        /* Construct an inner LFH ("inner.bin" + "INNER_DATA") embedded inside outer.bin's payload */
        const char *inner_name = "inner.bin";
        const char *inner_data = "INNER_DATA";
        uint16_t inner_name_len = (uint16_t)strlen(inner_name);
        uint32_t inner_data_len = (uint32_t)strlen(inner_data);
        uint32_t inner_crc = kira_zip_crc32((const uint8_t *)inner_data, inner_data_len);

        uint8_t outer_payload[128];
        memset(outer_payload, 'P', sizeof(outer_payload));
        size_t inner_rel = 16U; /* Embedded at +16 inside outer.bin payload */
        uint8_t *ilfh = outer_payload + inner_rel;
        memset(ilfh, 0, KIRA_ZIP_LFH_SIZE);
        wr_le32(ilfh + 0U,  KIRA_ZIP_SIG_LFH);
        wr_le16(ilfh + 4U,  20U);
        wr_le16(ilfh + 6U,  0U);
        wr_le16(ilfh + 8U,  KIRA_ZIP_METHOD_STORE);
        wr_le32(ilfh + 14U, inner_crc);
        wr_le32(ilfh + 18U, inner_data_len);
        wr_le32(ilfh + 22U, inner_data_len);
        wr_le16(ilfh + 26U, inner_name_len);
        wr_le16(ilfh + 28U, 0U);
        memcpy(ilfh + KIRA_ZIP_LFH_SIZE, inner_name, inner_name_len);
        memcpy(ilfh + KIRA_ZIP_LFH_SIZE + inner_name_len, inner_data, inner_data_len);

        /* Build a 2-entry archive, then retarget entry 1's CDFH offset into outer.bin's payload */
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        kira_zip_writer_add(&w, "outer.bin", outer_payload, sizeof(outer_payload));
        kira_zip_writer_add(&w, inner_name, (const uint8_t *)inner_data, inner_data_len);
        kira_zip_writer_finish(&w, NULL);

        size_t arc_len = 0U;
        const uint8_t *orig = kira_zip_writer_data(&w, &arc_len);
        uint8_t *mut = (uint8_t *)malloc(arc_len);
        check_cond("Alloc nested-LFH bomb buffer", mut != NULL);
        if (mut != NULL) {
            memcpy(mut, orig, arc_len);
            size_t outer_data_off = KIRA_ZIP_LFH_SIZE + strlen("outer.bin");
            uint32_t nested_lfh_off = (uint32_t)(outer_data_off + inner_rel);
            size_t cd0_off = outer_data_off + sizeof(outer_payload)
                           + KIRA_ZIP_LFH_SIZE + inner_name_len + inner_data_len;
            size_t cd1_off = cd0_off + KIRA_ZIP_CDFH_SIZE + strlen("outer.bin");
            wr_le32(mut + cd1_off + 42U, nested_lfh_off);

            kira_zip_reader_t r;
            int rc = kira_zip_reader_open_mem(&r, mut, arc_len);
            check_cond("Nested partially-overlapping LFH bomb rejected with KIRA_ZIP_ERR_BOMB",
                       rc == KIRA_ZIP_ERR_BOMB);
            free(mut);
        }
        kira_zip_writer_free(&w);
    }
}

/* 8. RFC-W18-T4-A: Duplicate normalized entry name detection */
static void test_duplicate_entry_names(void) {
    /* 8a. Exact duplicate entry names */
    {
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        kira_zip_writer_add(&w, "pkg/meta.json", (const uint8_t *)"v1", 2U);
        kira_zip_writer_add(&w, "pkg/meta.json", (const uint8_t *)"v2", 2U);
        kira_zip_writer_finish(&w, NULL);

        size_t len = 0U;
        const uint8_t *arc = kira_zip_writer_data(&w, &len);
        kira_zip_reader_t r;
        check_cond("Exact duplicate entry name rejected with KIRA_ZIP_ERR_DUPLICATE",
                   kira_zip_reader_open_mem(&r, arc, len) == KIRA_ZIP_ERR_DUPLICATE);
        kira_zip_writer_free(&w);
    }

    /* 8b. Normalized duplicate via './' segment */
    {
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        kira_zip_writer_add(&w, "pkg/meta.json", (const uint8_t *)"v1", 2U);
        kira_zip_writer_add(&w, "pkg/./meta.json", (const uint8_t *)"v2", 2U);
        kira_zip_writer_finish(&w, NULL);

        size_t len = 0U;
        const uint8_t *arc = kira_zip_writer_data(&w, &len);
        kira_zip_reader_t r;
        check_cond("Normalized duplicate ('pkg/./meta.json') rejected with KIRA_ZIP_ERR_DUPLICATE",
                   kira_zip_reader_open_mem(&r, arc, len) == KIRA_ZIP_ERR_DUPLICATE);
        kira_zip_writer_free(&w);
    }

    /* 8c. Normalized duplicate via backslash and repeated slashes */
    {
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        kira_zip_writer_add(&w, "dir/sub/file.txt", (const uint8_t *)"a", 1U);
        kira_zip_writer_add(&w, "dir\\sub//file.txt", (const uint8_t *)"b", 1U);
        kira_zip_writer_finish(&w, NULL);

        size_t len = 0U;
        const uint8_t *arc = kira_zip_writer_data(&w, &len);
        kira_zip_reader_t r;
        check_cond("Normalized duplicate ('dir\\\\sub//file.txt') rejected with KIRA_ZIP_ERR_DUPLICATE",
                   kira_zip_reader_open_mem(&r, arc, len) == KIRA_ZIP_ERR_DUPLICATE);
        kira_zip_writer_free(&w);
    }

    /* 8d. Normalized duplicate via trailing slash collision */
    {
        kira_zip_writer_t w;
        kira_zip_writer_init(&w);
        kira_zip_writer_add(&w, "logs/", NULL, 0U);
        kira_zip_writer_add(&w, "logs", (const uint8_t *)"x", 1U);
        kira_zip_writer_finish(&w, NULL);

        size_t len = 0U;
        const uint8_t *arc = kira_zip_writer_data(&w, &len);
        kira_zip_reader_t r;
        check_cond("Trailing-slash collision ('logs/' vs 'logs') rejected with KIRA_ZIP_ERR_DUPLICATE",
                   kira_zip_reader_open_mem(&r, arc, len) == KIRA_ZIP_ERR_DUPLICATE);
        kira_zip_writer_free(&w);
    }
}

/* 9. RFC-W18-T4-A: DATA_DESC / encrypted-flag parity & bounded reader limits */
static void test_flag_mismatches_and_bounds(void) {
    kira_zip_writer_t w;
    kira_zip_writer_init(&w);
    const char *p1 = "0123456789ABCDEF";
    const char *p2 = "FEDCBA9876543210";
    kira_zip_writer_add(&w, "a.bin", (const uint8_t *)p1, 16U);
    kira_zip_writer_add(&w, "b.bin", (const uint8_t *)p2, 16U);
    kira_zip_writer_finish(&w, NULL);

    size_t arc_len = 0U;
    const uint8_t *orig = kira_zip_writer_data(&w, &arc_len);
    uint8_t *mut = (uint8_t *)malloc(arc_len);
    check_cond("Alloc flag/bounds test buffer", mut != NULL);
    if (mut == NULL) {
        kira_zip_writer_free(&w);
        return;
    }

    size_t cd0_off = (KIRA_ZIP_LFH_SIZE + 5U + 16U) * 2U;
    kira_zip_reader_t r;

    /* 9a. DATA_DESC set only in LFH -> KIRA_ZIP_ERR_CORRUPT */
    memcpy(mut, orig, arc_len);
    wr_le16(mut + 6U, 0x0008U);
    check_cond("DATA_DESC mismatch (LFH=1, CD=0) rejected with KIRA_ZIP_ERR_CORRUPT",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_CORRUPT);

    /* 9b. DATA_DESC set only in CD -> KIRA_ZIP_ERR_CORRUPT */
    memcpy(mut, orig, arc_len);
    wr_le16(mut + cd0_off + 8U, 0x0008U);
    check_cond("DATA_DESC mismatch (LFH=0, CD=1) rejected with KIRA_ZIP_ERR_CORRUPT",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_CORRUPT);

    /* 9c. ENCRYPTED set only in LFH -> KIRA_ZIP_ERR_CORRUPT */
    memcpy(mut, orig, arc_len);
    wr_le16(mut + 6U, 0x0001U);
    check_cond("Encrypted-flag mismatch (LFH=1, CD=0) rejected with KIRA_ZIP_ERR_CORRUPT",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_CORRUPT);

    /* 9d. ENCRYPTED set in both LFH and CD -> KIRA_ZIP_ERR_UNSUPPORTED */
    memcpy(mut, orig, arc_len);
    wr_le16(mut + 6U, 0x0001U);
    wr_le16(mut + cd0_off + 8U, 0x0001U);
    check_cond("Encrypted entry (LFH=1, CD=1) rejected with KIRA_ZIP_ERR_UNSUPPORTED",
               kira_zip_reader_open_mem(&r, mut, arc_len) == KIRA_ZIP_ERR_UNSUPPORTED);

    /* 9e. Bounded reader: max_entries exceeded */
    kira_zip_limits_t lim_entries = { 1U, 0U, 0U };
    check_cond("Bounded reader rejects entry count > max_entries with KIRA_ZIP_ERR_BOMB",
               kira_zip_reader_open_bounded(&r, orig, arc_len, &lim_entries) == KIRA_ZIP_ERR_BOMB);

    /* 9f. Bounded reader: max_total_uncompressed exceeded */
    kira_zip_limits_t lim_uncomp = { 0U, 24U, 0U };
    check_cond("Bounded reader rejects total uncompressed > cap with KIRA_ZIP_ERR_BOMB",
               kira_zip_reader_open_bounded(&r, orig, arc_len, &lim_uncomp) == KIRA_ZIP_ERR_BOMB);

    /* 9g. Bounded reader: max_archive_bytes exceeded */
    kira_zip_limits_t lim_arc = { 0U, 0U, 64U };
    check_cond("Bounded reader rejects archive size > cap with KIRA_ZIP_ERR_BOMB",
               kira_zip_reader_open_bounded(&r, orig, arc_len, &lim_arc) == KIRA_ZIP_ERR_BOMB);

    /* 9h. Bounded reader: exact sufficient limits succeed */
    kira_zip_limits_t lim_ok = { 2U, 32U, arc_len };
    check_cond("Bounded reader accepts archive within exact limits",
               kira_zip_reader_open_bounded(&r, orig, arc_len, &lim_ok) == KIRA_ZIP_OK);
    check_cond("Bounded reader entry count == 2", kira_zip_reader_count(&r) == 2U);
    kira_zip_reader_close(&r);

    /* 9i. strerror coverage for new error codes */
    check_cond("strerror(KIRA_ZIP_ERR_BOMB) non-empty",
               strcmp(kira_zip_strerror(KIRA_ZIP_ERR_BOMB), "Unknown error") != 0);
    check_cond("strerror(KIRA_ZIP_ERR_DUPLICATE) non-empty",
               strcmp(kira_zip_strerror(KIRA_ZIP_ERR_DUPLICATE), "Unknown error") != 0);

    free(mut);
    kira_zip_writer_free(&w);
}

int main(void) {
    printf("=== KiraOS v0.1.0-alpha Pure-C11 ZIP Test Suite ===\n");
    test_crc32();
    test_path_safety();
    test_roundtrip_mem();
    test_empty_archive();
    test_tampering_and_security();
    test_file_io();
    test_overlapping_lfh_bomb();
    test_duplicate_entry_names();
    test_flag_mismatches_and_bounds();

    printf("=== Summary: %d/%d passed ===\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
