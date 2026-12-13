#include "kira_pdf.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_PDF_PATH "/tmp/kira_test_v110.pdf"

/* Build a valid minimal PDF in memory with exact byte-accurate xref offsets. */
static size_t build_valid_pdf(uint8_t *out, size_t cap,
                              const char *version,
                              const char *title_token,
                              const char *author_token,
                              uint32_t page_count) {
    size_t pos = 0;
    size_t offsets[16];
    uint32_t obj_count = 0;

    assert(page_count >= 1U && page_count <= 4U);

    int n = snprintf((char *)(out + pos), cap - pos, "%%PDF-%s\n%%KiraOS\n", version);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    /* 1 0 obj: Catalog */
    offsets[++obj_count] = pos;
    n = snprintf((char *)(out + pos), cap - pos,
                 "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    /* 2 0 obj: Pages */
    offsets[++obj_count] = pos;
    char kids[128] = {0};
    size_t kpos = 0;
    for (uint32_t i = 0; i < page_count; i++) {
        int kn = snprintf(kids + kpos, sizeof(kids) - kpos, "%u 0 R ", 3U + i);
        assert(kn > 0);
        kpos += (size_t)kn;
    }
    n = snprintf((char *)(out + pos), cap - pos,
                 "2 0 obj\n<< /Type /Pages /Kids [ %s] /Count %u >>\nendobj\n",
                 kids, page_count);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    /* 3..(2+page_count) 0 obj: Page objects */
    for (uint32_t i = 0; i < page_count; i++) {
        uint32_t id = 3U + i;
        offsets[++obj_count] = pos;
        n = snprintf((char *)(out + pos), cap - pos,
                     "%u 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
                     id);
        assert(n > 0 && (size_t)n < cap - pos);
        pos += (size_t)n;
    }

    /* Info object */
    uint32_t info_id = 3U + page_count;
    offsets[++obj_count] = pos;
    n = snprintf((char *)(out + pos), cap - pos,
                 "%u 0 obj\n<< /Title %s /Author %s /Producer (KiraOS) >>\nendobj\n",
                 info_id, title_token, author_token);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    /* Stream object containing decoy /Type /Page and /Title inside stream */
    uint32_t stream_id = info_id + 1U;
    offsets[++obj_count] = pos;
    const char *decoy = "/Type /Page /Title (Decoy) /Author (Fake)";
    n = snprintf((char *)(out + pos), cap - pos,
                 "%u 0 obj\n<< /Length %zu >>\nstream\n%s\nendstream\nendobj\n",
                 stream_id, strlen(decoy), decoy);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    /* xref table */
    size_t xref_offset = pos;
    uint32_t total_entries = obj_count + 1U;
    n = snprintf((char *)(out + pos), cap - pos, "xref\n0 %u\n", total_entries);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    n = snprintf((char *)(out + pos), cap - pos, "0000000000 65535 f \n");
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    for (uint32_t i = 1U; i <= obj_count; i++) {
        n = snprintf((char *)(out + pos), cap - pos, "%010zu 00000 n \n", offsets[i]);
        assert(n > 0 && (size_t)n < cap - pos);
        pos += (size_t)n;
    }

    /* trailer + startxref + %%EOF */
    n = snprintf((char *)(out + pos), cap - pos,
                 "trailer\n<< /Size %u /Root 1 0 R /Info %u 0 R >>\n"
                 "startxref\n%zu\n%%%%EOF\n",
                 total_entries, info_id, xref_offset);
    assert(n > 0 && (size_t)n < cap - pos);
    pos += (size_t)n;

    return pos;
}

static void test_valid_minimal_pdf_buffer(void) {
    uint8_t pdf[4096];
    size_t len = build_valid_pdf(pdf, sizeof(pdf), "1.7",
                                 "(KiraOS v1.1.0 \\(Manual\\))",
                                 "(KiraOS Core Team)",
                                 3U);

    kira_pdf_info_t info;
    kira_pdf_status_t st = kira_pdf_inspect_buffer(pdf, len, &info);
    assert(st == KIRA_PDF_OK);
    assert(info.version_major == 1U);
    assert(info.version_minor == 7U);
    assert(info.file_size == len);
    assert(info.has_xref_table);
    assert(!info.has_xref_stream);
    assert(info.xref_entry_count == 8U);
    assert(info.trailer_size == 8U);
    assert(info.page_count == 3U);
    assert(info.has_title);
    assert(strcmp(info.title, "KiraOS v1.1.0 (Manual)") == 0);
    assert(info.has_author);
    assert(strcmp(info.author, "KiraOS Core Team") == 0);
    assert(info.xref_offset > 0U && info.xref_offset < info.startxref_offset);
    assert(info.startxref_offset < info.eof_offset);
    printf("  [PASS] test_valid_minimal_pdf_buffer\n");
}

static void test_pdf_20_hex_and_utf16be_metadata(void) {
    uint8_t pdf[4096];
    /* UTF-16BE BOM FEFF + "Spec" (0053 0070 0065 0063) */
    /* ASCII hex "Alice" (416C696365) */
    size_t len = build_valid_pdf(pdf, sizeof(pdf), "2.0",
                                 "<FEFF0053007000650063>",
                                 "<41 6C 69 63 65>",
                                 2U);

    kira_pdf_info_t info;
    kira_pdf_status_t st = kira_pdf_inspect_buffer(pdf, len, &info);
    assert(st == KIRA_PDF_OK);
    assert(info.version_major == 2U);
    assert(info.version_minor == 0U);
    assert(info.page_count == 2U);
    assert(info.has_title);
    assert(strcmp(info.title, "Spec") == 0);
    assert(info.has_author);
    assert(strcmp(info.author, "Alice") == 0);
    printf("  [PASS] test_pdf_20_hex_and_utf16be_metadata\n");
}

static void test_pdf_15_xref_stream(void) {
    const char *raw =
        "%PDF-1.5\n"
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        "3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"
        "4 0 obj\n<< /Title (Stream PDF) /Author (Kira) >>\nendobj\n";

    uint8_t pdf[2048];
    size_t pos = strlen(raw);
    memcpy(pdf, raw, pos);

    size_t xref_off = pos;
    int n = snprintf((char *)(pdf + pos), sizeof(pdf) - pos,
                     "5 0 obj\n<< /Type /XRef /Size 6 /Info 4 0 R /Length 0 >>\n"
                     "stream\n\nendstream\nendobj\n"
                     "startxref\n%zu\n%%%%EOF\n",
                     xref_off);
    assert(n > 0);
    pos += (size_t)n;

    kira_pdf_info_t info;
    kira_pdf_status_t st = kira_pdf_inspect_buffer(pdf, pos, &info);
    assert(st == KIRA_PDF_OK);
    assert(info.version_major == 1U && info.version_minor == 5U);
    assert(!info.has_xref_table);
    assert(info.has_xref_stream);
    assert(info.trailer_size == 6U);
    assert(info.page_count == 1U);
    assert(info.has_title && strcmp(info.title, "Stream PDF") == 0);
    assert(info.has_author && strcmp(info.author, "Kira") == 0);
    printf("  [PASS] test_pdf_15_xref_stream\n");
}

static void test_file_inspection_and_bounds_truncation(void) {
    char long_title[400];
    long_title[0] = '(';
    memset(long_title + 1, 'A', 350U);
    long_title[351] = ')';
    long_title[352] = '\0';

    uint8_t pdf[4096];
    size_t len = build_valid_pdf(pdf, sizeof(pdf), "1.4",
                                 long_title,
                                 "(Nested (Parens) \\101\\102)",
                                 1U);

    FILE *fp = fopen(TEST_PDF_PATH, "wb");
    assert(fp != NULL);
    assert(fwrite(pdf, 1U, len, fp) == len);
    fclose(fp);

    kira_pdf_info_t info;
    kira_pdf_status_t st = kira_pdf_inspect_file(TEST_PDF_PATH, &info);
    remove(TEST_PDF_PATH);

    assert(st == KIRA_PDF_OK);
    assert(info.version_major == 1U && info.version_minor == 4U);
    assert(info.page_count == 1U);
    assert(info.has_title);
    assert(strlen(info.title) == KIRA_PDF_MAX_STR - 1U);
    assert(info.has_author);
    assert(strcmp(info.author, "Nested (Parens) AB") == 0);
    printf("  [PASS] test_file_inspection_and_bounds_truncation\n");
}

static void test_malformed_pdf_rejections(void) {
    kira_pdf_info_t info;

    /* 1. NULL arguments */
    assert(kira_pdf_inspect_buffer(NULL, 100U, &info) == KIRA_PDF_ERR_ARGS);
    assert(kira_pdf_inspect_buffer((const uint8_t *)"%PDF-1.7\n%%EOF\n", 15U, NULL) ==
           KIRA_PDF_ERR_ARGS);
    assert(kira_pdf_inspect_file(NULL, &info) == KIRA_PDF_ERR_ARGS);
    assert(kira_pdf_inspect_file("/tmp/nonexistent_kira_pdf_file.pdf", &info) ==
           KIRA_PDF_ERR_IO);

    /* 2. Too small */
    const char *tiny = "%PDF-1.7\n";
    assert(kira_pdf_inspect_buffer((const uint8_t *)tiny, strlen(tiny), &info) ==
           KIRA_PDF_ERR_TOO_SMALL);

    /* 3. Bad header */
    const char *bad_hdr = "NOTAPDF-1.7\nxref\n0 1\n0000000000 65535 f \nstartxref\n12\n%%EOF\n";
    assert(kira_pdf_inspect_buffer((const uint8_t *)bad_hdr, strlen(bad_hdr), &info) ==
           KIRA_PDF_ERR_BAD_HEADER);

    /* 4. Unsupported versions (1.3 and 2.1) */
    uint8_t pdf[4096];
    size_t len13 = build_valid_pdf(pdf, sizeof(pdf), "1.3", "(Old)", "(Auth)", 1U);
    assert(kira_pdf_inspect_buffer(pdf, len13, &info) == KIRA_PDF_ERR_UNSUPPORTED_VERSION);

    size_t len21 = build_valid_pdf(pdf, sizeof(pdf), "2.1", "(Future)", "(Auth)", 1U);
    assert(kira_pdf_inspect_buffer(pdf, len21, &info) == KIRA_PDF_ERR_UNSUPPORTED_VERSION);

    /* 5. Missing %%EOF */
    size_t len_valid = build_valid_pdf(pdf, sizeof(pdf), "1.7", "(T)", "(A)", 1U);
    assert(kira_pdf_inspect_buffer(pdf, len_valid - 6U, &info) == KIRA_PDF_ERR_NO_EOF);

    /* 6. Missing startxref */
    const char *no_sxref = "%PDF-1.7\n1 0 obj\n<< /Type /Page >>\nendobj\n%%EOF\n";
    assert(kira_pdf_inspect_buffer((const uint8_t *)no_sxref, strlen(no_sxref), &info) ==
           KIRA_PDF_ERR_NO_STARTXREF);

    /* 7. Out-of-bounds startxref offset */
    const char *bad_off =
        "%PDF-1.7\n1 0 obj\n<< /Type /Page >>\nendobj\nstartxref\n999999\n%%EOF\n";
    assert(kira_pdf_inspect_buffer((const uint8_t *)bad_off, strlen(bad_off), &info) ==
           KIRA_PDF_ERR_BAD_XREF);

    /* 8. Corrupt xref table at valid offset */
    const char *bad_xref =
        "%PDF-1.7\n1 0 obj\n<< /Type /Page >>\nendobj\n"
        "xref\n0 1\nCORRUPT_ENTRY_DATA\n"
        "startxref\n43\n%%EOF\n";
    assert(kira_pdf_inspect_buffer((const uint8_t *)bad_xref, strlen(bad_xref), &info) ==
           KIRA_PDF_ERR_BAD_XREF);

    /* 9. strerror sanity */
    assert(strcmp(kira_pdf_strerror(KIRA_PDF_OK), "ok") == 0);
    assert(strlen(kira_pdf_strerror(KIRA_PDF_ERR_BAD_XREF)) > 0U);

    printf("  [PASS] test_malformed_pdf_rejections\n");
}

int main(void) {
    printf("Running KiraOS v1.1.0 PDF Inspector unit tests...\n");
    test_valid_minimal_pdf_buffer();
    test_pdf_20_hex_and_utf16be_metadata();
    test_pdf_15_xref_stream();
    test_file_inspection_and_bounds_truncation();
    test_malformed_pdf_rejections();
    printf("All kira_pdf tests passed (5/5).\n");
    return 0;
}
