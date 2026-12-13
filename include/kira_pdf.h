#ifndef KIRA_PDF_H
#define KIRA_PDF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.1.0 PDF Document Inspector & Metadata Parser
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Inspects PDF 1.4 - 2.0 buffers and files with strict bounds checking:
 *   - Verifies %PDF-x.y header (1.4 <= version <= 2.0) and %%EOF trailer marker
 *   - Locates startxref offset and validates xref table or PDF 1.5+ XRef stream
 *   - Parses trailer /Size and /Info indirect object references
 *   - Counts /Type /Page objects while ignoring /Pages, comments, and streams
 *   - Extracts /Title and /Author metadata (literal strings, escapes, hex, UTF-16BE)
 */

#define KIRA_PDF_MAX_STR       256U
#define KIRA_PDF_MAX_FILE_SIZE (64U * 1024U * 1024U)

typedef enum {
    KIRA_PDF_OK                      =  0,
    KIRA_PDF_ERR_ARGS                = -1,
    KIRA_PDF_ERR_IO                  = -2,
    KIRA_PDF_ERR_TOO_SMALL           = -3,
    KIRA_PDF_ERR_TOO_LARGE           = -4,
    KIRA_PDF_ERR_BAD_HEADER          = -5,
    KIRA_PDF_ERR_UNSUPPORTED_VERSION = -6,
    KIRA_PDF_ERR_NO_EOF              = -7,
    KIRA_PDF_ERR_NO_STARTXREF        = -8,
    KIRA_PDF_ERR_BAD_XREF            = -9,
    KIRA_PDF_ERR_OOM                 = -10
} kira_pdf_status_t;

typedef struct {
    uint8_t  version_major;
    uint8_t  version_minor;
    size_t   file_size;
    size_t   eof_offset;
    size_t   startxref_offset;
    size_t   xref_offset;
    bool     has_xref_table;
    bool     has_xref_stream;
    uint32_t xref_entry_count;
    uint32_t trailer_size;
    uint32_t page_count;
    bool     has_title;
    char     title[KIRA_PDF_MAX_STR];
    bool     has_author;
    char     author[KIRA_PDF_MAX_STR];
} kira_pdf_info_t;

/*
 * Inspect a PDF document stored in memory.
 *
 * Validates header (%PDF-1.4 .. %PDF-2.0), %%EOF marker, startxref/xref
 * structure, counts /Type /Page entries, and extracts /Title and /Author.
 *
 * Returns KIRA_PDF_OK on success, or a negative kira_pdf_status_t error code.
 */
kira_pdf_status_t kira_pdf_inspect_buffer(const uint8_t *buf,
                                          size_t len,
                                          kira_pdf_info_t *out_info);

/*
 * Read and inspect a PDF file from disk (up to KIRA_PDF_MAX_FILE_SIZE bytes).
 *
 * Returns KIRA_PDF_OK on success, or a negative kira_pdf_status_t error code.
 */
kira_pdf_status_t kira_pdf_inspect_file(const char *path,
                                        kira_pdf_info_t *out_info);

/*
 * Return a static human-readable description for a kira_pdf_status_t code.
 */
const char *kira_pdf_strerror(kira_pdf_status_t status);

#endif /* KIRA_PDF_H */
