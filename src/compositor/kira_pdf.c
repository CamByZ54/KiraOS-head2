#include "kira_pdf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PDF minimum structural size: "%PDF-1.4\n...%%EOF" */
#define KIRA_PDF_MIN_SIZE      16U
#define KIRA_PDF_EOF_TAIL_SCAN 1024U
#define KIRA_PDF_MAX_XREF_ENTRIES 10000000U

static bool is_pdf_ws(uint8_t c) {
    return (c == 0x00U || c == '\t' || c == '\n' ||
            c == '\f'  || c == '\r' || c == ' ');
}

static bool is_pdf_eol(uint8_t c) {
    return (c == '\r' || c == '\n');
}

static bool is_pdf_delim(uint8_t c) {
    return (c == '(' || c == ')' || c == '<' || c == '>' ||
            c == '[' || c == ']' || c == '{' || c == '}' ||
            c == '/' || c == '%');
}

static bool is_pdf_token_boundary(const uint8_t *buf, size_t len, size_t pos) {
    if (pos >= len) {
        return true;
    }
    return is_pdf_ws(buf[pos]) || is_pdf_delim(buf[pos]);
}

static bool is_ascii_digit(uint8_t c) {
    return (c >= '0' && c <= '9');
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static bool match_bytes(const uint8_t *buf, size_t len, size_t pos,
                        const char *lit, size_t lit_len) {
    if (pos > len || lit_len > len - pos) {
        return false;
    }
    return memcmp(buf + pos, lit, lit_len) == 0;
}

static size_t skip_ws(const uint8_t *buf, size_t len, size_t pos) {
    while (pos < len && is_pdf_ws(buf[pos])) {
        pos++;
    }
    return pos;
}

static size_t skip_ws_and_comments(const uint8_t *buf, size_t len, size_t pos) {
    while (pos < len) {
        if (is_pdf_ws(buf[pos])) {
            pos++;
        } else if (buf[pos] == '%') {
            while (pos < len && !is_pdf_eol(buf[pos])) {
                pos++;
            }
        } else {
            break;
        }
    }
    return pos;
}

/* Parse unsigned decimal integer into size_t with overflow protection. */
static bool parse_size_uint(const uint8_t *buf, size_t len, size_t *io_pos,
                            size_t *out_val) {
    size_t pos = *io_pos;
    if (pos >= len || !is_ascii_digit(buf[pos])) {
        return false;
    }

    size_t val = 0;
    while (pos < len && is_ascii_digit(buf[pos])) {
        size_t digit = (size_t)(buf[pos] - '0');
        if (val > (SIZE_MAX - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
        pos++;
    }

    *io_pos = pos;
    *out_val = val;
    return true;
}

/* Parse unsigned decimal integer into uint32_t with overflow protection. */
static bool parse_u32(const uint8_t *buf, size_t len, size_t *io_pos,
                      uint32_t *out_val) {
    size_t tmp = 0;
    size_t pos = *io_pos;
    if (!parse_size_uint(buf, len, &pos, &tmp) || tmp > UINT32_MAX) {
        return false;
    }
    *io_pos = pos;
    *out_val = (uint32_t)tmp;
    return true;
}

/* Verify %PDF-x.y header at offset 0 and enforce version 1.4 .. 2.0. */
static kira_pdf_status_t parse_header(const uint8_t *buf, size_t len,
                                      uint8_t *out_major, uint8_t *out_minor) {
    if (len < 9U) {
        return KIRA_PDF_ERR_BAD_HEADER;
    }
    if (!match_bytes(buf, len, 0, "%PDF-", 5U)) {
        return KIRA_PDF_ERR_BAD_HEADER;
    }
    if (!is_ascii_digit(buf[5]) || buf[6] != '.' || !is_ascii_digit(buf[7])) {
        return KIRA_PDF_ERR_BAD_HEADER;
    }
    if (!is_pdf_eol(buf[8]) && buf[8] != ' ' && buf[8] != '\t') {
        return KIRA_PDF_ERR_BAD_HEADER;
    }

    uint8_t major = (uint8_t)(buf[5] - '0');
    uint8_t minor = (uint8_t)(buf[7] - '0');

    bool supported = ((major == 1U && minor >= 4U && minor <= 7U) ||
                      (major == 2U && minor == 0U));
    if (!supported) {
        return KIRA_PDF_ERR_UNSUPPORTED_VERSION;
    }

    *out_major = major;
    *out_minor = minor;
    return KIRA_PDF_OK;
}

/* Locate %%EOF within the trailing 1024 bytes, allowing only trailing whitespace. */
static kira_pdf_status_t find_eof(const uint8_t *buf, size_t len,
                                  size_t *out_eof_offset) {
    size_t scan_start = (len > KIRA_PDF_EOF_TAIL_SCAN)
                            ? (len - KIRA_PDF_EOF_TAIL_SCAN)
                            : 0U;
    if (len < 5U) {
        return KIRA_PDF_ERR_NO_EOF;
    }

    for (size_t pos = len - 5U; ; pos--) {
        if (match_bytes(buf, len, pos, "%%EOF", 5U)) {
            bool valid_before = (pos == 0U || is_pdf_eol(buf[pos - 1U]));
            bool valid_after = true;
            for (size_t tail = pos + 5U; tail < len; tail++) {
                if (!is_pdf_ws(buf[tail])) {
                    valid_after = false;
                    break;
                }
            }
            if (valid_before && valid_after) {
                *out_eof_offset = pos;
                return KIRA_PDF_OK;
            }
        }
        if (pos == scan_start) {
            break;
        }
    }

    return KIRA_PDF_ERR_NO_EOF;
}

/* Locate the last startxref before %%EOF and parse its byte offset. */
static kira_pdf_status_t find_startxref(const uint8_t *buf, size_t len,
                                        size_t eof_offset,
                                        size_t *out_startxref_pos,
                                        size_t *out_xref_offset) {
    const char *kw = "startxref";
    const size_t kw_len = 9U;
    if (eof_offset < kw_len) {
        return KIRA_PDF_ERR_NO_STARTXREF;
    }

    size_t scan_start = (eof_offset > KIRA_PDF_EOF_TAIL_SCAN)
                            ? (eof_offset - KIRA_PDF_EOF_TAIL_SCAN)
                            : 0U;

    for (size_t pos = eof_offset - kw_len; ; pos--) {
        if (match_bytes(buf, eof_offset, pos, kw, kw_len)) {
            bool before_ok = (pos == 0U || is_pdf_ws(buf[pos - 1U]));
            size_t after = pos + kw_len;
            bool after_ok = (after < eof_offset && is_pdf_ws(buf[after]));
            if (before_ok && after_ok) {
                size_t p = skip_ws(buf, eof_offset, after);
                size_t xref_off = 0;
                if (!parse_size_uint(buf, eof_offset, &p, &xref_off)) {
                    return KIRA_PDF_ERR_NO_STARTXREF;
                }
                p = skip_ws(buf, eof_offset, p);
                if (p != eof_offset) {
                    return KIRA_PDF_ERR_NO_STARTXREF;
                }
                if (xref_off < 8U || xref_off >= pos || xref_off >= len) {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
                *out_startxref_pos = pos;
                *out_xref_offset = xref_off;
                return KIRA_PDF_OK;
            }
        }
        if (pos == scan_start) {
            break;
        }
    }

    return KIRA_PDF_ERR_NO_STARTXREF;
}

typedef struct {
    bool     has_info_ref;
    uint32_t info_obj_num;
    uint32_t info_gen_num;
    uint32_t trailer_size;
} pdf_trailer_t;

/* Parse a PDF trailer dictionary << ... >> for /Size and /Info N G R. */
static void parse_trailer_dict(const uint8_t *buf, size_t len, size_t start_pos,
                               size_t end_limit, pdf_trailer_t *out_trailer) {
    size_t pos = skip_ws_and_comments(buf, end_limit, start_pos);
    if (!match_bytes(buf, end_limit, pos, "<<", 2U)) {
        return;
    }
    pos += 2U;

    int depth = 1;
    while (pos < end_limit && depth > 0) {
        pos = skip_ws_and_comments(buf, end_limit, pos);
        if (pos >= end_limit) {
            break;
        }

        if (match_bytes(buf, end_limit, pos, "<<", 2U)) {
            depth++;
            pos += 2U;
            continue;
        }
        if (match_bytes(buf, end_limit, pos, ">>", 2U)) {
            depth--;
            pos += 2U;
            continue;
        }

        if (depth == 1 && match_bytes(buf, end_limit, pos, "/Size", 5U) &&
            is_pdf_token_boundary(buf, end_limit, pos + 5U)) {
            size_t p = skip_ws_and_comments(buf, end_limit, pos + 5U);
            uint32_t sz = 0;
            if (parse_u32(buf, end_limit, &p, &sz)) {
                out_trailer->trailer_size = sz;
                pos = p;
                continue;
            }
        }

        if (depth == 1 && match_bytes(buf, end_limit, pos, "/Info", 5U) &&
            is_pdf_token_boundary(buf, end_limit, pos + 5U)) {
            size_t p = skip_ws_and_comments(buf, end_limit, pos + 5U);
            uint32_t obj_n = 0;
            uint32_t gen_n = 0;
            if (parse_u32(buf, end_limit, &p, &obj_n)) {
                p = skip_ws_and_comments(buf, end_limit, p);
                if (parse_u32(buf, end_limit, &p, &gen_n)) {
                    p = skip_ws_and_comments(buf, end_limit, p);
                    if (p < end_limit && buf[p] == 'R' &&
                        is_pdf_token_boundary(buf, end_limit, p + 1U)) {
                        out_trailer->has_info_ref = true;
                        out_trailer->info_obj_num = obj_n;
                        out_trailer->info_gen_num = gen_n;
                        pos = p + 1U;
                        continue;
                    }
                }
            }
        }

        pos++;
    }
    (void)len;
}

/* Validate traditional xref table or PDF 1.5+ cross-reference stream. */
static kira_pdf_status_t parse_xref(const uint8_t *buf, size_t len,
                                    size_t xref_offset, size_t startxref_pos,
                                    kira_pdf_info_t *info,
                                    pdf_trailer_t *out_trailer) {
    if (xref_offset >= startxref_pos || startxref_pos > len) {
        return KIRA_PDF_ERR_BAD_XREF;
    }

    /* Case 1: Traditional "xref" table */
    if (match_bytes(buf, startxref_pos, xref_offset, "xref", 4U) &&
        is_pdf_ws(buf[xref_offset + 4U])) {
        size_t pos = skip_ws(buf, startxref_pos, xref_offset + 4U);
        uint32_t total_entries = 0;
        bool saw_subsection = false;

        while (pos < startxref_pos) {
            pos = skip_ws(buf, startxref_pos, pos);
            if (pos >= startxref_pos) {
                break;
            }
            if (match_bytes(buf, startxref_pos, pos, "trailer", 7U) &&
                is_pdf_token_boundary(buf, startxref_pos, pos + 7U)) {
                pos += 7U;
                parse_trailer_dict(buf, len, pos, startxref_pos, out_trailer);
                break;
            }

            uint32_t first_obj = 0;
            uint32_t count = 0;
            if (!parse_u32(buf, startxref_pos, &pos, &first_obj)) {
                return KIRA_PDF_ERR_BAD_XREF;
            }
            pos = skip_ws(buf, startxref_pos, pos);
            if (!parse_u32(buf, startxref_pos, &pos, &count)) {
                return KIRA_PDF_ERR_BAD_XREF;
            }
            if (count > KIRA_PDF_MAX_XREF_ENTRIES ||
                total_entries > KIRA_PDF_MAX_XREF_ENTRIES - count) {
                return KIRA_PDF_ERR_BAD_XREF;
            }
            saw_subsection = true;

            /* Validate each 20-byte (or 19-byte LF) entry: nnnnnnnnnn ggggg f/n */
            for (uint32_t i = 0; i < count; i++) {
                pos = skip_ws(buf, startxref_pos, pos);
                if (pos + 18U > startxref_pos) {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
                for (size_t d = 0; d < 10U; d++) {
                    if (!is_ascii_digit(buf[pos + d])) {
                        return KIRA_PDF_ERR_BAD_XREF;
                    }
                }
                if (buf[pos + 10U] != ' ') {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
                for (size_t d = 11U; d < 16U; d++) {
                    if (!is_ascii_digit(buf[pos + d])) {
                        return KIRA_PDF_ERR_BAD_XREF;
                    }
                }
                if (buf[pos + 16U] != ' ') {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
                uint8_t flag = buf[pos + 17U];
                if (flag != 'n' && flag != 'f') {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
                pos += 18U;
                if (pos < startxref_pos && !is_pdf_ws(buf[pos])) {
                    return KIRA_PDF_ERR_BAD_XREF;
                }
            }
            total_entries += count;
        }

        if (!saw_subsection) {
            return KIRA_PDF_ERR_BAD_XREF;
        }

        info->has_xref_table = true;
        info->xref_entry_count = total_entries;
        info->trailer_size = out_trailer->trailer_size;
        return KIRA_PDF_OK;
    }

    /* Case 2: PDF 1.5+ Cross-Reference Stream object "<obj> <gen> obj ... /Type /XRef" */
    size_t pos = xref_offset;
    uint32_t obj_num = 0;
    uint32_t gen_num = 0;
    if (parse_u32(buf, startxref_pos, &pos, &obj_num)) {
        pos = skip_ws(buf, startxref_pos, pos);
        if (parse_u32(buf, startxref_pos, &pos, &gen_num)) {
            pos = skip_ws(buf, startxref_pos, pos);
            if (match_bytes(buf, startxref_pos, pos, "obj", 3U) &&
                is_pdf_token_boundary(buf, startxref_pos, pos + 3U)) {
                size_t dict_start = skip_ws_and_comments(buf, startxref_pos, pos + 3U);
                size_t scan = dict_start;
                bool found_xref_type = false;

                while (scan < startxref_pos) {
                    if (match_bytes(buf, startxref_pos, scan, "endobj", 6U) &&
                        is_pdf_token_boundary(buf, startxref_pos, scan + 6U)) {
                        break;
                    }
                    if (match_bytes(buf, startxref_pos, scan, "stream", 6U) &&
                        is_pdf_token_boundary(buf, startxref_pos, scan + 6U)) {
                        break;
                    }
                    if (match_bytes(buf, startxref_pos, scan, "/Type", 5U) &&
                        is_pdf_token_boundary(buf, startxref_pos, scan + 5U)) {
                        size_t p = skip_ws_and_comments(buf, startxref_pos, scan + 5U);
                        if (match_bytes(buf, startxref_pos, p, "/XRef", 5U) &&
                            is_pdf_token_boundary(buf, startxref_pos, p + 5U)) {
                            found_xref_type = true;
                        }
                    }
                    scan++;
                }

                if (found_xref_type) {
                    parse_trailer_dict(buf, len, dict_start, startxref_pos, out_trailer);
                    info->has_xref_stream = true;
                    info->trailer_size = out_trailer->trailer_size;
                    return KIRA_PDF_OK;
                }
            }
        }
    }

    return KIRA_PDF_ERR_BAD_XREF;
}

/* Advance past a PDF literal string starting at '(' with balanced parens and escapes. */
static size_t skip_literal_string(const uint8_t *buf, size_t end, size_t pos) {
    if (pos >= end || buf[pos] != '(') {
        return pos;
    }
    pos++;
    int depth = 1;
    while (pos < end && depth > 0) {
        uint8_t c = buf[pos++];
        if (c == '\\') {
            if (pos < end) {
                pos++;
            }
        } else if (c == '(') {
            depth++;
        } else if (c == ')') {
            depth--;
        }
    }
    return pos;
}

/* Advance past a PDF stream ... endstream block when positioned at "stream". */
static size_t skip_stream_block(const uint8_t *buf, size_t end, size_t pos) {
    if (!match_bytes(buf, end, pos, "stream", 6U)) {
        return pos;
    }
    size_t after = pos + 6U;
    if (after >= end || !is_pdf_eol(buf[after])) {
        return pos;
    }
    pos = after;
    while (pos + 9U <= end) {
        if (match_bytes(buf, end, pos, "endstream", 9U) &&
            is_pdf_token_boundary(buf, end, pos + 9U)) {
            return pos + 9U;
        }
        pos++;
    }
    return end;
}

/* Count /Type /Page objects outside comments, literal strings, and streams. */
static uint32_t count_pages(const uint8_t *buf, size_t limit) {
    uint32_t pages = 0;
    size_t pos = 0;

    while (pos < limit) {
        uint8_t c = buf[pos];
        if (c == '%') {
            while (pos < limit && !is_pdf_eol(buf[pos])) {
                pos++;
            }
            continue;
        }
        if (c == '(') {
            pos = skip_literal_string(buf, limit, pos);
            continue;
        }
        if (c == 's' && (pos == 0U || is_pdf_token_boundary(buf, limit, pos - 1U))) {
            size_t next = skip_stream_block(buf, limit, pos);
            if (next != pos) {
                pos = next;
                continue;
            }
        }
        if (c == '/' && match_bytes(buf, limit, pos, "/Type", 5U) &&
            is_pdf_token_boundary(buf, limit, pos + 5U)) {
            size_t p = skip_ws_and_comments(buf, limit, pos + 5U);
            if (match_bytes(buf, limit, p, "/Page", 5U) &&
                is_pdf_token_boundary(buf, limit, p + 5U)) {
                pages++;
                pos = p + 5U;
                continue;
            }
        }
        pos++;
    }

    return pages;
}

/* Append a single byte safely to a NUL-terminated output buffer. */
static void out_push_byte(char *out, size_t out_cap, size_t *io_len, uint8_t b) {
    if (out_cap == 0U || *io_len + 1U >= out_cap) {
        return;
    }
    out[*io_len] = (char)b;
    (*io_len)++;
    out[*io_len] = '\0';
}

/* Append a Unicode BMP code point as UTF-8 safely. */
static void out_push_utf8(char *out, size_t out_cap, size_t *io_len, uint16_t cp) {
    if (cp < 0x80U) {
        out_push_byte(out, out_cap, io_len, (uint8_t)cp);
    } else if (cp < 0x800U) {
        if (*io_len + 2U < out_cap) {
            out_push_byte(out, out_cap, io_len, (uint8_t)(0xC0U | (cp >> 6)));
            out_push_byte(out, out_cap, io_len, (uint8_t)(0x80U | (cp & 0x3FU)));
        }
    } else {
        if (*io_len + 3U < out_cap) {
            out_push_byte(out, out_cap, io_len, (uint8_t)(0xE0U | (cp >> 12)));
            out_push_byte(out, out_cap, io_len, (uint8_t)(0x80U | ((cp >> 6) & 0x3FU)));
            out_push_byte(out, out_cap, io_len, (uint8_t)(0x80U | (cp & 0x3FU)));
        }
    }
}

/* Convert raw decoded PDF string bytes (UTF-16BE BOM or PDFDocEncoding/UTF-8) into out. */
static void finalize_pdf_string(const uint8_t *raw, size_t raw_len,
                                char *out, size_t out_cap) {
    if (out_cap == 0U) {
        return;
    }
    out[0] = '\0';
    size_t out_len = 0;

    /* UTF-16BE BOM */
    if (raw_len >= 2U && raw[0] == 0xFEU && raw[1] == 0xFFU) {
        for (size_t i = 2U; i + 1U < raw_len; i += 2U) {
            uint16_t cp = (uint16_t)(((uint16_t)raw[i] << 8) | (uint16_t)raw[i + 1U]);
            if (cp == 0U) {
                break;
            }
            out_push_utf8(out, out_cap, &out_len, cp);
        }
        return;
    }

    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] == 0U) {
            break;
        }
        out_push_byte(out, out_cap, &out_len, raw[i]);
    }
}

/* Decode a PDF literal string (...) starting at pos into out. */
static bool decode_literal_string(const uint8_t *buf, size_t end, size_t *io_pos,
                                  char *out, size_t out_cap) {
    size_t pos = *io_pos;
    if (pos >= end || buf[pos] != '(') {
        return false;
    }
    pos++;

    uint8_t raw[KIRA_PDF_MAX_STR * 2U];
    size_t raw_len = 0;
    int depth = 1;

    while (pos < end && depth > 0) {
        uint8_t c = buf[pos++];
        if (c == '\\') {
            if (pos >= end) {
                break;
            }
            uint8_t esc = buf[pos++];
            uint8_t decoded = 0;
            bool emit = true;

            switch (esc) {
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case '(':  decoded = '(';  break;
                case ')':  decoded = ')';  break;
                case '\\': decoded = '\\'; break;
                case '\r':
                    if (pos < end && buf[pos] == '\n') {
                        pos++;
                    }
                    emit = false;
                    break;
                case '\n':
                    emit = false;
                    break;
                default:
                    if (esc >= '0' && esc <= '7') {
                        unsigned int oct = (unsigned int)(esc - '0');
                        for (int k = 0; k < 2 && pos < end; k++) {
                            if (buf[pos] >= '0' && buf[pos] <= '7') {
                                oct = (oct * 8U) + (unsigned int)(buf[pos] - '0');
                                pos++;
                            } else {
                                break;
                            }
                        }
                        decoded = (uint8_t)(oct & 0xFFU);
                    } else {
                        decoded = esc;
                    }
                    break;
            }
            if (emit && raw_len < sizeof(raw)) {
                raw[raw_len++] = decoded;
            }
        } else if (c == '(') {
            depth++;
            if (raw_len < sizeof(raw)) {
                raw[raw_len++] = c;
            }
        } else if (c == ')') {
            depth--;
            if (depth > 0 && raw_len < sizeof(raw)) {
                raw[raw_len++] = c;
            }
        } else {
            if (raw_len < sizeof(raw)) {
                raw[raw_len++] = c;
            }
        }
    }

    if (depth != 0) {
        return false;
    }

    finalize_pdf_string(raw, raw_len, out, out_cap);
    *io_pos = pos;
    return true;
}

/* Decode a PDF hexadecimal string <...> starting at pos into out. */
static bool decode_hex_string(const uint8_t *buf, size_t end, size_t *io_pos,
                              char *out, size_t out_cap) {
    size_t pos = *io_pos;
    if (pos >= end || buf[pos] != '<') {
        return false;
    }
    if (pos + 1U < end && buf[pos + 1U] == '<') {
        return false; /* Dictionary delimiter, not hex string */
    }
    pos++;

    uint8_t raw[KIRA_PDF_MAX_STR * 2U];
    size_t raw_len = 0;
    int high_nibble = -1;
    bool closed = false;

    while (pos < end) {
        uint8_t c = buf[pos++];
        if (c == '>') {
            closed = true;
            break;
        }
        if (is_pdf_ws(c)) {
            continue;
        }
        int hv = hex_val(c);
        if (hv < 0) {
            return false;
        }
        if (high_nibble < 0) {
            high_nibble = hv;
        } else {
            if (raw_len < sizeof(raw)) {
                raw[raw_len++] = (uint8_t)((high_nibble << 4) | hv);
            }
            high_nibble = -1;
        }
    }

    if (!closed) {
        return false;
    }
    if (high_nibble >= 0 && raw_len < sizeof(raw)) {
        raw[raw_len++] = (uint8_t)(high_nibble << 4);
    }

    finalize_pdf_string(raw, raw_len, out, out_cap);
    *io_pos = pos;
    return true;
}

/* Extract /Title and /Author metadata from buffer range [start, end). */
static void extract_metadata_range(const uint8_t *buf, size_t start, size_t end,
                                   kira_pdf_info_t *info) {
    size_t pos = start;
    while (pos < end) {
        if (info->has_title && info->has_author) {
            return;
        }

        uint8_t c = buf[pos];
        if (c == '%') {
            while (pos < end && !is_pdf_eol(buf[pos])) {
                pos++;
            }
            continue;
        }
        if (c == '(') {
            pos = skip_literal_string(buf, end, pos);
            continue;
        }
        if (c == 's' && (pos == start || is_pdf_token_boundary(buf, end, pos - 1U))) {
            size_t next = skip_stream_block(buf, end, pos);
            if (next != pos) {
                pos = next;
                continue;
            }
        }

        if (c == '/' && !info->has_title &&
            match_bytes(buf, end, pos, "/Title", 6U) &&
            is_pdf_token_boundary(buf, end, pos + 6U)) {
            size_t p = skip_ws_and_comments(buf, end, pos + 6U);
            if (p < end && buf[p] == '(') {
                if (decode_literal_string(buf, end, &p, info->title, sizeof(info->title))) {
                    info->has_title = true;
                    pos = p;
                    continue;
                }
            } else if (p < end && buf[p] == '<') {
                if (decode_hex_string(buf, end, &p, info->title, sizeof(info->title))) {
                    info->has_title = true;
                    pos = p;
                    continue;
                }
            }
        }

        if (c == '/' && !info->has_author &&
            match_bytes(buf, end, pos, "/Author", 7U) &&
            is_pdf_token_boundary(buf, end, pos + 7U)) {
            size_t p = skip_ws_and_comments(buf, end, pos + 7U);
            if (p < end && buf[p] == '(') {
                if (decode_literal_string(buf, end, &p, info->author, sizeof(info->author))) {
                    info->has_author = true;
                    pos = p;
                    continue;
                }
            } else if (p < end && buf[p] == '<') {
                if (decode_hex_string(buf, end, &p, info->author, sizeof(info->author))) {
                    info->has_author = true;
                    pos = p;
                    continue;
                }
            }
        }

        pos++;
    }
}

/* Locate an indirect object "<obj_num> <gen_num> obj ... endobj" and return its range. */
static bool find_indirect_object(const uint8_t *buf, size_t limit,
                                 uint32_t target_obj, uint32_t target_gen,
                                 size_t *out_start, size_t *out_end) {
    size_t pos = 0;
    while (pos < limit) {
        uint8_t c = buf[pos];
        if (c == '%') {
            while (pos < limit && !is_pdf_eol(buf[pos])) {
                pos++;
            }
            continue;
        }
        if (c == '(') {
            pos = skip_literal_string(buf, limit, pos);
            continue;
        }
        if (c == 's' && (pos == 0U || is_pdf_token_boundary(buf, limit, pos - 1U))) {
            size_t next = skip_stream_block(buf, limit, pos);
            if (next != pos) {
                pos = next;
                continue;
            }
        }

        if (is_ascii_digit(c) && (pos == 0U || is_pdf_ws(buf[pos - 1U]))) {
            size_t p = pos;
            uint32_t obj_n = 0;
            uint32_t gen_n = 0;
            if (parse_u32(buf, limit, &p, &obj_n) && obj_n == target_obj) {
                p = skip_ws(buf, limit, p);
                if (parse_u32(buf, limit, &p, &gen_n) && gen_n == target_gen) {
                    p = skip_ws(buf, limit, p);
                    if (match_bytes(buf, limit, p, "obj", 3U) &&
                        is_pdf_token_boundary(buf, limit, p + 3U)) {
                        size_t body_start = p + 3U;
                        size_t scan = body_start;
                        while (scan + 6U <= limit) {
                            if (buf[scan] == '(') {
                                scan = skip_literal_string(buf, limit, scan);
                                continue;
                            }
                            if (match_bytes(buf, limit, scan, "endobj", 6U) &&
                                is_pdf_token_boundary(buf, limit, scan + 6U)) {
                                *out_start = body_start;
                                *out_end = scan;
                                return true;
                            }
                            scan++;
                        }
                        return false;
                    }
                }
            }
        }
        pos++;
    }
    return false;
}

kira_pdf_status_t kira_pdf_inspect_buffer(const uint8_t *buf,
                                          size_t len,
                                          kira_pdf_info_t *out_info) {
    if (!buf || !out_info) {
        return KIRA_PDF_ERR_ARGS;
    }

    memset(out_info, 0, sizeof(*out_info));

    if (len < KIRA_PDF_MIN_SIZE) {
        return KIRA_PDF_ERR_TOO_SMALL;
    }
    if (len > KIRA_PDF_MAX_FILE_SIZE) {
        return KIRA_PDF_ERR_TOO_LARGE;
    }

    out_info->file_size = len;

    /* 1. Verify %PDF-x.y header (1.4 - 2.0) */
    kira_pdf_status_t st = parse_header(buf, len,
                                        &out_info->version_major,
                                        &out_info->version_minor);
    if (st != KIRA_PDF_OK) {
        return st;
    }

    /* 2. Verify %%EOF marker */
    st = find_eof(buf, len, &out_info->eof_offset);
    if (st != KIRA_PDF_OK) {
        return st;
    }

    /* 3. Locate startxref and validate xref offset */
    st = find_startxref(buf, len, out_info->eof_offset,
                        &out_info->startxref_offset,
                        &out_info->xref_offset);
    if (st != KIRA_PDF_OK) {
        return st;
    }

    /* 4. Parse xref table or XRef stream and trailer */
    pdf_trailer_t trailer;
    memset(&trailer, 0, sizeof(trailer));
    st = parse_xref(buf, len, out_info->xref_offset, out_info->startxref_offset,
                    out_info, &trailer);
    if (st != KIRA_PDF_OK) {
        return st;
    }

    /* 5. Count /Type /Page objects across document body */
    size_t body_limit = out_info->xref_offset;
    out_info->page_count = count_pages(buf, body_limit);

    /* 6. Extract /Title and /Author metadata (prefer trailer /Info object) */
    if (trailer.has_info_ref) {
        size_t info_start = 0;
        size_t info_end = 0;
        if (find_indirect_object(buf, body_limit,
                                 trailer.info_obj_num, trailer.info_gen_num,
                                 &info_start, &info_end)) {
            extract_metadata_range(buf, info_start, info_end, out_info);
        }
    }
    if (!out_info->has_title || !out_info->has_author) {
        extract_metadata_range(buf, 0U, body_limit, out_info);
    }

    return KIRA_PDF_OK;
}

kira_pdf_status_t kira_pdf_inspect_file(const char *path,
                                        kira_pdf_info_t *out_info) {
    if (!path || !out_info) {
        return KIRA_PDF_ERR_ARGS;
    }

    memset(out_info, 0, sizeof(*out_info));

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return KIRA_PDF_ERR_IO;
    }

    if (fseek(fp, 0L, SEEK_END) != 0) {
        fclose(fp);
        return KIRA_PDF_ERR_IO;
    }

    long fsize = ftell(fp);
    if (fsize < 0) {
        fclose(fp);
        return KIRA_PDF_ERR_IO;
    }
    if ((size_t)fsize < KIRA_PDF_MIN_SIZE) {
        fclose(fp);
        return KIRA_PDF_ERR_TOO_SMALL;
    }
    if ((size_t)fsize > KIRA_PDF_MAX_FILE_SIZE) {
        fclose(fp);
        return KIRA_PDF_ERR_TOO_LARGE;
    }

    if (fseek(fp, 0L, SEEK_SET) != 0) {
        fclose(fp);
        return KIRA_PDF_ERR_IO;
    }

    size_t len = (size_t)fsize;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) {
        fclose(fp);
        return KIRA_PDF_ERR_OOM;
    }

    size_t nread = fread(buf, 1U, len, fp);
    fclose(fp);

    if (nread != len) {
        free(buf);
        return KIRA_PDF_ERR_IO;
    }

    kira_pdf_status_t st = kira_pdf_inspect_buffer(buf, len, out_info);
    free(buf);
    return st;
}

const char *kira_pdf_strerror(kira_pdf_status_t status) {
    switch (status) {
        case KIRA_PDF_OK:                      return "ok";
        case KIRA_PDF_ERR_ARGS:                return "invalid arguments";
        case KIRA_PDF_ERR_IO:                  return "file I/O error";
        case KIRA_PDF_ERR_TOO_SMALL:           return "PDF buffer too small";
        case KIRA_PDF_ERR_TOO_LARGE:           return "PDF exceeds maximum size";
        case KIRA_PDF_ERR_BAD_HEADER:          return "invalid %PDF header";
        case KIRA_PDF_ERR_UNSUPPORTED_VERSION: return "unsupported PDF version (expected 1.4-2.0)";
        case KIRA_PDF_ERR_NO_EOF:              return "missing %%EOF marker";
        case KIRA_PDF_ERR_NO_STARTXREF:        return "missing or invalid startxref";
        case KIRA_PDF_ERR_BAD_XREF:            return "invalid xref table or stream";
        case KIRA_PDF_ERR_OOM:                 return "out of memory";
        default:                               return "unknown error";
    }
}
