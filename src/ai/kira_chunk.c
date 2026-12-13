#include "kira_chunk.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal UTF-8 & ASCII Helpers
 * ------------------------------------------------------------------------- */

static bool is_utf8_cont(unsigned char b) {
    return (b & 0xC0U) == 0x80U;
}

/* Return byte length of one UTF-8 codepoint starting at data[pos] within len. */
static size_t utf8_step_fwd(const char *data, size_t len, size_t pos) {
    if (data == NULL || pos >= len) {
        return 0U;
    }
    unsigned char b = (unsigned char)data[pos];
    size_t want = 1U;
    if ((b & 0x80U) == 0x00U) {
        want = 1U;
    } else if (b >= 0xC2U && b <= 0xDFU) {
        want = 2U;
    } else if (b >= 0xE0U && b <= 0xEFU) {
        want = 3U;
    } else if (b >= 0xF0U && b <= 0xF4U) {
        want = 4U;
    } else {
        /* Stray continuation (0x80..0xBF), overlong lead (0xC0..0xC1), or invalid (0xF5..0xFF) */
        return 1U;
    }

    size_t rem = len - pos;
    if (want > rem) {
        want = rem;
    }
    for (size_t k = 1U; k < want; ++k) {
        if (!is_utf8_cont((unsigned char)data[pos + k])) {
            return k;
        }
    }
    return want;
}

/* Advance by up to max_chars UTF-8 codepoints starting at pos. */
static size_t advance_chars(const char *data, size_t len, size_t pos, size_t max_chars) {
    size_t cur = pos;
    size_t count = 0U;
    while (cur < len && count < max_chars) {
        size_t step = utf8_step_fwd(data, len, cur);
        if (step == 0U) {
            break;
        }
        cur += step;
        count++;
    }
    return cur;
}

/* Step backwards by up to n_chars UTF-8 codepoints from end_pos, not before floor_pos. */
static size_t retreat_chars(const char *data, size_t floor_pos, size_t end_pos, size_t n_chars) {
    if (data == NULL || end_pos <= floor_pos || n_chars == 0U) {
        return (end_pos < floor_pos) ? floor_pos : end_pos;
    }
    size_t cur = end_pos;
    size_t count = 0U;
    while (cur > floor_pos && count < n_chars) {
        size_t pos = cur - 1U;
        if (is_utf8_cont((unsigned char)data[pos])) {
            /* Look back at most 3 bytes within [floor_pos, pos) for a matching lead byte */
            size_t max_back = (pos - floor_pos < 3U) ? (pos - floor_pos) : 3U;
            size_t matched_lead = pos;
            for (size_t d = 1U; d <= max_back; ++d) {
                unsigned char lead = (unsigned char)data[pos - d];
                if (is_utf8_cont(lead)) {
                    continue;
                }
                size_t expected = 0U;
                if (lead >= 0xC2U && lead <= 0xDFU) {
                    expected = 2U;
                } else if (lead >= 0xE0U && lead <= 0xEFU) {
                    expected = 3U;
                } else if (lead >= 0xF0U && lead <= 0xF4U) {
                    expected = 4U;
                }
                if (expected > d) {
                    matched_lead = pos - d;
                }
                break;
            }
            cur = matched_lead;
        } else {
            cur = pos;
        }
        count++;
    }
    return cur;
}

static bool is_ascii_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_horiz_ws(char c) {
    return c == ' ' || c == '\t';
}

static bool is_sentence_punct(char c) {
    return c == '.' || c == '!' || c == '?';
}

static bool is_closing_punct(char c) {
    return c == '"' || c == '\'' || c == ')' || c == ']';
}

static uint32_t count_newlines(const char *data, size_t start, size_t end) {
    uint32_t n = 0U;
    for (size_t i = start; i < end; ++i) {
        if (data[i] == '\n') {
            n++;
        }
    }
    return n;
}

/* -------------------------------------------------------------------------
 * Markdown Fence & ATX Heading Helpers
 * ------------------------------------------------------------------------- */

/* Check if line starting at line_start is a Markdown fenced code delimiter (``` or ~~~). */
static bool parse_fence_line(const char *doc, size_t doc_len, size_t line_start,
                             char *out_char, uint8_t *out_len) {
    size_t i = line_start;
    size_t spaces = 0U;
    while (i < doc_len && doc[i] == ' ' && spaces < 3U) {
        i++;
        spaces++;
    }
    if (i >= doc_len || (doc[i] != '`' && doc[i] != '~')) {
        return false;
    }
    char ch = doc[i];
    size_t run = 0U;
    while (i < doc_len && doc[i] == ch) {
        i++;
        run++;
    }
    if (run < 3U) {
        return false;
    }
    /* Backtick info strings cannot contain backticks in CommonMark. */
    if (ch == '`') {
        size_t j = i;
        while (j < doc_len && doc[j] != '\n') {
            if (doc[j] == '`') {
                return false;
            }
            j++;
        }
    }
    *out_char = ch;
    *out_len = (run > 255U) ? 255U : (uint8_t)run;
    return true;
}

/* Check if line starting at line_start is an ATX heading (#{1,6} [ \t]). */
static bool parse_atx_heading(const char *doc, size_t doc_len, size_t line_start,
                              size_t *out_end) {
    size_t i = line_start;
    size_t spaces = 0U;
    while (i < doc_len && doc[i] == ' ' && spaces < 3U) {
        i++;
        spaces++;
    }
    size_t hashes = 0U;
    while (i < doc_len && doc[i] == '#' && hashes < 7U) {
        i++;
        hashes++;
    }
    if (hashes == 0U || hashes > 6U) {
        return false;
    }
    if (i >= doc_len || !is_horiz_ws(doc[i])) {
        return false;
    }
    /* Find end of heading line (excluding \r and \n). */
    size_t end = i;
    while (end < doc_len && doc[end] != '\n' && doc[end] != '\r') {
        end++;
    }
    while (end > line_start && is_horiz_ws(doc[end - 1U])) {
        end--;
    }
    if (out_end != NULL) {
        *out_end = end;
    }
    return true;
}

/*
 * Advance Markdown fence/heading state from old_pos to new_pos.
 * Assumes old_pos is either 0 or we only inspect lines that START in [old_pos, new_pos).
 */
static void md_advance_state(kira_chunk_iter_t *iter, size_t old_pos, size_t new_pos) {
    const char *doc = iter->doc;
    size_t doc_len = iter->doc_len;
    size_t i = old_pos;

    while (i < new_pos) {
        bool at_line_start = (i == 0U) || (doc[i - 1U] == '\n');
        if (at_line_start) {
            char fch = 0;
            uint8_t flen = 0U;
            if (parse_fence_line(doc, doc_len, i, &fch, &flen)) {
                if (!iter->in_fence) {
                    iter->in_fence = true;
                    iter->fence_char = fch;
                    iter->fence_len = flen;
                } else if (fch == iter->fence_char && flen >= iter->fence_len) {
                    iter->in_fence = false;
                    iter->fence_char = 0;
                    iter->fence_len = 0U;
                }
            } else if (!iter->in_fence) {
                size_t hend = 0U;
                if (parse_atx_heading(doc, doc_len, i, &hend)) {
                    iter->active_heading_start = i;
                    iter->active_heading_end = hend;
                }
            }
        }
        /* Skip to start of next line */
        while (i < new_pos && doc[i] != '\n') {
            i++;
        }
        if (i < new_pos && doc[i] == '\n') {
            i++;
        }
    }
}

/* -------------------------------------------------------------------------
 * Boundary Selection
 * ------------------------------------------------------------------------- */

/*
 * Find the best split point in (min_byte, limit_byte] for a chunk starting at raw_start.
 * Priority:
 *   1. Markdown ATX heading (when KIRA_CHUNK_FLAG_MARKDOWN is set, outside fenced code)
 *   2. Paragraph break (\n\n or \r\n\r\n or blank line)
 *   3. Sentence boundary (. ! ? followed by whitespace/newline, optional closing quote/paren)
 *   4. Single line break (\n)
 *   5. Word boundary (space/tab)
 *   6. Hard UTF-8 safe split at limit_byte
 */
static size_t find_best_split(const kira_chunk_iter_t *iter,
                              size_t raw_start,
                              size_t min_byte,
                              size_t limit_byte,
                              kira_chunk_boundary_t *out_boundary) {
    const char *doc = iter->doc;
    size_t doc_len = iter->doc_len;
    bool md_mode = (iter->cfg.flags & KIRA_CHUNK_FLAG_MARKDOWN) != 0U;

    size_t best_heading   = 0U;
    size_t best_paragraph = 0U;
    size_t best_sentence  = 0U;
    size_t best_line      = 0U;
    size_t best_word      = 0U;

    /* Track fence state across [raw_start, limit_byte] for Markdown heading detection */
    bool in_fence = iter->in_fence;
    char fence_char = iter->fence_char;
    uint8_t fence_len = iter->fence_len;

    for (size_t i = raw_start; i < limit_byte; ++i) {
        char c = doc[i];

        /* 1. Markdown fence & ATX heading detection at line starts */
        if (md_mode && ((i == 0U) || (doc[i - 1U] == '\n'))) {
            char fch = 0;
            uint8_t flen = 0U;
            if (parse_fence_line(doc, doc_len, i, &fch, &flen)) {
                if (!in_fence) {
                    in_fence = true;
                    fence_char = fch;
                    fence_len = flen;
                } else if (fch == fence_char && flen >= fence_len) {
                    in_fence = false;
                    fence_char = 0;
                    fence_len = 0U;
                }
            } else if (!in_fence && i >= min_byte && i > raw_start) {
                if (parse_atx_heading(doc, doc_len, i, NULL)) {
                    best_heading = i; /* Split right before '#' so heading starts next chunk */
                }
            }
        }

        /* 2. Paragraph break (\n\n, \r\n\r\n, or blank line with only spaces/tabs) */
        if (c == '\n') {
            size_t j = i + 1U;
            while (j < limit_byte && is_horiz_ws(doc[j])) {
                j++;
            }
            if (j < limit_byte && doc[j] == '\r' && (j + 1U) < limit_byte && doc[j + 1U] == '\n') {
                j += 2U;
                /* Consume any additional consecutive blank lines within limit */
                while (j < limit_byte && (doc[j] == '\n' ||
                       (doc[j] == '\r' && (j + 1U) < limit_byte && doc[j + 1U] == '\n'))) {
                    j += (doc[j] == '\r') ? 2U : 1U;
                }
                if (j >= min_byte && j <= limit_byte) {
                    best_paragraph = j;
                }
            } else if (j < limit_byte && doc[j] == '\n') {
                j++;
                while (j < limit_byte && doc[j] == '\n') {
                    j++;
                }
                if (j >= min_byte && j <= limit_byte) {
                    best_paragraph = j;
                }
            }

            /* 4. Single newline boundary */
            if ((i + 1U) >= min_byte && (i + 1U) <= limit_byte) {
                best_line = i + 1U;
            }
        }

        /* 3. Sentence boundary (. ! ?) followed by whitespace or newline */
        if (is_sentence_punct(c)) {
            size_t j = i + 1U;
            while (j < doc_len && is_closing_punct(doc[j])) {
                j++;
            }
            if (j < doc_len && is_ascii_ws(doc[j])) {
                size_t split = j;
                if (doc[j] == '\r' && (j + 1U) < doc_len && doc[j + 1U] == '\n') {
                    split = j + 2U;
                } else {
                    split = j + 1U;
                }
                if (split > limit_byte) {
                    /* Delimiter space/newline sits at limit_byte; split right before it */
                    if (j <= limit_byte && j >= min_byte) {
                        best_sentence = j;
                    }
                } else if (split >= min_byte) {
                    best_sentence = split;
                }
            }
        }

        /* 5. Word boundary (space/tab) */
        if (is_horiz_ws(c)) {
            if ((i + 1U) >= min_byte && (i + 1U) <= limit_byte) {
                best_word = i + 1U;
            }
        }
    }

    if (best_heading != 0U) {
        *out_boundary = KIRA_CHUNK_BOUNDARY_HEADING;
        return best_heading;
    }
    if (best_paragraph != 0U) {
        *out_boundary = KIRA_CHUNK_BOUNDARY_PARAGRAPH;
        return best_paragraph;
    }
    if (best_sentence != 0U) {
        *out_boundary = KIRA_CHUNK_BOUNDARY_SENTENCE;
        return best_sentence;
    }
    if (best_line != 0U) {
        *out_boundary = KIRA_CHUNK_BOUNDARY_LINE;
        return best_line;
    }
    if (best_word != 0U) {
        *out_boundary = KIRA_CHUNK_BOUNDARY_WORD;
        return best_word;
    }

    *out_boundary = KIRA_CHUNK_BOUNDARY_HARD;
    return limit_byte;
}

/* -------------------------------------------------------------------------
 * Public API Implementation
 * ------------------------------------------------------------------------- */

kira_chunk_config_t kira_chunk_config_default(void) {
    kira_chunk_config_t cfg;
    cfg.max_chars     = KIRA_CHUNK_DEFAULT_MAX_CHARS;
    cfg.overlap_chars = KIRA_CHUNK_DEFAULT_OVERLAP_CHARS;
    cfg.min_chars     = 0U;
    cfg.flags         = KIRA_CHUNK_FLAG_MARKDOWN | KIRA_CHUNK_FLAG_SNAP_OVERLAP;
    return cfg;
}

int kira_chunk_config_validate(const kira_chunk_config_t *cfg) {
    if (cfg == NULL) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    if (cfg->max_chars == 0U) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    if (cfg->overlap_chars >= cfg->max_chars) {
        return KIRA_CHUNK_ERR_OVERLAP;
    }
    return KIRA_CHUNK_OK;
}

uint64_t kira_chunk_hash64(const char *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    if (data == NULL || len == 0U) {
        return h;
    }
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)(unsigned char)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

size_t kira_chunk_utf8_count(const char *data, size_t len) {
    if (data == NULL || len == 0U) {
        return 0U;
    }
    size_t count = 0U;
    size_t pos = 0U;
    while (pos < len) {
        size_t step = utf8_step_fwd(data, len, pos);
        if (step == 0U) {
            break;
        }
        pos += step;
        count++;
    }
    return count;
}

int kira_chunk_iter_init(kira_chunk_iter_t *iter,
                         const char *doc,
                         size_t doc_len,
                         const kira_chunk_config_t *cfg) {
    if (iter == NULL) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    if (doc == NULL && doc_len > 0U) {
        return KIRA_CHUNK_ERR_ARGS;
    }

    kira_chunk_config_t effective = (cfg != NULL) ? *cfg : kira_chunk_config_default();
    int v = kira_chunk_config_validate(&effective);
    if (v != KIRA_CHUNK_OK) {
        return v;
    }

    memset(iter, 0, sizeof(*iter));
    iter->doc      = doc;
    iter->doc_len  = doc_len;
    iter->cfg      = effective;
    iter->raw_pos  = 0U;
    iter->cur_line = 1U;
    iter->done     = (doc_len == 0U);
    return KIRA_CHUNK_OK;
}

int kira_chunk_iter_next(kira_chunk_iter_t *iter, kira_chunk_t *out_chunk) {
    if (iter == NULL || out_chunk == NULL) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    if (iter->doc == NULL && iter->doc_len > 0U) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    int v = kira_chunk_config_validate(&iter->cfg);
    if (v != KIRA_CHUNK_OK) {
        return v;
    }

    while (!iter->done && iter->raw_pos < iter->doc_len) {
        size_t raw_start = iter->raw_pos;
        size_t limit_byte = advance_chars(iter->doc, iter->doc_len, raw_start, iter->cfg.max_chars);
        if (limit_byte <= raw_start) {
            size_t step = utf8_step_fwd(iter->doc, iter->doc_len, raw_start);
            limit_byte = raw_start + (step > 0U ? step : 1U);
            if (limit_byte > iter->doc_len) {
                limit_byte = iter->doc_len;
            }
        }

        size_t raw_end = limit_byte;
        kira_chunk_boundary_t boundary = KIRA_CHUNK_BOUNDARY_EOF;

        if (limit_byte < iter->doc_len) {
            /* Ensure split is strictly beyond overlap_chars so next_pos > raw_start */
            size_t min_req_chars = iter->cfg.overlap_chars + 1U;
            if (iter->cfg.min_chars > min_req_chars) {
                min_req_chars = iter->cfg.min_chars;
            }
            if (min_req_chars > iter->cfg.max_chars) {
                min_req_chars = iter->cfg.max_chars;
            }
            size_t min_byte = advance_chars(iter->doc, iter->doc_len, raw_start, min_req_chars);
            if (min_byte > limit_byte) {
                min_byte = limit_byte;
            }
            raw_end = find_best_split(iter, raw_start, min_byte, limit_byte, &boundary);
            if (raw_end <= raw_start || raw_end > limit_byte) {
                raw_end = limit_byte;
                boundary = KIRA_CHUNK_BOUNDARY_HARD;
            }
        } else {
            boundary = KIRA_CHUNK_BOUNDARY_EOF;
        }

        /* Compute emitted [emit_start, emit_end) applying optional whitespace trimming */
        size_t emit_start = raw_start;
        size_t emit_end = raw_end;
        bool trim = (iter->cfg.flags & KIRA_CHUNK_FLAG_TRIM) != 0U;
        if (trim) {
            while (emit_start < emit_end && is_ascii_ws(iter->doc[emit_start])) {
                emit_start++;
            }
            while (emit_end > emit_start && is_ascii_ws(iter->doc[emit_end - 1U])) {
                emit_end--;
            }
        }

        /* Compute active Markdown heading for this chunk */
        size_t h_start = iter->active_heading_start;
        size_t h_end   = iter->active_heading_end;
        if ((iter->cfg.flags & KIRA_CHUNK_FLAG_MARKDOWN) != 0U && !iter->in_fence) {
            /* If the chunk itself begins on an ATX heading line, reflect it immediately */
            size_t probe = raw_start;
            while (probe < raw_end && (iter->doc[probe] == '\n' || iter->doc[probe] == '\r')) {
                probe++;
            }
            if (probe < raw_end && (probe == 0U || iter->doc[probe - 1U] == '\n')) {
                size_t hend = 0U;
                if (parse_atx_heading(iter->doc, iter->doc_len, probe, &hend)) {
                    h_start = probe;
                    h_end   = hend;
                }
            }
        }

        /* Compute next_raw_start for the following chunk */
        size_t next_raw_start = raw_end;
        if (raw_end >= iter->doc_len) {
            iter->done = true;
        } else if (iter->cfg.overlap_chars > 0U) {
            /* Strict forward progress floor: at least 1 UTF-8 char past raw_start */
            size_t min_next = advance_chars(iter->doc, iter->doc_len, raw_start, 1U);
            if (min_next > raw_end) {
                min_next = raw_end;
            }
            size_t back = retreat_chars(iter->doc, min_next, raw_end, iter->cfg.overlap_chars);

            if ((iter->cfg.flags & KIRA_CHUNK_FLAG_SNAP_OVERLAP) != 0U &&
                back > min_next && back < raw_end && !is_ascii_ws(iter->doc[back - 1U])) {
                /* Snap forward to start of next word if one exists before raw_end */
                size_t snap = back;
                while (snap < raw_end && !is_ascii_ws(iter->doc[snap])) {
                    snap++;
                }
                while (snap < raw_end && is_horiz_ws(iter->doc[snap])) {
                    snap++;
                }
                if (snap < raw_end && snap > back) {
                    back = snap;
                }
            }
            next_raw_start = (back > raw_start) ? back : min_next;
        }

        /* Guarantee strict forward progress so malformed input can never stall */
        if (!iter->done && next_raw_start <= raw_start) {
            size_t step = utf8_step_fwd(iter->doc, iter->doc_len, raw_start);
            next_raw_start = raw_start + (step > 0U ? step : 1U);
            if (next_raw_start >= iter->doc_len) {
                next_raw_start = iter->doc_len;
                iter->done = true;
            }
        }

        /* Save line number at raw_start before advancing iterator state */
        uint32_t raw_start_line = iter->cur_line;

        /* Advance iterator state from raw_start to next_raw_start */
        if (!iter->done) {
            iter->cur_line += count_newlines(iter->doc, raw_start, next_raw_start);
            if ((iter->cfg.flags & KIRA_CHUNK_FLAG_MARKDOWN) != 0U) {
                md_advance_state(iter, raw_start, next_raw_start);
            }
            iter->raw_pos = next_raw_start;
        } else {
            iter->raw_pos = iter->doc_len;
        }

        /* If trimmed chunk is empty, skip emitting and continue to next window */
        if (trim && emit_start >= emit_end) {
            continue;
        }

        /* Populate output chunk descriptor */
        uint32_t start_line = raw_start_line + count_newlines(iter->doc, raw_start, emit_start);
        uint32_t end_line = start_line;
        if (emit_end > emit_start) {
            /* Exclude trailing '\n' at emit_end - 1 from incrementing end_line */
            end_line = start_line + count_newlines(iter->doc, emit_start, emit_end - 1U);
        }

        size_t overlap_bytes = 0U;
        if (iter->has_prev && emit_start < iter->prev_end_byte) {
            overlap_bytes = iter->prev_end_byte - emit_start;
        }

        memset(out_chunk, 0, sizeof(*out_chunk));
        out_chunk->index         = iter->next_index++;
        out_chunk->start_byte    = emit_start;
        out_chunk->end_byte      = emit_end;
        out_chunk->char_count    = kira_chunk_utf8_count(iter->doc + emit_start, emit_end - emit_start);
        out_chunk->overlap_bytes = overlap_bytes;
        out_chunk->start_line    = start_line;
        out_chunk->end_line      = end_line;
        out_chunk->heading_start = h_start;
        out_chunk->heading_end   = h_end;
        out_chunk->boundary      = boundary;
        out_chunk->content_hash  = kira_chunk_hash64(iter->doc + emit_start, emit_end - emit_start);

        iter->prev_end_byte = emit_end;
        iter->has_prev      = true;
        return 1;
    }

    return 0;
}

int kira_chunk_split(const char *doc,
                     size_t doc_len,
                     const kira_chunk_config_t *cfg,
                     kira_chunk_t *out_chunks,
                     size_t out_cap,
                     size_t *out_count) {
    if (out_chunks == NULL && out_cap > 0U) {
        return KIRA_CHUNK_ERR_ARGS;
    }

    kira_chunk_iter_t iter;
    int rc = kira_chunk_iter_init(&iter, doc, doc_len, cfg);
    if (rc != KIRA_CHUNK_OK) {
        return rc;
    }

    bool count_only = (out_chunks == NULL && out_cap == 0U);
    size_t total = 0U;
    kira_chunk_t tmp;

    while ((rc = kira_chunk_iter_next(&iter, &tmp)) == 1) {
        if (!count_only && total < out_cap) {
            out_chunks[total] = tmp;
        }
        total++;
    }
    if (rc < 0) {
        return rc;
    }

    if (out_count != NULL) {
        *out_count = total;
    }
    if (!count_only && total > out_cap) {
        return KIRA_CHUNK_ERR_CAPACITY;
    }
    return KIRA_CHUNK_OK;
}

int kira_chunk_split_cstr(const char *doc_cstr,
                          const kira_chunk_config_t *cfg,
                          kira_chunk_t *out_chunks,
                          size_t out_cap,
                          size_t *out_count) {
    if (doc_cstr == NULL) {
        return KIRA_CHUNK_ERR_ARGS;
    }
    return kira_chunk_split(doc_cstr, strlen(doc_cstr), cfg, out_chunks, out_cap, out_count);
}

int kira_chunk_stats(const char *doc,
                     size_t doc_len,
                     const kira_chunk_config_t *cfg,
                     kira_chunk_stats_t *out_stats) {
    if (out_stats == NULL) {
        return KIRA_CHUNK_ERR_ARGS;
    }

    kira_chunk_iter_t iter;
    int rc = kira_chunk_iter_init(&iter, doc, doc_len, cfg);
    if (rc != KIRA_CHUNK_OK) {
        return rc;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->total_doc_bytes = doc_len;
    out_stats->total_doc_chars = kira_chunk_utf8_count(doc, doc_len);

    kira_chunk_t c;
    while ((rc = kira_chunk_iter_next(&iter, &c)) == 1) {
        if (out_stats->total_chunks == 0U || c.char_count < out_stats->min_chunk_chars) {
            out_stats->min_chunk_chars = c.char_count;
        }
        if (c.char_count > out_stats->max_chunk_chars) {
            out_stats->max_chunk_chars = c.char_count;
        }
        out_stats->total_chunks++;
        out_stats->total_overlap_bytes += c.overlap_bytes;

        switch (c.boundary) {
            case KIRA_CHUNK_BOUNDARY_HEADING:   out_stats->heading_splits++;   break;
            case KIRA_CHUNK_BOUNDARY_PARAGRAPH: out_stats->paragraph_splits++; break;
            case KIRA_CHUNK_BOUNDARY_SENTENCE:  out_stats->sentence_splits++;  break;
            case KIRA_CHUNK_BOUNDARY_LINE:      out_stats->line_splits++;      break;
            case KIRA_CHUNK_BOUNDARY_WORD:      out_stats->word_splits++;      break;
            case KIRA_CHUNK_BOUNDARY_HARD:      out_stats->hard_splits++;      break;
            case KIRA_CHUNK_BOUNDARY_EOF:       break;
        }
    }
    return (rc < 0) ? rc : KIRA_CHUNK_OK;
}

size_t kira_chunk_copy_text(const char *doc,
                            size_t doc_len,
                            const kira_chunk_t *chunk,
                            char *dst,
                            size_t dst_cap) {
    if (doc == NULL || chunk == NULL || chunk->start_byte > chunk->end_byte ||
        chunk->end_byte > doc_len) {
        if (dst != NULL && dst_cap > 0U) {
            dst[0] = '\0';
        }
        return 0U;
    }
    size_t len = chunk->end_byte - chunk->start_byte;
    if (dst != NULL && dst_cap > 0U) {
        size_t copy_n = (len < dst_cap - 1U) ? len : (dst_cap - 1U);
        if (copy_n > 0U) {
            memcpy(dst, doc + chunk->start_byte, copy_n);
        }
        dst[copy_n] = '\0';
    }
    return len;
}

const char *kira_chunk_boundary_name(kira_chunk_boundary_t boundary) {
    switch (boundary) {
        case KIRA_CHUNK_BOUNDARY_EOF:       return "eof";
        case KIRA_CHUNK_BOUNDARY_HEADING:   return "heading";
        case KIRA_CHUNK_BOUNDARY_PARAGRAPH: return "paragraph";
        case KIRA_CHUNK_BOUNDARY_SENTENCE:  return "sentence";
        case KIRA_CHUNK_BOUNDARY_LINE:      return "line";
        case KIRA_CHUNK_BOUNDARY_WORD:      return "word";
        case KIRA_CHUNK_BOUNDARY_HARD:      return "hard";
    }
    return "unknown";
}

const char *kira_chunk_strerror(int err) {
    switch (err) {
        case KIRA_CHUNK_OK:           return "ok";
        case KIRA_CHUNK_ERR_ARGS:     return "invalid argument";
        case KIRA_CHUNK_ERR_OVERLAP:  return "overlap_chars must be less than max_chars";
        case KIRA_CHUNK_ERR_CAPACITY: return "output chunk buffer capacity too small";
    }
    return "unknown error";
}

/* -------------------------------------------------------------------------
 * Iterative Zero-Stack-Overflow Structural Brace/Heading Chunker (A10)
 * ------------------------------------------------------------------------- */

enum {
    KIRA_LEX_NORMAL             = 0U,
    KIRA_LEX_DQUOTE             = 1U,
    KIRA_LEX_SQUOTE             = 2U,
    KIRA_LEX_BQUOTE             = 3U,
    KIRA_LEX_LINE_COMMENT       = 4U,
    KIRA_LEX_BLOCK_COMMENT_INIT = 5U,
    KIRA_LEX_BLOCK_COMMENT      = 6U,
    KIRA_LEX_BLOCK_COMMENT_STAR = 7U
};

typedef struct {
    uint32_t true_depth;
    uint8_t  lex_mode;
    bool     escaped;
    bool     in_fence;
    bool     on_fence_line;
    char     fence_char;
    uint8_t  fence_len;
} kira_struct_state_t;

static bool is_ascii_alnum(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

static uint16_t clamp_struct_depth(uint32_t d) {
    return (d > (uint32_t)KIRA_CHUNK_STRUCTURAL_MAX_DEPTH)
               ? (uint16_t)KIRA_CHUNK_STRUCTURAL_MAX_DEPTH
               : (uint16_t)d;
}

size_t kira_chunk_split_structural(const char *text,
                                   size_t text_len,
                                   size_t max_chunk_bytes,
                                   kira_chunk_span_t *out_spans,
                                   size_t max_spans) {
    if (text == NULL || text_len == 0U || max_chunk_bytes == 0U) {
        return 0U;
    }
    if (out_spans == NULL && max_spans > 0U) {
        return 0U;
    }
    if (out_spans != NULL && max_spans == 0U) {
        return 0U;
    }

    const bool count_only = (out_spans == NULL);
    size_t emitted = 0U;
    size_t chunk_start = 0U;

    kira_struct_state_t state;
    memset(&state, 0, sizeof(state));

    while (chunk_start < text_len) {
        if (!count_only && emitted >= max_spans) {
            break;
        }

        size_t rem = text_len - chunk_start;
        size_t limit = (rem <= max_chunk_bytes) ? text_len : (chunk_start + max_chunk_bytes);

        /* Keep hard split UTF-8 safe without violating max_chunk_bytes or stalling */
        if (limit < text_len && is_utf8_cont((unsigned char)text[limit])) {
            size_t back = limit;
            size_t steps = 0U;
            while (back > chunk_start && steps < 3U && is_utf8_cont((unsigned char)text[back])) {
                back--;
                steps++;
            }
            if (back > chunk_start && !is_utf8_cont((unsigned char)text[back])) {
                limit = back;
            }
        }

        kira_struct_state_t cur = state;
        uint16_t max_depth = clamp_struct_depth(cur.true_depth);

        size_t best_top = 0U;
        kira_struct_state_t best_top_state = cur;
        uint16_t best_top_depth = max_depth;

        bool has_brace = false;
        size_t best_brace = 0U;
        uint32_t best_brace_level = UINT32_MAX;
        kira_struct_state_t best_brace_state = cur;
        uint16_t best_brace_depth = max_depth;

        size_t best_para = 0U;
        kira_struct_state_t best_para_state = cur;
        uint16_t best_para_depth = max_depth;

        size_t best_line = 0U;
        kira_struct_state_t best_line_state = cur;
        uint16_t best_line_depth = max_depth;

        for (size_t i = chunk_start; i < limit; ++i) {
            char c = text[i];
            bool at_line_start = (i == 0U) || (text[i - 1U] == '\n');

            if (cur.lex_mode == KIRA_LEX_LINE_COMMENT) {
                if (c == '\n') {
                    cur.lex_mode = KIRA_LEX_NORMAL;
                }
            } else if (cur.lex_mode == KIRA_LEX_BLOCK_COMMENT_INIT) {
                /* Consumes the asterisk immediately following slash in block-comment open */
                cur.lex_mode = KIRA_LEX_BLOCK_COMMENT;
            } else if (cur.lex_mode == KIRA_LEX_BLOCK_COMMENT) {
                if (c == '*') {
                    cur.lex_mode = KIRA_LEX_BLOCK_COMMENT_STAR;
                }
            } else if (cur.lex_mode == KIRA_LEX_BLOCK_COMMENT_STAR) {
                if (c == '/') {
                    cur.lex_mode = KIRA_LEX_NORMAL;
                } else if (c != '*') {
                    cur.lex_mode = KIRA_LEX_BLOCK_COMMENT;
                }
            } else if (cur.lex_mode == KIRA_LEX_DQUOTE) {
                if (cur.escaped) {
                    cur.escaped = false;
                } else if (c == '\\') {
                    cur.escaped = true;
                } else if (c == '"' || c == '\n') {
                    cur.lex_mode = KIRA_LEX_NORMAL;
                }
            } else if (cur.lex_mode == KIRA_LEX_SQUOTE) {
                if (cur.escaped) {
                    cur.escaped = false;
                } else if (c == '\\') {
                    cur.escaped = true;
                } else if (c == '\'' || c == '\n') {
                    cur.lex_mode = KIRA_LEX_NORMAL;
                }
            } else if (cur.lex_mode == KIRA_LEX_BQUOTE) {
                if (cur.escaped) {
                    cur.escaped = false;
                } else if (c == '\\') {
                    cur.escaped = true;
                } else if (c == '`') {
                    cur.lex_mode = KIRA_LEX_NORMAL;
                }
            } else {
                /* KIRA_LEX_NORMAL */
                if (at_line_start) {
                    char fch = 0;
                    uint8_t flen = 0U;
                    if (parse_fence_line(text, text_len, i, &fch, &flen)) {
                        if (!cur.in_fence) {
                            cur.in_fence = true;
                            cur.fence_char = fch;
                            cur.fence_len = flen;
                        } else if (fch == cur.fence_char && flen >= cur.fence_len) {
                            cur.in_fence = false;
                            cur.fence_char = 0;
                            cur.fence_len = 0U;
                        }
                        cur.on_fence_line = true;
                    } else if (!cur.in_fence && cur.true_depth == 0U && i > chunk_start &&
                               parse_atx_heading(text, text_len, i, NULL)) {
                        /* Split right before top-level Markdown ATX heading */
                        best_top = i;
                        best_top_state = cur;
                        best_top_depth = max_depth;
                    }
                }

                if (cur.on_fence_line) {
                    if (c == '\n') {
                        cur.on_fence_line = false;
                    }
                } else if (c == '/' && (i + 1U) < text_len && text[i + 1U] == '/') {
                    cur.lex_mode = KIRA_LEX_LINE_COMMENT;
                } else if (c == '/' && (i + 1U) < text_len && text[i + 1U] == '*') {
                    cur.lex_mode = KIRA_LEX_BLOCK_COMMENT_INIT;
                } else if (c == '"') {
                    cur.lex_mode = KIRA_LEX_DQUOTE;
                    cur.escaped = false;
                } else if (c == '\'') {
                    if (i == 0U || !is_ascii_alnum(text[i - 1U])) {
                        cur.lex_mode = KIRA_LEX_SQUOTE;
                        cur.escaped = false;
                    }
                } else if (c == '`') {
                    cur.lex_mode = KIRA_LEX_BQUOTE;
                    cur.escaped = false;
                } else if (c == '{') {
                    if (cur.true_depth < UINT32_MAX) {
                        cur.true_depth++;
                    }
                    uint16_t cd = clamp_struct_depth(cur.true_depth);
                    if (cd > max_depth) {
                        max_depth = cd;
                    }
                } else if (c == '}') {
                    uint32_t prev_depth = cur.true_depth;
                    if (cur.true_depth > 0U) {
                        cur.true_depth--;
                    }
                    size_t end_pos = i + 1U;
                    if (end_pos < limit && text[end_pos] == ';') {
                        end_pos++;
                    }
                    if (end_pos < limit && text[end_pos] == '\r' &&
                        (end_pos + 1U) < limit && text[end_pos + 1U] == '\n') {
                        end_pos += 2U;
                    } else if (end_pos < limit && text[end_pos] == '\n') {
                        end_pos++;
                    }

                    if (prev_depth == 1U && cur.true_depth == 0U) {
                        best_top = end_pos;
                        best_top_state = cur;
                        best_top_depth = max_depth;
                    } else if (prev_depth > 0U &&
                               (!has_brace || cur.true_depth <= best_brace_level)) {
                        has_brace = true;
                        best_brace = end_pos;
                        best_brace_level = cur.true_depth;
                        best_brace_state = cur;
                        best_brace_depth = max_depth;
                    }
                }
            }

            /* Track paragraph and line boundaries after updating state for '\n' */
            if (c == '\n') {
                best_line = i + 1U;
                best_line_state = cur;
                best_line_depth = max_depth;

                size_t j = i + 1U;
                while (j < limit && is_horiz_ws(text[j])) {
                    j++;
                }
                if (j < limit && text[j] == '\r' && (j + 1U) < limit && text[j + 1U] == '\n') {
                    j += 2U;
                    best_para = j;
                    best_para_state = cur;
                    best_para_depth = max_depth;
                } else if (j < limit && text[j] == '\n') {
                    j++;
                    best_para = j;
                    best_para_state = cur;
                    best_para_depth = max_depth;
                }
            }
        }

        size_t split_end = limit;
        kira_struct_state_t next_state = cur;
        uint16_t span_depth = max_depth;

        if (limit < text_len) {
            if (best_top > chunk_start) {
                split_end = best_top;
                next_state = best_top_state;
                span_depth = best_top_depth;
            } else if (has_brace && best_brace > chunk_start) {
                split_end = best_brace;
                next_state = best_brace_state;
                span_depth = best_brace_depth;
            } else if (best_para > chunk_start) {
                split_end = best_para;
                next_state = best_para_state;
                span_depth = best_para_depth;
            } else if (best_line > chunk_start) {
                split_end = best_line;
                next_state = best_line_state;
                span_depth = best_line_depth;
            }
        }

        if (split_end <= chunk_start) {
            split_end = limit;
            next_state = cur;
            span_depth = max_depth;
        }

        if (!count_only) {
            out_spans[emitted].offset = chunk_start;
            out_spans[emitted].len    = split_end - chunk_start;
            out_spans[emitted].depth  = span_depth;
        }
        emitted++;

        chunk_start = split_end;
        state = next_state;
    }

    return emitted;
}
