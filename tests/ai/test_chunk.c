/*
 * KiraOS v2.0.0 Local AI RAG Document Chunker & Overlap Splitter Test Suite
 */

#include "kira_chunk.h"

#include <stdio.h>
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

/* 1. Config validation & error handling */
static void test_config_and_errors(void) {
    kira_chunk_config_t def = kira_chunk_config_default();
    check_cond("Default config is valid", kira_chunk_config_validate(&def) == KIRA_CHUNK_OK);
    check_cond("Default max_chars == 512", def.max_chars == 512U);
    check_cond("Default overlap_chars == 64", def.overlap_chars == 64U);

    kira_chunk_config_t bad_zero = { 0U, 0U, 0U, KIRA_CHUNK_FLAG_NONE };
    check_cond("max_chars == 0 rejected with ERR_ARGS",
               kira_chunk_config_validate(&bad_zero) == KIRA_CHUNK_ERR_ARGS);

    kira_chunk_config_t bad_ov = { 64U, 64U, 0U, KIRA_CHUNK_FLAG_NONE };
    check_cond("overlap_chars == max_chars rejected with ERR_OVERLAP",
               kira_chunk_config_validate(&bad_ov) == KIRA_CHUNK_ERR_OVERLAP);

    kira_chunk_config_t bad_ov2 = { 64U, 80U, 0U, KIRA_CHUNK_FLAG_NONE };
    check_cond("overlap_chars > max_chars rejected with ERR_OVERLAP",
               kira_chunk_config_validate(&bad_ov2) == KIRA_CHUNK_ERR_OVERLAP);

    size_t count = 99U;
    check_cond("NULL doc with len > 0 returns ERR_ARGS",
               kira_chunk_split(NULL, 10U, &def, NULL, 0U, &count) == KIRA_CHUNK_ERR_ARGS);
    check_cond("NULL doc with len == 0 succeeds with 0 chunks",
               kira_chunk_split(NULL, 0U, &def, NULL, 0U, &count) == KIRA_CHUNK_OK && count == 0U);
    check_cond("Empty string produces 0 chunks",
               kira_chunk_split_cstr("", &def, NULL, 0U, &count) == KIRA_CHUNK_OK && count == 0U);
    check_cond("NULL cstr returns ERR_ARGS",
               kira_chunk_split_cstr(NULL, &def, NULL, 0U, &count) == KIRA_CHUNK_ERR_ARGS);
    check_cond("strerror and boundary_name return non-empty strings",
               strlen(kira_chunk_strerror(KIRA_CHUNK_ERR_OVERLAP)) > 0U &&
               strcmp(kira_chunk_boundary_name(KIRA_CHUNK_BOUNDARY_PARAGRAPH), "paragraph") == 0);
}

/* 2. Paragraph (\n\n) boundary preference & exact byte offsets */
static void test_paragraph_boundaries(void) {
    const char *doc =
        "KiraOS boots via a deterministic init daemon.\n\n"
        "Local AI RAG indexes offline Markdown notes quickly.\n\n"
        "Zero external libraries are required for chunking.";

    kira_chunk_config_t cfg = { 70U, 0U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_t chunks[8];
    size_t n = 0U;

    int rc = kira_chunk_split_cstr(doc, &cfg, chunks, 8U, &n);
    check_cond("Paragraph split succeeds", rc == KIRA_CHUNK_OK);
    check_cond("Paragraph split produces exactly 3 chunks", n == 3U);

    if (n == 3U) {
        check_cond("Chunk 0 ends on paragraph boundary",
                   chunks[0].boundary == KIRA_CHUNK_BOUNDARY_PARAGRAPH);
        check_cond("Chunk 1 ends on paragraph boundary",
                   chunks[1].boundary == KIRA_CHUNK_BOUNDARY_PARAGRAPH);
        check_cond("Chunk 2 ends on EOF boundary",
                   chunks[2].boundary == KIRA_CHUNK_BOUNDARY_EOF);
        check_cond("Chunk indices are sequential 0, 1, 2",
                   chunks[0].index == 0U && chunks[1].index == 1U && chunks[2].index == 2U);
        check_cond("Non-overlapping chunks partition [0, doc_len) losslessly",
                   chunks[0].start_byte == 0U &&
                   chunks[0].end_byte == chunks[1].start_byte &&
                   chunks[1].end_byte == chunks[2].start_byte &&
                   chunks[2].end_byte == strlen(doc));
        check_cond("Line numbers tracked accurately across paragraphs",
                   chunks[0].start_line == 1U && chunks[1].start_line == 3U && chunks[2].start_line == 5U);

        char buf[128];
        kira_chunk_copy_text(doc, strlen(doc), &chunks[1], buf, sizeof(buf));
        check_cond("Chunk 1 text matches exact second paragraph",
                   strncmp(buf, "Local AI RAG indexes offline Markdown notes quickly.", 52U) == 0);
    }
}

/* 3. Sentence (. ! ?) boundary preference */
static void test_sentence_boundaries(void) {
    const char *doc =
        "First sentence ends with a period. "
        "Second sentence shouts with excitement! "
        "Third sentence asks a question? "
        "Fourth sentence wraps up the block.";

    kira_chunk_config_t cfg = { 60U, 0U, 0U, KIRA_CHUNK_FLAG_TRIM };
    kira_chunk_t chunks[8];
    size_t n = 0U;

    int rc = kira_chunk_split_cstr(doc, &cfg, chunks, 8U, &n);
    check_cond("Sentence split succeeds", rc == KIRA_CHUNK_OK);
    check_cond("Sentence split produces 4 chunks", n == 4U);

    if (n == 4U) {
        char buf0[128], buf1[128], buf2[128], buf3[128];
        kira_chunk_copy_text(doc, strlen(doc), &chunks[0], buf0, sizeof(buf0));
        kira_chunk_copy_text(doc, strlen(doc), &chunks[1], buf1, sizeof(buf1));
        kira_chunk_copy_text(doc, strlen(doc), &chunks[2], buf2, sizeof(buf2));
        kira_chunk_copy_text(doc, strlen(doc), &chunks[3], buf3, sizeof(buf3));

        check_cond("Chunk 0 is exact first sentence (.)",
                   strcmp(buf0, "First sentence ends with a period.") == 0 &&
                   chunks[0].boundary == KIRA_CHUNK_BOUNDARY_SENTENCE);
        check_cond("Chunk 1 is exact second sentence (!)",
                   strcmp(buf1, "Second sentence shouts with excitement!") == 0 &&
                   chunks[1].boundary == KIRA_CHUNK_BOUNDARY_SENTENCE);
        check_cond("Chunk 2 is exact third sentence (?)",
                   strcmp(buf2, "Third sentence asks a question?") == 0 &&
                   chunks[2].boundary == KIRA_CHUNK_BOUNDARY_SENTENCE);
        check_cond("Chunk 3 is exact fourth sentence (EOF)",
                   strcmp(buf3, "Fourth sentence wraps up the block.") == 0 &&
                   chunks[3].boundary == KIRA_CHUNK_BOUNDARY_EOF);
    }
}

/* 4. Overlap splitting & byte-exact overlap verification */
static void test_overlap_splitting(void) {
    const char *doc =
        "Alpha beta gamma delta epsilon. "
        "Zeta eta theta iota kappa. "
        "Lambda mu nu xi omicron. "
        "Pi rho sigma tau upsilon.";
    size_t doc_len = strlen(doc);

    kira_chunk_config_t cfg = { 50U, 15U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_t chunks[16];
    size_t n = 0U;

    int rc = kira_chunk_split(doc, doc_len, &cfg, chunks, 16U, &n);
    check_cond("Overlap split succeeds", rc == KIRA_CHUNK_OK);
    check_cond("Overlap split produces multiple chunks (>= 3)", n >= 3U);

    int all_valid = 1;
    int all_overlap = 1;
    for (size_t i = 0U; i < n; ++i) {
        if (chunks[i].index != (uint32_t)i) all_valid = 0;
        if (chunks[i].start_byte >= chunks[i].end_byte) all_valid = 0;
        if (chunks[i].end_byte > doc_len) all_valid = 0;
        if (chunks[i].char_count > cfg.max_chars) all_valid = 0;
        if (i == 0U && chunks[i].overlap_bytes != 0U) all_overlap = 0;
        if (i > 0U) {
            if (chunks[i].start_byte <= chunks[i - 1U].start_byte) all_valid = 0;
            if (chunks[i].start_byte >= chunks[i - 1U].end_byte) all_overlap = 0;
            size_t expected_ov = chunks[i - 1U].end_byte - chunks[i].start_byte;
            if (chunks[i].overlap_bytes != expected_ov) all_overlap = 0;
            /* Verify overlapping bytes are byte-for-byte identical in source */
            if (memcmp(doc + chunks[i].start_byte,
                       doc + (chunks[i - 1U].end_byte - expected_ov),
                       expected_ov) != 0) {
                all_overlap = 0;
            }
        }
    }
    check_cond("All overlap chunks strictly bounded & strictly advancing", all_valid);
    check_cond("Every consecutive chunk pair has exact verified overlap_bytes", all_overlap);
    check_cond("Final chunk reaches exact end of document",
               n > 0U && chunks[n - 1U].end_byte == doc_len);
}

/* 5. Markdown heading boundaries & fenced code block safety */
static void test_markdown_headings_and_fences(void) {
    const char *md =
        "# KiraOS Architecture\n"
        "Introductory overview of the kernel and services.\n"
        "## Local AI Engine\n"
        "```python\n"
        "# This comment is inside a code fence, not a heading\n"
        "x = 42\n"
        "```\n"
        "RAG runs completely offline on device.\n";
    size_t md_len = strlen(md);

    kira_chunk_config_t cfg = { 95U, 0U, 0U, KIRA_CHUNK_FLAG_MARKDOWN | KIRA_CHUNK_FLAG_TRIM };
    kira_chunk_t chunks[16];
    size_t n = 0U;

    int rc = kira_chunk_split(md, md_len, &cfg, chunks, 16U, &n);
    check_cond("Markdown split succeeds", rc == KIRA_CHUNK_OK);
    check_cond("Markdown split produces >= 2 chunks", n >= 2U);

    if (n >= 2U) {
        check_cond("Chunk 0 splits right before '## Local AI Engine' heading",
                   chunks[0].boundary == KIRA_CHUNK_BOUNDARY_HEADING);

        char h0[64], h1[64];
        size_t h0_len = chunks[0].heading_end - chunks[0].heading_start;
        size_t h1_len = chunks[1].heading_end - chunks[1].heading_start;
        memcpy(h0, md + chunks[0].heading_start, h0_len);
        h0[h0_len] = '\0';
        memcpy(h1, md + chunks[1].heading_start, h1_len);
        h1[h1_len] = '\0';

        check_cond("Chunk 0 tracks '# KiraOS Architecture' heading",
                   strcmp(h0, "# KiraOS Architecture") == 0);
        check_cond("Chunk 1 tracks '## Local AI Engine' heading",
                   strcmp(h1, "## Local AI Engine") == 0);

        /* Ensure the '# This comment...' inside ``` fence was NOT treated as a heading */
        int fence_comment_as_heading = 0;
        for (size_t i = 0U; i < n; ++i) {
            if (chunks[i].heading_end > chunks[i].heading_start) {
                size_t hl = chunks[i].heading_end - chunks[i].heading_start;
                if (hl >= 14U && memcmp(md + chunks[i].heading_start, "# This comment", 14U) == 0) {
                    fence_comment_as_heading = 1;
                }
            }
        }
        check_cond("Comment inside fenced code block not misclassified as heading",
                   !fence_comment_as_heading);
    }
}

/* 6. UTF-8 multi-byte safety (hard split without corrupting codepoints) */
static void test_utf8_multibyte_safety(void) {
    /* 12 Devanagari/Emoji/CJK multi-byte characters with no spaces */
    const char *doc = "\xE0\xA4\x95\xE0\xA4\xBF\xE0\xA4\xB0\xE0\xA4\xBE"
                      "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"
                      "\xF0\x9F\x9A\x80\xF0\x9F\x94\xA5\xF0\x9F\x92\xBB"
                      "\xC3\xA9\xC3\xB1";
    size_t doc_len = strlen(doc);
    size_t total_cp = kira_chunk_utf8_count(doc, doc_len);
    check_cond("UTF-8 codepoint count == 12", total_cp == 12U);

    kira_chunk_config_t cfg = { 5U, 2U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_t chunks[16];
    size_t n = 0U;

    int rc = kira_chunk_split(doc, doc_len, &cfg, chunks, 16U, &n);
    check_cond("UTF-8 hard split succeeds", rc == KIRA_CHUNK_OK && n >= 3U);

    int utf8_clean = 1;
    for (size_t i = 0U; i < n; ++i) {
        unsigned char first = (unsigned char)doc[chunks[i].start_byte];
        if ((first & 0xC0U) == 0x80U) {
            utf8_clean = 0; /* Started on a continuation byte */
        }
        if (chunks[i].end_byte < doc_len) {
            unsigned char next = (unsigned char)doc[chunks[i].end_byte];
            if ((next & 0xC0U) == 0x80U) {
                utf8_clean = 0; /* Split mid-codepoint */
            }
        }
        if (chunks[i].char_count > 5U) {
            utf8_clean = 0;
        }
    }
    check_cond("Zero split UTF-8 multi-byte sequences across all chunks", utf8_clean);
}

/* 7. Count-only mode, capacity error, streaming iterator parity, stats & hashes */
static void test_capacity_iterator_and_stats(void) {
    const char *doc =
        "Sentence one is short. Sentence two is also short.\n\n"
        "Paragraph two has more content for RAG indexing. "
        "It verifies capacity handling and iterator parity.\n\n"
        "Final paragraph closes the test document.";
    size_t doc_len = strlen(doc);

    kira_chunk_config_t cfg = { 64U, 12U, 0U, KIRA_CHUNK_FLAG_SNAP_OVERLAP };

    /* Count-only query */
    size_t needed = 0U;
    check_cond("Count-only query succeeds",
               kira_chunk_split(doc, doc_len, &cfg, NULL, 0U, &needed) == KIRA_CHUNK_OK &&
               needed >= 3U);

    /* Undersized capacity returns ERR_CAPACITY and reports required count */
    kira_chunk_t small_buf[2];
    size_t reported = 0U;
    int rc = kira_chunk_split(doc, doc_len, &cfg, small_buf, 2U, &reported);
    check_cond("Undersized buffer returns ERR_CAPACITY with exact total count",
               rc == KIRA_CHUNK_ERR_CAPACITY && reported == needed);

    /* Full batch split vs streaming iterator must match 100% */
    kira_chunk_t full_buf[32];
    size_t got = 0U;
    rc = kira_chunk_split(doc, doc_len, &cfg, full_buf, 32U, &got);
    check_cond("Full batch split matches needed count", rc == KIRA_CHUNK_OK && got == needed);

    kira_chunk_iter_t iter;
    check_cond("Iterator init succeeds", kira_chunk_iter_init(&iter, doc, doc_len, &cfg) == KIRA_CHUNK_OK);
    int parity = 1;
    size_t idx = 0U;
    kira_chunk_t cur;
    while (kira_chunk_iter_next(&iter, &cur) == 1) {
        if (idx >= got || memcmp(&cur, &full_buf[idx], sizeof(kira_chunk_t)) != 0) {
            parity = 0;
        }
        idx++;
    }
    check_cond("Streaming iterator matches batch split byte-for-byte", parity && idx == got);

    /* Stats consistency */
    kira_chunk_stats_t st;
    check_cond("Stats computation succeeds", kira_chunk_stats(doc, doc_len, &cfg, &st) == KIRA_CHUNK_OK);
    check_cond("Stats total_chunks and doc_bytes match",
               st.total_chunks == got && st.total_doc_bytes == doc_len &&
               st.max_chunk_chars <= cfg.max_chars && st.min_chunk_chars > 0U);

    /* Deterministic content hashes */
    check_cond("Content hashes are non-zero and deterministic",
               got >= 2U && full_buf[0].content_hash != 0ULL &&
               full_buf[0].content_hash == kira_chunk_hash64(doc + full_buf[0].start_byte,
                                                             full_buf[0].end_byte - full_buf[0].start_byte) &&
               full_buf[0].content_hash != full_buf[1].content_hash);
}

/* 8. Stress test: very long token without whitespace, CRLF paragraphs, tiny max_chars=2 */
static void test_edge_cases(void) {
    /* CRLF paragraph break */
    const char *crlf = "Line one.\r\n\r\nLine two.";
    kira_chunk_config_t cfg_crlf = { 16U, 0U, 0U, KIRA_CHUNK_FLAG_TRIM };
    kira_chunk_t out[8];
    size_t n = 0U;
    check_cond("CRLF paragraph split succeeds into 2 chunks",
               kira_chunk_split_cstr(crlf, &cfg_crlf, out, 8U, &n) == KIRA_CHUNK_OK &&
               n == 2U && out[0].boundary == KIRA_CHUNK_BOUNDARY_PARAGRAPH);

    /* Tiny max_chars=2, overlap_chars=1 (maximum relative overlap) */
    const char *tiny = "abcdef";
    kira_chunk_config_t cfg_tiny = { 2U, 1U, 0U, KIRA_CHUNK_FLAG_NONE };
    check_cond("max_chars=2 overlap=1 produces 5 sliding windows",
               kira_chunk_split_cstr(tiny, &cfg_tiny, out, 8U, &n) == KIRA_CHUNK_OK && n == 5U);

    /* Whitespace-only doc with TRIM produces 0 chunks */
    const char *blank = "   \n\n\t  \r\n ";
    kira_chunk_config_t cfg_trim = { 16U, 4U, 0U, KIRA_CHUNK_FLAG_TRIM };
    check_cond("Whitespace-only doc with TRIM produces 0 chunks",
               kira_chunk_split_cstr(blank, &cfg_trim, out, 8U, &n) == KIRA_CHUNK_OK && n == 0U);
}

/* 9. Hardening: overlap >= chunk_size rejection & malformed/truncated UTF-8 safety */
static void test_hardening_overlap_and_malformed_utf8(void) {
    const char *sample = "Hello KiraOS chunker hardening test.";
    size_t sample_len = strlen(sample);
    kira_chunk_t out[32];
    size_t n = 0U;

    /* Invalid overlap_chars >= max_chars rejected across all entrypoints */
    kira_chunk_config_t bad_eq = { 10U, 10U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_config_t bad_gt = { 10U, 25U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_stats_t st;
    check_cond("split rejects overlap == max_chars with ERR_OVERLAP",
               kira_chunk_split(sample, sample_len, &bad_eq, out, 32U, &n) == KIRA_CHUNK_ERR_OVERLAP);
    check_cond("split rejects overlap > max_chars with ERR_OVERLAP",
               kira_chunk_split(sample, sample_len, &bad_gt, out, 32U, &n) == KIRA_CHUNK_ERR_OVERLAP);
    check_cond("stats rejects overlap >= max_chars with ERR_OVERLAP",
               kira_chunk_stats(sample, sample_len, &bad_eq, &st) == KIRA_CHUNK_ERR_OVERLAP);

    /* Mutated iterator config with overlap >= max_chars or max_chars == 0 rejected in iter_next */
    kira_chunk_iter_t iter;
    kira_chunk_config_t ok_cfg = { 10U, 2U, 0U, KIRA_CHUNK_FLAG_NONE };
    kira_chunk_t one;
    check_cond("iter_init valid config succeeds",
               kira_chunk_iter_init(&iter, sample, sample_len, &ok_cfg) == KIRA_CHUNK_OK);
    iter.cfg.overlap_chars = iter.cfg.max_chars;
    check_cond("iter_next rejects mutated overlap == max_chars without infinite loop",
               kira_chunk_iter_next(&iter, &one) == KIRA_CHUNK_ERR_OVERLAP);
    iter.cfg.max_chars = 0U;
    iter.cfg.overlap_chars = 0U;
    check_cond("iter_next rejects mutated max_chars == 0 without infinite loop",
               kira_chunk_iter_next(&iter, &one) == KIRA_CHUNK_ERR_ARGS);

    /* NULL out_chunks with non-zero out_cap rejected */
    check_cond("split rejects NULL out_chunks with out_cap > 0",
               kira_chunk_split(sample, sample_len, &ok_cfg, NULL, 4U, &n) == KIRA_CHUNK_ERR_ARGS);

    /* Truncated trailing UTF-8 sequences (no NUL terminator relied upon) */
    const char trunc_2byte[3] = { 'A', 'B', (char)0xC3 };
    const char trunc_3byte[4] = { 'A', 'B', (char)0xE0, (char)0xA4 };
    const char trunc_4byte[5] = { 'A', 'B', (char)0xF0, (char)0x9F, (char)0x9A };

    check_cond("utf8_count handles truncated 2-byte tail safely",
               kira_chunk_utf8_count(trunc_2byte, sizeof(trunc_2byte)) == 3U);
    check_cond("utf8_count handles truncated 3-byte tail safely",
               kira_chunk_utf8_count(trunc_3byte, sizeof(trunc_3byte)) == 3U);
    check_cond("utf8_count handles truncated 4-byte tail safely",
               kira_chunk_utf8_count(trunc_4byte, sizeof(trunc_4byte)) == 3U);

    kira_chunk_config_t small_ov = { 2U, 1U, 0U, KIRA_CHUNK_FLAG_NONE };
    int rc = kira_chunk_split(trunc_4byte, sizeof(trunc_4byte), &small_ov, out, 32U, &n);
    check_cond("split on truncated 4-byte UTF-8 tail succeeds cleanly",
               rc == KIRA_CHUNK_OK && n == 2U && out[n - 1U].end_byte == sizeof(trunc_4byte));

    /* Pathological malformed UTF-8 stream: stray continuation bytes, overlongs, 0xF5..0xFF */
    const char malformed[10] = {
        (char)0x80, (char)0x81, (char)0xBF, (char)0x80, (char)0x80,
        (char)0xC0, (char)0xC1, (char)0xF5, (char)0xFE, (char)0xFF
    };
    check_cond("utf8_count counts 10 malformed bytes as 10 units",
               kira_chunk_utf8_count(malformed, sizeof(malformed)) == 10U);

    kira_chunk_config_t mal_cfg = { 3U, 2U, 0U, KIRA_CHUNK_FLAG_NONE };
    rc = kira_chunk_split(malformed, sizeof(malformed), &mal_cfg, out, 32U, &n);
    int mal_ok = (rc == KIRA_CHUNK_OK && n == 8U && out[n - 1U].end_byte == sizeof(malformed));
    for (size_t i = 0U; mal_ok && i < n; ++i) {
        if (out[i].start_byte >= out[i].end_byte || out[i].end_byte > sizeof(malformed)) {
            mal_ok = 0;
        }
        if (i > 0U && out[i].start_byte <= out[i - 1U].start_byte) {
            mal_ok = 0;
        }
    }
    check_cond("malformed UTF-8 stream with high overlap advances strictly without stall/OOB",
               mal_ok);
}

/* 10. Structural brace/heading chunker: C/JS, Markdown, UTF-8 & 10,000-brace adversarial */
static void test_structural_chunker(void) {
    /* Invalid / edge arguments */
    kira_chunk_span_t spans[128];
    check_cond("structural: NULL text returns 0",
               kira_chunk_split_structural(NULL, 10U, 64U, spans, 128U) == 0U);
    check_cond("structural: zero text_len returns 0",
               kira_chunk_split_structural("abc", 0U, 64U, spans, 128U) == 0U);
    check_cond("structural: zero max_chunk_bytes returns 0",
               kira_chunk_split_structural("abc", 3U, 0U, spans, 128U) == 0U);
    check_cond("structural: NULL out_spans with max_spans > 0 returns 0",
               kira_chunk_split_structural("abc", 3U, 64U, NULL, 4U) == 0U);
    check_cond("structural: non-NULL out_spans with max_spans == 0 returns 0",
               kira_chunk_split_structural("abc", 3U, 64U, spans, 0U) == 0U);

    /* C/JS code with strings, comments containing fake braces, and nested blocks */
    const char *code =
        "struct Point { int x; int y; };\n"
        "int compute(int n) {\n"
        "    const char *s = \"fake } brace in string\";\n"
        "    // fake } brace in line comment\n"
        "    /* fake } brace in block comment */\n"
        "    if (n > 0) {\n"
        "        return n + (int)s[0];\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "int helper(void) {\n"
        "    return 42;\n"
        "}\n";
    size_t code_len = strlen(code);

    size_t count_only = kira_chunk_split_structural(code, code_len, 260U, NULL, 0U);
    size_t n = kira_chunk_split_structural(code, code_len, 260U, spans, 128U);
    check_cond("structural C/JS: count-only matches emitted span count",
               count_only == n && n >= 2U);

    int c_lossless = (n >= 2U && spans[0].offset == 0U);
    for (size_t i = 0U; i < n; ++i) {
        if (spans[i].len == 0U || spans[i].len > 260U) c_lossless = 0;
        if (spans[i].depth > KIRA_CHUNK_STRUCTURAL_MAX_DEPTH) c_lossless = 0;
        if (i > 0U && spans[i].offset != spans[i - 1U].offset + spans[i - 1U].len) {
            c_lossless = 0;
        }
    }
    if (n > 0U && spans[n - 1U].offset + spans[n - 1U].len != code_len) {
        c_lossless = 0;
    }
    check_cond("structural C/JS: lossless contiguous spans within max_chunk_bytes", c_lossless);

    /* Verify span 0 ends cleanly after compute()'s closing brace (before helper) */
    const char *helper_pos = strstr(code, "int helper(void)");
    check_cond("structural C/JS: splits cleanly at top-level '}' before helper()",
               helper_pos != NULL && n == 2U &&
               spans[1].offset == (size_t)(helper_pos - code) &&
               spans[0].depth == 2U && spans[1].depth == 1U);

    /* Bounded max_spans truncation safety */
    kira_chunk_span_t tiny_out[1];
    size_t trunc_n = kira_chunk_split_structural(code, code_len, 260U, tiny_out, 1U);
    check_cond("structural: respects max_spans cap without overflow",
               trunc_n == 1U && tiny_out[0].offset == 0U && tiny_out[0].len == spans[0].len);

    /* Markdown headings with fenced code block safety */
    const char *md =
        "# Overview\n"
        "KiraOS uses an iterative structural chunker.\n"
        "```c\n"
        "# not a heading inside code fence\n"
        "int x = 1;\n"
        "```\n"
        "## Architecture\n"
        "Zero recursion and O(1) stack memory.\n";
    size_t md_len = strlen(md);
    size_t md_n = kira_chunk_split_structural(md, md_len, 140U, spans, 128U);
    const char *arch_pos = strstr(md, "## Architecture");
    check_cond("structural Markdown: splits cleanly before '## Architecture' ignoring fenced '#'",
               arch_pos != NULL && md_n == 2U &&
               spans[0].offset == 0U &&
               spans[1].offset == (size_t)(arch_pos - md) &&
               spans[1].offset + spans[1].len == md_len &&
               spans[0].depth == 0U && spans[1].depth == 0U);

    /* Adversarial 10,000 open braces: zero stack overflow, hard depth cap <= 64 */
    static char adv_open[10000];
    memset(adv_open, '{', sizeof(adv_open));
    size_t adv_n = kira_chunk_split_structural(adv_open, sizeof(adv_open), 256U, spans, 128U);
    int adv_ok = (adv_n == 40U && spans[0].offset == 0U);
    int hit_cap = 0;
    for (size_t i = 0U; i < adv_n; ++i) {
        if (spans[i].len == 0U || spans[i].len > 256U) adv_ok = 0;
        if (spans[i].depth > KIRA_CHUNK_STRUCTURAL_MAX_DEPTH) adv_ok = 0;
        if (spans[i].depth == KIRA_CHUNK_STRUCTURAL_MAX_DEPTH) hit_cap = 1;
        if (i > 0U && spans[i].offset != spans[i - 1U].offset + spans[i - 1U].len) adv_ok = 0;
    }
    if (adv_n > 0U && spans[adv_n - 1U].offset + spans[adv_n - 1U].len != sizeof(adv_open)) {
        adv_ok = 0;
    }
    check_cond("structural adversarial: 10,000 '{' completes with zero stack overflow & depth <= 64",
               adv_ok && hit_cap);

    /* Adversarial 10,000 balanced nested braces: 5,000 '{' followed by 5,000 '}' */
    static char adv_bal[10000];
    memset(adv_bal, '{', 5000U);
    memset(adv_bal + 5000U, '}', 5000U);
    size_t bal_n = kira_chunk_split_structural(adv_bal, sizeof(adv_bal), 256U, spans, 128U);
    int bal_ok = (bal_n > 0U && spans[0].offset == 0U);
    for (size_t i = 0U; i < bal_n; ++i) {
        if (spans[i].len == 0U || spans[i].len > 256U) bal_ok = 0;
        if (spans[i].depth > KIRA_CHUNK_STRUCTURAL_MAX_DEPTH) bal_ok = 0;
        if (i > 0U && spans[i].offset != spans[i - 1U].offset + spans[i - 1U].len) bal_ok = 0;
    }
    if (bal_n > 0U && spans[bal_n - 1U].offset + spans[bal_n - 1U].len != sizeof(adv_bal)) {
        bal_ok = 0;
    }
    check_cond("structural adversarial: 5,000 '{' + 5,000 '}' balanced completes losslessly & depth <= 64",
               bal_ok);

    /* UTF-8 hard split safety in structural chunker */
    const char *utf8 = "\xE0\xA4\x95\xE0\xA4\xBF\xE0\xA4\xB0\xE0\xA4\xBE"
                       "\xF0\x9F\x9A\x80\xF0\x9F\x94\xA5";
    size_t utf8_len = strlen(utf8);
    size_t utf8_n = kira_chunk_split_structural(utf8, utf8_len, 7U, spans, 128U);
    int utf8_ok = (utf8_n >= 3U && spans[0].offset == 0U);
    for (size_t i = 0U; i < utf8_n; ++i) {
        unsigned char first = (unsigned char)utf8[spans[i].offset];
        if ((first & 0xC0U) == 0x80U) utf8_ok = 0;
        if (spans[i].len == 0U || spans[i].len > 7U) utf8_ok = 0;
        if (i > 0U && spans[i].offset != spans[i - 1U].offset + spans[i - 1U].len) utf8_ok = 0;
    }
    if (utf8_n > 0U && spans[utf8_n - 1U].offset + spans[utf8_n - 1U].len != utf8_len) {
        utf8_ok = 0;
    }
    check_cond("structural UTF-8: hard splits never corrupt multi-byte codepoints", utf8_ok);
}

int main(void) {
    printf("=== KiraOS v2.0.0 Local AI RAG Document Chunker Test Suite ===\n");
    test_config_and_errors();
    test_paragraph_boundaries();
    test_sentence_boundaries();
    test_overlap_splitting();
    test_markdown_headings_and_fences();
    test_utf8_multibyte_safety();
    test_capacity_iterator_and_stats();
    test_edge_cases();
    test_hardening_overlap_and_malformed_utf8();
    test_structural_chunker();

    printf("\nSummary: %d/%d tests passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
