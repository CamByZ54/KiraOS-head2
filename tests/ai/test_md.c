#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_md.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

static void test_headings_and_paragraphs(void) {
    const char *src =
        "# KiraOS v1.1.0\n"
        "## Layout Engine ##\n"
        "### Quick Start\n"
        "\n"
        "First line of a paragraph\n"
        "joined cleanly with the second line.\n"
        "\n"
        "#hashtag is not a heading.\n";

    kira_md_doc_t doc;
    int rc = kira_md_parse_cstr(src, &doc);
    CHECK(rc == KIRA_MD_OK, "parse headings and paragraphs succeeds");
    CHECK(doc.block_count == 5U, "expected 5 blocks");

    if (doc.block_count == 5U) {
        CHECK(doc.blocks[0].type == KIRA_MD_BLOCK_HEADING_1, "block 0 is HEADING_1");
        CHECK(strcmp(doc.blocks[0].text, "KiraOS v1.1.0") == 0, "HEADING_1 text matches");

        CHECK(doc.blocks[1].type == KIRA_MD_BLOCK_HEADING_2, "block 1 is HEADING_2");
        CHECK(strcmp(doc.blocks[1].text, "Layout Engine") == 0, "HEADING_2 strips closing hashes");

        CHECK(doc.blocks[2].type == KIRA_MD_BLOCK_HEADING_3, "block 2 is HEADING_3");
        CHECK(strcmp(doc.blocks[2].text, "Quick Start") == 0, "HEADING_3 text matches");

        CHECK(doc.blocks[3].type == KIRA_MD_BLOCK_PARAGRAPH, "block 3 is PARAGRAPH");
        CHECK(strcmp(doc.blocks[3].text,
                     "First line of a paragraph joined cleanly with the second line.") == 0,
              "multiline paragraph lines are joined with single space");

        CHECK(doc.blocks[4].type == KIRA_MD_BLOCK_PARAGRAPH, "hashtag without space is PARAGRAPH");
        CHECK(strcmp(doc.blocks[4].text, "#hashtag is not a heading.") == 0,
              "hashtag paragraph text preserved");
    }

    CHECK(strcmp(kira_md_block_type_name(KIRA_MD_BLOCK_HEADING_1), "HEADING_1") == 0,
          "block type name HEADING_1");
    CHECK(strcmp(kira_md_block_type_name(KIRA_MD_BLOCK_CODE_BLOCK), "CODE_BLOCK") == 0,
          "block type name CODE_BLOCK");

    kira_md_doc_free(&doc);
}

static void test_bullets_quotes_and_code_blocks(void) {
    const char *src =
        "- Alpha item\n"
        "  continuation text\n"
        "  - Nested beta item\n"
        "* Gamma item\n"
        "\n"
        "> Quoted wisdom line one\n"
        "> and line two.\n"
        ">> Deep quote.\n"
        "\n"
        "```c\n"
        "int main(void) {\n"
        "\treturn 0; /* **not bold** */\n"
        "}\n"
        "```\n";

    kira_md_doc_t doc;
    int rc = kira_md_parse_cstr(src, &doc);
    CHECK(rc == KIRA_MD_OK, "parse bullets, quotes, code succeeds");
    CHECK(doc.block_count == 6U, "expected 6 blocks (3 bullets, 2 quotes, 1 code)");

    if (doc.block_count == 6U) {
        CHECK(doc.blocks[0].type == KIRA_MD_BLOCK_BULLET, "block 0 is BULLET");
        CHECK(doc.blocks[0].indent_level == 0U, "bullet 0 indent_level == 0");
        CHECK(strcmp(doc.blocks[0].text, "Alpha item continuation text") == 0,
              "bullet 0 merges continuation line");

        CHECK(doc.blocks[1].type == KIRA_MD_BLOCK_BULLET, "block 1 is nested BULLET");
        CHECK(doc.blocks[1].indent_level == 1U, "nested bullet indent_level == 1");
        CHECK(strcmp(doc.blocks[1].text, "Nested beta item") == 0, "nested bullet text");

        CHECK(doc.blocks[2].type == KIRA_MD_BLOCK_BULLET, "block 2 is '*' BULLET");
        CHECK(strcmp(doc.blocks[2].text, "Gamma item") == 0, "gamma bullet text");

        CHECK(doc.blocks[3].type == KIRA_MD_BLOCK_QUOTE, "block 3 is QUOTE");
        CHECK(doc.blocks[3].indent_level == 0U, "quote 0 indent_level == 0");
        CHECK(strcmp(doc.blocks[3].text, "Quoted wisdom line one and line two.") == 0,
              "multiline quote joins cleanly");

        CHECK(doc.blocks[4].type == KIRA_MD_BLOCK_QUOTE, "block 4 is nested QUOTE");
        CHECK(doc.blocks[4].indent_level == 1U, "nested quote indent_level == 1");
        CHECK(strcmp(doc.blocks[4].text, "Deep quote.") == 0, "nested quote text");

        CHECK(doc.blocks[5].type == KIRA_MD_BLOCK_CODE_BLOCK, "block 5 is CODE_BLOCK");
        CHECK(strcmp(doc.blocks[5].lang, "c") == 0, "code block language is 'c'");
        CHECK(strstr(doc.blocks[5].text, "**not bold**") != NULL,
              "code block does not parse inline markdown");
        CHECK(doc.blocks[5].span_count == 0U, "code block has 0 inline spans");
    }

    kira_md_doc_free(&doc);
}

static void test_inline_styles_and_escapes(void) {
    const char *src =
        "Hello **bold**, *italic*, `code()`, ~~old~~, [KiraOS](https://kira.os), "
        "snake_case_id, and \\*literal\\*.\n";

    kira_md_doc_t doc;
    int rc = kira_md_parse_cstr(src, &doc);
    CHECK(rc == KIRA_MD_OK, "parse inline styles succeeds");
    CHECK(doc.block_count == 1U, "single paragraph block");

    if (doc.block_count == 1U) {
        const kira_md_block_t *b = &doc.blocks[0];
        const char *expected =
            "Hello bold, italic, code(), old, KiraOS, snake_case_id, and *literal*.";
        CHECK(strcmp(b->text, expected) == 0, "inline delimiters stripped and escapes kept");
        CHECK(b->span_count == 5U, "expected 5 styled spans");

        if (b->span_count == 5U) {
            CHECK(b->spans[0].style == KIRA_MD_STYLE_BOLD &&
                  strncmp(b->text + b->spans[0].start, "bold", b->spans[0].length) == 0,
                  "span 0 is BOLD 'bold'");
            CHECK(b->spans[1].style == KIRA_MD_STYLE_ITALIC &&
                  strncmp(b->text + b->spans[1].start, "italic", b->spans[1].length) == 0,
                  "span 1 is ITALIC 'italic'");
            CHECK(b->spans[2].style == KIRA_MD_STYLE_CODE &&
                  strncmp(b->text + b->spans[2].start, "code()", b->spans[2].length) == 0,
                  "span 2 is CODE 'code()'");
            CHECK(b->spans[3].style == KIRA_MD_STYLE_STRIKE &&
                  strncmp(b->text + b->spans[3].start, "old", b->spans[3].length) == 0,
                  "span 3 is STRIKE 'old'");
            CHECK(b->spans[4].style == KIRA_MD_STYLE_LINK &&
                  strncmp(b->text + b->spans[4].start, "KiraOS", b->spans[4].length) == 0,
                  "span 4 is LINK 'KiraOS'");
        }
    }

    kira_md_doc_free(&doc);
}

static void test_word_wrap_no_mid_token_split(void) {
    const char *text = "KiraOS wraps Markdown paragraphs cleanly without splitting words mid-token.";
    char out[256];
    size_t written = 0U;

    int rc = kira_md_wrap_text(text, strlen(text), 24U, out, sizeof(out), &written);
    CHECK(rc == KIRA_MD_OK, "kira_md_wrap_text succeeds at width 24");
    CHECK(written == strlen(out), "written length matches strlen");

    /* Verify every line <= 24 columns and no word was split mid-token */
    const char *p = out;
    size_t line_count = 0U;
    bool all_fit = true;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (kira_md_utf8_cols(p, len) > 24U) {
            all_fit = false;
        }
        line_count++;
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    CHECK(all_fit, "every wrapped line fits within 24 columns");
    CHECK(line_count == 4U, "expected 4 wrapped lines at width 24");
    CHECK(strstr(out, "paragraphs") != NULL, "'paragraphs' is intact (not split)");
    CHECK(strstr(out, "splitting") != NULL, "'splitting' is intact (not split)");
    CHECK(strstr(out, "mid-token.") != NULL, "'mid-token.' is intact (not split)");
}

static void test_overlong_token_and_utf8_wrap(void) {
    /* Single token longer than column width must break cleanly on UTF-8 boundary */
    const char *long_tok = "supercalifragilisticexpialidocious";
    char out[128];
    size_t written = 0U;

    int rc = kira_md_wrap_text(long_tok, strlen(long_tok), 10U, out, sizeof(out), &written);
    CHECK(rc == KIRA_MD_OK, "overlong token wraps without error");
    CHECK(strcmp(out, "supercalif\nragilistic\nexpialidoc\nious") == 0,
          "overlong token splits cleanly into 10-col chunks");

    /* UTF-8 multi-byte characters (2-byte and 3-byte) */
    const char *utf8_src = "caf\xC3\xA9 \xE2\x98\x85\xE2\x98\x85\xE2\x98\x85\xE2\x98\x85\xE2\x98\x85 ok";
    CHECK(kira_md_utf8_cols(utf8_src, strlen(utf8_src)) == 13U,
          "UTF-8 column count counts codepoints not bytes");

    rc = kira_md_wrap_text(utf8_src, strlen(utf8_src), 6U, out, sizeof(out), &written);
    CHECK(rc == KIRA_MD_OK, "UTF-8 wrap succeeds");
    CHECK(strcmp(out, "caf\xC3\xA9\n\xE2\x98\x85\xE2\x98\x85\xE2\x98\x85\xE2\x98\x85\xE2\x98\x85\nok") == 0,
          "UTF-8 words wrap on boundaries without corrupting bytes");
}

static void test_layout_bullets_quotes_code_and_spans(void) {
    const char *src =
        "# Title\n"
        "\n"
        "- A **very important** bullet point that wraps neatly.\n"
        "\n"
        "> Quoted text that also wraps across multiple lines.\n"
        "\n"
        "```\n"
        "\tx = 12345678901234567890;\n"
        "```\n";

    kira_md_doc_t doc;
    int rc = kira_md_parse_cstr(src, &doc);
    CHECK(rc == KIRA_MD_OK, "parse complex doc for layout");

    kira_md_layout_opts_t opts;
    kira_md_layout_opts_default(&opts, 24U);

    kira_md_layout_t layout;
    rc = kira_md_layout(&doc, &opts, &layout);
    CHECK(rc == KIRA_MD_OK, "layout complex doc at width 24");
    CHECK(layout.widest_line_cols <= 24U, "widest line never exceeds max_cols");

    bool saw_bullet_first = false;
    bool saw_bullet_hang  = false;
    bool saw_quote_wrap   = false;
    bool saw_bold_span    = false;
    bool saw_tab_expanded = false;

    for (size_t i = 0U; i < layout.line_count; i++) {
        const kira_md_line_t *ln = &layout.lines[i];
        CHECK(ln->col_width <= 24U, "individual line fits within max_cols");

        if (!ln->is_blank_sep && ln->block_type == KIRA_MD_BLOCK_BULLET) {
            if (ln->is_first_line && strncmp(ln->text, "- ", 2U) == 0) {
                saw_bullet_first = true;
            }
            if (!ln->is_first_line && strncmp(ln->text, "  ", 2U) == 0) {
                saw_bullet_hang = true;
            }
            for (size_t s = 0U; s < ln->span_count; s++) {
                if (ln->spans[s].style == KIRA_MD_STYLE_BOLD) {
                    saw_bold_span = true;
                }
            }
        }
        if (!ln->is_blank_sep && ln->block_type == KIRA_MD_BLOCK_QUOTE) {
            if (!ln->is_first_line && strncmp(ln->text, "> ", 2U) == 0) {
                saw_quote_wrap = true;
            }
        }
        if (!ln->is_blank_sep && ln->block_type == KIRA_MD_BLOCK_CODE_BLOCK) {
            if (ln->is_first_line && strncmp(ln->text, "    x =", 7U) == 0) {
                saw_tab_expanded = true;
            }
        }
    }

    CHECK(saw_bullet_first, "bullet first line has '- ' prefix");
    CHECK(saw_bullet_hang, "bullet wrapped line has hanging '  ' indent");
    CHECK(saw_quote_wrap, "quote wrapped line preserves '> ' prefix");
    CHECK(saw_bold_span, "inline BOLD span projected onto wrapped bullet line");
    CHECK(saw_tab_expanded, "code block tab expanded to 4 spaces");

    char rendered[1024];
    size_t written = 0U;
    rc = kira_md_render_plain(&layout, rendered, sizeof(rendered), &written);
    CHECK(rc == KIRA_MD_OK, "render_plain succeeds");
    CHECK(written > 0U && rendered[written] == '\0', "render_plain produces NUL-terminated text");

    /* Buffer too small check */
    char tiny[8];
    size_t needed = 0U;
    rc = kira_md_render_plain(&layout, tiny, sizeof(tiny), &needed);
    CHECK(rc == KIRA_MD_ERR_BUFFER_TOO_SMALL, "render_plain rejects tiny buffer");
    CHECK(needed == written, "render_plain reports exact required length");

    kira_md_layout_free(&layout);
    kira_md_doc_free(&doc);
}

static void test_edge_cases_and_crlf(void) {
    kira_md_doc_t doc;
    kira_md_layout_t layout;
    kira_md_layout_opts_t opts;
    kira_md_layout_opts_default(&opts, 40U);

    /* Argument validation */
    CHECK(kira_md_parse(NULL, 5U, &doc) == KIRA_MD_ERR_ARGS, "NULL input with nonzero len rejected");
    CHECK(kira_md_parse("", 0U, NULL) == KIRA_MD_ERR_ARGS, "NULL out_doc rejected");

    /* Empty document */
    CHECK(kira_md_parse("", 0U, &doc) == KIRA_MD_OK, "empty input parses cleanly");
    CHECK(doc.block_count == 0U, "empty input has 0 blocks");
    opts.max_cols = 0U;
    CHECK(kira_md_layout(&doc, &opts, &layout) == KIRA_MD_ERR_WIDTH, "max_cols == 0 rejected");
    opts.max_cols = 1U;
    CHECK(kira_md_layout(&doc, &opts, &layout) == KIRA_MD_OK, "empty doc layouts at width 1");
    CHECK(layout.line_count == 0U, "empty doc has 0 lines");
    kira_md_layout_free(&layout);
    kira_md_doc_free(&doc);

    /* CRLF line endings + unclosed code fence + narrow width=2 */
    const char *crlf_src = "# Win\r\n\r\n- Item\r\n\r\n```sh\r\necho hi";
    CHECK(kira_md_parse_cstr(crlf_src, &doc) == KIRA_MD_OK, "CRLF + unclosed fence parses");
    CHECK(doc.block_count == 3U, "CRLF doc has 3 blocks");
    opts.max_cols = 2U;
    CHECK(kira_md_layout(&doc, &opts, &layout) == KIRA_MD_OK, "extreme narrow width=2 layouts safely");
    CHECK(layout.widest_line_cols <= 2U, "all lines <= 2 columns at width=2");
    kira_md_layout_free(&layout);
    kira_md_doc_free(&doc);
}

static void test_deep_nesting_and_delim_scan_cap(void) {
    /* 10,000 nested "**" pairs around payload must complete cleanly without stack overflow */
    const size_t pairs = 10000U;
    const char *mid = "deep";
    size_t mid_len = strlen(mid);
    /* Build 10,000 "**" + "deep" + 10,000 "**" */
    size_t total = pairs * 2U + mid_len + pairs * 2U;
    char *buf = (char *)malloc(total + 1U);
    CHECK(buf != NULL, "allocate 10,000 nested ** buffer");
    if (!buf) {
        return;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < pairs; i++) {
        buf[pos++] = '*';
        buf[pos++] = '*';
    }
    memcpy(buf + pos, mid, mid_len);
    pos += mid_len;
    for (size_t i = 0U; i < pairs; i++) {
        buf[pos++] = '*';
        buf[pos++] = '*';
    }
    buf[pos] = '\0';

    kira_md_doc_t doc;
    int rc = kira_md_parse(buf, total, &doc);
    CHECK(rc == KIRA_MD_OK, "10,000 nested ** parses cleanly without stack overflow");
    CHECK(doc.block_count == 1U, "10,000 nested ** produces 1 block");
    if (doc.block_count == 1U) {
        CHECK(strstr(doc.blocks[0].text, "deep") != NULL,
              "10,000 nested ** preserves inner payload text");
    }
    kira_md_doc_free(&doc);
    free(buf);

    /* Deeply nested alternating "**a " ... " a**" exceeding KIRA_MD_MAX_INLINE_DEPTH */
    const size_t nest = 64U;
    size_t nest_len = nest * 4U + 4U + nest * 4U;
    char *nbuf = (char *)malloc(nest_len + 1U);
    CHECK(nbuf != NULL, "allocate 64-level nested **a buffer");
    if (!nbuf) {
        return;
    }
    pos = 0U;
    for (size_t i = 0U; i < nest; i++) {
        memcpy(nbuf + pos, "**a ", 4U);
        pos += 4U;
    }
    memcpy(nbuf + pos, "core", 4U);
    pos += 4U;
    for (size_t i = 0U; i < nest; i++) {
        memcpy(nbuf + pos, " a**", 4U);
        pos += 4U;
    }
    nbuf[pos] = '\0';

    rc = kira_md_parse(nbuf, pos, &doc);
    CHECK(rc == KIRA_MD_OK, "64-level nested bold hits depth cap cleanly");
    CHECK(doc.block_count == 1U && strstr(doc.blocks[0].text, "core") != NULL,
          "depth-capped nested bold emits remaining text cleanly");
    kira_md_doc_free(&doc);
    free(nbuf);
}

static void test_control_char_and_esc_stripping(void) {
    /* Raw buffer with ESC sequences, BEL, DEL, and embedded NUL */
    const char raw[] =
        "Alert \x1b[31mred\x1b[0m and `\x1b[32mgreen` and\x00nul\x07\x7f!\n"
        "\n"
        "```c\n"
        "\tkeep\x1b[33m\x7f\n"
        "```\n";
    size_t raw_len = sizeof(raw) - 1U;

    kira_md_doc_t doc;
    int rc = kira_md_parse(raw, raw_len, &doc);
    CHECK(rc == KIRA_MD_OK, "parse markdown with ESC and control bytes succeeds");
    CHECK(doc.block_count == 2U, "expected 2 blocks (paragraph + code)");

    kira_md_layout_opts_t opts;
    kira_md_layout_opts_default(&opts, 80U);
    kira_md_layout_t layout;
    rc = kira_md_layout(&doc, &opts, &layout);
    CHECK(rc == KIRA_MD_OK, "layout sanitized document succeeds");

    char rendered[512];
    size_t written = 0U;
    rc = kira_md_render_plain(&layout, rendered, sizeof(rendered), &written);
    CHECK(rc == KIRA_MD_OK, "kira_md_render_plain succeeds on sanitized doc");
    CHECK(memchr(rendered, '\x1b', written) == NULL,
          "ESC (0x1b) bytes stripped from kira_md_render_plain output");
    CHECK(memchr(rendered, '\x07', written) == NULL,
          "BEL (0x07) bytes stripped from kira_md_render_plain output");
    CHECK(memchr(rendered, '\x7f', written) == NULL,
          "DEL (0x7f) bytes stripped from kira_md_render_plain output");
    CHECK(memchr(rendered, '\0', written) == NULL,
          "embedded NUL (0x00) bytes stripped from kira_md_render_plain output");
    CHECK(strstr(rendered, "red") != NULL, "visible text after ESC preserved");
    CHECK(strstr(rendered, "green") != NULL, "inline code text after ESC preserved");
    CHECK(strstr(rendered, "andnul!") != NULL, "embedded NUL/BEL/DEL stripped without truncating");
    CHECK(strstr(rendered, "    keep") != NULL, "tab in code block preserved and expanded");

    kira_md_layout_free(&layout);
    kira_md_doc_free(&doc);
}


static void test_open_user_facts_ro(void) {
    CHECK(KIRA_MD_STORE_USER_FACTS_RO == 0, "USER_FACTS_RO enum == 0");
    CHECK(KIRA_MD_STORE_EPISODIC_TAINTED == 1, "EPISODIC_TAINTED enum == 1");

    int fd = 99;
    CHECK(kira_md_open_user_facts_ro(NULL, &fd) == KIRA_MD_ERR_ARGS && fd == -1,
          "NULL path rejected");
    CHECK(kira_md_open_user_facts_ro("./build/nonexistent", NULL) == KIRA_MD_ERR_ARGS,
          "NULL out_fd rejected");
    CHECK(kira_md_open_user_facts_ro("", &fd) == KIRA_MD_ERR_PATH && fd == -1,
          "empty path rejected");
    CHECK(kira_md_open_user_facts_ro("../etc/passwd", &fd) == KIRA_MD_ERR_PATH && fd == -1,
          "leading '..' traversal path rejected");
    CHECK(kira_md_open_user_facts_ro("./build/../README.md", &fd) == KIRA_MD_ERR_PATH && fd == -1,
          "embedded '..' traversal path rejected");

    const char *facts_path = "./build/test_user_facts_ro.md";
    const char *link_path  = "./build/test_user_facts_ro.link";
    unlink(link_path);
    unlink(facts_path);

    int wfd = open(facts_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(wfd >= 0, "create temp user_facts file in ./build/");
    if (wfd >= 0) {
        const char *payload = "user_prefers=dark_mode\n";
        ssize_t nw = write(wfd, payload, strlen(payload));
        CHECK(nw == (ssize_t)strlen(payload), "seed user_facts file");
        close(wfd);
    }

    int rc = kira_md_open_user_facts_ro(facts_path, &fd);
    CHECK(rc == KIRA_MD_OK && fd >= 0, "kira_md_open_user_facts_ro opens regular file");
    if (fd >= 0) {
        int fd_flags = fcntl(fd, F_GETFD);
        CHECK((fd_flags & FD_CLOEXEC) != 0, "opened user_facts fd has FD_CLOEXEC set");

        char buf[64];
        ssize_t nr = read(fd, buf, sizeof(buf) - 1U);
        CHECK(nr > 0, "read from O_RDONLY user_facts fd succeeds");
        if (nr > 0) {
            buf[nr] = '\0';
            CHECK(strcmp(buf, "user_prefers=dark_mode\n") == 0, "user_facts content matches");
        }

        errno = 0;
        ssize_t bad_w = write(fd, "tamper", 6U);
        CHECK(bad_w == -1 && errno == EBADF, "write() on O_RDONLY user_facts fd fails with EBADF");
        close(fd);
    }

    if (symlink("test_user_facts_ro.md", link_path) == 0) {
        int sfd = 99;
        int src = kira_md_open_user_facts_ro(link_path, &sfd);
        CHECK(src == KIRA_MD_ERR_IO && sfd == -1, "symlink rejected via O_NOFOLLOW");
        unlink(link_path);
    }

    unlink(facts_path);
}

static void test_sanitize_fact_ansi_bidi(void) {
    /* Contains ANSI CSI, OSC, C0 controls (NUL/BEL/TAB/LF/CR), DEL, spaces,
     * all BiDi override/mark codepoints (U+200E-200F, U+202A-202E, U+2066-2069),
     * and benign UTF-8 (cafe with acute e). */
    const char raw[] =
        "\x1b[31mSafe\x1b[0m \x1b]0;spoof\x07"
        "fact\x00\x07\t\n\r\x7f "
        "\xE2\x80\x8E" "\xE2\x80\x8F"
        "\xE2\x80\xAA" "\xE2\x80\xAB" "\xE2\x80\xAC" "\xE2\x80\xAD" "\xE2\x80\xAE"
        "\xE2\x81\xA6" "\xE2\x81\xA7" "\xE2\x81\xA8" "\xE2\x81\xA9"
        "caf\xC3\xA9 \x1b[1;32mok\x1b[K";
    size_t raw_len = sizeof(raw) - 1U;

    char out[128];
    size_t out_len = 0U;
    int rc = kira_md_sanitize_fact(raw, raw_len, out, sizeof(out), &out_len);
    CHECK(rc == KIRA_MD_OK, "kira_md_sanitize_fact succeeds");
    CHECK(strcmp(out, "Safe fact caf\xC3\xA9 ok") == 0,
          "ANSI, C0/DEL, and all Unicode BiDi overrides stripped while preserving spaces & UTF-8");
    CHECK(out_len == strlen(out), "out_len matches sanitized string length");

    /* Buffer too small */
    char tiny[5];
    size_t needed = 0U;
    rc = kira_md_sanitize_fact(raw, raw_len, tiny, sizeof(tiny), &needed);
    CHECK(rc == KIRA_MD_ERR_BUFFER_TOO_SMALL, "sanitize_fact rejects too-small buffer");
    CHECK(needed == out_len, "sanitize_fact reports exact required length");

    /* Argument validation */
    CHECK(kira_md_sanitize_fact(NULL, 4U, out, sizeof(out), &out_len) == KIRA_MD_ERR_ARGS,
          "sanitize_fact rejects NULL input with nonzero len");
    CHECK(kira_md_sanitize_fact("hi", 2U, NULL, 10U, &out_len) == KIRA_MD_ERR_ARGS,
          "sanitize_fact rejects NULL out buffer");
    CHECK(kira_md_sanitize_fact("hi", 2U, out, 0U, &out_len) == KIRA_MD_ERR_ARGS,
          "sanitize_fact rejects zero cap");
}

typedef struct {
    uint8_t key[32];
    size_t  last_msg_len;
    int     call_count;
} mock_ed25519_ctx_t;

static void mock_ed25519_sign(const uint8_t *msg, size_t msg_len,
                              const uint8_t key[32], uint8_t sig_out[64]) {
    /* Deterministic clean-room test MAC/signature over transcript + key */
    uint64_t h0 = 0x9E3779B97F4A7C15ULL;
    uint64_t h1 = 0xBF58476D1CE4E5B9ULL;
    for (size_t i = 0U; i < 32U; i++) {
        h0 = (h0 ^ key[i]) * 0x100000001B3ULL;
        h1 = (h1 + key[i] * 131U) ^ (h0 >> 17);
    }
    for (size_t i = 0U; i < msg_len; i++) {
        h0 = (h0 ^ msg[i]) * 0x100000001B3ULL;
        h1 = (h1 ^ ((uint64_t)msg[i] << ((i & 7U) * 8U))) * 0x94D049BB133111EBULL;
    }
    for (size_t i = 0U; i < 64U; i++) {
        uint64_t mix = (i < 32U) ? (h0 ^ (h1 >> (i & 31U))) : (h1 ^ (h0 >> (i & 31U)));
        sig_out[i] = (uint8_t)((mix >> ((i & 7U) * 8U)) ^ (i * 0x5AU));
    }
}

static void build_test_transcript(const kira_md_ack_t *ack, uint8_t out[78]) {
    static const uint8_t dom[14] = {
        'K', 'I', 'R', 'A', '_', 'M', 'D', '_', 'A', 'C', 'K', '_', 'V', '1'
    };
    size_t off = 0U;
    memcpy(out + off, dom, 14U); off += 14U;
    memcpy(out + off, ack->nonce, 16U); off += 16U;
    for (unsigned b = 0U; b < 8U; b++) {
        out[off++] = (uint8_t)((ack->created_ns >> (b * 8U)) & 0xFFU);
    }
    for (unsigned b = 0U; b < 8U; b++) {
        out[off++] = (uint8_t)((ack->expires_ns >> (b * 8U)) & 0xFFU);
    }
    memcpy(out + off, ack->fact_sha256, 32U);
}

static int mock_ed25519_verify_cb(const uint8_t *msg, size_t msg_len,
                                  const uint8_t sig64[64], void *ud) {
    mock_ed25519_ctx_t *ctx = (mock_ed25519_ctx_t *)ud;
    ctx->call_count++;
    ctx->last_msg_len = msg_len;

    uint8_t expected[64];
    mock_ed25519_sign(msg, msg_len, ctx->key, expected);

    uint8_t diff = 0U;
    for (size_t i = 0U; i < 64U; i++) {
        diff |= (uint8_t)(expected[i] ^ sig64[i]);
    }
    return (diff == 0U) ? 0 : -1;
}

static void test_verify_ack(void) {
    mock_ed25519_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (size_t i = 0U; i < 32U; i++) {
        ctx.key[i] = (uint8_t)(0xA0U + i);
    }

    uint8_t expected_hash[32];
    for (size_t i = 0U; i < 32U; i++) {
        expected_hash[i] = (uint8_t)(0x10U + i);
    }

    kira_md_ack_t ack;
    memset(&ack, 0, sizeof(ack));
    for (size_t i = 0U; i < 16U; i++) {
        ack.nonce[i] = (uint8_t)(0x55U + i);
    }
    ack.created_ns = 1000000000000ULL;
    ack.expires_ns = ack.created_ns + 15000000000ULL; /* 15s TTL */
    memcpy(ack.fact_sha256, expected_hash, 32U);

    uint8_t transcript[78];
    build_test_transcript(&ack, transcript);
    mock_ed25519_sign(transcript, sizeof(transcript), ctx.key, ack.ed25519_sig);

    /* Valid ack */
    int rc = kira_md_verify_ack(&ack, expected_hash, ack.created_ns + 5000000000ULL,
                                mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_OK, "valid kira_md_ack_t accepted");
    CHECK(ctx.call_count == 1 && ctx.last_msg_len == 78U,
          "ed25519 callback invoked with 78-byte canonical transcript");

    /* Expired ack (now_ns > expires_ns) */
    rc = kira_md_verify_ack(&ack, expected_hash, ack.expires_ns + 1ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_EXPIRED, "expired ack (now_ns > expires_ns) rejected");

    /* Over-TTL ack (expires_ns - created_ns > 30s) */
    kira_md_ack_t long_ttl = ack;
    long_ttl.expires_ns = long_ttl.created_ns + KIRA_MD_ACK_MAX_TTL_NS + 1ULL;
    build_test_transcript(&long_ttl, transcript);
    mock_ed25519_sign(transcript, sizeof(transcript), ctx.key, long_ttl.ed25519_sig);
    rc = kira_md_verify_ack(&long_ttl, expected_hash, long_ttl.created_ns + 1000ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_EXPIRED, "ack with TTL > 30s rejected");

    /* Inverted timestamps (expires_ns < created_ns) */
    kira_md_ack_t inv_ack = ack;
    inv_ack.expires_ns = inv_ack.created_ns - 1ULL;
    rc = kira_md_verify_ack(&inv_ack, expected_hash, inv_ack.created_ns - 2ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_EXPIRED, "ack with expires_ns < created_ns rejected");

    /* All-zero nonce */
    kira_md_ack_t zero_nonce = ack;
    memset(zero_nonce.nonce, 0, sizeof(zero_nonce.nonce));
    build_test_transcript(&zero_nonce, transcript);
    mock_ed25519_sign(transcript, sizeof(transcript), ctx.key, zero_nonce.ed25519_sig);
    rc = kira_md_verify_ack(&zero_nonce, expected_hash, zero_nonce.created_ns + 1000ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_NONCE, "all-zero nonce ack rejected");

    /* Tampered fact_sha256 */
    kira_md_ack_t bad_hash = ack;
    bad_hash.fact_sha256[31] ^= 0x01U;
    rc = kira_md_verify_ack(&bad_hash, expected_hash, bad_hash.created_ns + 1000ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_HASH_MISMATCH, "tampered fact_sha256 rejected");

    /* Tampered Ed25519 signature */
    kira_md_ack_t bad_sig = ack;
    bad_sig.ed25519_sig[0] ^= 0x80U;
    rc = kira_md_verify_ack(&bad_sig, expected_hash, bad_sig.created_ns + 1000ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_SIG_INVALID, "tampered Ed25519 signature rejected");

    /* Tampered nonce without re-signing */
    kira_md_ack_t bad_nonce_sig = ack;
    bad_nonce_sig.nonce[0] ^= 0x01U;
    rc = kira_md_verify_ack(&bad_nonce_sig, expected_hash, bad_nonce_sig.created_ns + 1000ULL,
                            mock_ed25519_verify_cb, &ctx);
    CHECK(rc == KIRA_MD_ERR_SIG_INVALID, "tampered nonce fails Ed25519 transcript check");

    /* NULL args */
    CHECK(kira_md_verify_ack(NULL, expected_hash, ack.created_ns, mock_ed25519_verify_cb, &ctx) == KIRA_MD_ERR_ARGS,
          "NULL ack rejected");
    CHECK(kira_md_verify_ack(&ack, NULL, ack.created_ns, mock_ed25519_verify_cb, &ctx) == KIRA_MD_ERR_ARGS,
          "NULL expected_fact_sha256 rejected");
    CHECK(kira_md_verify_ack(&ack, expected_hash, ack.created_ns, NULL, &ctx) == KIRA_MD_ERR_ARGS,
          "NULL ed25519_verify_cb rejected");
}

int main(void) {
    test_headings_and_paragraphs();
    test_bullets_quotes_and_code_blocks();
    test_inline_styles_and_escapes();
    test_word_wrap_no_mid_token_split();
    test_overlong_token_and_utf8_wrap();
    test_layout_bullets_quotes_code_and_spans();
    test_edge_cases_and_crlf();
    test_deep_nesting_and_delim_scan_cap();
    test_control_char_and_esc_stripping();
    test_open_user_facts_ro();
    test_sanitize_fact_ansi_bidi();
    test_verify_ack();

    printf("kira_md tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
