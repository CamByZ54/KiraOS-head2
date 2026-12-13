/*
 * KiraOS v0.1.0-alpha — KiraOutputGuard Unit Tests (RFC-W23-T4 D8, RFC-W29-T4 A8)
 */

#include "kira_output_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (cond) {                                                        \
            g_passed++;                                                    \
        } else {                                                           \
            g_failed++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);\
        }                                                                  \
    } while (0)

static void test_50kb_truncation_and_pagination(void) {
    const size_t total = 50U * 1024U;
    char *src = (char *)malloc(total + 1U);
    char *reconstructed = (char *)malloc(total + 1U);
    CHECK(src != NULL && reconstructed != NULL, "allocate 50 KiB test buffers");
    if (src == NULL || reconstructed == NULL) {
        free(src);
        free(reconstructed);
        return;
    }

    for (size_t i = 0U; i < total; i++) {
        src[i] = (char)('A' + (i % 26U));
    }
    src[total] = '\0';

    char page[KIRA_OUTGUARD_MAX_BYTES + 64U];
    size_t cursor = 0U;
    size_t assembled = 0U;
    size_t pages = 0U;

    for (;;) {
        kira_og_result_t res;
        memset(&res, 0, sizeof(res));
        memset(page, 0x5A, sizeof(page));

        kira_og_status_t st = kira_outguard_cap(src, total, cursor,
                                                page, sizeof(page), &res);
        pages++;

        CHECK(res.taint_ext == 1U, "taint_ext is always 1");
        CHECK(res.total_len == total, "total_len equals 50 KiB");
        CHECK(res.written <= KIRA_OUTGUARD_MAX_BYTES, "written <= 4096 bytes");
        CHECK(page[res.written] == '\0', "page is NUL-terminated");
        CHECK(strlen(page) == res.written, "strlen matches written");
        CHECK(res.status == st, "result status matches return value");

        memcpy(reconstructed + assembled, page, res.written);
        assembled += res.written;

        if (st == KIRA_OG_TRUNCATED) {
            CHECK(res.truncated == 1U, "truncated flag set on partial page");
            CHECK(res.written == KIRA_OUTGUARD_MAX_BYTES, "full 4096-byte page");
            CHECK(res.next_cursor == cursor + res.written, "next_cursor advances by written");
            cursor = res.next_cursor;
        } else {
            CHECK(st == KIRA_OG_OK, "final page returns KIRA_OG_OK");
            CHECK(res.truncated == 0U, "final page has truncated == 0");
            CHECK(res.next_cursor == 0U, "final page has next_cursor == 0");
            break;
        }
    }

    reconstructed[assembled] = '\0';
    CHECK(pages == 13U, "50 KiB across 4 KiB pages takes 13 pages");
    CHECK(assembled == total, "paginated reconstruction matches total length");
    CHECK(memcmp(src, reconstructed, total) == 0, "reconstructed bytes match source exactly");

    /* Small destination buffer (< 4096) also truncates safely with NUL terminator */
    char small_buf[16];
    kira_og_result_t sres;
    kira_og_status_t sst = kira_outguard_cap(src, total, 0U,
                                             small_buf, sizeof(small_buf), &sres);
    CHECK(sst == KIRA_OG_TRUNCATED, "small dst returns KIRA_OG_TRUNCATED");
    CHECK(sres.written == 15U, "small dst writes dst_cap - 1");
    CHECK(small_buf[15] == '\0', "small dst is NUL-terminated");
    CHECK(sres.next_cursor == 15U, "small dst next_cursor == 15");
    CHECK(sres.taint_ext == 1U, "small dst sets taint_ext == 1");

    free(src);
    free(reconstructed);
}

static void test_cap_edge_and_invalid_cases(void) {
    char buf[32];
    kira_og_result_t res;

    /* Empty input */
    kira_og_status_t st = kira_outguard_cap("", 0U, 0U, buf, sizeof(buf), &res);
    CHECK(st == KIRA_OG_OK, "empty input returns KIRA_OG_OK");
    CHECK(res.written == 0U && res.truncated == 0U && res.taint_ext == 1U,
          "empty input sets written=0, truncated=0, taint_ext=1");
    CHECK(buf[0] == '\0', "empty input NUL-terminates dst");

    /* Cursor at exact end */
    st = kira_outguard_cap("hello", 5U, 5U, buf, sizeof(buf), &res);
    CHECK(st == KIRA_OG_OK && res.written == 0U && res.truncated == 0U,
          "cursor == src_len returns OK with 0 written");

    /* Invalid arguments */
    CHECK(kira_outguard_cap("abc", 3U, 0U, NULL, 16U, &res) == KIRA_OG_ERR_INVAL &&
          res.taint_ext == 1U && res.status == KIRA_OG_ERR_INVAL,
          "NULL dst returns KIRA_OG_ERR_INVAL");
    CHECK(kira_outguard_cap("abc", 3U, 0U, buf, 0U, &res) == KIRA_OG_ERR_INVAL,
          "dst_cap == 0 returns KIRA_OG_ERR_INVAL");
    CHECK(kira_outguard_cap(NULL, 3U, 0U, buf, sizeof(buf), &res) == KIRA_OG_ERR_INVAL,
          "NULL src with non-zero len returns KIRA_OG_ERR_INVAL");
    CHECK(kira_outguard_cap("abc", 3U, 4U, buf, sizeof(buf), &res) == KIRA_OG_ERR_INVAL,
          "cursor > src_len returns KIRA_OG_ERR_INVAL");
}

static void test_json_depth_scanner(void) {
    /* Depth 8 exact pass (mixed objects and arrays) */
    const char *d8 = "{\"a\":[{\"b\":[{\"c\":[{\"d\":[1,2,3]}]}]}]}";
    CHECK(kira_outguard_check_json_depth(d8, strlen(d8), KIRA_OUTGUARD_MAX_DEPTH) == 0,
          "depth == 8 passes");

    /* Depth 9 exact rejection */
    const char *d9 = "{\"a\":[{\"b\":[{\"c\":[{\"d\":[{\"e\":1}]}]}]}]}";
    CHECK(kira_outguard_check_json_depth(d9, strlen(d9), KIRA_OUTGUARD_MAX_DEPTH) == -1,
          "depth == 9 rejected");

    /* Quoted braces/brackets and escaped quotes ignored */
    const char *quoted =
        "{\"msg\":\"{{{{[[[[\\\"{{{{[[[[]]]]}}}}\\\"]]]]}}}}\",\"ok\":true}";
    CHECK(kira_outguard_check_json_depth(quoted, strlen(quoted), KIRA_OUTGUARD_MAX_DEPTH) == 0,
          "quoted braces and escaped quotes ignored");

    /* Escaped backslash immediately before closing quote must close string */
    const char *esc_bs =
        "{\"k\":\"\\\\\\\\\",\"a\":[[[[[[[[1]]]]]]]]}";
    /* Depth here is 1 (outer '{') + 8 ('[') = 9 -> must reject */
    CHECK(kira_outguard_check_json_depth(esc_bs, strlen(esc_bs), KIRA_OUTGUARD_MAX_DEPTH) == -1,
          "escaped backslash closes string properly and detects depth 9");

    /* Sibling depth-8 objects do not accumulate depth */
    const char *siblings =
        "[[[[[[[[]]]]]]]],[[[[[[[[]]]]]]]]";
    CHECK(kira_outguard_check_json_depth(siblings, strlen(siblings), KIRA_OUTGUARD_MAX_DEPTH) == 0,
          "sibling depth-8 structures pass");

    /* NULL input rejected */
    CHECK(kira_outguard_check_json_depth(NULL, 0U, KIRA_OUTGUARD_MAX_DEPTH) == -1,
          "NULL json rejected");

    /* Empty input passes */
    CHECK(kira_outguard_check_json_depth("", 0U, KIRA_OUTGUARD_MAX_DEPTH) == 0,
          "empty json passes");
}

static void test_redacted_errors(void) {
    CHECK(strcmp(kira_outguard_redact_err(KIRA_OG_OK), "OK") == 0,
          "redact KIRA_OG_OK -> OK");
    CHECK(strcmp(kira_outguard_redact_err(KIRA_OG_TRUNCATED), "TRUNCATED") == 0,
          "redact KIRA_OG_TRUNCATED -> TRUNCATED");
    CHECK(strcmp(kira_outguard_redact_err(KIRA_OG_ERR_DEPTH), "ERR_DEPTH_EXCEEDED") == 0,
          "redact KIRA_OG_ERR_DEPTH -> ERR_DEPTH_EXCEEDED");
    CHECK(strcmp(kira_outguard_redact_err(KIRA_OG_ERR_INVAL), "ERR_INVALID") == 0,
          "redact KIRA_OG_ERR_INVAL -> ERR_INVALID");
    CHECK(strcmp(kira_outguard_redact_err((kira_og_status_t)-99), "ERR_INVALID") == 0,
          "redact unknown status -> ERR_INVALID");
}

static void test_w29_sanitize_bidi_and_ansi(void) {
    char out[256];
    uint32_t stripped = 0U;

    /* ANSI CSI color, cursor, private-mode, and unterminated CSI */
    const char csi_payload[] = "\x1b[38;5;196mRED\x1b[0m\x1b[?25lclean\x1b[12";
    int rc = kira_output_guard_sanitize_bidi_and_ansi(
        csi_payload, sizeof(csi_payload) - 1U, out, sizeof(out), &stripped);
    CHECK(rc == 0, "CSI sanitize returns 0");
    CHECK(stripped == 4U, "CSI strips 4 sequences including unterminated tail");
    CHECK(strcmp(out, "REDclean") == 0, "CSI leaves plain text intact");

    /* ANSI OSC with BEL, ESC \\ ST, 8-bit ST (0x9C), and unterminated OSC */
    const char osc_payload[] =
        "A\x1b]0;title\x07"
        "B\x1b]52;c;YmFk\x1b\\"
        "C\x1b]8;;https://bad.test\x9C"
        "D\x1b]2;unterminated_tail";
    rc = kira_output_guard_sanitize_bidi_and_ansi(
        osc_payload, sizeof(osc_payload) - 1U, out, sizeof(out), &stripped);
    CHECK(rc == 0, "OSC sanitize returns 0");
    CHECK(stripped == 4U, "OSC strips all 4 sequences");
    CHECK(strcmp(out, "ABCD") == 0, "OSC leaves surrounding text intact");

    /* All 9 UTF-8 BiDi override/isolate codepoints: E2 80 AA..AE and E2 81 A6..A9 */
    const char all_bidi[] =
        "1\xE2\x80\xAA"
        "2\xE2\x80\xAB"
        "3\xE2\x80\xAC"
        "4\xE2\x80\xAD"
        "5\xE2\x80\xAE"
        "6\xE2\x81\xA6"
        "7\xE2\x81\xA7"
        "8\xE2\x81\xA8"
        "9\xE2\x81\xA9"
        "0";
    rc = kira_output_guard_sanitize_bidi_and_ansi(
        all_bidi, sizeof(all_bidi) - 1U, out, sizeof(out), &stripped);
    CHECK(rc == 0, "all BiDi sanitize returns 0");
    CHECK(stripped == 9U, "all 9 BiDi codepoints stripped");
    CHECK(strcmp(out, "1234567890") == 0, "all BiDi codepoints removed cleanly");

    /* Normal UTF-8 passthrough: Hindi Devanagari + adjacent E2 punctuation */
    const char utf8_clean[] =
        "\xE0\xA4\x95\xE0\xA4\xBF\xE0\xA4\xB0\xE0\xA4\xBE " /* किरा */
        "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87 " /* नमस्ते */
        "\xE2\x80\x94 \xE2\x80\xA2 \xE2\x82\xAC"; /* — • € */
    rc = kira_output_guard_sanitize_bidi_and_ansi(
        utf8_clean, sizeof(utf8_clean) - 1U, out, sizeof(out), &stripped);
    CHECK(rc == 0, "clean UTF-8 returns 0");
    CHECK(stripped == 0U, "clean UTF-8 strips 0 sequences");
    CHECK(strcmp(out, utf8_clean) == 0, "Hindi Devanagari and E2 punctuation preserved");

    /* Small output buffer truncates safely and still counts stripped items */
    char tiny[5];
    const char trunc_in[] = "\x1b[31mABCDEFGH\xE2\x80\xAE";
    rc = kira_output_guard_sanitize_bidi_and_ansi(
        trunc_in, sizeof(trunc_in) - 1U, tiny, sizeof(tiny), &stripped);
    CHECK(rc == 1, "small output buffer returns 1 (truncated)");
    CHECK(stripped == 2U, "truncated scan still counts all stripped sequences");
    CHECK(strcmp(tiny, "ABCD") == 0, "small output buffer is NUL-terminated at cap-1");

    /* NULL out_stripped is allowed; empty input succeeds; invalid args return -1 */
    rc = kira_output_guard_sanitize_bidi_and_ansi("", 0U, out, sizeof(out), NULL);
    CHECK(rc == 0 && out[0] == '\0', "empty input with NULL out_stripped returns 0");
    CHECK(kira_output_guard_sanitize_bidi_and_ansi(NULL, 0U, out, sizeof(out), &stripped) == 0 &&
          stripped == 0U && out[0] == '\0',
          "NULL in with in_len == 0 returns 0");
    CHECK(kira_output_guard_sanitize_bidi_and_ansi(NULL, 4U, out, sizeof(out), &stripped) == -1,
          "NULL in with non-zero in_len returns -1");
    CHECK(kira_output_guard_sanitize_bidi_and_ansi("abc", 3U, NULL, 16U, &stripped) == -1,
          "NULL out returns -1");
    CHECK(kira_output_guard_sanitize_bidi_and_ansi("abc", 3U, out, 0U, &stripped) == -1,
          "out_cap == 0 returns -1");

    /* Built-in W29 self-test */
    CHECK(kira_output_guard_w29_selftest() == 0, "kira_output_guard_w29_selftest passes");
}

int main(void) {
    test_50kb_truncation_and_pagination();
    test_cap_edge_and_invalid_cases();
    test_json_depth_scanner();
    test_redacted_errors();
    test_w29_sanitize_bidi_and_ansi();

    printf("test_output_guard: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
