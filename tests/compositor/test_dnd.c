#include "kira_dnd.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg) do { \
    size_t _a = (actual); \
    size_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %zu, expected %zu)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

/* --------------------------------------------------------------------------
 * 1. RFC 3986 Percent-Decoding Tests
 * -------------------------------------------------------------------------- */
static void test_percent_decode(void) {
    char buf[256];
    size_t len = 0;

    /* Plain ASCII + literal '+' must remain '+' (RFC 3986, not form-urlencoded). */
    const char *s1 = "/tmp/C++_guide-1.0~final";
    EXPECT_EQ_INT(kira_dnd_percent_decode(s1, strlen(s1), buf, sizeof(buf), &len),
                  KIRA_DND_OK, "decode plain ASCII with plus");
    EXPECT_STR_EQ(buf, s1, "plus sign preserved literally");
    EXPECT_EQ_SIZE(len, strlen(s1), "decoded length matches");

    /* Spaces, mixed-case hex, and single-pass decoding (%2520 -> %20). */
    const char *s2 = "/home/user/My%20Docs/100%25%20done%2520%2f%2Ffile%3F%23";
    EXPECT_EQ_INT(kira_dnd_percent_decode(s2, strlen(s2), buf, sizeof(buf), &len),
                  KIRA_DND_OK, "decode mixed-case hex and double-encoded pct");
    EXPECT_STR_EQ(buf, "/home/user/My Docs/100% done%20//file?#",
                  "decoded special chars and single-pass %2520");

    /* UTF-8 multibyte sequences: "café" (\xC3\xA9) and "नमस्ते" */
    const char *s3 = "/docs/caf%C3%A9/%e0%a4%a8%e0%a4%ae%e0%a4%b8%e0%a5%8d%e0%a4%a4%e0%a5%87.txt";
    EXPECT_EQ_INT(kira_dnd_percent_decode(s3, strlen(s3), buf, sizeof(buf), &len),
                  KIRA_DND_OK, "decode UTF-8 multibyte percent sequences");
    EXPECT_STR_EQ(buf, "/docs/caf\xC3\xA9/\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87.txt",
                  "decoded UTF-8 matches bytes");

    /* Empty input. */
    EXPECT_EQ_INT(kira_dnd_percent_decode("", 0, buf, sizeof(buf), &len),
                  KIRA_DND_OK, "decode empty string");
    EXPECT_STR_EQ(buf, "", "empty decoded string");
    EXPECT_EQ_SIZE(len, 0u, "empty decoded length");

    /* Security: reject %00 NUL injection in any position. */
    const char *nul1 = "%00/etc/passwd";
    const char *nul2 = "/tmp/safe.txt%00.png";
    const char *nul3 = "/tmp/end%00";
    EXPECT_EQ_INT(kira_dnd_percent_decode(nul1, strlen(nul1), buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject leading %00");
    EXPECT_EQ_INT(kira_dnd_percent_decode(nul2, strlen(nul2), buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject middle %00");
    EXPECT_EQ_INT(kira_dnd_percent_decode(nul3, strlen(nul3), buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject trailing %00");

    /* Security: reject raw embedded NUL byte. */
    const char raw_nul[] = { '/', 't', 'm', 'p', '\0', 'a' };
    EXPECT_EQ_INT(kira_dnd_percent_decode(raw_nul, sizeof(raw_nul), buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject raw embedded NUL");

    /* Malformed percent-encoding. */
    EXPECT_EQ_INT(kira_dnd_percent_decode("/tmp/a%", 7, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_BAD_ENCODING, "reject trailing %");
    EXPECT_EQ_INT(kira_dnd_percent_decode("/tmp/a%2", 8, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_BAD_ENCODING, "reject truncated %X");
    EXPECT_EQ_INT(kira_dnd_percent_decode("/tmp/a%2G", 9, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_BAD_ENCODING, "reject non-hex low nibble");
    EXPECT_EQ_INT(kira_dnd_percent_decode("/tmp/a%Z0", 9, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_BAD_ENCODING, "reject non-hex high nibble");

    /* Exact buffer boundary vs overflow. */
    char tiny[5];
    EXPECT_EQ_INT(kira_dnd_percent_decode("a%20b", 5, tiny, 4, &len),
                  KIRA_DND_OK, "exact-fit decode succeeds");
    EXPECT_STR_EQ(tiny, "a b", "exact-fit decode content");
    EXPECT_EQ_INT(kira_dnd_percent_decode("a%20b", 5, tiny, 3, NULL),
                  KIRA_DND_ERR_OVERFLOW, "short buffer decode returns overflow");
}

/* --------------------------------------------------------------------------
 * 2. RFC 3986 Percent-Encoding Tests
 * -------------------------------------------------------------------------- */
static void test_percent_encode(void) {
    char buf[256];
    size_t len = 0;

    /* Unreserved + '/' remain unencoded. */
    const char *p1 = "/home/Kira_09/v1.8-rc~1/file.txt";
    EXPECT_EQ_INT(kira_dnd_percent_encode_path(p1, strlen(p1), buf, sizeof(buf), &len),
                  KIRA_DND_OK, "encode unreserved path");
    EXPECT_STR_EQ(buf, p1, "unreserved chars and slashes untouched");
    EXPECT_EQ_SIZE(len, strlen(p1), "encoded length matches");

    /* Spaces, #, ?, %, +, brackets, and UTF-8 bytes encoded with uppercase hex. */
    const char *p2 = "/tmp/my file #1?100%+caf\xC3\xA9.txt";
    EXPECT_EQ_INT(kira_dnd_percent_encode_path(p2, strlen(p2), buf, sizeof(buf), &len),
                  KIRA_DND_OK, "encode special chars and UTF-8");
    EXPECT_STR_EQ(buf, "/tmp/my%20file%20%231%3F100%25%2Bcaf%C3%A9.txt",
                  "uppercase RFC 3986 percent-encoding");

    /* Reject raw embedded NUL in path_len. */
    const char raw_nul[] = { '/', 'a', '\0', 'b' };
    EXPECT_EQ_INT(kira_dnd_percent_encode_path(raw_nul, sizeof(raw_nul), buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "encode rejects raw NUL");

    /* Exact buffer boundary vs overflow. */
    char tiny[5];
    EXPECT_EQ_INT(kira_dnd_percent_encode_path("/ ", 2, tiny, 5, &len),
                  KIRA_DND_OK, "exact-fit encode succeeds");
    EXPECT_STR_EQ(tiny, "/%20", "exact-fit encode content");
    EXPECT_EQ_INT(kira_dnd_percent_encode_path("/ ", 2, tiny, 4, NULL),
                  KIRA_DND_ERR_OVERFLOW, "short buffer encode returns overflow");
}

/* --------------------------------------------------------------------------
 * 3. Single file:// URI <-> Local Path Tests
 * -------------------------------------------------------------------------- */
static void test_single_file_uri(void) {
    char path[KIRA_DND_PATH_MAX];
    char uri[KIRA_DND_URI_MAX];
    size_t len = 0;

    /* Standard empty authority file:///. */
    const char *u1 = "file:///home/kira/My%20Pictures/photo%20%231.png";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u1, strlen(u1), path, sizeof(path), &len),
                  KIRA_DND_OK, "parse standard file:/// URI");
    EXPECT_STR_EQ(path, "/home/kira/My Pictures/photo #1.png", "decoded local path");

    /* Case-insensitive scheme and localhost authority. */
    const char *u2 = "FILE://LocalHost/var/log/kira%20os.log";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u2, strlen(u2), path, sizeof(path), NULL),
                  KIRA_DND_OK, "parse FILE://LocalHost/ URI");
    EXPECT_STR_EQ(path, "/var/log/kira os.log", "decoded localhost path");

    /* Root path. */
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path("file:///", 8, path, sizeof(path), NULL),
                  KIRA_DND_OK, "parse root file:///");
    EXPECT_STR_EQ(path, "/", "root path is /");

    /* Query & fragment stripped per RFC 3986, while encoded %3F/%23 stay in path. */
    const char *u3 = "file:///tmp/notes%3Fv1%23a.md?download=1#top";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u3, strlen(u3), path, sizeof(path), NULL),
                  KIRA_DND_OK, "parse file URI with query and fragment");
    EXPECT_STR_EQ(path, "/tmp/notes?v1#a.md", "query/fragment stripped, encoded chars kept");

    /* Remote host rejected. */
    const char *u_rem = "file://fileserver.lan/share/video.mkv";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u_rem, strlen(u_rem), path, sizeof(path), NULL),
                  KIRA_DND_ERR_REMOTE_HOST, "remote host rejected");

    /* Non-file scheme rejected. */
    const char *u_http = "https://kiraos.dev/releases/v1.8.0";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u_http, strlen(u_http), path, sizeof(path), NULL),
                  KIRA_DND_ERR_NOT_FILE, "https scheme rejected by file_uri_to_path");

    /* Malformed file URIs. */
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path("file://", 7, path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject file:// without path");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path("file:/tmp/a", 11, path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject single-slash file:/");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path("not_a_uri", 9, path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject missing scheme");

    /* NUL injection in file:// URI. */
    const char *u_nul = "file:///etc/passwd%00.txt";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(u_nul, strlen(u_nul), path, sizeof(path), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject %00 in file:// URI");

    /* Outgoing path -> file:// URI. */
    EXPECT_EQ_INT(kira_dnd_path_to_file_uri("/home/kira/a b#c.txt", uri, sizeof(uri), &len),
                  KIRA_DND_OK, "format absolute path to file URI");
    EXPECT_STR_EQ(uri, "file:///home/kira/a%20b%23c.txt", "formatted file URI");
    EXPECT_EQ_SIZE(len, strlen(uri), "formatted file URI length");

    /* Reject relative or empty outgoing paths. */
    EXPECT_EQ_INT(kira_dnd_path_to_file_uri("relative/path.txt", uri, sizeof(uri), NULL),
                  KIRA_DND_ERR_INVALID_PATH, "reject relative path");
    EXPECT_EQ_INT(kira_dnd_path_to_file_uri("", uri, sizeof(uri), NULL),
                  KIRA_DND_ERR_INVALID_PATH, "reject empty path");
}

/* --------------------------------------------------------------------------
 * 4. RFC 2483 text/uri-list Parsing Tests
 * -------------------------------------------------------------------------- */
static void test_parse_uri_list(void) {
    kira_dnd_list_t list;

    /* Mixed CRLF, LF, # comments, blank lines, local file, remote file, HTTPS, and no final LF. */
    const char *payload =
        "# KiraOS Drag-and-Drop payload\r\n"
        "\r\n"
        "file:///home/kira/Document%201.pdf\r\n"
        "# Another comment with LF only\n"
        "file://localhost/tmp/caf%C3%A9.png\n"
        "\n"
        "file://nas.local/media/clip.mp4\r\n"
        "https://example.org/watch?v=42\r\n"
        "mailto:dev@kiraos.local";

    EXPECT_EQ_INT(kira_dnd_parse_uri_list(payload, strlen(payload), &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_OK, "parse mixed RFC 2483 uri-list");
    EXPECT_EQ_SIZE(list.count, 5u, "5 URIs parsed");
    EXPECT_EQ_SIZE(list.local_file_count, 2u, "2 local file:// URIs");
    EXPECT_EQ_SIZE(list.comment_count, 2u, "2 '#' comments skipped");
    EXPECT_EQ_SIZE(list.skipped_count, 0u, "0 skipped in default mode");

    EXPECT_TRUE(list.entries[0].is_local_file, "entry 0 is local file");
    EXPECT_EQ_INT(list.entries[0].kind, KIRA_DND_SCHEME_FILE_LOCAL, "entry 0 kind");
    EXPECT_STR_EQ(list.entries[0].path, "/home/kira/Document 1.pdf", "entry 0 path");

    EXPECT_TRUE(list.entries[1].is_local_file, "entry 1 is local file");
    EXPECT_STR_EQ(list.entries[1].host, "localhost", "entry 1 host");
    EXPECT_STR_EQ(list.entries[1].path, "/tmp/caf\xC3\xA9.png", "entry 1 decoded UTF-8 path");

    EXPECT_TRUE(list.entries[2].is_file_uri && !list.entries[2].is_local_file,
                "entry 2 is remote file URI");
    EXPECT_EQ_INT(list.entries[2].kind, KIRA_DND_SCHEME_FILE_REMOTE, "entry 2 kind");
    EXPECT_STR_EQ(list.entries[2].host, "nas.local", "entry 2 host");
    EXPECT_STR_EQ(list.entries[2].path, "", "entry 2 has no local path");

    EXPECT_EQ_INT(list.entries[3].kind, KIRA_DND_SCHEME_HTTPS, "entry 3 is https");
    EXPECT_EQ_INT(list.entries[4].kind, KIRA_DND_SCHEME_OTHER, "entry 4 is mailto/other");
    EXPECT_STR_EQ(list.entries[4].scheme, "mailto", "entry 4 scheme");

    /* LOCAL_ONLY filter mode. */
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(payload, strlen(payload), &list, KIRA_DND_PARSE_LOCAL_ONLY),
                  KIRA_DND_OK, "parse with LOCAL_ONLY");
    EXPECT_EQ_SIZE(list.count, 2u, "LOCAL_ONLY keeps 2 local files");
    EXPECT_EQ_SIZE(list.local_file_count, 2u, "LOCAL_ONLY local_file_count");
    EXPECT_EQ_SIZE(list.skipped_count, 3u, "LOCAL_ONLY skipped 3 non-local entries");

    /* Convenience extractor. */
    char extracted[4][KIRA_DND_PATH_MAX];
    size_t extracted_count = 0;
    EXPECT_EQ_INT(kira_dnd_extract_local_paths(payload, strlen(payload), extracted, 4, &extracted_count),
                  KIRA_DND_OK, "extract_local_paths succeeds");
    EXPECT_EQ_SIZE(extracted_count, 2u, "extracted 2 local paths");
    EXPECT_STR_EQ(extracted[0], "/home/kira/Document 1.pdf", "extracted path 0");
    EXPECT_STR_EQ(extracted[1], "/tmp/caf\xC3\xA9.png", "extracted path 1");

    /* STRICT_CRLF rejects bare LF. */
    const char *lf_only = "file:///tmp/a.txt\nfile:///tmp/b.txt\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(lf_only, strlen(lf_only), &list, KIRA_DND_PARSE_STRICT_CRLF),
                  KIRA_DND_ERR_INVALID_URI, "STRICT_CRLF rejects bare LF");

    /* SKIP_INVALID skips malformed lines... */
    const char *with_bad =
        "file:///tmp/ok1.txt\r\n"
        "file:///tmp/bad%ZZ.txt\r\n"
        "not_a_valid_uri\r\n"
        "file:///tmp/ok2.txt\r\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(with_bad, strlen(with_bad), &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_ERR_BAD_ENCODING, "default mode fails on bad %ZZ");
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(with_bad, strlen(with_bad), &list, KIRA_DND_PARSE_SKIP_INVALID),
                  KIRA_DND_OK, "SKIP_INVALID skips malformed lines");
    EXPECT_EQ_SIZE(list.count, 2u, "SKIP_INVALID kept 2 valid URIs");
    EXPECT_EQ_SIZE(list.skipped_count, 2u, "SKIP_INVALID counted 2 skipped lines");

    /* ...but %00 NUL injection is NEVER skipped, even with SKIP_INVALID! */
    const char *with_nul_inj =
        "file:///tmp/ok.txt\r\n"
        "file:///tmp/evil%00.txt\r\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(with_nul_inj, strlen(with_nul_inj), &list, KIRA_DND_PARSE_SKIP_INVALID),
                  KIRA_DND_ERR_NUL_INJECTION, "SKIP_INVALID still rejects %00 injection");

    /* Embedded raw NUL in payload rejected. */
    const char raw_payload[] = "file:///tmp/a.txt\r\n\0file:///tmp/b.txt\r\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(raw_payload, sizeof(raw_payload) - 1, &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_ERR_NUL_INJECTION, "raw NUL in payload rejected");

    /* Comments-only and empty payloads. */
    const char *comments_only = "# one\r\n# two\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(comments_only, strlen(comments_only), &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_OK, "comments-only payload succeeds");
    EXPECT_EQ_SIZE(list.count, 0u, "0 URIs in comments-only payload");
    EXPECT_EQ_SIZE(list.comment_count, 2u, "2 comments counted");

    EXPECT_EQ_INT(kira_dnd_parse_uri_list("", 0, &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_OK, "empty payload succeeds");
    EXPECT_EQ_SIZE(list.count, 0u, "0 URIs in empty payload");

    /* Overflow when exceeding KIRA_DND_MAX_URIS (129 URIs). */
    char big_payload[129 * 24];
    size_t off = 0;
    for (int i = 0; i < KIRA_DND_MAX_URIS + 1; i++) {
        int n = snprintf(big_payload + off, sizeof(big_payload) - off, "file:///tmp/f%d\r\n", i);
        off += (size_t)n;
    }
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(big_payload, off, &list, KIRA_DND_PARSE_DEFAULT),
                  KIRA_DND_ERR_OVERFLOW, "129 URIs triggers list overflow");
}

/* --------------------------------------------------------------------------
 * 5. Outgoing URI-List Formatting & Round-Trip Tests
 * -------------------------------------------------------------------------- */
static void test_format_and_roundtrip(void) {
    const char *paths[] = {
        "/home/kira/Documents/Project Kira v1.8.0.pdf",
        "/tmp/special #?%+ [2026].txt",
        "/media/music/\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87_caf\xC3\xA9.flac"
    };
    const size_t path_count = sizeof(paths) / sizeof(paths[0]);

    char out_buf[4096];
    size_t out_len = 0;

    /* Default CRLF formatting with header comment. */
    EXPECT_EQ_INT(kira_dnd_format_uri_list_ex(paths,
                                              path_count,
                                              "KiraOS v1.8.0 DnD Export",
                                              out_buf,
                                              sizeof(out_buf),
                                              &out_len,
                                              KIRA_DND_FMT_DEFAULT),
                  KIRA_DND_OK, "format uri-list with CRLF and comment");
    EXPECT_TRUE(strstr(out_buf, "# KiraOS v1.8.0 DnD Export\r\n") == out_buf,
                "starts with RFC 2483 comment header");
    EXPECT_TRUE(strstr(out_buf, "file:///home/kira/Documents/Project%20Kira%20v1.8.0.pdf\r\n") != NULL,
                "first formatted URI matches");
    EXPECT_TRUE(strstr(out_buf, "file:///tmp/special%20%23%3F%25%2B%20%5B2026%5D.txt\r\n") != NULL,
                "second formatted URI escapes #?%+[]");

    /* Parse back with STRICT_CRLF and verify 100% lossless round-trip! */
    kira_dnd_list_t parsed;
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(out_buf, out_len, &parsed, KIRA_DND_PARSE_STRICT_CRLF),
                  KIRA_DND_OK, "round-trip parse with STRICT_CRLF");
    EXPECT_EQ_SIZE(parsed.comment_count, 1u, "round-trip comment count");
    EXPECT_EQ_SIZE(parsed.count, path_count, "round-trip entry count");
    EXPECT_EQ_SIZE(parsed.local_file_count, path_count, "round-trip local file count");
    for (size_t i = 0; i < path_count; i++) {
        EXPECT_STR_EQ(parsed.entries[i].path, paths[i], "round-trip path exact match");
    }

    /* LF-only formatting. */
    EXPECT_EQ_INT(kira_dnd_format_uri_list(paths, 1, out_buf, sizeof(out_buf), &out_len, KIRA_DND_FMT_LF_ONLY),
                  KIRA_DND_OK, "format uri-list with LF only");
    EXPECT_STR_EQ(out_buf, "file:///home/kira/Documents/Project%20Kira%20v1.8.0.pdf\n",
                  "LF-only formatted output");

    /* Reject header comment containing newline (injection prevention). */
    EXPECT_EQ_INT(kira_dnd_format_uri_list_ex(paths, 1, "bad\nfile:///etc/shadow",
                                              out_buf, sizeof(out_buf), NULL, KIRA_DND_FMT_DEFAULT),
                  KIRA_DND_ERR_INVALID, "reject newline in header comment");

    /* Reject relative path in outgoing list. */
    const char *bad_paths[] = { "/ok/path", "relative/bad" };
    EXPECT_EQ_INT(kira_dnd_format_uri_list(bad_paths, 2, out_buf, sizeof(out_buf), NULL, KIRA_DND_FMT_DEFAULT),
                  KIRA_DND_ERR_INVALID_PATH, "reject relative path in format_uri_list");
}

/* --------------------------------------------------------------------------
 * 6. Utilities & Null-Safety Tests
 * -------------------------------------------------------------------------- */
static void test_utilities_and_nulls(void) {
    /* MIME type helper. */
    EXPECT_TRUE(kira_dnd_mime_is_uri_list("text/uri-list"), "exact mime match");
    EXPECT_TRUE(kira_dnd_mime_is_uri_list("TEXT/URI-LIST; charset=utf-8"), "case-insensitive mime with params");
    EXPECT_TRUE(kira_dnd_mime_is_uri_list("  text/uri-list ;charset=UTF-8"), "whitespace around mime");
    EXPECT_TRUE(!kira_dnd_mime_is_uri_list("text/plain"), "text/plain is not uri-list");
    EXPECT_TRUE(!kira_dnd_mime_is_uri_list("text/uri-list-extra"), "prefix-only is not uri-list");
    EXPECT_TRUE(!kira_dnd_mime_is_uri_list(NULL), "NULL mime returns false");

    /* Error strings. */
    EXPECT_STR_EQ(kira_dnd_err_str(KIRA_DND_OK), "OK", "OK err str");
    EXPECT_TRUE(kira_dnd_err_str(KIRA_DND_ERR_NUL_INJECTION) != NULL, "NUL err str non-null");
    EXPECT_TRUE(kira_dnd_err_str((kira_dnd_err_t)-999) != NULL, "unknown err str non-null");

    /* NULL argument guards. */
    char buf[16];
    size_t count = 0;
    EXPECT_EQ_INT(kira_dnd_percent_decode(NULL, 3, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_INVALID, "decode NULL src");
    EXPECT_EQ_INT(kira_dnd_percent_decode("abc", 3, NULL, 10, NULL),
                  KIRA_DND_ERR_INVALID, "decode NULL dst");
    EXPECT_EQ_INT(kira_dnd_percent_encode_path(NULL, 3, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_INVALID, "encode NULL path");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(NULL, 0, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_INVALID, "file_uri_to_path NULL uri");
    EXPECT_EQ_INT(kira_dnd_path_to_file_uri(NULL, buf, sizeof(buf), NULL),
                  KIRA_DND_ERR_INVALID, "path_to_file_uri NULL path");
    EXPECT_EQ_INT(kira_dnd_parse_uri_list("file:///a", 9, NULL, 0),
                  KIRA_DND_ERR_INVALID, "parse_uri_list NULL out");
    EXPECT_EQ_INT(kira_dnd_extract_local_paths("file:///a", 9, NULL, 1, &count),
                  KIRA_DND_ERR_INVALID, "extract_local_paths NULL paths_out");
    EXPECT_EQ_INT(kira_dnd_format_uri_list(NULL, 1, buf, sizeof(buf), NULL, 0),
                  KIRA_DND_ERR_INVALID, "format_uri_list NULL paths");
}

/* --------------------------------------------------------------------------
 * 7. RFC-W17-T2-B Traversal & C0 Control Byte Hardening Regression Tests
 * -------------------------------------------------------------------------- */
static void test_traversal_and_c0_hardening(void) {
    char path[KIRA_DND_PATH_MAX];
    kira_dnd_list_t list;

    /* Percent-encoded %2e%2e%2f traversal rejected and output buffer cleared. */
    const char *t1 = "file:///home/kira/%2e%2e%2fetc/passwd";
    strcpy(path, "untouched");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t1, strlen(t1), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject %2e%2e%2f traversal");
    EXPECT_STR_EQ(path, "", "tainted path cleared on %2e%2e%2f rejection");

    /* Uppercase %2E%2E%2F and backslash %2e%2e%5c traversal rejected. */
    const char *t2 = "file:///home/kira/%2E%2E%2Fetc/shadow";
    const char *t3 = "file:///home/kira/%2e%2e%5csecret.key";
    const char *t4 = "file:///home/kira/%2e%2e";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t2, strlen(t2), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject %2E%2E%2F traversal");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t3, strlen(t3), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject %2e%2e%5c backslash traversal");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t4, strlen(t4), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject trailing %2e%2e segment");

    /* Raw .. segments rejected. */
    const char *t5 = "file:///home/kira/../etc/passwd";
    const char *t6 = "file:///..";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t5, strlen(t5), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject raw .. segment");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t6, strlen(t6), path, sizeof(path), NULL),
                  KIRA_DND_ERR_PATH_TRAVERSAL, "reject root /.. segment");

    /* %00 in query/fragment also rejected as NUL injection. */
    const char *t_nul_q = "file:///tmp/safe.txt?arg=%00";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(t_nul_q, strlen(t_nul_q), path, sizeof(path), NULL),
                  KIRA_DND_ERR_NUL_INJECTION, "reject %00 in file:// query");

    /* C0 control bytes (raw and percent-encoded) rejected. */
    const char *c0_raw = "file:///tmp/bad\x07" "bell.txt";
    const char *c0_lf  = "file:///tmp/bad%0aline.txt";
    const char *c0_us  = "file:///tmp/bad%1funit.txt";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(c0_raw, strlen(c0_raw), path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject raw C0 control byte in file:// URI");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(c0_lf, strlen(c0_lf), path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject percent-encoded %0a C0 byte");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(c0_us, strlen(c0_us), path, sizeof(path), NULL),
                  KIRA_DND_ERR_INVALID_URI, "reject percent-encoded %1f C0 byte");

    /* Benign filenames containing '..' inside a segment remain valid. */
    const char *ok1 = "file:///home/kira/notes..2026.txt";
    const char *ok2 = "file:///home/kira/..hidden";
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(ok1, strlen(ok1), path, sizeof(path), NULL),
                  KIRA_DND_OK, "allow .. embedded in filename");
    EXPECT_STR_EQ(path, "/home/kira/notes..2026.txt", "embedded .. path preserved");
    EXPECT_EQ_INT(kira_dnd_file_uri_to_path(ok2, strlen(ok2), path, sizeof(path), NULL),
                  KIRA_DND_OK, "allow ..hidden filename");
    EXPECT_STR_EQ(path, "/home/kira/..hidden", "..hidden path preserved");

    /* URI list parser rejects %2e%2e%2f unconditionally even with SKIP_INVALID. */
    const char *list_trav =
        "file:///tmp/good.txt\r\n"
        "file:///tmp/%2e%2e%2fetc/passwd\r\n";
    EXPECT_EQ_INT(kira_dnd_parse_uri_list(list_trav, strlen(list_trav), &list,
                                          KIRA_DND_PARSE_SKIP_INVALID),
                  KIRA_DND_ERR_PATH_TRAVERSAL,
                  "SKIP_INVALID still rejects %2e%2e%2f traversal");

    /* Error string for KIRA_DND_ERR_PATH_TRAVERSAL. */
    EXPECT_TRUE(strcmp(kira_dnd_err_str(KIRA_DND_ERR_PATH_TRAVERSAL), "unknown error") != 0,
                "KIRA_DND_ERR_PATH_TRAVERSAL has dedicated error string");
}

int main(void) {
    test_percent_decode();
    test_percent_encode();
    test_single_file_uri();
    test_parse_uri_list();
    test_format_and_roundtrip();
    test_utilities_and_nulls();
    test_traversal_and_c0_hardening();

    printf("KiraOS DnD RFC 2483 URI-List Tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
