#include "kira_csrdv.h"

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

/* Minimal strict RFC 8259 JSON validator for test verification */
typedef struct {
    const char *s;
    size_t pos;
} json_parser_t;

static void json_skip_ws(json_parser_t *p) {
    while (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' ||
           p->s[p->pos] == '\n' || p->s[p->pos] == '\r') {
        p->pos++;
    }
}

static bool json_parse_value(json_parser_t *p);

static bool json_parse_string(json_parser_t *p) {
    if (p->s[p->pos] != '"') {
        return false;
    }
    p->pos++;
    while (p->s[p->pos] != '\0') {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            return true;
        }
        if (c < 0x20U) {
            return false;
        }
        if (c == '\\') {
            char esc = p->s[p->pos++];
            switch (esc) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    break;
                case 'u':
                    for (int k = 0; k < 4; ++k) {
                        if (!isxdigit((unsigned char)p->s[p->pos++])) {
                            return false;
                        }
                    }
                    break;
                default:
                    return false;
            }
        }
    }
    return false;
}

static bool json_parse_number(json_parser_t *p) {
    if (p->s[p->pos] == '-') {
        p->pos++;
    }
    if (!isdigit((unsigned char)p->s[p->pos])) {
        return false;
    }
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else {
        while (isdigit((unsigned char)p->s[p->pos])) {
            p->pos++;
        }
    }
    if (p->s[p->pos] == '.') {
        p->pos++;
        if (!isdigit((unsigned char)p->s[p->pos])) {
            return false;
        }
        while (isdigit((unsigned char)p->s[p->pos])) {
            p->pos++;
        }
    }
    return true;
}

static bool json_parse_object(json_parser_t *p) {
    if (p->s[p->pos] != '{') {
        return false;
    }
    p->pos++;
    json_skip_ws(p);
    if (p->s[p->pos] == '}') {
        p->pos++;
        return true;
    }
    for (;;) {
        json_skip_ws(p);
        if (!json_parse_string(p)) {
            return false;
        }
        json_skip_ws(p);
        if (p->s[p->pos] != ':') {
            return false;
        }
        p->pos++;
        json_skip_ws(p);
        if (!json_parse_value(p)) {
            return false;
        }
        json_skip_ws(p);
        if (p->s[p->pos] == '}') {
            p->pos++;
            return true;
        }
        if (p->s[p->pos] != ',') {
            return false;
        }
        p->pos++;
    }
}

static bool json_parse_value(json_parser_t *p) {
    json_skip_ws(p);
    char c = p->s[p->pos];
    if (c == '{') {
        return json_parse_object(p);
    }
    if (c == '"') {
        return json_parse_string(p);
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        return json_parse_number(p);
    }
    if (strncmp(p->s + p->pos, "true", 4U) == 0) {
        p->pos += 4U;
        return true;
    }
    if (strncmp(p->s + p->pos, "false", 5U) == 0) {
        p->pos += 5U;
        return true;
    }
    if (strncmp(p->s + p->pos, "null", 4U) == 0) {
        p->pos += 4U;
        return true;
    }
    return false;
}

static bool is_valid_json(const char *s) {
    json_parser_t p = { s, 0U };
    if (!json_parse_object(&p)) {
        return false;
    }
    json_skip_ws(&p);
    return p.s[p.pos] == '\0';
}

static void test_zero_cap_rejection(void) {
    char out[256];
    int rc = kira_csrdv_render_json(0U, "normal note", out, sizeof(out));
    CHECK(rc == -EACCES, "cap_mask == 0 returns -EACCES");
    CHECK(out[0] == '\0', "out is empty NUL-terminated on -EACCES");

    rc = kira_csrdv_render_json((1U << 30), "unknown cap", out, sizeof(out));
    CHECK(rc == -EACCES, "unknown cap bit only returns -EACCES");
}

static void test_secret_redaction(void) {
    char out[1024];
    size_t count = 0U;

    /* Bearer xyz */
    int rc = kira_csrdv_redact_text("Authorization: Bearer xyz done",
                                    out, sizeof(out), &count);
    CHECK(rc == 0, "Bearer xyz redaction succeeds");
    CHECK(count == 1U, "Bearer xyz count == 1");
    CHECK(strstr(out, "xyz") == NULL, "Bearer secret removed");
    CHECK(strstr(out, "Bearer [REDACTED]") != NULL, "Bearer replaced with [REDACTED]");

    /* sk-12345 */
    rc = kira_csrdv_redact_text("api=sk-12345 next", out, sizeof(out), &count);
    CHECK(rc == 0, "sk-12345 redaction succeeds");
    CHECK(count == 1U, "sk-12345 count == 1");
    CHECK(strstr(out, "12345") == NULL, "sk-12345 secret removed");
    CHECK(strstr(out, "sk-") == NULL, "sk- prefix removed");
    CHECK(strstr(out, "[REDACTED]") != NULL, "sk-12345 replaced with [REDACTED]");

    /* password=secret */
    rc = kira_csrdv_redact_text("db password=secret\nend", out, sizeof(out), &count);
    CHECK(rc == 0, "password=secret redaction succeeds");
    CHECK(count == 1U, "password=secret count == 1");
    CHECK(strstr(out, "secret") == NULL, "password value removed");
    CHECK(strstr(out, "password=[REDACTED]\nend") != NULL,
          "password= replaced and newline preserved");

    /* -----BEGIN PRIVATE KEY----- (single line and multi-line) */
    rc = kira_csrdv_redact_text("pem: -----BEGIN PRIVATE KEY-----",
                                out, sizeof(out), &count);
    CHECK(rc == 0, "PEM single-line redaction succeeds");
    CHECK(count == 1U, "PEM single-line count == 1");
    CHECK(strstr(out, "PRIVATE") == NULL && strstr(out, "BEGIN") == NULL,
          "PEM header removed");
    CHECK(strcmp(out, "pem: [REDACTED]") == 0, "PEM replaced cleanly");

    rc = kira_csrdv_redact_text(
        "hdr\n-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n"
        "-----END PRIVATE KEY-----\ntail",
        out, sizeof(out), &count);
    CHECK(rc == 0, "PEM multi-line redaction succeeds");
    CHECK(count == 1U, "PEM multi-line count == 1");
    CHECK(strstr(out, "MIIEow") == NULL && strstr(out, "END PRIVATE") == NULL,
          "PEM body and footer removed");
    CHECK(strcmp(out, "hdr\n[REDACTED]\ntail") == 0, "PEM block collapsed cleanly");

    /* ghp_, token=, KIRA_VAULT_, plus control-char stripping */
    rc = kira_csrdv_redact_text(
        "a\x01\x02\x1f\tb=ghp_998877 token=tok_xyz KIRA_VAULT_KEY01\nok",
        out, sizeof(out), &count);
    CHECK(rc == 0, "combined markers redaction succeeds");
    CHECK(count == 3U, "combined markers count == 3");
    CHECK(strstr(out, "998877") == NULL && strstr(out, "tok_xyz") == NULL &&
          strstr(out, "KEY01") == NULL, "all 3 secrets removed");
    CHECK(strchr(out, '\x01') == NULL && strchr(out, '\x02') == NULL &&
          strchr(out, '\x1f') == NULL, "control chars < 0x20 stripped");
    CHECK(strchr(out, '\t') != NULL && strchr(out, '\n') != NULL,
          "tab and newline preserved");
}

static void test_json_capability_scoping(void) {
    char out[2048];

    /* Only PROC_META */
    int rc = kira_csrdv_render_json(KIRA_RDV_CAP_PROC_META,
                                    "tok Bearer xyz and sk-12345",
                                    out, sizeof(out));
    CHECK(rc == 0, "PROC_META JSON render succeeds");
    CHECK(is_valid_json(out), "PROC_META output is valid JSON");
    CHECK(strstr(out, "\"proc_meta\"") != NULL, "PROC_META present");
    CHECK(strstr(out, "\"mem_summary\"") == NULL, "MEM_SUMMARY absent");
    CHECK(strstr(out, "\"crash_ring\"") == NULL, "CRASH_RING absent");
    CHECK(strstr(out, "\"redacted_secrets\":2") != NULL, "redacted_secrets == 2");
    CHECK(strstr(out, "xyz") == NULL && strstr(out, "12345") == NULL,
          "secrets absent from JSON");

    /* Only MEM_SUMMARY */
    rc = kira_csrdv_render_json(KIRA_RDV_CAP_MEM_SUMMARY,
                                "line1\n\"quoted\"\\slash\tpassword=secret",
                                out, sizeof(out));
    CHECK(rc == 0, "MEM_SUMMARY JSON render succeeds");
    CHECK(is_valid_json(out), "MEM_SUMMARY output is valid JSON");
    CHECK(strstr(out, "\"proc_meta\"") == NULL, "PROC_META absent");
    CHECK(strstr(out, "\"mem_summary\"") != NULL, "MEM_SUMMARY present");
    CHECK(strstr(out, "\"crash_ring\"") == NULL, "CRASH_RING absent");
    CHECK(strstr(out, "\"redacted_secrets\":1") != NULL, "redacted_secrets == 1");
    CHECK(strstr(out, "password=secret") == NULL &&
          strstr(out, "password=[REDACTED]") != NULL,
          "password secret redacted in JSON");

    /* All 3 capabilities */
    rc = kira_csrdv_render_json(
        KIRA_RDV_CAP_PROC_META | KIRA_RDV_CAP_MEM_SUMMARY | KIRA_RDV_CAP_CRASH_RING,
        "-----BEGIN PRIVATE KEY-----",
        out, sizeof(out));
    CHECK(rc == 0, "ALL caps JSON render succeeds");
    CHECK(is_valid_json(out), "ALL caps output is valid JSON");
    CHECK(strstr(out, "\"proc_meta\"") != NULL, "PROC_META present");
    CHECK(strstr(out, "\"mem_summary\"") != NULL, "MEM_SUMMARY present");
    CHECK(strstr(out, "\"crash_ring\"") != NULL, "CRASH_RING present");
    CHECK(strstr(out, "\"redacted_secrets\":1") != NULL, "redacted_secrets == 1");
    CHECK(strstr(out, "PRIVATE") == NULL, "PEM absent from JSON");
}

static void test_error_handling_and_selftest(void) {
    char small[12];
    size_t count = 0U;

    CHECK(kira_csrdv_redact_text(NULL, small, sizeof(small), &count) == -EINVAL,
          "NULL in returns -EINVAL");
    CHECK(kira_csrdv_redact_text("abc", NULL, sizeof(small), &count) == -EINVAL,
          "NULL out returns -EINVAL");
    CHECK(kira_csrdv_redact_text("abc", small, 0U, &count) == -EINVAL,
          "zero out_cap returns -EINVAL");
    CHECK(kira_csrdv_redact_text("Bearer longsecrettoken", small, sizeof(small),
                                 &count) == -ENOSPC,
          "small buffer returns -ENOSPC");
    CHECK(strlen(small) < sizeof(small), "small buffer safely NUL-terminated");

    CHECK(kira_csrdv_render_json(KIRA_RDV_CAP_CRASH_RING, "note", small,
                                 sizeof(small)) == -ENOSPC,
          "render_json small buffer returns -ENOSPC");
    CHECK(kira_csrdv_render_json(KIRA_RDV_CAP_CRASH_RING, "note", NULL, 64U) == -EINVAL,
          "render_json NULL out returns -EINVAL");

    CHECK(kira_csrdv_selftest() == 0, "kira_csrdv_selftest passes");
}

int main(void) {
    test_zero_cap_rejection();
    test_secret_redaction();
    test_json_capability_scoping();
    test_error_handling_and_selftest();

    printf("test_csrdv: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
