#include "kira_csrdv.h"

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_CSRDV_REDACTED_STR "[REDACTED]"
#define KIRA_CSRDV_REDACTED_LEN 10U

typedef struct {
    const char *prefix;
    size_t len;
    bool keep_prefix;
    bool case_insensitive;
    bool word_boundary;
    bool pem_block;
} kira_marker_t;

static const kira_marker_t g_markers[] = {
    { "-----BEGIN",  10U, false, false, false, true  },
    { "Bearer ",      7U, true,  true,  true,  false },
    { "password=",    9U, true,  true,  true,  false },
    { "token=",       6U, true,  true,  true,  false },
    { "KIRA_VAULT_", 11U, false, false, false, false },
    { "sk-",          3U, false, false, true,  false },
    { "ghp_",         4U, false, false, true,  false }
};

static bool is_secret_delim(unsigned char c) {
    return (c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
            c == '"' || c == '\'' || c < 0x20U);
}

static bool match_prefix(const char *s, const kira_marker_t *m) {
    for (size_t i = 0; i < m->len; ++i) {
        unsigned char a = (unsigned char)s[i];
        unsigned char b = (unsigned char)m->prefix[i];
        if (a == '\0') {
            return false;
        }
        if (m->case_insensitive) {
            if (tolower(a) != tolower(b)) {
                return false;
            }
        } else {
            if (a != b) {
                return false;
            }
        }
    }
    return true;
}

static bool buf_append_char(char *out, size_t out_cap, size_t *pos, char c) {
    if (*pos + 1U >= out_cap) {
        out[*pos] = '\0';
        return false;
    }
    out[(*pos)++] = c;
    return true;
}

static bool buf_append_mem(char *out, size_t out_cap, size_t *pos,
                           const char *src, size_t len) {
    if (len > out_cap - 1U - *pos) {
        out[*pos] = '\0';
        return false;
    }
    if (len > 0U) {
        memcpy(out + *pos, src, len);
        *pos += len;
    }
    return true;
}

static bool buf_append_str(char *out, size_t out_cap, size_t *pos,
                           const char *s) {
    return buf_append_mem(out, out_cap, pos, s, strlen(s));
}

int kira_csrdv_redact_text(const char *in, char *out, size_t out_cap,
                           size_t *out_redacted_count) {
    if (in == NULL || out == NULL || out_cap == 0U) {
        return -EINVAL;
    }

    size_t redacted_count = 0U;
    size_t out_pos = 0U;
    size_t i = 0U;

    out[0] = '\0';

    while (in[i] != '\0') {
        bool matched = false;

        for (size_t m = 0; m < sizeof(g_markers) / sizeof(g_markers[0]); ++m) {
            const kira_marker_t *mk = &g_markers[m];

            if (mk->word_boundary && i > 0U &&
                isalnum((unsigned char)in[i - 1U])) {
                continue;
            }

            if (!match_prefix(in + i, mk)) {
                continue;
            }

            if (mk->pem_block) {
                /* Consume PEM header/block: up to matching -----END...----- or
                 * end of line/quote if no END marker is present. */
                size_t end_idx = i + mk->len;
                const char *end_marker = strstr(in + end_idx, "-----END");
                if (end_marker != NULL) {
                    end_idx = (size_t)(end_marker - in) + 8U;
                    while (in[end_idx] != '\0' && in[end_idx] != '\n' &&
                           in[end_idx] != '\r' && in[end_idx] != '"' &&
                           in[end_idx] != '\'') {
                        end_idx++;
                    }
                } else {
                    while (in[end_idx] != '\0' && in[end_idx] != '\n' &&
                           in[end_idx] != '\r' && in[end_idx] != '"' &&
                           in[end_idx] != '\'') {
                        end_idx++;
                    }
                }

                if (!buf_append_mem(out, out_cap, &out_pos,
                                    KIRA_CSRDV_REDACTED_STR,
                                    KIRA_CSRDV_REDACTED_LEN)) {
                    if (out_redacted_count != NULL) {
                        *out_redacted_count = redacted_count;
                    }
                    return -ENOSPC;
                }
                redacted_count++;
                i = end_idx;
                matched = true;
                break;
            }

            /* Standard marker: find secret value (supporting optional enclosing quotes) */
            size_t prefix_len = mk->len;
            size_t val_start = i + mk->len;
            if (mk->keep_prefix && (in[val_start] == '"' || in[val_start] == '\'')) {
                prefix_len++;
                val_start++;
            }
            size_t val_end = val_start;
            while (!is_secret_delim((unsigned char)in[val_end])) {
                val_end++;
            }

            if (val_end == val_start) {
                /* No secret characters after marker; do not redact empty value */
                continue;
            }

            if (mk->keep_prefix) {
                if (!buf_append_mem(out, out_cap, &out_pos, in + i, prefix_len)) {
                    if (out_redacted_count != NULL) {
                        *out_redacted_count = redacted_count;
                    }
                    return -ENOSPC;
                }
            }

            if (!buf_append_mem(out, out_cap, &out_pos,
                                KIRA_CSRDV_REDACTED_STR,
                                KIRA_CSRDV_REDACTED_LEN)) {
                if (out_redacted_count != NULL) {
                    *out_redacted_count = redacted_count;
                }
                return -ENOSPC;
            }

            redacted_count++;
            i = val_end;
            matched = true;
            break;
        }

        if (matched) {
            continue;
        }

        unsigned char uc = (unsigned char)in[i++];
        if (uc < 0x20U && uc != '\n' && uc != '\t') {
            /* Strip control characters except newline and tab */
            continue;
        }

        if (!buf_append_char(out, out_cap, &out_pos, (char)uc)) {
            if (out_redacted_count != NULL) {
                *out_redacted_count = redacted_count;
            }
            return -ENOSPC;
        }
    }

    out[out_pos] = '\0';
    if (out_redacted_count != NULL) {
        *out_redacted_count = redacted_count;
    }
    return 0;
}

static bool buf_append_json_escaped(char *out, size_t out_cap, size_t *pos,
                                    const char *s) {
    static const char hex[] = "0123456789abcdef";

    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':
                if (!buf_append_mem(out, out_cap, pos, "\\\"", 2U)) {
                    return false;
                }
                break;
            case '\\':
                if (!buf_append_mem(out, out_cap, pos, "\\\\", 2U)) {
                    return false;
                }
                break;
            case '\b':
                if (!buf_append_mem(out, out_cap, pos, "\\b", 2U)) {
                    return false;
                }
                break;
            case '\f':
                if (!buf_append_mem(out, out_cap, pos, "\\f", 2U)) {
                    return false;
                }
                break;
            case '\n':
                if (!buf_append_mem(out, out_cap, pos, "\\n", 2U)) {
                    return false;
                }
                break;
            case '\r':
                if (!buf_append_mem(out, out_cap, pos, "\\r", 2U)) {
                    return false;
                }
                break;
            case '\t':
                if (!buf_append_mem(out, out_cap, pos, "\\t", 2U)) {
                    return false;
                }
                break;
            default:
                if (c < 0x20U) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0FU];
                    esc[5] = hex[c & 0x0FU];
                    if (!buf_append_mem(out, out_cap, pos, esc, 6U)) {
                        return false;
                    }
                } else {
                    if (!buf_append_char(out, out_cap, pos, (char)c)) {
                        return false;
                    }
                }
                break;
        }
    }
    return true;
}

int kira_csrdv_render_json(uint32_t cap_mask, const char *raw_note,
                           char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0U) {
        return -EINVAL;
    }
    out[0] = '\0';

    if (cap_mask == 0U || (cap_mask & KIRA_RDV_CAP_ALL) == 0U) {
        return -EACCES;
    }

    const char *note_in = (raw_note != NULL) ? raw_note : "";
    char stack_buf[4096];
    char *redacted = stack_buf;
    size_t redacted_cap = sizeof(stack_buf);

    /* Ensure temporary redaction buffer can hold expansion of short markers
     * (e.g., "sk-a" -> "[REDACTED]" is <= 3x expansion). */
    size_t note_len = strlen(note_in);
    size_t needed_tmp = (note_len * 3U) + 32U;
    if (needed_tmp > redacted_cap) {
        redacted = (char *)malloc(needed_tmp);
        if (redacted == NULL) {
            return -ENOMEM;
        }
        redacted_cap = needed_tmp;
    }

    size_t redacted_count = 0U;
    int rc = kira_csrdv_redact_text(note_in, redacted, redacted_cap,
                                    &redacted_count);
    if (rc != 0) {
        if (redacted != stack_buf) {
            free(redacted);
        }
        return rc;
    }

    size_t pos = 0U;
    bool ok = buf_append_char(out, out_cap, &pos, '{');

    if (ok && (cap_mask & KIRA_RDV_CAP_PROC_META) != 0U) {
        ok = buf_append_str(out, out_cap, &pos,
                            "\"proc_meta\":{\"os\":\"KiraOS\","
                            "\"version\":\"0.1.0-alpha\","
                            "\"scope\":\"redacted_meta\"},");
    }

    if (ok && (cap_mask & KIRA_RDV_CAP_MEM_SUMMARY) != 0U) {
        ok = buf_append_str(out, out_cap, &pos,
                            "\"mem_summary\":{\"scope\":\"summary_only\","
                            "\"raw_dump\":false},");
    }

    if (ok && (cap_mask & KIRA_RDV_CAP_CRASH_RING) != 0U) {
        ok = buf_append_str(out, out_cap, &pos,
                            "\"crash_ring\":{\"entries\":0,"
                            "\"ring_redacted\":true},");
    }

    if (ok) {
        ok = buf_append_str(out, out_cap, &pos, "\"note\":\"");
    }
    if (ok) {
        ok = buf_append_json_escaped(out, out_cap, &pos, redacted);
    }
    if (ok) {
        char tail[64];
        int n = snprintf(tail, sizeof(tail), "\",\"redacted_secrets\":%zu}",
                         redacted_count);
        if (n < 0 || (size_t)n >= sizeof(tail)) {
            ok = false;
        } else {
            ok = buf_append_mem(out, out_cap, &pos, tail, (size_t)n);
        }
    }

    if (redacted != stack_buf) {
        free(redacted);
    }

    if (!ok) {
        out[pos] = '\0';
        return -ENOSPC;
    }

    out[pos] = '\0';
    return 0;
}

int kira_csrdv_selftest(void) {
    char buf[1024];
    size_t count = 0U;

    /* 1. Zero capability mask must fail with -EACCES */
    if (kira_csrdv_render_json(0U, "ok", buf, sizeof(buf)) != -EACCES) {
        return -EFAULT;
    }

    /* 2. Redaction + control-char stripping */
    const char *sample =
        "auth=Bearer xyz\tkey=sk-12345\n"
        "gh=ghp_abc999 password=secret token=tok42 "
        "v=KIRA_VAULT_ROOT1\x01\x07\x1b "
        "-----BEGIN PRIVATE KEY-----";
    if (kira_csrdv_redact_text(sample, buf, sizeof(buf), &count) != 0) {
        return -EFAULT;
    }
    if (count != 7U) {
        return -EFAULT;
    }
    if (strstr(buf, "xyz") != NULL ||
        strstr(buf, "12345") != NULL ||
        strstr(buf, "abc999") != NULL ||
        strstr(buf, "secret") != NULL ||
        strstr(buf, "tok42") != NULL ||
        strstr(buf, "ROOT1") != NULL ||
        strstr(buf, "PRIVATE KEY") != NULL) {
        return -EFAULT;
    }
    if (strchr(buf, '\t') == NULL || strchr(buf, '\n') == NULL ||
        strchr(buf, '\x01') != NULL || strchr(buf, '\x07') != NULL ||
        strchr(buf, '\x1b') != NULL) {
        return -EFAULT;
    }

    /* 3. Capability-scoped JSON rendering */
    if (kira_csrdv_render_json(KIRA_RDV_CAP_PROC_META,
                               "Bearer xyz \"quoted\"",
                               buf, sizeof(buf)) != 0) {
        return -EFAULT;
    }
    if (strstr(buf, "\"proc_meta\"") == NULL ||
        strstr(buf, "\"mem_summary\"") != NULL ||
        strstr(buf, "\"crash_ring\"") != NULL ||
        strstr(buf, "\"redacted_secrets\":1") == NULL ||
        strstr(buf, "xyz") != NULL ||
        strstr(buf, "\\\"quoted\\\"") == NULL) {
        return -EFAULT;
    }

    /* 4. Buffer-too-small check */
    char tiny[8];
    if (kira_csrdv_redact_text("Bearer supersecret", tiny, sizeof(tiny),
                               &count) != -ENOSPC) {
        return -EFAULT;
    }
    if (tiny[sizeof(tiny) - 1U] != '\0' && strlen(tiny) >= sizeof(tiny)) {
        return -EFAULT;
    }

    return 0;
}
