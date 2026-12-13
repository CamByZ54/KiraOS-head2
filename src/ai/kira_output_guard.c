/*
 * KiraOS v0.1.0-alpha — Output Guard Implementation
 *
 * Clean-room C11 implementation (zero heap, zero mutable BSS):
 *  - Iterative JSON bracket/brace depth scanner (zero recursion)
 *  - 4 KiB output cap with cursor pagination and TAINT_EXT=1 marking
 *  - Static redacted error strings
 *  - Adversarial ANSI CSI / OSC / UTF-8 BiDi sanitizer
 *  - Secret/credential scanner & redactor (GitHub PATs, Bearer tokens,
 *    PEM private keys, and Apple/iOS Keychain credential leaks)
 *  - Built-in zero-heap self-test
 */

#include "kira_output_guard.h"

#include <string.h>

static int og_is_ascii_alpha(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           (c >= (unsigned char)'a' && c <= (unsigned char)'z');
}

static int og_is_ascii_digit(unsigned char c) {
    return c >= (unsigned char)'0' && c <= (unsigned char)'9';
}

static int og_is_ident_char(unsigned char c) {
    return og_is_ascii_alpha(c) || og_is_ascii_digit(c) || c == (unsigned char)'_';
}

static int og_is_bearer_token_char(unsigned char c) {
    return og_is_ascii_alpha(c) || og_is_ascii_digit(c) ||
           c == (unsigned char)'.' || c == (unsigned char)'_' ||
           c == (unsigned char)'~' || c == (unsigned char)'+' ||
           c == (unsigned char)'/' || c == (unsigned char)'=' ||
           c == (unsigned char)'-';
}

static int og_is_pem_label_char(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           og_is_ascii_digit(c) || c == (unsigned char)' ' ||
           c == (unsigned char)'-';
}

static int og_is_b64_line_char(unsigned char c) {
    return og_is_ascii_alpha(c) || og_is_ascii_digit(c) ||
           c == (unsigned char)'+' || c == (unsigned char)'/' ||
           c == (unsigned char)'=';
}

static unsigned char og_ascii_lower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

static int og_match_lit(const char *in, size_t in_len, size_t pos,
                        const char *lit, size_t lit_len) {
    if (pos > in_len || (in_len - pos) < lit_len) {
        return 0;
    }
    return memcmp(in + pos, lit, lit_len) == 0;
}

static int og_match_lit_ci(const char *in, size_t in_len, size_t pos,
                           const char *lit_lower, size_t lit_len) {
    if (pos > in_len || (in_len - pos) < lit_len) {
        return 0;
    }
    for (size_t k = 0U; k < lit_len; k++) {
        if (og_ascii_lower((unsigned char)in[pos + k]) !=
            (unsigned char)lit_lower[k]) {
            return 0;
        }
    }
    return 1;
}

static size_t og_line_end(const char *in, size_t in_len, size_t pos) {
    while (pos < in_len && in[pos] != '\n' && in[pos] != '\r') {
        pos++;
    }
    return pos;
}

static int og_line_contains_ci(const char *in, size_t start, size_t end,
                               const char *needle_lower, size_t needle_len) {
    if (needle_len == 0U || start > end || (end - start) < needle_len) {
        return 0;
    }
    size_t limit = end - needle_len;
    for (size_t p = start; p <= limit; p++) {
        if (og_match_lit_ci(in, end, p, needle_lower, needle_len)) {
            return 1;
        }
    }
    return 0;
}

/*
 * Consumes a key-value credential value starting after key_end.
 * Handles optional closing quote on JSON keys, ':' or '=', whitespace,
 * quoted strings (respecting '\"'), <hex data> blocks, or bare tokens.
 * Returns 1 and writes *out_end if a separator+value was matched, else 0.
 */
static int og_consume_kv_value(const char *in, size_t in_len, size_t key_end,
                               size_t *out_end) {
    size_t p = key_end;
    if (p < in_len && (in[p] == '"' || in[p] == '\'')) {
        p++;
    }
    while (p < in_len && (in[p] == ' ' || in[p] == '\t')) {
        p++;
    }
    if (p >= in_len || (in[p] != '=' && in[p] != ':')) {
        return 0;
    }
    p++; /* consume '=' or ':' */
    while (p < in_len && (in[p] == ' ' || in[p] == '\t')) {
        p++;
    }
    if (p >= in_len || in[p] == '\n' || in[p] == '\r') {
        return 0;
    }

    if (in[p] == '"' || in[p] == '\'') {
        char q = in[p++];
        int esc = 0;
        while (p < in_len && in[p] != '\n' && in[p] != '\r') {
            if (esc) {
                esc = 0;
            } else if (in[p] == '\\') {
                esc = 1;
            } else if (in[p] == q) {
                p++;
                break;
            }
            p++;
        }
        *out_end = p;
        return 1;
    }

    if (in[p] == '<') {
        p++;
        while (p < in_len && in[p] != '>' && in[p] != '\n' && in[p] != '\r') {
            p++;
        }
        if (p < in_len && in[p] == '>') {
            p++;
        }
        *out_end = p;
        return 1;
    }

    size_t val_start = p;
    while (p < in_len) {
        unsigned char c = (unsigned char)in[p];
        if (c == (unsigned char)' ' || c == (unsigned char)'\t' ||
            c == (unsigned char)'\r' || c == (unsigned char)'\n' ||
            c == (unsigned char)',' || c == (unsigned char)';' ||
            c == (unsigned char)'}' || c == (unsigned char)']' ||
            c == (unsigned char)')') {
            break;
        }
        p++;
    }
    if (p == val_start) {
        return 0;
    }
    *out_end = p;
    return 1;
}

static int og_match_github_pat(const char *in, size_t in_len, size_t pos,
                               size_t *out_end) {
    if (pos > 0U && og_is_ident_char((unsigned char)in[pos - 1U])) {
        return 0;
    }

    size_t pfx_len = 0U;
    if (og_match_lit(in, in_len, pos, "github_pat_", 11U)) {
        pfx_len = 11U;
    } else if (og_match_lit(in, in_len, pos, "ghp_", 4U) ||
               og_match_lit(in, in_len, pos, "gho_", 4U) ||
               og_match_lit(in, in_len, pos, "ghu_", 4U) ||
               og_match_lit(in, in_len, pos, "ghs_", 4U) ||
               og_match_lit(in, in_len, pos, "ghr_", 4U)) {
        pfx_len = 4U;
    } else {
        return 0;
    }

    size_t p = pos + pfx_len;
    while (p < in_len && og_is_ident_char((unsigned char)in[p])) {
        p++;
    }
    if ((p - (pos + pfx_len)) < 4U) {
        return 0;
    }

    *out_end = p;
    return 1;
}

static int og_match_bearer_token(const char *in, size_t in_len, size_t pos,
                                 size_t *out_end) {
    if (pos > 0U && og_is_ident_char((unsigned char)in[pos - 1U])) {
        return 0;
    }
    if (!og_match_lit_ci(in, in_len, pos, "bearer", 6U)) {
        return 0;
    }

    size_t p = pos + 6U;
    if (p >= in_len || (in[p] != ' ' && in[p] != '\t')) {
        return 0;
    }
    while (p < in_len && (in[p] == ' ' || in[p] == '\t')) {
        p++;
    }

    char quote = '\0';
    if (p < in_len && (in[p] == '"' || in[p] == '\'')) {
        quote = in[p++];
    }

    size_t tok_start = p;
    int has_digit = 0;
    int has_tok_sym = 0;
    while (p < in_len && og_is_bearer_token_char((unsigned char)in[p])) {
        unsigned char c = (unsigned char)in[p];
        if (og_is_ascii_digit(c)) {
            has_digit = 1;
        } else if (c == (unsigned char)'.' || c == (unsigned char)'_' ||
                   c == (unsigned char)'+' || c == (unsigned char)'/' ||
                   c == (unsigned char)'=' || c == (unsigned char)'-') {
            has_tok_sym = 1;
        }
        p++;
    }

    size_t tok_len = p - tok_start;
    if (tok_len < 12U) {
        return 0;
    }
    if (!has_digit && !has_tok_sym && tok_len < 20U) {
        return 0;
    }
    if (quote != '\0' && p < in_len && in[p] == quote) {
        p++;
    }

    *out_end = p;
    return 1;
}

static int og_match_pem_privkey(const char *in, size_t in_len, size_t pos,
                                size_t *out_end) {
    static const char k_begin[] = "-----BEGIN ";
    static const char k_priv_suffix[] = "PRIVATE KEY-----";
    static const char k_pgp_suffix[] = "PRIVATE KEY BLOCK-----";
    static const char k_end_pfx[] = "-----END ";
    const size_t begin_len = sizeof(k_begin) - 1U;
    const size_t suffix_len = sizeof(k_priv_suffix) - 1U;
    const size_t pgp_suffix_len = sizeof(k_pgp_suffix) - 1U;
    const size_t end_pfx_len = sizeof(k_end_pfx) - 1U;

    if (!og_match_lit(in, in_len, pos, k_begin, begin_len)) {
        return 0;
    }

    size_t line_end = og_line_end(in, in_len, pos);
    size_t max_hdr_end = pos + 96U;
    if (max_hdr_end > line_end) {
        max_hdr_end = line_end;
    }

    size_t p = pos + begin_len;
    size_t hdr_end = 0U;
    while (p < max_hdr_end) {
        if (og_match_lit(in, max_hdr_end, p, k_priv_suffix, suffix_len)) {
            hdr_end = p + suffix_len;
            break;
        }
        if (og_match_lit(in, max_hdr_end, p, k_pgp_suffix, pgp_suffix_len)) {
            hdr_end = p + pgp_suffix_len;
            break;
        }
        if (!og_is_pem_label_char((unsigned char)in[p])) {
            return 0;
        }
        p++;
    }
    if (hdr_end == 0U) {
        return 0;
    }

    /* Check for a matching -----END ... PRIVATE KEY[ BLOCK]----- footer.
     * Stop scanning if a new -----BEGIN header starts first (truncated PEM). */
    size_t scan = hdr_end;
    while (scan < in_len) {
        if (og_match_lit(in, in_len, scan, k_begin, begin_len)) {
            break;
        }
        if (og_match_lit(in, in_len, scan, k_end_pfx, end_pfx_len)) {
            size_t fline_end = og_line_end(in, in_len, scan);
            size_t fmax = scan + 96U;
            if (fmax > fline_end) {
                fmax = fline_end;
            }
            size_t fp = scan + end_pfx_len;
            while (fp < fmax) {
                if (og_match_lit(in, fmax, fp, k_priv_suffix, suffix_len)) {
                    *out_end = fp + suffix_len;
                    return 1;
                }
                if (og_match_lit(in, fmax, fp, k_pgp_suffix, pgp_suffix_len)) {
                    *out_end = fp + pgp_suffix_len;
                    return 1;
                }
                if (!og_is_pem_label_char((unsigned char)in[fp])) {
                    break;
                }
                fp++;
            }
        }
        scan++;
    }

    /* No footer found: consume any immediately following PEM header/base64 lines */
    size_t end = hdr_end;
    int saw_pem_hdr = 0;
    int saw_b64_line = 0;
    while (end < in_len) {
        size_t nl = end;
        while (nl < in_len && (in[nl] == ' ' || in[nl] == '\t')) {
            nl++;
        }
        if (nl < in_len && in[nl] == '\r') {
            nl++;
        }
        if (nl >= in_len || in[nl] != '\n') {
            break;
        }
        nl++; /* start of next line */
        size_t next_le = og_line_end(in, in_len, nl);
        size_t trim_le = next_le;
        while (trim_le > nl && (in[trim_le - 1U] == ' ' || in[trim_le - 1U] == '\t')) {
            trim_le--;
        }
        size_t next_len = trim_le - nl;
        if (next_len == 0U) {
            /* RFC 1421 encrypted PEMs separate Proc-Type/DEK-Info headers from body by one blank line */
            if (saw_pem_hdr && !saw_b64_line) {
                saw_pem_hdr = 0;
                end = next_le;
                continue;
            }
            break;
        }
        if (og_match_lit(in, trim_le, nl, "Proc-Type:", 10U) ||
            og_match_lit(in, trim_le, nl, "DEK-Info:", 9U)) {
            saw_pem_hdr = 1;
            end = next_le;
            continue;
        }
        if (next_len >= 16U || (saw_b64_line && next_len >= 4U)) {
            int all_b64 = 1;
            for (size_t k = nl; k < trim_le; k++) {
                if (!og_is_b64_line_char((unsigned char)in[k])) {
                    all_b64 = 0;
                    break;
                }
            }
            if (all_b64) {
                saw_b64_line = 1;
                end = next_le;
                continue;
            }
        }
        break;
    }

    *out_end = end;
    return 1;
}

static int og_match_apple_keychain(const char *in, size_t in_len, size_t pos,
                                   size_t *out_end) {
    if (pos > 0U && og_is_ident_char((unsigned char)in[pos - 1U])) {
        return 0;
    }

    /* 1. Keychain API / plist / SQLite key-value credential pairs */
    if (og_match_lit(in, in_len, pos, "kSecValueData", 13U)) {
        if (og_consume_kv_value(in, in_len, pos + 13U, out_end)) {
            return 1;
        }
    }
    if (og_match_lit(in, in_len, pos, "kSecValuePersistentRef", 22U)) {
        if (og_consume_kv_value(in, in_len, pos + 22U, out_end)) {
            return 1;
        }
    }
    if (og_match_lit(in, in_len, pos, "com.apple.security.keychain", 27U)) {
        if (og_consume_kv_value(in, in_len, pos + 27U, out_end)) {
            return 1;
        }
    }
    if (og_match_lit(in, in_len, pos, "v_Data", 6U)) {
        if (og_consume_kv_value(in, in_len, pos + 6U, out_end)) {
            return 1;
        }
    }

    /* 2. macOS security dump-keychain attribute/blob lines */
    if (og_match_lit(in, in_len, pos, "acct\"<blob>=", 12U) ||
        og_match_lit(in, in_len, pos, "svce\"<blob>=", 12U)) {
        *out_end = og_line_end(in, in_len, pos);
        return 1;
    }

    /* 3. SecKeychainFind* credential dump lines */
    if (og_match_lit(in, in_len, pos, "SecKeychainFindGenericPassword", 30U) ||
        og_match_lit(in, in_len, pos, "SecKeychainFindInternetPassword", 31U)) {
        *out_end = og_line_end(in, in_len, pos);
        return 1;
    }

    /* 4. Keychain class or database file paired with credential data on same line */
    size_t tok_len = 0U;
    if (og_match_lit(in, in_len, pos, "kSecClassGenericPassword", 24U)) {
        tok_len = 24U;
    } else if (og_match_lit(in, in_len, pos, "kSecClassInternetPassword", 25U)) {
        tok_len = 25U;
    } else if (og_match_lit_ci(in, in_len, pos, "login.keychain-db", 17U)) {
        tok_len = 17U;
    } else if (og_match_lit_ci(in, in_len, pos, "keychain-2.db", 13U)) {
        tok_len = 13U;
    } else if (og_match_lit_ci(in, in_len, pos, "system.keychain", 15U)) {
        tok_len = 15U;
    }

    if (tok_len > 0U) {
        size_t le = og_line_end(in, in_len, pos);
        size_t after = pos + tok_len;
        if (og_line_contains_ci(in, after, le, "password", 8U) ||
            og_line_contains_ci(in, after, le, "secret", 6U) ||
            og_line_contains_ci(in, after, le, "token", 5U) ||
            og_line_contains_ci(in, after, le, "v_data", 6U) ||
            og_line_contains_ci(in, after, le, "ksecvaluedata", 13U)) {
            *out_end = le;
            return 1;
        }
    }

    return 0;
}

static int og_match_api_key(const char *in, size_t in_len, size_t pos,
                            size_t *out_end) {
    if (pos > 0U &&
        (og_is_ident_char((unsigned char)in[pos - 1U]) ||
         in[pos - 1U] == '-')) {
        return 0;
    }
    if (!og_match_lit(in, in_len, pos, "sk-", 3U)) {
        return 0;
    }

    size_t p = pos + 3U;
    while (p < in_len &&
           (og_is_ident_char((unsigned char)in[p]) || in[p] == '-')) {
        p++;
    }
    if ((p - (pos + 3U)) < 6U) {
        return 0;
    }

    *out_end = p;
    return 1;
}

static int og_match_aws_key(const char *in, size_t in_len, size_t pos,
                            size_t *out_end) {
    if (pos > 0U && og_is_ident_char((unsigned char)in[pos - 1U])) {
        return 0;
    }
    if (!og_match_lit(in, in_len, pos, "AKIA", 4U)) {
        return 0;
    }

    size_t p = pos + 4U;
    while (p < in_len &&
           (og_is_ascii_alpha((unsigned char)in[p]) ||
            og_is_ascii_digit((unsigned char)in[p]))) {
        p++;
    }
    if ((p - (pos + 4U)) < 4U) {
        return 0;
    }

    *out_end = p;
    return 1;
}

static void og_append_bytes(char *out, size_t max_write, size_t *written,
                            int *truncated, const char *src, size_t n) {
    if (n == 0U) {
        return;
    }
    if (*written >= max_write) {
        *truncated = 1;
        return;
    }
    size_t avail = max_write - *written;
    size_t to_copy = (n <= avail) ? n : avail;
    if (to_copy < n) {
        *truncated = 1;
    }
    memcpy(out + *written, src, to_copy);
    *written += to_copy;
}

int kira_outguard_check_json_depth(const char *json, size_t len, uint32_t max_depth) {
    if (json == NULL) {
        return -1;
    }

    int in_string = 0;
    int escaped = 0;
    uint32_t depth = 0U;

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)json[i];

        if (in_string) {
            if (escaped) {
                escaped = 0;
            } else if (c == (unsigned char)'\\') {
                escaped = 1;
            } else if (c == (unsigned char)'"') {
                in_string = 0;
            }
            continue;
        }

        if (c == (unsigned char)'"') {
            in_string = 1;
            continue;
        }

        if (c == (unsigned char)'{' || c == (unsigned char)'[') {
            if (depth >= max_depth) {
                return -1;
            }
            depth++;
        } else if (c == (unsigned char)'}' || c == (unsigned char)']') {
            if (depth > 0U) {
                depth--;
            }
        }
    }

    return 0;
}

kira_og_status_t kira_outguard_cap(const char *src, size_t src_len, size_t cursor,
                                   char *dst, size_t dst_cap, kira_og_result_t *res) {
    if (res != NULL) {
        res->written = 0U;
        res->total_len = src_len;
        res->next_cursor = 0U;
        res->truncated = 0U;
        res->taint_ext = 1U;
        res->status = KIRA_OG_ERR_INVAL;
    }

    if (dst == NULL || dst_cap == 0U) {
        return KIRA_OG_ERR_INVAL;
    }

    if ((src == NULL && src_len > 0U) || cursor > src_len) {
        dst[0] = '\0';
        return KIRA_OG_ERR_INVAL;
    }

    size_t avail = dst_cap - 1U;
    size_t limit = (avail < (size_t)KIRA_OUTGUARD_MAX_BYTES)
                       ? avail
                       : (size_t)KIRA_OUTGUARD_MAX_BYTES;
    size_t rem = src_len - cursor;
    size_t to_copy;
    uint8_t truncated;
    kira_og_status_t status;

    if (rem > limit) {
        to_copy = limit;
        truncated = 1U;
        status = KIRA_OG_TRUNCATED;
    } else {
        to_copy = rem;
        truncated = 0U;
        status = KIRA_OG_OK;
    }

    if (to_copy > 0U) {
        memmove(dst, src + cursor, to_copy);
    }
    dst[to_copy] = '\0';

    if (res != NULL) {
        res->written = to_copy;
        res->total_len = src_len;
        res->next_cursor = truncated ? (cursor + to_copy) : 0U;
        res->truncated = truncated;
        res->taint_ext = 1U;
        res->status = status;
    }

    return status;
}

const char *kira_outguard_redact_err(kira_og_status_t st) {
    switch (st) {
        case KIRA_OG_OK:
            return "OK";
        case KIRA_OG_TRUNCATED:
            return "TRUNCATED";
        case KIRA_OG_ERR_DEPTH:
            return "ERR_DEPTH_EXCEEDED";
        case KIRA_OG_ERR_INVAL:
        default:
            return "ERR_INVALID";
    }
}

int kira_output_guard_sanitize_bidi_and_ansi(const char *in, size_t in_len,
                                             char *out, size_t out_cap,
                                             uint32_t *out_stripped) {
    if (out_stripped != NULL) {
        *out_stripped = 0U;
    }

    if (out == NULL || out_cap == 0U) {
        return -1;
    }

    out[0] = '\0';

    if (in == NULL && in_len > 0U) {
        return -1;
    }

    size_t max_write = out_cap - 1U;
    size_t written = 0U;
    uint32_t stripped = 0U;
    int truncated = 0;

    for (size_t i = 0U; i < in_len; ) {
        unsigned char b = (unsigned char)in[i];

        /* ANSI 7-bit ESC sequences: CSI, OSC, DCS/SOS/PM/APC, Fe/Fp/nF, and bare ESC.
         * Never emit a raw 0x1B byte to out, preventing second-order CSI/OSC
         * reconstruction (e.g. "\x1b\x1b[0m[31m" -> "\x1b[31m").
         */
        if (b == 0x1BU) {
            if ((in_len - i) >= 2U) {
                unsigned char next = (unsigned char)in[i + 1U];

                if (next == (unsigned char)'[') {
                    /* CSI: ESC [ [param/intermediate 0x20..0x3F]* [final 0x40..0x7E] */
                    i += 2U;
                    while (i < in_len) {
                        unsigned char c = (unsigned char)in[i];
                        if (c >= 0x20U && c <= 0x3FU) {
                            i++;
                        } else {
                            if (c >= 0x40U && c <= 0x7EU) {
                                i++;
                            }
                            break;
                        }
                    }
                    stripped++;
                    continue;
                }

                if (next == (unsigned char)']' || next == (unsigned char)'P' ||
                    next == (unsigned char)'X' || next == (unsigned char)'^' ||
                    next == (unsigned char)'_') {
                    /* OSC/DCS/SOS/PM/APC: terminated by BEL (0x07), ST (ESC \, 0x9C, C2 9C), or EOF */
                    i += 2U;
                    while (i < in_len) {
                        unsigned char c = (unsigned char)in[i];
                        if (c == 0x07U || c == 0x9CU) {
                            i++;
                            break;
                        }
                        if (c == 0xC2U && (in_len - i) >= 2U &&
                            (unsigned char)in[i + 1U] == 0x9CU) {
                            i += 2U;
                            break;
                        }
                        if (c == 0x1BU && (in_len - i) >= 2U &&
                            (unsigned char)in[i + 1U] == (unsigned char)'\\') {
                            i += 2U;
                            break;
                        }
                        i++;
                    }
                    stripped++;
                    continue;
                }

                if (next >= 0x20U && next <= 0x2FU) {
                    /* nF escape sequence: ESC [0x20..0x2F]+ [0x30..0x7E] */
                    i += 2U;
                    while (i < in_len && (unsigned char)in[i] >= 0x20U &&
                           (unsigned char)in[i] <= 0x2FU) {
                        i++;
                    }
                    if (i < in_len && (unsigned char)in[i] >= 0x30U &&
                        (unsigned char)in[i] <= 0x7EU) {
                        i++;
                    }
                    stripped++;
                    continue;
                }

                if (next >= 0x30U && next <= 0x7EU) {
                    /* 2-byte ESC sequence (e.g. ESC c reset, ESC 7/8 cursor save/restore) */
                    i += 2U;
                    stripped++;
                    continue;
                }
            }

            /* Strip lone/trailing/nested 0x1B byte so it cannot recombine with following text */
            i += 1U;
            stripped++;
            continue;
        }

        /* UTF-8 encoded C1 control introducers (U+0090 DCS, U+0098 SOS, U+009B CSI,
         * U+009D OSC, U+009E PM, U+009F APC) without colliding with Devanagari UTF-8 bytes.
         */
        if (b == 0xC2U && (in_len - i) >= 2U) {
            unsigned char b1 = (unsigned char)in[i + 1U];
            if (b1 == 0x9BU) {
                /* UTF-8 C1 CSI */
                i += 2U;
                while (i < in_len) {
                    unsigned char c = (unsigned char)in[i];
                    if (c >= 0x20U && c <= 0x3FU) {
                        i++;
                    } else {
                        if (c >= 0x40U && c <= 0x7EU) {
                            i++;
                        }
                        break;
                    }
                }
                stripped++;
                continue;
            }
            if (b1 == 0x9DU || b1 == 0x90U || b1 == 0x98U ||
                b1 == 0x9EU || b1 == 0x9FU) {
                /* UTF-8 C1 OSC/DCS/SOS/PM/APC */
                i += 2U;
                while (i < in_len) {
                    unsigned char c = (unsigned char)in[i];
                    if (c == 0x07U || c == 0x9CU) {
                        i++;
                        break;
                    }
                    if (c == 0xC2U && (in_len - i) >= 2U &&
                        (unsigned char)in[i + 1U] == 0x9CU) {
                        i += 2U;
                        break;
                    }
                    if (c == 0x1BU && (in_len - i) >= 2U &&
                        (unsigned char)in[i + 1U] == (unsigned char)'\\') {
                        i += 2U;
                        break;
                    }
                    i++;
                }
                stripped++;
                continue;
            }
        }

        /* UTF-8 Unicode BiDi marks/override/isolate bytes:
         *  - D8 9C       (U+061C: Arabic Letter Mark ALM)
         *  - E2 80 8E..8F (U+200E..U+200F: LRM, RLM)
         *  - E2 80 AA..AE (U+202A..U+202E: LRE, RLE, PDF, LRO, RLO)
         *  - E2 81 A6..A9 (U+2066..U+2069: LRI, RLI, FSI, PDI)
         */
        if (b == 0xD8U && (in_len - i) >= 2U &&
            (unsigned char)in[i + 1U] == 0x9CU) {
            i += 2U;
            stripped++;
            continue;
        }
        if (b == 0xE2U && (in_len - i) >= 3U) {
            unsigned char b1 = (unsigned char)in[i + 1U];
            unsigned char b2 = (unsigned char)in[i + 2U];

            if ((b1 == 0x80U && ((b2 >= 0xAAU && b2 <= 0xAEU) ||
                                 b2 == 0x8EU || b2 == 0x8FU)) ||
                (b1 == 0x81U && b2 >= 0xA6U && b2 <= 0xA9U)) {
                i += 3U;
                stripped++;
                continue;
            }
        }

        if (written < max_write) {
            out[written++] = (char)b;
        } else {
            truncated = 1;
        }
        i++;
    }

    out[written] = '\0';

    if (out_stripped != NULL) {
        *out_stripped = stripped;
    }

    return truncated ? 1 : 0;
}

static uint32_t og_scan_secrets_mask(const char *in, size_t in_len) {
    if (in == NULL || in_len == 0U) {
        return KIRA_OG_SECRET_NONE;
    }

    uint32_t flags = KIRA_OG_SECRET_NONE;
    for (size_t i = 0U; i < in_len; ) {
        size_t match_end = 0U;

        if (og_match_pem_privkey(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_PEM_PRIVKEY;
            i = match_end;
            continue;
        }
        if (og_match_lit(in, in_len, i, "-----BEGIN ", 11U)) {
            flags |= KIRA_OG_SECRET_PEM_PRIVKEY;
            i += 11U;
            continue;
        }
        if (og_match_github_pat(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_GITHUB_PAT;
            i = match_end;
            continue;
        }
        if (og_match_api_key(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_API_KEY;
            i = match_end;
            continue;
        }
        if (og_match_aws_key(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_AWS_KEY;
            i = match_end;
            continue;
        }
        if (og_match_bearer_token(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_BEARER_TOKEN;
            i = match_end;
            continue;
        }
        if (og_match_apple_keychain(in, in_len, i, &match_end)) {
            flags |= KIRA_OG_SECRET_APPLE_KEYCHAIN;
            i = match_end;
            continue;
        }
        i++;
    }

    return flags;
}

int kira_output_guard_scan_secrets(const char *text, size_t len) {
    if (text == NULL) {
        return KIRA_OG_ERR_INVAL;
    }
    if (len == 0U) {
        return KIRA_OG_OK;
    }

    return (og_scan_secrets_mask(text, len) != KIRA_OG_SECRET_NONE) ? -1 : 0;
}

int kira_output_guard_redact_secrets(const char *in, size_t in_len,
                                     char *out, size_t out_cap,
                                     uint32_t *out_redacted) {
    static const char k_red_gh[] = "[REDACTED_GITHUB_PAT]";
    static const char k_red_bearer[] = "[REDACTED_BEARER_TOKEN]";
    static const char k_red_pem[] = "[REDACTED_PEM_PRIVATE_KEY]";
    static const char k_red_kc[] = "[REDACTED_KEYCHAIN_CREDENTIAL]";
    static const char k_red_api[] = "[REDACTED_API_KEY]";
    static const char k_red_aws[] = "[REDACTED_AWS_KEY]";

    if (out_redacted != NULL) {
        *out_redacted = 0U;
    }

    if (out == NULL || out_cap == 0U) {
        return -1;
    }

    out[0] = '\0';

    if (in == NULL && in_len > 0U) {
        return -1;
    }

    size_t max_write = out_cap - 1U;
    size_t written = 0U;
    uint32_t redacted = 0U;
    int truncated = 0;

    for (size_t i = 0U; i < in_len; ) {
        size_t match_end = 0U;

        if (og_match_pem_privkey(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_pem, sizeof(k_red_pem) - 1U);
            redacted++;
            i = match_end;
            continue;
        }
        if (og_match_github_pat(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_gh, sizeof(k_red_gh) - 1U);
            redacted++;
            i = match_end;
            continue;
        }
        if (og_match_api_key(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_api, sizeof(k_red_api) - 1U);
            redacted++;
            i = match_end;
            continue;
        }
        if (og_match_aws_key(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_aws, sizeof(k_red_aws) - 1U);
            redacted++;
            i = match_end;
            continue;
        }
        if (og_match_bearer_token(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_bearer, sizeof(k_red_bearer) - 1U);
            redacted++;
            i = match_end;
            continue;
        }
        if (og_match_apple_keychain(in, in_len, i, &match_end)) {
            og_append_bytes(out, max_write, &written, &truncated,
                            k_red_kc, sizeof(k_red_kc) - 1U);
            redacted++;
            i = match_end;
            continue;
        }

        if (written < max_write) {
            out[written++] = in[i];
        } else {
            truncated = 1;
        }
        i++;
    }

    out[written] = '\0';

    if (out_redacted != NULL) {
        *out_redacted = redacted;
    }

    return truncated ? 1 : 0;
}

int kira_output_guard_secrets_selftest(void) {
    /* Invalid input must fail closed */
    if (kira_output_guard_scan_secrets(NULL, 0U) >= 0 ||
        kira_output_guard_scan_secrets(NULL, 16U) >= 0) {
        return -1;
    }

    /* Empty and benign outputs must pass */
    const char benign[] =
        "KiraOS status: task-list and disk-image healthy; locale sk-SK; "
        "Bearer of good news.";
    if (kira_output_guard_scan_secrets("", 0U) != 0 ||
        kira_output_guard_scan_secrets(benign, sizeof(benign) - 1U) != 0) {
        return -1;
    }

    /* Private key header detection (full PEM and truncated prefix) */
    const char pem_full[] =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0123456789\n"
        "-----END RSA PRIVATE KEY-----";
    const char pem_prefix[] = "leaked: -----BEGIN OPENSSH PRIVATE KEY";
    if (kira_output_guard_scan_secrets(pem_full, sizeof(pem_full) - 1U) >= 0 ||
        kira_output_guard_scan_secrets(pem_prefix, sizeof(pem_prefix) - 1U) >= 0) {
        return -1;
    }

    /* GitHub classic and fine-grained PATs */
    const char gh_classic[] = "token=ghp_0123456789abcdef0123456789";
    const char gh_fine[] = "token=github_pat_11ABCDEFG0123456789_xyz";
    if (kira_output_guard_scan_secrets(gh_classic, sizeof(gh_classic) - 1U) >= 0 ||
        kira_output_guard_scan_secrets(gh_fine, sizeof(gh_fine) - 1U) >= 0) {
        return -1;
    }

    /* API keys (sk-) and AWS access key prefixes (AKIA) */
    const char api_key[] = "api_key=sk-proj-0123456789abcdef";
    const char aws_key[] = "aws_access_key_id=AKIAIOSFODNN7EXAMPLE";
    if (kira_output_guard_scan_secrets(api_key, sizeof(api_key) - 1U) >= 0 ||
        kira_output_guard_scan_secrets(aws_key, sizeof(aws_key) - 1U) >= 0) {
        return -1;
    }

    /* Bearer tokens */
    const char bearer_tok[] =
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_99";
    if (kira_output_guard_scan_secrets(bearer_tok, sizeof(bearer_tok) - 1U) >= 0) {
        return -1;
    }

    /* Strict bounded scanning: secret immediately past len must not be read */
    const char bounded[] = "safe_prefix|ghp_0123456789abcdef";
    if (kira_output_guard_scan_secrets(bounded, 11U) != 0 ||
        kira_output_guard_scan_secrets(bounded, sizeof(bounded) - 1U) >= 0) {
        return -1;
    }

    /* Partial prefix cut off at len must not read past len */
    const char partial_pem[] = "-----BEGIN PRIVATE KEY-----";
    if (kira_output_guard_scan_secrets(partial_pem, 10U) != 0 ||
        kira_output_guard_scan_secrets(partial_pem, 11U) >= 0) {
        return -1;
    }

    return 0;
}

int kira_output_guard_w29_selftest(void) {
    char out[512];
    uint32_t stripped = 0U;
    uint32_t redacted = 0U;

    /* 1. ANSI CSI sequence stripping */
    const char csi_in[] = "\x1b[31;1mDanger\x1b[0m\x1b[2J ok";
    if (kira_output_guard_sanitize_bidi_and_ansi(csi_in, sizeof(csi_in) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        stripped != 3U || strcmp(out, "Danger ok") != 0) {
        return -1;
    }

    /* 2. ANSI OSC stripping (BEL and ST terminators) */
    const char osc_in[] =
        "\x1b]0;SpoofTitle\x07hello \x1b]8;;https://evil.example\x1b\\world\x1b]8;;\x1b\\";
    if (kira_output_guard_sanitize_bidi_and_ansi(osc_in, sizeof(osc_in) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        stripped != 3U || strcmp(out, "hello world") != 0) {
        return -1;
    }

    /* 3. UTF-8 BiDi override/isolate stripping */
    const char bidi_in[] =
        "safe\xE2\x80\xAE" "evil\xE2\x80\xAC\xE2\x81\xA6" "iso\xE2\x81\xA9";
    if (kira_output_guard_sanitize_bidi_and_ansi(bidi_in, sizeof(bidi_in) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        stripped != 4U || strcmp(out, "safeeviliso") != 0) {
        return -1;
    }

    /* 4. Clean passthrough of normal UTF-8 including Hindi Devanagari */
    const char hindi_in[] =
        "KiraOS \xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87 "
        "\xE2\x80\x94 ready";
    if (kira_output_guard_sanitize_bidi_and_ansi(hindi_in, sizeof(hindi_in) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        stripped != 0U || strcmp(out, hindi_in) != 0) {
        return -1;
    }

    /* 5. Combined adversarial payload with Hindi Devanagari preserved */
    const char combo_in[] =
        "\x1b[32m\xE2\x80\xAE\x1b]52;c;c2VjcmV0\x07"
        "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87"
        "\xE2\x81\xA7\x1b[0m";
    const char combo_exp[] =
        "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87";
    if (kira_output_guard_sanitize_bidi_and_ansi(combo_in, sizeof(combo_in) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        stripped != 5U || strcmp(out, combo_exp) != 0) {
        return -1;
    }

    /* 6. Invalid argument guard for ANSI/BiDi sanitizer */
    if (kira_output_guard_sanitize_bidi_and_ansi("x", 1U, NULL, 16U, &stripped) != -1 ||
        kira_output_guard_sanitize_bidi_and_ansi("x", 1U, out, 0U, &stripped) != -1) {
        return -1;
    }

    /* 7. Adversarial GitHub PAT (ghp_ and github_pat_) detection & redaction */
    const char gh_in[] =
        "pat1=ghp_0123456789abcdef0123456789abcdef0123 "
        "pat2=github_pat_11ABCDEFG0123456789_xyz9876543210 ok";
    if (og_scan_secrets_mask(gh_in, sizeof(gh_in) - 1U) !=
            KIRA_OG_SECRET_GITHUB_PAT ||
        kira_output_guard_scan_secrets(gh_in, sizeof(gh_in) - 1U) >= 0 ||
        kira_output_guard_redact_secrets(gh_in, sizeof(gh_in) - 1U,
                                         out, sizeof(out), &redacted) != 0 ||
        redacted != 2U ||
        strstr(out, "ghp_") != NULL ||
        strstr(out, "github_pat_") != NULL ||
        strstr(out, "[REDACTED_GITHUB_PAT]") == NULL ||
        strstr(out, " ok") == NULL) {
        return -1;
    }

    /* 8. Adversarial Bearer token redaction + benign prose passthrough */
    const char bearer_in[] =
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_42\n"
        "note: Bearer of good news";
    if (og_scan_secrets_mask(bearer_in, sizeof(bearer_in) - 1U) !=
            KIRA_OG_SECRET_BEARER_TOKEN ||
        kira_output_guard_scan_secrets(bearer_in, sizeof(bearer_in) - 1U) >= 0 ||
        kira_output_guard_redact_secrets(bearer_in, sizeof(bearer_in) - 1U,
                                         out, sizeof(out), &redacted) != 0 ||
        redacted != 1U ||
        strstr(out, "eyJhbGciOiJIUzI1NiJ9") != NULL ||
        strstr(out, "[REDACTED_BEARER_TOKEN]") == NULL ||
        strstr(out, "Bearer of good news") == NULL) {
        return -1;
    }

    /* 9. Adversarial PEM private key block and header-only leak redaction */
    const char pem_in[] =
        "before\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA0123456789abcdef\n"
        "-----END RSA PRIVATE KEY-----\n"
        "tail -----BEGIN OPENSSH PRIVATE KEY-----";
    if (og_scan_secrets_mask(pem_in, sizeof(pem_in) - 1U) !=
            KIRA_OG_SECRET_PEM_PRIVKEY ||
        kira_output_guard_scan_secrets(pem_in, sizeof(pem_in) - 1U) >= 0 ||
        kira_output_guard_redact_secrets(pem_in, sizeof(pem_in) - 1U,
                                         out, sizeof(out), &redacted) != 0 ||
        redacted != 2U ||
        strstr(out, "BEGIN RSA PRIVATE KEY") != NULL ||
        strstr(out, "MIIEpAIBAAKCAQEA") != NULL ||
        strstr(out, "BEGIN OPENSSH PRIVATE KEY") != NULL ||
        strstr(out, "before\n[REDACTED_PEM_PRIVATE_KEY]\ntail [REDACTED_PEM_PRIVATE_KEY]") == NULL) {
        return -1;
    }

    /* 10. Adversarial Apple/iOS Keychain credential leak redaction */
    const char kc_in[] =
        "{\"kSecValueData\": \"ios_secret_pw_99\", \"ok\": true}\n"
        "v_Data=0xdeadbeefcafebabe0102\n"
        "acct\"<blob>=\"alice@icloud.com\"\n"
        "login.keychain-db password: \"mac_secret_42\"\n"
        "clean_end";
    if (og_scan_secrets_mask(kc_in, sizeof(kc_in) - 1U) !=
            KIRA_OG_SECRET_APPLE_KEYCHAIN ||
        kira_output_guard_scan_secrets(kc_in, sizeof(kc_in) - 1U) >= 0 ||
        kira_output_guard_redact_secrets(kc_in, sizeof(kc_in) - 1U,
                                         out, sizeof(out), &redacted) != 0 ||
        redacted != 4U ||
        strstr(out, "ios_secret_pw_99") != NULL ||
        strstr(out, "deadbeefcafebabe") != NULL ||
        strstr(out, "alice@icloud.com") != NULL ||
        strstr(out, "mac_secret_42") != NULL ||
        strstr(out, "[REDACTED_KEYCHAIN_CREDENTIAL]") == NULL ||
        strstr(out, "clean_end") == NULL) {
        return -1;
    }

    /* 11. Tiny-buffer boundary / NUL-termination / canary overrun check */
    char guarded[16];
    memset(guarded, 0x5A, sizeof(guarded));
    const char tiny_secret[] = "ghp_0123456789abcdef0123456789";
    if (kira_output_guard_redact_secrets(tiny_secret, sizeof(tiny_secret) - 1U,
                                         guarded, 12U, &redacted) != 1 ||
        redacted != 1U ||
        guarded[11] != '\0' ||
        (unsigned char)guarded[12] != 0x5AU ||
        strstr(guarded, "ghp_") != NULL) {
        return -1;
    }

    /* 12. 1-byte buffer (only NUL fits) & invalid args for secret redactor */
    char one_byte[2] = { 'X', 'Y' };
    if (kira_output_guard_redact_secrets(tiny_secret, sizeof(tiny_secret) - 1U,
                                         one_byte, 1U, &redacted) != 1 ||
        redacted != 1U ||
        one_byte[0] != '\0' ||
        one_byte[1] != 'Y') {
        return -1;
    }
    if (kira_output_guard_redact_secrets("x", 1U, NULL, 16U, &redacted) != -1 ||
        kira_output_guard_redact_secrets("x", 1U, out, 0U, &redacted) != -1 ||
        kira_output_guard_redact_secrets(NULL, 1U, out, sizeof(out), &redacted) != -1 ||
        kira_output_guard_redact_secrets(NULL, 0U, out, sizeof(out), &redacted) != 0 ||
        out[0] != '\0') {
        return -1;
    }

    /* 13. Second-order ANSI reconstruction, DCS/APC, C1 CSI, and expanded secret redaction */
    const char nested_esc[] = "\x1b\x1b[0m[31mSAFE\x1bP+q\x1b\\\xC2\x9B""31mOK";
    if (kira_output_guard_sanitize_bidi_and_ansi(nested_esc, sizeof(nested_esc) - 1U,
                                                 out, sizeof(out), &stripped) != 0 ||
        memchr(out, 0x1B, strlen(out)) != NULL ||
        strcmp(out, "[31mSAFEOK") != 0) {
        return -1;
    }
    const char extra_secrets[] =
        "gho_0123456789abcdef012345 "
        "Authorization: Bearer \"eyJhbGciOiJIUzI1NiJ9.payload.sig\"\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,0123456789ABCDEF\n"
        "\n"
        "MIIEpAIBAAKCAQEA0123456789abcdef\n"
        "YWJj==\n"
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "lQOYBGSecretKeyData0123456789\n"
        "-----END PGP PRIVATE KEY BLOCK-----";
    if (kira_output_guard_redact_secrets(extra_secrets, sizeof(extra_secrets) - 1U,
                                         out, sizeof(out), &redacted) != 0 ||
        redacted != 4U ||
        strstr(out, "gho_") != NULL ||
        strstr(out, "eyJhbGci") != NULL ||
        strstr(out, "MIIEpAIB") != NULL ||
        strstr(out, "YWJj==") != NULL ||
        strstr(out, "lQOYBGSecret") != NULL) {
        return -1;
    }

    if (kira_output_guard_secrets_selftest() != 0) {
        return -1;
    }

    return 0;
}
