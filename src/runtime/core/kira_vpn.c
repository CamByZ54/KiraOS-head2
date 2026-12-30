#define _POSIX_C_SOURCE 200809L

#include "kira_vpn.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_VPN_MAX_CONF_FILE_BYTES 262144U

/* -------------------------------------------------------------------------
 * Internal C11 String & Parsing Helpers (Zero POSIX Dependencies)
 * ------------------------------------------------------------------------- */

/*
 * Contract: ascii_tolower
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static int ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static bool ascii_streq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract: copy_str_safe
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void copy_str_safe(char *dst, size_t dst_size, const char *src, size_t src_len) {
    if (!dst || dst_size == 0U) {
        return;
    }
    size_t n = src_len < (dst_size - 1U) ? src_len : (dst_size - 1U);
    if (n > 0U && src) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static bool is_shell_metachar(unsigned char c) {
    switch (c) {
    case ';': case '|': case '&': case '$': case '`':
    case '(': case ')': case '<': case '>': case '\\':
    case '\'': case '"': case '!': case '*': case '?':
    case '{': case '}': case '~': case '#':
        return true;
    default:
        return false;
    }
}

/* Rejects \n, \r, all ASCII control chars (except optional horizontal tab),
 * DEL (0x7F), and shell metacharacters to prevent config/shell injection. */
/*
 * Contract: has_unsafe_chars
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool has_unsafe_chars(const char *s, size_t len, bool allow_tab) {
    if (!s) {
        return true;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\n' || c == '\r' || c == 0x7FU) {
            return true;
        }
        if (c < 0x20U) {
            if (!(allow_tab && c == '\t')) {
                return true;
            }
        }
        if (is_shell_metachar(c)) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: is_safe_cstr
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_safe_cstr(const char *s, size_t max_cap) {
    if (!s || max_cap == 0U) {
        return false;
    }
    size_t len = 0U;
    while (len < max_cap && s[len] != '\0') {
        len++;
    }
    if (len >= max_cap || len == 0U) {
        return false;
    }
    return !has_unsafe_chars(s, len, false);
}

/*
 * Contract: secure_wipe
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void secure_wipe(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

/* Trims only horizontal ASCII whitespace (' ' and '\t'); never silently strips
 * '\n', '\r', '\v', or '\f' so injected line breaks are always caught. */
static const char *trim_span(const char *s, size_t len, size_t *out_len) {
    size_t start = 0U;
    size_t end = len;
    while (start < end && (s[start] == ' ' || s[start] == '\t')) {
        start++;
    }
    while (end > start && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) {
        end--;
    }
    *out_len = end - start;
    return s + start;
}

/*
 * Contract: parse_u16_strict
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static bool parse_u16_strict(const char *s, size_t len, uint16_t min_val, uint16_t max_val,
                             uint16_t *out) {
    if (!s || len == 0U || len > 5U || !out) {
        return false;
    }
    if (len > 1U && s[0] == '0') {
        return false;
    }
    uint32_t val = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        val = val * 10U + (uint32_t)(s[i] - '0');
        if (val > 65535U) {
            return false;
        }
    }
    if (val < (uint32_t)min_val || val > (uint32_t)max_val) {
        return false;
    }
    *out = (uint16_t)val;
    return true;
}

/* -------------------------------------------------------------------------
 * Base64 32-Byte WireGuard Key Validation & Codec
 * ------------------------------------------------------------------------- */

/*
 * Contract: b64_val
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return (int)(c - 'a') + 26;
    }
    if (c >= '0' && c <= '9') {
        return (int)(c - '0') + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

/*
 * Contract: kira_vpn_key_decode
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
kira_vpn_err_t kira_vpn_key_decode(const char *b64_key,
                                   uint8_t out_key[KIRA_VPN_KEY_BYTES]) {
    if (!b64_key || !out_key) {
        return KIRA_VPN_ERR_INVAL;
    }

    size_t len = strlen(b64_key);
    if (len != KIRA_VPN_KEY_B64_LEN || b64_key[KIRA_VPN_KEY_B64_LEN - 1U] != '=') {
        return KIRA_VPN_ERR_KEY_INVALID;
    }

    uint8_t tmp[KIRA_VPN_KEY_BYTES];
    size_t out_pos = 0U;

    /* Decode first 10 full 4-char blocks -> 30 bytes */
    for (size_t i = 0U; i < 40U; i += 4U) {
        int v0 = b64_val((unsigned char)b64_key[i]);
        int v1 = b64_val((unsigned char)b64_key[i + 1U]);
        int v2 = b64_val((unsigned char)b64_key[i + 2U]);
        int v3 = b64_val((unsigned char)b64_key[i + 3U]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return KIRA_VPN_ERR_KEY_INVALID;
        }
        uint32_t triple = ((uint32_t)v0 << 18) |
                          ((uint32_t)v1 << 12) |
                          ((uint32_t)v2 << 6)  |
                          (uint32_t)v3;
        tmp[out_pos++] = (uint8_t)((triple >> 16) & 0xFFU);
        tmp[out_pos++] = (uint8_t)((triple >> 8) & 0xFFU);
        tmp[out_pos++] = (uint8_t)(triple & 0xFFU);
    }

    /* Decode final 3-char + '=' block -> 2 bytes */
    int v0 = b64_val((unsigned char)b64_key[40]);
    int v1 = b64_val((unsigned char)b64_key[41]);
    int v2 = b64_val((unsigned char)b64_key[42]);
    if (v0 < 0 || v1 < 0 || v2 < 0) {
        return KIRA_VPN_ERR_KEY_INVALID;
    }
    /* Strict RFC 4648 canonical check: trailing 2 padding bits must be 0 */
    if ((v2 & 0x03) != 0) {
        return KIRA_VPN_ERR_KEY_INVALID;
    }

    uint32_t tail = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6);
    tmp[out_pos++] = (uint8_t)((tail >> 16) & 0xFFU);
    tmp[out_pos++] = (uint8_t)((tail >> 8) & 0xFFU);

    /* Reject all-zero WireGuard key */
    uint8_t acc = 0U;
    for (size_t i = 0U; i < KIRA_VPN_KEY_BYTES; ++i) {
        acc |= tmp[i];
    }
    if (acc == 0U) {
        return KIRA_VPN_ERR_KEY_INVALID;
    }

    memcpy(out_key, tmp, KIRA_VPN_KEY_BYTES);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_key_validate
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_key_validate(const char *b64_key) {
    uint8_t tmp[KIRA_VPN_KEY_BYTES];
    return kira_vpn_key_decode(b64_key, tmp);
}

kira_vpn_err_t kira_vpn_key_encode(const uint8_t key[KIRA_VPN_KEY_BYTES],
                                   char out_b64[KIRA_VPN_KEY_B64_BUF]) {
    static const char kB64Table[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if (!key || !out_b64) {
        return KIRA_VPN_ERR_INVAL;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < 30U; i += 3U) {
        uint32_t triple = ((uint32_t)key[i] << 16) |
                          ((uint32_t)key[i + 1U] << 8) |
                          (uint32_t)key[i + 2U];
        out_b64[pos++] = kB64Table[(triple >> 18) & 0x3FU];
        out_b64[pos++] = kB64Table[(triple >> 12) & 0x3FU];
        out_b64[pos++] = kB64Table[(triple >> 6) & 0x3FU];
        out_b64[pos++] = kB64Table[triple & 0x3FU];
    }

    uint32_t tail = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
    out_b64[pos++] = kB64Table[(tail >> 18) & 0x3FU];
    out_b64[pos++] = kB64Table[(tail >> 12) & 0x3FU];
    out_b64[pos++] = kB64Table[(tail >> 6) & 0x3FU];
    out_b64[pos++] = '=';
    out_b64[pos] = '\0';

    return KIRA_VPN_OK;
}

/* -------------------------------------------------------------------------
 * Pure C11 IPv4 / IPv6 & CIDR Parser
 * ------------------------------------------------------------------------- */

/*
 * Contract: parse_ipv4_span
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static bool parse_ipv4_span(const char *s, size_t len, uint8_t out[4]) {
    if (!s || len < 7U || len > 15U) {
        return false;
    }

    size_t pos = 0U;
    for (size_t oct = 0U; oct < 4U; ++oct) {
        if (pos >= len) {
            return false;
        }
        size_t start = pos;
        uint32_t val = 0U;
        while (pos < len && s[pos] != '.') {
            if (s[pos] < '0' || s[pos] > '9') {
                return false;
            }
            val = val * 10U + (uint32_t)(s[pos] - '0');
            if (val > 255U) {
                return false;
            }
            pos++;
        }
        size_t digits = pos - start;
        if (digits == 0U || digits > 3U) {
            return false;
        }
        if (digits > 1U && s[start] == '0') {
            return false;
        }
        out[oct] = (uint8_t)val;
        if (oct < 3U) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
    }
    return pos == len;
}

/*
 * Contract: hex_val
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/*
 * Contract: parse_ipv6_span
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static bool parse_ipv6_span(const char *s, size_t len, uint8_t out[16]) {
    if (!s || len < 2U || len > 45U) {
        return false;
    }

    uint16_t left[8];
    uint16_t right[8];
    size_t left_count = 0U;
    size_t right_count = 0U;
    bool seen_double_colon = false;

    size_t pos = 0U;
    if (s[0] == ':') {
        if (len < 2U || s[1] != ':') {
            return false;
        }
        seen_double_colon = true;
        pos = 2U;
        if (pos == len) {
            memset(out, 0, 16U);
            return true;
        }
    }

    while (pos < len) {
        size_t seg_start = pos;
        bool has_dot = false;
        while (pos < len && s[pos] != ':') {
            if (s[pos] == '.') {
                has_dot = true;
            }
            pos++;
        }
        size_t seg_len = pos - seg_start;

        if (has_dot) {
            /* IPv4-embedded tail must be at the very end */
            if (pos != len) {
                return false;
            }
            uint8_t v4[4];
            if (!parse_ipv4_span(s + seg_start, seg_len, v4)) {
                return false;
            }
            uint16_t hi = (uint16_t)(((uint16_t)v4[0] << 8) | v4[1]);
            uint16_t lo = (uint16_t)(((uint16_t)v4[2] << 8) | v4[3]);
            if (seen_double_colon) {
                if (right_count + 2U > 8U) {
                    return false;
                }
                right[right_count++] = hi;
                right[right_count++] = lo;
            } else {
                if (left_count + 2U > 8U) {
                    return false;
                }
                left[left_count++] = hi;
                left[left_count++] = lo;
            }
            break;
        }

        if (seg_len == 0U || seg_len > 4U) {
            return false;
        }

        uint16_t group = 0U;
        for (size_t i = 0U; i < seg_len; ++i) {
            int hv = hex_val(s[seg_start + i]);
            if (hv < 0) {
                return false;
            }
            group = (uint16_t)((group << 4) | (uint16_t)hv);
        }

        if (seen_double_colon) {
            if (right_count >= 8U) {
                return false;
            }
            right[right_count++] = group;
        } else {
            if (left_count >= 8U) {
                return false;
            }
            left[left_count++] = group;
        }

        if (pos == len) {
            break;
        }

        /* Must be ':' */
        pos++;
        if (pos == len) {
            /* Single trailing ':' is invalid */
            return false;
        }
        if (s[pos] == ':') {
            if (seen_double_colon) {
                return false;
            }
            seen_double_colon = true;
            pos++;
            if (pos == len) {
                break;
            }
            if (s[pos] == ':') {
                return false;
            }
        }
    }

    uint16_t full[8];
    memset(full, 0, sizeof(full));
    if (seen_double_colon) {
        if (left_count + right_count >= 8U) {
            return false;
        }
        for (size_t i = 0U; i < left_count; ++i) {
            full[i] = left[i];
        }
        size_t right_start = 8U - right_count;
        for (size_t i = 0U; i < right_count; ++i) {
            full[right_start + i] = right[i];
        }
    } else {
        if (left_count != 8U) {
            return false;
        }
        for (size_t i = 0U; i < 8U; ++i) {
            full[i] = left[i];
        }
    }

    for (size_t i = 0U; i < 8U; ++i) {
        out[i * 2U] = (uint8_t)((full[i] >> 8) & 0xFFU);
        out[i * 2U + 1U] = (uint8_t)(full[i] & 0xFFU);
    }
    return true;
}

/*
 * Contract: parse_cidr_span
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static kira_vpn_err_t parse_cidr_span(const char *s, size_t len,
                                      bool require_prefix, bool forbid_prefix,
                                      kira_vpn_cidr_t *out) {
    if (!s || !out) {
        return KIRA_VPN_ERR_INVAL;
    }

    if (has_unsafe_chars(s, len, true)) {
        return KIRA_VPN_ERR_ADDR_INVALID;
    }
    size_t tlen = 0U;
    const char *t = trim_span(s, len, &tlen);
    if (tlen == 0U || tlen >= KIRA_VPN_MAX_ADDR_STR) {
        return KIRA_VPN_ERR_ADDR_INVALID;
    }

    const char *slash = NULL;
    for (size_t i = 0U; i < tlen; ++i) {
        if (t[i] == '/') {
            if (slash != NULL) {
                return KIRA_VPN_ERR_ADDR_INVALID;
            }
            slash = t + i;
        }
    }

    if (require_prefix && !slash) {
        return KIRA_VPN_ERR_ADDR_INVALID;
    }
    if (forbid_prefix && slash) {
        return KIRA_VPN_ERR_ADDR_INVALID;
    }

    size_t ip_len = slash ? (size_t)(slash - t) : tlen;
    kira_vpn_cidr_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    if (parse_ipv4_span(t, ip_len, tmp.bytes)) {
        tmp.family = KIRA_VPN_AF_IPV4;
        tmp.prefix_len = 32U;
    } else if (parse_ipv6_span(t, ip_len, tmp.bytes)) {
        tmp.family = KIRA_VPN_AF_IPV6;
        tmp.prefix_len = 128U;
    } else {
        return KIRA_VPN_ERR_ADDR_INVALID;
    }

    if (slash) {
        size_t pfx_len = tlen - ip_len - 1U;
        uint16_t max_pfx = (tmp.family == KIRA_VPN_AF_IPV4) ? 32U : 128U;
        uint16_t pfx_val = 0U;
        if (!parse_u16_strict(slash + 1, pfx_len, 0U, max_pfx, &pfx_val)) {
            return KIRA_VPN_ERR_ADDR_INVALID;
        }
        tmp.prefix_len = (uint8_t)pfx_val;
        tmp.has_prefix = true;
    }

    copy_str_safe(tmp.text, sizeof(tmp.text), t, tlen);
    *out = tmp;
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_parse_cidr
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
kira_vpn_err_t kira_vpn_parse_cidr(const char *str,
                                   bool require_prefix,
                                   kira_vpn_cidr_t *out) {
    if (!str || !out) {
        return KIRA_VPN_ERR_INVAL;
    }
    return parse_cidr_span(str, strlen(str), require_prefix, false, out);
}

bool kira_vpn_cidr_contains(const kira_vpn_cidr_t *net,
                            const kira_vpn_cidr_t *addr) {
    if (!net || !addr || net->family == KIRA_VPN_AF_NONE ||
        net->family != addr->family) {
        return false;
    }

    uint8_t max_bits = (net->family == KIRA_VPN_AF_IPV4) ? 32U : 128U;
    if (net->prefix_len > max_bits) {
        return false;
    }
    if (net->prefix_len == 0U) {
        return true;
    }

    size_t full_bytes = (size_t)(net->prefix_len / 8U);
    uint8_t rem_bits = (uint8_t)(net->prefix_len % 8U);

    if (full_bytes > 0U && memcmp(net->bytes, addr->bytes, full_bytes) != 0) {
        return false;
    }
    if (rem_bits > 0U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem_bits));
        if ((net->bytes[full_bytes] & mask) != (addr->bytes[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Endpoint Parsing Helper
 * ------------------------------------------------------------------------- */

/*
 * Contract: is_valid_hostname
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_valid_hostname(const char *s, size_t len) {
    if (!s || len == 0U || len >= KIRA_VPN_MAX_HOST_STR) {
        return false;
    }
    if (s[0] == '.' || s[len - 1U] == '.' || s[0] == '-' || s[len - 1U] == '-') {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
        if (c == '.' && i > 0U && s[i - 1U] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: parse_endpoint_span
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static kira_vpn_err_t parse_endpoint_span(const char *s, size_t len,
                                          kira_vpn_endpoint_t *out) {
    if (!s || !out) {
        return KIRA_VPN_ERR_INVAL;
    }

    if (has_unsafe_chars(s, len, true)) {
        return KIRA_VPN_ERR_ENDPOINT_INVALID;
    }
    size_t tlen = 0U;
    const char *t = trim_span(s, len, &tlen);
    if (tlen == 0U || tlen >= KIRA_VPN_MAX_ENDPOINT_STR) {
        return KIRA_VPN_ERR_ENDPOINT_INVALID;
    }

    kira_vpn_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));

    const char *host_ptr = NULL;
    size_t host_len = 0U;
    const char *port_ptr = NULL;
    size_t port_len = 0U;
    bool bracketed_v6 = false;

    if (t[0] == '[') {
        /* [IPv6]:port */
        const char *close_b = NULL;
        for (size_t i = 1U; i < tlen; ++i) {
            if (t[i] == ']') {
                close_b = t + i;
                break;
            }
        }
        if (!close_b) {
            return KIRA_VPN_ERR_ENDPOINT_INVALID;
        }
        size_t close_idx = (size_t)(close_b - t);
        if (close_idx + 2U > tlen || t[close_idx + 1U] != ':') {
            return KIRA_VPN_ERR_ENDPOINT_INVALID;
        }
        host_ptr = t + 1U;
        host_len = close_idx - 1U;
        port_ptr = t + close_idx + 2U;
        port_len = tlen - (close_idx + 2U);
        bracketed_v6 = true;
    } else {
        /* host:port or ipv4:port (must contain exactly one ':') */
        const char *colon = NULL;
        for (size_t i = 0U; i < tlen; ++i) {
            if (t[i] == ':') {
                if (colon != NULL) {
                    return KIRA_VPN_ERR_ENDPOINT_INVALID;
                }
                colon = t + i;
            }
        }
        if (!colon) {
            return KIRA_VPN_ERR_ENDPOINT_INVALID;
        }
        host_ptr = t;
        host_len = (size_t)(colon - t);
        port_ptr = colon + 1U;
        port_len = tlen - host_len - 1U;
    }

    if (host_len == 0U || host_len >= KIRA_VPN_MAX_HOST_STR) {
        return KIRA_VPN_ERR_ENDPOINT_INVALID;
    }

    uint16_t port = 0U;
    if (!parse_u16_strict(port_ptr, port_len, 1U, 65535U, &port)) {
        return KIRA_VPN_ERR_PORT_INVALID;
    }

    if (bracketed_v6) {
        if (parse_cidr_span(host_ptr, host_len, false, true, &ep.host_ip) != KIRA_VPN_OK ||
            ep.host_ip.family != KIRA_VPN_AF_IPV6) {
            return KIRA_VPN_ERR_ENDPOINT_INVALID;
        }
        ep.host_is_ip = true;
    } else {
        kira_vpn_cidr_t maybe_ip;
        if (parse_cidr_span(host_ptr, host_len, false, true, &maybe_ip) == KIRA_VPN_OK &&
            maybe_ip.family == KIRA_VPN_AF_IPV4) {
            ep.host_is_ip = true;
            ep.host_ip = maybe_ip;
        } else if (!is_valid_hostname(host_ptr, host_len)) {
            return KIRA_VPN_ERR_ENDPOINT_INVALID;
        }
    }

    ep.present = true;
    ep.port = port;
    copy_str_safe(ep.raw, sizeof(ep.raw), t, tlen);
    copy_str_safe(ep.host, sizeof(ep.host), host_ptr, host_len);
    *out = ep;
    return KIRA_VPN_OK;
}

/* -------------------------------------------------------------------------
 * Comma-Separated CIDR List Helper
 * ------------------------------------------------------------------------- */

/*
 * Contract: parse_cidr_list
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static kira_vpn_err_t parse_cidr_list(const char *val, size_t val_len,
                                      bool require_prefix, bool forbid_prefix,
                                      kira_vpn_cidr_t *arr, size_t max_items,
                                      size_t *count) {
    if (!val || !arr || !count) {
        return KIRA_VPN_ERR_INVAL;
    }

    size_t pos = 0U;
    bool parsed_any = false;
    while (pos <= val_len) {
        size_t start = pos;
        while (pos < val_len && val[pos] != ',') {
            pos++;
        }
        size_t seg_len = pos - start;
        size_t tlen = 0U;
        const char *t = trim_span(val + start, seg_len, &tlen);
        if (tlen == 0U) {
            return KIRA_VPN_ERR_ADDR_INVALID;
        }
        if (*count >= max_items) {
            return KIRA_VPN_ERR_OVERFLOW;
        }
        kira_vpn_err_t err = parse_cidr_span(t, tlen, require_prefix, forbid_prefix,
                                             &arr[*count]);
        if (err != KIRA_VPN_OK) {
            return err;
        }
        (*count)++;
        parsed_any = true;
        if (pos == val_len) {
            break;
        }
        pos++; /* skip ',' */
    }
    return parsed_any ? KIRA_VPN_OK : KIRA_VPN_ERR_ADDR_INVALID;
}

/* -------------------------------------------------------------------------
 * WireGuard .conf Parser, Validator & Formatter
 * ------------------------------------------------------------------------- */

typedef enum {
    WG_SEC_NONE = 0,
    WG_SEC_INTERFACE,
    WG_SEC_PEER
} wg_section_t;

/*
 * Contract: kira_vpn_validate_config
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_validate_config(const kira_vpn_config_t *cfg) {
    if (!cfg) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (!cfg->has_interface || !cfg->iface.has_private_key) {
        return KIRA_VPN_ERR_MISSING_FIELD;
    }
    if (!is_safe_cstr(cfg->iface.private_key_b64, sizeof(cfg->iface.private_key_b64)) ||
        kira_vpn_key_validate(cfg->iface.private_key_b64) != KIRA_VPN_OK) {
        return KIRA_VPN_ERR_KEY_INVALID;
    }
    if (cfg->iface.address_count > KIRA_VPN_MAX_ADDRESSES ||
        cfg->iface.dns_count > KIRA_VPN_MAX_DNS ||
        cfg->peer_count > KIRA_VPN_MAX_PEERS) {
        return KIRA_VPN_ERR_OVERFLOW;
    }
    for (size_t i = 0U; i < cfg->iface.address_count; ++i) {
        kira_vpn_cidr_t tmp;
        if (!is_safe_cstr(cfg->iface.addresses[i].text,
                          sizeof(cfg->iface.addresses[i].text)) ||
            parse_cidr_span(cfg->iface.addresses[i].text,
                            strlen(cfg->iface.addresses[i].text),
                            false, false, &tmp) != KIRA_VPN_OK) {
            return KIRA_VPN_ERR_ADDR_INVALID;
        }
    }
    for (size_t i = 0U; i < cfg->iface.dns_count; ++i) {
        kira_vpn_cidr_t tmp;
        if (!is_safe_cstr(cfg->iface.dns[i].text, sizeof(cfg->iface.dns[i].text)) ||
            parse_cidr_span(cfg->iface.dns[i].text,
                            strlen(cfg->iface.dns[i].text),
                            false, true, &tmp) != KIRA_VPN_OK) {
            return KIRA_VPN_ERR_ADDR_INVALID;
        }
    }
    for (size_t i = 0U; i < cfg->peer_count; ++i) {
        const kira_vpn_peer_t *p = &cfg->peers[i];
        if (!p->has_public_key) {
            return KIRA_VPN_ERR_MISSING_FIELD;
        }
        if (!is_safe_cstr(p->public_key_b64, sizeof(p->public_key_b64)) ||
            kira_vpn_key_validate(p->public_key_b64) != KIRA_VPN_OK) {
            return KIRA_VPN_ERR_KEY_INVALID;
        }
        if (p->has_preshared_key &&
            (!is_safe_cstr(p->preshared_key_b64, sizeof(p->preshared_key_b64)) ||
             kira_vpn_key_validate(p->preshared_key_b64) != KIRA_VPN_OK)) {
            return KIRA_VPN_ERR_KEY_INVALID;
        }
        if (p->endpoint.present) {
            kira_vpn_endpoint_t ep_tmp;
            if (!is_safe_cstr(p->endpoint.raw, sizeof(p->endpoint.raw)) ||
                !is_safe_cstr(p->endpoint.host, sizeof(p->endpoint.host)) ||
                p->endpoint.port == 0U ||
                parse_endpoint_span(p->endpoint.raw, strlen(p->endpoint.raw),
                                    &ep_tmp) != KIRA_VPN_OK) {
                return KIRA_VPN_ERR_ENDPOINT_INVALID;
            }
        }
        if (p->allowed_ip_count > KIRA_VPN_MAX_ALLOWED_IPS) {
            return KIRA_VPN_ERR_OVERFLOW;
        }
        for (size_t j = 0U; j < p->allowed_ip_count; ++j) {
            kira_vpn_cidr_t tmp;
            if (!is_safe_cstr(p->allowed_ips[j].text,
                              sizeof(p->allowed_ips[j].text)) ||
                parse_cidr_span(p->allowed_ips[j].text,
                                strlen(p->allowed_ips[j].text),
                                true, false, &tmp) != KIRA_VPN_OK) {
                return KIRA_VPN_ERR_ADDR_INVALID;
            }
        }
    }
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_parse_config
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static kira_vpn_err_t vpn_parse_config_into(const char *conf_text,
                                            kira_vpn_config_t *cfg_out) {
    kira_vpn_config_t *cfg = cfg_out;
    memset(cfg, 0, sizeof(*cfg));

    wg_section_t section = WG_SEC_NONE;
    kira_vpn_peer_t *cur_peer = NULL;

    const char *p = conf_text;
    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            p++;
        }
        /* Strip a single trailing '\r' from standard CRLF line endings. */
        if (line_len > 0U && line_start[line_len - 1U] == '\r') {
            line_len--;
        }
        /* Reject embedded '\r' or control characters anywhere on the line. */
        for (size_t i = 0U; i < line_len; ++i) {
            unsigned char c = (unsigned char)line_start[i];
            if (c == '\r' || c == 0x7FU || (c < 0x20U && c != '\t')) {
                return KIRA_VPN_ERR_SYNTAX;
            }
        }

        /* Strip inline comments (# or ;) */
        for (size_t i = 0U; i < line_len; ++i) {
            if (line_start[i] == '#' || line_start[i] == ';') {
                line_len = i;
                break;
            }
        }

        size_t tlen = 0U;
        const char *line = trim_span(line_start, line_len, &tlen);
        if (tlen == 0U) {
            continue;
        }

        /* Section header */
        if (line[0] == '[') {
            if (line[tlen - 1U] != ']' || tlen < 3U) {
                return KIRA_VPN_ERR_SECTION;
            }
            size_t sec_len = 0U;
            const char *sec_ptr = trim_span(line + 1U, tlen - 2U, &sec_len);
            char sec_name[32];
            if (sec_len == 0U || sec_len >= sizeof(sec_name)) {
                return KIRA_VPN_ERR_SECTION;
            }
            copy_str_safe(sec_name, sizeof(sec_name), sec_ptr, sec_len);

            if (ascii_streq_ci(sec_name, "Interface")) {
                if (cfg->has_interface) {
                    return KIRA_VPN_ERR_SECTION;
                }
                cfg->has_interface = true;
                section = WG_SEC_INTERFACE;
                cur_peer = NULL;
            } else if (ascii_streq_ci(sec_name, "Peer")) {
                if (cfg->peer_count >= KIRA_VPN_MAX_PEERS) {
                    return KIRA_VPN_ERR_OVERFLOW;
                }
                cur_peer = &cfg->peers[cfg->peer_count++];
                section = WG_SEC_PEER;
            } else {
                return KIRA_VPN_ERR_SECTION;
            }
            continue;
        }

        if (section == WG_SEC_NONE) {
            return KIRA_VPN_ERR_SECTION;
        }

        /* Key = Value */
        const char *eq = NULL;
        for (size_t i = 0U; i < tlen; ++i) {
            if (line[i] == '=') {
                eq = line + i;
                break;
            }
        }
        if (!eq) {
            return KIRA_VPN_ERR_SYNTAX;
        }

        size_t key_len = 0U;
        const char *key_ptr = trim_span(line, (size_t)(eq - line), &key_len);
        size_t val_len = 0U;
        const char *val_ptr = trim_span(eq + 1U, tlen - (size_t)(eq - line) - 1U, &val_len);
        if (key_len == 0U || val_len == 0U) {
            return KIRA_VPN_ERR_SYNTAX;
        }

        char key_name[48];
        if (key_len >= sizeof(key_name)) {
            return KIRA_VPN_ERR_SYNTAX;
        }
        copy_str_safe(key_name, sizeof(key_name), key_ptr, key_len);

        if (section == WG_SEC_INTERFACE) {
            if (ascii_streq_ci(key_name, "PrivateKey")) {
                if (val_len != KIRA_VPN_KEY_B64_LEN) {
                    return KIRA_VPN_ERR_KEY_INVALID;
                }
                copy_str_safe(cfg->iface.private_key_b64,
                              sizeof(cfg->iface.private_key_b64), val_ptr, val_len);
                kira_vpn_err_t err = kira_vpn_key_decode(cfg->iface.private_key_b64,
                                                         cfg->iface.private_key);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
                cfg->iface.has_private_key = true;
            } else if (ascii_streq_ci(key_name, "Address")) {
                kira_vpn_err_t err = parse_cidr_list(val_ptr, val_len, false, false,
                                                     cfg->iface.addresses,
                                                     KIRA_VPN_MAX_ADDRESSES,
                                                     &cfg->iface.address_count);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
            } else if (ascii_streq_ci(key_name, "DNS")) {
                kira_vpn_err_t err = parse_cidr_list(val_ptr, val_len, false, true,
                                                     cfg->iface.dns,
                                                     KIRA_VPN_MAX_DNS,
                                                     &cfg->iface.dns_count);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
            } else if (ascii_streq_ci(key_name, "ListenPort")) {
                uint16_t port = 0U;
                if (!parse_u16_strict(val_ptr, val_len, 1U, 65535U, &port)) {
                    return KIRA_VPN_ERR_PORT_INVALID;
                }
                cfg->iface.listen_port = port;
                cfg->iface.has_listen_port = true;
            } else if (ascii_streq_ci(key_name, "MTU")) {
                uint16_t mtu = 0U;
                if (!parse_u16_strict(val_ptr, val_len, 1280U, 65535U, &mtu)) {
                    return KIRA_VPN_ERR_SYNTAX;
                }
                cfg->iface.mtu = mtu;
                cfg->iface.has_mtu = true;
            } else {
                return KIRA_VPN_ERR_SYNTAX;
            }
        } else if (section == WG_SEC_PEER && cur_peer != NULL) {
            if (ascii_streq_ci(key_name, "PublicKey")) {
                if (val_len != KIRA_VPN_KEY_B64_LEN) {
                    return KIRA_VPN_ERR_KEY_INVALID;
                }
                copy_str_safe(cur_peer->public_key_b64,
                              sizeof(cur_peer->public_key_b64), val_ptr, val_len);
                kira_vpn_err_t err = kira_vpn_key_decode(cur_peer->public_key_b64,
                                                         cur_peer->public_key);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
                cur_peer->has_public_key = true;
            } else if (ascii_streq_ci(key_name, "PresharedKey")) {
                if (val_len != KIRA_VPN_KEY_B64_LEN) {
                    return KIRA_VPN_ERR_KEY_INVALID;
                }
                copy_str_safe(cur_peer->preshared_key_b64,
                              sizeof(cur_peer->preshared_key_b64), val_ptr, val_len);
                kira_vpn_err_t err = kira_vpn_key_decode(cur_peer->preshared_key_b64,
                                                         cur_peer->preshared_key);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
                cur_peer->has_preshared_key = true;
            } else if (ascii_streq_ci(key_name, "Endpoint")) {
                kira_vpn_err_t err = parse_endpoint_span(val_ptr, val_len,
                                                         &cur_peer->endpoint);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
            } else if (ascii_streq_ci(key_name, "AllowedIPs")) {
                kira_vpn_err_t err = parse_cidr_list(val_ptr, val_len, true, false,
                                                     cur_peer->allowed_ips,
                                                     KIRA_VPN_MAX_ALLOWED_IPS,
                                                     &cur_peer->allowed_ip_count);
                if (err != KIRA_VPN_OK) {
                    return err;
                }
            } else if (ascii_streq_ci(key_name, "PersistentKeepalive")) {
                char ka_buf[16];
                if (val_len < sizeof(ka_buf)) {
                    copy_str_safe(ka_buf, sizeof(ka_buf), val_ptr, val_len);
                    if (ascii_streq_ci(ka_buf, "off")) {
                        cur_peer->persistent_keepalive = 0U;
                        cur_peer->has_persistent_keepalive = true;
                        continue;
                    }
                }
                uint16_t ka = 0U;
                if (!parse_u16_strict(val_ptr, val_len, 0U, 65535U, &ka)) {
                    return KIRA_VPN_ERR_SYNTAX;
                }
                cur_peer->persistent_keepalive = ka;
                cur_peer->has_persistent_keepalive = true;
            } else {
                return KIRA_VPN_ERR_SYNTAX;
            }
        }
    }

    return kira_vpn_validate_config(cfg);
}

/*
 * Contract: kira_vpn_parse_config
 *   requires:   conf_text != NULL (NUL-terminated config text); out_cfg != NULL.
 *   ensures:    parses and validates conf_text into a heap-allocated temporary config;
 *               copies into *out_cfg iff KIRA_VPN_OK, wipes temporary config before free.
 *   terminates: always (bounded by conf_text length and section/peer limits).
 *   effects:    allocates/frees temporary heap buffer; writes *out_cfg on success.
 */
kira_vpn_err_t kira_vpn_parse_config(const char *conf_text,
                                     kira_vpn_config_t *out_cfg) {
    if (!conf_text || !out_cfg) {
        return KIRA_VPN_ERR_INVAL;
    }

    kira_vpn_config_t *cfg = (kira_vpn_config_t *)calloc(1U, sizeof(*cfg));
    if (!cfg) {
        return KIRA_VPN_ERR_IO;
    }

    kira_vpn_err_t err = vpn_parse_config_into(conf_text, cfg);
    if (err == KIRA_VPN_OK) {
        *out_cfg = *cfg;
    }
    secure_wipe(cfg, sizeof(*cfg));
    free(cfg);
    return err;
}

/*
 * Contract: kira_vpn_parse_config_file
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
kira_vpn_err_t kira_vpn_parse_config_file(const char *path,
                                          kira_vpn_config_t *out_cfg) {
    if (!path || path[0] == '\0' || !out_cfg) {
        return KIRA_VPN_ERR_INVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_VPN_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size > KIRA_VPN_MAX_CONF_FILE_BYTES) {
        close(fd);
        return KIRA_VPN_ERR_IO;
    }

    size_t cap = (size_t)st.st_size;
    char *buf = (char *)malloc(cap + 1U);
    if (!buf) {
        close(fd);
        return KIRA_VPN_ERR_IO;
    }

    size_t total = 0U;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            secure_wipe(buf, cap + 1U);
            free(buf);
            return KIRA_VPN_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    /* Reject if the file grew past the limit while being read. */
    char extra = 0;
    ssize_t tail = read(fd, &extra, 1U);
    close(fd);
    if (tail != 0) {
        secure_wipe(buf, cap + 1U);
        free(buf);
        return KIRA_VPN_ERR_IO;
    }

    /* Reject embedded NUL bytes to prevent truncation attacks. */
    if (memchr(buf, '\0', total) != NULL) {
        secure_wipe(buf, cap + 1U);
        free(buf);
        return KIRA_VPN_ERR_SYNTAX;
    }
    buf[total] = '\0';

    kira_vpn_err_t err = kira_vpn_parse_config(buf, out_cfg);
    secure_wipe(buf, cap + 1U);
    free(buf);
    return err;
}

/*
 * Contract: append_str
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
static bool append_str(char *buf, size_t buf_size, size_t *pos, const char *s) {
    size_t slen = strlen(s);
    if (slen >= buf_size || *pos >= buf_size - slen) {
        return false;
    }
    memcpy(buf + *pos, s, slen);
    *pos += slen;
    buf[*pos] = '\0';
    return true;
}

kira_vpn_err_t kira_vpn_format_config(const kira_vpn_config_t *cfg,
                                      bool redact_private_key,
                                      char *out_buf,
                                      size_t buf_size,
                                      size_t *out_len) {
    if (!cfg || !out_buf || buf_size == 0U) {
        return KIRA_VPN_ERR_INVAL;
    }
    kira_vpn_err_t verr = kira_vpn_validate_config(cfg);
    if (verr != KIRA_VPN_OK) {
        return verr;
    }

    size_t pos = 0U;
    out_buf[0] = '\0';
    char num_buf[32];

    if (!append_str(out_buf, buf_size, &pos, "[Interface]\nPrivateKey = ") ||
        !append_str(out_buf, buf_size, &pos,
                    redact_private_key ? "<REDACTED>" : cfg->iface.private_key_b64) ||
        !append_str(out_buf, buf_size, &pos, "\n")) {
        return KIRA_VPN_ERR_BUFFER;
    }

    if (cfg->iface.address_count > 0U) {
        if (!append_str(out_buf, buf_size, &pos, "Address = ")) {
            return KIRA_VPN_ERR_BUFFER;
        }
        for (size_t i = 0U; i < cfg->iface.address_count; ++i) {
            if (i > 0U && !append_str(out_buf, buf_size, &pos, ", ")) {
                return KIRA_VPN_ERR_BUFFER;
            }
            if (!append_str(out_buf, buf_size, &pos, cfg->iface.addresses[i].text)) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
        if (!append_str(out_buf, buf_size, &pos, "\n")) {
            return KIRA_VPN_ERR_BUFFER;
        }
    }

    if (cfg->iface.dns_count > 0U) {
        if (!append_str(out_buf, buf_size, &pos, "DNS = ")) {
            return KIRA_VPN_ERR_BUFFER;
        }
        for (size_t i = 0U; i < cfg->iface.dns_count; ++i) {
            if (i > 0U && !append_str(out_buf, buf_size, &pos, ", ")) {
                return KIRA_VPN_ERR_BUFFER;
            }
            if (!append_str(out_buf, buf_size, &pos, cfg->iface.dns[i].text)) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
        if (!append_str(out_buf, buf_size, &pos, "\n")) {
            return KIRA_VPN_ERR_BUFFER;
        }
    }

    if (cfg->iface.has_listen_port) {
        snprintf(num_buf, sizeof(num_buf), "ListenPort = %u\n",
                 (unsigned)cfg->iface.listen_port);
        if (!append_str(out_buf, buf_size, &pos, num_buf)) {
            return KIRA_VPN_ERR_BUFFER;
        }
    }

    if (cfg->iface.has_mtu) {
        snprintf(num_buf, sizeof(num_buf), "MTU = %u\n", (unsigned)cfg->iface.mtu);
        if (!append_str(out_buf, buf_size, &pos, num_buf)) {
            return KIRA_VPN_ERR_BUFFER;
        }
    }

    for (size_t p = 0U; p < cfg->peer_count; ++p) {
        const kira_vpn_peer_t *peer = &cfg->peers[p];
        if (!append_str(out_buf, buf_size, &pos, "\n[Peer]\nPublicKey = ") ||
            !append_str(out_buf, buf_size, &pos, peer->public_key_b64) ||
            !append_str(out_buf, buf_size, &pos, "\n")) {
            return KIRA_VPN_ERR_BUFFER;
        }
        if (peer->has_preshared_key) {
            if (!append_str(out_buf, buf_size, &pos, "PresharedKey = ") ||
                !append_str(out_buf, buf_size, &pos,
                            redact_private_key ? "<REDACTED>" : peer->preshared_key_b64) ||
                !append_str(out_buf, buf_size, &pos, "\n")) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
        if (peer->endpoint.present) {
            if (!append_str(out_buf, buf_size, &pos, "Endpoint = ") ||
                !append_str(out_buf, buf_size, &pos, peer->endpoint.raw) ||
                !append_str(out_buf, buf_size, &pos, "\n")) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
        if (peer->allowed_ip_count > 0U) {
            if (!append_str(out_buf, buf_size, &pos, "AllowedIPs = ")) {
                return KIRA_VPN_ERR_BUFFER;
            }
            for (size_t i = 0U; i < peer->allowed_ip_count; ++i) {
                if (i > 0U && !append_str(out_buf, buf_size, &pos, ", ")) {
                    return KIRA_VPN_ERR_BUFFER;
                }
                if (!append_str(out_buf, buf_size, &pos, peer->allowed_ips[i].text)) {
                    return KIRA_VPN_ERR_BUFFER;
                }
            }
            if (!append_str(out_buf, buf_size, &pos, "\n")) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
        if (peer->has_persistent_keepalive) {
            snprintf(num_buf, sizeof(num_buf), "PersistentKeepalive = %u\n",
                     (unsigned)peer->persistent_keepalive);
            if (!append_str(out_buf, buf_size, &pos, num_buf)) {
                return KIRA_VPN_ERR_BUFFER;
            }
        }
    }

    if (out_len) {
        *out_len = pos;
    }
    return KIRA_VPN_OK;
}

/* -------------------------------------------------------------------------
 * Tunnel State & Kill-Switch Manager
 * ------------------------------------------------------------------------- */

/*
 * Contract: set_state
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void set_state(kira_vpn_manager_t *mgr, kira_vpn_state_t next_state) {
    kira_vpn_state_t prev = mgr->state;
    if (prev == next_state) {
        return;
    }
    mgr->state = next_state;
    mgr->transition_count++;
    if (mgr->state_cb) {
        mgr->state_cb(prev, next_state, mgr->state_cb_user_data);
    }
}

/*
 * Contract: kira_vpn_default_killswitch_policy
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_killswitch_policy_t kira_vpn_default_killswitch_policy(
    kira_vpn_killswitch_mode_t mode) {
    kira_vpn_killswitch_policy_t pol;
    pol.mode = mode;
    pol.allow_loopback = true;
    pol.allow_lan = false;
    pol.allow_vpn_endpoint = true;
    pol.block_dns_leaks = true;
    return pol;
}

kira_vpn_err_t kira_vpn_manager_init(kira_vpn_manager_t *mgr) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->state = KIRA_VPN_STATE_DISCONNECTED;
    mgr->ks_policy = kira_vpn_default_killswitch_policy(KIRA_VPN_KS_OFF);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_set_callback
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
void kira_vpn_manager_set_callback(kira_vpn_manager_t *mgr,
                                   kira_vpn_state_cb_t cb,
                                   void *user_data) {
    if (!mgr) {
        return;
    }
    mgr->state_cb = cb;
    mgr->state_cb_user_data = user_data;
}

kira_vpn_err_t kira_vpn_manager_load_config(kira_vpn_manager_t *mgr,
                                            const kira_vpn_config_t *cfg) {
    if (!mgr || !cfg) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_DISCONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }
    kira_vpn_err_t verr = kira_vpn_validate_config(cfg);
    if (verr != KIRA_VPN_OK) {
        return verr;
    }
    mgr->config = *cfg;
    mgr->config_loaded = true;
    mgr->active_peer_index = 0U;
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_load_conf_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_load_conf_str(kira_vpn_manager_t *mgr,
                                              const char *conf_text) {
    if (!mgr || !conf_text) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_DISCONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }
    kira_vpn_config_t *parsed = (kira_vpn_config_t *)calloc(1U, sizeof(*parsed));
    if (!parsed) {
        return KIRA_VPN_ERR_IO;
    }
    kira_vpn_err_t err = kira_vpn_parse_config(conf_text, parsed);
    if (err == KIRA_VPN_OK) {
        err = kira_vpn_manager_load_config(mgr, parsed);
    }
    secure_wipe(parsed, sizeof(*parsed));
    free(parsed);
    return err;
}

/*
 * Contract: kira_vpn_manager_set_killswitch
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_set_killswitch(
    kira_vpn_manager_t *mgr,
    const kira_vpn_killswitch_policy_t *policy) {
    if (!mgr || !policy) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (policy->mode != KIRA_VPN_KS_OFF &&
        policy->mode != KIRA_VPN_KS_ON_DROP &&
        policy->mode != KIRA_VPN_KS_STRICT) {
        return KIRA_VPN_ERR_INVAL;
    }
    mgr->ks_policy = *policy;
    if (policy->mode == KIRA_VPN_KS_OFF) {
        mgr->dropped_lockdown = false;
    }
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_connect
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_connect(kira_vpn_manager_t *mgr,
                                        size_t peer_index) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (!mgr->config_loaded || mgr->config.peer_count == 0U) {
        return KIRA_VPN_ERR_NO_CONFIG;
    }
    if (peer_index >= mgr->config.peer_count) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_DISCONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }

    mgr->active_peer_index = peer_index;
    mgr->last_error[0] = '\0';
    set_state(mgr, KIRA_VPN_STATE_CONNECTING);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_mark_connected
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_mark_connected(kira_vpn_manager_t *mgr,
                                               uint64_t now_ms) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_CONNECTING) {
        return KIRA_VPN_ERR_STATE;
    }

    mgr->dropped_lockdown = false;
    mgr->connected_since_ms = now_ms;
    mgr->last_handshake_ms = now_ms;
    mgr->rx_bytes = 0U;
    mgr->tx_bytes = 0U;
    mgr->last_error[0] = '\0';
    set_state(mgr, KIRA_VPN_STATE_CONNECTED);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_reconnect
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_reconnect(kira_vpn_manager_t *mgr,
                                          size_t peer_index) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (!mgr->config_loaded || peer_index >= mgr->config.peer_count) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_CONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }

    mgr->active_peer_index = peer_index;
    set_state(mgr, KIRA_VPN_STATE_CONNECTING);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_disconnect
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_disconnect(kira_vpn_manager_t *mgr) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state == KIRA_VPN_STATE_DISCONNECTED) {
        return KIRA_VPN_OK;
    }

    mgr->connected_since_ms = 0U;
    mgr->last_error[0] = '\0';
    set_state(mgr, KIRA_VPN_STATE_DISCONNECTED);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_notify_drop
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_err_t kira_vpn_manager_notify_drop(kira_vpn_manager_t *mgr,
                                            const char *reason) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state == KIRA_VPN_STATE_DISCONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }

    bool was_connected = (mgr->state == KIRA_VPN_STATE_CONNECTED);
    if (was_connected && mgr->ks_policy.mode != KIRA_VPN_KS_OFF) {
        mgr->dropped_lockdown = true;
    }
    mgr->connected_since_ms = 0U;
    if (reason) {
        copy_str_safe(mgr->last_error, sizeof(mgr->last_error), reason, strlen(reason));
    } else {
        copy_str_safe(mgr->last_error, sizeof(mgr->last_error),
                      "unexpected tunnel drop", 22U);
    }
    set_state(mgr, KIRA_VPN_STATE_DISCONNECTED);
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_reset_lockdown
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
kira_vpn_err_t kira_vpn_manager_reset_lockdown(kira_vpn_manager_t *mgr) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    mgr->dropped_lockdown = false;
    return KIRA_VPN_OK;
}

kira_vpn_err_t kira_vpn_manager_update_stats(kira_vpn_manager_t *mgr,
                                             uint64_t handshake_ms,
                                             uint64_t rx_bytes,
                                             uint64_t tx_bytes) {
    if (!mgr) {
        return KIRA_VPN_ERR_INVAL;
    }
    if (mgr->state != KIRA_VPN_STATE_CONNECTED) {
        return KIRA_VPN_ERR_STATE;
    }
    mgr->last_handshake_ms = handshake_ms;
    mgr->rx_bytes = rx_bytes;
    mgr->tx_bytes = tx_bytes;
    return KIRA_VPN_OK;
}

/*
 * Contract: kira_vpn_manager_is_killswitch_engaged
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
bool kira_vpn_manager_is_killswitch_engaged(const kira_vpn_manager_t *mgr) {
    if (!mgr) {
        return false;
    }
    switch (mgr->ks_policy.mode) {
    case KIRA_VPN_KS_OFF:
        return false;
    case KIRA_VPN_KS_STRICT:
        return mgr->state != KIRA_VPN_STATE_CONNECTED;
    case KIRA_VPN_KS_ON_DROP:
        return mgr->dropped_lockdown && mgr->state != KIRA_VPN_STATE_CONNECTED;
    default:
        return false;
    }
}

/* -------------------------------------------------------------------------
 * Kill-Switch Egress Evaluation Helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: is_loopback_addr
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_loopback_addr(const kira_vpn_cidr_t *addr) {
    if (addr->family == KIRA_VPN_AF_IPV4) {
        return addr->bytes[0] == 127U;
    }
    if (addr->family == KIRA_VPN_AF_IPV6) {
        for (size_t i = 0U; i < 15U; ++i) {
            if (addr->bytes[i] != 0U) {
                return false;
            }
        }
        return addr->bytes[15] == 1U;
    }
    return false;
}

/*
 * Contract: is_lan_addr
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_lan_addr(const kira_vpn_cidr_t *addr) {
    if (addr->family == KIRA_VPN_AF_IPV4) {
        /* 10.0.0.0/8 */
        if (addr->bytes[0] == 10U) {
            return true;
        }
        /* 172.16.0.0/12 */
        if (addr->bytes[0] == 172U && (addr->bytes[1] >= 16U && addr->bytes[1] <= 31U)) {
            return true;
        }
        /* 192.168.0.0/16 */
        if (addr->bytes[0] == 192U && addr->bytes[1] == 168U) {
            return true;
        }
        /* 169.254.0.0/16 link-local */
        if (addr->bytes[0] == 169U && addr->bytes[1] == 254U) {
            return true;
        }
        return false;
    }
    if (addr->family == KIRA_VPN_AF_IPV6) {
        /* fc00::/7 Unique Local */
        if ((addr->bytes[0] & 0xFEU) == 0xFCU) {
            return true;
        }
        /* fe80::/10 Link-Local */
        if (addr->bytes[0] == 0xFEU && (addr->bytes[1] & 0xC0U) == 0x80U) {
            return true;
        }
        return false;
    }
    return false;
}

/*
 * Contract: same_ip
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool same_ip(const kira_vpn_cidr_t *a, const kira_vpn_cidr_t *b) {
    if (a->family == KIRA_VPN_AF_NONE || a->family != b->family) {
        return false;
    }
    size_t n = (a->family == KIRA_VPN_AF_IPV4) ? 4U : 16U;
    return memcmp(a->bytes, b->bytes, n) == 0;
}

static bool matches_vpn_endpoint(const kira_vpn_manager_t *mgr,
                                 const kira_vpn_cidr_t *dst,
                                 const kira_vpn_packet_t *pkt) {
    if (!mgr->config_loaded || pkt->proto != KIRA_VPN_PROTO_UDP) {
        return false;
    }
    size_t n = mgr->config.peer_count < KIRA_VPN_MAX_PEERS
                   ? mgr->config.peer_count
                   : KIRA_VPN_MAX_PEERS;
    for (size_t i = 0U; i < n; ++i) {
        const kira_vpn_endpoint_t *ep = &mgr->config.peers[i].endpoint;
        if (ep->present && ep->host_is_ip && ep->port == pkt->dst_port &&
            same_ip(&ep->host_ip, dst)) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: matches_configured_dns
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool matches_configured_dns(const kira_vpn_manager_t *mgr,
                                   const kira_vpn_cidr_t *dst) {
    if (!mgr->config_loaded) {
        return false;
    }
    size_t n = mgr->config.iface.dns_count < KIRA_VPN_MAX_DNS
                   ? mgr->config.iface.dns_count
                   : KIRA_VPN_MAX_DNS;
    for (size_t i = 0U; i < n; ++i) {
        if (same_ip(&mgr->config.iface.dns[i], dst)) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_vpn_manager_eval_egress
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_vpn_decision_t kira_vpn_manager_eval_egress(const kira_vpn_manager_t *mgr,
                                                 const kira_vpn_packet_t *pkt) {
    kira_vpn_decision_t dec = { KIRA_VPN_ACTION_BLOCK, KIRA_VPN_REASON_INVALID_PACKET };
    if (!mgr || !pkt || !pkt->dst_ip) {
        return dec;
    }

    kira_vpn_cidr_t dst;
    if (parse_cidr_span(pkt->dst_ip, strlen(pkt->dst_ip), false, true, &dst) != KIRA_VPN_OK) {
        return dec;
    }

    if (mgr->ks_policy.mode == KIRA_VPN_KS_OFF) {
        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_KILLSWITCH_OFF;
        return dec;
    }

    /* Loopback exemption */
    if (mgr->ks_policy.allow_loopback && is_loopback_addr(&dst)) {
        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_LOOPBACK_EXEMPT;
        return dec;
    }

    /* VPN encapsulated transport to configured peer endpoint */
    if (mgr->ks_policy.allow_vpn_endpoint && !pkt->via_tunnel &&
        matches_vpn_endpoint(mgr, &dst, pkt)) {
        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_ENDPOINT_EXEMPT;
        return dec;
    }

    if (mgr->state == KIRA_VPN_STATE_CONNECTED) {
        if (pkt->via_tunnel) {
            dec.action = KIRA_VPN_ACTION_ALLOW;
            dec.reason = KIRA_VPN_REASON_TUNNEL_ACTIVE;
            return dec;
        }

        /* Non-tunnel DNS leak check while connected */
        if (mgr->ks_policy.block_dns_leaks && pkt->dst_port == 53U &&
            (pkt->proto == KIRA_VPN_PROTO_UDP ||
             pkt->proto == KIRA_VPN_PROTO_TCP ||
             pkt->proto == KIRA_VPN_PROTO_ANY) &&
            !matches_configured_dns(mgr, &dst)) {
            dec.action = KIRA_VPN_ACTION_BLOCK;
            dec.reason = KIRA_VPN_REASON_DNS_LEAK_BLOCKED;
            return dec;
        }

        if (mgr->ks_policy.allow_lan && is_lan_addr(&dst)) {
            dec.action = KIRA_VPN_ACTION_ALLOW;
            dec.reason = KIRA_VPN_REASON_LAN_EXEMPT;
            return dec;
        }

        if (mgr->ks_policy.mode == KIRA_VPN_KS_STRICT) {
            /* Strict kill-switch blocks non-tunnel WAN egress even while connected */
            dec.action = KIRA_VPN_ACTION_BLOCK;
            dec.reason = KIRA_VPN_REASON_KS_DISCONNECTED;
            return dec;
        }

        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_TUNNEL_ACTIVE;
        return dec;
    }

    /* State is DISCONNECTED or CONNECTING */
    if (!kira_vpn_manager_is_killswitch_engaged(mgr)) {
        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_KILLSWITCH_OFF;
        return dec;
    }

    if (mgr->ks_policy.allow_lan && is_lan_addr(&dst)) {
        dec.action = KIRA_VPN_ACTION_ALLOW;
        dec.reason = KIRA_VPN_REASON_LAN_EXEMPT;
        return dec;
    }

    dec.action = KIRA_VPN_ACTION_BLOCK;
    if (mgr->dropped_lockdown) {
        dec.reason = KIRA_VPN_REASON_KS_DROPPED;
    } else if (mgr->state == KIRA_VPN_STATE_CONNECTING) {
        dec.reason = KIRA_VPN_REASON_KS_CONNECTING;
    } else {
        dec.reason = KIRA_VPN_REASON_KS_DISCONNECTED;
    }
    return dec;
}

/* -------------------------------------------------------------------------
 * Human-Readable Diagnostic Strings
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vpn_err_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_vpn_err_str(kira_vpn_err_t err) {
    switch (err) {
    case KIRA_VPN_OK:                   return "OK";
    case KIRA_VPN_ERR_INVAL:            return "Invalid argument";
    case KIRA_VPN_ERR_SYNTAX:           return "Configuration syntax error";
    case KIRA_VPN_ERR_SECTION:          return "Invalid or misplaced section";
    case KIRA_VPN_ERR_KEY_INVALID:      return "Invalid Base64 32-byte WireGuard key";
    case KIRA_VPN_ERR_MISSING_FIELD:    return "Missing required field";
    case KIRA_VPN_ERR_ADDR_INVALID:     return "Invalid IP/CIDR address";
    case KIRA_VPN_ERR_PORT_INVALID:     return "Invalid UDP port";
    case KIRA_VPN_ERR_ENDPOINT_INVALID: return "Invalid peer endpoint";
    case KIRA_VPN_ERR_OVERFLOW:         return "Capacity limit exceeded";
    case KIRA_VPN_ERR_STATE:            return "Invalid tunnel state transition";
    case KIRA_VPN_ERR_NO_CONFIG:        return "No VPN configuration loaded";
    case KIRA_VPN_ERR_BUFFER:           return "Output buffer too small";
    case KIRA_VPN_ERR_IO:               return "File I/O error";
    default:                            return "Unknown error";
    }
}

/*
 * Contract: kira_vpn_state_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_vpn_state_str(kira_vpn_state_t state) {
    switch (state) {
    case KIRA_VPN_STATE_DISCONNECTED: return "DISCONNECTED";
    case KIRA_VPN_STATE_CONNECTING:   return "CONNECTING";
    case KIRA_VPN_STATE_CONNECTED:    return "CONNECTED";
    default:                          return "UNKNOWN";
    }
}

const char *kira_vpn_ks_mode_str(kira_vpn_killswitch_mode_t mode) {
    switch (mode) {
    case KIRA_VPN_KS_OFF:     return "OFF";
    case KIRA_VPN_KS_ON_DROP: return "ON_DROP";
    case KIRA_VPN_KS_STRICT:  return "STRICT";
    default:                  return "UNKNOWN";
    }
}

/*
 * Contract: kira_vpn_action_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_vpn_action_str(kira_vpn_action_t action) {
    switch (action) {
    case KIRA_VPN_ACTION_ALLOW: return "ALLOW";
    case KIRA_VPN_ACTION_BLOCK: return "BLOCK";
    default:                    return "UNKNOWN";
    }
}

const char *kira_vpn_reason_str(kira_vpn_reason_t reason) {
    switch (reason) {
    case KIRA_VPN_REASON_KILLSWITCH_OFF:   return "Kill-switch inactive";
    case KIRA_VPN_REASON_TUNNEL_ACTIVE:    return "Active VPN tunnel";
    case KIRA_VPN_REASON_LOOPBACK_EXEMPT:  return "Loopback exempt";
    case KIRA_VPN_REASON_LAN_EXEMPT:       return "Local LAN exempt";
    case KIRA_VPN_REASON_ENDPOINT_EXEMPT:  return "VPN endpoint UDP exempt";
    case KIRA_VPN_REASON_KS_DISCONNECTED:  return "Blocked by kill-switch (disconnected)";
    case KIRA_VPN_REASON_KS_CONNECTING:    return "Blocked by kill-switch (connecting)";
    case KIRA_VPN_REASON_KS_DROPPED:       return "Blocked by kill-switch (tunnel dropped)";
    case KIRA_VPN_REASON_DNS_LEAK_BLOCKED: return "Blocked non-tunnel DNS leak";
    case KIRA_VPN_REASON_INVALID_PACKET:   return "Invalid packet metadata";
    default:                               return "Unknown reason";
    }
}

/* -------------------------------------------------------------------------
 * Kira-NetworkExtension-VPN (Per-App NetNS Tunnel & Kill-Switch)
 * ------------------------------------------------------------------------- */

/*
 * Contract: w47_is_valid_app_id
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool w47_is_valid_app_id(const char *app_id, size_t *out_len) {
    if (!app_id || !out_len) {
        return false;
    }
    size_t len = 0U;
    while (app_id[len] != '\0') {
        if (len >= 63U) {
            return false;
        }
        unsigned char c = (unsigned char)app_id[len];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
        len++;
    }
    if (len == 0U) {
        return false;
    }
    if ((len == 1U && app_id[0] == '.') ||
        (len == 2U && app_id[0] == '.' && app_id[1] == '.')) {
        return false;
    }
    *out_len = len;
    return true;
}

/*
 * Contract: w47_is_valid_iface
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool w47_is_valid_iface(const char *iface, size_t *out_len) {
    if (!iface || !out_len) {
        return false;
    }
    size_t len = 0U;
    while (iface[len] != '\0') {
        if (len >= 15U) { /* IFNAMSIZ - 1 */
            return false;
        }
        unsigned char c = (unsigned char)iface[len];
        if (is_shell_metachar(c)) {
            return false;
        }
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  (len > 0U && (c == '.' || c == '_' || c == '-'));
        if (!ok) {
            return false;
        }
        len++;
    }
    if (len == 0U) {
        return false;
    }
    *out_len = len;
    return true;
}

/*
 * Contract: kira_w47_netext_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_w47_netext_init(kira_w47_netext_policy_t *pol,
                         const char *app_id,
                         const char *bind_iface,
                         uint32_t netns_id,
                         uint8_t killswitch) {
    if (!pol || !app_id || !bind_iface) {
        return -EINVAL;
    }

    size_t app_len = 0U;
    size_t iface_len = 0U;
    if (!w47_is_valid_app_id(app_id, &app_len) ||
        !w47_is_valid_iface(bind_iface, &iface_len)) {
        return -EINVAL;
    }

    memset(pol, 0, sizeof(*pol));
    memcpy(pol->app_id, app_id, app_len);
    pol->app_id[app_len] = '\0';
    memcpy(pol->bind_iface, bind_iface, iface_len);
    pol->bind_iface[iface_len] = '\0';

    pol->netns_id = netns_id;
    pol->state = (uint8_t)KIRA_W47_VPN_DOWN;
    pol->killswitch_enabled = killswitch ? 1U : 0U;
    pol->allow_lan_bypass = 0U;
    pol->dropped_packets = 0U;
    return 0;
}

/*
 * Contract: kira_w47_netext_on_tunnel_event
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_w47_netext_on_tunnel_event(kira_w47_netext_policy_t *pol,
                                    uint8_t new_state) {
    if (!pol || new_state > (uint8_t)KIRA_W47_VPN_KILLSWITCH_LOCKED) {
        return -EINVAL;
    }

    if (pol->killswitch_enabled != 0U &&
        pol->state == (uint8_t)KIRA_W47_VPN_UP &&
        new_state == (uint8_t)KIRA_W47_VPN_DOWN) {
        pol->state = (uint8_t)KIRA_W47_VPN_KILLSWITCH_LOCKED;
        return 0;
    }

    pol->state = new_state;
    return 0;
}

/*
 * Contract: kira_w47_netext_eval_egress
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_w47_netext_eval_egress(kira_w47_netext_policy_t *pol,
                                const char *egress_iface,
                                uint8_t is_lan) {
    if (!pol) {
        return -EINVAL;
    }

    size_t iface_len = 0U;
    if (!w47_is_valid_iface(egress_iface, &iface_len)) {
        pol->dropped_packets++;
        return -EPERM;
    }

    if (pol->state == (uint8_t)KIRA_W47_VPN_UP &&
        pol->bind_iface[0] != '\0' &&
        strcmp(egress_iface, pol->bind_iface) == 0) {
        return 0;
    }

    if (pol->allow_lan_bypass != 0U &&
        is_lan != 0U &&
        pol->state != (uint8_t)KIRA_W47_VPN_KILLSWITCH_LOCKED) {
        return 0;
    }

    pol->dropped_packets++;
    return -EPERM;
}

/*
 * Contract: kira_w47_netext_vpn_selftest
 *   requires:   true.
 *   ensures:    runs deterministic self-test suite; returns 0 on pass or negative error code.
 *   terminates: always (fixed finite test sequence).
 *   effects:    allocates/operates on temporary local test state.
 */
int kira_w47_netext_vpn_selftest(void) {
    kira_w47_netext_policy_t pol;

    /* 1. Reject invalid interface names and app IDs (shell metachars, overflow, empty) */
    if (kira_w47_netext_init(&pol, "com.kiraos.browser", "wg0;rm", 47U, 1U) != -EINVAL) {
        return -1;
    }
    if (kira_w47_netext_init(&pol, "com.kiraos.browser", "wg0|id", 47U, 1U) != -EINVAL) {
        return -2;
    }
    if (kira_w47_netext_init(&pol, "com.kiraos.browser", "iface_name_too_long_16", 47U, 1U) != -EINVAL) {
        return -3;
    }
    if (kira_w47_netext_init(&pol, "bad/app;id", "wg0", 47U, 1U) != -EINVAL) {
        return -4;
    }

    /* 2. Initialize valid per-app tunnel policy with kill-switch enabled */
    if (kira_w47_netext_init(&pol, "com.kiraos.browser", "wg0", 47U, 1U) != 0) {
        return -5;
    }
    if (pol.state != (uint8_t)KIRA_W47_VPN_DOWN || pol.dropped_packets != 0U) {
        return -6;
    }

    /* 3. Bring tunnel UP and verify normal wg0 traffic is allowed while eth0 bypass is blocked */
    if (kira_w47_netext_on_tunnel_event(&pol, (uint8_t)KIRA_W47_VPN_CONNECTING) != 0 ||
        pol.state != (uint8_t)KIRA_W47_VPN_CONNECTING) {
        return -7;
    }
    if (kira_w47_netext_on_tunnel_event(&pol, (uint8_t)KIRA_W47_VPN_UP) != 0 ||
        pol.state != (uint8_t)KIRA_W47_VPN_UP) {
        return -8;
    }
    if (kira_w47_netext_eval_egress(&pol, "wg0", 0U) != 0) {
        return -9;
    }
    if (kira_w47_netext_eval_egress(&pol, "eth0", 0U) != -EPERM) {
        return -10;
    }
    if (pol.dropped_packets != 1U) {
        return -11;
    }

    /* 4. Verify optional LAN bypass while UP (non-locked), still rejecting non-LAN eth0 */
    pol.allow_lan_bypass = 1U;
    if (kira_w47_netext_eval_egress(&pol, "eth0", 1U) != 0) {
        return -12;
    }
    if (kira_w47_netext_eval_egress(&pol, "eth0", 0U) != -EPERM ||
        pol.dropped_packets != 2U) {
        return -13;
    }

    /* 5. Simulate unexpected tunnel drop (UP -> DOWN): must auto-engage KILLSWITCH_LOCKED */
    if (kira_w47_netext_on_tunnel_event(&pol, (uint8_t)KIRA_W47_VPN_DOWN) != 0) {
        return -14;
    }
    if (pol.state != (uint8_t)KIRA_W47_VPN_KILLSWITCH_LOCKED) {
        return -15;
    }

    /* 6. Zero-leak verification under KILLSWITCH_LOCKED: wg0, eth0, and LAN all blocked */
    if (kira_w47_netext_eval_egress(&pol, "wg0", 0U) != -EPERM) {
        return -16;
    }
    if (kira_w47_netext_eval_egress(&pol, "eth0", 0U) != -EPERM) {
        return -17;
    }
    if (kira_w47_netext_eval_egress(&pol, "eth0", 1U) != -EPERM) {
        return -18;
    }
    if (pol.dropped_packets != 5U) {
        return -19;
    }

    return 0;
}
