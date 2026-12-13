#define _GNU_SOURCE

#include "kira_arg_sanitize.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static bool ascii_is_alpha(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool ascii_is_digit(unsigned char c) {
    return c >= '0' && c <= '9';
}

static bool ascii_is_alnum(unsigned char c) {
    return ascii_is_alpha(c) || ascii_is_digit(c);
}

static bool ascii_is_xdigit(unsigned char c) {
    return ascii_is_digit(c) ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static bool ascii_is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' ||
           c == '\r' || c == '\v' || c == '\f';
}

static unsigned char ascii_to_lower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static size_t bounded_strnlen(const char *s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static bool has_substr(const char *s, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > len) {
        return false;
    }
    for (size_t i = 0; i <= len - nlen; i++) {
        if (memcmp(s + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool starts_with_ci(const char *s, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) {
        return false;
    }
    for (size_t i = 0; i < plen; i++) {
        if (ascii_to_lower((unsigned char)s[i]) != ascii_to_lower((unsigned char)prefix[i])) {
            return false;
        }
    }
    return true;
}

static bool has_substr_ci(const char *s, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > len) {
        return false;
    }
    for (size_t i = 0; i <= len - nlen; i++) {
        bool match = true;
        for (size_t j = 0; j < nlen; j++) {
            if (ascii_to_lower((unsigned char)s[i + j]) !=
                ascii_to_lower((unsigned char)needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

static bool has_pct_nul(const char *s, size_t len) {
    if (len < 3) {
        return false;
    }
    for (size_t i = 0; i <= len - 3; i++) {
        if (s[i] == '%' && s[i + 1] == '0' && s[i + 2] == '0') {
            return true;
        }
    }
    return false;
}

/*
 * Detects percent-encoded NUL, dot-dot traversal (%2e%2e, .%2e, %2e.), and
 * percent-encoded backslash (%5c) smuggling.
 */
static bool has_pct_encoded_smuggling(const char *s, size_t len) {
    return has_pct_nul(s, len) ||
           has_substr_ci(s, len, "%2e%2e") ||
           has_substr_ci(s, len, ".%2e") ||
           has_substr_ci(s, len, "%2e.") ||
           has_substr_ci(s, len, "%2f") ||
           has_substr_ci(s, len, "%5c") ||
           has_substr_ci(s, len, "%2500") ||
           has_substr_ci(s, len, "%252e") ||
           has_substr_ci(s, len, "%252f") ||
           has_substr_ci(s, len, "%255c");
}

static bool is_path_sep(char c) {
    return c == '/' || c == '\\';
}

/*
 * Advance *pos to the next non-empty, non-"." path segment in s[0..len),
 * treating '/' and '\' equivalently. Returns true if a segment was found.
 */
static bool next_norm_path_seg(const char *s, size_t len, size_t *pos,
                               const char **seg_out, size_t *seg_len_out) {
    size_t i = *pos;
    while (i < len) {
        while (i < len && is_path_sep(s[i])) {
            i++;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && !is_path_sep(s[i])) {
            i++;
        }
        size_t slen = i - start;
        if (slen == 1U && s[start] == '.') {
            continue;
        }
        *pos = i;
        *seg_out = s + start;
        *seg_len_out = slen;
        return true;
    }
    *pos = len;
    return false;
}

static bool seg_eq_ci(const char *a, size_t alen, const char *b, size_t blen) {
    if (alen != blen) {
        return false;
    }
    for (size_t i = 0; i < alen; i++) {
        if (ascii_to_lower((unsigned char)a[i]) != ascii_to_lower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Segment-aware, case-insensitive path prefix matcher that normalizes repeated
 * separators, mixed '/' and '\', and '.' segments without fixed buffer limits.
 */
static bool matches_path_prefix_ci(const char *s, size_t len, const char *prefix) {
    size_t spos = 0;
    size_t ppos = 0;
    size_t plen = strlen(prefix);

    while (ppos < plen) {
        const char *pseg = NULL;
        size_t pseg_len = 0;
        if (!next_norm_path_seg(prefix, plen, &ppos, &pseg, &pseg_len)) {
            break;
        }
        const char *sseg = NULL;
        size_t sseg_len = 0;
        if (!next_norm_path_seg(s, len, &spos, &sseg, &sseg_len)) {
            return false;
        }
        if (!seg_eq_ci(sseg, sseg_len, pseg, pseg_len)) {
            return false;
        }
    }
    return true;
}

/*
 * Detects consecutive two-segment path sequences (e.g. Library/Keychains)
 * anywhere in s[0..len), ignoring repeated separators, backslashes, and '.'
 * segments.
 */
static bool has_norm_path_pair_ci(const char *s, size_t len,
                                  const char *first, const char *second) {
    size_t flen = strlen(first);
    size_t slen = strlen(second);
    size_t pos = 0;
    bool prev_matched = false;

    while (pos < len) {
        const char *seg = NULL;
        size_t seg_len = 0;
        if (!next_norm_path_seg(s, len, &pos, &seg, &seg_len)) {
            break;
        }
        if (prev_matched && seg_eq_ci(seg, seg_len, second, slen)) {
            return true;
        }
        prev_matched = seg_eq_ci(seg, seg_len, first, flen);
    }
    return false;
}

/*
 * Detects protected macOS, iOS, Windows, Android, and Linux system/credential
 * paths (case-insensitive, normalized for leading/repeated separators,
 * backslashes, Windows drive prefixes, and '.' segments).
 */
static bool is_protected_os_path_n(const char *s, size_t len) {
    static const char *const k_protected_prefixes[] = {
        /* macOS / iOS SIP, Keychains, and mobile sandbox */
        "System/Library",
        "System/Volumes",
        "private/var/mobile/Library/Keychains",
        "private/var/mobile",
        "private/var/db",
        "private/etc",
        "Library/Keychains",
        "var/mobile/Library/Keychains",
        "var/Keychains",
        /* Android system & private app data */
        "data/data",
        "data/user",
        "data/system",
        "system/bin",
        "system/xbin",
        "vendor/bin",
        "apex/",
        /* Linux sensitive kernel/credential paths */
        "etc/shadow",
        "etc/passwd",
        "etc/sudoers",
        "proc/self",
        "proc/thread-self",
        "sys/kernel",
        "dev/mem",
        "dev/kmem",
        "root/.ssh",
        /* Windows system directories */
        "Windows/System32",
        "Windows/SysWOW64",
        "Windows/NTDS",
        "System Volume Information"
    };

    if (s == NULL || len == 0) {
        return false;
    }

    /* Skip leading path separators and optional Windows drive prefix (e.g. C:\) */
    size_t off = 0;
    while (off < len && is_path_sep(s[off])) {
        off++;
    }
    if (len - off >= 3U &&
        ascii_is_alpha((unsigned char)s[off]) &&
        s[off + 1U] == ':' &&
        is_path_sep(s[off + 2U])) {
        off += 3U;
    }
    const char *norm = s + off;
    size_t norm_len = len - off;
    if (norm_len == 0) {
        return false;
    }

    for (size_t i = 0; i < sizeof(k_protected_prefixes) / sizeof(k_protected_prefixes[0]); i++) {
        if (matches_path_prefix_ci(norm, norm_len, k_protected_prefixes[i])) {
            return true;
        }
    }

    /* Catch nested macOS/iOS user Keychain paths (e.g. Users/alice/Library/Keychains/...) */
    if (has_norm_path_pair_ci(norm, norm_len, "Library", "Keychains")) {
        return true;
    }

    return false;
}

int kira_arg_is_protected_os_path(const char *path) {
    if (path == NULL) {
        return 1;
    }
    return is_protected_os_path_n(path, strlen(path)) ? 1 : 0;
}

static bool is_windows_reserved_device_seg(const char *seg, size_t seg_len) {
    if (seg_len == 0) {
        return false;
    }

    /* Windows matches reserved device names before the first '.' (ignoring trailing spaces) */
    size_t base_len = seg_len;
    for (size_t i = 0; i < seg_len; i++) {
        if (seg[i] == '.') {
            base_len = i;
            break;
        }
    }
    while (base_len > 0 && seg[base_len - 1] == ' ') {
        base_len--;
    }

    if (base_len == 3) {
        if (starts_with_ci(seg, 3, "CON") ||
            starts_with_ci(seg, 3, "PRN") ||
            starts_with_ci(seg, 3, "AUX") ||
            starts_with_ci(seg, 3, "NUL")) {
            return true;
        }
    } else if (base_len == 4) {
        unsigned char d = (unsigned char)seg[3];
        if (d >= '1' && d <= '9') {
            if (starts_with_ci(seg, 3, "COM") || starts_with_ci(seg, 3, "LPT")) {
                return true;
            }
        }
    }

    return false;
}

/*
 * Detects Windows UNC prefixes (\\server\share, //server/share), Windows
 * drive-letter roots (C:/, C:\, C:), and NTFS Alternate Data Stream smuggling
 * (:stream, ::$DATA, :$DATA, :Zone.Identifier).
 */
static bool has_windows_unc_or_ads(const char *s, size_t len, bool strict_colon) {
    if (len >= 2 && ((s[0] == '\\' && s[1] == '\\') || (s[0] == '/' && s[1] == '/'))) {
        return true;
    }

    if (strict_colon && memchr(s, ':', len) != NULL) {
        return true;
    }

    /* Windows drive prefix: C:, C:/..., C:\... */
    if (len >= 2 && ascii_is_alpha((unsigned char)s[0]) && s[1] == ':') {
        if (len == 2 || is_path_sep(s[2])) {
            return true;
        }
    }

    /* Explicit NTFS ADS markers */
    if (has_substr(s, len, "::") ||
        has_substr(s, len, ":$") ||
        has_substr_ci(s, len, ":zone.identifier")) {
        return true;
    }

    /* Catch <filename>.<ext>:<stream> without breaking key=val:2 or host.com:8080 */
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || is_path_sep(s[i])) {
            bool saw_dot = false;
            for (size_t j = seg_start; j < i; j++) {
                if (s[j] == '.') {
                    saw_dot = true;
                } else if (s[j] == ':' && saw_dot) {
                    if (j + 1 >= i) {
                        return true;
                    }
                    unsigned char next = (unsigned char)s[j + 1];
                    if (ascii_is_alpha(next) || next == '_' || next == '$') {
                        return true;
                    }
                }
            }
            seg_start = i + 1;
        }
    }

    return false;
}

static bool is_shell_metachar(unsigned char c) {
    switch (c) {
        case '`':
        case '$':
        case ';':
        case '|':
        case '&':
        case '>':
        case '<':
        case '\\':
        case '(':
        case ')':
            return true;
        default:
            return false;
    }
}

static bool is_blocked_ipv4_bytes(const uint8_t b[4]) {
    uint8_t a = b[0];
    uint8_t c = b[1];

    /* 0.0.0.0/8 ("This network") */
    if (a == 0) {
        return true;
    }
    /* 10.0.0.0/8 (RFC1918) */
    if (a == 10) {
        return true;
    }
    /* 100.64.0.0/10 (CGNAT RFC6598: 100.64.0.0 - 100.127.255.255) */
    if (a == 100 && (c & 0xC0U) == 64U) {
        return true;
    }
    /* 127.0.0.0/8 (Loopback) */
    if (a == 127) {
        return true;
    }
    /* 169.254.0.0/16 (Link-local / cloud metadata) */
    if (a == 169 && c == 254) {
        return true;
    }
    /* 172.16.0.0/12 (RFC1918: 172.16.0.0 - 172.31.255.255) */
    if (a == 172 && (c & 0xF0U) == 16U) {
        return true;
    }
    /* 192.168.0.0/16 (RFC1918) */
    if (a == 192 && c == 168) {
        return true;
    }
    /* 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved / Broadcast) */
    if (a >= 224) {
        return true;
    }
    return false;
}

static bool is_blocked_ipv6_bytes(const uint8_t b[16]) {
    bool first8_zero = true;
    for (int i = 0; i < 8; i++) {
        if (b[i] != 0) {
            first8_zero = false;
            break;
        }
    }
    bool first10_zero = first8_zero && b[8] == 0 && b[9] == 0;

    /* IPv4-mapped IPv6 (::ffff:0:0/96): normalize to IPv4 and check */
    if (first10_zero && b[10] == 0xFFU && b[11] == 0xFFU) {
        return is_blocked_ipv4_bytes(&b[12]);
    }

    /* IPv4-translated IPv6 (::ffff:0:0:0/96, RFC2765): check embedded IPv4 */
    if (first8_zero && b[8] == 0xFFU && b[9] == 0xFFU && b[10] == 0 && b[11] == 0) {
        return is_blocked_ipv4_bytes(&b[12]);
    }

    /* :: (unspecified) and ::1 (loopback) */
    if (first10_zero && b[10] == 0 && b[11] == 0) {
        bool b12_14_zero = (b[12] == 0 && b[13] == 0 && b[14] == 0);
        if (b12_14_zero && (b[15] == 0 || b[15] == 1)) {
            return true;
        }
        /* Deprecated IPv4-compatible IPv6 (::x.x.x.x): check embedded IPv4 */
        return is_blocked_ipv4_bytes(&b[12]);
    }

    /* NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48) */
    if (b[0] == 0x00U && b[1] == 0x64U && b[2] == 0xFFU && b[3] == 0x9BU) {
        if (b[4] == 0x00U && b[5] == 0x01U) {
            return true;
        }
        bool mid_zero = true;
        for (int i = 4; i < 12; i++) {
            if (b[i] != 0) {
                mid_zero = false;
                break;
            }
        }
        if (mid_zero) {
            return is_blocked_ipv4_bytes(&b[12]);
        }
    }

    /* 6to4 prefix (2002::/16): check embedded IPv4 in bytes 2..5 */
    if (b[0] == 0x20U && b[1] == 0x02U) {
        if (is_blocked_ipv4_bytes(&b[2])) {
            return true;
        }
    }

    /* Link-local fe80::/10 (fe80:: - febf::) */
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) {
        return true;
    }

    /* Deprecated site-local fec0::/10 */
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0xC0U) {
        return true;
    }

    /* Unique Local Address (ULA) fc00::/7 (fc00:: - fdff::) */
    if ((b[0] & 0xFEU) == 0xFCU) {
        return true;
    }

    /* Multicast ff00::/8 */
    if (b[0] == 0xFFU) {
        return true;
    }

    return false;
}

int kira_arg_is_blocked_ip_str(const char *ip_str) {
    if (ip_str == NULL || ip_str[0] == '\0') {
        return 1;
    }

    struct in_addr v4;
    if (inet_pton(AF_INET, ip_str, &v4) == 1) {
        const uint8_t *bytes = (const uint8_t *)&v4.s_addr;
        return is_blocked_ipv4_bytes(bytes) ? 1 : 0;
    }

    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip_str, &v6) == 1) {
        return is_blocked_ipv6_bytes(v6.s6_addr) ? 1 : 0;
    }

    /* Invalid IP string -> fail closed (blocked) */
    return 1;
}

static bool has_control_char(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

static bool is_safe_exec_char(unsigned char c) {
    if (ascii_is_alnum(c)) {
        return true;
    }
    switch (c) {
        case '.':
        case '_':
        case '-':
        case '/':
        case ':':
        case '=':
        case ',':
        case '+':
        case '@':
        case '%':
            return true;
        default:
            return false;
    }
}

static int validate_exec(const char *raw, size_t len) {
    if (len == 0 || has_control_char(raw, len)) {
        return -1;
    }

    /* Reject absolute paths in exec basename/arg sink */
    if (raw[0] == '/') {
        return -1;
    }

    /* Reject shell metacharacters & non-allowlisted chars */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (!is_safe_exec_char(c)) {
            return -1;
        }
    }

    /* Reject traversal, percent-encoded NUL/traversal, UNC/ADS, and protected OS paths */
    if (has_substr(raw, len, "..") ||
        has_pct_encoded_smuggling(raw, len) ||
        has_windows_unc_or_ads(raw, len, false) ||
        is_protected_os_path_n(raw, len)) {
        return -1;
    }

    /*
     * Reject leading "--" option injection unless strictly a clean long flag
     * (--[A-Za-z][A-Za-z0-9-]*, no bare "--", no "=" payload injection, no "/").
     */
    if (len >= 2 && raw[0] == '-' && raw[1] == '-') {
        if (len == 2 || len > 48) {
            return -1;
        }
        if (!ascii_is_alpha((unsigned char)raw[2])) {
            return -1;
        }
        for (size_t i = 3; i < len; i++) {
            unsigned char c = (unsigned char)raw[i];
            if (!ascii_is_alnum(c) && c != '-') {
                return -1;
            }
        }
    }

    return 0;
}

static int validate_path(const char *raw, size_t len) {
    if (len == 0 || has_control_char(raw, len)) {
        return -1;
    }

    /* Reject leading '/' and tilde home-directory expansion */
    if (raw[0] == '/' || raw[0] == '~') {
        return -1;
    }

    /* Reject backslashes, Windows UNC, drive prefixes, and NTFS ADS ':' */
    if (memchr(raw, '\\', len) != NULL ||
        has_windows_unc_or_ads(raw, len, true) ||
        has_pct_encoded_smuggling(raw, len)) {
        return -1;
    }

    /* Reject shell command substitution and redirection metacharacters in paths */
    for (size_t i = 0; i < len; i++) {
        if (is_shell_metachar((unsigned char)raw[i])) {
            return -1;
        }
    }

    /* Reject protected macOS, iOS, Windows, Android, and Linux paths */
    if (is_protected_os_path_n(raw, len)) {
        return -1;
    }

    /* Reject any ".." traversal component or Windows reserved device segment */
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && raw[i] != '/') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == 2 && raw[start] == '.' && raw[start + 1] == '.') {
            return -1;
        }
        if (is_windows_reserved_device_seg(raw + start, seg_len)) {
            return -1;
        }
        if (i < len && raw[i] == '/') {
            i++;
        }
    }

    return 0;
}

static int validate_sql(const char *raw, size_t len) {
    if (len == 0 || has_control_char(raw, len) || has_pct_nul(raw, len)) {
        return -1;
    }

    /* Reject stacked queries ';' and shell command substitution */
    if (memchr(raw, ';', len) != NULL ||
        memchr(raw, '`', len) != NULL ||
        has_substr(raw, len, "$(") ||
        has_substr(raw, len, "&&")) {
        return -1;
    }

    /* Reject SQL line and block comments */
    if (has_substr(raw, len, "--") ||
        has_substr(raw, len, "/*") ||
        has_substr(raw, len, "*/")) {
        return -1;
    }

    return 0;
}

static bool ends_with_str(const char *s, size_t len, const char *suffix) {
    size_t slen = strlen(suffix);
    if (len < slen) {
        return false;
    }
    return memcmp(s + (len - slen), suffix, slen) == 0;
}

static bool validate_port_str(const char *p, size_t len) {
    if (len == 0 || len > 5) {
        return false;
    }
    unsigned int port = 0;
    for (size_t i = 0; i < len; i++) {
        if (!ascii_is_digit((unsigned char)p[i])) {
            return false;
        }
        port = port * 10U + (unsigned int)(p[i] - '0');
    }
    return port >= 1U && port <= 65535U;
}

/*
 * Detects obfuscated numeric IPv4 forms (e.g., decimal "2130706433",
 * hex "0x7f000001", octal "0177.0.0.1", shorthand "127.1") where every
 * dot-separated label is purely numeric (decimal or 0x-hex).
 */
static bool is_obfuscated_numeric_host(const char *host, size_t len) {
    if (len == 0) {
        return false;
    }
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && host[i] != '.') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == 0) {
            return false;
        }
        if (seg_len > 2 && host[start] == '0' && host[start + 1] == 'x') {
            for (size_t j = start + 2; j < start + seg_len; j++) {
                if (!ascii_is_xdigit((unsigned char)host[j])) {
                    return false;
                }
            }
        } else {
            for (size_t j = start; j < start + seg_len; j++) {
                if (!ascii_is_digit((unsigned char)host[j])) {
                    return false;
                }
            }
        }
        if (i < len && host[i] == '.') {
            i++;
        }
    }
    return true;
}

static int validate_url(const char *raw, size_t len) {
    if (len == 0 || has_control_char(raw, len) || has_pct_nul(raw, len)) {
        return -1;
    }

    /* Reject shell command substitution and invalid RFC 3986 angle/backtick chars */
    if (memchr(raw, '`', len) != NULL ||
        memchr(raw, '<', len) != NULL ||
        memchr(raw, '>', len) != NULL ||
        has_substr(raw, len, "$(")) {
        return -1;
    }

    /* Reject whitespace anywhere in URL */
    for (size_t i = 0; i < len; i++) {
        if (ascii_is_space((unsigned char)raw[i])) {
            return -1;
        }
    }

    /* Require https:// or http:// scheme */
    size_t scheme_len = 0;
    if (starts_with_ci(raw, len, "https://")) {
        scheme_len = 8;
    } else if (starts_with_ci(raw, len, "http://")) {
        scheme_len = 7;
    } else {
        return -1;
    }

    /* Extract authority up to '/', '?', '#' or end */
    const char *auth = raw + scheme_len;
    size_t rem = len - scheme_len;
    size_t auth_len = 0;
    while (auth_len < rem &&
           auth[auth_len] != '/' &&
           auth[auth_len] != '?' &&
           auth[auth_len] != '#') {
        auth_len++;
    }
    if (auth_len == 0) {
        return -1;
    }

    /* Reject credentials (user@host) and backslash authority confusion */
    if (memchr(auth, '@', auth_len) != NULL ||
        memchr(auth, '\\', auth_len) != NULL) {
        return -1;
    }

    /* Bracketed IPv6 literal host */
    if (auth[0] == '[') {
        const char *close = memchr(auth, ']', auth_len);
        if (close == NULL) {
            return -1;
        }
        size_t ip_len = (size_t)(close - (auth + 1));
        if (ip_len == 0 || ip_len >= 128) {
            return -1;
        }

        size_t after_idx = (size_t)(close - auth) + 1;
        if (after_idx < auth_len) {
            if (auth[after_idx] != ':') {
                return -1;
            }
            if (!validate_port_str(auth + after_idx + 1, auth_len - after_idx - 1)) {
                return -1;
            }
        }

        char ip_buf[128];
        memcpy(ip_buf, auth + 1, ip_len);
        ip_buf[ip_len] = '\0';

        /* Must be a valid, non-blocked IPv6 (including ::ffff:x.x.x.x) */
        struct in6_addr v6;
        if (inet_pton(AF_INET6, ip_buf, &v6) != 1) {
            return -1;
        }
        if (kira_arg_is_blocked_ip_str(ip_buf) != 0) {
            return -1;
        }
        return 0;
    }

    /* Non-bracketed host: reject stray brackets */
    if (memchr(auth, '[', auth_len) != NULL ||
        memchr(auth, ']', auth_len) != NULL) {
        return -1;
    }

    /* Split optional :port */
    const char *colon = memchr(auth, ':', auth_len);
    size_t host_len = auth_len;
    if (colon != NULL) {
        host_len = (size_t)(colon - auth);
        size_t port_len = auth_len - host_len - 1;
        /* Reject multiple colons (unbracketed IPv6) or invalid port */
        if (memchr(colon + 1, ':', port_len) != NULL) {
            return -1;
        }
        if (!validate_port_str(colon + 1, port_len)) {
            return -1;
        }
    }

    if (host_len == 0 || host_len >= 256) {
        return -1;
    }

    /* Lowercase copy of host and validate allowed characters */
    char host_lc[256];
    for (size_t i = 0; i < host_len; i++) {
        unsigned char c = (unsigned char)auth[i];
        if (!ascii_is_alnum(c) && c != '.' && c != '-') {
            return -1;
        }
        host_lc[i] = (char)ascii_to_lower(c);
    }
    host_lc[host_len] = '\0';

    /* Strip trailing FQDN dot(s) before suffix checks */
    size_t norm_len = host_len;
    while (norm_len > 0 && host_lc[norm_len - 1] == '.') {
        norm_len--;
    }
    if (norm_len == 0 || host_lc[0] == '.' || host_lc[0] == '-' ||
        has_substr(host_lc, norm_len, "..")) {
        return -1;
    }
    host_lc[norm_len] = '\0';

    /* Reject localhost, ip6-localhost/loopback, .localhost, .local, .internal */
    if (strcmp(host_lc, "localhost") == 0 ||
        strcmp(host_lc, "ip6-localhost") == 0 ||
        strcmp(host_lc, "ip6-loopback") == 0 ||
        ends_with_str(host_lc, norm_len, ".localhost") ||
        strcmp(host_lc, "local") == 0 ||
        ends_with_str(host_lc, norm_len, ".local") ||
        strcmp(host_lc, "internal") == 0 ||
        ends_with_str(host_lc, norm_len, ".internal") ||
        strcmp(host_lc, "metadata.goog") == 0 ||
        ends_with_str(host_lc, norm_len, ".metadata.goog")) {
        return -1;
    }

    /* Check canonical IPv4 literal */
    struct in_addr v4;
    if (inet_pton(AF_INET, host_lc, &v4) == 1) {
        if (kira_arg_is_blocked_ip_str(host_lc) != 0) {
            return -1;
        }
        return 0;
    }

    /* Reject obfuscated numeric IPv4 encodings (decimal/hex/octal/shorthand) */
    if (is_obfuscated_numeric_host(host_lc, norm_len)) {
        return -1;
    }

    return 0;
}

int kira_arg_sanitize_sink_n(kira_sink_t sink, const char *raw, size_t raw_len,
                             char *out, size_t cap) {
    if (raw == NULL || out == NULL || cap == 0) {
        if (out != NULL && cap > 0) {
            out[0] = '\0';
        }
        return -1;
    }

    if (raw_len == 0 || raw_len >= cap) {
        out[0] = '\0';
        return -1;
    }

    /* Reject embedded NUL bytes anywhere within the caller-supplied span */
    if (memchr(raw, '\0', raw_len) != NULL) {
        out[0] = '\0';
        return -1;
    }

    int rc = -1;
    switch (sink) {
        case KIRA_SINK_EXEC:
            rc = validate_exec(raw, raw_len);
            break;
        case KIRA_SINK_PATH:
            rc = validate_path(raw, raw_len);
            break;
        case KIRA_SINK_SQL:
            rc = validate_sql(raw, raw_len);
            break;
        case KIRA_SINK_URL:
            rc = validate_url(raw, raw_len);
            break;
        default:
            out[0] = '\0';
            return -1;
    }

    if (rc != 0) {
        out[0] = '\0';
        return -1;
    }

    memmove(out, raw, raw_len);
    out[raw_len] = '\0';
    return 0;
}

int kira_arg_sanitize_sink(kira_sink_t sink, const char *raw, char *out, size_t cap) {
    if (raw == NULL || out == NULL || cap == 0) {
        if (out != NULL && cap > 0) {
            out[0] = '\0';
        }
        return -1;
    }

    size_t len = bounded_strnlen(raw, cap);
    if (len == 0 || len >= cap) {
        out[0] = '\0';
        return -1;
    }

    return kira_arg_sanitize_sink_n(sink, raw, len, out, cap);
}

int kira_arg_sanitize_is_privileged_tool(const char *tool_name) {
    static const char *const k_privileged_tools[] = {
        "exec",
        "write_file",
        "pkg_install",
        "sysctl_set",
        "ota_apply",
        "firewall_rule",
        "env",
        "xargs",
        "awk"
    };

    if (tool_name == NULL || tool_name[0] == '\0') {
        return 0;
    }

    const char *base = tool_name;
    const char *slash = strrchr(tool_name, '/');
    const char *bslash = strrchr(tool_name, '\\');
    const char *sep = slash;
    if (bslash != NULL && (sep == NULL || bslash > sep)) {
        sep = bslash;
    }
    if (sep != NULL) {
        base = sep + 1;
    }
    if (base[0] == '\0') {
        return 0;
    }

    for (size_t i = 0; i < sizeof(k_privileged_tools) / sizeof(k_privileged_tools[0]); i++) {
        if (strcmp(base, k_privileged_tools[i]) == 0) {
            return 1;
        }
    }

    return 0;
}

int kira_arg_sanitize_sink_tainted(uint64_t taint_mask, uint32_t arg_index, const char *tool_name) {
    if (kira_arg_sanitize_is_privileged_tool(tool_name) != 1) {
        return 0;
    }
    if (arg_index >= 64U) {
        return -1;
    }
    if ((taint_mask & (1ULL << arg_index)) != 0ULL) {
        return -1;
    }
    return 0;
}

int kira_arg_reject_control_and_traversal(const char *arg, size_t max_len) {
    if (arg == NULL) {
        return -1;
    }

    unsigned char prev = 0;
    size_t i = 0;
    while (arg[i] != '\0') {
        if (i >= max_len) {
            return -1;
        }

        unsigned char c = (unsigned char)arg[i];

        /* Reject ASCII control characters (< 0x20 or 0x7F, incl. \r, \n, \x1b) */
        if (c < 0x20U || c == 0x7FU) {
            return -1;
        }

        /* Reject leading tilde home-directory expansion */
        if (i == 0 && c == '~') {
            return -1;
        }

        /* Reject ".." traversal sequence */
        if (c == '.' && prev == '.') {
            return -1;
        }

        /* Reject shell metacharacters: `, $, ;, |, &, >, <, \, (, ) */
        if (is_shell_metachar(c)) {
            return -1;
        }

        prev = c;
        i++;
    }

    if (i > 0) {
        if (has_pct_encoded_smuggling(arg, i) ||
            has_windows_unc_or_ads(arg, i, false) ||
            is_protected_os_path_n(arg, i)) {
            return -1;
        }
    }

    return 0;
}

static bool is_strict_shell_metachar(unsigned char c) {
    switch (c) {
        case ';':
        case '|':
        case '&':
        case '`':
        case '$':
        case '<':
        case '>':
            return true;
        default:
            return false;
    }
}

int kira_arg_sanitize_strict(const char *arg, size_t max_len) {
    if (arg == NULL || arg[0] == '\0' || max_len == 0U) {
        return -1;
    }

    unsigned char prev = 0U;
    size_t i = 0U;
    while (arg[i] != '\0') {
        if (i >= max_len) {
            return -1;
        }

        unsigned char c = (unsigned char)arg[i];
        if (c < 0x20U || c == 0x7FU) {
            return -1;
        }
        if (is_strict_shell_metachar(c)) {
            return -1;
        }
        if (c == '.' && prev == '.') {
            return -1;
        }

        prev = c;
        i++;
    }

    return 0;
}

int kira_arg_sanitize_strict_selftest(void) {
    /* Valid arguments */
    if (kira_arg_sanitize_strict("status", 64U) != 0 ||
        kira_arg_sanitize_strict("docs/report-2026.txt", 64U) != 0 ||
        kira_arg_sanitize_strict("hello world", 64U) != 0 ||
        kira_arg_sanitize_strict("abcd", 4U) != 0 ||
        kira_arg_sanitize_strict("a.b", 64U) != 0) {
        return -1;
    }

    /* Reject NULL, empty, and length > max_len */
    if (kira_arg_sanitize_strict(NULL, 64U) != -1 ||
        kira_arg_sanitize_strict("", 64U) != -1 ||
        kira_arg_sanitize_strict("", 0U) != -1 ||
        kira_arg_sanitize_strict("a", 0U) != -1 ||
        kira_arg_sanitize_strict("abcde", 4U) != -1) {
        return -1;
    }

    /* Reject control bytes (< 0x20 or 0x7F) */
    if (kira_arg_sanitize_strict("\x01", 64U) != -1 ||
        kira_arg_sanitize_strict("tab\there", 64U) != -1 ||
        kira_arg_sanitize_strict("line1\nline2", 64U) != -1 ||
        kira_arg_sanitize_strict("line1\rline2", 64U) != -1 ||
        kira_arg_sanitize_strict("\x1b[31mred", 64U) != -1 ||
        kira_arg_sanitize_strict("del\x7f" "char", 64U) != -1) {
        return -1;
    }

    /* Reject shell metacharacters (';', '|', '&', '`', '$', '<', '>') */
    static const char *const k_strict_meta[] = {
        "a;b",
        "a|b",
        "a&b",
        "`id`",
        "$HOME",
        "a<in",
        "a>out"
    };
    for (size_t i = 0U; i < sizeof(k_strict_meta) / sizeof(k_strict_meta[0]); i++) {
        if (kira_arg_sanitize_strict(k_strict_meta[i], 64U) != -1) {
            return -1;
        }
    }

    /* Reject ".." path traversal sequences */
    static const char *const k_strict_traversal[] = {
        "..",
        "../etc/passwd",
        "safe/../../escape",
        "foo..bar"
    };
    for (size_t i = 0U; i < sizeof(k_strict_traversal) / sizeof(k_strict_traversal[0]); i++) {
        if (kira_arg_sanitize_strict(k_strict_traversal[i], 64U) != -1) {
            return -1;
        }
    }

    return 0;
}

int kira_arg_sanitize_selftest(void) {
    char out[256];

    /* Valid cross-OS arguments */
    if (kira_arg_reject_control_and_traversal("status", 64) != 0) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("docs/report-2026.txt", 64) != 0) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("key=val_1:2,3+4@5%6", 64) != 0) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("example.com:8080", 64) != 0) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("abcd", 4) != 0) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("", 0) != 0) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/report.txt", out, sizeof(out)) != 0 ||
        strcmp(out, "docs/report.txt") != 0) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_PATH, "file..v1.log", out, sizeof(out)) != 0 ||
        strcmp(out, "file..v1.log") != 0) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_EXEC, "models/v0.1.0.bin", out, sizeof(out)) != 0) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/api/v1?q=1", out, sizeof(out)) != 0) {
        return -1;
    }

    /* NULL and length > max_len */
    if (kira_arg_reject_control_and_traversal(NULL, 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("abcde", 4) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("a", 0) != -1) {
        return -1;
    }

    /* Embedded NUL and ASCII control characters (< 0x20 and 0x7F) */
    {
        static const char k_nul_path[] = "docs/ok.txt\0.exe";
        static const char k_nul_exec[] = "status\0;id";
        if (kira_arg_sanitize_sink_n(KIRA_SINK_PATH, k_nul_path, sizeof(k_nul_path) - 1,
                                     out, sizeof(out)) != -1 || out[0] != '\0') {
            return -1;
        }
        if (kira_arg_sanitize_sink_n(KIRA_SINK_EXEC, k_nul_exec, sizeof(k_nul_exec) - 1,
                                     out, sizeof(out)) != -1 || out[0] != '\0') {
            return -1;
        }
    }
    if (kira_arg_reject_control_and_traversal("line1\nline2", 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("line1\rline2", 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("\x1b[31mred", 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("tab\there", 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("del\x7f" "char", 64) != -1) {
        return -1;
    }
    if (kira_arg_reject_control_and_traversal("docs/report%00.txt", 64) != -1) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/report%00.txt", out, sizeof(out)) != -1) {
        return -1;
    }

    /* Cross-OS traversal (../, ..\, encoded %2e%2e, leading ~) */
    static const char *const k_traversal_cases[] = {
        "..",
        "../etc/passwd",
        "..\\Windows\\System32\\cmd.exe",
        "safe/../../escape",
        "safe\\..\\..\\escape",
        "docs/%2e%2e/secret",
        "docs/.%2e/secret",
        "docs/%2e./secret",
        "docs/%5csecret",
        "~/.ssh/id_rsa"
    };
    for (size_t i = 0; i < sizeof(k_traversal_cases) / sizeof(k_traversal_cases[0]); i++) {
        if (kira_arg_reject_control_and_traversal(k_traversal_cases[i], 128) != -1) {
            return -1;
        }
        if (kira_arg_sanitize_sink(KIRA_SINK_PATH, k_traversal_cases[i], out, sizeof(out)) != -1) {
            return -1;
        }
    }

    /* Windows UNC, drive-letter, and NTFS ADS smuggling */
    static const char *const k_windows_cases[] = {
        "\\\\fileserver\\share\\payload.dll",
        "\\\\?\\C:\\Windows\\System32\\cmd.exe",
        "\\\\.\\PhysicalDrive0",
        "//fileserver/share/secret.txt",
        "C:/Windows/System32/cmd.exe",
        "C:boot.ini",
        "docs/report.txt:hidden_stream",
        "docs/report.txt::$DATA",
        "docs/report.txt:$DATA",
        "docs/file.pdf:Zone.Identifier"
    };
    for (size_t i = 0; i < sizeof(k_windows_cases) / sizeof(k_windows_cases[0]); i++) {
        if (kira_arg_sanitize_sink(KIRA_SINK_PATH, k_windows_cases[i], out, sizeof(out)) != -1) {
            return -1;
        }
        if (strcmp(k_windows_cases[i], "C:boot.ini") != 0) {
            if (kira_arg_reject_control_and_traversal(k_windows_cases[i], 128) != -1) {
                return -1;
            }
        }
    }

    /* Windows reserved device names in PATH sink */
    static const char *const k_win_devices[] = {
        "CON",
        "docs/CON.txt",
        "nul",
        "logs/COM1.log",
        "LPT9"
    };
    for (size_t i = 0; i < sizeof(k_win_devices) / sizeof(k_win_devices[0]); i++) {
        if (kira_arg_sanitize_sink(KIRA_SINK_PATH, k_win_devices[i], out, sizeof(out)) != -1) {
            return -1;
        }
    }

    /* macOS, iOS, Android, Linux, and Windows protected OS paths */
    static const char *const k_protected_paths[] = {
        "/System/Library/CoreServices/SystemVersion.plist",
        "/SYSTEM/LIBRARY/LaunchDaemons/evil.plist",
        "System/Library/Frameworks/Security.framework",
        "/private/var/mobile/Library/Keychains/keychain-2.db",
        "/Private/Var/Mobile/Library/Keychains/keychain-2.db",
        "private/var/mobile/Library/Keychains/keychain-2.db",
        "/Library/Keychains/System.keychain",
        "Users/alice/Library/Keychains/login.keychain-db",
        "/data/data/com.android.providers.settings/databases/settings.db",
        "data/system/users/0/settings_secure.xml",
        "/etc/shadow",
        "/proc/self/environ",
        "Windows/System32/config/SAM"
    };
    for (size_t i = 0; i < sizeof(k_protected_paths) / sizeof(k_protected_paths[0]); i++) {
        if (kira_arg_is_protected_os_path(k_protected_paths[i]) != 1) {
            return -1;
        }
        if (kira_arg_reject_control_and_traversal(k_protected_paths[i], 128) != -1) {
            return -1;
        }
        if (kira_arg_sanitize_sink(KIRA_SINK_PATH, k_protected_paths[i], out, sizeof(out)) != -1) {
            return -1;
        }
    }

    /* Shell metacharacters and command substitution across sinks */
    static const char *const k_meta_cases[] = {
        "`id`",
        "$(whoami)",
        "ok;rm -rf /",
        "a|b",
        "a&b",
        "a&&id",
        "a>out",
        "a<in",
        "a\\b",
        "(id)"
    };
    for (size_t i = 0; i < sizeof(k_meta_cases) / sizeof(k_meta_cases[0]); i++) {
        if (kira_arg_reject_control_and_traversal(k_meta_cases[i], 64) != -1) {
            return -1;
        }
        if (kira_arg_sanitize_sink(KIRA_SINK_PATH, k_meta_cases[i], out, sizeof(out)) != -1) {
            return -1;
        }
        if (kira_arg_sanitize_sink(KIRA_SINK_EXEC, k_meta_cases[i], out, sizeof(out)) != -1) {
            return -1;
        }
    }

    /* Shell substitution in SQL and URL sinks */
    if (kira_arg_sanitize_sink(KIRA_SINK_SQL, "SELECT $(id)", out, sizeof(out)) != -1) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_SQL, "SELECT `id`", out, sizeof(out)) != -1) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/$(whoami)", out, sizeof(out)) != -1) {
        return -1;
    }
    if (kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/`id`", out, sizeof(out)) != -1) {
        return -1;
    }

    /* Windows backslash path normalization for privileged tool classification */
    if (kira_arg_sanitize_is_privileged_tool("C:\\Tools\\exec") != 1) {
        return -1;
    }

    /* Normalized protected-path, double-encoding, and reserved-device bypasses */
    if (kira_arg_is_protected_os_path("./etc/shadow") != 1 ||
        kira_arg_is_protected_os_path("etc//passwd") != 1 ||
        kira_arg_is_protected_os_path("System/./Library/CoreServices") != 1 ||
        kira_arg_is_protected_os_path("C:\\Windows\\System32\\cmd.exe") != 1 ||
        kira_arg_is_protected_os_path("Users/alice/Library//Keychains/login.keychain-db") != 1 ||
        kira_arg_sanitize_sink(KIRA_SINK_PATH, "./etc/shadow", out, sizeof(out)) != -1 ||
        kira_arg_sanitize_sink(KIRA_SINK_PATH, "etc//shadow", out, sizeof(out)) != -1 ||
        kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/%252e%252e/secret", out, sizeof(out)) != -1 ||
        kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/%2fetc/passwd", out, sizeof(out)) != -1 ||
        kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/CON .txt", out, sizeof(out)) != -1 ||
        kira_arg_sanitize_sink(KIRA_SINK_URL, "http://metadata.goog/computeMetadata/v1/", out, sizeof(out)) != -1) {
        return -1;
    }

    if (kira_arg_sanitize_strict_selftest() != 0) {
        return -1;
    }

    return 0;
}

int kira_arg_sanitize_w29_selftest(void) {
    return kira_arg_sanitize_selftest();
}
