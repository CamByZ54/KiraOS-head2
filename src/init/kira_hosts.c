#include "kira_hosts.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

static size_t trimmed_host_len(const char *s) {
    size_t len = strlen(s);
    while (len > 0 && s[len - 1] == '.') {
        len--;
    }
    return len;
}

static bool hostname_iequals(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    size_t la = trimmed_host_len(a);
    size_t lb = trimmed_host_len(b);
    if (la != lb || la == 0) {
        return false;
    }
    for (size_t i = 0; i < la; i++) {
        if (ascii_tolower(a[i]) != ascii_tolower(b[i])) {
            return false;
        }
    }
    return true;
}

static void set_error(kira_hosts_table_t *tbl, uint32_t line, const char *msg) {
    if (tbl == NULL) {
        return;
    }
    tbl->error_line = line;
    if (msg != NULL) {
        snprintf(tbl->error_msg, sizeof(tbl->error_msg), "%s", msg);
    } else {
        tbl->error_msg[0] = '\0';
    }
}

static void recompute_stats(kira_hosts_table_t *tbl) {
    tbl->sinkhole_count = 0;
    tbl->override_count = 0;
    tbl->ipv4_count = 0;
    tbl->ipv6_count = 0;

    for (size_t i = 0; i < tbl->count; i++) {
        const kira_hosts_entry_t *e = &tbl->entries[i];
        if (e->is_sinkhole) {
            tbl->sinkhole_count++;
        }
        if (e->source != KIRA_HOSTS_SRC_FILE) {
            tbl->override_count++;
        }
        if (e->addr.family == KIRA_HOSTS_AF_IPV4) {
            tbl->ipv4_count++;
        } else if (e->addr.family == KIRA_HOSTS_AF_IPV6) {
            tbl->ipv6_count++;
        }
    }
}

static bool is_horiz_space(char c) {
    return c == ' ' || c == '\t' || c == '\v' || c == '\f';
}

/* ------------------------------------------------------------------------- */
/* Pure C11 IPv4 / IPv6 parsing and RFC 5952 canonical formatting            */
/* ------------------------------------------------------------------------- */

static bool parse_ipv4_bytes(const char *str, size_t len, uint8_t out[4]) {
    if (str == NULL || len < 7 || len > 15) {
        return false;
    }

    size_t pos = 0;
    for (int part = 0; part < 4; part++) {
        if (pos >= len) {
            return false;
        }
        if (str[pos] < '0' || str[pos] > '9') {
            return false;
        }
        size_t start = pos;
        unsigned int val = 0;
        while (pos < len && str[pos] >= '0' && str[pos] <= '9') {
            val = val * 10U + (unsigned int)(str[pos] - '0');
            if (val > 255U) {
                return false;
            }
            pos++;
        }
        size_t digits = pos - start;
        if (digits == 0 || digits > 3) {
            return false;
        }
        /* Reject ambiguous leading zeros (e.g. "01") */
        if (digits > 1 && str[start] == '0') {
            return false;
        }
        out[part] = (uint8_t)val;

        if (part < 3) {
            if (pos >= len || str[pos] != '.') {
                return false;
            }
            pos++;
        }
    }

    return pos == len;
}

static int hex_digit(char c) {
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

static bool parse_ipv6_bytes(const char *str, size_t len, uint8_t out[16]) {
    if (str == NULL || len < 2) {
        return false;
    }

    uint16_t head[8];
    uint16_t tail[8];
    size_t head_len = 0;
    size_t tail_len = 0;
    bool seen_compress = false;

    size_t pos = 0;
    if (str[0] == ':') {
        if (len < 2 || str[1] != ':') {
            return false;
        }
        seen_compress = true;
        pos = 2;
        if (pos == len) {
            memset(out, 0, 16);
            return true;
        }
    }

    while (pos < len) {
        /* Check if remaining token is an embedded IPv4 address */
        size_t scan = pos;
        bool has_dot = false;
        while (scan < len && str[scan] != ':') {
            if (str[scan] == '.') {
                has_dot = true;
            }
            scan++;
        }

        if (has_dot) {
            /* Embedded IPv4 must be at the very end */
            if (scan != len) {
                return false;
            }
            uint8_t v4[4];
            if (!parse_ipv4_bytes(str + pos, len - pos, v4)) {
                return false;
            }
            uint16_t hi = (uint16_t)(((uint16_t)v4[0] << 8) | v4[1]);
            uint16_t lo = (uint16_t)(((uint16_t)v4[2] << 8) | v4[3]);
            if (seen_compress) {
                if (head_len + tail_len + 2 > 8) {
                    return false;
                }
                tail[tail_len++] = hi;
                tail[tail_len++] = lo;
            } else {
                if (head_len + 2 > 8) {
                    return false;
                }
                head[head_len++] = hi;
                head[head_len++] = lo;
            }
            pos = len;
            break;
        }

        /* Parse 1..4 hex digits */
        size_t digits = 0;
        uint32_t val = 0;
        while (pos < len && str[pos] != ':') {
            int d = hex_digit(str[pos]);
            if (d < 0 || digits >= 4) {
                return false;
            }
            val = (val << 4) | (uint32_t)d;
            digits++;
            pos++;
        }
        if (digits == 0) {
            return false;
        }

        if (seen_compress) {
            if (head_len + tail_len >= 8) {
                return false;
            }
            tail[tail_len++] = (uint16_t)val;
        } else {
            if (head_len >= 8) {
                return false;
            }
            head[head_len++] = (uint16_t)val;
        }

        if (pos == len) {
            break;
        }

        /* Must be ':' here */
        pos++;
        if (pos == len) {
            /* Trailing single ':' is invalid */
            return false;
        }
        if (str[pos] == ':') {
            if (seen_compress) {
                return false;
            }
            seen_compress = true;
            pos++;
            if (pos == len) {
                break;
            }
        }
    }

    uint16_t words[8];
    memset(words, 0, sizeof(words));

    if (seen_compress) {
        if (head_len + tail_len >= 8) {
            /* "::" must compress at least one 16-bit group */
            return false;
        }
        for (size_t i = 0; i < head_len; i++) {
            words[i] = head[i];
        }
        size_t tail_start = 8 - tail_len;
        for (size_t i = 0; i < tail_len; i++) {
            words[tail_start + i] = tail[i];
        }
    } else {
        if (head_len != 8) {
            return false;
        }
        for (size_t i = 0; i < 8; i++) {
            words[i] = head[i];
        }
    }

    for (size_t i = 0; i < 8; i++) {
        out[i * 2]     = (uint8_t)(words[i] >> 8);
        out[i * 2 + 1] = (uint8_t)(words[i] & 0xFFU);
    }
    return true;
}

static void format_ipv6_canonical(const uint8_t bytes[16],
                                  const char *zone,
                                  char *out,
                                  size_t out_size) {
    uint16_t w[8];
    for (size_t i = 0; i < 8; i++) {
        w[i] = (uint16_t)(((uint16_t)bytes[i * 2] << 8) | bytes[i * 2 + 1]);
    }

    /* Find longest run of >= 2 zero groups (RFC 5952) */
    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (w[i] == 0) {
            if (cur_start < 0) {
                cur_start = i;
                cur_len = 1;
            } else {
                cur_len++;
            }
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }

    char tmp[40];
    size_t pos = 0;
    for (int i = 0; i < 8; ) {
        if (i == best_start) {
            if (pos + 2 < sizeof(tmp)) {
                tmp[pos++] = ':';
                tmp[pos++] = ':';
            }
            i += best_len;
        } else {
            if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) {
                if (pos + 1 < sizeof(tmp)) {
                    tmp[pos++] = ':';
                }
            }
            int written = snprintf(tmp + pos, sizeof(tmp) - pos, "%x", (unsigned int)w[i]);
            if (written > 0 && (size_t)written < sizeof(tmp) - pos) {
                pos += (size_t)written;
            }
            i++;
        }
    }
    tmp[pos] = '\0';

    size_t out_pos = 0;
    for (size_t i = 0; i < pos && out_pos + 1 < out_size; i++) {
        out[out_pos++] = tmp[i];
    }
    if (zone != NULL && zone[0] != '\0' && out_pos + 1 < out_size) {
        out[out_pos++] = '%';
        for (size_t i = 0; zone[i] != '\0' && out_pos + 1 < out_size; i++) {
            out[out_pos++] = zone[i];
        }
    }
    if (out_size > 0) {
        out[out_pos] = '\0';
    }
}

/* ------------------------------------------------------------------------- */
/* Public address & hostname API                                             */
/* ------------------------------------------------------------------------- */

void kira_hosts_init(kira_hosts_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

int kira_hosts_parse_addr(const char *str, kira_hosts_addr_t *out) {
    if (str == NULL || out == NULL || str[0] == '\0') {
        return KIRA_HOSTS_ERR_INVALID;
    }

    kira_hosts_addr_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    /* Split optional IPv6 zone identifier (e.g. fe80::1%eth0) */
    const char *pct = strchr(str, '%');
    size_t addr_len = (pct != NULL) ? (size_t)(pct - str) : strlen(str);
    if (addr_len == 0 || addr_len >= KIRA_HOSTS_ADDR_STR_MAX) {
        return KIRA_HOSTS_ERR_BAD_ADDR;
    }

    if (pct != NULL) {
        const char *z = pct + 1;
        size_t zlen = strlen(z);
        if (zlen == 0 || zlen >= KIRA_HOSTS_ZONE_MAX) {
            return KIRA_HOSTS_ERR_BAD_ADDR;
        }
        for (size_t i = 0; i < zlen; i++) {
            unsigned char ch = (unsigned char)z[i];
            if (!(isalnum(ch) || ch == '-' || ch == '_' || ch == '.')) {
                return KIRA_HOSTS_ERR_BAD_ADDR;
            }
        }
        memcpy(tmp.zone, z, zlen + 1);
    }

    if (strchr(str, ':') == NULL) {
        /* Must be IPv4; zone ID is not valid on IPv4 */
        if (pct != NULL) {
            return KIRA_HOSTS_ERR_BAD_ADDR;
        }
        if (!parse_ipv4_bytes(str, addr_len, tmp.bytes)) {
            return KIRA_HOSTS_ERR_BAD_ADDR;
        }
        tmp.family = KIRA_HOSTS_AF_IPV4;
        snprintf(tmp.text, sizeof(tmp.text), "%u.%u.%u.%u",
                 (unsigned int)tmp.bytes[0], (unsigned int)tmp.bytes[1],
                 (unsigned int)tmp.bytes[2], (unsigned int)tmp.bytes[3]);
    } else {
        if (!parse_ipv6_bytes(str, addr_len, tmp.bytes)) {
            return KIRA_HOSTS_ERR_BAD_ADDR;
        }
        tmp.family = KIRA_HOSTS_AF_IPV6;
        format_ipv6_canonical(tmp.bytes, tmp.zone, tmp.text, sizeof(tmp.text));
    }

    *out = tmp;
    return KIRA_HOSTS_OK;
}

bool kira_hosts_addr_is_sinkhole(const kira_hosts_addr_t *addr) {
    if (addr == NULL) {
        return false;
    }
    if (addr->family == KIRA_HOSTS_AF_IPV4) {
        return addr->bytes[0] == 0 && addr->bytes[1] == 0 &&
               addr->bytes[2] == 0 && addr->bytes[3] == 0;
    }
    if (addr->family == KIRA_HOSTS_AF_IPV6) {
        for (size_t i = 0; i < 16; i++) {
            if (addr->bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool kira_hosts_addr_is_loopback(const kira_hosts_addr_t *addr) {
    if (addr == NULL) {
        return false;
    }
    if (addr->family == KIRA_HOSTS_AF_IPV4) {
        return addr->bytes[0] == 127;
    }
    if (addr->family == KIRA_HOSTS_AF_IPV6) {
        for (size_t i = 0; i < 15; i++) {
            if (addr->bytes[i] != 0) {
                return false;
            }
        }
        return addr->bytes[15] == 1;
    }
    return false;
}

bool kira_hosts_addr_equals(const kira_hosts_addr_t *a, const kira_hosts_addr_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    if (a->family != b->family) {
        return false;
    }
    if (a->family == KIRA_HOSTS_AF_IPV4) {
        return memcmp(a->bytes, b->bytes, 4) == 0;
    }
    if (a->family == KIRA_HOSTS_AF_IPV6) {
        return memcmp(a->bytes, b->bytes, 16) == 0 && strcmp(a->zone, b->zone) == 0;
    }
    return false;
}

bool kira_hosts_is_valid_hostname(const char *hostname) {
    if (hostname == NULL || hostname[0] == '\0') {
        return false;
    }

    size_t len = strlen(hostname);
    if (len >= KIRA_HOSTS_NAME_MAX) {
        return false;
    }

    /* Allow a single optional trailing FQDN dot */
    if (hostname[len - 1] == '.') {
        len--;
        if (len == 0) {
            return false;
        }
    }

    /* RFC 1035 max FQDN length is 253 chars */
    if (len > 253) {
        return false;
    }

    size_t label_len = 0;
    for (size_t i = 0; i < len; i++) {
        char c = hostname[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63) {
                return false;
            }
            if (hostname[i - 1] == '-') {
                return false;
            }
            label_len = 0;
        } else {
            unsigned char uc = (unsigned char)c;
            if (!(isalnum(uc) || c == '-' || c == '_')) {
                return false;
            }
            if (label_len == 0 && c == '-') {
                return false;
            }
            label_len++;
            if (label_len > 63) {
                return false;
            }
        }
    }

    if (label_len == 0 || hostname[len - 1] == '-') {
        return false;
    }

    return true;
}

/* ------------------------------------------------------------------------- */
/* /etc/hosts parsing                                                        */
/* ------------------------------------------------------------------------- */

static int parse_hosts_line(const char *line,
                            size_t line_len,
                            uint32_t line_no,
                            kira_hosts_table_t *tbl) {
    /* Strip inline '#' comment */
    size_t eff_len = line_len;
    for (size_t i = 0; i < line_len; i++) {
        if (line[i] == '#') {
            eff_len = i;
            break;
        }
    }

    /* Skip leading whitespace */
    size_t pos = 0;
    while (pos < eff_len && is_horiz_space(line[pos])) {
        pos++;
    }
    if (pos == eff_len) {
        return KIRA_HOSTS_OK; /* Blank or comment-only line */
    }

    /* Extract first token: IP address */
    size_t tok_start = pos;
    while (pos < eff_len && !is_horiz_space(line[pos])) {
        pos++;
    }
    size_t tok_len = pos - tok_start;
    if (tok_len == 0 || tok_len >= KIRA_HOSTS_ADDR_STR_MAX) {
        set_error(tbl, line_no, "IP address token too long");
        return KIRA_HOSTS_ERR_SYNTAX;
    }

    char addr_buf[KIRA_HOSTS_ADDR_STR_MAX];
    memcpy(addr_buf, line + tok_start, tok_len);
    addr_buf[tok_len] = '\0';

    kira_hosts_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.source = KIRA_HOSTS_SRC_FILE;
    entry.line_number = line_no;

    if (kira_hosts_parse_addr(addr_buf, &entry.addr) != KIRA_HOSTS_OK) {
        set_error(tbl, line_no, "Invalid IPv4/IPv6 address");
        return KIRA_HOSTS_ERR_SYNTAX;
    }
    entry.is_sinkhole = kira_hosts_addr_is_sinkhole(&entry.addr);
    entry.is_loopback = kira_hosts_addr_is_loopback(&entry.addr);

    /* Extract 1..KIRA_HOSTS_MAX_ALIASES hostnames */
    while (pos < eff_len) {
        while (pos < eff_len && is_horiz_space(line[pos])) {
            pos++;
        }
        if (pos >= eff_len) {
            break;
        }
        tok_start = pos;
        while (pos < eff_len && !is_horiz_space(line[pos])) {
            pos++;
        }
        tok_len = pos - tok_start;
        if (tok_len >= KIRA_HOSTS_NAME_MAX) {
            set_error(tbl, line_no, "Hostname exceeds maximum length");
            return KIRA_HOSTS_ERR_SYNTAX;
        }
        if (entry.name_count >= KIRA_HOSTS_MAX_ALIASES) {
            set_error(tbl, line_no, "Too many host aliases on single line");
            return KIRA_HOSTS_ERR_OVERFLOW;
        }

        char host_buf[KIRA_HOSTS_NAME_MAX];
        memcpy(host_buf, line + tok_start, tok_len);
        host_buf[tok_len] = '\0';

        if (!kira_hosts_is_valid_hostname(host_buf)) {
            set_error(tbl, line_no, "Invalid hostname syntax");
            return KIRA_HOSTS_ERR_SYNTAX;
        }

        /* Normalize trailing dot if present */
        size_t clean_len = trimmed_host_len(host_buf);
        memcpy(entry.names[entry.name_count], host_buf, clean_len);
        entry.names[entry.name_count][clean_len] = '\0';
        entry.name_count++;
    }

    if (entry.name_count == 0) {
        set_error(tbl, line_no, "Missing hostname after IP address");
        return KIRA_HOSTS_ERR_SYNTAX;
    }

    if (tbl->count >= KIRA_HOSTS_MAX_ENTRIES) {
        set_error(tbl, line_no, "Host table capacity exceeded");
        return KIRA_HOSTS_ERR_OVERFLOW;
    }

    tbl->entries[tbl->count++] = entry;
    return KIRA_HOSTS_OK;
}

int kira_hosts_append_string(kira_hosts_table_t *tbl, const char *content) {
    if (tbl == NULL || content == NULL) {
        return KIRA_HOSTS_ERR_INVALID;
    }

    set_error(tbl, 0, NULL);

    const char *p = content;
    uint32_t line_no = 1;

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        size_t clean_len = len;
        if (clean_len > 0 && p[clean_len - 1] == '\r') {
            clean_len--;
        }

        int rc = parse_hosts_line(p, clean_len, line_no, tbl);
        if (rc != KIRA_HOSTS_OK) {
            recompute_stats(tbl);
            return rc;
        }

        if (nl == NULL) {
            break;
        }
        p = nl + 1;
        line_no++;
    }

    recompute_stats(tbl);
    return KIRA_HOSTS_OK;
}

int kira_hosts_parse_string(const char *content, kira_hosts_table_t *tbl) {
    if (tbl == NULL || content == NULL) {
        return KIRA_HOSTS_ERR_INVALID;
    }
    kira_hosts_init(tbl);
    return kira_hosts_append_string(tbl, content);
}

int kira_hosts_parse_file(const char *path, kira_hosts_table_t *tbl) {
    if (path == NULL || tbl == NULL) {
        return KIRA_HOSTS_ERR_INVALID;
    }
    kira_hosts_init(tbl);

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        set_error(tbl, 0, "Failed to open hosts file");
        return KIRA_HOSTS_ERR_IO;
    }

    char line_buf[4096];
    uint32_t line_no = 1;
    while (fgets(line_buf, (int)sizeof(line_buf), fp) != NULL) {
        size_t len = strlen(line_buf);
        while (len > 0 && (line_buf[len - 1] == '\n' || line_buf[len - 1] == '\r')) {
            line_buf[--len] = '\0';
        }
        int rc = parse_hosts_line(line_buf, len, line_no, tbl);
        if (rc != KIRA_HOSTS_OK) {
            fclose(fp);
            recompute_stats(tbl);
            return rc;
        }
        line_no++;
    }

    if (ferror(fp)) {
        fclose(fp);
        set_error(tbl, 0, "I/O error while reading hosts file");
        return KIRA_HOSTS_ERR_IO;
    }

    fclose(fp);
    recompute_stats(tbl);
    return KIRA_HOSTS_OK;
}

int kira_hosts_format(const kira_hosts_table_t *tbl,
                      char *buf,
                      size_t buf_size,
                      size_t *out_len) {
    if (tbl == NULL || buf == NULL || buf_size == 0) {
        return KIRA_HOSTS_ERR_INVALID;
    }

    size_t pos = 0;
    buf[0] = '\0';

    for (size_t i = 0; i < tbl->count; i++) {
        const kira_hosts_entry_t *e = &tbl->entries[i];
        int n = snprintf(buf + pos, buf_size - pos, "%s", e->addr.text);
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_HOSTS_ERR_BUFFER;
        }
        pos += (size_t)n;

        for (size_t j = 0; j < e->name_count; j++) {
            const char *sep = (j == 0) ? "\t" : " ";
            n = snprintf(buf + pos, buf_size - pos, "%s%s", sep, e->names[j]);
            if (n < 0 || (size_t)n >= buf_size - pos) {
                return KIRA_HOSTS_ERR_BUFFER;
            }
            pos += (size_t)n;
        }

        if (e->source == KIRA_HOSTS_SRC_SINKHOLE) {
            n = snprintf(buf + pos, buf_size - pos, " # kira-sinkhole\n");
        } else if (e->source == KIRA_HOSTS_SRC_OVERRIDE) {
            n = snprintf(buf + pos, buf_size - pos, " # kira-override\n");
        } else {
            n = snprintf(buf + pos, buf_size - pos, "\n");
        }
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_HOSTS_ERR_BUFFER;
        }
        pos += (size_t)n;
    }

    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_HOSTS_OK;
}

/* ------------------------------------------------------------------------- */
/* Lookup & Sinkhole Detection                                               */
/* ------------------------------------------------------------------------- */

static bool entry_matches_host(const kira_hosts_entry_t *e, const char *hostname) {
    for (size_t i = 0; i < e->name_count; i++) {
        if (hostname_iequals(e->names[i], hostname)) {
            return true;
        }
    }
    return false;
}

static bool af_matches(kira_hosts_af_t entry_af, kira_hosts_af_t filter_af) {
    return filter_af == KIRA_HOSTS_AF_UNSPEC || entry_af == filter_af;
}

static void record_match(kira_hosts_lookup_result_t *out,
                         const kira_hosts_entry_t *e,
                         bool is_override) {
    if (!out->found) {
        out->found = true;
        out->is_sinkholed = e->is_sinkhole;
        out->is_override = is_override;
        out->addr = e->addr;
        snprintf(out->canonical_name, sizeof(out->canonical_name), "%s", e->names[0]);
    } else if (e->is_sinkhole) {
        out->is_sinkholed = true;
    }

    /* Deduplicate addresses in all_addrs */
    for (size_t k = 0; k < out->addr_count; k++) {
        if (kira_hosts_addr_equals(&out->all_addrs[k], &e->addr)) {
            return;
        }
    }
    if (out->addr_count < KIRA_HOSTS_MAX_ALIASES) {
        out->all_addrs[out->addr_count++] = e->addr;
    }
}

int kira_hosts_lookup(const kira_hosts_table_t *tbl,
                      const char *hostname,
                      kira_hosts_af_t af,
                      kira_hosts_lookup_result_t *out) {
    if (tbl == NULL || hostname == NULL || out == NULL || hostname[0] == '\0') {
        return KIRA_HOSTS_ERR_INVALID;
    }
    if (af != KIRA_HOSTS_AF_UNSPEC && af != KIRA_HOSTS_AF_IPV4 && af != KIRA_HOSTS_AF_IPV6) {
        return KIRA_HOSTS_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    /* Pass 1: Local overrides / sinkholes take precedence (newest first) */
    for (size_t idx = tbl->count; idx > 0; idx--) {
        const kira_hosts_entry_t *e = &tbl->entries[idx - 1];
        if (e->source == KIRA_HOSTS_SRC_FILE) {
            continue;
        }
        if (!af_matches(e->addr.family, af)) {
            continue;
        }
        if (entry_matches_host(e, hostname)) {
            record_match(out, e, true);
        }
    }

    if (out->found) {
        return KIRA_HOSTS_OK;
    }

    /* Pass 2: Base /etc/hosts entries in file order */
    for (size_t i = 0; i < tbl->count; i++) {
        const kira_hosts_entry_t *e = &tbl->entries[i];
        if (e->source != KIRA_HOSTS_SRC_FILE) {
            continue;
        }
        if (!af_matches(e->addr.family, af)) {
            continue;
        }
        if (entry_matches_host(e, hostname)) {
            record_match(out, e, false);
        }
    }

    return out->found ? KIRA_HOSTS_OK : KIRA_HOSTS_ERR_NOT_FOUND;
}

bool kira_hosts_is_sinkholed(const kira_hosts_table_t *tbl, const char *hostname) {
    if (tbl == NULL || hostname == NULL || hostname[0] == '\0') {
        return false;
    }
    kira_hosts_lookup_result_t res;
    if (kira_hosts_lookup(tbl, hostname, KIRA_HOSTS_AF_UNSPEC, &res) != KIRA_HOSTS_OK) {
        return false;
    }
    return res.is_sinkholed;
}

int kira_hosts_reverse_lookup(const kira_hosts_table_t *tbl,
                              const char *addr_str,
                              char *out_name,
                              size_t out_name_size) {
    if (tbl == NULL || addr_str == NULL || out_name == NULL || out_name_size == 0) {
        return KIRA_HOSTS_ERR_INVALID;
    }

    kira_hosts_addr_t target;
    int rc = kira_hosts_parse_addr(addr_str, &target);
    if (rc != KIRA_HOSTS_OK) {
        return rc;
    }

    /* Overrides take precedence (newest first) */
    for (size_t idx = tbl->count; idx > 0; idx--) {
        const kira_hosts_entry_t *e = &tbl->entries[idx - 1];
        if (e->source != KIRA_HOSTS_SRC_FILE && kira_hosts_addr_equals(&e->addr, &target)) {
            if (strlen(e->names[0]) + 1 > out_name_size) {
                return KIRA_HOSTS_ERR_BUFFER;
            }
            snprintf(out_name, out_name_size, "%s", e->names[0]);
            return KIRA_HOSTS_OK;
        }
    }

    /* Base file entries in file order */
    for (size_t i = 0; i < tbl->count; i++) {
        const kira_hosts_entry_t *e = &tbl->entries[i];
        if (e->source == KIRA_HOSTS_SRC_FILE && kira_hosts_addr_equals(&e->addr, &target)) {
            if (strlen(e->names[0]) + 1 > out_name_size) {
                return KIRA_HOSTS_ERR_BUFFER;
            }
            snprintf(out_name, out_name_size, "%s", e->names[0]);
            return KIRA_HOSTS_OK;
        }
    }

    return KIRA_HOSTS_ERR_NOT_FOUND;
}

/* ------------------------------------------------------------------------- */
/* Local Override & Sinkhole Management                                      */
/* ------------------------------------------------------------------------- */

int kira_hosts_add_override(kira_hosts_table_t *tbl,
                            const char *addr_str,
                            const char *hostname) {
    if (tbl == NULL || addr_str == NULL || hostname == NULL) {
        return KIRA_HOSTS_ERR_INVALID;
    }
    if (!kira_hosts_is_valid_hostname(hostname)) {
        return KIRA_HOSTS_ERR_BAD_HOST;
    }

    kira_hosts_addr_t addr;
    int rc = kira_hosts_parse_addr(addr_str, &addr);
    if (rc != KIRA_HOSTS_OK) {
        return rc;
    }

    bool sink = kira_hosts_addr_is_sinkhole(&addr);
    bool loop = kira_hosts_addr_is_loopback(&addr);
    kira_hosts_source_t src = sink ? KIRA_HOSTS_SRC_SINKHOLE : KIRA_HOSTS_SRC_OVERRIDE;

    /* Update existing single-name override for (hostname, same family) in place */
    for (size_t i = 0; i < tbl->count; i++) {
        kira_hosts_entry_t *e = &tbl->entries[i];
        if (e->source != KIRA_HOSTS_SRC_FILE &&
            e->addr.family == addr.family &&
            e->name_count == 1 &&
            hostname_iequals(e->names[0], hostname)) {
            e->addr = addr;
            e->source = src;
            e->is_sinkhole = sink;
            e->is_loopback = loop;
            recompute_stats(tbl);
            return KIRA_HOSTS_OK;
        }
    }

    if (tbl->count >= KIRA_HOSTS_MAX_ENTRIES) {
        return KIRA_HOSTS_ERR_OVERFLOW;
    }

    kira_hosts_entry_t *ne = &tbl->entries[tbl->count++];
    memset(ne, 0, sizeof(*ne));
    ne->addr = addr;
    ne->source = src;
    ne->is_sinkhole = sink;
    ne->is_loopback = loop;
    ne->line_number = 0;

    size_t clean_len = trimmed_host_len(hostname);
    memcpy(ne->names[0], hostname, clean_len);
    ne->names[0][clean_len] = '\0';
    ne->name_count = 1;

    recompute_stats(tbl);
    return KIRA_HOSTS_OK;
}

int kira_hosts_add_override_aliases(kira_hosts_table_t *tbl,
                                    const char *addr_str,
                                    const char *const *hostnames,
                                    size_t count) {
    if (tbl == NULL || addr_str == NULL || hostnames == NULL || count == 0) {
        return KIRA_HOSTS_ERR_INVALID;
    }
    if (count > KIRA_HOSTS_MAX_ALIASES) {
        return KIRA_HOSTS_ERR_OVERFLOW;
    }

    kira_hosts_addr_t addr;
    int rc = kira_hosts_parse_addr(addr_str, &addr);
    if (rc != KIRA_HOSTS_OK) {
        return rc;
    }

    for (size_t i = 0; i < count; i++) {
        if (!kira_hosts_is_valid_hostname(hostnames[i])) {
            return KIRA_HOSTS_ERR_BAD_HOST;
        }
    }

    if (tbl->count >= KIRA_HOSTS_MAX_ENTRIES) {
        return KIRA_HOSTS_ERR_OVERFLOW;
    }

    kira_hosts_entry_t *ne = &tbl->entries[tbl->count++];
    memset(ne, 0, sizeof(*ne));
    ne->addr = addr;
    ne->is_sinkhole = kira_hosts_addr_is_sinkhole(&addr);
    ne->is_loopback = kira_hosts_addr_is_loopback(&addr);
    ne->source = ne->is_sinkhole ? KIRA_HOSTS_SRC_SINKHOLE : KIRA_HOSTS_SRC_OVERRIDE;
    ne->line_number = 0;

    for (size_t i = 0; i < count; i++) {
        size_t clean_len = trimmed_host_len(hostnames[i]);
        memcpy(ne->names[i], hostnames[i], clean_len);
        ne->names[i][clean_len] = '\0';
    }
    ne->name_count = count;

    recompute_stats(tbl);
    return KIRA_HOSTS_OK;
}

int kira_hosts_add_sinkhole(kira_hosts_table_t *tbl,
                            const char *hostname,
                            kira_hosts_af_t af) {
    if (tbl == NULL || hostname == NULL) {
        return KIRA_HOSTS_ERR_INVALID;
    }
    if (af == KIRA_HOSTS_AF_IPV4) {
        return kira_hosts_add_override(tbl, "0.0.0.0", hostname);
    }
    if (af == KIRA_HOSTS_AF_IPV6) {
        return kira_hosts_add_override(tbl, "::", hostname);
    }
    if (af == KIRA_HOSTS_AF_UNSPEC) {
        int rc4 = kira_hosts_add_override(tbl, "0.0.0.0", hostname);
        if (rc4 != KIRA_HOSTS_OK) {
            return rc4;
        }
        return kira_hosts_add_override(tbl, "::", hostname);
    }
    return KIRA_HOSTS_ERR_INVALID;
}

static int remove_matching_entries(kira_hosts_table_t *tbl,
                                   const char *hostname,
                                   kira_hosts_af_t af,
                                   bool overrides_only) {
    if (tbl == NULL || hostname == NULL || hostname[0] == '\0') {
        return KIRA_HOSTS_ERR_INVALID;
    }
    if (af != KIRA_HOSTS_AF_UNSPEC && af != KIRA_HOSTS_AF_IPV4 && af != KIRA_HOSTS_AF_IPV6) {
        return KIRA_HOSTS_ERR_INVALID;
    }

    bool removed_any = false;
    size_t write_idx = 0;

    for (size_t i = 0; i < tbl->count; i++) {
        kira_hosts_entry_t e = tbl->entries[i];
        bool eligible = (!overrides_only || e.source != KIRA_HOSTS_SRC_FILE) &&
                        af_matches(e.addr.family, af);

        if (eligible) {
            size_t new_name_count = 0;
            for (size_t j = 0; j < e.name_count; j++) {
                if (hostname_iequals(e.names[j], hostname)) {
                    removed_any = true;
                } else {
                    if (new_name_count != j) {
                        memcpy(e.names[new_name_count], e.names[j], KIRA_HOSTS_NAME_MAX);
                    }
                    new_name_count++;
                }
            }
            e.name_count = new_name_count;
            if (e.name_count == 0) {
                continue; /* Drop empty entry */
            }
        }

        tbl->entries[write_idx++] = e;
    }

    tbl->count = write_idx;
    recompute_stats(tbl);
    return removed_any ? KIRA_HOSTS_OK : KIRA_HOSTS_ERR_NOT_FOUND;
}

int kira_hosts_remove_override(kira_hosts_table_t *tbl,
                               const char *hostname,
                               kira_hosts_af_t af) {
    return remove_matching_entries(tbl, hostname, af, true);
}

void kira_hosts_clear_overrides(kira_hosts_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    size_t write_idx = 0;
    for (size_t i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].source == KIRA_HOSTS_SRC_FILE) {
            if (write_idx != i) {
                tbl->entries[write_idx] = tbl->entries[i];
            }
            write_idx++;
        }
    }
    tbl->count = write_idx;
    recompute_stats(tbl);
}

int kira_hosts_remove_entry(kira_hosts_table_t *tbl,
                            const char *hostname,
                            kira_hosts_af_t af) {
    return remove_matching_entries(tbl, hostname, af, false);
}

const char *kira_hosts_strerror(int err) {
    switch (err) {
        case KIRA_HOSTS_OK:            return "OK";
        case KIRA_HOSTS_ERR_INVALID:   return "Invalid argument";
        case KIRA_HOSTS_ERR_IO:        return "I/O error";
        case KIRA_HOSTS_ERR_SYNTAX:    return "Syntax error";
        case KIRA_HOSTS_ERR_OVERFLOW:  return "Capacity overflow";
        case KIRA_HOSTS_ERR_NOT_FOUND: return "Host not found";
        case KIRA_HOSTS_ERR_BAD_ADDR:  return "Invalid IP address";
        case KIRA_HOSTS_ERR_BAD_HOST:  return "Invalid hostname";
        case KIRA_HOSTS_ERR_BUFFER:    return "Output buffer too small";
        default:                       return "Unknown error";
    }
}
