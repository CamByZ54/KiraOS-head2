#include "kira_route.h"

#include <stdio.h>
#include <string.h>

static void set_error(kira_route_table_t *table, const char *msg) {
    if (table == NULL) {
        return;
    }
    if (msg == NULL) {
        table->error_msg[0] = '\0';
        return;
    }
    (void)snprintf(table->error_msg, sizeof(table->error_msg), "%s", msg);
}

static bool is_space_char(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f';
}

static int hex_nibble(char c) {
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

static int parse_hex_u32(const char *s, size_t len, size_t min_digits, size_t max_digits, uint32_t *out) {
    if (s == NULL || out == NULL || len < min_digits || len > max_digits) {
        return KIRA_ROUTE_ERR_SYNTAX;
    }
    uint32_t val = 0U;
    for (size_t i = 0; i < len; i++) {
        int nib = hex_nibble(s[i]);
        if (nib < 0) {
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        val = (val << 4) | (uint32_t)nib;
    }
    *out = val;
    return KIRA_ROUTE_OK;
}

static int parse_dec_u32(const char *s, size_t len, uint32_t *out) {
    if (s == NULL || out == NULL || len == 0U) {
        return KIRA_ROUTE_ERR_SYNTAX;
    }
    uint64_t val = 0U;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c < '0' || c > '9') {
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        val = val * 10U + (uint64_t)(c - '0');
        if (val > 0xFFFFFFFFULL) {
            return KIRA_ROUTE_ERR_OVERFLOW;
        }
    }
    *out = (uint32_t)val;
    return KIRA_ROUTE_OK;
}

void kira_route_table_init(kira_route_table_t *table) {
    if (table == NULL) {
        return;
    }
    memset(table, 0, sizeof(*table));
}

uint32_t kira_route_le_u32_to_ipv4(uint32_t le_val) {
    uint32_t b0 = (le_val >> 0) & 0xFFU;
    uint32_t b1 = (le_val >> 8) & 0xFFU;
    uint32_t b2 = (le_val >> 16) & 0xFFU;
    uint32_t b3 = (le_val >> 24) & 0xFFU;
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}

uint32_t kira_route_ipv4_to_le_u32(uint32_t ipv4) {
    uint32_t a = (ipv4 >> 24) & 0xFFU;
    uint32_t b = (ipv4 >> 16) & 0xFFU;
    uint32_t c = (ipv4 >> 8) & 0xFFU;
    uint32_t d = (ipv4 >> 0) & 0xFFU;
    return (d << 24) | (c << 16) | (b << 8) | a;
}

int kira_route_decode_le_hex(const char *hex_str, uint32_t *out_ipv4) {
    if (hex_str == NULL || out_ipv4 == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    size_t len = strlen(hex_str);
    uint32_t le_val = 0U;
    int rc = parse_hex_u32(hex_str, len, 8U, 8U, &le_val);
    if (rc != KIRA_ROUTE_OK) {
        return rc;
    }
    *out_ipv4 = kira_route_le_u32_to_ipv4(le_val);
    return KIRA_ROUTE_OK;
}

int kira_route_mask_to_prefix_len(uint32_t mask, uint8_t *out_prefix_len) {
    if (out_prefix_len == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    /* A contiguous mask has (~mask) of the form (2^k - 1), so (~mask) & ((~mask) + 1) == 0 */
    uint32_t inv = ~mask;
    if ((inv & (inv + 1U)) != 0U) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    uint8_t bits = 0U;
    uint32_t m = mask;
    while (m != 0U) {
        bits++;
        m <<= 1;
    }
    *out_prefix_len = bits;
    return KIRA_ROUTE_OK;
}

uint32_t kira_route_prefix_len_to_mask(uint8_t prefix_len) {
    if (prefix_len == 0U) {
        return 0U;
    }
    if (prefix_len >= 32U) {
        return 0xFFFFFFFFU;
    }
    return 0xFFFFFFFFU << (32U - prefix_len);
}

int kira_route_parse_ipv4(const char *str, uint32_t *out_ipv4) {
    if (str == NULL || out_ipv4 == NULL || str[0] == '\0') {
        return KIRA_ROUTE_ERR_INVALID;
    }
    uint32_t octets[4] = {0U, 0U, 0U, 0U};
    const char *p = str;

    for (int i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9') {
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        /* Reject leading zeros like "01" to avoid octal ambiguity */
        if (*p == '0' && (p[1] >= '0' && p[1] <= '9')) {
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        uint32_t val = 0U;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (uint32_t)(*p - '0');
            if (val > 255U) {
                return KIRA_ROUTE_ERR_SYNTAX;
            }
            p++;
            digits++;
        }
        if (digits == 0) {
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        octets[i] = val;
        if (i < 3) {
            if (*p != '.') {
                return KIRA_ROUTE_ERR_SYNTAX;
            }
            p++;
        }
    }
    if (*p != '\0') {
        return KIRA_ROUTE_ERR_SYNTAX;
    }
    *out_ipv4 = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return KIRA_ROUTE_OK;
}

int kira_route_format_ipv4(uint32_t ipv4, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size < 16U) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    unsigned int a = (ipv4 >> 24) & 0xFFU;
    unsigned int b = (ipv4 >> 16) & 0xFFU;
    unsigned int c = (ipv4 >> 8) & 0xFFU;
    unsigned int d = (ipv4 >> 0) & 0xFFU;
    int n = snprintf(buf, buf_size, "%u.%u.%u.%u", a, b, c, d);
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_ROUTE_ERR_OVERFLOW;
    }
    return KIRA_ROUTE_OK;
}

int kira_route_format_flags(uint32_t flags, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size < 10U) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    size_t pos = 0U;
    if ((flags & KIRA_ROUTE_FLAG_UP) != 0U) {
        buf[pos++] = 'U';
    }
    if ((flags & KIRA_ROUTE_FLAG_GATEWAY) != 0U) {
        buf[pos++] = 'G';
    }
    if ((flags & KIRA_ROUTE_FLAG_HOST) != 0U) {
        buf[pos++] = 'H';
    }
    if ((flags & KIRA_ROUTE_FLAG_REINSTATE) != 0U) {
        buf[pos++] = 'R';
    }
    if ((flags & KIRA_ROUTE_FLAG_DYNAMIC) != 0U) {
        buf[pos++] = 'D';
    }
    if ((flags & KIRA_ROUTE_FLAG_MODIFIED) != 0U) {
        buf[pos++] = 'M';
    }
    if ((flags & KIRA_ROUTE_FLAG_REJECT) != 0U) {
        buf[pos++] = '!';
    }
    buf[pos] = '\0';
    return KIRA_ROUTE_OK;
}

int kira_route_add_entry(kira_route_table_t *table, const kira_route_entry_t *entry) {
    if (table == NULL || entry == NULL || entry->iface[0] == '\0') {
        return KIRA_ROUTE_ERR_INVALID;
    }
    if (table->count >= KIRA_ROUTE_MAX_ENTRIES) {
        set_error(table, "routing table capacity exceeded");
        return KIRA_ROUTE_ERR_OVERFLOW;
    }
    uint8_t prefix_len = 0U;
    if (kira_route_mask_to_prefix_len(entry->mask, &prefix_len) != KIRA_ROUTE_OK) {
        set_error(table, "non-contiguous subnet mask");
        return KIRA_ROUTE_ERR_INVALID;
    }

    kira_route_entry_t dst = *entry;
    dst.iface[KIRA_ROUTE_IFACE_MAX - 1] = '\0';
    dst.prefix_len = prefix_len;
    dst.is_up = (dst.flags & KIRA_ROUTE_FLAG_UP) != 0U;
    dst.is_default = (dst.destination == 0U && dst.mask == 0U);
    dst.has_gateway = ((dst.flags & KIRA_ROUTE_FLAG_GATEWAY) != 0U) && (dst.gateway != 0U);

    table->entries[table->count++] = dst;
    return KIRA_ROUTE_OK;
}

typedef struct {
    const char *ptr;
    size_t      len;
} token_view_t;

static size_t split_tokens(const char *line, size_t line_len, token_view_t *tokens, size_t max_tokens) {
    size_t count = 0U;
    size_t i = 0U;
    while (i < line_len) {
        while (i < line_len && is_space_char(line[i])) {
            i++;
        }
        if (i >= line_len) {
            break;
        }
        size_t start = i;
        while (i < line_len && !is_space_char(line[i])) {
            i++;
        }
        if (count < max_tokens) {
            tokens[count].ptr = line + start;
            tokens[count].len = i - start;
        }
        count++;
    }
    return count;
}

static bool is_header_line(const token_view_t *tokens, size_t ntokens) {
    return ntokens >= 2U &&
           tokens[0].len == 5U && memcmp(tokens[0].ptr, "Iface", 5U) == 0 &&
           tokens[1].len == 11U && memcmp(tokens[1].ptr, "Destination", 11U) == 0;
}

static int parse_route_line(const char *line, size_t line_len, size_t line_no, kira_route_table_t *table) {
    token_view_t tok[12];
    size_t n = split_tokens(line, line_len, tok, 12U);
    if (n == 0U) {
        return KIRA_ROUTE_OK; /* Ignore blank lines */
    }
    if (is_header_line(tok, n)) {
        return KIRA_ROUTE_OK; /* Skip /proc/net/route header */
    }
    if (n < 11U) {
        char msg[KIRA_ROUTE_ERRMSG_MAX];
        (void)snprintf(msg, sizeof(msg), "line %zu: expected 11 columns, got %zu", line_no, n);
        set_error(table, msg);
        return KIRA_ROUTE_ERR_SYNTAX;
    }
    if (tok[0].len == 0U || tok[0].len >= KIRA_ROUTE_IFACE_MAX) {
        char msg[KIRA_ROUTE_ERRMSG_MAX];
        (void)snprintf(msg, sizeof(msg), "line %zu: invalid interface name length", line_no);
        set_error(table, msg);
        return KIRA_ROUTE_ERR_SYNTAX;
    }

    uint32_t dest_le = 0U;
    uint32_t gw_le = 0U;
    uint32_t flags = 0U;
    uint32_t refcnt = 0U;
    uint32_t use = 0U;
    uint32_t metric = 0U;
    uint32_t mask_le = 0U;
    uint32_t mtu = 0U;
    uint32_t window = 0U;
    uint32_t irtt = 0U;

    if (parse_hex_u32(tok[1].ptr, tok[1].len, 8U, 8U, &dest_le) != KIRA_ROUTE_OK ||
        parse_hex_u32(tok[2].ptr, tok[2].len, 8U, 8U, &gw_le) != KIRA_ROUTE_OK ||
        parse_hex_u32(tok[3].ptr, tok[3].len, 1U, 8U, &flags) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[4].ptr, tok[4].len, &refcnt) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[5].ptr, tok[5].len, &use) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[6].ptr, tok[6].len, &metric) != KIRA_ROUTE_OK ||
        parse_hex_u32(tok[7].ptr, tok[7].len, 8U, 8U, &mask_le) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[8].ptr, tok[8].len, &mtu) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[9].ptr, tok[9].len, &window) != KIRA_ROUTE_OK ||
        parse_dec_u32(tok[10].ptr, tok[10].len, &irtt) != KIRA_ROUTE_OK) {
        char msg[KIRA_ROUTE_ERRMSG_MAX];
        (void)snprintf(msg, sizeof(msg), "line %zu: malformed numeric/hex field", line_no);
        set_error(table, msg);
        return KIRA_ROUTE_ERR_SYNTAX;
    }

    kira_route_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    memcpy(entry.iface, tok[0].ptr, tok[0].len);
    entry.iface[tok[0].len] = '\0';
    entry.destination = kira_route_le_u32_to_ipv4(dest_le);
    entry.gateway = kira_route_le_u32_to_ipv4(gw_le);
    entry.mask = kira_route_le_u32_to_ipv4(mask_le);
    entry.flags = flags;
    entry.refcnt = refcnt;
    entry.use = use;
    entry.metric = metric;
    entry.mtu = mtu;
    entry.window = window;
    entry.irtt = irtt;

    int rc = kira_route_add_entry(table, &entry);
    if (rc != KIRA_ROUTE_OK) {
        if (rc == KIRA_ROUTE_ERR_INVALID) {
            char msg[KIRA_ROUTE_ERRMSG_MAX];
            (void)snprintf(msg, sizeof(msg), "line %zu: non-contiguous netmask", line_no);
            set_error(table, msg);
            return KIRA_ROUTE_ERR_SYNTAX;
        }
        return rc;
    }
    return KIRA_ROUTE_OK;
}

int kira_route_parse_buffer(const char *text, size_t len, kira_route_table_t *table) {
    if (table == NULL || (text == NULL && len > 0U)) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    kira_route_table_init(table);

    size_t pos = 0U;
    size_t line_no = 1U;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && text[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (pos < len && text[pos] == '\n') {
            pos++;
        }
        int rc = parse_route_line(text + line_start, line_len, line_no, table);
        if (rc != KIRA_ROUTE_OK) {
            return rc;
        }
        line_no++;
    }
    return KIRA_ROUTE_OK;
}

int kira_route_load_file(const char *path, kira_route_table_t *table) {
    if (table == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    kira_route_table_init(table);

    const char *target = (path != NULL && path[0] != '\0') ? path : KIRA_ROUTE_DEFAULT_PATH;
    FILE *fp = fopen(target, "rb");
    if (fp == NULL) {
        set_error(table, "failed to open route table file");
        return KIRA_ROUTE_ERR_IO;
    }

    char line[512];
    size_t line_no = 1U;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        /* Reject overly long lines that were truncated without a newline */
        if (len == sizeof(line) - 1U && line[len - 1U] != '\n') {
            int next_ch = fgetc(fp);
            if (next_ch != EOF && next_ch != '\n') {
                fclose(fp);
                set_error(table, "route table line exceeds maximum length");
                return KIRA_ROUTE_ERR_SYNTAX;
            }
        }
        if (len > 0U && line[len - 1U] == '\n') {
            len--;
        }
        int rc = parse_route_line(line, len, line_no, table);
        if (rc != KIRA_ROUTE_OK) {
            fclose(fp);
            return rc;
        }
        line_no++;
    }

    if (ferror(fp)) {
        fclose(fp);
        set_error(table, "I/O error while reading route table file");
        return KIRA_ROUTE_ERR_IO;
    }

    fclose(fp);
    return KIRA_ROUTE_OK;
}

int kira_route_find_default_gateway(const kira_route_table_t *table,
                                    kira_route_entry_t *out_entry) {
    if (table == NULL || out_entry == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }

    bool found = false;
    size_t best_idx = 0U;

    for (size_t i = 0; i < table->count; i++) {
        const kira_route_entry_t *e = &table->entries[i];
        if (!e->is_up || !e->is_default || !e->has_gateway) {
            continue;
        }
        if (!found || e->metric < table->entries[best_idx].metric) {
            best_idx = i;
            found = true;
        }
    }

    if (!found) {
        return KIRA_ROUTE_ERR_NOT_FOUND;
    }
    *out_entry = table->entries[best_idx];
    return KIRA_ROUTE_OK;
}

int kira_route_find_default_route(const kira_route_table_t *table,
                                  kira_route_entry_t *out_entry) {
    if (table == NULL || out_entry == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }

    bool found = false;
    size_t best_idx = 0U;

    for (size_t i = 0; i < table->count; i++) {
        const kira_route_entry_t *e = &table->entries[i];
        if (!e->is_up || !e->is_default) {
            continue;
        }
        if (!found || e->metric < table->entries[best_idx].metric) {
            best_idx = i;
            found = true;
        }
    }

    if (!found) {
        return KIRA_ROUTE_ERR_NOT_FOUND;
    }
    *out_entry = table->entries[best_idx];
    return KIRA_ROUTE_OK;
}

int kira_route_match(const kira_route_table_t *table,
                     uint32_t target_ipv4,
                     kira_route_match_t *out_match) {
    if (table == NULL || out_match == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }

    bool found = false;
    size_t best_idx = 0U;

    for (size_t i = 0; i < table->count; i++) {
        const kira_route_entry_t *e = &table->entries[i];
        if (!e->is_up) {
            continue;
        }
        if ((target_ipv4 & e->mask) != (e->destination & e->mask)) {
            continue;
        }
        if (!found) {
            best_idx = i;
            found = true;
            continue;
        }
        const kira_route_entry_t *best = &table->entries[best_idx];
        if (e->prefix_len > best->prefix_len ||
            (e->prefix_len == best->prefix_len && e->metric < best->metric)) {
            best_idx = i;
        }
    }

    if (!found) {
        return KIRA_ROUTE_ERR_NOT_FOUND;
    }

    const kira_route_entry_t *win = &table->entries[best_idx];
    memset(out_match, 0, sizeof(*out_match));
    out_match->route = *win;
    out_match->entry_index = best_idx;
    out_match->target_ipv4 = target_ipv4;
    out_match->is_direct = !win->has_gateway;
    out_match->next_hop = win->has_gateway ? win->gateway : target_ipv4;
    return KIRA_ROUTE_OK;
}

int kira_route_match_str(const kira_route_table_t *table,
                         const char *target_ip_str,
                         kira_route_match_t *out_match) {
    if (table == NULL || target_ip_str == NULL || out_match == NULL) {
        return KIRA_ROUTE_ERR_INVALID;
    }
    uint32_t target_ipv4 = 0U;
    int rc = kira_route_parse_ipv4(target_ip_str, &target_ipv4);
    if (rc != KIRA_ROUTE_OK) {
        return rc;
    }
    return kira_route_match(table, target_ipv4, out_match);
}

const char *kira_route_strerror(int err) {
    switch (err) {
        case KIRA_ROUTE_OK:
            return "ok";
        case KIRA_ROUTE_ERR_INVALID:
            return "invalid argument";
        case KIRA_ROUTE_ERR_IO:
            return "I/O error";
        case KIRA_ROUTE_ERR_SYNTAX:
            return "syntax error";
        case KIRA_ROUTE_ERR_OVERFLOW:
            return "capacity overflow";
        case KIRA_ROUTE_ERR_NOT_FOUND:
            return "route not found";
        default:
            return "unknown error";
    }
}
