#include "kira_dns.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Internal helpers                                                           */
/* -------------------------------------------------------------------------- */

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |
           (uint32_t)p[3];
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static bool is_ascii_space(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f');
}

static bool is_ascii_digit(char c) {
    return (c >= '0' && c <= '9');
}

static uint8_t ascii_tolower(uint8_t c) {
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return (uint8_t)(c + ((uint8_t)'a' - (uint8_t)'A'));
    }
    return c;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static bool is_valid_label_char(uint8_t c) {
    /* Printable non-whitespace ASCII excluding '.' */
    return (c >= 0x21U && c <= 0x7EU && c != (uint8_t)'.');
}

static bool is_valid_wire_label_byte(uint8_t c) {
    /* Reject ASCII control characters (< 0x20 or 0x7F) and embedded '.' */
    if (c < 0x20U || c == 0x7FU || c == (uint8_t)'.') {
        return false;
    }
    return true;
}

static bool dns_names_equal_ci(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la > 1U && a[la - 1U] == '.') {
        la--;
    }
    if (lb > 1U && b[lb - 1U] == '.') {
        lb--;
    }
    if (la == 0U || lb == 0U || la != lb) {
        return false;
    }
    for (size_t i = 0U; i < la; ++i) {
        if (ascii_tolower((uint8_t)a[i]) != ascii_tolower((uint8_t)b[i])) {
            return false;
        }
    }
    return true;
}

/* -------------------------------------------------------------------------- */
/* Error / Name lookup tables                                                 */
/* -------------------------------------------------------------------------- */

const char *kira_dns_strerror(kira_dns_err_t err) {
    switch (err) {
        case KIRA_DNS_OK:            return "ok";
        case KIRA_DNS_ERR_INVAL:     return "invalid argument";
        case KIRA_DNS_ERR_NAME:      return "invalid domain name";
        case KIRA_DNS_ERR_BUFFER:    return "output buffer too small";
        case KIRA_DNS_ERR_TRUNCATED: return "truncated DNS packet";
        case KIRA_DNS_ERR_FORMAT:    return "malformed DNS wire format";
        case KIRA_DNS_ERR_LOOP:      return "compression pointer loop detected";
        case KIRA_DNS_ERR_OVERFLOW:  return "section record capacity exceeded";
        case KIRA_DNS_ERR_IO:        return "file I/O error";
        case KIRA_DNS_ERR_MISMATCH:  return "DNS response does not match query";
        default:                     return "unknown DNS error";
    }
}

const char *kira_dns_type_name(uint16_t type) {
    switch (type) {
        case KIRA_DNS_TYPE_A:     return "A";
        case KIRA_DNS_TYPE_NS:    return "NS";
        case KIRA_DNS_TYPE_CNAME: return "CNAME";
        case KIRA_DNS_TYPE_SOA:   return "SOA";
        case KIRA_DNS_TYPE_PTR:   return "PTR";
        case KIRA_DNS_TYPE_MX:    return "MX";
        case KIRA_DNS_TYPE_TXT:   return "TXT";
        case KIRA_DNS_TYPE_AAAA:  return "AAAA";
        case KIRA_DNS_TYPE_SRV:   return "SRV";
        case KIRA_DNS_TYPE_OPT:   return "OPT";
        case KIRA_DNS_TYPE_ANY:   return "ANY";
        default:                  return "UNKNOWN";
    }
}

const char *kira_dns_rcode_name(uint8_t rcode) {
    switch (rcode) {
        case KIRA_DNS_RCODE_NOERROR:  return "NOERROR";
        case KIRA_DNS_RCODE_FORMERR:  return "FORMERR";
        case KIRA_DNS_RCODE_SERVFAIL: return "SERVFAIL";
        case KIRA_DNS_RCODE_NXDOMAIN: return "NXDOMAIN";
        case KIRA_DNS_RCODE_NOTIMP:   return "NOTIMP";
        case KIRA_DNS_RCODE_REFUSED:  return "REFUSED";
        default:                      return "UNKNOWN";
    }
}

/* -------------------------------------------------------------------------- */
/* Pure C11 IPv4 / IPv6 formatting and parsing                                */
/* -------------------------------------------------------------------------- */

kira_dns_err_t kira_dns_format_ipv4(const uint8_t ip[4], char *out, size_t out_cap) {
    if (ip == NULL || out == NULL || out_cap == 0U) {
        return KIRA_DNS_ERR_INVAL;
    }

    int written = snprintf(out, out_cap, "%u.%u.%u.%u",
                           (unsigned)ip[0], (unsigned)ip[1],
                           (unsigned)ip[2], (unsigned)ip[3]);
    if (written < 0 || (size_t)written >= out_cap) {
        return KIRA_DNS_ERR_BUFFER;
    }
    return KIRA_DNS_OK;
}

kira_dns_err_t kira_dns_format_ipv6(const uint8_t ip[16], char *out, size_t out_cap) {
    if (ip == NULL || out == NULL || out_cap == 0U) {
        return KIRA_DNS_ERR_INVAL;
    }

    uint16_t groups[8];
    for (size_t i = 0U; i < 8U; ++i) {
        groups[i] = read_u16_be(ip + (i * 2U));
    }

    /* RFC 5952: find longest run of consecutive zero 16-bit fields (len >= 2). */
    size_t best_start = 8U;
    size_t best_len = 0U;
    size_t cur_start = 8U;
    size_t cur_len = 0U;

    for (size_t i = 0U; i < 8U; ++i) {
        if (groups[i] == 0U) {
            if (cur_len == 0U) {
                cur_start = i;
            }
            cur_len++;
            if (cur_len >= 2U && cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0U;
        }
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < 8U; ) {
        if (best_len >= 2U && i == best_start) {
            if (out_cap - pos < 3U) {
                return KIRA_DNS_ERR_BUFFER;
            }
            out[pos++] = ':';
            out[pos++] = ':';
            i += best_len;
            continue;
        }

        if (i > 0U && !(best_len >= 2U && i == best_start + best_len)) {
            if (out_cap - pos < 2U) {
                return KIRA_DNS_ERR_BUFFER;
            }
            out[pos++] = ':';
        }

        int written = snprintf(out + pos, out_cap - pos, "%x", (unsigned)groups[i]);
        if (written < 0 || (size_t)written >= (out_cap - pos)) {
            return KIRA_DNS_ERR_BUFFER;
        }
        pos += (size_t)written;
        i++;
    }

    if (pos >= out_cap) {
        return KIRA_DNS_ERR_BUFFER;
    }
    out[pos] = '\0';
    return KIRA_DNS_OK;
}

bool kira_dns_parse_ipv4(const char *str, uint8_t out_ip[4]) {
    if (str == NULL || out_ip == NULL || str[0] == '\0') {
        return false;
    }

    uint8_t octets[4] = {0U, 0U, 0U, 0U};
    const char *p = str;

    for (size_t part = 0U; part < 4U; ++part) {
        if (!is_ascii_digit(*p)) {
            return false;
        }
        if (*p == '0' && is_ascii_digit(p[1])) {
            /* Disallow ambiguous leading zeros (e.g. "010") */
            return false;
        }

        uint32_t val = 0U;
        size_t digits = 0U;
        while (is_ascii_digit(*p)) {
            val = val * 10U + (uint32_t)(*p - '0');
            if (val > 255U || ++digits > 3U) {
                return false;
            }
            p++;
        }
        octets[part] = (uint8_t)val;

        if (part < 3U) {
            if (*p != '.') {
                return false;
            }
            p++;
        }
    }

    if (*p != '\0') {
        return false;
    }

    memcpy(out_ip, octets, 4U);
    return true;
}

bool kira_dns_parse_ipv6(const char *str, uint8_t out_ip[16]) {
    if (str == NULL || out_ip == NULL || str[0] == '\0') {
        return false;
    }

    /* Strip optional IPv6 zone identifier (%eth0) into local buffer. */
    char clean[KIRA_DNS_MAX_ADDR_STR];
    size_t len = 0U;
    while (str[len] != '\0' && str[len] != '%') {
        if (sizeof(clean) - len <= 1U) {
            return false;
        }
        clean[len] = str[len];
        len++;
    }
    if (len == 0U) {
        return false;
    }
    clean[len] = '\0';

    uint16_t left[8] = {0};
    uint16_t right[8] = {0};
    size_t left_count = 0U;
    size_t right_count = 0U;
    bool has_double_colon = false;

    const char *p = clean;
    if (p[0] == ':') {
        if (p[1] != ':') {
            return false;
        }
        has_double_colon = true;
        p += 2;
        if (*p == '\0') {
            memset(out_ip, 0, 16U);
            return true;
        }
    }

    while (*p != '\0') {
        /* Check if remainder is an embedded IPv4 address (contains '.') */
        if (strchr(p, ':') == NULL && strchr(p, '.') != NULL) {
            uint8_t v4[4];
            if (!kira_dns_parse_ipv4(p, v4)) {
                return false;
            }
            uint16_t hi = (uint16_t)(((uint16_t)v4[0] << 8U) | (uint16_t)v4[1]);
            uint16_t lo = (uint16_t)(((uint16_t)v4[2] << 8U) | (uint16_t)v4[3]);
            if (has_double_colon) {
                if (left_count + right_count + 2U > 7U) {
                    return false;
                }
                right[right_count++] = hi;
                right[right_count++] = lo;
            } else {
                if (left_count + 2U != 8U) {
                    return false;
                }
                left[left_count++] = hi;
                left[left_count++] = lo;
            }
            break;
        }

        uint32_t val = 0U;
        size_t digits = 0U;
        while (*p != '\0' && *p != ':') {
            int hv = hex_val(*p);
            if (hv < 0 || ++digits > 4U) {
                return false;
            }
            val = (val << 4U) | (uint32_t)hv;
            p++;
        }
        if (digits == 0U) {
            return false;
        }

        if (has_double_colon) {
            if (left_count + right_count >= 7U) {
                return false;
            }
            right[right_count++] = (uint16_t)val;
        } else {
            if (left_count >= 8U) {
                return false;
            }
            left[left_count++] = (uint16_t)val;
        }

        if (*p == '\0') {
            break;
        }

        /* Must be ':' */
        p++;
        if (*p == ':') {
            if (has_double_colon) {
                return false; /* Only one "::" permitted */
            }
            has_double_colon = true;
            p++;
            if (*p == '\0') {
                break; /* Trailing "::" */
            }
        } else if (*p == '\0') {
            return false; /* Single trailing ':' is invalid */
        }
    }

    uint16_t full[8] = {0};
    if (has_double_colon) {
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
        write_u16_be(out_ip + (i * 2U), full[i]);
    }
    return true;
}

/* -------------------------------------------------------------------------- */
/* RFC 1035 Domain Name Wire Encoding / Decoding                              */
/* -------------------------------------------------------------------------- */

kira_dns_err_t kira_dns_encode_name(
    const char *hostname,
    uint8_t    *out,
    size_t      out_cap,
    size_t     *out_len)
{
    if (hostname == NULL || out == NULL || out_len == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }
    if (hostname[0] == '\0') {
        return KIRA_DNS_ERR_NAME;
    }

    /* Root domain "." encodes to a single 0x00 octet */
    if (hostname[0] == '.' && hostname[1] == '\0') {
        if (out_cap < 1U) {
            return KIRA_DNS_ERR_BUFFER;
        }
        out[0] = 0x00U;
        *out_len = 1U;
        return KIRA_DNS_OK;
    }

    if (hostname[0] == '.') {
        return KIRA_DNS_ERR_NAME;
    }

    size_t out_pos = 0U;
    const char *p = hostname;

    while (*p != '\0') {
        const char *label_start = p;
        while (*p != '\0' && *p != '.') {
            if (!is_valid_label_char((uint8_t)*p)) {
                return KIRA_DNS_ERR_NAME;
            }
            p++;
        }

        size_t label_len = (size_t)(p - label_start);
        if (label_len == 0U || label_len > KIRA_DNS_MAX_LABEL_LEN) {
            return KIRA_DNS_ERR_NAME;
        }

        /* Reserve 1 length byte + label bytes + 1 trailing root 0x00 byte */
        size_t needed = label_len + 2U;
        if (KIRA_DNS_MAX_NAME_LEN - out_pos < needed) {
            return KIRA_DNS_ERR_NAME;
        }
        if (out_cap - out_pos < needed) {
            return KIRA_DNS_ERR_BUFFER;
        }

        out[out_pos++] = (uint8_t)label_len;
        memcpy(out + out_pos, label_start, label_len);
        out_pos += label_len;

        if (*p == '.') {
            p++;
            /* Trailing dot terminates the FQDN */
            if (*p == '\0') {
                break;
            }
        }
    }

    if (out_cap - out_pos < 1U) {
        return KIRA_DNS_ERR_BUFFER;
    }
    out[out_pos++] = 0x00U;
    *out_len = out_pos;
    return KIRA_DNS_OK;
}

kira_dns_err_t kira_dns_decode_name(
    const uint8_t *packet,
    size_t         packet_len,
    size_t         offset,
    char          *out_name,
    size_t         out_cap,
    size_t        *next_offset)
{
    if (packet == NULL || out_name == NULL || out_cap == 0U || next_offset == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }
    if (offset >= packet_len) {
        return KIRA_DNS_ERR_TRUNCATED;
    }

    size_t cur = offset;
    size_t min_offset = offset;
    size_t end_offset = 0U;
    bool jumped = false;
    size_t hops = 0U;

    size_t out_pos = 0U;
    size_t wire_len = 0U;

    for (;;) {
        if (cur >= packet_len) {
            return KIRA_DNS_ERR_TRUNCATED;
        }

        uint8_t len = packet[cur];

        if (len == 0x00U) {
            if (KIRA_DNS_MAX_NAME_LEN - wire_len < 1U) {
                return KIRA_DNS_ERR_FORMAT;
            }
            wire_len += 1U;
            if (!jumped) {
                end_offset = cur + 1U;
            }
            break;
        }

        uint8_t tag = (uint8_t)(len & 0xC0U);
        if (tag == 0xC0U) {
            /* Compression pointer: 2 bytes */
            if (packet_len - cur < 2U) {
                return KIRA_DNS_ERR_TRUNCATED;
            }
            size_t ptr = (((size_t)(len & 0x3FU)) << 8U) | (size_t)packet[cur + 1U];

            if (ptr >= packet_len) {
                return KIRA_DNS_ERR_TRUNCATED;
            }
            if (ptr < KIRA_DNS_HEADER_SIZE) {
                return KIRA_DNS_ERR_FORMAT;
            }
            /* Strict backward-only compression pointers (ptr < cur and ptr < min_offset) */
            if (ptr >= cur || ptr >= min_offset) {
                return KIRA_DNS_ERR_LOOP;
            }
            if (hops >= KIRA_DNS_MAX_PTR_HOPS) {
                return KIRA_DNS_ERR_LOOP;
            }

            hops++;
            if (!jumped) {
                end_offset = cur + 2U;
                jumped = true;
            }
            min_offset = ptr;
            cur = ptr;
            continue;
        }

        if (tag != 0x00U) {
            /* Reserved label types 01xxxxxx / 10xxxxxx are invalid in RFC 1035 */
            return KIRA_DNS_ERR_FORMAT;
        }

        /* Standard label: 1..63 octets */
        size_t label_wire = 1U + (size_t)len;
        if (packet_len - cur < label_wire) {
            return KIRA_DNS_ERR_TRUNCATED;
        }

        /* Must leave at least 1 byte for root terminator within 255-octet limit */
        if (KIRA_DNS_MAX_NAME_LEN - wire_len <= label_wire) {
            return KIRA_DNS_ERR_FORMAT;
        }
        wire_len += label_wire;

        if (out_pos > 0U) {
            if (out_cap - out_pos <= 1U) {
                return KIRA_DNS_ERR_BUFFER;
            }
            out_name[out_pos++] = '.';
        }

        if (out_cap - out_pos <= (size_t)len) {
            return KIRA_DNS_ERR_BUFFER;
        }

        for (size_t i = 0U; i < (size_t)len; ++i) {
            uint8_t ch = packet[cur + 1U + i];
            if (!is_valid_wire_label_byte(ch)) {
                return KIRA_DNS_ERR_FORMAT;
            }
            out_name[out_pos++] = (char)ch;
        }

        cur += label_wire;
    }

    if (out_pos == 0U) {
        if (out_cap < 2U) {
            return KIRA_DNS_ERR_BUFFER;
        }
        out_name[0] = '.';
        out_name[1] = '\0';
    } else {
        out_name[out_pos] = '\0';
    }

    *next_offset = end_offset;
    return KIRA_DNS_OK;
}

/* -------------------------------------------------------------------------- */
/* RFC 1035 Query Encoder                                                     */
/* -------------------------------------------------------------------------- */

kira_dns_err_t kira_dns_encode_query(
    uint16_t    id,
    const char *qname,
    uint16_t    qtype,
    uint16_t    qclass,
    bool        rd,
    uint8_t    *out_buf,
    size_t      out_cap,
    size_t     *out_len)
{
    if (qname == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }
    if (out_cap < KIRA_DNS_HEADER_SIZE) {
        return KIRA_DNS_ERR_BUFFER;
    }

    uint16_t flags = rd ? (uint16_t)KIRA_DNS_FLAG_RD : 0x0000U;

    write_u16_be(out_buf + 0U, id);
    write_u16_be(out_buf + 2U, flags);
    write_u16_be(out_buf + 4U, 1U); /* QDCOUNT = 1 */
    write_u16_be(out_buf + 6U, 0U); /* ANCOUNT = 0 */
    write_u16_be(out_buf + 8U, 0U); /* NSCOUNT = 0 */
    write_u16_be(out_buf + 10U, 0U); /* ARCOUNT = 0 */

    size_t name_len = 0U;
    kira_dns_err_t err = kira_dns_encode_name(
        qname,
        out_buf + KIRA_DNS_HEADER_SIZE,
        out_cap - KIRA_DNS_HEADER_SIZE,
        &name_len);
    if (err != KIRA_DNS_OK) {
        return err;
    }

    size_t pos = KIRA_DNS_HEADER_SIZE + name_len;
    if (out_cap - pos < 4U) {
        return KIRA_DNS_ERR_BUFFER;
    }

    write_u16_be(out_buf + pos, qtype);
    write_u16_be(out_buf + pos + 2U, qclass);
    pos += 4U;

    *out_len = pos;
    return KIRA_DNS_OK;
}

/* -------------------------------------------------------------------------- */
/* RFC 1035 Message / Response Decoder                                        */
/* -------------------------------------------------------------------------- */

static kira_dns_err_t decode_rr_section(
    const uint8_t *packet,
    size_t         packet_len,
    size_t        *offset,
    uint16_t       count,
    kira_dns_rr_t *out_arr,
    size_t         out_cap,
    size_t        *out_count)
{
    if ((size_t)count > out_cap) {
        return KIRA_DNS_ERR_OVERFLOW;
    }

    for (uint16_t i = 0U; i < count; ++i) {
        kira_dns_rr_t *rr = &out_arr[i];
        memset(rr, 0, sizeof(*rr));

        size_t next_off = 0U;
        kira_dns_err_t err = kira_dns_decode_name(
            packet, packet_len, *offset,
            rr->name, sizeof(rr->name), &next_off);
        if (err != KIRA_DNS_OK) {
            return err;
        }

        if (packet_len - next_off < 10U) {
            return KIRA_DNS_ERR_TRUNCATED;
        }

        rr->type     = read_u16_be(packet + next_off);
        rr->rclass   = read_u16_be(packet + next_off + 2U);
        rr->ttl      = read_u32_be(packet + next_off + 4U);
        rr->rdlength = read_u16_be(packet + next_off + 8U);

        size_t rdata_off = next_off + 10U;
        if (packet_len - rdata_off < (size_t)rr->rdlength) {
            return KIRA_DNS_ERR_TRUNCATED;
        }

        if (rr->rdlength <= KIRA_DNS_MAX_RDATA_RAW) {
            if (rr->rdlength > 0U) {
                memcpy(rr->raw, packet + rdata_off, rr->rdlength);
            }
            rr->raw_len = rr->rdlength;
        }

        if (rr->type == KIRA_DNS_TYPE_A) {
            if (rr->rdlength != 4U) {
                return KIRA_DNS_ERR_FORMAT;
            }
            memcpy(rr->ipv4, packet + rdata_off, 4U);
            err = kira_dns_format_ipv4(rr->ipv4, rr->addr_str, sizeof(rr->addr_str));
            if (err != KIRA_DNS_OK) {
                return err;
            }
        } else if (rr->type == KIRA_DNS_TYPE_AAAA) {
            if (rr->rdlength != 16U) {
                return KIRA_DNS_ERR_FORMAT;
            }
            memcpy(rr->ipv6, packet + rdata_off, 16U);
            err = kira_dns_format_ipv6(rr->ipv6, rr->addr_str, sizeof(rr->addr_str));
            if (err != KIRA_DNS_OK) {
                return err;
            }
        } else if (rr->type == KIRA_DNS_TYPE_CNAME ||
                   rr->type == KIRA_DNS_TYPE_NS ||
                   rr->type == KIRA_DNS_TYPE_PTR) {
            size_t cname_end = 0U;
            err = kira_dns_decode_name(
                packet, packet_len, rdata_off,
                rr->cname, sizeof(rr->cname), &cname_end);
            if (err != KIRA_DNS_OK) {
                return err;
            }
            if (cname_end < rdata_off || cname_end - rdata_off != (size_t)rr->rdlength) {
                return KIRA_DNS_ERR_FORMAT;
            }
        }

        *offset = rdata_off + (size_t)rr->rdlength;
        (*out_count)++;
    }

    return KIRA_DNS_OK;
}

kira_dns_err_t kira_dns_decode_message(
    const uint8_t      *packet,
    size_t              packet_len,
    kira_dns_message_t *out_msg)
{
    if (packet == NULL || out_msg == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }
    if (packet_len < KIRA_DNS_HEADER_SIZE) {
        return KIRA_DNS_ERR_TRUNCATED;
    }

    memset(out_msg, 0, sizeof(*out_msg));

    kira_dns_header_t *hdr = &out_msg->header;
    hdr->id      = read_u16_be(packet + 0U);
    hdr->flags   = read_u16_be(packet + 2U);
    hdr->qdcount = read_u16_be(packet + 4U);
    hdr->ancount = read_u16_be(packet + 6U);
    hdr->nscount = read_u16_be(packet + 8U);
    hdr->arcount = read_u16_be(packet + 10U);

    hdr->qr     = (hdr->flags & KIRA_DNS_FLAG_QR) != 0U;
    hdr->opcode = (uint8_t)((hdr->flags & KIRA_DNS_FLAG_OPCODE_MASK) >> KIRA_DNS_FLAG_OPCODE_SHIFT);
    hdr->aa     = (hdr->flags & KIRA_DNS_FLAG_AA) != 0U;
    hdr->tc     = (hdr->flags & KIRA_DNS_FLAG_TC) != 0U;
    hdr->rd     = (hdr->flags & KIRA_DNS_FLAG_RD) != 0U;
    hdr->ra     = (hdr->flags & KIRA_DNS_FLAG_RA) != 0U;
    hdr->rcode  = (uint8_t)(hdr->flags & KIRA_DNS_FLAG_RCODE_MASK);

    if ((size_t)hdr->qdcount > KIRA_DNS_MAX_QUESTIONS) {
        return KIRA_DNS_ERR_OVERFLOW;
    }

    size_t offset = KIRA_DNS_HEADER_SIZE;

    for (uint16_t i = 0U; i < hdr->qdcount; ++i) {
        kira_dns_question_t *q = &out_msg->questions[i];
        size_t next_off = 0U;
        kira_dns_err_t err = kira_dns_decode_name(
            packet, packet_len, offset,
            q->qname, sizeof(q->qname), &next_off);
        if (err != KIRA_DNS_OK) {
            return err;
        }
        if (packet_len - next_off < 4U) {
            return KIRA_DNS_ERR_TRUNCATED;
        }
        q->qtype  = read_u16_be(packet + next_off);
        q->qclass = read_u16_be(packet + next_off + 2U);
        offset = next_off + 4U;
        out_msg->question_count++;
    }

    kira_dns_err_t err = decode_rr_section(
        packet, packet_len, &offset, hdr->ancount,
        out_msg->answers, KIRA_DNS_MAX_ANSWERS, &out_msg->answer_count);
    if (err != KIRA_DNS_OK) {
        return err;
    }

    err = decode_rr_section(
        packet, packet_len, &offset, hdr->nscount,
        out_msg->authorities, KIRA_DNS_MAX_AUTHORITIES, &out_msg->authority_count);
    if (err != KIRA_DNS_OK) {
        return err;
    }

    err = decode_rr_section(
        packet, packet_len, &offset, hdr->arcount,
        out_msg->additionals, KIRA_DNS_MAX_ADDITIONALS, &out_msg->additional_count);
    if (err != KIRA_DNS_OK) {
        return err;
    }

    /* Reject trailing garbage bytes after the last RR */
    if (offset != packet_len) {
        return KIRA_DNS_ERR_FORMAT;
    }

    return KIRA_DNS_OK;
}

kira_dns_err_t kira_dns_validate_response(
    const kira_dns_message_t *query,
    const kira_dns_message_t *response)
{
    if (query == NULL || response == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }
    if (query->header.qr ||
        query->question_count == 0U ||
        query->question_count > KIRA_DNS_MAX_QUESTIONS) {
        return KIRA_DNS_ERR_INVAL;
    }

    /* Response must have QR=1, matching TXID, and matching opcode */
    if (!response->header.qr ||
        response->header.id != query->header.id ||
        response->header.opcode != query->header.opcode) {
        return KIRA_DNS_ERR_MISMATCH;
    }

    /* Question section must echo the outgoing query */
    if (response->question_count != query->question_count) {
        return KIRA_DNS_ERR_MISMATCH;
    }

    for (size_t i = 0U; i < query->question_count; ++i) {
        const kira_dns_question_t *qq = &query->questions[i];
        const kira_dns_question_t *rq = &response->questions[i];
        if (rq->qtype != qq->qtype ||
            rq->qclass != qq->qclass ||
            !dns_names_equal_ci(qq->qname, rq->qname)) {
            return KIRA_DNS_ERR_MISMATCH;
        }
    }

    return KIRA_DNS_OK;
}

/* -------------------------------------------------------------------------- */
/* /etc/resolv.conf Parser                                                    */
/* -------------------------------------------------------------------------- */

static void resolv_conf_init(kira_dns_resolv_conf_t *conf) {
    memset(conf, 0, sizeof(*conf));
    conf->ndots = 1U;
    conf->timeout_sec = 5U;
    conf->attempts = 2U;
    conf->rotate = false;
}

static bool parse_u32_decimal(const char *s, uint32_t *out_val) {
    if (s == NULL || !is_ascii_digit(*s)) {
        return false;
    }
    uint64_t v = 0U;
    while (is_ascii_digit(*s)) {
        v = v * 10U + (uint64_t)(*s - '0');
        if (v > 0xFFFFFFFFULL) {
            return false;
        }
        s++;
    }
    if (*s != '\0') {
        return false;
    }
    *out_val = (uint32_t)v;
    return true;
}

static bool next_token(const char **cursor, const char *end, char *out, size_t out_cap) {
    const char *p = *cursor;
    while (p < end && is_ascii_space(*p)) {
        p++;
    }
    if (p >= end) {
        *cursor = p;
        return false;
    }

    size_t len = 0U;
    while (p < end && !is_ascii_space(*p)) {
        if (len + 1U < out_cap) {
            out[len++] = *p;
        }
        p++;
    }
    out[len] = '\0';
    *cursor = p;
    return len > 0U;
}

static void parse_resolv_line(const char *line, size_t line_len, kira_dns_resolv_conf_t *conf) {
    /* Strip comments starting with '#' or ';' */
    size_t eff_len = 0U;
    while (eff_len < line_len && line[eff_len] != '#' && line[eff_len] != ';') {
        eff_len++;
    }

    const char *cur = line;
    const char *end = line + eff_len;

    char directive[32];
    if (!next_token(&cur, end, directive, sizeof(directive))) {
        return;
    }

    if (strcmp(directive, "nameserver") == 0) {
        char addr[KIRA_DNS_MAX_ADDR_STR];
        if (!next_token(&cur, end, addr, sizeof(addr))) {
            return;
        }
        if (conf->nameserver_count >= KIRA_DNS_MAX_NAMESERVERS) {
            return;
        }

        uint8_t ip[16];
        memset(ip, 0, sizeof(ip));
        bool is_v6 = false;
        bool valid = false;

        if (kira_dns_parse_ipv4(addr, ip)) {
            is_v6 = false;
            valid = true;
        } else if (kira_dns_parse_ipv6(addr, ip)) {
            is_v6 = true;
            valid = true;
        }

        if (valid) {
            kira_dns_nameserver_t *ns = &conf->nameservers[conf->nameserver_count++];
            memcpy(ns->ip, ip, 16U);
            ns->is_ipv6 = is_v6;
            snprintf(ns->address, sizeof(ns->address), "%s", addr);
        }
    } else if (strcmp(directive, "search") == 0) {
        conf->search_count = 0U;
        char dom[KIRA_DNS_NAME_BUF_SIZE];
        while (conf->search_count < KIRA_DNS_MAX_SEARCH_DOMAINS &&
               next_token(&cur, end, dom, sizeof(dom))) {
            snprintf(conf->search_domains[conf->search_count],
                     sizeof(conf->search_domains[0]), "%s", dom);
            conf->search_count++;
        }
    } else if (strcmp(directive, "domain") == 0) {
        char dom[KIRA_DNS_NAME_BUF_SIZE];
        if (next_token(&cur, end, dom, sizeof(dom))) {
            snprintf(conf->domain, sizeof(conf->domain), "%s", dom);
        }
    } else if (strcmp(directive, "options") == 0) {
        char opt[64];
        while (next_token(&cur, end, opt, sizeof(opt))) {
            uint32_t v = 0U;
            if (strncmp(opt, "ndots:", 6U) == 0 && parse_u32_decimal(opt + 6U, &v)) {
                conf->ndots = v;
            } else if (strncmp(opt, "timeout:", 8U) == 0 && parse_u32_decimal(opt + 8U, &v)) {
                conf->timeout_sec = v;
            } else if (strncmp(opt, "attempts:", 9U) == 0 && parse_u32_decimal(opt + 9U, &v)) {
                conf->attempts = v;
            } else if (strcmp(opt, "rotate") == 0) {
                conf->rotate = true;
            }
        }
    }
}

kira_dns_err_t kira_dns_parse_resolv_conf_str(
    const char             *content,
    kira_dns_resolv_conf_t *out_conf)
{
    if (content == NULL || out_conf == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }

    resolv_conf_init(out_conf);

    const char *p = content;
    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        parse_resolv_line(line_start, (size_t)(p - line_start), out_conf);
        if (*p == '\n') {
            p++;
        }
    }

    return KIRA_DNS_OK;
}

kira_dns_err_t kira_dns_parse_resolv_conf(
    const char             *path,
    kira_dns_resolv_conf_t *out_conf)
{
    if (out_conf == NULL) {
        return KIRA_DNS_ERR_INVAL;
    }

    const char *use_path = (path != NULL) ? path : KIRA_DNS_DEFAULT_RESOLV_CONF;
    FILE *fp = fopen(use_path, "rb");
    if (fp == NULL) {
        return KIRA_DNS_ERR_IO;
    }

    resolv_conf_init(out_conf);

    char line[1024];
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        parse_resolv_line(line, len, out_conf);

        /* Discard any remainder of an overlong line beyond sizeof(line)-1 */
        if (len == sizeof(line) - 1U && line[len - 1U] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
                /* skip */
            }
        }
    }

    if (ferror(fp)) {
        fclose(fp);
        return KIRA_DNS_ERR_IO;
    }

    fclose(fp);
    return KIRA_DNS_OK;
}
