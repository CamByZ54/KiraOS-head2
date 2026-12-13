#include "kira_dns_doh.h"

#include <stdio.h>
#include <string.h>

static uint16_t kira_doh_read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t kira_doh_read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static void kira_doh_write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static char kira_doh_ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

const char *kira_doh_err_str(int err) {
    switch (err) {
        case KIRA_DOH_OK:                   return "OK";
        case KIRA_DOH_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_DOH_ERR_BUFFER_TOO_SMALL: return "buffer too small";
        case KIRA_DOH_ERR_INVALID_NAME:     return "invalid DNS name";
        case KIRA_DOH_ERR_TRUNCATED:        return "truncated DNS message";
        case KIRA_DOH_ERR_INVALID_FORMAT:   return "invalid DNS message format";
        case KIRA_DOH_ERR_POINTER_LOOP:     return "DNS compression pointer loop";
        case KIRA_DOH_ERR_INVALID_RDATA:    return "invalid DNS RDATA";
        case KIRA_DOH_ERR_INVALID_B64URL:   return "invalid Base64url input";
        case KIRA_DOH_ERR_CACHE_MISS:       return "cache miss";
        case KIRA_DOH_ERR_CACHE_EXPIRED:    return "cache entry expired";
        default:                            return "unknown error";
    }
}

/* ---------- RFC 4648 Section 5 Base64url (padding-free) ---------- */

static const char KIRA_DOH_B64URL_ALPHABET[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int kira_doh_b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(26 + (c - 'a'));
    if (c >= '0' && c <= '9') return (int)(52 + (c - '0'));
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

size_t kira_doh_b64url_encoded_len(size_t raw_len) {
    size_t full = raw_len / 3u;
    size_t rem  = raw_len % 3u;
    size_t tail = (rem == 0u) ? 0u : (rem + 1u);
    return full * 4u + tail;
}

int kira_doh_b64url_encode(const uint8_t *in, size_t in_len,
                           char *out, size_t out_cap, size_t *out_len) {
    if ((in_len > 0u && in == NULL) || out == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }

    size_t needed = kira_doh_b64url_encoded_len(in_len);
    if (out_cap <= needed) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }

    size_t i = 0u;
    size_t o = 0u;
    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1u] << 8) |
                     (uint32_t)in[i + 2u];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 18) & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 12) & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 6)  & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[v & 0x3Fu];
        i += 3u;
    }

    size_t rem = in_len - i;
    if (rem == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 18) & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 12) & 0x3Fu];
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 18) & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 12) & 0x3Fu];
        out[o++] = KIRA_DOH_B64URL_ALPHABET[(v >> 6)  & 0x3Fu];
    }

    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return KIRA_DOH_OK;
}

int kira_doh_b64url_decode(const char *in, size_t in_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((in_len > 0u && in == NULL) || (out_cap > 0u && out == NULL)) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }

    size_t rem = in_len % 4u;
    if (rem == 1u) {
        return KIRA_DOH_ERR_INVALID_B64URL;
    }

    size_t decoded_len = (in_len / 4u) * 3u + (rem == 2u ? 1u : (rem == 3u ? 2u : 0u));
    if (decoded_len > out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }

    size_t i = 0u;
    size_t o = 0u;
    while (i + 4u <= in_len) {
        int a = kira_doh_b64url_val((unsigned char)in[i]);
        int b = kira_doh_b64url_val((unsigned char)in[i + 1u]);
        int c = kira_doh_b64url_val((unsigned char)in[i + 2u]);
        int d = kira_doh_b64url_val((unsigned char)in[i + 3u]);
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            return KIRA_DOH_ERR_INVALID_B64URL;
        }
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6)  | (uint32_t)d;
        out[o++] = (uint8_t)((v >> 16) & 0xFFu);
        out[o++] = (uint8_t)((v >> 8)  & 0xFFu);
        out[o++] = (uint8_t)(v & 0xFFu);
        i += 4u;
    }

    if (rem == 2u) {
        int a = kira_doh_b64url_val((unsigned char)in[i]);
        int b = kira_doh_b64url_val((unsigned char)in[i + 1u]);
        if (a < 0 || b < 0 || ((b & 0x0F) != 0)) {
            return KIRA_DOH_ERR_INVALID_B64URL;
        }
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (rem == 3u) {
        int a = kira_doh_b64url_val((unsigned char)in[i]);
        int b = kira_doh_b64url_val((unsigned char)in[i + 1u]);
        int c = kira_doh_b64url_val((unsigned char)in[i + 2u]);
        if (a < 0 || b < 0 || c < 0 || ((c & 0x03) != 0)) {
            return KIRA_DOH_ERR_INVALID_B64URL;
        }
        uint32_t v = ((uint32_t)a << 10) | ((uint32_t)b << 4) | ((uint32_t)c >> 2);
        out[o++] = (uint8_t)((v >> 8) & 0xFFu);
        out[o++] = (uint8_t)(v & 0xFFu);
    }

    if (out_len != NULL) {
        *out_len = o;
    }
    return KIRA_DOH_OK;
}

/* ---------- RFC 1035 Wire Name Encoder & Compressed Decoder ---------- */

static bool kira_doh_has_forbidden_octet(const char *s, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        /* RFC-W13: reject CRLF (\r, \n), whitespace (' ', '\t'), and any
         * control or non-printable octets (<= 0x20 || >= 0x7F). */
        if (c <= 0x20u || c >= 0x7Fu) {
            return true;
        }
    }
    return false;
}

static int kira_doh_encode_name(const char *qname,
                                uint8_t *out, size_t out_cap,
                                size_t *out_len) {
    if (qname == NULL || qname[0] == '\0' || out == NULL || out_len == NULL) {
        return KIRA_DOH_ERR_INVALID_NAME;
    }

    /* Root domain "." encodes to a single 0x00 octet */
    if (qname[0] == '.' && qname[1] == '\0') {
        if (out_cap < 1u) {
            return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
        }
        out[0] = 0x00u;
        *out_len = 1u;
        return KIRA_DOH_OK;
    }

    /* Leading dot (e.g. ".example.com") is invalid */
    if (qname[0] == '.') {
        return KIRA_DOH_ERR_INVALID_NAME;
    }

    size_t pos = 0u;
    const char *p = qname;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t label_len = (dot != NULL) ? (size_t)(dot - p) : strlen(p);

        if (label_len == 0u || label_len > KIRA_DOH_MAX_LABEL_LEN) {
            return KIRA_DOH_ERR_INVALID_NAME;
        }
        if (kira_doh_has_forbidden_octet(p, label_len)) {
            return KIRA_DOH_ERR_INVALID_NAME;
        }
        /* Total wire name including trailing 0x00 must not exceed 255 bytes */
        if (pos + 1u + label_len + 1u > 255u) {
            return KIRA_DOH_ERR_INVALID_NAME;
        }
        if (pos + 1u + label_len + 1u > out_cap) {
            return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
        }

        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, p, label_len);
        pos += label_len;

        if (dot == NULL) {
            break;
        }
        p = dot + 1;
        /* Single trailing dot terminates the domain name cleanly */
    }

    if (pos + 1u > out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }
    out[pos++] = 0x00u;
    *out_len = pos;
    return KIRA_DOH_OK;
}

static int kira_doh_decode_name(const uint8_t *wire, size_t wire_len,
                                size_t start_offset,
                                char *out, size_t out_cap,
                                size_t *next_offset) {
    if (wire == NULL || out == NULL || out_cap < 2u || next_offset == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    if (start_offset >= wire_len) {
        return KIRA_DOH_ERR_TRUNCATED;
    }

    size_t pos = start_offset;
    size_t wire_end = start_offset;
    size_t out_len = 0u;
    bool jumped = false;
    size_t jumps = 0u;
    uint16_t seen_ptrs[KIRA_DOH_MAX_PTR_JUMPS];

    for (;;) {
        if (pos >= wire_len) {
            return KIRA_DOH_ERR_TRUNCATED;
        }

        uint8_t len_byte = wire[pos];

        /* Root label terminates the domain name */
        if (len_byte == 0x00u) {
            if (!jumped) {
                wire_end = pos + 1u;
            }
            break;
        }

        /* RFC 1035 Section 4.1.4 compression pointer (top two bits = 11b) */
        if ((len_byte & 0xC0u) == 0xC0u) {
            if (pos + 1u >= wire_len) {
                return KIRA_DOH_ERR_TRUNCATED;
            }
            uint16_t ptr = (uint16_t)(((uint16_t)(len_byte & 0x3Fu) << 8) |
                                      (uint16_t)wire[pos + 1u]);
            if ((size_t)ptr >= wire_len) {
                return KIRA_DOH_ERR_INVALID_NAME;
            }
            /* Direct self-loop check */
            if ((size_t)ptr == pos) {
                return KIRA_DOH_ERR_POINTER_LOOP;
            }
            /* Visited pointer cycle detection */
            for (size_t k = 0u; k < jumps; ++k) {
                if (seen_ptrs[k] == ptr) {
                    return KIRA_DOH_ERR_POINTER_LOOP;
                }
            }
            /* Jump-count ceiling */
            if (jumps >= KIRA_DOH_MAX_PTR_JUMPS) {
                return KIRA_DOH_ERR_POINTER_LOOP;
            }
            seen_ptrs[jumps++] = ptr;

            if (!jumped) {
                wire_end = pos + 2u;
                jumped = true;
            }
            pos = (size_t)ptr;
            continue;
        }

        /* Reserved label types (01b or 10b) are invalid in RFC 1035 */
        if ((len_byte & 0xC0u) != 0x00u) {
            return KIRA_DOH_ERR_INVALID_NAME;
        }

        /* Standard uncompressed label (1..63 octets) */
        size_t label_len = (size_t)len_byte;
        if (pos + 1u + label_len > wire_len) {
            return KIRA_DOH_ERR_TRUNCATED;
        }

        size_t sep = (out_len > 0u) ? 1u : 0u;
        if (out_len + sep + label_len >= out_cap) {
            return KIRA_DOH_ERR_INVALID_NAME;
        }

        if (sep != 0u) {
            out[out_len++] = '.';
        }
        memcpy(out + out_len, wire + pos + 1u, label_len);
        out_len += label_len;

        pos += 1u + label_len;
        if (!jumped) {
            wire_end = pos;
        }
    }

    if (out_len == 0u) {
        out[0] = '.';
        out[1] = '\0';
    } else {
        out[out_len] = '\0';
    }

    *next_offset = wire_end;
    return KIRA_DOH_OK;
}

/* ---------- RFC 8484 Wire Query & HTTP/2 GET Path Builders ---------- */

int kira_doh_build_query(const char *qname, uint16_t qtype,
                         uint8_t *out, size_t out_cap, size_t *out_len) {
    if (qname == NULL || out == NULL || out_len == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    if (out_cap < KIRA_DOH_DNS_HEADER_LEN + 5u) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }

    /* 12-byte DNS header: ID=0 (RFC 8484 Section 4.1), RD=1, QDCOUNT=1 */
    memset(out, 0, KIRA_DOH_DNS_HEADER_LEN);
    kira_doh_write_u16_be(out + 0u, 0x0000u); /* ID = 0 for HTTP cacheability */
    kira_doh_write_u16_be(out + 2u, 0x0100u); /* Flags: standard query, RD=1 */
    kira_doh_write_u16_be(out + 4u, 0x0001u); /* QDCOUNT = 1 */
    kira_doh_write_u16_be(out + 6u, 0x0000u); /* ANCOUNT = 0 */
    kira_doh_write_u16_be(out + 8u, 0x0000u); /* NSCOUNT = 0 */
    kira_doh_write_u16_be(out + 10u, 0x0000u);/* ARCOUNT = 0 */

    size_t name_len = 0u;
    int rc = kira_doh_encode_name(qname,
                                  out + KIRA_DOH_DNS_HEADER_LEN,
                                  out_cap - KIRA_DOH_DNS_HEADER_LEN,
                                  &name_len);
    if (rc != KIRA_DOH_OK) {
        return rc;
    }

    size_t pos = KIRA_DOH_DNS_HEADER_LEN + name_len;
    if (pos + 4u > out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }

    kira_doh_write_u16_be(out + pos, qtype);
    kira_doh_write_u16_be(out + pos + 2u, KIRA_DOH_CLASS_IN);
    pos += 4u;

    *out_len = pos;
    return KIRA_DOH_OK;
}

int kira_doh_build_get_path(const char *endpoint,
                            const uint8_t *wire_query, size_t wire_len,
                            char *out, size_t out_cap, size_t *out_len) {
    if (wire_query == NULL || wire_len < KIRA_DOH_DNS_HEADER_LEN || out == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }

    const char *ep = (endpoint != NULL && endpoint[0] != '\0')
                         ? endpoint
                         : KIRA_DOH_DEFAULT_ENDPOINT;
    size_t ep_len = strlen(ep);
    if (kira_doh_has_forbidden_octet(ep, ep_len)) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    const char *param = (strchr(ep, '?') != NULL) ? "&dns=" : "?dns=";
    size_t param_len = 5u;
    size_t b64_len = kira_doh_b64url_encoded_len(wire_len);

    if (ep_len + param_len + b64_len + 1u > out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out, ep, ep_len);
    memcpy(out + ep_len, param, param_len);

    size_t enc_len = 0u;
    int rc = kira_doh_b64url_encode(wire_query, wire_len,
                                    out + ep_len + param_len,
                                    out_cap - (ep_len + param_len),
                                    &enc_len);
    if (rc != KIRA_DOH_OK) {
        return rc;
    }

    /* RFC-W13: verify encoded DNS param contains no CRLF/whitespace/control octets */
    if (kira_doh_has_forbidden_octet(out + ep_len + param_len, enc_len)) {
        out[0] = '\0';
        return KIRA_DOH_ERR_INVALID_FORMAT;
    }

    size_t total = ep_len + param_len + enc_len;
    if (out_len != NULL) {
        *out_len = total;
    }
    return KIRA_DOH_OK;
}

int kira_doh_build_query_get_path(const char *endpoint,
                                  const char *qname, uint16_t qtype,
                                  char *out, size_t out_cap, size_t *out_len) {
    uint8_t wire[512];
    size_t wire_len = 0u;

    int rc = kira_doh_build_query(qname, qtype, wire, sizeof(wire), &wire_len);
    if (rc != KIRA_DOH_OK) {
        return rc;
    }
    return kira_doh_build_get_path(endpoint, wire, wire_len, out, out_cap, out_len);
}

/* ---------- RFC 1035 Compressed DNS Response Parser ---------- */

int kira_doh_parse_response(const uint8_t *wire, size_t wire_len,
                            kira_doh_response_t *out) {
    if (wire == NULL || out == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    if (wire_len < KIRA_DOH_DNS_HEADER_LEN) {
        return KIRA_DOH_ERR_TRUNCATED;
    }

    out->id      = kira_doh_read_u16_be(wire + 0u);
    out->flags   = kira_doh_read_u16_be(wire + 2u);
    out->qdcount = kira_doh_read_u16_be(wire + 4u);
    out->ancount = kira_doh_read_u16_be(wire + 6u);
    out->nscount = kira_doh_read_u16_be(wire + 8u);
    out->arcount = kira_doh_read_u16_be(wire + 10u);

    /* QR bit (MSB of flags) must be 1 for a DNS response */
    if ((out->flags & 0x8000u) == 0u) {
        return KIRA_DOH_ERR_INVALID_FORMAT;
    }

    out->aa    = ((out->flags & 0x0400u) != 0u);
    out->tc    = ((out->flags & 0x0200u) != 0u);
    out->rd    = ((out->flags & 0x0100u) != 0u);
    out->ra    = ((out->flags & 0x0080u) != 0u);
    out->rcode = (uint8_t)(out->flags & 0x000Fu);

    size_t offset = KIRA_DOH_DNS_HEADER_LEN;

    /* Parse Question section */
    for (uint16_t i = 0u; i < out->qdcount; ++i) {
        char qname_buf[KIRA_DOH_MAX_NAME_LEN];
        size_t next_off = 0u;
        int rc = kira_doh_decode_name(wire, wire_len, offset,
                                      qname_buf, sizeof(qname_buf), &next_off);
        if (rc != KIRA_DOH_OK) {
            return rc;
        }
        if (next_off + 4u > wire_len) {
            return KIRA_DOH_ERR_TRUNCATED;
        }
        uint16_t qtype  = kira_doh_read_u16_be(wire + next_off);
        uint16_t qclass = kira_doh_read_u16_be(wire + next_off + 2u);
        offset = next_off + 4u;

        if (i == 0u) {
            memcpy(out->qname, qname_buf, sizeof(out->qname));
            out->qtype  = qtype;
            out->qclass = qclass;
        }
    }

    /* Parse Answer section */
    bool have_min_ttl = false;
    for (uint16_t i = 0u; i < out->ancount; ++i) {
        kira_doh_answer_t ans;
        memset(&ans, 0, sizeof(ans));

        size_t next_off = 0u;
        int rc = kira_doh_decode_name(wire, wire_len, offset,
                                      ans.name, sizeof(ans.name), &next_off);
        if (rc != KIRA_DOH_OK) {
            return rc;
        }
        if (next_off + 10u > wire_len) {
            return KIRA_DOH_ERR_TRUNCATED;
        }

        ans.type     = kira_doh_read_u16_be(wire + next_off);
        ans.rr_class = kira_doh_read_u16_be(wire + next_off + 2u);
        ans.ttl      = kira_doh_read_u32_be(wire + next_off + 4u);
        ans.rdlength = kira_doh_read_u16_be(wire + next_off + 8u);

        size_t rdata_off = next_off + 10u;
        if (rdata_off + (size_t)ans.rdlength > wire_len) {
            return KIRA_DOH_ERR_TRUNCATED;
        }
        offset = rdata_off + (size_t)ans.rdlength;

        bool supported = false;
        if (ans.type == KIRA_DOH_TYPE_A) {
            if (ans.rdlength != 4u) {
                return KIRA_DOH_ERR_INVALID_RDATA;
            }
            memcpy(ans.rdata.ipv4, wire + rdata_off, 4u);
            supported = true;
        } else if (ans.type == KIRA_DOH_TYPE_AAAA) {
            if (ans.rdlength != 16u) {
                return KIRA_DOH_ERR_INVALID_RDATA;
            }
            memcpy(ans.rdata.ipv6, wire + rdata_off, 16u);
            supported = true;
        } else if (ans.type == KIRA_DOH_TYPE_CNAME) {
            size_t cname_end = 0u;
            rc = kira_doh_decode_name(wire, wire_len, rdata_off,
                                      ans.rdata.cname, sizeof(ans.rdata.cname),
                                      &cname_end);
            if (rc != KIRA_DOH_OK) {
                return rc;
            }
            if (cname_end != rdata_off + (size_t)ans.rdlength) {
                return KIRA_DOH_ERR_INVALID_RDATA;
            }
            supported = true;
        } else if (ans.type == KIRA_DOH_TYPE_TXT) {
            if (ans.rdlength == 0u) {
                return KIRA_DOH_ERR_INVALID_RDATA;
            }
            size_t p = rdata_off;
            size_t end = rdata_off + (size_t)ans.rdlength;
            size_t txt_pos = 0u;
            while (p < end) {
                size_t slen = (size_t)wire[p++];
                if (p + slen > end) {
                    return KIRA_DOH_ERR_INVALID_RDATA;
                }
                if (txt_pos + slen >= KIRA_DOH_MAX_TXT_LEN) {
                    return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
                }
                if (slen > 0u) {
                    memcpy(ans.rdata.txt.text + txt_pos, wire + p, slen);
                    txt_pos += slen;
                    p += slen;
                }
            }
            ans.rdata.txt.text[txt_pos] = '\0';
            ans.rdata.txt.len = txt_pos;
            supported = true;
        }

        if (supported) {
            if (!have_min_ttl || ans.ttl < out->min_ttl) {
                out->min_ttl = ans.ttl;
                have_min_ttl = true;
            }
            if (out->answer_count < KIRA_DOH_MAX_ANSWERS) {
                out->answers[out->answer_count++] = ans;
            }
        }
    }

    return KIRA_DOH_OK;
}

/* ---------- IPv4 / IPv6 Formatting Helpers ---------- */

int kira_doh_format_ipv4(const uint8_t ipv4[4], char *out, size_t out_cap) {
    if (ipv4 == NULL || out == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    int n = snprintf(out, out_cap, "%u.%u.%u.%u",
                     (unsigned)ipv4[0], (unsigned)ipv4[1],
                     (unsigned)ipv4[2], (unsigned)ipv4[3]);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_DOH_OK;
}

int kira_doh_format_ipv6(const uint8_t ipv6[16], char *out, size_t out_cap) {
    if (ipv6 == NULL || out == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }

    uint16_t words[8];
    for (size_t i = 0u; i < 8u; ++i) {
        words[i] = kira_doh_read_u16_be(ipv6 + i * 2u);
    }

    /* RFC 5952: find longest run of >= 2 consecutive zero 16-bit fields */
    size_t best_start = 8u;
    size_t best_len = 0u;
    size_t cur_start = 8u;
    size_t cur_len = 0u;
    for (size_t i = 0u; i < 8u; ++i) {
        if (words[i] == 0u) {
            if (cur_len == 0u) {
                cur_start = i;
            }
            cur_len++;
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0u;
        }
    }
    if (best_len < 2u) {
        best_start = 8u;
        best_len = 0u;
    }

    char tmp[48];
    size_t pos = 0u;
    for (size_t i = 0u; i < 8u; ) {
        if (i == best_start) {
            tmp[pos++] = ':';
            tmp[pos++] = ':';
            i += best_len;
            continue;
        }
        if (i > 0u && !(best_len > 0u && i == best_start + best_len)) {
            tmp[pos++] = ':';
        }
        int written = snprintf(tmp + pos, sizeof(tmp) - pos, "%x", (unsigned)words[i]);
        if (written < 0 || pos + (size_t)written >= sizeof(tmp)) {
            return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
        }
        pos += (size_t)written;
        i++;
    }
    tmp[pos] = '\0';

    if (pos + 1u > out_cap) {
        return KIRA_DOH_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out, tmp, pos + 1u);
    return KIRA_DOH_OK;
}

/* ---------- Bounded Monotonic TTL & LRU Cache ---------- */

static int kira_doh_normalize_name(const char *name,
                                   char out[KIRA_DOH_MAX_NAME_LEN]) {
    if (name == NULL || name[0] == '\0') {
        return KIRA_DOH_ERR_INVALID_NAME;
    }

    size_t len = strlen(name);
    if (len > 1u && name[len - 1u] == '.') {
        len--;
    }
    if (len == 0u || len >= KIRA_DOH_MAX_NAME_LEN) {
        return KIRA_DOH_ERR_INVALID_NAME;
    }

    for (size_t i = 0u; i < len; ++i) {
        out[i] = kira_doh_ascii_lower(name[i]);
    }
    out[len] = '\0';
    return KIRA_DOH_OK;
}

void kira_doh_cache_init(kira_doh_cache_t *cache, size_t max_entries) {
    if (cache == NULL) {
        return;
    }
    memset(cache, 0, sizeof(*cache));
    if (max_entries == 0u || max_entries > KIRA_DOH_CACHE_CAPACITY) {
        cache->capacity = KIRA_DOH_CACHE_CAPACITY;
    } else {
        cache->capacity = max_entries;
    }
}

void kira_doh_cache_clear(kira_doh_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    size_t cap = cache->capacity;
    kira_doh_cache_init(cache, cap);
}

int kira_doh_cache_put(kira_doh_cache_t *cache,
                       const char *name, uint16_t qtype,
                       const kira_doh_response_t *resp,
                       uint32_t ttl_sec, uint64_t now_sec) {
    if (cache == NULL || name == NULL || resp == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    if (cache->capacity == 0u || cache->capacity > KIRA_DOH_CACHE_CAPACITY) {
        cache->capacity = KIRA_DOH_CACHE_CAPACITY;
    }

    char norm[KIRA_DOH_MAX_NAME_LEN];
    int rc = kira_doh_normalize_name(name, norm);
    if (rc != KIRA_DOH_OK) {
        return rc;
    }

    /* Find existing entry for (norm, qtype) */
    size_t cap = cache->capacity;
    size_t existing = cap;
    size_t empty_slot = cap;
    size_t expired_slot = cap;
    size_t lru_slot = cap;
    uint64_t lru_seq = UINT64_MAX;

    for (size_t i = 0u; i < cap; ++i) {
        kira_doh_cache_entry_t *e = &cache->entries[i];
        if (!e->occupied) {
            if (empty_slot == cap) {
                empty_slot = i;
            }
            continue;
        }
        if (e->qtype == qtype && strcmp(e->name, norm) == 0) {
            existing = i;
            break;
        }
        if (now_sec >= e->expires_at) {
            if (expired_slot == cap) {
                expired_slot = i;
            }
        }
        if (e->last_used_seq < lru_seq) {
            lru_seq = e->last_used_seq;
            lru_slot = i;
        }
    }

    /* RFC 1035: TTL=0 records must not be cached; purge any stale match */
    if (ttl_sec == 0u) {
        if (existing < cap) {
            cache->entries[existing].occupied = false;
            if (cache->count > 0u) {
                cache->count--;
            }
        }
        return KIRA_DOH_OK;
    }

    size_t target = cap;
    bool was_occupied = false;
    if (existing < cap) {
        target = existing;
        was_occupied = true;
    } else if (empty_slot < cap) {
        target = empty_slot;
    } else if (expired_slot < cap) {
        target = expired_slot;
        was_occupied = true;
        cache->expirations++;
    } else {
        target = lru_slot;
        was_occupied = true;
        cache->evictions++;
    }

    kira_doh_cache_entry_t *slot = &cache->entries[target];
    slot->occupied      = true;
    memcpy(slot->name, norm, sizeof(slot->name));
    slot->qtype         = qtype;
    slot->inserted_at   = now_sec;
    slot->expires_at    = (UINT64_MAX - now_sec < (uint64_t)ttl_sec)
                              ? UINT64_MAX
                              : (now_sec + (uint64_t)ttl_sec);
    slot->last_used_seq = ++cache->access_seq;
    slot->response      = *resp;

    if (!was_occupied) {
        cache->count++;
    }
    return KIRA_DOH_OK;
}

int kira_doh_cache_lookup(kira_doh_cache_t *cache,
                          const char *name, uint16_t qtype,
                          uint64_t now_sec,
                          kira_doh_response_t *out) {
    if (cache == NULL || name == NULL) {
        return KIRA_DOH_ERR_INVALID_ARG;
    }
    if (cache->capacity == 0u || cache->capacity > KIRA_DOH_CACHE_CAPACITY) {
        cache->capacity = KIRA_DOH_CACHE_CAPACITY;
    }

    char norm[KIRA_DOH_MAX_NAME_LEN];
    int rc = kira_doh_normalize_name(name, norm);
    if (rc != KIRA_DOH_OK) {
        return rc;
    }

    for (size_t i = 0u; i < cache->capacity; ++i) {
        kira_doh_cache_entry_t *e = &cache->entries[i];
        if (!e->occupied || e->qtype != qtype || strcmp(e->name, norm) != 0) {
            continue;
        }

        /* Monotonic TTL expiry check */
        if (now_sec >= e->expires_at) {
            e->occupied = false;
            if (cache->count > 0u) {
                cache->count--;
            }
            cache->expirations++;
            cache->misses++;
            return KIRA_DOH_ERR_CACHE_EXPIRED;
        }

        /* Cache hit: refresh LRU timestamp and adjust remaining TTLs */
        e->last_used_seq = ++cache->access_seq;
        cache->hits++;

        if (out != NULL) {
            *out = e->response;
            uint64_t elapsed = (now_sec >= e->inserted_at)
                                   ? (now_sec - e->inserted_at)
                                   : 0u;
            uint64_t rem64 = e->expires_at - now_sec;
            uint32_t rem = (rem64 > UINT32_MAX) ? UINT32_MAX : (uint32_t)rem64;
            out->min_ttl = rem;
            for (size_t a = 0u; a < out->answer_count; ++a) {
                if (elapsed >= (uint64_t)out->answers[a].ttl) {
                    out->answers[a].ttl = 0u;
                } else {
                    out->answers[a].ttl -= (uint32_t)elapsed;
                }
                if (out->answers[a].ttl > rem) {
                    out->answers[a].ttl = rem;
                }
            }
        }
        return KIRA_DOH_OK;
    }

    cache->misses++;
    return KIRA_DOH_ERR_CACHE_MISS;
}

size_t kira_doh_cache_purge_expired(kira_doh_cache_t *cache, uint64_t now_sec) {
    if (cache == NULL) {
        return 0u;
    }
    if (cache->capacity == 0u || cache->capacity > KIRA_DOH_CACHE_CAPACITY) {
        cache->capacity = KIRA_DOH_CACHE_CAPACITY;
    }

    size_t purged = 0u;
    for (size_t i = 0u; i < cache->capacity; ++i) {
        kira_doh_cache_entry_t *e = &cache->entries[i];
        if (e->occupied && now_sec >= e->expires_at) {
            e->occupied = false;
            if (cache->count > 0u) {
                cache->count--;
            }
            cache->expirations++;
            purged++;
        }
    }
    return purged;
}
