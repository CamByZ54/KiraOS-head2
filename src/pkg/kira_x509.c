#include "kira_x509.h"

#include <stdio.h>
#include <string.h>

static const char KIRA_PEM_BEGIN[] = "-----BEGIN CERTIFICATE-----";
static const char KIRA_PEM_END[]   = "-----END CERTIFICATE-----";

/* Pure C11 bounded substring search (no GNU memmem dependency) */
static const char *find_marker(const char *buf,
                               size_t buf_len,
                               const char *marker,
                               size_t marker_len) {
    if (marker_len == 0U || buf_len < marker_len) {
        return NULL;
    }
    size_t limit = buf_len - marker_len;
    for (size_t i = 0U; i <= limit; i++) {
        if (buf[i] == marker[0] && memcmp(buf + i, marker, marker_len) == 0) {
            return buf + i;
        }
    }
    return NULL;
}

static bool is_ascii_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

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

int kira_x509_base64_decode(const char *b64,
                            size_t b64_len,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_len) {
    if (b64 == NULL || out == NULL || out_len == NULL) {
        return KIRA_X509_ERR_ARGS;
    }

    *out_len = 0U;
    uint8_t q[4];
    size_t  qlen      = 0U;
    size_t  written   = 0U;
    bool    seen_pad  = false;

    for (size_t i = 0U; i < b64_len; i++) {
        unsigned char c = (unsigned char)b64[i];
        if (is_ascii_ws(c)) {
            continue;
        }
        if (seen_pad) {
            /* Non-whitespace after padding '=' is invalid */
            return KIRA_X509_ERR_BASE64;
        }

        if (c == '=') {
            if (qlen < 2U) {
                return KIRA_X509_ERR_BASE64;
            }
            q[qlen++] = 0xFFU;
            if (qlen == 3U) {
                /* Must be followed by a second '=' (possibly after whitespace) */
                continue;
            }
            seen_pad = true;
        } else {
            if (qlen == 3U && q[2] == 0xFFU) {
                /* Single '=' at index 2 followed by non-'=' */
                return KIRA_X509_ERR_BASE64;
            }
            int v = b64_val(c);
            if (v < 0) {
                return KIRA_X509_ERR_BASE64;
            }
            q[qlen++] = (uint8_t)v;
        }

        if (qlen == 4U) {
            if (q[2] == 0xFFU && q[3] == 0xFFU) {
                /* Two '=' padding chars -> 1 byte output; lower 4 bits of q[1] must be 0 */
                if ((q[1] & 0x0FU) != 0U) {
                    return KIRA_X509_ERR_BASE64;
                }
                if (written + 1U > out_cap) {
                    return KIRA_X509_ERR_BUF_TOO_SMALL;
                }
                out[written++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
            } else if (q[3] == 0xFFU) {
                /* One '=' padding char -> 2 bytes output; lower 2 bits of q[2] must be 0 */
                if ((q[2] & 0x03U) != 0U) {
                    return KIRA_X509_ERR_BASE64;
                }
                if (written + 2U > out_cap) {
                    return KIRA_X509_ERR_BUF_TOO_SMALL;
                }
                out[written++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
                out[written++] = (uint8_t)(((q[1] & 0x0FU) << 4) | (q[2] >> 2));
            } else {
                if (written + 3U > out_cap) {
                    return KIRA_X509_ERR_BUF_TOO_SMALL;
                }
                out[written++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
                out[written++] = (uint8_t)(((q[1] & 0x0FU) << 4) | (q[2] >> 2));
                out[written++] = (uint8_t)(((q[2] & 0x03U) << 6) | q[3]);
            }
            qlen = 0U;
        }
    }

    if (qlen != 0U || written == 0U) {
        return KIRA_X509_ERR_BASE64;
    }

    *out_len = written;
    return KIRA_X509_OK;
}

int kira_x509_pem_to_der(const char *pem,
                         size_t pem_len,
                         uint8_t *out_der,
                         size_t der_cap,
                         size_t *out_der_len) {
    if (pem == NULL || out_der == NULL || out_der_len == NULL) {
        return KIRA_X509_ERR_ARGS;
    }

    *out_der_len = 0U;

    const size_t begin_len = sizeof(KIRA_PEM_BEGIN) - 1U;
    const size_t end_len   = sizeof(KIRA_PEM_END) - 1U;

    const char *begin_ptr = find_marker(pem, pem_len, KIRA_PEM_BEGIN, begin_len);
    if (begin_ptr == NULL) {
        return KIRA_X509_ERR_PEM_FORMAT;
    }

    const char *body_start = begin_ptr + begin_len;
    size_t remaining = (size_t)((pem + pem_len) - body_start);

    /* Ensure BEGIN marker ends cleanly with whitespace/newline */
    if (remaining == 0U || !is_ascii_ws((unsigned char)body_start[0])) {
        return KIRA_X509_ERR_PEM_FORMAT;
    }

    const char *end_ptr = find_marker(body_start, remaining, KIRA_PEM_END, end_len);
    if (end_ptr == NULL) {
        return KIRA_X509_ERR_PEM_FORMAT;
    }

    size_t body_len = (size_t)(end_ptr - body_start);
    return kira_x509_base64_decode(body_start, body_len, out_der, der_cap, out_der_len);
}

int kira_asn1_read_tlv(const uint8_t *buf,
                       size_t len,
                       size_t *offset,
                       kira_asn1_tlv_t *out) {
    if (buf == NULL || offset == NULL || out == NULL) {
        return KIRA_X509_ERR_ARGS;
    }

    size_t pos = *offset;
    if (pos > len || len - pos < 2U) {
        return KIRA_X509_ERR_DER_TRUNCATED;
    }

    size_t start = pos;
    uint8_t tag = buf[pos++];

    /* Reject multi-byte high-tag-number form (unused in standard X.509) */
    if ((tag & 0x1FU) == 0x1FU) {
        return KIRA_X509_ERR_DER_TAG;
    }

    uint8_t lb = buf[pos++];
    size_t vlen = 0U;

    if (lb < 0x80U) {
        vlen = (size_t)lb;
    } else if (lb == 0x80U) {
        /* Indefinite length is BER, forbidden in DER */
        return KIRA_X509_ERR_DER_LENGTH;
    } else {
        size_t num_bytes = (size_t)(lb & 0x7FU);
        if (num_bytes == 0U || num_bytes > 4U) {
            return KIRA_X509_ERR_DER_LENGTH;
        }
        if (len - pos < num_bytes) {
            return KIRA_X509_ERR_DER_TRUNCATED;
        }
        /* DER requires minimal-length encoding: no leading 0x00 byte */
        if (buf[pos] == 0x00U) {
            return KIRA_X509_ERR_DER_LENGTH;
        }
        for (size_t i = 0U; i < num_bytes; i++) {
            vlen = (vlen << 8) | (size_t)buf[pos++];
        }
        /* DER requires short form for lengths < 128 */
        if (vlen < 0x80U) {
            return KIRA_X509_ERR_DER_LENGTH;
        }
    }

    if (vlen > len - pos) {
        return KIRA_X509_ERR_DER_TRUNCATED;
    }

    out->tag       = tag;
    out->value     = buf + pos;
    out->len       = vlen;
    out->total_len = (pos + vlen) - start;
    *offset        = pos + vlen;
    return KIRA_X509_OK;
}

int kira_asn1_decode_oid(const uint8_t *val,
                         size_t len,
                         char *out,
                         size_t out_cap) {
    if (val == NULL || out == NULL || out_cap == 0U) {
        return KIRA_X509_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_X509_ERR_OID;
    }

    unsigned int arc0 = 0U;
    unsigned int arc1 = 0U;
    uint8_t b0 = val[0];
    if (b0 < 40U) {
        arc0 = 0U;
        arc1 = b0;
    } else if (b0 < 80U) {
        arc0 = 1U;
        arc1 = (unsigned int)(b0 - 40U);
    } else {
        arc0 = 2U;
        arc1 = (unsigned int)(b0 - 80U);
    }

    int n = snprintf(out, out_cap, "%u.%u", arc0, arc1);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_X509_ERR_BUF_TOO_SMALL;
    }
    size_t pos = (size_t)n;

    size_t i = 1U;
    while (i < len) {
        /* DER forbids non-minimal base-128 VLQ starting with 0x80 */
        if (val[i] == 0x80U) {
            return KIRA_X509_ERR_OID;
        }

        uint64_t arc = 0U;
        bool terminated = false;
        while (i < len) {
            uint8_t b = val[i++];
            if (arc > (UINT64_MAX >> 7)) {
                return KIRA_X509_ERR_OID;
            }
            arc = (arc << 7) | (uint64_t)(b & 0x7FU);
            if ((b & 0x80U) == 0U) {
                terminated = true;
                break;
            }
        }
        if (!terminated) {
            return KIRA_X509_ERR_OID;
        }

        n = snprintf(out + pos, out_cap - pos, ".%llu", (unsigned long long)arc);
        if (n < 0 || (size_t)n >= out_cap - pos) {
            return KIRA_X509_ERR_BUF_TOO_SMALL;
        }
        pos += (size_t)n;
    }

    return KIRA_X509_OK;
}

static bool parse_digits(const uint8_t *s, size_t count, unsigned int *out) {
    unsigned int val = 0U;
    for (size_t i = 0U; i < count; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        val = val * 10U + (unsigned int)(s[i] - '0');
    }
    *out = val;
    return true;
}

static bool is_leap_year(unsigned int year) {
    return (year % 4U == 0U && year % 100U != 0U) || (year % 400U == 0U);
}

static unsigned int days_in_month(unsigned int year, unsigned int month) {
    static const unsigned int days[12] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U
    };
    if (month < 1U || month > 12U) {
        return 0U;
    }
    if (month == 2U && is_leap_year(year)) {
        return 29U;
    }
    return days[month - 1U];
}

static int parse_asn1_time(const kira_asn1_tlv_t *tlv,
                           char *out,
                           size_t out_cap) {
    unsigned int year = 0U, month = 0U, day = 0U;
    unsigned int hour = 0U, minute = 0U, second = 0U;

    if (tlv->tag == KIRA_ASN1_TAG_UTC_TIME) {
        /* RFC 5280 §4.1.2.5.1: YYMMDDHHMMSSZ (13 bytes) */
        if (tlv->len != 13U || tlv->value[12] != 'Z') {
            return KIRA_X509_ERR_TIME;
        }
        unsigned int yy = 0U;
        if (!parse_digits(tlv->value + 0, 2U, &yy) ||
            !parse_digits(tlv->value + 2, 2U, &month) ||
            !parse_digits(tlv->value + 4, 2U, &day) ||
            !parse_digits(tlv->value + 6, 2U, &hour) ||
            !parse_digits(tlv->value + 8, 2U, &minute) ||
            !parse_digits(tlv->value + 10, 2U, &second)) {
            return KIRA_X509_ERR_TIME;
        }
        year = (yy >= 50U) ? (1900U + yy) : (2000U + yy);
    } else if (tlv->tag == KIRA_ASN1_TAG_GENERALIZED_TIME) {
        /* RFC 5280 §4.1.2.5.2: YYYYMMDDHHMMSSZ (15 bytes) */
        if (tlv->len != 15U || tlv->value[14] != 'Z') {
            return KIRA_X509_ERR_TIME;
        }
        if (!parse_digits(tlv->value + 0, 4U, &year) ||
            !parse_digits(tlv->value + 4, 2U, &month) ||
            !parse_digits(tlv->value + 6, 2U, &day) ||
            !parse_digits(tlv->value + 8, 2U, &hour) ||
            !parse_digits(tlv->value + 10, 2U, &minute) ||
            !parse_digits(tlv->value + 12, 2U, &second)) {
            return KIRA_X509_ERR_TIME;
        }
    } else {
        return KIRA_X509_ERR_DER_TAG;
    }

    unsigned int max_day = days_in_month(year, month);
    if (max_day == 0U || day < 1U || day > max_day ||
        hour > 23U || minute > 59U || second > 59U) {
        return KIRA_X509_ERR_TIME;
    }

    int n = snprintf(out, out_cap, "%04u-%02u-%02uT%02u:%02u:%02uZ",
                     year, month, day, hour, minute, second);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_X509_ERR_BUF_TOO_SMALL;
    }
    return KIRA_X509_OK;
}

static int validate_der_integer(const kira_asn1_tlv_t *tlv) {
    if (tlv->tag != KIRA_ASN1_TAG_INTEGER) {
        return KIRA_X509_ERR_DER_TAG;
    }
    if (tlv->len == 0U) {
        return KIRA_X509_ERR_STRUCTURE;
    }
    /* Minimal two's-complement DER integer check */
    if (tlv->len > 1U) {
        if ((tlv->value[0] == 0x00U && (tlv->value[1] & 0x80U) == 0U) ||
            (tlv->value[0] == 0xFFU && (tlv->value[1] & 0x80U) != 0U)) {
            return KIRA_X509_ERR_STRUCTURE;
        }
    }
    return KIRA_X509_OK;
}

static int validate_bit_string(const kira_asn1_tlv_t *tlv, size_t *out_bit_len) {
    if (tlv->tag != KIRA_ASN1_TAG_BIT_STRING) {
        return KIRA_X509_ERR_DER_TAG;
    }
    if (tlv->len == 0U) {
        return KIRA_X509_ERR_STRUCTURE;
    }
    uint8_t unused_bits = tlv->value[0];
    if (unused_bits > 7U) {
        return KIRA_X509_ERR_STRUCTURE;
    }
    if (tlv->len == 1U && unused_bits != 0U) {
        return KIRA_X509_ERR_STRUCTURE;
    }
    /* DER requires unused trailing bits to be zero */
    if (unused_bits > 0U && tlv->len > 1U) {
        uint8_t mask = (uint8_t)((1U << unused_bits) - 1U);
        if ((tlv->value[tlv->len - 1U] & mask) != 0U) {
            return KIRA_X509_ERR_STRUCTURE;
        }
    }
    if (out_bit_len != NULL) {
        *out_bit_len = (tlv->len - 1U) * 8U - (size_t)unused_bits;
    }
    return KIRA_X509_OK;
}

static int format_serial_hex(const kira_asn1_tlv_t *serial_tlv,
                             char *out,
                             size_t out_cap) {
    static const char HEX[] = "0123456789ABCDEF";
    int rc = validate_der_integer(serial_tlv);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    const uint8_t *bytes = serial_tlv->value;
    size_t len = serial_tlv->len;

    /* Strip leading 0x00 positive-sign padding byte to match canonical serial hex */
    if (len > 1U && bytes[0] == 0x00U) {
        bytes++;
        len--;
    }

    if (len * 2U + 1U > out_cap) {
        return KIRA_X509_ERR_BUF_TOO_SMALL;
    }

    for (size_t i = 0U; i < len; i++) {
        out[i * 2U]      = HEX[(bytes[i] >> 4) & 0x0FU];
        out[i * 2U + 1U] = HEX[bytes[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
    return KIRA_X509_OK;
}

static bool is_supported_dn_string_tag(uint8_t tag) {
    return tag == KIRA_ASN1_TAG_UTF8_STRING ||
           tag == KIRA_ASN1_TAG_PRINTABLE_STRING ||
           tag == KIRA_ASN1_TAG_T61_STRING ||
           tag == KIRA_ASN1_TAG_IA5_STRING;
}

static int copy_dn_string(const kira_asn1_tlv_t *val_tlv,
                          char *out,
                          size_t out_cap) {
    if (!is_supported_dn_string_tag(val_tlv->tag)) {
        return KIRA_X509_ERR_DER_TAG;
    }
    if (val_tlv->len + 1U > out_cap) {
        return KIRA_X509_ERR_BUF_TOO_SMALL;
    }
    /* Reject embedded NUL bytes to prevent CN prefix spoofing */
    for (size_t i = 0U; i < val_tlv->len; i++) {
        if (val_tlv->value[i] == 0x00U) {
            return KIRA_X509_ERR_STRUCTURE;
        }
    }
    memcpy(out, val_tlv->value, val_tlv->len);
    out[val_tlv->len] = '\0';
    return KIRA_X509_OK;
}

static int parse_x509_name(const kira_asn1_tlv_t *name_seq,
                           char *out_cn,
                           size_t cn_cap,
                           char *out_org,
                           size_t org_cap) {
    if (name_seq->tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }

    size_t pos = 0U;
    while (pos < name_seq->len) {
        kira_asn1_tlv_t rdn_set;
        int rc = kira_asn1_read_tlv(name_seq->value, name_seq->len, &pos, &rdn_set);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (rdn_set.tag != KIRA_ASN1_TAG_SET || rdn_set.len == 0U) {
            return KIRA_X509_ERR_DER_TAG;
        }

        size_t set_pos = 0U;
        while (set_pos < rdn_set.len) {
            kira_asn1_tlv_t atv_seq;
            rc = kira_asn1_read_tlv(rdn_set.value, rdn_set.len, &set_pos, &atv_seq);
            if (rc != KIRA_X509_OK) {
                return rc;
            }
            if (atv_seq.tag != KIRA_ASN1_TAG_SEQUENCE) {
                return KIRA_X509_ERR_DER_TAG;
            }

            size_t atv_pos = 0U;
            kira_asn1_tlv_t oid_tlv;
            kira_asn1_tlv_t val_tlv;
            rc = kira_asn1_read_tlv(atv_seq.value, atv_seq.len, &atv_pos, &oid_tlv);
            if (rc != KIRA_X509_OK) {
                return rc;
            }
            if (oid_tlv.tag != KIRA_ASN1_TAG_OID) {
                return KIRA_X509_ERR_DER_TAG;
            }
            rc = kira_asn1_read_tlv(atv_seq.value, atv_seq.len, &atv_pos, &val_tlv);
            if (rc != KIRA_X509_OK) {
                return rc;
            }
            if (atv_pos != atv_seq.len) {
                return KIRA_X509_ERR_DER_TRAILING;
            }

            char oid_str[KIRA_X509_OID_MAX];
            rc = kira_asn1_decode_oid(oid_tlv.value, oid_tlv.len, oid_str, sizeof(oid_str));
            if (rc != KIRA_X509_OK) {
                return rc;
            }

            if (strcmp(oid_str, "2.5.4.3") == 0 && out_cn[0] == '\0') {
                rc = copy_dn_string(&val_tlv, out_cn, cn_cap);
                if (rc != KIRA_X509_OK) {
                    return rc;
                }
            } else if (strcmp(oid_str, "2.5.4.10") == 0 && out_org[0] == '\0') {
                rc = copy_dn_string(&val_tlv, out_org, org_cap);
                if (rc != KIRA_X509_OK) {
                    return rc;
                }
            }
        }
    }

    return KIRA_X509_OK;
}

static int parse_alg_identifier(const kira_asn1_tlv_t *alg_seq,
                                char *out_oid,
                                size_t oid_cap,
                                char *out_param_oid,
                                size_t param_cap) {
    if (alg_seq->tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }

    size_t pos = 0U;
    kira_asn1_tlv_t oid_tlv;
    int rc = kira_asn1_read_tlv(alg_seq->value, alg_seq->len, &pos, &oid_tlv);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (oid_tlv.tag != KIRA_ASN1_TAG_OID) {
        return KIRA_X509_ERR_DER_TAG;
    }

    rc = kira_asn1_decode_oid(oid_tlv.value, oid_tlv.len, out_oid, oid_cap);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    if (pos < alg_seq->len) {
        kira_asn1_tlv_t param_tlv;
        rc = kira_asn1_read_tlv(alg_seq->value, alg_seq->len, &pos, &param_tlv);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (pos != alg_seq->len) {
            return KIRA_X509_ERR_DER_TRAILING;
        }
        if (out_param_oid != NULL && param_cap > 0U &&
            param_tlv.tag == KIRA_ASN1_TAG_OID) {
            rc = kira_asn1_decode_oid(param_tlv.value, param_tlv.len,
                                      out_param_oid, param_cap);
            if (rc != KIRA_X509_OK) {
                return rc;
            }
        }
    }

    return KIRA_X509_OK;
}

int kira_x509_parse_der(const uint8_t *der,
                        size_t der_len,
                        kira_x509_cert_t *out) {
    if (der == NULL || der_len == 0U || out == NULL) {
        return KIRA_X509_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    /* 1. Top-level Certificate ::= SEQUENCE */
    size_t top_pos = 0U;
    kira_asn1_tlv_t cert_seq;
    int rc = kira_asn1_read_tlv(der, der_len, &top_pos, &cert_seq);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (cert_seq.tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }
    if (top_pos != der_len) {
        return KIRA_X509_ERR_DER_TRAILING;
    }

    /* 2. Certificate members: tbsCertificate, signatureAlgorithm, signatureValue */
    size_t cert_pos = 0U;
    kira_asn1_tlv_t tbs_seq;
    kira_asn1_tlv_t outer_sig_alg;
    kira_asn1_tlv_t sig_val;

    rc = kira_asn1_read_tlv(cert_seq.value, cert_seq.len, &cert_pos, &tbs_seq);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (tbs_seq.tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }

    rc = kira_asn1_read_tlv(cert_seq.value, cert_seq.len, &cert_pos, &outer_sig_alg);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    char outer_sig_oid[KIRA_X509_OID_MAX];
    outer_sig_oid[0] = '\0';
    rc = parse_alg_identifier(&outer_sig_alg, outer_sig_oid, sizeof(outer_sig_oid), NULL, 0U);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    rc = kira_asn1_read_tlv(cert_seq.value, cert_seq.len, &cert_pos, &sig_val);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    rc = validate_bit_string(&sig_val, NULL);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    if (cert_pos != cert_seq.len) {
        return KIRA_X509_ERR_DER_TRAILING;
    }

    /* 3. Walk tbsCertificate */
    size_t tbs_pos = 0U;
    kira_asn1_tlv_t field;

    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    /* 3a. Optional [0] EXPLICIT Version (defaults to v1) */
    if (field.tag == KIRA_ASN1_TAG_CTX_CONSTRUCTED_0) {
        size_t ver_pos = 0U;
        kira_asn1_tlv_t ver_int;
        rc = kira_asn1_read_tlv(field.value, field.len, &ver_pos, &ver_int);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (ver_pos != field.len) {
            return KIRA_X509_ERR_DER_TRAILING;
        }
        rc = validate_der_integer(&ver_int);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (ver_int.len != 1U || ver_int.value[0] > 2U) {
            return KIRA_X509_ERR_VERSION;
        }
        out->version = (uint8_t)(ver_int.value[0] + 1U);

        /* Advance to serialNumber */
        rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
    } else {
        out->version = 1U;
    }

    /* 3b. serialNumber INTEGER */
    rc = format_serial_hex(&field, out->serial_hex, sizeof(out->serial_hex));
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    /* 3c. signature AlgorithmIdentifier */
    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    rc = parse_alg_identifier(&field, out->sig_alg_oid, sizeof(out->sig_alg_oid), NULL, 0U);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (strcmp(outer_sig_oid, out->sig_alg_oid) != 0) {
        return KIRA_X509_ERR_STRUCTURE;
    }

    /* 3d. issuer Name */
    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    rc = parse_x509_name(&field,
                         out->issuer_cn, sizeof(out->issuer_cn),
                         out->issuer_org, sizeof(out->issuer_org));
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    /* 3e. validity SEQUENCE { notBefore, notAfter } */
    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (field.tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }
    {
        size_t val_pos = 0U;
        kira_asn1_tlv_t nb_tlv, na_tlv;
        rc = kira_asn1_read_tlv(field.value, field.len, &val_pos, &nb_tlv);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = parse_asn1_time(&nb_tlv, out->not_before, sizeof(out->not_before));
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = kira_asn1_read_tlv(field.value, field.len, &val_pos, &na_tlv);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = parse_asn1_time(&na_tlv, out->not_after, sizeof(out->not_after));
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (val_pos != field.len) {
            return KIRA_X509_ERR_DER_TRAILING;
        }
        if (strcmp(out->not_before, out->not_after) > 0) {
            return KIRA_X509_ERR_TIME;
        }
    }

    /* 3f. subject Name */
    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    rc = parse_x509_name(&field,
                         out->subject_cn, sizeof(out->subject_cn),
                         out->subject_org, sizeof(out->subject_org));
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    /* 3g. subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey } */
    rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &field);
    if (rc != KIRA_X509_OK) {
        return rc;
    }
    if (field.tag != KIRA_ASN1_TAG_SEQUENCE) {
        return KIRA_X509_ERR_DER_TAG;
    }
    {
        size_t spki_pos = 0U;
        kira_asn1_tlv_t pk_alg, pk_bits;
        rc = kira_asn1_read_tlv(field.value, field.len, &spki_pos, &pk_alg);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = parse_alg_identifier(&pk_alg,
                                  out->pubkey_alg_oid, sizeof(out->pubkey_alg_oid),
                                  out->pubkey_param_oid, sizeof(out->pubkey_param_oid));
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = kira_asn1_read_tlv(field.value, field.len, &spki_pos, &pk_bits);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        rc = validate_bit_string(&pk_bits, &out->pubkey_bit_len);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
        if (spki_pos != field.len) {
            return KIRA_X509_ERR_DER_TRAILING;
        }
    }

    /* 3h. Validate any optional trailing fields (uniqueIDs / extensions) */
    while (tbs_pos < tbs_seq.len) {
        kira_asn1_tlv_t opt;
        rc = kira_asn1_read_tlv(tbs_seq.value, tbs_seq.len, &tbs_pos, &opt);
        if (rc != KIRA_X509_OK) {
            return rc;
        }
    }

    out->der_len = der_len;
    return KIRA_X509_OK;
}

int kira_x509_parse_pem(const char *pem,
                        size_t pem_len,
                        kira_x509_cert_t *out) {
    if (pem == NULL || pem_len == 0U || out == NULL) {
        return KIRA_X509_ERR_ARGS;
    }

    uint8_t der_buf[KIRA_X509_MAX_DER_SIZE];
    size_t der_len = 0U;

    int rc = kira_x509_pem_to_der(pem, pem_len, der_buf, sizeof(der_buf), &der_len);
    if (rc != KIRA_X509_OK) {
        return rc;
    }

    return kira_x509_parse_der(der_buf, der_len, out);
}

const char *kira_x509_oid_name(const char *oid) {
    if (oid == NULL) {
        return "unknown";
    }
    if (strcmp(oid, "1.2.840.113549.1.1.1") == 0)  return "rsaEncryption";
    if (strcmp(oid, "1.2.840.113549.1.1.5") == 0)  return "sha1WithRSAEncryption";
    if (strcmp(oid, "1.2.840.113549.1.1.11") == 0) return "sha256WithRSAEncryption";
    if (strcmp(oid, "1.2.840.113549.1.1.12") == 0) return "sha384WithRSAEncryption";
    if (strcmp(oid, "1.2.840.113549.1.1.13") == 0) return "sha512WithRSAEncryption";
    if (strcmp(oid, "1.2.840.10045.2.1") == 0)     return "id-ecPublicKey";
    if (strcmp(oid, "1.2.840.10045.3.1.7") == 0)   return "prime256v1";
    if (strcmp(oid, "1.3.132.0.34") == 0)          return "secp384r1";
    if (strcmp(oid, "1.3.132.0.35") == 0)          return "secp521r1";
    if (strcmp(oid, "1.2.840.10045.4.3.2") == 0)   return "ecdsa-with-SHA256";
    if (strcmp(oid, "1.2.840.10045.4.3.3") == 0)   return "ecdsa-with-SHA384";
    if (strcmp(oid, "1.2.840.10045.4.3.4") == 0)   return "ecdsa-with-SHA512";
    if (strcmp(oid, "1.3.101.112") == 0)           return "id-Ed25519";
    if (strcmp(oid, "1.3.101.113") == 0)           return "id-Ed448";
    return "unknown";
}

const char *kira_x509_strerror(int err) {
    switch (err) {
        case KIRA_X509_OK:                return "ok";
        case KIRA_X509_ERR_ARGS:          return "invalid arguments";
        case KIRA_X509_ERR_PEM_FORMAT:    return "malformed PEM boundaries";
        case KIRA_X509_ERR_BASE64:        return "invalid Base64 encoding";
        case KIRA_X509_ERR_BUF_TOO_SMALL: return "output buffer too small";
        case KIRA_X509_ERR_DER_TRUNCATED: return "truncated ASN.1 DER input";
        case KIRA_X509_ERR_DER_LENGTH:    return "invalid or non-minimal DER length";
        case KIRA_X509_ERR_DER_TAG:       return "unexpected or unsupported ASN.1 tag";
        case KIRA_X509_ERR_DER_TRAILING:  return "unexpected trailing DER bytes";
        case KIRA_X509_ERR_OID:           return "malformed ASN.1 OID";
        case KIRA_X509_ERR_TIME:          return "malformed ASN.1 validity timestamp";
        case KIRA_X509_ERR_VERSION:       return "unsupported X.509 version";
        case KIRA_X509_ERR_STRUCTURE:     return "invalid X.509 DER structure";
        default:                          return "unknown error";
    }
}
