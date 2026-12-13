#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_mdns.h"

#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* =========================================================================
 * Internal Byte-Order & String Helpers
 * ========================================================================= */

static void put_u16(uint8_t *buf, uint16_t v) {
    buf[0] = (uint8_t)((v >> 8) & 0xFFU);
    buf[1] = (uint8_t)(v & 0xFFU);
}

static void put_u32(uint8_t *buf, uint32_t v) {
    buf[0] = (uint8_t)((v >> 24) & 0xFFU);
    buf[1] = (uint8_t)((v >> 16) & 0xFFU);
    buf[2] = (uint8_t)((v >> 8) & 0xFFU);
    buf[3] = (uint8_t)(v & 0xFFU);
}

static uint16_t get_u16(const uint8_t *buf) {
    return (uint16_t)(((uint16_t)buf[0] << 8) | (uint16_t)buf[1]);
}

static uint32_t get_u32(const uint8_t *buf) {
    return ((uint32_t)buf[0] << 24) |
           ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8)  |
           ((uint32_t)buf[3]);
}

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

static bool ascii_ieq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_lower(*a) != ascii_lower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static uint64_t add_ttl_ms(uint64_t now_ms, uint32_t ttl_sec) {
    uint64_t delta = (uint64_t)ttl_sec * 1000ULL;
    if (UINT64_MAX - now_ms < delta) {
        return UINT64_MAX;
    }
    return now_ms + delta;
}

static void copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Split "<instance>.<service_type>" into instance and service_type */
static void split_fullname(const char *fullname,
                           char *out_instance,
                           size_t instance_cap,
                           char *out_service,
                           size_t service_cap) {
    if (fullname == NULL) {
        if (out_instance != NULL && instance_cap > 0U) {
            out_instance[0] = '\0';
        }
        if (out_service != NULL && service_cap > 0U) {
            out_service[0] = '\0';
        }
        return;
    }

    const char *dot = strchr(fullname, '.');
    if (dot == NULL) {
        copy_str(out_instance, instance_cap, fullname);
        if (out_service != NULL && service_cap > 0U) {
            out_service[0] = '\0';
        }
        return;
    }

    size_t inst_len = (size_t)(dot - fullname);
    if (out_instance != NULL && instance_cap > 0U) {
        if (inst_len >= instance_cap) {
            inst_len = instance_cap - 1U;
        }
        memcpy(out_instance, fullname, inst_len);
        out_instance[inst_len] = '\0';
    }
    copy_str(out_service, service_cap, dot + 1);
}

/* =========================================================================
 * Utility Helpers
 * ========================================================================= */

const char *kira_mdns_strerror(kira_mdns_err_t err) {
    switch (err) {
        case KIRA_MDNS_OK:            return "OK";
        case KIRA_MDNS_ERR_INVAL:     return "Invalid argument";
        case KIRA_MDNS_ERR_NAME:      return "Invalid DNS/DNS-SD name";
        case KIRA_MDNS_ERR_BUFFER:    return "Output buffer too small";
        case KIRA_MDNS_ERR_TRUNCATED: return "Truncated mDNS packet";
        case KIRA_MDNS_ERR_FORMAT:    return "Malformed mDNS wire format";
        case KIRA_MDNS_ERR_LOOP:      return "Compression pointer loop";
        case KIRA_MDNS_ERR_OVERFLOW:  return "Record or cache capacity exceeded";
        case KIRA_MDNS_ERR_NOT_FOUND: return "Entry not found";
        default:                      return "Unknown error";
    }
}

const char *kira_mdns_type_name(uint16_t type) {
    switch (type) {
        case KIRA_MDNS_TYPE_A:    return "A";
        case KIRA_MDNS_TYPE_PTR:  return "PTR";
        case KIRA_MDNS_TYPE_TXT:  return "TXT";
        case KIRA_MDNS_TYPE_AAAA: return "AAAA";
        case KIRA_MDNS_TYPE_SRV:  return "SRV";
        case KIRA_MDNS_TYPE_ANY:  return "ANY";
        default:                  return "UNKNOWN";
    }
}

bool kira_mdns_name_equals(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    while (la > 0U && a[la - 1U] == '.') {
        la--;
    }
    while (lb > 0U && b[lb - 1U] == '.') {
        lb--;
    }
    if (la != lb) {
        return false;
    }
    for (size_t i = 0U; i < la; ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

kira_mdns_err_t kira_mdns_format_ipv4(const uint8_t ipv4[4], char *out, size_t out_cap) {
    if (ipv4 == NULL || out == NULL || out_cap == 0U) {
        return KIRA_MDNS_ERR_INVAL;
    }
    int n = snprintf(out, out_cap, "%u.%u.%u.%u",
                     (unsigned)ipv4[0], (unsigned)ipv4[1],
                     (unsigned)ipv4[2], (unsigned)ipv4[3]);
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_MDNS_ERR_BUFFER;
    }
    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_parse_ipv4(const char *str, uint8_t out_ipv4[4]) {
    if (str == NULL || out_ipv4 == NULL || str[0] == '\0') {
        return KIRA_MDNS_ERR_INVAL;
    }
    uint8_t octets[4] = {0U, 0U, 0U, 0U};
    const char *p = str;
    for (int i = 0; i < 4; ++i) {
        if (!isdigit((unsigned char)*p)) {
            return KIRA_MDNS_ERR_FORMAT;
        }
        unsigned int val = 0U;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10U + (unsigned int)(*p - '0');
            if (val > 255U || ++digits > 3) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            p++;
        }
        octets[i] = (uint8_t)val;
        if (i < 3) {
            if (*p != '.') {
                return KIRA_MDNS_ERR_FORMAT;
            }
            p++;
        }
    }
    if (*p != '\0') {
        return KIRA_MDNS_ERR_FORMAT;
    }
    memcpy(out_ipv4, octets, 4U);
    return KIRA_MDNS_OK;
}

/* =========================================================================
 * Domain Name Wire Codec (RFC 1035 + RFC 6763 DNS-SD labels & compression)
 * ========================================================================= */

kira_mdns_err_t kira_mdns_encode_name(const char *name,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len) {
    if (name == NULL || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }

    size_t slen = strlen(name);
    if (slen == 0U) {
        return KIRA_MDNS_ERR_NAME;
    }

    /* Root domain "." */
    if (slen == 1U && name[0] == '.') {
        if (out_cap < 1U) {
            return KIRA_MDNS_ERR_BUFFER;
        }
        out[0] = 0x00U;
        *out_len = 1U;
        return KIRA_MDNS_OK;
    }

    /* Strip single trailing dot */
    if (name[slen - 1U] == '.') {
        slen--;
        if (slen == 0U || name[slen - 1U] == '.') {
            return KIRA_MDNS_ERR_NAME;
        }
    }

    /* Reject leading dot */
    if (name[0] == '.') {
        return KIRA_MDNS_ERR_NAME;
    }

    size_t pos = 0U;
    size_t i = 0U;
    while (i < slen) {
        size_t label_start = i;
        while (i < slen && name[i] != '.') {
            unsigned char ch = (unsigned char)name[i];
            /* Reject ASCII control characters */
            if (ch < 0x20U || ch == 0x7FU) {
                return KIRA_MDNS_ERR_NAME;
            }
            i++;
        }

        size_t label_len = i - label_start;
        if (label_len == 0U || label_len > KIRA_MDNS_MAX_LABEL_LEN) {
            return KIRA_MDNS_ERR_NAME;
        }

        /* Wire length check: +1 length byte + label + 1 final null terminator <= 255 */
        if (pos + 1U + label_len + 1U > KIRA_MDNS_MAX_NAME_LEN) {
            return KIRA_MDNS_ERR_NAME;
        }
        if (pos + 1U + label_len + 1U > out_cap) {
            return KIRA_MDNS_ERR_BUFFER;
        }

        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, name + label_start, label_len);
        pos += label_len;

        if (i < slen && name[i] == '.') {
            i++;
            if (i == slen) {
                return KIRA_MDNS_ERR_NAME;
            }
        }
    }

    if (pos + 1U > out_cap) {
        return KIRA_MDNS_ERR_BUFFER;
    }
    out[pos++] = 0x00U;
    *out_len = pos;
    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_decode_name(const uint8_t *packet,
                                      size_t packet_len,
                                      size_t offset,
                                      char *out,
                                      size_t out_cap,
                                      size_t *next_offset) {
    if (packet == NULL || out == NULL || out_cap == 0U || next_offset == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    if (offset >= packet_len) {
        return KIRA_MDNS_ERR_TRUNCATED;
    }

    size_t cur = offset;
    size_t out_pos = 0U;
    size_t wire_consumed = 0U;
    size_t hops = 0U;
    bool jumped = false;

    for (;;) {
        if (cur >= packet_len) {
            return KIRA_MDNS_ERR_TRUNCATED;
        }

        uint8_t len = packet[cur];

        if (len == 0x00U) {
            if (!jumped) {
                *next_offset = cur + 1U;
            }
            break;
        }

        uint8_t tag = (uint8_t)(len & 0xC0U);
        if (tag == 0xC0U) {
            /* RFC 1035 Section 4.1.4 compression pointer */
            if (cur + 1U >= packet_len) {
                return KIRA_MDNS_ERR_TRUNCATED;
            }
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3FU) << 8) | (uint16_t)packet[cur + 1U]);
            if (ptr >= packet_len) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            if (!jumped) {
                *next_offset = cur + 2U;
                jumped = true;
            }
            if (++hops > KIRA_MDNS_MAX_PTR_HOPS) {
                return KIRA_MDNS_ERR_LOOP;
            }
            cur = (size_t)ptr;
            continue;
        }

        if (tag != 0x00U) {
            /* Reserved label bits 01 or 10 */
            return KIRA_MDNS_ERR_FORMAT;
        }

        if (cur + 1U + (size_t)len > packet_len) {
            return KIRA_MDNS_ERR_TRUNCATED;
        }

        wire_consumed += 1U + (size_t)len;
        if (wire_consumed + 1U > KIRA_MDNS_MAX_NAME_LEN) {
            return KIRA_MDNS_ERR_LOOP;
        }

        if (out_pos > 0U) {
            if (out_pos + 1U >= out_cap) {
                return KIRA_MDNS_ERR_BUFFER;
            }
            out[out_pos++] = '.';
        }

        if (out_pos + (size_t)len >= out_cap) {
            return KIRA_MDNS_ERR_BUFFER;
        }

        memcpy(out + out_pos, packet + cur + 1U, (size_t)len);
        out_pos += (size_t)len;
        cur += 1U + (size_t)len;
    }

    if (out_pos == 0U) {
        if (out_cap < 2U) {
            return KIRA_MDNS_ERR_BUFFER;
        }
        out[0] = '.';
        out[1] = '\0';
    } else {
        out[out_pos] = '\0';
    }

    return KIRA_MDNS_OK;
}

/* =========================================================================
 * TXT Record Key=Value Attribute Codec (RFC 6763 Section 6)
 * ========================================================================= */

void kira_mdns_txt_init(kira_mdns_txt_t *txt) {
    if (txt != NULL) {
        memset(txt, 0, sizeof(*txt));
    }
}

kira_mdns_err_t kira_mdns_txt_set(kira_mdns_txt_t *txt,
                                  const char *key,
                                  const char *value) {
    if (txt == NULL || key == NULL || key[0] == '\0') {
        return KIRA_MDNS_ERR_INVAL;
    }

    size_t klen = strlen(key);
    if (klen >= KIRA_MDNS_MAX_TXT_KEY_LEN) {
        return KIRA_MDNS_ERR_FORMAT;
    }
    /* RFC 6763 Section 6.4: keys must not contain '=' or non-printable ASCII */
    for (size_t i = 0U; i < klen; ++i) {
        unsigned char c = (unsigned char)key[i];
        if (c < 0x20U || c > 0x7EU || c == '=') {
            return KIRA_MDNS_ERR_FORMAT;
        }
    }

    size_t vlen = 0U;
    if (value != NULL) {
        vlen = strlen(value);
        if (vlen >= KIRA_MDNS_MAX_TXT_VAL_LEN) {
            return KIRA_MDNS_ERR_FORMAT;
        }
        if (klen + 1U + vlen > 255U) {
            return KIRA_MDNS_ERR_FORMAT;
        }
    }

    /* Update existing key if present (case-insensitive) */
    for (size_t i = 0U; i < txt->count; ++i) {
        if (ascii_ieq(txt->entries[i].key, key)) {
            copy_str(txt->entries[i].key, sizeof(txt->entries[i].key), key);
            if (value != NULL) {
                copy_str(txt->entries[i].value, sizeof(txt->entries[i].value), value);
                txt->entries[i].has_value = true;
            } else {
                txt->entries[i].value[0] = '\0';
                txt->entries[i].has_value = false;
            }
            return KIRA_MDNS_OK;
        }
    }

    if (txt->count >= KIRA_MDNS_MAX_TXT_PAIRS) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }

    kira_mdns_txt_kv_t *kv = &txt->entries[txt->count++];
    copy_str(kv->key, sizeof(kv->key), key);
    if (value != NULL) {
        copy_str(kv->value, sizeof(kv->value), value);
        kv->has_value = true;
    } else {
        kv->value[0] = '\0';
        kv->has_value = false;
    }
    return KIRA_MDNS_OK;
}

const kira_mdns_txt_kv_t *kira_mdns_txt_get(const kira_mdns_txt_t *txt,
                                            const char *key) {
    if (txt == NULL || key == NULL || key[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < txt->count; ++i) {
        if (ascii_ieq(txt->entries[i].key, key)) {
            return &txt->entries[i];
        }
    }
    return NULL;
}

kira_mdns_err_t kira_mdns_txt_encode(const kira_mdns_txt_t *txt,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (txt == NULL || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }

    /* RFC 6763 Section 6.1: Empty TXT record is encoded as a single zero byte */
    if (txt->count == 0U) {
        if (out_cap < 1U) {
            return KIRA_MDNS_ERR_BUFFER;
        }
        out[0] = 0x00U;
        *out_len = 1U;
        return KIRA_MDNS_OK;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < txt->count; ++i) {
        const kira_mdns_txt_kv_t *kv = &txt->entries[i];
        size_t klen = strlen(kv->key);
        size_t vlen = kv->has_value ? strlen(kv->value) : 0U;
        size_t slen = kv->has_value ? (klen + 1U + vlen) : klen;

        if (klen == 0U || slen > 255U) {
            return KIRA_MDNS_ERR_FORMAT;
        }
        if (pos + 1U + slen > out_cap) {
            return KIRA_MDNS_ERR_BUFFER;
        }

        out[pos++] = (uint8_t)slen;
        memcpy(out + pos, kv->key, klen);
        pos += klen;
        if (kv->has_value) {
            out[pos++] = (uint8_t)'=';
            if (vlen > 0U) {
                memcpy(out + pos, kv->value, vlen);
                pos += vlen;
            }
        }
    }

    *out_len = pos;
    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_txt_decode(const uint8_t *rdata,
                                     size_t rdlength,
                                     kira_mdns_txt_t *out) {
    if (out == NULL || (rdata == NULL && rdlength > 0U)) {
        return KIRA_MDNS_ERR_INVAL;
    }

    kira_mdns_txt_init(out);

    size_t pos = 0U;
    while (pos < rdlength) {
        uint8_t slen = rdata[pos++];
        if (pos + (size_t)slen > rdlength) {
            return KIRA_MDNS_ERR_TRUNCATED;
        }

        if (slen == 0U) {
            /* RFC 6763 Section 6.1: zero-length string is ignored */
            continue;
        }

        const uint8_t *str = rdata + pos;
        pos += (size_t)slen;

        /* Find first '=' */
        const uint8_t *eq = NULL;
        for (size_t i = 0U; i < (size_t)slen; ++i) {
            if (str[i] == (uint8_t)'=') {
                eq = str + i;
                break;
            }
        }

        size_t klen = (eq != NULL) ? (size_t)(eq - str) : (size_t)slen;
        if (klen == 0U) {
            /* RFC 6763 Section 6.4: ignore strings starting with '=' */
            continue;
        }
        if (klen >= KIRA_MDNS_MAX_TXT_KEY_LEN) {
            return KIRA_MDNS_ERR_FORMAT;
        }

        char key_buf[KIRA_MDNS_MAX_TXT_KEY_LEN];
        memcpy(key_buf, str, klen);
        key_buf[klen] = '\0';

        /* RFC 6763 Section 6.4: if duplicate key appears, first occurrence wins */
        if (kira_mdns_txt_get(out, key_buf) != NULL) {
            continue;
        }

        if (out->count >= KIRA_MDNS_MAX_TXT_PAIRS) {
            return KIRA_MDNS_ERR_OVERFLOW;
        }

        kira_mdns_txt_kv_t *kv = &out->entries[out->count++];
        memcpy(kv->key, key_buf, klen + 1U);

        if (eq != NULL) {
            size_t vlen = (size_t)slen - klen - 1U;
            if (vlen >= KIRA_MDNS_MAX_TXT_VAL_LEN) {
                vlen = KIRA_MDNS_MAX_TXT_VAL_LEN - 1U;
            }
            if (vlen > 0U) {
                memcpy(kv->value, eq + 1, vlen);
            }
            kv->value[vlen] = '\0';
            kv->has_value = true;
        } else {
            kv->value[0] = '\0';
            kv->has_value = false;
        }
    }

    return KIRA_MDNS_OK;
}

/* =========================================================================
 * mDNS Message Encode / Decode
 * ========================================================================= */

static kira_mdns_err_t encode_record(const kira_mdns_record_t *rec,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *io_pos) {
    size_t pos = *io_pos;
    size_t name_len = 0U;

    kira_mdns_err_t err = kira_mdns_encode_name(rec->name, out + pos, out_cap - pos, &name_len);
    if (err != KIRA_MDNS_OK) {
        return err;
    }
    pos += name_len;

    /* Fixed 10-byte RR header: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) */
    if (pos + 10U > out_cap) {
        return KIRA_MDNS_ERR_BUFFER;
    }

    uint16_t wire_class = (uint16_t)((rec->rclass & KIRA_MDNS_CLASS_MASK) |
                                     (rec->cache_flush ? KIRA_MDNS_CACHE_FLUSH_BIT : 0U));
    put_u16(out + pos, rec->type);
    put_u16(out + pos + 2U, wire_class);
    put_u32(out + pos + 4U, rec->ttl);
    size_t rdlen_off = pos + 8U;
    pos += 10U;

    size_t rdata_start = pos;

    switch (rec->type) {
        case KIRA_MDNS_TYPE_A: {
            if (pos + 4U > out_cap) {
                return KIRA_MDNS_ERR_BUFFER;
            }
            memcpy(out + pos, rec->ipv4, 4U);
            pos += 4U;
            break;
        }
        case KIRA_MDNS_TYPE_PTR: {
            size_t ptr_len = 0U;
            err = kira_mdns_encode_name(rec->ptr_name, out + pos, out_cap - pos, &ptr_len);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            pos += ptr_len;
            break;
        }
        case KIRA_MDNS_TYPE_SRV: {
            if (pos + 6U > out_cap) {
                return KIRA_MDNS_ERR_BUFFER;
            }
            put_u16(out + pos, rec->srv_priority);
            put_u16(out + pos + 2U, rec->srv_weight);
            put_u16(out + pos + 4U, rec->srv_port);
            pos += 6U;
            size_t tgt_len = 0U;
            err = kira_mdns_encode_name(rec->srv_target, out + pos, out_cap - pos, &tgt_len);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            pos += tgt_len;
            break;
        }
        case KIRA_MDNS_TYPE_TXT: {
            size_t txt_len = 0U;
            err = kira_mdns_txt_encode(&rec->txt, out + pos, out_cap - pos, &txt_len);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            pos += txt_len;
            break;
        }
        default: {
            if (rec->raw_len > 0U) {
                if (pos + rec->raw_len > out_cap) {
                    return KIRA_MDNS_ERR_BUFFER;
                }
                memcpy(out + pos, rec->raw, rec->raw_len);
                pos += rec->raw_len;
            }
            break;
        }
    }

    size_t rdlen = pos - rdata_start;
    if (rdlen > 65535U) {
        return KIRA_MDNS_ERR_FORMAT;
    }
    put_u16(out + rdlen_off, (uint16_t)rdlen);
    *io_pos = pos;
    return KIRA_MDNS_OK;
}

static kira_mdns_err_t decode_record(const uint8_t *packet,
                                     size_t packet_len,
                                     size_t *io_pos,
                                     kira_mdns_record_t *rec) {
    memset(rec, 0, sizeof(*rec));

    size_t pos = *io_pos;
    size_t next = 0U;
    kira_mdns_err_t err = kira_mdns_decode_name(packet, packet_len, pos,
                                                rec->name, sizeof(rec->name), &next);
    if (err != KIRA_MDNS_OK) {
        return err;
    }
    pos = next;

    if (pos + 10U > packet_len) {
        return KIRA_MDNS_ERR_TRUNCATED;
    }

    rec->type = get_u16(packet + pos);
    uint16_t raw_class = get_u16(packet + pos + 2U);
    rec->cache_flush = (raw_class & KIRA_MDNS_CACHE_FLUSH_BIT) != 0U;
    rec->rclass = (uint16_t)(raw_class & KIRA_MDNS_CLASS_MASK);
    rec->ttl = get_u32(packet + pos + 4U);
    rec->rdlength = get_u16(packet + pos + 8U);
    pos += 10U;

    if (pos + (size_t)rec->rdlength > packet_len) {
        return KIRA_MDNS_ERR_TRUNCATED;
    }

    size_t rdata_off = pos;
    size_t rdata_end = pos + (size_t)rec->rdlength;

    if (rec->rdlength <= KIRA_MDNS_MAX_RDATA_RAW) {
        memcpy(rec->raw, packet + rdata_off, (size_t)rec->rdlength);
        rec->raw_len = (size_t)rec->rdlength;
    }

    switch (rec->type) {
        case KIRA_MDNS_TYPE_A: {
            if (rec->rdlength != 4U) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            memcpy(rec->ipv4, packet + rdata_off, 4U);
            (void)kira_mdns_format_ipv4(rec->ipv4, rec->ipv4_str, sizeof(rec->ipv4_str));
            break;
        }
        case KIRA_MDNS_TYPE_PTR: {
            size_t ptr_next = 0U;
            err = kira_mdns_decode_name(packet, packet_len, rdata_off,
                                        rec->ptr_name, sizeof(rec->ptr_name), &ptr_next);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            if (ptr_next != rdata_end) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            break;
        }
        case KIRA_MDNS_TYPE_SRV: {
            if (rec->rdlength < 7U) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            rec->srv_priority = get_u16(packet + rdata_off);
            rec->srv_weight   = get_u16(packet + rdata_off + 2U);
            rec->srv_port     = get_u16(packet + rdata_off + 4U);
            size_t tgt_next = 0U;
            err = kira_mdns_decode_name(packet, packet_len, rdata_off + 6U,
                                        rec->srv_target, sizeof(rec->srv_target), &tgt_next);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            if (tgt_next != rdata_end) {
                return KIRA_MDNS_ERR_FORMAT;
            }
            break;
        }
        case KIRA_MDNS_TYPE_TXT: {
            err = kira_mdns_txt_decode(packet + rdata_off, (size_t)rec->rdlength, &rec->txt);
            if (err != KIRA_MDNS_OK) {
                return err;
            }
            break;
        }
        default:
            break;
    }

    *io_pos = rdata_end;
    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_encode_message(const kira_mdns_message_t *msg,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len) {
    if (msg == NULL || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    if (msg->question_count > KIRA_MDNS_MAX_QUESTIONS ||
        msg->answer_count > KIRA_MDNS_MAX_RECORDS ||
        msg->authority_count > KIRA_MDNS_MAX_RECORDS ||
        msg->additional_count > KIRA_MDNS_MAX_RECORDS) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }
    if (out_cap < KIRA_MDNS_HEADER_SIZE) {
        return KIRA_MDNS_ERR_BUFFER;
    }

    uint16_t flags = msg->header.flags;
    if (msg->header.qr) {
        flags |= KIRA_MDNS_FLAG_QR;
    }
    if (msg->header.aa) {
        flags |= KIRA_MDNS_FLAG_AA;
    }
    if (msg->header.tc) {
        flags |= KIRA_MDNS_FLAG_TC;
    }
    flags |= (uint16_t)(((uint16_t)(msg->header.opcode & 0x0FU)) << KIRA_MDNS_FLAG_OPCODE_SHIFT);
    flags |= (uint16_t)(msg->header.rcode & KIRA_MDNS_FLAG_RCODE_MASK);

    put_u16(out + 0U, msg->header.id);
    put_u16(out + 2U, flags);
    put_u16(out + 4U, (uint16_t)msg->question_count);
    put_u16(out + 6U, (uint16_t)msg->answer_count);
    put_u16(out + 8U, (uint16_t)msg->authority_count);
    put_u16(out + 10U, (uint16_t)msg->additional_count);

    size_t pos = KIRA_MDNS_HEADER_SIZE;

    for (size_t i = 0U; i < msg->question_count; ++i) {
        const kira_mdns_question_t *q = &msg->questions[i];
        size_t qlen = 0U;
        kira_mdns_err_t err = kira_mdns_encode_name(q->qname, out + pos, out_cap - pos, &qlen);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
        pos += qlen;
        if (pos + 4U > out_cap) {
            return KIRA_MDNS_ERR_BUFFER;
        }
        uint16_t wire_qclass = (uint16_t)((q->qclass & KIRA_MDNS_CLASS_MASK) |
                                          (q->unicast_response ? KIRA_MDNS_QU_BIT : 0U));
        put_u16(out + pos, q->qtype);
        put_u16(out + pos + 2U, wire_qclass);
        pos += 4U;
    }

    for (size_t i = 0U; i < msg->answer_count; ++i) {
        kira_mdns_err_t err = encode_record(&msg->answers[i], out, out_cap, &pos);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
    }

    for (size_t i = 0U; i < msg->authority_count; ++i) {
        kira_mdns_err_t err = encode_record(&msg->authorities[i], out, out_cap, &pos);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
    }

    for (size_t i = 0U; i < msg->additional_count; ++i) {
        kira_mdns_err_t err = encode_record(&msg->additionals[i], out, out_cap, &pos);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
    }

    *out_len = pos;
    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_decode_message(const uint8_t *packet,
                                         size_t packet_len,
                                         kira_mdns_message_t *out) {
    if (packet == NULL || out == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    if (packet_len < KIRA_MDNS_HEADER_SIZE) {
        return KIRA_MDNS_ERR_TRUNCATED;
    }

    memset(out, 0, sizeof(*out));

    out->header.id      = get_u16(packet + 0U);
    out->header.flags   = get_u16(packet + 2U);
    out->header.qdcount = get_u16(packet + 4U);
    out->header.ancount = get_u16(packet + 6U);
    out->header.nscount = get_u16(packet + 8U);
    out->header.arcount = get_u16(packet + 10U);

    out->header.qr     = (out->header.flags & KIRA_MDNS_FLAG_QR) != 0U;
    out->header.opcode = (uint8_t)((out->header.flags & KIRA_MDNS_FLAG_OPCODE_MASK) >> KIRA_MDNS_FLAG_OPCODE_SHIFT);
    out->header.aa     = (out->header.flags & KIRA_MDNS_FLAG_AA) != 0U;
    out->header.tc     = (out->header.flags & KIRA_MDNS_FLAG_TC) != 0U;
    out->header.rcode  = (uint8_t)(out->header.flags & KIRA_MDNS_FLAG_RCODE_MASK);

    if (out->header.qdcount > KIRA_MDNS_MAX_QUESTIONS ||
        out->header.ancount > KIRA_MDNS_MAX_RECORDS ||
        out->header.nscount > KIRA_MDNS_MAX_RECORDS ||
        out->header.arcount > KIRA_MDNS_MAX_RECORDS) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }

    size_t pos = KIRA_MDNS_HEADER_SIZE;

    for (uint16_t i = 0U; i < out->header.qdcount; ++i) {
        kira_mdns_question_t *q = &out->questions[i];
        size_t next = 0U;
        kira_mdns_err_t err = kira_mdns_decode_name(packet, packet_len, pos,
                                                    q->qname, sizeof(q->qname), &next);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
        pos = next;
        if (pos + 4U > packet_len) {
            return KIRA_MDNS_ERR_TRUNCATED;
        }
        q->qtype = get_u16(packet + pos);
        uint16_t raw_qclass = get_u16(packet + pos + 2U);
        q->unicast_response = (raw_qclass & KIRA_MDNS_QU_BIT) != 0U;
        q->qclass = (uint16_t)(raw_qclass & KIRA_MDNS_CLASS_MASK);
        pos += 4U;
        out->question_count++;
    }

    for (uint16_t i = 0U; i < out->header.ancount; ++i) {
        kira_mdns_err_t err = decode_record(packet, packet_len, &pos, &out->answers[i]);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
        out->answer_count++;
    }

    for (uint16_t i = 0U; i < out->header.nscount; ++i) {
        kira_mdns_err_t err = decode_record(packet, packet_len, &pos, &out->authorities[i]);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
        out->authority_count++;
    }

    for (uint16_t i = 0U; i < out->header.arcount; ++i) {
        kira_mdns_err_t err = decode_record(packet, packet_len, &pos, &out->additionals[i]);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
        out->additional_count++;
    }

    return KIRA_MDNS_OK;
}

/* =========================================================================
 * High-Level Query, Service Announcement & Goodbye Builders
 * ========================================================================= */

kira_mdns_err_t kira_mdns_encode_query(const char *qname,
                                       uint16_t qtype,
                                       bool unicast_response,
                                       uint8_t *out,
                                       size_t out_cap,
                                       size_t *out_len) {
    if (qname == NULL || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }

    kira_mdns_question_t q;
    memset(&q, 0, sizeof(q));
    copy_str(q.qname, sizeof(q.qname), qname);
    q.qtype = qtype;
    q.qclass = KIRA_MDNS_CLASS_IN;
    q.unicast_response = unicast_response;

    return kira_mdns_encode_multi_query(&q, 1U, out, out_cap, out_len);
}

kira_mdns_err_t kira_mdns_encode_multi_query(const kira_mdns_question_t *questions,
                                             size_t count,
                                             uint8_t *out,
                                             size_t out_cap,
                                             size_t *out_len) {
    if (questions == NULL || count == 0U || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    if (count > KIRA_MDNS_MAX_QUESTIONS) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }

    kira_mdns_message_t *msg = (kira_mdns_message_t *)calloc(1U, sizeof(*msg));
    if (msg == NULL) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }
    msg->header.id = 0U;
    msg->header.qr = false;
    msg->question_count = count;
    for (size_t i = 0U; i < count; ++i) {
        msg->questions[i] = questions[i];
        if (msg->questions[i].qclass == 0U) {
            msg->questions[i].qclass = KIRA_MDNS_CLASS_IN;
        }
    }

    kira_mdns_err_t rc = kira_mdns_encode_message(msg, out, out_cap, out_len);
    free(msg);
    return rc;
}

static kira_mdns_err_t encode_service_packet(const kira_mdns_service_t *svc,
                                             bool goodbye,
                                             uint8_t *out,
                                             size_t out_cap,
                                             size_t *out_len) {
    if (svc == NULL || out == NULL || out_len == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    if (svc->instance[0] == '\0' || svc->service_type[0] == '\0' || svc->hostname[0] == '\0') {
        return KIRA_MDNS_ERR_NAME;
    }
    if (strchr(svc->instance, '.') != NULL) {
        return KIRA_MDNS_ERR_NAME;
    }

    char fullname[KIRA_MDNS_NAME_BUF_SIZE];
    int n = snprintf(fullname, sizeof(fullname), "%s.%s", svc->instance, svc->service_type);
    if (n < 0 || (size_t)n >= sizeof(fullname)) {
        return KIRA_MDNS_ERR_NAME;
    }

    uint32_t ttl_svc  = goodbye ? KIRA_MDNS_TTL_GOODBYE
                                : (svc->ttl_service > 0U ? svc->ttl_service : KIRA_MDNS_TTL_SERVICE);
    uint32_t ttl_host = goodbye ? KIRA_MDNS_TTL_GOODBYE
                                : (svc->ttl_host > 0U ? svc->ttl_host : KIRA_MDNS_TTL_HOST);

    kira_mdns_message_t *msg = (kira_mdns_message_t *)calloc(1U, sizeof(*msg));
    if (msg == NULL) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }
    msg->header.id = 0U;
    msg->header.qr = true;
    msg->header.aa = true;

    /* Answer[0]: PTR <service_type> -> <instance>.<service_type> (shared record: cache_flush=false) */
    kira_mdns_record_t *ptr = &msg->answers[msg->answer_count++];
    copy_str(ptr->name, sizeof(ptr->name), svc->service_type);
    ptr->type = KIRA_MDNS_TYPE_PTR;
    ptr->rclass = KIRA_MDNS_CLASS_IN;
    ptr->cache_flush = false;
    ptr->ttl = ttl_svc;
    copy_str(ptr->ptr_name, sizeof(ptr->ptr_name), fullname);

    /* Additional[0]: SRV <fullname> -> (priority, weight, port, hostname) (unique: cache_flush=true) */
    kira_mdns_record_t *srv = &msg->additionals[msg->additional_count++];
    copy_str(srv->name, sizeof(srv->name), fullname);
    srv->type = KIRA_MDNS_TYPE_SRV;
    srv->rclass = KIRA_MDNS_CLASS_IN;
    srv->cache_flush = !goodbye;
    srv->ttl = ttl_host;
    srv->srv_priority = svc->priority;
    srv->srv_weight = svc->weight;
    srv->srv_port = svc->port;
    copy_str(srv->srv_target, sizeof(srv->srv_target), svc->hostname);

    /* Additional[1]: TXT <fullname> -> key=value pairs (unique: cache_flush=true) */
    kira_mdns_record_t *txt = &msg->additionals[msg->additional_count++];
    copy_str(txt->name, sizeof(txt->name), fullname);
    txt->type = KIRA_MDNS_TYPE_TXT;
    txt->rclass = KIRA_MDNS_CLASS_IN;
    txt->cache_flush = !goodbye;
    txt->ttl = ttl_svc;
    txt->txt = svc->txt;

    /* Additional[2]: A <hostname> -> IPv4 (unique: cache_flush=true) */
    if (svc->has_ipv4) {
        kira_mdns_record_t *a = &msg->additionals[msg->additional_count++];
        copy_str(a->name, sizeof(a->name), svc->hostname);
        a->type = KIRA_MDNS_TYPE_A;
        a->rclass = KIRA_MDNS_CLASS_IN;
        a->cache_flush = !goodbye;
        a->ttl = ttl_host;
        memcpy(a->ipv4, svc->ipv4, 4U);
    }

    kira_mdns_err_t rc = kira_mdns_encode_message(msg, out, out_cap, out_len);
    free(msg);
    return rc;
}

kira_mdns_err_t kira_mdns_encode_announcement(const kira_mdns_service_t *svc,
                                              uint8_t *out,
                                              size_t out_cap,
                                              size_t *out_len) {
    return encode_service_packet(svc, false, out, out_cap, out_len);
}

kira_mdns_err_t kira_mdns_encode_goodbye(const kira_mdns_service_t *svc,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len) {
    return encode_service_packet(svc, true, out, out_cap, out_len);
}

/* =========================================================================
 * TTL-Expiring LAN Peer Cache
 * ========================================================================= */

void kira_mdns_cache_init(kira_mdns_cache_t *cache) {
    if (cache != NULL) {
        memset(cache, 0, sizeof(*cache));
    }
}

static void recompute_peer_expiry(kira_mdns_peer_t *peer) {
    uint64_t max_exp = 0ULL;
    if (peer->has_ptr && peer->ptr_expires_ms > max_exp) {
        max_exp = peer->ptr_expires_ms;
    }
    if (peer->has_srv && peer->srv_expires_ms > max_exp) {
        max_exp = peer->srv_expires_ms;
    }
    if (peer->has_txt && peer->txt_expires_ms > max_exp) {
        max_exp = peer->txt_expires_ms;
    }
    if (peer->has_a && peer->a_expires_ms > max_exp) {
        max_exp = peer->a_expires_ms;
    }

    if (!peer->has_ptr && !peer->has_srv && !peer->has_txt) {
        memset(peer, 0, sizeof(*peer));
        return;
    }
    peer->expires_at_ms = max_exp;
}

static kira_mdns_peer_t *find_or_alloc_peer(kira_mdns_cache_t *cache,
                                            const char *fullname,
                                            uint64_t now_ms) {
    kira_mdns_peer_t *free_slot = NULL;
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        kira_mdns_peer_t *p = &cache->peers[i];
        if (p->active && kira_mdns_name_equals(p->fullname, fullname)) {
            return p;
        }
        if (free_slot == NULL && (!p->active || now_ms >= p->expires_at_ms)) {
            free_slot = p;
        }
    }
    if (free_slot == NULL) {
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->active = true;
    copy_str(free_slot->fullname, sizeof(free_slot->fullname), fullname);
    split_fullname(fullname,
                   free_slot->instance, sizeof(free_slot->instance),
                   free_slot->service_type, sizeof(free_slot->service_type));
    return free_slot;
}

static const kira_mdns_host_entry_t *find_host_entry(const kira_mdns_cache_t *cache,
                                                     const char *hostname,
                                                     uint64_t now_ms) {
    for (size_t i = 0U; i < KIRA_MDNS_MAX_HOSTS; ++i) {
        const kira_mdns_host_entry_t *h = &cache->hosts[i];
        if (h->active && now_ms < h->expires_at_ms &&
            kira_mdns_name_equals(h->hostname, hostname)) {
            return h;
        }
    }
    return NULL;
}

static void upsert_host_entry(kira_mdns_cache_t *cache,
                              const char *hostname,
                              const uint8_t ipv4[4],
                              uint32_t ttl,
                              uint64_t now_ms) {
    kira_mdns_host_entry_t *slot = NULL;
    for (size_t i = 0U; i < KIRA_MDNS_MAX_HOSTS; ++i) {
        kira_mdns_host_entry_t *h = &cache->hosts[i];
        if (h->active && kira_mdns_name_equals(h->hostname, hostname)) {
            slot = h;
            break;
        }
        if (slot == NULL && (!h->active || now_ms >= h->expires_at_ms)) {
            slot = h;
        }
    }

    if (ttl == 0U) {
        if (slot != NULL && slot->active && kira_mdns_name_equals(slot->hostname, hostname)) {
            memset(slot, 0, sizeof(*slot));
        }
        for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
            kira_mdns_peer_t *p = &cache->peers[i];
            if (p->active && p->has_srv && kira_mdns_name_equals(p->hostname, hostname)) {
                p->has_a = false;
                memset(p->ipv4, 0, sizeof(p->ipv4));
                p->ipv4_str[0] = '\0';
                p->a_expires_ms = 0ULL;
                recompute_peer_expiry(p);
            }
        }
        return;
    }

    uint64_t exp = add_ttl_ms(now_ms, ttl);
    if (slot != NULL) {
        memset(slot, 0, sizeof(*slot));
        slot->active = true;
        copy_str(slot->hostname, sizeof(slot->hostname), hostname);
        memcpy(slot->ipv4, ipv4, 4U);
        (void)kira_mdns_format_ipv4(ipv4, slot->ipv4_str, sizeof(slot->ipv4_str));
        slot->expires_at_ms = exp;
    }

    /* Propagate A record to all active peers pointing at this hostname */
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        kira_mdns_peer_t *p = &cache->peers[i];
        if (p->active && p->has_srv && kira_mdns_name_equals(p->hostname, hostname)) {
            memcpy(p->ipv4, ipv4, 4U);
            (void)kira_mdns_format_ipv4(ipv4, p->ipv4_str, sizeof(p->ipv4_str));
            p->has_a = true;
            p->a_expires_ms = exp;
            p->last_seen_ms = now_ms;
            recompute_peer_expiry(p);
        }
    }
}

static kira_mdns_err_t ingest_record(kira_mdns_cache_t *cache,
                                     const kira_mdns_record_t *rec,
                                     uint64_t now_ms) {
    switch (rec->type) {
        case KIRA_MDNS_TYPE_A: {
            upsert_host_entry(cache, rec->name, rec->ipv4, rec->ttl, now_ms);
            return KIRA_MDNS_OK;
        }
        case KIRA_MDNS_TYPE_PTR: {
            if (rec->ptr_name[0] == '\0') {
                return KIRA_MDNS_OK;
            }
            if (rec->ttl == 0U) {
                /* RFC 6762 Section 10.1: PTR goodbye removes the peer immediately */
                (void)kira_mdns_cache_remove(cache, rec->ptr_name);
                return KIRA_MDNS_OK;
            }
            kira_mdns_peer_t *p = find_or_alloc_peer(cache, rec->ptr_name, now_ms);
            if (p == NULL) {
                return KIRA_MDNS_ERR_OVERFLOW;
            }
            copy_str(p->service_type, sizeof(p->service_type), rec->name);
            p->has_ptr = true;
            p->ptr_expires_ms = add_ttl_ms(now_ms, rec->ttl);
            p->ttl_sec = rec->ttl;
            p->last_seen_ms = now_ms;
            recompute_peer_expiry(p);
            return KIRA_MDNS_OK;
        }
        case KIRA_MDNS_TYPE_SRV: {
            if (rec->ttl == 0U) {
                for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
                    kira_mdns_peer_t *p = &cache->peers[i];
                    if (p->active && kira_mdns_name_equals(p->fullname, rec->name)) {
                        p->has_srv = false;
                        p->srv_expires_ms = 0ULL;
                        recompute_peer_expiry(p);
                        break;
                    }
                }
                return KIRA_MDNS_OK;
            }
            kira_mdns_peer_t *p = find_or_alloc_peer(cache, rec->name, now_ms);
            if (p == NULL) {
                return KIRA_MDNS_ERR_OVERFLOW;
            }
            copy_str(p->hostname, sizeof(p->hostname), rec->srv_target);
            p->priority = rec->srv_priority;
            p->weight   = rec->srv_weight;
            p->port     = rec->srv_port;
            p->has_srv  = true;
            p->srv_expires_ms = add_ttl_ms(now_ms, rec->ttl);
            if (!p->has_ptr) {
                p->ttl_sec = rec->ttl;
            }
            p->last_seen_ms = now_ms;

            /* Correlate against any previously cached A record for this hostname */
            const kira_mdns_host_entry_t *h = find_host_entry(cache, p->hostname, now_ms);
            if (h != NULL) {
                memcpy(p->ipv4, h->ipv4, 4U);
                copy_str(p->ipv4_str, sizeof(p->ipv4_str), h->ipv4_str);
                p->has_a = true;
                p->a_expires_ms = h->expires_at_ms;
            }
            recompute_peer_expiry(p);
            return KIRA_MDNS_OK;
        }
        case KIRA_MDNS_TYPE_TXT: {
            if (rec->ttl == 0U) {
                for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
                    kira_mdns_peer_t *p = &cache->peers[i];
                    if (p->active && kira_mdns_name_equals(p->fullname, rec->name)) {
                        p->has_txt = false;
                        p->txt_expires_ms = 0ULL;
                        kira_mdns_txt_init(&p->txt);
                        recompute_peer_expiry(p);
                        break;
                    }
                }
                return KIRA_MDNS_OK;
            }
            kira_mdns_peer_t *p = find_or_alloc_peer(cache, rec->name, now_ms);
            if (p == NULL) {
                return KIRA_MDNS_ERR_OVERFLOW;
            }
            p->txt = rec->txt;
            p->has_txt = true;
            p->txt_expires_ms = add_ttl_ms(now_ms, rec->ttl);
            if (!p->has_ptr && !p->has_srv) {
                p->ttl_sec = rec->ttl;
            }
            p->last_seen_ms = now_ms;
            recompute_peer_expiry(p);
            return KIRA_MDNS_OK;
        }
        default:
            return KIRA_MDNS_OK;
    }
}

kira_mdns_err_t kira_mdns_cache_ingest_message(kira_mdns_cache_t *cache,
                                               const kira_mdns_message_t *msg,
                                               uint64_t now_ms) {
    if (cache == NULL || msg == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    /* Ignore pure queries with no answer/additional records */
    if (!msg->header.qr && msg->answer_count == 0U && msg->additional_count == 0U) {
        return KIRA_MDNS_OK;
    }

    for (size_t i = 0U; i < msg->answer_count; ++i) {
        kira_mdns_err_t err = ingest_record(cache, &msg->answers[i], now_ms);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
    }
    for (size_t i = 0U; i < msg->additional_count; ++i) {
        kira_mdns_err_t err = ingest_record(cache, &msg->additionals[i], now_ms);
        if (err != KIRA_MDNS_OK) {
            return err;
        }
    }

    return KIRA_MDNS_OK;
}

kira_mdns_err_t kira_mdns_cache_ingest_packet(kira_mdns_cache_t *cache,
                                              const uint8_t *packet,
                                              size_t packet_len,
                                              uint64_t now_ms) {
    if (cache == NULL || packet == NULL) {
        return KIRA_MDNS_ERR_INVAL;
    }
    kira_mdns_message_t *msg = (kira_mdns_message_t *)calloc(1U, sizeof(*msg));
    if (msg == NULL) {
        return KIRA_MDNS_ERR_OVERFLOW;
    }
    kira_mdns_err_t err = kira_mdns_decode_message(packet, packet_len, msg);
    if (err != KIRA_MDNS_OK) {
        free(msg);
        return err;
    }
    err = kira_mdns_cache_ingest_message(cache, msg, now_ms);
    free(msg);
    return err;
}

size_t kira_mdns_cache_expire(kira_mdns_cache_t *cache, uint64_t now_ms) {
    if (cache == NULL) {
        return 0U;
    }

    for (size_t i = 0U; i < KIRA_MDNS_MAX_HOSTS; ++i) {
        kira_mdns_host_entry_t *h = &cache->hosts[i];
        if (h->active && now_ms >= h->expires_at_ms) {
            memset(h, 0, sizeof(*h));
        }
    }

    size_t expired_peers = 0U;
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        kira_mdns_peer_t *p = &cache->peers[i];
        if (!p->active) {
            continue;
        }
        if (p->has_ptr && now_ms >= p->ptr_expires_ms) {
            p->has_ptr = false;
            p->ptr_expires_ms = 0ULL;
        }
        if (p->has_srv && now_ms >= p->srv_expires_ms) {
            p->has_srv = false;
            p->srv_expires_ms = 0ULL;
        }
        if (p->has_txt && now_ms >= p->txt_expires_ms) {
            p->has_txt = false;
            p->txt_expires_ms = 0ULL;
            kira_mdns_txt_init(&p->txt);
        }
        if (p->has_a && now_ms >= p->a_expires_ms) {
            p->has_a = false;
            p->a_expires_ms = 0ULL;
            memset(p->ipv4, 0, sizeof(p->ipv4));
            p->ipv4_str[0] = '\0';
        }

        recompute_peer_expiry(p);
        if (!p->active) {
            expired_peers++;
        }
    }

    return expired_peers;
}

const kira_mdns_peer_t *kira_mdns_cache_find(const kira_mdns_cache_t *cache,
                                             const char *fullname,
                                             uint64_t now_ms) {
    if (cache == NULL || fullname == NULL || fullname[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        const kira_mdns_peer_t *p = &cache->peers[i];
        if (p->active && now_ms < p->expires_at_ms &&
            kira_mdns_name_equals(p->fullname, fullname)) {
            return p;
        }
    }
    return NULL;
}

size_t kira_mdns_cache_query_service(const kira_mdns_cache_t *cache,
                                     const char *service_type,
                                     uint64_t now_ms,
                                     const kira_mdns_peer_t **out_peers,
                                     size_t max_out) {
    if (cache == NULL) {
        return 0U;
    }
    size_t found = 0U;
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        const kira_mdns_peer_t *p = &cache->peers[i];
        if (!p->active || now_ms >= p->expires_at_ms) {
            continue;
        }
        if (service_type == NULL || service_type[0] == '\0' ||
            kira_mdns_name_equals(p->service_type, service_type)) {
            if (out_peers != NULL && found < max_out) {
                out_peers[found] = p;
            }
            found++;
        }
    }
    return found;
}

size_t kira_mdns_cache_count(const kira_mdns_cache_t *cache, uint64_t now_ms) {
    return kira_mdns_cache_query_service(cache, NULL, now_ms, NULL, 0U);
}

bool kira_mdns_cache_remove(kira_mdns_cache_t *cache, const char *fullname) {
    if (cache == NULL || fullname == NULL || fullname[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; i < KIRA_MDNS_MAX_PEERS; ++i) {
        kira_mdns_peer_t *p = &cache->peers[i];
        if (p->active && kira_mdns_name_equals(p->fullname, fullname)) {
            memset(p, 0, sizeof(*p));
            return true;
        }
    }
    return false;
}

/* =========================================================================
 * RFC 6762 Section 11 Anti-Spoofing (N84 Kira-LanGate: TTL/Hop-Limit == 255)
 * ========================================================================= */

int kira_mdns_enable_ttl_guard(int sockfd, int af) {
    if (sockfd < 0) {
        return -EBADF;
    }

    int one = 1;
    int rc;

    if (af == AF_INET) {
        rc = setsockopt(sockfd, IPPROTO_IP, IP_RECVTTL, &one, (socklen_t)sizeof(one));
    } else if (af == AF_INET6) {
        rc = setsockopt(sockfd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, (socklen_t)sizeof(one));
    } else {
        return -EAFNOSUPPORT;
    }

    if (rc < 0) {
        return (errno != 0) ? -errno : -EIO;
    }
    return 0;
}

bool kira_mdns_ttl_is_link_local(int received_ttl) {
    return received_ttl == KIRA_MDNS_LINK_LOCAL_TTL;
}

int kira_mdns_extract_cmsg_ttl(const struct msghdr *msg, int *out_ttl) {
    if (msg == NULL || out_ttl == NULL) {
        return -EINVAL;
    }

    /* Shallow copy preserves constness for CMSG_FIRSTHDR/CMSG_NXTHDR without casting away const */
    struct msghdr local_msg = *msg;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&local_msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&local_msg, cmsg)) {
        bool is_ipv4_ttl = (cmsg->cmsg_level == IPPROTO_IP) &&
                           (cmsg->cmsg_type == IP_TTL || cmsg->cmsg_type == IP_RECVTTL);
        bool is_ipv6_hop = (cmsg->cmsg_level == IPPROTO_IPV6) &&
                           (cmsg->cmsg_type == IPV6_HOPLIMIT);

        if (!is_ipv4_ttl && !is_ipv6_hop) {
            continue;
        }
        if (cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
            continue;
        }

        int ttl = 0;
        memcpy(&ttl, CMSG_DATA(cmsg), sizeof(ttl));
        *out_ttl = ttl;
        return 0;
    }

    return -ENOENT;
}
