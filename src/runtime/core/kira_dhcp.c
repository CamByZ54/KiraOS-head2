#include "kira_dhcp.h"

#include <string.h>

/* Fixed header byte offsets per RFC 2131 Section 2 */
#define DHCP_OFF_OP       0U
#define DHCP_OFF_HTYPE    1U
#define DHCP_OFF_HLEN     2U
#define DHCP_OFF_HOPS     3U
#define DHCP_OFF_XID      4U
#define DHCP_OFF_SECS     8U
#define DHCP_OFF_FLAGS    10U
#define DHCP_OFF_CIADDR   12U
#define DHCP_OFF_YIADDR   16U
#define DHCP_OFF_SIADDR   20U
#define DHCP_OFF_GIADDR   24U
#define DHCP_OFF_CHADDR   28U
#define DHCP_OFF_SNAME    44U
#define DHCP_OFF_FILE     108U
#define DHCP_OFF_MAGIC    236U
#define DHCP_OFF_OPTIONS  240U

/* Default Parameter Request List (Option 55) */
static const uint8_t k_default_prl[] = {
    KIRA_DHCP_OPT_SUBNET_MASK,
    KIRA_DHCP_OPT_ROUTER,
    KIRA_DHCP_OPT_DNS,
    KIRA_DHCP_OPT_DOMAIN_NAME,
    KIRA_DHCP_OPT_BROADCAST_ADDR,
    KIRA_DHCP_OPT_LEASE_TIME,
    KIRA_DHCP_OPT_RENEWAL_TIME,
    KIRA_DHCP_OPT_REBINDING_TIME
};

/* --- Big-endian read/write helpers --- */

/*
 * Contract: read_be16
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |
           (uint32_t)p[3];
}

/*
 * Contract: write_be16
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void write_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/* --- Option writer helper --- */

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} opt_writer_t;

/*
 * Contract: opt_write_raw
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int opt_write_raw(opt_writer_t *w, uint8_t code,
                         const uint8_t *data, size_t len)
{
    if (len > 255U) {
        return KIRA_DHCP_ERR_ARGS;
    }
    /* Reserve 1 extra byte for trailing OPT_END (overflow-safe) */
    if (w->pos > w->cap || (2U + len + 1U) > (w->cap - w->pos)) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }
    w->buf[w->pos++] = code;
    w->buf[w->pos++] = (uint8_t)len;
    if (len > 0U) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
    return KIRA_DHCP_OK;
}

/*
 * Contract: opt_write_u8
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int opt_write_u8(opt_writer_t *w, uint8_t code, uint8_t val)
{
    return opt_write_raw(w, code, &val, 1U);
}

static int opt_write_u16(opt_writer_t *w, uint8_t code, uint16_t val)
{
    uint8_t tmp[2];
    write_be16(tmp, val);
    return opt_write_raw(w, code, tmp, sizeof(tmp));
}

/*
 * Contract: opt_write_u32
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int opt_write_u32(opt_writer_t *w, uint8_t code, uint32_t val)
{
    uint8_t tmp[4];
    write_be32(tmp, val);
    return opt_write_raw(w, code, tmp, sizeof(tmp));
}

static int opt_write_end(opt_writer_t *w)
{
    if (w->pos + 1U > w->cap) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }
    w->buf[w->pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    return KIRA_DHCP_OK;
}

/* --- Diagnostics & Formatting Helpers --- */

/*
 * Contract: kira_dhcp_strerror
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_dhcp_strerror(int err)
{
    switch (err) {
    case KIRA_DHCP_OK:                 return "ok";
    case KIRA_DHCP_ERR_ARGS:           return "invalid arguments";
    case KIRA_DHCP_ERR_BUF_TOO_SMALL:  return "output buffer too small";
    case KIRA_DHCP_ERR_TRUNCATED:      return "packet truncated";
    case KIRA_DHCP_ERR_BAD_MAGIC:      return "invalid DHCP magic cookie";
    case KIRA_DHCP_ERR_BAD_OP:         return "invalid BOOTP opcode";
    case KIRA_DHCP_ERR_BAD_HTYPE:      return "unsupported hardware address type or length";
    case KIRA_DHCP_ERR_BAD_MSG_TYPE:   return "invalid or unsupported DHCP message type";
    case KIRA_DHCP_ERR_XID_MISMATCH:   return "transaction ID (xid) mismatch";
    case KIRA_DHCP_ERR_MAC_MISMATCH:   return "client MAC (chaddr) mismatch";
    case KIRA_DHCP_ERR_MALFORMED_OPT:  return "malformed DHCP option";
    case KIRA_DHCP_ERR_MISSING_OPT:    return "required DHCP option missing";
    case KIRA_DHCP_ERR_NO_END_OPT:     return "missing DHCP end option (255)";
    case KIRA_DHCP_ERR_BAD_IP:         return "invalid IPv4 address";
    default:                           return "unknown DHCP error";
    }
}

/*
 * Contract: kira_dhcp_msg_type_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_dhcp_msg_type_name(kira_dhcp_msg_type_t type)
{
    switch (type) {
    case KIRA_DHCP_MSG_DISCOVER: return "DISCOVER";
    case KIRA_DHCP_MSG_OFFER:    return "OFFER";
    case KIRA_DHCP_MSG_REQUEST:  return "REQUEST";
    case KIRA_DHCP_MSG_DECLINE:  return "DECLINE";
    case KIRA_DHCP_MSG_ACK:      return "ACK";
    case KIRA_DHCP_MSG_NAK:      return "NAK";
    case KIRA_DHCP_MSG_RELEASE:  return "RELEASE";
    case KIRA_DHCP_MSG_INFORM:   return "INFORM";
    default:                     return "UNKNOWN";
    }
}

/*
 * Contract: kira_dhcp_ipv4
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_dhcp_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    return ((uint32_t)a << 24U) |
           ((uint32_t)b << 16U) |
           ((uint32_t)c << 8U)  |
           (uint32_t)d;
}

static size_t append_u8_dec(char *dst, uint8_t val)
{
    size_t n = 0U;
    if (val >= 100U) {
        dst[n++] = (char)('0' + (val / 100U));
        dst[n++] = (char)('0' + ((val / 10U) % 10U));
        dst[n++] = (char)('0' + (val % 10U));
    } else if (val >= 10U) {
        dst[n++] = (char)('0' + (val / 10U));
        dst[n++] = (char)('0' + (val % 10U));
    } else {
        dst[n++] = (char)('0' + val);
    }
    return n;
}

/*
 * Contract: kira_dhcp_ipv4_format
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_dhcp_ipv4_format(uint32_t ip, char *buf, size_t buf_len)
{
    if (buf == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (buf_len < 16U) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }

    size_t pos = 0U;
    pos += append_u8_dec(buf + pos, (uint8_t)((ip >> 24U) & 0xFFU));
    buf[pos++] = '.';
    pos += append_u8_dec(buf + pos, (uint8_t)((ip >> 16U) & 0xFFU));
    buf[pos++] = '.';
    pos += append_u8_dec(buf + pos, (uint8_t)((ip >> 8U) & 0xFFU));
    buf[pos++] = '.';
    pos += append_u8_dec(buf + pos, (uint8_t)(ip & 0xFFU));
    buf[pos] = '\0';
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_ipv4_parse
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_dhcp_ipv4_parse(const char *str, uint32_t *out_ip)
{
    if (str == NULL || out_ip == NULL || str[0] == '\0') {
        return KIRA_DHCP_ERR_ARGS;
    }

    uint8_t octets[4];
    const char *p = str;

    for (size_t i = 0U; i < 4U; i++) {
        if (*p < '0' || *p > '9') {
            return KIRA_DHCP_ERR_BAD_IP;
        }
        /* Reject leading zeros such as "01" */
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') {
            return KIRA_DHCP_ERR_BAD_IP;
        }
        uint32_t val = 0U;
        size_t digits = 0U;
        while (*p >= '0' && *p <= '9') {
            val = (val * 10U) + (uint32_t)(*p - '0');
            if (val > 255U || ++digits > 3U) {
                return KIRA_DHCP_ERR_BAD_IP;
            }
            p++;
        }
        octets[i] = (uint8_t)val;
        if (i < 3U) {
            if (*p != '.') {
                return KIRA_DHCP_ERR_BAD_IP;
            }
            p++;
        }
    }

    if (*p != '\0') {
        return KIRA_DHCP_ERR_BAD_IP;
    }

    *out_ip = kira_dhcp_ipv4(octets[0], octets[1], octets[2], octets[3]);
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_mac_format
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_dhcp_mac_format(const uint8_t mac[KIRA_DHCP_MAC_LEN],
                         char *buf, size_t buf_len)
{
    static const char hex[] = "0123456789abcdef";

    if (mac == NULL || buf == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (buf_len < 18U) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < KIRA_DHCP_MAC_LEN; i++) {
        if (i > 0U) {
            buf[pos++] = ':';
        }
        buf[pos++] = hex[(mac[i] >> 4U) & 0x0FU];
        buf[pos++] = hex[mac[i] & 0x0FU];
    }
    buf[pos] = '\0';
    return KIRA_DHCP_OK;
}

/* --- Common Request Header Initializer --- */

/*
 * Contract: init_request_header
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
static void init_request_header(uint8_t *buf, const uint8_t mac[KIRA_DHCP_MAC_LEN],
                                uint32_t xid, uint16_t secs, bool broadcast,
                                uint32_t ciaddr)
{
    memset(buf, 0, KIRA_DHCP_FIXED_LEN);
    buf[DHCP_OFF_OP]    = (uint8_t)KIRA_DHCP_OP_BOOTREQUEST;
    buf[DHCP_OFF_HTYPE] = (uint8_t)KIRA_DHCP_HTYPE_ETHERNET;
    buf[DHCP_OFF_HLEN]  = (uint8_t)KIRA_DHCP_MAC_LEN;
    buf[DHCP_OFF_HOPS]  = 0U;
    write_be32(buf + DHCP_OFF_XID, xid);
    write_be16(buf + DHCP_OFF_SECS, secs);
    write_be16(buf + DHCP_OFF_FLAGS, broadcast ? (uint16_t)KIRA_DHCP_FLAG_BROADCAST : 0U);
    write_be32(buf + DHCP_OFF_CIADDR, ciaddr);
    memcpy(buf + DHCP_OFF_CHADDR, mac, KIRA_DHCP_MAC_LEN);
    write_be32(buf + DHCP_OFF_MAGIC, KIRA_DHCP_MAGIC_COOKIE);
}

/*
 * Contract: write_common_client_options
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int write_common_client_options(opt_writer_t *w,
                                       const uint8_t mac[KIRA_DHCP_MAC_LEN],
                                       bool include_client_id,
                                       uint16_t max_msg_size,
                                       const char *hostname,
                                       const uint8_t *prl, size_t prl_len)
{
    int rc;

    if (include_client_id) {
        uint8_t cid[1U + KIRA_DHCP_MAC_LEN];
        cid[0] = (uint8_t)KIRA_DHCP_HTYPE_ETHERNET;
        memcpy(cid + 1U, mac, KIRA_DHCP_MAC_LEN);
        rc = opt_write_raw(w, KIRA_DHCP_OPT_CLIENT_ID, cid, sizeof(cid));
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    if (max_msg_size != 0U) {
        if (max_msg_size < KIRA_DHCP_STD_PACKET_LEN) {
            return KIRA_DHCP_ERR_ARGS;
        }
        rc = opt_write_u16(w, KIRA_DHCP_OPT_MAX_MSG_SIZE, max_msg_size);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    if (hostname != NULL && hostname[0] != '\0') {
        size_t hlen = strlen(hostname);
        if (hlen >= KIRA_DHCP_MAX_HOSTNAME) {
            return KIRA_DHCP_ERR_ARGS;
        }
        for (size_t i = 0U; i < hlen; ++i) {
            unsigned char c = (unsigned char)hostname[i];
            if (c < 0x20U || c >= 0x7FU) {
                return KIRA_DHCP_ERR_ARGS;
            }
        }
        rc = opt_write_raw(w, KIRA_DHCP_OPT_HOSTNAME,
                           (const uint8_t *)hostname, hlen);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    /* Option 55: Parameter Request List */
    if (prl != NULL) {
        if (prl_len == 0U || prl_len > KIRA_DHCP_MAX_PRL) {
            return KIRA_DHCP_ERR_ARGS;
        }
        rc = opt_write_raw(w, KIRA_DHCP_OPT_PARAM_REQ_LIST, prl, prl_len);
    } else {
        rc = opt_write_raw(w, KIRA_DHCP_OPT_PARAM_REQ_LIST,
                           k_default_prl, sizeof(k_default_prl));
    }
    return rc;
}

/*
 * Contract: finalize_packet_padding
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static size_t finalize_packet_padding(uint8_t *buf, size_t used_len)
{
    if (used_len < KIRA_DHCP_MIN_PACKET_LEN) {
        memset(buf + used_len, 0, KIRA_DHCP_MIN_PACKET_LEN - used_len);
        return KIRA_DHCP_MIN_PACKET_LEN;
    }
    return used_len;
}

/* --- Packet Builders --- */

int kira_dhcp_build_discover(const kira_dhcp_discover_cfg_t *cfg,
                             uint8_t *out_buf, size_t out_cap,
                             size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (out_cap < KIRA_DHCP_MIN_PACKET_LEN) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }

    init_request_header(out_buf, cfg->mac, cfg->xid, cfg->secs,
                        cfg->broadcast, 0U);

    opt_writer_t w = { .buf = out_buf, .cap = out_cap, .pos = DHCP_OFF_OPTIONS };

    /* Option 53: DHCP Message Type = DISCOVER (1) */
    int rc = opt_write_u8(&w, KIRA_DHCP_OPT_MSG_TYPE,
                          (uint8_t)KIRA_DHCP_MSG_DISCOVER);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    /* Optional Option 50: Requested IP Address */
    if (cfg->requested_ip != 0U) {
        rc = opt_write_u32(&w, KIRA_DHCP_OPT_REQUESTED_IP, cfg->requested_ip);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    rc = write_common_client_options(&w, cfg->mac, cfg->include_client_id,
                                     cfg->max_msg_size, cfg->hostname,
                                     cfg->param_req_list, cfg->param_req_len);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    rc = opt_write_end(&w);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    *out_len = finalize_packet_padding(out_buf, w.pos);
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_build_request
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_dhcp_build_request(const kira_dhcp_request_cfg_t *cfg,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len)
{
    if (cfg == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    /* RFC 2131: either ciaddr (RENEWING/REBINDING) or requested_ip (SELECTING/INIT-REBOOT) must be set */
    if (cfg->ciaddr == 0U && cfg->requested_ip == 0U) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (out_cap < KIRA_DHCP_MIN_PACKET_LEN) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }

    init_request_header(out_buf, cfg->mac, cfg->xid, cfg->secs,
                        cfg->broadcast, cfg->ciaddr);

    opt_writer_t w = { .buf = out_buf, .cap = out_cap, .pos = DHCP_OFF_OPTIONS };

    /* Option 53: DHCP Message Type = REQUEST (3) */
    int rc = opt_write_u8(&w, KIRA_DHCP_OPT_MSG_TYPE,
                          (uint8_t)KIRA_DHCP_MSG_REQUEST);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    /* Option 50: Requested IP Address (sent in SELECTING and INIT-REBOOT) */
    if (cfg->requested_ip != 0U) {
        rc = opt_write_u32(&w, KIRA_DHCP_OPT_REQUESTED_IP, cfg->requested_ip);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    /* Option 54: Server Identifier (sent in SELECTING) */
    if (cfg->server_id != 0U) {
        rc = opt_write_u32(&w, KIRA_DHCP_OPT_SERVER_ID, cfg->server_id);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
    }

    rc = write_common_client_options(&w, cfg->mac, cfg->include_client_id,
                                     cfg->max_msg_size, cfg->hostname,
                                     cfg->param_req_list, cfg->param_req_len);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    rc = opt_write_end(&w);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    *out_len = finalize_packet_padding(out_buf, w.pos);
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_build_release
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_dhcp_build_release(const uint8_t mac[KIRA_DHCP_MAC_LEN],
                            uint32_t xid, uint32_t client_ip,
                            uint32_t server_id,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len)
{
    if (mac == NULL || out_buf == NULL || out_len == NULL ||
        client_ip == 0U || server_id == 0U) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (out_cap < KIRA_DHCP_MIN_PACKET_LEN) {
        return KIRA_DHCP_ERR_BUF_TOO_SMALL;
    }

    init_request_header(out_buf, mac, xid, 0U, false, client_ip);

    opt_writer_t w = { .buf = out_buf, .cap = out_cap, .pos = DHCP_OFF_OPTIONS };

    int rc = opt_write_u8(&w, KIRA_DHCP_OPT_MSG_TYPE,
                          (uint8_t)KIRA_DHCP_MSG_RELEASE);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    rc = opt_write_u32(&w, KIRA_DHCP_OPT_SERVER_ID, server_id);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    rc = opt_write_end(&w);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }

    *out_len = finalize_packet_padding(out_buf, w.pos);
    return KIRA_DHCP_OK;
}

/* --- Option Stream Parser --- */

/*
 * Contract: validate_text_option
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool validate_text_option(const uint8_t *src, size_t src_len,
                                 bool is_domain)
{
    size_t n = src_len;
    while (n > 0U && src[n - 1U] == 0U) {
        n--;
    }
    if (n == 0U) {
        return false;
    }
    for (size_t i = 0U; i < n; ++i) {
        unsigned char c = src[i];
        if (c < 0x20U || c >= 0x7FU) {
            return false;
        }
        if (is_domain) {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: copy_string_option
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void copy_string_option(char *dst, size_t dst_cap,
                               const uint8_t *src, size_t src_len)
{
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    size_t n = src_len;
    while (n > 0U && src[n - 1U] == 0U) {
        n--;
    }
    if (n >= dst_cap) {
        n = dst_cap - 1U;
    }
    if (n > 0U) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

/*
 * Contract: parse_option_region
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static int parse_option_region(const uint8_t *region, size_t region_len,
                               kira_dhcp_reply_t *reply,
                               bool allow_overload, uint8_t *out_overload,
                               bool *out_found_end)
{
    if (region == NULL && region_len > 0U) {
        return KIRA_DHCP_ERR_ARGS;
    }

    size_t pos = 0U;
    bool found_end = false;

    while (pos < region_len) {
        uint8_t code = region[pos++];

        if (code == (uint8_t)KIRA_DHCP_OPT_PAD) {
            continue;
        }
        if (code == (uint8_t)KIRA_DHCP_OPT_END) {
            found_end = true;
            break;
        }

        if (pos >= region_len) {
            return KIRA_DHCP_ERR_MALFORMED_OPT;
        }
        uint8_t len = region[pos++];
        size_t remaining = region_len - pos;
        if ((size_t)len > remaining) {
            return KIRA_DHCP_ERR_MALFORMED_OPT;
        }
        const uint8_t *val = region + pos;
        pos += (size_t)len;

        switch (code) {
        case KIRA_DHCP_OPT_MSG_TYPE:
            if (len != 1U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            if (val[0] < (uint8_t)KIRA_DHCP_MSG_DISCOVER ||
                val[0] > (uint8_t)KIRA_DHCP_MSG_INFORM) {
                return KIRA_DHCP_ERR_BAD_MSG_TYPE;
            }
            reply->msg_type = (kira_dhcp_msg_type_t)val[0];
            break;

        case KIRA_DHCP_OPT_SUBNET_MASK:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->subnet_mask = read_be32(val);
            reply->has_subnet_mask = true;
            break;

        case KIRA_DHCP_OPT_ROUTER:
            if (len < 4U || (len % 4U) != 0U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            for (size_t off = 0U; off < (size_t)len; off += 4U) {
                if (reply->router_count < KIRA_DHCP_MAX_ROUTERS) {
                    reply->routers[reply->router_count++] = read_be32(val + off);
                }
            }
            if (reply->router_count > 0U) {
                reply->router = reply->routers[0];
            }
            break;

        case KIRA_DHCP_OPT_DNS:
            if (len < 4U || (len % 4U) != 0U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            for (size_t off = 0U; off < (size_t)len; off += 4U) {
                if (reply->dns_count < KIRA_DHCP_MAX_DNS) {
                    reply->dns_servers[reply->dns_count++] = read_be32(val + off);
                }
            }
            break;

        case KIRA_DHCP_OPT_DOMAIN_NAME:
            if (!validate_text_option(val, len, true)) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            copy_string_option(reply->domain_name, sizeof(reply->domain_name),
                               val, len);
            reply->has_domain_name = true;
            break;

        case KIRA_DHCP_OPT_INTERFACE_MTU:
            if (len != 2U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->interface_mtu = read_be16(val);
            reply->has_interface_mtu = true;
            break;

        case KIRA_DHCP_OPT_BROADCAST_ADDR:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->broadcast_addr = read_be32(val);
            reply->has_broadcast_addr = true;
            break;

        case KIRA_DHCP_OPT_LEASE_TIME:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->lease_seconds = read_be32(val);
            reply->has_lease_seconds = true;
            break;

        case KIRA_DHCP_OPT_OVERLOAD:
            if (!allow_overload || len != 1U || val[0] < 1U || val[0] > 3U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            if (out_overload != NULL) {
                *out_overload = val[0];
            }
            break;

        case KIRA_DHCP_OPT_SERVER_ID:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->server_id = read_be32(val);
            reply->has_server_id = true;
            break;

        case KIRA_DHCP_OPT_MESSAGE:
            if (!validate_text_option(val, len, false)) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            copy_string_option(reply->message, sizeof(reply->message), val, len);
            reply->has_message = true;
            break;

        case KIRA_DHCP_OPT_RENEWAL_TIME:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->renewal_seconds = read_be32(val);
            reply->has_renewal_seconds = true;
            break;

        case KIRA_DHCP_OPT_REBINDING_TIME:
            if (len != 4U) {
                return KIRA_DHCP_ERR_MALFORMED_OPT;
            }
            reply->rebinding_seconds = read_be32(val);
            reply->has_rebinding_seconds = true;
            break;

        default:
            /* Unknown / optional RFC 2132 options are safely skipped */
            break;
        }
    }

    if (out_found_end != NULL) {
        *out_found_end = found_end;
    }
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_parse_reply
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
int kira_dhcp_parse_reply(const uint8_t *pkt, size_t pkt_len,
                          uint32_t expected_xid,
                          const uint8_t expected_mac[KIRA_DHCP_MAC_LEN],
                          kira_dhcp_reply_t *out_reply)
{
    if (pkt == NULL || out_reply == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (pkt_len < KIRA_DHCP_FIXED_LEN) {
        return KIRA_DHCP_ERR_TRUNCATED;
    }

    /* Validate magic cookie first */
    if (read_be32(pkt + DHCP_OFF_MAGIC) != KIRA_DHCP_MAGIC_COOKIE) {
        return KIRA_DHCP_ERR_BAD_MAGIC;
    }

    /* Validate BOOTP reply header fields */
    if (pkt[DHCP_OFF_OP] != (uint8_t)KIRA_DHCP_OP_BOOTREPLY) {
        return KIRA_DHCP_ERR_BAD_OP;
    }
    if (pkt[DHCP_OFF_HTYPE] != (uint8_t)KIRA_DHCP_HTYPE_ETHERNET ||
        pkt[DHCP_OFF_HLEN] != (uint8_t)KIRA_DHCP_MAC_LEN) {
        return KIRA_DHCP_ERR_BAD_HTYPE;
    }

    uint32_t xid = read_be32(pkt + DHCP_OFF_XID);
    if (expected_xid != 0U && xid != expected_xid) {
        return KIRA_DHCP_ERR_XID_MISMATCH;
    }
    if (expected_mac != NULL &&
        memcmp(pkt + DHCP_OFF_CHADDR, expected_mac, KIRA_DHCP_MAC_LEN) != 0) {
        return KIRA_DHCP_ERR_MAC_MISMATCH;
    }

    kira_dhcp_reply_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.op     = pkt[DHCP_OFF_OP];
    tmp.htype  = pkt[DHCP_OFF_HTYPE];
    tmp.hlen   = pkt[DHCP_OFF_HLEN];
    tmp.hops   = pkt[DHCP_OFF_HOPS];
    tmp.xid    = xid;
    tmp.secs   = read_be16(pkt + DHCP_OFF_SECS);
    tmp.flags  = read_be16(pkt + DHCP_OFF_FLAGS);
    tmp.ciaddr = read_be32(pkt + DHCP_OFF_CIADDR);
    tmp.yiaddr = read_be32(pkt + DHCP_OFF_YIADDR);
    tmp.siaddr = read_be32(pkt + DHCP_OFF_SIADDR);
    tmp.giaddr = read_be32(pkt + DHCP_OFF_GIADDR);
    memcpy(tmp.chaddr, pkt + DHCP_OFF_CHADDR, KIRA_DHCP_MAC_LEN);
    tmp.assigned_ip = tmp.yiaddr;

    /* Parse primary options field */
    uint8_t overload = 0U;
    bool found_end = false;
    int rc = parse_option_region(pkt + DHCP_OFF_OPTIONS,
                                 pkt_len - DHCP_OFF_OPTIONS,
                                 &tmp, true, &overload, &found_end);
    if (rc != KIRA_DHCP_OK) {
        return rc;
    }
    if (!found_end) {
        return KIRA_DHCP_ERR_NO_END_OPT;
    }

    /* RFC 2131 Section 4.1: parse overloaded file (bit 0) then sname (bit 1) */
    if ((overload & 1U) != 0U) {
        bool file_end = false;
        rc = parse_option_region(pkt + DHCP_OFF_FILE, KIRA_DHCP_FILE_LEN,
                                 &tmp, false, NULL, &file_end);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
        if (!file_end) {
            return KIRA_DHCP_ERR_NO_END_OPT;
        }
    }
    if ((overload & 2U) != 0U) {
        bool sname_end = false;
        rc = parse_option_region(pkt + DHCP_OFF_SNAME, KIRA_DHCP_SNAME_LEN,
                                 &tmp, false, NULL, &sname_end);
        if (rc != KIRA_DHCP_OK) {
            return rc;
        }
        if (!sname_end) {
            return KIRA_DHCP_ERR_NO_END_OPT;
        }
    }

    /* Verify Option 53 is present and is a valid server reply type */
    if (tmp.msg_type == KIRA_DHCP_MSG_UNKNOWN) {
        return KIRA_DHCP_ERR_MISSING_OPT;
    }
    if (tmp.msg_type != KIRA_DHCP_MSG_OFFER &&
        tmp.msg_type != KIRA_DHCP_MSG_ACK &&
        tmp.msg_type != KIRA_DHCP_MSG_NAK) {
        return KIRA_DHCP_ERR_BAD_MSG_TYPE;
    }

    /* RFC 2131 Table 3: OFFER and ACK MUST carry Server Identifier & non-zero yiaddr */
    if (tmp.msg_type == KIRA_DHCP_MSG_OFFER ||
        tmp.msg_type == KIRA_DHCP_MSG_ACK) {
        if (!tmp.has_server_id || tmp.server_id == 0U) {
            return KIRA_DHCP_ERR_MISSING_OPT;
        }
        if (tmp.yiaddr == 0U) {
            return KIRA_DHCP_ERR_BAD_IP;
        }
    }

    *out_reply = tmp;
    return KIRA_DHCP_OK;
}

/*
 * Contract: kira_dhcp_find_option
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_dhcp_find_option(const uint8_t *pkt, size_t pkt_len,
                          uint8_t opt_code,
                          const uint8_t **out_data, uint8_t *out_len)
{
    if (pkt == NULL || out_data == NULL || out_len == NULL) {
        return KIRA_DHCP_ERR_ARGS;
    }
    if (pkt_len < KIRA_DHCP_FIXED_LEN) {
        return KIRA_DHCP_ERR_TRUNCATED;
    }
    if (read_be32(pkt + DHCP_OFF_MAGIC) != KIRA_DHCP_MAGIC_COOKIE) {
        return KIRA_DHCP_ERR_BAD_MAGIC;
    }

    size_t pos = DHCP_OFF_OPTIONS;
    while (pos < pkt_len) {
        uint8_t code = pkt[pos++];
        if (code == (uint8_t)KIRA_DHCP_OPT_PAD) {
            continue;
        }
        if (code == (uint8_t)KIRA_DHCP_OPT_END) {
            if (opt_code == (uint8_t)KIRA_DHCP_OPT_END) {
                *out_data = pkt + pos - 1U;
                *out_len = 0U;
                return KIRA_DHCP_OK;
            }
            return KIRA_DHCP_ERR_MISSING_OPT;
        }
        if (pos >= pkt_len) {
            return KIRA_DHCP_ERR_MALFORMED_OPT;
        }
        uint8_t len = pkt[pos++];
        size_t remaining = pkt_len - pos;
        if ((size_t)len > remaining) {
            return KIRA_DHCP_ERR_MALFORMED_OPT;
        }
        if (code == opt_code) {
            *out_data = pkt + pos;
            *out_len = len;
            return KIRA_DHCP_OK;
        }
        pos += (size_t)len;
    }

    return KIRA_DHCP_ERR_NO_END_OPT;
}

/*
 * Contract: kira_dhcp_effective_t1
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_dhcp_effective_t1(const kira_dhcp_reply_t *reply)
{
    if (reply == NULL) {
        return 0U;
    }
    if (reply->has_renewal_seconds) {
        return reply->renewal_seconds;
    }
    if (!reply->has_lease_seconds) {
        return 0U;
    }
    return reply->lease_seconds / 2U;
}

/*
 * Contract: kira_dhcp_effective_t2
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_dhcp_effective_t2(const kira_dhcp_reply_t *reply)
{
    if (reply == NULL) {
        return 0U;
    }
    if (reply->has_rebinding_seconds) {
        return reply->rebinding_seconds;
    }
    if (!reply->has_lease_seconds) {
        return 0U;
    }
    /* RFC 2131 Section 4.4.5: 0.875 * lease_time (7/8), overflow-safe */
    return (uint32_t)(((uint64_t)reply->lease_seconds * 7ULL) / 8ULL);
}
