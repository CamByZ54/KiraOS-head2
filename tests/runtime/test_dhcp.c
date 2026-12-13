#include "kira_dhcp.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond)                                                     \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                     \
    } while (0)

#define EXPECT_EQ_U32(actual, expected)                                       \
    do {                                                                      \
        uint32_t _a = (uint32_t)(actual);                                     \
        uint32_t _e = (uint32_t)(expected);                                   \
        if (_a == _e) {                                                       \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s == 0x%08X (expected 0x%08X)\n",   \
                    __FILE__, __LINE__, #actual, _a, _e);                     \
        }                                                                     \
    } while (0)

#define EXPECT_EQ_INT(actual, expected)                                       \
    do {                                                                      \
        int _a = (actual);                                                    \
        int _e = (expected);                                                  \
        if (_a == _e) {                                                       \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s == %d (expected %d)\n",           \
                    __FILE__, __LINE__, #actual, _a, _e);                     \
        }                                                                     \
    } while (0)

/* Helper: build a synthetic server reply packet in tests */
static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |
           (uint32_t)p[3];
}

static size_t init_mock_reply(uint8_t *buf, size_t cap,
                              uint32_t xid, const uint8_t mac[6],
                              uint32_t yiaddr, uint32_t siaddr)
{
    memset(buf, 0, cap);
    buf[0] = (uint8_t)KIRA_DHCP_OP_BOOTREPLY;
    buf[1] = (uint8_t)KIRA_DHCP_HTYPE_ETHERNET;
    buf[2] = (uint8_t)KIRA_DHCP_MAC_LEN;
    buf[3] = 0U;
    put_be32(buf + 4U, xid);
    put_be16(buf + 8U, 0U);
    put_be16(buf + 10U, KIRA_DHCP_FLAG_BROADCAST);
    put_be32(buf + 16U, yiaddr);
    put_be32(buf + 20U, siaddr);
    memcpy(buf + 28U, mac, KIRA_DHCP_MAC_LEN);
    put_be32(buf + 236U, KIRA_DHCP_MAGIC_COOKIE);
    return KIRA_DHCP_FIXED_LEN;
}

static size_t append_opt(uint8_t *buf, size_t pos, uint8_t code,
                         const uint8_t *data, uint8_t len)
{
    buf[pos++] = code;
    buf[pos++] = len;
    if (len > 0U) {
        memcpy(buf + pos, data, len);
        pos += len;
    }
    return pos;
}

static size_t append_opt_u8(uint8_t *buf, size_t pos, uint8_t code, uint8_t v)
{
    return append_opt(buf, pos, code, &v, 1U);
}

static size_t append_opt_u16(uint8_t *buf, size_t pos, uint8_t code, uint16_t v)
{
    uint8_t tmp[2];
    put_be16(tmp, v);
    return append_opt(buf, pos, code, tmp, 2U);
}

static size_t append_opt_u32(uint8_t *buf, size_t pos, uint8_t code, uint32_t v)
{
    uint8_t tmp[4];
    put_be32(tmp, v);
    return append_opt(buf, pos, code, tmp, 4U);
}

static void test_formatting_and_helpers(void)
{
    uint32_t ip = kira_dhcp_ipv4(192, 168, 10, 42);
    EXPECT_EQ_U32(ip, 0xC0A80A2AU);

    char ip_str[16];
    EXPECT_EQ_INT(kira_dhcp_ipv4_format(ip, ip_str, sizeof(ip_str)), KIRA_DHCP_OK);
    EXPECT_TRUE(strcmp(ip_str, "192.168.10.42") == 0);
    EXPECT_EQ_INT(kira_dhcp_ipv4_format(ip, ip_str, 10U), KIRA_DHCP_ERR_BUF_TOO_SMALL);

    uint32_t parsed = 0U;
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("10.0.0.1", &parsed), KIRA_DHCP_OK);
    EXPECT_EQ_U32(parsed, kira_dhcp_ipv4(10, 0, 0, 1));
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("255.255.255.0", &parsed), KIRA_DHCP_OK);
    EXPECT_EQ_U32(parsed, 0xFFFFFF00U);

    /* Reject malformed IPv4 strings */
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("256.1.1.1", &parsed), KIRA_DHCP_ERR_BAD_IP);
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("01.2.3.4", &parsed), KIRA_DHCP_ERR_BAD_IP);
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("1.2.3", &parsed), KIRA_DHCP_ERR_BAD_IP);
    EXPECT_EQ_INT(kira_dhcp_ipv4_parse("1.2.3.4.5", &parsed), KIRA_DHCP_ERR_BAD_IP);

    const uint8_t mac[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23 };
    char mac_str[18];
    EXPECT_EQ_INT(kira_dhcp_mac_format(mac, mac_str, sizeof(mac_str)), KIRA_DHCP_OK);
    EXPECT_TRUE(strcmp(mac_str, "de:ad:be:ef:01:23") == 0);

    EXPECT_TRUE(strcmp(kira_dhcp_msg_type_name(KIRA_DHCP_MSG_DISCOVER), "DISCOVER") == 0);
    EXPECT_TRUE(strcmp(kira_dhcp_msg_type_name(KIRA_DHCP_MSG_OFFER), "OFFER") == 0);
    EXPECT_TRUE(strcmp(kira_dhcp_msg_type_name(KIRA_DHCP_MSG_REQUEST), "REQUEST") == 0);
    EXPECT_TRUE(strcmp(kira_dhcp_msg_type_name(KIRA_DHCP_MSG_ACK), "ACK") == 0);
    EXPECT_TRUE(strcmp(kira_dhcp_strerror(KIRA_DHCP_OK), "ok") == 0);
}

static void test_build_discover(void)
{
    const uint8_t mac[6] = { 0x02, 0x4B, 0x49, 0x52, 0x41, 0x01 };
    const uint32_t xid = 0x3903F326U;

    kira_dhcp_discover_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.mac, mac, sizeof(mac));
    cfg.xid = xid;
    cfg.secs = 3U;
    cfg.broadcast = true;
    cfg.requested_ip = kira_dhcp_ipv4(192, 168, 1, 55);
    cfg.hostname = "kira-node-01";
    cfg.include_client_id = true;
    cfg.max_msg_size = 576U;

    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    size_t pkt_len = 0U;
    EXPECT_EQ_INT(kira_dhcp_build_discover(&cfg, pkt, sizeof(pkt), &pkt_len),
                  KIRA_DHCP_OK);
    EXPECT_TRUE(pkt_len >= KIRA_DHCP_MIN_PACKET_LEN);

    /* Verify fixed BOOTP header & magic cookie */
    EXPECT_EQ_U32(pkt[0], KIRA_DHCP_OP_BOOTREQUEST);
    EXPECT_EQ_U32(pkt[1], KIRA_DHCP_HTYPE_ETHERNET);
    EXPECT_EQ_U32(pkt[2], KIRA_DHCP_MAC_LEN);
    EXPECT_EQ_U32(pkt[3], 0U);
    EXPECT_EQ_U32(get_be32(pkt + 4U), xid);
    EXPECT_EQ_U32(((uint32_t)pkt[8] << 8U) | pkt[9], 3U);
    EXPECT_EQ_U32(((uint32_t)pkt[10] << 8U) | pkt[11], KIRA_DHCP_FLAG_BROADCAST);
    EXPECT_TRUE(memcmp(pkt + 28U, mac, 6U) == 0);
    EXPECT_EQ_U32(get_be32(pkt + 236U), KIRA_DHCP_MAGIC_COOKIE);

    /* Verify Option 53 (DISCOVER) */
    const uint8_t *opt = NULL;
    uint8_t opt_len = 0U;
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_MSG_TYPE,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt_len, 1U);
    EXPECT_EQ_U32(opt[0], KIRA_DHCP_MSG_DISCOVER);

    /* Verify Option 50 (Requested IP) */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_REQUESTED_IP,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt_len, 4U);
    EXPECT_EQ_U32(get_be32(opt), kira_dhcp_ipv4(192, 168, 1, 55));

    /* Verify Option 61 (Client Identifier) */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_CLIENT_ID,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt_len, 7U);
    EXPECT_EQ_U32(opt[0], KIRA_DHCP_HTYPE_ETHERNET);
    EXPECT_TRUE(memcmp(opt + 1U, mac, 6U) == 0);

    /* Verify Option 12 (Hostname) */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_HOSTNAME,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt_len, 12U);
    EXPECT_TRUE(memcmp(opt, "kira-node-01", 12U) == 0);

    /* Verify Option 55 (Parameter Request List) */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_PARAM_REQ_LIST,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_TRUE(opt_len >= 4U);
    EXPECT_EQ_U32(opt[0], KIRA_DHCP_OPT_SUBNET_MASK);
    EXPECT_EQ_U32(opt[1], KIRA_DHCP_OPT_ROUTER);
    EXPECT_EQ_U32(opt[2], KIRA_DHCP_OPT_DNS);

    /* Verify Option 255 (End) */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_END,
                                        &opt, &opt_len), KIRA_DHCP_OK);
}

static void test_build_request_and_release(void)
{
    const uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    const uint32_t xid = 0xA1B2C3D4U;
    const uint32_t req_ip = kira_dhcp_ipv4(10, 42, 0, 105);
    const uint32_t srv_ip = kira_dhcp_ipv4(10, 42, 0, 1);
    const uint8_t custom_prl[] = {
        KIRA_DHCP_OPT_SUBNET_MASK,
        KIRA_DHCP_OPT_ROUTER,
        KIRA_DHCP_OPT_DNS,
        KIRA_DHCP_OPT_LEASE_TIME
    };

    kira_dhcp_request_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.mac, mac, sizeof(mac));
    cfg.xid = xid;
    cfg.broadcast = true;
    cfg.requested_ip = req_ip;
    cfg.server_id = srv_ip;
    cfg.param_req_list = custom_prl;
    cfg.param_req_len = sizeof(custom_prl);

    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    size_t pkt_len = 0U;
    EXPECT_EQ_INT(kira_dhcp_build_request(&cfg, pkt, sizeof(pkt), &pkt_len),
                  KIRA_DHCP_OK);
    EXPECT_EQ_U32((uint32_t)pkt_len, KIRA_DHCP_MIN_PACKET_LEN);

    const uint8_t *opt = NULL;
    uint8_t opt_len = 0U;

    /* Option 53 = REQUEST */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_MSG_TYPE,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt[0], KIRA_DHCP_MSG_REQUEST);

    /* Option 50 = Requested IP */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_REQUESTED_IP,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(get_be32(opt), req_ip);

    /* Option 54 = Server ID */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_SERVER_ID,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(get_be32(opt), srv_ip);

    /* Option 55 = Custom PRL */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_PARAM_REQ_LIST,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt_len, sizeof(custom_prl));
    EXPECT_TRUE(memcmp(opt, custom_prl, sizeof(custom_prl)) == 0);

    /* Option 255 = END */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_END,
                                        &opt, &opt_len), KIRA_DHCP_OK);

    /* Reject REQUEST with neither ciaddr nor requested_ip */
    cfg.requested_ip = 0U;
    cfg.ciaddr = 0U;
    EXPECT_EQ_INT(kira_dhcp_build_request(&cfg, pkt, sizeof(pkt), &pkt_len),
                  KIRA_DHCP_ERR_ARGS);

    /* Reject undersized buffer */
    cfg.requested_ip = req_ip;
    EXPECT_EQ_INT(kira_dhcp_build_request(&cfg, pkt, 200U, &pkt_len),
                  KIRA_DHCP_ERR_BUF_TOO_SMALL);

    /* Test DHCPRELEASE builder */
    EXPECT_EQ_INT(kira_dhcp_build_release(mac, xid + 1U, req_ip, srv_ip,
                                          pkt, sizeof(pkt), &pkt_len),
                  KIRA_DHCP_OK);
    EXPECT_EQ_U32(get_be32(pkt + 12U), req_ip); /* ciaddr */
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_MSG_TYPE,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(opt[0], KIRA_DHCP_MSG_RELEASE);
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pkt_len, KIRA_DHCP_OPT_SERVER_ID,
                                        &opt, &opt_len), KIRA_DHCP_OK);
    EXPECT_EQ_U32(get_be32(opt), srv_ip);
}

static void test_parse_offer_and_ack(void)
{
    const uint8_t mac[6] = { 0x02, 0x4B, 0x49, 0x52, 0x41, 0x99 };
    const uint32_t xid = 0xCAFEBABEU;
    const uint32_t offered_ip = kira_dhcp_ipv4(192, 168, 50, 120);
    const uint32_t server_ip  = kira_dhcp_ipv4(192, 168, 50, 1);
    const uint32_t mask       = kira_dhcp_ipv4(255, 255, 255, 0);
    const uint32_t gw1        = kira_dhcp_ipv4(192, 168, 50, 1);
    const uint32_t gw2        = kira_dhcp_ipv4(192, 168, 50, 2);
    const uint32_t dns1       = kira_dhcp_ipv4(1, 1, 1, 1);
    const uint32_t dns2       = kira_dhcp_ipv4(8, 8, 8, 8);
    const uint32_t dns3       = kira_dhcp_ipv4(9, 9, 9, 9);
    const uint32_t bcast      = kira_dhcp_ipv4(192, 168, 50, 255);

    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    size_t pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, offered_ip, server_ip);

    /* Include PAD options to exercise RFC 2132 padding skips */
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_PAD;
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_OFFER);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, server_ip);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SUBNET_MASK, mask);

    uint8_t routers[8];
    put_be32(routers, gw1);
    put_be32(routers + 4U, gw2);
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_ROUTER, routers, sizeof(routers));

    uint8_t dns_list[12];
    put_be32(dns_list, dns1);
    put_be32(dns_list + 4U, dns2);
    put_be32(dns_list + 8U, dns3);
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_DNS, dns_list, sizeof(dns_list));

    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_BROADCAST_ADDR, bcast);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_LEASE_TIME, 86400U);
    pos = append_opt_u16(pkt, pos, KIRA_DHCP_OPT_INTERFACE_MTU, 1500U);
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_DOMAIN_NAME,
                     (const uint8_t *)"kiraos.local", 12U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;

    kira_dhcp_reply_t offer;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, sizeof(pkt), xid, mac, &offer),
                  KIRA_DHCP_OK);
    EXPECT_EQ_INT((int)offer.msg_type, (int)KIRA_DHCP_MSG_OFFER);
    EXPECT_EQ_U32(offer.assigned_ip, offered_ip);
    EXPECT_EQ_U32(offer.yiaddr, offered_ip);
    EXPECT_TRUE(offer.has_server_id);
    EXPECT_EQ_U32(offer.server_id, server_ip);
    EXPECT_TRUE(offer.has_subnet_mask);
    EXPECT_EQ_U32(offer.subnet_mask, mask);
    EXPECT_EQ_U32((uint32_t)offer.router_count, 2U);
    EXPECT_EQ_U32(offer.router, gw1);
    EXPECT_EQ_U32(offer.routers[1], gw2);
    EXPECT_EQ_U32((uint32_t)offer.dns_count, 3U);
    EXPECT_EQ_U32(offer.dns_servers[0], dns1);
    EXPECT_EQ_U32(offer.dns_servers[1], dns2);
    EXPECT_EQ_U32(offer.dns_servers[2], dns3);
    EXPECT_TRUE(offer.has_broadcast_addr);
    EXPECT_EQ_U32(offer.broadcast_addr, bcast);
    EXPECT_TRUE(offer.has_lease_seconds);
    EXPECT_EQ_U32(offer.lease_seconds, 86400U);
    EXPECT_EQ_U32(kira_dhcp_effective_t1(&offer), 43200U); /* 0.5 * 86400 */
    EXPECT_EQ_U32(kira_dhcp_effective_t2(&offer), 75600U); /* 0.875 * 86400 */
    EXPECT_TRUE(offer.has_interface_mtu);
    EXPECT_EQ_U32(offer.interface_mtu, 1500U);
    EXPECT_TRUE(offer.has_domain_name);
    EXPECT_TRUE(strcmp(offer.domain_name, "kiraos.local") == 0);

    /* Full DORA round-trip: build REQUEST from OFFER, then parse ACK */
    kira_dhcp_request_cfg_t rcfg;
    memset(&rcfg, 0, sizeof(rcfg));
    memcpy(rcfg.mac, mac, sizeof(mac));
    rcfg.xid = xid;
    rcfg.broadcast = true;
    rcfg.requested_ip = offer.assigned_ip;
    rcfg.server_id = offer.server_id;

    uint8_t req_pkt[KIRA_DHCP_STD_PACKET_LEN];
    size_t req_len = 0U;
    EXPECT_EQ_INT(kira_dhcp_build_request(&rcfg, req_pkt, sizeof(req_pkt), &req_len),
                  KIRA_DHCP_OK);

    /* Convert mock reply to ACK with explicit T1/T2 */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, offered_ip, server_ip);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, server_ip);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SUBNET_MASK, mask);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_ROUTER, gw1);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_DNS, dns1);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_LEASE_TIME, 3600U);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_RENEWAL_TIME, 1800U);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_REBINDING_TIME, 3150U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;

    kira_dhcp_reply_t ack;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &ack), KIRA_DHCP_OK);
    EXPECT_EQ_INT((int)ack.msg_type, (int)KIRA_DHCP_MSG_ACK);
    EXPECT_EQ_U32(ack.assigned_ip, offered_ip);
    EXPECT_EQ_U32(ack.lease_seconds, 3600U);
    EXPECT_TRUE(ack.has_renewal_seconds);
    EXPECT_EQ_U32(kira_dhcp_effective_t1(&ack), 1800U);
    EXPECT_TRUE(ack.has_rebinding_seconds);
    EXPECT_EQ_U32(kira_dhcp_effective_t2(&ack), 3150U);
}

static void test_option_overload_and_nak(void)
{
    const uint8_t mac[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const uint32_t xid = 0x11223344U;
    const uint32_t ip = kira_dhcp_ipv4(172, 16, 0, 25);
    const uint32_t srv = kira_dhcp_ipv4(172, 16, 0, 1);

    /* Option 52 = 3 (both file and sname carry options) */
    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    size_t pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_OVERLOAD, 3U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;

    /* Put subnet mask & lease time in file field (offset 108) */
    size_t fpos = 108U;
    fpos = append_opt_u32(pkt, fpos, KIRA_DHCP_OPT_SUBNET_MASK,
                          kira_dhcp_ipv4(255, 255, 0, 0));
    fpos = append_opt_u32(pkt, fpos, KIRA_DHCP_OPT_LEASE_TIME, 7200U);
    pkt[fpos++] = (uint8_t)KIRA_DHCP_OPT_END;

    /* Put DNS server in sname field (offset 44) */
    size_t spos = 44U;
    spos = append_opt_u32(pkt, spos, KIRA_DHCP_OPT_DNS,
                          kira_dhcp_ipv4(172, 16, 0, 53));
    pkt[spos++] = (uint8_t)KIRA_DHCP_OPT_END;

    kira_dhcp_reply_t rep;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, sizeof(pkt), xid, mac, &rep),
                  KIRA_DHCP_OK);
    EXPECT_EQ_U32(rep.subnet_mask, kira_dhcp_ipv4(255, 255, 0, 0));
    EXPECT_EQ_U32(rep.lease_seconds, 7200U);
    EXPECT_EQ_U32((uint32_t)rep.dns_count, 1U);
    EXPECT_EQ_U32(rep.dns_servers[0], kira_dhcp_ipv4(172, 16, 0, 53));

    /* Test DHCPNAK (yiaddr == 0 is allowed, message extracted) */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, 0U, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_NAK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_MESSAGE,
                     (const uint8_t *)"requested address not available", 31U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;

    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep), KIRA_DHCP_OK);
    EXPECT_EQ_INT((int)rep.msg_type, (int)KIRA_DHCP_MSG_NAK);
    EXPECT_TRUE(rep.has_message);
    EXPECT_TRUE(strcmp(rep.message, "requested address not available") == 0);
}

static void test_malformed_and_security_rejections(void)
{
    const uint8_t mac[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    const uint8_t other_mac[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x61 };
    const uint32_t xid = 0xDEADBEEFU;
    const uint32_t ip = kira_dhcp_ipv4(10, 0, 0, 10);
    const uint32_t srv = kira_dhcp_ipv4(10, 0, 0, 1);

    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    kira_dhcp_reply_t rep;

    /* 1. Truncated packet */
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, 100U, xid, mac, &rep),
                  KIRA_DHCP_ERR_TRUNCATED);

    /* 2. Bad magic cookie */
    size_t pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    pkt[236] = 0x00U;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_BAD_MAGIC);

    /* 3. Wrong op (BOOTREQUEST instead of BOOTREPLY) */
    pkt[236] = 0x63U;
    pkt[0] = (uint8_t)KIRA_DHCP_OP_BOOTREQUEST;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_BAD_OP);
    pkt[0] = (uint8_t)KIRA_DHCP_OP_BOOTREPLY;

    /* 4. XID mismatch */
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid + 1U, mac, &rep),
                  KIRA_DHCP_ERR_XID_MISMATCH);

    /* 5. MAC mismatch */
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, other_mac, &rep),
                  KIRA_DHCP_ERR_MAC_MISMATCH);

    /* 6. Wildcard XID (0) and wildcard MAC (NULL) succeed */
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, 0U, NULL, &rep),
                  KIRA_DHCP_OK);

    /* 7. Missing END option (255) */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_NO_END_OPT);

    /* 8. Option length overflows packet boundary */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_SUBNET_MASK;
    pkt[pos++] = 100U; /* Claims 100 bytes when only 2 remain */
    pkt[pos++] = 0xFFU;
    pkt[pos++] = 0xFFU;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 9. Bad DNS option length (not multiple of 4) */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_OFFER);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    uint8_t bad_dns[3] = { 1, 1, 1 };
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_DNS, bad_dns, 3U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 10. OFFER missing Server ID */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_OFFER);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MISSING_OPT);

    /* 11. ACK with yiaddr == 0 rejected */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, 0U, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_BAD_IP);
}

static void test_tlv_bounds_and_truncated_packets(void)
{
    const uint8_t mac[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    const uint32_t xid = 0x55667788U;
    const uint32_t ip = kira_dhcp_ipv4(10, 1, 2, 3);
    const uint32_t srv = kira_dhcp_ipv4(10, 1, 2, 1);

    uint8_t pkt[KIRA_DHCP_STD_PACKET_LEN];
    kira_dhcp_reply_t rep;
    const uint8_t *opt_ptr = NULL;
    uint8_t opt_len = 0U;

    /* 1. Exact fixed header (240 bytes, 0 option bytes) -> NO_END_OPT */
    init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, KIRA_DHCP_FIXED_LEN, xid, mac, &rep),
                  KIRA_DHCP_ERR_NO_END_OPT);
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, KIRA_DHCP_FIXED_LEN, KIRA_DHCP_OPT_MSG_TYPE,
                                        &opt_ptr, &opt_len),
                  KIRA_DHCP_ERR_NO_END_OPT);

    /* 2. Option truncated right after code byte (no length byte) */
    size_t pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_MSG_TYPE;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pos, KIRA_DHCP_OPT_SUBNET_MASK,
                                        &opt_ptr, &opt_len),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 3. Option with opt_len == 255 exceeding remaining bytes */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_DOMAIN_NAME;
    pkt[pos++] = 255U;
    pkt[pos++] = 'a';
    pkt[pos++] = 'b';
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);
    EXPECT_EQ_INT(kira_dhcp_find_option(pkt, pos, KIRA_DHCP_OPT_DOMAIN_NAME,
                                        &opt_ptr, &opt_len),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 4. Overloaded file field (128 bytes) with TLV opt_len > remaining */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_OVERLOAD, 1U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    pkt[108U] = (uint8_t)KIRA_DHCP_OPT_DOMAIN_NAME;
    pkt[109U] = 200U; /* Exceeds 126 remaining bytes in file field */
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 5. Nested Option 52 (OVERLOAD) inside overloaded file field rejected */
    pkt[108U] = (uint8_t)KIRA_DHCP_OPT_OVERLOAD;
    pkt[109U] = 1U;
    pkt[110U] = 2U;
    pkt[111U] = (uint8_t)KIRA_DHCP_OPT_END;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);

    /* 6. Domain name option with newline/shell metachar rejected */
    pos = init_mock_reply(pkt, sizeof(pkt), xid, mac, ip, srv);
    pos = append_opt_u8(pkt, pos, KIRA_DHCP_OPT_MSG_TYPE, KIRA_DHCP_MSG_ACK);
    pos = append_opt_u32(pkt, pos, KIRA_DHCP_OPT_SERVER_ID, srv);
    pos = append_opt(pkt, pos, KIRA_DHCP_OPT_DOMAIN_NAME,
                     (const uint8_t *)"evil.local;id", 13U);
    pkt[pos++] = (uint8_t)KIRA_DHCP_OPT_END;
    EXPECT_EQ_INT(kira_dhcp_parse_reply(pkt, pos, xid, mac, &rep),
                  KIRA_DHCP_ERR_MALFORMED_OPT);
}

int main(void)
{
    test_formatting_and_helpers();
    test_build_discover();
    test_build_request_and_release();
    test_parse_offer_and_ack();
    test_option_overload_and_nak();
    test_malformed_and_security_rejections();
    test_tlv_bounds_and_truncated_packets();

    printf("KiraOS DHCPv4 Codec Tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
