#ifndef KIRA_DHCP_H
#define KIRA_DHCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.5.0 Zero-Systemd RFC 2131 / RFC 2132 DHCPv4 Packet Codec
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements RFC 2131 & RFC 2132 wire-format encoding and decoding:
 *   - DHCPDISCOVER builder (magic cookie 0x63825363, MAC chaddr, xid,
 *     options 53, 50 [optional], 55, 57 [optional], 61 [optional], 12 [optional], 255)
 *   - DHCPREQUEST builder (SELECTING / INIT-REBOOT / RENEWING / REBINDING
 *     with options 53, 50, 54, 55, 255)
 *   - DHCPRELEASE builder (options 53, 54, 255)
 *   - Strict DHCPOFFER / DHCPACK / DHCPNAK parser with xid & MAC verification,
 *     RFC 2131 Option 52 overload (file/sname) support, and extraction of:
 *       * Assigned IPv4 address (yiaddr)
 *       * Server Identifier (option 54)
 *       * Subnet Mask (option 1)
 *       * Default Router(s) (option 3)
 *       * DNS Server(s) (option 6)
 *       * Lease Time (option 51), Renewal T1 (option 58), Rebinding T2 (option 59)
 *       * Broadcast Address (option 28), MTU (option 26), Domain Name (option 15),
 *         and Server Message (option 56)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 2131 / BOOTP wire constants */
#define KIRA_DHCP_SERVER_PORT     67U
#define KIRA_DHCP_CLIENT_PORT     68U
#define KIRA_DHCP_MAGIC_COOKIE    0x63825363U
#define KIRA_DHCP_HTYPE_ETHERNET  1U
#define KIRA_DHCP_MAC_LEN         6U
#define KIRA_DHCP_CHADDR_LEN      16U
#define KIRA_DHCP_SNAME_LEN       64U
#define KIRA_DHCP_FILE_LEN        128U
#define KIRA_DHCP_HEADER_LEN      236U /* Fixed BOOTP header before magic cookie */
#define KIRA_DHCP_FIXED_LEN       240U /* Fixed header + 4-byte magic cookie */
#define KIRA_DHCP_MIN_PACKET_LEN  300U /* Minimum BOOTP/DHCP wire packet size */
#define KIRA_DHCP_STD_PACKET_LEN  576U /* RFC 2131 minimum receive buffer size */

#define KIRA_DHCP_FLAG_BROADCAST  0x8000U

/* Capacity limits for parsed reply structures */
#define KIRA_DHCP_MAX_ROUTERS     4U
#define KIRA_DHCP_MAX_DNS         4U
#define KIRA_DHCP_MAX_HOSTNAME    64U
#define KIRA_DHCP_MAX_DOMAIN      128U
#define KIRA_DHCP_MAX_MESSAGE     128U
#define KIRA_DHCP_MAX_PRL         32U

/* Status / error codes */
#define KIRA_DHCP_OK                 0
#define KIRA_DHCP_ERR_ARGS          -1
#define KIRA_DHCP_ERR_BUF_TOO_SMALL -2
#define KIRA_DHCP_ERR_TRUNCATED     -3
#define KIRA_DHCP_ERR_BAD_MAGIC     -4
#define KIRA_DHCP_ERR_BAD_OP        -5
#define KIRA_DHCP_ERR_BAD_HTYPE     -6
#define KIRA_DHCP_ERR_BAD_MSG_TYPE  -7
#define KIRA_DHCP_ERR_XID_MISMATCH  -8
#define KIRA_DHCP_ERR_MAC_MISMATCH  -9
#define KIRA_DHCP_ERR_MALFORMED_OPT -10
#define KIRA_DHCP_ERR_MISSING_OPT   -11
#define KIRA_DHCP_ERR_NO_END_OPT    -12
#define KIRA_DHCP_ERR_BAD_IP        -13

/* BOOTP / DHCP opcodes */
typedef enum {
    KIRA_DHCP_OP_BOOTREQUEST = 1,
    KIRA_DHCP_OP_BOOTREPLY   = 2
} kira_dhcp_op_t;

/* RFC 2132 Section 9.6 DHCP Message Type (Option 53) */
typedef enum {
    KIRA_DHCP_MSG_UNKNOWN  = 0,
    KIRA_DHCP_MSG_DISCOVER = 1,
    KIRA_DHCP_MSG_OFFER    = 2,
    KIRA_DHCP_MSG_REQUEST  = 3,
    KIRA_DHCP_MSG_DECLINE  = 4,
    KIRA_DHCP_MSG_ACK      = 5,
    KIRA_DHCP_MSG_NAK      = 6,
    KIRA_DHCP_MSG_RELEASE  = 7,
    KIRA_DHCP_MSG_INFORM   = 8
} kira_dhcp_msg_type_t;

/* RFC 2132 DHCP option codes */
typedef enum {
    KIRA_DHCP_OPT_PAD            = 0,
    KIRA_DHCP_OPT_SUBNET_MASK    = 1,
    KIRA_DHCP_OPT_ROUTER         = 3,
    KIRA_DHCP_OPT_DNS            = 6,
    KIRA_DHCP_OPT_HOSTNAME       = 12,
    KIRA_DHCP_OPT_DOMAIN_NAME    = 15,
    KIRA_DHCP_OPT_INTERFACE_MTU  = 26,
    KIRA_DHCP_OPT_BROADCAST_ADDR = 28,
    KIRA_DHCP_OPT_REQUESTED_IP   = 50,
    KIRA_DHCP_OPT_LEASE_TIME     = 51,
    KIRA_DHCP_OPT_OVERLOAD       = 52,
    KIRA_DHCP_OPT_MSG_TYPE       = 53,
    KIRA_DHCP_OPT_SERVER_ID      = 54,
    KIRA_DHCP_OPT_PARAM_REQ_LIST = 55,
    KIRA_DHCP_OPT_MESSAGE        = 56,
    KIRA_DHCP_OPT_MAX_MSG_SIZE   = 57,
    KIRA_DHCP_OPT_RENEWAL_TIME   = 58,
    KIRA_DHCP_OPT_REBINDING_TIME = 59,
    KIRA_DHCP_OPT_CLIENT_ID      = 61,
    KIRA_DHCP_OPT_END            = 255
} kira_dhcp_opt_t;

/* Configuration for building a DHCPDISCOVER packet */
typedef struct {
    uint8_t        mac[KIRA_DHCP_MAC_LEN];
    uint32_t       xid;
    uint16_t       secs;
    bool           broadcast;          /* Set 0x8000 broadcast flag */
    uint32_t       requested_ip;       /* Optional Option 50 (0 = omit) */
    const char    *hostname;           /* Optional Option 12 (NULL = omit) */
    const uint8_t *param_req_list;     /* Optional Option 55 (NULL = default PRL) */
    size_t         param_req_len;      /* Length of param_req_list when non-NULL */
    bool           include_client_id;  /* Include Option 61 (0x01 + MAC) */
    uint16_t       max_msg_size;       /* Optional Option 57 (0 = omit) */
} kira_dhcp_discover_cfg_t;

/* Configuration for building a DHCPREQUEST packet */
typedef struct {
    uint8_t        mac[KIRA_DHCP_MAC_LEN];
    uint32_t       xid;
    uint16_t       secs;
    bool           broadcast;          /* Set 0x8000 broadcast flag */
    uint32_t       requested_ip;       /* Option 50 (required when ciaddr == 0) */
    uint32_t       server_id;          /* Option 54 (required in SELECTING; 0 = omit) */
    uint32_t       ciaddr;             /* Non-zero in RENEWING/REBINDING */
    const char    *hostname;           /* Optional Option 12 (NULL = omit) */
    const uint8_t *param_req_list;     /* Optional Option 55 (NULL = default PRL) */
    size_t         param_req_len;      /* Length of param_req_list when non-NULL */
    bool           include_client_id;  /* Include Option 61 (0x01 + MAC) */
    uint16_t       max_msg_size;       /* Optional Option 57 (0 = omit) */
} kira_dhcp_request_cfg_t;

/* Parsed DHCPv4 reply (OFFER / ACK / NAK) */
typedef struct {
    /* Header fields (all IPv4 addresses in host byte order) */
    uint8_t              op;
    uint8_t              htype;
    uint8_t              hlen;
    uint8_t              hops;
    uint32_t             xid;
    uint16_t             secs;
    uint16_t             flags;
    uint32_t             ciaddr;
    uint32_t             yiaddr;
    uint32_t             siaddr;
    uint32_t             giaddr;
    uint8_t              chaddr[KIRA_DHCP_MAC_LEN];

    /* Extracted DHCP options */
    kira_dhcp_msg_type_t msg_type;
    uint32_t             assigned_ip; /* Mirrors yiaddr */

    uint32_t             server_id;
    bool                 has_server_id;

    uint32_t             subnet_mask;
    bool                 has_subnet_mask;

    uint32_t             router; /* Primary gateway (routers[0]) */
    uint32_t             routers[KIRA_DHCP_MAX_ROUTERS];
    size_t               router_count;

    uint32_t             dns_servers[KIRA_DHCP_MAX_DNS];
    size_t               dns_count;

    uint32_t             broadcast_addr;
    bool                 has_broadcast_addr;

    uint32_t             lease_seconds;
    bool                 has_lease_seconds;

    uint32_t             renewal_seconds;   /* T1 (Option 58) */
    bool                 has_renewal_seconds;

    uint32_t             rebinding_seconds; /* T2 (Option 59) */
    bool                 has_rebinding_seconds;

    uint16_t             interface_mtu;
    bool                 has_interface_mtu;

    char                 domain_name[KIRA_DHCP_MAX_DOMAIN];
    bool                 has_domain_name;

    char                 message[KIRA_DHCP_MAX_MESSAGE];
    bool                 has_message;
} kira_dhcp_reply_t;

/* --- Diagnostics & Formatting Helpers --- */

const char *kira_dhcp_strerror(int err);
const char *kira_dhcp_msg_type_name(kira_dhcp_msg_type_t type);

/* Construct a host-order IPv4 uint32_t from dotted octets a.b.c.d */
uint32_t    kira_dhcp_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d);

/* Format host-order IPv4 into "a.b.c.d" (requires buf_len >= 16) */
int         kira_dhcp_ipv4_format(uint32_t ip, char *buf, size_t buf_len);

/* Parse dotted-quad IPv4 string into host-order uint32_t */
int         kira_dhcp_ipv4_parse(const char *str, uint32_t *out_ip);

/* Format 6-byte MAC into "aa:bb:cc:dd:ee:ff" (requires buf_len >= 18) */
int         kira_dhcp_mac_format(const uint8_t mac[KIRA_DHCP_MAC_LEN],
                                 char *buf, size_t buf_len);

/* --- RFC 2131 Packet Builders --- */

/*
 * Build a valid RFC 2131 DHCPDISCOVER packet.
 * out_cap must be >= KIRA_DHCP_MIN_PACKET_LEN (300 bytes).
 * Output is zero-padded to at least KIRA_DHCP_MIN_PACKET_LEN bytes.
 */
int kira_dhcp_build_discover(const kira_dhcp_discover_cfg_t *cfg,
                             uint8_t *out_buf, size_t out_cap,
                             size_t *out_len);

/*
 * Build a valid RFC 2131 DHCPREQUEST packet.
 * out_cap must be >= KIRA_DHCP_MIN_PACKET_LEN (300 bytes).
 * Output is zero-padded to at least KIRA_DHCP_MIN_PACKET_LEN bytes.
 */
int kira_dhcp_build_request(const kira_dhcp_request_cfg_t *cfg,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len);

/*
 * Build a valid RFC 2131 DHCPRELEASE packet.
 * out_cap must be >= KIRA_DHCP_MIN_PACKET_LEN (300 bytes).
 */
int kira_dhcp_build_release(const uint8_t mac[KIRA_DHCP_MAC_LEN],
                            uint32_t xid, uint32_t client_ip,
                            uint32_t server_id,
                            uint8_t *out_buf, size_t out_cap,
                            size_t *out_len);

/* --- RFC 2131 Reply Parser & Utilities --- */

/*
 * Parse and validate an RFC 2131 DHCPv4 reply (OFFER / ACK / NAK).
 * - If expected_xid != 0, verifies packet xid == expected_xid.
 * - If expected_mac != NULL, verifies packet chaddr[0..5] == expected_mac.
 * - For OFFER and ACK, requires non-zero yiaddr and Server Identifier (Option 54).
 */
int kira_dhcp_parse_reply(const uint8_t *pkt, size_t pkt_len,
                          uint32_t expected_xid,
                          const uint8_t expected_mac[KIRA_DHCP_MAC_LEN],
                          kira_dhcp_reply_t *out_reply);

/*
 * Locate a raw option inside the main options section (post magic cookie).
 * Returns KIRA_DHCP_OK and sets *out_data / *out_len if found, or
 * KIRA_DHCP_ERR_MISSING_OPT if absent.
 */
int kira_dhcp_find_option(const uint8_t *pkt, size_t pkt_len,
                          uint8_t opt_code,
                          const uint8_t **out_data, uint8_t *out_len);

/*
 * RFC 2131 Section 4.4.5 effective renewal (T1) and rebinding (T2) timers.
 * Returns explicit option 58/59 if present, otherwise 0.5*lease and 0.875*lease.
 */
uint32_t kira_dhcp_effective_t1(const kira_dhcp_reply_t *reply);
uint32_t kira_dhcp_effective_t2(const kira_dhcp_reply_t *reply);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DHCP_H */
