#ifndef KIRA_NETLINK_H
#define KIRA_NETLINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return / error codes */
#define KIRA_NL_OK             0
#define KIRA_NL_ERR_INVALID   -1
#define KIRA_NL_ERR_OVERFLOW  -2
#define KIRA_NL_ERR_TRUNCATED -3
#define KIRA_NL_ERR_BAD_TYPE  -4
#define KIRA_NL_ERR_SYS       -5

/* Netlink 4-byte alignment */
#define KIRA_NL_ALIGNTO       4U
#define KIRA_NL_ALIGN(len)    (((size_t)(len) + (KIRA_NL_ALIGNTO - 1U)) & ~(size_t)(KIRA_NL_ALIGNTO - 1U))

/* Netlink message types (Linux ABI compatible) */
#define KIRA_NL_MSG_NOOP      0x0001U
#define KIRA_NL_MSG_ERROR     0x0002U
#define KIRA_NL_MSG_DONE      0x0003U
#define KIRA_NL_MSG_OVERRUN   0x0004U

/* RTNETLINK message types */
#define KIRA_NL_RTM_NEWLINK   16U
#define KIRA_NL_RTM_DELLINK   17U
#define KIRA_NL_RTM_GETLINK   18U
#define KIRA_NL_RTM_NEWADDR   20U
#define KIRA_NL_RTM_DELADDR   21U
#define KIRA_NL_RTM_GETADDR   22U

/* Generic Netlink (NETLINK_GENERIC) constants */
#define KIRA_NL_GENL_ID_CTRL          0x0010U
#define KIRA_NL_CTRL_CMD_NEWFAMILY    1U
#define KIRA_NL_CTRL_CMD_GETFAMILY    3U
#define KIRA_NL_CTRL_ATTR_FAMILY_ID   1U
#define KIRA_NL_CTRL_ATTR_FAMILY_NAME 2U
#define KIRA_NL_GENL_NAME_MAX         16U

/* Netlink header flags */
#define KIRA_NL_F_REQUEST     0x0001U
#define KIRA_NL_F_MULTI       0x0002U
#define KIRA_NL_F_ACK         0x0004U
#define KIRA_NL_F_ROOT        0x0100U
#define KIRA_NL_F_MATCH       0x0200U
#define KIRA_NL_F_DUMP        (KIRA_NL_F_ROOT | KIRA_NL_F_MATCH)
#define KIRA_NL_F_CREATE      0x0400U

/* Address families */
#define KIRA_NL_AF_UNSPEC     0U
#define KIRA_NL_AF_INET       2U
#define KIRA_NL_AF_INET6      10U

/* Link interface attribute types (IFLA_*) */
#define KIRA_NL_IFLA_UNSPEC    0U
#define KIRA_NL_IFLA_ADDRESS   1U
#define KIRA_NL_IFLA_BROADCAST 2U
#define KIRA_NL_IFLA_IFNAME    3U
#define KIRA_NL_IFLA_MTU       4U
#define KIRA_NL_IFLA_OPERSTATE 16U

/* Address attribute types (IFA_*) */
#define KIRA_NL_IFA_UNSPEC     0U
#define KIRA_NL_IFA_ADDRESS    1U
#define KIRA_NL_IFA_LOCAL      2U
#define KIRA_NL_IFA_LABEL      3U
#define KIRA_NL_IFA_BROADCAST  4U

/* Mask out NLA_F_NESTED (0x8000) and NLA_F_NET_BYTEORDER (0x4000) */
#define KIRA_NL_RTA_TYPE_MASK  0x3FFFU

/* RFC 2863 operational states (IF_OPER_*) */
#define KIRA_NL_OPER_UNKNOWN        0U
#define KIRA_NL_OPER_NOTPRESENT     1U
#define KIRA_NL_OPER_DOWN           2U
#define KIRA_NL_OPER_LOWERLAYERDOWN 3U
#define KIRA_NL_OPER_TESTING        4U
#define KIRA_NL_OPER_DORMANT        5U
#define KIRA_NL_OPER_UP             6U

/* Standard interface flags (IFF_*) */
#define KIRA_NL_IFF_UP        0x0001U
#define KIRA_NL_IFF_BROADCAST 0x0002U
#define KIRA_NL_IFF_LOOPBACK  0x0008U
#define KIRA_NL_IFF_RUNNING   0x0040U
#define KIRA_NL_IFF_LOWER_UP  0x10000U

/* Address scopes (RT_SCOPE_*) */
#define KIRA_NL_SCOPE_UNIVERSE 0U
#define KIRA_NL_SCOPE_LINK     253U
#define KIRA_NL_SCOPE_HOST     254U

/* Maximum interface name length (IFNAMSIZ) */
#define KIRA_NL_IFNAME_MAX    16U

/* Self-contained wire-format headers matching Linux RTNETLINK/GENL ABI */
typedef struct {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
} kira_nl_msghdr_t;

typedef struct {
    uint8_t  cmd;
    uint8_t  version;
    uint16_t reserved;
} kira_nl_genlmsghdr_t;

typedef struct {
    uint8_t  ifi_family;
    uint8_t  ifi_pad;
    uint16_t ifi_type;
    int32_t  ifi_index;
    uint32_t ifi_flags;
    uint32_t ifi_change;
} kira_nl_ifinfomsg_t;

typedef struct {
    uint8_t  ifa_family;
    uint8_t  ifa_prefixlen;
    uint8_t  ifa_flags;
    uint8_t  ifa_scope;
    uint32_t ifa_index;
} kira_nl_ifaddrmsg_t;

typedef struct {
    uint16_t rta_len;
    uint16_t rta_type;
} kira_nl_rtattr_t;

typedef struct {
    int32_t          error;
    kira_nl_msghdr_t msg;
} kira_nl_msgerr_t;

/* Parsed link record from RTM_NEWLINK */
typedef struct {
    int32_t  index;
    uint16_t type;
    uint32_t flags;
    uint32_t mtu;
    uint8_t  operstate;
    char     ifname[KIRA_NL_IFNAME_MAX];
    uint8_t  mac[6];
    bool     has_mac;
    bool     has_mtu;
    bool     has_operstate;
} kira_nl_link_t;

/* Parsed IPv4 address record from RTM_NEWADDR */
typedef struct {
    uint32_t ifindex;
    uint8_t  family;
    uint8_t  prefixlen;
    uint8_t  flags;
    uint8_t  scope;
    uint8_t  local[4];   /* IPv4 bytes in network order */
    uint8_t  address[4]; /* IPv4 bytes in network order */
    bool     has_local;
    bool     has_address;
    char     label[KIRA_NL_IFNAME_MAX];
} kira_nl_addr_t;

/*
 * Build a 4-byte aligned RTM_GETLINK request packet.
 * If ifindex == 0, sets KIRA_NL_F_REQUEST | KIRA_NL_F_DUMP to request all links.
 * Returns packet length in bytes (> 0) on success, or negative KIRA_NL_ERR_*.
 */
int kira_nl_build_getlink(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid, int32_t ifindex);

/*
 * Build a 4-byte aligned RTM_NEWLINK packet with IFLA_IFNAME, IFLA_MTU,
 * IFLA_OPERSTATE, and IFLA_ADDRESS (6-byte MAC) attributes.
 * Returns packet length in bytes (> 0) on success, or negative KIRA_NL_ERR_*.
 */
int kira_nl_build_newlink(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid,
                          const kira_nl_link_t *link);

/*
 * Parse a single RTM_NEWLINK message from buf[0..len) into out.
 * Validates header lengths, message type, and all rtattr TLV bounds.
 * Returns KIRA_NL_OK (0) on success, or negative KIRA_NL_ERR_*.
 */
int kira_nl_parse_link(const uint8_t *buf, size_t len, kira_nl_link_t *out);

/*
 * Build a 4-byte aligned IPv4 RTM_NEWADDR packet with IFA_LOCAL, IFA_ADDRESS,
 * and optional IFA_LABEL attributes.
 * Returns packet length in bytes (> 0) on success, or negative KIRA_NL_ERR_*.
 */
int kira_nl_build_newaddr(uint8_t *buf, size_t cap,
                          uint32_t seq, uint32_t pid,
                          const kira_nl_addr_t *addr);

/*
 * Parse a single IPv4 RTM_NEWADDR message from buf[0..len) into out.
 * Validates header lengths, message type, family, prefixlen, and rtattr bounds.
 * Returns KIRA_NL_OK (0) on success, or negative KIRA_NL_ERR_*.
 */
int kira_nl_parse_addr(const uint8_t *buf, size_t len, kira_nl_addr_t *out);

/*
 * Attempt a live non-blocking socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)
 * RTM_GETLINK dump query against the host Linux kernel.
 * Populates up to max_links entries in out_links (if non-NULL).
 * Returns the number of links discovered (>= 0), or a negative errno value
 * (e.g. -EACCES, -EPERM, -EAFNOSUPPORT) if blocked by sandbox/OS.
 */
int kira_nl_probe_host_links(kira_nl_link_t *out_links, size_t max_links);

/*
 * Parse a Generic Netlink CTRL_CMD_NEWFAMILY (or NLMSG_ERROR) response buffer
 * and extract CTRL_ATTR_FAMILY_ID into *out_family_id with full TLV bounds checks.
 * Returns 0 on success, or a negative errno value (-EINVAL, -EBADMSG, -ENOENT, etc.).
 */
int kira_nl_genl_parse_family_resp(const uint8_t *buf, size_t len,
                                   uint16_t *out_family_id);

/*
 * Resolve a Generic Netlink family name via CTRL_CMD_GETFAMILY (GENL_ID_CTRL)
 * over AF_NETLINK SOCK_RAW | SOCK_CLOEXEC NETLINK_GENERIC with poll() timeout.
 * Returns 0 on success (populating *out_family_id), or negative errno cleanly
 * on restricted containers, timeouts, or missing families.
 */
int kira_nl_genl_resolve_family(const char *family_name,
                                uint16_t *out_family_id);

/*
 * Validate NETLINK_NETFILTER batch framing (nlmsghdr length alignment & bounds)
 * and submit over AF_NETLINK SOCK_RAW | SOCK_CLOEXEC NETLINK_NETFILTER with
 * poll() timeout. Populates *out_ack_count (if non-NULL) with received ACKs.
 * Returns 0 on success, or negative errno cleanly (e.g. -EINVAL, -EPERM, -EACCES).
 */
int kira_nl_nft_commit(const uint8_t *batch_buf, size_t batch_len,
                       uint32_t *out_ack_count);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_NETLINK_H */
