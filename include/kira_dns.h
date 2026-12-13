#ifndef KIRA_DNS_H
#define KIRA_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_DNS_VERSION              "0.9.0"
#define KIRA_DNS_DEFAULT_PORT         53U
#define KIRA_DNS_HEADER_SIZE          12U
#define KIRA_DNS_MAX_LABEL_LEN        63U
#define KIRA_DNS_MAX_NAME_LEN         255U
#define KIRA_DNS_NAME_BUF_SIZE        256U
#define KIRA_DNS_MAX_UDP_PACKET       512U
#define KIRA_DNS_MAX_PTR_HOPS         32U

#define KIRA_DNS_MAX_QUESTIONS        8U
#define KIRA_DNS_MAX_ANSWERS          32U
#define KIRA_DNS_MAX_AUTHORITIES      16U
#define KIRA_DNS_MAX_ADDITIONALS      16U
#define KIRA_DNS_MAX_RDATA_RAW        512U

#define KIRA_DNS_MAX_NAMESERVERS      8U
#define KIRA_DNS_MAX_SEARCH_DOMAINS   6U
#define KIRA_DNS_MAX_ADDR_STR         64U
#define KIRA_DNS_DEFAULT_RESOLV_CONF  "/etc/resolv.conf"

/* RFC 1035 Section 4.1.1 Header Flag Masks */
#define KIRA_DNS_FLAG_QR              0x8000U
#define KIRA_DNS_FLAG_OPCODE_MASK     0x7800U
#define KIRA_DNS_FLAG_OPCODE_SHIFT    11U
#define KIRA_DNS_FLAG_AA              0x0400U
#define KIRA_DNS_FLAG_TC              0x0200U
#define KIRA_DNS_FLAG_RD              0x0100U
#define KIRA_DNS_FLAG_RA              0x0080U
#define KIRA_DNS_FLAG_Z_MASK          0x0070U
#define KIRA_DNS_FLAG_RCODE_MASK      0x000FU

typedef enum {
    KIRA_DNS_OK             =  0,
    KIRA_DNS_ERR_INVAL      = -1,
    KIRA_DNS_ERR_NAME       = -2,
    KIRA_DNS_ERR_BUFFER     = -3,
    KIRA_DNS_ERR_TRUNCATED  = -4,
    KIRA_DNS_ERR_FORMAT     = -5,
    KIRA_DNS_ERR_LOOP       = -6,
    KIRA_DNS_ERR_OVERFLOW   = -7,
    KIRA_DNS_ERR_IO         = -8,
    KIRA_DNS_ERR_MISMATCH   = -9
} kira_dns_err_t;

typedef enum {
    KIRA_DNS_TYPE_A     = 1,
    KIRA_DNS_TYPE_NS    = 2,
    KIRA_DNS_TYPE_CNAME = 5,
    KIRA_DNS_TYPE_SOA   = 6,
    KIRA_DNS_TYPE_PTR   = 12,
    KIRA_DNS_TYPE_MX    = 15,
    KIRA_DNS_TYPE_TXT   = 16,
    KIRA_DNS_TYPE_AAAA  = 28,
    KIRA_DNS_TYPE_SRV   = 33,
    KIRA_DNS_TYPE_OPT   = 41,
    KIRA_DNS_TYPE_ANY   = 255
} kira_dns_type_t;

typedef enum {
    KIRA_DNS_CLASS_IN  = 1,
    KIRA_DNS_CLASS_CS  = 2,
    KIRA_DNS_CLASS_CH  = 3,
    KIRA_DNS_CLASS_HS  = 4,
    KIRA_DNS_CLASS_ANY = 255
} kira_dns_class_t;

typedef enum {
    KIRA_DNS_RCODE_NOERROR  = 0,
    KIRA_DNS_RCODE_FORMERR  = 1,
    KIRA_DNS_RCODE_SERVFAIL = 2,
    KIRA_DNS_RCODE_NXDOMAIN = 3,
    KIRA_DNS_RCODE_NOTIMP   = 4,
    KIRA_DNS_RCODE_REFUSED  = 5
} kira_dns_rcode_t;

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;

    /* Unpacked flag fields for convenience */
    bool     qr;
    uint8_t  opcode;
    bool     aa;
    bool     tc;
    bool     rd;
    bool     ra;
    uint8_t  rcode;
} kira_dns_header_t;

typedef struct {
    char     qname[KIRA_DNS_NAME_BUF_SIZE];
    uint16_t qtype;
    uint16_t qclass;
} kira_dns_question_t;

typedef struct {
    char     name[KIRA_DNS_NAME_BUF_SIZE];
    uint16_t type;
    uint16_t rclass;
    uint32_t ttl;
    uint16_t rdlength;

    /* Structured decoded payloads */
    uint8_t  ipv4[4];
    uint8_t  ipv6[16];
    char     addr_str[KIRA_DNS_MAX_ADDR_STR];
    char     cname[KIRA_DNS_NAME_BUF_SIZE];

    /* Raw RDATA copy (populated for all types if rdlength <= KIRA_DNS_MAX_RDATA_RAW) */
    uint8_t  raw[KIRA_DNS_MAX_RDATA_RAW];
    size_t   raw_len;
} kira_dns_rr_t;

typedef struct {
    kira_dns_header_t   header;
    kira_dns_question_t questions[KIRA_DNS_MAX_QUESTIONS];
    size_t              question_count;
    kira_dns_rr_t       answers[KIRA_DNS_MAX_ANSWERS];
    size_t              answer_count;
    kira_dns_rr_t       authorities[KIRA_DNS_MAX_AUTHORITIES];
    size_t              authority_count;
    kira_dns_rr_t       additionals[KIRA_DNS_MAX_ADDITIONALS];
    size_t              additional_count;
} kira_dns_message_t;

typedef struct {
    char    address[KIRA_DNS_MAX_ADDR_STR];
    bool    is_ipv6;
    uint8_t ip[16];
} kira_dns_nameserver_t;

typedef struct {
    kira_dns_nameserver_t nameservers[KIRA_DNS_MAX_NAMESERVERS];
    size_t                nameserver_count;
    char                  search_domains[KIRA_DNS_MAX_SEARCH_DOMAINS][KIRA_DNS_NAME_BUF_SIZE];
    size_t                search_count;
    char                  domain[KIRA_DNS_NAME_BUF_SIZE];
    uint32_t              ndots;
    uint32_t              timeout_sec;
    uint32_t              attempts;
    bool                  rotate;
} kira_dns_resolv_conf_t;

/* Human-readable error, record type, and RCODE descriptions. */
const char *kira_dns_strerror(kira_dns_err_t err);
const char *kira_dns_type_name(uint16_t type);
const char *kira_dns_rcode_name(uint8_t rcode);

/*
 * Encodes a domain name into RFC 1035 wire label format.
 * - Accepts "." for the root domain (encodes to single 0x00 byte).
 * - Accepts optional trailing dot (e.g. "example.com." == "example.com").
 * - Rejects empty strings, leading/consecutive dots, labels > 63 bytes,
 *   wire names > 255 bytes, and non-printable/whitespace characters.
 */
kira_dns_err_t kira_dns_encode_name(
    const char *hostname,
    uint8_t    *out,
    size_t      out_cap,
    size_t     *out_len);

/*
 * Decodes an RFC 1035 domain name from `packet` starting at `offset`,
 * resolving compression pointers (0xC0 mask) with strict backward-only
 * pointer validation (ptr < cur), bounds, and cycle/hop-limit protection.
 * - Rejects embedded '.' and ASCII control characters (< 0x20 or 0x7F)
 *   in raw wire labels.
 * - Writes dot-separated name (without trailing dot, or "." for root) into `out_name`.
 * - Sets `*next_offset` to the byte immediately following the name (or
 *   immediately following the first compression pointer encountered).
 */
kira_dns_err_t kira_dns_decode_name(
    const uint8_t *packet,
    size_t         packet_len,
    size_t         offset,
    char          *out_name,
    size_t         out_cap,
    size_t        *next_offset);

/*
 * Encodes a standard RFC 1035 DNS query packet (A, AAAA, CNAME, etc.).
 * - Writes the 12-byte big-endian header, encoded QNAME, QTYPE, and QCLASS.
 */
kira_dns_err_t kira_dns_encode_query(
    uint16_t    id,
    const char *qname,
    uint16_t    qtype,
    uint16_t    qclass,
    bool        rd,
    uint8_t    *out_buf,
    size_t      out_cap,
    size_t     *out_len);

/*
 * Decodes an RFC 1035 DNS message (query or response) including header,
 * questions, answers, authority, and additional resource records.
 * - Resolves backward-only compression pointers in owner names and CNAME/NS/PTR RDATA.
 * - Populates structured IPv4/IPv6 bytes and canonical strings for A/AAAA.
 * - Rejects trailing garbage bytes after the last resource record.
 */
kira_dns_err_t kira_dns_decode_message(
    const uint8_t      *packet,
    size_t              packet_len,
    kira_dns_message_t *out_msg);

/*
 * Validates that a decoded DNS `response` matches the outgoing `query`:
 * - Verifies `response->header.qr == true` (QR bit = 1).
 * - Verifies TXID (`header.id`) and opcode match `query`.
 * - Verifies question section count and echoed QNAME (case-insensitive per
 *   RFC 1035), QTYPE, and QCLASS match `query`.
 * Returns KIRA_DNS_OK on match, KIRA_DNS_ERR_MISMATCH on validation failure,
 * or KIRA_DNS_ERR_INVAL if arguments are invalid.
 */
kira_dns_err_t kira_dns_validate_response(
    const kira_dns_message_t *query,
    const kira_dns_message_t *response);

/* Pure C11 IPv4/IPv6 formatting and parsing utilities. */
kira_dns_err_t kira_dns_format_ipv4(const uint8_t ip[4], char *out, size_t out_cap);
kira_dns_err_t kira_dns_format_ipv6(const uint8_t ip[16], char *out, size_t out_cap);
bool kira_dns_parse_ipv4(const char *str, uint8_t out_ip[4]);
bool kira_dns_parse_ipv6(const char *str, uint8_t out_ip[16]);

/*
 * Parses resolv.conf content from an in-memory NUL-terminated string.
 * Extracts nameservers (IPv4 and IPv6), search/domain directives, and options.
 */
kira_dns_err_t kira_dns_parse_resolv_conf_str(
    const char             *content,
    kira_dns_resolv_conf_t *out_conf);

/*
 * Parses a resolv.conf file at `path` (defaults to "/etc/resolv.conf" if NULL).
 */
kira_dns_err_t kira_dns_parse_resolv_conf(
    const char             *path,
    kira_dns_resolv_conf_t *out_conf);

#endif /* KIRA_DNS_H */
