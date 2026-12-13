#ifndef KIRA_MDNS_H
#define KIRA_MDNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * KiraOS v1.3.0 — RFC 6762 mDNS / RFC 6763 DNS-SD LAN Service Discovery
 * Pure C11, zero external dependencies, standalone wire codec & peer cache
 * ========================================================================= */

#define KIRA_MDNS_VERSION               "1.3.0"
#define KIRA_MDNS_MULTICAST_IPV4        "224.0.0.251"
#define KIRA_MDNS_MULTICAST_IPV6        "ff02::fb"
#define KIRA_MDNS_PORT                  5353U

#define KIRA_MDNS_HEADER_SIZE           12U
#define KIRA_MDNS_MAX_LABEL_LEN         63U
#define KIRA_MDNS_MAX_NAME_LEN          255U
#define KIRA_MDNS_NAME_BUF_SIZE         256U
#define KIRA_MDNS_MAX_PACKET            4096U
#define KIRA_MDNS_MAX_PTR_HOPS          32U

#define KIRA_MDNS_MAX_QUESTIONS         16U
#define KIRA_MDNS_MAX_RECORDS           32U
#define KIRA_MDNS_MAX_RDATA_RAW         512U

#define KIRA_MDNS_MAX_TXT_PAIRS         24U
#define KIRA_MDNS_MAX_TXT_KEY_LEN       64U
#define KIRA_MDNS_MAX_TXT_VAL_LEN       192U

#define KIRA_MDNS_MAX_PEERS             64U
#define KIRA_MDNS_MAX_HOSTS             64U

/* Standard KiraOS & DNS-SD Service Types */
#define KIRA_MDNS_SVC_KIRA              "_kira._tcp.local"
#define KIRA_MDNS_SVC_IPP               "_ipp._tcp.local"
#define KIRA_MDNS_SVC_HTTP              "_http._tcp.local"
#define KIRA_MDNS_SVC_ENUM              "_services._dns-sd._udp.local"

/* RFC 6762 Section 10 Recommended Default TTLs (seconds) */
#define KIRA_MDNS_TTL_HOST              120U
#define KIRA_MDNS_TTL_SERVICE           4500U
#define KIRA_MDNS_TTL_GOODBYE           0U

/* RFC 1035 / RFC 6762 Header Flag Masks */
#define KIRA_MDNS_FLAG_QR               0x8000U
#define KIRA_MDNS_FLAG_OPCODE_MASK      0x7800U
#define KIRA_MDNS_FLAG_OPCODE_SHIFT     11U
#define KIRA_MDNS_FLAG_AA               0x0400U
#define KIRA_MDNS_FLAG_TC               0x0200U
#define KIRA_MDNS_FLAG_RD               0x0100U
#define KIRA_MDNS_FLAG_RA               0x0080U
#define KIRA_MDNS_FLAG_RCODE_MASK       0x000FU

/* RFC 6762 Top-Bit Extensions on QCLASS and RCLASS */
#define KIRA_MDNS_QU_BIT                0x8000U /* Question: unicast response requested */
#define KIRA_MDNS_CACHE_FLUSH_BIT       0x8000U /* RR: cache-flush (unique record) */
#define KIRA_MDNS_CLASS_MASK            0x7FFFU

typedef enum {
    KIRA_MDNS_OK            =  0,
    KIRA_MDNS_ERR_INVAL     = -1,
    KIRA_MDNS_ERR_NAME      = -2,
    KIRA_MDNS_ERR_BUFFER    = -3,
    KIRA_MDNS_ERR_TRUNCATED = -4,
    KIRA_MDNS_ERR_FORMAT    = -5,
    KIRA_MDNS_ERR_LOOP      = -6,
    KIRA_MDNS_ERR_OVERFLOW  = -7,
    KIRA_MDNS_ERR_NOT_FOUND = -8
} kira_mdns_err_t;

typedef enum {
    KIRA_MDNS_TYPE_A     = 1,
    KIRA_MDNS_TYPE_PTR   = 12,
    KIRA_MDNS_TYPE_TXT   = 16,
    KIRA_MDNS_TYPE_AAAA  = 28,
    KIRA_MDNS_TYPE_SRV   = 33,
    KIRA_MDNS_TYPE_ANY   = 255
} kira_mdns_type_t;

typedef enum {
    KIRA_MDNS_CLASS_IN  = 1,
    KIRA_MDNS_CLASS_ANY = 255
} kira_mdns_class_t;

/* RFC 6763 Section 6 TXT key=value pair */
typedef struct {
    char key[KIRA_MDNS_MAX_TXT_KEY_LEN];
    char value[KIRA_MDNS_MAX_TXT_VAL_LEN];
    bool has_value; /* false for boolean flag ("key"), true for "key=" or "key=val" */
} kira_mdns_txt_kv_t;

typedef struct {
    kira_mdns_txt_kv_t entries[KIRA_MDNS_MAX_TXT_PAIRS];
    size_t             count;
} kira_mdns_txt_t;

/* DNS/mDNS 12-byte Header */
typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;

    bool     qr;
    uint8_t  opcode;
    bool     aa;
    bool     tc;
    uint8_t  rcode;
} kira_mdns_header_t;

/* mDNS Question Entry */
typedef struct {
    char     qname[KIRA_MDNS_NAME_BUF_SIZE];
    uint16_t qtype;
    uint16_t qclass;           /* Base class without QU bit */
    bool     unicast_response; /* RFC 6762 Section 5.4 QU bit (0x8000) */
} kira_mdns_question_t;

/* mDNS Resource Record (PTR, SRV, TXT, A, plus raw fallback) */
typedef struct {
    char     name[KIRA_MDNS_NAME_BUF_SIZE];
    uint16_t type;
    uint16_t rclass;      /* Base class without cache-flush bit */
    bool     cache_flush; /* RFC 6762 Section 10.2 cache-flush bit (0x8000) */
    uint32_t ttl;
    uint16_t rdlength;

    /* Type-specific decoded payloads */
    uint8_t         ipv4[4];
    char            ipv4_str[16];
    char            ptr_name[KIRA_MDNS_NAME_BUF_SIZE];
    uint16_t        srv_priority;
    uint16_t        srv_weight;
    uint16_t        srv_port;
    char            srv_target[KIRA_MDNS_NAME_BUF_SIZE];
    kira_mdns_txt_t txt;

    /* Raw RDATA bytes (populated when rdlength <= KIRA_MDNS_MAX_RDATA_RAW) */
    uint8_t  raw[KIRA_MDNS_MAX_RDATA_RAW];
    size_t   raw_len;
} kira_mdns_record_t;

/* Complete Decoded/Encoded mDNS Message */
typedef struct {
    kira_mdns_header_t   header;
    kira_mdns_question_t questions[KIRA_MDNS_MAX_QUESTIONS];
    size_t               question_count;
    kira_mdns_record_t   answers[KIRA_MDNS_MAX_RECORDS];
    size_t               answer_count;
    kira_mdns_record_t   authorities[KIRA_MDNS_MAX_RECORDS];
    size_t               authority_count;
    kira_mdns_record_t   additionals[KIRA_MDNS_MAX_RECORDS];
    size_t               additional_count;
} kira_mdns_message_t;

/* High-Level Service Announcement Descriptor */
typedef struct {
    char            instance[KIRA_MDNS_MAX_LABEL_LEN + 1]; /* e.g. "KiraBook-Pro" */
    char            service_type[KIRA_MDNS_NAME_BUF_SIZE]; /* e.g. "_kira._tcp.local" */
    char            hostname[KIRA_MDNS_NAME_BUF_SIZE];     /* e.g. "kirabook.local" */
    uint16_t        port;
    uint16_t        priority;
    uint16_t        weight;
    uint8_t         ipv4[4];
    bool            has_ipv4;
    uint32_t        ttl_service; /* PTR / TXT TTL (0 -> default KIRA_MDNS_TTL_SERVICE) */
    uint32_t        ttl_host;    /* SRV / A TTL   (0 -> default KIRA_MDNS_TTL_HOST) */
    kira_mdns_txt_t txt;
} kira_mdns_service_t;

/* TTL-Expiring LAN Peer Cache Entry */
typedef struct {
    bool            active;
    char            fullname[KIRA_MDNS_NAME_BUF_SIZE];     /* <instance>.<service_type> */
    char            instance[KIRA_MDNS_MAX_LABEL_LEN + 1];
    char            service_type[KIRA_MDNS_NAME_BUF_SIZE];
    char            hostname[KIRA_MDNS_NAME_BUF_SIZE];
    uint16_t        port;
    uint16_t        priority;
    uint16_t        weight;
    uint8_t         ipv4[4];
    char            ipv4_str[16];
    bool            has_ptr;
    bool            has_srv;
    bool            has_txt;
    bool            has_a;
    kira_mdns_txt_t txt;

    uint32_t        ttl_sec;
    uint64_t        last_seen_ms;
    uint64_t        ptr_expires_ms;
    uint64_t        srv_expires_ms;
    uint64_t        txt_expires_ms;
    uint64_t        a_expires_ms;
    uint64_t        expires_at_ms;
} kira_mdns_peer_t;

/* Internal Hostname -> IPv4 Cache Entry (correlates A records arriving before SRV) */
typedef struct {
    bool     active;
    char     hostname[KIRA_MDNS_NAME_BUF_SIZE];
    uint8_t  ipv4[4];
    char     ipv4_str[16];
    uint64_t expires_at_ms;
} kira_mdns_host_entry_t;

typedef struct {
    kira_mdns_peer_t       peers[KIRA_MDNS_MAX_PEERS];
    kira_mdns_host_entry_t hosts[KIRA_MDNS_MAX_HOSTS];
} kira_mdns_cache_t;

/* -------------------------------------------------------------------------
 * Utility Helpers
 * ------------------------------------------------------------------------- */
const char *kira_mdns_strerror(kira_mdns_err_t err);
const char *kira_mdns_type_name(uint16_t type);
bool        kira_mdns_name_equals(const char *a, const char *b);
kira_mdns_err_t kira_mdns_format_ipv4(const uint8_t ipv4[4], char *out, size_t out_cap);
kira_mdns_err_t kira_mdns_parse_ipv4(const char *str, uint8_t out_ipv4[4]);

/* -------------------------------------------------------------------------
 * Domain Name Wire Codec (RFC 1035 + RFC 6763 DNS-SD labels & compression)
 * ------------------------------------------------------------------------- */
kira_mdns_err_t kira_mdns_encode_name(const char *name,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len);

kira_mdns_err_t kira_mdns_decode_name(const uint8_t *packet,
                                      size_t packet_len,
                                      size_t offset,
                                      char *out,
                                      size_t out_cap,
                                      size_t *next_offset);

/* -------------------------------------------------------------------------
 * TXT Record Key=Value Attribute Codec (RFC 6763 Section 6)
 * ------------------------------------------------------------------------- */
void kira_mdns_txt_init(kira_mdns_txt_t *txt);

kira_mdns_err_t kira_mdns_txt_set(kira_mdns_txt_t *txt,
                                  const char *key,
                                  const char *value);

const kira_mdns_txt_kv_t *kira_mdns_txt_get(const kira_mdns_txt_t *txt,
                                            const char *key);

kira_mdns_err_t kira_mdns_txt_encode(const kira_mdns_txt_t *txt,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len);

kira_mdns_err_t kira_mdns_txt_decode(const uint8_t *rdata,
                                     size_t rdlength,
                                     kira_mdns_txt_t *out);

/* -------------------------------------------------------------------------
 * mDNS Message Encode / Decode
 * ------------------------------------------------------------------------- */
kira_mdns_err_t kira_mdns_encode_message(const kira_mdns_message_t *msg,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len);

kira_mdns_err_t kira_mdns_decode_message(const uint8_t *packet,
                                         size_t packet_len,
                                         kira_mdns_message_t *out);

/* -------------------------------------------------------------------------
 * High-Level Query, Service Announcement & Goodbye Builders
 * ------------------------------------------------------------------------- */
kira_mdns_err_t kira_mdns_encode_query(const char *qname,
                                       uint16_t qtype,
                                       bool unicast_response,
                                       uint8_t *out,
                                       size_t out_cap,
                                       size_t *out_len);

kira_mdns_err_t kira_mdns_encode_multi_query(const kira_mdns_question_t *questions,
                                             size_t count,
                                             uint8_t *out,
                                             size_t out_cap,
                                             size_t *out_len);

kira_mdns_err_t kira_mdns_encode_announcement(const kira_mdns_service_t *svc,
                                              uint8_t *out,
                                              size_t out_cap,
                                              size_t *out_len);

kira_mdns_err_t kira_mdns_encode_goodbye(const kira_mdns_service_t *svc,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len);

/* -------------------------------------------------------------------------
 * TTL-Expiring LAN Peer Cache
 * ------------------------------------------------------------------------- */
void kira_mdns_cache_init(kira_mdns_cache_t *cache);

kira_mdns_err_t kira_mdns_cache_ingest_message(kira_mdns_cache_t *cache,
                                               const kira_mdns_message_t *msg,
                                               uint64_t now_ms);

kira_mdns_err_t kira_mdns_cache_ingest_packet(kira_mdns_cache_t *cache,
                                              const uint8_t *packet,
                                              size_t packet_len,
                                              uint64_t now_ms);

size_t kira_mdns_cache_expire(kira_mdns_cache_t *cache, uint64_t now_ms);

const kira_mdns_peer_t *kira_mdns_cache_find(const kira_mdns_cache_t *cache,
                                             const char *fullname,
                                             uint64_t now_ms);

size_t kira_mdns_cache_query_service(const kira_mdns_cache_t *cache,
                                     const char *service_type,
                                     uint64_t now_ms,
                                     const kira_mdns_peer_t **out_peers,
                                     size_t max_out);

size_t kira_mdns_cache_count(const kira_mdns_cache_t *cache, uint64_t now_ms);

bool kira_mdns_cache_remove(kira_mdns_cache_t *cache, const char *fullname);

/* -------------------------------------------------------------------------
 * RFC 6762 Section 11 Anti-Spoofing (N84 Kira-LanGate: TTL/Hop-Limit == 255)
 * ------------------------------------------------------------------------- */
#define KIRA_MDNS_LINK_LOCAL_TTL        255

struct msghdr;

int  kira_mdns_enable_ttl_guard(int sockfd, int af);
bool kira_mdns_ttl_is_link_local(int received_ttl);
int  kira_mdns_extract_cmsg_ttl(const struct msghdr *msg, int *out_ttl);

#endif /* KIRA_MDNS_H */
