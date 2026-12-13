#ifndef KIRA_DNS_DOH_H
#define KIRA_DNS_DOH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 1035 / RFC 8484 constants */
#define KIRA_DOH_DNS_HEADER_LEN     12u
#define KIRA_DOH_MAX_LABEL_LEN      63u
#define KIRA_DOH_MAX_NAME_LEN       256u
#define KIRA_DOH_MAX_TXT_LEN        256u
#define KIRA_DOH_MAX_ANSWERS        8u
#define KIRA_DOH_MAX_PTR_JUMPS      16u
#define KIRA_DOH_CACHE_CAPACITY     32u

#define KIRA_DOH_DEFAULT_ENDPOINT   "/dns-query"
#define KIRA_DOH_CONTENT_TYPE       "application/dns-message"

/* Standard DNS QTYPE / RR TYPE values */
#define KIRA_DOH_TYPE_A             1u
#define KIRA_DOH_TYPE_CNAME         5u
#define KIRA_DOH_TYPE_TXT           16u
#define KIRA_DOH_TYPE_AAAA          28u

/* Standard DNS CLASS */
#define KIRA_DOH_CLASS_IN           1u

/* Standard DNS RCODE values */
#define KIRA_DOH_RCODE_NOERROR      0u
#define KIRA_DOH_RCODE_FORMERR      1u
#define KIRA_DOH_RCODE_SERVFAIL     2u
#define KIRA_DOH_RCODE_NXDOMAIN     3u
#define KIRA_DOH_RCODE_NOTIMP       4u
#define KIRA_DOH_RCODE_REFUSED      5u

typedef enum {
    KIRA_DOH_OK                    =  0,
    KIRA_DOH_ERR_INVALID_ARG       = -1,
    KIRA_DOH_ERR_BUFFER_TOO_SMALL  = -2,
    KIRA_DOH_ERR_INVALID_NAME      = -3,
    KIRA_DOH_ERR_TRUNCATED         = -4,
    KIRA_DOH_ERR_INVALID_FORMAT    = -5,
    KIRA_DOH_ERR_POINTER_LOOP      = -6,
    KIRA_DOH_ERR_INVALID_RDATA     = -7,
    KIRA_DOH_ERR_INVALID_B64URL    = -8,
    KIRA_DOH_ERR_CACHE_MISS        = -9,
    KIRA_DOH_ERR_CACHE_EXPIRED     = -10
} kira_doh_err_t;

typedef struct {
    char     name[KIRA_DOH_MAX_NAME_LEN];
    uint16_t type;
    uint16_t rr_class;
    uint32_t ttl;
    uint16_t rdlength;
    union {
        uint8_t ipv4[4];
        uint8_t ipv6[16];
        char    cname[KIRA_DOH_MAX_NAME_LEN];
        struct {
            char   text[KIRA_DOH_MAX_TXT_LEN];
            size_t len;
        } txt;
    } rdata;
} kira_doh_answer_t;

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint8_t  rcode;
    bool     aa;
    bool     tc;
    bool     rd;
    bool     ra;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;

    /* First question (if qdcount > 0) */
    char     qname[KIRA_DOH_MAX_NAME_LEN];
    uint16_t qtype;
    uint16_t qclass;

    /* Extracted A / AAAA / CNAME / TXT answers */
    kira_doh_answer_t answers[KIRA_DOH_MAX_ANSWERS];
    size_t            answer_count;
    uint32_t          min_ttl;
} kira_doh_response_t;

typedef struct {
    bool                occupied;
    char                name[KIRA_DOH_MAX_NAME_LEN];
    uint16_t            qtype;
    uint64_t            inserted_at;
    uint64_t            expires_at;
    uint64_t            last_used_seq;
    kira_doh_response_t response;
} kira_doh_cache_entry_t;

typedef struct {
    kira_doh_cache_entry_t entries[KIRA_DOH_CACHE_CAPACITY];
    size_t                 capacity;
    size_t                 count;
    uint64_t               access_seq;
    uint64_t               hits;
    uint64_t               misses;
    uint64_t               evictions;
    uint64_t               expirations;
} kira_doh_cache_t;

/* Human-readable error string */
const char *kira_doh_err_str(int err);

/* RFC 4648 Section 5 padding-free Base64url helpers for RFC 8484 GET ?dns= */
size_t kira_doh_b64url_encoded_len(size_t raw_len);
int kira_doh_b64url_encode(const uint8_t *in, size_t in_len,
                           char *out, size_t out_cap, size_t *out_len);
int kira_doh_b64url_decode(const char *in, size_t in_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* RFC 1035 DNS wire query builder (ID=0 per RFC 8484 Section 4.1) */
int kira_doh_build_query(const char *qname, uint16_t qtype,
                         uint8_t *out, size_t out_cap, size_t *out_len);

/* RFC 8484 HTTP/2 GET path builder: <endpoint>?dns=<base64url> */
int kira_doh_build_get_path(const char *endpoint,
                            const uint8_t *wire_query, size_t wire_len,
                            char *out, size_t out_cap, size_t *out_len);

/* Convenience: build RFC 1035 query (ID=0) and encode directly into GET path */
int kira_doh_build_query_get_path(const char *endpoint,
                                  const char *qname, uint16_t qtype,
                                  char *out, size_t out_cap, size_t *out_len);

/* RFC 1035 DNS wire response parser with compression pointer loop protection */
int kira_doh_parse_response(const uint8_t *wire, size_t wire_len,
                            kira_doh_response_t *out);

/* Address formatting helpers */
int kira_doh_format_ipv4(const uint8_t ipv4[4], char *out, size_t out_cap);
int kira_doh_format_ipv6(const uint8_t ipv6[16], char *out, size_t out_cap);

/* Bounded TTL cache with monotonic expiry and LRU eviction */
void kira_doh_cache_init(kira_doh_cache_t *cache, size_t max_entries);
void kira_doh_cache_clear(kira_doh_cache_t *cache);

int kira_doh_cache_put(kira_doh_cache_t *cache,
                       const char *name, uint16_t qtype,
                       const kira_doh_response_t *resp,
                       uint32_t ttl_sec, uint64_t now_sec);

int kira_doh_cache_lookup(kira_doh_cache_t *cache,
                          const char *name, uint16_t qtype,
                          uint64_t now_sec,
                          kira_doh_response_t *out);

size_t kira_doh_cache_purge_expired(kira_doh_cache_t *cache, uint64_t now_sec);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DNS_DOH_H */
