#include "kira_dns_doh.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks_passed = 0;

#define CHECK(cond, msg) do {                                      \
    if (!(cond)) {                                                 \
        fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);  \
        exit(1);                                                   \
    }                                                              \
    checks_passed++;                                               \
} while (0)

static void test_query_builder_and_get_path(void) {
    uint8_t wire[128];
    size_t wire_len = 0u;

    /* RFC 8484 Section 4.1.1 canonical query: www.example.com IN A, ID=0 */
    int rc = kira_doh_build_query("www.example.com", KIRA_DOH_TYPE_A,
                                  wire, sizeof(wire), &wire_len);
    CHECK(rc == KIRA_DOH_OK, "build_query www.example.com A");
    CHECK(wire_len == 33u, "query wire length == 33");

    /* Verify ID == 0x0000 per RFC 8484 Section 4.1 */
    CHECK(wire[0] == 0x00u && wire[1] == 0x00u, "DNS ID is 0x0000");
    /* Verify Flags == 0x0100 (RD=1), QDCOUNT == 1 */
    CHECK(wire[2] == 0x01u && wire[3] == 0x00u, "DNS flags RD=1");
    CHECK(wire[4] == 0x00u && wire[5] == 0x01u, "QDCOUNT == 1");
    CHECK(wire[6] == 0x00u && wire[7] == 0x00u, "ANCOUNT == 0");

    /* Verify QTYPE=A (1) and QCLASS=IN (1) */
    CHECK(wire[wire_len - 4u] == 0x00u && wire[wire_len - 3u] == 0x01u, "QTYPE == A");
    CHECK(wire[wire_len - 2u] == 0x00u && wire[wire_len - 1u] == 0x01u, "QCLASS == IN");

    /* Trailing dot must produce byte-identical wire query */
    uint8_t wire_dot[128];
    size_t wire_dot_len = 0u;
    rc = kira_doh_build_query("www.example.com.", KIRA_DOH_TYPE_A,
                              wire_dot, sizeof(wire_dot), &wire_dot_len);
    CHECK(rc == KIRA_DOH_OK && wire_dot_len == wire_len &&
          memcmp(wire, wire_dot, wire_len) == 0,
          "trailing dot produces identical wire query");

    /* RFC 8484 HTTP/2 GET path: /dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB */
    char path[256];
    size_t path_len = 0u;
    rc = kira_doh_build_get_path(NULL, wire, wire_len, path, sizeof(path), &path_len);
    CHECK(rc == KIRA_DOH_OK, "build_get_path default endpoint");
    const char *expected_path = "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";
    CHECK(path_len == strlen(expected_path), "GET path length matches RFC 8484 vector");
    CHECK(strcmp(path, expected_path) == 0, "GET path matches RFC 8484 vector");

    /* Convenience wrapper + Base64url round-trip */
    char path2[256];
    size_t path2_len = 0u;
    rc = kira_doh_build_query_get_path("/dns-query", "www.example.com", KIRA_DOH_TYPE_A,
                                       path2, sizeof(path2), &path2_len);
    CHECK(rc == KIRA_DOH_OK && strcmp(path2, expected_path) == 0,
          "build_query_get_path matches");

    const char *b64_part = strstr(path2, "?dns=");
    CHECK(b64_part != NULL, "contains ?dns=");
    b64_part += 5;
    uint8_t decoded[128];
    size_t dec_len = 0u;
    rc = kira_doh_b64url_decode(b64_part, strlen(b64_part), decoded, sizeof(decoded), &dec_len);
    CHECK(rc == KIRA_DOH_OK && dec_len == wire_len && memcmp(decoded, wire, wire_len) == 0,
          "Base64url decode round-trips wire query");

    /* Custom endpoint with existing query parameter */
    rc = kira_doh_build_query_get_path("/resolve?edns=0", "kira.os", KIRA_DOH_TYPE_AAAA,
                                       path2, sizeof(path2), &path2_len);
    CHECK(rc == KIRA_DOH_OK && strncmp(path2, "/resolve?edns=0&dns=", 20u) == 0,
          "endpoint with existing query string uses &dns=");

    /* Root domain "." */
    rc = kira_doh_build_query(".", KIRA_DOH_TYPE_TXT, wire, sizeof(wire), &wire_len);
    CHECK(rc == KIRA_DOH_OK && wire_len == 17u && wire[12] == 0x00u,
          "root domain '.' encodes to 17-byte query");

    /* Invalid names & small buffers */
    CHECK(kira_doh_build_query("", KIRA_DOH_TYPE_A, wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject empty qname");
    CHECK(kira_doh_build_query(".example.com", KIRA_DOH_TYPE_A, wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject leading dot");
    CHECK(kira_doh_build_query("a..b.com", KIRA_DOH_TYPE_A, wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject consecutive dots");
    char long_label[70];
    memset(long_label, 'a', 64u);
    long_label[64] = '\0';
    CHECK(kira_doh_build_query(long_label, KIRA_DOH_TYPE_A, wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject label > 63 bytes");
    CHECK(kira_doh_build_query("www.example.com", KIRA_DOH_TYPE_A, wire, 20u, &wire_len) == KIRA_DOH_ERR_BUFFER_TOO_SMALL,
          "reject undersized query buffer");
    CHECK(kira_doh_build_get_path(NULL, wire, 17u, path, 10u, &path_len) == KIRA_DOH_ERR_BUFFER_TOO_SMALL,
          "reject undersized GET path buffer");
}

static void test_parse_compressed_a_aaaa_cname_txt(void) {
    /*
     * Hand-crafted RFC 1035 DNS response for www.example.com with:
     *   Question (offset 12): [3]www[7]example[3]com[0]  (example.com starts at offset 16)
     *   Answer 1: CNAME  owner=0xC00C (www.example.com) TTL=600 target=[3]cdn + 0xC010 (cdn.example.com)
     *             Note: CNAME target starts at offset 45 (after 33-byte header+Q + 12-byte RR hdr)
     *   Answer 2: A      owner=0xC02D (cdn.example.com, pointer to CNAME target!) TTL=300 IP=93.184.216.34
     *   Answer 3: AAAA   owner=0xC02D (cdn.example.com) TTL=120 IP=2001:0db8::1
     *   Answer 4: TXT    owner=0xC00C (www.example.com) TTL=900 2 chunks: "v=spf1 " + "include:kira.os ~all"
     */
    const uint8_t pkt[] = {
        /* Header (12 bytes): ID=0, Flags=0x8180 (QR=1,RD=1,RA=1,NOERROR), QD=1, AN=4, NS=0, AR=0 */
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        /* Offset 12: QNAME = www.example.com */
        0x03, 'w', 'w', 'w',
        /* Offset 16: example.com */
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00,
        /* Offset 29: QTYPE=A(1), QCLASS=IN(1) -> ends at offset 33 */
        0x00, 0x01, 0x00, 0x01,

        /* Offset 33: Answer 1 (CNAME) */
        0xC0, 0x0C,                   /* NAME -> offset 12 (www.example.com) */
        0x00, 0x05,                   /* TYPE = CNAME (5) */
        0x00, 0x01,                   /* CLASS = IN (1) */
        0x00, 0x00, 0x02, 0x58,       /* TTL = 600 */
        0x00, 0x06,                   /* RDLENGTH = 6 */
        /* Offset 45 (0x2D): RDATA = [3]cdn + pointer to offset 16 (example.com) */
        0x03, 'c', 'd', 'n', 0xC0, 0x10,

        /* Offset 51: Answer 2 (A) */
        0xC0, 0x2D,                   /* NAME -> offset 45 (cdn.example.com, chained pointer!) */
        0x00, 0x01,                   /* TYPE = A (1) */
        0x00, 0x01,                   /* CLASS = IN (1) */
        0x00, 0x00, 0x01, 0x2C,       /* TTL = 300 */
        0x00, 0x04,                   /* RDLENGTH = 4 */
        93, 184, 216, 34,             /* 93.184.216.34 */

        /* Offset 67: Answer 3 (AAAA) */
        0xC0, 0x2D,                   /* NAME -> offset 45 (cdn.example.com) */
        0x00, 0x1C,                   /* TYPE = AAAA (28) */
        0x00, 0x01,                   /* CLASS = IN (1) */
        0x00, 0x00, 0x00, 0x78,       /* TTL = 120 */
        0x00, 0x10,                   /* RDLENGTH = 16 */
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,

        /* Offset 95: Answer 4 (TXT with 2 character-strings) */
        0xC0, 0x0C,                   /* NAME -> offset 12 (www.example.com) */
        0x00, 0x10,                   /* TYPE = TXT (16) */
        0x00, 0x01,                   /* CLASS = IN (1) */
        0x00, 0x00, 0x03, 0x84,       /* TTL = 900 */
        0x00, 0x1D,                   /* RDLENGTH = 1+7 + 1+20 = 29 (0x1D) */
        0x07, 'v', '=', 's', 'p', 'f', '1', ' ',
        0x14, 'i', 'n', 'c', 'l', 'u', 'd', 'e', ':', 'k', 'i', 'r', 'a', '.', 'o', 's', ' ', '~', 'a', 'l', 'l'
    };

    kira_doh_response_t resp;
    int rc = kira_doh_parse_response(pkt, sizeof(pkt), &resp);
    CHECK(rc == KIRA_DOH_OK, "parse multi-record compressed response");
    CHECK(resp.id == 0u, "response ID == 0");
    CHECK(resp.rcode == KIRA_DOH_RCODE_NOERROR, "RCODE == NOERROR");
    CHECK(resp.rd && resp.ra && !resp.tc, "flags RD=1 RA=1 TC=0");
    CHECK(strcmp(resp.qname, "www.example.com") == 0, "question qname decoded");
    CHECK(resp.qtype == KIRA_DOH_TYPE_A && resp.qclass == KIRA_DOH_CLASS_IN, "question type/class");
    CHECK(resp.answer_count == 4u, "4 answers extracted");
    CHECK(resp.min_ttl == 120u, "min_ttl == 120");

    /* Answer 0: CNAME */
    CHECK(resp.answers[0].type == KIRA_DOH_TYPE_CNAME, "ans[0] CNAME");
    CHECK(strcmp(resp.answers[0].name, "www.example.com") == 0, "ans[0] owner");
    CHECK(strcmp(resp.answers[0].rdata.cname, "cdn.example.com") == 0, "ans[0] compressed CNAME target");
    CHECK(resp.answers[0].ttl == 600u, "ans[0] TTL 600");

    /* Answer 1: A */
    CHECK(resp.answers[1].type == KIRA_DOH_TYPE_A, "ans[1] A");
    CHECK(strcmp(resp.answers[1].name, "cdn.example.com") == 0, "ans[1] chained pointer owner");
    CHECK(resp.answers[1].ttl == 300u, "ans[1] TTL 300");
    char ip4[32];
    CHECK(kira_doh_format_ipv4(resp.answers[1].rdata.ipv4, ip4, sizeof(ip4)) == KIRA_DOH_OK,
          "format IPv4");
    CHECK(strcmp(ip4, "93.184.216.34") == 0, "IPv4 == 93.184.216.34");

    /* Answer 2: AAAA */
    CHECK(resp.answers[2].type == KIRA_DOH_TYPE_AAAA, "ans[2] AAAA");
    CHECK(strcmp(resp.answers[2].name, "cdn.example.com") == 0, "ans[2] owner");
    CHECK(resp.answers[2].ttl == 120u, "ans[2] TTL 120");
    char ip6[64];
    CHECK(kira_doh_format_ipv6(resp.answers[2].rdata.ipv6, ip6, sizeof(ip6)) == KIRA_DOH_OK,
          "format IPv6");
    CHECK(strcmp(ip6, "2001:db8::1") == 0, "IPv6 RFC 5952 == 2001:db8::1");

    /* Answer 3: TXT */
    CHECK(resp.answers[3].type == KIRA_DOH_TYPE_TXT, "ans[3] TXT");
    CHECK(strcmp(resp.answers[3].name, "www.example.com") == 0, "ans[3] owner");
    CHECK(resp.answers[3].ttl == 900u, "ans[3] TTL 900");
    CHECK(resp.answers[3].rdata.txt.len == 27u, "ans[3] TXT concatenated length 27");
    CHECK(strcmp(resp.answers[3].rdata.txt.text, "v=spf1 include:kira.os ~all") == 0,
          "ans[3] TXT value");
}

static void test_compression_loop_and_malformed_defenses(void) {
    kira_doh_response_t resp;

    /* 1. Direct self-loop pointer at offset 12 -> 0xC0 0x0C */
    const uint8_t self_loop[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    CHECK(kira_doh_parse_response(self_loop, sizeof(self_loop), &resp) == KIRA_DOH_ERR_POINTER_LOOP,
          "detect direct self-loop compression pointer");

    /* 2. Two-node mutual pointer loop: offset 12 -> 14, offset 14 -> 12 */
    const uint8_t mutual_loop[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    CHECK(kira_doh_parse_response(mutual_loop, sizeof(mutual_loop), &resp) == KIRA_DOH_ERR_POINTER_LOOP,
          "detect mutual 2-node compression pointer loop");

    /* 3. Label followed by backward pointer to itself: [3]abc + 0xC0 0x0C */
    const uint8_t label_loop[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'a', 'b', 'c', 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    CHECK(kira_doh_parse_response(label_loop, sizeof(label_loop), &resp) == KIRA_DOH_ERR_POINTER_LOOP,
          "detect label + backward pointer cycle");

    /* 4. Deep pointer chain exceeding KIRA_DOH_MAX_PTR_JUMPS (17 jumps) */
    uint8_t deep_chain[12 + 18 * 2 + 1 + 4];
    memset(deep_chain, 0, sizeof(deep_chain));
    deep_chain[2] = 0x81u;
    deep_chain[3] = 0x80u;
    deep_chain[5] = 0x01u; /* QDCOUNT = 1 */
    for (size_t i = 0u; i < 17u; ++i) {
        size_t cur = 12u + i * 2u;
        uint16_t next_ptr = (uint16_t)(cur + 2u);
        deep_chain[cur]      = (uint8_t)(0xC0u | ((next_ptr >> 8) & 0x3Fu));
        deep_chain[cur + 1u] = (uint8_t)(next_ptr & 0xFFu);
    }
    /* Offset 12+34 = 46: root 0x00, QTYPE=1, QCLASS=1 */
    deep_chain[12u + 34u] = 0x00u;
    deep_chain[12u + 36u] = 0x01u;
    deep_chain[12u + 38u] = 0x01u;
    CHECK(kira_doh_parse_response(deep_chain, sizeof(deep_chain), &resp) == KIRA_DOH_ERR_POINTER_LOOP,
          "detect deep pointer chain exceeding KIRA_DOH_MAX_PTR_JUMPS");

    /* 5. Out-of-bounds compression pointer */
    const uint8_t oob_ptr[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0xFE, 0x00, 0x01, 0x00, 0x01
    };
    CHECK(kira_doh_parse_response(oob_ptr, sizeof(oob_ptr), &resp) == KIRA_DOH_ERR_INVALID_NAME,
          "reject out-of-bounds compression pointer");

    /* 6. Reserved label bits 0x40 */
    const uint8_t bad_label_type[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x01, 0x00, 0x01
    };
    CHECK(kira_doh_parse_response(bad_label_type, sizeof(bad_label_type), &resp) == KIRA_DOH_ERR_INVALID_NAME,
          "reject reserved label type 0x40");

    /* 7. Query packet (QR=0) passed to response parser */
    uint8_t qwire[64];
    size_t qlen = 0u;
    CHECK(kira_doh_build_query("example.com", KIRA_DOH_TYPE_A, qwire, sizeof(qwire), &qlen) == KIRA_DOH_OK,
          "build query for QR=0 rejection test");
    CHECK(kira_doh_parse_response(qwire, qlen, &resp) == KIRA_DOH_ERR_INVALID_FORMAT,
          "reject DNS query (QR=0) in parse_response");

    /* 8. Truncated header */
    CHECK(kira_doh_parse_response(qwire, 8u, &resp) == KIRA_DOH_ERR_TRUNCATED,
          "reject truncated DNS header");

    /* 9. Invalid A record RDLENGTH (3 instead of 4) */
    const uint8_t bad_a_rdlen[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x03,
        1, 2, 3
    };
    CHECK(kira_doh_parse_response(bad_a_rdlen, sizeof(bad_a_rdlen), &resp) == KIRA_DOH_ERR_INVALID_RDATA,
          "reject A record with RDLENGTH != 4");

    /* 10. Overflowing TXT character-string */
    const uint8_t bad_txt[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x01, 'a', 0x00, 0x00, 0x10, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x03,
        0x05, 'h', 'i'
    };
    CHECK(kira_doh_parse_response(bad_txt, sizeof(bad_txt), &resp) == KIRA_DOH_ERR_INVALID_RDATA,
          "reject TXT chunk overflowing RDLENGTH");
}

static kira_doh_response_t make_dummy_a_response(const char *name, uint8_t last_octet, uint32_t ttl) {
    kira_doh_response_t r;
    memset(&r, 0, sizeof(r));
    r.rcode = KIRA_DOH_RCODE_NOERROR;
    r.qdcount = 1u;
    r.ancount = 1u;
    snprintf(r.qname, sizeof(r.qname), "%s", name);
    r.qtype = KIRA_DOH_TYPE_A;
    r.qclass = KIRA_DOH_CLASS_IN;
    r.answer_count = 1u;
    r.min_ttl = ttl;
    snprintf(r.answers[0].name, sizeof(r.answers[0].name), "%s", name);
    r.answers[0].type = KIRA_DOH_TYPE_A;
    r.answers[0].rr_class = KIRA_DOH_CLASS_IN;
    r.answers[0].ttl = ttl;
    r.answers[0].rdlength = 4u;
    r.answers[0].rdata.ipv4[0] = 192u;
    r.answers[0].rdata.ipv4[1] = 0u;
    r.answers[0].rdata.ipv4[2] = 2u;
    r.answers[0].rdata.ipv4[3] = last_octet;
    return r;
}

static void test_ttl_cache_expiry_and_lru(void) {
    kira_doh_cache_t cache;
    kira_doh_cache_init(&cache, 3u);
    CHECK(cache.capacity == 3u && cache.count == 0u, "cache initialized with capacity 3");

    kira_doh_response_t r_a = make_dummy_a_response("alpha.example.com", 1u, 60u);
    kira_doh_response_t r_b = make_dummy_a_response("beta.example.com",  2u, 120u);
    kira_doh_response_t r_c = make_dummy_a_response("gamma.example.com", 3u, 180u);
    kira_doh_response_t r_d = make_dummy_a_response("delta.example.com", 4u, 240u);
    kira_doh_response_t out;

    /* Insert A at t=1000 (TTL=60 -> expires at 1060) */
    CHECK(kira_doh_cache_put(&cache, "Alpha.Example.COM.", KIRA_DOH_TYPE_A, &r_a, 60u, 1000u) == KIRA_DOH_OK,
          "cache put alpha");
    CHECK(cache.count == 1u, "cache count == 1");

    /* Case-insensitive & trailing-dot normalized hit at t=1025 -> remaining TTL 35 */
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, 1025u, &out) == KIRA_DOH_OK,
          "cache hit alpha at t=1025");
    CHECK(out.answers[0].rdata.ipv4[3] == 1u, "cached IP matches alpha");
    CHECK(out.min_ttl == 35u && out.answers[0].ttl == 35u, "remaining TTL decremented to 35");

    /* Different QTYPE on same name is a miss */
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_AAAA, 1025u, &out) == KIRA_DOH_ERR_CACHE_MISS,
          "different QTYPE misses");

    /* Monotonic expiry boundary: t=1059 still hits (TTL=1), t=1060 expires */
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, 1059u, &out) == KIRA_DOH_OK,
          "cache hit at t=1059");
    CHECK(out.min_ttl == 1u, "remaining TTL == 1 at t=1059");
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, 1060u, &out) == KIRA_DOH_ERR_CACHE_EXPIRED,
          "cache expires at monotonic t=1060");
    CHECK(cache.count == 0u && cache.expirations == 1u, "expired entry removed and counted");

    /* TTL=0 must not be cached */
    CHECK(kira_doh_cache_put(&cache, "zero.example.com", KIRA_DOH_TYPE_A, &r_a, 0u, 2000u) == KIRA_DOH_OK,
          "put TTL=0 succeeds without caching");
    CHECK(cache.count == 0u, "TTL=0 not inserted");
    CHECK(kira_doh_cache_lookup(&cache, "zero.example.com", KIRA_DOH_TYPE_A, 2000u, &out) == KIRA_DOH_ERR_CACHE_MISS,
          "TTL=0 lookup misses");

    /* LRU eviction test with capacity=3:
     * Insert A (seq 1), B (seq 2), C (seq 3).
     * Lookup A -> A becomes MRU (seq 4); B is now LRU (seq 2).
     * Insert D -> B must be evicted; A, C, D remain.
     */
    CHECK(kira_doh_cache_put(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, &r_a, 300u, 2000u) == KIRA_DOH_OK,
          "LRU put A");
    CHECK(kira_doh_cache_put(&cache, "beta.example.com",  KIRA_DOH_TYPE_A, &r_b, 300u, 2001u) == KIRA_DOH_OK,
          "LRU put B");
    CHECK(kira_doh_cache_put(&cache, "gamma.example.com", KIRA_DOH_TYPE_A, &r_c, 300u, 2002u) == KIRA_DOH_OK,
          "LRU put C");
    CHECK(cache.count == 3u, "cache full at 3");

    /* Touch A so B is least recently used */
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, 2003u, &out) == KIRA_DOH_OK,
          "touch A to refresh LRU");

    /* Insert D -> evicts B */
    CHECK(kira_doh_cache_put(&cache, "delta.example.com", KIRA_DOH_TYPE_A, &r_d, 300u, 2004u) == KIRA_DOH_OK,
          "LRU put D evicts B");
    CHECK(cache.count == 3u && cache.evictions == 1u, "evictions == 1, count == 3");

    CHECK(kira_doh_cache_lookup(&cache, "beta.example.com",  KIRA_DOH_TYPE_A, 2005u, &out) == KIRA_DOH_ERR_CACHE_MISS,
          "B was evicted by LRU");
    CHECK(kira_doh_cache_lookup(&cache, "alpha.example.com", KIRA_DOH_TYPE_A, 2005u, &out) == KIRA_DOH_OK,
          "A still cached");
    CHECK(kira_doh_cache_lookup(&cache, "gamma.example.com", KIRA_DOH_TYPE_A, 2005u, &out) == KIRA_DOH_OK,
          "C still cached");
    CHECK(kira_doh_cache_lookup(&cache, "delta.example.com", KIRA_DOH_TYPE_A, 2005u, &out) == KIRA_DOH_OK,
          "D still cached");

    /* Purge expired entries */
    size_t purged = kira_doh_cache_purge_expired(&cache, 2500u);
    CHECK(purged == 3u && cache.count == 0u, "purge_expired clears all 3 expired entries");

    /* Error string sanity check */
    CHECK(strcmp(kira_doh_err_str(KIRA_DOH_OK), "OK") == 0, "err_str OK");
    CHECK(strcmp(kira_doh_err_str(KIRA_DOH_ERR_POINTER_LOOP), "DNS compression pointer loop") == 0,
          "err_str pointer loop");
}

static void test_rfc_w13_crlf_and_control_octet_injection(void) {
    uint8_t wire[128];
    size_t wire_len = 0u;
    char path[256];
    size_t path_len = 0u;

    /* Valid baseline wire query for endpoint injection checks */
    CHECK(kira_doh_build_query("example.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_OK,
          "baseline query for RFC-W13 injection tests");

    /* QNAME CRLF injection rejected by kira_doh_encode_name() */
    CHECK(kira_doh_build_query("example.com\r\nX-Injected: 1", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject CRLF injection in qname");
    CHECK(kira_doh_build_query_get_path("/dns-query", "example.com\r\nX-Injected: 1",
                                        KIRA_DOH_TYPE_A, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject CRLF injection in build_query_get_path qname");

    /* QNAME space, tab, and 0x7F/control octets rejected */
    CHECK(kira_doh_build_query("exam ple.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject space in qname");
    CHECK(kira_doh_build_query("exam\tple.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject tab in qname");
    CHECK(kira_doh_build_query("example\x7f.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject 0x7F DEL octet in qname");
    CHECK(kira_doh_build_query("example\x01.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_ERR_INVALID_NAME,
          "reject 0x01 control octet in qname");

    /* Rebuild valid wire query for GET path endpoint tests */
    CHECK(kira_doh_build_query("example.com", KIRA_DOH_TYPE_A,
                               wire, sizeof(wire), &wire_len) == KIRA_DOH_OK,
          "rebuild valid wire query");

    /* Endpoint CRLF, space, tab, and 0x7F control octets rejected */
    CHECK(kira_doh_build_get_path("/dns-query\r\nX-Injected: 1",
                                  wire, wire_len, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_ARG,
          "reject CRLF injection in GET endpoint");
    CHECK(kira_doh_build_get_path("/dns query",
                                  wire, wire_len, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_ARG,
          "reject space in GET endpoint");
    CHECK(kira_doh_build_get_path("/dns\tquery",
                                  wire, wire_len, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_ARG,
          "reject tab in GET endpoint");
    CHECK(kira_doh_build_get_path("/dns-query\x7f",
                                  wire, wire_len, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_ARG,
          "reject 0x7F DEL octet in GET endpoint");
    CHECK(kira_doh_build_get_path("/dns-query\x1f",
                                  wire, wire_len, path, sizeof(path), &path_len) == KIRA_DOH_ERR_INVALID_ARG,
          "reject 0x1F control octet in GET endpoint");
}

int main(void) {
    test_query_builder_and_get_path();
    test_parse_compressed_a_aaaa_cname_txt();
    test_compression_loop_and_malformed_defenses();
    test_ttl_cache_expiry_and_lru();
    test_rfc_w13_crlf_and_control_octet_injection();

    printf("PASS: test_dns_doh (%d checks: RFC 8484 ID=0 query & GET ?dns= path, RFC 1035 compressed A/AAAA/CNAME/TXT parser & loop defense, monotonic TTL LRU cache)\n",
           checks_passed);
    return 0;
}
