#include "kira_dns.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_encode_name(void) {
    uint8_t buf[300];
    size_t len = 0U;

    /* Standard hostname */
    assert(kira_dns_encode_name("www.example.com", buf, sizeof(buf), &len) == KIRA_DNS_OK);
    const uint8_t expected_www[] = {
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0
    };
    assert(len == sizeof(expected_www));
    assert(memcmp(buf, expected_www, len) == 0);

    /* Trailing dot produces identical wire encoding */
    size_t len_dot = 0U;
    uint8_t buf_dot[300];
    assert(kira_dns_encode_name("www.example.com.", buf_dot, sizeof(buf_dot), &len_dot) == KIRA_DNS_OK);
    assert(len_dot == len);
    assert(memcmp(buf_dot, buf, len) == 0);

    /* Root domain "." */
    assert(kira_dns_encode_name(".", buf, sizeof(buf), &len) == KIRA_DNS_OK);
    assert(len == 1U && buf[0] == 0x00U);

    /* Max valid label length (63 chars) */
    char max_label[70];
    memset(max_label, 'a', 63U);
    max_label[63] = '\0';
    assert(kira_dns_encode_name(max_label, buf, sizeof(buf), &len) == KIRA_DNS_OK);
    assert(len == 65U && buf[0] == 63U && buf[64] == 0x00U);

    /* Reject 64-char label */
    max_label[63] = 'b';
    max_label[64] = '\0';
    assert(kira_dns_encode_name(max_label, buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);

    /* Reject invalid names and arguments */
    assert(kira_dns_encode_name(NULL, buf, sizeof(buf), &len) == KIRA_DNS_ERR_INVAL);
    assert(kira_dns_encode_name("a.b", NULL, sizeof(buf), &len) == KIRA_DNS_ERR_INVAL);
    assert(kira_dns_encode_name("a.b", buf, sizeof(buf), NULL) == KIRA_DNS_ERR_INVAL);
    assert(kira_dns_encode_name("", buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);
    assert(kira_dns_encode_name(".example.com", buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);
    assert(kira_dns_encode_name("a..b.com", buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);
    assert(kira_dns_encode_name("bad host.com", buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);
    assert(kira_dns_encode_name("example.com", buf, 5U, &len) == KIRA_DNS_ERR_BUFFER);

    /* Reject name exceeding 255 wire octets */
    char long_name[300];
    size_t pos = 0U;
    for (int i = 0; i < 5; ++i) {
        if (i > 0) {
            long_name[pos++] = '.';
        }
        memset(long_name + pos, 'x', 55U);
        pos += 55U;
    }
    long_name[pos] = '\0';
    assert(kira_dns_encode_name(long_name, buf, sizeof(buf), &len) == KIRA_DNS_ERR_NAME);

    printf("[PASS] RFC 1035 domain name wire encoding & validation\n");
}

static void test_encode_queries_a_aaaa_cname(void) {
    uint8_t pkt[KIRA_DNS_MAX_UDP_PACKET];
    size_t pkt_len = 0U;
    kira_dns_message_t msg;

    /* 1. A query with RD=true */
    assert(kira_dns_encode_query(0x1234U, "kiraos.dev", KIRA_DNS_TYPE_A,
                                 KIRA_DNS_CLASS_IN, true, pkt, sizeof(pkt), &pkt_len) == KIRA_DNS_OK);
    const uint8_t expected_a[] = {
        0x12, 0x34,             /* ID */
        0x01, 0x00,             /* Flags: RD=1 */
        0x00, 0x01,             /* QDCOUNT=1 */
        0x00, 0x00,             /* ANCOUNT=0 */
        0x00, 0x00,             /* NSCOUNT=0 */
        0x00, 0x00,             /* ARCOUNT=0 */
        6, 'k', 'i', 'r', 'a', 'o', 's',
        3, 'd', 'e', 'v',
        0,
        0x00, 0x01,             /* QTYPE=A */
        0x00, 0x01              /* QCLASS=IN */
    };
    assert(pkt_len == sizeof(expected_a));
    assert(memcmp(pkt, expected_a, pkt_len) == 0);

    /* Round-trip decode */
    assert(kira_dns_decode_message(pkt, pkt_len, &msg) == KIRA_DNS_OK);
    assert(msg.header.id == 0x1234U);
    assert(!msg.header.qr && msg.header.rd && !msg.header.aa);
    assert(msg.question_count == 1U);
    assert(strcmp(msg.questions[0].qname, "kiraos.dev") == 0);
    assert(msg.questions[0].qtype == KIRA_DNS_TYPE_A);
    assert(msg.questions[0].qclass == KIRA_DNS_CLASS_IN);

    /* 2. AAAA query with RD=false */
    assert(kira_dns_encode_query(0xABCDU, "ipv6.google.com.", KIRA_DNS_TYPE_AAAA,
                                 KIRA_DNS_CLASS_IN, false, pkt, sizeof(pkt), &pkt_len) == KIRA_DNS_OK);
    assert(kira_dns_decode_message(pkt, pkt_len, &msg) == KIRA_DNS_OK);
    assert(msg.header.id == 0xABCDU);
    assert(!msg.header.rd);
    assert(strcmp(msg.questions[0].qname, "ipv6.google.com") == 0);
    assert(msg.questions[0].qtype == KIRA_DNS_TYPE_AAAA);

    /* 3. CNAME query */
    assert(kira_dns_encode_query(0x0042U, "www.github.com", KIRA_DNS_TYPE_CNAME,
                                 KIRA_DNS_CLASS_IN, true, pkt, sizeof(pkt), &pkt_len) == KIRA_DNS_OK);
    assert(kira_dns_decode_message(pkt, pkt_len, &msg) == KIRA_DNS_OK);
    assert(msg.header.id == 0x0042U);
    assert(strcmp(msg.questions[0].qname, "www.github.com") == 0);
    assert(msg.questions[0].qtype == KIRA_DNS_TYPE_CNAME);

    /* Buffer too small */
    assert(kira_dns_encode_query(1U, "example.com", KIRA_DNS_TYPE_A,
                                 KIRA_DNS_CLASS_IN, true, pkt, 10U, &pkt_len) == KIRA_DNS_ERR_BUFFER);

    printf("[PASS] RFC 1035 query encoding (A, AAAA, CNAME) & round-trip decode\n");
}

static void test_decode_response_with_compression(void) {
    /*
     * Hand-crafted RFC 1035 DNS response packet testing:
     * - Question: www.example.com (offset 12)
     * - Answer 1 (CNAME): owner = ptr(12) -> "www.example.com"
     *                     rdata = "cdn" + ptr(16) -> "cdn.example.com" (offset 45)
     * - Answer 2 (A):     owner = ptr(45) -> "cdn.example.com" (chained compression!)
     *                     rdata = 93.184.216.34, TTL=300
     * - Answer 3 (AAAA):  owner = ptr(45) -> "cdn.example.com"
     *                     rdata = 2606:2800:220:1:248:1893:25c8:1946, TTL=600
     * - Authority 1 (NS): owner = ptr(16) -> "example.com"
     *                     rdata = "ns1" + ptr(16) -> "ns1.example.com"
     * - Additional 1 (A): owner = ptr(97) -> "ns1.example.com" (computed dynamically below)
     */
    uint8_t pkt[256];
    size_t p = 0U;

    /* Header (12 bytes): ID=0xBEEF, QR=1 AA=1 RD=1 RA=1 NOERROR (0x8580), QD=1 AN=3 NS=1 AR=1 */
    const uint8_t hdr[12] = {
        0xBE, 0xEF, 0x85, 0x80,
        0x00, 0x01, 0x00, 0x03,
        0x00, 0x01, 0x00, 0x01
    };
    memcpy(pkt + p, hdr, 12U);
    p += 12U;

    /* Offset 12: QNAME = www.example.com */
    size_t off_www = p; /* 12 */
    pkt[p++] = 3; memcpy(pkt + p, "www", 3); p += 3;
    size_t off_example = p; /* 16 */
    pkt[p++] = 7; memcpy(pkt + p, "example", 7); p += 7;
    pkt[p++] = 3; memcpy(pkt + p, "com", 3); p += 3;
    pkt[p++] = 0;
    /* QTYPE=A, QCLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x01;
    pkt[p++] = 0x00; pkt[p++] = 0x01;

    /* Answer 1: CNAME www.example.com -> cdn.example.com */
    pkt[p++] = (uint8_t)(0xC0U | (off_www >> 8U));
    pkt[p++] = (uint8_t)(off_www & 0xFFU);
    pkt[p++] = 0x00; pkt[p++] = 0x05; /* TYPE=CNAME */
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* CLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x0E; pkt[p++] = 0x10; /* TTL=3600 */
    pkt[p++] = 0x00; pkt[p++] = 0x06; /* RDLENGTH=6 ("cdn" = 4 bytes + 2-byte ptr) */
    size_t off_cdn = p;
    pkt[p++] = 3; memcpy(pkt + p, "cdn", 3); p += 3;
    pkt[p++] = (uint8_t)(0xC0U | (off_example >> 8U));
    pkt[p++] = (uint8_t)(off_example & 0xFFU);

    /* Answer 2: A cdn.example.com -> 93.184.216.34 */
    pkt[p++] = (uint8_t)(0xC0U | (off_cdn >> 8U));
    pkt[p++] = (uint8_t)(off_cdn & 0xFFU);
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* TYPE=A */
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* CLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x01; pkt[p++] = 0x2C; /* TTL=300 */
    pkt[p++] = 0x00; pkt[p++] = 0x04; /* RDLENGTH=4 */
    pkt[p++] = 93; pkt[p++] = 184; pkt[p++] = 216; pkt[p++] = 34;

    /* Answer 3: AAAA cdn.example.com -> 2001:db8::42 */
    pkt[p++] = (uint8_t)(0xC0U | (off_cdn >> 8U));
    pkt[p++] = (uint8_t)(off_cdn & 0xFFU);
    pkt[p++] = 0x00; pkt[p++] = 0x1C; /* TYPE=AAAA (28) */
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* CLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x02; pkt[p++] = 0x58; /* TTL=600 */
    pkt[p++] = 0x00; pkt[p++] = 0x10; /* RDLENGTH=16 */
    const uint8_t v6_addr[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42
    };
    memcpy(pkt + p, v6_addr, 16U);
    p += 16U;

    /* Authority 1: NS example.com -> ns1.example.com */
    pkt[p++] = (uint8_t)(0xC0U | (off_example >> 8U));
    pkt[p++] = (uint8_t)(off_example & 0xFFU);
    pkt[p++] = 0x00; pkt[p++] = 0x02; /* TYPE=NS */
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* CLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x01; pkt[p++] = 0x51; pkt[p++] = 0x80; /* TTL=86400 */
    pkt[p++] = 0x00; pkt[p++] = 0x06; /* RDLENGTH=6 */
    size_t off_ns1 = p;
    pkt[p++] = 3; memcpy(pkt + p, "ns1", 3); p += 3;
    pkt[p++] = (uint8_t)(0xC0U | (off_example >> 8U));
    pkt[p++] = (uint8_t)(off_example & 0xFFU);

    /* Additional 1: A ns1.example.com -> 198.51.100.10 */
    pkt[p++] = (uint8_t)(0xC0U | (off_ns1 >> 8U));
    pkt[p++] = (uint8_t)(off_ns1 & 0xFFU);
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* TYPE=A */
    pkt[p++] = 0x00; pkt[p++] = 0x01; /* CLASS=IN */
    pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x0E; pkt[p++] = 0x10; /* TTL=3600 */
    pkt[p++] = 0x00; pkt[p++] = 0x04; /* RDLENGTH=4 */
    pkt[p++] = 198; pkt[p++] = 51; pkt[p++] = 100; pkt[p++] = 10;

    kira_dns_message_t msg;
    assert(kira_dns_decode_message(pkt, p, &msg) == KIRA_DNS_OK);

    assert(msg.header.id == 0xBEEFU);
    assert(msg.header.qr && msg.header.aa && msg.header.rd && msg.header.ra && !msg.header.tc);
    assert(msg.header.rcode == KIRA_DNS_RCODE_NOERROR);
    assert(msg.question_count == 1U);
    assert(msg.answer_count == 3U);
    assert(msg.authority_count == 1U);
    assert(msg.additional_count == 1U);

    assert(strcmp(msg.answers[0].name, "www.example.com") == 0);
    assert(msg.answers[0].type == KIRA_DNS_TYPE_CNAME);
    assert(msg.answers[0].ttl == 3600U);
    assert(strcmp(msg.answers[0].cname, "cdn.example.com") == 0);

    assert(strcmp(msg.answers[1].name, "cdn.example.com") == 0);
    assert(msg.answers[1].type == KIRA_DNS_TYPE_A);
    assert(msg.answers[1].ttl == 300U);
    assert(strcmp(msg.answers[1].addr_str, "93.184.216.34") == 0);
    assert(msg.answers[1].ipv4[0] == 93U && msg.answers[1].ipv4[3] == 34U);

    assert(strcmp(msg.answers[2].name, "cdn.example.com") == 0);
    assert(msg.answers[2].type == KIRA_DNS_TYPE_AAAA);
    assert(msg.answers[2].ttl == 600U);
    assert(strcmp(msg.answers[2].addr_str, "2001:db8::42") == 0);
    assert(memcmp(msg.answers[2].ipv6, v6_addr, 16U) == 0);

    assert(strcmp(msg.authorities[0].name, "example.com") == 0);
    assert(msg.authorities[0].type == KIRA_DNS_TYPE_NS);
    assert(strcmp(msg.authorities[0].cname, "ns1.example.com") == 0);

    assert(strcmp(msg.additionals[0].name, "ns1.example.com") == 0);
    assert(msg.additionals[0].type == KIRA_DNS_TYPE_A);
    assert(strcmp(msg.additionals[0].addr_str, "198.51.100.10") == 0);

    printf("[PASS] DNS response decoding (CNAME/A/AAAA/NS/Additional + chained compression)\n");
}

static void test_compression_loop_and_bounds_protection(void) {
    char name[KIRA_DNS_NAME_BUF_SIZE];
    size_t next_off = 0U;
    kira_dns_message_t msg;

    /* 1. Direct self-pointer at offset 12 -> 0xC0 0x0C */
    uint8_t self_loop[18] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(self_loop, sizeof(self_loop), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);
    assert(kira_dns_decode_message(self_loop, sizeof(self_loop), &msg) == KIRA_DNS_ERR_LOOP);

    /* 2. Mutual 2-node cycle: offset 12 -> offset 14 -> offset 12 */
    uint8_t mutual_loop[20] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(mutual_loop, sizeof(mutual_loop), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* 3. Label followed by back-pointer to itself: [3]abc[0xC0, 12] */
    uint8_t label_loop[22] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'a', 'b', 'c', 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(label_loop, sizeof(label_loop), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* 4. Pointer chain exceeding KIRA_DNS_MAX_PTR_HOPS */
    uint8_t deep_chain[12 + (KIRA_DNS_MAX_PTR_HOPS + 4U) * 2U];
    memset(deep_chain, 0, sizeof(deep_chain));
    for (size_t i = 0U; i <= KIRA_DNS_MAX_PTR_HOPS; ++i) {
        size_t pos = 12U + i * 2U;
        size_t target = pos + 2U;
        deep_chain[pos] = (uint8_t)(0xC0U | (target >> 8U));
        deep_chain[pos + 1U] = (uint8_t)(target & 0xFFU);
    }
    assert(kira_dns_decode_name(deep_chain, sizeof(deep_chain), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* 5. Out-of-bounds compression pointer */
    uint8_t oob_ptr[18] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x99, 0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(oob_ptr, sizeof(oob_ptr), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_TRUNCATED);

    /* 6. Pointer targeting the 12-byte header */
    uint8_t hdr_ptr[18] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x04, 0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(hdr_ptr, sizeof(hdr_ptr), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_FORMAT);

    /* 7. Truncated 1-byte pointer & truncated label */
    uint8_t trunc_ptr[13] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0};
    assert(kira_dns_decode_name(trunc_ptr, sizeof(trunc_ptr), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_TRUNCATED);

    uint8_t trunc_lbl[16] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 'a', 'b', 'c'};
    assert(kira_dns_decode_name(trunc_lbl, sizeof(trunc_lbl), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_TRUNCATED);

    /* 8. Reserved label type bits 01xxxxxx / 10xxxxxx */
    uint8_t bad_tag[16] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x41, 'a', 0, 0};
    assert(kira_dns_decode_name(bad_tag, sizeof(bad_tag), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_FORMAT);
    bad_tag[12] = 0x81;
    assert(kira_dns_decode_name(bad_tag, sizeof(bad_tag), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_FORMAT);

    /* 9. Truncated header (< 12 bytes) */
    uint8_t tiny[8] = {0};
    assert(kira_dns_decode_message(tiny, sizeof(tiny), &msg) == KIRA_DNS_ERR_TRUNCATED);

    /* 10. Malformed A record with RDLENGTH != 4 */
    uint8_t bad_a[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        1, 'a', 0,
        0x00, 0x01, /* A */
        0x00, 0x01, /* IN */
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x03, /* bad rdlength=3 */
        1, 2, 3
    };
    assert(kira_dns_decode_message(bad_a, sizeof(bad_a), &msg) == KIRA_DNS_ERR_FORMAT);

    /* 11. Malformed CNAME with extra trailing garbage inside RDLENGTH */
    uint8_t bad_cname[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        1, 'a', 0,
        0x00, 0x05, /* CNAME */
        0x00, 0x01, /* IN */
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04, /* rdlength=4, but name "b" is only 3 bytes */
        1, 'b', 0, 0xFF
    };
    assert(kira_dns_decode_message(bad_cname, sizeof(bad_cname), &msg) == KIRA_DNS_ERR_FORMAT);

    printf("[PASS] Compression pointer loop, bounds, & malformed packet protection\n");
}

static void test_w18_wire_hardening_and_response_validation(void) {
    char name[KIRA_DNS_NAME_BUF_SIZE];
    size_t next_off = 0U;
    kira_dns_message_t msg;

    /* 1. Forward compression pointer (pointing to valid label later in packet) must be rejected */
    uint8_t fwd_ptr_pkt[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* Offset 12: forward pointer to offset 18 */
        0xC0, 0x12,
        0x00, 0x01, 0x00, 0x01,
        /* Offset 18: valid label "com" */
        3, 'c', 'o', 'm', 0
    };
    assert(kira_dns_decode_name(fwd_ptr_pkt, sizeof(fwd_ptr_pkt), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);
    assert(kira_dns_decode_message(fwd_ptr_pkt, sizeof(fwd_ptr_pkt), &msg) == KIRA_DNS_ERR_LOOP);

    /* Label followed by forward compression pointer (offset 16 -> offset 22) */
    uint8_t label_fwd_ptr[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* Offset 12: "www" + ptr(22) */
        3, 'w', 'w', 'w', 0xC0, 0x16,
        0x00, 0x01, 0x00, 0x01,
        /* Offset 22: "com" */
        3, 'c', 'o', 'm', 0
    };
    assert(kira_dns_decode_name(label_fwd_ptr, sizeof(label_fwd_ptr), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* 2. Cyclic back-pointer into the middle of the current name ([3]abc[3]def[ptr(16)]) */
    uint8_t mid_cycle[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, 'a', 'b', 'c', /* offset 12 */
        3, 'd', 'e', 'f', /* offset 16 */
        0xC0, 0x10,       /* offset 20 -> ptr 16 (< cur 20, but >= min_offset 12) */
        0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(mid_cycle, sizeof(mid_cycle), 12U, name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* Deep strictly-backward pointer chain exceeding KIRA_DNS_MAX_PTR_HOPS */
    uint8_t deep_back_chain[12 + 2 + (KIRA_DNS_MAX_PTR_HOPS + 2U) * 2U];
    memset(deep_back_chain, 0, sizeof(deep_back_chain));
    /* Offset 12: root label 0x00; each subsequent 2-byte slot points 2 bytes backward */
    deep_back_chain[12] = 0x00U;
    deep_back_chain[13] = 0x00U;
    size_t last_slot = 12U;
    for (size_t i = 0U; i <= KIRA_DNS_MAX_PTR_HOPS; ++i) {
        size_t pos = 14U + i * 2U;
        size_t target = (i == 0U) ? 12U : (pos - 2U);
        deep_back_chain[pos] = (uint8_t)(0xC0U | (target >> 8U));
        deep_back_chain[pos + 1U] = (uint8_t)(target & 0xFFU);
        last_slot = pos;
    }
    assert(kira_dns_decode_name(deep_back_chain, sizeof(deep_back_chain), last_slot,
                                name, sizeof(name), &next_off) == KIRA_DNS_ERR_LOOP);

    /* 3. Embedded '.' in raw wire label must be rejected */
    uint8_t embedded_dot_pkt[] = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, 'a', '.', 'b', '.', 'c', 'o', 'm', 0,
        0x00, 0x01, 0x00, 0x01
    };
    assert(kira_dns_decode_name(embedded_dot_pkt, sizeof(embedded_dot_pkt), 12U,
                                name, sizeof(name), &next_off) == KIRA_DNS_ERR_FORMAT);
    assert(kira_dns_decode_message(embedded_dot_pkt, sizeof(embedded_dot_pkt), &msg) == KIRA_DNS_ERR_FORMAT);

    /* ASCII control characters (< 0x20 and 0x7F) in raw wire labels must be rejected */
    const uint8_t bad_ctrl_bytes[] = { 0x00U, 0x01U, 0x09U, 0x0AU, 0x0DU, 0x1FU, 0x7FU };
    for (size_t i = 0U; i < sizeof(bad_ctrl_bytes); ++i) {
        uint8_t ctrl_pkt[] = {
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, 'a', 0x00, 'b', 0,
            0x00, 0x01, 0x00, 0x01
        };
        ctrl_pkt[14] = bad_ctrl_bytes[i];
        assert(kira_dns_decode_name(ctrl_pkt, sizeof(ctrl_pkt), 12U,
                                    name, sizeof(name), &next_off) == KIRA_DNS_ERR_FORMAT);
        assert(kira_dns_decode_message(ctrl_pkt, sizeof(ctrl_pkt), &msg) == KIRA_DNS_ERR_FORMAT);
    }

    /* 4. Trailing garbage bytes after the last RR must be rejected */
    uint8_t valid_resp_with_garbage[] = {
        0x42, 0x42, 0x81, 0x80,
        0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        /* Question: kiraos.dev IN A */
        6, 'k', 'i', 'r', 'a', 'o', 's',
        3, 'd', 'e', 'v', 0,
        0x00, 0x01, 0x00, 0x01,
        /* Answer: ptr(12) IN A 192.0.2.1 */
        0xC0, 0x0C,
        0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04,
        192, 0, 2, 1,
        /* 2 trailing garbage bytes */
        0xDE, 0xAD
    };
    /* Exact length (without the 2 trailing bytes) succeeds */
    assert(kira_dns_decode_message(valid_resp_with_garbage, sizeof(valid_resp_with_garbage) - 2U, &msg) == KIRA_DNS_OK);
    /* With 1 or 2 trailing garbage bytes, must fail with KIRA_DNS_ERR_FORMAT */
    assert(kira_dns_decode_message(valid_resp_with_garbage, sizeof(valid_resp_with_garbage) - 1U, &msg) == KIRA_DNS_ERR_FORMAT);
    assert(kira_dns_decode_message(valid_resp_with_garbage, sizeof(valid_resp_with_garbage), &msg) == KIRA_DNS_ERR_FORMAT);

    /* Header-only packet: 12 bytes valid, 13 bytes (1 trailing byte) rejected */
    uint8_t hdr_only[13] = {
        0x11, 0x22, 0x81, 0x80,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00
    };
    assert(kira_dns_decode_message(hdr_only, 12U, &msg) == KIRA_DNS_OK);
    assert(kira_dns_decode_message(hdr_only, 13U, &msg) == KIRA_DNS_ERR_FORMAT);

    /* 5. kira_dns_validate_response() TXID, QR bit, and question echo verification */
    uint8_t q_pkt[KIRA_DNS_MAX_UDP_PACKET];
    size_t q_len = 0U;
    assert(kira_dns_encode_query(0x4242U, "kiraos.dev", KIRA_DNS_TYPE_A,
                                 KIRA_DNS_CLASS_IN, true, q_pkt, sizeof(q_pkt), &q_len) == KIRA_DNS_OK);

    kira_dns_message_t query_msg;
    kira_dns_message_t resp_msg;
    assert(kira_dns_decode_message(q_pkt, q_len, &query_msg) == KIRA_DNS_OK);
    assert(kira_dns_decode_message(valid_resp_with_garbage,
                                   sizeof(valid_resp_with_garbage) - 2U, &resp_msg) == KIRA_DNS_OK);

    /* Valid matching response */
    assert(kira_dns_validate_response(&query_msg, &resp_msg) == KIRA_DNS_OK);

    /* Case-insensitive QNAME match (RFC 1035) */
    kira_dns_message_t mixed_case = resp_msg;
    snprintf(mixed_case.questions[0].qname, sizeof(mixed_case.questions[0].qname), "%s", "KiraOS.DEV");
    assert(kira_dns_validate_response(&query_msg, &mixed_case) == KIRA_DNS_OK);

    /* TXID mismatch rejected */
    kira_dns_message_t bad_txid = resp_msg;
    bad_txid.header.id = 0x9999U;
    assert(kira_dns_validate_response(&query_msg, &bad_txid) == KIRA_DNS_ERR_MISMATCH);

    /* QR bit == 0 (query packet masquerading as response) rejected */
    kira_dns_message_t bad_qr = resp_msg;
    bad_qr.header.qr = false;
    assert(kira_dns_validate_response(&query_msg, &bad_qr) == KIRA_DNS_ERR_MISMATCH);

    /* Opcode mismatch rejected */
    kira_dns_message_t bad_opcode = resp_msg;
    bad_opcode.header.opcode = 1U;
    assert(kira_dns_validate_response(&query_msg, &bad_opcode) == KIRA_DNS_ERR_MISMATCH);

    /* Missing question echo (question_count == 0) rejected */
    kira_dns_message_t no_q = resp_msg;
    no_q.question_count = 0U;
    assert(kira_dns_validate_response(&query_msg, &no_q) == KIRA_DNS_ERR_MISMATCH);

    /* QNAME mismatch rejected */
    kira_dns_message_t bad_qname = resp_msg;
    snprintf(bad_qname.questions[0].qname, sizeof(bad_qname.questions[0].qname), "%s", "evil.dev");
    assert(kira_dns_validate_response(&query_msg, &bad_qname) == KIRA_DNS_ERR_MISMATCH);

    /* QTYPE mismatch rejected */
    kira_dns_message_t bad_qtype = resp_msg;
    bad_qtype.questions[0].qtype = KIRA_DNS_TYPE_AAAA;
    assert(kira_dns_validate_response(&query_msg, &bad_qtype) == KIRA_DNS_ERR_MISMATCH);

    /* QCLASS mismatch rejected */
    kira_dns_message_t bad_qclass = resp_msg;
    bad_qclass.questions[0].qclass = KIRA_DNS_CLASS_CH;
    assert(kira_dns_validate_response(&query_msg, &bad_qclass) == KIRA_DNS_ERR_MISMATCH);

    /* Invalid arguments */
    assert(kira_dns_validate_response(NULL, &resp_msg) == KIRA_DNS_ERR_INVAL);
    assert(kira_dns_validate_response(&query_msg, NULL) == KIRA_DNS_ERR_INVAL);
    assert(kira_dns_validate_response(&resp_msg, &resp_msg) == KIRA_DNS_ERR_INVAL);

    printf("[PASS] W18 wire hardening (backward-only ptrs, label validation, trailing bytes, response validation)\n");
}

static void test_ip_parsing_and_formatting(void) {
    uint8_t v4[4];
    uint8_t v6[16];
    char out[KIRA_DNS_MAX_ADDR_STR];

    assert(kira_dns_parse_ipv4("1.1.1.1", v4));
    assert(kira_dns_format_ipv4(v4, out, sizeof(out)) == KIRA_DNS_OK);
    assert(strcmp(out, "1.1.1.1") == 0);

    assert(kira_dns_parse_ipv4("0.0.0.0", v4));
    assert(kira_dns_parse_ipv4("255.255.255.255", v4));
    assert(!kira_dns_parse_ipv4("256.0.0.1", v4));
    assert(!kira_dns_parse_ipv4("01.2.3.4", v4));
    assert(!kira_dns_parse_ipv4("1.2.3", v4));
    assert(!kira_dns_parse_ipv4("1.2.3.4.5", v4));
    assert(!kira_dns_parse_ipv4("1.2.3.a", v4));

    /* IPv6 canonical RFC 5952 formatting */
    assert(kira_dns_parse_ipv6("::", v6));
    assert(kira_dns_format_ipv6(v6, out, sizeof(out)) == KIRA_DNS_OK);
    assert(strcmp(out, "::") == 0);

    assert(kira_dns_parse_ipv6("::1", v6));
    assert(kira_dns_format_ipv6(v6, out, sizeof(out)) == KIRA_DNS_OK);
    assert(strcmp(out, "::1") == 0);

    assert(kira_dns_parse_ipv6("2001:0db8:0000:0000:0000:0000:0000:0001", v6));
    assert(kira_dns_format_ipv6(v6, out, sizeof(out)) == KIRA_DNS_OK);
    assert(strcmp(out, "2001:db8::1") == 0);

    /* Single zero group must NOT be compressed per RFC 5952 */
    assert(kira_dns_parse_ipv6("2001:db8:0:1:1:1:1:1", v6));
    assert(kira_dns_format_ipv6(v6, out, sizeof(out)) == KIRA_DNS_OK);
    assert(strcmp(out, "2001:db8:0:1:1:1:1:1") == 0);

    /* Zone ID stripping and IPv4-mapped IPv6 */
    assert(kira_dns_parse_ipv6("fe80::1%eth0", v6));
    assert(v6[0] == 0xFEU && v6[1] == 0x80U && v6[15] == 0x01U);
    assert(kira_dns_parse_ipv6("::ffff:192.0.2.1", v6));
    assert(v6[10] == 0xFFU && v6[11] == 0xFFU && v6[12] == 192U && v6[15] == 1U);

    assert(!kira_dns_parse_ipv6("2001::db8::1", v6));
    assert(!kira_dns_parse_ipv6("2001:db8:1", v6));
    assert(!kira_dns_parse_ipv6("gggg::1", v6));

    printf("[PASS] Pure C11 IPv4/IPv6 parsing & RFC 5952 formatting\n");
}

static void test_resolv_conf_parser(void) {
    const char *sample =
        "# Generated by KiraOS NetworkManager\n"
        "; Secondary semicolon comment\n"
        "\n"
        "domain kira.local\n"
        "search old.internal\n"
        "search corp.kira.dev svc.cluster.local # inline comment\n"
        "nameserver 1.1.1.1\n"
        "nameserver   8.8.8.8   ; Google DNS\n"
        "nameserver not-an-ip-address\n"
        "nameserver 2606:4700:4700::1111\n"
        "nameserver fe80::1%eth0\n"
        "options ndots:3 timeout:2 attempts:4 rotate\n";

    kira_dns_resolv_conf_t conf;
    assert(kira_dns_parse_resolv_conf_str(sample, &conf) == KIRA_DNS_OK);

    assert(conf.nameserver_count == 4U);
    assert(!conf.nameservers[0].is_ipv6 && strcmp(conf.nameservers[0].address, "1.1.1.1") == 0);
    assert(!conf.nameservers[1].is_ipv6 && strcmp(conf.nameservers[1].address, "8.8.8.8") == 0);
    assert(conf.nameservers[2].is_ipv6 && strcmp(conf.nameservers[2].address, "2606:4700:4700::1111") == 0);
    assert(conf.nameservers[3].is_ipv6 && strcmp(conf.nameservers[3].address, "fe80::1%eth0") == 0);

    assert(strcmp(conf.domain, "kira.local") == 0);
    assert(conf.search_count == 2U);
    assert(strcmp(conf.search_domains[0], "corp.kira.dev") == 0);
    assert(strcmp(conf.search_domains[1], "svc.cluster.local") == 0);

    assert(conf.ndots == 3U);
    assert(conf.timeout_sec == 2U);
    assert(conf.attempts == 4U);
    assert(conf.rotate);

    /* Test file-based parsing with configurable path */
    const char *tmp_path = "/tmp/kira_test_resolv_v090.conf";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    fputs("nameserver 9.9.9.9\nnameserver ::1\n", fp);
    fclose(fp);

    kira_dns_resolv_conf_t fconf;
    assert(kira_dns_parse_resolv_conf(tmp_path, &fconf) == KIRA_DNS_OK);
    assert(fconf.nameserver_count == 2U);
    assert(strcmp(fconf.nameservers[0].address, "9.9.9.9") == 0);
    assert(fconf.nameservers[1].is_ipv6 && strcmp(fconf.nameservers[1].address, "::1") == 0);
    /* Defaults preserved when options omitted */
    assert(fconf.ndots == 1U && fconf.timeout_sec == 5U && fconf.attempts == 2U && !fconf.rotate);

    remove(tmp_path);

    /* Non-existent file returns KIRA_DNS_ERR_IO */
    assert(kira_dns_parse_resolv_conf("/tmp/kira_nonexistent_resolv_999.conf", &fconf) == KIRA_DNS_ERR_IO);
    assert(kira_dns_parse_resolv_conf(NULL, NULL) == KIRA_DNS_ERR_INVAL);

    printf("[PASS] /etc/resolv.conf parser (IPv4/IPv6 nameservers, search, options, file I/O)\n");
}

static void test_helpers(void) {
    assert(strcmp(kira_dns_strerror(KIRA_DNS_OK), "ok") == 0);
    assert(strcmp(kira_dns_strerror(KIRA_DNS_ERR_LOOP), "compression pointer loop detected") == 0);
    assert(strcmp(kira_dns_strerror(KIRA_DNS_ERR_MISMATCH), "DNS response does not match query") == 0);
    assert(strcmp(kira_dns_type_name(KIRA_DNS_TYPE_A), "A") == 0);
    assert(strcmp(kira_dns_type_name(KIRA_DNS_TYPE_AAAA), "AAAA") == 0);
    assert(strcmp(kira_dns_type_name(KIRA_DNS_TYPE_CNAME), "CNAME") == 0);
    assert(strcmp(kira_dns_rcode_name(KIRA_DNS_RCODE_NXDOMAIN), "NXDOMAIN") == 0);
    printf("[PASS] DNS error/type/RCODE helper strings\n");
}

int main(void) {
    printf("=== KiraOS v%s RFC 1035 DNS Subsystem Test Suite ===\n", KIRA_DNS_VERSION);
    test_encode_name();
    test_encode_queries_a_aaaa_cname();
    test_decode_response_with_compression();
    test_compression_loop_and_bounds_protection();
    test_w18_wire_hardening_and_response_validation();
    test_ip_parsing_and_formatting();
    test_resolv_conf_parser();
    test_helpers();
    printf("=== ALL DNS TESTS PASSED (100%%) ===\n");
    return 0;
}
