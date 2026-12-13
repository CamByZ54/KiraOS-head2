#include "kira_mdns.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_name_codec_and_validation(void) {
    uint8_t buf[300];
    size_t len = 0U;

    /* Standard service type */
    assert(kira_mdns_encode_name(KIRA_MDNS_SVC_KIRA, buf, sizeof(buf), &len) == KIRA_MDNS_OK);
    const uint8_t expected_kira[] = {
        5, '_', 'k', 'i', 'r', 'a',
        4, '_', 't', 'c', 'p',
        5, 'l', 'o', 'c', 'a', 'l',
        0
    };
    assert(len == sizeof(expected_kira));
    assert(memcmp(buf, expected_kira, len) == 0);

    /* Trailing dot produces identical wire encoding */
    uint8_t buf_dot[300];
    size_t len_dot = 0U;
    assert(kira_mdns_encode_name("_kira._tcp.local.", buf_dot, sizeof(buf_dot), &len_dot) == KIRA_MDNS_OK);
    assert(len_dot == len && memcmp(buf, buf_dot, len) == 0);

    /* DNS-SD instance name with spaces (RFC 6763 Section 4.1.1) */
    assert(kira_mdns_encode_name("Kira Studio Printer._ipp._tcp.local", buf, sizeof(buf), &len) == KIRA_MDNS_OK);
    char decoded[KIRA_MDNS_NAME_BUF_SIZE];
    size_t next = 0U;
    assert(kira_mdns_decode_name(buf, len, 0U, decoded, sizeof(decoded), &next) == KIRA_MDNS_OK);
    assert(next == len);
    assert(strcmp(decoded, "Kira Studio Printer._ipp._tcp.local") == 0);

    /* Root domain "." */
    assert(kira_mdns_encode_name(".", buf, sizeof(buf), &len) == KIRA_MDNS_OK);
    assert(len == 1U && buf[0] == 0x00U);
    assert(kira_mdns_decode_name(buf, len, 0U, decoded, sizeof(decoded), &next) == KIRA_MDNS_OK);
    assert(strcmp(decoded, ".") == 0 && next == 1U);

    /* Max 63-byte label accepted, 64-byte label rejected */
    char max_lbl[70];
    memset(max_lbl, 'a', 63U);
    max_lbl[63] = '\0';
    assert(kira_mdns_encode_name(max_lbl, buf, sizeof(buf), &len) == KIRA_MDNS_OK);
    assert(len == 65U);
    max_lbl[63] = 'b';
    max_lbl[64] = '\0';
    assert(kira_mdns_encode_name(max_lbl, buf, sizeof(buf), &len) == KIRA_MDNS_ERR_NAME);

    /* Validation edge cases */
    assert(kira_mdns_encode_name(NULL, buf, sizeof(buf), &len) == KIRA_MDNS_ERR_INVAL);
    assert(kira_mdns_encode_name("", buf, sizeof(buf), &len) == KIRA_MDNS_ERR_NAME);
    assert(kira_mdns_encode_name(".local", buf, sizeof(buf), &len) == KIRA_MDNS_ERR_NAME);
    assert(kira_mdns_encode_name("a..local", buf, sizeof(buf), &len) == KIRA_MDNS_ERR_NAME);
    assert(kira_mdns_encode_name("bad\nname.local", buf, sizeof(buf), &len) == KIRA_MDNS_ERR_NAME);
    assert(kira_mdns_encode_name("_kira._tcp.local", buf, 5U, &len) == KIRA_MDNS_ERR_BUFFER);

    /* Case-insensitive name comparison with optional trailing dot */
    assert(kira_mdns_name_equals("_kira._tcp.local", "_KIRA._TCP.LOCAL."));
    assert(!kira_mdns_name_equals("_kira._tcp.local", "_ipp._tcp.local"));

    printf("[PASS] DNS-SD domain name wire codec & validation\n");
}

static void test_txt_kv_codec(void) {
    kira_mdns_txt_t txt;
    kira_mdns_txt_init(&txt);

    /* Empty TXT encodes as single 0x00 byte (RFC 6763 Section 6.1) */
    uint8_t wire[512];
    size_t wire_len = 0U;
    assert(kira_mdns_txt_encode(&txt, wire, sizeof(wire), &wire_len) == KIRA_MDNS_OK);
    assert(wire_len == 1U && wire[0] == 0x00U);

    kira_mdns_txt_t dec;
    assert(kira_mdns_txt_decode(wire, wire_len, &dec) == KIRA_MDNS_OK);
    assert(dec.count == 0U);

    /* Populate mixed key=value, empty value, boolean flag, and value containing '=' */
    assert(kira_mdns_txt_set(&txt, "txtvers", "1") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&txt, "node", "kira-alpha") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&txt, "rp", "ipp/print?mode=duplex") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&txt, "empty", "") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&txt, "secure", NULL) == KIRA_MDNS_OK);

    /* Updating existing key (case-insensitive) overwrites in place */
    assert(kira_mdns_txt_set(&txt, "NODE", "kira-beta") == KIRA_MDNS_OK);
    assert(txt.count == 5U);

    /* Reject key with '=' */
    assert(kira_mdns_txt_set(&txt, "bad=key", "1") == KIRA_MDNS_ERR_FORMAT);

    assert(kira_mdns_txt_encode(&txt, wire, sizeof(wire), &wire_len) == KIRA_MDNS_OK);
    assert(kira_mdns_txt_decode(wire, wire_len, &dec) == KIRA_MDNS_OK);
    assert(dec.count == 5U);

    const kira_mdns_txt_kv_t *kv = kira_mdns_txt_get(&dec, "TXTVERS");
    assert(kv != NULL && kv->has_value && strcmp(kv->value, "1") == 0);

    kv = kira_mdns_txt_get(&dec, "node");
    assert(kv != NULL && kv->has_value && strcmp(kv->value, "kira-beta") == 0);

    kv = kira_mdns_txt_get(&dec, "rp");
    assert(kv != NULL && kv->has_value && strcmp(kv->value, "ipp/print?mode=duplex") == 0);

    kv = kira_mdns_txt_get(&dec, "empty");
    assert(kv != NULL && kv->has_value && strcmp(kv->value, "") == 0);

    kv = kira_mdns_txt_get(&dec, "SECURE");
    assert(kv != NULL && !kv->has_value);

    /* Duplicate key on wire: first occurrence wins (RFC 6763 Section 6.4) */
    const uint8_t dup_wire[] = {
        5, 'v', 'e', 'r', '=', '1',
        5, 'V', 'E', 'R', '=', '2',
        3, '=', 'x', 'y' /* leading '=' ignored */
    };
    assert(kira_mdns_txt_decode(dup_wire, sizeof(dup_wire), &dec) == KIRA_MDNS_OK);
    assert(dec.count == 1U);
    kv = kira_mdns_txt_get(&dec, "ver");
    assert(kv != NULL && strcmp(kv->value, "1") == 0);

    /* Truncated TXT RDATA rejected */
    const uint8_t trunc_wire[] = { 10, 'a', '=', '1' };
    assert(kira_mdns_txt_decode(trunc_wire, sizeof(trunc_wire), &dec) == KIRA_MDNS_ERR_TRUNCATED);

    printf("[PASS] RFC 6763 TXT key=value attribute codec\n");
}

static void test_mdns_queries(void) {
    uint8_t pkt[KIRA_MDNS_MAX_PACKET];
    size_t pkt_len = 0U;
    kira_mdns_message_t msg;

    /* 1. Single PTR query for _kira._tcp.local (multicast response, QU=0) */
    assert(kira_mdns_encode_query(KIRA_MDNS_SVC_KIRA, KIRA_MDNS_TYPE_PTR,
                                  false, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_decode_message(pkt, pkt_len, &msg) == KIRA_MDNS_OK);
    assert(msg.header.id == 0U && !msg.header.qr && !msg.header.aa);
    assert(msg.question_count == 1U);
    assert(strcmp(msg.questions[0].qname, KIRA_MDNS_SVC_KIRA) == 0);
    assert(msg.questions[0].qtype == KIRA_MDNS_TYPE_PTR);
    assert(msg.questions[0].qclass == KIRA_MDNS_CLASS_IN);
    assert(!msg.questions[0].unicast_response);

    /* 2. Single PTR query for _ipp._tcp.local (unicast response, QU=1 -> 0x8001) */
    assert(kira_mdns_encode_query(KIRA_MDNS_SVC_IPP, KIRA_MDNS_TYPE_PTR,
                                  true, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(pkt[pkt_len - 2U] == 0x80U && pkt[pkt_len - 1U] == 0x01U);
    assert(kira_mdns_decode_message(pkt, pkt_len, &msg) == KIRA_MDNS_OK);
    assert(msg.question_count == 1U);
    assert(strcmp(msg.questions[0].qname, KIRA_MDNS_SVC_IPP) == 0);
    assert(msg.questions[0].unicast_response);
    assert(msg.questions[0].qclass == KIRA_MDNS_CLASS_IN);

    /* 3. Multi-question query combining _kira._tcp.local & _ipp._tcp.local */
    kira_mdns_question_t qs[2];
    memset(qs, 0, sizeof(qs));
    strcpy(qs[0].qname, KIRA_MDNS_SVC_KIRA);
    qs[0].qtype = KIRA_MDNS_TYPE_PTR;
    qs[0].qclass = KIRA_MDNS_CLASS_IN;
    qs[0].unicast_response = false;

    strcpy(qs[1].qname, KIRA_MDNS_SVC_IPP);
    qs[1].qtype = KIRA_MDNS_TYPE_PTR;
    qs[1].qclass = KIRA_MDNS_CLASS_IN;
    qs[1].unicast_response = true;

    assert(kira_mdns_encode_multi_query(qs, 2U, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_decode_message(pkt, pkt_len, &msg) == KIRA_MDNS_OK);
    assert(msg.question_count == 2U);
    assert(strcmp(msg.questions[0].qname, KIRA_MDNS_SVC_KIRA) == 0 && !msg.questions[0].unicast_response);
    assert(strcmp(msg.questions[1].qname, KIRA_MDNS_SVC_IPP) == 0 && msg.questions[1].unicast_response);

    printf("[PASS] RFC 6762 mDNS single & multi-question queries (QU bit)\n");
}

static void test_service_announcements_and_goodbye(void) {
    kira_mdns_service_t svc;
    memset(&svc, 0, sizeof(svc));
    strcpy(svc.instance, "KiraBook-Pro");
    strcpy(svc.service_type, KIRA_MDNS_SVC_KIRA);
    strcpy(svc.hostname, "kirabook.local");
    svc.port = 7474U;
    svc.priority = 0U;
    svc.weight = 10U;
    assert(kira_mdns_parse_ipv4("192.168.1.42", svc.ipv4) == KIRA_MDNS_OK);
    svc.has_ipv4 = true;
    svc.ttl_service = 4500U;
    svc.ttl_host = 120U;
    kira_mdns_txt_init(&svc.txt);
    assert(kira_mdns_txt_set(&svc.txt, "os", "KiraOS-1.3.0") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&svc.txt, "arch", "x86_64") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&svc.txt, "airdrop", NULL) == KIRA_MDNS_OK);

    uint8_t pkt[KIRA_MDNS_MAX_PACKET];
    size_t pkt_len = 0U;
    assert(kira_mdns_encode_announcement(&svc, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);

    kira_mdns_message_t msg;
    assert(kira_mdns_decode_message(pkt, pkt_len, &msg) == KIRA_MDNS_OK);
    assert(msg.header.id == 0U && msg.header.qr && msg.header.aa);
    assert(msg.answer_count == 1U);
    assert(msg.additional_count == 3U);

    /* PTR answer */
    assert(msg.answers[0].type == KIRA_MDNS_TYPE_PTR);
    assert(!msg.answers[0].cache_flush);
    assert(msg.answers[0].ttl == 4500U);
    assert(strcmp(msg.answers[0].name, "_kira._tcp.local") == 0);
    assert(strcmp(msg.answers[0].ptr_name, "KiraBook-Pro._kira._tcp.local") == 0);

    /* SRV additional */
    assert(msg.additionals[0].type == KIRA_MDNS_TYPE_SRV);
    assert(msg.additionals[0].cache_flush);
    assert(msg.additionals[0].ttl == 120U);
    assert(msg.additionals[0].srv_port == 7474U);
    assert(msg.additionals[0].srv_weight == 10U);
    assert(strcmp(msg.additionals[0].srv_target, "kirabook.local") == 0);

    /* TXT additional */
    assert(msg.additionals[1].type == KIRA_MDNS_TYPE_TXT);
    assert(msg.additionals[1].cache_flush);
    assert(msg.additionals[1].txt.count == 3U);
    const kira_mdns_txt_kv_t *os = kira_mdns_txt_get(&msg.additionals[1].txt, "os");
    assert(os != NULL && strcmp(os->value, "KiraOS-1.3.0") == 0);

    /* A additional */
    assert(msg.additionals[2].type == KIRA_MDNS_TYPE_A);
    assert(msg.additionals[2].cache_flush);
    assert(strcmp(msg.additionals[2].name, "kirabook.local") == 0);
    assert(strcmp(msg.additionals[2].ipv4_str, "192.168.1.42") == 0);

    /* Goodbye packet (TTL=0 across all records) */
    assert(kira_mdns_encode_goodbye(&svc, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_decode_message(pkt, pkt_len, &msg) == KIRA_MDNS_OK);
    assert(msg.answers[0].ttl == 0U);
    assert(msg.additionals[0].ttl == 0U);
    assert(msg.additionals[1].ttl == 0U);
    assert(msg.additionals[2].ttl == 0U);

    printf("[PASS] mDNS service announcement & goodbye round-trip (_kira._tcp.local)\n");
}

static void test_compressed_wire_packet_and_security(void) {
    /*
     * Hand-crafted RFC 6762 compressed mDNS response packet simulating an
     * Avahi/Bonjour _ipp._tcp.local printer using 0xC0 name compression pointers:
     *
     * Offset 0x00: 12-byte header (QR=1, AA=1, ANCOUNT=1, ARCOUNT=3)
     * Offset 0x0C: Answer[0] PTR  _ipp._tcp.local -> OfficeJet._ipp._tcp.local (ptr to 0x0C)
     *              Additional[0] SRV (ptr to OfficeJet...) -> printer.local:631
     *              Additional[1] TXT (ptr to OfficeJet...) -> "txtvers=1", "rp=ipp/print"
     *              Additional[2] A   (ptr to printer.local) -> 10.0.0.55
     */
    const uint8_t compressed_pkt[] = {
        /* Header (0x00..0x0B) */
        0x00, 0x00, /* ID=0 */
        0x84, 0x00, /* Flags: QR=1, AA=1 */
        0x00, 0x00, /* QDCOUNT=0 */
        0x00, 0x01, /* ANCOUNT=1 */
        0x00, 0x00, /* NSCOUNT=0 */
        0x00, 0x03, /* ARCOUNT=3 */

        /* Answer[0] PTR at offset 0x0C */
        /* Name: _ipp._tcp.local (17 bytes: 0x0C..0x1C) */
        4, '_', 'i', 'p', 'p',
        4, '_', 't', 'c', 'p',
        5, 'l', 'o', 'c', 'a', 'l',
        0,
        0x00, 0x0C,             /* TYPE=PTR */
        0x00, 0x01,             /* CLASS=IN (shared) */
        0x00, 0x00, 0x11, 0x94, /* TTL=4500 */
        0x00, 0x0C,             /* RDLENGTH=12 */
        /* RDATA at offset 0x27: "OfficeJet" + pointer to 0x0C */
        9, 'O', 'f', 'f', 'i', 'c', 'e', 'J', 'e', 't',
        0xC0, 0x0C,

        /* Additional[0] SRV at offset 0x33 */
        0xC0, 0x27,             /* Name: ptr -> OfficeJet._ipp._tcp.local */
        0x00, 0x21,             /* TYPE=SRV */
        0x80, 0x01,             /* CLASS=IN | CACHE_FLUSH */
        0x00, 0x00, 0x00, 0x78, /* TTL=120 */
        0x00, 0x10,             /* RDLENGTH=16 (6 + 10) */
        0x00, 0x00,             /* Priority=0 */
        0x00, 0x00,             /* Weight=0 */
        0x02, 0x77,             /* Port=631 */
        /* Target at offset 0x45: "printer" + ptr to "local" (0x16) */
        7, 'p', 'r', 'i', 'n', 't', 'e', 'r',
        0xC0, 0x16,

        /* Additional[1] TXT at offset 0x4F */
        0xC0, 0x27,             /* Name: ptr -> OfficeJet._ipp._tcp.local */
        0x00, 0x10,             /* TYPE=TXT */
        0x80, 0x01,             /* CLASS=IN | CACHE_FLUSH */
        0x00, 0x00, 0x11, 0x94, /* TTL=4500 */
        0x00, 0x17,             /* RDLENGTH=23 */
        9, 't', 'x', 't', 'v', 'e', 'r', 's', '=', '1',
        12, 'r', 'p', '=', 'i', 'p', 'p', '/', 'p', 'r', 'i', 'n', 't',

        /* Additional[2] A at offset 0x72 */
        0xC0, 0x45,             /* Name: ptr -> printer.local */
        0x00, 0x01,             /* TYPE=A */
        0x80, 0x01,             /* CLASS=IN | CACHE_FLUSH */
        0x00, 0x00, 0x00, 0x78, /* TTL=120 */
        0x00, 0x04,             /* RDLENGTH=4 */
        10, 0, 0, 55
    };

    kira_mdns_message_t msg;
    assert(kira_mdns_decode_message(compressed_pkt, sizeof(compressed_pkt), &msg) == KIRA_MDNS_OK);
    assert(msg.answer_count == 1U && msg.additional_count == 3U);
    assert(strcmp(msg.answers[0].name, "_ipp._tcp.local") == 0);
    assert(strcmp(msg.answers[0].ptr_name, "OfficeJet._ipp._tcp.local") == 0);
    assert(strcmp(msg.additionals[0].name, "OfficeJet._ipp._tcp.local") == 0);
    assert(msg.additionals[0].srv_port == 631U);
    assert(strcmp(msg.additionals[0].srv_target, "printer.local") == 0);
    assert(strcmp(msg.additionals[1].name, "OfficeJet._ipp._tcp.local") == 0);
    const kira_mdns_txt_kv_t *rp = kira_mdns_txt_get(&msg.additionals[1].txt, "rp");
    assert(rp != NULL && strcmp(rp->value, "ipp/print") == 0);
    assert(strcmp(msg.additionals[2].name, "printer.local") == 0);
    assert(strcmp(msg.additionals[2].ipv4_str, "10.0.0.55") == 0);

    /* Security: compression pointer self-loop must return KIRA_MDNS_ERR_LOOP */
    const uint8_t loop_pkt[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, /* Points directly back to offset 0x0C! */
        0x00, 0x0C, 0x00, 0x01
    };
    assert(kira_mdns_decode_message(loop_pkt, sizeof(loop_pkt), &msg) == KIRA_MDNS_ERR_LOOP);

    /* Security: out-of-bounds compression pointer */
    const uint8_t oob_pkt[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0xFF,
        0x00, 0x0C, 0x00, 0x01
    };
    assert(kira_mdns_decode_message(oob_pkt, sizeof(oob_pkt), &msg) == KIRA_MDNS_ERR_FORMAT);

    /* Security: truncated header */
    assert(kira_mdns_decode_message(compressed_pkt, 6U, &msg) == KIRA_MDNS_ERR_TRUNCATED);

    printf("[PASS] RFC 1035/6762 compressed packet decode & loop/bounds hardening\n");
}

static void test_ttl_expiring_lan_peer_cache(void) {
    kira_mdns_cache_t cache;
    kira_mdns_cache_init(&cache);

    const uint64_t t0 = 100000ULL;

    /* Peer 1: _kira._tcp.local workstation */
    kira_mdns_service_t kira_svc;
    memset(&kira_svc, 0, sizeof(kira_svc));
    strcpy(kira_svc.instance, "KiraWorkstation");
    strcpy(kira_svc.service_type, KIRA_MDNS_SVC_KIRA);
    strcpy(kira_svc.hostname, "workstation.local");
    kira_svc.port = 7474U;
    assert(kira_mdns_parse_ipv4("192.168.10.15", kira_svc.ipv4) == KIRA_MDNS_OK);
    kira_svc.has_ipv4 = true;
    kira_svc.ttl_service = 30U; /* 30s PTR/TXT */
    kira_svc.ttl_host = 10U;    /* 10s SRV/A */
    kira_mdns_txt_init(&kira_svc.txt);
    assert(kira_mdns_txt_set(&kira_svc.txt, "version", "1.3.0") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&kira_svc.txt, "role", "desktop") == KIRA_MDNS_OK);

    uint8_t pkt[KIRA_MDNS_MAX_PACKET];
    size_t pkt_len = 0U;
    assert(kira_mdns_encode_announcement(&kira_svc, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_cache_ingest_packet(&cache, pkt, pkt_len, t0) == KIRA_MDNS_OK);

    /* Peer 2: _ipp._tcp.local network printer */
    kira_mdns_service_t ipp_svc;
    memset(&ipp_svc, 0, sizeof(ipp_svc));
    strcpy(ipp_svc.instance, "Kira LaserJet");
    strcpy(ipp_svc.service_type, KIRA_MDNS_SVC_IPP);
    strcpy(ipp_svc.hostname, "laserjet.local");
    ipp_svc.port = 631U;
    assert(kira_mdns_parse_ipv4("192.168.10.200", ipp_svc.ipv4) == KIRA_MDNS_OK);
    ipp_svc.has_ipv4 = true;
    ipp_svc.ttl_service = 60U;
    ipp_svc.ttl_host = 60U;
    kira_mdns_txt_init(&ipp_svc.txt);
    assert(kira_mdns_txt_set(&ipp_svc.txt, "txtvers", "1") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&ipp_svc.txt, "rp", "ipp/print") == KIRA_MDNS_OK);
    assert(kira_mdns_txt_set(&ipp_svc.txt, "Color", "T") == KIRA_MDNS_OK);

    assert(kira_mdns_encode_announcement(&ipp_svc, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_cache_ingest_packet(&cache, pkt, pkt_len, t0) == KIRA_MDNS_OK);

    /* Verify queries by service type */
    assert(kira_mdns_cache_count(&cache, t0) == 2U);

    const kira_mdns_peer_t *list[8];
    assert(kira_mdns_cache_query_service(&cache, KIRA_MDNS_SVC_KIRA, t0, list, 8U) == 1U);
    assert(strcmp(list[0]->instance, "KiraWorkstation") == 0);
    assert(list[0]->port == 7474U);
    assert(strcmp(list[0]->ipv4_str, "192.168.10.15") == 0);
    const kira_mdns_txt_kv_t *ver = kira_mdns_txt_get(&list[0]->txt, "version");
    assert(ver != NULL && strcmp(ver->value, "1.3.0") == 0);

    assert(kira_mdns_cache_query_service(&cache, KIRA_MDNS_SVC_IPP, t0, list, 8U) == 1U);
    assert(strcmp(list[0]->instance, "Kira LaserJet") == 0);
    assert(list[0]->port == 631U);
    assert(strcmp(list[0]->ipv4_str, "192.168.10.200") == 0);

    /* Partial expiry at t0 + 15s: KiraWorkstation SRV & A (10s) expire, PTR/TXT (30s) remain */
    assert(kira_mdns_cache_expire(&cache, t0 + 15000ULL) == 0U);
    const kira_mdns_peer_t *p = kira_mdns_cache_find(&cache, "kiraworkstation._kira._tcp.local", t0 + 15000ULL);
    assert(p != NULL && p->has_ptr && p->has_txt && !p->has_srv && !p->has_a);

    /* Full expiry at t0 + 35s: KiraWorkstation expires completely, Kira LaserJet (60s) remains */
    assert(kira_mdns_cache_find(&cache, "KiraWorkstation._kira._tcp.local", t0 + 35000ULL) == NULL);
    assert(kira_mdns_cache_count(&cache, t0 + 35000ULL) == 1U);
    assert(kira_mdns_cache_expire(&cache, t0 + 35000ULL) == 1U);

    /* Goodbye packet (TTL=0) immediately evicts Kira LaserJet before its 60s TTL */
    assert(kira_mdns_encode_goodbye(&ipp_svc, pkt, sizeof(pkt), &pkt_len) == KIRA_MDNS_OK);
    assert(kira_mdns_cache_ingest_packet(&cache, pkt, pkt_len, t0 + 40000ULL) == KIRA_MDNS_OK);
    assert(kira_mdns_cache_count(&cache, t0 + 40000ULL) == 0U);

    /* Out-of-order correlation: A record arrives BEFORE SRV record */
    kira_mdns_message_t a_msg;
    memset(&a_msg, 0, sizeof(a_msg));
    a_msg.header.qr = true;
    a_msg.header.aa = true;
    a_msg.answer_count = 1U;
    strcpy(a_msg.answers[0].name, "earlyhost.local");
    a_msg.answers[0].type = KIRA_MDNS_TYPE_A;
    a_msg.answers[0].rclass = KIRA_MDNS_CLASS_IN;
    a_msg.answers[0].cache_flush = true;
    a_msg.answers[0].ttl = 120U;
    assert(kira_mdns_parse_ipv4("10.20.30.40", a_msg.answers[0].ipv4) == KIRA_MDNS_OK);
    assert(kira_mdns_cache_ingest_message(&cache, &a_msg, t0) == KIRA_MDNS_OK);

    kira_mdns_message_t srv_msg;
    memset(&srv_msg, 0, sizeof(srv_msg));
    srv_msg.header.qr = true;
    srv_msg.header.aa = true;
    srv_msg.answer_count = 1U;
    strcpy(srv_msg.answers[0].name, "EarlyNode._kira._tcp.local");
    srv_msg.answers[0].type = KIRA_MDNS_TYPE_SRV;
    srv_msg.answers[0].rclass = KIRA_MDNS_CLASS_IN;
    srv_msg.answers[0].cache_flush = true;
    srv_msg.answers[0].ttl = 120U;
    srv_msg.answers[0].srv_port = 8080U;
    strcpy(srv_msg.answers[0].srv_target, "earlyhost.local");
    assert(kira_mdns_cache_ingest_message(&cache, &srv_msg, t0 + 1000ULL) == KIRA_MDNS_OK);

    p = kira_mdns_cache_find(&cache, "EarlyNode._kira._tcp.local", t0 + 2000ULL);
    assert(p != NULL && p->has_srv && p->has_a);
    assert(p->port == 8080U);
    assert(strcmp(p->ipv4_str, "10.20.30.40") == 0);

    printf("[PASS] TTL-expiring LAN peer cache, goodbye eviction & out-of-order A/SRV correlation\n");
}

int main(void) {
    printf("=== KiraOS v%s RFC 6762 mDNS / DNS-SD Test Suite ===\n", KIRA_MDNS_VERSION);
    test_name_codec_and_validation();
    test_txt_kv_codec();
    test_mdns_queries();
    test_service_announcements_and_goodbye();
    test_compressed_wire_packet_and_security();
    test_ttl_expiring_lan_peer_cache();
    printf("=== ALL mDNS / DNS-SD TESTS PASSED ===\n");
    return 0;
}
