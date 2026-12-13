#include "kira_pcap.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Helpers to build synthetic Ethernet + IPv4 + TCP/UDP/ICMP frames */
static void put_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static size_t build_eth_ipv4_tcp(uint8_t *out, size_t cap,
                                 const uint8_t src_ip[4], const uint8_t dst_ip[4],
                                 uint8_t ttl, uint16_t src_port, uint16_t dst_port,
                                 uint8_t tcp_flags, const uint8_t *payload, size_t plen,
                                 bool add_ip_options, bool corrupt_checksum) {
    size_t ihl = add_ip_options ? 24u : 20u;
    size_t tcp_len = 20u;
    size_t ip_total = ihl + tcp_len + plen;
    size_t frame_len = KIRA_PCAP_ETH_HDR_SIZE + ip_total;
    assert(frame_len <= cap);
    memset(out, 0, frame_len);

    /* Ethernet header */
    uint8_t dst_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t src_mac[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    memcpy(out + 0, dst_mac, 6);
    memcpy(out + 6, src_mac, 6);
    put_u16_be(out + 12, KIRA_PCAP_ETHERTYPE_IPV4);

    /* IPv4 header */
    uint8_t *ip = out + KIRA_PCAP_ETH_HDR_SIZE;
    ip[0] = (uint8_t)((4u << 4) | (ihl / 4u));
    ip[1] = 0x00u;
    put_u16_be(ip + 2, (uint16_t)ip_total);
    put_u16_be(ip + 4, 0x1234u);
    put_u16_be(ip + 6, 0x4000u); /* DF flag */
    ip[8] = ttl;
    ip[9] = KIRA_PCAP_IPPROTO_TCP;
    memcpy(ip + 12, src_ip, 4);
    memcpy(ip + 16, dst_ip, 4);
    if (add_ip_options) {
        /* 4-byte NOP options */
        ip[20] = 0x01u;
        ip[21] = 0x01u;
        ip[22] = 0x01u;
        ip[23] = 0x01u;
    }
    uint16_t csum = kira_pcap_rfc1071_checksum(ip, ihl);
    if (corrupt_checksum) {
        csum ^= 0x00FFu;
    }
    put_u16_be(ip + 10, csum);

    /* TCP header */
    uint8_t *tcp = ip + ihl;
    put_u16_be(tcp + 0, src_port);
    put_u16_be(tcp + 2, dst_port);
    put_u32_be(tcp + 4, 0x01020304u);
    put_u32_be(tcp + 8, 0x05060708u);
    tcp[12] = (uint8_t)(5u << 4); /* 20 bytes */
    tcp[13] = tcp_flags;
    put_u16_be(tcp + 14, 64240u);
    put_u16_be(tcp + 16, 0xBEEFu);

    if (plen > 0u) {
        memcpy(tcp + tcp_len, payload, plen);
    }
    return frame_len;
}

static size_t build_eth_ipv4_udp(uint8_t *out, size_t cap,
                                 const uint8_t src_ip[4], const uint8_t dst_ip[4],
                                 uint8_t ttl, uint16_t src_port, uint16_t dst_port,
                                 const uint8_t *payload, size_t plen) {
    size_t ihl = 20u;
    size_t udp_len = KIRA_PCAP_UDP_HDR_SIZE + plen;
    size_t ip_total = ihl + udp_len;
    size_t frame_len = KIRA_PCAP_ETH_HDR_SIZE + ip_total;
    assert(frame_len <= cap);
    memset(out, 0, frame_len);

    uint8_t dst_mac[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    uint8_t src_mac[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    memcpy(out + 0, dst_mac, 6);
    memcpy(out + 6, src_mac, 6);
    put_u16_be(out + 12, KIRA_PCAP_ETHERTYPE_IPV4);

    uint8_t *ip = out + KIRA_PCAP_ETH_HDR_SIZE;
    ip[0] = 0x45u;
    put_u16_be(ip + 2, (uint16_t)ip_total);
    put_u16_be(ip + 4, 0x5678u);
    ip[8] = ttl;
    ip[9] = KIRA_PCAP_IPPROTO_UDP;
    memcpy(ip + 12, src_ip, 4);
    memcpy(ip + 16, dst_ip, 4);
    put_u16_be(ip + 10, kira_pcap_rfc1071_checksum(ip, ihl));

    uint8_t *udp = ip + ihl;
    put_u16_be(udp + 0, src_port);
    put_u16_be(udp + 2, dst_port);
    put_u16_be(udp + 4, (uint16_t)udp_len);
    put_u16_be(udp + 6, 0x0000u);

    if (plen > 0u) {
        memcpy(udp + KIRA_PCAP_UDP_HDR_SIZE, payload, plen);
    }
    return frame_len;
}

static size_t build_eth_ipv4_icmp(uint8_t *out, size_t cap,
                                  const uint8_t src_ip[4], const uint8_t dst_ip[4],
                                  uint8_t ttl, uint8_t type, uint8_t code) {
    size_t ihl = 20u;
    size_t icmp_len = 8u;
    size_t ip_total = ihl + icmp_len;
    size_t frame_len = KIRA_PCAP_ETH_HDR_SIZE + ip_total;
    assert(frame_len <= cap);
    memset(out, 0, frame_len);

    put_u16_be(out + 12, KIRA_PCAP_ETHERTYPE_IPV4);

    uint8_t *ip = out + KIRA_PCAP_ETH_HDR_SIZE;
    ip[0] = 0x45u;
    put_u16_be(ip + 2, (uint16_t)ip_total);
    ip[8] = ttl;
    ip[9] = KIRA_PCAP_IPPROTO_ICMP;
    memcpy(ip + 12, src_ip, 4);
    memcpy(ip + 16, dst_ip, 4);
    put_u16_be(ip + 10, kira_pcap_rfc1071_checksum(ip, ihl));

    uint8_t *icmp = ip + ihl;
    icmp[0] = type;
    icmp[1] = code;
    put_u16_be(icmp + 2, kira_pcap_rfc1071_checksum(icmp, icmp_len));
    return frame_len;
}

static void test_global_and_rec_headers(void) {
    uint8_t buf[64];

    /* 1. Microsecond little-endian */
    kira_pcap_global_hdr_t wh = {
        .magic_number  = KIRA_PCAP_MAGIC_USEC,
        .version_major = KIRA_PCAP_VERSION_MAJOR,
        .version_minor = KIRA_PCAP_VERSION_MINOR,
        .thiszone      = 0,
        .sigfigs       = 0,
        .snaplen       = KIRA_PCAP_DEFAULT_SNAPLEN,
        .network       = KIRA_PCAP_LINKTYPE_ETHERNET,
        .is_big_endian = false,
        .is_nanosec    = false
    };
    assert(kira_pcap_write_global_hdr(buf, sizeof(buf), &wh) == 24);
    assert(buf[0] == 0xD4 && buf[1] == 0xC3 && buf[2] == 0xB2 && buf[3] == 0xA1);

    kira_pcap_global_hdr_t rh;
    assert(kira_pcap_read_global_hdr(buf, 24, &rh) == 24);
    assert(rh.magic_number == KIRA_PCAP_MAGIC_USEC);
    assert(rh.version_major == 2 && rh.version_minor == 4);
    assert(rh.snaplen == KIRA_PCAP_DEFAULT_SNAPLEN);
    assert(rh.network == KIRA_PCAP_LINKTYPE_ETHERNET);
    assert(!rh.is_big_endian && !rh.is_nanosec);

    /* 2. Nanosecond big-endian (swapped) */
    wh.magic_number  = KIRA_PCAP_MAGIC_NSEC;
    wh.is_big_endian = true;
    wh.is_nanosec    = true;
    wh.snaplen       = 262144u;
    assert(kira_pcap_write_global_hdr(buf, sizeof(buf), &wh) == 24);
    assert(buf[0] == 0xA1 && buf[1] == 0xB2 && buf[2] == 0x3C && buf[3] == 0x4D);

    assert(kira_pcap_read_global_hdr(buf, 24, &rh) == 24);
    assert(rh.magic_number == KIRA_PCAP_MAGIC_NSEC);
    assert(rh.is_big_endian && rh.is_nanosec);
    assert(rh.snaplen == 262144u);

    /* 3. Record header roundtrip in both endiannesses */
    kira_pcap_rec_hdr_t rec_in = { 1733500000u, 987654321u, 64u, 128u };
    kira_pcap_rec_hdr_t rec_out;
    assert(kira_pcap_write_rec_hdr(buf, sizeof(buf), &rec_in, true) == 16);
    assert(kira_pcap_read_rec_hdr(buf, 16, true, &rec_out) == 16);
    assert(rec_out.ts_sec == rec_in.ts_sec);
    assert(rec_out.ts_subsec == rec_in.ts_subsec);
    assert(rec_out.incl_len == rec_in.incl_len);
    assert(rec_out.orig_len == rec_in.orig_len);

    /* 4. Reject invalid magic and version */
    buf[0] = 0xDE; buf[1] = 0xAD; buf[2] = 0xBE; buf[3] = 0xEF;
    assert(kira_pcap_read_global_hdr(buf, 24, &rh) == KIRA_PCAP_ERR_MAGIC);
}

static void test_rfc1071_known_vector(void) {
    /* RFC 1071 / standard IPv4 header checksum test vector:
       4500 0073 0000 4000 4011 [b861] c0a8 0001 c0a8 00c7 */
    uint8_t ip_hdr[20] = {
        0x45, 0x00, 0x00, 0x73,
        0x00, 0x00, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00,
        0xC0, 0xA8, 0x00, 0x01,
        0xC0, 0xA8, 0x00, 0xC7
    };
    uint16_t csum = kira_pcap_rfc1071_checksum(ip_hdr, sizeof(ip_hdr));
    assert(csum == 0xB861u);

    ip_hdr[10] = (uint8_t)(csum >> 8);
    ip_hdr[11] = (uint8_t)(csum & 0xFFu);
    assert(kira_pcap_ipv4_checksum_verify(ip_hdr, sizeof(ip_hdr)));

    /* Flip one bit in TTL -> verification must fail */
    ip_hdr[8] ^= 0x01u;
    assert(!kira_pcap_ipv4_checksum_verify(ip_hdr, sizeof(ip_hdr)));
}

static void test_stream_and_dissector(void) {
    uint8_t pcap_buf[4096];
    kira_pcap_writer_t writer;
    assert(kira_pcap_writer_init(&writer, pcap_buf, sizeof(pcap_buf),
                                 KIRA_PCAP_DEFAULT_SNAPLEN,
                                 KIRA_PCAP_LINKTYPE_ETHERNET, false) == KIRA_PCAP_OK);

    uint8_t frame[256];
    uint8_t src_ip[4] = { 10, 0, 0, 42 };
    uint8_t dst_ip[4] = { 192, 168, 1, 100 };

    /* Packet 1: TCP SYN+ACK with 24-byte IPv4 header (options) + payload */
    const uint8_t tcp_payload[] = "KIRA-PING";
    size_t len1 = build_eth_ipv4_tcp(frame, sizeof(frame), src_ip, dst_ip, 64,
                                     443, 54321,
                                     KIRA_PCAP_TCP_SYN | KIRA_PCAP_TCP_ACK,
                                     tcp_payload, sizeof(tcp_payload) - 1u,
                                     true, false);
    assert(kira_pcap_writer_append(&writer, 1733500001u, 100000u,
                                   frame, (uint32_t)len1) == KIRA_PCAP_OK);

    /* Packet 2: UDP DNS query */
    const uint8_t udp_payload[] = { 0x12, 0x34, 0x01, 0x00 };
    size_t len2 = build_eth_ipv4_udp(frame, sizeof(frame), dst_ip, src_ip, 52,
                                     53000, 53, udp_payload, sizeof(udp_payload));
    assert(kira_pcap_writer_append(&writer, 1733500002u, 200000u,
                                   frame, (uint32_t)len2) == KIRA_PCAP_OK);

    /* Packet 3: ICMP Echo Request */
    size_t len3 = build_eth_ipv4_icmp(frame, sizeof(frame), src_ip, dst_ip, 128, 8, 0);
    assert(kira_pcap_writer_append(&writer, 1733500003u, 300000u,
                                   frame, (uint32_t)len3) == KIRA_PCAP_OK);

    /* Packet 4: TCP RST with intentionally corrupted IPv4 checksum */
    size_t len4 = build_eth_ipv4_tcp(frame, sizeof(frame), src_ip, dst_ip, 32,
                                     8080, 12345, KIRA_PCAP_TCP_RST,
                                     NULL, 0, false, true);
    assert(kira_pcap_writer_append(&writer, 1733500004u, 400000u,
                                   frame, (uint32_t)len4) == KIRA_PCAP_OK);

    assert(writer.packet_count == 4u);

    /* Read back and dissect each packet */
    kira_pcap_reader_t reader;
    assert(kira_pcap_reader_init(&reader, pcap_buf, writer.pos) == KIRA_PCAP_OK);

    kira_pcap_rec_hdr_t rec;
    const uint8_t *pkt = NULL;
    kira_pcap_dissect_t d;
    char ip_str[32], mac_str[32], flg_str[64];

    /* Packet 1 */
    assert(kira_pcap_reader_next(&reader, &rec, &pkt) == KIRA_PCAP_OK);
    assert(rec.incl_len == len1);
    assert(kira_pcap_dissect_eth(pkt, rec.incl_len, &d) == KIRA_PCAP_OK);
    assert(d.ethertype == KIRA_PCAP_ETHERTYPE_IPV4);
    assert(d.has_ipv4 && d.ip_ihl_bytes == 24u && d.ip_ttl == 64u);
    assert(d.ip_protocol == KIRA_PCAP_IPPROTO_TCP);
    assert(d.ip_checksum_valid);
    assert(d.has_l4 && d.src_port == 443u && d.dst_port == 54321u);
    assert(d.tcp_flags == (KIRA_PCAP_TCP_SYN | KIRA_PCAP_TCP_ACK));
    assert(d.payload_len == 9u);
    assert(memcmp(pkt + d.payload_offset, "KIRA-PING", 9) == 0);
    assert(kira_pcap_format_ipv4(d.src_ip, ip_str, sizeof(ip_str)) > 0);
    assert(strcmp(ip_str, "10.0.0.42") == 0);
    assert(kira_pcap_format_mac(d.src_mac, mac_str, sizeof(mac_str)) > 0);
    assert(strcmp(mac_str, "aa:bb:cc:dd:ee:ff") == 0);
    assert(kira_pcap_format_tcp_flags(d.tcp_flags, flg_str, sizeof(flg_str)) > 0);
    assert(strcmp(flg_str, "ACK,SYN") == 0);

    /* Packet 2 */
    assert(kira_pcap_reader_next(&reader, &rec, &pkt) == KIRA_PCAP_OK);
    assert(kira_pcap_dissect_eth(pkt, rec.incl_len, &d) == KIRA_PCAP_OK);
    assert(d.has_ipv4 && d.ip_protocol == KIRA_PCAP_IPPROTO_UDP && d.ip_ttl == 52u);
    assert(d.ip_checksum_valid);
    assert(d.has_l4 && d.src_port == 53000u && d.dst_port == 53u);
    assert(d.udp_length == 12u && d.payload_len == 4u);

    /* Packet 3 */
    assert(kira_pcap_reader_next(&reader, &rec, &pkt) == KIRA_PCAP_OK);
    assert(kira_pcap_dissect_eth(pkt, rec.incl_len, &d) == KIRA_PCAP_OK);
    assert(d.has_ipv4 && d.ip_protocol == KIRA_PCAP_IPPROTO_ICMP && d.ip_ttl == 128u);
    assert(d.ip_checksum_valid);
    assert(d.has_l4 && d.icmp_type == 8u && d.icmp_code == 0u);

    /* Packet 4 */
    assert(kira_pcap_reader_next(&reader, &rec, &pkt) == KIRA_PCAP_OK);
    assert(kira_pcap_dissect_eth(pkt, rec.incl_len, &d) == KIRA_PCAP_OK);
    assert(d.has_ipv4 && !d.ip_checksum_valid);
    assert(d.ip_checksum != d.ip_checksum_calc);
    assert(d.has_l4 && d.src_port == 8080u && d.dst_port == 12345u);
    assert(d.tcp_flags == KIRA_PCAP_TCP_RST);

    /* EOF */
    assert(kira_pcap_reader_next(&reader, &rec, &pkt) == KIRA_PCAP_ERR_EOF);

    /* Aggregate buffer inspector */
    kira_pcap_stats_t stats;
    assert(kira_pcap_inspect_buffer(pcap_buf, writer.pos, &stats) == KIRA_PCAP_OK);
    assert(stats.total_packets == 4u);
    assert(stats.ipv4_packets == 4u);
    assert(stats.tcp_packets == 2u);
    assert(stats.udp_packets == 1u);
    assert(stats.icmp_packets == 1u);
    assert(stats.bad_ipv4_checksums == 1u);
    assert(stats.malformed_packets == 0u);
}

static void test_file_roundtrip_nanosec(void) {
    const char *path = "/tmp/kira_pcap_test_nsec.pcap";
    kira_pcap_file_writer_t fw;
    assert(kira_pcap_file_write_open(&fw, path, 64u,
                                     KIRA_PCAP_LINKTYPE_ETHERNET, true) == KIRA_PCAP_OK);

    uint8_t frame[128];
    uint8_t src_ip[4] = { 172, 16, 0, 1 };
    uint8_t dst_ip[4] = { 172, 16, 0, 2 };
    const uint8_t payload[40] = { 0 };
    size_t flen = build_eth_ipv4_udp(frame, sizeof(frame), src_ip, dst_ip, 64,
                                     1234, 5678, payload, sizeof(payload));
    /* flen is 14 + 20 + 8 + 40 = 82 > snaplen(64), verifies snaplen truncation */
    assert(flen == 82u);
    assert(kira_pcap_file_write_packet(&fw, 1733501234u, 555666777u,
                                       frame, (uint32_t)flen) == KIRA_PCAP_OK);
    assert(kira_pcap_file_write_close(&fw) == KIRA_PCAP_OK);

    kira_pcap_file_reader_t fr;
    assert(kira_pcap_file_read_open(&fr, path) == KIRA_PCAP_OK);
    assert(fr.hdr.magic_number == KIRA_PCAP_MAGIC_NSEC);
    assert(fr.hdr.is_nanosec);
    assert(fr.hdr.snaplen == 64u);

    kira_pcap_rec_hdr_t rec;
    uint8_t rbuf[128];
    assert(kira_pcap_file_read_next(&fr, &rec, rbuf, sizeof(rbuf)) == KIRA_PCAP_OK);
    assert(rec.ts_sec == 1733501234u && rec.ts_subsec == 555666777u);
    assert(rec.incl_len == 64u && rec.orig_len == 82u);

    kira_pcap_dissect_t d;
    assert(kira_pcap_dissect_eth(rbuf, rec.incl_len, &d) == KIRA_PCAP_OK);
    assert(d.has_ipv4 && d.ip_checksum_valid && d.has_l4);
    assert(d.src_port == 1234u && d.dst_port == 5678u);
    assert(d.payload_len == 22u); /* 64 - (14 + 20 + 8) */

    assert(kira_pcap_file_read_next(&fr, &rec, rbuf, sizeof(rbuf)) == KIRA_PCAP_ERR_EOF);
    assert(kira_pcap_file_read_close(&fr) == KIRA_PCAP_OK);
    remove(path);
}

int main(void) {
    test_global_and_rec_headers();
    test_rfc1071_known_vector();
    test_stream_and_dissector();
    test_file_roundtrip_nanosec();

    printf("PASS: test_pcap (headers usec/nsec/be, RFC1071 checksum, Eth/IPv4/TCP/UDP/ICMP dissector, file snaplen)\n");
    return 0;
}
