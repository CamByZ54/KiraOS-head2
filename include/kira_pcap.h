#ifndef KIRA_PCAP_H
#define KIRA_PCAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Libpcap (.pcap) format constants */
#define KIRA_PCAP_MAGIC_USEC        0xA1B2C3D4u
#define KIRA_PCAP_MAGIC_USEC_SWAP   0xD4C3B2A1u
#define KIRA_PCAP_MAGIC_NSEC        0xA1B23C4Du
#define KIRA_PCAP_MAGIC_NSEC_SWAP   0x4D3CB2A1u

#define KIRA_PCAP_VERSION_MAJOR     2u
#define KIRA_PCAP_VERSION_MINOR     4u

#define KIRA_PCAP_GLOBAL_HDR_SIZE   24u
#define KIRA_PCAP_REC_HDR_SIZE      16u
#define KIRA_PCAP_DEFAULT_SNAPLEN   65535u

#define KIRA_PCAP_LINKTYPE_ETHERNET 1u

/* Ethernet / IPv4 / L4 constants */
#define KIRA_PCAP_ETH_HDR_SIZE      14u
#define KIRA_PCAP_IPV4_MIN_HDR_SIZE 20u
#define KIRA_PCAP_TCP_MIN_HDR_SIZE  20u
#define KIRA_PCAP_UDP_HDR_SIZE      8u
#define KIRA_PCAP_ICMP_MIN_HDR_SIZE 8u

#define KIRA_PCAP_ETHERTYPE_IPV4    0x0800u
#define KIRA_PCAP_ETHERTYPE_ARP     0x0806u
#define KIRA_PCAP_ETHERTYPE_VLAN    0x8100u
#define KIRA_PCAP_ETHERTYPE_IPV6    0x86DDu

#define KIRA_PCAP_IPPROTO_ICMP      1u
#define KIRA_PCAP_IPPROTO_TCP       6u
#define KIRA_PCAP_IPPROTO_UDP       17u

/* TCP flag bitmasks */
#define KIRA_PCAP_TCP_FIN           0x01u
#define KIRA_PCAP_TCP_SYN           0x02u
#define KIRA_PCAP_TCP_RST           0x04u
#define KIRA_PCAP_TCP_PSH           0x08u
#define KIRA_PCAP_TCP_ACK           0x10u
#define KIRA_PCAP_TCP_URG           0x20u
#define KIRA_PCAP_TCP_ECE           0x40u
#define KIRA_PCAP_TCP_CWR           0x80u

typedef enum {
    KIRA_PCAP_OK          =  0,
    KIRA_PCAP_ERR_INVAL   = -1,
    KIRA_PCAP_ERR_EOF     = -2,
    KIRA_PCAP_ERR_TRUNC   = -3,
    KIRA_PCAP_ERR_MAGIC   = -4,
    KIRA_PCAP_ERR_VERSION = -5,
    KIRA_PCAP_ERR_IO      = -6,
    KIRA_PCAP_ERR_BAD_HDR = -7
} kira_pcap_err_t;

/* 24-byte libpcap global header (decoded) */
typedef struct {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
    bool     is_big_endian;
    bool     is_nanosec;
} kira_pcap_global_hdr_t;

/* 16-byte libpcap per-packet record header (decoded) */
typedef struct {
    uint32_t ts_sec;
    uint32_t ts_subsec; /* microseconds or nanoseconds per global header */
    uint32_t incl_len;
    uint32_t orig_len;
} kira_pcap_rec_hdr_t;

/* In-memory .pcap stream writer */
typedef struct {
    uint8_t                *buf;
    size_t                  cap;
    size_t                  pos;
    kira_pcap_global_hdr_t  hdr;
    uint32_t                packet_count;
} kira_pcap_writer_t;

/* In-memory .pcap stream reader */
typedef struct {
    const uint8_t          *buf;
    size_t                  len;
    size_t                  pos;
    kira_pcap_global_hdr_t  hdr;
    uint32_t                packet_count;
} kira_pcap_reader_t;

/* File-backed .pcap writer */
typedef struct {
    FILE                   *fp;
    kira_pcap_global_hdr_t  hdr;
    uint32_t                packet_count;
} kira_pcap_file_writer_t;

/* File-backed .pcap reader */
typedef struct {
    FILE                   *fp;
    kira_pcap_global_hdr_t  hdr;
    uint32_t                packet_count;
} kira_pcap_file_reader_t;

/* Dissected Ethernet + IPv4 + TCP/UDP/ICMP packet view */
typedef struct {
    /* L2: Ethernet */
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;
    bool     has_vlan;
    uint16_t vlan_id;

    /* L3: IPv4 */
    bool     has_ipv4;
    uint8_t  ip_version;
    uint8_t  ip_ihl_bytes;
    uint8_t  ip_dscp_ecn;
    uint16_t ip_total_len;
    uint16_t ip_id;
    uint16_t ip_flags_frag;
    uint8_t  ip_ttl;
    uint8_t  ip_protocol;
    uint16_t ip_checksum;
    uint16_t ip_checksum_calc;
    bool     ip_checksum_valid;
    uint8_t  src_ip[4];
    uint8_t  dst_ip[4];
    uint32_t src_ip_u32;
    uint32_t dst_ip_u32;

    /* L4: TCP / UDP / ICMP */
    bool     has_l4;
    uint16_t src_port;
    uint16_t dst_port;

    /* TCP fields */
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t  tcp_data_offset_bytes;
    uint8_t  tcp_flags;
    uint16_t tcp_window;
    uint16_t tcp_checksum;

    /* UDP fields */
    uint16_t udp_length;
    uint16_t udp_checksum;

    /* ICMP fields */
    uint8_t  icmp_type;
    uint8_t  icmp_code;
    uint16_t icmp_checksum;

    /* L4 payload slice within original frame */
    size_t   payload_offset;
    size_t   payload_len;
} kira_pcap_dissect_t;

/* Aggregate inspection counters for a .pcap capture */
typedef struct {
    uint32_t total_packets;
    uint64_t total_captured_bytes;
    uint64_t total_wire_bytes;
    uint32_t ipv4_packets;
    uint32_t tcp_packets;
    uint32_t udp_packets;
    uint32_t icmp_packets;
    uint32_t other_packets;
    uint32_t bad_ipv4_checksums;
    uint32_t malformed_packets;
} kira_pcap_stats_t;

/* Raw header serialization / deserialization */
int kira_pcap_write_global_hdr(uint8_t *buf, size_t cap,
                               const kira_pcap_global_hdr_t *hdr);
int kira_pcap_read_global_hdr(const uint8_t *buf, size_t len,
                              kira_pcap_global_hdr_t *hdr);

int kira_pcap_write_rec_hdr(uint8_t *buf, size_t cap,
                            const kira_pcap_rec_hdr_t *rec,
                            bool big_endian);
int kira_pcap_read_rec_hdr(const uint8_t *buf, size_t len,
                           bool big_endian,
                           kira_pcap_rec_hdr_t *rec);

/* In-memory stream writer / reader */
int kira_pcap_writer_init(kira_pcap_writer_t *w, uint8_t *buf, size_t cap,
                          uint32_t snaplen, uint32_t linktype, bool nanosec);
int kira_pcap_writer_append(kira_pcap_writer_t *w,
                            uint32_t ts_sec, uint32_t ts_subsec,
                            const uint8_t *pkt, uint32_t orig_len);

int kira_pcap_reader_init(kira_pcap_reader_t *r, const uint8_t *buf, size_t len);
int kira_pcap_reader_next(kira_pcap_reader_t *r,
                          kira_pcap_rec_hdr_t *rec,
                          const uint8_t **pkt_out);

/* File-backed writer / reader */
int kira_pcap_file_write_open(kira_pcap_file_writer_t *fw, const char *path,
                              uint32_t snaplen, uint32_t linktype, bool nanosec);
int kira_pcap_file_write_packet(kira_pcap_file_writer_t *fw,
                                uint32_t ts_sec, uint32_t ts_subsec,
                                const uint8_t *pkt, uint32_t orig_len);
int kira_pcap_file_write_close(kira_pcap_file_writer_t *fw);

int kira_pcap_file_read_open(kira_pcap_file_reader_t *fr, const char *path);
int kira_pcap_file_read_next(kira_pcap_file_reader_t *fr,
                             kira_pcap_rec_hdr_t *rec,
                             uint8_t *pkt_buf, size_t pkt_cap);
int kira_pcap_file_read_close(kira_pcap_file_reader_t *fr);

/* RFC 1071 checksum and Ethernet/IPv4/TCP/UDP/ICMP dissector */
uint16_t kira_pcap_rfc1071_checksum(const uint8_t *data, size_t len);
bool     kira_pcap_ipv4_checksum_verify(const uint8_t *ip_hdr, size_t ihl_bytes);
int      kira_pcap_dissect_eth(const uint8_t *frame, size_t len,
                               kira_pcap_dissect_t *out);

/* Formatting & stream inspection utilities */
int kira_pcap_format_ipv4(const uint8_t ip[4], char *buf, size_t buf_sz);
int kira_pcap_format_mac(const uint8_t mac[6], char *buf, size_t buf_sz);
int kira_pcap_format_tcp_flags(uint8_t flags, char *buf, size_t buf_sz);
int kira_pcap_inspect_buffer(const uint8_t *pcap_buf, size_t pcap_len,
                             kira_pcap_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PCAP_H */
