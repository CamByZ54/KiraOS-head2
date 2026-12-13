#include "kira_pcap.h"

#include <string.h>

/* -------------------------------------------------------------------------- */
/* Endian-safe primitive encoders / decoders                                  */
/* -------------------------------------------------------------------------- */

static uint16_t rd_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
}

static uint32_t rd_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return ((uint32_t)p[3] << 24) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8)  |
           (uint32_t)p[0];
}

static void wr_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint16_t rd_u16_ord(const uint8_t *p, bool big_endian) {
    return big_endian ? rd_u16_be(p) : rd_u16_le(p);
}

static uint32_t rd_u32_ord(const uint8_t *p, bool big_endian) {
    return big_endian ? rd_u32_be(p) : rd_u32_le(p);
}

static void wr_u16_ord(uint8_t *p, uint16_t v, bool big_endian) {
    if (big_endian) {
        wr_u16_be(p, v);
    } else {
        wr_u16_le(p, v);
    }
}

static void wr_u32_ord(uint8_t *p, uint32_t v, bool big_endian) {
    if (big_endian) {
        wr_u32_be(p, v);
    } else {
        wr_u32_le(p, v);
    }
}

/* -------------------------------------------------------------------------- */
/* Global & Record Header Serialization / Deserialization                     */
/* -------------------------------------------------------------------------- */

int kira_pcap_write_global_hdr(uint8_t *buf, size_t cap,
                               const kira_pcap_global_hdr_t *hdr) {
    if (!buf || !hdr) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (cap < KIRA_PCAP_GLOBAL_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    uint32_t magic = hdr->magic_number;
    if (magic == 0u) {
        magic = hdr->is_nanosec ? KIRA_PCAP_MAGIC_NSEC : KIRA_PCAP_MAGIC_USEC;
    }
    if (magic != KIRA_PCAP_MAGIC_USEC && magic != KIRA_PCAP_MAGIC_NSEC) {
        return KIRA_PCAP_ERR_MAGIC;
    }

    bool be = hdr->is_big_endian;
    wr_u32_ord(buf + 0,  magic, be);
    wr_u16_ord(buf + 4,  hdr->version_major, be);
    wr_u16_ord(buf + 6,  hdr->version_minor, be);
    wr_u32_ord(buf + 8,  (uint32_t)hdr->thiszone, be);
    wr_u32_ord(buf + 12, hdr->sigfigs, be);
    wr_u32_ord(buf + 16, hdr->snaplen, be);
    wr_u32_ord(buf + 20, hdr->network, be);

    return (int)KIRA_PCAP_GLOBAL_HDR_SIZE;
}

int kira_pcap_read_global_hdr(const uint8_t *buf, size_t len,
                              kira_pcap_global_hdr_t *hdr) {
    if (!buf || !hdr) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (len < KIRA_PCAP_GLOBAL_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    memset(hdr, 0, sizeof(*hdr));

    /* Probe raw first 4 bytes in little-endian order to classify magic */
    uint32_t raw_le = rd_u32_le(buf);
    bool be = false;
    bool nsec = false;
    uint32_t norm_magic = 0u;

    if (raw_le == KIRA_PCAP_MAGIC_USEC) {
        be = false;
        nsec = false;
        norm_magic = KIRA_PCAP_MAGIC_USEC;
    } else if (raw_le == KIRA_PCAP_MAGIC_USEC_SWAP) {
        be = true;
        nsec = false;
        norm_magic = KIRA_PCAP_MAGIC_USEC;
    } else if (raw_le == KIRA_PCAP_MAGIC_NSEC) {
        be = false;
        nsec = true;
        norm_magic = KIRA_PCAP_MAGIC_NSEC;
    } else if (raw_le == KIRA_PCAP_MAGIC_NSEC_SWAP) {
        be = true;
        nsec = true;
        norm_magic = KIRA_PCAP_MAGIC_NSEC;
    } else {
        return KIRA_PCAP_ERR_MAGIC;
    }

    uint16_t vmaj = rd_u16_ord(buf + 4, be);
    uint16_t vmin = rd_u16_ord(buf + 6, be);
    if (vmaj != KIRA_PCAP_VERSION_MAJOR || vmin != KIRA_PCAP_VERSION_MINOR) {
        return KIRA_PCAP_ERR_VERSION;
    }

    hdr->magic_number  = norm_magic;
    hdr->version_major = vmaj;
    hdr->version_minor = vmin;
    hdr->thiszone      = (int32_t)rd_u32_ord(buf + 8, be);
    hdr->sigfigs       = rd_u32_ord(buf + 12, be);
    hdr->snaplen       = rd_u32_ord(buf + 16, be);
    hdr->network       = rd_u32_ord(buf + 20, be);
    hdr->is_big_endian = be;
    hdr->is_nanosec    = nsec;

    return (int)KIRA_PCAP_GLOBAL_HDR_SIZE;
}

int kira_pcap_write_rec_hdr(uint8_t *buf, size_t cap,
                            const kira_pcap_rec_hdr_t *rec,
                            bool big_endian) {
    if (!buf || !rec) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (cap < KIRA_PCAP_REC_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    wr_u32_ord(buf + 0,  rec->ts_sec, big_endian);
    wr_u32_ord(buf + 4,  rec->ts_subsec, big_endian);
    wr_u32_ord(buf + 8,  rec->incl_len, big_endian);
    wr_u32_ord(buf + 12, rec->orig_len, big_endian);

    return (int)KIRA_PCAP_REC_HDR_SIZE;
}

int kira_pcap_read_rec_hdr(const uint8_t *buf, size_t len,
                           bool big_endian,
                           kira_pcap_rec_hdr_t *rec) {
    if (!buf || !rec) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (len < KIRA_PCAP_REC_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    rec->ts_sec    = rd_u32_ord(buf + 0, big_endian);
    rec->ts_subsec = rd_u32_ord(buf + 4, big_endian);
    rec->incl_len  = rd_u32_ord(buf + 8, big_endian);
    rec->orig_len  = rd_u32_ord(buf + 12, big_endian);

    return (int)KIRA_PCAP_REC_HDR_SIZE;
}

/* -------------------------------------------------------------------------- */
/* In-Memory Stream Writer & Reader                                           */
/* -------------------------------------------------------------------------- */

int kira_pcap_writer_init(kira_pcap_writer_t *w, uint8_t *buf, size_t cap,
                          uint32_t snaplen, uint32_t linktype, bool nanosec) {
    if (!w || !buf || snaplen == 0u) {
        return KIRA_PCAP_ERR_INVAL;
    }

    memset(w, 0, sizeof(*w));
    w->buf = buf;
    w->cap = cap;
    w->hdr.magic_number  = nanosec ? KIRA_PCAP_MAGIC_NSEC : KIRA_PCAP_MAGIC_USEC;
    w->hdr.version_major = KIRA_PCAP_VERSION_MAJOR;
    w->hdr.version_minor = KIRA_PCAP_VERSION_MINOR;
    w->hdr.thiszone      = 0;
    w->hdr.sigfigs       = 0;
    w->hdr.snaplen       = snaplen;
    w->hdr.network       = linktype;
    w->hdr.is_big_endian = false;
    w->hdr.is_nanosec    = nanosec;

    int rc = kira_pcap_write_global_hdr(w->buf, w->cap, &w->hdr);
    if (rc < 0) {
        return rc;
    }
    w->pos = (size_t)rc;
    return KIRA_PCAP_OK;
}

int kira_pcap_writer_append(kira_pcap_writer_t *w,
                            uint32_t ts_sec, uint32_t ts_subsec,
                            const uint8_t *pkt, uint32_t orig_len) {
    if (!w || !w->buf || (!pkt && orig_len > 0u)) {
        return KIRA_PCAP_ERR_INVAL;
    }

    uint32_t incl_len = orig_len;
    if (incl_len > w->hdr.snaplen) {
        incl_len = w->hdr.snaplen;
    }

    size_t needed = KIRA_PCAP_REC_HDR_SIZE + (size_t)incl_len;
    if (needed < KIRA_PCAP_REC_HDR_SIZE || w->pos > w->cap || needed > w->cap - w->pos) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    kira_pcap_rec_hdr_t rec;
    rec.ts_sec    = ts_sec;
    rec.ts_subsec = ts_subsec;
    rec.incl_len  = incl_len;
    rec.orig_len  = orig_len;

    int rc = kira_pcap_write_rec_hdr(w->buf + w->pos, w->cap - w->pos,
                                     &rec, w->hdr.is_big_endian);
    if (rc < 0) {
        return rc;
    }
    w->pos += (size_t)rc;

    if (incl_len > 0u) {
        memcpy(w->buf + w->pos, pkt, incl_len);
        w->pos += incl_len;
    }
    w->packet_count++;
    return KIRA_PCAP_OK;
}

int kira_pcap_reader_init(kira_pcap_reader_t *r, const uint8_t *buf, size_t len) {
    if (!r || !buf) {
        return KIRA_PCAP_ERR_INVAL;
    }

    memset(r, 0, sizeof(*r));
    int rc = kira_pcap_read_global_hdr(buf, len, &r->hdr);
    if (rc < 0) {
        return rc;
    }

    r->buf = buf;
    r->len = len;
    r->pos = (size_t)rc;
    r->packet_count = 0;
    return KIRA_PCAP_OK;
}

int kira_pcap_reader_next(kira_pcap_reader_t *r,
                          kira_pcap_rec_hdr_t *rec,
                          const uint8_t **pkt_out) {
    if (!r || !r->buf || !rec || !pkt_out) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (r->pos == r->len) {
        return KIRA_PCAP_ERR_EOF;
    }

    size_t rem = r->len - r->pos;
    if (rem < KIRA_PCAP_REC_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    int rc = kira_pcap_read_rec_hdr(r->buf + r->pos, rem,
                                    r->hdr.is_big_endian, rec);
    if (rc < 0) {
        return rc;
    }

    size_t payload_pos = r->pos + (size_t)rc;
    if ((size_t)rec->incl_len > r->len - payload_pos) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    *pkt_out = r->buf + payload_pos;
    r->pos = payload_pos + (size_t)rec->incl_len;
    r->packet_count++;
    return KIRA_PCAP_OK;
}

/* -------------------------------------------------------------------------- */
/* File-Backed Writer & Reader                                                */
/* -------------------------------------------------------------------------- */

int kira_pcap_file_write_open(kira_pcap_file_writer_t *fw, const char *path,
                              uint32_t snaplen, uint32_t linktype, bool nanosec) {
    if (!fw || !path || snaplen == 0u) {
        return KIRA_PCAP_ERR_INVAL;
    }

    memset(fw, 0, sizeof(*fw));
    fw->fp = fopen(path, "wb");
    if (!fw->fp) {
        return KIRA_PCAP_ERR_IO;
    }

    fw->hdr.magic_number  = nanosec ? KIRA_PCAP_MAGIC_NSEC : KIRA_PCAP_MAGIC_USEC;
    fw->hdr.version_major = KIRA_PCAP_VERSION_MAJOR;
    fw->hdr.version_minor = KIRA_PCAP_VERSION_MINOR;
    fw->hdr.thiszone      = 0;
    fw->hdr.sigfigs       = 0;
    fw->hdr.snaplen       = snaplen;
    fw->hdr.network       = linktype;
    fw->hdr.is_big_endian = false;
    fw->hdr.is_nanosec    = nanosec;

    uint8_t raw[KIRA_PCAP_GLOBAL_HDR_SIZE];
    int rc = kira_pcap_write_global_hdr(raw, sizeof(raw), &fw->hdr);
    if (rc < 0) {
        fclose(fw->fp);
        fw->fp = NULL;
        return rc;
    }

    if (fwrite(raw, 1, KIRA_PCAP_GLOBAL_HDR_SIZE, fw->fp) != KIRA_PCAP_GLOBAL_HDR_SIZE) {
        fclose(fw->fp);
        fw->fp = NULL;
        return KIRA_PCAP_ERR_IO;
    }

    return KIRA_PCAP_OK;
}

int kira_pcap_file_write_packet(kira_pcap_file_writer_t *fw,
                                uint32_t ts_sec, uint32_t ts_subsec,
                                const uint8_t *pkt, uint32_t orig_len) {
    if (!fw || !fw->fp || (!pkt && orig_len > 0u)) {
        return KIRA_PCAP_ERR_INVAL;
    }

    uint32_t incl_len = orig_len;
    if (incl_len > fw->hdr.snaplen) {
        incl_len = fw->hdr.snaplen;
    }

    kira_pcap_rec_hdr_t rec;
    rec.ts_sec    = ts_sec;
    rec.ts_subsec = ts_subsec;
    rec.incl_len  = incl_len;
    rec.orig_len  = orig_len;

    uint8_t raw[KIRA_PCAP_REC_HDR_SIZE];
    int rc = kira_pcap_write_rec_hdr(raw, sizeof(raw), &rec, fw->hdr.is_big_endian);
    if (rc < 0) {
        return rc;
    }

    if (fwrite(raw, 1, KIRA_PCAP_REC_HDR_SIZE, fw->fp) != KIRA_PCAP_REC_HDR_SIZE) {
        return KIRA_PCAP_ERR_IO;
    }
    if (incl_len > 0u && fwrite(pkt, 1, incl_len, fw->fp) != incl_len) {
        return KIRA_PCAP_ERR_IO;
    }

    fw->packet_count++;
    return KIRA_PCAP_OK;
}

int kira_pcap_file_write_close(kira_pcap_file_writer_t *fw) {
    if (!fw) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (!fw->fp) {
        return KIRA_PCAP_OK;
    }
    int rc = (fclose(fw->fp) == 0) ? KIRA_PCAP_OK : KIRA_PCAP_ERR_IO;
    fw->fp = NULL;
    return rc;
}

int kira_pcap_file_read_open(kira_pcap_file_reader_t *fr, const char *path) {
    if (!fr || !path) {
        return KIRA_PCAP_ERR_INVAL;
    }

    memset(fr, 0, sizeof(*fr));
    fr->fp = fopen(path, "rb");
    if (!fr->fp) {
        return KIRA_PCAP_ERR_IO;
    }

    uint8_t raw[KIRA_PCAP_GLOBAL_HDR_SIZE];
    size_t n = fread(raw, 1, KIRA_PCAP_GLOBAL_HDR_SIZE, fr->fp);
    if (n < KIRA_PCAP_GLOBAL_HDR_SIZE) {
        fclose(fr->fp);
        fr->fp = NULL;
        return KIRA_PCAP_ERR_TRUNC;
    }

    int rc = kira_pcap_read_global_hdr(raw, sizeof(raw), &fr->hdr);
    if (rc < 0) {
        fclose(fr->fp);
        fr->fp = NULL;
        return rc;
    }

    return KIRA_PCAP_OK;
}

int kira_pcap_file_read_next(kira_pcap_file_reader_t *fr,
                             kira_pcap_rec_hdr_t *rec,
                             uint8_t *pkt_buf, size_t pkt_cap) {
    if (!fr || !fr->fp || !rec || !pkt_buf) {
        return KIRA_PCAP_ERR_INVAL;
    }

    uint8_t raw[KIRA_PCAP_REC_HDR_SIZE];
    size_t n = fread(raw, 1, KIRA_PCAP_REC_HDR_SIZE, fr->fp);
    if (n == 0u) {
        return KIRA_PCAP_ERR_EOF;
    }
    if (n < KIRA_PCAP_REC_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    int rc = kira_pcap_read_rec_hdr(raw, sizeof(raw), fr->hdr.is_big_endian, rec);
    if (rc < 0) {
        return rc;
    }

    if ((size_t)rec->incl_len > pkt_cap) {
        return KIRA_PCAP_ERR_TRUNC;
    }
    if (rec->incl_len > 0u) {
        size_t got = fread(pkt_buf, 1, rec->incl_len, fr->fp);
        if (got < rec->incl_len) {
            return KIRA_PCAP_ERR_TRUNC;
        }
    }

    fr->packet_count++;
    return KIRA_PCAP_OK;
}

int kira_pcap_file_read_close(kira_pcap_file_reader_t *fr) {
    if (!fr) {
        return KIRA_PCAP_ERR_INVAL;
    }
    if (!fr->fp) {
        return KIRA_PCAP_OK;
    }
    int rc = (fclose(fr->fp) == 0) ? KIRA_PCAP_OK : KIRA_PCAP_ERR_IO;
    fr->fp = NULL;
    return rc;
}

/* -------------------------------------------------------------------------- */
/* RFC 1071 Internet Checksum & Ethernet/IPv4/TCP/UDP/ICMP Dissector          */
/* -------------------------------------------------------------------------- */

uint16_t kira_pcap_rfc1071_checksum(const uint8_t *data, size_t len) {
    if (!data || len == 0u) {
        return 0u;
    }

    uint32_t sum = 0u;
    size_t i = 0u;
    while (i + 1u < len) {
        uint16_t word = (uint16_t)(((uint16_t)data[i] << 8) | (uint16_t)data[i + 1u]);
        sum += word;
        i += 2u;
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }

    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xFFFFu);
}

bool kira_pcap_ipv4_checksum_verify(const uint8_t *ip_hdr, size_t ihl_bytes) {
    if (!ip_hdr || ihl_bytes < KIRA_PCAP_IPV4_MIN_HDR_SIZE || (ihl_bytes & 3u) != 0u) {
        return false;
    }
    return kira_pcap_rfc1071_checksum(ip_hdr, ihl_bytes) == 0u;
}

int kira_pcap_dissect_eth(const uint8_t *frame, size_t len,
                          kira_pcap_dissect_t *out) {
    if (!frame || !out) {
        return KIRA_PCAP_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_PCAP_ETH_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    /* 14-byte Ethernet II header */
    memcpy(out->dst_mac, frame + 0, 6);
    memcpy(out->src_mac, frame + 6, 6);
    uint16_t ethertype = rd_u16_be(frame + 12);
    size_t l3_offset = KIRA_PCAP_ETH_HDR_SIZE;

    /* Optional single 802.1Q VLAN tag */
    if (ethertype == KIRA_PCAP_ETHERTYPE_VLAN) {
        if (len < l3_offset + 4u) {
            return KIRA_PCAP_ERR_TRUNC;
        }
        uint16_t tci = rd_u16_be(frame + l3_offset);
        out->has_vlan = true;
        out->vlan_id = (uint16_t)(tci & 0x0FFFu);
        ethertype = rd_u16_be(frame + l3_offset + 2u);
        l3_offset += 4u;
    }

    out->ethertype = ethertype;
    out->payload_offset = l3_offset;
    out->payload_len = len - l3_offset;

    if (ethertype != KIRA_PCAP_ETHERTYPE_IPV4) {
        return KIRA_PCAP_OK;
    }

    /* IPv4 header (20+ bytes) */
    if (len < l3_offset + KIRA_PCAP_IPV4_MIN_HDR_SIZE) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    const uint8_t *ip = frame + l3_offset;
    uint8_t ver = (uint8_t)(ip[0] >> 4);
    uint8_t ihl_words = (uint8_t)(ip[0] & 0x0Fu);
    size_t ihl_bytes = (size_t)ihl_words * 4u;

    if (ver != 4u || ihl_bytes < KIRA_PCAP_IPV4_MIN_HDR_SIZE) {
        return KIRA_PCAP_ERR_BAD_HDR;
    }
    if (len < l3_offset + ihl_bytes) {
        return KIRA_PCAP_ERR_TRUNC;
    }

    uint16_t total_len = rd_u16_be(ip + 2);
    if (total_len < ihl_bytes) {
        return KIRA_PCAP_ERR_BAD_HDR;
    }

    out->has_ipv4       = true;
    out->ip_version     = ver;
    out->ip_ihl_bytes   = (uint8_t)ihl_bytes;
    out->ip_dscp_ecn    = ip[1];
    out->ip_total_len   = total_len;
    out->ip_id          = rd_u16_be(ip + 4);
    out->ip_flags_frag  = rd_u16_be(ip + 6);
    out->ip_ttl         = ip[8];
    out->ip_protocol    = ip[9];
    out->ip_checksum    = rd_u16_be(ip + 10);
    memcpy(out->src_ip, ip + 12, 4);
    memcpy(out->dst_ip, ip + 16, 4);
    out->src_ip_u32     = rd_u32_be(ip + 12);
    out->dst_ip_u32     = rd_u32_be(ip + 16);

    /* Compute expected RFC 1071 checksum with checksum field zeroed */
    uint8_t hdr_copy[60];
    memcpy(hdr_copy, ip, ihl_bytes);
    hdr_copy[10] = 0u;
    hdr_copy[11] = 0u;
    out->ip_checksum_calc  = kira_pcap_rfc1071_checksum(hdr_copy, ihl_bytes);
    out->ip_checksum_valid = kira_pcap_ipv4_checksum_verify(ip, ihl_bytes);

    /* Clamp effective packet end to min(frame_len, l3_offset + ip_total_len) */
    size_t ip_end = l3_offset + (size_t)total_len;
    if (ip_end > len) {
        ip_end = len;
    }

    size_t l4_offset = l3_offset + ihl_bytes;
    size_t l4_avail = (ip_end > l4_offset) ? (ip_end - l4_offset) : 0u;
    out->payload_offset = l4_offset;
    out->payload_len = l4_avail;

    /* Skip L4 dissection on non-initial IPv4 fragments */
    uint16_t frag_offset = (uint16_t)(out->ip_flags_frag & 0x1FFFu);
    if (frag_offset != 0u) {
        return KIRA_PCAP_OK;
    }

    const uint8_t *l4 = frame + l4_offset;

    if (out->ip_protocol == KIRA_PCAP_IPPROTO_TCP) {
        if (l4_avail < KIRA_PCAP_TCP_MIN_HDR_SIZE) {
            return KIRA_PCAP_ERR_TRUNC;
        }
        uint8_t doff_words = (uint8_t)(l4[12] >> 4);
        size_t doff_bytes = (size_t)doff_words * 4u;
        if (doff_bytes < KIRA_PCAP_TCP_MIN_HDR_SIZE) {
            return KIRA_PCAP_ERR_BAD_HDR;
        }
        if (l4_avail < doff_bytes) {
            return KIRA_PCAP_ERR_TRUNC;
        }

        out->has_l4                = true;
        out->src_port              = rd_u16_be(l4 + 0);
        out->dst_port              = rd_u16_be(l4 + 2);
        out->tcp_seq               = rd_u32_be(l4 + 4);
        out->tcp_ack               = rd_u32_be(l4 + 8);
        out->tcp_data_offset_bytes = (uint8_t)doff_bytes;
        out->tcp_flags             = l4[13];
        out->tcp_window            = rd_u16_be(l4 + 14);
        out->tcp_checksum          = rd_u16_be(l4 + 16);
        out->payload_offset        = l4_offset + doff_bytes;
        out->payload_len           = l4_avail - doff_bytes;
    } else if (out->ip_protocol == KIRA_PCAP_IPPROTO_UDP) {
        if (l4_avail < KIRA_PCAP_UDP_HDR_SIZE) {
            return KIRA_PCAP_ERR_TRUNC;
        }
        uint16_t udp_len = rd_u16_be(l4 + 4);
        if (udp_len < KIRA_PCAP_UDP_HDR_SIZE) {
            return KIRA_PCAP_ERR_BAD_HDR;
        }

        out->has_l4         = true;
        out->src_port       = rd_u16_be(l4 + 0);
        out->dst_port       = rd_u16_be(l4 + 2);
        out->udp_length     = udp_len;
        out->udp_checksum   = rd_u16_be(l4 + 6);
        out->payload_offset = l4_offset + KIRA_PCAP_UDP_HDR_SIZE;

        size_t udp_payload = (size_t)udp_len - KIRA_PCAP_UDP_HDR_SIZE;
        size_t avail_after = l4_avail - KIRA_PCAP_UDP_HDR_SIZE;
        out->payload_len    = (udp_payload < avail_after) ? udp_payload : avail_after;
    } else if (out->ip_protocol == KIRA_PCAP_IPPROTO_ICMP) {
        if (l4_avail < KIRA_PCAP_ICMP_MIN_HDR_SIZE) {
            return KIRA_PCAP_ERR_TRUNC;
        }
        out->has_l4         = true;
        out->icmp_type      = l4[0];
        out->icmp_code      = l4[1];
        out->icmp_checksum  = rd_u16_be(l4 + 2);
        out->payload_offset = l4_offset + KIRA_PCAP_ICMP_MIN_HDR_SIZE;
        out->payload_len    = l4_avail - KIRA_PCAP_ICMP_MIN_HDR_SIZE;
    }

    return KIRA_PCAP_OK;
}

/* -------------------------------------------------------------------------- */
/* Formatting & Stream Inspection Helpers                                     */
/* -------------------------------------------------------------------------- */

int kira_pcap_format_ipv4(const uint8_t ip[4], char *buf, size_t buf_sz) {
    if (!ip || !buf || buf_sz < 16u) {
        return KIRA_PCAP_ERR_INVAL;
    }
    int n = snprintf(buf, buf_sz, "%u.%u.%u.%u",
                     (unsigned)ip[0], (unsigned)ip[1],
                     (unsigned)ip[2], (unsigned)ip[3]);
    return (n > 0 && (size_t)n < buf_sz) ? n : KIRA_PCAP_ERR_TRUNC;
}

int kira_pcap_format_mac(const uint8_t mac[6], char *buf, size_t buf_sz) {
    if (!mac || !buf || buf_sz < 18u) {
        return KIRA_PCAP_ERR_INVAL;
    }
    int n = snprintf(buf, buf_sz, "%02x:%02x:%02x:%02x:%02x:%02x",
                     (unsigned)mac[0], (unsigned)mac[1], (unsigned)mac[2],
                     (unsigned)mac[3], (unsigned)mac[4], (unsigned)mac[5]);
    return (n > 0 && (size_t)n < buf_sz) ? n : KIRA_PCAP_ERR_TRUNC;
}

int kira_pcap_format_tcp_flags(uint8_t flags, char *buf, size_t buf_sz) {
    if (!buf || buf_sz == 0u) {
        return KIRA_PCAP_ERR_INVAL;
    }

    static const struct {
        uint8_t     bit;
        const char *name;
    } table[] = {
        { KIRA_PCAP_TCP_CWR, "CWR" },
        { KIRA_PCAP_TCP_ECE, "ECE" },
        { KIRA_PCAP_TCP_URG, "URG" },
        { KIRA_PCAP_TCP_ACK, "ACK" },
        { KIRA_PCAP_TCP_PSH, "PSH" },
        { KIRA_PCAP_TCP_RST, "RST" },
        { KIRA_PCAP_TCP_SYN, "SYN" },
        { KIRA_PCAP_TCP_FIN, "FIN" }
    };

    buf[0] = '\0';
    size_t pos = 0u;
    for (size_t i = 0u; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((flags & table[i].bit) != 0u) {
            int n = snprintf(buf + pos, buf_sz - pos, "%s%s",
                             pos > 0u ? "," : "", table[i].name);
            if (n < 0 || (size_t)n >= buf_sz - pos) {
                return KIRA_PCAP_ERR_TRUNC;
            }
            pos += (size_t)n;
        }
    }

    if (pos == 0u) {
        int n = snprintf(buf, buf_sz, "NONE");
        if (n < 0 || (size_t)n >= buf_sz) {
            return KIRA_PCAP_ERR_TRUNC;
        }
        pos = (size_t)n;
    }
    return (int)pos;
}

int kira_pcap_inspect_buffer(const uint8_t *pcap_buf, size_t pcap_len,
                             kira_pcap_stats_t *stats) {
    if (!pcap_buf || !stats) {
        return KIRA_PCAP_ERR_INVAL;
    }
    memset(stats, 0, sizeof(*stats));

    kira_pcap_reader_t reader;
    int rc = kira_pcap_reader_init(&reader, pcap_buf, pcap_len);
    if (rc < 0) {
        return rc;
    }

    kira_pcap_rec_hdr_t rec;
    const uint8_t *pkt = NULL;
    while ((rc = kira_pcap_reader_next(&reader, &rec, &pkt)) == KIRA_PCAP_OK) {
        stats->total_packets++;
        stats->total_captured_bytes += rec.incl_len;
        stats->total_wire_bytes += rec.orig_len;

        if (reader.hdr.network != KIRA_PCAP_LINKTYPE_ETHERNET) {
            stats->other_packets++;
            continue;
        }

        kira_pcap_dissect_t d;
        int drc = kira_pcap_dissect_eth(pkt, rec.incl_len, &d);
        if (drc < 0) {
            stats->malformed_packets++;
            continue;
        }

        if (!d.has_ipv4) {
            stats->other_packets++;
            continue;
        }

        stats->ipv4_packets++;
        if (!d.ip_checksum_valid) {
            stats->bad_ipv4_checksums++;
        }

        if (d.ip_protocol == KIRA_PCAP_IPPROTO_TCP) {
            stats->tcp_packets++;
        } else if (d.ip_protocol == KIRA_PCAP_IPPROTO_UDP) {
            stats->udp_packets++;
        } else if (d.ip_protocol == KIRA_PCAP_IPPROTO_ICMP) {
            stats->icmp_packets++;
        } else {
            stats->other_packets++;
        }
    }

    return (rc == KIRA_PCAP_ERR_EOF) ? KIRA_PCAP_OK : rc;
}
