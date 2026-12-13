#include "kira_flac_hdr.h"

#include <string.h>

/* =========================================================================
 * Internal endianness and ASCII helpers
 * ========================================================================= */

static uint16_t kira_flac_rd16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t kira_flac_rd24_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static uint64_t kira_flac_rd64_be(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static uint32_t kira_flac_rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void kira_flac_wr16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void kira_flac_wr24_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)(v & 0xFFu);
}

static void kira_flac_wr64_be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static void kira_flac_wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static char kira_flac_ascii_upper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

static bool kira_flac_key_ieq(const uint8_t *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; ++i) {
        if (kira_flac_ascii_upper((char)a[i]) != kira_flac_ascii_upper(b[i])) {
            return false;
        }
    }
    return true;
}

static bool kira_flac_valid_vorbis_key(const uint8_t *key, size_t len) {
    if (len == 0u) {
        return false;
    }
    /* Vorbis I comment spec: printable ASCII 0x20..0x7D excluding '=' (0x3D) */
    for (size_t i = 0; i < len; ++i) {
        uint8_t ch = key[i];
        if (ch < 0x20u || ch > 0x7Du || ch == '=') {
            return false;
        }
    }
    return true;
}

static void kira_flac_copy_cstr(char *dst, size_t dst_cap,
                                const uint8_t *src, size_t src_len) {
    if (dst_cap == 0u) {
        return;
    }
    size_t n = src_len < (dst_cap - 1u) ? src_len : (dst_cap - 1u);
    if (n > 0u) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

/* =========================================================================
 * Diagnostics
 * ========================================================================= */

const char *kira_flac_status_str(kira_flac_status_t status) {
    switch (status) {
        case KIRA_FLAC_OK:                     return "OK";
        case KIRA_FLAC_ERR_INVALID_ARG:        return "INVALID_ARG";
        case KIRA_FLAC_ERR_BUFFER_TOO_SMALL:   return "BUFFER_TOO_SMALL";
        case KIRA_FLAC_ERR_BAD_MAGIC:          return "BAD_MAGIC";
        case KIRA_FLAC_ERR_TRUNCATED:          return "TRUNCATED";
        case KIRA_FLAC_ERR_BAD_BLOCK_TYPE:     return "BAD_BLOCK_TYPE";
        case KIRA_FLAC_ERR_BAD_STREAMINFO:     return "BAD_STREAMINFO";
        case KIRA_FLAC_ERR_BAD_VORBIS_COMMENT: return "BAD_VORBIS_COMMENT";
        case KIRA_FLAC_ERR_NOT_FOUND:          return "NOT_FOUND";
        case KIRA_FLAC_ERR_TOO_LARGE:          return "TOO_LARGE";
        case KIRA_FLAC_ERR_NO_STREAMINFO:      return "NO_STREAMINFO";
        default:                               return "UNKNOWN";
    }
}

const char *kira_flac_block_type_str(uint8_t block_type) {
    switch (block_type) {
        case KIRA_FLAC_BLOCK_STREAMINFO:     return "STREAMINFO";
        case KIRA_FLAC_BLOCK_PADDING:        return "PADDING";
        case KIRA_FLAC_BLOCK_APPLICATION:    return "APPLICATION";
        case KIRA_FLAC_BLOCK_SEEKTABLE:      return "SEEKTABLE";
        case KIRA_FLAC_BLOCK_VORBIS_COMMENT: return "VORBIS_COMMENT";
        case KIRA_FLAC_BLOCK_CUESHEET:       return "CUESHEET";
        case KIRA_FLAC_BLOCK_PICTURE:        return "PICTURE";
        case KIRA_FLAC_BLOCK_INVALID:        return "INVALID";
        default:                             return "RESERVED";
    }
}

/* =========================================================================
 * Magic & 4-byte metadata block header
 * ========================================================================= */

bool kira_flac_check_magic(const uint8_t *buf, size_t len) {
    if (!buf || len < KIRA_FLAC_MAGIC_SIZE) {
        return false;
    }
    return buf[0] == 'f' && buf[1] == 'L' && buf[2] == 'a' && buf[3] == 'C';
}

kira_flac_status_t kira_flac_parse_block_hdr(const uint8_t *buf, size_t len,
                                             kira_flac_block_hdr_t *out) {
    if (!buf || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (len < KIRA_FLAC_BLOCK_HDR_SIZE) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }
    uint8_t b0 = buf[0];
    uint8_t block_type = (uint8_t)(b0 & 0x7Fu);
    if (block_type == KIRA_FLAC_BLOCK_INVALID) {
        return KIRA_FLAC_ERR_BAD_BLOCK_TYPE;
    }
    out->last_block = (b0 & 0x80u) != 0u;
    out->block_type = block_type;
    out->length = kira_flac_rd24_be(buf + 1);
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_encode_block_hdr(const kira_flac_block_hdr_t *hdr,
                                              uint8_t out[KIRA_FLAC_BLOCK_HDR_SIZE]) {
    if (!hdr || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (hdr->block_type >= KIRA_FLAC_BLOCK_INVALID) {
        return KIRA_FLAC_ERR_BAD_BLOCK_TYPE;
    }
    if (hdr->length > KIRA_FLAC_MAX_BLOCK_LEN) {
        return KIRA_FLAC_ERR_TOO_LARGE;
    }
    out[0] = (uint8_t)((hdr->last_block ? 0x80u : 0x00u) | (hdr->block_type & 0x7Fu));
    kira_flac_wr24_be(out + 1, hdr->length);
    return KIRA_FLAC_OK;
}

/* =========================================================================
 * Metadata block walker
 * ========================================================================= */

kira_flac_status_t kira_flac_walker_init(kira_flac_walker_t *walker,
                                         const uint8_t *buf, size_t len) {
    if (!walker || !buf) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (!kira_flac_check_magic(buf, len)) {
        return KIRA_FLAC_ERR_BAD_MAGIC;
    }
    walker->buf = buf;
    walker->len = len;
    walker->pos = KIRA_FLAC_MAGIC_SIZE;
    walker->done = false;
    walker->block_index = 0u;
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_walker_next(kira_flac_walker_t *walker,
                                         kira_flac_block_t *out_block) {
    if (!walker || !out_block || !walker->buf) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (walker->done) {
        return KIRA_FLAC_ERR_NOT_FOUND;
    }
    if (walker->pos > walker->len ||
        walker->len - walker->pos < KIRA_FLAC_BLOCK_HDR_SIZE) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }

    kira_flac_block_hdr_t hdr;
    kira_flac_status_t st = kira_flac_parse_block_hdr(
        walker->buf + walker->pos, walker->len - walker->pos, &hdr);
    if (st != KIRA_FLAC_OK) {
        return st;
    }

    size_t payload_offset = walker->pos + KIRA_FLAC_BLOCK_HDR_SIZE;
    if ((size_t)hdr.length > walker->len - payload_offset) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }

    out_block->hdr = hdr;
    out_block->offset = walker->pos;
    out_block->data = walker->buf + payload_offset;

    walker->pos = payload_offset + (size_t)hdr.length;
    walker->block_index += 1u;
    if (hdr.last_block) {
        walker->done = true;
    }
    return KIRA_FLAC_OK;
}

/* =========================================================================
 * STREAMINFO (block type 0, exact 34 bytes)
 * ========================================================================= */

uint64_t kira_flac_compute_duration_ms(uint64_t total_samples, uint32_t sample_rate) {
    if (sample_rate == 0u || total_samples == 0u) {
        return 0u;
    }
    uint64_t sr = (uint64_t)sample_rate;
    uint64_t whole_sec = total_samples / sr;
    uint64_t rem_samples = total_samples % sr;
    return whole_sec * 1000ULL + (rem_samples * 1000ULL) / sr;
}

static kira_flac_status_t kira_flac_validate_streaminfo(const kira_flac_streaminfo_t *info) {
    if (!info) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (info->min_blocksize < KIRA_FLAC_MIN_BLOCKSIZE ||
        info->max_blocksize < KIRA_FLAC_MIN_BLOCKSIZE ||
        info->min_blocksize > info->max_blocksize) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->min_framesize > KIRA_FLAC_MAX_FRAMESIZE ||
        info->max_framesize > KIRA_FLAC_MAX_FRAMESIZE) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->min_framesize != 0u && info->max_framesize != 0u &&
        info->min_framesize > info->max_framesize) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->sample_rate == 0u || info->sample_rate > KIRA_FLAC_MAX_SAMPLE_RATE) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->channels < KIRA_FLAC_MIN_CHANNELS ||
        info->channels > KIRA_FLAC_MAX_CHANNELS) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->bits_per_sample < KIRA_FLAC_MIN_BPS ||
        info->bits_per_sample > KIRA_FLAC_MAX_BPS) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    if (info->total_samples > KIRA_FLAC_MAX_TOTAL_SAMPLES) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_decode_streaminfo(const uint8_t *buf, size_t len,
                                               kira_flac_streaminfo_t *out) {
    if (!buf || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (len != KIRA_FLAC_STREAMINFO_SIZE) {
        return KIRA_FLAC_ERR_BAD_STREAMINFO;
    }

    kira_flac_streaminfo_t info;
    memset(&info, 0, sizeof(info));

    info.min_blocksize = kira_flac_rd16_be(buf + 0);
    info.max_blocksize = kira_flac_rd16_be(buf + 2);
    info.min_framesize = kira_flac_rd24_be(buf + 4);
    info.max_framesize = kira_flac_rd24_be(buf + 7);

    uint64_t packed = kira_flac_rd64_be(buf + 10);
    info.sample_rate     = (uint32_t)((packed >> 44) & 0xFFFFFu);
    info.channels        = (uint8_t)(((packed >> 41) & 0x07u) + 1u);
    info.bits_per_sample = (uint8_t)(((packed >> 36) & 0x1Fu) + 1u);
    info.total_samples   = packed & KIRA_FLAC_MAX_TOTAL_SAMPLES;
    info.duration_ms     = kira_flac_compute_duration_ms(info.total_samples, info.sample_rate);

    memcpy(info.md5, buf + 18, KIRA_FLAC_MD5_SIZE);

    kira_flac_status_t st = kira_flac_validate_streaminfo(&info);
    if (st != KIRA_FLAC_OK) {
        return st;
    }

    *out = info;
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_encode_streaminfo(const kira_flac_streaminfo_t *info,
                                               uint8_t out[KIRA_FLAC_STREAMINFO_SIZE]) {
    if (!info || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    kira_flac_status_t st = kira_flac_validate_streaminfo(info);
    if (st != KIRA_FLAC_OK) {
        return st;
    }

    kira_flac_wr16_be(out + 0, info->min_blocksize);
    kira_flac_wr16_be(out + 2, info->max_blocksize);
    kira_flac_wr24_be(out + 4, info->min_framesize);
    kira_flac_wr24_be(out + 7, info->max_framesize);

    uint64_t packed =
        ((uint64_t)(info->sample_rate & 0xFFFFFu) << 44) |
        ((uint64_t)((uint32_t)(info->channels - 1u) & 0x07u) << 41) |
        ((uint64_t)((uint32_t)(info->bits_per_sample - 1u) & 0x1Fu) << 36) |
        (info->total_samples & KIRA_FLAC_MAX_TOTAL_SAMPLES);
    kira_flac_wr64_be(out + 10, packed);

    memcpy(out + 18, info->md5, KIRA_FLAC_MD5_SIZE);
    return KIRA_FLAC_OK;
}

/* =========================================================================
 * VORBIS_COMMENT (block type 4, little-endian 32-bit lengths)
 * ========================================================================= */

kira_flac_status_t kira_flac_decode_vorbis_comment(const uint8_t *buf, size_t len,
                                                   kira_flac_vorbis_comment_t *out) {
    if (!buf || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (len < 8u) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }

    kira_flac_vorbis_comment_t vc;
    memset(&vc, 0, sizeof(vc));

    size_t pos = 0u;
    uint32_t vendor_len = kira_flac_rd32_le(buf + pos);
    pos += 4u;

    if ((size_t)vendor_len > len - pos) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }
    vc.vendor_len = vendor_len;
    kira_flac_copy_cstr(vc.vendor, sizeof(vc.vendor), buf + pos, (size_t)vendor_len);
    pos += (size_t)vendor_len;

    if (len - pos < 4u) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }
    uint32_t count = kira_flac_rd32_le(buf + pos);
    pos += 4u;
    vc.comment_count = count;

    for (uint32_t i = 0u; i < count; ++i) {
        if (len - pos < 4u) {
            return KIRA_FLAC_ERR_TRUNCATED;
        }
        uint32_t item_len = kira_flac_rd32_le(buf + pos);
        pos += 4u;
        if ((size_t)item_len > len - pos) {
            return KIRA_FLAC_ERR_TRUNCATED;
        }

        const uint8_t *entry = buf + pos;
        const uint8_t *eq = (const uint8_t *)memchr(entry, '=', (size_t)item_len);
        if (!eq) {
            return KIRA_FLAC_ERR_BAD_VORBIS_COMMENT;
        }
        size_t key_len = (size_t)(eq - entry);
        if (!kira_flac_valid_vorbis_key(entry, key_len)) {
            return KIRA_FLAC_ERR_BAD_VORBIS_COMMENT;
        }
        const uint8_t *val = eq + 1;
        size_t val_len = (size_t)item_len - key_len - 1u;

        if (!vc.has_title && kira_flac_key_ieq(entry, key_len, "TITLE")) {
            kira_flac_copy_cstr(vc.title, sizeof(vc.title), val, val_len);
            vc.has_title = true;
        } else if (!vc.has_artist && kira_flac_key_ieq(entry, key_len, "ARTIST")) {
            kira_flac_copy_cstr(vc.artist, sizeof(vc.artist), val, val_len);
            vc.has_artist = true;
        } else if (!vc.has_album && kira_flac_key_ieq(entry, key_len, "ALBUM")) {
            kira_flac_copy_cstr(vc.album, sizeof(vc.album), val, val_len);
            vc.has_album = true;
        }

        pos += (size_t)item_len;
    }

    *out = vc;
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_vorbis_find_tag(const uint8_t *buf, size_t len,
                                             const char *key,
                                             char *out_val, size_t out_val_cap,
                                             size_t *out_val_len) {
    if (!buf || !key || key[0] == '\0') {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (out_val && out_val_cap == 0u) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (len < 8u) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }

    size_t pos = 0u;
    uint32_t vendor_len = kira_flac_rd32_le(buf + pos);
    pos += 4u;
    if ((size_t)vendor_len > len - pos) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }
    pos += (size_t)vendor_len;

    if (len - pos < 4u) {
        return KIRA_FLAC_ERR_TRUNCATED;
    }
    uint32_t count = kira_flac_rd32_le(buf + pos);
    pos += 4u;

    for (uint32_t i = 0u; i < count; ++i) {
        if (len - pos < 4u) {
            return KIRA_FLAC_ERR_TRUNCATED;
        }
        uint32_t item_len = kira_flac_rd32_le(buf + pos);
        pos += 4u;
        if ((size_t)item_len > len - pos) {
            return KIRA_FLAC_ERR_TRUNCATED;
        }

        const uint8_t *entry = buf + pos;
        const uint8_t *eq = (const uint8_t *)memchr(entry, '=', (size_t)item_len);
        if (!eq) {
            return KIRA_FLAC_ERR_BAD_VORBIS_COMMENT;
        }
        size_t key_len = (size_t)(eq - entry);
        if (!kira_flac_valid_vorbis_key(entry, key_len)) {
            return KIRA_FLAC_ERR_BAD_VORBIS_COMMENT;
        }

        if (kira_flac_key_ieq(entry, key_len, key)) {
            const uint8_t *val = eq + 1;
            size_t val_len = (size_t)item_len - key_len - 1u;
            if (out_val_len) {
                *out_val_len = val_len;
            }
            if (out_val) {
                if (val_len + 1u > out_val_cap) {
                    return KIRA_FLAC_ERR_BUFFER_TOO_SMALL;
                }
                if (val_len > 0u) {
                    memcpy(out_val, val, val_len);
                }
                out_val[val_len] = '\0';
            }
            return KIRA_FLAC_OK;
        }

        pos += (size_t)item_len;
    }

    return KIRA_FLAC_ERR_NOT_FOUND;
}

kira_flac_status_t kira_flac_encode_vorbis_comment(const char *vendor,
                                                   const kira_flac_tag_kv_t *tags,
                                                   size_t tag_count,
                                                   uint8_t *out, size_t out_cap,
                                                   size_t *out_len) {
    if (!out || !out_len) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (tag_count > 0u && !tags) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }

    const char *v = vendor ? vendor : "";
    size_t v_len = strlen(v);
    if (v_len > KIRA_FLAC_MAX_BLOCK_LEN) {
        return KIRA_FLAC_ERR_TOO_LARGE;
    }

    size_t needed = 4u + v_len + 4u;
    for (size_t i = 0u; i < tag_count; ++i) {
        if (!tags[i].key || !tags[i].value) {
            return KIRA_FLAC_ERR_INVALID_ARG;
        }
        size_t k_len = strlen(tags[i].key);
        size_t val_len = strlen(tags[i].value);
        if (!kira_flac_valid_vorbis_key((const uint8_t *)tags[i].key, k_len)) {
            return KIRA_FLAC_ERR_BAD_VORBIS_COMMENT;
        }
        size_t entry_len = k_len + 1u + val_len;
        if (entry_len > KIRA_FLAC_MAX_BLOCK_LEN ||
            needed + 4u + entry_len > KIRA_FLAC_MAX_BLOCK_LEN) {
            return KIRA_FLAC_ERR_TOO_LARGE;
        }
        needed += 4u + entry_len;
    }

    if (needed > out_cap) {
        return KIRA_FLAC_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0u;
    kira_flac_wr32_le(out + pos, (uint32_t)v_len);
    pos += 4u;
    if (v_len > 0u) {
        memcpy(out + pos, v, v_len);
        pos += v_len;
    }

    kira_flac_wr32_le(out + pos, (uint32_t)tag_count);
    pos += 4u;

    for (size_t i = 0u; i < tag_count; ++i) {
        size_t k_len = strlen(tags[i].key);
        size_t val_len = strlen(tags[i].value);
        uint32_t entry_len = (uint32_t)(k_len + 1u + val_len);

        kira_flac_wr32_le(out + pos, entry_len);
        pos += 4u;
        memcpy(out + pos, tags[i].key, k_len);
        pos += k_len;
        out[pos++] = '=';
        if (val_len > 0u) {
            memcpy(out + pos, tags[i].value, val_len);
            pos += val_len;
        }
    }

    *out_len = pos;
    return KIRA_FLAC_OK;
}

/* =========================================================================
 * Full FLAC header builder & inspector
 * ========================================================================= */

kira_flac_status_t kira_flac_build_header(const kira_flac_streaminfo_t *info,
                                          const char *vendor,
                                          const kira_flac_tag_kv_t *tags,
                                          size_t tag_count,
                                          uint32_t padding_len,
                                          uint8_t *out, size_t out_cap,
                                          size_t *out_len) {
    if (!info || !out || !out_len) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }
    if (padding_len > KIRA_FLAC_MAX_BLOCK_LEN) {
        return KIRA_FLAC_ERR_TOO_LARGE;
    }

    bool include_vc = (vendor != NULL) || (tag_count > 0u);
    bool include_pad = (padding_len > 0u);

    size_t pos = 0u;
    size_t base_needed = KIRA_FLAC_MAGIC_SIZE + KIRA_FLAC_BLOCK_HDR_SIZE +
                         KIRA_FLAC_STREAMINFO_SIZE;
    if (base_needed > out_cap) {
        return KIRA_FLAC_ERR_BUFFER_TOO_SMALL;
    }

    /* 1. "fLaC" stream marker */
    memcpy(out + pos, KIRA_FLAC_MAGIC, KIRA_FLAC_MAGIC_SIZE);
    pos += KIRA_FLAC_MAGIC_SIZE;

    /* 2. Mandatory STREAMINFO block (type 0, must be first) */
    uint8_t si_payload[KIRA_FLAC_STREAMINFO_SIZE];
    kira_flac_status_t st = kira_flac_encode_streaminfo(info, si_payload);
    if (st != KIRA_FLAC_OK) {
        return st;
    }

    kira_flac_block_hdr_t si_hdr;
    si_hdr.last_block = (!include_vc && !include_pad);
    si_hdr.block_type = KIRA_FLAC_BLOCK_STREAMINFO;
    si_hdr.length = KIRA_FLAC_STREAMINFO_SIZE;
    st = kira_flac_encode_block_hdr(&si_hdr, out + pos);
    if (st != KIRA_FLAC_OK) {
        return st;
    }
    pos += KIRA_FLAC_BLOCK_HDR_SIZE;
    memcpy(out + pos, si_payload, KIRA_FLAC_STREAMINFO_SIZE);
    pos += KIRA_FLAC_STREAMINFO_SIZE;

    /* 3. Optional VORBIS_COMMENT block (type 4) */
    if (include_vc) {
        if (out_cap - pos < KIRA_FLAC_BLOCK_HDR_SIZE) {
            return KIRA_FLAC_ERR_BUFFER_TOO_SMALL;
        }
        size_t vc_hdr_pos = pos;
        pos += KIRA_FLAC_BLOCK_HDR_SIZE;

        size_t vc_len = 0u;
        st = kira_flac_encode_vorbis_comment(vendor, tags, tag_count,
                                             out + pos, out_cap - pos, &vc_len);
        if (st != KIRA_FLAC_OK) {
            return st;
        }
        if (vc_len > KIRA_FLAC_MAX_BLOCK_LEN) {
            return KIRA_FLAC_ERR_TOO_LARGE;
        }

        kira_flac_block_hdr_t vc_hdr;
        vc_hdr.last_block = !include_pad;
        vc_hdr.block_type = KIRA_FLAC_BLOCK_VORBIS_COMMENT;
        vc_hdr.length = (uint32_t)vc_len;
        st = kira_flac_encode_block_hdr(&vc_hdr, out + vc_hdr_pos);
        if (st != KIRA_FLAC_OK) {
            return st;
        }
        pos += vc_len;
    }

    /* 4. Optional PADDING block (type 1, zero-filled) */
    if (include_pad) {
        size_t pad_total = KIRA_FLAC_BLOCK_HDR_SIZE + (size_t)padding_len;
        if (pad_total > out_cap - pos) {
            return KIRA_FLAC_ERR_BUFFER_TOO_SMALL;
        }
        kira_flac_block_hdr_t pad_hdr;
        pad_hdr.last_block = true;
        pad_hdr.block_type = KIRA_FLAC_BLOCK_PADDING;
        pad_hdr.length = padding_len;
        st = kira_flac_encode_block_hdr(&pad_hdr, out + pos);
        if (st != KIRA_FLAC_OK) {
            return st;
        }
        pos += KIRA_FLAC_BLOCK_HDR_SIZE;
        memset(out + pos, 0, (size_t)padding_len);
        pos += (size_t)padding_len;
    }

    *out_len = pos;
    return KIRA_FLAC_OK;
}

kira_flac_status_t kira_flac_inspect_stream(const uint8_t *buf, size_t len,
                                            kira_flac_metadata_t *out) {
    if (!buf || !out) {
        return KIRA_FLAC_ERR_INVALID_ARG;
    }

    kira_flac_metadata_t meta;
    memset(&meta, 0, sizeof(meta));

    kira_flac_walker_t walker;
    kira_flac_status_t st = kira_flac_walker_init(&walker, buf, len);
    if (st != KIRA_FLAC_OK) {
        return st;
    }

    kira_flac_block_t blk;
    while ((st = kira_flac_walker_next(&walker, &blk)) == KIRA_FLAC_OK) {
        /* RFC 9639: STREAMINFO must be the very first metadata block */
        if (meta.block_count == 0u &&
            blk.hdr.block_type != KIRA_FLAC_BLOCK_STREAMINFO) {
            return KIRA_FLAC_ERR_NO_STREAMINFO;
        }

        if (blk.hdr.block_type == KIRA_FLAC_BLOCK_STREAMINFO) {
            if (meta.has_streaminfo) {
                return KIRA_FLAC_ERR_BAD_STREAMINFO;
            }
            st = kira_flac_decode_streaminfo(blk.data, blk.hdr.length,
                                             &meta.streaminfo);
            if (st != KIRA_FLAC_OK) {
                return st;
            }
            meta.has_streaminfo = true;
        } else if (blk.hdr.block_type == KIRA_FLAC_BLOCK_VORBIS_COMMENT) {
            if (!meta.has_vorbis_comment) {
                st = kira_flac_decode_vorbis_comment(blk.data, blk.hdr.length,
                                                     &meta.vorbis_comment);
                if (st != KIRA_FLAC_OK) {
                    return st;
                }
                meta.has_vorbis_comment = true;
            }
        }

        meta.block_count += 1u;
    }

    if (st != KIRA_FLAC_ERR_NOT_FOUND) {
        return st;
    }
    if (!meta.has_streaminfo) {
        return KIRA_FLAC_ERR_NO_STREAMINFO;
    }

    meta.audio_frames_offset = walker.pos;
    *out = meta;
    return KIRA_FLAC_OK;
}
