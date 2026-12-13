#include "kira_mp4_box.h"

#include <string.h>

/* =========================================================================
 * Big-Endian Read / Write Helpers
 * ========================================================================= */

static uint32_t kira_mp4_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint64_t kira_mp4_be64(const uint8_t *p) {
    return ((uint64_t)kira_mp4_be32(p) << 32) |
           ((uint64_t)kira_mp4_be32(p + 4));
}

static void kira_mp4_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void kira_mp4_put_be64(uint8_t *p, uint64_t v) {
    kira_mp4_put_be32(p,     (uint32_t)(v >> 32));
    kira_mp4_put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

/* Overflow-safe duration -> milliseconds conversion */
static uint64_t kira_mp4_calc_duration_ms(uint64_t duration, uint32_t timescale) {
    if (timescale == 0u) {
        return 0u;
    }
    uint64_t ts = (uint64_t)timescale;
    uint64_t whole_sec = duration / ts;
    uint64_t rem_ticks = duration % ts;
    uint64_t whole_ms = whole_sec * 1000u;
    uint64_t frac_ms;
    /* Avoid rem_ticks * 1000 overflow when timescale > UINT64_MAX / 1000 (not possible for uint32_t) */
    frac_ms = (rem_ticks * 1000u) / ts;
    return whole_ms + frac_ms;
}

/* =========================================================================
 * Public Utilities
 * ========================================================================= */

void kira_mp4_fourcc_to_str(uint32_t fourcc, char out[5]) {
    if (out == NULL) {
        return;
    }
    out[0] = (char)((fourcc >> 24) & 0xFFu);
    out[1] = (char)((fourcc >> 16) & 0xFFu);
    out[2] = (char)((fourcc >> 8)  & 0xFFu);
    out[3] = (char)(fourcc & 0xFFu);
    out[4] = '\0';
}

const char *kira_mp4_strerror(kira_mp4_status_t status) {
    switch (status) {
        case KIRA_MP4_OK:                   return "OK";
        case KIRA_MP4_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_MP4_ERR_TRUNCATED:        return "truncated box or buffer";
        case KIRA_MP4_ERR_CORRUPT_BOX:      return "corrupt box structure";
        case KIRA_MP4_ERR_MAX_DEPTH:        return "maximum box nesting depth exceeded";
        case KIRA_MP4_ERR_UNSUPPORTED_VER:  return "unsupported FullBox version";
        case KIRA_MP4_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
        case KIRA_MP4_ERR_CALLBACK_STOP:    return "traversal stopped by callback";
        default:                            return "unknown error";
    }
}

bool kira_mp4_is_container(uint32_t type) {
    switch (type) {
        case KIRA_MP4_BOX_MOOV:
        case KIRA_MP4_BOX_TRAK:
        case KIRA_MP4_BOX_MDIA:
        case KIRA_MP4_BOX_MINF:
        case KIRA_MP4_BOX_STBL:
        case KIRA_MP4_BOX_EDTS:
        case KIRA_MP4_BOX_DINF:
        case KIRA_MP4_BOX_UDTA:
        case KIRA_MP4_BOX_MOOF:
        case KIRA_MP4_BOX_TRAF:
        case KIRA_MP4_BOX_MVEX:
            return true;
        default:
            return false;
    }
}

/* =========================================================================
 * Box Header Parser & Recursive Tree Walker
 * ========================================================================= */

kira_mp4_status_t kira_mp4_parse_box_header(const uint8_t *buf,
                                            size_t len,
                                            size_t base_offset,
                                            uint32_t depth,
                                            kira_mp4_box_view_t *out_view) {
    if (buf == NULL || out_view == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (len < KIRA_MP4_HEADER_SIZE_32) {
        return KIRA_MP4_ERR_TRUNCATED;
    }

    memset(out_view, 0, sizeof(*out_view));

    uint32_t size32 = kira_mp4_be32(buf);
    uint32_t type   = kira_mp4_be32(buf + 4);
    uint64_t total_size = 0u;
    size_t   hdr_size   = KIRA_MP4_HEADER_SIZE_32;
    bool     is_large   = false;
    bool     is_eof     = false;

    if (size32 == 1u) {
        /* 64-bit largesize */
        if (len < KIRA_MP4_HEADER_SIZE_64) {
            return KIRA_MP4_ERR_TRUNCATED;
        }
        total_size = kira_mp4_be64(buf + 8);
        hdr_size   = KIRA_MP4_HEADER_SIZE_64;
        is_large   = true;
        if (total_size < (uint64_t)hdr_size) {
            return KIRA_MP4_ERR_CORRUPT_BOX;
        }
    } else if (size32 == 0u) {
        /* Box extends to end of enclosing container / EOF */
        total_size = (uint64_t)len;
        is_eof     = true;
    } else {
        if (size32 < KIRA_MP4_HEADER_SIZE_32) {
            return KIRA_MP4_ERR_CORRUPT_BOX;
        }
        total_size = (uint64_t)size32;
    }

    /* Check total box size against available bytes in enclosing container */
    if (total_size > (uint64_t)len) {
        return KIRA_MP4_ERR_TRUNCATED;
    }

    /* Handle extended UUID box type */
    bool has_uuid = false;
    if (type == KIRA_MP4_BOX_UUID) {
        if (total_size < (uint64_t)(hdr_size + KIRA_MP4_UUID_SIZE)) {
            return KIRA_MP4_ERR_CORRUPT_BOX;
        }
        memcpy(out_view->uuid, buf + hdr_size, KIRA_MP4_UUID_SIZE);
        hdr_size += KIRA_MP4_UUID_SIZE;
        has_uuid = true;
    }

    out_view->type         = type;
    out_view->offset       = base_offset;
    out_view->size         = total_size;
    out_view->header_size  = hdr_size;
    out_view->payload      = buf + hdr_size;
    out_view->payload_size = (size_t)(total_size - (uint64_t)hdr_size);
    out_view->depth        = depth;
    out_view->is_largesize = is_large;
    out_view->is_to_eof    = is_eof;
    out_view->is_container = kira_mp4_is_container(type);
    out_view->has_uuid     = has_uuid;

    return KIRA_MP4_OK;
}

static kira_mp4_status_t kira_mp4_walk_range(const uint8_t *buf,
                                             size_t len,
                                             size_t base_offset,
                                             uint32_t depth,
                                             kira_mp4_box_cb cb,
                                             void *user_ctx) {
    if (depth > KIRA_MP4_MAX_DEPTH) {
        return KIRA_MP4_ERR_MAX_DEPTH;
    }

    size_t pos = 0u;
    while (pos < len) {
        size_t remaining = len - pos;
        kira_mp4_box_view_t view;
        kira_mp4_status_t st = kira_mp4_parse_box_header(
            buf + pos, remaining, base_offset + pos, depth, &view);
        if (st != KIRA_MP4_OK) {
            return st;
        }

        if (cb != NULL) {
            st = cb(&view, user_ctx);
            if (st != KIRA_MP4_OK) {
                return st;
            }
        }

        if (view.is_container && view.payload_size > 0u) {
            st = kira_mp4_walk_range(view.payload,
                                     view.payload_size,
                                     view.offset + view.header_size,
                                     depth + 1u,
                                     cb,
                                     user_ctx);
            if (st != KIRA_MP4_OK) {
                return st;
            }
        }

        /* Advance safely; view.size <= remaining is guaranteed by parse_box_header */
        pos += (size_t)view.size;
    }

    return KIRA_MP4_OK;
}

kira_mp4_status_t kira_mp4_walk(const uint8_t *buf,
                                size_t len,
                                kira_mp4_box_cb cb,
                                void *user_ctx) {
    if (buf == NULL && len > 0u) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (len == 0u) {
        return KIRA_MP4_ERR_TRUNCATED;
    }
    return kira_mp4_walk_range(buf, len, 0u, 0u, cb, user_ctx);
}

/* =========================================================================
 * Individual Box Decoders (ftyp, mvhd, tkhd)
 * ========================================================================= */

kira_mp4_status_t kira_mp4_decode_ftyp(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_ftyp_t *out_ftyp) {
    if (payload == NULL || out_ftyp == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (payload_size < KIRA_MP4_FTYP_MIN_PAYLOAD) {
        return KIRA_MP4_ERR_TRUNCATED;
    }
    size_t compat_bytes = payload_size - KIRA_MP4_FTYP_MIN_PAYLOAD;
    if ((compat_bytes % 4u) != 0u) {
        return KIRA_MP4_ERR_CORRUPT_BOX;
    }

    memset(out_ftyp, 0, sizeof(*out_ftyp));
    out_ftyp->present       = true;
    out_ftyp->major_brand   = kira_mp4_be32(payload);
    out_ftyp->minor_version = kira_mp4_be32(payload + 4);

    size_t count = compat_bytes / 4u;
    out_ftyp->compat_brand_count = count;
    size_t to_store = (count < KIRA_MP4_MAX_COMPAT_BRANDS)
                          ? count
                          : KIRA_MP4_MAX_COMPAT_BRANDS;
    for (size_t i = 0u; i < to_store; ++i) {
        out_ftyp->compat_brands[i] = kira_mp4_be32(payload + 8u + i * 4u);
    }
    out_ftyp->compat_brand_stored = to_store;

    return KIRA_MP4_OK;
}

kira_mp4_status_t kira_mp4_decode_mvhd(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_mvhd_t *out_mvhd) {
    if (payload == NULL || out_mvhd == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (payload_size < 4u) {
        return KIRA_MP4_ERR_TRUNCATED;
    }

    uint8_t  version = payload[0];
    uint32_t flags   = ((uint32_t)payload[1] << 16) |
                       ((uint32_t)payload[2] << 8)  |
                       ((uint32_t)payload[3]);

    uint64_t creation_time     = 0u;
    uint64_t modification_time = 0u;
    uint32_t timescale         = 0u;
    uint64_t duration          = 0u;
    uint32_t next_track_id     = 0u;

    if (version == 0u) {
        if (payload_size < KIRA_MP4_MVHD_V0_PAYLOAD) {
            return KIRA_MP4_ERR_TRUNCATED;
        }
        creation_time     = (uint64_t)kira_mp4_be32(payload + 4u);
        modification_time = (uint64_t)kira_mp4_be32(payload + 8u);
        timescale         = kira_mp4_be32(payload + 12u);
        duration          = (uint64_t)kira_mp4_be32(payload + 16u);
        next_track_id     = kira_mp4_be32(payload + 96u);
    } else if (version == 1u) {
        if (payload_size < KIRA_MP4_MVHD_V1_PAYLOAD) {
            return KIRA_MP4_ERR_TRUNCATED;
        }
        creation_time     = kira_mp4_be64(payload + 4u);
        modification_time = kira_mp4_be64(payload + 12u);
        timescale         = kira_mp4_be32(payload + 20u);
        duration          = kira_mp4_be64(payload + 24u);
        next_track_id     = kira_mp4_be32(payload + 108u);
    } else {
        return KIRA_MP4_ERR_UNSUPPORTED_VER;
    }

    if (timescale == 0u) {
        return KIRA_MP4_ERR_CORRUPT_BOX;
    }

    memset(out_mvhd, 0, sizeof(*out_mvhd));
    out_mvhd->present           = true;
    out_mvhd->version           = version;
    out_mvhd->flags             = flags;
    out_mvhd->creation_time     = creation_time;
    out_mvhd->modification_time = modification_time;
    out_mvhd->timescale         = timescale;
    out_mvhd->duration          = duration;
    out_mvhd->duration_ms       = kira_mp4_calc_duration_ms(duration, timescale);
    out_mvhd->next_track_id     = next_track_id;

    return KIRA_MP4_OK;
}

kira_mp4_status_t kira_mp4_decode_tkhd(const uint8_t *payload,
                                       size_t payload_size,
                                       kira_mp4_tkhd_t *out_tkhd) {
    if (payload == NULL || out_tkhd == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (payload_size < 4u) {
        return KIRA_MP4_ERR_TRUNCATED;
    }

    uint8_t  version = payload[0];
    uint32_t flags   = ((uint32_t)payload[1] << 16) |
                       ((uint32_t)payload[2] << 8)  |
                       ((uint32_t)payload[3]);

    uint64_t creation_time     = 0u;
    uint64_t modification_time = 0u;
    uint32_t track_id          = 0u;
    uint64_t duration          = 0u;
    uint32_t width_fp16        = 0u;
    uint32_t height_fp16       = 0u;

    if (version == 0u) {
        if (payload_size < KIRA_MP4_TKHD_V0_PAYLOAD) {
            return KIRA_MP4_ERR_TRUNCATED;
        }
        creation_time     = (uint64_t)kira_mp4_be32(payload + 4u);
        modification_time = (uint64_t)kira_mp4_be32(payload + 8u);
        track_id          = kira_mp4_be32(payload + 12u);
        duration          = (uint64_t)kira_mp4_be32(payload + 20u);
        width_fp16        = kira_mp4_be32(payload + 76u);
        height_fp16       = kira_mp4_be32(payload + 80u);
    } else if (version == 1u) {
        if (payload_size < KIRA_MP4_TKHD_V1_PAYLOAD) {
            return KIRA_MP4_ERR_TRUNCATED;
        }
        creation_time     = kira_mp4_be64(payload + 4u);
        modification_time = kira_mp4_be64(payload + 12u);
        track_id          = kira_mp4_be32(payload + 20u);
        duration          = kira_mp4_be64(payload + 28u);
        width_fp16        = kira_mp4_be32(payload + 88u);
        height_fp16       = kira_mp4_be32(payload + 92u);
    } else {
        return KIRA_MP4_ERR_UNSUPPORTED_VER;
    }

    memset(out_tkhd, 0, sizeof(*out_tkhd));
    out_tkhd->version           = version;
    out_tkhd->flags             = flags;
    out_tkhd->creation_time     = creation_time;
    out_tkhd->modification_time = modification_time;
    out_tkhd->track_id          = track_id;
    out_tkhd->duration          = duration;
    out_tkhd->width_fp16        = width_fp16;
    out_tkhd->height_fp16       = height_fp16;
    out_tkhd->width             = (uint16_t)(width_fp16 >> 16);
    out_tkhd->height            = (uint16_t)(height_fp16 >> 16);

    return KIRA_MP4_OK;
}

/* =========================================================================
 * High-Level MP4 Inspector
 * ========================================================================= */

static kira_mp4_status_t kira_mp4_inspect_cb(const kira_mp4_box_view_t *box,
                                             void *user_ctx) {
    kira_mp4_info_t *info = (kira_mp4_info_t *)user_ctx;
    info->total_boxes++;
    if (box->depth > info->max_depth_seen) {
        info->max_depth_seen = box->depth;
    }

    switch (box->type) {
        case KIRA_MP4_BOX_FTYP:
            return kira_mp4_decode_ftyp(box->payload, box->payload_size, &info->ftyp);

        case KIRA_MP4_BOX_MOOV:
            info->moov_count++;
            return KIRA_MP4_OK;

        case KIRA_MP4_BOX_MVHD:
            return kira_mp4_decode_mvhd(box->payload, box->payload_size, &info->mvhd);

        case KIRA_MP4_BOX_TRAK:
            info->trak_count++;
            return KIRA_MP4_OK;

        case KIRA_MP4_BOX_TKHD: {
            kira_mp4_tkhd_t tkhd;
            kira_mp4_status_t st = kira_mp4_decode_tkhd(
                box->payload, box->payload_size, &tkhd);
            if (st != KIRA_MP4_OK) {
                return st;
            }
            if (info->tkhd_stored < KIRA_MP4_MAX_TRACKS) {
                info->tracks[info->tkhd_stored++] = tkhd;
            }
            info->tkhd_count++;
            return KIRA_MP4_OK;
        }

        case KIRA_MP4_BOX_MDAT:
            info->mdat_count++;
            info->mdat_total_bytes += (uint64_t)box->payload_size;
            return KIRA_MP4_OK;

        default:
            return KIRA_MP4_OK;
    }
}

kira_mp4_status_t kira_mp4_inspect(const uint8_t *buf,
                                   size_t len,
                                   kira_mp4_info_t *out_info) {
    if (out_info == NULL || (buf == NULL && len > 0u)) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));
    return kira_mp4_walk(buf, len, kira_mp4_inspect_cb, out_info);
}

/* =========================================================================
 * Synthetic Minimal MP4 Builder
 * ========================================================================= */

typedef struct kira_mp4_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} kira_mp4_writer_t;

static kira_mp4_status_t kira_mp4_w_reserve(kira_mp4_writer_t *w, size_t n) {
    if (n > w->cap - w->pos) {
        return KIRA_MP4_ERR_BUFFER_TOO_SMALL;
    }
    return KIRA_MP4_OK;
}

static kira_mp4_status_t kira_mp4_w_box_hdr(kira_mp4_writer_t *w,
                                            uint32_t type,
                                            size_t payload_size,
                                            kira_mp4_size_mode_t mode) {
    if (mode == KIRA_MP4_SIZE_LARGE_64) {
        kira_mp4_status_t st = kira_mp4_w_reserve(w, KIRA_MP4_HEADER_SIZE_64);
        if (st != KIRA_MP4_OK) {
            return st;
        }
        kira_mp4_put_be32(w->buf + w->pos, 1u);
        kira_mp4_put_be32(w->buf + w->pos + 4u, type);
        kira_mp4_put_be64(w->buf + w->pos + 8u,
                          (uint64_t)KIRA_MP4_HEADER_SIZE_64 + (uint64_t)payload_size);
        w->pos += KIRA_MP4_HEADER_SIZE_64;
        return KIRA_MP4_OK;
    }

    kira_mp4_status_t st = kira_mp4_w_reserve(w, KIRA_MP4_HEADER_SIZE_32);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    if (mode == KIRA_MP4_SIZE_TO_EOF) {
        kira_mp4_put_be32(w->buf + w->pos, 0u);
    } else {
        uint64_t total = (uint64_t)KIRA_MP4_HEADER_SIZE_32 + (uint64_t)payload_size;
        if (total > 0xFFFFFFFFu) {
            return KIRA_MP4_ERR_CORRUPT_BOX;
        }
        kira_mp4_put_be32(w->buf + w->pos, (uint32_t)total);
    }
    kira_mp4_put_be32(w->buf + w->pos + 4u, type);
    w->pos += KIRA_MP4_HEADER_SIZE_32;
    return KIRA_MP4_OK;
}

static void kira_mp4_write_identity_matrix(uint8_t *p) {
    /* Unity 3x3 matrix: {0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000} */
    memset(p, 0, 36u);
    kira_mp4_put_be32(p + 0u,  0x00010000u);
    kira_mp4_put_be32(p + 16u, 0x00010000u);
    kira_mp4_put_be32(p + 32u, 0x40000000u);
}

static kira_mp4_status_t kira_mp4_write_ftyp(kira_mp4_writer_t *w,
                                             const kira_mp4_build_spec_t *spec) {
    size_t payload_size = KIRA_MP4_FTYP_MIN_PAYLOAD + spec->compat_brand_count * 4u;
    kira_mp4_status_t st = kira_mp4_w_box_hdr(
        w, KIRA_MP4_BOX_FTYP, payload_size, KIRA_MP4_SIZE_STANDARD_32);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    st = kira_mp4_w_reserve(w, payload_size);
    if (st != KIRA_MP4_OK) {
        return st;
    }

    kira_mp4_put_be32(w->buf + w->pos, spec->major_brand);
    kira_mp4_put_be32(w->buf + w->pos + 4u, spec->minor_version);
    for (size_t i = 0u; i < spec->compat_brand_count; ++i) {
        kira_mp4_put_be32(w->buf + w->pos + 8u + i * 4u, spec->compat_brands[i]);
    }
    w->pos += payload_size;
    return KIRA_MP4_OK;
}

static kira_mp4_status_t kira_mp4_write_mvhd(kira_mp4_writer_t *w,
                                             const kira_mp4_build_spec_t *spec) {
    size_t payload_size = (spec->mvhd_version == 1u)
                              ? KIRA_MP4_MVHD_V1_PAYLOAD
                              : KIRA_MP4_MVHD_V0_PAYLOAD;
    kira_mp4_status_t st = kira_mp4_w_box_hdr(
        w, KIRA_MP4_BOX_MVHD, payload_size, KIRA_MP4_SIZE_STANDARD_32);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    st = kira_mp4_w_reserve(w, payload_size);
    if (st != KIRA_MP4_OK) {
        return st;
    }

    uint8_t *p = w->buf + w->pos;
    memset(p, 0, payload_size);
    p[0] = spec->mvhd_version;

    if (spec->mvhd_version == 0u) {
        kira_mp4_put_be32(p + 12u, spec->timescale);
        kira_mp4_put_be32(p + 16u, (uint32_t)spec->movie_duration);
        kira_mp4_put_be32(p + 20u, 0x00010000u); /* rate = 1.0 */
        p[24] = 0x01u;                           /* volume = 1.0 (8.8) */
        kira_mp4_write_identity_matrix(p + 36u);
        kira_mp4_put_be32(p + 96u, spec->next_track_id);
    } else {
        kira_mp4_put_be32(p + 20u, spec->timescale);
        kira_mp4_put_be64(p + 24u, spec->movie_duration);
        kira_mp4_put_be32(p + 32u, 0x00010000u); /* rate = 1.0 */
        p[36] = 0x01u;                           /* volume = 1.0 (8.8) */
        kira_mp4_write_identity_matrix(p + 48u);
        kira_mp4_put_be32(p + 108u, spec->next_track_id);
    }

    w->pos += payload_size;
    return KIRA_MP4_OK;
}

static kira_mp4_status_t kira_mp4_write_trak(kira_mp4_writer_t *w,
                                             const kira_mp4_track_spec_t *trk) {
    size_t tkhd_payload = (trk->tkhd_version == 1u)
                              ? KIRA_MP4_TKHD_V1_PAYLOAD
                              : KIRA_MP4_TKHD_V0_PAYLOAD;
    size_t trak_payload = KIRA_MP4_HEADER_SIZE_32 + tkhd_payload;

    kira_mp4_status_t st = kira_mp4_w_box_hdr(
        w, KIRA_MP4_BOX_TRAK, trak_payload, KIRA_MP4_SIZE_STANDARD_32);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    st = kira_mp4_w_box_hdr(
        w, KIRA_MP4_BOX_TKHD, tkhd_payload, KIRA_MP4_SIZE_STANDARD_32);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    st = kira_mp4_w_reserve(w, tkhd_payload);
    if (st != KIRA_MP4_OK) {
        return st;
    }

    uint8_t *p = w->buf + w->pos;
    memset(p, 0, tkhd_payload);
    p[0] = trk->tkhd_version;
    p[1] = (uint8_t)((trk->tkhd_flags >> 16) & 0xFFu);
    p[2] = (uint8_t)((trk->tkhd_flags >> 8)  & 0xFFu);
    p[3] = (uint8_t)(trk->tkhd_flags & 0xFFu);

    if (trk->tkhd_version == 0u) {
        kira_mp4_put_be32(p + 12u, trk->track_id);
        kira_mp4_put_be32(p + 20u, (uint32_t)trk->duration);
        kira_mp4_write_identity_matrix(p + 40u);
        kira_mp4_put_be32(p + 76u, trk->width_fp16);
        kira_mp4_put_be32(p + 80u, trk->height_fp16);
    } else {
        kira_mp4_put_be32(p + 20u, trk->track_id);
        kira_mp4_put_be64(p + 28u, trk->duration);
        kira_mp4_write_identity_matrix(p + 52u);
        kira_mp4_put_be32(p + 88u, trk->width_fp16);
        kira_mp4_put_be32(p + 92u, trk->height_fp16);
    }

    w->pos += tkhd_payload;
    return KIRA_MP4_OK;
}

kira_mp4_status_t kira_mp4_build_synthetic(const kira_mp4_build_spec_t *spec,
                                           uint8_t *out_buf,
                                           size_t out_cap,
                                           size_t *out_len) {
    if (spec == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (spec->mvhd_version > 1u) {
        return KIRA_MP4_ERR_UNSUPPORTED_VER;
    }
    if (spec->timescale == 0u) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (spec->compat_brand_count > 0u && spec->compat_brands == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (spec->track_count > 0u && spec->tracks == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    if (spec->mdat_payload_size > 0u && spec->mdat_payload == NULL) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }
    /* moov cannot use size == 0 when followed by mdat boxes */
    if (spec->moov_size_mode == KIRA_MP4_SIZE_TO_EOF && spec->mdat_box_count > 0u) {
        return KIRA_MP4_ERR_INVALID_ARG;
    }

    for (size_t i = 0u; i < spec->track_count; ++i) {
        if (spec->tracks[i].tkhd_version > 1u) {
            return KIRA_MP4_ERR_UNSUPPORTED_VER;
        }
    }

    kira_mp4_writer_t w = { out_buf, out_cap, 0u };

    /* 1. ftyp */
    kira_mp4_status_t st = kira_mp4_write_ftyp(&w, spec);
    if (st != KIRA_MP4_OK) {
        return st;
    }

    /* 2. Compute moov payload size: mvhd + all trak boxes */
    size_t mvhd_box_size = KIRA_MP4_HEADER_SIZE_32 +
                           ((spec->mvhd_version == 1u)
                                ? KIRA_MP4_MVHD_V1_PAYLOAD
                                : KIRA_MP4_MVHD_V0_PAYLOAD);
    size_t moov_payload_size = mvhd_box_size;
    for (size_t i = 0u; i < spec->track_count; ++i) {
        size_t tkhd_payload = (spec->tracks[i].tkhd_version == 1u)
                                  ? KIRA_MP4_TKHD_V1_PAYLOAD
                                  : KIRA_MP4_TKHD_V0_PAYLOAD;
        moov_payload_size += KIRA_MP4_HEADER_SIZE_32 /* trak hdr */ +
                             KIRA_MP4_HEADER_SIZE_32 /* tkhd hdr */ +
                             tkhd_payload;
    }

    st = kira_mp4_w_box_hdr(&w, KIRA_MP4_BOX_MOOV, moov_payload_size, spec->moov_size_mode);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    st = kira_mp4_write_mvhd(&w, spec);
    if (st != KIRA_MP4_OK) {
        return st;
    }
    for (size_t i = 0u; i < spec->track_count; ++i) {
        st = kira_mp4_write_trak(&w, &spec->tracks[i]);
        if (st != KIRA_MP4_OK) {
            return st;
        }
    }

    /* 3. Emit mdat boxes */
    for (size_t i = 0u; i < spec->mdat_box_count; ++i) {
        kira_mp4_size_mode_t mode = (i + 1u == spec->mdat_box_count)
                                        ? spec->last_mdat_size_mode
                                        : KIRA_MP4_SIZE_STANDARD_32;
        st = kira_mp4_w_box_hdr(&w, KIRA_MP4_BOX_MDAT, spec->mdat_payload_size, mode);
        if (st != KIRA_MP4_OK) {
            return st;
        }
        st = kira_mp4_w_reserve(&w, spec->mdat_payload_size);
        if (st != KIRA_MP4_OK) {
            return st;
        }
        if (spec->mdat_payload_size > 0u) {
            memcpy(w.buf + w.pos, spec->mdat_payload, spec->mdat_payload_size);
            w.pos += spec->mdat_payload_size;
        }
    }

    *out_len = w.pos;
    return KIRA_MP4_OK;
}
