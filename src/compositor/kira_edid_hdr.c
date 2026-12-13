#include "kira_edid_hdr.h"

#include <math.h>
#include <string.h>

/* Standard 8-byte VESA EDID 1.x base block header */
static const uint8_t k_edid_header[8] = {
    0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U
};

uint8_t kira_hdr_compute_checksum(const uint8_t block[KIRA_HDR_BLOCK_SIZE]) {
    if (!block) {
        return 0U;
    }
    uint32_t sum = 0U;
    for (size_t i = 0U; i < KIRA_HDR_BLOCK_SIZE - 1U; ++i) {
        sum += block[i];
    }
    return (uint8_t)((256U - (sum & 0xFFU)) & 0xFFU);
}

bool kira_hdr_verify_checksum(const uint8_t block[KIRA_HDR_BLOCK_SIZE]) {
    if (!block) {
        return false;
    }
    uint32_t sum = 0U;
    for (size_t i = 0U; i < KIRA_HDR_BLOCK_SIZE; ++i) {
        sum += block[i];
    }
    return (sum & 0xFFU) == 0U;
}

double kira_hdr_decode_max_luma_nits(uint8_t cv) {
    if (cv == 0U) {
        return 0.0;
    }
    return 50.0 * pow(2.0, (double)cv / 32.0);
}

double kira_hdr_decode_min_luma_nits(uint8_t cv_min, double max_cll_nits) {
    if (cv_min == 0U || max_cll_nits <= 0.0) {
        return 0.0;
    }
    double ratio = (double)cv_min / 255.0;
    return max_cll_nits * ratio * ratio / 100.0;
}

uint8_t kira_hdr_encode_max_luma_cv(double nits) {
    if (nits <= 0.0) {
        return 0U;
    }
    double cv = 32.0 * log2(nits / 50.0);
    if (cv < 1.0) {
        return 1U;
    }
    if (cv > 255.0) {
        return 255U;
    }
    return (uint8_t)llround(cv);
}

uint8_t kira_hdr_encode_min_luma_cv(double min_nits, double max_cll_nits) {
    if (min_nits <= 0.0 || max_cll_nits <= 0.0) {
        return 0U;
    }
    double inner = (min_nits * 100.0) / max_cll_nits;
    if (inner <= 0.0) {
        return 0U;
    }
    double cv = 255.0 * sqrt(inner);
    if (cv < 1.0) {
        return 1U;
    }
    if (cv > 255.0) {
        return 255U;
    }
    return (uint8_t)llround(cv);
}

static int parse_hdr_static_metadata_payload(const uint8_t *payload,
                                             size_t payload_len,
                                             kira_hdr_static_metadata_t *hdr) {
    /*
     * payload[0] is Extended Tag Code (0x06).
     * payload[1] is EOTF bitmask.
     * payload[2] is Static Metadata Descriptor ID bitmask.
     * payload[3] (optional) is Desired Content Max Luminance CV.
     * payload[4] (optional) is Desired Content Max Frame-Average Luminance CV.
     * payload[5] (optional) is Desired Content Min Luminance CV.
     */
    if (payload_len < 3U) {
        return KIRA_HDR_ERR_MALFORMED;
    }

    memset(hdr, 0, sizeof(*hdr));
    hdr->present = true;

    hdr->eotf_flags    = payload[1];
    hdr->eotf_sdr      = (payload[1] & KIRA_HDR_EOTF_SDR) != 0U;
    hdr->eotf_hdr_trad = (payload[1] & KIRA_HDR_EOTF_HDR_TRAD) != 0U;
    hdr->eotf_pq       = (payload[1] & KIRA_HDR_EOTF_SMPTE_ST2084_PQ) != 0U;
    hdr->eotf_hlg      = (payload[1] & KIRA_HDR_EOTF_HLG) != 0U;

    hdr->static_metadata_flags = payload[2];
    hdr->static_metadata_type1 = (payload[2] & KIRA_HDR_SM_TYPE1) != 0U;

    if (payload_len >= 4U) {
        hdr->raw_max_cll_cv = payload[3];
        if (hdr->raw_max_cll_cv > 0U) {
            hdr->has_max_cll  = true;
            hdr->max_cll_nits = kira_hdr_decode_max_luma_nits(hdr->raw_max_cll_cv);
        }
    }

    if (payload_len >= 5U) {
        hdr->raw_max_fall_cv = payload[4];
        if (hdr->raw_max_fall_cv > 0U) {
            hdr->has_max_fall  = true;
            hdr->max_fall_nits = kira_hdr_decode_max_luma_nits(hdr->raw_max_fall_cv);
        }
    }

    if (payload_len >= 6U) {
        hdr->raw_min_luma_cv = payload[5];
        if (hdr->raw_min_luma_cv > 0U && hdr->max_cll_nits > 0.0) {
            hdr->has_min_luma  = true;
            hdr->min_luma_nits = kira_hdr_decode_min_luma_nits(
                hdr->raw_min_luma_cv, hdr->max_cll_nits);
        }
    }

    return KIRA_HDR_OK;
}

int kira_hdr_parse_cta_block(const uint8_t block[KIRA_HDR_BLOCK_SIZE],
                             kira_hdr_cta_info_t *out) {
    if (!block || !out) {
        return KIRA_HDR_ERR_ARGS;
    }

    if (block[0] != KIRA_HDR_CTA_EXT_TAG) {
        return KIRA_HDR_ERR_TAG;
    }

    if (!kira_hdr_verify_checksum(block)) {
        return KIRA_HDR_ERR_CHECKSUM;
    }

    uint8_t dtd_offset = block[2];
    if (dtd_offset > 127U || (dtd_offset > 0U && dtd_offset < 4U)) {
        return KIRA_HDR_ERR_MALFORMED;
    }

    memset(out, 0, sizeof(*out));
    out->cta_revision = block[1];
    out->dtd_offset   = dtd_offset;
    out->cta_flags    = block[3];

    /* No Data Block Collection when dtd_offset == 0 or dtd_offset == 4 */
    if (dtd_offset <= 4U) {
        return KIRA_HDR_OK;
    }

    size_t pos = 4U;
    while (pos < (size_t)dtd_offset) {
        uint8_t header  = block[pos];
        uint8_t tag     = (uint8_t)((header >> 5U) & 0x07U);
        size_t  blk_len = (size_t)(header & 0x1FU);

        if (pos + 1U + blk_len > (size_t)dtd_offset) {
            return KIRA_HDR_ERR_MALFORMED;
        }

        const uint8_t *payload = &block[pos + 1U];
        out->data_block_count++;

        if (tag == KIRA_HDR_DBC_TAG_EXTENDED) {
            if (blk_len < 1U) {
                return KIRA_HDR_ERR_MALFORMED;
            }
            uint8_t ext_tag = payload[0];
            if (ext_tag == KIRA_HDR_EXT_TAG_HDR_STATIC) {
                int rc = parse_hdr_static_metadata_payload(
                    payload, blk_len, &out->hdr);
                if (rc != KIRA_HDR_OK) {
                    return rc;
                }
            }
        }

        pos += 1U + blk_len;
    }

    return KIRA_HDR_OK;
}

int kira_hdr_parse_range_descriptor(const uint8_t desc[KIRA_HDR_DESC_SIZE],
                                    kira_hdr_vrr_range_t *out) {
    if (!desc || !out) {
        return KIRA_HDR_ERR_ARGS;
    }

    /* Monitor Range Limits descriptor signature: 00 00 00 FD */
    if (desc[0] != 0x00U || desc[1] != 0x00U || desc[2] != 0x00U ||
        desc[3] != KIRA_HDR_DESC_TAG_RANGE_LIMITS) {
        return KIRA_HDR_ERR_TAG;
    }

    uint8_t offsets = desc[4];
    uint8_t v_off_bits = (uint8_t)(offsets & 0x03U);
    uint8_t h_off_bits = (uint8_t)((offsets >> 2U) & 0x03U);

    uint16_t min_v = (uint16_t)desc[5];
    uint16_t max_v = (uint16_t)desc[6];
    uint16_t min_h = (uint16_t)desc[7];
    uint16_t max_h = (uint16_t)desc[8];

    /* EDID 1.4 Range Limits Offsets (Table 3.25) */
    if (v_off_bits == 0x02U) {
        max_v = (uint16_t)(max_v + 255U);
    } else if (v_off_bits == 0x03U) {
        min_v = (uint16_t)(min_v + 255U);
        max_v = (uint16_t)(max_v + 255U);
    } else if (v_off_bits == 0x01U) {
        return KIRA_HDR_ERR_MALFORMED;
    }

    if (h_off_bits == 0x02U) {
        max_h = (uint16_t)(max_h + 255U);
    } else if (h_off_bits == 0x03U) {
        min_h = (uint16_t)(min_h + 255U);
        max_h = (uint16_t)(max_h + 255U);
    } else if (h_off_bits == 0x01U) {
        return KIRA_HDR_ERR_MALFORMED;
    }

    if (min_v == 0U || max_v < min_v) {
        return KIRA_HDR_ERR_MALFORMED;
    }

    memset(out, 0, sizeof(*out));
    out->present             = true;
    out->min_vfreq_hz        = min_v;
    out->max_vfreq_hz        = max_v;
    out->min_hfreq_khz       = min_h;
    out->max_hfreq_khz       = max_h;
    out->max_pixel_clock_mhz = (uint32_t)desc[9] * 10U;
    out->timing_flags        = desc[10];
    out->is_vrr_capable      = ((uint32_t)(max_v - min_v) >= KIRA_HDR_VRR_MIN_SPAN_HZ);

    return KIRA_HDR_OK;
}

int kira_hdr_parse_base_vrr(const uint8_t base_block[KIRA_HDR_BLOCK_SIZE],
                            kira_hdr_vrr_range_t *out) {
    if (!base_block || !out) {
        return KIRA_HDR_ERR_ARGS;
    }

    if (!kira_hdr_verify_checksum(base_block)) {
        return KIRA_HDR_ERR_CHECKSUM;
    }

    memset(out, 0, sizeof(*out));

    /* Four 18-byte descriptor blocks at offsets 54, 72, 90, 108 */
    for (size_t slot = 0U; slot < 4U; ++slot) {
        const uint8_t *desc = &base_block[54U + slot * KIRA_HDR_DESC_SIZE];
        if (desc[0] == 0x00U && desc[1] == 0x00U && desc[2] == 0x00U &&
            desc[3] == KIRA_HDR_DESC_TAG_RANGE_LIMITS) {
            return kira_hdr_parse_range_descriptor(desc, out);
        }
    }

    return KIRA_HDR_ERR_NOT_FOUND;
}

int kira_hdr_parse_edid(const uint8_t *raw, size_t len,
                        kira_hdr_capabilities_t *out) {
    if (!raw || !out) {
        return KIRA_HDR_ERR_ARGS;
    }
    if (len < KIRA_HDR_BLOCK_SIZE || (len % KIRA_HDR_BLOCK_SIZE) != 0U) {
        return KIRA_HDR_ERR_SIZE;
    }
    if (memcmp(raw, k_edid_header, sizeof(k_edid_header)) != 0) {
        return KIRA_HDR_ERR_MALFORMED;
    }
    if (!kira_hdr_verify_checksum(raw)) {
        return KIRA_HDR_ERR_CHECKSUM;
    }

    memset(out, 0, sizeof(*out));

    /* Parse Monitor Range Limits (0xFD) from base block if present */
    int vrr_rc = kira_hdr_parse_base_vrr(raw, &out->vrr);
    if (vrr_rc != KIRA_HDR_OK && vrr_rc != KIRA_HDR_ERR_NOT_FOUND) {
        return vrr_rc;
    }

    /* Walk extension blocks */
    size_t total_blocks = len / KIRA_HDR_BLOCK_SIZE;
    for (size_t b = 1U; b < total_blocks; ++b) {
        const uint8_t *ext = &raw[b * KIRA_HDR_BLOCK_SIZE];
        if (ext[0] == KIRA_HDR_CTA_EXT_TAG) {
            kira_hdr_cta_info_t cta_tmp;
            int cta_rc = kira_hdr_parse_cta_block(ext, &cta_tmp);
            if (cta_rc != KIRA_HDR_OK) {
                return cta_rc;
            }
            out->cta_blocks_parsed++;
            if (!out->has_cta_block || cta_tmp.hdr.present) {
                out->cta           = cta_tmp;
                out->has_cta_block = true;
            }
        }
    }

    return KIRA_HDR_OK;
}

int kira_hdr_build_cta_block(const kira_hdr_cta_build_params_t *params,
                             uint8_t out_block[KIRA_HDR_BLOCK_SIZE]) {
    if (!params || !out_block) {
        return KIRA_HDR_ERR_ARGS;
    }
    if (params->luma_field_count > 3U) {
        return KIRA_HDR_ERR_ARGS;
    }

    memset(out_block, 0, KIRA_HDR_BLOCK_SIZE);
    out_block[0] = KIRA_HDR_CTA_EXT_TAG;
    out_block[1] = (params->cta_revision != 0U) ? params->cta_revision
                                                : KIRA_HDR_CTA_DEFAULT_REV;
    out_block[3] = params->cta_flags;

    size_t pos = 4U;

    if (params->include_dummy_video_db) {
        /* Video Data Block: 3 VICs (97=4K60, 95=4K30, 16=1080p60) */
        const size_t vdb_len = 3U;
        if (pos + 1U + vdb_len > 127U) {
            return KIRA_HDR_ERR_OVERFLOW;
        }
        out_block[pos++] = (uint8_t)((KIRA_HDR_DBC_TAG_VIDEO << 5U) | vdb_len);
        out_block[pos++] = 97U;
        out_block[pos++] = 95U;
        out_block[pos++] = 16U;
    }

    if (params->include_dummy_audio_db) {
        /* Audio Data Block: 1 Short Audio Descriptor (3 bytes, LPCM 2ch) */
        const size_t adb_len = 3U;
        if (pos + 1U + adb_len > 127U) {
            return KIRA_HDR_ERR_OVERFLOW;
        }
        out_block[pos++] = (uint8_t)((KIRA_HDR_DBC_TAG_AUDIO << 5U) | adb_len);
        out_block[pos++] = 0x09U;
        out_block[pos++] = 0x07U;
        out_block[pos++] = 0x07U;
    }

    if (params->include_hdr_block) {
        size_t hdr_payload_len = 3U + (size_t)params->luma_field_count;
        if (pos + 1U + hdr_payload_len > 127U) {
            return KIRA_HDR_ERR_OVERFLOW;
        }
        out_block[pos++] = (uint8_t)((KIRA_HDR_DBC_TAG_EXTENDED << 5U) |
                                     (hdr_payload_len & 0x1FU));
        out_block[pos++] = KIRA_HDR_EXT_TAG_HDR_STATIC;
        out_block[pos++] = params->eotf_flags;
        out_block[pos++] = params->static_metadata_flags;

        if (params->luma_field_count >= 1U) {
            out_block[pos++] = params->max_cll_cv;
        }
        if (params->luma_field_count >= 2U) {
            out_block[pos++] = params->max_fall_cv;
        }
        if (params->luma_field_count >= 3U) {
            out_block[pos++] = params->min_luma_cv;
        }
    }

    out_block[2]   = (uint8_t)pos;
    out_block[127] = kira_hdr_compute_checksum(out_block);
    return KIRA_HDR_OK;
}

int kira_hdr_build_range_descriptor(const kira_hdr_vrr_range_t *range,
                                    uint8_t out_desc[KIRA_HDR_DESC_SIZE]) {
    if (!range || !out_desc) {
        return KIRA_HDR_ERR_ARGS;
    }
    if (range->min_vfreq_hz == 0U || range->max_vfreq_hz < range->min_vfreq_hz ||
        range->max_vfreq_hz > 510U || range->max_hfreq_khz > 510U) {
        return KIRA_HDR_ERR_ARGS;
    }
    if (range->min_hfreq_khz > range->max_hfreq_khz) {
        return KIRA_HDR_ERR_ARGS;
    }

    uint8_t v_off_bits = 0U;
    uint16_t min_v = range->min_vfreq_hz;
    uint16_t max_v = range->max_vfreq_hz;
    if (min_v > 255U) {
        v_off_bits = 0x03U;
        min_v = (uint16_t)(min_v - 255U);
        max_v = (uint16_t)(max_v - 255U);
    } else if (max_v > 255U) {
        v_off_bits = 0x02U;
        max_v = (uint16_t)(max_v - 255U);
    }

    uint8_t h_off_bits = 0U;
    uint16_t min_h = range->min_hfreq_khz;
    uint16_t max_h = range->max_hfreq_khz;
    if (min_h > 255U) {
        h_off_bits = 0x03U;
        min_h = (uint16_t)(min_h - 255U);
        max_h = (uint16_t)(max_h - 255U);
    } else if (max_h > 255U) {
        h_off_bits = 0x02U;
        max_h = (uint16_t)(max_h - 255U);
    }

    uint32_t clk_units = range->max_pixel_clock_mhz / 10U;
    if (clk_units > 255U) {
        return KIRA_HDR_ERR_OVERFLOW;
    }

    memset(out_desc, 0, KIRA_HDR_DESC_SIZE);
    out_desc[0]  = 0x00U;
    out_desc[1]  = 0x00U;
    out_desc[2]  = 0x00U;
    out_desc[3]  = KIRA_HDR_DESC_TAG_RANGE_LIMITS;
    out_desc[4]  = (uint8_t)((h_off_bits << 2U) | v_off_bits);
    out_desc[5]  = (uint8_t)min_v;
    out_desc[6]  = (uint8_t)max_v;
    out_desc[7]  = (uint8_t)min_h;
    out_desc[8]  = (uint8_t)max_h;
    out_desc[9]  = (uint8_t)clk_units;
    out_desc[10] = range->timing_flags;
    out_desc[11] = 0x0AU; /* EDID line feed padding */
    for (size_t i = 12U; i < KIRA_HDR_DESC_SIZE; ++i) {
        out_desc[i] = 0x20U; /* Space padding */
    }

    return KIRA_HDR_OK;
}

int kira_hdr_build_base_block_with_vrr(const kira_hdr_vrr_range_t *range,
                                       uint8_t extension_count,
                                       uint8_t out_block[KIRA_HDR_BLOCK_SIZE]) {
    if (!out_block) {
        return KIRA_HDR_ERR_ARGS;
    }

    memset(out_block, 0, KIRA_HDR_BLOCK_SIZE);
    memcpy(out_block, k_edid_header, sizeof(k_edid_header));

    /* EDID 1.4 version/revision */
    out_block[18] = 1U;
    out_block[19] = 4U;

    if (range) {
        int rc = kira_hdr_build_range_descriptor(range, &out_block[54]);
        if (rc != KIRA_HDR_OK) {
            return rc;
        }
    }

    out_block[126] = extension_count;
    out_block[127] = kira_hdr_compute_checksum(out_block);
    return KIRA_HDR_OK;
}
