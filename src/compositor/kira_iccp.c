#include "kira_iccp.h"

#include <limits.h>
#include <math.h>
#include <string.h>

/* Big-endian read/write helpers */
static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)read_be32(p) << 32) | (uint64_t)read_be32(p + 4);
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void write_be64(uint8_t *p, uint64_t v) {
    write_be32(p,     (uint32_t)((v >> 32) & 0xFFFFFFFFU));
    write_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFU));
}

static uint32_t align4_u32(uint32_t value, bool *overflow) {
    if (value > UINT32_MAX - 3U) {
        *overflow = true;
        return 0U;
    }
    return (value + 3U) & ~3U;
}

double kira_iccp_s15fixed16_to_double(int32_t raw) {
    return (double)raw / 65536.0;
}

int32_t kira_iccp_double_to_s15fixed16(double value) {
    double scaled = value * 65536.0;
    if (scaled >= (double)INT32_MAX) {
        return INT32_MAX;
    }
    if (scaled <= (double)INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t)llround(scaled);
}

void kira_iccp_fourcc_to_str(uint32_t fourcc, char out[5]) {
    if (!out) {
        return;
    }
    out[0] = (char)((fourcc >> 24) & 0xFFU);
    out[1] = (char)((fourcc >> 16) & 0xFFU);
    out[2] = (char)((fourcc >> 8)  & 0xFFU);
    out[3] = (char)(fourcc & 0xFFU);
    out[4] = '\0';
}

bool kira_iccp_is_valid_device_class(uint32_t device_class) {
    switch (device_class) {
        case KIRA_ICCP_CLASS_SCNR:
        case KIRA_ICCP_CLASS_MNTR:
        case KIRA_ICCP_CLASS_PRTR:
        case KIRA_ICCP_CLASS_LINK:
        case KIRA_ICCP_CLASS_SPAC:
        case KIRA_ICCP_CLASS_ABST:
        case KIRA_ICCP_CLASS_NMCL:
            return true;
        default:
            return false;
    }
}

bool kira_iccp_is_valid_color_space(uint32_t color_space) {
    switch (color_space) {
        case KIRA_ICCP_CS_RGB:
        case KIRA_ICCP_CS_XYZ:
        case KIRA_ICCP_CS_LAB:
        case KIRA_ICCP_CS_GRAY:
        case KIRA_ICCP_CS_CMYK:
            return true;
        default:
            return false;
    }
}

bool kira_iccp_is_d50_illuminant(const kira_iccp_xyz_t *xyz, double tolerance) {
    if (!xyz || tolerance < 0.0) {
        return false;
    }
    return fabs(xyz->x - KIRA_ICCP_D50_X) <= tolerance &&
           fabs(xyz->y - KIRA_ICCP_D50_Y) <= tolerance &&
           fabs(xyz->z - KIRA_ICCP_D50_Z) <= tolerance;
}

int kira_iccp_parse_header(const uint8_t *buf, size_t len, kira_iccp_header_t *out_header) {
    if (!buf || !out_header) {
        return KIRA_ICCP_ERR_ARGS;
    }
    if (len < KIRA_ICCP_HEADER_SIZE) {
        return KIRA_ICCP_ERR_SIZE;
    }

    kira_iccp_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));

    /* Offset 36: Mandatory "acsp" signature */
    hdr.signature = read_be32(buf + 36);
    if (hdr.signature != KIRA_ICCP_SIGNATURE_ACSP) {
        return KIRA_ICCP_ERR_SIGNATURE;
    }

    /* Offset 0: Profile size */
    hdr.profile_size = read_be32(buf + 0);
    if (hdr.profile_size < KIRA_ICCP_HEADER_SIZE) {
        return KIRA_ICCP_ERR_SIZE;
    }

    /* Offset 4: Preferred CMM */
    hdr.preferred_cmm = read_be32(buf + 4);

    /* Offset 8..11: Version major.minor.bugfix (minor/bugfix are BCD nibbles) */
    hdr.version_major  = buf[8];
    hdr.version_minor  = (uint8_t)((buf[9] >> 4) & 0x0FU);
    hdr.version_bugfix = (uint8_t)(buf[9] & 0x0FU);
    if (hdr.version_major == 0U || hdr.version_minor > 9U || hdr.version_bugfix > 9U) {
        return KIRA_ICCP_ERR_VERSION;
    }

    /* Offset 12: Device class */
    hdr.device_class = read_be32(buf + 12);
    if (!kira_iccp_is_valid_device_class(hdr.device_class)) {
        return KIRA_ICCP_ERR_DEVICE_CLASS;
    }

    /* Offset 16: Data color space */
    hdr.color_space = read_be32(buf + 16);
    if (!kira_iccp_is_valid_color_space(hdr.color_space)) {
        return KIRA_ICCP_ERR_COLOR_SPACE;
    }

    /* Offset 20: Profile Connection Space (PCS) */
    hdr.pcs = read_be32(buf + 20);
    if (hdr.device_class != KIRA_ICCP_CLASS_LINK) {
        if (hdr.pcs != KIRA_ICCP_CS_XYZ && hdr.pcs != KIRA_ICCP_CS_LAB) {
            return KIRA_ICCP_ERR_COLOR_SPACE;
        }
    } else if (!kira_iccp_is_valid_color_space(hdr.pcs)) {
        return KIRA_ICCP_ERR_COLOR_SPACE;
    }

    /* Offset 24..35: Creation date/time */
    hdr.created.year   = read_be16(buf + 24);
    hdr.created.month  = read_be16(buf + 26);
    hdr.created.day    = read_be16(buf + 28);
    hdr.created.hour   = read_be16(buf + 30);
    hdr.created.minute = read_be16(buf + 32);
    hdr.created.second = read_be16(buf + 34);

    /* Offset 40..63: Platform, flags, manufacturer, model, attributes */
    hdr.primary_platform    = read_be32(buf + 40);
    hdr.profile_flags       = read_be32(buf + 44);
    hdr.device_manufacturer = read_be32(buf + 48);
    hdr.device_model        = read_be32(buf + 52);
    hdr.device_attributes   = read_be64(buf + 56);

    /* Offset 64: Rendering intent (0..3) */
    hdr.rendering_intent = read_be32(buf + 64);
    if (hdr.rendering_intent > KIRA_ICCP_INTENT_ABS_COLORIMETRIC) {
        return KIRA_ICCP_ERR_INTENT;
    }

    /* Offset 68..79: PCS illuminant (3 x s15Fixed16Number, must be D50) */
    hdr.pcs_illuminant.raw_x = (int32_t)read_be32(buf + 68);
    hdr.pcs_illuminant.raw_y = (int32_t)read_be32(buf + 72);
    hdr.pcs_illuminant.raw_z = (int32_t)read_be32(buf + 76);
    hdr.pcs_illuminant.x     = kira_iccp_s15fixed16_to_double(hdr.pcs_illuminant.raw_x);
    hdr.pcs_illuminant.y     = kira_iccp_s15fixed16_to_double(hdr.pcs_illuminant.raw_y);
    hdr.pcs_illuminant.z     = kira_iccp_s15fixed16_to_double(hdr.pcs_illuminant.raw_z);
    if (!kira_iccp_is_d50_illuminant(&hdr.pcs_illuminant, KIRA_ICCP_D50_TOLERANCE)) {
        return KIRA_ICCP_ERR_ILLUMINANT;
    }

    /* Offset 80: Profile creator */
    hdr.profile_creator = read_be32(buf + 80);

    /* Offset 84..99: Profile ID (MD5) */
    memcpy(hdr.profile_id, buf + 84, sizeof(hdr.profile_id));

    *out_header = hdr;
    return KIRA_ICCP_OK;
}

int kira_iccp_parse_profile(const uint8_t *buf, size_t len, kira_iccp_profile_t *out_profile) {
    if (!buf || !out_profile) {
        return KIRA_ICCP_ERR_ARGS;
    }
    if (len < KIRA_ICCP_MIN_PROFILE_SIZE) {
        return KIRA_ICCP_ERR_SIZE;
    }

    kira_iccp_profile_t prof;
    memset(&prof, 0, sizeof(prof));

    int rc = kira_iccp_parse_header(buf, len, &prof.header);
    if (rc != KIRA_ICCP_OK) {
        return rc;
    }

    if (prof.header.profile_size < KIRA_ICCP_MIN_PROFILE_SIZE ||
        (size_t)prof.header.profile_size > len) {
        return KIRA_ICCP_ERR_SIZE;
    }

    /* Offset 128: Tag count */
    uint32_t tag_count = read_be32(buf + KIRA_ICCP_HEADER_SIZE);
    uint32_t max_possible_tags =
        (prof.header.profile_size - KIRA_ICCP_MIN_PROFILE_SIZE) / KIRA_ICCP_TAG_RECORD_SIZE;
    if (tag_count > max_possible_tags) {
        return KIRA_ICCP_ERR_TAG_TABLE;
    }

    uint32_t tag_table_end = KIRA_ICCP_MIN_PROFILE_SIZE + tag_count * KIRA_ICCP_TAG_RECORD_SIZE;
    prof.tag_count = tag_count;

    for (uint32_t i = 0U; i < tag_count; ++i) {
        const uint8_t *rec = buf + KIRA_ICCP_MIN_PROFILE_SIZE + (size_t)i * KIRA_ICCP_TAG_RECORD_SIZE;
        uint32_t sig    = read_be32(rec + 0);
        uint32_t offset = read_be32(rec + 4);
        uint32_t size   = read_be32(rec + 8);

        if (sig == 0U ||
            offset < tag_table_end ||
            size > prof.header.profile_size ||
            offset > prof.header.profile_size - size) {
            return KIRA_ICCP_ERR_TAG_TABLE;
        }

        if (i < KIRA_ICCP_MAX_TAGS) {
            prof.tags[i].signature = sig;
            prof.tags[i].offset    = offset;
            prof.tags[i].size      = size;
            prof.stored_tag_count  = i + 1U;
        }
    }

    *out_profile = prof;
    return KIRA_ICCP_OK;
}

int kira_iccp_find_tag(const kira_iccp_profile_t *profile,
                       uint32_t signature,
                       kira_iccp_tag_record_t *out_tag) {
    if (!profile || !out_tag || signature == 0U) {
        return KIRA_ICCP_ERR_ARGS;
    }
    for (uint32_t i = 0U; i < profile->stored_tag_count; ++i) {
        if (profile->tags[i].signature == signature) {
            *out_tag = profile->tags[i];
            return KIRA_ICCP_OK;
        }
    }
    return KIRA_ICCP_ERR_NOT_FOUND;
}

int kira_iccp_build_profile(const kira_iccp_build_params_t *params,
                            const kira_iccp_build_tag_t *tags,
                            size_t tag_count,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (!params || !out_buf || !out_len) {
        return KIRA_ICCP_ERR_ARGS;
    }
    if (tag_count > 0U && !tags) {
        return KIRA_ICCP_ERR_ARGS;
    }
    if (tag_count > (size_t)UINT32_MAX / KIRA_ICCP_TAG_RECORD_SIZE) {
        return KIRA_ICCP_ERR_OVERFLOW;
    }

    uint8_t ver_major  = params->version_major;
    uint8_t ver_minor  = params->version_minor;
    uint8_t ver_bugfix = params->version_bugfix;
    if (ver_major == 0U) {
        ver_major  = 4U;
        ver_minor  = 4U;
        ver_bugfix = 0U;
    }
    if (ver_minor > 9U || ver_bugfix > 9U) {
        return KIRA_ICCP_ERR_VERSION;
    }

    uint32_t device_class = params->device_class ? params->device_class : KIRA_ICCP_CLASS_MNTR;
    uint32_t color_space  = params->color_space  ? params->color_space  : KIRA_ICCP_CS_RGB;
    uint32_t pcs          = params->pcs          ? params->pcs          : KIRA_ICCP_CS_XYZ;

    if (!kira_iccp_is_valid_device_class(device_class)) {
        return KIRA_ICCP_ERR_DEVICE_CLASS;
    }
    if (!kira_iccp_is_valid_color_space(color_space)) {
        return KIRA_ICCP_ERR_COLOR_SPACE;
    }
    if (device_class != KIRA_ICCP_CLASS_LINK) {
        if (pcs != KIRA_ICCP_CS_XYZ && pcs != KIRA_ICCP_CS_LAB) {
            return KIRA_ICCP_ERR_COLOR_SPACE;
        }
    } else if (!kira_iccp_is_valid_color_space(pcs)) {
        return KIRA_ICCP_ERR_COLOR_SPACE;
    }
    if (params->rendering_intent > KIRA_ICCP_INTENT_ABS_COLORIMETRIC) {
        return KIRA_ICCP_ERR_INTENT;
    }

    /* Calculate total profile size with 4-byte aligned tag data blocks */
    uint32_t table_bytes = (uint32_t)tag_count * KIRA_ICCP_TAG_RECORD_SIZE;
    if (table_bytes > UINT32_MAX - KIRA_ICCP_MIN_PROFILE_SIZE) {
        return KIRA_ICCP_ERR_OVERFLOW;
    }
    uint32_t cursor = KIRA_ICCP_MIN_PROFILE_SIZE + table_bytes;

    for (size_t i = 0U; i < tag_count; ++i) {
        if (tags[i].signature == 0U || (tags[i].size > 0U && !tags[i].data)) {
            return KIRA_ICCP_ERR_ARGS;
        }
        bool overflow = false;
        uint32_t padded = align4_u32(tags[i].size, &overflow);
        if (overflow || padded > UINT32_MAX - cursor) {
            return KIRA_ICCP_ERR_OVERFLOW;
        }
        cursor += padded;
    }

    if ((size_t)cursor > out_cap) {
        return KIRA_ICCP_ERR_SIZE;
    }

    memset(out_buf, 0, (size_t)cursor);

    /* Write 128-byte big-endian ICC v4 header */
    write_be32(out_buf + 0,  cursor);
    write_be32(out_buf + 4,  params->preferred_cmm);
    out_buf[8]  = ver_major;
    out_buf[9]  = (uint8_t)(((ver_minor & 0x0FU) << 4) | (ver_bugfix & 0x0FU));
    out_buf[10] = 0U;
    out_buf[11] = 0U;
    write_be32(out_buf + 12, device_class);
    write_be32(out_buf + 16, color_space);
    write_be32(out_buf + 20, pcs);

    write_be16(out_buf + 24, params->created.year);
    write_be16(out_buf + 26, params->created.month);
    write_be16(out_buf + 28, params->created.day);
    write_be16(out_buf + 30, params->created.hour);
    write_be16(out_buf + 32, params->created.minute);
    write_be16(out_buf + 34, params->created.second);

    write_be32(out_buf + 36, KIRA_ICCP_SIGNATURE_ACSP);
    write_be32(out_buf + 40, params->primary_platform);
    write_be32(out_buf + 44, params->profile_flags);
    write_be32(out_buf + 48, params->device_manufacturer);
    write_be32(out_buf + 52, params->device_model);
    write_be64(out_buf + 56, params->device_attributes);
    write_be32(out_buf + 64, params->rendering_intent);

    int32_t illum_x = KIRA_ICCP_D50_X_FIXED;
    int32_t illum_y = KIRA_ICCP_D50_Y_FIXED;
    int32_t illum_z = KIRA_ICCP_D50_Z_FIXED;
    if (params->custom_illuminant) {
        illum_x = kira_iccp_double_to_s15fixed16(params->illuminant_x);
        illum_y = kira_iccp_double_to_s15fixed16(params->illuminant_y);
        illum_z = kira_iccp_double_to_s15fixed16(params->illuminant_z);
    }
    write_be32(out_buf + 68, (uint32_t)illum_x);
    write_be32(out_buf + 72, (uint32_t)illum_y);
    write_be32(out_buf + 76, (uint32_t)illum_z);

    write_be32(out_buf + 80, params->profile_creator);
    memcpy(out_buf + 84, params->profile_id, sizeof(params->profile_id));

    /* Write tag count and tag table records + aligned tag payloads */
    write_be32(out_buf + KIRA_ICCP_HEADER_SIZE, (uint32_t)tag_count);
    uint32_t data_offset = KIRA_ICCP_MIN_PROFILE_SIZE + table_bytes;

    for (size_t i = 0U; i < tag_count; ++i) {
        uint8_t *rec = out_buf + KIRA_ICCP_MIN_PROFILE_SIZE + i * KIRA_ICCP_TAG_RECORD_SIZE;
        write_be32(rec + 0, tags[i].signature);
        write_be32(rec + 4, data_offset);
        write_be32(rec + 8, tags[i].size);

        if (tags[i].size > 0U) {
            memcpy(out_buf + data_offset, tags[i].data, tags[i].size);
        }
        bool overflow = false;
        data_offset += align4_u32(tags[i].size, &overflow);
    }

    *out_len = (size_t)cursor;
    return KIRA_ICCP_OK;
}

double kira_iccp_clamp01(double value) {
    if (isnan(value) || value <= 0.0) {
        return 0.0;
    }
    if (value >= 1.0) {
        return 1.0;
    }
    return value;
}

double kira_iccp_srgb_to_linear(double srgb) {
    double c = kira_iccp_clamp01(srgb);
    if (c <= 0.04045) {
        return c / 12.92;
    }
    return pow((c + 0.055) / 1.055, 2.4);
}

double kira_iccp_linear_to_srgb(double linear) {
    double c = kira_iccp_clamp01(linear);
    if (c <= 0.0031308) {
        return 12.92 * c;
    }
    return 1.055 * pow(c, 1.0 / 2.4) - 0.055;
}

/*
 * Exact linear RGB gamut conversion matrices derived from CIE 1931 primaries
 * under the shared D65 white point (x=0.3127, y=0.3290):
 *   sRGB:       R(0.640, 0.330), G(0.300, 0.600), B(0.150, 0.060)
 *   Display P3: R(0.680, 0.320), G(0.265, 0.690), B(0.150, 0.060)
 */
static const kira_iccp_mat3_t k_mat_srgb_to_p3 = {{
    { 0.8224619687, 0.1775380313, 0.0000000000 },
    { 0.0331941989, 0.9668058011, 0.0000000000 },
    { 0.0170826307, 0.0723974407, 0.9105199286 }
}};

static const kira_iccp_mat3_t k_mat_p3_to_srgb = {{
    {  1.2249401763, -0.2249401763, 0.0000000000 },
    { -0.0420569547,  1.0420569547, 0.0000000000 },
    { -0.0196375546, -0.0786360456, 1.0982736001 }
}};

void kira_iccp_get_srgb_to_p3_matrix(kira_iccp_mat3_t *out_mat) {
    if (!out_mat) {
        return;
    }
    *out_mat = k_mat_srgb_to_p3;
}

void kira_iccp_get_p3_to_srgb_matrix(kira_iccp_mat3_t *out_mat) {
    if (!out_mat) {
        return;
    }
    *out_mat = k_mat_p3_to_srgb;
}

kira_iccp_rgb_t kira_iccp_mat3_mul_rgb(const kira_iccp_mat3_t *mat,
                                       kira_iccp_rgb_t in,
                                       bool clamp_output) {
    kira_iccp_rgb_t out = { 0.0, 0.0, 0.0 };
    if (!mat) {
        return out;
    }
    out.r = mat->m[0][0] * in.r + mat->m[0][1] * in.g + mat->m[0][2] * in.b;
    out.g = mat->m[1][0] * in.r + mat->m[1][1] * in.g + mat->m[1][2] * in.b;
    out.b = mat->m[2][0] * in.r + mat->m[2][1] * in.g + mat->m[2][2] * in.b;

    if (clamp_output) {
        out.r = kira_iccp_clamp01(out.r);
        out.g = kira_iccp_clamp01(out.g);
        out.b = kira_iccp_clamp01(out.b);
    }
    return out;
}

kira_iccp_rgb_t kira_iccp_linear_srgb_to_p3(kira_iccp_rgb_t linear_srgb) {
    kira_iccp_rgb_t clamped = {
        kira_iccp_clamp01(linear_srgb.r),
        kira_iccp_clamp01(linear_srgb.g),
        kira_iccp_clamp01(linear_srgb.b)
    };
    return kira_iccp_mat3_mul_rgb(&k_mat_srgb_to_p3, clamped, true);
}

kira_iccp_rgb_t kira_iccp_linear_p3_to_srgb(kira_iccp_rgb_t linear_p3) {
    kira_iccp_rgb_t clamped = {
        kira_iccp_clamp01(linear_p3.r),
        kira_iccp_clamp01(linear_p3.g),
        kira_iccp_clamp01(linear_p3.b)
    };
    return kira_iccp_mat3_mul_rgb(&k_mat_p3_to_srgb, clamped, true);
}

kira_iccp_rgb_t kira_iccp_srgb_to_display_p3(kira_iccp_rgb_t srgb) {
    kira_iccp_rgb_t lin_srgb = {
        kira_iccp_srgb_to_linear(srgb.r),
        kira_iccp_srgb_to_linear(srgb.g),
        kira_iccp_srgb_to_linear(srgb.b)
    };
    kira_iccp_rgb_t lin_p3 = kira_iccp_linear_srgb_to_p3(lin_srgb);
    kira_iccp_rgb_t out_p3 = {
        kira_iccp_linear_to_srgb(lin_p3.r),
        kira_iccp_linear_to_srgb(lin_p3.g),
        kira_iccp_linear_to_srgb(lin_p3.b)
    };
    return out_p3;
}

kira_iccp_rgb_t kira_iccp_display_p3_to_srgb(kira_iccp_rgb_t p3) {
    kira_iccp_rgb_t lin_p3 = {
        kira_iccp_srgb_to_linear(p3.r),
        kira_iccp_srgb_to_linear(p3.g),
        kira_iccp_srgb_to_linear(p3.b)
    };
    kira_iccp_rgb_t lin_srgb = kira_iccp_linear_p3_to_srgb(lin_p3);
    kira_iccp_rgb_t out_srgb = {
        kira_iccp_linear_to_srgb(lin_srgb.r),
        kira_iccp_linear_to_srgb(lin_srgb.g),
        kira_iccp_linear_to_srgb(lin_srgb.b)
    };
    return out_srgb;
}
