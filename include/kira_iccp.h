#ifndef KIRA_ICCP_H
#define KIRA_ICCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.4.0 ICC v4 Display Color Profile Header Parser & Wide-Gamut
 * (sRGB <-> Display P3) Color Matrix Converter.
 * Pure C11, zero external dependencies beyond libm.
 *
 * All public symbols are prefixed with kira_iccp_ / KIRA_ICCP_ to avoid
 * symbol collisions with kira_color and kira_edid_hdr.
 */

/* ICC v4 structural sizes */
#define KIRA_ICCP_HEADER_SIZE          128U
#define KIRA_ICCP_TAG_COUNT_SIZE       4U
#define KIRA_ICCP_TAG_RECORD_SIZE      12U
#define KIRA_ICCP_MIN_PROFILE_SIZE     (KIRA_ICCP_HEADER_SIZE + KIRA_ICCP_TAG_COUNT_SIZE)
#define KIRA_ICCP_MAX_TAGS             64U

/* Helper macro to pack a big-endian 4-character ICC signature */
#define KIRA_ICCP_FOURCC(a, b, c, d) \
    (((uint32_t)(uint8_t)(a) << 24) | \
     ((uint32_t)(uint8_t)(b) << 16) | \
     ((uint32_t)(uint8_t)(c) << 8)  | \
     ((uint32_t)(uint8_t)(d)))

/* Mandatory ICC profile file signature at header offset 36 ("acsp") */
#define KIRA_ICCP_SIGNATURE_ACSP       KIRA_ICCP_FOURCC('a', 'c', 's', 'p')

/* ICC Profile / Device Class signatures (header offset 12) */
#define KIRA_ICCP_CLASS_SCNR           KIRA_ICCP_FOURCC('s', 'c', 'n', 'r') /* Input (Scanner/Camera) */
#define KIRA_ICCP_CLASS_MNTR           KIRA_ICCP_FOURCC('m', 'n', 't', 'r') /* Display (Monitor) */
#define KIRA_ICCP_CLASS_PRTR           KIRA_ICCP_FOURCC('p', 'r', 't', 'r') /* Output (Printer) */
#define KIRA_ICCP_CLASS_LINK           KIRA_ICCP_FOURCC('l', 'i', 'n', 'k') /* DeviceLink */
#define KIRA_ICCP_CLASS_SPAC           KIRA_ICCP_FOURCC('s', 'p', 'a', 'c') /* ColorSpace */
#define KIRA_ICCP_CLASS_ABST           KIRA_ICCP_FOURCC('a', 'b', 's', 't') /* Abstract */
#define KIRA_ICCP_CLASS_NMCL           KIRA_ICCP_FOURCC('n', 'm', 'c', 'l') /* NamedColor */

/* ICC Data Color Space & PCS signatures (header offsets 16 and 20) */
#define KIRA_ICCP_CS_RGB               KIRA_ICCP_FOURCC('R', 'G', 'B', ' ')
#define KIRA_ICCP_CS_XYZ               KIRA_ICCP_FOURCC('X', 'Y', 'Z', ' ')
#define KIRA_ICCP_CS_LAB               KIRA_ICCP_FOURCC('L', 'a', 'b', ' ')
#define KIRA_ICCP_CS_GRAY              KIRA_ICCP_FOURCC('G', 'R', 'A', 'Y')
#define KIRA_ICCP_CS_CMYK              KIRA_ICCP_FOURCC('C', 'M', 'Y', 'K')

/* Common ICC v4 Display Profile Tag signatures */
#define KIRA_ICCP_TAG_DESC             KIRA_ICCP_FOURCC('d', 'e', 's', 'c')
#define KIRA_ICCP_TAG_CPRT             KIRA_ICCP_FOURCC('c', 'p', 'r', 't')
#define KIRA_ICCP_TAG_WTPT             KIRA_ICCP_FOURCC('w', 't', 'p', 't')
#define KIRA_ICCP_TAG_RXYZ             KIRA_ICCP_FOURCC('r', 'X', 'Y', 'Z')
#define KIRA_ICCP_TAG_GXYZ             KIRA_ICCP_FOURCC('g', 'X', 'Y', 'Z')
#define KIRA_ICCP_TAG_BXYZ             KIRA_ICCP_FOURCC('b', 'X', 'Y', 'Z')
#define KIRA_ICCP_TAG_RTRC             KIRA_ICCP_FOURCC('r', 'T', 'R', 'C')
#define KIRA_ICCP_TAG_GTRC             KIRA_ICCP_FOURCC('g', 'T', 'R', 'C')
#define KIRA_ICCP_TAG_BTRC             KIRA_ICCP_FOURCC('b', 'T', 'R', 'C')
#define KIRA_ICCP_TAG_CHAD             KIRA_ICCP_FOURCC('c', 'h', 'a', 'd')

/* ICC Rendering Intents (header offset 64, values 0..3) */
#define KIRA_ICCP_INTENT_PERCEPTUAL        0U
#define KIRA_ICCP_INTENT_REL_COLORIMETRIC  1U
#define KIRA_ICCP_INTENT_SATURATION        2U
#define KIRA_ICCP_INTENT_ABS_COLORIMETRIC  3U

/* ICC v4 standard D50 PCS illuminant in s15Fixed16Number encoding */
#define KIRA_ICCP_D50_X_FIXED          ((int32_t)0x0000F6D6) /* ~0.96420288 */
#define KIRA_ICCP_D50_Y_FIXED          ((int32_t)0x00010000) /*  1.00000000 */
#define KIRA_ICCP_D50_Z_FIXED          ((int32_t)0x0000D32D) /* ~0.82490540 */

#define KIRA_ICCP_D50_X                0.9642
#define KIRA_ICCP_D50_Y                1.0000
#define KIRA_ICCP_D50_Z                0.8249
#define KIRA_ICCP_D50_TOLERANCE        0.002

/* Status / error codes */
#define KIRA_ICCP_OK                   0
#define KIRA_ICCP_ERR_ARGS            -1
#define KIRA_ICCP_ERR_SIZE            -2
#define KIRA_ICCP_ERR_SIGNATURE       -3
#define KIRA_ICCP_ERR_VERSION         -4
#define KIRA_ICCP_ERR_DEVICE_CLASS    -5
#define KIRA_ICCP_ERR_COLOR_SPACE     -6
#define KIRA_ICCP_ERR_INTENT          -7
#define KIRA_ICCP_ERR_ILLUMINANT      -8
#define KIRA_ICCP_ERR_TAG_TABLE       -9
#define KIRA_ICCP_ERR_OVERFLOW        -10
#define KIRA_ICCP_ERR_NOT_FOUND       -11

typedef struct {
    uint16_t year;
    uint16_t month;
    uint16_t day;
    uint16_t hour;
    uint16_t minute;
    uint16_t second;
} kira_iccp_datetime_t;

typedef struct {
    int32_t raw_x;  /* s15Fixed16Number */
    int32_t raw_y;  /* s15Fixed16Number */
    int32_t raw_z;  /* s15Fixed16Number */
    double  x;
    double  y;
    double  z;
} kira_iccp_xyz_t;

typedef struct {
    uint32_t             profile_size;
    uint32_t             preferred_cmm;
    uint8_t              version_major;
    uint8_t              version_minor;
    uint8_t              version_bugfix;
    uint32_t             device_class;
    uint32_t             color_space;
    uint32_t             pcs;
    kira_iccp_datetime_t created;
    uint32_t             signature;
    uint32_t             primary_platform;
    uint32_t             profile_flags;
    uint32_t             device_manufacturer;
    uint32_t             device_model;
    uint64_t             device_attributes;
    uint32_t             rendering_intent;
    kira_iccp_xyz_t      pcs_illuminant;
    uint32_t             profile_creator;
    uint8_t              profile_id[16];
} kira_iccp_header_t;

typedef struct {
    uint32_t signature;
    uint32_t offset;
    uint32_t size;
} kira_iccp_tag_record_t;

typedef struct {
    kira_iccp_header_t     header;
    uint32_t               tag_count;
    uint32_t               stored_tag_count;
    kira_iccp_tag_record_t tags[KIRA_ICCP_MAX_TAGS];
} kira_iccp_profile_t;

typedef struct {
    uint32_t       signature;
    const uint8_t *data;
    uint32_t       size;
} kira_iccp_build_tag_t;

typedef struct {
    uint32_t             preferred_cmm;
    uint8_t              version_major;       /* 0 defaults to 4 */
    uint8_t              version_minor;       /* defaults to 4 when version_major == 0 */
    uint8_t              version_bugfix;      /* defaults to 0 when version_major == 0 */
    uint32_t             device_class;        /* 0 defaults to KIRA_ICCP_CLASS_MNTR */
    uint32_t             color_space;         /* 0 defaults to KIRA_ICCP_CS_RGB */
    uint32_t             pcs;                 /* 0 defaults to KIRA_ICCP_CS_XYZ */
    kira_iccp_datetime_t created;
    uint32_t             primary_platform;
    uint32_t             profile_flags;
    uint32_t             device_manufacturer;
    uint32_t             device_model;
    uint64_t             device_attributes;
    uint32_t             rendering_intent;    /* 0..3 */
    bool                 custom_illuminant;   /* false uses standard ICC D50 */
    double               illuminant_x;
    double               illuminant_y;
    double               illuminant_z;
    uint32_t             profile_creator;
    uint8_t              profile_id[16];
} kira_iccp_build_params_t;

typedef struct {
    double r;
    double g;
    double b;
} kira_iccp_rgb_t;

typedef struct {
    double m[3][3];
} kira_iccp_mat3_t;

/* s15Fixed16Number and 4CC utilities */
double  kira_iccp_s15fixed16_to_double(int32_t raw);
int32_t kira_iccp_double_to_s15fixed16(double value);
void    kira_iccp_fourcc_to_str(uint32_t fourcc, char out[5]);
bool    kira_iccp_is_valid_device_class(uint32_t device_class);
bool    kira_iccp_is_valid_color_space(uint32_t color_space);
bool    kira_iccp_is_d50_illuminant(const kira_iccp_xyz_t *xyz, double tolerance);

/* ICC v4 128-byte header & tag table parser / synthetic builder */
int kira_iccp_parse_header(const uint8_t *buf, size_t len, kira_iccp_header_t *out_header);
int kira_iccp_parse_profile(const uint8_t *buf, size_t len, kira_iccp_profile_t *out_profile);
int kira_iccp_find_tag(const kira_iccp_profile_t *profile,
                       uint32_t signature,
                       kira_iccp_tag_record_t *out_tag);
int kira_iccp_build_profile(const kira_iccp_build_params_t *params,
                            const kira_iccp_build_tag_t *tags,
                            size_t tag_count,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

/* IEC 61966-2-1 sRGB <-> Linear transfer functions */
double kira_iccp_clamp01(double value);
double kira_iccp_srgb_to_linear(double srgb);
double kira_iccp_linear_to_srgb(double linear);

/* Wide-gamut 3x3 linear RGB matrices and sRGB <-> Display P3 conversion */
void            kira_iccp_get_srgb_to_p3_matrix(kira_iccp_mat3_t *out_mat);
void            kira_iccp_get_p3_to_srgb_matrix(kira_iccp_mat3_t *out_mat);
kira_iccp_rgb_t kira_iccp_mat3_mul_rgb(const kira_iccp_mat3_t *mat,
                                       kira_iccp_rgb_t in,
                                       bool clamp_output);
kira_iccp_rgb_t kira_iccp_linear_srgb_to_p3(kira_iccp_rgb_t linear_srgb);
kira_iccp_rgb_t kira_iccp_linear_p3_to_srgb(kira_iccp_rgb_t linear_p3);
kira_iccp_rgb_t kira_iccp_srgb_to_display_p3(kira_iccp_rgb_t srgb);
kira_iccp_rgb_t kira_iccp_display_p3_to_srgb(kira_iccp_rgb_t p3);

#endif /* KIRA_ICCP_H */
