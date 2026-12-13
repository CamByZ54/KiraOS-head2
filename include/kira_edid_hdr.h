#ifndef KIRA_EDID_HDR_H
#define KIRA_EDID_HDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 CTA-861-G HDR10 Static Metadata & Adaptive-Sync/VRR Range Parser
 * Pure C11, zero external dependencies beyond libm.
 *
 * All public symbols are prefixed with kira_hdr_ / KIRA_HDR_ to avoid symbol
 * collisions with kira_edid and kira_monitors.
 */

#define KIRA_HDR_BLOCK_SIZE            128U
#define KIRA_HDR_DESC_SIZE             18U
#define KIRA_HDR_CTA_EXT_TAG           0x02U
#define KIRA_HDR_CTA_DEFAULT_REV       0x03U

/* CTA-861 Data Block Tag Codes (bits 7..5 of DBC header byte) */
#define KIRA_HDR_DBC_TAG_AUDIO         0x01U
#define KIRA_HDR_DBC_TAG_VIDEO         0x02U
#define KIRA_HDR_DBC_TAG_VSDB          0x03U
#define KIRA_HDR_DBC_TAG_SPEAKER       0x04U
#define KIRA_HDR_DBC_TAG_EXTENDED      0x07U

/* CTA-861 Extended Tag Codes (payload byte 0 when tag == 0x07) */
#define KIRA_HDR_EXT_TAG_HDR_STATIC    0x06U

/* CTA-861-G EOTF bitmask flags (Section 7.5.13) */
#define KIRA_HDR_EOTF_SDR              0x01U
#define KIRA_HDR_EOTF_HDR_TRAD         0x02U
#define KIRA_HDR_EOTF_SMPTE_ST2084_PQ  0x04U
#define KIRA_HDR_EOTF_HLG              0x08U

/* CTA-861-G Static Metadata Descriptor bitmask */
#define KIRA_HDR_SM_TYPE1              0x01U

/* EDID 18-byte Monitor Range Limits descriptor tag */
#define KIRA_HDR_DESC_TAG_RANGE_LIMITS 0xFDU

/* Minimum VRR vertical refresh span (Hz) to qualify as VRR/Adaptive-Sync capable */
#define KIRA_HDR_VRR_MIN_SPAN_HZ       20U

/* Status / error codes */
#define KIRA_HDR_OK                    0
#define KIRA_HDR_ERR_ARGS             -1
#define KIRA_HDR_ERR_SIZE             -2
#define KIRA_HDR_ERR_TAG              -3
#define KIRA_HDR_ERR_CHECKSUM         -4
#define KIRA_HDR_ERR_MALFORMED        -5
#define KIRA_HDR_ERR_NOT_FOUND        -6
#define KIRA_HDR_ERR_OVERFLOW         -7

typedef struct {
    bool     present;                /* True if Extended Tag 0x07 + 0x06 block was found */
    uint8_t  eotf_flags;             /* Raw EOTF bitmask */
    bool     eotf_sdr;               /* Traditional gamma - SDR */
    bool     eotf_hdr_trad;          /* Traditional gamma - HDR */
    bool     eotf_pq;                /* SMPTE ST 2084 (PQ / HDR10) */
    bool     eotf_hlg;               /* Hybrid Log-Gamma (BT.2100) */
    uint8_t  static_metadata_flags;  /* Raw Static Metadata Descriptor bitmask */
    bool     static_metadata_type1;  /* Static Metadata Type 1 supported */
    uint8_t  raw_max_cll_cv;         /* Encoded Desired Content Max Luminance */
    uint8_t  raw_max_fall_cv;        /* Encoded Desired Content Max Frame-Avg Luminance */
    uint8_t  raw_min_luma_cv;        /* Encoded Desired Content Min Luminance */
    bool     has_max_cll;            /* True if Max CLL byte present and non-zero */
    bool     has_max_fall;           /* True if Max FALL byte present and non-zero */
    bool     has_min_luma;           /* True if Min Luminance byte present and non-zero */
    double   max_cll_nits;           /* 50 * 2^(cv / 32), or 0.0 if unspecified */
    double   max_fall_nits;          /* 50 * 2^(cv / 32), or 0.0 if unspecified */
    double   min_luma_nits;          /* max_cll_nits * (cv / 255)^2 / 100, or 0.0 */
} kira_hdr_static_metadata_t;

typedef struct {
    bool     present;                /* True if 0xFD Monitor Range Limits descriptor found */
    uint16_t min_vfreq_hz;           /* Minimum vertical refresh rate (Hz) */
    uint16_t max_vfreq_hz;           /* Maximum vertical refresh rate (Hz) */
    uint16_t min_hfreq_khz;          /* Minimum horizontal rate (kHz) */
    uint16_t max_hfreq_khz;          /* Maximum horizontal rate (kHz) */
    uint32_t max_pixel_clock_mhz;    /* Max supported pixel clock (MHz, 0 if unspecified) */
    uint8_t  timing_flags;           /* Descriptor byte 10 timing support flags */
    bool     is_vrr_capable;         /* True if (max_vfreq_hz - min_vfreq_hz) >= 20 */
} kira_hdr_vrr_range_t;

typedef struct {
    uint8_t                    cta_revision;     /* CTA-861 revision (typically 0x03) */
    uint8_t                    dtd_offset;       /* Byte offset where DTDs start */
    uint8_t                    cta_flags;        /* Byte 3 CTA capability flags */
    size_t                     data_block_count; /* Number of DBC entries walked */
    kira_hdr_static_metadata_t hdr;              /* Decoded HDR Static Metadata */
} kira_hdr_cta_info_t;

typedef struct {
    bool                       has_cta_block;
    size_t                     cta_blocks_parsed;
    kira_hdr_cta_info_t        cta;
    kira_hdr_vrr_range_t       vrr;
} kira_hdr_capabilities_t;

/* Parameters for synthetic CTA-861-G block construction (round-trip testing) */
typedef struct {
    uint8_t  cta_revision;           /* 0 defaults to KIRA_HDR_CTA_DEFAULT_REV (3) */
    uint8_t  cta_flags;              /* Byte 3 flags (e.g. basic audio / YCbCr) */
    bool     include_dummy_video_db; /* Prepend a Video Data Block before HDR DB */
    bool     include_dummy_audio_db; /* Prepend an Audio Data Block before HDR DB */
    bool     include_hdr_block;      /* Emit Extended Tag 0x07 + 0x06 block */
    uint8_t  eotf_flags;             /* EOTF bitmask */
    uint8_t  static_metadata_flags;  /* Static Metadata bitmask */
    uint8_t  luma_field_count;       /* 0..3: how many luminance bytes to emit */
    uint8_t  max_cll_cv;             /* Encoded Max CLL code value */
    uint8_t  max_fall_cv;            /* Encoded Max FALL code value */
    uint8_t  min_luma_cv;            /* Encoded Min Luminance code value */
} kira_hdr_cta_build_params_t;

/* Checksum helpers */
uint8_t kira_hdr_compute_checksum(const uint8_t block[KIRA_HDR_BLOCK_SIZE]);
bool    kira_hdr_verify_checksum(const uint8_t block[KIRA_HDR_BLOCK_SIZE]);

/* CTA-861-G luminance conversion helpers */
double  kira_hdr_decode_max_luma_nits(uint8_t cv);
double  kira_hdr_decode_min_luma_nits(uint8_t cv_min, double max_cll_nits);
uint8_t kira_hdr_encode_max_luma_cv(double nits);
uint8_t kira_hdr_encode_min_luma_cv(double min_nits, double max_cll_nits);

/* Parsers */
int kira_hdr_parse_cta_block(const uint8_t block[KIRA_HDR_BLOCK_SIZE],
                             kira_hdr_cta_info_t *out);

int kira_hdr_parse_range_descriptor(const uint8_t desc[KIRA_HDR_DESC_SIZE],
                                    kira_hdr_vrr_range_t *out);

int kira_hdr_parse_base_vrr(const uint8_t base_block[KIRA_HDR_BLOCK_SIZE],
                            kira_hdr_vrr_range_t *out);

int kira_hdr_parse_edid(const uint8_t *raw, size_t len,
                        kira_hdr_capabilities_t *out);

/* Synthetic block builders for deterministic round-trip unit tests */
int kira_hdr_build_cta_block(const kira_hdr_cta_build_params_t *params,
                             uint8_t out_block[KIRA_HDR_BLOCK_SIZE]);

int kira_hdr_build_range_descriptor(const kira_hdr_vrr_range_t *range,
                                    uint8_t out_desc[KIRA_HDR_DESC_SIZE]);

int kira_hdr_build_base_block_with_vrr(const kira_hdr_vrr_range_t *range,
                                       uint8_t extension_count,
                                       uint8_t out_block[KIRA_HDR_BLOCK_SIZE]);

#endif /* KIRA_EDID_HDR_H */
