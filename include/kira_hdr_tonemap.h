#ifndef KIRA_HDR_TONEMAP_H
#define KIRA_HDR_TONEMAP_H

/*
 * KiraOS v3.0.0 — HDR-to-SDR Display Compositing Tone-Mapping Engine
 *
 * Pure C11 implementation (links only with -lm) providing:
 *   - Exact SMPTE ST 2084 (PQ) EOTF & inverse EOTF (OETF) using official
 *     ITU-R BT.2100 constants (m1, m2, c1, c2, c3) over [0..10000] nits
 *   - Hybrid Log-Gamma (HLG / ARIB STD-B67 / ITU-R BT.2100) OETF,
 *     inverse OETF, and display-referred EOTF with system-gamma OOTF
 *   - BT.2020 -> BT.709/sRGB linear gamut matrix and IEC 61966-2-1 sRGB
 *     transfer functions
 *   - ACES Filmic (Narkowicz fit) and Extended Reinhard luminance-preserving
 *     HDR-to-SDR tone-mapping operators
 *   - 10-bit HDR10 (PQ) and HLG pixel & scanline compositing pipelines to
 *     display-referred 8-bit sRGB ARGB32 (0xAARRGGBB)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TONEMAP_VERSION             "3.0.0"

/* Official SMPTE ST 2084 / ITU-R BT.2100 PQ constants */
#define KIRA_TONEMAP_PQ_M1               (2610.0 / 16384.0)             /* 0.1593017578125 */
#define KIRA_TONEMAP_PQ_M2               ((2523.0 / 4096.0) * 128.0)    /* 78.84375        */
#define KIRA_TONEMAP_PQ_C1               (3424.0 / 4096.0)              /* 0.8359375       */
#define KIRA_TONEMAP_PQ_C2               ((2413.0 / 4096.0) * 32.0)     /* 18.8515625      */
#define KIRA_TONEMAP_PQ_C3               ((2392.0 / 4096.0) * 32.0)     /* 18.6875         */
#define KIRA_TONEMAP_PQ_MAX_NITS         10000.0f

/* Official ARIB STD-B67 / ITU-R BT.2100 HLG constants */
#define KIRA_TONEMAP_HLG_A               0.17883277
#define KIRA_TONEMAP_HLG_B               0.28466892                     /* 1.0 - 4*a */
#define KIRA_TONEMAP_HLG_C               0.55991073                     /* 0.5 - a*ln(4*a) */

/* Default SDR/HDR reference luminances (cd/m^2) */
#define KIRA_TONEMAP_DEFAULT_MAX_WHITE_NITS   1000.0f
#define KIRA_TONEMAP_DEFAULT_TARGET_PEAK_NITS 203.0f   /* ITU-R BT.2408 SDR reference white */
#define KIRA_TONEMAP_DEFAULT_HLG_PEAK_NITS    1000.0f

/* Linear RGB tristimulus triple */
typedef struct kira_tonemap_rgb {
    float r;
    float g;
    float b;
} kira_tonemap_rgb_t;

/* Tone-mapping operator selection */
typedef enum kira_tonemap_operator {
    KIRA_TONEMAP_OP_ACES     = 0,
    KIRA_TONEMAP_OP_REINHARD = 1,
    KIRA_TONEMAP_OP_CLIP     = 2
} kira_tonemap_operator_t;

/* Pipeline configuration for HDR-to-SDR display compositing */
typedef struct kira_tonemap_config {
    kira_tonemap_operator_t op;
    float max_white_nits;           /* Mastering/scene peak luminance (nits) */
    float target_peak_nits;         /* Target SDR display peak white (nits)  */
    float aces_exposure;            /* Pre-curve exposure multiplier for ACES */
    float hlg_nominal_peak_nits;    /* HLG display peak Lw for OOTF gamma     */
    bool  convert_bt2020_to_bt709;  /* Apply BT.2020 -> BT.709 gamut matrix   */
} kira_tonemap_config_t;

/* Populate config with ITU-R BT.2408 / ACES defaults */
void kira_tonemap_config_default(kira_tonemap_config_t *cfg);

/*
 * SMPTE ST 2084 (PQ) transfer functions:
 *   - kira_tonemap_pq_to_nits: EOTF mapping PQ signal [0..1] -> [0..10000] nits
 *   - kira_tonemap_nits_to_pq: Inverse EOTF mapping [0..10000] nits -> [0..1] PQ
 */
float kira_tonemap_pq_to_nits(float pq);
float kira_tonemap_nits_to_pq(float nits);

/*
 * ARIB STD-B67 / ITU-R BT.2100 HLG transfer functions:
 *   - kira_tonemap_hlg_oetf:     Scene linear [0..1] -> HLG signal [0..1]
 *   - kira_tonemap_hlg_inv_oetf: HLG signal [0..1] -> Scene linear [0..1]
 *   - kira_tonemap_hlg_system_gamma: ITU-R BT.2100 gamma = 1.2 + 0.42*log10(Lw/1000)
 *   - kira_tonemap_hlg_to_nits_rgb:  Full HLG EOTF (inv_oetf + BT.2020 OOTF) -> nits
 */
float kira_tonemap_hlg_oetf(float scene_linear);
float kira_tonemap_hlg_inv_oetf(float signal);
float kira_tonemap_hlg_system_gamma(float nominal_peak_nits);
kira_tonemap_rgb_t kira_tonemap_hlg_to_nits_rgb(kira_tonemap_rgb_t hlg_signal,
                                              float nominal_peak_nits);

/*
 * Color-space & sRGB transfer helpers:
 *   - kira_tonemap_bt2020_to_bt709_rgb: Linear BT.2020 -> Linear BT.709/sRGB (D65)
 *   - kira_tonemap_luma_bt2020 / kira_tonemap_luma_bt709: Relative luminance
 *   - kira_tonemap_linear_to_srgb / kira_tonemap_srgb_to_linear: IEC 61966-2-1
 */
kira_tonemap_rgb_t kira_tonemap_bt2020_to_bt709_rgb(kira_tonemap_rgb_t bt2020_linear);
float kira_tonemap_luma_bt2020(kira_tonemap_rgb_t rgb);
float kira_tonemap_luma_bt709(kira_tonemap_rgb_t rgb);
float kira_tonemap_linear_to_srgb(float linear);
float kira_tonemap_srgb_to_linear(float srgb);

/*
 * HDR-to-SDR Tone-Mapping Operators:
 *   - kira_tonemap_aces_rgb:
 *       ACES Filmic rational curve on exposure-scaled linear RGB -> [0..1]
 *   - kira_tonemap_reinhard_rgb:
 *       Extended Reinhard luminance-preserving tone-mapping on linear nits RGB,
 *       parameterized by max_white_nits and target_peak_nits -> [0..1]
 */
kira_tonemap_rgb_t kira_tonemap_aces_rgb(kira_tonemap_rgb_t linear_rgb,
                                         float exposure);
kira_tonemap_rgb_t kira_tonemap_reinhard_rgb(kira_tonemap_rgb_t nits_rgb,
                                             float max_white_nits,
                                             float target_peak_nits);

/*
 * Pixel & Scanline Compositing Pipelines:
 *   - kira_tonemap_hdr10_to_srgb_argb32:
 *       Converts 10-bit PQ RGB (0..1023) + 8-bit alpha to sRGB ARGB32 (0xAARRGGBB).
 *   - kira_tonemap_hlg10_to_srgb_argb32:
 *       Converts 10-bit HLG RGB (0..1023) + 8-bit alpha to sRGB ARGB32 (0xAARRGGBB).
 *   - kira_tonemap_hdr10_argb2101010_buffer:
 *       Batch converts packed ARGB2101010 ([A2:R10:G10:B10]) scanline to ARGB32.
 *       Returns number of pixels converted.
 */
uint32_t kira_tonemap_hdr10_to_srgb_argb32(uint16_t r10,
                                           uint16_t g10,
                                           uint16_t b10,
                                           uint8_t alpha,
                                           const kira_tonemap_config_t *cfg);

uint32_t kira_tonemap_hlg10_to_srgb_argb32(uint16_t r10,
                                           uint16_t g10,
                                           uint16_t b10,
                                           uint8_t alpha,
                                           const kira_tonemap_config_t *cfg);

size_t kira_tonemap_hdr10_argb2101010_buffer(const uint32_t *src_argb2101010,
                                             uint32_t *dst_argb32,
                                             size_t pixel_count,
                                             const kira_tonemap_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HDR_TONEMAP_H */
