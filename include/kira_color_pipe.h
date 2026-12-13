#ifndef KIRA_COLOR_PIPE_H
#define KIRA_COLOR_PIPE_H

/*
 * KiraOS v0.1.0-alpha — RFC-W39 N148 Kira-ColorPipe
 * Display P3 / sRGB / HDR PQ BT.2020 / TrueTone / Night Shift Color Pipeline
 *
 * Clean-room pure ISO C11:
 *   - 0 B static .bss (zero static mutable globals)
 *   - Zero heap allocation (no malloc/free)
 *   - Stack-safe (<= 4 KiB; context < 128 B)
 *   - Zero libm dependency (exact Q12 integer fixed-point arithmetic)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CP_VERSION            "0.1.0"

/* Fixed-point Q12 scale constants (4096 == 1.0) */
#define KIRA_CP_Q12_SHIFT          12U
#define KIRA_CP_Q12_ONE            4096U

/* Configuration parameter bounds */
#define KIRA_CP_KELVIN_MIN         2700U
#define KIRA_CP_KELVIN_MAX         7500U
#define KIRA_CP_KELVIN_NEUTRAL     6500U

#define KIRA_CP_NIGHT_SHIFT_MIN    0U
#define KIRA_CP_NIGHT_SHIFT_MAX    100U

#define KIRA_CP_CONTRAST_MIN       (-50)
#define KIRA_CP_CONTRAST_MAX       50

/* Luminance ceiling bounds (nits) for SDR, HLG (BT.2100), and PQ (ST 2084) */
#define KIRA_CP_NITS_MIN           80.0f
#define KIRA_CP_SDR_MAX_NITS       500.0f
#define KIRA_CP_HLG_MAX_NITS       4000.0f
#define KIRA_CP_PQ_MAX_NITS        10000.0f

/* Status / error codes */
#define KIRA_CP_OK                 0
#define KIRA_CP_ERR_INVAL          (-1)
#define KIRA_CP_ERR_RANGE          (-2)

/* Supported color spaces */
typedef enum kira_color_space {
    KIRA_CS_SRGB          = 0,
    KIRA_CS_DISPLAY_P3    = 1,
    KIRA_CS_HDR_PQ_BT2020 = 2
} kira_color_space_t;

typedef enum kira_cp_transfer {
    KIRA_CP_TF_SDR = 0,
    KIRA_CP_TF_PQ  = 1,
    KIRA_CP_TF_HLG = 2
} kira_cp_transfer_t;

/* Pipeline configuration */
typedef struct kira_cp_cfg {
    kira_color_space_t src_space;
    kira_color_space_t dst_space;
    uint16_t           truetone_kelvin; /* 2700..7500 (6500 = D65 neutral) */
    uint8_t            night_shift_pct; /* 0..100 (0 = disabled) */
    int8_t             contrast_boost;  /* -50..+50 (0 = neutral 1.0x) */
} kira_cp_cfg_t;

/* Compiled color management pipeline state (caller-owned, stack-safe) */
typedef struct kira_cp_ctx {
    kira_cp_cfg_t cfg;
    int32_t       gamut_m[9];      /* Row-major 3x3 Q12 gamut matrix */
    uint16_t      gain_r_q12;      /* Combined TrueTone + Night Shift R gain */
    uint16_t      gain_g_q12;      /* Combined TrueTone + Night Shift G gain */
    uint16_t      gain_b_q12;      /* Combined TrueTone + Night Shift B gain */
    int32_t       contrast_q12;    /* Q12 contrast multiplier around 128 */
    bool          has_gamut_xform; /* True when src_space != dst_space */
    bool          has_gains;       /* True when any effective gain != 4096 */
    bool          is_identity;     /* O(1) bypass flag when full no-op */
    bool          initialized;     /* True after successful kira_cp_init */
} kira_cp_ctx_t;

/*
 * Populates `cfg` with neutral sRGB -> sRGB, 6500K TrueTone, 0% Night Shift,
 * and 0 contrast boost defaults.
 * Returns KIRA_CP_OK or KIRA_CP_ERR_INVAL if `cfg` is NULL.
 */
int kira_cp_default_cfg(kira_cp_cfg_t *cfg);

/*
 * Computes normalized Q12 RGB white-point adaptation gains (4096 == 1.0)
 * for a TrueTone color temperature in [2700K, 7500K].
 * Inputs outside [2700, 7500] are clamped. At 6500K returns (4096, 4096, 4096).
 * Returns KIRA_CP_OK or KIRA_CP_ERR_INVAL if any output pointer is NULL.
 */
int kira_cp_kelvin_gains_q12(uint16_t kelvin,
                             uint16_t *out_r_q12,
                             uint16_t *out_g_q12,
                             uint16_t *out_b_q12);

/*
 * Validates `cfg` and compiles the fixed-point gamut matrix, white-point
 * adaptation gains, Night Shift scaling, and contrast state into `ctx`.
 * Returns KIRA_CP_OK, KIRA_CP_ERR_INVAL, or KIRA_CP_ERR_RANGE.
 */
int kira_cp_init(kira_cp_ctx_t *ctx, const kira_cp_cfg_t *cfg);

/*
 * Transforms `pixel_count` packed RGBA8 pixels (4 bytes/pixel: R, G, B, A)
 * from `src` to `dst`. Supports both in-place (`src == dst`) and out-of-place
 * buffers. Alpha is strictly preserved.
 * Returns KIRA_CP_OK, KIRA_CP_ERR_INVAL, or KIRA_CP_ERR_RANGE.
 */
int kira_cp_transform_rgba8(const kira_cp_ctx_t *ctx,
                            const uint8_t *src,
                            uint8_t *dst,
                            size_t pixel_count);

/* In-place RGB32F gamut clamp to [0.0f, 1.0f] (fail-closed on NaN/Inf/<0). */
int kira_cp_clamp_gamut_rgb32f(kira_color_space_t space, float *rgb, size_t pixel_count);

/* Validates and fail-closed clamps peak luminance (nits) for SDR/PQ/HLG. */
int kira_cp_validate_luminance_ceiling(kira_cp_transfer_t transfer, float peak_nits, float *out_nits);

/*
 * Built-in self-test verifying identity sRGB, Display P3 gamut mapping,
 * TrueTone Kelvin gains, Night Shift clamping, alpha preservation, and
 * invalid argument rejection.
 * Returns 0 on success, negative error code on failure.
 */
int kira_color_pipe_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_COLOR_PIPE_H */
