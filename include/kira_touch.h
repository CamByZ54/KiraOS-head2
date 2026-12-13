#ifndef KIRA_TOUCH_H
#define KIRA_TOUCH_H

/*
 * KiraOS v1.6.0 — Touchscreen & Handheld Stylus Calibration / Rotation Engine
 *
 * Pure C11, 100% self-contained (zero external libraries, zero -lm dependency).
 * Provides:
 *   - Raw digitizer -> screen coordinate 2D affine calibration matrix
 *     (identity, axis-bounds builder, 3-point exact & N-point least-squares
 *     solver, matrix inversion, and RMS residual error computation)
 *   - 0 / 90 / 180 / 270-degree clockwise display rotation transform
 *     (position, inverse unrotation, logical dimension swap, and stylus tilt)
 *   - Multi-stage palm-rejection contact area filter
 *     (ellipse contact area, major-axis limit, edge palm zone, active-stylus
 *     suppression with post-lift grace period, and sticky per-slot rejection)
 *   - Stylus pressure normalization (0..4095 -> 0.0..1.0) with configurable
 *     bounds, deadzone, and gamma response curve
 *   - Stateful multi-touch (up to 16 slots) and handheld stylus event pipeline
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TOUCH_VERSION                 "1.6.0"
#define KIRA_TOUCH_MAX_SLOTS               16U
#define KIRA_TOUCH_PRESSURE_MIN_RAW        0U
#define KIRA_TOUCH_PRESSURE_MAX_RAW        4095U

#define KIRA_TOUCH_DEFAULT_PALM_MAX_AREA   250.0
#define KIRA_TOUCH_DEFAULT_PALM_MAX_MAJOR  22.0
#define KIRA_TOUCH_DEFAULT_EDGE_MARGIN_PX  24.0
#define KIRA_TOUCH_DEFAULT_EDGE_MAX_AREA   120.0
#define KIRA_TOUCH_DEFAULT_STYLUS_GRACE_MS 300ULL

/* Status codes */
typedef enum {
    KIRA_TOUCH_OK = 0,
    KIRA_TOUCH_ERR_INVALID_ARG = -1,
    KIRA_TOUCH_ERR_SINGULAR = -2,
    KIRA_TOUCH_ERR_SLOT_RANGE = -3
} kira_touch_status_t;

/* Clockwise display rotation angles in degrees */
typedef enum {
    KIRA_TOUCH_ROT_0   = 0,
    KIRA_TOUCH_ROT_90  = 90,
    KIRA_TOUCH_ROT_180 = 180,
    KIRA_TOUCH_ROT_270 = 270
} kira_touch_rotation_t;

/* Input tool classification */
typedef enum {
    KIRA_TOUCH_TOOL_FINGER = 0,
    KIRA_TOUCH_TOOL_STYLUS = 1,
    KIRA_TOUCH_TOOL_ERASER = 2,
    KIRA_TOUCH_TOOL_PALM   = 3
} kira_touch_tool_t;

/* Contact / stylus lifecycle phase (distinct from kira_gesture.h action enum) */
typedef enum {
    KIRA_TOUCH_PHASE_DOWN   = 0,
    KIRA_TOUCH_PHASE_MOVE   = 1,
    KIRA_TOUCH_PHASE_UP     = 2,
    KIRA_TOUCH_PHASE_HOVER  = 3,
    KIRA_TOUCH_PHASE_CANCEL = 4
} kira_touch_phase_t;

/* Reason a touch contact was filtered out by palm rejection */
typedef enum {
    KIRA_TOUCH_REJECT_NONE          = 0,
    KIRA_TOUCH_REJECT_PALM_TOOL     = 1,
    KIRA_TOUCH_REJECT_AREA          = 2,
    KIRA_TOUCH_REJECT_MAJOR_AXIS    = 3,
    KIRA_TOUCH_REJECT_EDGE_PALM     = 4,
    KIRA_TOUCH_REJECT_STYLUS_ACTIVE = 5,
    KIRA_TOUCH_REJECT_STICKY_PALM   = 6
} kira_touch_reject_reason_t;

/*
 * 2D Affine Calibration Matrix (row-major 2x3):
 *   screen_x = a * raw_x + b * raw_y + c
 *   screen_y = d * raw_x + e * raw_y + f
 */
typedef struct {
    double a;
    double b;
    double c;
    double d;
    double e;
    double f;
} kira_touch_affine_t;

/* Calibration correspondence pair: raw digitizer sample -> target screen px */
typedef struct {
    double raw_x;
    double raw_y;
    double screen_x;
    double screen_y;
} kira_touch_cal_point_t;

/* Palm-rejection contact area filter configuration */
typedef struct {
    bool     enabled;                 /* Master enable for palm filtering */
    double   max_contact_area;        /* Max allowed finger ellipse area (mm^2) */
    double   max_major_axis;          /* Max allowed major contact diameter (mm) */
    double   edge_margin_px;          /* Bezel margin (px) for stricter edge check */
    double   edge_max_contact_area;   /* Max allowed area inside bezel margin */
    bool     stylus_suppresses_touch; /* Reject fingers while stylus is active */
    uint64_t stylus_grace_ms;         /* Post-stylus-lift palm suppression window */
    bool     sticky_slot_rejection;   /* Keep rejecting a slot until PHASE_UP */
} kira_touch_palm_config_t;

/* Stylus / touch pressure normalization configuration */
typedef struct {
    uint32_t raw_min;      /* Minimum raw pressure (default 0) */
    uint32_t raw_max;      /* Maximum raw pressure (default 4095) */
    uint32_t deadzone_raw; /* Values <= deadzone_raw map to 0.0 */
    double   gamma;        /* Response curve exponent (> 0.0; 1.0 = linear) */
} kira_touch_pressure_config_t;

/* Raw event emitted by the touchscreen / stylus digitizer */
typedef struct {
    uint32_t           slot_id;      /* Multi-touch slot index [0..MAX_SLOTS-1] */
    kira_touch_tool_t  tool;         /* Finger, stylus, eraser, or palm */
    kira_touch_phase_t phase;        /* DOWN, MOVE, UP, HOVER, CANCEL */
    double             raw_x;        /* Raw digitizer X coordinate */
    double             raw_y;        /* Raw digitizer Y coordinate */
    uint32_t           raw_pressure; /* Raw pressure (typically 0..4095) */
    double             touch_major;  /* Contact ellipse major axis (mm) */
    double             touch_minor;  /* Contact ellipse minor axis (mm; 0=circle) */
    double             contact_area; /* Explicit contact area (0=derive from axes) */
    double             tilt_x;       /* Stylus tilt X in degrees (-90..90) */
    double             tilt_y;       /* Stylus tilt Y in degrees (-90..90) */
    uint32_t           buttons;      /* Stylus barrel button bitmask */
    uint64_t           timestamp_ms; /* Monotonic event timestamp in ms */
} kira_touch_raw_event_t;

/* Processed output event in logical (rotated) screen space */
typedef struct {
    uint32_t                   slot_id;
    kira_touch_tool_t          tool;
    kira_touch_phase_t         phase;
    double                     screen_x;      /* Calibrated + rotated logical X */
    double                     screen_y;      /* Calibrated + rotated logical Y */
    double                     unrotated_x;   /* Calibrated natural-panel X */
    double                     unrotated_y;   /* Calibrated natural-panel Y */
    double                     pressure;      /* Normalized pressure [0.0..1.0] */
    double                     contact_area;  /* Effective contact area */
    double                     tilt_x;        /* Rotated stylus tilt X */
    double                     tilt_y;        /* Rotated stylus tilt Y */
    uint32_t                   buttons;       /* Stylus barrel button bitmask */
    bool                       rejected;      /* True if filtered as palm */
    kira_touch_reject_reason_t reject_reason; /* Specific rejection reason */
    uint64_t                   timestamp_ms;
} kira_touch_event_t;

/* Per-slot tracking state */
typedef struct {
    bool                       active;
    bool                       palm_rejected;
    kira_touch_reject_reason_t reject_reason;
    kira_touch_tool_t          tool;
    double                     last_x;
    double                     last_y;
    double                     last_pressure;
    uint64_t                   last_timestamp_ms;
} kira_touch_contact_state_t;

/* Engine configuration */
typedef struct {
    double                       panel_width;    /* Natural unrotated width (px) */
    double                       panel_height;   /* Natural unrotated height (px) */
    kira_touch_rotation_t        rotation;       /* 0, 90, 180, or 270 deg CW */
    bool                         clamp_to_bounds;/* Clamp screen coords to panel */
    kira_touch_affine_t          calibration;    /* Raw -> natural panel matrix */
    kira_touch_palm_config_t     palm;           /* Palm rejection settings */
    kira_touch_pressure_config_t pressure;       /* Pressure normalization */
} kira_touch_config_t;

/* Engine runtime telemetry */
typedef struct {
    uint64_t total_events;
    uint64_t accepted_events;
    uint64_t rejected_palm_events;
    uint64_t stylus_events;
    uint32_t active_finger_count;
    bool     stylus_active;
} kira_touch_stats_t;

/* Main touchscreen & stylus calibration/rotation engine context */
typedef struct {
    kira_touch_config_t        config;
    kira_touch_contact_state_t slots[KIRA_TOUCH_MAX_SLOTS];
    bool                       stylus_in_proximity;
    bool                       stylus_in_contact;
    uint64_t                   stylus_last_active_ms;
    bool                       stylus_ever_seen;
    kira_touch_stats_t         stats;
} kira_touch_engine_t;

/* -------------------------------------------------------------------------
 * Configuration defaults
 * ------------------------------------------------------------------------- */

void kira_touch_affine_identity(kira_touch_affine_t *m);
void kira_touch_palm_config_default(kira_touch_palm_config_t *cfg);
void kira_touch_pressure_config_default(kira_touch_pressure_config_t *cfg);
void kira_touch_config_default(kira_touch_config_t *cfg,
                               double panel_width,
                               double panel_height);

/* -------------------------------------------------------------------------
 * Affine Calibration Matrix Operations
 * ------------------------------------------------------------------------- */

/*
 * Builds an affine matrix mapping [raw_min_x..raw_max_x] x [raw_min_y..raw_max_y]
 * onto [0..screen_w] x [0..screen_h], with optional axis swap and inversions.
 */
kira_touch_status_t kira_touch_affine_from_bounds(kira_touch_affine_t *out_m,
                                                  double raw_min_x,
                                                  double raw_max_x,
                                                  double raw_min_y,
                                                  double raw_max_y,
                                                  double screen_w,
                                                  double screen_h,
                                                  bool swap_xy,
                                                  bool invert_x,
                                                  bool invert_y);

/*
 * Solves the 2D affine calibration matrix from >= 3 correspondence points.
 * Uses exact 3x3 normal equations (exact for 3 non-collinear points,
 * least-squares optimal for > 3 points).
 */
kira_touch_status_t kira_touch_affine_solve(const kira_touch_cal_point_t *pts,
                                            size_t count,
                                            kira_touch_affine_t *out_m);

/* Computes the inverse affine matrix (screen -> raw digitizer). */
kira_touch_status_t kira_touch_affine_invert(const kira_touch_affine_t *m,
                                             kira_touch_affine_t *out_inv);

/* Applies affine matrix m to (raw_x, raw_y) -> (*out_x, *out_y). */
kira_touch_status_t kira_touch_affine_apply(const kira_touch_affine_t *m,
                                            double raw_x,
                                            double raw_y,
                                            double *out_x,
                                            double *out_y);

/* Computes RMS pixel error of matrix m across calibration sample points. */
kira_touch_status_t kira_touch_calibration_rms_error(
    const kira_touch_affine_t *m,
    const kira_touch_cal_point_t *pts,
    size_t count,
    double *out_rms);

/* -------------------------------------------------------------------------
 * 0 / 90 / 180 / 270-Degree Display Rotation Transform
 *
 * For a natural panel of size (W, H) and clockwise display rotation:
 *   0 deg   -> logical (W, H): rx = x,     ry = y
 *   90 deg  -> logical (H, W): rx = y,     ry = W - x
 *   180 deg -> logical (W, H): rx = W - x, ry = H - y
 *   270 deg -> logical (H, W): rx = H - y, ry = x
 * ------------------------------------------------------------------------- */

bool kira_touch_rotation_is_valid(kira_touch_rotation_t rot);

kira_touch_status_t kira_touch_logical_dimensions(double panel_w,
                                                  double panel_h,
                                                  kira_touch_rotation_t rot,
                                                  double *out_w,
                                                  double *out_h);

kira_touch_status_t kira_touch_rotate_point(double x,
                                            double y,
                                            double panel_w,
                                            double panel_h,
                                            kira_touch_rotation_t rot,
                                            double *out_x,
                                            double *out_y);

kira_touch_status_t kira_touch_unrotate_point(double rx,
                                              double ry,
                                              double panel_w,
                                              double panel_h,
                                              kira_touch_rotation_t rot,
                                              double *out_x,
                                              double *out_y);

kira_touch_status_t kira_touch_rotate_tilt(double tilt_x,
                                           double tilt_y,
                                           kira_touch_rotation_t rot,
                                           double *out_tilt_x,
                                           double *out_tilt_y);

/* -------------------------------------------------------------------------
 * Palm Rejection & Stylus Pressure Normalization Helpers
 * ------------------------------------------------------------------------- */

/*
 * Computes contact ellipse area from major and minor axes.
 * If minor <= 0 and major > 0, assumes a circular contact of diameter major.
 */
double kira_touch_contact_area(double touch_major, double touch_minor);

/*
 * Normalizes raw pressure (default 0..4095 -> 0.0..1.0).
 * If cfg is NULL, uses default linear 0..4095 normalization.
 */
double kira_touch_normalize_pressure(uint32_t raw_pressure,
                                     const kira_touch_pressure_config_t *cfg);

/* -------------------------------------------------------------------------
 * Stateful Calibration / Rotation / Palm-Rejection Engine API
 * ------------------------------------------------------------------------- */

kira_touch_status_t kira_touch_engine_init(kira_touch_engine_t *eng,
                                           const kira_touch_config_t *cfg);

kira_touch_status_t kira_touch_engine_reset_slots(kira_touch_engine_t *eng);

kira_touch_status_t kira_touch_engine_set_rotation(kira_touch_engine_t *eng,
                                                   kira_touch_rotation_t rot);

kira_touch_status_t kira_touch_engine_set_calibration(
    kira_touch_engine_t *eng,
    const kira_touch_affine_t *matrix);

kira_touch_status_t kira_touch_engine_calibrate(
    kira_touch_engine_t *eng,
    const kira_touch_cal_point_t *pts,
    size_t count,
    double *out_rms);

kira_touch_status_t kira_touch_engine_set_palm_config(
    kira_touch_engine_t *eng,
    const kira_touch_palm_config_t *palm_cfg);

kira_touch_status_t kira_touch_engine_set_pressure_config(
    kira_touch_engine_t *eng,
    const kira_touch_pressure_config_t *press_cfg);

kira_touch_status_t kira_touch_engine_process(kira_touch_engine_t *eng,
                                              const kira_touch_raw_event_t *raw,
                                              kira_touch_event_t *out_ev);

kira_touch_status_t kira_touch_engine_get_stats(const kira_touch_engine_t *eng,
                                                kira_touch_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TOUCH_H */
