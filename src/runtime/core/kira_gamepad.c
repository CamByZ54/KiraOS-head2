#include "kira_gamepad.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Pure C11 math helpers (no <math.h>, no -lm)
 * ========================================================================= */

/*
 * Contract: gp_isnan_f
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static bool gp_isnan_f(float x) {
    return !(x == x);
}

static float gp_clamp_f(float v, float lo, float hi) {
    if (gp_isnan_f(v)) {
        return lo;
    }
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

/* Full-precision Newton-Raphson sqrt in double without libm. */
/*
 * Contract: gp_sqrt_d
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static double gp_sqrt_d(double x) {
    if (!(x == x) || x <= 0.0) {
        return 0.0;
    }

    double scale = 1.0;
    while (x >= 1.0) {
        x *= 0.25;
        scale *= 2.0;
    }
    while (x < 0.25) {
        x *= 4.0;
        scale *= 0.5;
    }

    /* x is now in [0.25, 1.0). Initial guess has <6% relative error. */
    double g = 0.5 * (1.0 + x);
    for (int i = 0; i < 8; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g * scale;
}

/*
 * Contract: gp_sqrt_f
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static float gp_sqrt_f(float x) {
    if (gp_isnan_f(x) || x <= 0.0f) {
        return 0.0f;
    }
    return (float)gp_sqrt_d((double)x);
}

static float gp_normalize_bipolar(int32_t value, const kira_gp_axis_range_t *range) {
    if (!range || range->raw_max <= range->raw_min) {
        return 0.0f;
    }
    int64_t val = (int64_t)value;
    int64_t center = (int64_t)range->raw_center;
    if (val >= center) {
        int64_t span = (int64_t)range->raw_max - center;
        if (span <= 0) {
            return 0.0f;
        }
        double norm = (double)(val - center) / (double)span;
        return gp_clamp_f((float)norm, 0.0f, 1.0f);
    } else {
        int64_t span = center - (int64_t)range->raw_min;
        if (span <= 0) {
            return 0.0f;
        }
        double norm = (double)(val - center) / (double)span;
        return gp_clamp_f((float)norm, -1.0f, 0.0f);
    }
}

/*
 * Contract: gp_normalize_unipolar
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static float gp_normalize_unipolar(int32_t value, const kira_gp_axis_range_t *range) {
    if (!range || range->raw_max <= range->raw_min) {
        return 0.0f;
    }
    int64_t span = (int64_t)range->raw_max - (int64_t)range->raw_min;
    if (span <= 0) {
        return 0.0f;
    }
    double norm = (double)((int64_t)value - (int64_t)range->raw_min) / (double)span;
    return gp_clamp_f((float)norm, 0.0f, 1.0f);
}

/*
 * Contract: gp_valid_stick_cfg
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool gp_valid_stick_cfg(const kira_gp_stick_config_t *cfg) {
    if (!cfg) {
        return false;
    }
    if (gp_isnan_f(cfg->inner_deadzone) || gp_isnan_f(cfg->outer_threshold)) {
        return false;
    }
    if (cfg->inner_deadzone < 0.0f || cfg->inner_deadzone >= 0.99f) {
        return false;
    }
    if (cfg->outer_threshold <= cfg->inner_deadzone || cfg->outer_threshold > 1.0f) {
        return false;
    }
    return (unsigned)cfg->response_curve <= (unsigned)KIRA_GP_CURVE_HAIR_TRIGGER;
}

/*
 * Contract: gp_valid_trigger_cfg
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool gp_valid_trigger_cfg(const kira_gp_trigger_config_t *cfg) {
    if (!cfg) {
        return false;
    }
    if (gp_isnan_f(cfg->inner_deadzone) || gp_isnan_f(cfg->outer_threshold) ||
        gp_isnan_f(cfg->digital_threshold)) {
        return false;
    }
    if (cfg->inner_deadzone < 0.0f || cfg->inner_deadzone >= 0.99f) {
        return false;
    }
    if (cfg->outer_threshold <= cfg->inner_deadzone || cfg->outer_threshold > 1.0f) {
        return false;
    }
    if (cfg->digital_threshold < 0.0f || cfg->digital_threshold > 1.0f) {
        return false;
    }
    return (unsigned)cfg->curve <= (unsigned)KIRA_GP_CURVE_HAIR_TRIGGER;
}

/*
 * Contract: gp_set_bit
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void gp_set_bit(uint32_t *mask, kira_gp_button_t btn, bool pressed) {
    if ((unsigned)btn >= (unsigned)KIRA_GP_BTN_COUNT) {
        return;
    }
    uint32_t bit = KIRA_GP_BTN_BIT(btn);
    if (pressed) {
        *mask |= bit;
    } else {
        *mask &= ~bit;
    }
}

/* =========================================================================
 * Profile configuration & button mapping
 * ========================================================================= */

/*
 * Contract: kira_gp_config_default
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_config_default(kira_gp_config_t *cfg, kira_gp_profile_id_t profile) {
    if (!cfg) {
        return -1;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->profile = profile;

    cfg->left_stick.inner_deadzone = 0.15f;
    cfg->left_stick.outer_threshold = 0.95f;
    cfg->left_stick.response_curve = KIRA_GP_CURVE_LINEAR;
    cfg->left_stick.invert_x = false;
    cfg->left_stick.invert_y = false;

    cfg->right_stick = cfg->left_stick;

    cfg->left_trigger.inner_deadzone = 0.05f;
    cfg->left_trigger.outer_threshold = 0.95f;
    cfg->left_trigger.digital_threshold = 0.50f;
    cfg->left_trigger.curve = KIRA_GP_CURVE_LINEAR;

    cfg->right_trigger = cfg->left_trigger;

    switch (profile) {
    case KIRA_GP_PROFILE_DUALSENSE:
        /* hid-playstation exposes 0..255 centered at 128 for sticks and 0..255 for triggers */
        cfg->stick_range.raw_min = 0;
        cfg->stick_range.raw_max = 255;
        cfg->stick_range.raw_center = 128;
        cfg->trigger_range.raw_min = 0;
        cfg->trigger_range.raw_max = 255;
        cfg->trigger_range.raw_center = 0;
        break;

    case KIRA_GP_PROFILE_XBOX:
        /* xpad exposes -32768..32767 sticks and 0..1023 triggers */
        cfg->stick_range.raw_min = -32768;
        cfg->stick_range.raw_max = 32767;
        cfg->stick_range.raw_center = 0;
        cfg->trigger_range.raw_min = 0;
        cfg->trigger_range.raw_max = 1023;
        cfg->trigger_range.raw_center = 0;
        break;

    case KIRA_GP_PROFILE_STEAM_DECK:
        /* hid-steam exposes -32768..32767 sticks and 0..32767 triggers */
        cfg->stick_range.raw_min = -32768;
        cfg->stick_range.raw_max = 32767;
        cfg->stick_range.raw_center = 0;
        cfg->trigger_range.raw_min = 0;
        cfg->trigger_range.raw_max = 32767;
        cfg->trigger_range.raw_center = 0;
        break;

    case KIRA_GP_PROFILE_EVDEV_GENERIC:
    default:
        cfg->profile = KIRA_GP_PROFILE_EVDEV_GENERIC;
        cfg->stick_range.raw_min = -32768;
        cfg->stick_range.raw_max = 32767;
        cfg->stick_range.raw_center = 0;
        cfg->trigger_range.raw_min = 0;
        cfg->trigger_range.raw_max = 255;
        cfg->trigger_range.raw_center = 0;
        break;
    }

    for (uint32_t i = 0; i < (uint32_t)KIRA_GP_BTN_COUNT; ++i) {
        cfg->button_remap[i] = (uint8_t)i;
    }
    return 0;
}

/*
 * Contract: kira_gp_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_gp_init(kira_gp_ctx_t *ctx, kira_gp_profile_id_t profile) {
    if (!ctx) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (kira_gp_config_default(&ctx->config, profile) != 0) {
        return -1;
    }
    ctx->connected = true;
    return 0;
}

/*
 * Contract: kira_gp_set_config
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_set_config(kira_gp_ctx_t *ctx, const kira_gp_config_t *cfg) {
    if (!ctx || !cfg) {
        return -1;
    }
    if (!gp_valid_stick_cfg(&cfg->left_stick) || !gp_valid_stick_cfg(&cfg->right_stick)) {
        return -1;
    }
    if (!gp_valid_trigger_cfg(&cfg->left_trigger) || !gp_valid_trigger_cfg(&cfg->right_trigger)) {
        return -1;
    }
    if (cfg->stick_range.raw_min >= cfg->stick_range.raw_max ||
        cfg->stick_range.raw_center < cfg->stick_range.raw_min ||
        cfg->stick_range.raw_center > cfg->stick_range.raw_max) {
        return -1;
    }
    if (cfg->trigger_range.raw_min >= cfg->trigger_range.raw_max) {
        return -1;
    }
    for (uint32_t i = 0; i < (uint32_t)KIRA_GP_BTN_COUNT; ++i) {
        uint8_t dst = cfg->button_remap[i];
        if (dst != (uint8_t)KIRA_GP_BTN_NONE && dst >= (uint8_t)KIRA_GP_BTN_COUNT) {
            return -1;
        }
    }
    ctx->config = *cfg;
    return 0;
}

/*
 * Contract: kira_gp_set_profile
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_set_profile(kira_gp_ctx_t *ctx, kira_gp_profile_id_t profile) {
    if (!ctx) {
        return -1;
    }
    if (kira_gp_config_default(&ctx->config, profile) != 0) {
        return -1;
    }
    kira_gp_reset_state(ctx);
    return 0;
}

void kira_gp_set_connected(kira_gp_ctx_t *ctx, bool connected) {
    if (!ctx) {
        return;
    }
    ctx->connected = connected;
    if (!connected) {
        kira_gp_reset_state(ctx);
    }
}

/*
 * Contract: kira_gp_reset_state
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
void kira_gp_reset_state(kira_gp_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    ctx->raw_buttons = 0U;
    ctx->raw_lx = 0.0f;
    ctx->raw_ly = 0.0f;
    ctx->raw_rx = 0.0f;
    ctx->raw_ry = 0.0f;
    ctx->raw_lt = 0.0f;
    ctx->raw_rt = 0.0f;
    ctx->needs_resync = false;
}

/*
 * Contract: kira_gp_detect_profile
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_gp_profile_id_t kira_gp_detect_profile(uint16_t vendor_id, uint16_t product_id) {
    if (vendor_id == KIRA_GP_VID_MICROSOFT) {
        return KIRA_GP_PROFILE_XBOX;
    }
    if (vendor_id == KIRA_GP_VID_SONY &&
        (product_id == KIRA_GP_PID_DUALSENSE || product_id == KIRA_GP_PID_DUALSENSE_EDGE)) {
        return KIRA_GP_PROFILE_DUALSENSE;
    }
    if (vendor_id == KIRA_GP_VID_VALVE && product_id == KIRA_GP_PID_STEAM_DECK) {
        return KIRA_GP_PROFILE_STEAM_DECK;
    }
    return KIRA_GP_PROFILE_EVDEV_GENERIC;
}

/*
 * Contract: kira_gp_remap_button
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_remap_button(kira_gp_ctx_t *ctx, kira_gp_button_t src, kira_gp_button_t dst) {
    if (!ctx || (unsigned)src >= (unsigned)KIRA_GP_BTN_COUNT) {
        return -1;
    }
    if (dst != KIRA_GP_BTN_NONE && (unsigned)dst >= (unsigned)KIRA_GP_BTN_COUNT) {
        return -1;
    }
    ctx->config.button_remap[src] = (uint8_t)dst;
    return 0;
}

int kira_gp_swap_buttons(kira_gp_ctx_t *ctx, kira_gp_button_t a, kira_gp_button_t b) {
    if (!ctx || (unsigned)a >= (unsigned)KIRA_GP_BTN_COUNT ||
        (unsigned)b >= (unsigned)KIRA_GP_BTN_COUNT) {
        return -1;
    }
    uint8_t tmp = ctx->config.button_remap[a];
    ctx->config.button_remap[a] = ctx->config.button_remap[b];
    ctx->config.button_remap[b] = tmp;
    return 0;
}

/*
 * Contract: kira_gp_reset_remap
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
void kira_gp_reset_remap(kira_gp_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    for (uint32_t i = 0; i < (uint32_t)KIRA_GP_BTN_COUNT; ++i) {
        ctx->config.button_remap[i] = (uint8_t)i;
    }
}

/* =========================================================================
 * Analog stick radial deadzone & trigger response curve math
 * ========================================================================= */

/*
 * Contract: kira_gp_apply_curve
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
float kira_gp_apply_curve(float t, kira_gp_curve_t curve) {
    t = gp_clamp_f(t, 0.0f, 1.0f);
    switch (curve) {
    case KIRA_GP_CURVE_LINEAR:
        return t;
    case KIRA_GP_CURVE_QUADRATIC:
        return t * t;
    case KIRA_GP_CURVE_CUBIC:
        return t * t * t;
    case KIRA_GP_CURVE_SQRT:
        return gp_sqrt_f(t);
    case KIRA_GP_CURVE_S_CURVE:
        return t * t * (3.0f - 2.0f * t);
    case KIRA_GP_CURVE_HAIR_TRIGGER:
        return (t > 0.0f) ? 1.0f : 0.0f;
    default:
        return t;
    }
}

/*
 * Contract: kira_gp_process_stick
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_gp_stick_t kira_gp_process_stick(float raw_x, float raw_y,
                                      const kira_gp_stick_config_t *cfg) {
    kira_gp_stick_t out;
    memset(&out, 0, sizeof(out));

    float cx = gp_isnan_f(raw_x) ? 0.0f : gp_clamp_f(raw_x, -1.0f, 1.0f);
    float cy = gp_isnan_f(raw_y) ? 0.0f : gp_clamp_f(raw_y, -1.0f, 1.0f);

    float inner = 0.15f;
    float outer = 0.95f;
    kira_gp_curve_t curve = KIRA_GP_CURVE_LINEAR;

    if (cfg && gp_valid_stick_cfg(cfg)) {
        inner = cfg->inner_deadzone;
        outer = cfg->outer_threshold;
        curve = cfg->response_curve;
        if (cfg->invert_x) {
            cx = -cx;
        }
        if (cfg->invert_y) {
            cy = -cy;
        }
    }

    out.raw_x = cx;
    out.raw_y = cy;

    double r_sq = (double)cx * (double)cx + (double)cy * (double)cy;
    double inner_d = (double)inner;
    if (r_sq <= inner_d * inner_d || r_sq <= 1e-14) {
        out.x = 0.0f;
        out.y = 0.0f;
        out.magnitude = 0.0f;
        return out;
    }
    double r = gp_sqrt_d(r_sq);

    /* Rescale radial magnitude from [inner, outer] to [0.0, 1.0] with outer-ring clamp. */
    double norm_mag;
    if (r >= (double)outer) {
        norm_mag = 1.0;
    } else {
        norm_mag = (r - (double)inner) / ((double)outer - (double)inner);
    }

    float shaped = kira_gp_apply_curve((float)norm_mag, curve);
    double inv_r = 1.0 / r;

    out.x = gp_clamp_f((float)((double)cx * inv_r * (double)shaped), -1.0f, 1.0f);
    out.y = gp_clamp_f((float)((double)cy * inv_r * (double)shaped), -1.0f, 1.0f);
    out.magnitude = shaped;
    return out;
}

/*
 * Contract: kira_gp_process_trigger
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_gp_trigger_t kira_gp_process_trigger(float raw_value,
                                          const kira_gp_trigger_config_t *cfg) {
    kira_gp_trigger_t out;
    memset(&out, 0, sizeof(out));

    float clamped = gp_clamp_f(raw_value, 0.0f, 1.0f);
    out.raw = clamped;

    float inner = 0.05f;
    float outer = 0.95f;
    float dig_thresh = 0.50f;
    kira_gp_curve_t curve = KIRA_GP_CURVE_LINEAR;

    if (cfg && gp_valid_trigger_cfg(cfg)) {
        inner = cfg->inner_deadzone;
        outer = cfg->outer_threshold;
        dig_thresh = cfg->digital_threshold;
        curve = cfg->curve;
    }

    if (clamped <= inner) {
        out.value = 0.0f;
        out.pressed = false;
        return out;
    }

    float t;
    if (clamped >= outer) {
        t = 1.0f;
    } else {
        t = (clamped - inner) / (outer - inner);
    }

    out.value = kira_gp_apply_curve(t, curve);
    out.pressed = (out.value >= dig_thresh);
    return out;
}

/* =========================================================================
 * Raw event ingestion: Linux evdev, XInput, DualSense
 * ========================================================================= */

/*
 * Contract: gp_evdev_code_to_button
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static kira_gp_button_t gp_evdev_code_to_button(kira_gp_profile_id_t profile, uint16_t code) {
    switch (code) {
    case KIRA_GP_BTN_CODE_SOUTH:
        return KIRA_GP_BTN_SOUTH;
    case KIRA_GP_BTN_CODE_EAST:
        return KIRA_GP_BTN_EAST;
    case KIRA_GP_BTN_CODE_NORTH:
        /* Linux evdev quirk: DualSense reports Triangle on 0x133 (NORTH),
         * while Xbox/xpad and Steam Deck report X (WEST) on 0x133. */
        return (profile == KIRA_GP_PROFILE_DUALSENSE) ? KIRA_GP_BTN_NORTH : KIRA_GP_BTN_WEST;
    case KIRA_GP_BTN_CODE_WEST:
        /* DualSense reports Square on 0x134 (WEST); Xbox/Steam Deck report Y (NORTH). */
        return (profile == KIRA_GP_PROFILE_DUALSENSE) ? KIRA_GP_BTN_WEST : KIRA_GP_BTN_NORTH;
    case KIRA_GP_BTN_CODE_TL:
        return KIRA_GP_BTN_LB;
    case KIRA_GP_BTN_CODE_TR:
        return KIRA_GP_BTN_RB;
    case KIRA_GP_BTN_CODE_TL2:
        return KIRA_GP_BTN_LT_DIGITAL;
    case KIRA_GP_BTN_CODE_TR2:
        return KIRA_GP_BTN_RT_DIGITAL;
    case KIRA_GP_BTN_CODE_SELECT:
        return KIRA_GP_BTN_BACK;
    case KIRA_GP_BTN_CODE_START:
        return KIRA_GP_BTN_START;
    case KIRA_GP_BTN_CODE_MODE:
        return KIRA_GP_BTN_GUIDE;
    case KIRA_GP_BTN_CODE_THUMBL:
        return KIRA_GP_BTN_L3;
    case KIRA_GP_BTN_CODE_THUMBR:
        return KIRA_GP_BTN_R3;
    case KIRA_GP_BTN_CODE_DPAD_UP:
        return KIRA_GP_BTN_DPAD_UP;
    case KIRA_GP_BTN_CODE_DPAD_DOWN:
        return KIRA_GP_BTN_DPAD_DOWN;
    case KIRA_GP_BTN_CODE_DPAD_LEFT:
        return KIRA_GP_BTN_DPAD_LEFT;
    case KIRA_GP_BTN_CODE_DPAD_RIGHT:
        return KIRA_GP_BTN_DPAD_RIGHT;
    case KIRA_GP_BTN_CODE_TOUCHPAD:
        return KIRA_GP_BTN_TOUCHPAD;
    case KIRA_GP_BTN_CODE_MUTE:
        return KIRA_GP_BTN_MUTE;
    case KIRA_GP_BTN_CODE_QUICK_ACC:
        return KIRA_GP_BTN_QUICK_ACCESS;
    case KIRA_GP_BTN_CODE_GRIP_L4:
        return KIRA_GP_BTN_PADDLE_L4;
    case KIRA_GP_BTN_CODE_GRIP_L5:
        return KIRA_GP_BTN_PADDLE_L5;
    case KIRA_GP_BTN_CODE_GRIP_R4:
        return KIRA_GP_BTN_PADDLE_R4;
    case KIRA_GP_BTN_CODE_GRIP_R5:
        return KIRA_GP_BTN_PADDLE_R5;
    default:
        return KIRA_GP_BTN_NONE;
    }
}

/*
 * Contract: kira_gp_feed_evdev
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_feed_evdev(kira_gp_ctx_t *ctx, uint16_t type, uint16_t code,
                       int32_t value, uint64_t timestamp_us) {
    if (!ctx) {
        return -1;
    }
    ctx->last_timestamp_us = timestamp_us;

    if (type == KIRA_GP_EV_SYN) {
        if (code == KIRA_GP_SYN_DROPPED) {
            ctx->needs_resync = true;
            ctx->syn_dropped_count += 1U;
        }
        return 0;
    }

    if (type == KIRA_GP_EV_KEY) {
        kira_gp_button_t btn = gp_evdev_code_to_button(ctx->config.profile, code);
        if (btn == KIRA_GP_BTN_NONE) {
            return 0;
        }
        gp_set_bit(&ctx->raw_buttons, btn, value != 0);
        return 0;
    }

    if (type == KIRA_GP_EV_ABS) {
        switch (code) {
        case KIRA_GP_ABS_X:
            ctx->raw_lx = gp_normalize_bipolar(value, &ctx->config.stick_range);
            break;
        case KIRA_GP_ABS_Y:
            /* Evdev Y is negative-up; negate to canonical +Y up. */
            ctx->raw_ly = -gp_normalize_bipolar(value, &ctx->config.stick_range);
            break;
        case KIRA_GP_ABS_RX:
            ctx->raw_rx = gp_normalize_bipolar(value, &ctx->config.stick_range);
            break;
        case KIRA_GP_ABS_RY:
            /* Evdev RY is negative-up; negate to canonical +Y up. */
            ctx->raw_ry = -gp_normalize_bipolar(value, &ctx->config.stick_range);
            break;
        case KIRA_GP_ABS_Z:
            ctx->raw_lt = gp_normalize_unipolar(value, &ctx->config.trigger_range);
            break;
        case KIRA_GP_ABS_RZ:
            ctx->raw_rt = gp_normalize_unipolar(value, &ctx->config.trigger_range);
            break;
        case KIRA_GP_ABS_HAT0X:
            gp_set_bit(&ctx->raw_buttons, KIRA_GP_BTN_DPAD_LEFT, value < 0);
            gp_set_bit(&ctx->raw_buttons, KIRA_GP_BTN_DPAD_RIGHT, value > 0);
            break;
        case KIRA_GP_ABS_HAT0Y:
            /* Evdev HAT0Y: -1 is up, +1 is down */
            gp_set_bit(&ctx->raw_buttons, KIRA_GP_BTN_DPAD_UP, value < 0);
            gp_set_bit(&ctx->raw_buttons, KIRA_GP_BTN_DPAD_DOWN, value > 0);
            break;
        default:
            break;
        }
        return 0;
    }

    return 0;
}

/*
 * Contract: kira_gp_feed_xinput
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_feed_xinput(kira_gp_ctx_t *ctx, const kira_gp_xinput_packet_t *pkt,
                        uint64_t timestamp_us) {
    if (!ctx || !pkt) {
        return -1;
    }

    ctx->last_timestamp_us = timestamp_us;

    uint32_t btns = 0U;
    if (pkt->buttons & KIRA_GP_XINPUT_A)              btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH);
    if (pkt->buttons & KIRA_GP_XINPUT_B)              btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_EAST);
    if (pkt->buttons & KIRA_GP_XINPUT_X)              btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_WEST);
    if (pkt->buttons & KIRA_GP_XINPUT_Y)              btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_NORTH);
    if (pkt->buttons & KIRA_GP_XINPUT_LEFT_SHOULDER)  btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_LB);
    if (pkt->buttons & KIRA_GP_XINPUT_RIGHT_SHOULDER) btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_RB);
    if (pkt->buttons & KIRA_GP_XINPUT_BACK)           btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_BACK);
    if (pkt->buttons & KIRA_GP_XINPUT_START)          btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_START);
    if (pkt->buttons & KIRA_GP_XINPUT_GUIDE)          btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_GUIDE);
    if (pkt->buttons & KIRA_GP_XINPUT_LEFT_THUMB)     btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_L3);
    if (pkt->buttons & KIRA_GP_XINPUT_RIGHT_THUMB)    btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_R3);
    if (pkt->buttons & KIRA_GP_XINPUT_DPAD_UP)        btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP);
    if (pkt->buttons & KIRA_GP_XINPUT_DPAD_DOWN)      btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_DOWN);
    if (pkt->buttons & KIRA_GP_XINPUT_DPAD_LEFT)      btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT);
    if (pkt->buttons & KIRA_GP_XINPUT_DPAD_RIGHT)     btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_RIGHT);
    ctx->raw_buttons = btns;

    static const kira_gp_axis_range_t xinput_stick = { -32768, 32767, 0 };
    static const kira_gp_axis_range_t xinput_trig  = { 0, 255, 0 };

    /* XInput +Y is already up. */
    ctx->raw_lx = gp_normalize_bipolar(pkt->thumb_lx, &xinput_stick);
    ctx->raw_ly = gp_normalize_bipolar(pkt->thumb_ly, &xinput_stick);
    ctx->raw_rx = gp_normalize_bipolar(pkt->thumb_rx, &xinput_stick);
    ctx->raw_ry = gp_normalize_bipolar(pkt->thumb_ry, &xinput_stick);
    ctx->raw_lt = gp_normalize_unipolar(pkt->left_trigger, &xinput_trig);
    ctx->raw_rt = gp_normalize_unipolar(pkt->right_trigger, &xinput_trig);
    return 0;
}

/*
 * Contract: kira_gp_feed_dualsense
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_feed_dualsense(kira_gp_ctx_t *ctx, const kira_gp_dualsense_packet_t *pkt,
                           uint64_t timestamp_us) {
    if (!ctx || !pkt) {
        return -1;
    }

    ctx->last_timestamp_us = timestamp_us;

    uint32_t btns = 0U;
    if (pkt->buttons & KIRA_GP_DS_CROSS)    btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH);
    if (pkt->buttons & KIRA_GP_DS_CIRCLE)   btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_EAST);
    if (pkt->buttons & KIRA_GP_DS_SQUARE)   btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_WEST);
    if (pkt->buttons & KIRA_GP_DS_TRIANGLE) btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_NORTH);
    if (pkt->buttons & KIRA_GP_DS_L1)       btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_LB);
    if (pkt->buttons & KIRA_GP_DS_R1)       btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_RB);
    if (pkt->buttons & KIRA_GP_DS_L2_BTN)   btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_LT_DIGITAL);
    if (pkt->buttons & KIRA_GP_DS_R2_BTN)   btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_RT_DIGITAL);
    if (pkt->buttons & KIRA_GP_DS_CREATE)   btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_BACK);
    if (pkt->buttons & KIRA_GP_DS_OPTIONS)  btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_START);
    if (pkt->buttons & KIRA_GP_DS_PS)       btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_GUIDE);
    if (pkt->buttons & KIRA_GP_DS_L3)       btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_L3);
    if (pkt->buttons & KIRA_GP_DS_R3)       btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_R3);
    if (pkt->buttons & KIRA_GP_DS_TOUCHPAD) btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_TOUCHPAD);
    if (pkt->buttons & KIRA_GP_DS_MUTE)     btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_MUTE);

    /* DualSense 4-bit hat switch: 0=N, 1=NE, 2=E, 3=SE, 4=S, 5=SW, 6=W, 7=NW, >=8=center */
    switch (pkt->hat) {
    case 0: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP); break;
    case 1: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP)   | KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_RIGHT); break;
    case 2: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_RIGHT); break;
    case 3: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_DOWN) | KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_RIGHT); break;
    case 4: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_DOWN); break;
    case 5: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_DOWN) | KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT); break;
    case 6: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT); break;
    case 7: btns |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP)   | KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT); break;
    default: break;
    }

    ctx->raw_buttons = btns;

    static const kira_gp_axis_range_t ds_stick = { 0, 255, 128 };
    static const kira_gp_axis_range_t ds_trig  = { 0, 255, 0 };

    /* DualSense HID Y: 0 is up, 255 is down; negate to canonical +Y up. */
    ctx->raw_lx = gp_normalize_bipolar(pkt->lx, &ds_stick);
    ctx->raw_ly = -gp_normalize_bipolar(pkt->ly, &ds_stick);
    ctx->raw_rx = gp_normalize_bipolar(pkt->rx, &ds_stick);
    ctx->raw_ry = -gp_normalize_bipolar(pkt->ry, &ds_stick);
    ctx->raw_lt = gp_normalize_unipolar(pkt->l2, &ds_trig);
    ctx->raw_rt = gp_normalize_unipolar(pkt->r2, &ds_trig);
    return 0;
}

/* =========================================================================
 * Normalized controller state snapshot
 * ========================================================================= */

/*
 * Contract: gp_apply_button_remap
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint32_t gp_apply_button_remap(const kira_gp_config_t *cfg, uint32_t raw_buttons) {
    uint32_t mapped = 0U;
    for (uint32_t src = 0; src < (uint32_t)KIRA_GP_BTN_COUNT; ++src) {
        if ((raw_buttons & KIRA_GP_BTN_BIT(src)) != 0U) {
            uint8_t dst = cfg->button_remap[src];
            if (dst < (uint8_t)KIRA_GP_BTN_COUNT) {
                mapped |= KIRA_GP_BTN_BIT(dst);
            }
        }
    }
    return mapped;
}

/*
 * Contract: gp_build_snapshot
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void gp_build_snapshot(const kira_gp_ctx_t *ctx, kira_gp_snapshot_t *out,
                              uint64_t next_seq) {
    memset(out, 0, sizeof(*out));
    out->timestamp_us = ctx->last_timestamp_us;
    out->sequence = next_seq;
    out->profile = ctx->config.profile;
    out->connected = ctx->connected;

    if (!ctx->connected) {
        out->buttons = 0U;
        out->buttons_pressed = 0U;
        out->buttons_released = ctx->prev_buttons;
        return;
    }

    out->left_stick = kira_gp_process_stick(ctx->raw_lx, ctx->raw_ly, &ctx->config.left_stick);
    out->right_stick = kira_gp_process_stick(ctx->raw_rx, ctx->raw_ry, &ctx->config.right_stick);
    out->left_trigger = kira_gp_process_trigger(ctx->raw_lt, &ctx->config.left_trigger);
    out->right_trigger = kira_gp_process_trigger(ctx->raw_rt, &ctx->config.right_trigger);

    uint32_t effective_raw = ctx->raw_buttons;
    if (out->left_trigger.pressed) {
        effective_raw |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_LT_DIGITAL);
    }
    if (out->right_trigger.pressed) {
        effective_raw |= KIRA_GP_BTN_BIT(KIRA_GP_BTN_RT_DIGITAL);
    }

    uint32_t remapped = gp_apply_button_remap(&ctx->config, effective_raw);
    out->buttons = remapped;
    out->buttons_pressed = remapped & ~ctx->prev_buttons;
    out->buttons_released = ctx->prev_buttons & ~remapped;

    int8_t dx = 0;
    int8_t dy = 0;
    if (remapped & KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_RIGHT)) dx += 1;
    if (remapped & KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT))  dx -= 1;
    if (remapped & KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP))    dy += 1;
    if (remapped & KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_DOWN))  dy -= 1;
    out->dpad_x = dx;
    out->dpad_y = dy;
}

/*
 * Contract: kira_gp_snapshot
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_gp_snapshot(kira_gp_ctx_t *ctx, kira_gp_snapshot_t *out) {
    if (!ctx || !out) {
        return -1;
    }
    ctx->sequence += 1U;
    gp_build_snapshot(ctx, out, ctx->sequence);
    ctx->prev_buttons = out->buttons;
    return 0;
}

int kira_gp_peek_snapshot(const kira_gp_ctx_t *ctx, kira_gp_snapshot_t *out) {
    if (!ctx || !out) {
        return -1;
    }
    gp_build_snapshot(ctx, out, ctx->sequence);
    return 0;
}

/* =========================================================================
 * Human-readable names & diagnostic formatting
 * ========================================================================= */

/*
 * Contract: kira_gp_profile_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gp_profile_name(kira_gp_profile_id_t profile) {
    switch (profile) {
    case KIRA_GP_PROFILE_EVDEV_GENERIC: return "Evdev-Generic";
    case KIRA_GP_PROFILE_XBOX:          return "Xbox-XInput";
    case KIRA_GP_PROFILE_DUALSENSE:     return "DualSense";
    case KIRA_GP_PROFILE_STEAM_DECK:    return "Steam-Deck";
    default:                            return "Unknown";
    }
}

const char *kira_gp_curve_name(kira_gp_curve_t curve) {
    switch (curve) {
    case KIRA_GP_CURVE_LINEAR:       return "linear";
    case KIRA_GP_CURVE_QUADRATIC:    return "quadratic";
    case KIRA_GP_CURVE_CUBIC:        return "cubic";
    case KIRA_GP_CURVE_SQRT:         return "sqrt";
    case KIRA_GP_CURVE_S_CURVE:      return "s-curve";
    case KIRA_GP_CURVE_HAIR_TRIGGER: return "hair-trigger";
    default:                         return "unknown";
    }
}

/*
 * Contract: kira_gp_button_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_gp_button_name(kira_gp_button_t btn, kira_gp_profile_id_t profile) {
    if (btn == KIRA_GP_BTN_NONE) {
        return "None";
    }
    bool is_ps = (profile == KIRA_GP_PROFILE_DUALSENSE);
    bool is_deck = (profile == KIRA_GP_PROFILE_STEAM_DECK);

    switch (btn) {
    case KIRA_GP_BTN_SOUTH:        return is_ps ? "Cross"    : "A";
    case KIRA_GP_BTN_EAST:         return is_ps ? "Circle"   : "B";
    case KIRA_GP_BTN_WEST:         return is_ps ? "Square"   : "X";
    case KIRA_GP_BTN_NORTH:        return is_ps ? "Triangle" : "Y";
    case KIRA_GP_BTN_LB:           return is_ps ? "L1"       : (is_deck ? "L1" : "LB");
    case KIRA_GP_BTN_RB:           return is_ps ? "R1"       : (is_deck ? "R1" : "RB");
    case KIRA_GP_BTN_LT_DIGITAL:   return is_ps ? "L2"       : (is_deck ? "L2" : "LT");
    case KIRA_GP_BTN_RT_DIGITAL:   return is_ps ? "R2"       : (is_deck ? "R2" : "RT");
    case KIRA_GP_BTN_BACK:         return is_ps ? "Create"   : "View";
    case KIRA_GP_BTN_START:        return is_ps ? "Options"  : "Menu";
    case KIRA_GP_BTN_GUIDE:        return is_ps ? "PS"       : (is_deck ? "Steam" : "Xbox");
    case KIRA_GP_BTN_L3:           return "L3";
    case KIRA_GP_BTN_R3:           return "R3";
    case KIRA_GP_BTN_DPAD_UP:      return "DPad-Up";
    case KIRA_GP_BTN_DPAD_DOWN:    return "DPad-Down";
    case KIRA_GP_BTN_DPAD_LEFT:    return "DPad-Left";
    case KIRA_GP_BTN_DPAD_RIGHT:   return "DPad-Right";
    case KIRA_GP_BTN_TOUCHPAD:     return "Touchpad";
    case KIRA_GP_BTN_MUTE:         return "Mute";
    case KIRA_GP_BTN_QUICK_ACCESS: return "Quick-Access";
    case KIRA_GP_BTN_PADDLE_L4:    return "L4";
    case KIRA_GP_BTN_PADDLE_L5:    return "L5";
    case KIRA_GP_BTN_PADDLE_R4:    return "R4";
    case KIRA_GP_BTN_PADDLE_R5:    return "R5";
    default:                       return "Unknown";
    }
}

/*
 * Contract: kira_gp_format_snapshot
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_gp_format_snapshot(const kira_gp_snapshot_t *snap, char *buf, size_t buf_size) {
    if (!snap || !buf || buf_size == 0) {
        return -1;
    }
    int n = snprintf(
        buf, buf_size,
        "[%s #%llu %s] LS=(%.2f,%.2f|%.2f) RS=(%.2f,%.2f|%.2f) LT=%.2f RT=%.2f DP=(%d,%d) BTN=0x%06X",
        kira_gp_profile_name(snap->profile),
        (unsigned long long)snap->sequence,
        snap->connected ? "ON" : "OFF",
        (double)snap->left_stick.x,
        (double)snap->left_stick.y,
        (double)snap->left_stick.magnitude,
        (double)snap->right_stick.x,
        (double)snap->right_stick.y,
        (double)snap->right_stick.magnitude,
        (double)snap->left_trigger.value,
        (double)snap->right_trigger.value,
        (int)snap->dpad_x,
        (int)snap->dpad_y,
        (unsigned)snap->buttons);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}
