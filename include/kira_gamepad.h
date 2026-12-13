#ifndef KIRA_GAMEPAD_H
#define KIRA_GAMEPAD_H

/*
 * KiraOS v0.8.0 — Gamepad XInput / DualSense / Evdev Remapper
 *
 * Pure C11, 100% self-contained (zero external libraries, no -lm).
 * Provides:
 *   - Radial analog stick deadzone, outer-ring clamping, and response shaping
 *   - Trigger response curve mapping (linear, quadratic, cubic, sqrt, S-curve, hair-trigger)
 *   - Xbox / DualSense / Steam Deck / Evdev controller profiles & custom button remapping
 *   - Raw event ingestion (Linux evdev, XInput packet, DualSense report)
 *   - Normalized controller state snapshot with rising/falling edge detection
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * Linux evdev event type & code constants (self-contained, no linux/input.h)
 * ========================================================================= */
#define KIRA_GP_EV_SYN          0x00U
#define KIRA_GP_EV_KEY          0x01U
#define KIRA_GP_EV_ABS          0x03U

/* Evdev synchronization event codes */
#define KIRA_GP_SYN_REPORT      0x00U
#define KIRA_GP_SYN_DROPPED     0x03U

/* Evdev absolute axis codes */
#define KIRA_GP_ABS_X           0x00U
#define KIRA_GP_ABS_Y           0x01U
#define KIRA_GP_ABS_Z           0x02U
#define KIRA_GP_ABS_RX          0x03U
#define KIRA_GP_ABS_RY          0x04U
#define KIRA_GP_ABS_RZ          0x05U
#define KIRA_GP_ABS_HAT0X       0x10U
#define KIRA_GP_ABS_HAT0Y       0x11U

/* Evdev gamepad button codes */
#define KIRA_GP_BTN_CODE_SOUTH      0x130U /* BTN_SOUTH / BTN_A */
#define KIRA_GP_BTN_CODE_EAST       0x131U /* BTN_EAST  / BTN_B */
#define KIRA_GP_BTN_CODE_C          0x132U /* BTN_C */
#define KIRA_GP_BTN_CODE_NORTH      0x133U /* BTN_NORTH / BTN_X */
#define KIRA_GP_BTN_CODE_WEST       0x134U /* BTN_WEST  / BTN_Y */
#define KIRA_GP_BTN_CODE_Z          0x135U /* BTN_Z */
#define KIRA_GP_BTN_CODE_TL         0x136U /* BTN_TL  (L1/LB) */
#define KIRA_GP_BTN_CODE_TR         0x137U /* BTN_TR  (R1/RB) */
#define KIRA_GP_BTN_CODE_TL2        0x138U /* BTN_TL2 (L2/LT) */
#define KIRA_GP_BTN_CODE_TR2        0x139U /* BTN_TR2 (R2/RT) */
#define KIRA_GP_BTN_CODE_SELECT     0x13AU /* BTN_SELECT / BACK / CREATE */
#define KIRA_GP_BTN_CODE_START      0x13BU /* BTN_START  / OPTIONS / MENU */
#define KIRA_GP_BTN_CODE_MODE       0x13CU /* BTN_MODE   / GUIDE / PS / STEAM */
#define KIRA_GP_BTN_CODE_THUMBL     0x13DU /* BTN_THUMBL (L3) */
#define KIRA_GP_BTN_CODE_THUMBR     0x13EU /* BTN_THUMBR (R3) */
#define KIRA_GP_BTN_CODE_DPAD_UP    0x220U /* BTN_DPAD_UP */
#define KIRA_GP_BTN_CODE_DPAD_DOWN  0x221U /* BTN_DPAD_DOWN */
#define KIRA_GP_BTN_CODE_DPAD_LEFT  0x222U /* BTN_DPAD_LEFT */
#define KIRA_GP_BTN_CODE_DPAD_RIGHT 0x223U /* BTN_DPAD_RIGHT */

/* DualSense & Steam Deck extended evdev codes */
#define KIRA_GP_BTN_CODE_TOUCHPAD   0x110U /* BTN_LEFT on DualSense touchpad */
#define KIRA_GP_BTN_CODE_MUTE       0x0F8U /* KEY_MICMUTE */
#define KIRA_GP_BTN_CODE_QUICK_ACC  0x2C0U /* Steam Deck Quick Access (...) */
#define KIRA_GP_BTN_CODE_GRIP_L4    0x2C1U /* BTN_TRIGGER_HAPPY1 / Deck L4 */
#define KIRA_GP_BTN_CODE_GRIP_L5    0x2C2U /* BTN_TRIGGER_HAPPY2 / Deck L5 */
#define KIRA_GP_BTN_CODE_GRIP_R4    0x2C3U /* BTN_TRIGGER_HAPPY3 / Deck R4 */
#define KIRA_GP_BTN_CODE_GRIP_R5    0x2C4U /* BTN_TRIGGER_HAPPY4 / Deck R5 */

/* XInput wButtons bitmask flags */
#define KIRA_GP_XINPUT_DPAD_UP        0x0001U
#define KIRA_GP_XINPUT_DPAD_DOWN      0x0002U
#define KIRA_GP_XINPUT_DPAD_LEFT      0x0004U
#define KIRA_GP_XINPUT_DPAD_RIGHT     0x0008U
#define KIRA_GP_XINPUT_START          0x0010U
#define KIRA_GP_XINPUT_BACK           0x0020U
#define KIRA_GP_XINPUT_LEFT_THUMB     0x0040U
#define KIRA_GP_XINPUT_RIGHT_THUMB    0x0080U
#define KIRA_GP_XINPUT_LEFT_SHOULDER  0x0100U
#define KIRA_GP_XINPUT_RIGHT_SHOULDER 0x0200U
#define KIRA_GP_XINPUT_GUIDE          0x0400U
#define KIRA_GP_XINPUT_A              0x1000U
#define KIRA_GP_XINPUT_B              0x2000U
#define KIRA_GP_XINPUT_X              0x4000U
#define KIRA_GP_XINPUT_Y              0x8000U

/* DualSense raw button bitmask flags (for kira_gp_dualsense_packet_t) */
#define KIRA_GP_DS_SQUARE     (1U << 0)
#define KIRA_GP_DS_CROSS      (1U << 1)
#define KIRA_GP_DS_CIRCLE     (1U << 2)
#define KIRA_GP_DS_TRIANGLE   (1U << 3)
#define KIRA_GP_DS_L1         (1U << 4)
#define KIRA_GP_DS_R1         (1U << 5)
#define KIRA_GP_DS_L2_BTN     (1U << 6)
#define KIRA_GP_DS_R2_BTN     (1U << 7)
#define KIRA_GP_DS_CREATE     (1U << 8)
#define KIRA_GP_DS_OPTIONS    (1U << 9)
#define KIRA_GP_DS_L3         (1U << 10)
#define KIRA_GP_DS_R3         (1U << 11)
#define KIRA_GP_DS_PS         (1U << 12)
#define KIRA_GP_DS_TOUCHPAD   (1U << 13)
#define KIRA_GP_DS_MUTE       (1U << 14)

/* Known USB/Bluetooth vendor & product IDs */
#define KIRA_GP_VID_MICROSOFT       0x045EU
#define KIRA_GP_VID_SONY            0x054CU
#define KIRA_GP_VID_VALVE           0x28DEU
#define KIRA_GP_PID_DUALSENSE       0x0CE6U
#define KIRA_GP_PID_DUALSENSE_EDGE  0x0DF2U
#define KIRA_GP_PID_STEAM_DECK      0x1205U

/* =========================================================================
 * Canonical logical buttons & bitmasks
 * ========================================================================= */
typedef enum {
    KIRA_GP_BTN_SOUTH = 0,     /* Xbox A, DualSense Cross, Deck A */
    KIRA_GP_BTN_EAST,          /* Xbox B, DualSense Circle, Deck B */
    KIRA_GP_BTN_WEST,          /* Xbox X, DualSense Square, Deck X */
    KIRA_GP_BTN_NORTH,         /* Xbox Y, DualSense Triangle, Deck Y */
    KIRA_GP_BTN_LB,            /* L1 / LB */
    KIRA_GP_BTN_RB,            /* R1 / RB */
    KIRA_GP_BTN_LT_DIGITAL,    /* L2 / LT digital click or threshold */
    KIRA_GP_BTN_RT_DIGITAL,    /* R2 / RT digital click or threshold */
    KIRA_GP_BTN_BACK,          /* View / Create / Select */
    KIRA_GP_BTN_START,         /* Menu / Options / Start */
    KIRA_GP_BTN_GUIDE,         /* Xbox / PS / Steam */
    KIRA_GP_BTN_L3,            /* Left stick click */
    KIRA_GP_BTN_R3,            /* Right stick click */
    KIRA_GP_BTN_DPAD_UP,
    KIRA_GP_BTN_DPAD_DOWN,
    KIRA_GP_BTN_DPAD_LEFT,
    KIRA_GP_BTN_DPAD_RIGHT,
    KIRA_GP_BTN_TOUCHPAD,      /* DualSense touchpad click */
    KIRA_GP_BTN_MUTE,          /* DualSense mic mute */
    KIRA_GP_BTN_QUICK_ACCESS,  /* Steam Deck (...) button */
    KIRA_GP_BTN_PADDLE_L4,     /* Steam Deck / Elite L4 */
    KIRA_GP_BTN_PADDLE_L5,     /* Steam Deck / Elite L5 */
    KIRA_GP_BTN_PADDLE_R4,     /* Steam Deck / Elite R4 */
    KIRA_GP_BTN_PADDLE_R5,     /* Steam Deck / Elite R5 */
    KIRA_GP_BTN_COUNT,
    KIRA_GP_BTN_NONE = 0xFF    /* Sentinel: unmapped / disabled */
} kira_gp_button_t;

#define KIRA_GP_BTN_BIT(btn) (1U << (uint32_t)(btn))

/* =========================================================================
 * Controller profiles & curve types
 * ========================================================================= */
typedef enum {
    KIRA_GP_PROFILE_EVDEV_GENERIC = 0,
    KIRA_GP_PROFILE_XBOX,
    KIRA_GP_PROFILE_DUALSENSE,
    KIRA_GP_PROFILE_STEAM_DECK
} kira_gp_profile_id_t;

typedef enum {
    KIRA_GP_CURVE_LINEAR = 0,      /* y = t */
    KIRA_GP_CURVE_QUADRATIC,       /* y = t^2 (fine low-end precision) */
    KIRA_GP_CURVE_CUBIC,           /* y = t^3 (ultra-fine low-end) */
    KIRA_GP_CURVE_SQRT,            /* y = sqrt(t) (fast initial ramp) */
    KIRA_GP_CURVE_S_CURVE,         /* y = 3t^2 - 2t^3 (smoothstep) */
    KIRA_GP_CURVE_HAIR_TRIGGER     /* y = (t > 0) ? 1.0 : 0.0 */
} kira_gp_curve_t;

/* =========================================================================
 * Configuration & raw input structures
 * ========================================================================= */
typedef struct {
    float           inner_deadzone;   /* Radial deadzone in [0.0, 0.95], default 0.15 */
    float           outer_threshold;  /* Outer-ring clamp in (inner, 1.0], default 0.95 */
    kira_gp_curve_t response_curve;   /* Magnitude response curve, default LINEAR */
    bool            invert_x;
    bool            invert_y;
} kira_gp_stick_config_t;

typedef struct {
    float           inner_deadzone;     /* Deadzone in [0.0, 0.95], default 0.05 */
    float           outer_threshold;    /* Outer clamp in (inner, 1.0], default 0.95 */
    float           digital_threshold;  /* Threshold for LT/RT digital bit, default 0.50 */
    kira_gp_curve_t curve;              /* Response curve, default LINEAR */
} kira_gp_trigger_config_t;

typedef struct {
    int32_t raw_min;
    int32_t raw_max;
    int32_t raw_center; /* Used for bipolar axes; ignored for unipolar triggers */
} kira_gp_axis_range_t;

typedef struct {
    kira_gp_profile_id_t     profile;
    kira_gp_stick_config_t   left_stick;
    kira_gp_stick_config_t   right_stick;
    kira_gp_trigger_config_t left_trigger;
    kira_gp_trigger_config_t right_trigger;
    kira_gp_axis_range_t     stick_range;
    kira_gp_axis_range_t     trigger_range;
    /* Logical button remap table: remap[src_btn] = dst_btn (or KIRA_GP_BTN_NONE). */
    uint8_t                  button_remap[KIRA_GP_BTN_COUNT];
} kira_gp_config_t;

/* Raw XInput controller packet */
typedef struct {
    uint16_t buttons;        /* KIRA_GP_XINPUT_* bitmask */
    uint8_t  left_trigger;   /* 0..255 */
    uint8_t  right_trigger;  /* 0..255 */
    int16_t  thumb_lx;       /* -32768..32767 */
    int16_t  thumb_ly;       /* -32768..32767 (XInput +Y is up) */
    int16_t  thumb_rx;       /* -32768..32767 */
    int16_t  thumb_ry;       /* -32768..32767 (XInput +Y is up) */
} kira_gp_xinput_packet_t;

/* Raw DualSense HID/evdev controller packet */
typedef struct {
    uint32_t buttons;        /* KIRA_GP_DS_* bitmask */
    uint8_t  hat;            /* 0=N, 1=NE, 2=E, 3=SE, 4=S, 5=SW, 6=W, 7=NW, >=8=center */
    uint8_t  lx;             /* 0..255 (128 = center) */
    uint8_t  ly;             /* 0..255 (128 = center, 0 = up, 255 = down) */
    uint8_t  rx;             /* 0..255 (128 = center) */
    uint8_t  ry;             /* 0..255 (128 = center, 0 = up, 255 = down) */
    uint8_t  l2;             /* 0..255 */
    uint8_t  r2;             /* 0..255 */
} kira_gp_dualsense_packet_t;

/* =========================================================================
 * Normalized output state & snapshot
 * ========================================================================= */
typedef struct {
    float x;          /* Normalized [-1.0, 1.0], +X right */
    float y;          /* Normalized [-1.0, 1.0], +Y up */
    float magnitude;  /* Radial magnitude [0.0, 1.0] after deadzone & clamping */
    float raw_x;      /* Pre-deadzone [-1.0, 1.0] */
    float raw_y;      /* Pre-deadzone [-1.0, 1.0] */
} kira_gp_stick_t;

typedef struct {
    float value;      /* Curved & clamped trigger output [0.0, 1.0] */
    float raw;        /* Pre-curve normalized input [0.0, 1.0] */
    bool  pressed;    /* True when value >= digital_threshold */
} kira_gp_trigger_t;

typedef struct {
    uint64_t             timestamp_us;
    uint64_t             sequence;
    kira_gp_profile_id_t profile;
    uint32_t             buttons;           /* Remapped canonical button bitmask */
    uint32_t             buttons_pressed;   /* Rising edge since previous snapshot */
    uint32_t             buttons_released;  /* Falling edge since previous snapshot */
    kira_gp_stick_t      left_stick;
    kira_gp_stick_t      right_stick;
    kira_gp_trigger_t    left_trigger;
    kira_gp_trigger_t    right_trigger;
    int8_t               dpad_x;            /* -1 left, 0 neutral, +1 right */
    int8_t               dpad_y;            /* -1 down, 0 neutral, +1 up */
    bool                 connected;
} kira_gp_snapshot_t;

/* Remapper runtime context */
typedef struct {
    kira_gp_config_t config;
    uint32_t         raw_buttons;       /* Canonical pre-remap button state */
    uint32_t         prev_buttons;      /* Remapped buttons from last snapshot */
    float            raw_lx;
    float            raw_ly;
    float            raw_rx;
    float            raw_ry;
    float            raw_lt;
    float            raw_rt;
    uint64_t         last_timestamp_us;
    uint64_t         sequence;
    bool             connected;
    bool             needs_resync;      /* Set on EV_SYN/SYN_DROPPED; re-query EVIOCGABS/EVIOCGKEY */
    uint32_t         syn_dropped_count; /* Count of EV_SYN/SYN_DROPPED events received */
} kira_gp_ctx_t;

/* =========================================================================
 * Public API
 * ========================================================================= */

/* Initializes `cfg` with sensible defaults for the given controller profile.
 * Returns 0 on success, -1 on NULL pointer. */
int kira_gp_config_default(kira_gp_config_t *cfg, kira_gp_profile_id_t profile);

/* Initializes a remapper context with defaults for `profile`.
 * Returns 0 on success, -1 on NULL pointer. */
int kira_gp_init(kira_gp_ctx_t *ctx, kira_gp_profile_id_t profile);

/* Applies a validated configuration to an initialized context.
 * Returns 0 on success, -1 on invalid arguments or out-of-range thresholds. */
int kira_gp_set_config(kira_gp_ctx_t *ctx, const kira_gp_config_t *cfg);

/* Switches the active profile (resets axis ranges & button remap to profile defaults).
 * Returns 0 on success, -1 on NULL pointer. */
int kira_gp_set_profile(kira_gp_ctx_t *ctx, kira_gp_profile_id_t profile);

/* Marks the controller connected or disconnected (clears state on disconnect). */
void kira_gp_set_connected(kira_gp_ctx_t *ctx, bool connected);

/* Resets live input state to neutral while keeping configuration and profile. */
void kira_gp_reset_state(kira_gp_ctx_t *ctx);

/* Infers a controller profile from USB/Bluetooth vendor & product IDs. */
kira_gp_profile_id_t kira_gp_detect_profile(uint16_t vendor_id, uint16_t product_id);

/* Remaps logical button `src` to `dst` (or KIRA_GP_BTN_NONE to disable).
 * Returns 0 on success, -1 on invalid arguments. */
int kira_gp_remap_button(kira_gp_ctx_t *ctx, kira_gp_button_t src, kira_gp_button_t dst);

/* Swaps the remapping targets of two logical buttons `a` and `b`.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_gp_swap_buttons(kira_gp_ctx_t *ctx, kira_gp_button_t a, kira_gp_button_t b);

/* Resets all button remappings to identity (1-to-1). */
void kira_gp_reset_remap(kira_gp_ctx_t *ctx);

/* Standalone math primitives (pure C11, no -lm):
 * - Radial deadzone + outer-ring clamping + optional curve & axis inversion.
 * - Trigger deadzone + outer-ring clamping + response curve mapping. */
kira_gp_stick_t kira_gp_process_stick(float raw_x, float raw_y,
                                      const kira_gp_stick_config_t *cfg);
kira_gp_trigger_t kira_gp_process_trigger(float raw_value,
                                          const kira_gp_trigger_config_t *cfg);
float kira_gp_apply_curve(float t, kira_gp_curve_t curve);

/* Raw input ingestion */
int kira_gp_feed_evdev(kira_gp_ctx_t *ctx, uint16_t type, uint16_t code,
                       int32_t value, uint64_t timestamp_us);
int kira_gp_feed_xinput(kira_gp_ctx_t *ctx, const kira_gp_xinput_packet_t *pkt,
                        uint64_t timestamp_us);
int kira_gp_feed_dualsense(kira_gp_ctx_t *ctx, const kira_gp_dualsense_packet_t *pkt,
                           uint64_t timestamp_us);

/* Produces a normalized controller state snapshot, advancing sequence & edge state.
 * Returns 0 on success, -1 on NULL pointer. */
int kira_gp_snapshot(kira_gp_ctx_t *ctx, kira_gp_snapshot_t *out);

/* Produces a normalized snapshot without mutating edge state or sequence counter.
 * Returns 0 on success, -1 on NULL pointer. */
int kira_gp_peek_snapshot(const kira_gp_ctx_t *ctx, kira_gp_snapshot_t *out);

/* Human-readable names & diagnostic formatting */
const char *kira_gp_profile_name(kira_gp_profile_id_t profile);
const char *kira_gp_curve_name(kira_gp_curve_t curve);
const char *kira_gp_button_name(kira_gp_button_t btn, kira_gp_profile_id_t profile);
int kira_gp_format_snapshot(const kira_gp_snapshot_t *snap, char *buf, size_t buf_size);

#endif /* KIRA_GAMEPAD_H */
