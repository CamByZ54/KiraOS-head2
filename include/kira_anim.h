#ifndef KIRA_ANIM_H
#define KIRA_ANIM_H

/*
 * KiraOS v0.9.0 — Spring Physics & Easing Animation Engine
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 * Provides:
 *   - Substepped RK4 damped harmonic spring integrator with settled detection
 *   - Parametric cubic-bezier solver (Newton-Raphson + bisection fallback)
 *   - Classic & Silk-Aurora easing curves (ease-in-out, ease-out-back, etc.)
 *   - Time-based tween helper
 *   - Straight & premultiplied ARGB32 (0xAARRGGBB) color lerp helpers for
 *     Silk-Aurora glassmorphic surface transitions
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ANIM_VERSION            "0.9.0"

#define KIRA_SPRING_DEFAULT_MASS     1.0f
#define KIRA_SPRING_DEFAULT_POS_EPS  0.001f
#define KIRA_SPRING_DEFAULT_VEL_EPS  0.001f
#define KIRA_SPRING_MAX_SUBSTEP_DT   (1.0f / 240.0f)
#define KIRA_SPRING_MAX_FRAME_DT     0.25f

/* Pack/unpack 0xAARRGGBB color channels */
#define KIRA_ANIM_ARGB(a, r, g, b) \
    (((uint32_t)((a) & 0xFFU) << 24) | \
     ((uint32_t)((r) & 0xFFU) << 16) | \
     ((uint32_t)((g) & 0xFFU) << 8)  | \
     ((uint32_t)((b) & 0xFFU)))

static inline uint8_t kira_anim_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_anim_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_anim_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_anim_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* =========================================================================
 * Damped Spring Integrator
 * ========================================================================= */

typedef enum {
    KIRA_SPRING_SNAPPY = 0, /* Crisp UI response (k=400, c=34) */
    KIRA_SPRING_GENTLE,     /* Smooth glass reveal (k=180, c=24) */
    KIRA_SPRING_BOUNCY,     /* Playful underdamped pop (k=300, c=16) */
    KIRA_SPRING_STIFF,      /* Tight high-frequency snap (k=600, c=45) */
    KIRA_SPRING_AURORA      /* Silk-Aurora flagship glass transition (k=240, c=26) */
} kira_spring_preset_t;

typedef struct {
    float stiffness;   /* Spring constant k (> 0) */
    float damping;     /* Damping coefficient c (>= 0) */
    float mass;        /* Effective mass m (> 0, default 1.0) */
    float target;      /* Equilibrium target value */
    float value;       /* Current simulated value */
    float velocity;    /* Current velocity (units/sec) */
    float pos_epsilon; /* Settled displacement threshold */
    float vel_epsilon; /* Settled velocity threshold */
    bool  settled;     /* True when at rest at target */
} kira_spring_t;

void  kira_spring_init(kira_spring_t *s, float stiffness, float damping, float initial_value);
void  kira_spring_init_preset(kira_spring_t *s, kira_spring_preset_t preset, float initial_value);
void  kira_spring_set_target(kira_spring_t *s, float target);
void  kira_spring_set_value(kira_spring_t *s, float value, float velocity);
void  kira_spring_set_mass(kira_spring_t *s, float mass);
void  kira_spring_set_thresholds(kira_spring_t *s, float pos_eps, float vel_eps);
void  kira_spring_snap(kira_spring_t *s, float value);
float kira_spring_step(kira_spring_t *s, float dt_sec);
bool  kira_spring_is_settled(const kira_spring_t *s);
float kira_spring_damping_ratio(const kira_spring_t *s);

/* =========================================================================
 * Cubic-Bezier & Easing Curves
 * ========================================================================= */

typedef struct {
    float x1;
    float y1;
    float x2;
    float y2;
} kira_cubic_bezier_t;

typedef enum {
    KIRA_EASE_LINEAR = 0,
    KIRA_EASE_IN_QUAD,
    KIRA_EASE_OUT_QUAD,
    KIRA_EASE_IN_OUT_QUAD,
    KIRA_EASE_IN_CUBIC,
    KIRA_EASE_OUT_CUBIC,
    KIRA_EASE_IN_OUT_CUBIC,
    KIRA_EASE_IN_OUT,       /* Smooth S-curve (cubic ease-in-out) */
    KIRA_EASE_IN_BACK,      /* Anticipation pull-back */
    KIRA_EASE_OUT_BACK,     /* Overshoot settle */
    KIRA_EASE_IN_OUT_BACK,  /* Pull-back + overshoot settle */
    KIRA_EASE_SILK_AURORA,  /* Silk-Aurora glass curve bezier(0.22, 1.0, 0.36, 1.0) */
    KIRA_EASE_CUBIC_BEZIER  /* Custom control points on kira_tween_t */
} kira_ease_type_t;

/* Built-in cubic-bezier control point presets */
kira_cubic_bezier_t kira_bezier_linear(void);
kira_cubic_bezier_t kira_bezier_ease(void);
kira_cubic_bezier_t kira_bezier_ease_in(void);
kira_cubic_bezier_t kira_bezier_ease_out(void);
kira_cubic_bezier_t kira_bezier_ease_in_out(void);
kira_cubic_bezier_t kira_bezier_silk_aurora(void);

float kira_cubic_bezier_eval(float x1, float y1, float x2, float y2, float t);
float kira_cubic_bezier_sample(const kira_cubic_bezier_t *bz, float t);

float kira_ease_linear(float t);
float kira_ease_in_quad(float t);
float kira_ease_out_quad(float t);
float kira_ease_in_out_quad(float t);
float kira_ease_in_cubic(float t);
float kira_ease_out_cubic(float t);
float kira_ease_in_out_cubic(float t);
float kira_ease_in_out(float t);
float kira_ease_in_back(float t);
float kira_ease_out_back(float t);
float kira_ease_in_out_back(float t);
float kira_ease_eval(kira_ease_type_t type, float t);

/* Scalar interpolation utilities */
float kira_anim_clampf(float v, float lo, float hi);
float kira_anim_lerpf(float a, float b, float t);

/* =========================================================================
 * Time-Based Tween Helper
 * ========================================================================= */

typedef struct {
    float               start_val;
    float               end_val;
    float               duration_sec;
    float               elapsed_sec;
    kira_ease_type_t    ease;
    kira_cubic_bezier_t bezier;
    bool                finished;
} kira_tween_t;

void  kira_tween_init(kira_tween_t *tw,
                      float start_val,
                      float end_val,
                      float duration_sec,
                      kira_ease_type_t ease);
void  kira_tween_init_bezier(kira_tween_t *tw,
                             float start_val,
                             float end_val,
                             float duration_sec,
                             float x1, float y1, float x2, float y2);
float kira_tween_step(kira_tween_t *tw, float dt_sec);
float kira_tween_value(const kira_tween_t *tw);
bool  kira_tween_is_finished(const kira_tween_t *tw);

/* =========================================================================
 * ARGB32 Color Lerp Helpers (Silk-Aurora Glass Transitions)
 * ========================================================================= */

/* Straight per-channel ARGB32 linear interpolation (t clamped to [0, 1]) */
uint32_t kira_anim_lerp_argb32(uint32_t from_argb, uint32_t to_argb, float t);

/* Premultiplied-alpha ARGB32 interpolation for halo-free glass transitions */
uint32_t kira_anim_lerp_argb32_premul(uint32_t from_argb, uint32_t to_argb, float t);

/* Eased ARGB32 interpolation using any named curve */
uint32_t kira_anim_lerp_argb32_eased(uint32_t from_argb,
                                     uint32_t to_argb,
                                     float t,
                                     kira_ease_type_t ease);

/* Drive an ARGB32 transition directly from a normalized [0..1] spring */
uint32_t kira_anim_lerp_argb32_spring(uint32_t from_argb,
                                      uint32_t to_argb,
                                      const kira_spring_t *spring);

/* =========================================================================
 * VSync-Decoupled Monotonic Spring Scene Scheduler (RFC-W20-T2-A)
 * ========================================================================= */

#define KIRA_ANIM_SCENE_MAX_TRACKS        64U
#define KIRA_ANIM_SCENE_DEFAULT_MAX_DT_NS 50000000ULL /* 50 ms stall clamp */

typedef struct {
    kira_spring_t *tracks[KIRA_ANIM_SCENE_MAX_TRACKS];
    size_t         track_count;
    uint64_t       last_vsync_ns;
    uint64_t       max_dt_ns;
    uint64_t       total_clamped_stalls;
} kira_anim_scene_t;

void   kira_anim_scene_init(kira_anim_scene_t *scene, uint64_t initial_ns);
int    kira_anim_scene_add_spring(kira_anim_scene_t *scene, kira_spring_t *spring);
bool   kira_anim_scene_remove_spring(kira_anim_scene_t *scene, const kira_spring_t *spring);
size_t kira_anim_scene_tick(kira_anim_scene_t *scene, uint64_t now_ns);

/* =========================================================================
 * UB-Free Q16.16 Fixed-Point Critically-Damped Spring & Reduced-Motion Snap
 * (RFC-W27-T2, K7 Phase-1 Salvage)
 * ========================================================================= */

#define KIRA_Q16_ONE                 65536
#define KIRA_SPRING_Q16_DEFAULT_K    (225 * KIRA_Q16_ONE) /* k = 225 (w0 = 15) */
#define KIRA_SPRING_Q16_DEFAULT_C    (30  * KIRA_Q16_ONE) /* c = 2*sqrt(k) = 30 */
#define KIRA_SPRING_Q16_MIN_DT_US    1000U
#define KIRA_SPRING_Q16_MAX_DT_US    33333U
#define KIRA_SPRING_Q16_SETTLE_EPS   64

typedef struct {
    int32_t pos_q16;
    int32_t target_q16;
    int32_t vel_q16;
    int32_t stiffness_q16;
    int32_t damping_q16;
    bool    reduced_motion;
    bool    active;
} kira_spring_q16_t;

int32_t kira_q16_mul_safe(int32_t a, int32_t b);
void    kira_spring_q16_init(kira_spring_q16_t *s,
                             int32_t start_q16,
                             int32_t target_q16,
                             bool reduced_motion);
bool    kira_spring_q16_step(kira_spring_q16_t *s, uint32_t dt_us);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANIM_H */
