/*
 * KiraOS v0.9.0 — Spring Physics & Easing Animation Engine Implementation
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 */

#include "kira_anim.h"

/* =========================================================================
 * Internal Pure-C11 Math Helpers (Zero -lm Dependency)
 * ========================================================================= */

static inline bool anim_isnanf(float x)
{
    return x != x;
}

static inline float anim_absf(float x)
{
    return x < 0.0f ? -x : x;
}

static float anim_sqrtf(float x)
{
    if (anim_isnanf(x) || x <= 0.0f) {
        return 0.0f;
    }
    /* Normalize initial guess and run Newton-Raphson iterations */
    float g = x >= 1.0f ? x * 0.5f : 1.0f;
    for (int i = 0; i < 24; ++i) {
        float next = 0.5f * (g + x / g);
        if (anim_absf(next - g) <= 1e-7f * next) {
            g = next;
            break;
        }
        g = next;
    }
    return g;
}

static inline uint8_t anim_round_u8(float v)
{
    if (anim_isnanf(v) || v <= 0.0f) {
        return 0U;
    }
    if (v >= 255.0f) {
        return 255U;
    }
    return (uint8_t)(v + 0.5f);
}

/* =========================================================================
 * Scalar Utilities
 * ========================================================================= */

float kira_anim_clampf(float v, float lo, float hi)
{
    if (anim_isnanf(v)) {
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

float kira_anim_lerpf(float a, float b, float t)
{
    return a + (b - a) * t;
}

/* =========================================================================
 * Damped Spring Integrator (Substepped 4th-Order Runge-Kutta)
 * ========================================================================= */

static void spring_update_settled_flag(kira_spring_t *s)
{
    float disp = anim_absf(s->value - s->target);
    float vel  = anim_absf(s->velocity);
    if (disp <= s->pos_epsilon && vel <= s->vel_epsilon) {
        s->value    = s->target;
        s->velocity = 0.0f;
        s->settled  = true;
    } else {
        s->settled = false;
    }
}

void kira_spring_init(kira_spring_t *s, float stiffness, float damping, float initial_value)
{
    if (s == NULL) {
        return;
    }
    s->stiffness   = (stiffness > 0.0f && !anim_isnanf(stiffness)) ? stiffness : 240.0f;
    s->damping     = (damping >= 0.0f && !anim_isnanf(damping)) ? damping : 26.0f;
    s->mass        = KIRA_SPRING_DEFAULT_MASS;
    s->target      = anim_isnanf(initial_value) ? 0.0f : initial_value;
    s->value       = s->target;
    s->velocity    = 0.0f;
    s->pos_epsilon = KIRA_SPRING_DEFAULT_POS_EPS;
    s->vel_epsilon = KIRA_SPRING_DEFAULT_VEL_EPS;
    s->settled     = true;
}

void kira_spring_init_preset(kira_spring_t *s, kira_spring_preset_t preset, float initial_value)
{
    float k = 240.0f;
    float c = 26.0f;

    switch (preset) {
    case KIRA_SPRING_SNAPPY:
        k = 400.0f;
        c = 34.0f;
        break;
    case KIRA_SPRING_GENTLE:
        k = 180.0f;
        c = 24.0f;
        break;
    case KIRA_SPRING_BOUNCY:
        k = 300.0f;
        c = 16.0f;
        break;
    case KIRA_SPRING_STIFF:
        k = 600.0f;
        c = 45.0f;
        break;
    case KIRA_SPRING_AURORA:
    default:
        k = 240.0f;
        c = 26.0f;
        break;
    }

    kira_spring_init(s, k, c, initial_value);
}

void kira_spring_set_target(kira_spring_t *s, float target)
{
    if (s == NULL || anim_isnanf(target)) {
        return;
    }
    s->target = target;
    spring_update_settled_flag(s);
}

void kira_spring_set_value(kira_spring_t *s, float value, float velocity)
{
    if (s == NULL || anim_isnanf(value) || anim_isnanf(velocity)) {
        return;
    }
    s->value    = value;
    s->velocity = velocity;
    spring_update_settled_flag(s);
}

void kira_spring_set_mass(kira_spring_t *s, float mass)
{
    if (s == NULL || anim_isnanf(mass) || mass <= 0.0f) {
        return;
    }
    s->mass = mass;
}

void kira_spring_set_thresholds(kira_spring_t *s, float pos_eps, float vel_eps)
{
    if (s == NULL) {
        return;
    }
    if (!anim_isnanf(pos_eps) && pos_eps > 0.0f) {
        s->pos_epsilon = pos_eps;
    }
    if (!anim_isnanf(vel_eps) && vel_eps > 0.0f) {
        s->vel_epsilon = vel_eps;
    }
    spring_update_settled_flag(s);
}

void kira_spring_snap(kira_spring_t *s, float value)
{
    if (s == NULL || anim_isnanf(value)) {
        return;
    }
    s->target   = value;
    s->value    = value;
    s->velocity = 0.0f;
    s->settled  = true;
}

static inline float spring_accel(float x, float v, float target, float k, float c, float inv_m)
{
    return (-k * (x - target) - c * v) * inv_m;
}

static void spring_rk4_substep(kira_spring_t *s, float h, float inv_m)
{
    float x0 = s->value;
    float v0 = s->velocity;
    float k  = s->stiffness;
    float c  = s->damping;
    float t  = s->target;

    float k1x = v0;
    float k1v = spring_accel(x0, v0, t, k, c, inv_m);

    float x2  = x0 + 0.5f * h * k1x;
    float v2  = v0 + 0.5f * h * k1v;
    float k2x = v2;
    float k2v = spring_accel(x2, v2, t, k, c, inv_m);

    float x3  = x0 + 0.5f * h * k2x;
    float v3  = v0 + 0.5f * h * k2v;
    float k3x = v3;
    float k3v = spring_accel(x3, v3, t, k, c, inv_m);

    float x4  = x0 + h * k3x;
    float v4  = v0 + h * k3v;
    float k4x = v4;
    float k4v = spring_accel(x4, v4, t, k, c, inv_m);

    s->value    = x0 + (h / 6.0f) * (k1x + 2.0f * k2x + 2.0f * k3x + k4x);
    s->velocity = v0 + (h / 6.0f) * (k1v + 2.0f * k2v + 2.0f * k3v + k4v);
}

float kira_spring_step(kira_spring_t *s, float dt_sec)
{
    if (s == NULL) {
        return 0.0f;
    }
    if (s->settled || anim_isnanf(dt_sec) || dt_sec <= 0.0f) {
        return s->value;
    }

    float mass  = (s->mass > 0.0f && !anim_isnanf(s->mass)) ? s->mass : KIRA_SPRING_DEFAULT_MASS;
    float inv_m = 1.0f / mass;
    float rem   = dt_sec > KIRA_SPRING_MAX_FRAME_DT ? KIRA_SPRING_MAX_FRAME_DT : dt_sec;

    while (rem > 0.0f) {
        float h = rem > KIRA_SPRING_MAX_SUBSTEP_DT ? KIRA_SPRING_MAX_SUBSTEP_DT : rem;
        spring_rk4_substep(s, h, inv_m);
        rem -= h;
    }

    spring_update_settled_flag(s);
    return s->value;
}

bool kira_spring_is_settled(const kira_spring_t *s)
{
    if (s == NULL) {
        return true;
    }
    return s->settled;
}

float kira_spring_damping_ratio(const kira_spring_t *s)
{
    if (s == NULL || s->stiffness <= 0.0f || s->mass <= 0.0f) {
        return 0.0f;
    }
    float denom = 2.0f * anim_sqrtf(s->stiffness * s->mass);
    if (denom <= 0.0f) {
        return 0.0f;
    }
    return s->damping / denom;
}

/* =========================================================================
 * Cubic-Bezier Solver
 * ========================================================================= */

kira_cubic_bezier_t kira_bezier_linear(void)
{
    kira_cubic_bezier_t b = { 0.0f, 0.0f, 1.0f, 1.0f };
    return b;
}

kira_cubic_bezier_t kira_bezier_ease(void)
{
    kira_cubic_bezier_t b = { 0.25f, 0.1f, 0.25f, 1.0f };
    return b;
}

kira_cubic_bezier_t kira_bezier_ease_in(void)
{
    kira_cubic_bezier_t b = { 0.42f, 0.0f, 1.0f, 1.0f };
    return b;
}

kira_cubic_bezier_t kira_bezier_ease_out(void)
{
    kira_cubic_bezier_t b = { 0.0f, 0.0f, 0.58f, 1.0f };
    return b;
}

kira_cubic_bezier_t kira_bezier_ease_in_out(void)
{
    kira_cubic_bezier_t b = { 0.42f, 0.0f, 0.58f, 1.0f };
    return b;
}

kira_cubic_bezier_t kira_bezier_silk_aurora(void)
{
    kira_cubic_bezier_t b = { 0.22f, 1.0f, 0.36f, 1.0f };
    return b;
}

static inline float bezier_poly(float p1, float p2, float u)
{
    /* B(u) = 3(1-u)^2 u p1 + 3(1-u) u^2 p2 + u^3
     *      = (((1 - 3p2 + 3p1) u + (3p2 - 6p1)) u + 3p1) u
     */
    float c = 3.0f * p1;
    float b = 3.0f * (p2 - p1) - c;
    float a = 1.0f - c - b;
    return ((a * u + b) * u + c) * u;
}

static inline float bezier_deriv(float p1, float p2, float u)
{
    float c = 3.0f * p1;
    float b = 3.0f * (p2 - p1) - c;
    float a = 1.0f - c - b;
    return (3.0f * a * u + 2.0f * b) * u + c;
}

float kira_cubic_bezier_eval(float x1, float y1, float x2, float y2, float t)
{
    if (anim_isnanf(t) || t <= 0.0f) {
        return 0.0f;
    }
    if (t >= 1.0f) {
        return 1.0f;
    }

    /* Clamp x control points to [0, 1] so B_x(u) is monotonic on [0, 1] */
    float cx1 = kira_anim_clampf(x1, 0.0f, 1.0f);
    float cx2 = kira_anim_clampf(x2, 0.0f, 1.0f);

    /* Fast path for exact linear curve */
    if (cx1 == y1 && cx2 == y2) {
        return t;
    }

    /* Newton-Raphson solve for u where B_x(u) == t */
    float u = t;
    for (int i = 0; i < 8; ++i) {
        float err = bezier_poly(cx1, cx2, u) - t;
        if (anim_absf(err) < 1e-6f) {
            return bezier_poly(y1, y2, u);
        }
        float d = bezier_deriv(cx1, cx2, u);
        if (anim_absf(d) < 1e-6f) {
            break;
        }
        float next_u = u - err / d;
        if (next_u < 0.0f || next_u > 1.0f) {
            break;
        }
        u = next_u;
    }

    /* Guaranteed-convergence bisection fallback */
    float lo = 0.0f;
    float hi = 1.0f;
    u = t;
    for (int i = 0; i < 24; ++i) {
        float x = bezier_poly(cx1, cx2, u);
        float err = x - t;
        if (anim_absf(err) < 1e-6f) {
            break;
        }
        if (x < t) {
            lo = u;
        } else {
            hi = u;
        }
        u = 0.5f * (lo + hi);
    }

    return bezier_poly(y1, y2, u);
}

float kira_cubic_bezier_sample(const kira_cubic_bezier_t *bz, float t)
{
    if (bz == NULL) {
        return kira_ease_linear(t);
    }
    return kira_cubic_bezier_eval(bz->x1, bz->y1, bz->x2, bz->y2, t);
}

/* =========================================================================
 * Named Easing Curves
 * ========================================================================= */

float kira_ease_linear(float t)
{
    return kira_anim_clampf(t, 0.0f, 1.0f);
}

float kira_ease_in_quad(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    return u * u;
}

float kira_ease_out_quad(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    float inv = 1.0f - u;
    return 1.0f - inv * inv;
}

float kira_ease_in_out_quad(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    if (u < 0.5f) {
        return 2.0f * u * u;
    }
    float k = -2.0f * u + 2.0f;
    return 1.0f - 0.5f * k * k;
}

float kira_ease_in_cubic(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    return u * u * u;
}

float kira_ease_out_cubic(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    float inv = 1.0f - u;
    return 1.0f - inv * inv * inv;
}

float kira_ease_in_out_cubic(float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    if (u < 0.5f) {
        return 4.0f * u * u * u;
    }
    float k = -2.0f * u + 2.0f;
    return 1.0f - 0.5f * k * k * k;
}

float kira_ease_in_out(float t)
{
    return kira_ease_in_out_cubic(t);
}

float kira_ease_in_back(float t)
{
    const float c1 = 1.70158f;
    const float c3 = c1 + 1.0f;
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    return c3 * u * u * u - c1 * u * u;
}

float kira_ease_out_back(float t)
{
    const float c1 = 1.70158f;
    const float c3 = c1 + 1.0f;
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    float m = u - 1.0f;
    return 1.0f + c3 * m * m * m + c1 * m * m;
}

float kira_ease_in_out_back(float t)
{
    const float c1 = 1.70158f;
    const float c2 = c1 * 1.525f;
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    if (u < 0.5f) {
        float two_u = 2.0f * u;
        return 0.5f * (two_u * two_u * ((c2 + 1.0f) * two_u - c2));
    }
    float k = 2.0f * u - 2.0f;
    return 0.5f * (k * k * ((c2 + 1.0f) * k + c2) + 2.0f);
}

float kira_ease_eval(kira_ease_type_t type, float t)
{
    switch (type) {
    case KIRA_EASE_LINEAR:
        return kira_ease_linear(t);
    case KIRA_EASE_IN_QUAD:
        return kira_ease_in_quad(t);
    case KIRA_EASE_OUT_QUAD:
        return kira_ease_out_quad(t);
    case KIRA_EASE_IN_OUT_QUAD:
        return kira_ease_in_out_quad(t);
    case KIRA_EASE_IN_CUBIC:
        return kira_ease_in_cubic(t);
    case KIRA_EASE_OUT_CUBIC:
        return kira_ease_out_cubic(t);
    case KIRA_EASE_IN_OUT_CUBIC:
    case KIRA_EASE_IN_OUT:
        return kira_ease_in_out(t);
    case KIRA_EASE_IN_BACK:
        return kira_ease_in_back(t);
    case KIRA_EASE_OUT_BACK:
        return kira_ease_out_back(t);
    case KIRA_EASE_IN_OUT_BACK:
        return kira_ease_in_out_back(t);
    case KIRA_EASE_SILK_AURORA: {
        kira_cubic_bezier_t b = kira_bezier_silk_aurora();
        return kira_cubic_bezier_sample(&b, t);
    }
    case KIRA_EASE_CUBIC_BEZIER:
    default:
        return kira_ease_linear(t);
    }
}

/* =========================================================================
 * Time-Based Tween Helper
 * ========================================================================= */

void kira_tween_init(kira_tween_t *tw,
                     float start_val,
                     float end_val,
                     float duration_sec,
                     kira_ease_type_t ease)
{
    if (tw == NULL) {
        return;
    }
    tw->start_val    = anim_isnanf(start_val) ? 0.0f : start_val;
    tw->end_val      = anim_isnanf(end_val) ? 0.0f : end_val;
    tw->duration_sec = (!anim_isnanf(duration_sec) && duration_sec > 0.0f) ? duration_sec : 0.0f;
    tw->elapsed_sec  = 0.0f;
    tw->ease         = ease;
    tw->bezier       = kira_bezier_linear();
    tw->finished     = (tw->duration_sec <= 0.0f);
}

void kira_tween_init_bezier(kira_tween_t *tw,
                            float start_val,
                            float end_val,
                            float duration_sec,
                            float x1, float y1, float x2, float y2)
{
    if (tw == NULL) {
        return;
    }
    kira_tween_init(tw, start_val, end_val, duration_sec, KIRA_EASE_CUBIC_BEZIER);
    tw->bezier.x1 = x1;
    tw->bezier.y1 = y1;
    tw->bezier.x2 = x2;
    tw->bezier.y2 = y2;
}

float kira_tween_value(const kira_tween_t *tw)
{
    if (tw == NULL) {
        return 0.0f;
    }
    if (tw->finished || tw->duration_sec <= 0.0f) {
        return tw->end_val;
    }
    float t = kira_anim_clampf(tw->elapsed_sec / tw->duration_sec, 0.0f, 1.0f);
    float e = (tw->ease == KIRA_EASE_CUBIC_BEZIER)
              ? kira_cubic_bezier_sample(&tw->bezier, t)
              : kira_ease_eval(tw->ease, t);
    return kira_anim_lerpf(tw->start_val, tw->end_val, e);
}

float kira_tween_step(kira_tween_t *tw, float dt_sec)
{
    if (tw == NULL) {
        return 0.0f;
    }
    if (!tw->finished && !anim_isnanf(dt_sec) && dt_sec > 0.0f) {
        tw->elapsed_sec += dt_sec;
        if (tw->elapsed_sec >= tw->duration_sec) {
            tw->elapsed_sec = tw->duration_sec;
            tw->finished    = true;
        }
    }
    return kira_tween_value(tw);
}

bool kira_tween_is_finished(const kira_tween_t *tw)
{
    if (tw == NULL) {
        return true;
    }
    return tw->finished;
}

/* =========================================================================
 * ARGB32 Color Lerp Helpers (Silk-Aurora Glass Transitions)
 * ========================================================================= */

uint32_t kira_anim_lerp_argb32(uint32_t from_argb, uint32_t to_argb, float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    if (u <= 0.0f) {
        return from_argb;
    }
    if (u >= 1.0f) {
        return to_argb;
    }

    float fa = (float)kira_anim_argb_a(from_argb);
    float fr = (float)kira_anim_argb_r(from_argb);
    float fg = (float)kira_anim_argb_g(from_argb);
    float fb = (float)kira_anim_argb_b(from_argb);

    float ta = (float)kira_anim_argb_a(to_argb);
    float tr = (float)kira_anim_argb_r(to_argb);
    float tg = (float)kira_anim_argb_g(to_argb);
    float tb = (float)kira_anim_argb_b(to_argb);

    uint8_t a = anim_round_u8(fa + (ta - fa) * u);
    uint8_t r = anim_round_u8(fr + (tr - fr) * u);
    uint8_t g = anim_round_u8(fg + (tg - fg) * u);
    uint8_t b = anim_round_u8(fb + (tb - fb) * u);

    return KIRA_ANIM_ARGB(a, r, g, b);
}

uint32_t kira_anim_lerp_argb32_premul(uint32_t from_argb, uint32_t to_argb, float t)
{
    float u = kira_anim_clampf(t, 0.0f, 1.0f);
    if (u <= 0.0f) {
        return from_argb;
    }
    if (u >= 1.0f) {
        return to_argb;
    }

    const float inv255 = 1.0f / 255.0f;

    float fa = (float)kira_anim_argb_a(from_argb) * inv255;
    float ta = (float)kira_anim_argb_a(to_argb)   * inv255;
    float a  = fa + (ta - fa) * u;

    if (a <= 1e-6f) {
        return 0x00000000U;
    }

    float fpr = (float)kira_anim_argb_r(from_argb) * fa;
    float fpg = (float)kira_anim_argb_g(from_argb) * fa;
    float fpb = (float)kira_anim_argb_b(from_argb) * fa;

    float tpr = (float)kira_anim_argb_r(to_argb) * ta;
    float tpg = (float)kira_anim_argb_g(to_argb) * ta;
    float tpb = (float)kira_anim_argb_b(to_argb) * ta;

    float pr = fpr + (tpr - fpr) * u;
    float pg = fpg + (tpg - fpg) * u;
    float pb = fpb + (tpb - fpb) * u;

    float inv_a = 1.0f / a;
    uint8_t out_a = anim_round_u8(a * 255.0f);
    uint8_t out_r = anim_round_u8(pr * inv_a);
    uint8_t out_g = anim_round_u8(pg * inv_a);
    uint8_t out_b = anim_round_u8(pb * inv_a);

    return KIRA_ANIM_ARGB(out_a, out_r, out_g, out_b);
}

uint32_t kira_anim_lerp_argb32_eased(uint32_t from_argb,
                                     uint32_t to_argb,
                                     float t,
                                     kira_ease_type_t ease)
{
    float e = kira_ease_eval(ease, t);
    return kira_anim_lerp_argb32(from_argb, to_argb, e);
}

uint32_t kira_anim_lerp_argb32_spring(uint32_t from_argb,
                                      uint32_t to_argb,
                                      const kira_spring_t *spring)
{
    if (spring == NULL) {
        return from_argb;
    }
    return kira_anim_lerp_argb32(from_argb, to_argb, spring->value);
}

/* =========================================================================
 * VSync-Decoupled Monotonic Spring Scene Scheduler (RFC-W20-T2-A)
 * ========================================================================= */

void kira_anim_scene_init(kira_anim_scene_t *scene, uint64_t initial_ns)
{
    if (scene == NULL) {
        return;
    }
    for (size_t i = 0U; i < KIRA_ANIM_SCENE_MAX_TRACKS; ++i) {
        scene->tracks[i] = NULL;
    }
    scene->track_count          = 0U;
    scene->last_vsync_ns        = initial_ns;
    scene->max_dt_ns            = KIRA_ANIM_SCENE_DEFAULT_MAX_DT_NS;
    scene->total_clamped_stalls = 0ULL;
}

int kira_anim_scene_add_spring(kira_anim_scene_t *scene, kira_spring_t *spring)
{
    if (scene == NULL || spring == NULL) {
        return -1;
    }
    for (size_t i = 0U; i < scene->track_count; ++i) {
        if (scene->tracks[i] == spring) {
            return (int)i;
        }
    }
    if (scene->track_count >= KIRA_ANIM_SCENE_MAX_TRACKS) {
        return -1;
    }
    size_t idx = scene->track_count++;
    scene->tracks[idx] = spring;
    return (int)idx;
}

bool kira_anim_scene_remove_spring(kira_anim_scene_t *scene, const kira_spring_t *spring)
{
    if (scene == NULL || spring == NULL) {
        return false;
    }
    for (size_t i = 0U; i < scene->track_count; ++i) {
        if (scene->tracks[i] == spring) {
            for (size_t j = i + 1U; j < scene->track_count; ++j) {
                scene->tracks[j - 1U] = scene->tracks[j];
            }
            scene->track_count--;
            scene->tracks[scene->track_count] = NULL;
            return true;
        }
    }
    return false;
}

size_t kira_anim_scene_tick(kira_anim_scene_t *scene, uint64_t now_ns)
{
    if (scene == NULL) {
        return 0U;
    }

    float dt_sec = 0.0f;
    if (now_ns > scene->last_vsync_ns) {
        uint64_t raw_dt_ns = now_ns - scene->last_vsync_ns;
        scene->last_vsync_ns = now_ns;

        uint64_t max_dt = scene->max_dt_ns > 0ULL
                          ? scene->max_dt_ns
                          : KIRA_ANIM_SCENE_DEFAULT_MAX_DT_NS;
        uint64_t clamped_dt_ns = raw_dt_ns;
        if (clamped_dt_ns > max_dt) {
            clamped_dt_ns = max_dt;
            scene->total_clamped_stalls++;
        }
        dt_sec = (float)((double)clamped_dt_ns * 1e-9);
    }

    size_t active = 0U;
    for (size_t i = 0U; i < scene->track_count; ++i) {
        kira_spring_t *sp = scene->tracks[i];
        if (sp == NULL) {
            continue;
        }
        if (dt_sec > 0.0f && !sp->settled) {
            (void)kira_spring_step(sp, dt_sec);
        }
        if (!sp->settled) {
            active++;
        }
    }
    return active;
}

/* =========================================================================
 * UB-Free Q16.16 Fixed-Point Critically-Damped Spring & Reduced-Motion Snap
 * (RFC-W27-T2, K7 Phase-1 Salvage)
 * ========================================================================= */

static inline int32_t q16_clamp_i64(int64_t v)
{
    if (v > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    if (v < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t)v;
}

static inline int32_t q16_add_sat(int32_t a, int32_t b)
{
    return q16_clamp_i64((int64_t)a + (int64_t)b);
}

static inline int32_t q16_sub_sat(int32_t a, int32_t b)
{
    return q16_clamp_i64((int64_t)a - (int64_t)b);
}

static inline uint64_t q16_abs_i64(int64_t v)
{
    return (v < 0) ? (uint64_t)(-v) : (uint64_t)v;
}

int32_t kira_q16_mul_safe(int32_t a, int32_t b)
{
    int64_t prod = (int64_t)a * (int64_t)b;
    int64_t scaled = (prod >= 0)
                     ? ((prod + 32768LL) / 65536LL)
                     : -((-prod + 32768LL) / 65536LL);
    return q16_clamp_i64(scaled);
}

void kira_spring_q16_init(kira_spring_q16_t *s,
                          int32_t start_q16,
                          int32_t target_q16,
                          bool reduced_motion)
{
    if (s == NULL) {
        return;
    }
    s->pos_q16        = start_q16;
    s->target_q16     = target_q16;
    s->vel_q16        = 0;
    s->stiffness_q16  = KIRA_SPRING_Q16_DEFAULT_K;
    s->damping_q16    = KIRA_SPRING_Q16_DEFAULT_C;
    s->reduced_motion = reduced_motion;
    s->active         = (start_q16 != target_q16);
}

bool kira_spring_q16_step(kira_spring_q16_t *s, uint32_t dt_us)
{
    if (s == NULL) {
        return false;
    }

    if (s->reduced_motion) {
        s->pos_q16 = s->target_q16;
        s->vel_q16 = 0;
        s->active  = false;
        return false;
    }

    int64_t start_disp = (int64_t)s->pos_q16 - (int64_t)s->target_q16;
    int64_t start_vel  = (int64_t)s->vel_q16;
    if (!s->active &&
        q16_abs_i64(start_disp) <= (uint64_t)KIRA_SPRING_Q16_SETTLE_EPS &&
        q16_abs_i64(start_vel) <= (uint64_t)KIRA_SPRING_Q16_SETTLE_EPS) {
        s->pos_q16 = s->target_q16;
        s->vel_q16 = 0;
        return false;
    }

    uint32_t rem_us = dt_us;
    if (rem_us < KIRA_SPRING_Q16_MIN_DT_US) {
        rem_us = KIRA_SPRING_Q16_MIN_DT_US;
    } else if (rem_us > KIRA_SPRING_Q16_MAX_DT_US) {
        rem_us = KIRA_SPRING_Q16_MAX_DT_US;
    }

    const uint32_t max_sub_us = 8333U;
    while (rem_us > 0U) {
        uint32_t h_us = (rem_us > max_sub_us) ? max_sub_us : rem_us;
        rem_us -= h_us;

        int32_t h_q16     = (int32_t)(((int64_t)h_us * 65536LL + 500000LL) / 1000000LL);
        int32_t disp_q16  = q16_sub_sat(s->pos_q16, s->target_q16);
        int32_t k_h       = kira_q16_mul_safe(s->stiffness_q16, h_q16);
        int32_t c_h       = kira_q16_mul_safe(s->damping_q16, h_q16);
        int32_t dv_spring = kira_q16_mul_safe(k_h, disp_q16);
        int32_t dv_damp   = kira_q16_mul_safe(c_h, s->vel_q16);
        int32_t dv_total  = q16_add_sat(dv_spring, dv_damp);

        s->vel_q16 = q16_sub_sat(s->vel_q16, dv_total);
        int32_t dx = kira_q16_mul_safe(s->vel_q16, h_q16);
        s->pos_q16 = q16_add_sat(s->pos_q16, dx);
    }

    int64_t final_disp = (int64_t)s->pos_q16 - (int64_t)s->target_q16;
    int64_t final_vel  = (int64_t)s->vel_q16;
    if (q16_abs_i64(final_disp) <= (uint64_t)KIRA_SPRING_Q16_SETTLE_EPS &&
        q16_abs_i64(final_vel) <= (uint64_t)KIRA_SPRING_Q16_SETTLE_EPS) {
        s->pos_q16 = s->target_q16;
        s->vel_q16 = 0;
        s->active  = false;
        return false;
    }

    s->active = true;
    return true;
}
