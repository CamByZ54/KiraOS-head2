#include "kira_touch.h"

#include <string.h>

#define KIRA_TOUCH_PI           3.14159265358979323846
#define KIRA_TOUCH_LN2          0.69314718055994530942
#define KIRA_TOUCH_EPS          1e-12
#define KIRA_TOUCH_SINGULAR_EPS 1e-9

/* -------------------------------------------------------------------------
 * Self-contained math helpers (zero -lm dependency)
 * ------------------------------------------------------------------------- */

static double kira_abs_d(double x) {
    return x < 0.0 ? -x : x;
}

static double kira_clamp_d(double v, double lo, double hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static double kira_sqrt_d(double x) {
    double g;
    int    i;

    if (x <= 0.0) {
        return 0.0;
    }

    g = x > 1.0 ? x * 0.5 : 1.0;
    for (i = 0; i < 64; ++i) {
        double next = 0.5 * (g + x / g);
        if (kira_abs_d(next - g) <= 1e-15 * (1.0 + kira_abs_d(next))) {
            g = next;
            break;
        }
        g = next;
    }
    return g;
}

/* Natural logarithm for x > 0 using range reduction to [0.5, 1.5] */
static double kira_ln_d(double x) {
    int    k = 0;
    double y;
    double y2;
    double term;
    double sum = 0.0;
    int    n;

    if (x <= 0.0) {
        return 0.0;
    }

    while (x > 1.4142135623730951) {
        x *= 0.5;
        k++;
    }
    while (x < 0.7071067811865475) {
        x *= 2.0;
        k--;
    }

    y    = (x - 1.0) / (x + 1.0);
    y2   = y * y;
    term = y;
    for (n = 1; n <= 39; n += 2) {
        sum += term / (double)n;
        term *= y2;
        if (kira_abs_d(term) < 1e-16) {
            break;
        }
    }

    return 2.0 * sum + (double)k * KIRA_TOUCH_LN2;
}

/* Exponential exp(x) via range reduction x = k*ln(2) + r, |r| <= ln(2)/2 */
static double kira_exp_d(double x) {
    int    k;
    double r;
    double term = 1.0;
    double sum  = 1.0;
    int    n;

    if (x < -700.0) {
        return 0.0;
    }
    if (x > 700.0) {
        return 1e300;
    }

    if (x >= 0.0) {
        k = (int)(x / KIRA_TOUCH_LN2 + 0.5);
    } else {
        k = (int)(x / KIRA_TOUCH_LN2 - 0.5);
    }

    r = x - (double)k * KIRA_TOUCH_LN2;
    for (n = 1; n <= 30; ++n) {
        term *= r / (double)n;
        sum += term;
        if (kira_abs_d(term) < 1e-16) {
            break;
        }
    }

    while (k > 0) {
        sum *= 2.0;
        k--;
    }
    while (k < 0) {
        sum *= 0.5;
        k++;
    }
    return sum;
}

/* Power x^g for x in [0.0, 1.0] and g > 0.0 */
static double kira_pow_unit_d(double x, double g) {
    if (x <= 0.0) {
        return 0.0;
    }
    if (x >= 1.0) {
        return 1.0;
    }
    if (kira_abs_d(g - 1.0) <= 1e-12) {
        return x;
    }
    return kira_clamp_d(kira_exp_d(g * kira_ln_d(x)), 0.0, 1.0);
}

/* 3x3 linear solver with partial pivoting: A * x = b */
static kira_touch_status_t solve_3x3(double a[3][3],
                                     const double b[3],
                                     double x[3]) {
    double m[3][4];
    int    col;
    int    row;
    int    k;

    for (row = 0; row < 3; ++row) {
        for (col = 0; col < 3; ++col) {
            m[row][col] = a[row][col];
        }
        m[row][3] = b[row];
    }

    for (col = 0; col < 3; ++col) {
        int    pivot_row = col;
        double max_val   = kira_abs_d(m[col][col]);

        for (row = col + 1; row < 3; ++row) {
            double v = kira_abs_d(m[row][col]);
            if (v > max_val) {
                max_val   = v;
                pivot_row = row;
            }
        }

        if (max_val < KIRA_TOUCH_SINGULAR_EPS) {
            return KIRA_TOUCH_ERR_SINGULAR;
        }

        if (pivot_row != col) {
            for (k = col; k < 4; ++k) {
                double tmp      = m[col][k];
                m[col][k]       = m[pivot_row][k];
                m[pivot_row][k] = tmp;
            }
        }

        for (row = col + 1; row < 3; ++row) {
            double factor = m[row][col] / m[col][col];
            m[row][col]   = 0.0;
            for (k = col + 1; k < 4; ++k) {
                m[row][k] -= factor * m[col][k];
            }
        }
    }

    for (row = 2; row >= 0; --row) {
        double sum = m[row][3];
        for (col = row + 1; col < 3; ++col) {
            sum -= m[row][col] * x[col];
        }
        if (kira_abs_d(m[row][row]) < KIRA_TOUCH_SINGULAR_EPS) {
            return KIRA_TOUCH_ERR_SINGULAR;
        }
        x[row] = sum / m[row][row];
    }

    return KIRA_TOUCH_OK;
}

/* -------------------------------------------------------------------------
 * Configuration defaults
 * ------------------------------------------------------------------------- */

void kira_touch_affine_identity(kira_touch_affine_t *m) {
    if (!m) {
        return;
    }
    m->a = 1.0;
    m->b = 0.0;
    m->c = 0.0;
    m->d = 0.0;
    m->e = 1.0;
    m->f = 0.0;
}

void kira_touch_palm_config_default(kira_touch_palm_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->enabled                 = true;
    cfg->max_contact_area        = KIRA_TOUCH_DEFAULT_PALM_MAX_AREA;
    cfg->max_major_axis          = KIRA_TOUCH_DEFAULT_PALM_MAX_MAJOR;
    cfg->edge_margin_px          = KIRA_TOUCH_DEFAULT_EDGE_MARGIN_PX;
    cfg->edge_max_contact_area   = KIRA_TOUCH_DEFAULT_EDGE_MAX_AREA;
    cfg->stylus_suppresses_touch = true;
    cfg->stylus_grace_ms         = KIRA_TOUCH_DEFAULT_STYLUS_GRACE_MS;
    cfg->sticky_slot_rejection   = true;
}

void kira_touch_pressure_config_default(kira_touch_pressure_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->raw_min      = KIRA_TOUCH_PRESSURE_MIN_RAW;
    cfg->raw_max      = KIRA_TOUCH_PRESSURE_MAX_RAW;
    cfg->deadzone_raw = 0U;
    cfg->gamma        = 1.0;
}

void kira_touch_config_default(kira_touch_config_t *cfg,
                               double panel_width,
                               double panel_height) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->panel_width     = panel_width;
    cfg->panel_height    = panel_height;
    cfg->rotation        = KIRA_TOUCH_ROT_0;
    cfg->clamp_to_bounds = true;
    kira_touch_affine_identity(&cfg->calibration);
    kira_touch_palm_config_default(&cfg->palm);
    kira_touch_pressure_config_default(&cfg->pressure);
}

/* -------------------------------------------------------------------------
 * Affine Calibration Matrix Operations
 * ------------------------------------------------------------------------- */

kira_touch_status_t kira_touch_affine_from_bounds(kira_touch_affine_t *out_m,
                                                  double raw_min_x,
                                                  double raw_max_x,
                                                  double raw_min_y,
                                                  double raw_max_y,
                                                  double screen_w,
                                                  double screen_h,
                                                  bool swap_xy,
                                                  bool invert_x,
                                                  bool invert_y) {
    double span_x;
    double span_y;
    double nx_a;
    double nx_b;
    double nx_c;
    double ny_d;
    double ny_e;
    double ny_f;

    if (!out_m || screen_w <= 0.0 || screen_h <= 0.0) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    span_x = raw_max_x - raw_min_x;
    span_y = raw_max_y - raw_min_y;
    if (kira_abs_d(span_x) < KIRA_TOUCH_SINGULAR_EPS ||
        kira_abs_d(span_y) < KIRA_TOUCH_SINGULAR_EPS) {
        return KIRA_TOUCH_ERR_SINGULAR;
    }

    /* Normalized raw coordinates u, v in [0, 1] */
    if (!swap_xy) {
        nx_a = 1.0 / span_x;
        nx_b = 0.0;
        nx_c = -raw_min_x / span_x;

        ny_d = 0.0;
        ny_e = 1.0 / span_y;
        ny_f = -raw_min_y / span_y;
    } else {
        nx_a = 0.0;
        nx_b = 1.0 / span_y;
        nx_c = -raw_min_y / span_y;

        ny_d = 1.0 / span_x;
        ny_e = 0.0;
        ny_f = -raw_min_x / span_x;
    }

    if (invert_x) {
        nx_a = -nx_a;
        nx_b = -nx_b;
        nx_c = 1.0 - nx_c;
    }
    if (invert_y) {
        ny_d = -ny_d;
        ny_e = -ny_e;
        ny_f = 1.0 - ny_f;
    }

    out_m->a = nx_a * screen_w;
    out_m->b = nx_b * screen_w;
    out_m->c = nx_c * screen_w;
    out_m->d = ny_d * screen_h;
    out_m->e = ny_e * screen_h;
    out_m->f = ny_f * screen_h;

    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_affine_solve(const kira_touch_cal_point_t *pts,
                                            size_t count,
                                            kira_touch_affine_t *out_m) {
    double              ata[3][3];
    double              atbx[3];
    double              atby[3];
    double              sol_x[3];
    double              sol_y[3];
    size_t              i;
    kira_touch_status_t st;

    if (!pts || !out_m || count < 3U) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    memset(ata, 0, sizeof(ata));
    memset(atbx, 0, sizeof(atbx));
    memset(atby, 0, sizeof(atby));

    for (i = 0U; i < count; ++i) {
        double rx = pts[i].raw_x;
        double ry = pts[i].raw_y;
        double sx = pts[i].screen_x;
        double sy = pts[i].screen_y;

        ata[0][0] += rx * rx;
        ata[0][1] += rx * ry;
        ata[0][2] += rx;

        ata[1][0] += ry * rx;
        ata[1][1] += ry * ry;
        ata[1][2] += ry;

        ata[2][0] += rx;
        ata[2][1] += ry;
        ata[2][2] += 1.0;

        atbx[0] += rx * sx;
        atbx[1] += ry * sx;
        atbx[2] += sx;

        atby[0] += rx * sy;
        atby[1] += ry * sy;
        atby[2] += sy;
    }

    st = solve_3x3(ata, atbx, sol_x);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    st = solve_3x3(ata, atby, sol_y);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    out_m->a = sol_x[0];
    out_m->b = sol_x[1];
    out_m->c = sol_x[2];
    out_m->d = sol_y[0];
    out_m->e = sol_y[1];
    out_m->f = sol_y[2];

    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_affine_invert(const kira_touch_affine_t *m,
                                             kira_touch_affine_t *out_inv) {
    double det;
    double inv_det;
    double a;
    double b;
    double c;
    double d;
    double e;
    double f;

    if (!m || !out_inv) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    a   = m->a;
    b   = m->b;
    c   = m->c;
    d   = m->d;
    e   = m->e;
    f   = m->f;
    det = a * e - b * d;

    if (kira_abs_d(det) < KIRA_TOUCH_EPS) {
        return KIRA_TOUCH_ERR_SINGULAR;
    }

    inv_det    = 1.0 / det;
    out_inv->a = e * inv_det;
    out_inv->b = -b * inv_det;
    out_inv->c = (b * f - c * e) * inv_det;
    out_inv->d = -d * inv_det;
    out_inv->e = a * inv_det;
    out_inv->f = (c * d - a * f) * inv_det;

    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_affine_apply(const kira_touch_affine_t *m,
                                            double raw_x,
                                            double raw_y,
                                            double *out_x,
                                            double *out_y) {
    if (!m || !out_x || !out_y) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    *out_x = m->a * raw_x + m->b * raw_y + m->c;
    *out_y = m->d * raw_x + m->e * raw_y + m->f;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_calibration_rms_error(
    const kira_touch_affine_t *m,
    const kira_touch_cal_point_t *pts,
    size_t count,
    double *out_rms) {
    double sum_sq = 0.0;
    size_t i;

    if (!m || !pts || !out_rms || count == 0U) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    for (i = 0U; i < count; ++i) {
        double sx = 0.0;
        double sy = 0.0;
        double dx;
        double dy;
        (void)kira_touch_affine_apply(m, pts[i].raw_x, pts[i].raw_y, &sx, &sy);
        dx = sx - pts[i].screen_x;
        dy = sy - pts[i].screen_y;
        sum_sq += dx * dx + dy * dy;
    }

    *out_rms = kira_sqrt_d(sum_sq / (double)count);
    return KIRA_TOUCH_OK;
}

/* -------------------------------------------------------------------------
 * 0 / 90 / 180 / 270-Degree Display Rotation Transform
 * ------------------------------------------------------------------------- */

bool kira_touch_rotation_is_valid(kira_touch_rotation_t rot) {
    return rot == KIRA_TOUCH_ROT_0 || rot == KIRA_TOUCH_ROT_90 ||
           rot == KIRA_TOUCH_ROT_180 || rot == KIRA_TOUCH_ROT_270;
}

kira_touch_status_t kira_touch_logical_dimensions(double panel_w,
                                                  double panel_h,
                                                  kira_touch_rotation_t rot,
                                                  double *out_w,
                                                  double *out_h) {
    if (!out_w || !out_h || panel_w <= 0.0 || panel_h <= 0.0 ||
        !kira_touch_rotation_is_valid(rot)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    if (rot == KIRA_TOUCH_ROT_90 || rot == KIRA_TOUCH_ROT_270) {
        *out_w = panel_h;
        *out_h = panel_w;
    } else {
        *out_w = panel_w;
        *out_h = panel_h;
    }
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_rotate_point(double x,
                                            double y,
                                            double panel_w,
                                            double panel_h,
                                            kira_touch_rotation_t rot,
                                            double *out_x,
                                            double *out_y) {
    if (!out_x || !out_y || panel_w <= 0.0 || panel_h <= 0.0 ||
        !kira_touch_rotation_is_valid(rot)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    switch (rot) {
    case KIRA_TOUCH_ROT_0:
        *out_x = x;
        *out_y = y;
        break;
    case KIRA_TOUCH_ROT_90:
        *out_x = y;
        *out_y = panel_w - x;
        break;
    case KIRA_TOUCH_ROT_180:
        *out_x = panel_w - x;
        *out_y = panel_h - y;
        break;
    case KIRA_TOUCH_ROT_270:
        *out_x = panel_h - y;
        *out_y = x;
        break;
    default:
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_unrotate_point(double rx,
                                              double ry,
                                              double panel_w,
                                              double panel_h,
                                              kira_touch_rotation_t rot,
                                              double *out_x,
                                              double *out_y) {
    if (!out_x || !out_y || panel_w <= 0.0 || panel_h <= 0.0 ||
        !kira_touch_rotation_is_valid(rot)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    switch (rot) {
    case KIRA_TOUCH_ROT_0:
        *out_x = rx;
        *out_y = ry;
        break;
    case KIRA_TOUCH_ROT_90:
        *out_x = panel_w - ry;
        *out_y = rx;
        break;
    case KIRA_TOUCH_ROT_180:
        *out_x = panel_w - rx;
        *out_y = panel_h - ry;
        break;
    case KIRA_TOUCH_ROT_270:
        *out_x = ry;
        *out_y = panel_h - rx;
        break;
    default:
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_rotate_tilt(double tilt_x,
                                           double tilt_y,
                                           kira_touch_rotation_t rot,
                                           double *out_tilt_x,
                                           double *out_tilt_y) {
    if (!out_tilt_x || !out_tilt_y || !kira_touch_rotation_is_valid(rot)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    switch (rot) {
    case KIRA_TOUCH_ROT_0:
        *out_tilt_x = tilt_x;
        *out_tilt_y = tilt_y;
        break;
    case KIRA_TOUCH_ROT_90:
        *out_tilt_x = tilt_y;
        *out_tilt_y = -tilt_x;
        break;
    case KIRA_TOUCH_ROT_180:
        *out_tilt_x = -tilt_x;
        *out_tilt_y = -tilt_y;
        break;
    case KIRA_TOUCH_ROT_270:
        *out_tilt_x = -tilt_y;
        *out_tilt_y = tilt_x;
        break;
    default:
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    return KIRA_TOUCH_OK;
}

/* -------------------------------------------------------------------------
 * Palm Rejection & Stylus Pressure Normalization Helpers
 * ------------------------------------------------------------------------- */

double kira_touch_contact_area(double touch_major, double touch_minor) {
    if (touch_major <= 0.0) {
        return 0.0;
    }
    if (touch_minor <= 0.0) {
        return 0.25 * KIRA_TOUCH_PI * touch_major * touch_major;
    }
    return 0.25 * KIRA_TOUCH_PI * touch_major * touch_minor;
}

double kira_touch_normalize_pressure(uint32_t raw_pressure,
                                     const kira_touch_pressure_config_t *cfg) {
    kira_touch_pressure_config_t def;
    uint32_t                     eff_min;
    double                       norm;

    if (!cfg) {
        kira_touch_pressure_config_default(&def);
        cfg = &def;
    }

    if (cfg->raw_max <= cfg->raw_min) {
        return 0.0;
    }

    eff_min = cfg->raw_min;
    if (cfg->deadzone_raw > eff_min) {
        eff_min = cfg->deadzone_raw;
    }
    if (eff_min >= cfg->raw_max) {
        return raw_pressure >= cfg->raw_max ? 1.0 : 0.0;
    }

    if (raw_pressure <= eff_min) {
        return 0.0;
    }
    if (raw_pressure >= cfg->raw_max) {
        return 1.0;
    }

    norm = (double)(raw_pressure - eff_min) / (double)(cfg->raw_max - eff_min);
    norm = kira_clamp_d(norm, 0.0, 1.0);

    if (cfg->gamma > 0.0 && kira_abs_d(cfg->gamma - 1.0) > 1e-12) {
        norm = kira_pow_unit_d(norm, cfg->gamma);
    }

    return norm;
}

/* -------------------------------------------------------------------------
 * Stateful Calibration / Rotation / Palm-Rejection Engine API
 * ------------------------------------------------------------------------- */

static bool is_stylus_tool(kira_touch_tool_t tool) {
    return tool == KIRA_TOUCH_TOOL_STYLUS || tool == KIRA_TOUCH_TOOL_ERASER;
}

static bool is_stylus_suppressing_now(const kira_touch_engine_t *eng,
                                      uint64_t timestamp_ms) {
    if (!eng->config.palm.stylus_suppresses_touch) {
        return false;
    }
    if (eng->stylus_in_contact || eng->stylus_in_proximity) {
        return true;
    }
    if (eng->stylus_ever_seen && eng->config.palm.stylus_grace_ms > 0ULL) {
        if (timestamp_ms >= eng->stylus_last_active_ms &&
            (timestamp_ms - eng->stylus_last_active_ms) <=
                eng->config.palm.stylus_grace_ms) {
            return true;
        }
    }
    return false;
}

static bool is_in_edge_zone(double x,
                            double y,
                            double logical_w,
                            double logical_h,
                            double margin) {
    if (margin <= 0.0) {
        return false;
    }
    return x <= margin || x >= (logical_w - margin) || y <= margin ||
           y >= (logical_h - margin);
}

static void recount_active_fingers(kira_touch_engine_t *eng) {
    uint32_t count = 0U;
    uint32_t i;
    for (i = 0U; i < KIRA_TOUCH_MAX_SLOTS; ++i) {
        if (eng->slots[i].active && !eng->slots[i].palm_rejected &&
            eng->slots[i].tool == KIRA_TOUCH_TOOL_FINGER) {
            count++;
        }
    }
    eng->stats.active_finger_count = count;
    eng->stats.stylus_active =
        eng->stylus_in_contact || eng->stylus_in_proximity;
}

kira_touch_status_t kira_touch_engine_init(kira_touch_engine_t *eng,
                                           const kira_touch_config_t *cfg) {
    if (!eng || !cfg) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    if (cfg->panel_width <= 0.0 || cfg->panel_height <= 0.0 ||
        !kira_touch_rotation_is_valid(cfg->rotation)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    if (cfg->pressure.raw_max <= cfg->pressure.raw_min ||
        cfg->pressure.gamma <= 0.0) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    memset(eng, 0, sizeof(*eng));
    eng->config = *cfg;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_reset_slots(kira_touch_engine_t *eng) {
    if (!eng) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    memset(eng->slots, 0, sizeof(eng->slots));
    eng->stylus_in_proximity       = false;
    eng->stylus_in_contact         = false;
    eng->stylus_ever_seen          = false;
    eng->stylus_last_active_ms     = 0ULL;
    eng->stats.active_finger_count = 0U;
    eng->stats.stylus_active       = false;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_set_rotation(kira_touch_engine_t *eng,
                                                   kira_touch_rotation_t rot) {
    if (!eng || !kira_touch_rotation_is_valid(rot)) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    eng->config.rotation = rot;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_set_calibration(
    kira_touch_engine_t *eng,
    const kira_touch_affine_t *matrix) {
    if (!eng || !matrix) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    eng->config.calibration = *matrix;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_calibrate(
    kira_touch_engine_t *eng,
    const kira_touch_cal_point_t *pts,
    size_t count,
    double *out_rms) {
    kira_touch_affine_t solved;
    kira_touch_status_t st;

    if (!eng || !pts || count < 3U) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    st = kira_touch_affine_solve(pts, count, &solved);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    eng->config.calibration = solved;

    if (out_rms) {
        st = kira_touch_calibration_rms_error(&solved, pts, count, out_rms);
        if (st != KIRA_TOUCH_OK) {
            return st;
        }
    }
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_set_palm_config(
    kira_touch_engine_t *eng,
    const kira_touch_palm_config_t *palm_cfg) {
    if (!eng || !palm_cfg) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    eng->config.palm = *palm_cfg;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_set_pressure_config(
    kira_touch_engine_t *eng,
    const kira_touch_pressure_config_t *press_cfg) {
    if (!eng || !press_cfg || press_cfg->raw_max <= press_cfg->raw_min ||
        press_cfg->gamma <= 0.0) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    eng->config.pressure = *press_cfg;
    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_process(kira_touch_engine_t *eng,
                                              const kira_touch_raw_event_t *raw,
                                              kira_touch_event_t *out_ev) {
    double                     cal_x      = 0.0;
    double                     cal_y      = 0.0;
    double                     rot_x      = 0.0;
    double                     rot_y      = 0.0;
    double                     logical_w  = 0.0;
    double                     logical_h  = 0.0;
    double                     rot_tilt_x = 0.0;
    double                     rot_tilt_y = 0.0;
    double                     area       = 0.0;
    double                     pressure   = 0.0;
    kira_touch_reject_reason_t reason     = KIRA_TOUCH_REJECT_NONE;
    kira_touch_status_t        st;

    if (!eng || !raw || !out_ev) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }

    if (!is_stylus_tool(raw->tool) && raw->slot_id >= KIRA_TOUCH_MAX_SLOTS) {
        return KIRA_TOUCH_ERR_SLOT_RANGE;
    }

    /* 1. Affine calibration: raw digitizer -> natural panel coordinates */
    st = kira_touch_affine_apply(&eng->config.calibration,
                                 raw->raw_x,
                                 raw->raw_y,
                                 &cal_x,
                                 &cal_y);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    /* 2. Display rotation transform (0/90/180/270 deg) */
    st = kira_touch_logical_dimensions(eng->config.panel_width,
                                       eng->config.panel_height,
                                       eng->config.rotation,
                                       &logical_w,
                                       &logical_h);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    st = kira_touch_rotate_point(cal_x,
                                 cal_y,
                                 eng->config.panel_width,
                                 eng->config.panel_height,
                                 eng->config.rotation,
                                 &rot_x,
                                 &rot_y);
    if (st != KIRA_TOUCH_OK) {
        return st;
    }

    if (eng->config.clamp_to_bounds) {
        rot_x = kira_clamp_d(rot_x, 0.0, logical_w);
        rot_y = kira_clamp_d(rot_y, 0.0, logical_h);
    }

    /* Rotate stylus tilt vector */
    (void)kira_touch_rotate_tilt(raw->tilt_x,
                                 raw->tilt_y,
                                 eng->config.rotation,
                                 &rot_tilt_x,
                                 &rot_tilt_y);

    /* 3. Pressure normalization (0..4095 -> 0.0..1.0) */
    pressure =
        kira_touch_normalize_pressure(raw->raw_pressure, &eng->config.pressure);

    /* 4. Effective contact area */
    area = raw->contact_area > 0.0
               ? raw->contact_area
               : kira_touch_contact_area(raw->touch_major, raw->touch_minor);

    /* 5. Tool tracking & palm rejection */
    eng->stats.total_events++;

    if (is_stylus_tool(raw->tool)) {
        eng->stats.stylus_events++;
        eng->stylus_ever_seen      = true;
        eng->stylus_last_active_ms = raw->timestamp_ms;

        if (raw->phase == KIRA_TOUCH_PHASE_DOWN ||
            raw->phase == KIRA_TOUCH_PHASE_MOVE) {
            eng->stylus_in_contact   = true;
            eng->stylus_in_proximity = true;
        } else if (raw->phase == KIRA_TOUCH_PHASE_HOVER) {
            eng->stylus_in_contact   = false;
            eng->stylus_in_proximity = true;
        } else {
            /* PHASE_UP or PHASE_CANCEL */
            eng->stylus_in_contact   = false;
            eng->stylus_in_proximity = false;
        }
        eng->stats.accepted_events++;
    } else {
        kira_touch_contact_state_t *slot = &eng->slots[raw->slot_id];

        if (raw->phase == KIRA_TOUCH_PHASE_DOWN) {
            slot->active        = true;
            slot->palm_rejected = false;
            slot->reject_reason = KIRA_TOUCH_REJECT_NONE;
            slot->tool          = raw->tool;
        }

        if (eng->config.palm.enabled) {
            if (raw->tool == KIRA_TOUCH_TOOL_PALM) {
                reason = KIRA_TOUCH_REJECT_PALM_TOOL;
            } else if (eng->config.palm.sticky_slot_rejection &&
                       slot->palm_rejected) {
                reason = KIRA_TOUCH_REJECT_STICKY_PALM;
            } else if (is_stylus_suppressing_now(eng, raw->timestamp_ms)) {
                reason = KIRA_TOUCH_REJECT_STYLUS_ACTIVE;
            } else if (eng->config.palm.max_contact_area > 0.0 &&
                       area > eng->config.palm.max_contact_area) {
                reason = KIRA_TOUCH_REJECT_AREA;
            } else if (eng->config.palm.max_major_axis > 0.0 &&
                       raw->touch_major > eng->config.palm.max_major_axis) {
                reason = KIRA_TOUCH_REJECT_MAJOR_AXIS;
            } else if (raw->phase == KIRA_TOUCH_PHASE_DOWN &&
                       eng->config.palm.edge_max_contact_area > 0.0 &&
                       is_in_edge_zone(rot_x,
                                       rot_y,
                                       logical_w,
                                       logical_h,
                                       eng->config.palm.edge_margin_px) &&
                       area > eng->config.palm.edge_max_contact_area) {
                reason = KIRA_TOUCH_REJECT_EDGE_PALM;
            }
        }

        if (reason != KIRA_TOUCH_REJECT_NONE) {
            slot->palm_rejected = true;
            slot->reject_reason = reason;
            eng->stats.rejected_palm_events++;
        } else {
            eng->stats.accepted_events++;
        }

        slot->last_x            = rot_x;
        slot->last_y            = rot_y;
        slot->last_pressure     = pressure;
        slot->last_timestamp_ms = raw->timestamp_ms;

        if (raw->phase == KIRA_TOUCH_PHASE_UP ||
            raw->phase == KIRA_TOUCH_PHASE_CANCEL) {
            slot->active        = false;
            slot->palm_rejected = false;
            slot->reject_reason = KIRA_TOUCH_REJECT_NONE;
        }
    }

    recount_active_fingers(eng);

    memset(out_ev, 0, sizeof(*out_ev));
    out_ev->slot_id       = raw->slot_id;
    out_ev->tool          = raw->tool;
    out_ev->phase         = raw->phase;
    out_ev->screen_x      = rot_x;
    out_ev->screen_y      = rot_y;
    out_ev->unrotated_x   = cal_x;
    out_ev->unrotated_y   = cal_y;
    out_ev->pressure      = pressure;
    out_ev->contact_area  = area;
    out_ev->tilt_x        = rot_tilt_x;
    out_ev->tilt_y        = rot_tilt_y;
    out_ev->buttons       = raw->buttons;
    out_ev->rejected      = (reason != KIRA_TOUCH_REJECT_NONE);
    out_ev->reject_reason = reason;
    out_ev->timestamp_ms  = raw->timestamp_ms;

    return KIRA_TOUCH_OK;
}

kira_touch_status_t kira_touch_engine_get_stats(const kira_touch_engine_t *eng,
                                                kira_touch_stats_t *out_stats) {
    if (!eng || !out_stats) {
        return KIRA_TOUCH_ERR_INVALID_ARG;
    }
    *out_stats = eng->stats;
    return KIRA_TOUCH_OK;
}
