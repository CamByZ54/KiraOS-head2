#include "kira_a11y.h"

#include <stdio.h>
#include <string.h>

/* Exact WCAG 2.1 sRGB-to-linear lookup table for 8-bit channels (0..255).
 * Computed from:
 *   cs = c / 255.0
 *   lin = (cs <= 0.04045) ? (cs / 12.92) : pow((cs + 0.055) / 1.055, 2.4)
 * Eliminates any dependency on <math.h> / -lm while retaining full double precision. */
static const double k_srgb_to_linear[256] = {
    0.0, 0.00030352698354883752, 0.00060705396709767503, 0.00091058095064651249,
    0.0012141079341953501, 0.0015176349177441874, 0.001821161901293025, 0.0021246888848418626,
    0.0024282158683907001, 0.0027317428519395373, 0.0030352698354883748, 0.0033465357638991608,
    0.0036765073240474359, 0.0040247170184963066, 0.0043914420374102934, 0.0047769534806937292,
    0.005181516702338386, 0.0056053916242027229, 0.0060488330228570539, 0.0065120907925944752,
    0.0069954101872653869, 0.0074990320432261753, 0.0080231929853849943, 0.0085681256180693069,
    0.0091340587022207872, 0.0097212173202378491, 0.010329823029626936, 0.010960094006488246,
    0.011612245179743885, 0.012286488356915872, 0.012983032342173012, 0.013702083047289686,
    0.014443843596092545, 0.015208514422912709, 0.015996293365509631, 0.016807375752887384,
    0.017641954488384078, 0.018500220128379697, 0.019382360956935723, 0.020288563056652401,
    0.021219010376003555, 0.022173884793387381, 0.02315336617811041, 0.024157632448504756,
    0.02518685962736163, 0.026241221894849898, 0.027320891639074894, 0.028426039504420793,
    0.0295568344378088, 0.030713443732993635, 0.031896033073011532, 0.033104766570885055,
    0.03433980680868217, 0.035601314875020343, 0.036889450401100039, 0.038204371595346502,
    0.039546235276732837, 0.040915196906853191, 0.042311410620809675, 0.043735029256973465,
    0.045186204385675541, 0.046665086336880095, 0.048171824226889419, 0.049706565984127232,
    0.051269458374043238, 0.052860647023180246, 0.054480276442442369, 0.056128490049600091,
    0.057805430191067229, 0.059511238162981199, 0.061246054231617608, 0.063010017653167674,
    0.064803266692905773, 0.066625938643772892, 0.068478169844400166, 0.070360095696595876,
    0.072271850682317479, 0.074213568380149628, 0.076185381481307851, 0.078187421805186327,
    0.080219820314468324, 0.082282707129814794, 0.084376211544148816, 0.086500462036549763,
    0.088655586285772942, 0.090841711183407683, 0.093058962846687451, 0.095307466630964705,
    0.097587347141862457, 0.099898728247113891, 0.10224173308810132, 0.10461648409110419,
    0.10702310297826761, 0.10946171077829933, 0.1119324278369056, 0.11443537382697373,
    0.11697066775851084, 0.11953842798834562, 0.12213877222960187, 0.12477181756095049,
    0.12743768043564743, 0.13013647669036429, 0.13286832155381798, 0.13563332965520566,
    0.13843161503245183, 0.14126329114027164, 0.14412847085805777, 0.14702726649759498,
    0.14995978981060856, 0.15292615199615017, 0.1559264637078274, 0.15896083506088041,
    0.16202937563911099, 0.16513219450166761, 0.16826940018969075, 0.17144110073282259,
    0.17464740365558504, 0.17788841598362912, 0.18116424424986022, 0.184474994500441,
    0.18782077230067787, 0.19120168274079138, 0.1946178304415758, 0.19806931955994886,
    0.20155625379439707, 0.20507873639031693, 0.20863687014525575, 0.21223075741405523,
    0.21586050011389926, 0.21952619972926921, 0.2232279573168085, 0.22696587351009836,
    0.23074004852434915, 0.23455058216100522, 0.238397573812271, 0.24228112246555486,
    0.24620132670783548, 0.25015828472995344, 0.25415209433082675, 0.25818285292159582,
    0.26225065752969623, 0.26635560480286247, 0.27049779101306581, 0.27467731206038465,
    0.2788942634768104, 0.28314874042999211, 0.28744083772691748, 0.29177064981753587,
    0.29613827079832111, 0.3005437944157765, 0.30498731406988627, 0.30946892281750854,
    0.31398871337571754, 0.31854677812509186, 0.32314320911295075, 0.32777809805654218,
    0.33245153634617935, 0.33716361504833037, 0.34191442490866092, 0.3467040563550296,
    0.35153259950043936, 0.35640014414594351, 0.3613067797835095, 0.36625259559883949,
    0.37123768047414912, 0.3762621229909065, 0.38132601143253014, 0.38642943378704903,
    0.39157247774972326, 0.39675523072562685, 0.40197777983219579, 0.4072402119017367,
    0.41254261348390375, 0.41788507084813747, 0.42326766998607168, 0.42869049661390662,
    0.43415363617474895, 0.43965717384091879, 0.44520119451622786, 0.45078578283822346,
    0.45641102318040466, 0.46207699965440707, 0.46778379611215898, 0.47353149614800955,
    0.4793201831008268, 0.48514994005607037, 0.49102084984783562, 0.49693299506087041,
    0.50288645803256871, 0.50888132085493376, 0.51491766537652139, 0.5209955732043543,
    0.52711512570581309, 0.53327640401050524, 0.53947948901210718, 0.5457244613701866,
    0.55201140151200012, 0.55834038963426791, 0.56471150570492923, 0.57112482946487308,
    0.57758044042965062, 0.5840784178911641, 0.59061884091933692, 0.59720178836376336,
    0.60382733885533779, 0.61049557080786476, 0.61720656241965111, 0.62396039167507611,
    0.63075713634614683, 0.63759687399403264, 0.64447968197058214, 0.65140563741982416,
    0.65837481727944847, 0.66538729828227205, 0.67244315695768753, 0.67954246963309384,
    0.6866853124353135, 0.69387176129198991, 0.70110189193297312, 0.70837577989168676,
    0.71569350050648073, 0.72305512892196933, 0.73046074009035367, 0.73791040877273084,
    0.74540420954038744, 0.75294221677607787, 0.76052450467529242, 0.76815114724750699,
    0.7758222183174236, 0.78353779152619352, 0.79129794033263023, 0.79910273801440901,
    0.8069522576692516, 0.81484657221610124, 0.82278575439628354, 0.83076987677465464,
    0.83879901174074001, 0.84687323150985805, 0.85499260812423383, 0.86315721345410235,
    0.87136711919879717, 0.87962239688783173, 0.88792311788196632, 0.89626935337426639,
    0.90466117439114957, 0.9130986517934192, 0.92158185627729461, 0.93011085837542373,
    0.938685728457888, 0.94730653673319987, 0.95597335324928612, 0.96468624789446511,
    0.97344529039841254, 0.98225055033311715, 0.99110209711382979, 1.0
};

static uint8_t clamp_u8_double(double v) {
    if (v <= 0.0) {
        return 0U;
    }
    if (v >= 255.0) {
        return 255U;
    }
    return (uint8_t)(v + 0.5);
}

static float clamp_unit_float(float v) {
    if (v <= 0.0f) {
        return 0.0f;
    }
    if (v >= 1.0f) {
        return 1.0f;
    }
    return v;
}

/* --------------------------------------------------------------------------
 * WCAG 2.1 Contrast & Luminance
 * -------------------------------------------------------------------------- */

double kira_a11y_channel_linear(uint8_t channel) {
    return k_srgb_to_linear[channel];
}

double kira_a11y_relative_luminance(uint32_t argb) {
    double r = k_srgb_to_linear[kira_a11y_argb_r(argb)];
    double g = k_srgb_to_linear[kira_a11y_argb_g(argb)];
    double b = k_srgb_to_linear[kira_a11y_argb_b(argb)];
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

uint32_t kira_a11y_composite_over(uint32_t fg_argb, uint32_t bg_argb) {
    uint32_t fa = kira_a11y_argb_a(fg_argb);
    if (fa == 255U) {
        return fg_argb;
    }
    if (fa == 0U) {
        return bg_argb;
    }

    uint32_t ba = kira_a11y_argb_a(bg_argb);
    double af = (double)fa / 255.0;
    double ab = (double)ba / 255.0;
    double out_a = af + ab * (1.0 - af);

    if (out_a <= 0.0) {
        return 0U;
    }

    double fr = (double)kira_a11y_argb_r(fg_argb);
    double fg = (double)kira_a11y_argb_g(fg_argb);
    double fb = (double)kira_a11y_argb_b(fg_argb);

    double br = (double)kira_a11y_argb_r(bg_argb);
    double bg = (double)kira_a11y_argb_g(bg_argb);
    double bb = (double)kira_a11y_argb_b(bg_argb);

    double inv = ab * (1.0 - af);
    uint8_t r = clamp_u8_double((fr * af + br * inv) / out_a);
    uint8_t g = clamp_u8_double((fg * af + bg * inv) / out_a);
    uint8_t b = clamp_u8_double((fb * af + bb * inv) / out_a);
    uint8_t a = clamp_u8_double(out_a * 255.0);

    return KIRA_A11Y_ARGB(a, r, g, b);
}

double kira_a11y_contrast_ratio(uint32_t fg_argb, uint32_t bg_argb) {
    double l1 = kira_a11y_relative_luminance(fg_argb);
    double l2 = kira_a11y_relative_luminance(bg_argb);
    if (l1 < l2) {
        double tmp = l1;
        l1 = l2;
        l2 = tmp;
    }
    return (l1 + 0.05) / (l2 + 0.05);
}

double kira_a11y_contrast_ratio_alpha(uint32_t fg_argb, uint32_t bg_argb) {
    uint32_t blended = kira_a11y_composite_over(fg_argb, bg_argb);
    return kira_a11y_contrast_ratio(blended, bg_argb);
}

kira_wcag_report_t kira_a11y_eval_contrast(uint32_t fg_argb, uint32_t bg_argb) {
    kira_wcag_report_t rep;
    rep.ratio        = kira_a11y_contrast_ratio(fg_argb, bg_argb);
    rep.aa_large     = rep.ratio >= KIRA_WCAG_AA_LARGE;
    rep.ui_component = rep.ratio >= KIRA_WCAG_UI_COMPONENT;
    rep.aa_normal    = rep.ratio >= KIRA_WCAG_AA_NORMAL;
    rep.aaa_large    = rep.ratio >= KIRA_WCAG_AAA_LARGE;
    rep.aaa_normal   = rep.ratio >= KIRA_WCAG_AAA_NORMAL;

    if (rep.aaa_normal) {
        rep.level = KIRA_WCAG_AAA;
    } else if (rep.aa_normal) {
        rep.level = KIRA_WCAG_AA;
    } else if (rep.aa_large) {
        rep.level = KIRA_WCAG_AA_LARGE_ONLY;
    } else {
        rep.level = KIRA_WCAG_FAIL;
    }
    return rep;
}

bool kira_a11y_meets_aa(uint32_t fg_argb, uint32_t bg_argb, bool is_large_text) {
    double ratio = kira_a11y_contrast_ratio(fg_argb, bg_argb);
    return ratio >= (is_large_text ? KIRA_WCAG_AA_LARGE : KIRA_WCAG_AA_NORMAL);
}

bool kira_a11y_meets_aaa(uint32_t fg_argb, uint32_t bg_argb, bool is_large_text) {
    double ratio = kira_a11y_contrast_ratio(fg_argb, bg_argb);
    return ratio >= (is_large_text ? KIRA_WCAG_AAA_LARGE : KIRA_WCAG_AAA_NORMAL);
}

uint32_t kira_a11y_best_text_color(uint32_t bg_argb) {
    const uint32_t black = KIRA_A11Y_ARGB(0xFFU, 0x00U, 0x00U, 0x00U);
    const uint32_t white = KIRA_A11Y_ARGB(0xFFU, 0xFFU, 0xFFU, 0xFFU);
    double c_black = kira_a11y_contrast_ratio(black, bg_argb);
    double c_white = kira_a11y_contrast_ratio(white, bg_argb);
    return (c_black >= c_white) ? black : white;
}

const char *kira_a11y_wcag_level_name(kira_wcag_level_t level) {
    switch (level) {
        case KIRA_WCAG_FAIL:          return "FAIL";
        case KIRA_WCAG_AA_LARGE_ONLY: return "AA-Large";
        case KIRA_WCAG_AA:            return "AA";
        case KIRA_WCAG_AAA:           return "AAA";
        default:                      return "UNKNOWN";
    }
}

/* --------------------------------------------------------------------------
 * Color-Vision Deficiency & High-Contrast ARGB32 Pixel Filters
 * -------------------------------------------------------------------------- */

const char *kira_a11y_filter_name(kira_a11y_filter_t filter) {
    switch (filter) {
        case KIRA_A11Y_FILTER_NONE:          return "none";
        case KIRA_A11Y_FILTER_PROTANOPIA:    return "protanopia";
        case KIRA_A11Y_FILTER_DEUTERANOPIA:  return "deuteranopia";
        case KIRA_A11Y_FILTER_TRITANOPIA:    return "tritanopia";
        case KIRA_A11Y_FILTER_HIGH_CONTRAST: return "high-contrast";
        case KIRA_A11Y_FILTER_ACHROMATOPSIA: return "achromatopsia";
        case KIRA_A11Y_FILTER_INVERT:        return "invert";
        default:                             return "unknown";
    }
}

static void apply_matrix_3x3(double r, double g, double b,
                             const double m[9],
                             double *out_r, double *out_g, double *out_b) {
    *out_r = m[0] * r + m[1] * g + m[2] * b;
    *out_g = m[3] * r + m[4] * g + m[5] * b;
    *out_b = m[6] * r + m[7] * g + m[8] * b;
}

/* Row-normalized 3x3 dichromacy simulation matrices (preserve black, white, and grays). */
static const double k_mat_protanopia[9] = {
    0.56667, 0.43333, 0.00000,
    0.55833, 0.44167, 0.00000,
    0.00000, 0.24167, 0.75833
};

static const double k_mat_deuteranopia[9] = {
    0.62500, 0.37500, 0.00000,
    0.70000, 0.30000, 0.00000,
    0.00000, 0.30000, 0.70000
};

static const double k_mat_tritanopia[9] = {
    0.95000, 0.05000, 0.00000,
    0.00000, 0.43333, 0.56667,
    0.00000, 0.47500, 0.52500
};

static const double k_mat_achromatopsia[9] = {
    0.21260, 0.71520, 0.07220,
    0.21260, 0.71520, 0.07220,
    0.21260, 0.71520, 0.07220
};

uint32_t kira_a11y_filter_pixel_ex(uint32_t argb,
                                   kira_a11y_filter_t filter,
                                   float strength) {
    if (filter == KIRA_A11Y_FILTER_NONE) {
        return argb;
    }

    float s = clamp_unit_float(strength);
    if (s <= 0.0f) {
        return argb;
    }

    uint8_t a = kira_a11y_argb_a(argb);
    double r = (double)kira_a11y_argb_r(argb);
    double g = (double)kira_a11y_argb_g(argb);
    double b = (double)kira_a11y_argb_b(argb);

    double fr = r;
    double fg = g;
    double fb = b;

    switch (filter) {
        case KIRA_A11Y_FILTER_PROTANOPIA:
            apply_matrix_3x3(r, g, b, k_mat_protanopia, &fr, &fg, &fb);
            break;
        case KIRA_A11Y_FILTER_DEUTERANOPIA:
            apply_matrix_3x3(r, g, b, k_mat_deuteranopia, &fr, &fg, &fb);
            break;
        case KIRA_A11Y_FILTER_TRITANOPIA:
            apply_matrix_3x3(r, g, b, k_mat_tritanopia, &fr, &fg, &fb);
            break;
        case KIRA_A11Y_FILTER_ACHROMATOPSIA:
            apply_matrix_3x3(r, g, b, k_mat_achromatopsia, &fr, &fg, &fb);
            break;
        case KIRA_A11Y_FILTER_HIGH_CONTRAST: {
            /* 2.0x contrast stretch around midpoint (127.5) */
            const double factor = 2.0;
            fr = (r - 127.5) * factor + 127.5;
            fg = (g - 127.5) * factor + 127.5;
            fb = (b - 127.5) * factor + 127.5;
            break;
        }
        case KIRA_A11Y_FILTER_INVERT:
            fr = 255.0 - r;
            fg = 255.0 - g;
            fb = 255.0 - b;
            break;
        default:
            return argb;
    }

    if (fr < 0.0) fr = 0.0; else if (fr > 255.0) fr = 255.0;
    if (fg < 0.0) fg = 0.0; else if (fg > 255.0) fg = 255.0;
    if (fb < 0.0) fb = 0.0; else if (fb > 255.0) fb = 255.0;

    double sd = (double)s;
    uint8_t out_r = clamp_u8_double(r + (fr - r) * sd);
    uint8_t out_g = clamp_u8_double(g + (fg - g) * sd);
    uint8_t out_b = clamp_u8_double(b + (fb - b) * sd);

    return KIRA_A11Y_ARGB(a, out_r, out_g, out_b);
}

uint32_t kira_a11y_filter_pixel(uint32_t argb, kira_a11y_filter_t filter) {
    return kira_a11y_filter_pixel_ex(argb, filter, 1.0f);
}

int kira_a11y_filter_buffer_ex(const uint32_t *src,
                               uint32_t *dst,
                               size_t count,
                               kira_a11y_filter_t filter,
                               float strength) {
    if ((int)filter < 0 || filter >= KIRA_A11Y_FILTER_COUNT) {
        return -1;
    }
    if (count == 0U) {
        return 0;
    }
    if (src == NULL || dst == NULL) {
        return -1;
    }
    if (filter == KIRA_A11Y_FILTER_NONE || strength <= 0.0f) {
        if (src != dst) {
            memcpy(dst, src, count * sizeof(uint32_t));
        }
        return 0;
    }

    float s = clamp_unit_float(strength);
    for (size_t i = 0U; i < count; i++) {
        dst[i] = kira_a11y_filter_pixel_ex(src[i], filter, s);
    }
    return 0;
}

int kira_a11y_filter_buffer(uint32_t *pixels, size_t count, kira_a11y_filter_t filter) {
    return kira_a11y_filter_buffer_ex(pixels, pixels, count, filter, 1.0f);
}

/* --------------------------------------------------------------------------
 * Screen Magnifier Viewport
 * -------------------------------------------------------------------------- */

int kira_a11y_magnifier_viewport(const kira_a11y_magnifier_t *mag,
                                 kira_a11y_rect_t *out_rect) {
    if (mag == NULL || out_rect == NULL) {
        return -1;
    }
    if (mag->screen_w <= 0 || mag->screen_h <= 0) {
        return -1;
    }

    float zoom = mag->zoom;
    if (!(zoom >= KIRA_A11Y_ZOOM_MIN)) {
        /* Handles zoom < 1.0f and NaN */
        zoom = KIRA_A11Y_ZOOM_MIN;
    } else if (zoom > KIRA_A11Y_ZOOM_MAX) {
        zoom = KIRA_A11Y_ZOOM_MAX;
    }

    if (zoom <= KIRA_A11Y_ZOOM_MIN) {
        out_rect->x = 0;
        out_rect->y = 0;
        out_rect->w = mag->screen_w;
        out_rect->h = mag->screen_h;
        return 0;
    }

    int32_t vw = (int32_t)((double)mag->screen_w / (double)zoom + 0.5);
    int32_t vh = (int32_t)((double)mag->screen_h / (double)zoom + 0.5);

    if (vw < 1) {
        vw = 1;
    } else if (vw > mag->screen_w) {
        vw = mag->screen_w;
    }
    if (vh < 1) {
        vh = 1;
    } else if (vh > mag->screen_h) {
        vh = mag->screen_h;
    }

    int64_t vx = (int64_t)mag->focus_x - (int64_t)(vw / 2);
    int64_t vy = (int64_t)mag->focus_y - (int64_t)(vh / 2);

    int64_t max_x = (int64_t)mag->screen_w - (int64_t)vw;
    int64_t max_y = (int64_t)mag->screen_h - (int64_t)vh;

    if (vx < 0) {
        vx = 0;
    } else if (vx > max_x) {
        vx = max_x;
    }
    if (vy < 0) {
        vy = 0;
    } else if (vy > max_y) {
        vy = max_y;
    }

    out_rect->x = (int32_t)vx;
    out_rect->y = (int32_t)vy;
    out_rect->w = vw;
    out_rect->h = vh;
    return 0;
}

int kira_a11y_magnifier_map_point(const kira_a11y_rect_t *viewport,
                                  int32_t screen_w,
                                  int32_t screen_h,
                                  int32_t src_x,
                                  int32_t src_y,
                                  int32_t *out_x,
                                  int32_t *out_y) {
    if (viewport == NULL || out_x == NULL || out_y == NULL) {
        return -1;
    }
    if (screen_w <= 0 || screen_h <= 0 || viewport->w <= 0 || viewport->h <= 0) {
        return -1;
    }

    double nx = (double)(src_x - viewport->x) * (double)screen_w / (double)viewport->w;
    double ny = (double)(src_y - viewport->y) * (double)screen_h / (double)viewport->h;

    *out_x = (int32_t)(nx >= 0.0 ? (nx + 0.5) : (nx - 0.5));
    *out_y = (int32_t)(ny >= 0.0 ? (ny + 0.5) : (ny - 0.5));
    return 0;
}

/* --------------------------------------------------------------------------
 * Screen-Reader Focus Announcements
 * -------------------------------------------------------------------------- */

const char *kira_a11y_role_name(kira_a11y_role_t role) {
    switch (role) {
        case KIRA_A11Y_ROLE_BUTTON:    return "button";
        case KIRA_A11Y_ROLE_CHECKBOX:  return "checkbox";
        case KIRA_A11Y_ROLE_TOGGLE:    return "toggle";
        case KIRA_A11Y_ROLE_TEXTFIELD: return "text field";
        case KIRA_A11Y_ROLE_SLIDER:    return "slider";
        case KIRA_A11Y_ROLE_LINK:      return "link";
        case KIRA_A11Y_ROLE_MENUITEM:  return "menu item";
        case KIRA_A11Y_ROLE_TAB:       return "tab";
        case KIRA_A11Y_ROLE_LISTITEM:  return "list item";
        case KIRA_A11Y_ROLE_WINDOW:    return "window";
        case KIRA_A11Y_ROLE_DIALOG:    return "dialog";
        case KIRA_A11Y_ROLE_ALERT:     return "alert";
        case KIRA_A11Y_ROLE_HEADING:   return "heading";
        case KIRA_A11Y_ROLE_UNKNOWN:
        default:                       return "element";
    }
}

static void append_part(char *buf, size_t buf_size, size_t *pos, const char *part) {
    if (part == NULL || part[0] == '\0' || *pos + 1U >= buf_size) {
        return;
    }
    if (*pos > 0U) {
        int n = snprintf(buf + *pos, buf_size - *pos, ", ");
        if (n > 0) {
            size_t adv = (size_t)n;
            *pos = (*pos + adv < buf_size) ? (*pos + adv) : (buf_size - 1U);
        }
        if (*pos + 1U >= buf_size) {
            return;
        }
    }
    int n = snprintf(buf + *pos, buf_size - *pos, "%s", part);
    if (n > 0) {
        size_t adv = (size_t)n;
        *pos = (*pos + adv < buf_size) ? (*pos + adv) : (buf_size - 1U);
    }
}

int kira_a11y_format_announcement(const kira_a11y_node_t *node,
                                  char *buf,
                                  size_t buf_size) {
    if (node == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }

    buf[0] = '\0';
    size_t pos = 0U;

    /* 1. Label (or fallback if missing) */
    if (node->label != NULL && node->label[0] != '\0') {
        append_part(buf, buf_size, &pos, node->label);
    }

    /* 2. Role */
    append_part(buf, buf_size, &pos, kira_a11y_role_name(node->role));

    /* 3. Value (e.g., slider percentage or text field content) */
    if (node->value != NULL && node->value[0] != '\0') {
        append_part(buf, buf_size, &pos, node->value);
    }

    /* 4. Semantic states */
    if (node->role == KIRA_A11Y_ROLE_CHECKBOX) {
        append_part(buf, buf_size, &pos,
                    (node->states & KIRA_A11Y_STATE_CHECKED) ? "checked" : "unchecked");
    } else if (node->role == KIRA_A11Y_ROLE_TOGGLE) {
        append_part(buf, buf_size, &pos,
                    (node->states & KIRA_A11Y_STATE_CHECKED) ? "on" : "off");
    } else if ((node->states & KIRA_A11Y_STATE_CHECKED) != 0U) {
        append_part(buf, buf_size, &pos, "checked");
    }

    if ((node->states & KIRA_A11Y_STATE_SELECTED) != 0U) {
        append_part(buf, buf_size, &pos, "selected");
    }
    if ((node->states & KIRA_A11Y_STATE_EXPANDED) != 0U) {
        append_part(buf, buf_size, &pos, "expanded");
    } else if ((node->states & KIRA_A11Y_STATE_COLLAPSED) != 0U) {
        append_part(buf, buf_size, &pos, "collapsed");
    }
    if ((node->states & KIRA_A11Y_STATE_REQUIRED) != 0U) {
        append_part(buf, buf_size, &pos, "required");
    }
    if ((node->states & KIRA_A11Y_STATE_READONLY) != 0U) {
        append_part(buf, buf_size, &pos, "read-only");
    }
    if ((node->states & KIRA_A11Y_STATE_BUSY) != 0U) {
        append_part(buf, buf_size, &pos, "busy");
    }
    if ((node->states & KIRA_A11Y_STATE_DISABLED) != 0U) {
        append_part(buf, buf_size, &pos, "disabled");
    }

    /* 5. Position in set (e.g., "2 of 5") */
    if (node->pos_in_set > 0 && node->set_size >= node->pos_in_set) {
        char set_buf[48];
        snprintf(set_buf, sizeof(set_buf), "%d of %d", node->pos_in_set, node->set_size);
        append_part(buf, buf_size, &pos, set_buf);
    }

    /* 6. Action hint */
    if (node->hint != NULL && node->hint[0] != '\0') {
        append_part(buf, buf_size, &pos, node->hint);
    }

    return (int)pos;
}

/* --------------------------------------------------------------------------
 * System Accessibility Configuration
 * -------------------------------------------------------------------------- */

void kira_a11y_config_default(kira_a11y_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    cfg->color_filter          = KIRA_A11Y_FILTER_NONE;
    cfg->filter_strength       = 1.0f;
    cfg->high_contrast_ui      = false;
    cfg->screen_reader_enabled = false;
    cfg->reduce_motion         = false;
    cfg->text_scale            = 1.0f;
    cfg->magnifier_zoom        = 1.0f;
}

/* --------------------------------------------------------------------------
 * Kira-AccessTree: Pull-Free Retained Accessibility & IME Tree Engine
 * -------------------------------------------------------------------------- */

static void accesstree_scrub_bytes(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}

static void accesstree_copy_utf8(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL || src[0] == '\0') {
        dst[0] = '\0';
        return;
    }

    size_t max_copy = dst_size - 1U;
    size_t len = 0U;
    while (len < max_copy && src[len] != '\0') {
        dst[len] = src[len];
        len++;
    }

    /* If truncated in the middle of a multi-byte UTF-8 sequence, drop the partial codepoint. */
    if (src[len] != '\0' && (((unsigned char)src[len] & 0xC0U) == 0x80U)) {
        while (len > 0U && (((unsigned char)dst[len - 1U] & 0xC0U) == 0x80U)) {
            len--;
        }
        if (len > 0U && (((unsigned char)dst[len - 1U] & 0xC0U) == 0xC0U)) {
            len--;
        }
    }

    dst[len] = '\0';
}

static bool accesstree_rect_contains_point(const kira_a11y_rect_t *r,
                                           int32_t x,
                                           int32_t y) {
    if (r == NULL || r->w <= 0 || r->h <= 0) {
        return false;
    }
    int64_t x0 = (int64_t)r->x;
    int64_t y0 = (int64_t)r->y;
    int64_t x1 = x0 + (int64_t)r->w;
    int64_t y1 = y0 + (int64_t)r->h;
    int64_t px = (int64_t)x;
    int64_t py = (int64_t)y;
    return (px >= x0 && px < x1 && py >= y0 && py < y1);
}

static bool accesstree_rect_intersects(const kira_a11y_rect_t *a,
                                       const kira_a11y_rect_t *b) {
    if (a == NULL || b == NULL || a->w <= 0 || a->h <= 0 || b->w <= 0 || b->h <= 0) {
        return false;
    }
    int64_t ax0 = (int64_t)a->x;
    int64_t ay0 = (int64_t)a->y;
    int64_t ax1 = ax0 + (int64_t)a->w;
    int64_t ay1 = ay0 + (int64_t)a->h;

    int64_t bx0 = (int64_t)b->x;
    int64_t by0 = (int64_t)b->y;
    int64_t bx1 = bx0 + (int64_t)b->w;
    int64_t by1 = by0 + (int64_t)b->h;

    return (ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1);
}

static int32_t accesstree_find_index(const kira_accesstree_snapshot_t *snap,
                                     uint32_t node_id) {
    if (snap == NULL || node_id == KIRA_ACCESSTREE_NODE_NONE) {
        return -1;
    }
    uint32_t limit = snap->node_count;
    if (limit > KIRA_ACCESSTREE_MAX_NODES) {
        limit = KIRA_ACCESSTREE_MAX_NODES;
    }
    for (uint32_t i = 0U; i < limit; i++) {
        if (snap->nodes[i].id == node_id) {
            return (int32_t)i;
        }
    }
    return -1;
}

static bool accesstree_bitmap_test(const uint64_t bm[2], uint32_t idx) {
    if (idx >= KIRA_ACCESSTREE_MAX_NODES) {
        return true;
    }
    return ((bm[idx >> 6U] >> (idx & 63U)) & 1ULL) != 0ULL;
}

static void accesstree_bitmap_set(uint64_t bm[2], uint32_t idx) {
    if (idx < KIRA_ACCESSTREE_MAX_NODES) {
        bm[idx >> 6U] |= (1ULL << (idx & 63U));
    }
}

static bool accesstree_would_cycle(const kira_accesstree_snapshot_t *staging,
                                   uint32_t node_id,
                                   uint32_t parent_id) {
    if (parent_id == KIRA_ACCESSTREE_NODE_NONE) {
        return false;
    }
    if (parent_id == node_id) {
        return true;
    }

    uint64_t visited[2] = { 0ULL, 0ULL };
    uint32_t cur_id = parent_id;
    for (uint32_t step = 0U; step < KIRA_ACCESSTREE_MAX_NODES; step++) {
        int32_t idx = accesstree_find_index(staging, cur_id);
        if (idx < 0) {
            return false;
        }
        if (accesstree_bitmap_test(visited, (uint32_t)idx)) {
            return true;
        }
        accesstree_bitmap_set(visited, (uint32_t)idx);

        uint32_t next_parent = staging->nodes[idx].parent_id;
        if (next_parent == KIRA_ACCESSTREE_NODE_NONE) {
            return false;
        }
        if (next_parent == node_id) {
            return true;
        }
        cur_id = next_parent;
    }
    return true;
}

static int accesstree_validate_topology(const kira_accesstree_snapshot_t *snap,
                                        uint32_t *out_root_id) {
    if (snap == NULL || out_root_id == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    *out_root_id = KIRA_ACCESSTREE_NODE_NONE;

    if (snap->node_count == 0U) {
        return KIRA_ACCESSTREE_OK;
    }
    if (snap->node_count > KIRA_ACCESSTREE_MAX_NODES) {
        return KIRA_ACCESSTREE_ERR_FULL;
    }

    for (uint32_t i = 0U; i < snap->node_count; i++) {
        uint64_t visited[2] = { 0ULL, 0ULL };
        uint32_t cur_idx = i;
        uint32_t depth = 0U;

        for (;;) {
            if (accesstree_bitmap_test(visited, cur_idx)) {
                return KIRA_ACCESSTREE_ERR_CYCLE;
            }
            accesstree_bitmap_set(visited, cur_idx);

            uint32_t pid = snap->nodes[cur_idx].parent_id;
            if (pid == KIRA_ACCESSTREE_NODE_NONE) {
                if (*out_root_id == KIRA_ACCESSTREE_NODE_NONE) {
                    *out_root_id = snap->nodes[cur_idx].id;
                }
                break;
            }

            int32_t pidx = accesstree_find_index(snap, pid);
            if (pidx < 0) {
                return KIRA_ACCESSTREE_ERR_NOT_FOUND;
            }

            depth++;
            if (depth >= KIRA_ACCESSTREE_MAX_DEPTH) {
                return KIRA_ACCESSTREE_ERR_DEPTH;
            }
            cur_idx = (uint32_t)pidx;
        }
    }

    if (*out_root_id == KIRA_ACCESSTREE_NODE_NONE) {
        return KIRA_ACCESSTREE_ERR_CYCLE;
    }
    return KIRA_ACCESSTREE_OK;
}

static void accesstree_redact_node(kira_accesstree_node_t *node) {
    if (node == NULL) {
        return;
    }
    if ((node->flags & KIRA_A11Y_FLAG_SENSITIVE) != 0U) {
        accesstree_scrub_bytes(node->value, sizeof(node->value));
        node->ime_cursor_pos = 0U;
        node->ime_selection_end = 0U;
    }
}

static int accesstree_format_node_internal(const kira_accesstree_node_t *node,
                                           char *buf,
                                           size_t buf_size) {
    if (node == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    bool sensitive = (node->flags & KIRA_A11Y_FLAG_SENSITIVE) != 0U;

    kira_a11y_node_t legacy;
    memset(&legacy, 0, sizeof(legacy));
    legacy.role = node->role;
    legacy.label = (node->label[0] != '\0') ? node->label : NULL;
    legacy.value = (!sensitive && node->value[0] != '\0') ? node->value : NULL;
    legacy.hint = sensitive ? "protected" : NULL;
    legacy.states = node->states;
    legacy.pos_in_set = 0;
    legacy.set_size = 0;

    return kira_a11y_format_announcement(&legacy, buf, buf_size);
}

int kira_accesstree_init(kira_accesstree_t *tree, uint32_t surface_pid) {
    if (tree == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    memset(tree, 0, sizeof(*tree));
    tree->surface_pid = surface_pid;
    tree->buffers[0].surface_pid = surface_pid;
    tree->buffers[1].surface_pid = surface_pid;
    tree->staging.surface_pid = surface_pid;

    atomic_init(&tree->generation, 0ULL);
    atomic_init(&tree->active_idx, 0U);
    atomic_init(&tree->stale, 0U);
    return KIRA_ACCESSTREE_OK;
}

void kira_accesstree_reset(kira_accesstree_t *tree) {
    if (tree == NULL) {
        return;
    }
    uint32_t pid = tree->surface_pid;
    accesstree_scrub_bytes(tree, sizeof(*tree));
    (void)kira_accesstree_init(tree, pid);
}

int kira_accesstree_set_clip_bounds(kira_accesstree_t *tree,
                                    kira_a11y_rect_t clip_bounds) {
    if (tree == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (clip_bounds.w < 0 || clip_bounds.h < 0) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    tree->clip_bounds = clip_bounds;
    return KIRA_ACCESSTREE_OK;
}

void kira_accesstree_set_stale(kira_accesstree_t *tree, bool stale) {
    if (tree == NULL) {
        return;
    }
    atomic_store_explicit(&tree->stale, stale ? 1U : 0U, memory_order_release);
}

bool kira_accesstree_is_stale(const kira_accesstree_t *tree) {
    if (tree == NULL) {
        return true;
    }
    return atomic_load_explicit(&tree->stale, memory_order_acquire) != 0U;
}

uint64_t kira_accesstree_generation(const kira_accesstree_t *tree) {
    if (tree == NULL) {
        return 0ULL;
    }
    return atomic_load_explicit(&tree->generation, memory_order_acquire);
}

int kira_accesstree_begin_update(kira_accesstree_t *tree, bool incremental) {
    if (tree == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (incremental) {
        uint32_t idx = atomic_load_explicit(&tree->active_idx, memory_order_acquire) & 1U;
        memcpy(&tree->staging, &tree->buffers[idx], sizeof(tree->staging));
        tree->staging.surface_pid = tree->surface_pid;
    } else {
        accesstree_scrub_bytes(&tree->staging, sizeof(tree->staging));
        tree->staging.surface_pid = tree->surface_pid;
    }
    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_upsert_node(kira_accesstree_t *tree,
                                const kira_accesstree_node_desc_t *desc) {
    if (tree == NULL || desc == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (desc->id == KIRA_ACCESSTREE_NODE_NONE) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if ((int)desc->role < 0 || desc->role >= KIRA_A11Y_ROLE_COUNT) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (accesstree_would_cycle(&tree->staging, desc->id, desc->parent_id)) {
        return KIRA_ACCESSTREE_ERR_CYCLE;
    }

    int32_t existing = accesstree_find_index(&tree->staging, desc->id);
    kira_accesstree_node_t *slot = NULL;
    if (existing >= 0) {
        slot = &tree->staging.nodes[existing];
    } else {
        if (tree->staging.node_count >= KIRA_ACCESSTREE_MAX_NODES) {
            return KIRA_ACCESSTREE_ERR_FULL;
        }
        slot = &tree->staging.nodes[tree->staging.node_count];
        tree->staging.node_count++;
    }

    accesstree_scrub_bytes(slot, sizeof(*slot));
    slot->id = desc->id;
    slot->parent_id = desc->parent_id;
    slot->role = desc->role;
    slot->states = desc->states;
    slot->flags = desc->flags;
    slot->surface_pid = tree->surface_pid;
    slot->bounds = desc->bounds;
    accesstree_copy_utf8(slot->label, sizeof(slot->label), desc->label);

    if ((desc->flags & KIRA_A11Y_FLAG_SENSITIVE) != 0U) {
        /* Never retain secret text or secret length hints in the retained tree. */
        slot->value[0] = '\0';
        slot->ime_cursor_pos = 0U;
        slot->ime_selection_end = 0U;
    } else {
        accesstree_copy_utf8(slot->value, sizeof(slot->value), desc->value);
        size_t val_len = strlen(slot->value);
        slot->ime_cursor_pos = (desc->ime_cursor_pos <= val_len)
                                   ? desc->ime_cursor_pos
                                   : (uint32_t)val_len;
        slot->ime_selection_end = (desc->ime_selection_end <= val_len)
                                      ? desc->ime_selection_end
                                      : (uint32_t)val_len;
    }

    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_remove_node(kira_accesstree_t *tree, uint32_t node_id) {
    if (tree == NULL || node_id == KIRA_ACCESSTREE_NODE_NONE) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    int32_t target = accesstree_find_index(&tree->staging, node_id);
    if (target < 0) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    bool remove_mask[KIRA_ACCESSTREE_MAX_NODES];
    memset(remove_mask, 0, sizeof(remove_mask));
    remove_mask[target] = true;

    /* Iteratively mark descendants with bounded iterations. */
    for (uint32_t pass = 0U; pass <= KIRA_ACCESSTREE_MAX_DEPTH; pass++) {
        bool changed = false;
        for (uint32_t i = 0U; i < tree->staging.node_count; i++) {
            if (remove_mask[i]) {
                continue;
            }
            uint32_t pid = tree->staging.nodes[i].parent_id;
            if (pid != KIRA_ACCESSTREE_NODE_NONE) {
                int32_t pidx = accesstree_find_index(&tree->staging, pid);
                if (pidx >= 0 && remove_mask[pidx]) {
                    remove_mask[i] = true;
                    changed = true;
                }
            }
        }
        if (!changed) {
            break;
        }
    }

    uint32_t write_idx = 0U;
    for (uint32_t i = 0U; i < tree->staging.node_count; i++) {
        if (!remove_mask[i]) {
            if (write_idx != i) {
                tree->staging.nodes[write_idx] = tree->staging.nodes[i];
            }
            write_idx++;
        }
    }
    for (uint32_t i = write_idx; i < tree->staging.node_count; i++) {
        accesstree_scrub_bytes(&tree->staging.nodes[i], sizeof(tree->staging.nodes[i]));
    }
    tree->staging.node_count = write_idx;
    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_push_announcement(kira_accesstree_t *tree,
                                      uint32_t node_id,
                                      kira_accesstree_announce_kind_t kind,
                                      const char *message) {
    if (tree == NULL || message == NULL || message[0] == '\0') {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (kind != KIRA_ACCESSTREE_ANNOUNCE_FOCUS &&
        kind != KIRA_ACCESSTREE_ANNOUNCE_LIVE_POLITE &&
        kind != KIRA_ACCESSTREE_ANNOUNCE_LIVE_ASSERTIVE) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    if (tree->announce_count == KIRA_ACCESSTREE_ANNOUNCE_RING) {
        tree->announce_head = (tree->announce_head + 1U) % KIRA_ACCESSTREE_ANNOUNCE_RING;
        tree->announce_count--;
        tree->announce_dropped++;
    }

    kira_accesstree_announcement_t *slot = &tree->announce_ring[tree->announce_tail];
    slot->generation = atomic_load_explicit(&tree->generation, memory_order_acquire);
    slot->node_id = node_id;
    slot->kind = kind;
    accesstree_copy_utf8(slot->message, sizeof(slot->message), message);

    tree->announce_tail = (tree->announce_tail + 1U) % KIRA_ACCESSTREE_ANNOUNCE_RING;
    tree->announce_count++;
    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_pop_announcement(kira_accesstree_t *tree,
                                     kira_accesstree_announcement_t *out_ann) {
    if (tree == NULL || out_ann == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (tree->announce_count == 0U) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    *out_ann = tree->announce_ring[tree->announce_head];
    tree->announce_head = (tree->announce_head + 1U) % KIRA_ACCESSTREE_ANNOUNCE_RING;
    tree->announce_count--;
    return KIRA_ACCESSTREE_OK;
}

uint32_t kira_accesstree_announcement_count(const kira_accesstree_t *tree) {
    if (tree == NULL) {
        return 0U;
    }
    return tree->announce_count;
}

int kira_accesstree_commit(kira_accesstree_t *tree, uint64_t *out_generation) {
    if (tree == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    uint32_t root_id = KIRA_ACCESSTREE_NODE_NONE;
    int topo_rc = accesstree_validate_topology(&tree->staging, &root_id);
    if (topo_rc != KIRA_ACCESSTREE_OK) {
        return topo_rc;
    }

    uint32_t old_idx = atomic_load_explicit(&tree->active_idx, memory_order_acquire) & 1U;
    uint32_t next_idx = old_idx ^ 1U;
    uint64_t old_gen = atomic_load_explicit(&tree->generation, memory_order_acquire);
    uint64_t next_gen = old_gen + 1ULL;

    const kira_accesstree_snapshot_t *prev = &tree->buffers[old_idx];
    kira_accesstree_snapshot_t *dst = &tree->buffers[next_idx];

    memcpy(dst, &tree->staging, sizeof(*dst));
    dst->generation = next_gen;
    dst->surface_pid = tree->surface_pid;
    dst->root_id = root_id;
    dst->stale = false;

    bool has_clip = (tree->clip_bounds.w > 0 && tree->clip_bounds.h > 0);
    for (uint32_t i = 0U; i < dst->node_count; i++) {
        kira_accesstree_node_t *n = &dst->nodes[i];
        n->surface_pid = tree->surface_pid;
        accesstree_redact_node(n);

        if (n->bounds.w <= 0 || n->bounds.h <= 0 ||
            (has_clip && !accesstree_rect_intersects(&n->bounds, &tree->clip_bounds))) {
            n->flags |= KIRA_A11Y_FLAG_OCCLUDED;
        } else {
            n->flags &= ~KIRA_A11Y_FLAG_OCCLUDED;
        }
    }

    if (tree->focused_node_id != KIRA_ACCESSTREE_NODE_NONE &&
        accesstree_find_index(dst, tree->focused_node_id) < 0) {
        tree->focused_node_id = KIRA_ACCESSTREE_NODE_NONE;
    }
    dst->focused_id = tree->focused_node_id;

    /* Atomically publish immutable snapshot and clear stale flag. */
    atomic_store_explicit(&tree->active_idx, next_idx, memory_order_release);
    atomic_store_explicit(&tree->generation, next_gen, memory_order_release);
    atomic_store_explicit(&tree->stale, 0U, memory_order_release);

    /* Emit live-region announcements for new or updated non-occluded, non-sensitive nodes. */
    for (uint32_t i = 0U; i < dst->node_count; i++) {
        const kira_accesstree_node_t *n = &dst->nodes[i];
        bool is_assertive = (n->flags & KIRA_A11Y_FLAG_LIVE_ASSERTIVE) != 0U;
        bool is_polite = (n->flags & KIRA_A11Y_FLAG_LIVE_POLITE) != 0U;
        if ((!is_assertive && !is_polite) ||
            (n->flags & KIRA_A11Y_FLAG_OCCLUDED) != 0U ||
            (n->flags & KIRA_A11Y_FLAG_SENSITIVE) != 0U) {
            continue;
        }

        bool changed = true;
        if (old_gen > 0ULL) {
            int32_t prev_idx = accesstree_find_index(prev, n->id);
            if (prev_idx >= 0) {
                const kira_accesstree_node_t *pn = &prev->nodes[prev_idx];
                changed = (strcmp(pn->label, n->label) != 0) ||
                          (strcmp(pn->value, n->value) != 0);
            }
        }

        if (changed) {
            char msg[KIRA_ACCESSTREE_ANNOUNCE_MAX];
            if (accesstree_format_node_internal(n, msg, sizeof(msg)) > 0) {
                kira_accesstree_announce_kind_t kind =
                    is_assertive ? KIRA_ACCESSTREE_ANNOUNCE_LIVE_ASSERTIVE
                                 : KIRA_ACCESSTREE_ANNOUNCE_LIVE_POLITE;
                (void)kira_accesstree_push_announcement(tree, n->id, kind, msg);
            }
        }
    }

    if (out_generation != NULL) {
        *out_generation = next_gen;
    }
    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_acquire_snapshot(const kira_accesstree_t *tree,
                                     kira_accesstree_snapshot_t *out_snap) {
    if (tree == NULL || out_snap == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }

    for (uint32_t attempt = 0U; attempt < 8U; attempt++) {
        uint64_t g1 = atomic_load_explicit(&tree->generation, memory_order_acquire);
        uint32_t idx = atomic_load_explicit(&tree->active_idx, memory_order_acquire) & 1U;
        memcpy(out_snap, &tree->buffers[idx], sizeof(*out_snap));
        uint64_t g2 = atomic_load_explicit(&tree->generation, memory_order_acquire);

        if (g1 == g2 && out_snap->generation == g1) {
            out_snap->stale =
                (atomic_load_explicit(&tree->stale, memory_order_acquire) != 0U);
            return KIRA_ACCESSTREE_OK;
        }
    }

    /* Fallback copy if writer is actively racing on every attempt. */
    out_snap->stale = true;
    return KIRA_ACCESSTREE_OK;
}

const kira_accesstree_node_t *kira_accesstree_find_node(
    const kira_accesstree_snapshot_t *snap,
    uint32_t node_id) {
    int32_t idx = accesstree_find_index(snap, node_id);
    if (idx < 0) {
        return NULL;
    }
    return &snap->nodes[idx];
}

int kira_accesstree_query_value(const kira_accesstree_snapshot_t *snap,
                                uint32_t node_id,
                                char *out_buf,
                                size_t out_size) {
    if (snap == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    out_buf[0] = '\0';

    const kira_accesstree_node_t *node = kira_accesstree_find_node(snap, node_id);
    if (node == NULL) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }
    if ((node->flags & KIRA_A11Y_FLAG_SENSITIVE) != 0U) {
        return KIRA_ACCESSTREE_ERR_REDACTED;
    }

    accesstree_copy_utf8(out_buf, out_size, node->value);
    return (int)strlen(out_buf);
}

int kira_accesstree_format_node_announcement(const kira_accesstree_snapshot_t *snap,
                                             uint32_t node_id,
                                             char *buf,
                                             size_t buf_size) {
    if (snap == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    const kira_accesstree_node_t *node = kira_accesstree_find_node(snap, node_id);
    if (node == NULL) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }
    return accesstree_format_node_internal(node, buf, buf_size);
}

int kira_accesstree_set_focus(kira_accesstree_t *tree, uint32_t node_id) {
    if (tree == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (node_id == KIRA_ACCESSTREE_NODE_NONE) {
        tree->focused_node_id = KIRA_ACCESSTREE_NODE_NONE;
        uint32_t idx = atomic_load_explicit(&tree->active_idx, memory_order_acquire) & 1U;
        tree->buffers[idx].focused_id = KIRA_ACCESSTREE_NODE_NONE;
        return KIRA_ACCESSTREE_OK;
    }

    uint32_t idx = atomic_load_explicit(&tree->active_idx, memory_order_acquire) & 1U;
    const kira_accesstree_node_t *node =
        kira_accesstree_find_node(&tree->buffers[idx], node_id);
    if (node == NULL) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    tree->focused_node_id = node_id;
    tree->buffers[idx].focused_id = node_id;

    char msg[KIRA_ACCESSTREE_ANNOUNCE_MAX];
    if (accesstree_format_node_internal(node, msg, sizeof(msg)) > 0) {
        (void)kira_accesstree_push_announcement(
            tree, node_id, KIRA_ACCESSTREE_ANNOUNCE_FOCUS, msg);
    }
    return KIRA_ACCESSTREE_OK;
}

int kira_accesstree_traverse(const kira_accesstree_snapshot_t *snap,
                             uint32_t start_node_id,
                             uint32_t max_depth,
                             kira_accesstree_visit_fn visit,
                             void *user_ctx) {
    if (snap == NULL || visit == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    if (snap->node_count == 0U) {
        return 0;
    }

    uint32_t limit = snap->node_count;
    if (limit > KIRA_ACCESSTREE_MAX_NODES) {
        limit = KIRA_ACCESSTREE_MAX_NODES;
    }

    uint32_t start_id =
        (start_node_id == KIRA_ACCESSTREE_NODE_NONE) ? snap->root_id : start_node_id;
    int32_t start_idx = accesstree_find_index(snap, start_id);
    if (start_idx < 0) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    uint32_t depth_cap = (max_depth < KIRA_ACCESSTREE_MAX_DEPTH)
                             ? max_depth
                             : (KIRA_ACCESSTREE_MAX_DEPTH - 1U);

    struct {
        uint32_t idx;
        uint32_t depth;
    } stack[KIRA_ACCESSTREE_MAX_NODES];

    uint64_t visited[2] = { 0ULL, 0ULL };
    uint32_t sp = 0U;
    int visited_count = 0;

    stack[sp].idx = (uint32_t)start_idx;
    stack[sp].depth = 0U;
    sp++;

    while (sp > 0U) {
        sp--;
        uint32_t cur_idx = stack[sp].idx;
        uint32_t cur_depth = stack[sp].depth;

        if (cur_idx >= limit || accesstree_bitmap_test(visited, cur_idx)) {
            continue;
        }
        accesstree_bitmap_set(visited, cur_idx);

        const kira_accesstree_node_t *node = &snap->nodes[cur_idx];
        visited_count++;
        if (!visit(node, cur_depth, user_ctx)) {
            break;
        }

        if (cur_depth < depth_cap) {
            /* Push children in reverse order so pre-order visits them in forward order. */
            for (uint32_t rev = limit; rev > 0U; rev--) {
                uint32_t child_idx = rev - 1U;
                if (snap->nodes[child_idx].parent_id == node->id &&
                    !accesstree_bitmap_test(visited, child_idx) &&
                    sp < KIRA_ACCESSTREE_MAX_NODES) {
                    stack[sp].idx = child_idx;
                    stack[sp].depth = cur_depth + 1U;
                    sp++;
                }
            }
        }
    }

    return visited_count;
}

typedef struct {
    int32_t  x;
    int32_t  y;
    bool     found;
    uint32_t best_id;
    uint32_t best_depth;
    uint32_t best_order;
    uint32_t visit_order;
} accesstree_hittest_ctx_t;

static bool accesstree_hittest_visitor(const kira_accesstree_node_t *node,
                                       uint32_t depth,
                                       void *user_ctx) {
    accesstree_hittest_ctx_t *ctx = (accesstree_hittest_ctx_t *)user_ctx;
    uint32_t order = ctx->visit_order++;

    if ((node->flags & KIRA_A11Y_FLAG_OCCLUDED) != 0U) {
        return true;
    }
    if (!accesstree_rect_contains_point(&node->bounds, ctx->x, ctx->y)) {
        return true;
    }

    if (!ctx->found ||
        depth > ctx->best_depth ||
        (depth == ctx->best_depth && order >= ctx->best_order)) {
        ctx->found = true;
        ctx->best_id = node->id;
        ctx->best_depth = depth;
        ctx->best_order = order;
    }
    return true;
}

int kira_accesstree_hit_test(const kira_accesstree_snapshot_t *snap,
                             int32_t x,
                             int32_t y,
                             uint32_t *out_node_id) {
    if (snap == NULL || out_node_id == NULL) {
        return KIRA_ACCESSTREE_ERR_INVALID;
    }
    *out_node_id = KIRA_ACCESSTREE_NODE_NONE;

    if (snap->node_count == 0U || snap->root_id == KIRA_ACCESSTREE_NODE_NONE) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    accesstree_hittest_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.x = x;
    ctx.y = y;

    int rc = kira_accesstree_traverse(
        snap, snap->root_id, KIRA_ACCESSTREE_MAX_DEPTH - 1U,
        accesstree_hittest_visitor, &ctx);
    if (rc < 0) {
        return rc;
    }
    if (!ctx.found) {
        return KIRA_ACCESSTREE_ERR_NOT_FOUND;
    }

    *out_node_id = ctx.best_id;
    return KIRA_ACCESSTREE_OK;
}
