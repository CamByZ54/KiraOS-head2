/*
 * KiraOS v1.7.0 ARGB32 Screenshot Annotation & Privacy Redaction Test Suite
 */

#include "kira_annotate.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* Guard-canary framebuffer wrapper to detect any out-of-bounds writes */
#define CANARY_WORDS 256U
#define CANARY_MAGIC 0xDEADBEEFU

typedef struct {
    uint32_t *raw;
    uint32_t *fb;
    uint32_t  w;
    uint32_t  h;
} guarded_fb_t;

static guarded_fb_t alloc_guarded_fb(uint32_t w, uint32_t h, uint32_t fill) {
    guarded_fb_t g;
    size_t body = (size_t)w * (size_t)h;
    size_t total = body + 2U * CANARY_WORDS;
    g.raw = (uint32_t *)malloc(total * sizeof(uint32_t));
    g.w = w;
    g.h = h;
    if (g.raw == NULL) {
        g.fb = NULL;
        return g;
    }
    for (size_t i = 0; i < CANARY_WORDS; i++) {
        g.raw[i] = CANARY_MAGIC;
        g.raw[CANARY_WORDS + body + i] = CANARY_MAGIC;
    }
    g.fb = g.raw + CANARY_WORDS;
    for (size_t i = 0; i < body; i++) {
        g.fb[i] = fill;
    }
    return g;
}

static bool check_canaries(const guarded_fb_t *g) {
    size_t body = (size_t)g->w * (size_t)g->h;
    for (size_t i = 0; i < CANARY_WORDS; i++) {
        if (g->raw[i] != CANARY_MAGIC ||
            g->raw[CANARY_WORDS + body + i] != CANARY_MAGIC) {
            return false;
        }
    }
    return true;
}

static void free_guarded_fb(guarded_fb_t *g) {
    free(g->raw);
    g->raw = NULL;
    g->fb = NULL;
}

static void test_alpha_blending(void) {
    uint32_t dst_white = 0xFFFFFFFFU;
    uint32_t dst_black = 0xFF000000U;

    check_cond("blend: alpha=0 preserves dst",
               kira_annot_blend_pixel(0xFF123456U, 0x00ABCDEFU) == 0xFF123456U);
    check_cond("blend: alpha=255 overwrites dst",
               kira_annot_blend_pixel(0xFF123456U, 0xFFABCDEFU) == 0xFFABCDEFU);

    /* 50% (128/255) red over opaque black -> R = round(255*128/255) = 128 */
    uint32_t b1 = kira_annot_blend_pixel(dst_black, kira_annot_argb(128U, 255U, 0U, 0U));
    check_cond("blend: 50% red over opaque black",
               b1 == kira_annot_argb(255U, 128U, 0U, 0U));

    /* 50% (128/255) black over opaque white -> RGB = round(255*127/255) = 127 */
    uint32_t b2 = kira_annot_blend_pixel(dst_white, kira_annot_argb(128U, 0U, 0U, 0U));
    check_cond("blend: 50% black over opaque white",
               b2 == kira_annot_argb(255U, 127U, 127U, 127U));

    /* Translucent over transparent -> src */
    uint32_t b3 = kira_annot_blend_pixel(0x00000000U, 0x80204060U);
    check_cond("blend: translucent over transparent",
               b3 == 0x80204060U);

    /* Translucent over translucent: 128/255 red over 128/255 blue */
    uint32_t b4 = kira_annot_blend_pixel(kira_annot_argb(128U, 0U, 0U, 255U),
                                         kira_annot_argb(128U, 255U, 0U, 0U));
    check_cond("blend: translucent over translucent alpha increases",
               kira_annot_alpha(b4) > 180U && kira_annot_alpha(b4) < 200U &&
               kira_annot_red(b4) > kira_annot_blue(b4));
}

static void test_highlight_and_solid_redaction(void) {
    guarded_fb_t g = alloc_guarded_fb(64U, 48U, 0xFFFFFFFFU);
    check_cond("highlight: alloc guarded fb", g.fb != NULL);

    /* Draw highlight box inside bounds */
    uint32_t hl = KIRA_ANNOT_COLOR_HIGHLIGHT_YELLOW; /* 0x80FFE600 */
    check_cond("highlight: in-bounds rect returns OK",
               kira_annot_highlight_rect(g.fb, g.w, g.h, 10, 10, 20, 12, hl) == KIRA_ANNOT_OK);

    uint32_t expected = kira_annot_blend_pixel(0xFFFFFFFFU, hl);
    check_cond("highlight: interior pixel blended",
               g.fb[15U * g.w + 15U] == expected);
    check_cond("highlight: exterior pixel untouched",
               g.fb[9U * g.w + 15U] == 0xFFFFFFFFU &&
               g.fb[22U * g.w + 15U] == 0xFFFFFFFFU);

    /* Clip partially out-of-bounds (negative top-left + past bottom-right) */
    check_cond("highlight: partial OOB top-left clipped",
               kira_annot_highlight_rect(g.fb, g.w, g.h, -5, -5, 10, 10, 0x800000FFU) == KIRA_ANNOT_OK);
    check_cond("highlight: corner (0,0) blended",
               g.fb[0] == kira_annot_blend_pixel(0xFFFFFFFFU, 0x800000FFU));
    check_cond("highlight: (5,5) outside clipped top-left untouched",
               g.fb[5U * g.w + 5U] == 0xFFFFFFFFU);

    /* Extreme INT32 overflow resilience */
    check_cond("highlight: extreme INT32 coordinates safe",
               kira_annot_highlight_rect(g.fb, g.w, g.h, INT32_MIN, INT32_MIN, 100, 100, hl) == KIRA_ANNOT_OK &&
               kira_annot_highlight_rect(g.fb, g.w, g.h, INT32_MAX - 10, 0, 100, 100, hl) == KIRA_ANNOT_OK);

    /* Solid redaction forces opaque alpha even if caller passes alpha=0x40 */
    check_cond("redact_solid: forces opaque bar",
               kira_annot_redact_solid(g.fb, g.w, g.h, 40, 20, 30, 15, 0x40112233U) == KIRA_ANNOT_OK);
    check_cond("redact_solid: pixel opaque and clipped at right edge",
               g.fb[25U * g.w + 63U] == 0xFF112233U &&
               g.fb[25U * g.w + 39U] == 0xFFFFFFFFU);

    check_cond("highlight/solid: guard canaries intact", check_canaries(&g));
    free_guarded_fb(&g);
}

static void test_pixelate_mosaic(void) {
    guarded_fb_t g = alloc_guarded_fb(48U, 40U, 0xFF000000U);
    check_cond("pixelate: alloc guarded fb", g.fb != NULL);

    /* Fill checkerboard: even columns black (0xFF000000), odd columns white (0xFFFFFFFF) */
    for (uint32_t y = 0; y < g.h; y++) {
        for (uint32_t x = 0; x < g.w; x++) {
            g.fb[y * g.w + x] = ((x + y) & 1U) ? 0xFFFFFFFFU : 0xFF000000U;
        }
    }

    /* Validate block size bounds (must be 8..16 px) */
    check_cond("pixelate: reject block_size=0",
               kira_annot_pixelate_rect(g.fb, g.w, g.h, 0, 0, 16, 16, 0U) == KIRA_ANNOT_ERR_RANGE);
    check_cond("pixelate: reject block_size=7",
               kira_annot_pixelate_rect(g.fb, g.w, g.h, 0, 0, 16, 16, 7U) == KIRA_ANNOT_ERR_RANGE);
    check_cond("pixelate: reject block_size=17",
               kira_annot_pixelate_rect(g.fb, g.w, g.h, 0, 0, 16, 16, 17U) == KIRA_ANNOT_ERR_RANGE);

    /* Pixelate 16x16 region at (8, 8) with block_size=8 */
    check_cond("pixelate: block_size=8 returns OK",
               kira_annot_pixelate_rect(g.fb, g.w, g.h, 8, 8, 16, 16, 8U) == KIRA_ANNOT_OK);

    /* Every 8x8 tile has 32 black + 32 white pixels -> average (32*255 + 32)/64 = 128 */
    bool uniform_mosaic = true;
    for (uint32_t y = 8U; y < 24U; y++) {
        for (uint32_t x = 8U; x < 24U; x++) {
            if (g.fb[y * g.w + x] != 0xFF808080U) {
                uniform_mosaic = false;
            }
        }
    }
    check_cond("pixelate: 8x8 checkerboard averages to exact 0xFF808080", uniform_mosaic);

    /* Outside the redacted rectangle must remain original checkerboard */
    check_cond("pixelate: exterior pixels untouched",
               g.fb[7U * g.w + 8U] == 0xFFFFFFFFU &&
               g.fb[7U * g.w + 9U] == 0xFF000000U &&
               g.fb[24U * g.w + 8U] == 0xFF000000U);

    /* Test all block sizes 8..16 including partial edge tiles and OOB clipping */
    bool all_sizes_ok = true;
    for (uint32_t bs = KIRA_ANNOT_MOSAIC_MIN_BLOCK; bs <= KIRA_ANNOT_MOSAIC_MAX_BLOCK; bs++) {
        if (kira_annot_pixelate_rect(g.fb, g.w, g.h, -4, 25, 25, 25, bs) != KIRA_ANNOT_OK) {
            all_sizes_ok = false;
        }
    }
    check_cond("pixelate: all block sizes 8..16 with OOB clipping succeed", all_sizes_ok);

    /* Test exact partial tile averaging on distinct color blocks */
    guarded_fb_t g2 = alloc_guarded_fb(20U, 20U, 0xFF000000U);
    for (uint32_t y = 0; y < 20U; y++) {
        for (uint32_t x = 0; x < 20U; x++) {
            g2.fb[y * 20U + x] = (x < 12U) ? 0xFFFF0000U : 0xFF0000FFU;
        }
    }
    check_cond("pixelate: block_size=12 with partial right/bottom tiles",
               kira_annot_pixelate_rect(g2.fb, g2.w, g2.h, 0, 0, 20, 20, 12U) == KIRA_ANNOT_OK);
    check_cond("pixelate: left 12x12 tile stays pure red",
               g2.fb[0] == 0xFFFF0000U && g2.fb[11U * 20U + 11U] == 0xFFFF0000U);
    check_cond("pixelate: right 8x12 partial tile stays pure blue",
               g2.fb[0U * 20U + 12U] == 0xFF0000FFU && g2.fb[19U * 20U + 19U] == 0xFF0000FFU);

    check_cond("pixelate: guard canaries intact", check_canaries(&g) && check_canaries(&g2));
    free_guarded_fb(&g);
    free_guarded_fb(&g2);
}

static void test_callout_frame(void) {
    guarded_fb_t g = alloc_guarded_fb(60U, 50U, 0xFF000000U);
    check_cond("callout: alloc guarded fb", g.fb != NULL);

    /* Translucent border + translucent interior fill: verify zero corner double-blending */
    uint32_t border = kira_annot_argb(128U, 255U, 0U, 0U);
    uint32_t fill   = kira_annot_argb(64U,  0U, 255U, 0U);
    check_cond("callout: translucent frame with fill returns OK",
               kira_annot_callout_frame(g.fb, g.w, g.h, 10, 10, 20, 16, 3U, border, fill) == KIRA_ANNOT_OK);

    uint32_t exp_border = kira_annot_blend_pixel(0xFF000000U, border);
    uint32_t exp_fill   = kira_annot_blend_pixel(0xFF000000U, fill);

    /* Corners must equal mid-edge border (no double blending!) */
    check_cond("callout: top-left & bottom-right corners match single-blend border",
               g.fb[10U * g.w + 10U] == exp_border &&
               g.fb[12U * g.w + 12U] == exp_border &&
               g.fb[25U * g.w + 29U] == exp_border &&
               g.fb[10U * g.w + 20U] == exp_border &&
               g.fb[18U * g.w + 10U] == exp_border);

    /* Interior must match single-blend fill */
    check_cond("callout: interior matches single-blend fill",
               g.fb[13U * g.w + 13U] == exp_fill &&
               g.fb[22U * g.w + 26U] == exp_fill);

    /* Exterior untouched */
    check_cond("callout: exterior untouched",
               g.fb[9U * g.w + 10U] == 0xFF000000U &&
               g.fb[26U * g.w + 29U] == 0xFF000000U);

    /* Degenerate frame where 2*thickness >= rw */
    check_cond("callout: thick frame on tiny rect clips cleanly",
               kira_annot_callout_frame(g.fb, g.w, g.h, 45, 35, 4, 4, 4U, 0xFF00FF00U, 0U) == KIRA_ANNOT_OK &&
               g.fb[36U * g.w + 46U] == 0xFF00FF00U);

    /* Partially OOB callout */
    check_cond("callout: OOB callout clipped safely",
               kira_annot_callout_frame(g.fb, g.w, g.h, -5, -5, 12, 12, 2U, 0xFFFFFFFFU, 0U) == KIRA_ANNOT_OK);

    check_cond("callout: invalid thickness rejected",
               kira_annot_callout_frame(g.fb, g.w, g.h, 0, 0, 10, 10, 0U, 0xFFFFFFFFU, 0U) == KIRA_ANNOT_ERR_RANGE);

    check_cond("callout: guard canaries intact", check_canaries(&g));
    free_guarded_fb(&g);
}

static void test_bresenham_lines_and_clipping(void) {
    guarded_fb_t g = alloc_guarded_fb(64U, 64U, 0xFF000000U);
    check_cond("line: alloc guarded fb", g.fb != NULL);

    /* 45-degree diagonal */
    check_cond("line: 1px diagonal returns OK",
               kira_annot_line(g.fb, g.w, g.h, 4, 4, 20, 20, 1U, 0xFFFF0000U) == KIRA_ANNOT_OK);
    bool diag_ok = true;
    for (uint32_t i = 4U; i <= 20U; i++) {
        if (g.fb[i * g.w + i] != 0xFFFF0000U) {
            diag_ok = false;
        }
    }
    check_cond("line: all 45-deg Bresenham pixels plotted", diag_ok);

    /* Horizontal & vertical */
    check_cond("line: horizontal & vertical lines",
               kira_annot_line(g.fb, g.w, g.h, 5, 30, 50, 30, 1U, 0xFF00FF00U) == KIRA_ANNOT_OK &&
               kira_annot_line(g.fb, g.w, g.h, 30, 5, 30, 50, 1U, 0xFF0000FFU) == KIRA_ANNOT_OK &&
               g.fb[30U * g.w + 5U] == 0xFF00FF00U &&
               g.fb[30U * g.w + 50U] == 0xFF00FF00U &&
               g.fb[5U * g.w + 30U] == 0xFF0000FFU &&
               g.fb[50U * g.w + 30U] == 0xFF0000FFU);

    /* Thick translucent line: verify single-pass blending (no darker overlap spots) */
    guarded_fb_t g2 = alloc_guarded_fb(64U, 64U, 0xFF000000U);
    uint32_t semi_cyan = kira_annot_argb(128U, 0U, 255U, 255U);
    uint32_t exp_cyan  = kira_annot_blend_pixel(0xFF000000U, semi_cyan);
    check_cond("line: thick translucent line returns OK",
               kira_annot_line(g2.fb, g2.w, g2.h, 10, 10, 50, 30, 5U, semi_cyan) == KIRA_ANNOT_OK);
    int blended_count = 0;
    bool no_double_blend = true;
    for (uint32_t i = 0; i < g2.w * g2.h; i++) {
        if (g2.fb[i] != 0xFF000000U) {
            blended_count++;
            if (g2.fb[i] != exp_cyan) {
                no_double_blend = false;
            }
        }
    }
    check_cond("line: thick translucent line has zero double-blended pixels",
               blended_count > 100 && no_double_blend);

    /* Extreme OOB line crossing framebuffer diagonally */
    guarded_fb_t g3 = alloc_guarded_fb(32U, 32U, 0xFF000000U);
    check_cond("line: extreme OOB (-100M,-100M)->(100M,100M) clips cleanly",
               kira_annot_line(g3.fb, g3.w, g3.h, -100000000, -100000000,
                               100000000, 100000000, 1U, 0xFFFFFFFFU) == KIRA_ANNOT_OK);
    check_cond("line: clipped extreme diagonal hits (0,0) and (31,31)",
               g3.fb[0] == 0xFFFFFFFFU && g3.fb[31U * 32U + 31U] == 0xFFFFFFFFU);

    /* Completely OOB line does not modify framebuffer */
    guarded_fb_t g4 = alloc_guarded_fb(32U, 32U, 0xFF111111U);
    check_cond("line: completely OOB line is no-op",
               kira_annot_line(g4.fb, g4.w, g4.h, -50, -50, -10, 100, 3U, 0xFFFFFFFFU) == KIRA_ANNOT_OK);
    bool untouched = true;
    for (uint32_t i = 0; i < 32U * 32U; i++) {
        if (g4.fb[i] != 0xFF111111U) {
            untouched = false;
        }
    }
    check_cond("line: completely OOB leaves all pixels untouched", untouched);

    check_cond("line: guard canaries intact",
               check_canaries(&g) && check_canaries(&g2) &&
               check_canaries(&g3) && check_canaries(&g4));
    free_guarded_fb(&g);
    free_guarded_fb(&g2);
    free_guarded_fb(&g3);
    free_guarded_fb(&g4);
}

static void test_arrows(void) {
    guarded_fb_t g = alloc_guarded_fb(80U, 80U, 0xFF000000U);
    check_cond("arrow: alloc guarded fb", g.fb != NULL);

    /* Horizontal right-pointing arrow from (10, 40) to (60, 40) */
    check_cond("arrow: horizontal right arrow returns OK",
               kira_annot_arrow(g.fb, g.w, g.h, 10, 40, 60, 40, 1U, 12U, 0xFFFF0000U) == KIRA_ANNOT_OK);

    /* Shaft endpoints & tip plotted */
    check_cond("arrow: shaft start and tip plotted",
               g.fb[40U * g.w + 10U] == 0xFFFF0000U &&
               g.fb[40U * g.w + 60U] == 0xFFFF0000U);

    /* Verify symmetric wings exist above (y < 40) and below (y > 40) near x in [48..59] */
    int upper_wing = 0;
    int lower_wing = 0;
    for (uint32_t x = 48U; x < 60U; x++) {
        for (uint32_t y = 30U; y < 40U; y++) {
            if (g.fb[y * g.w + x] == 0xFFFF0000U) { upper_wing++; }
        }
        for (uint32_t y = 41U; y <= 50U; y++) {
            if (g.fb[y * g.w + x] == 0xFFFF0000U) { lower_wing++; }
        }
    }
    check_cond("arrow: symmetric upper and lower arrowhead wings plotted",
               upper_wing >= 5 && lower_wing >= 5 && upper_wing == lower_wing);

    /* Translucent 1px arrow: tip pixel must not be triple-blended */
    guarded_fb_t g2 = alloc_guarded_fb(64U, 64U, 0xFF000000U);
    uint32_t semi = kira_annot_argb(128U, 255U, 255U, 0U);
    uint32_t exp  = kira_annot_blend_pixel(0xFF000000U, semi);
    check_cond("arrow: translucent 1px diagonal arrow returns OK",
               kira_annot_arrow(g2.fb, g2.w, g2.h, 10, 10, 45, 45, 1U, 0U, semi) == KIRA_ANNOT_OK);
    check_cond("arrow: translucent tip is single-blended",
               g2.fb[45U * g2.w + 45U] == exp);

    /* Clipped arrow pointing off-canvas + extreme coordinates */
    check_cond("arrow: OOB tip clipped cleanly",
               kira_annot_arrow(g.fb, g.w, g.h, 40, 40, 200, 200, 3U, 16U, 0xFF00FF00U) == KIRA_ANNOT_OK);
    check_cond("arrow: zero-length arrow safe",
               kira_annot_arrow(g.fb, g.w, g.h, 5, 5, 5, 5, 1U, 12U, 0xFFFFFFFFU) == KIRA_ANNOT_OK &&
               g.fb[5U * g.w + 5U] == 0xFFFFFFFFU);
    check_cond("arrow: out-of-range head_len rejected",
               kira_annot_arrow(g.fb, g.w, g.h, 0, 0, 20, 20, 1U, KIRA_ANNOT_MAX_ARROW_HEAD + 1U, 0xFFFFFFFFU) == KIRA_ANNOT_ERR_RANGE);

    check_cond("arrow: guard canaries intact", check_canaries(&g) && check_canaries(&g2));
    free_guarded_fb(&g);
    free_guarded_fb(&g2);
}

static void test_batch_and_validation(void) {
    guarded_fb_t g = alloc_guarded_fb(96U, 64U, 0xFF202020U);
    check_cond("batch: alloc guarded fb", g.fb != NULL);

    /* Validation checks */
    check_cond("validate: NULL fb rejected",
               kira_annot_highlight_rect(NULL, 10U, 10U, 0, 0, 5, 5, 0xFFFFFFFFU) == KIRA_ANNOT_ERR_ARGS);
    check_cond("validate: zero dimensions rejected",
               kira_annot_line(g.fb, 0U, 10U, 0, 0, 5, 5, 1U, 0xFFFFFFFFU) == KIRA_ANNOT_ERR_ARGS &&
               kira_annot_line(g.fb, 10U, 0U, 0, 0, 5, 5, 1U, 0xFFFFFFFFU) == KIRA_ANNOT_ERR_ARGS);
    check_cond("validate: oversized dimensions rejected",
               kira_annot_put_pixel(g.fb, KIRA_ANNOT_MAX_DIM + 1U, 10U, 0, 0, 0xFFFFFFFFU) == KIRA_ANNOT_ERR_ARGS);

    /* Full screenshot annotation + privacy redaction batch */
    kira_annot_op_t ops[6];
    memset(ops, 0, sizeof(ops));

    ops[0].type = KIRA_ANNOT_OP_HIGHLIGHT;
    ops[0].u.rect.x = 4;  ops[0].u.rect.y = 4;
    ops[0].u.rect.w = 30; ops[0].u.rect.h = 16;
    ops[0].u.rect.argb = KIRA_ANNOT_COLOR_HIGHLIGHT_YELLOW;

    ops[1].type = KIRA_ANNOT_OP_PIXELATE;
    ops[1].u.pixelate.x = 40; ops[1].u.pixelate.y = 4;
    ops[1].u.pixelate.w = 24; ops[1].u.pixelate.h = 24;
    ops[1].u.pixelate.block_size = 12U;

    ops[2].type = KIRA_ANNOT_OP_REDACT_SOLID;
    ops[2].u.rect.x = 4;  ops[2].u.rect.y = 40;
    ops[2].u.rect.w = 32; ops[2].u.rect.h = 12;
    ops[2].u.rect.argb = KIRA_ANNOT_COLOR_REDACT_BLACK;

    ops[3].type = KIRA_ANNOT_OP_CALLOUT;
    ops[3].u.callout.x = 38; ops[3].u.callout.y = 2;
    ops[3].u.callout.w = 28; ops[3].u.callout.h = 28;
    ops[3].u.callout.thickness = 2U;
    ops[3].u.callout.border_argb = KIRA_ANNOT_COLOR_CALLOUT_RED;
    ops[3].u.callout.fill_argb = 0U;

    ops[4].type = KIRA_ANNOT_OP_LINE;
    ops[4].u.stroke.x0 = 0;  ops[4].u.stroke.y0 = 60;
    ops[4].u.stroke.x1 = 95; ops[4].u.stroke.y1 = 60;
    ops[4].u.stroke.thickness = 2U;
    ops[4].u.stroke.argb = KIRA_ANNOT_COLOR_CALLOUT_BLUE;

    ops[5].type = KIRA_ANNOT_OP_ARROW;
    ops[5].u.stroke.x0 = 72; ops[5].u.stroke.y0 = 48;
    ops[5].u.stroke.x1 = 66; ops[5].u.stroke.y1 = 30;
    ops[5].u.stroke.thickness = 2U;
    ops[5].u.stroke.head_len = 10U;
    ops[5].u.stroke.argb = KIRA_ANNOT_COLOR_CALLOUT_RED;

    size_t applied = 0U;
    check_cond("batch: 6-op annotation pipeline succeeds",
               kira_annot_apply_batch(g.fb, g.w, g.h, ops, 6U, &applied) == KIRA_ANNOT_OK &&
               applied == 6U);

    /* Verify error stops batch and reports applied count */
    kira_annot_op_t bad_ops[2];
    memset(bad_ops, 0, sizeof(bad_ops));
    bad_ops[0] = ops[0];
    bad_ops[1].type = (kira_annot_op_type_t)99;
    applied = 0U;
    check_cond("batch: unknown op stops batch and reports applied=1",
               kira_annot_apply_batch(g.fb, g.w, g.h, bad_ops, 2U, &applied) == KIRA_ANNOT_ERR_OP &&
               applied == 1U);

    check_cond("strerror: returns non-empty descriptions",
               strcmp(kira_annot_strerror(KIRA_ANNOT_OK), "ok") == 0 &&
               strlen(kira_annot_strerror(KIRA_ANNOT_ERR_RANGE)) > 0U);

    check_cond("batch: guard canaries intact", check_canaries(&g));
    free_guarded_fb(&g);
}

int main(void) {
    printf("=== KiraOS v1.7.0 ARGB32 Screenshot Annotation & Privacy Redaction Tests ===\n");
    test_alpha_blending();
    test_highlight_and_solid_redaction();
    test_pixelate_mosaic();
    test_callout_frame();
    test_bresenham_lines_and_clipping();
    test_arrows();
    test_batch_and_validation();

    printf("\nSummary: %d/%d checks passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
