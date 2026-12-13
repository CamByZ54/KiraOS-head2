/*
 * KiraOS v1.7.0 Lightweight SVG Vector Icon Parser Test Suite
 */

#include "kira_svg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static float test_fabsf(float v) {
    return (v < 0.0f) ? -v : v;
}

static int near_f(float a, float b) {
    return test_fabsf(a - b) < 1e-4f;
}

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* 1. Full KiraOS vector icon with prolog, comment, viewBox, rect, circle, line */
static void test_full_icon(void) {
    const char *svg =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"svg11.dtd\">\n"
        "<!-- KiraOS compositor power/status icon -->\n"
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" width=\"48px\" height=\"48px\">\n"
        "  <title>KiraOS Icon</title>\n"
        "  <defs><rect x=\"0\" y=\"0\" width=\"99\" height=\"99\" fill=\"#f00\" /></defs>\n"
        "  <rect x=\"2\" y=\"3\" width=\"20\" height=\"18\" rx=\"4\" fill=\"#1a2b3c\" stroke=\"#0f8\" stroke-width=\"1.5\" opacity=\"0.8\" />\n"
        "  <circle cx=\"12\" cy=\"12\" r=\"6.5\" fill=\"#F0A\" fill-opacity=\"0.5\" stroke=\"#ffffff\" stroke-width=\"2px\" stroke-opacity=\"0.75\" />\n"
        "  <line x1=\"12\" y1=\"4\" x2=\"12\" y2=\"12\" stroke=\"#ff8800\" stroke-width=\"2.25\" opacity=\"0.9\" />\n"
        "</svg>\n";

    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);
    int rc = kira_svg_parse_str(&doc, svg);
    check_cond("Parse full KiraOS SVG icon succeeds", rc == KIRA_SVG_OK);
    check_cond("has_viewbox is true", doc.has_viewbox);
    check_cond("viewBox == (0, 0, 24, 24)",
               near_f(doc.viewbox.x, 0.0f) && near_f(doc.viewbox.y, 0.0f) &&
               near_f(doc.viewbox.width, 24.0f) && near_f(doc.viewbox.height, 24.0f));
    check_cond("Explicit svg width/height == (48, 48)",
               near_f(doc.width, 48.0f) && near_f(doc.height, 48.0f));
    check_cond("Renderable shape count == 3 (<defs> skipped)", kira_svg_shape_count(&doc) == 3U);

    const kira_svg_shape_t *s0 = kira_svg_shape_get(&doc, 0);
    check_cond("Shape 0 is RECT", s0 != NULL && s0->type == KIRA_SVG_SHAPE_RECT);
    if (s0) {
        check_cond("Rect geometry (2,3,20,18) with rx=ry=4",
                   near_f(s0->geom.rect.x, 2.0f) && near_f(s0->geom.rect.y, 3.0f) &&
                   near_f(s0->geom.rect.width, 20.0f) && near_f(s0->geom.rect.height, 18.0f) &&
                   near_f(s0->geom.rect.rx, 4.0f) && near_f(s0->geom.rect.ry, 4.0f));
        check_cond("Rect fill #1a2b3c",
                   s0->style.has_fill &&
                   s0->style.fill.r == 0x1A && s0->style.fill.g == 0x2B &&
                   s0->style.fill.b == 0x3C && s0->style.fill.a == 0xFF);
        check_cond("Rect stroke #0f8 expanded to #00FF88",
                   s0->style.has_stroke &&
                   s0->style.stroke.r == 0x00 && s0->style.stroke.g == 0xFF &&
                   s0->style.stroke.b == 0x88 && s0->style.stroke.a == 0xFF);
        check_cond("Rect stroke_width 1.5 and opacity 0.8",
                   near_f(s0->style.stroke_width, 1.5f) && near_f(s0->style.opacity, 0.8f));
    }

    const kira_svg_shape_t *s1 = kira_svg_shape_get(&doc, 1);
    check_cond("Shape 1 is CIRCLE", s1 != NULL && s1->type == KIRA_SVG_SHAPE_CIRCLE);
    if (s1) {
        check_cond("Circle geometry (12, 12, r=6.5)",
                   near_f(s1->geom.circle.cx, 12.0f) &&
                   near_f(s1->geom.circle.cy, 12.0f) &&
                   near_f(s1->geom.circle.r, 6.5f));
        check_cond("Circle fill #F0A expanded to #FF00AA",
                   s1->style.has_fill &&
                   s1->style.fill.r == 0xFF && s1->style.fill.g == 0x00 &&
                   s1->style.fill.b == 0xAA && s1->style.fill.a == 0xFF);
        check_cond("Circle fill_opacity=0.5, stroke_opacity=0.75, stroke_width=2.0",
                   near_f(s1->style.fill_opacity, 0.5f) &&
                   near_f(s1->style.stroke_opacity, 0.75f) &&
                   near_f(s1->style.stroke_width, 2.0f));
    }

    const kira_svg_shape_t *s2 = kira_svg_shape_get(&doc, 2);
    check_cond("Shape 2 is LINE", s2 != NULL && s2->type == KIRA_SVG_SHAPE_LINE);
    if (s2) {
        check_cond("Line geometry (12,4)->(12,12)",
                   near_f(s2->geom.line.x1, 12.0f) && near_f(s2->geom.line.y1, 4.0f) &&
                   near_f(s2->geom.line.x2, 12.0f) && near_f(s2->geom.line.y2, 12.0f));
        check_cond("Line has_fill is false, has_stroke is true (#ff8800)",
                   !s2->style.has_fill && s2->style.has_stroke &&
                   s2->style.stroke.r == 0xFF && s2->style.stroke.g == 0x88 &&
                   s2->style.stroke.b == 0x00);
        check_cond("Line stroke_width=2.25 and opacity=0.9",
                   near_f(s2->style.stroke_width, 2.25f) && near_f(s2->style.opacity, 0.9f));
    }

    check_cond("Out-of-bounds shape_get returns NULL", kira_svg_shape_get(&doc, 3) == NULL);

    kira_svg_doc_free(&doc);
}

/* 2. Color parsing: #RGB, #RRGGBB, #RGBA, #RRGGBBAA, none, transparent, named, invalid */
static void test_colors(void) {
    kira_svg_color_t c;
    bool is_none = false;

    check_cond("Color #abc -> (0xAA, 0xBB, 0xCC, 0xFF)",
               kira_svg_parse_color("#abc", 4, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.r == 0xAA && c.g == 0xBB && c.b == 0xCC && c.a == 0xFF);

    check_cond("Color #123456 -> (0x12, 0x34, 0x56, 0xFF)",
               kira_svg_parse_color("  #123456  ", 11, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.r == 0x12 && c.g == 0x34 && c.b == 0x56 && c.a == 0xFF);

    check_cond("Color #0F84 (#RGBA) -> (0x00, 0xFF, 0x88, 0x44)",
               kira_svg_parse_color("#0F84", 5, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.r == 0x00 && c.g == 0xFF && c.b == 0x88 && c.a == 0x44);

    check_cond("Color #11223380 (#RRGGBBAA)",
               kira_svg_parse_color("#11223380", 9, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.r == 0x11 && c.g == 0x22 && c.b == 0x33 && c.a == 0x80);

    check_cond("Color 'NONE' sets is_none=true",
               kira_svg_parse_color("NONE", 4, &c, &is_none) == KIRA_SVG_OK && is_none);

    check_cond("Color 'transparent' sets a=0, is_none=false",
               kira_svg_parse_color("transparent", 11, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.a == 0);

    check_cond("Named color 'Orange' -> (0xFF, 0xA5, 0x00, 0xFF)",
               kira_svg_parse_color("Orange", 6, &c, &is_none) == KIRA_SVG_OK &&
               !is_none && c.r == 0xFF && c.g == 0xA5 && c.b == 0x00 && c.a == 0xFF);

    check_cond("Reject #12 (invalid length)",
               kira_svg_parse_color("#12", 3, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject #12345 (invalid length)",
               kira_svg_parse_color("#12345", 6, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject #1234567 (invalid length)",
               kira_svg_parse_color("#1234567", 8, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject #GGGGGG (non-hex)",
               kira_svg_parse_color("#GGGGGG", 7, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject unknown color name",
               kira_svg_parse_color("ultraviolet", 11, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject empty color",
               kira_svg_parse_color("   ", 3, &c, &is_none) == KIRA_SVG_ERR_COLOR);
    check_cond("Reject NULL args",
               kira_svg_parse_color(NULL, 0, &c, &is_none) == KIRA_SVG_ERR_ARGS);
}

/* 3. Group inheritance, inline style="" override, opacity multiplication & clamping */
static void test_groups_and_styles(void) {
    const char *svg =
        "<svg viewBox='-10, -20, 100, 50' fill='#224466' stroke='#fff' stroke-width='3' opacity='0.5'>\n"
        "  <g stroke='#0f0' opacity='0.5'>\n"
        "    <rect x='0' y='0' width='10' height='10' rx='99' />\n"
        "    <circle cx='5' cy='5' r='4' fill='#000' style='fill: #ff0000; stroke-width: 4.5; opacity: 2.0' />\n"
        "  </g>\n"
        "  <rect x='1' y='2' width='8' height='6' fill='none' stroke='none' />\n"
        "</svg>";

    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);
    int rc = kira_svg_parse_str(&doc, svg);
    check_cond("Parse grouped SVG with comma viewBox and single quotes", rc == KIRA_SVG_OK);
    check_cond("Negative viewBox origin parsed (-10, -20, 100, 50)",
               near_f(doc.viewbox.x, -10.0f) && near_f(doc.viewbox.y, -20.0f) &&
               near_f(doc.viewbox.width, 100.0f) && near_f(doc.viewbox.height, 50.0f));
    check_cond("Shape count == 3", kira_svg_shape_count(&doc) == 3U);

    const kira_svg_shape_t *s0 = kira_svg_shape_get(&doc, 0);
    if (s0) {
        check_cond("Inherited fill #224466 from <svg>",
                   s0->style.has_fill &&
                   s0->style.fill.r == 0x22 && s0->style.fill.g == 0x44 && s0->style.fill.b == 0x66);
        check_cond("Inherited stroke #00FF00 from <g> and stroke_width 3.0 from <svg>",
                   s0->style.has_stroke &&
                   s0->style.stroke.r == 0x00 && s0->style.stroke.g == 0xFF && s0->style.stroke.b == 0x00 &&
                   near_f(s0->style.stroke_width, 3.0f));
        check_cond("Multiplied opacity 0.5 * 0.5 == 0.25",
                   near_f(s0->style.opacity, 0.25f));
        check_cond("Rect rx/ry clamped to width/2 == 5.0",
                   near_f(s0->geom.rect.rx, 5.0f) && near_f(s0->geom.rect.ry, 5.0f));
    }

    const kira_svg_shape_t *s1 = kira_svg_shape_get(&doc, 1);
    if (s1) {
        check_cond("Inline style overrides fill to #ff0000 and stroke-width to 4.5",
                   s1->style.has_fill && s1->style.fill.r == 0xFF &&
                   s1->style.fill.g == 0x00 && s1->style.fill.b == 0x00 &&
                   near_f(s1->style.stroke_width, 4.5f));
        check_cond("Inline style opacity=2.0 clamped to 1.0 * parent(0.25) == 0.25",
                   near_f(s1->style.opacity, 0.25f));
    }

    const kira_svg_shape_t *s2 = kira_svg_shape_get(&doc, 2);
    if (s2) {
        check_cond("Sibling after </g> restores <svg> opacity 0.5 and honors fill='none' stroke='none'",
                   near_f(s2->style.opacity, 0.5f) && !s2->style.has_fill && !s2->style.has_stroke);
    }

    kira_svg_doc_free(&doc);
}

/* 4. ViewBox fallback, UTF-8 BOM, self-closing <svg/>, and dynamic array growth */
static void test_viewbox_fallback_and_growth(void) {
    /* UTF-8 BOM + no viewBox, fallback to width/height */
    const char *bom_svg =
        "\xEF\xBB\xBF<svg width=\"32\" height=\"16\"><circle cx=\"8\" cy=\"8\" r=\"4\"/></svg>";

    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);
    check_cond("Parse UTF-8 BOM + width/height fallback succeeds",
               kira_svg_parse_str(&doc, bom_svg) == KIRA_SVG_OK);
    check_cond("Fallback viewBox == (0, 0, 32, 16)",
               doc.has_viewbox &&
               near_f(doc.viewbox.width, 32.0f) && near_f(doc.viewbox.height, 16.0f));
    check_cond("Default SVG fill is opaque black",
               doc.shape_count == 1 && doc.shapes[0].style.has_fill &&
               doc.shapes[0].style.fill.r == 0 && doc.shapes[0].style.fill.g == 0 &&
               doc.shapes[0].style.fill.b == 0 && doc.shapes[0].style.fill.a == 0xFF);

    /* Re-parse self-closing <svg/> into same doc (verifies clean reset) */
    check_cond("Re-parse self-closing <svg/> succeeds",
               kira_svg_parse_str(&doc, "<svg viewBox=\"0 0 16 16\" />") == KIRA_SVG_OK &&
               kira_svg_shape_count(&doc) == 0U && doc.has_viewbox);

    /* Dynamic array growth (> 16 initial capacity: 40 lines) */
    char big[4096];
    size_t off = (size_t)snprintf(big, sizeof(big), "<svg viewBox=\"0 0 100 100\">");
    for (int i = 0; i < 40; ++i) {
        off += (size_t)snprintf(big + off, sizeof(big) - off,
                                "<line x1=\"0\" y1=\"%d\" x2=\"100\" y2=\"%d\" stroke=\"#333\"/>",
                                i, i);
    }
    off += (size_t)snprintf(big + off, sizeof(big) - off, "</svg>");
    check_cond("Parse 40 shapes triggers clean dynamic growth",
               kira_svg_parse(&doc, big, off) == KIRA_SVG_OK &&
               kira_svg_shape_count(&doc) == 40U &&
               near_f(kira_svg_shape_get(&doc, 39)->geom.line.y1, 39.0f));

    kira_svg_doc_free(&doc);
}

/* 5. Compositor viewport fit transform & ARGB8888 / premultiplied packing */
static void test_compositor_helpers(void) {
    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);
    check_cond("Parse icon for transform test",
               kira_svg_parse_str(&doc, "<svg viewBox=\"10 20 20 10\"></svg>") == KIRA_SVG_OK);

    kira_svg_transform_t xf;
    /* Fit 20x10 viewBox into 100x100 rect at (50, 60): scale=5, scaled=100x50, y centered +25 */
    check_cond("Compute fit transform succeeds",
               kira_svg_compute_fit_transform(&doc, 50.0f, 60.0f, 100.0f, 100.0f, &xf) == KIRA_SVG_OK);
    check_cond("Uniform scale == 5.0", near_f(xf.scale, 5.0f));

    float dx = 0.0f, dy = 0.0f;
    kira_svg_map_point(&xf, 10.0f, 20.0f, &dx, &dy);
    check_cond("Top-left of viewBox (10,20) maps to (50, 85)",
               near_f(dx, 50.0f) && near_f(dy, 85.0f));
    kira_svg_map_point(&xf, 30.0f, 30.0f, &dx, &dy);
    check_cond("Bottom-right of viewBox (30,30) maps to (150, 135)",
               near_f(dx, 150.0f) && near_f(dy, 135.0f));

    check_cond("Reject zero dst_w in compute_fit_transform",
               kira_svg_compute_fit_transform(&doc, 0, 0, 0, 100, &xf) == KIRA_SVG_ERR_RANGE);

    kira_svg_color_t c = { 0x80, 0xFF, 0x40, 0xFF };
    uint32_t argb = kira_svg_pack_argb(c, 0.5f);
    /* alpha = round(255 * 0.5) = 128 = 0x80 */
    check_cond("Straight ARGB pack with 0.5 opacity == 0x8080FF40", argb == 0x8080FF40U);

    uint32_t pargb = kira_svg_pack_premul_argb(c, 0.5f);
    /* a=128, r=(128*128+127)/255=64(0x40), g=(255*128+127)/255=128(0x80), b=(64*128+127)/255=32(0x20) */
    check_cond("Premultiplied ARGB pack with 0.5 opacity == 0x80408020", pargb == 0x80408020U);

    kira_svg_doc_free(&doc);
}

/* 6. File I/O parsing */
static void test_file_io(void) {
    const char *tmp_path = "/tmp/kira_svg_test_icon.svg";
    FILE *fp = fopen(tmp_path, "wb");
    check_cond("Create temporary SVG file", fp != NULL);
    if (fp) {
        const char *content =
            "<svg viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\" fill=\"#0af\"/></svg>";
        fwrite(content, 1, strlen(content), fp);
        fclose(fp);
    }

    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);
    int rc = kira_svg_parse_file(&doc, tmp_path);
    check_cond("kira_svg_parse_file loads valid icon",
               rc == KIRA_SVG_OK && kira_svg_shape_count(&doc) == 1U);
    remove(tmp_path);

    check_cond("kira_svg_parse_file returns KIRA_SVG_ERR_IO on missing file",
               kira_svg_parse_file(&doc, "/tmp/kira_svg_does_not_exist_999.svg") == KIRA_SVG_ERR_IO);

    kira_svg_doc_free(&doc);
}

/* 7. Strict error handling & diagnostics */
static void test_error_cases(void) {
    kira_svg_doc_t doc;
    kira_svg_doc_init(&doc);

    check_cond("Empty string -> KIRA_SVG_ERR_NO_SVG",
               kira_svg_parse_str(&doc, "") == KIRA_SVG_ERR_NO_SVG);
    check_cond("Non-SVG XML -> KIRA_SVG_ERR_NO_SVG",
               kira_svg_parse_str(&doc, "<html><body></body></html>") == KIRA_SVG_ERR_NO_SVG);
    check_cond("Mismatched closing tag -> KIRA_SVG_ERR_SYNTAX",
               kira_svg_parse_str(&doc, "<svg><g></svg>") == KIRA_SVG_ERR_SYNTAX && doc.err.line >= 1);
    check_cond("Unclosed <svg> -> KIRA_SVG_ERR_SYNTAX",
               kira_svg_parse_str(&doc, "<svg><circle cx=\"1\" cy=\"1\" r=\"1\"/>") == KIRA_SVG_ERR_SYNTAX);
    check_cond("Unterminated comment -> KIRA_SVG_ERR_SYNTAX",
               kira_svg_parse_str(&doc, "<!-- oops <svg/>") == KIRA_SVG_ERR_SYNTAX);
    check_cond("Unterminated attribute quote -> KIRA_SVG_ERR_SYNTAX",
               kira_svg_parse_str(&doc, "<svg viewBox=\"0 0 24 24></svg>") == KIRA_SVG_ERR_SYNTAX);
    check_cond("Invalid viewBox (3 numbers) -> KIRA_SVG_ERR_NUMBER",
               kira_svg_parse_str(&doc, "<svg viewBox=\"0 0 24\"></svg>") == KIRA_SVG_ERR_NUMBER);
    check_cond("Zero viewBox width -> KIRA_SVG_ERR_RANGE",
               kira_svg_parse_str(&doc, "<svg viewBox=\"0 0 0 24\"></svg>") == KIRA_SVG_ERR_RANGE);
    check_cond("Negative circle radius -> KIRA_SVG_ERR_RANGE",
               kira_svg_parse_str(&doc, "<svg><circle r=\"-3\"/></svg>") == KIRA_SVG_ERR_RANGE);
    check_cond("Negative rect width -> KIRA_SVG_ERR_RANGE",
               kira_svg_parse_str(&doc, "<svg><rect width=\"-5\" height=\"10\"/></svg>") == KIRA_SVG_ERR_RANGE);
    check_cond("Negative stroke-width -> KIRA_SVG_ERR_RANGE",
               kira_svg_parse_str(&doc, "<svg><line stroke-width=\"-1\"/></svg>") == KIRA_SVG_ERR_RANGE);
    check_cond("NaN numeric rejected -> KIRA_SVG_ERR_NUMBER",
               kira_svg_parse_str(&doc, "<svg><circle r=\"nan\"/></svg>") == KIRA_SVG_ERR_NUMBER);
    check_cond("Inf numeric rejected -> KIRA_SVG_ERR_NUMBER",
               kira_svg_parse_str(&doc, "<svg><circle cx=\"inf\"/></svg>") == KIRA_SVG_ERR_NUMBER);
    check_cond("Bad hex color in fill -> KIRA_SVG_ERR_COLOR",
               kira_svg_parse_str(&doc, "<svg><rect fill=\"#12345\"/></svg>") == KIRA_SVG_ERR_COLOR);

    /* Deep nesting > KIRA_SVG_MAX_DEPTH */
    char deep[1024];
    size_t off = (size_t)snprintf(deep, sizeof(deep), "<svg>");
    for (unsigned i = 0; i < KIRA_SVG_MAX_DEPTH + 2U; ++i) {
        off += (size_t)snprintf(deep + off, sizeof(deep) - off, "<g>");
    }
    check_cond("Excessive nesting depth -> KIRA_SVG_ERR_DEPTH",
               kira_svg_parse(&doc, deep, off) == KIRA_SVG_ERR_DEPTH);

    /* Ensure failed parse leaves shape_count == 0 */
    check_cond("Failed parse leaves shape_count == 0", kira_svg_shape_count(&doc) == 0U);
    check_cond("kira_svg_strerror returns non-empty string",
               strlen(kira_svg_strerror(KIRA_SVG_ERR_COLOR)) > 0);

    kira_svg_doc_free(&doc);
}

int main(void) {
    printf("=== KiraOS v1.7.0 Lightweight SVG Vector Icon Parser Tests ===\n");
    test_full_icon();
    test_colors();
    test_groups_and_styles();
    test_viewbox_fallback_and_growth();
    test_compositor_helpers();
    test_file_io();
    test_error_cases();

    printf("\nSummary: %d/%d passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
