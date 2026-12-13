#include "kira_monitors.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_INT(actual, expected, msg)                                   \
    do {                                                                       \
        int _a = (actual);                                                     \
        int _e = (expected);                                                   \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %d, expected %d)\n",        \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_U32(actual, expected, msg)                                   \
    do {                                                                       \
        uint32_t _a = (actual);                                                \
        uint32_t _e = (expected);                                              \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %u, expected %u)\n",        \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg)                                  \
    do {                                                                       \
        size_t _a = (actual);                                                  \
        size_t _e = (expected);                                                \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %zu, expected %zu)\n",      \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

static kira_monitor_spec_t make_spec(uint32_t id,
                                     const char *name,
                                     uint32_t w,
                                     uint32_t h,
                                     uint32_t hz,
                                     uint32_t scale,
                                     bool primary,
                                     bool active) {
    kira_monitor_spec_t s;
    memset(&s, 0, sizeof(s));
    s.id = id;
    if (name != NULL) {
        snprintf(s.name, sizeof(s.name), "%s", name);
    }
    s.width = w;
    s.height = h;
    s.refresh_hz = hz;
    s.scale_pct = scale;
    s.primary = primary;
    s.active = active;
    return s;
}

static void test_init_and_validation(void) {
    kira_monitors_t mgr;
    kira_monitor_rect_t bbox;
    uint32_t hit_id = 0U;
    int32_t cx = 0;
    int32_t cy = 0;

    EXPECT_EQ_INT(kira_monitors_init(NULL), KIRA_MONITORS_ERR_INVALID,
                  "init rejects NULL");
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init succeeds");
    EXPECT_EQ_SIZE(kira_monitors_count(&mgr), 0U, "initial count is 0");
    EXPECT_EQ_SIZE(kira_monitors_active_count(&mgr), 0U, "initial active count is 0");
    EXPECT_TRUE(kira_monitors_get_primary(&mgr) == NULL, "initial primary is NULL");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_ERR_EMPTY,
                  "empty bbox returns ERR_EMPTY");
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_ERR_EMPTY,
                  "arrange on empty returns ERR_EMPTY");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 0, 0, &hit_id), KIRA_MONITORS_ERR_NOT_FOUND,
                  "hit_test on empty returns NOT_FOUND");
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 10, 10, &cx, &cy, &hit_id),
                  KIRA_MONITORS_ERR_EMPTY, "clamp on empty returns ERR_EMPTY");

    /* Invalid specs */
    kira_monitor_spec_t bad_id = make_spec(0U, "DP-1", 1920U, 1080U, 60U, 100U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &bad_id), KIRA_MONITORS_ERR_INVALID,
                  "reject id == 0");

    kira_monitor_spec_t bad_name = make_spec(1U, "", 1920U, 1080U, 60U, 100U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &bad_name), KIRA_MONITORS_ERR_INVALID,
                  "reject empty name");

    kira_monitor_spec_t bad_scale_low = make_spec(1U, "DP-1", 1920U, 1080U, 60U, 25U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &bad_scale_low), KIRA_MONITORS_ERR_INVALID,
                  "reject scale < 50%");

    kira_monitor_spec_t bad_scale_hi = make_spec(1U, "DP-1", 1920U, 1080U, 60U, 500U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &bad_scale_hi), KIRA_MONITORS_ERR_INVALID,
                  "reject scale > 400%");

    kira_monitor_spec_t bad_primary = make_spec(1U, "DP-1", 1920U, 1080U, 60U, 100U, true, false);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &bad_primary), KIRA_MONITORS_ERR_INVALID,
                  "reject primary on inactive monitor");
}

static void test_capacity_and_primary_lifecycle(void) {
    kira_monitors_t mgr;
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init");

    for (uint32_t i = 1U; i <= KIRA_MONITORS_MAX; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "DP-%u", i);
        kira_monitor_spec_t s = make_spec(i, name, 1920U, 1080U, 60U, 100U, i == 1U, true);
        EXPECT_EQ_INT(kira_monitors_add(&mgr, &s), KIRA_MONITORS_OK, "add up to 8 displays");
    }
    EXPECT_EQ_SIZE(kira_monitors_count(&mgr), 8U, "count reaches 8");

    kira_monitor_spec_t extra = make_spec(9U, "DP-9", 1920U, 1080U, 60U, 100U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &extra), KIRA_MONITORS_ERR_FULL,
                  "9th display rejected as FULL");

    EXPECT_EQ_INT(kira_monitors_remove(&mgr, 1U), KIRA_MONITORS_OK, "remove primary display 1");
    EXPECT_EQ_SIZE(kira_monitors_count(&mgr), 7U, "count drops to 7");
    const kira_monitor_t *prim = kira_monitors_get_primary(&mgr);
    EXPECT_TRUE(prim != NULL && prim->id == 2U, "display 2 promoted to primary");

    /* Duplicate ID check */
    kira_monitor_spec_t dup = make_spec(2U, "HDMI-1", 1920U, 1080U, 60U, 100U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &dup), KIRA_MONITORS_ERR_DUPLICATE,
                  "duplicate ID rejected");

    /* Deactivate primary -> promotes next active */
    EXPECT_EQ_INT(kira_monitors_set_active(&mgr, 2U, false), KIRA_MONITORS_OK,
                  "deactivate primary display 2");
    prim = kira_monitors_get_primary(&mgr);
    EXPECT_TRUE(prim != NULL && prim->id == 3U, "display 3 promoted when display 2 deactivated");
    EXPECT_EQ_INT(kira_monitors_set_primary(&mgr, 2U), KIRA_MONITORS_ERR_INACTIVE,
                  "cannot set inactive display as primary");
}

static void test_dpi_scaling_and_conversions(void) {
    EXPECT_EQ_U32(kira_monitor_logical_dim(3840U, 200U), 1920U, "3840 @ 200% -> 1920");
    EXPECT_EQ_U32(kira_monitor_logical_dim(2160U, 200U), 1080U, "2160 @ 200% -> 1080");
    EXPECT_EQ_U32(kira_monitor_logical_dim(2560U, 125U), 2048U, "2560 @ 125% -> 2048");
    EXPECT_EQ_U32(kira_monitor_logical_dim(1440U, 125U), 1152U, "1440 @ 125% -> 1152");
    EXPECT_EQ_U32(kira_monitor_logical_dim(1920U, 150U), 1280U, "1920 @ 150% -> 1280");
    EXPECT_EQ_U32(kira_monitor_effective_dpi(100U), 96U, "100% -> 96 DPI");
    EXPECT_EQ_U32(kira_monitor_effective_dpi(150U), 144U, "150% -> 144 DPI");
    EXPECT_EQ_U32(kira_monitor_effective_dpi(200U), 192U, "200% -> 192 DPI");

    kira_monitors_t mgr;
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init");
    kira_monitor_spec_t m1 = make_spec(1U, "eDP-1", 3840U, 2160U, 60U, 200U, true, true);
    kira_monitor_spec_t m2 = make_spec(2U, "DP-1", 2560U, 1440U, 144U, 125U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m1), KIRA_MONITORS_OK, "add 4K@200%");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m2), KIRA_MONITORS_OK, "add QHD@125%");
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "arrange right");

    const kira_monitor_t *mon2 = kira_monitors_find(&mgr, 2U);
    EXPECT_TRUE(mon2 != NULL, "find mon2");
    EXPECT_EQ_INT(mon2->x, 1920, "mon2 starts at x=1920 (logical width of 4K@200%)");
    EXPECT_EQ_U32(mon2->logical_width, 2048U, "mon2 logical width 2048");
    EXPECT_EQ_U32(mon2->logical_height, 1152U, "mon2 logical height 1152");

    /* Logical -> physical -> logical round-trip on mon2 */
    int32_t px = 0;
    int32_t py = 0;
    int32_t lx = 0;
    int32_t ly = 0;
    EXPECT_EQ_INT(kira_monitor_logical_to_physical(mon2, 1920 + 800, 400, &px, &py),
                  KIRA_MONITORS_OK, "logical_to_physical succeeds");
    EXPECT_EQ_INT(px, 1000, "800 logical @ 125% -> 1000 physical px");
    EXPECT_EQ_INT(py, 500, "400 logical @ 125% -> 500 physical px");

    EXPECT_EQ_INT(kira_monitor_physical_to_logical(mon2, px, py, &lx, &ly),
                  KIRA_MONITORS_OK, "physical_to_logical succeeds");
    EXPECT_EQ_INT(lx, 2720, "round-trip logical x == 2720");
    EXPECT_EQ_INT(ly, 400, "round-trip logical y == 400");

    /* Live scale update */
    EXPECT_EQ_INT(kira_monitors_set_scale(&mgr, 1U, 150U), KIRA_MONITORS_OK, "set scale 150%");
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "re-arrange");
    const kira_monitor_t *mon1 = kira_monitors_find(&mgr, 1U);
    mon2 = kira_monitors_find(&mgr, 2U);
    EXPECT_EQ_U32(mon1->logical_width, 2560U, "3840 @ 150% -> 2560");
    EXPECT_EQ_INT(mon2->x, 2560, "mon2 shifted to x=2560 after rescale");
}

static void test_all_four_layout_modes_and_bbox(void) {
    kira_monitors_t mgr;
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init");

    /* Primary is ID 10 (1920x1080 @ 100%), secondary ID 20 (1280x720 @ 100%),
     * tertiary ID 30 (2560x1440 @ 200% => 1280x720), plus inactive ID 40. */
    kira_monitor_spec_t m20 = make_spec(20U, "HDMI-1", 1280U, 720U, 60U, 100U, false, true);
    kira_monitor_spec_t m10 = make_spec(10U, "eDP-1", 1920U, 1080U, 120U, 100U, true, true);
    kira_monitor_spec_t m30 = make_spec(30U, "DP-2", 2560U, 1440U, 144U, 200U, false, true);
    kira_monitor_spec_t m40 = make_spec(40U, "DP-3", 3840U, 2160U, 60U, 100U, false, false);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m20), KIRA_MONITORS_OK, "add m20");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m10), KIRA_MONITORS_OK, "add m10 primary");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m30), KIRA_MONITORS_OK, "add m30");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m40), KIRA_MONITORS_OK, "add inactive m40");

    kira_monitor_rect_t bbox;

    /* 1. EXTEND_RIGHT */
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "EXTEND_RIGHT");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 10U)->x, 0, "RIGHT: primary at x=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 20U)->x, 1920, "RIGHT: m20 at x=1920");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 30U)->x, 3200, "RIGHT: m30 at x=3200");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_OK, "RIGHT bbox");
    EXPECT_EQ_INT(bbox.x, 0, "RIGHT bbox.x=0");
    EXPECT_EQ_INT(bbox.y, 0, "RIGHT bbox.y=0");
    EXPECT_EQ_U32(bbox.width, 4480U, "RIGHT bbox.width=4480 (1920+1280+1280)");
    EXPECT_EQ_U32(bbox.height, 1080U, "RIGHT bbox.height=1080");

    /* 2. EXTEND_LEFT */
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_LEFT), KIRA_MONITORS_OK, "EXTEND_LEFT");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 10U)->x, 0, "LEFT: primary at x=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 20U)->x, -1280, "LEFT: m20 at x=-1280");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 30U)->x, -2560, "LEFT: m30 at x=-2560");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_OK, "LEFT bbox");
    EXPECT_EQ_INT(bbox.x, -2560, "LEFT bbox.x=-2560");
    EXPECT_EQ_INT(bbox.y, 0, "LEFT bbox.y=0");
    EXPECT_EQ_U32(bbox.width, 4480U, "LEFT bbox.width=4480");
    EXPECT_EQ_U32(bbox.height, 1080U, "LEFT bbox.height=1080");

    /* Normalize origin shifts left-most monitor to x=0 */
    EXPECT_EQ_INT(kira_monitors_normalize_origin(&mgr), KIRA_MONITORS_OK, "normalize origin");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 30U)->x, 0, "normalized m30 at x=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 10U)->x, 2560, "normalized primary at x=2560");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_OK, "norm bbox");
    EXPECT_EQ_INT(bbox.x, 0, "normalized bbox.x=0");
    EXPECT_EQ_U32(bbox.width, 4480U, "normalized bbox.width=4480");

    /* 3. EXTEND_ABOVE */
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_ABOVE), KIRA_MONITORS_OK, "EXTEND_ABOVE");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 10U)->y, 0, "ABOVE: primary at y=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 20U)->y, -720, "ABOVE: m20 at y=-720");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 30U)->y, -1440, "ABOVE: m30 at y=-1440");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_OK, "ABOVE bbox");
    EXPECT_EQ_INT(bbox.x, 0, "ABOVE bbox.x=0");
    EXPECT_EQ_INT(bbox.y, -1440, "ABOVE bbox.y=-1440");
    EXPECT_EQ_U32(bbox.width, 1920U, "ABOVE bbox.width=1920");
    EXPECT_EQ_U32(bbox.height, 2520U, "ABOVE bbox.height=2520 (1080+720+720)");

    /* 4. MIRROR */
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, MIRROR), KIRA_MONITORS_OK, "MIRROR");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 10U)->x, 0, "MIRROR: m10 x=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 20U)->x, 0, "MIRROR: m20 x=0");
    EXPECT_EQ_INT(kira_monitors_find(&mgr, 30U)->x, 0, "MIRROR: m30 x=0");
    EXPECT_EQ_INT(kira_monitors_bounding_box(&mgr, &bbox), KIRA_MONITORS_OK, "MIRROR bbox");
    EXPECT_EQ_U32(bbox.width, 1920U, "MIRROR bbox.width=1920");
    EXPECT_EQ_U32(bbox.height, 1080U, "MIRROR bbox.height=1080");

    /* Hit-test in MIRROR prefers primary monitor */
    uint32_t hit = 0U;
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 500, 500, &hit), KIRA_MONITORS_OK, "MIRROR hit");
    EXPECT_EQ_U32(hit, 10U, "MIRROR hit returns primary ID 10");

    char summary[128];
    EXPECT_EQ_INT(kira_monitors_format_summary(&mgr, summary, sizeof(summary)),
                  KIRA_MONITORS_OK, "format summary succeeds");
    EXPECT_TRUE(strstr(summary, "mode=MIRROR") != NULL, "summary includes mode=MIRROR");
    EXPECT_TRUE(strstr(summary, "active=3/4") != NULL, "summary includes active=3/4");
}

static void test_hit_test_and_cursor_clamping(void) {
    kira_monitors_t mgr;
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init");

    /* Asymmetric dual-monitor setup:
     * Monitor 1 (primary): 1920x1080 at (0, 0)     -> x in [0, 1920), y in [0, 1080)
     * Monitor 2 (right):   1280x720  at (1920, 0)  -> x in [1920, 3200), y in [0, 720)
     * Dead-zone notch exists at x in [1920, 3200), y in [720, 1080). */
    kira_monitor_spec_t m1 = make_spec(1U, "DP-1", 1920U, 1080U, 144U, 100U, true, true);
    kira_monitor_spec_t m2 = make_spec(2U, "HDMI-1", 1280U, 720U, 60U, 100U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m1), KIRA_MONITORS_OK, "add m1");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m2), KIRA_MONITORS_OK, "add m2");
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "arrange right");

    /* Hit-testing boundaries */
    uint32_t hit = 0U;
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 0, 0, &hit), KIRA_MONITORS_OK, "hit (0,0)");
    EXPECT_EQ_U32(hit, 1U, "top-left is m1");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 1919, 1079, &hit), KIRA_MONITORS_OK, "hit m1 bottom-right");
    EXPECT_EQ_U32(hit, 1U, "(1919,1079) is m1");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 1920, 0, &hit), KIRA_MONITORS_OK, "hit m2 top-left");
    EXPECT_EQ_U32(hit, 2U, "(1920,0) crosses into m2");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 3199, 719, &hit), KIRA_MONITORS_OK, "hit m2 bottom-right");
    EXPECT_EQ_U32(hit, 2U, "(3199,719) is m2");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, 1920, 720, &hit), KIRA_MONITORS_ERR_NOT_FOUND,
                  "notch (1920,720) is outside all monitors");
    EXPECT_EQ_INT(kira_monitors_hit_test(&mgr, -1, 500, &hit), KIRA_MONITORS_ERR_NOT_FOUND,
                  "(-1,500) is outside all monitors");

    /* Cursor clamping: inside monitor stays unchanged */
    int32_t cx = 0;
    int32_t cy = 0;
    uint32_t cid = 0U;
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 2100, 300, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp inside m2");
    EXPECT_EQ_INT(cx, 2100, "inside x unchanged");
    EXPECT_EQ_INT(cy, 300, "inside y unchanged");
    EXPECT_EQ_U32(cid, 2U, "inside monitor is m2");

    /* Beyond outer left edge -> clamps to m1 x=0 */
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, -200, 500, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp left edge");
    EXPECT_EQ_INT(cx, 0, "clamped to x=0");
    EXPECT_EQ_INT(cy, 500, "y preserved");
    EXPECT_EQ_U32(cid, 1U, "clamped to m1");

    /* Beyond outer right edge -> clamps to m2 x=3199 */
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 4000, 400, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp right edge");
    EXPECT_EQ_INT(cx, 3199, "clamped to x=3199");
    EXPECT_EQ_INT(cy, 400, "y preserved");
    EXPECT_EQ_U32(cid, 2U, "clamped to m2");

    /* Dead-zone notch near m1's right wall (1950, 900) -> clamps to m1 (1919, 900) */
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 1950, 900, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp notch near m1");
    EXPECT_EQ_INT(cx, 1919, "notch near m1 clamps x to 1919");
    EXPECT_EQ_INT(cy, 900, "notch near m1 preserves y=900");
    EXPECT_EQ_U32(cid, 1U, "notch near m1 belongs to m1");

    /* Dead-zone notch near m2's bottom wall (2200, 750) -> clamps to m2 (2200, 719) */
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 2200, 750, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp notch near m2");
    EXPECT_EQ_INT(cx, 2200, "notch near m2 preserves x=2200");
    EXPECT_EQ_INT(cy, 719, "notch near m2 clamps y to 719");
    EXPECT_EQ_U32(cid, 2U, "notch near m2 belongs to m2");

    /* Negative-coordinate clamping in EXTEND_ABOVE */
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_ABOVE), KIRA_MONITORS_OK, "EXTEND_ABOVE");
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 600, -1000, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "clamp above top monitor");
    EXPECT_EQ_INT(cx, 600, "above clamp preserves x=600");
    EXPECT_EQ_INT(cy, -720, "above clamp hits top edge y=-720");
    EXPECT_EQ_U32(cid, 2U, "above clamp belongs to m2");

    /* Crossing from m1 upward into m2 at (600, -1) hits m2 seamlessly */
    EXPECT_EQ_INT(kira_monitors_clamp_cursor(&mgr, 600, -1, &cx, &cy, &cid),
                  KIRA_MONITORS_OK, "cross upward into m2");
    EXPECT_EQ_INT(cx, 600, "cross x=600");
    EXPECT_EQ_INT(cy, -1, "cross y=-1");
    EXPECT_EQ_U32(cid, 2U, "crossed into m2");
}

static void test_window_target_scale_120_cross_dpi_and_clamping(void) {
    kira_monitors_t mgr;
    uint32_t scale_120 = 0U;
    uint32_t mon_idx = 99U;

    /* Validation & empty checks */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(NULL, 0, 0, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_ERR_INVALID, "target_scale_120 rejects NULL mgr");
    EXPECT_EQ_INT(kira_monitors_init(&mgr), KIRA_MONITORS_OK, "init");
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 0, 0, 800, 600, NULL, &mon_idx),
                  KIRA_MONITORS_ERR_INVALID, "target_scale_120 rejects NULL out_scale_120");
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 0, 0, 0, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_ERR_INVALID, "target_scale_120 rejects win_w <= 0");
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 0, 0, 800, -10, &scale_120, &mon_idx),
                  KIRA_MONITORS_ERR_INVALID, "target_scale_120 rejects win_h <= 0");
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 0, 0, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_ERR_EMPTY, "target_scale_120 returns ERR_EMPTY when no monitors");

    /* Three active monitors with distinct DPIs + one inactive monitor:
     * idx 0: eDP-1  3840x2160 @ 200% (primary) -> logical 1920x1080 at [0, 1920)      -> 240/120
     * idx 1: DP-1   2560x1440 @ 125%           -> logical 2048x1152 at [1920, 3968)   -> 150/120
     * idx 2: HDMI-1 1920x1080 @ 150%           -> logical 1280x720  at [3968, 5248)   -> 180/120
     * idx 3: DP-2   3840x2160 @ 300% (inactive) -> ignored */
    kira_monitor_spec_t m0 = make_spec(1U, "eDP-1", 3840U, 2160U, 60U, 200U, true, true);
    kira_monitor_spec_t m1 = make_spec(2U, "DP-1", 2560U, 1440U, 144U, 125U, false, true);
    kira_monitor_spec_t m2 = make_spec(3U, "HDMI-1", 1920U, 1080U, 60U, 150U, false, true);
    kira_monitor_spec_t m3 = make_spec(4U, "DP-2", 3840U, 2160U, 60U, 300U, false, false);
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m0), KIRA_MONITORS_OK, "add m0 4K@200%");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m1), KIRA_MONITORS_OK, "add m1 QHD@125%");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m2), KIRA_MONITORS_OK, "add m2 FHD@150%");
    EXPECT_EQ_INT(kira_monitors_add(&mgr, &m3), KIRA_MONITORS_OK, "add inactive m3");
    EXPECT_EQ_INT(kira_monitors_arrange(&mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "arrange right");

    /* 1. Window wholly on primary eDP-1 (200% -> 240) */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 100, 100, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "window wholly on idx 0");
    EXPECT_EQ_U32(scale_120, 240U, "200% -> 240/120");
    EXPECT_EQ_U32(mon_idx, 0U, "monitor index 0");

    /* 2. Window straddling idx 0 / idx 1 with 55% area on idx 0 (440px vs 360px) */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 1480, 100, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "straddle majority on idx 0");
    EXPECT_EQ_U32(scale_120, 240U, "majority on idx 0 stays 240/120");
    EXPECT_EQ_U32(mon_idx, 0U, "majority monitor index 0");

    /* 3. Exact 50/50 straddle (400px on primary idx 0, 400px on idx 1) prefers primary */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 1520, 100, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "50/50 tie straddle");
    EXPECT_EQ_U32(scale_120, 240U, "tie prefers primary idx 0 (240/120)");
    EXPECT_EQ_U32(mon_idx, 0U, "tie monitor index 0");

    /* 4. Window dragged past midpoint onto idx 1 (399px on idx 0, 401px on idx 1) -> migrates to 125% */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 1521, 100, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "migrated past midpoint to idx 1");
    EXPECT_EQ_U32(scale_120, 150U, "125% -> 150/120");
    EXPECT_EQ_U32(mon_idx, 1U, "migrated monitor index 1");

    /* 5. Window dragged across idx 1 / idx 2 boundary into idx 2 (150% -> 180) */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 3700, 50, 800, 600, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "migrated to idx 2");
    EXPECT_EQ_U32(scale_120, 180U, "150% -> 180/120");
    EXPECT_EQ_U32(mon_idx, 2U, "migrated monitor index 2");

    /* 6. Optional out_monitor_idx == NULL works cleanly */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, 4100, 50, 400, 300, &scale_120, NULL),
                  KIRA_MONITORS_OK, "NULL out_monitor_idx accepted");
    EXPECT_EQ_U32(scale_120, 180U, "scale still 180/120 with NULL out_monitor_idx");

    /* 7. Off-screen window with 0 overlap falls back to active primary monitor */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, -5000, -5000, 400, 300, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "off-screen window falls back to primary");
    EXPECT_EQ_U32(scale_120, 240U, "off-screen fallback returns primary scale 240/120");
    EXPECT_EQ_U32(mon_idx, 0U, "off-screen fallback returns primary index 0");

    /* 8. Scale clamping: low scale (50% -> raw 60) clamps to 120; 400% -> 480; >400% clamps to 480 */
    kira_monitors_t clamp_mgr;
    EXPECT_EQ_INT(kira_monitors_init(&clamp_mgr), KIRA_MONITORS_OK, "init clamp_mgr");
    kira_monitor_spec_t low_m = make_spec(10U, "LOW-1", 1920U, 1080U, 60U, 50U, true, true);
    kira_monitor_spec_t hi_m = make_spec(11U, "HI-1", 3840U, 2160U, 60U, 400U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&clamp_mgr, &low_m), KIRA_MONITORS_OK, "add 50% monitor");
    EXPECT_EQ_INT(kira_monitors_add(&clamp_mgr, &hi_m), KIRA_MONITORS_OK, "add 400% monitor");
    EXPECT_EQ_INT(kira_monitors_arrange(&clamp_mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "arrange clamp_mgr");

    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&clamp_mgr, 100, 100, 500, 400, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "50% monitor query");
    EXPECT_EQ_U32(scale_120, 120U, "50% clamped up to 120/120 (1.0x)");
    EXPECT_EQ_U32(mon_idx, 0U, "50% monitor idx 0");

    /* low_m logical width is 3840 (1920 @ 50%), so hi_m starts at x=3840 */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&clamp_mgr, 3900, 50, 500, 400, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "400% monitor query");
    EXPECT_EQ_U32(scale_120, 480U, "400% -> 480/120 (4.0x)");
    EXPECT_EQ_U32(mon_idx, 1U, "400% monitor idx 1");

    /* Defensive upper/lower clamp against out-of-range struct values */
    clamp_mgr.monitors[1].scale_pct = 650U;
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&clamp_mgr, 3900, 50, 500, 400, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "650% defensive clamp query");
    EXPECT_EQ_U32(scale_120, 480U, "650% clamped down to 480/120 (4.0x)");

    clamp_mgr.monitors[0].scale_pct = 0U;
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&clamp_mgr, 100, 100, 500, 400, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "0% defensive clamp query");
    EXPECT_EQ_U32(scale_120, 120U, "0% clamped up to 120/120 (1.0x)");

    /* 9. Overflow-safe 64-bit area arithmetic (> 2^32 overlap area) */
    kira_monitors_t big_mgr;
    EXPECT_EQ_INT(kira_monitors_init(&big_mgr), KIRA_MONITORS_OK, "init big_mgr");
    kira_monitor_spec_t b0 = make_spec(20U, "BIG-0", 100000U, 100000U, 60U, 100U, true, true);
    kira_monitor_spec_t b1 = make_spec(21U, "BIG-1", 100000U, 100000U, 60U, 200U, false, true);
    EXPECT_EQ_INT(kira_monitors_add(&big_mgr, &b0), KIRA_MONITORS_OK, "add b0");
    EXPECT_EQ_INT(kira_monitors_add(&big_mgr, &b1), KIRA_MONITORS_OK, "add b1");
    EXPECT_EQ_INT(kira_monitors_arrange(&big_mgr, EXTEND_RIGHT), KIRA_MONITORS_OK, "arrange big_mgr");
    /* b0: [0, 100000) x [0, 100000) @ 100%
     * b1: [100000, 150000) x [0, 50000) @ 200% (logical 50000x50000)
     * Window [80000, 150000) x [0, 50000):
     *   overlap b0 = 20000 * 50000 = 1,000,000,000
     *   overlap b1 = 50000 * 50000 = 2,500,000,000
     * Window [0, 150000) x [0, 100000):
     *   overlap b0 = 100000 * 100000 = 10,000,000,000 (> UINT32_MAX, would wrap to 1,410,065,408 in 32-bit!)
     *   overlap b1 = 50000 * 50000   = 2,500,000,000 */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&big_mgr, 0, 0, 150000, 100000, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "64-bit area > UINT32_MAX query");
    EXPECT_EQ_U32(scale_120, 120U, "64-bit overlap picks b0 (10e9 > 2.5e9)");
    EXPECT_EQ_U32(mon_idx, 0U, "64-bit overlap monitor index 0");

    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&big_mgr, 80000, 0, 70000, 50000, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "64-bit area favors b1");
    EXPECT_EQ_U32(scale_120, 240U, "64-bit overlap picks b1 (2.5e9 > 1.0e9)");
    EXPECT_EQ_U32(mon_idx, 1U, "64-bit overlap monitor index 1");

    /* 10. Extreme signed int32 coordinates near INT32_MIN / INT32_MAX do not UB-overflow */
    EXPECT_EQ_INT(kira_monitors_window_target_scale_120(&mgr, INT32_MAX - 10, INT32_MAX - 10, 1000, 1000, &scale_120, &mon_idx),
                  KIRA_MONITORS_OK, "INT32_MAX boundary safe");
    EXPECT_EQ_U32(scale_120, 240U, "INT32_MAX off-screen falls back to primary 240/120");
    EXPECT_EQ_U32(mon_idx, 0U, "INT32_MAX fallback idx 0");
}

int main(void) {
    test_init_and_validation();
    test_capacity_and_primary_lifecycle();
    test_dpi_scaling_and_conversions();
    test_all_four_layout_modes_and_bbox();
    test_hit_test_and_cursor_clamping();
    test_window_target_scale_120_cross_dpi_and_clamping();

    printf("test_monitors: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
