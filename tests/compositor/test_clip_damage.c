#include "kira_clip_damage.h"

#include <stdint.h>
#include <stdio.h>

static int test_empty_invalid_overflow(void) {
    kira_cd_region_t reg;
    if (kira_cd_init(NULL, 100, 100)) {
        fprintf(stderr, "test_clip_damage: init(NULL) should fail\n");
        return 1;
    }
    if (kira_cd_init(&reg, -1, 100) || kira_cd_init(&reg, 100, -1)) {
        fprintf(stderr, "test_clip_damage: negative viewport should fail\n");
        return 2;
    }
    if (!kira_cd_init(&reg, 1920, 1080)) {
        fprintf(stderr, "test_clip_damage: valid init failed\n");
        return 3;
    }

    /* Empty / zero / negative sizes */
    if (kira_cd_add_damage(&reg, (kira_cd_rect_t){0, 0, 0, 100}) ||
        kira_cd_add_damage(&reg, (kira_cd_rect_t){0, 0, 100, 0}) ||
        kira_cd_add_damage(&reg, (kira_cd_rect_t){10, 10, -20, 20}) ||
        kira_cd_add_damage(&reg, (kira_cd_rect_t){10, 10, 20, -20})) {
        fprintf(stderr, "test_clip_damage: empty/negative rect should be rejected\n");
        return 4;
    }

    /* Completely outside viewport */
    if (kira_cd_add_damage(&reg, (kira_cd_rect_t){1920, 0, 50, 50}) ||
        kira_cd_add_damage(&reg, (kira_cd_rect_t){-100, -100, 100, 100})) {
        fprintf(stderr, "test_clip_damage: out-of-viewport rect should be rejected\n");
        return 5;
    }

    /* Signed 32-bit overflow edge cases */
    if (kira_cd_add_damage(&reg, (kira_cd_rect_t){INT32_MIN, 0, INT32_MAX, 100})) {
        fprintf(stderr, "test_clip_damage: INT32_MIN + INT32_MAX is still < 0\n");
        return 6;
    }
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){1900, 1060, INT32_MAX, INT32_MAX})) {
        fprintf(stderr, "test_clip_damage: INT32_MAX extent should clamp cleanly\n");
        return 7;
    }
    if (reg.count != 1u || kira_cd_dirty_area_px(&reg) != 400u) {
        fprintf(stderr, "test_clip_damage: clamped overflow area mismatch\n");
        return 8;
    }
    kira_cd_rect_t bb = kira_cd_bounding_box(&reg);
    if (bb.x != 1900 || bb.y != 1060 || bb.w != 20 || bb.h != 20) {
        fprintf(stderr, "test_clip_damage: clamped overflow bbox mismatch\n");
        return 9;
    }
    return 0;
}

static int test_coalescing_and_capacity(void) {
    kira_cd_region_t reg;
    if (!kira_cd_init(&reg, 1000, 1000)) {
        return 10;
    }

    /* Overlapping rects merge to bounding union */
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){10, 10, 50, 50}) ||
        !kira_cd_add_damage(&reg, (kira_cd_rect_t){40, 40, 50, 50})) {
        return 11;
    }
    if (reg.count != 1u || kira_cd_dirty_area_px(&reg) != 6400u) {
        fprintf(stderr, "test_clip_damage: overlap coalesce failed\n");
        return 12;
    }

    /* Exact adjacent vertical merge */
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){10, 90, 80, 20})) {
        return 13;
    }
    if (reg.count != 1u || kira_cd_dirty_area_px(&reg) != 8000u) {
        fprintf(stderr, "test_clip_damage: vertical adjacent coalesce failed\n");
        return 14;
    }

    /* Capacity bound: add 24 disjoint rects and verify <= KIRA_CD_MAX_RECTS */
    if (!kira_cd_init(&reg, 1000, 1000)) {
        return 15;
    }
    for (int32_t i = 0; i < 24; ++i) {
        int32_t x = (i % 6) * 100;
        int32_t y = (i / 6) * 100;
        if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){x, y, 20, 20})) {
            return 16;
        }
    }
    if (reg.count == 0u || reg.count > KIRA_CD_MAX_RECTS) {
        fprintf(stderr, "test_clip_damage: capacity bound violated (%zu)\n", reg.count);
        return 17;
    }
    /* Conservative coverage: area must be >= 24 * 400 = 9600 */
    if (kira_cd_dirty_area_px(&reg) < 9600u) {
        fprintf(stderr, "test_clip_damage: capacity reduction lost damaged pixels\n");
        return 18;
    }
    return 0;
}

static int test_occlusion_culling(void) {
    kira_cd_region_t reg;
    if (!kira_cd_init(&reg, 800, 600)) {
        return 20;
    }

    /* Full 400x400 damage at (100, 100) */
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){100, 100, 400, 400})) {
        return 21;
    }

    /* Center-hole occlusion: 200x200 opaque window centered at (200, 200) -> 4 strips */
    kira_cd_surface_t center_occ = {
        .rect = {200, 200, 200, 200},
        .z_order = 10,
        .surface_id = 101u,
        .opaque = true,
        .visible = true,
    };
    size_t rem = kira_cd_cull_occluded(&reg, 5, &center_occ, 1u);
    /* 160000 - 40000 = 120000 px remaining across 4 disjoint strips */
    if (rem != 4u || kira_cd_dirty_area_px(&reg) != 120000u) {
        fprintf(stderr, "test_clip_damage: center-hole occlusion failed (rem=%zu, area=%llu)\n",
                rem, (unsigned long long)kira_cd_dirty_area_px(&reg));
        return 22;
    }

    /* Non-occluding surfaces: transparent, hidden, lower-Z, equal-Z */
    kira_cd_surface_t non_occluders[4] = {
        {{0, 0, 800, 600}, 50, 201u, false, true},  /* transparent */
        {{0, 0, 800, 600}, 50, 202u, true, false},  /* hidden */
        {{0, 0, 800, 600}, 2,  203u, true, true},   /* lower-Z */
        {{0, 0, 800, 600}, 5,  204u, true, true},   /* equal-Z */
    };
    rem = kira_cd_cull_occluded(&reg, 5, non_occluders, 4u);
    if (rem != 4u || kira_cd_dirty_area_px(&reg) != 120000u) {
        fprintf(stderr, "test_clip_damage: non-occluding surfaces wrongly culled\n");
        return 23;
    }

    /* Two side-by-side higher-Z opaque windows completely cover remaining damage */
    kira_cd_surface_t full_cover[2] = {
        {{100, 100, 200, 400}, 12, 301u, true, true},
        {{300, 100, 200, 400}, 13, 302u, true, true},
    };
    rem = kira_cd_cull_occluded(&reg, 5, full_cover, 2u);
    if (rem != 0u || kira_cd_dirty_area_px(&reg) != 0u) {
        fprintf(stderr, "test_clip_damage: multi-surface full occlusion failed\n");
        return 24;
    }
    kira_cd_rect_t empty_bb = kira_cd_bounding_box(&reg);
    if (empty_bb.x != 0 || empty_bb.y != 0 || empty_bb.w != 0 || empty_bb.h != 0) {
        fprintf(stderr, "test_clip_damage: empty bbox after full occlusion failed\n");
        return 25;
    }
    return 0;
}

int main(void) {
    if (kira_clip_damage_selftest() != 0) {
        fprintf(stderr, "test_clip_damage: selftest failed\n");
        return 1;
    }
    int rc = test_empty_invalid_overflow();
    if (rc != 0) {
        return rc;
    }
    rc = test_coalescing_and_capacity();
    if (rc != 0) {
        return rc;
    }
    rc = test_occlusion_culling();
    if (rc != 0) {
        return rc;
    }
    printf("test_clip_damage: PASS (overflow-clamp + coalesce + capacity + occlusion + selftest)\n");
    return 0;
}
