/*
 * KiraOS v2.2.0 Zero-Copy DMA-BUF / DRM FourCC Pixel Format & Multi-Plane
 * GPU Buffer Layout Calculator Test Suite
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_dmabuf.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_checks_run    = 0;
static int g_checks_failed = 0;

static void check(const char *label, int cond) {
    g_checks_run++;
    if (!cond) {
        g_checks_failed++;
        fprintf(stderr, "FAIL: %s\n", label);
    }
}

static void test_fourcc_codes_and_formatting(void) {
    char buf[KIRA_DMABUF_FOURCC_STR_SIZE];

    check("XRGB8888 FourCC string is XR24",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_XRGB8888, buf, sizeof(buf)) == buf &&
          strcmp(buf, "XR24") == 0);
    check("ARGB8888 FourCC string is AR24",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_ARGB8888, buf, sizeof(buf)) == buf &&
          strcmp(buf, "AR24") == 0);
    check("RGB565 FourCC string is RG16",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_RGB565, buf, sizeof(buf)) == buf &&
          strcmp(buf, "RG16") == 0);
    check("ABGR2101010 FourCC string is AB30",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_ABGR2101010, buf, sizeof(buf)) == buf &&
          strcmp(buf, "AB30") == 0);
    check("NV12 FourCC string is NV12",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_NV12, buf, sizeof(buf)) == buf &&
          strcmp(buf, "NV12") == 0);
    check("P010 FourCC string is P010",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_P010, buf, sizeof(buf)) == buf &&
          strcmp(buf, "P010") == 0);
    check("YUV420 FourCC string is YU12",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_YUV420, buf, sizeof(buf)) == buf &&
          strcmp(buf, "YU12") == 0);

    /* Non-printable bytes sanitized to '?' */
    uint32_t bad_cc = KIRA_DMABUF_FOURCC(0x01, 'A', 0x7F, 'Z');
    check("non-printable FourCC bytes become '?'",
          kira_dmabuf_fourcc_str(bad_cc, buf, sizeof(buf)) == buf &&
          strcmp(buf, "?A?Z") == 0);

    /* Invalid buffer arguments */
    check("fourcc_str rejects NULL buf",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_NV12, NULL, 8U) == NULL);
    check("fourcc_str rejects short buf (<5)",
          kira_dmabuf_fourcc_str(KIRA_DMABUF_FORMAT_NV12, buf, 4U) == NULL);

    /* Modifier names */
    check("modifier name LINEAR",
          strcmp(kira_dmabuf_modifier_name(KIRA_DMABUF_MOD_LINEAR), "LINEAR") == 0);
    check("modifier name I915_X_TILED",
          strcmp(kira_dmabuf_modifier_name(KIRA_DMABUF_MOD_I915_X_TILED), "I915_X_TILED") == 0);
    check("modifier name I915_Y_TILED",
          strcmp(kira_dmabuf_modifier_name(KIRA_DMABUF_MOD_I915_Y_TILED), "I915_Y_TILED") == 0);
    check("modifier name AMD_DCC",
          strcmp(kira_dmabuf_modifier_name(KIRA_DMABUF_MOD_AMD_DCC), "AMD_DCC") == 0);
    check("modifier name ARM_AFBC",
          strcmp(kira_dmabuf_modifier_name(KIRA_DMABUF_MOD_ARM_AFBC), "ARM_AFBC") == 0);
}

static void test_packed_rgb_layouts(void) {
    kira_dmabuf_layout_t layout;

    /* 1920x1080 XRGB8888 LINEAR, 256-byte stride alignment */
    check("1080p XRGB8888 LINEAR 256B align succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1920U, 1080U, 256U, &layout) == KIRA_DMABUF_OK);
    check("1080p XRGB8888 has 1 plane", layout.num_planes == 1U);
    check("1080p XRGB8888 pitch is 7680 (1920*4 aligned to 256)",
          layout.planes[0].pitch == 7680U);
    check("1080p XRGB8888 offset is 0", layout.planes[0].offset == 0ULL);
    check("1080p XRGB8888 total_size is 7680*1080",
          layout.total_size == 7680ULL * 1080ULL);
    check("1080p XRGB8888 alloc_size is 4K aligned",
          (layout.alloc_size % KIRA_DMABUF_PAGE_SIZE) == 0ULL &&
          layout.alloc_size >= layout.total_size);
    check("1080p XRGB8888 export validation succeeds",
          kira_dmabuf_validate_export(&layout, layout.alloc_size));

    /* Odd dimensions allowed for packed RGB (non-subsampled) */
    check("1365x767 RGB565 LINEAR 64B align succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_RGB565,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1365U, 767U, 64U, &layout) == KIRA_DMABUF_OK);
    /* 1365 * 2 = 2730 -> aligned up to 64 = 2752 */
    check("1365x767 RGB565 pitch rounds up to 2752",
          layout.planes[0].pitch == 2752U);
    check("1365x767 RGB565 total_size is 2752*767",
          layout.total_size == 2752ULL * 767ULL);

    /* 4K ABGR2101010 HDR with AMD_DCC */
    check("4K ABGR2101010 AMD_DCC 64B req succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_ABGR2101010,
                                  KIRA_DMABUF_MOD_AMD_DCC,
                                  3840U, 2160U, 64U, &layout) == KIRA_DMABUF_OK);
    check("AMD_DCC enforces min 256B effective stride align",
          layout.effective_align == 256U);
    check("4K ABGR2101010 pitch is 15360", layout.planes[0].pitch == 15360U);
    check("4K ABGR2101010 aligned_height is 2160 (multiple of 16)",
          layout.planes[0].aligned_height == 2160U);
    check("4K ABGR2101010 AMD_DCC is scanout compatible",
          layout.scanout_compatible);
}

static void test_multiplane_yuv_layouts(void) {
    kira_dmabuf_layout_t layout;

    /* 1920x1080 NV12 LINEAR with 64-byte stride align */
    check("1080p NV12 LINEAR 64B align succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_NV12,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1920U, 1080U, 64U, &layout) == KIRA_DMABUF_OK);
    check("NV12 has 2 planes", layout.num_planes == 2U);
    check("NV12 plane 0 (Y) is 1920x1080 pitch 1920 offset 0",
          layout.planes[0].width == 1920U &&
          layout.planes[0].height == 1080U &&
          layout.planes[0].pitch == 1920U &&
          layout.planes[0].offset == 0ULL &&
          layout.planes[0].size == 1920ULL * 1080ULL);
    check("NV12 plane 1 (UV) is 960x540 cpp=2 pitch 1920",
          layout.planes[1].width == 960U &&
          layout.planes[1].height == 540U &&
          layout.planes[1].cpp == 2U &&
          layout.planes[1].pitch == 1920U &&
          layout.planes[1].offset == 1920ULL * 1080ULL &&
          layout.planes[1].size == 1920ULL * 540ULL);
    check("NV12 total_size is 3110400", layout.total_size == 3110400ULL);
    check("NV12 export validation passes",
          kira_dmabuf_validate_export(&layout, layout.alloc_size));

    /* 1280x720 P010 LINEAR with 256-byte stride align */
    check("720p P010 LINEAR 256B align succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_P010,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1280U, 720U, 256U, &layout) == KIRA_DMABUF_OK);
    check("P010 has 2 planes", layout.num_planes == 2U);
    /* Y: 1280*2 = 2560 (already multiple of 256), UV: 640*4 = 2560 */
    check("P010 Y pitch is 2560, UV pitch is 2560",
          layout.planes[0].pitch == 2560U &&
          layout.planes[1].pitch == 2560U);
    check("P010 total_size is 2560*720 + 2560*360",
          layout.total_size == (2560ULL * 720ULL) + (2560ULL * 360ULL));

    /* 640x480 YUV420 (3 planes) LINEAR with 256-byte stride align */
    check("VGA YUV420 LINEAR 256B align succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_YUV420,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  640U, 480U, 256U, &layout) == KIRA_DMABUF_OK);
    check("YUV420 has 3 planes", layout.num_planes == 3U);
    /* Y: 640 -> 768; U/V: 320 -> 512 */
    check("YUV420 Y pitch 768, U pitch 512, V pitch 512",
          layout.planes[0].pitch == 768U &&
          layout.planes[1].pitch == 512U &&
          layout.planes[2].pitch == 512U);
    check("YUV420 plane offsets are sequential and aligned",
          layout.planes[0].offset == 0ULL &&
          layout.planes[1].offset == 768ULL * 480ULL &&
          layout.planes[2].offset == (768ULL * 480ULL) + (512ULL * 240ULL));
    check("YUV420 total_size matches sum of 3 planes",
          layout.total_size ==
              (768ULL * 480ULL) + (512ULL * 240ULL) + (512ULL * 240ULL));
    check("YUV420 export rejects undersized backing",
          !kira_dmabuf_validate_export(&layout, layout.total_size - 1ULL));
}

static void test_tiling_modifiers_and_scanout(void) {
    kira_dmabuf_layout_t layout;

    /* Intel X-tiled: 512B x 8 lines */
    check("100x10 ARGB8888 I915_X_TILED succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_ARGB8888,
                                  KIRA_DMABUF_MOD_I915_X_TILED,
                                  100U, 10U, 64U, &layout) == KIRA_DMABUF_OK);
    check("I915_X_TILED aligns pitch to 512B", layout.planes[0].pitch == 512U);
    check("I915_X_TILED aligns height 10 -> 16", layout.planes[0].aligned_height == 16U);
    check("I915_X_TILED size is 512*16", layout.total_size == 512ULL * 16ULL);

    /* Intel Y-tiled: 128B x 32 lines */
    check("100x10 NV12 I915_Y_TILED succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_NV12,
                                  KIRA_DMABUF_MOD_I915_Y_TILED,
                                  100U, 10U, 64U, &layout) == KIRA_DMABUF_OK);
    check("I915_Y_TILED aligns Y pitch 100 -> 128", layout.planes[0].pitch == 128U);
    check("I915_Y_TILED aligns Y height 10 -> 32", layout.planes[0].aligned_height == 32U);
    check("I915_Y_TILED aligns UV height 5 -> 32", layout.planes[1].aligned_height == 32U);

    /* ARM AFBC: 64B x 16 lines */
    check("1920x1080 NV12 ARM_AFBC succeeds",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_NV12,
                                  KIRA_DMABUF_MOD_ARM_AFBC,
                                  1920U, 1080U, 64U, &layout) == KIRA_DMABUF_OK);
    /* 1080 -> 1088 (multiple of 16), 540 -> 544 (multiple of 16) */
    check("ARM_AFBC aligns Y height 1080 -> 1088", layout.planes[0].aligned_height == 1088U);
    check("ARM_AFBC aligns UV height 540 -> 544", layout.planes[1].aligned_height == 544U);

    /* Scanout compatibility matrix */
    check("scanout LINEAR + XRGB8888 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_XRGB8888, KIRA_DMABUF_MOD_LINEAR));
    check("scanout LINEAR + YUV420 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_YUV420, KIRA_DMABUF_MOD_LINEAR));
    check("scanout I915_X_TILED + XRGB8888 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_XRGB8888, KIRA_DMABUF_MOD_I915_X_TILED));
    check("scanout I915_X_TILED + NV12 = false",
          !kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_NV12, KIRA_DMABUF_MOD_I915_X_TILED));
    check("scanout I915_Y_TILED + NV12 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_NV12, KIRA_DMABUF_MOD_I915_Y_TILED));
    check("scanout I915_Y_TILED + YUV420 = false",
          !kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_YUV420, KIRA_DMABUF_MOD_I915_Y_TILED));
    check("scanout AMD_DCC + ARGB8888 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_ARGB8888, KIRA_DMABUF_MOD_AMD_DCC));
    check("scanout AMD_DCC + RGB565 = false",
          !kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_RGB565, KIRA_DMABUF_MOD_AMD_DCC));
    check("scanout ARM_AFBC + P010 = true",
          kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_P010, KIRA_DMABUF_MOD_ARM_AFBC));
    check("scanout ARM_AFBC + YUV420 = false",
          !kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_YUV420, KIRA_DMABUF_MOD_ARM_AFBC));
    check("scanout INVALID modifier = false",
          !kira_dmabuf_is_scanout_compatible(KIRA_DMABUF_FORMAT_XRGB8888, KIRA_DMABUF_MOD_INVALID));
}

static void test_validation_and_overflow(void) {
    kira_dmabuf_layout_t      layout;
    kira_dmabuf_format_info_t info;

    check("rejects NULL layout",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  64U, 64U, 64U, NULL) == KIRA_DMABUF_ERR_ARGS);
    check("rejects unknown FourCC",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FOURCC('B', 'A', 'D', '0'),
                                  KIRA_DMABUF_MOD_LINEAR,
                                  64U, 64U, 64U, &layout) == KIRA_DMABUF_ERR_FORMAT);
    check("rejects invalid modifier",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_INVALID,
                                  64U, 64U, 64U, &layout) == KIRA_DMABUF_ERR_MODIFIER);
    check("rejects zero width",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  0U, 64U, 64U, &layout) == KIRA_DMABUF_ERR_DIMENSION);
    check("rejects zero height",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  64U, 0U, 64U, &layout) == KIRA_DMABUF_ERR_DIMENSION);
    check("rejects zero stride_align",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  64U, 64U, 0U, &layout) == KIRA_DMABUF_ERR_ALIGN);
    check("rejects non-power-of-two stride_align (96)",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  64U, 64U, 96U, &layout) == KIRA_DMABUF_ERR_ALIGN);

    /* Odd dimensions rejected for 4:2:0 subsampled formats */
    check("rejects odd width for NV12",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_NV12,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1921U, 1080U, 64U, &layout) == KIRA_DMABUF_ERR_SUBSAMPLE);
    check("rejects odd height for P010",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_P010,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  1280U, 721U, 64U, &layout) == KIRA_DMABUF_ERR_SUBSAMPLE);
    check("rejects odd width and height for YUV420",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_YUV420,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  639U, 479U, 64U, &layout) == KIRA_DMABUF_ERR_SUBSAMPLE);

    /* Pitch uint32_t overflow: 0x40000000 * 4 == 0x100000000 > UINT32_MAX */
    check("rejects pitch overflow on XRGB8888",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  0x40000000U, 16U, 64U, &layout) == KIRA_DMABUF_ERR_OVERFLOW);

    /* Pitch alignment wrap-around overflow */
    check("rejects pitch alignment overflow near UINT32_MAX",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_LINEAR,
                                  0x3FFFFFFFU, 16U, 256U, &layout) == KIRA_DMABUF_ERR_OVERFLOW);

    /* Height tile-alignment wrap-around overflow */
    check("rejects height alignment overflow near UINT32_MAX",
          kira_dmabuf_calc_layout(KIRA_DMABUF_FORMAT_XRGB8888,
                                  KIRA_DMABUF_MOD_I915_Y_TILED,
                                  64U, UINT32_MAX, 64U, &layout) == KIRA_DMABUF_ERR_OVERFLOW);

    /* Format info lookup */
    check("get_format_info succeeds for P010",
          kira_dmabuf_get_format_info(KIRA_DMABUF_FORMAT_P010, &info) == KIRA_DMABUF_OK &&
          info.num_planes == 2U && info.hsub == 2U && info.vsub == 2U &&
          info.bits_per_pixel == 24U && info.is_yuv && !info.has_alpha);
    check("get_format_info rejects NULL",
          kira_dmabuf_get_format_info(KIRA_DMABUF_FORMAT_P010, NULL) == KIRA_DMABUF_ERR_ARGS);
}

int main(void) {
    test_fourcc_codes_and_formatting();
    test_packed_rgb_layouts();
    test_multiplane_yuv_layouts();
    test_tiling_modifiers_and_scanout();
    test_validation_and_overflow();

    if (g_checks_failed > 0) {
        fprintf(stderr, "FAIL: test_dmabuf (%d/%d checks failed)\n",
                g_checks_failed, g_checks_run);
        return 1;
    }

    printf("PASS: test_dmabuf (%d/%d checks passed)\n",
           g_checks_run, g_checks_run);
    return 0;
}
