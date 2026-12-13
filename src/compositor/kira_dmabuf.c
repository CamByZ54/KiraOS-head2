/*
 * KiraOS v2.2.0 Zero-Copy DMA-BUF / DRM FourCC Pixel Format & Multi-Plane
 * GPU Buffer Layout Calculator
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_dmabuf.h"

#include <limits.h>
#include <string.h>

/* Supported DRM FourCC format table */
static const kira_dmabuf_format_info_t g_format_table[] = {
    {
        .fourcc         = KIRA_DMABUF_FORMAT_XRGB8888,
        .name           = "XRGB8888",
        .num_planes     = 1U,
        .hsub           = 1U,
        .vsub           = 1U,
        .bits_per_pixel = 32U,
        .cpp            = { 4U, 0U, 0U, 0U },
        .is_yuv         = false,
        .has_alpha      = false
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_ARGB8888,
        .name           = "ARGB8888",
        .num_planes     = 1U,
        .hsub           = 1U,
        .vsub           = 1U,
        .bits_per_pixel = 32U,
        .cpp            = { 4U, 0U, 0U, 0U },
        .is_yuv         = false,
        .has_alpha      = true
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_RGB565,
        .name           = "RGB565",
        .num_planes     = 1U,
        .hsub           = 1U,
        .vsub           = 1U,
        .bits_per_pixel = 16U,
        .cpp            = { 2U, 0U, 0U, 0U },
        .is_yuv         = false,
        .has_alpha      = false
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_ABGR2101010,
        .name           = "ABGR2101010",
        .num_planes     = 1U,
        .hsub           = 1U,
        .vsub           = 1U,
        .bits_per_pixel = 32U,
        .cpp            = { 4U, 0U, 0U, 0U },
        .is_yuv         = false,
        .has_alpha      = true
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_NV12,
        .name           = "NV12",
        .num_planes     = 2U,
        .hsub           = 2U,
        .vsub           = 2U,
        .bits_per_pixel = 12U,
        .cpp            = { 1U, 2U, 0U, 0U },
        .is_yuv         = true,
        .has_alpha      = false
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_P010,
        .name           = "P010",
        .num_planes     = 2U,
        .hsub           = 2U,
        .vsub           = 2U,
        .bits_per_pixel = 24U,
        .cpp            = { 2U, 4U, 0U, 0U },
        .is_yuv         = true,
        .has_alpha      = false
    },
    {
        .fourcc         = KIRA_DMABUF_FORMAT_YUV420,
        .name           = "YUV420",
        .num_planes     = 3U,
        .hsub           = 2U,
        .vsub           = 2U,
        .bits_per_pixel = 12U,
        .cpp            = { 1U, 1U, 1U, 0U },
        .is_yuv         = true,
        .has_alpha      = false
    }
};

static const size_t g_format_table_len =
    sizeof(g_format_table) / sizeof(g_format_table[0]);

static bool is_power_of_two_u32(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static bool align_up_u32(uint32_t value, uint32_t align, uint32_t *out) {
    uint32_t mask = align - 1U;
    if (value > UINT32_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

static bool align_up_u64(uint64_t value, uint64_t align, uint64_t *out) {
    uint64_t mask = align - 1ULL;
    if (value > UINT64_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

static const kira_dmabuf_format_info_t *find_format(uint32_t fourcc) {
    for (size_t i = 0; i < g_format_table_len; ++i) {
        if (g_format_table[i].fourcc == fourcc) {
            return &g_format_table[i];
        }
    }
    return NULL;
}

static bool get_modifier_constraints(
    uint64_t  modifier,
    uint32_t *min_stride_align,
    uint32_t *height_align)
{
    switch (modifier) {
        case KIRA_DMABUF_MOD_LINEAR:
            *min_stride_align = 1U;
            *height_align     = 1U;
            return true;
        case KIRA_DMABUF_MOD_I915_X_TILED:
            /* Intel X-tile: 512 bytes wide x 8 rows tall */
            *min_stride_align = 512U;
            *height_align     = 8U;
            return true;
        case KIRA_DMABUF_MOD_I915_Y_TILED:
            /* Intel Y-tile: 128 bytes wide x 32 rows tall */
            *min_stride_align = 128U;
            *height_align     = 32U;
            return true;
        case KIRA_DMABUF_MOD_AMD_DCC:
            /* AMD 64KB_S_X + DCC: 256-byte pitch alignment, 16-line tile */
            *min_stride_align = 256U;
            *height_align     = 16U;
            return true;
        case KIRA_DMABUF_MOD_ARM_AFBC:
            /* ARM AFBC 16x16 superblocks: 64-byte pitch, 16-line blocks */
            *min_stride_align = 64U;
            *height_align     = 16U;
            return true;
        default:
            return false;
    }
}

kira_dmabuf_status_t kira_dmabuf_get_format_info(
    uint32_t                   fourcc,
    kira_dmabuf_format_info_t *info)
{
    if (info == NULL) {
        return KIRA_DMABUF_ERR_ARGS;
    }
    const kira_dmabuf_format_info_t *found = find_format(fourcc);
    if (found == NULL) {
        return KIRA_DMABUF_ERR_FORMAT;
    }
    *info = *found;
    return KIRA_DMABUF_OK;
}

const char *kira_dmabuf_fourcc_str(uint32_t fourcc, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size < KIRA_DMABUF_FOURCC_STR_SIZE) {
        return NULL;
    }
    for (uint32_t i = 0; i < 4U; ++i) {
        unsigned char ch = (unsigned char)((fourcc >> (i * 8U)) & 0xFFU);
        buf[i] = (ch >= 0x20U && ch <= 0x7EU) ? (char)ch : '?';
    }
    buf[4] = '\0';
    return buf;
}

const char *kira_dmabuf_modifier_name(uint64_t modifier) {
    switch (modifier) {
        case KIRA_DMABUF_MOD_LINEAR:       return "LINEAR";
        case KIRA_DMABUF_MOD_I915_X_TILED: return "I915_X_TILED";
        case KIRA_DMABUF_MOD_I915_Y_TILED: return "I915_Y_TILED";
        case KIRA_DMABUF_MOD_AMD_DCC:      return "AMD_DCC";
        case KIRA_DMABUF_MOD_ARM_AFBC:     return "ARM_AFBC";
        case KIRA_DMABUF_MOD_INVALID:      return "INVALID";
        default:                           return "UNKNOWN";
    }
}

bool kira_dmabuf_is_scanout_compatible(uint32_t fourcc, uint64_t modifier) {
    const kira_dmabuf_format_info_t *fmt = find_format(fourcc);
    if (fmt == NULL) {
        return false;
    }

    switch (modifier) {
        case KIRA_DMABUF_MOD_LINEAR:
            /* Linear scanout supported for all registered DRM formats */
            return true;

        case KIRA_DMABUF_MOD_I915_X_TILED:
            /* Intel X-tiled scanout supports packed RGB formats only */
            return !fmt->is_yuv;

        case KIRA_DMABUF_MOD_I915_Y_TILED:
            /* Intel Gen9+ Y-tiled scanout supports packed RGB and 2-plane YUV */
            return !fmt->is_yuv || (fmt->num_planes == 2U);

        case KIRA_DMABUF_MOD_AMD_DCC:
            /* AMD DCN DCC scanout supports 32-bit packed RGB formats */
            return !fmt->is_yuv && (fmt->bits_per_pixel == 32U);

        case KIRA_DMABUF_MOD_ARM_AFBC:
            /* ARM AFBC scanout supports packed RGB and semi-planar YUV */
            return !fmt->is_yuv || (fmt->num_planes == 2U);

        default:
            return false;
    }
}

kira_dmabuf_status_t kira_dmabuf_calc_layout(
    uint32_t              fourcc,
    uint64_t              modifier,
    uint32_t              width,
    uint32_t              height,
    uint32_t              stride_align,
    kira_dmabuf_layout_t *layout)
{
    if (layout == NULL) {
        return KIRA_DMABUF_ERR_ARGS;
    }

    memset(layout, 0, sizeof(*layout));

    const kira_dmabuf_format_info_t *fmt = find_format(fourcc);
    if (fmt == NULL) {
        return KIRA_DMABUF_ERR_FORMAT;
    }

    uint32_t min_mod_align = 1U;
    uint32_t height_align  = 1U;
    if (!get_modifier_constraints(modifier, &min_mod_align, &height_align)) {
        return KIRA_DMABUF_ERR_MODIFIER;
    }

    if (width == 0U || height == 0U) {
        return KIRA_DMABUF_ERR_DIMENSION;
    }

    if (!is_power_of_two_u32(stride_align)) {
        return KIRA_DMABUF_ERR_ALIGN;
    }

    /* Validate subsampling divisibility (e.g. 4:2:0 requires even W and H) */
    if ((width % fmt->hsub) != 0U || (height % fmt->vsub) != 0U) {
        return KIRA_DMABUF_ERR_SUBSAMPLE;
    }

    uint32_t eff_stride_align =
        (stride_align > min_mod_align) ? stride_align : min_mod_align;

    uint64_t running_offset = 0ULL;

    for (uint8_t i = 0U; i < fmt->num_planes; ++i) {
        uint32_t plane_w = (i == 0U) ? width  : (width  / fmt->hsub);
        uint32_t plane_h = (i == 0U) ? height : (height / fmt->vsub);
        uint32_t cpp     = fmt->cpp[i];

        /* Check unaligned row byte width against uint32_t overflow */
        uint64_t raw_stride64 = (uint64_t)plane_w * (uint64_t)cpp;
        if (raw_stride64 > (uint64_t)UINT32_MAX) {
            return KIRA_DMABUF_ERR_OVERFLOW;
        }

        uint32_t pitch = 0U;
        if (!align_up_u32((uint32_t)raw_stride64, eff_stride_align, &pitch)) {
            return KIRA_DMABUF_ERR_OVERFLOW;
        }

        uint32_t aligned_h = 0U;
        if (!align_up_u32(plane_h, height_align, &aligned_h)) {
            return KIRA_DMABUF_ERR_OVERFLOW;
        }

        /* Compute plane byte size with overflow protection */
        uint64_t plane_size = (uint64_t)pitch * (uint64_t)aligned_h;

        /* Align plane start offset to eff_stride_align */
        uint64_t plane_offset = 0ULL;
        if (!align_up_u64(running_offset, (uint64_t)eff_stride_align,
                          &plane_offset)) {
            return KIRA_DMABUF_ERR_OVERFLOW;
        }

        if (plane_size > UINT64_MAX - plane_offset) {
            return KIRA_DMABUF_ERR_OVERFLOW;
        }

        layout->planes[i].width          = plane_w;
        layout->planes[i].height         = plane_h;
        layout->planes[i].aligned_height = aligned_h;
        layout->planes[i].cpp            = cpp;
        layout->planes[i].pitch          = pitch;
        layout->planes[i].offset         = plane_offset;
        layout->planes[i].size           = plane_size;

        running_offset = plane_offset + plane_size;
    }

    uint64_t alloc_size = 0ULL;
    if (!align_up_u64(running_offset, (uint64_t)KIRA_DMABUF_PAGE_SIZE,
                      &alloc_size)) {
        return KIRA_DMABUF_ERR_OVERFLOW;
    }

    layout->fourcc             = fourcc;
    layout->modifier           = modifier;
    layout->width              = width;
    layout->height             = height;
    layout->stride_align       = stride_align;
    layout->effective_align    = eff_stride_align;
    layout->num_planes         = fmt->num_planes;
    layout->total_size         = running_offset;
    layout->alloc_size         = alloc_size;
    layout->scanout_compatible =
        kira_dmabuf_is_scanout_compatible(fourcc, modifier);

    return KIRA_DMABUF_OK;
}

bool kira_dmabuf_validate_export(
    const kira_dmabuf_layout_t *layout,
    uint64_t                    backing_size)
{
    if (layout == NULL || layout->num_planes == 0U ||
        layout->num_planes > KIRA_DMABUF_MAX_PLANES) {
        return false;
    }
    if (!is_power_of_two_u32(layout->effective_align)) {
        return false;
    }
    if (layout->total_size == 0ULL || backing_size < layout->total_size) {
        return false;
    }

    uint64_t prev_end = 0ULL;
    for (uint8_t i = 0U; i < layout->num_planes; ++i) {
        const kira_dmabuf_plane_t *p = &layout->planes[i];
        if (p->width == 0U || p->height == 0U || p->pitch == 0U || p->size == 0ULL) {
            return false;
        }
        if ((p->pitch % layout->effective_align) != 0U) {
            return false;
        }
        if ((p->offset % (uint64_t)layout->effective_align) != 0ULL) {
            return false;
        }
        if (p->offset < prev_end) {
            return false;
        }
        if (p->size > UINT64_MAX - p->offset) {
            return false;
        }
        uint64_t end = p->offset + p->size;
        if (end > backing_size) {
            return false;
        }
        prev_end = end;
    }

    return true;
}
