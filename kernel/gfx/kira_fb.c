/*
 * KiraOS Freestanding UEFI GOP Linear Framebuffer Core
 * 100% integer-only (-mgeneral-regs-only), overflow-safe int64_t clipping,
 * size_t stride arithmetic, and dirty-rect damage tracking.
 */

#include "kira_gfx.h"

static bool fb_valid(const kira_fb_t *fb) {
    return fb != NULL && fb->base != NULL &&
           fb->width > 0U && fb->height > 0U &&
           fb->width <= KIRA_GFX_MAX_WIDTH &&
           fb->height <= KIRA_GFX_MAX_HEIGHT &&
           (fb->pitch_bytes & 3U) == 0U &&
           (uint64_t)fb->pitch_bytes >= (uint64_t)fb->width * 4ULL;
}

int kira_fb_init(kira_fb_t *fb, void *base, size_t mapped_bytes,
                 uint32_t width, uint32_t height, uint32_t pitch_bytes,
                 uint32_t bpp) {
    if (fb == NULL || base == NULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    if (bpp != 32U) {
        return KIRA_GFX_ERR_FORMAT;
    }
    if (width == 0U || height == 0U ||
        width > KIRA_GFX_MAX_WIDTH || height > KIRA_GFX_MAX_HEIGHT) {
        return KIRA_GFX_ERR_BOUNDS;
    }
    if (((uintptr_t)base & 3U) != 0U || (pitch_bytes & 3U) != 0U) {
        return KIRA_GFX_ERR_FORMAT;
    }
    uint64_t min_pitch = (uint64_t)width * 4ULL;
    if ((uint64_t)pitch_bytes < min_pitch) {
        return KIRA_GFX_ERR_BOUNDS;
    }
    uint64_t total_bytes = 0ULL;
    if (__builtin_mul_overflow((uint64_t)pitch_bytes, (uint64_t)height, &total_bytes)) {
        return KIRA_GFX_ERR_OVERFLOW;
    }
    if (total_bytes > (uint64_t)mapped_bytes) {
        return KIRA_GFX_ERR_BOUNDS;
    }

    fb->base = (uint8_t *)base;
    fb->width = width;
    fb->height = height;
    fb->pitch_bytes = pitch_bytes;
    fb->mapped_bytes = mapped_bytes;
    fb->dirty.x = 0;
    fb->dirty.y = 0;
    fb->dirty.w = 0;
    fb->dirty.h = 0;
    fb->has_dirty = false;
    return KIRA_GFX_OK;
}

int kira_fb_init_from_bootinfo(kira_fb_t *fb, void *mapped_base,
                               size_t mapped_bytes, const kira_fb_info_t *info) {
    if (info == NULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    return kira_fb_init(fb, mapped_base, mapped_bytes,
                        info->width, info->height, info->pitch, info->bpp);
}

void kira_fb_reset_dirty(kira_fb_t *fb) {
    if (fb == NULL) {
        return;
    }
    fb->dirty.x = 0;
    fb->dirty.y = 0;
    fb->dirty.w = 0;
    fb->dirty.h = 0;
    fb->has_dirty = false;
}

void kira_fb_mark_dirty(kira_fb_t *fb, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (!fb_valid(fb) || w <= 0 || h <= 0) {
        return;
    }
    int64_t x0 = (int64_t)x;
    int64_t y0 = (int64_t)y;
    int64_t x1 = x0 + (int64_t)w;
    int64_t y1 = y0 + (int64_t)h;

    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)fb->width)  x1 = (int64_t)fb->width;
    if (y1 > (int64_t)fb->height) y1 = (int64_t)fb->height;
    if (x0 >= x1 || y0 >= y1) {
        return;
    }

    if (!fb->has_dirty) {
        fb->dirty.x = (int32_t)x0;
        fb->dirty.y = (int32_t)y0;
        fb->dirty.w = (int32_t)(x1 - x0);
        fb->dirty.h = (int32_t)(y1 - y0);
        fb->has_dirty = true;
        return;
    }

    int64_t dx0 = (int64_t)fb->dirty.x;
    int64_t dy0 = (int64_t)fb->dirty.y;
    int64_t dx1 = dx0 + (int64_t)fb->dirty.w;
    int64_t dy1 = dy0 + (int64_t)fb->dirty.h;

    if (x0 < dx0) dx0 = x0;
    if (y0 < dy0) dy0 = y0;
    if (x1 > dx1) dx1 = x1;
    if (y1 > dy1) dy1 = y1;

    fb->dirty.x = (int32_t)dx0;
    fb->dirty.y = (int32_t)dy0;
    fb->dirty.w = (int32_t)(dx1 - dx0);
    fb->dirty.h = (int32_t)(dy1 - dy0);
}

uint32_t kira_gfx_blend_argb(uint32_t dst, uint32_t src) {
    uint32_t a = (src >> 24) & 0xFFU;
    if (a == 255U) {
        return src;
    }
    if (a == 0U) {
        return dst;
    }
    uint32_t inv_a = 255U - a;
    uint32_t sr = (src >> 16) & 0xFFU;
    uint32_t sg = (src >> 8)  & 0xFFU;
    uint32_t sb = src & 0xFFU;

    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8)  & 0xFFU;
    uint32_t db = dst & 0xFFU;

    uint32_t or_ = (sr * a + dr * inv_a + 127U) / 255U;
    uint32_t og_ = (sg * a + dg * inv_a + 127U) / 255U;
    uint32_t ob_ = (sb * a + db * inv_a + 127U) / 255U;
    return KIRA_GFX_ARGB(255U, or_, og_, ob_);
}

uint32_t kira_gfx_lerp_argb(uint32_t a, uint32_t b, uint8_t t) {
    uint32_t wt = (uint32_t)t;
    uint32_t inv = 255U - wt;
    uint32_t ra = (a >> 16) & 0xFFU, ga = (a >> 8) & 0xFFU, ba = a & 0xFFU;
    uint32_t rb = (b >> 16) & 0xFFU, gb = (b >> 8) & 0xFFU, bb = b & 0xFFU;
    uint32_t r = (ra * inv + rb * wt + 127U) / 255U;
    uint32_t g = (ga * inv + gb * wt + 127U) / 255U;
    uint32_t bl = (ba * inv + bb * wt + 127U) / 255U;
    return KIRA_GFX_ARGB(255U, r, g, bl);
}

static inline uint32_t *fb_pixel_ptr(const kira_fb_t *fb, uint32_t x, uint32_t y) {
    size_t offset = (size_t)y * (size_t)fb->pitch_bytes + (size_t)x * 4U;
    return (uint32_t *)(void *)(fb->base + offset);
}

void kira_fb_put_pixel(kira_fb_t *fb, int32_t x, int32_t y, uint32_t argb) {
    if (!fb_valid(fb)) {
        return;
    }
    if (x < 0 || y < 0 || (uint32_t)x >= fb->width || (uint32_t)y >= fb->height) {
        return;
    }
    uint32_t *p = fb_pixel_ptr(fb, (uint32_t)x, (uint32_t)y);
    uint32_t a = (argb >> 24) & 0xFFU;
    if (a == 255U) {
        *p = argb;
    } else if (a > 0U) {
        *p = kira_gfx_blend_argb(*p, argb);
    }
    kira_fb_mark_dirty(fb, x, y, 1, 1);
}

uint32_t kira_fb_get_pixel(const kira_fb_t *fb, int32_t x, int32_t y) {
    if (!fb_valid(fb)) {
        return 0U;
    }
    if (x < 0 || y < 0 || (uint32_t)x >= fb->width || (uint32_t)y >= fb->height) {
        return 0U;
    }
    return *fb_pixel_ptr(fb, (uint32_t)x, (uint32_t)y);
}

void kira_fb_fill_rect(kira_fb_t *fb, int32_t x, int32_t y,
                       int32_t w, int32_t h, uint32_t argb) {
    if (!fb_valid(fb) || w <= 0 || h <= 0) {
        return;
    }
    uint32_t a = (argb >> 24) & 0xFFU;
    if (a == 0U) {
        return;
    }

    /* Strictly clip in int64_t to prevent INT32_MAX overflow UB */
    int64_t x0 = (int64_t)x;
    int64_t y0 = (int64_t)y;
    int64_t x1 = x0 + (int64_t)w;
    int64_t y1 = y0 + (int64_t)h;

    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)fb->width)  x1 = (int64_t)fb->width;
    if (y1 > (int64_t)fb->height) y1 = (int64_t)fb->height;
    if (x0 >= x1 || y0 >= y1) {
        return;
    }

    uint32_t ux0 = (uint32_t)x0;
    uint32_t ux1 = (uint32_t)x1;
    uint32_t uy0 = (uint32_t)y0;
    uint32_t uy1 = (uint32_t)y1;

    for (uint32_t py = uy0; py < uy1; py++) {
        uint32_t *row = (uint32_t *)(void *)(fb->base + (size_t)py * (size_t)fb->pitch_bytes);
        if (a == 255U) {
            for (uint32_t px = ux0; px < ux1; px++) {
                row[px] = argb;
            }
        } else {
            for (uint32_t px = ux0; px < ux1; px++) {
                row[px] = kira_gfx_blend_argb(row[px], argb);
            }
        }
    }
    kira_fb_mark_dirty(fb, (int32_t)ux0, (int32_t)uy0,
                       (int32_t)(ux1 - ux0), (int32_t)(uy1 - uy0));
}

void kira_fb_draw_rect_outline(kira_fb_t *fb, int32_t x, int32_t y,
                               int32_t w, int32_t h, int32_t thickness,
                               uint32_t argb) {
    if (!fb_valid(fb) || w <= 0 || h <= 0 || thickness <= 0) {
        return;
    }
    int64_t t = (int64_t)thickness;
    if (t * 2 > (int64_t)w || t * 2 > (int64_t)h) {
        kira_fb_fill_rect(fb, x, y, w, h, argb);
        return;
    }
    int32_t ti = (int32_t)t;
    kira_fb_fill_rect(fb, x, y, w, ti, argb);                                  /* Top */
    kira_fb_fill_rect(fb, x, (int32_t)((int64_t)y + h - ti), w, ti, argb);     /* Bottom */
    kira_fb_fill_rect(fb, x, (int32_t)((int64_t)y + ti), ti, h - 2 * ti, argb);/* Left */
    kira_fb_fill_rect(fb, (int32_t)((int64_t)x + w - ti),
                      (int32_t)((int64_t)y + ti), ti, h - 2 * ti, argb);       /* Right */
}

void kira_fb_clear(kira_fb_t *fb, uint32_t argb) {
    if (!fb_valid(fb)) {
        return;
    }
    kira_fb_fill_rect(fb, 0, 0, (int32_t)fb->width, (int32_t)fb->height, argb);
}
