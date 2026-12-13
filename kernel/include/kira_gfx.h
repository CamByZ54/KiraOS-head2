#ifndef KIRA_KERNEL_GFX_H
#define KIRA_KERNEL_GFX_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "kira_bootinfo.h"

#define KIRA_GFX_MAX_WIDTH      16384U
#define KIRA_GFX_MAX_HEIGHT     16384U

#define KIRA_GFX_OK              0
#define KIRA_GFX_ERR_INVAL      -1
#define KIRA_GFX_ERR_BOUNDS     -2
#define KIRA_GFX_ERR_OVERFLOW   -3
#define KIRA_GFX_ERR_FORMAT     -4

/* Freestanding integer-only ARGB8888 helpers (0xAARRGGBB) */
#define KIRA_GFX_ARGB(a, r, g, b) \
    (((uint32_t)(a) << 24) | ((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))

static inline uint8_t kira_gfx_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_gfx_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_gfx_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_gfx_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_rect_t;

typedef struct {
    uint8_t    *base;           /* 4-byte aligned virtual address of 32-bpp framebuffer */
    uint32_t    width;
    uint32_t    height;
    uint32_t    pitch_bytes;    /* Stride in bytes (>= width * 4, 4-byte aligned) */
    size_t      mapped_bytes;   /* Total mapped framebuffer size in bytes */
    kira_rect_t dirty;          /* Accumulated dirty damage rect */
    bool        has_dirty;
} kira_fb_t;

int      kira_fb_init(kira_fb_t *fb, void *base, size_t mapped_bytes,
                      uint32_t width, uint32_t height, uint32_t pitch_bytes,
                      uint32_t bpp);
int      kira_fb_init_from_bootinfo(kira_fb_t *fb, void *mapped_base,
                                    size_t mapped_bytes, const kira_fb_info_t *info);
void     kira_fb_reset_dirty(kira_fb_t *fb);
void     kira_fb_mark_dirty(kira_fb_t *fb, int32_t x, int32_t y, int32_t w, int32_t h);

uint32_t kira_gfx_blend_argb(uint32_t dst, uint32_t src);
uint32_t kira_gfx_lerp_argb(uint32_t a, uint32_t b, uint8_t t);

void     kira_fb_put_pixel(kira_fb_t *fb, int32_t x, int32_t y, uint32_t argb);
uint32_t kira_fb_get_pixel(const kira_fb_t *fb, int32_t x, int32_t y);
void     kira_fb_fill_rect(kira_fb_t *fb, int32_t x, int32_t y,
                           int32_t w, int32_t h, uint32_t argb);
void     kira_fb_draw_rect_outline(kira_fb_t *fb, int32_t x, int32_t y,
                                   int32_t w, int32_t h, int32_t thickness,
                                   uint32_t argb);
void     kira_fb_clear(kira_fb_t *fb, uint32_t argb);

#endif /* KIRA_KERNEL_GFX_H */
