#ifndef NOVAOS_FB_H
#define NOVAOS_FB_H
#include "types.h"

typedef struct {
    u32 *pixels;
    u32 width;
    u32 height;
    u32 pitch;
} fb_info_t;

void fb_init(u32 *pixels, u32 width, u32 height);
void fb_put_pixel(u32 x, u32 y, u32 argb);
void fb_fill_rect(u32 x, u32 y, u32 w, u32 h, u32 argb);
void fb_draw_char(u32 x, u32 y, char c, u32 fg, u32 bg);
void fb_draw_text(u32 x, u32 y, const char *s, u32 fg, u32 bg);
const fb_info_t *fb_get_info(void);

#endif
