#ifndef KIRA_KERNEL_GFX_FONT_H
#define KIRA_KERNEL_GFX_FONT_H

#include <stdint.h>
#include <stddef.h>
#include "kira_gfx.h"

#define KIRA_FONT_WIDTH   8
#define KIRA_FONT_HEIGHT  16

void    kira_gfx_draw_char(kira_fb_t *fb, int32_t x, int32_t y, char ch,
                           uint32_t fg_argb, uint32_t bg_argb);
void    kira_gfx_draw_text(kira_fb_t *fb, int32_t x, int32_t y, const char *text,
                           uint32_t fg_argb, uint32_t bg_argb);
int32_t kira_gfx_measure_text(const char *text);

#endif /* KIRA_KERNEL_GFX_FONT_H */
