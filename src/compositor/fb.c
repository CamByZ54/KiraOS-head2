#include "novaos/fb.h"

static fb_info_t g_fb = { NULL, 0U, 0U, 0U };

static const u64 g_font8x8[95] = {
    0x0000000000000000ULL, 0x183C3C1818001800ULL, 0x6666240000000000ULL, 0x6C6CFE6CFE6C6C00ULL,
    0x183E603C067C1800ULL, 0x00C6CC183066C600ULL, 0x386C3876DCCC7600ULL, 0x1818300000000000ULL,
    0x0C18303030180C00ULL, 0x30180C0C0C183000ULL, 0x00663CFF3C660000ULL, 0x0018187E18180000ULL,
    0x0000000000181830ULL, 0x0000007E00000000ULL, 0x0000000000181800ULL, 0x060C183060C08000ULL,
    0x3C666E7666663C00ULL, 0x1838181818187E00ULL, 0x3C66061C30607E00ULL, 0x3C66061C06663C00ULL,
    0x0C1C3C6C7E0C0C00ULL, 0x7E607C0606663C00ULL, 0x3C607C6666663C00ULL, 0x7E060C1830303000ULL,
    0x3C66663C66663C00ULL, 0x3C66663E060C3800ULL, 0x0018180018180000ULL, 0x0018180018183000ULL,
    0x0C18306030180C00ULL, 0x00007E007E000000ULL, 0x6030180C18306000ULL, 0x3C66061C18001800ULL,
    0x3C666E6E60623C00ULL, 0x183C66667E666600ULL, 0x7C66667C66667C00ULL, 0x3C66606060663C00ULL,
    0x786C6666666C7800ULL, 0x7E60607C60607E00ULL, 0x7E60607C60606000ULL, 0x3C66606E66663E00ULL,
    0x6666667E66666600ULL, 0x3C18181818183C00ULL, 0x1E0C0C0C6C6C3800ULL, 0x666C7870786C6600ULL,
    0x6060606060607E00ULL, 0xC6EEFED6C6C6C600ULL, 0x66767E7E6E666600ULL, 0x3C66666666663C00ULL,
    0x7C66667C60606000ULL, 0x3C6666666A6C3600ULL, 0x7C66667C6C666600ULL, 0x3C66603C06663C00ULL,
    0x7E18181818181800ULL, 0x6666666666663C00ULL, 0x66666666663C1800ULL, 0xC6C6C6D6FEEEC600ULL,
    0x66663C183C666600ULL, 0x6666663C18181800ULL, 0x7E060C1830607E00ULL, 0x3C30303030303C00ULL,
    0xC06030180C060200ULL, 0x3C0C0C0C0C0C3C00ULL, 0x183C660000000000ULL, 0x0000000000007E00ULL,
    0x30180C0000000000ULL, 0x00003C063E663E00ULL, 0x60607C6666667C00ULL, 0x00003C6060603C00ULL,
    0x06063E6666663E00ULL, 0x00003C667E603C00ULL, 0x1C307C3030303000ULL, 0x00003E66663E063CULL,
    0x60607C6666666600ULL, 0x1800381818183C00ULL, 0x0C001C0C0C0C6C38ULL, 0x6060666C786C6600ULL,
    0x3818181818183C00ULL, 0x0000ECFED6C6C600ULL, 0x00007C6666666600ULL, 0x00003C6666663C00ULL,
    0x00007C66667C6060ULL, 0x00003E66663E0606ULL, 0x00007C6660606000ULL, 0x00003E603C067C00ULL,
    0x30307C3030301C00ULL, 0x0000666666663E00ULL, 0x00006666663C1800ULL, 0x0000C6C6D6FE6C00ULL,
    0x0000663C183C6600ULL, 0x00006666663E063CULL, 0x00007E0C18307E00ULL, 0x0E18187018180E00ULL,
    0x1818181818181800ULL, 0x7018180E18187000ULL, 0x324C000000000000ULL
};

static u32 fb_blend_pixel(u32 dst, u32 src) {
    u32 a = (src >> 24) & 0xFFU;
    if (a == 0xFFU) return src;
    if (a == 0U) return dst;
    u32 inv_a = 255U - a;
    u32 r = (((src >> 16) & 0xFFU) * a + ((dst >> 16) & 0xFFU) * inv_a) / 255U;
    u32 g = (((src >> 8)  & 0xFFU) * a + ((dst >> 8)  & 0xFFU) * inv_a) / 255U;
    u32 b = ((src & 0xFFU)         * a + (dst & 0xFFU)         * inv_a) / 255U;
    return 0xFF000000U | (r << 16) | (g << 8) | b;
}

void fb_init(u32 *pixels, u32 width, u32 height) {
    g_fb.pixels = pixels; g_fb.width = width; g_fb.height = height; g_fb.pitch = width * 4U;
}

void fb_put_pixel(u32 x, u32 y, u32 argb) {
    if (!g_fb.pixels || x >= g_fb.width || y >= g_fb.height) return;
    usize idx = (usize)y * (usize)g_fb.width + (usize)x;
    u32 a = (argb >> 24) & 0xFFU;
    if (a == 0xFFU) g_fb.pixels[idx] = argb;
    else if (a != 0U) g_fb.pixels[idx] = fb_blend_pixel(g_fb.pixels[idx], argb);
}

void fb_fill_rect(u32 x, u32 y, u32 w, u32 h, u32 argb) {
    if (!g_fb.pixels || !w || !h || x >= g_fb.width || y >= g_fb.height) return;
    u32 cw = (w > g_fb.width - x) ? (g_fb.width - x) : w;
    u32 ch = (h > g_fb.height - y) ? (g_fb.height - y) : h;
    u32 a = (argb >> 24) & 0xFFU;
    if (!a) return;
    for (u32 row = 0; row < ch; row++) {
        u32 *line = g_fb.pixels + ((usize)(y + row) * (usize)g_fb.width + (usize)x);
        if (a == 0xFFU) { for (u32 col = 0; col < cw; col++) line[col] = argb; }
        else            { for (u32 col = 0; col < cw; col++) line[col] = fb_blend_pixel(line[col], argb); }
    }
}

void fb_draw_char(u32 x, u32 y, char c, u32 fg, u32 bg) {
    if (!g_fb.pixels) return;
    u8 ch = (u8)c;
    u32 gi = (ch >= 32U && ch <= 126U) ? (u32)(ch - 32U) : (u32)('?' - 32);
    u64 glyph = g_font8x8[gi];
    bool draw_bg = ((bg >> 24) & 0xFFU) != 0U;
    for (u32 row = 0; row < 8U; row++) {
        u8 bits = (u8)((glyph >> (56U - row * 8U)) & 0xFFU);
        for (u32 col = 0; col < 8U; col++) {
            if (bits & (u8)(0x80U >> col)) fb_put_pixel(x + col, y + row, fg);
            else if (draw_bg) fb_put_pixel(x + col, y + row, bg);
        }
    }
}

void fb_draw_text(u32 x, u32 y, const char *s, u32 fg, u32 bg) {
    if (!g_fb.pixels || !s) return;
    u32 cx = x, cy = y;
    for (usize i = 0; s[i]; i++) {
        if (s[i] == '\n') { cx = x; cy += 10U; }
        else if (s[i] == '\r') { cx = x; }
        else if (s[i] == '\t') { cx += 32U; }
        else { fb_draw_char(cx, cy, s[i], fg, bg); cx += 8U; }
    }
}

const fb_info_t *fb_get_info(void) { return &g_fb; }
