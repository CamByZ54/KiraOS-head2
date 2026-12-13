#ifndef NOVAOS_KIRA_VECTOR_ICONS_H
#define NOVAOS_KIRA_VECTOR_ICONS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "novaos/types.h"

/* Flagship vector application icon IDs */
#define KICO_KIRA_GEM   0U
#define KICO_FILES      1U
#define KICO_BROWSER    2U
#define KICO_GAMES      3U
#define KICO_TERMINAL   4U
#define KICO_SETTINGS   5U
#define KICO_KIRAAI     6U
#define KICO_APPSTORE   7U
#define KICO_MUSIC      8U
#define KICO_SYSTEM     9U
#define KICO_ICON_COUNT 10U

/* Crisp 16x16 menubar & Control Center glyph IDs */
#define KGLYPH_WIFI     0U
#define KGLYPH_BT       1U
#define KGLYPH_BATTERY  2U
#define KGLYPH_SEARCH   3U
#define KGLYPH_SUN      4U
#define KGLYPH_SPEAKER  5U
#define KGLYPH_SLIDERS  6U
#define KGLYPH_COUNT    7U

/* Lifecycle & diagnostics */
int kico_init(void);
int kico_selftest(void);

/* Render a flagship vector app icon inside a squircle gradient tile */
void kico_draw_app_icon(u32 x, u32 y, u32 size, u32 icon_id);

/* Render a crisp 16x16 anti-aliased menubar / Control Center glyph */
void kico_draw_menubar_glyph(u32 x, u32 y, u32 glyph_id, u32 color);

/* Render a macOS/iOS-style pill slider with white circular thumb & shadow */
void kico_draw_slider(u32 x, u32 y, u32 w, u32 h, u32 pct, u32 fill_col);

/* Metadata & telemetry helpers */
const char *kico_icon_name(u32 icon_id);
const char *kico_glyph_name(u32 glyph_id);
u32 kico_get_draw_count(void);

#endif /* NOVAOS_KIRA_VECTOR_ICONS_H */
