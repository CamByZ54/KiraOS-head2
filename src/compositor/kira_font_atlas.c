/*
 * KiraOS Compositor — Sandboxed Multi-Tier GPU Font Atlas & Glyph Cache
 *
 * Pure ISO C11, 0 B static .bss (caller-owned structs + const .rodata tables),
 * zero heap allocations, overflow-checked dimension/stride math.
 */

#include "kira_font_atlas.h"

#include <string.h>

/* =========================================================================
 * Immutable .rodata lookup tables (0 B .bss)
 * ========================================================================= */

typedef struct kira_kern_pair {
    uint64_t pair_key;   /* ((uint64_t)left_cp << 32) | (uint64_t)right_cp */
    int16_t  kern_em1000;
} kira_kern_pair_t;

#define KIRA_KERN_KEY(l, r) ((((uint64_t)(uint32_t)(l)) << 32) | (uint64_t)(uint32_t)(r))

/*
 * Strictly ascending sorted table of proportional Latin + UI punctuation
 * kerning pairs in 1/1000 em units (negative tightens advance, positive widens).
 */
static const kira_kern_pair_t k_kerning_table[] = {
    /* 0x22 '"' */
    { KIRA_KERN_KEY('"', '-'),  -30 },
    { KIRA_KERN_KEY('"', 'A'),  -55 },
    /* 0x28 '(' */
    { KIRA_KERN_KEY('(', 'j'),   35 },
    /* 0x2C ',' */
    { KIRA_KERN_KEY(',', '"'),  -65 },
    { KIRA_KERN_KEY(',', '\''), -65 },
    /* 0x2E '.' */
    { KIRA_KERN_KEY('.', '"'),  -65 },
    { KIRA_KERN_KEY('.', '\''), -65 },
    /* 0x3A ':' */
    { KIRA_KERN_KEY(':', '\''), -25 },
    /* 0x41 'A' */
    { KIRA_KERN_KEY('A', '"'),  -55 },
    { KIRA_KERN_KEY('A', '\''), -55 },
    { KIRA_KERN_KEY('A', 'T'),  -75 },
    { KIRA_KERN_KEY('A', 'V'),  -80 },
    { KIRA_KERN_KEY('A', 'W'),  -65 },
    { KIRA_KERN_KEY('A', 'Y'),  -85 },
    { KIRA_KERN_KEY('A', 'v'),  -35 },
    { KIRA_KERN_KEY('A', 'w'),  -30 },
    { KIRA_KERN_KEY('A', 'y'),  -35 },
    /* 0x46 'F' */
    { KIRA_KERN_KEY('F', ','),  -95 },
    { KIRA_KERN_KEY('F', '.'),  -95 },
    { KIRA_KERN_KEY('F', 'A'),  -70 },
    { KIRA_KERN_KEY('F', 'a'),  -30 },
    { KIRA_KERN_KEY('F', 'e'),  -30 },
    { KIRA_KERN_KEY('F', 'o'),  -30 },
    /* 0x4B 'K' */
    { KIRA_KERN_KEY('K', 'e'),  -25 },
    { KIRA_KERN_KEY('K', 'o'),  -30 },
    { KIRA_KERN_KEY('K', 'u'),  -20 },
    /* 0x4C 'L' */
    { KIRA_KERN_KEY('L', '"'),  -70 },
    { KIRA_KERN_KEY('L', '\''), -70 },
    { KIRA_KERN_KEY('L', 'T'),  -75 },
    { KIRA_KERN_KEY('L', 'V'),  -80 },
    { KIRA_KERN_KEY('L', 'W'),  -70 },
    { KIRA_KERN_KEY('L', 'Y'),  -85 },
    /* 0x50 'P' */
    { KIRA_KERN_KEY('P', ','), -100 },
    { KIRA_KERN_KEY('P', '.'), -100 },
    { KIRA_KERN_KEY('P', 'A'),  -75 },
    /* 0x51 'Q' */
    { KIRA_KERN_KEY('Q', 'u'),   15 },
    /* 0x54 'T' */
    { KIRA_KERN_KEY('T', ','),  -80 },
    { KIRA_KERN_KEY('T', '-'),  -55 },
    { KIRA_KERN_KEY('T', '.'),  -80 },
    { KIRA_KERN_KEY('T', ':'),  -40 },
    { KIRA_KERN_KEY('T', 'A'),  -75 },
    { KIRA_KERN_KEY('T', 'a'),  -55 },
    { KIRA_KERN_KEY('T', 'e'),  -60 },
    { KIRA_KERN_KEY('T', 'o'),  -65 },
    { KIRA_KERN_KEY('T', 'r'),  -45 },
    { KIRA_KERN_KEY('T', 'u'),  -45 },
    { KIRA_KERN_KEY('T', 'w'),  -45 },
    { KIRA_KERN_KEY('T', 'y'),  -45 },
    /* 0x56 'V' */
    { KIRA_KERN_KEY('V', ','),  -90 },
    { KIRA_KERN_KEY('V', '.'),  -90 },
    { KIRA_KERN_KEY('V', 'A'),  -80 },
    { KIRA_KERN_KEY('V', 'a'),  -45 },
    { KIRA_KERN_KEY('V', 'e'),  -45 },
    { KIRA_KERN_KEY('V', 'o'),  -50 },
    /* 0x57 'W' */
    { KIRA_KERN_KEY('W', ','),  -75 },
    { KIRA_KERN_KEY('W', '.'),  -75 },
    { KIRA_KERN_KEY('W', 'A'),  -65 },
    { KIRA_KERN_KEY('W', 'e'),  -35 },
    { KIRA_KERN_KEY('W', 'o'),  -40 },
    /* 0x59 'Y' */
    { KIRA_KERN_KEY('Y', ','),  -95 },
    { KIRA_KERN_KEY('Y', '.'),  -95 },
    { KIRA_KERN_KEY('Y', 'A'),  -85 },
    { KIRA_KERN_KEY('Y', 'e'),  -55 },
    { KIRA_KERN_KEY('Y', 'o'),  -60 },
    /* 0x66 'f' */
    { KIRA_KERN_KEY('f', '"'),   45 },
    { KIRA_KERN_KEY('f', '\''),  45 },
    { KIRA_KERN_KEY('f', ')'),   40 },
    { KIRA_KERN_KEY('f', ']'),   35 },
    /* 0x72 'r' */
    { KIRA_KERN_KEY('r', ','),  -55 },
    { KIRA_KERN_KEY('r', '.'),  -55 }
};

static const uint8_t k_tier_bpp[KIRA_ATLAS_TIER_COUNT] = {
    1U, /* KIRA_ATLAS_TIER_R8 */
    3U, /* KIRA_ATLAS_TIER_MSDF_RGB8 */
    4U, /* KIRA_ATLAS_TIER_RGBA8 */
    1U  /* KIRA_ATLAS_TIER_SDF_R8 */
};

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

static bool tier_is_valid(uint8_t tier)
{
    return tier < (uint8_t)KIRA_ATLAS_TIER_COUNT;
}

static uint8_t tier_flags(kira_atlas_tier_t tier)
{
    switch (tier) {
    case KIRA_ATLAS_TIER_SDF_R8:
        return KIRA_GLYPH_FLAG_SDF;
    case KIRA_ATLAS_TIER_MSDF_RGB8:
        return (uint8_t)(KIRA_GLYPH_FLAG_SDF | KIRA_GLYPH_FLAG_MSDF);
    case KIRA_ATLAS_TIER_RGBA8:
        return KIRA_GLYPH_FLAG_COLOR;
    case KIRA_ATLAS_TIER_R8:
    default:
        return KIRA_GLYPH_FLAG_NONE;
    }
}

static kira_glyph_key_t normalize_key(const kira_glyph_key_t *in)
{
    kira_glyph_key_t k;
    memset(&k, 0, sizeof(k));
    k.font_id = in->font_id;
    k.glyph_id = in->glyph_id;
    k.ppem = in->ppem;
    if (in->weight > 0U) {
        uint32_t rounded = ((uint32_t)in->weight + (KIRA_FONT_ATLAS_WEIGHT_STEP / 2U))
                           / KIRA_FONT_ATLAS_WEIGHT_STEP
                           * KIRA_FONT_ATLAS_WEIGHT_STEP;
        if (rounded > 1000U) {
            rounded = 1000U;
        }
        k.weight = (uint16_t)rounded;
    }
    k.tier = in->tier;
    if (in->ppem <= KIRA_FONT_ATLAS_SUBPIXEL_MAX_PPEM) {
        k.subpixel_bin = (uint8_t)(in->subpixel_bin % KIRA_FONT_ATLAS_SUBPIXEL_BINS);
    } else {
        k.subpixel_bin = 0U;
    }
    k.reserved = 0U;
    return k;
}

static bool keys_equal(const kira_glyph_key_t *a, const kira_glyph_key_t *b)
{
    return a->font_id == b->font_id
        && a->glyph_id == b->glyph_id
        && a->ppem == b->ppem
        && a->weight == b->weight
        && a->tier == b->tier
        && a->subpixel_bin == b->subpixel_bin;
}

static uint32_t hash_key(const kira_glyph_key_t *k)
{
    uint64_t h = 0x9E3779B97F4A7C15ULL;
    h ^= (uint64_t)k->font_id * 0xBF58476D1CE4E5B9ULL;
    h = (h ^ (h >> 30)) * 0x94D049BB133111EBULL;
    h ^= ((uint64_t)k->glyph_id << 32) | ((uint64_t)k->ppem << 16) | (uint64_t)k->weight;
    h = (h ^ (h >> 27)) * 0x94D049BB133111EBULL;
    h ^= ((uint64_t)k->tier << 8) | (uint64_t)k->subpixel_bin;
    h ^= (h >> 31);
    return (uint32_t)h;
}

static int hash_find_slot(const kira_font_atlas_t *atlas,
                          const kira_glyph_key_t *norm_key)
{
    uint32_t idx = hash_key(norm_key) & KIRA_FONT_ATLAS_CACHE_MASK;
    uint8_t dist = 0U;

    for (uint32_t steps = 0U; steps < KIRA_FONT_ATLAS_CACHE_CAP; steps++) {
        const kira_glyph_slot_t *slot = &atlas->slots[idx];
        if (!slot->occupied || dist > slot->psl) {
            return -1;
        }
        if (keys_equal(&slot->key, norm_key)) {
            return (int)idx;
        }
        idx = (idx + 1U) & KIRA_FONT_ATLAS_CACHE_MASK;
        if (dist < UINT8_MAX) {
            dist++;
        }
    }
    return -1;
}

static void hash_delete_at(kira_font_atlas_t *atlas, uint32_t idx)
{
    uint32_t cur = idx & KIRA_FONT_ATLAS_CACHE_MASK;
    if (!atlas->slots[cur].occupied) {
        return;
    }

    for (;;) {
        uint32_t next = (cur + 1U) & KIRA_FONT_ATLAS_CACHE_MASK;
        if (!atlas->slots[next].occupied || atlas->slots[next].psl == 0U) {
            memset(&atlas->slots[cur], 0, sizeof(atlas->slots[cur]));
            break;
        }
        atlas->slots[cur] = atlas->slots[next];
        atlas->slots[cur].psl--;
        cur = next;
    }

    if (atlas->entry_count > 0U) {
        atlas->entry_count--;
    }
}

static int hash_insert_slot(kira_font_atlas_t *atlas,
                            const kira_glyph_slot_t *entry)
{
    kira_glyph_slot_t cur = *entry;
    cur.occupied = 1U;
    cur.psl = 0U;

    uint32_t idx = hash_key(&cur.key) & KIRA_FONT_ATLAS_CACHE_MASK;
    for (uint32_t steps = 0U; steps < KIRA_FONT_ATLAS_CACHE_CAP; steps++) {
        kira_glyph_slot_t *slot = &atlas->slots[idx];
        if (!slot->occupied) {
            *slot = cur;
            atlas->entry_count++;
            return KIRA_ATLAS_OK;
        }
        if (keys_equal(&slot->key, &cur.key)) {
            *slot = cur;
            return KIRA_ATLAS_OK;
        }
        if (cur.psl > slot->psl) {
            kira_glyph_slot_t tmp = *slot;
            *slot = cur;
            cur = tmp;
        }
        idx = (idx + 1U) & KIRA_FONT_ATLAS_CACHE_MASK;
        if (cur.psl < UINT8_MAX) {
            cur.psl++;
        }
    }
    return KIRA_ATLAS_ERR_ATLAS_FULL;
}

static void page_reset_shelves(kira_atlas_page_t *page,
                               uint16_t width,
                               uint16_t height,
                               uint8_t gutter_px,
                               kira_atlas_tier_t tier)
{
    page->width = width;
    page->height = height;
    page->next_shelf_y = gutter_px;
    page->shelf_count = 0U;
    page->tier = (uint8_t)tier;
    page->active = 1U;
    page->glyph_count = 0U;
    page->generation++;
    memset(page->shelves, 0, sizeof(page->shelves));
    if (page->pixels != NULL && page->pixels_size > 0U) {
        memset(page->pixels, 0, page->pixels_size);
    }
}

static uint32_t evict_page_glyphs(kira_font_atlas_t *atlas, uint16_t page_idx)
{
    uint32_t total_removed = 0U;
    uint32_t pass_removed;

    /* Repeat pass to handle backward-shift wrap-around cleanly */
    do {
        pass_removed = 0U;
        uint32_t i = 0U;
        while (i < KIRA_FONT_ATLAS_CACHE_CAP) {
            if (atlas->slots[i].occupied && atlas->slots[i].desc.page_idx == page_idx) {
                hash_delete_at(atlas, i);
                pass_removed++;
                total_removed++;
                /* Re-check index i because backward-shift moved an element here */
            } else {
                i++;
            }
        }
    } while (pass_removed > 0U);

    return total_removed;
}

static int evict_single_lru_glyph(kira_font_atlas_t *atlas)
{
    int victim = -1;
    uint64_t best_tick = UINT64_MAX;

    for (uint32_t i = 0U; i < KIRA_FONT_ATLAS_CACHE_CAP; i++) {
        const kira_glyph_slot_t *slot = &atlas->slots[i];
        if (!slot->occupied) {
            continue;
        }
        if (slot->last_frame >= atlas->current_frame) {
            continue; /* Pinned for active frame */
        }
        if (victim < 0 || slot->lru_tick < best_tick) {
            victim = (int)i;
            best_tick = slot->lru_tick;
        }
    }

    if (victim < 0) {
        return KIRA_ATLAS_ERR_ATLAS_FULL;
    }

    uint16_t pidx = atlas->slots[victim].desc.page_idx;
    if (pidx < atlas->cfg.max_pages && atlas->pages[pidx].glyph_count > 0U) {
        atlas->pages[pidx].glyph_count--;
    }
    hash_delete_at(atlas, (uint32_t)victim);
    atlas->glyphs_evicted++;
    return KIRA_ATLAS_OK;
}

static bool page_try_pack(kira_atlas_page_t *page,
                          uint16_t glyph_w,
                          uint16_t glyph_h,
                          uint8_t gutter_px,
                          uint16_t *out_x,
                          uint16_t *out_y)
{
    if (!page->active) {
        return false;
    }

    /* 1. Best-fit existing shelf with tight height match (waste <= 8 px) */
    int best_tight = -1;
    uint16_t best_tight_waste = UINT16_MAX;
    int best_loose = -1;
    uint16_t best_loose_waste = UINT16_MAX;

    for (uint16_t i = 0U; i < page->shelf_count; i++) {
        const kira_atlas_shelf_t *s = &page->shelves[i];
        if (s->height < glyph_h) {
            continue;
        }
        uint32_t needed_x = (uint32_t)s->cursor_x + (uint32_t)glyph_w + (uint32_t)gutter_px;
        if (needed_x > (uint32_t)page->width) {
            continue;
        }
        uint16_t waste = (uint16_t)(s->height - glyph_h);
        if (waste <= 8U && waste < best_tight_waste) {
            best_tight = (int)i;
            best_tight_waste = waste;
        }
        if (waste < best_loose_waste) {
            best_loose = (int)i;
            best_loose_waste = waste;
        }
    }

    if (best_tight >= 0) {
        kira_atlas_shelf_t *s = &page->shelves[best_tight];
        *out_x = s->cursor_x;
        *out_y = s->y;
        s->cursor_x = (uint16_t)(s->cursor_x + glyph_w + gutter_px);
        return true;
    }

    /* 2. Open a new quantized shelf if vertical space and shelf slots remain */
    if (page->shelf_count < KIRA_FONT_ATLAS_MAX_SHELVES) {
        uint32_t min_y_end = (uint32_t)page->next_shelf_y + (uint32_t)glyph_h + (uint32_t)gutter_px;
        uint32_t min_x_end = (uint32_t)gutter_px + (uint32_t)glyph_w + (uint32_t)gutter_px;
        if (min_y_end <= (uint32_t)page->height && min_x_end <= (uint32_t)page->width) {
            uint32_t qh = ((uint32_t)glyph_h + 3U) & ~3U;
            uint32_t max_avail_h = (uint32_t)page->height - (uint32_t)gutter_px - (uint32_t)page->next_shelf_y;
            if (qh > max_avail_h) {
                qh = glyph_h;
            }
            kira_atlas_shelf_t *s = &page->shelves[page->shelf_count++];
            s->y = page->next_shelf_y;
            s->height = (uint16_t)qh;
            s->cursor_x = (uint16_t)(gutter_px + glyph_w + gutter_px);
            page->next_shelf_y = (uint16_t)(s->y + s->height + gutter_px);
            *out_x = gutter_px;
            *out_y = s->y;
            return true;
        }
    }

    /* 3. Fallback to best loose-fit shelf when no new shelf can be opened */
    if (best_loose >= 0) {
        kira_atlas_shelf_t *s = &page->shelves[best_loose];
        *out_x = s->cursor_x;
        *out_y = s->y;
        s->cursor_x = (uint16_t)(s->cursor_x + glyph_w + gutter_px);
        return true;
    }

    return false;
}

static int blit_glyph_with_gutter(kira_atlas_page_t *page,
                                  uint16_t atlas_x,
                                  uint16_t atlas_y,
                                  uint16_t glyph_w,
                                  uint16_t glyph_h,
                                  uint8_t gutter_px,
                                  uint8_t bpp,
                                  const uint8_t *src_pixels,
                                  size_t src_len,
                                  size_t src_stride)
{
    if (page->pixels == NULL || src_pixels == NULL) {
        return KIRA_ATLAS_OK;
    }

    size_t glyph_row_bytes = 0U;
    if (__builtin_mul_overflow((size_t)glyph_w, (size_t)bpp, &glyph_row_bytes)) {
        return KIRA_ATLAS_ERR_OVERFLOW;
    }

    size_t effective_stride = (src_stride == 0U) ? glyph_row_bytes : src_stride;
    if (effective_stride < glyph_row_bytes) {
        return KIRA_ATLAS_ERR_INVAL;
    }

    size_t required_src = 0U;
    if (glyph_h > 0U) {
        size_t stride_rows = 0U;
        if (__builtin_mul_overflow(effective_stride, (size_t)(glyph_h - 1U), &stride_rows)
            || __builtin_add_overflow(stride_rows, glyph_row_bytes, &required_src)) {
            return KIRA_ATLAS_ERR_OVERFLOW;
        }
    }
    if (src_len < required_src) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    size_t dst_stride = 0U;
    if (__builtin_mul_overflow((size_t)page->width, (size_t)bpp, &dst_stride)) {
        return KIRA_ATLAS_ERR_OVERFLOW;
    }

    /* Verify guttered bounding box lies strictly inside page */
    if (atlas_x < gutter_px || atlas_y < gutter_px) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    uint32_t box_x0 = (uint32_t)atlas_x - (uint32_t)gutter_px;
    uint32_t box_y0 = (uint32_t)atlas_y - (uint32_t)gutter_px;
    uint32_t box_x1 = (uint32_t)atlas_x + (uint32_t)glyph_w + (uint32_t)gutter_px;
    uint32_t box_y1 = (uint32_t)atlas_y + (uint32_t)glyph_h + (uint32_t)gutter_px;
    if (box_x1 > (uint32_t)page->width || box_y1 > (uint32_t)page->height) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    size_t box_row_bytes = 0U;
    size_t gutter_bytes = 0U;
    if (__builtin_mul_overflow((size_t)(box_x1 - box_x0), (size_t)bpp, &box_row_bytes)
        || __builtin_mul_overflow((size_t)gutter_px, (size_t)bpp, &gutter_bytes)) {
        return KIRA_ATLAS_ERR_OVERFLOW;
    }

    /* Zero top and bottom gutter bands */
    for (uint32_t y = box_y0; y < (uint32_t)atlas_y; y++) {
        size_t off = (size_t)y * dst_stride + (size_t)box_x0 * (size_t)bpp;
        if (off > page->pixels_size || box_row_bytes > page->pixels_size - off) {
            return KIRA_ATLAS_ERR_RANGE;
        }
        memset(page->pixels + off, 0, box_row_bytes);
    }
    for (uint32_t y = (uint32_t)atlas_y + (uint32_t)glyph_h; y < box_y1; y++) {
        size_t off = (size_t)y * dst_stride + (size_t)box_x0 * (size_t)bpp;
        if (off > page->pixels_size || box_row_bytes > page->pixels_size - off) {
            return KIRA_ATLAS_ERR_RANGE;
        }
        memset(page->pixels + off, 0, box_row_bytes);
    }

    /* Blit glyph rows and zero left/right gutter columns */
    for (uint16_t row = 0U; row < glyph_h; row++) {
        uint32_t dst_y = (uint32_t)atlas_y + (uint32_t)row;
        size_t left_off = (size_t)dst_y * dst_stride + (size_t)box_x0 * (size_t)bpp;
        size_t glyph_off = (size_t)dst_y * dst_stride + (size_t)atlas_x * (size_t)bpp;
        size_t right_off = glyph_off + glyph_row_bytes;
        if (right_off > page->pixels_size || gutter_bytes > page->pixels_size - right_off) {
            return KIRA_ATLAS_ERR_RANGE;
        }
        memset(page->pixels + left_off, 0, gutter_bytes);
        memcpy(page->pixels + glyph_off, src_pixels + (size_t)row * effective_stride, glyph_row_bytes);
        memset(page->pixels + right_off, 0, gutter_bytes);
    }

    return KIRA_ATLAS_OK;
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int kira_font_atlas_default_cfg(kira_font_atlas_cfg_t *cfg)
{
    if (cfg == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    cfg->page_width = KIRA_FONT_ATLAS_DEFAULT_DIM;
    cfg->page_height = KIRA_FONT_ATLAS_DEFAULT_DIM;
    cfg->max_glyph_dim = KIRA_FONT_ATLAS_MAX_GLYPH_DIM;
    cfg->max_pages = KIRA_FONT_ATLAS_MAX_PAGES;
    cfg->gutter_px = KIRA_FONT_ATLAS_MIN_GUTTER;
    cfg->default_tier = KIRA_ATLAS_TIER_R8;
    return KIRA_ATLAS_OK;
}

uint8_t kira_font_atlas_tier_bpp(kira_atlas_tier_t tier)
{
    if ((uint32_t)tier >= (uint32_t)KIRA_ATLAS_TIER_COUNT) {
        return 0U;
    }
    return k_tier_bpp[(uint32_t)tier];
}

int kira_font_atlas_calc_page_bytes(uint16_t width,
                                    uint16_t height,
                                    kira_atlas_tier_t tier,
                                    size_t *out_bytes)
{
    if (out_bytes == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (width < KIRA_FONT_ATLAS_MIN_DIM || width > KIRA_FONT_ATLAS_MAX_DIM
        || height < KIRA_FONT_ATLAS_MIN_DIM || height > KIRA_FONT_ATLAS_MAX_DIM) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    uint8_t bpp = kira_font_atlas_tier_bpp(tier);
    if (bpp == 0U) {
        return KIRA_ATLAS_ERR_INVAL;
    }

    size_t pixels = 0U;
    size_t total = 0U;
    if (__builtin_mul_overflow((size_t)width, (size_t)height, &pixels)
        || __builtin_mul_overflow(pixels, (size_t)bpp, &total)) {
        return KIRA_ATLAS_ERR_OVERFLOW;
    }

    *out_bytes = total;
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_init(kira_font_atlas_t *atlas,
                         const kira_font_atlas_cfg_t *cfg)
{
    if (atlas == NULL || cfg == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (cfg->page_width < KIRA_FONT_ATLAS_MIN_DIM
        || cfg->page_width > KIRA_FONT_ATLAS_MAX_DIM
        || cfg->page_height < KIRA_FONT_ATLAS_MIN_DIM
        || cfg->page_height > KIRA_FONT_ATLAS_MAX_DIM) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    if (cfg->max_pages == 0U || cfg->max_pages > KIRA_FONT_ATLAS_MAX_PAGES) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    if (cfg->gutter_px < KIRA_FONT_ATLAS_MIN_GUTTER
        || cfg->gutter_px > KIRA_FONT_ATLAS_MAX_GUTTER) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    if (!tier_is_valid((uint8_t)cfg->default_tier)) {
        return KIRA_ATLAS_ERR_INVAL;
    }

    uint32_t gutter_pad = (uint32_t)cfg->gutter_px * 2U;
    if (gutter_pad >= (uint32_t)cfg->page_width
        || gutter_pad >= (uint32_t)cfg->page_height) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    uint16_t max_usable_w = (uint16_t)(cfg->page_width - gutter_pad);
    uint16_t max_usable_h = (uint16_t)(cfg->page_height - gutter_pad);
    uint16_t max_usable = (max_usable_w < max_usable_h) ? max_usable_w : max_usable_h;

    if (cfg->max_glyph_dim == 0U
        || cfg->max_glyph_dim > KIRA_FONT_ATLAS_MAX_GLYPH_DIM
        || cfg->max_glyph_dim > max_usable) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    /* Validate worst-case 4 Bpp page byte calculation cannot overflow */
    size_t worst_bytes = 0U;
    int rc = kira_font_atlas_calc_page_bytes(cfg->page_width,
                                             cfg->page_height,
                                             KIRA_ATLAS_TIER_RGBA8,
                                             &worst_bytes);
    if (rc != KIRA_ATLAS_OK) {
        return rc;
    }

    memset(atlas, 0, sizeof(*atlas));
    atlas->cfg = *cfg;
    atlas->current_frame = 1U;
    atlas->lru_clock = 0U;
    atlas->initialized = true;
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_attach_page_buffer(kira_font_atlas_t *atlas,
                                       uint16_t page_idx,
                                       kira_atlas_tier_t tier,
                                       uint8_t *buffer,
                                       size_t buffer_len)
{
    if (atlas == NULL || !atlas->initialized || buffer == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (page_idx >= atlas->cfg.max_pages) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    size_t required = 0U;
    int rc = kira_font_atlas_calc_page_bytes(atlas->cfg.page_width,
                                             atlas->cfg.page_height,
                                             tier,
                                             &required);
    if (rc != KIRA_ATLAS_OK) {
        return rc;
    }
    if (buffer_len < required) {
        return KIRA_ATLAS_ERR_RANGE;
    }

    kira_atlas_page_t *page = &atlas->pages[page_idx];
    if (page->active) {
        uint32_t removed = evict_page_glyphs(atlas, page_idx);
        atlas->glyphs_evicted += removed;
    } else {
        atlas->active_pages++;
    }

    page->pixels = buffer;
    page->pixels_size = buffer_len;
    page_reset_shelves(page,
                       atlas->cfg.page_width,
                       atlas->cfg.page_height,
                       atlas->cfg.gutter_px,
                       tier);
    page->last_used_frame = 0U;
    page->last_used_tick = 0U;
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_begin_frame(kira_font_atlas_t *atlas, uint64_t frame_id)
{
    if (atlas == NULL || !atlas->initialized) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (frame_id <= atlas->current_frame) {
        return KIRA_ATLAS_ERR_RANGE;
    }
    atlas->current_frame = frame_id;
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_lookup(kira_font_atlas_t *atlas,
                           const kira_glyph_key_t *key,
                           kira_glyph_desc_t *out_desc)
{
    if (atlas == NULL || !atlas->initialized || key == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (!tier_is_valid(key->tier)) {
        return KIRA_ATLAS_ERR_INVAL;
    }

    kira_glyph_key_t norm = normalize_key(key);
    int idx = hash_find_slot(atlas, &norm);
    if (idx < 0) {
        atlas->cache_misses++;
        return KIRA_ATLAS_ERR_NOT_FOUND;
    }

    atlas->lru_clock++;
    kira_glyph_slot_t *slot = &atlas->slots[idx];
    slot->lru_tick = atlas->lru_clock;
    slot->last_frame = atlas->current_frame;

    if (slot->desc.page_idx < atlas->cfg.max_pages) {
        kira_atlas_page_t *page = &atlas->pages[slot->desc.page_idx];
        page->last_used_frame = atlas->current_frame;
        page->last_used_tick = atlas->lru_clock;
    }

    atlas->cache_hits++;
    if (out_desc != NULL) {
        *out_desc = slot->desc;
    }
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_evict_lru(kira_font_atlas_t *atlas,
                              uint32_t *out_evicted_glyphs)
{
    if (atlas == NULL || !atlas->initialized) {
        return KIRA_ATLAS_ERR_INVAL;
    }

    int victim_idx = -1;
    uint64_t best_tick = UINT64_MAX;

    for (uint16_t p = 0U; p < atlas->cfg.max_pages; p++) {
        const kira_atlas_page_t *page = &atlas->pages[p];
        if (!page->active) {
            continue;
        }
        if (page->last_used_frame >= atlas->current_frame) {
            continue; /* Pinned by current frame */
        }
        if (victim_idx < 0 || page->last_used_tick < best_tick) {
            victim_idx = (int)p;
            best_tick = page->last_used_tick;
        }
    }

    if (victim_idx < 0) {
        return KIRA_ATLAS_ERR_ATLAS_FULL;
    }

    uint32_t removed = evict_page_glyphs(atlas, (uint16_t)victim_idx);
    kira_atlas_page_t *victim = &atlas->pages[victim_idx];
    page_reset_shelves(victim,
                       atlas->cfg.page_width,
                       atlas->cfg.page_height,
                       atlas->cfg.gutter_px,
                       (kira_atlas_tier_t)victim->tier);
    victim->last_used_frame = 0U;
    victim->last_used_tick = 0U;

    atlas->pages_evicted++;
    atlas->glyphs_evicted += removed;

    if (out_evicted_glyphs != NULL) {
        *out_evicted_glyphs = removed;
    }
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_insert(kira_font_atlas_t *atlas,
                           const kira_glyph_upload_t *upload,
                           kira_glyph_desc_t *out_desc)
{
    if (atlas == NULL || !atlas->initialized || upload == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (!tier_is_valid(upload->key.tier)) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (upload->width == 0U || upload->height == 0U) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    if (upload->width > atlas->cfg.max_glyph_dim
        || upload->height > atlas->cfg.max_glyph_dim) {
        return KIRA_ATLAS_ERR_OVERSIZED;
    }

    kira_glyph_key_t norm = normalize_key(&upload->key);
    int existing = hash_find_slot(atlas, &norm);
    if (existing >= 0) {
        atlas->lru_clock++;
        kira_glyph_slot_t *slot = &atlas->slots[existing];
        slot->lru_tick = atlas->lru_clock;
        slot->last_frame = atlas->current_frame;
        if (slot->desc.page_idx < atlas->cfg.max_pages) {
            atlas->pages[slot->desc.page_idx].last_used_frame = atlas->current_frame;
            atlas->pages[slot->desc.page_idx].last_used_tick = atlas->lru_clock;
        }
        atlas->cache_hits++;
        if (out_desc != NULL) {
            *out_desc = slot->desc;
        }
        return KIRA_ATLAS_OK;
    }

    /* Enforce 75% hash-table load factor ceiling via single-glyph LRU eviction */
    if (atlas->entry_count >= KIRA_FONT_ATLAS_MAX_LOAD) {
        int ev_rc = evict_single_lru_glyph(atlas);
        if (ev_rc != KIRA_ATLAS_OK) {
            return ev_rc;
        }
    }

    kira_atlas_tier_t tier = (kira_atlas_tier_t)norm.tier;
    uint16_t chosen_page = 0U;
    uint16_t atlas_x = 0U;
    uint16_t atlas_y = 0U;
    bool packed = false;

    /* 1. Try existing active pages matching tier */
    for (uint16_t p = 0U; p < atlas->cfg.max_pages; p++) {
        kira_atlas_page_t *page = &atlas->pages[p];
        if (page->active && page->tier == (uint8_t)tier) {
            if (page_try_pack(page, upload->width, upload->height,
                              atlas->cfg.gutter_px, &atlas_x, &atlas_y)) {
                chosen_page = p;
                packed = true;
                break;
            }
        }
    }

    /* 2. Allocate a fresh inactive page slot if available */
    if (!packed) {
        for (uint16_t p = 0U; p < atlas->cfg.max_pages; p++) {
            kira_atlas_page_t *page = &atlas->pages[p];
            if (!page->active) {
                page_reset_shelves(page,
                                   atlas->cfg.page_width,
                                   atlas->cfg.page_height,
                                   atlas->cfg.gutter_px,
                                   tier);
                atlas->active_pages++;
                if (page_try_pack(page, upload->width, upload->height,
                                  atlas->cfg.gutter_px, &atlas_x, &atlas_y)) {
                    chosen_page = p;
                    packed = true;
                    break;
                }
            }
        }
    }

    /* 3. Evict the least-recently-used unpinned page and repack */
    if (!packed) {
        int victim_same = -1;
        uint64_t best_same_tick = UINT64_MAX;
        int victim_any = -1;
        uint64_t best_any_tick = UINT64_MAX;

        for (uint16_t p = 0U; p < atlas->cfg.max_pages; p++) {
            const kira_atlas_page_t *page = &atlas->pages[p];
            if (!page->active || page->last_used_frame >= atlas->current_frame) {
                continue;
            }
            if (page->tier == (uint8_t)tier) {
                if (victim_same < 0 || page->last_used_tick < best_same_tick) {
                    victim_same = (int)p;
                    best_same_tick = page->last_used_tick;
                }
            } else if (page->pixels == NULL) {
                /* Pages without bound pixel buffers can be repurposed across tiers */
                if (victim_any < 0 || page->last_used_tick < best_any_tick) {
                    victim_any = (int)p;
                    best_any_tick = page->last_used_tick;
                }
            }
        }

        int victim_idx = (victim_same >= 0) ? victim_same : victim_any;
        if (victim_idx < 0) {
            return KIRA_ATLAS_ERR_ATLAS_FULL;
        }

        uint32_t removed = evict_page_glyphs(atlas, (uint16_t)victim_idx);
        kira_atlas_page_t *victim = &atlas->pages[victim_idx];
        page_reset_shelves(victim,
                           atlas->cfg.page_width,
                           atlas->cfg.page_height,
                           atlas->cfg.gutter_px,
                           tier);
        atlas->pages_evicted++;
        atlas->glyphs_evicted += removed;

        if (!page_try_pack(victim, upload->width, upload->height,
                           atlas->cfg.gutter_px, &atlas_x, &atlas_y)) {
            return KIRA_ATLAS_ERR_ATLAS_FULL;
        }
        chosen_page = (uint16_t)victim_idx;
        packed = true;
    }

    kira_atlas_page_t *page = &atlas->pages[chosen_page];
    uint8_t bpp = kira_font_atlas_tier_bpp(tier);

    /* Validate and blit pixels (if both page backing buffer and upload pixels exist) */
    if (upload->pixels != NULL) {
        size_t row_bytes = 0U;
        if (__builtin_mul_overflow((size_t)upload->width, (size_t)bpp, &row_bytes)) {
            return KIRA_ATLAS_ERR_OVERFLOW;
        }
        size_t eff_stride = (upload->row_stride == 0U) ? row_bytes : upload->row_stride;
        if (eff_stride < row_bytes) {
            return KIRA_ATLAS_ERR_INVAL;
        }
        size_t req_src = 0U;
        size_t stride_rows = 0U;
        if (__builtin_mul_overflow(eff_stride, (size_t)(upload->height - 1U), &stride_rows)
            || __builtin_add_overflow(stride_rows, row_bytes, &req_src)) {
            return KIRA_ATLAS_ERR_OVERFLOW;
        }
        if (upload->pixels_len < req_src) {
            return KIRA_ATLAS_ERR_RANGE;
        }
        if (page->pixels != NULL) {
            int blit_rc = blit_glyph_with_gutter(page,
                                                 atlas_x,
                                                 atlas_y,
                                                 upload->width,
                                                 upload->height,
                                                 atlas->cfg.gutter_px,
                                                 bpp,
                                                 upload->pixels,
                                                 upload->pixels_len,
                                                 upload->row_stride);
            if (blit_rc != KIRA_ATLAS_OK) {
                return blit_rc;
            }
        }
    }

    atlas->lru_clock++;
    page->last_used_frame = atlas->current_frame;
    page->last_used_tick = atlas->lru_clock;
    page->glyph_count++;

    kira_glyph_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    slot.key = norm;
    slot.lru_tick = atlas->lru_clock;
    slot.last_frame = atlas->current_frame;
    slot.desc.page_idx = chosen_page;
    slot.desc.atlas_x = atlas_x;
    slot.desc.atlas_y = atlas_y;
    slot.desc.width = upload->width;
    slot.desc.height = upload->height;
    slot.desc.bearing_x_px = upload->bearing_x_px;
    slot.desc.bearing_y_px = upload->bearing_y_px;
    slot.desc.advance_q6 = upload->advance_q6;
    slot.desc.sdf_spread_q8 = (tier == KIRA_ATLAS_TIER_SDF_R8 || tier == KIRA_ATLAS_TIER_MSDF_RGB8)
                                  ? upload->sdf_spread_q8
                                  : 0U;
    slot.desc.tier = (uint8_t)tier;
    slot.desc.subpixel_bin = norm.subpixel_bin;
    slot.desc.flags = tier_flags(tier);
    slot.desc.u0 = (float)atlas_x / (float)page->width;
    slot.desc.v0 = (float)atlas_y / (float)page->height;
    slot.desc.u1 = (float)(atlas_x + upload->width) / (float)page->width;
    slot.desc.v1 = (float)(atlas_y + upload->height) / (float)page->height;

    int ins_rc = hash_insert_slot(atlas, &slot);
    if (ins_rc != KIRA_ATLAS_OK) {
        return ins_rc;
    }

    atlas->glyphs_inserted++;
    if (out_desc != NULL) {
        *out_desc = slot.desc;
    }
    return KIRA_ATLAS_OK;
}

int kira_font_atlas_get_stats(const kira_font_atlas_t *atlas,
                              kira_font_atlas_stats_t *out_stats)
{
    if (atlas == NULL || !atlas->initialized || out_stats == NULL) {
        return KIRA_ATLAS_ERR_INVAL;
    }
    out_stats->cache_hits = atlas->cache_hits;
    out_stats->cache_misses = atlas->cache_misses;
    out_stats->glyphs_inserted = atlas->glyphs_inserted;
    out_stats->glyphs_evicted = atlas->glyphs_evicted;
    out_stats->pages_evicted = atlas->pages_evicted;
    out_stats->active_glyphs = atlas->entry_count;
    out_stats->active_pages = atlas->active_pages;
    return KIRA_ATLAS_OK;
}

int16_t kira_font_atlas_kerning_em1000(uint32_t left_cp, uint32_t right_cp)
{
    uint64_t target = KIRA_KERN_KEY(left_cp, right_cp);
    size_t lo = 0U;
    size_t hi = sizeof(k_kerning_table) / sizeof(k_kerning_table[0]);

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        uint64_t mid_key = k_kerning_table[mid].pair_key;
        if (mid_key == target) {
            return k_kerning_table[mid].kern_em1000;
        }
        if (mid_key < target) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return 0;
}

int32_t kira_font_atlas_kerning_q6(uint32_t left_cp,
                                   uint32_t right_cp,
                                   uint16_t ppem)
{
    if (ppem == 0U) {
        return 0;
    }
    int16_t em1000 = kira_font_atlas_kerning_em1000(left_cp, right_cp);
    if (em1000 == 0) {
        return 0;
    }
    int64_t num = (int64_t)em1000 * (int64_t)ppem * 64LL;
    if (num >= 0) {
        num += 500LL;
    } else {
        num -= 500LL;
    }
    return (int32_t)(num / 1000LL);
}

/* =========================================================================
 * Built-in deterministic self-test
 * ========================================================================= */

int kira_font_atlas_selftest(void)
{
    /* 1. Verify kerning table is strictly sorted and returns expected deltas */
    size_t n_kern = sizeof(k_kerning_table) / sizeof(k_kerning_table[0]);
    for (size_t i = 1U; i < n_kern; i++) {
        if (k_kerning_table[i - 1U].pair_key >= k_kerning_table[i].pair_key) {
            return -10;
        }
    }
    if (kira_font_atlas_kerning_em1000('A', 'V') != -80) {
        return -11;
    }
    if (kira_font_atlas_kerning_em1000('f', ')') != 40) {
        return -12;
    }
    if (kira_font_atlas_kerning_em1000('Z', 'Z') != 0) {
        return -13;
    }
    /* At 16 ppem: -80 * 16 * 64 / 1000 = -81.92 -> -82 q6 */
    if (kira_font_atlas_kerning_q6('A', 'V', 16U) != -82) {
        return -14;
    }

    /* 2. Invalid dimension rejection */
    kira_font_atlas_t atlas;
    kira_font_atlas_cfg_t cfg;
    if (kira_font_atlas_default_cfg(&cfg) != KIRA_ATLAS_OK) {
        return -20;
    }
    cfg.page_width = 16U; /* Below KIRA_FONT_ATLAS_MIN_DIM */
    if (kira_font_atlas_init(&atlas, &cfg) != KIRA_ATLAS_ERR_RANGE) {
        return -21;
    }
    cfg.page_width = 64U;
    cfg.page_height = 64U;
    cfg.gutter_px = 0U; /* Mandatory >= 1 px gutter */
    if (kira_font_atlas_init(&atlas, &cfg) != KIRA_ATLAS_ERR_RANGE) {
        return -22;
    }

    /* 3. Shelf packing, 1 px gutter enforcement, and SDF/MSDF metadata */
    cfg.page_width = 64U;
    cfg.page_height = 64U;
    cfg.max_glyph_dim = 32U;
    cfg.max_pages = 2U;
    cfg.gutter_px = 1U;
    cfg.default_tier = KIRA_ATLAS_TIER_R8;
    if (kira_font_atlas_init(&atlas, &cfg) != KIRA_ATLAS_OK) {
        return -30;
    }

    uint8_t page0_buf[64U * 64U];
    memset(page0_buf, 0xAA, sizeof(page0_buf));
    if (kira_font_atlas_attach_page_buffer(&atlas, 0U, KIRA_ATLAS_TIER_R8,
                                           page0_buf, sizeof(page0_buf)) != KIRA_ATLAS_OK) {
        return -31;
    }

    uint8_t glyph_pix[20U * 20U];
    memset(glyph_pix, 0xFF, sizeof(glyph_pix));

    kira_glyph_upload_t up;
    memset(&up, 0, sizeof(up));
    up.key.font_id = 1U;
    up.key.glyph_id = 'A';
    up.key.ppem = 16U;
    up.key.weight = 400U;
    up.key.tier = (uint8_t)KIRA_ATLAS_TIER_R8;
    up.key.subpixel_bin = 2U;
    up.width = 20U;
    up.height = 20U;
    up.bearing_x_px = 1;
    up.bearing_y_px = 14;
    up.advance_q6 = 12 * 64 + 16; /* 12.25 px */
    up.pixels = glyph_pix;
    up.pixels_len = sizeof(glyph_pix);

    kira_glyph_desc_t d0;
    if (kira_font_atlas_insert(&atlas, &up, &d0) != KIRA_ATLAS_OK) {
        return -32;
    }
    if (d0.atlas_x != 1U || d0.atlas_y != 1U || d0.advance_q6 != (12 * 64 + 16)) {
        return -33;
    }
    /* Verify 1 px zeroed gutter around glyph at (1, 1, 20, 20) */
    if (page0_buf[0] != 0U || page0_buf[1U * 64U + 0U] != 0U
        || page0_buf[1U * 64U + 21U] != 0U || page0_buf[21U * 64U + 1U] != 0U) {
        return -34;
    }
    if (page0_buf[1U * 64U + 1U] != 0xFFU) {
        return -35;
    }

    /* 4. Cache hit & LRU eviction across frames */
    kira_glyph_desc_t hit_d;
    if (kira_font_atlas_lookup(&atlas, &up.key, &hit_d) != KIRA_ATLAS_OK) {
        return -40;
    }
    if (hit_d.atlas_x != d0.atlas_x || hit_d.atlas_y != d0.atlas_y) {
        return -41;
    }

    /* Fill page 0 and page 1 in frames 1..2, then force eviction in frame 3 */
    if (kira_font_atlas_begin_frame(&atlas, 2U) != KIRA_ATLAS_OK) {
        return -42;
    }
    for (uint32_t g = 1U; g <= 16U; g++) {
        up.key.glyph_id = 100U + g;
        up.pixels = NULL;
        up.pixels_len = 0U;
        up.width = 28U;
        up.height = 28U;
        int rc = kira_font_atlas_insert(&atlas, &up, NULL);
        if (rc == KIRA_ATLAS_ERR_ATLAS_FULL) {
            if (kira_font_atlas_begin_frame(&atlas, atlas.current_frame + 1U) != KIRA_ATLAS_OK) {
                return -43;
            }
            if (kira_font_atlas_insert(&atlas, &up, NULL) != KIRA_ATLAS_OK) {
                return -44;
            }
        } else if (rc != KIRA_ATLAS_OK) {
            return -45;
        }
    }

    kira_font_atlas_stats_t st;
    if (kira_font_atlas_get_stats(&atlas, &st) != KIRA_ATLAS_OK) {
        return -46;
    }
    if (st.pages_evicted == 0U || st.glyphs_evicted == 0U || st.cache_hits == 0U) {
        return -47;
    }

    /* 5. MSDF glyph metadata */
    if (kira_font_atlas_begin_frame(&atlas, atlas.current_frame + 1U) != KIRA_ATLAS_OK) {
        return -50;
    }
    kira_glyph_upload_t msdf_up;
    memset(&msdf_up, 0, sizeof(msdf_up));
    msdf_up.key.font_id = 2U;
    msdf_up.key.glyph_id = 'M';
    msdf_up.key.ppem = 48U;
    msdf_up.key.weight = 604U; /* Quantizes to 600 */
    msdf_up.key.tier = (uint8_t)KIRA_ATLAS_TIER_MSDF_RGB8;
    msdf_up.key.subpixel_bin = 3U; /* Forced to 0 for ppem > 24 */
    msdf_up.width = 24U;
    msdf_up.height = 24U;
    msdf_up.sdf_spread_q8 = 4U << 8; /* 4.0 px spread */
    msdf_up.advance_q6 = 32 * 64;

    kira_glyph_desc_t msdf_d;
    if (kira_font_atlas_insert(&atlas, &msdf_up, &msdf_d) != KIRA_ATLAS_OK) {
        return -51;
    }
    if ((msdf_d.flags & KIRA_GLYPH_FLAG_MSDF) == 0U
        || msdf_d.sdf_spread_q8 != (4U << 8)
        || msdf_d.subpixel_bin != 0U) {
        return -52;
    }

    return 0;
}
