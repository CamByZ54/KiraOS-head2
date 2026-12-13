#ifndef KIRA_FONT_ATLAS_H
#define KIRA_FONT_ATLAS_H

/*
 * KiraOS Compositor — Sandboxed Multi-Tier GPU Font Atlas & Glyph Cache
 *
 * Clean-room pure ISO C11 implementation:
 *   - 0 B static .bss (100% caller-owned structs + const .rodata tables)
 *   - Zero heap allocations (no malloc/free)
 *   - Multi-tier GPU texture pages: R8 (UI mask), SDF_R8, MSDF_RGB8, RGBA8 (color)
 *   - Quantized horizontal shelf bin packer with mandatory >= 1 px zeroed gutters
 *   - Robin Hood open-addressing glyph cache with backward-shift deletion
 *   - Frame pinning + deterministic LRU glyph/page eviction when full
 *   - Sorted const .rodata kerning pair lookup table for proportional Latin + UI punctuation
 *   - Overflow-checked dimension, stride, and pixel-buffer validation
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FONT_ATLAS_VERSION        "0.1.0"

/* Atlas capacity and geometry bounds */
#define KIRA_FONT_ATLAS_MIN_DIM        32U
#define KIRA_FONT_ATLAS_MAX_DIM        8192U
#define KIRA_FONT_ATLAS_DEFAULT_DIM    512U
#define KIRA_FONT_ATLAS_MAX_GLYPH_DIM  128U
#define KIRA_FONT_ATLAS_MIN_GUTTER     1U
#define KIRA_FONT_ATLAS_MAX_GUTTER     16U
#define KIRA_FONT_ATLAS_MAX_PAGES      4U
#define KIRA_FONT_ATLAS_MAX_SHELVES    64U
#define KIRA_FONT_ATLAS_CACHE_CAP      256U /* Power of two */
#define KIRA_FONT_ATLAS_CACHE_MASK     (KIRA_FONT_ATLAS_CACHE_CAP - 1U)
#define KIRA_FONT_ATLAS_MAX_LOAD       192U /* 75% load factor ceiling */

/* Subpixel and quantization thresholds */
#define KIRA_FONT_ATLAS_SUBPIXEL_BINS  4U
#define KIRA_FONT_ATLAS_SUBPIXEL_MAX_PPEM 24U
#define KIRA_FONT_ATLAS_WEIGHT_STEP    10U

/* Glyph descriptor flags */
#define KIRA_GLYPH_FLAG_NONE           0x00U
#define KIRA_GLYPH_FLAG_SDF            0x01U
#define KIRA_GLYPH_FLAG_MSDF           0x02U
#define KIRA_GLYPH_FLAG_COLOR          0x04U

/* Status and error codes */
#define KIRA_ATLAS_OK                  0
#define KIRA_ATLAS_ERR_INVAL           (-1)
#define KIRA_ATLAS_ERR_RANGE           (-2)
#define KIRA_ATLAS_ERR_OVERFLOW        (-3)
#define KIRA_ATLAS_ERR_ATLAS_FULL      (-4)
#define KIRA_ATLAS_ERR_OVERSIZED       (-5)
#define KIRA_ATLAS_ERR_NOT_FOUND       (-6)

/* Multi-tier GPU atlas texture formats */
typedef enum kira_atlas_tier {
    KIRA_ATLAS_TIER_R8        = 0, /* 1 Bpp grayscale UI mask */
    KIRA_ATLAS_TIER_MSDF_RGB8 = 1, /* 3 Bpp multi-channel signed distance field */
    KIRA_ATLAS_TIER_RGBA8     = 2, /* 4 Bpp color / COLRv1 / emoji */
    KIRA_ATLAS_TIER_SDF_R8    = 3, /* 1 Bpp single-channel signed distance field */
    KIRA_ATLAS_TIER_COUNT     = 4
} kira_atlas_tier_t;

/* Cache lookup key (normalized before hashing) */
typedef struct kira_glyph_key {
    uint32_t font_id;
    uint32_t glyph_id;
    uint16_t ppem;         /* Pixels per em */
    uint16_t weight;       /* Variable-font weight, quantized to steps of 10 */
    uint8_t  tier;         /* kira_atlas_tier_t */
    uint8_t  subpixel_bin; /* 0..3 for ppem <= 24, 0 for ppem > 24 */
    uint16_t reserved;
} kira_glyph_key_t;

/* Packed glyph descriptor and SDF/MSDF metadata */
typedef struct kira_glyph_desc {
    uint16_t page_idx;
    uint16_t atlas_x;       /* Pixel X inside page (inside guttered rect) */
    uint16_t atlas_y;       /* Pixel Y inside page (inside guttered rect) */
    uint16_t width;         /* Glyph bitmap width in pixels */
    uint16_t height;        /* Glyph bitmap height in pixels */
    int16_t  bearing_x_px;  /* Horizontal left-side bearing */
    int16_t  bearing_y_px;  /* Vertical top bearing from baseline */
    int32_t  advance_q6;    /* 26.6 fixed-point horizontal advance (64 == 1.0 px) */
    uint16_t sdf_spread_q8; /* Q8.8 SDF/MSDF pixel spread (0 for non-SDF tiers) */
    uint8_t  tier;          /* kira_atlas_tier_t */
    uint8_t  subpixel_bin;  /* Normalized 0..3 horizontal subpixel bin */
    uint8_t  flags;         /* KIRA_GLYPH_FLAG_* bitmask */
    uint8_t  reserved;
    float    u0;            /* Normalized atlas texture UV left */
    float    v0;            /* Normalized atlas texture UV top */
    float    u1;            /* Normalized atlas texture UV right */
    float    v1;            /* Normalized atlas texture UV bottom */
} kira_glyph_desc_t;

/* Caller-provided glyph upload request */
typedef struct kira_glyph_upload {
    kira_glyph_key_t key;
    uint16_t         width;
    uint16_t         height;
    int16_t          bearing_x_px;
    int16_t          bearing_y_px;
    int32_t          advance_q6;
    uint16_t         sdf_spread_q8;
    const uint8_t   *pixels;     /* Optional; NULL for metadata-only packing */
    size_t           pixels_len; /* Byte length of pixels buffer */
    size_t           row_stride; /* Bytes per row (0 == tightly packed width * bpp) */
} kira_glyph_upload_t;

/* Atlas configuration */
typedef struct kira_font_atlas_cfg {
    uint16_t          page_width;
    uint16_t          page_height;
    uint16_t          max_glyph_dim;
    uint8_t           max_pages;
    uint8_t           gutter_px;
    kira_atlas_tier_t default_tier;
} kira_font_atlas_cfg_t;

/* Horizontal packing shelf inside a page */
typedef struct kira_atlas_shelf {
    uint16_t y;
    uint16_t height;
    uint16_t cursor_x;
    uint16_t reserved;
} kira_atlas_shelf_t;

/* Single GPU texture atlas page */
typedef struct kira_atlas_page {
    uint16_t           width;
    uint16_t           height;
    uint16_t           next_shelf_y;
    uint16_t           shelf_count;
    uint8_t            tier;
    uint8_t            active;
    uint16_t           reserved;
    uint32_t           glyph_count;
    uint32_t           generation;
    uint64_t           last_used_frame;
    uint64_t           last_used_tick;
    uint8_t           *pixels;      /* Optional caller-owned page backing store */
    size_t             pixels_size;
    kira_atlas_shelf_t shelves[KIRA_FONT_ATLAS_MAX_SHELVES];
} kira_atlas_page_t;

/* Robin Hood hash table slot */
typedef struct kira_glyph_slot {
    kira_glyph_key_t  key;
    kira_glyph_desc_t desc;
    uint64_t          lru_tick;
    uint64_t          last_frame;
    uint8_t           occupied;
    uint8_t           psl;
    uint16_t          reserved;
} kira_glyph_slot_t;

/* Runtime telemetry snapshot */
typedef struct kira_font_atlas_stats {
    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t glyphs_inserted;
    uint64_t glyphs_evicted;
    uint64_t pages_evicted;
    uint32_t active_glyphs;
    uint32_t active_pages;
} kira_font_atlas_stats_t;

/* Caller-owned multi-tier GPU font atlas and glyph cache */
typedef struct kira_font_atlas {
    kira_font_atlas_cfg_t cfg;
    uint64_t              current_frame;
    uint64_t              lru_clock;
    uint32_t              entry_count;
    uint32_t              active_pages;
    uint64_t              cache_hits;
    uint64_t              cache_misses;
    uint64_t              glyphs_inserted;
    uint64_t              glyphs_evicted;
    uint64_t              pages_evicted;
    bool                  initialized;
    kira_atlas_page_t     pages[KIRA_FONT_ATLAS_MAX_PAGES];
    kira_glyph_slot_t     slots[KIRA_FONT_ATLAS_CACHE_CAP];
} kira_font_atlas_t;

/*
 * Populates cfg with default multi-tier settings (512x512, 4 pages, 1 px gutter,
 * 128 px max glyph dimension, R8 default tier).
 * Returns KIRA_ATLAS_OK or KIRA_ATLAS_ERR_INVAL.
 */
int kira_font_atlas_default_cfg(kira_font_atlas_cfg_t *cfg);

/*
 * Returns bytes-per-pixel for a valid kira_atlas_tier_t (1, 3, or 4),
 * or 0 for an invalid tier.
 */
uint8_t kira_font_atlas_tier_bpp(kira_atlas_tier_t tier);

/*
 * Computes the exact backing byte size for a page of (width, height, tier)
 * using overflow-checked multiplication.
 * Returns KIRA_ATLAS_OK, KIRA_ATLAS_ERR_INVAL, KIRA_ATLAS_ERR_RANGE, or
 * KIRA_ATLAS_ERR_OVERFLOW.
 */
int kira_font_atlas_calc_page_bytes(uint16_t width,
                                    uint16_t height,
                                    kira_atlas_tier_t tier,
                                    size_t *out_bytes);

/*
 * Initializes a caller-owned font atlas after validating all dimensions,
 * gutter constraints, page limits, and byte-size overflow bounds.
 * Returns KIRA_ATLAS_OK or negative KIRA_ATLAS_ERR_*.
 */
int kira_font_atlas_init(kira_font_atlas_t *atlas,
                         const kira_font_atlas_cfg_t *cfg);

/*
 * Attaches a caller-owned backing pixel buffer to an atlas page and binds it
 * to the specified tier. The buffer is zero-initialized on attach.
 * Returns KIRA_ATLAS_OK or negative KIRA_ATLAS_ERR_*.
 */
int kira_font_atlas_attach_page_buffer(kira_font_atlas_t *atlas,
                                       uint16_t page_idx,
                                       kira_atlas_tier_t tier,
                                       uint8_t *buffer,
                                       size_t buffer_len);

/*
 * Advances the compositor frame counter. Pages referenced in the current frame
 * are pinned against eviction until a newer frame begins.
 * Returns KIRA_ATLAS_OK or KIRA_ATLAS_ERR_INVAL.
 */
int kira_font_atlas_begin_frame(kira_font_atlas_t *atlas, uint64_t frame_id);

/*
 * Looks up a normalized glyph key in the Robin Hood cache.
 * On hit, updates LRU timestamps, pins the glyph's page to current_frame,
 * writes out_desc (if non-NULL), and returns KIRA_ATLAS_OK.
 * On miss, increments cache_misses and returns KIRA_ATLAS_ERR_NOT_FOUND.
 */
int kira_font_atlas_lookup(kira_font_atlas_t *atlas,
                           const kira_glyph_key_t *key,
                           kira_glyph_desc_t *out_desc);

/*
 * Packs and caches a glyph into an atlas page matching upload->key.tier with
 * mandatory >= 1 px zeroed gutters. Automatically evicts the least-recently-used
 * unpinned page or glyph when capacity is exhausted.
 * Returns KIRA_ATLAS_OK, KIRA_ATLAS_ERR_ATLAS_FULL (if all pages are pinned to
 * current_frame), KIRA_ATLAS_ERR_OVERSIZED (if width/height > max_glyph_dim),
 * or another negative KIRA_ATLAS_ERR_*.
 */
int kira_font_atlas_insert(kira_font_atlas_t *atlas,
                           const kira_glyph_upload_t *upload,
                           kira_glyph_desc_t *out_desc);

/*
 * Explicitly evicts the least-recently-used unpinned page (and all glyphs on it).
 * Writes the number of evicted glyphs to out_evicted_glyphs (if non-NULL).
 * Returns KIRA_ATLAS_OK or KIRA_ATLAS_ERR_ATLAS_FULL if no unpinned page exists.
 */
int kira_font_atlas_evict_lru(kira_font_atlas_t *atlas,
                              uint32_t *out_evicted_glyphs);

/*
 * Copies current atlas hit/miss/eviction counters into out_stats.
 * Returns KIRA_ATLAS_OK or KIRA_ATLAS_ERR_INVAL.
 */
int kira_font_atlas_get_stats(const kira_font_atlas_t *atlas,
                              kira_font_atlas_stats_t *out_stats);

/*
 * Looks up the proportional Latin / UI punctuation kerning adjustment in
 * 1/1000 em units (negative = tighten, positive = widen, 0 = no adjustment).
 */
int16_t kira_font_atlas_kerning_em1000(uint32_t left_cp, uint32_t right_cp);

/*
 * Returns the kerning adjustment scaled to 26.6 fixed-point subpixel units
 * (64 == 1.0 px) for the requested ppem size.
 */
int32_t kira_font_atlas_kerning_q6(uint32_t left_cp,
                                   uint32_t right_cp,
                                   uint16_t ppem);

/*
 * Built-in deterministic self-test verifying dimension validation, shelf packing
 * without overlap, 1 px gutter enforcement, cache hit/miss + LRU eviction,
 * SDF/MSDF metadata, and kerning pair lookups.
 * Returns 0 on success, negative error code on failure.
 */
int kira_font_atlas_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FONT_ATLAS_H */
