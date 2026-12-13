#ifndef KIRA_DMABUF_H
#define KIRA_DMABUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.2.0 Zero-Copy DMA-BUF / DRM FourCC Pixel Format & Multi-Plane
 * GPU Buffer Layout Calculator
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Real Linux DRM FourCC pixel format codes (XRGB8888, ARGB8888, RGB565,
 *     ABGR2101010, NV12, P010, YUV420)
 *   - Real Linux DRM format modifiers (LINEAR, I915_X_TILED, I915_Y_TILED,
 *     AMD_DCC, ARM_AFBC)
 *   - Multi-plane GPU buffer layout calculator with power-of-two stride
 *     alignment, tile-aware pitch/height alignment, plane offsets, sizes,
 *     total/page-aligned allocation sizes, and overflow/subsampling validation
 *   - FourCC ASCII formatting and KMS/DRM scanout compatibility checks
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum number of planes per DMA-BUF (matches DRM_FORMAT_MAX_PLANES) */
#define KIRA_DMABUF_MAX_PLANES         4U

/* Standard DMA-BUF backing allocation page size (4 KiB) */
#define KIRA_DMABUF_PAGE_SIZE          4096U

/* Minimum buffer size for FourCC string formatting ("ABCD\0") */
#define KIRA_DMABUF_FOURCC_STR_SIZE    5U

/* Construct a 32-bit little-endian DRM FourCC code */
#define KIRA_DMABUF_FOURCC(a, b, c, d)                          \
    ((uint32_t)(uint8_t)(a) |                                   \
     ((uint32_t)(uint8_t)(b) << 8) |                            \
     ((uint32_t)(uint8_t)(c) << 16) |                           \
     ((uint32_t)(uint8_t)(d) << 24))

/* Real Linux DRM FourCC pixel format codes (uapi/drm/drm_fourcc.h) */
#define KIRA_DMABUF_FORMAT_XRGB8888    KIRA_DMABUF_FOURCC('X', 'R', '2', '4')
#define KIRA_DMABUF_FORMAT_ARGB8888    KIRA_DMABUF_FOURCC('A', 'R', '2', '4')
#define KIRA_DMABUF_FORMAT_RGB565      KIRA_DMABUF_FOURCC('R', 'G', '1', '6')
#define KIRA_DMABUF_FORMAT_ABGR2101010 KIRA_DMABUF_FOURCC('A', 'B', '3', '0')
#define KIRA_DMABUF_FORMAT_NV12        KIRA_DMABUF_FOURCC('N', 'V', '1', '2')
#define KIRA_DMABUF_FORMAT_P010        KIRA_DMABUF_FOURCC('P', '0', '1', '0')
#define KIRA_DMABUF_FORMAT_YUV420      KIRA_DMABUF_FOURCC('Y', 'U', '1', '2')

/* DRM Format Modifier vendor prefixes (top 8 bits) */
#define KIRA_DMABUF_MOD_VENDOR_NONE    0x00U
#define KIRA_DMABUF_MOD_VENDOR_INTEL   0x01U
#define KIRA_DMABUF_MOD_VENDOR_AMD     0x02U
#define KIRA_DMABUF_MOD_VENDOR_ARM     0x08U

#define KIRA_DMABUF_FOURCC_MOD_CODE(vendor, val)                \
    ((((uint64_t)(vendor)) << 56) |                             \
     ((uint64_t)(val) & 0x00ffffffffffffffULL))

/* Real Linux DRM format modifiers (uapi/drm/drm_fourcc.h) */
#define KIRA_DMABUF_MOD_LINEAR                                  \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_NONE, 0ULL)

#define KIRA_DMABUF_MOD_INVALID                                 \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_NONE,    \
                                0x00ffffffffffffffULL)

#define KIRA_DMABUF_MOD_I915_X_TILED                            \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_INTEL, 1ULL)

#define KIRA_DMABUF_MOD_I915_Y_TILED                            \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_INTEL, 2ULL)

/*
 * AMD GFX10+ 64KB_S_X tile (tile=2) with DCC enabled (bit 13) and
 * DCC retile (bit 16), matching AMD_FMT_MOD in drm_fourcc.h.
 */
#define KIRA_DMABUF_MOD_AMD_DCC                                 \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_AMD,     \
                                (2ULL) | (1ULL << 13) | (1ULL << 16))

/*
 * ARM AFBC 16x16 superblock with YTR (YCbCr transform) and sparse layout,
 * matching DRM_FORMAT_MOD_ARM_AFBC(...) in drm_fourcc.h.
 */
#define KIRA_DMABUF_MOD_ARM_AFBC                                \
    KIRA_DMABUF_FOURCC_MOD_CODE(KIRA_DMABUF_MOD_VENDOR_ARM,     \
                                (1ULL << 52) | 1ULL |           \
                                (1ULL << 4) | (1ULL << 6))

/* Status / error codes */
typedef enum {
    KIRA_DMABUF_OK            =  0,
    KIRA_DMABUF_ERR_ARGS      = -1,
    KIRA_DMABUF_ERR_FORMAT    = -2,
    KIRA_DMABUF_ERR_MODIFIER  = -3,
    KIRA_DMABUF_ERR_DIMENSION = -4,
    KIRA_DMABUF_ERR_SUBSAMPLE = -5,
    KIRA_DMABUF_ERR_ALIGN     = -6,
    KIRA_DMABUF_ERR_OVERFLOW  = -7
} kira_dmabuf_status_t;

/* Static descriptor for a supported DRM FourCC pixel format */
typedef struct {
    uint32_t    fourcc;
    const char *name;
    uint8_t     num_planes;
    uint8_t     hsub;                              /* Horizontal chroma subsampling */
    uint8_t     vsub;                              /* Vertical chroma subsampling   */
    uint8_t     bits_per_pixel;                    /* Effective average bpp         */
    uint8_t     cpp[KIRA_DMABUF_MAX_PLANES];       /* Bytes per pixel/element/plane */
    bool        is_yuv;
    bool        has_alpha;
} kira_dmabuf_format_info_t;

/* Per-plane geometry and byte layout */
typedef struct {
    uint32_t width;            /* Logical plane width in elements/pixels        */
    uint32_t height;           /* Logical plane height in lines                 */
    uint32_t aligned_height;   /* Tile-aligned plane height in lines            */
    uint32_t cpp;              /* Bytes per pixel/element in this plane         */
    uint32_t pitch;            /* Row stride in bytes (aligned)                 */
    uint64_t offset;           /* Byte offset from start of DMA-BUF allocation  */
    uint64_t size;             /* Plane size in bytes (including tile/meta pad) */
} kira_dmabuf_plane_t;

/* Complete multi-plane DMA-BUF layout */
typedef struct {
    uint32_t            fourcc;
    uint64_t            modifier;
    uint32_t            width;
    uint32_t            height;
    uint32_t            stride_align;        /* Requested stride alignment      */
    uint32_t            effective_align;     /* Effective stride alignment used */
    uint8_t             num_planes;
    kira_dmabuf_plane_t planes[KIRA_DMABUF_MAX_PLANES];
    uint64_t            total_size;          /* Exact sum of plane sizes        */
    uint64_t            alloc_size;          /* 4 KiB page-aligned alloc size   */
    bool                scanout_compatible;  /* KMS/DRM scanout compatibility   */
} kira_dmabuf_layout_t;

/*
 * Calculate the complete multi-plane GPU buffer layout for a DMA-BUF.
 *
 * Parameters:
 *   fourcc       - One of KIRA_DMABUF_FORMAT_* DRM FourCC codes.
 *   modifier     - One of KIRA_DMABUF_MOD_* DRM format modifiers.
 *   width        - Image width in pixels (must be > 0; even for 4:2:0).
 *   height       - Image height in pixels (must be > 0; even for 4:2:0).
 *   stride_align - Requested row stride alignment in bytes (must be a
 *                  non-zero power of two, e.g. 64 or 256).
 *   layout       - Output layout structure (must be non-NULL).
 *
 * Returns KIRA_DMABUF_OK on success or a negative kira_dmabuf_status_t code.
 */
kira_dmabuf_status_t kira_dmabuf_calc_layout(
    uint32_t              fourcc,
    uint64_t              modifier,
    uint32_t              width,
    uint32_t              height,
    uint32_t              stride_align,
    kira_dmabuf_layout_t *layout);

/*
 * Format a 32-bit DRM FourCC code as a 4-character null-terminated ASCII
 * string (e.g. "XR24", "NV12", "YU12"). Non-printable bytes are rendered
 * as '?'. Requires buf != NULL and buf_size >= KIRA_DMABUF_FOURCC_STR_SIZE.
 *
 * Returns buf on success, or NULL if arguments are invalid.
 */
const char *kira_dmabuf_fourcc_str(uint32_t fourcc, char *buf, size_t buf_size);

/*
 * Check whether a (fourcc, modifier) pair is compatible with direct KMS/DRM
 * display scanout.
 */
bool kira_dmabuf_is_scanout_compatible(uint32_t fourcc, uint64_t modifier);

/*
 * Look up static metadata for a supported DRM FourCC pixel format.
 * Returns KIRA_DMABUF_OK on success, KIRA_DMABUF_ERR_ARGS if info is NULL,
 * or KIRA_DMABUF_ERR_FORMAT if fourcc is unsupported.
 */
kira_dmabuf_status_t kira_dmabuf_get_format_info(
    uint32_t                   fourcc,
    kira_dmabuf_format_info_t *info);

/*
 * Return a human-readable static name for a DRM format modifier.
 */
const char *kira_dmabuf_modifier_name(uint64_t modifier);

/*
 * Validate that a layout fits cleanly inside a backing DMA-BUF allocation of
 * size `backing_size` bytes with non-overlapping planes and valid alignment.
 */
bool kira_dmabuf_validate_export(
    const kira_dmabuf_layout_t *layout,
    uint64_t                    backing_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DMABUF_H */
