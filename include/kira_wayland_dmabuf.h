#ifndef KIRA_WAYLAND_DMABUF_H
#define KIRA_WAYLAND_DMABUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * KiraOS v0.1.0-alpha Wayland zwp_linux_dmabuf_v1 (v4) Feedback Tranche,
 * Plane-Params Validator & Direct-Scanout Format/Modifier Negotiator
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_wldma_ / KIRA_WLDMA_.
 *
 * Implements:
 *   - zwp_linux_dmabuf_feedback_v1 16-byte format-modifier table
 *     (kira_wldma_table_t) with atomic wire-format serialization/deserialization
 *   - Feedback tranches (KIRA_WLDMA_TRANCHE_SCANOUT vs
 *     KIRA_WLDMA_TRANCHE_RENDER) with dev_t target_device, tranche flags
 *     (KIRA_WLDMA_TRANCHE_FLAG_SCANOUT), and uint16_t table index lists
 *   - DRM FourCC & modifier vendor/class taxonomy (COMPRESSED, TILED, LINEAR)
 *   - Overflow-safe DMA-BUF plane parameter validator (kira_wldma_validate_buffer_params)
 *   - Direct-scanout & composition negotiator (kira_wldma_negotiate) that
 *     prefers SCANOUT tranches with compressed/tiled modifiers when fullscreen,
 *     falling back to RENDER tranches and finally LINEAR
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Table and tranche capacity limits */
#define KIRA_WLDMA_MAX_ENTRIES          256U
#define KIRA_WLDMA_MAX_TRANCHES         16U
#define KIRA_WLDMA_MAX_TRANCHE_INDICES  256U
#define KIRA_WLDMA_WIRE_ENTRY_SIZE      16U
#define KIRA_WLDMA_FOURCC_STR_SIZE      5U
#define KIRA_WLDMA_MAX_PLANES           4U

/* Construct a 32-bit little-endian DRM FourCC code */
#define KIRA_WLDMA_FOURCC(a, b, c, d)                            \
    ((uint32_t)(uint8_t)(a) |                                    \
     ((uint32_t)(uint8_t)(b) << 8) |                             \
     ((uint32_t)(uint8_t)(c) << 16) |                            \
     ((uint32_t)(uint8_t)(d) << 24))

/* Standard Linux DRM FourCC pixel formats */
#define KIRA_WLDMA_FORMAT_XRGB8888      KIRA_WLDMA_FOURCC('X', 'R', '2', '4')
#define KIRA_WLDMA_FORMAT_ARGB8888      KIRA_WLDMA_FOURCC('A', 'R', '2', '4')
#define KIRA_WLDMA_FORMAT_XBGR8888      KIRA_WLDMA_FOURCC('X', 'B', '2', '4')
#define KIRA_WLDMA_FORMAT_ABGR8888      KIRA_WLDMA_FOURCC('A', 'B', '2', '4')
#define KIRA_WLDMA_FORMAT_RGB565        KIRA_WLDMA_FOURCC('R', 'G', '1', '6')
#define KIRA_WLDMA_FORMAT_XRGB2101010   KIRA_WLDMA_FOURCC('X', 'R', '3', '0')
#define KIRA_WLDMA_FORMAT_ARGB2101010   KIRA_WLDMA_FOURCC('A', 'R', '3', '0')
#define KIRA_WLDMA_FORMAT_ABGR2101010   KIRA_WLDMA_FOURCC('A', 'B', '3', '0')
#define KIRA_WLDMA_FORMAT_NV12          KIRA_WLDMA_FOURCC('N', 'V', '1', '2')
#define KIRA_WLDMA_FORMAT_P010          KIRA_WLDMA_FOURCC('P', '0', '1', '0')
#define KIRA_WLDMA_FORMAT_YUV420        KIRA_WLDMA_FOURCC('Y', 'U', '1', '2')

/* DRM format modifier vendor prefixes (bits 63..56) */
#define KIRA_WLDMA_MOD_VENDOR_NONE      0x00U
#define KIRA_WLDMA_MOD_VENDOR_INTEL     0x01U
#define KIRA_WLDMA_MOD_VENDOR_AMD       0x02U
#define KIRA_WLDMA_MOD_VENDOR_NVIDIA    0x03U
#define KIRA_WLDMA_MOD_VENDOR_QCOM      0x05U
#define KIRA_WLDMA_MOD_VENDOR_ARM       0x08U

#define KIRA_WLDMA_MOD_CODE(vendor, val)                         \
    ((((uint64_t)(vendor) & 0xFFULL) << 56) |                    \
     ((uint64_t)(val) & 0x00FFFFFFFFFFFFFFULL))

/* Standard DRM format modifiers */
#define KIRA_WLDMA_MOD_LINEAR           KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_NONE, 0x0ULL)
#define KIRA_WLDMA_MOD_INVALID          KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_NONE, 0x00FFFFFFFFFFFFFFULL)

/* Intel i915 / Xe modifiers */
#define KIRA_WLDMA_MOD_I915_X_TILED             KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 1ULL)
#define KIRA_WLDMA_MOD_I915_Y_TILED             KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 2ULL)
#define KIRA_WLDMA_MOD_I915_Y_TILED_CCS         KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 4ULL)
#define KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 6ULL)
#define KIRA_WLDMA_MOD_I915_4_TILED             KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 9ULL)
#define KIRA_WLDMA_MOD_I915_4_TILED_DG2_RC_CCS  KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_INTEL, 10ULL)

/* AMD GFX9/10/11 modifiers (bit 13 = DCC compression flag in AMD modifier layout) */
#define KIRA_WLDMA_AMD_DCC_BIT                  (1ULL << 13)
#define KIRA_WLDMA_MOD_AMD_GFX9_64K_S           KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_AMD, 0x0000000000000902ULL)
#define KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC     KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_AMD, 0x0000000000002B02ULL)
#define KIRA_WLDMA_MOD_AMD_GFX11_64K_R_X_DCC    KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_AMD, 0x0000000000003B04ULL)

/* NVIDIA block-linear modifier */
#define KIRA_WLDMA_MOD_NVIDIA_BLOCK_LINEAR_2D   KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_NVIDIA, 0x0000000000000014ULL)

/* ARM AFBC modifiers (compressed framebuffer) */
#define KIRA_WLDMA_MOD_ARM_AFBC_16X16           KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_ARM, 0x0000000000000001ULL)
#define KIRA_WLDMA_MOD_ARM_AFBC_16X16_YTR       KIRA_WLDMA_MOD_CODE(KIRA_WLDMA_MOD_VENDOR_ARM, 0x0000000000000011ULL)

/* zwp_linux_dmabuf_feedback_v1 tranche flags */
#define KIRA_WLDMA_TRANCHE_FLAG_NONE            0U
#define KIRA_WLDMA_TRANCHE_FLAG_SCANOUT         (1U << 0)

/* Return status codes */
typedef enum {
    KIRA_WLDMA_OK = 0,
    KIRA_WLDMA_ERR_INVALID_ARG = -1,
    KIRA_WLDMA_ERR_FULL = -2,
    KIRA_WLDMA_ERR_OUT_OF_RANGE = -3,
    KIRA_WLDMA_ERR_NO_MATCH = -4,
    KIRA_WLDMA_ERR_CORRUPT = -5,
    KIRA_WLDMA_ERR_BUFFER_TOO_SMALL = -6
} kira_wldma_status_t;

/* Feedback tranche role */
typedef enum {
    KIRA_WLDMA_TRANCHE_RENDER = 0,
    KIRA_WLDMA_TRANCHE_SCANOUT = 1
} kira_wldma_tranche_kind_t;

/* DRM modifier layout classification */
typedef enum {
    KIRA_WLDMA_MOD_CLASS_INVALID = 0,
    KIRA_WLDMA_MOD_CLASS_LINEAR = 1,
    KIRA_WLDMA_MOD_CLASS_TILED = 2,
    KIRA_WLDMA_MOD_CLASS_COMPRESSED = 3
} kira_wldma_mod_class_t;

/*
 * Packed 16-byte zwp_linux_dmabuf_feedback_v1 format table entry.
 * Matches the Wayland mmap format_table wire layout.
 */
typedef struct {
    uint32_t fourcc;
    uint32_t padding;
    uint64_t modifier;
} kira_wldma_format_entry_t;

/* Client-advertised (fourcc, modifier) pair */
typedef struct {
    uint32_t fourcc;
    uint64_t modifier;
} kira_wldma_pair_t;

/* Feedback tranche describing a target DRM device, role/flags, and table indices */
typedef struct {
    kira_wldma_tranche_kind_t kind;
    dev_t target_device;
    uint32_t flags;
    uint16_t indices[KIRA_WLDMA_MAX_TRANCHE_INDICES];
    size_t index_count;
} kira_wldma_tranche_t;

/* Complete zwp_linux_dmabuf_feedback_v1 format-modifier table and tranches */
typedef struct {
    dev_t main_device;
    kira_wldma_format_entry_t entries[KIRA_WLDMA_MAX_ENTRIES];
    size_t entry_count;
    kira_wldma_tranche_t tranches[KIRA_WLDMA_MAX_TRANCHES];
    size_t tranche_count;
    uint32_t generation;
} kira_wldma_table_t;

/* DMA-BUF plane descriptor for buffer parameter validation */
typedef struct {
    int fd;
    uint32_t plane_idx;
    uint32_t offset;
    uint32_t stride;
    uint64_t size_bytes;
} kira_wldma_plane_desc_t;

/* Negotiator policy hints */
typedef struct {
    bool fullscreen_hint;
    uint32_t preferred_fourcc;
    bool require_preferred_fourcc;
    dev_t client_device;
    bool allow_cross_device;
} kira_wldma_negotiate_opts_t;

/* Negotiation outcome */
typedef struct {
    uint32_t fourcc;
    uint64_t modifier;
    dev_t target_device;
    kira_wldma_tranche_kind_t tranche_kind;
    uint32_t tranche_flags;
    size_t tranche_index;
    uint16_t table_index;
    kira_wldma_mod_class_t mod_class;
    bool direct_scanout;
    bool used_linear_fallback;
    uint32_t score;
} kira_wldma_result_t;

/* Device ID helpers (Linux dev_t major/minor encoding) */
dev_t kira_wldma_dev_make(uint32_t major, uint32_t minor);
uint32_t kira_wldma_dev_major(dev_t dev);
uint32_t kira_wldma_dev_minor(dev_t dev);

/* Format & modifier classification helpers */
uint8_t kira_wldma_mod_vendor(uint64_t modifier);
kira_wldma_mod_class_t kira_wldma_mod_class(uint64_t modifier);
kira_wldma_status_t kira_wldma_fourcc_to_str(uint32_t fourcc, char out[KIRA_WLDMA_FOURCC_STR_SIZE]);
const char *kira_wldma_mod_class_name(kira_wldma_mod_class_t mod_class);
const char *kira_wldma_tranche_kind_name(kira_wldma_tranche_kind_t kind);

/* Table & tranche management */
kira_wldma_status_t kira_wldma_table_init(kira_wldma_table_t *table, dev_t main_device);
kira_wldma_status_t kira_wldma_table_add_entry(
    kira_wldma_table_t *table,
    uint32_t fourcc,
    uint64_t modifier,
    uint16_t *out_index);
kira_wldma_status_t kira_wldma_table_find_entry(
    const kira_wldma_table_t *table,
    uint32_t fourcc,
    uint64_t modifier,
    uint16_t *out_index);
kira_wldma_status_t kira_wldma_table_add_tranche(
    kira_wldma_table_t *table,
    kira_wldma_tranche_kind_t kind,
    dev_t target_device,
    uint32_t flags,
    size_t *out_tranche_idx);
kira_wldma_status_t kira_wldma_tranche_add_index(
    kira_wldma_table_t *table,
    size_t tranche_idx,
    uint16_t entry_index);
kira_wldma_status_t kira_wldma_tranche_add_pair(
    kira_wldma_table_t *table,
    size_t tranche_idx,
    uint32_t fourcc,
    uint64_t modifier);
kira_wldma_status_t kira_wldma_table_validate(const kira_wldma_table_t *table);

/* zwp_linux_dmabuf_feedback_v1 16-byte format_table wire codec */
kira_wldma_status_t kira_wldma_table_serialize_wire(
    const kira_wldma_table_t *table,
    uint8_t *buf,
    size_t buf_size,
    size_t *out_written);
kira_wldma_status_t kira_wldma_table_deserialize_wire(
    kira_wldma_table_t *table,
    const uint8_t *buf,
    size_t buf_size);

/* Overflow-safe DMA-BUF buffer & plane parameter validator */
int kira_wldma_validate_buffer_params(uint32_t width, uint32_t height,
                                      uint32_t fourcc, uint64_t modifier,
                                      const kira_wldma_plane_desc_t *planes,
                                      size_t plane_count);

/* Format/modifier direct-scanout & render negotiator */
kira_wldma_status_t kira_wldma_negotiate(
    const kira_wldma_table_t *table,
    const kira_wldma_pair_t *client_pairs,
    size_t client_pair_count,
    const kira_wldma_negotiate_opts_t *opts,
    kira_wldma_result_t *out_result);

/* Explicit syncobj fence bridge (wp_linux_drm_syncobj_v1 timeline points) */
typedef struct {
    int acquire_syncobj_fd;
    uint64_t acquire_point;
    int release_syncobj_fd;
    uint64_t release_point;
    bool explicit_sync_active;
} kira_dmabuf_syncobj_t;

int kira_dmabuf_attach_syncobj(kira_dmabuf_syncobj_t *s,
                               int acq_fd, uint64_t acq_pt,
                               int rel_fd, uint64_t rel_pt);
int kira_dmabuf_advance_syncobj(kira_dmabuf_syncobj_t *s,
                                uint64_t next_acq_pt, uint64_t next_rel_pt);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_DMABUF_H */
