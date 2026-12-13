#ifndef KIRA_FOLIO_PIN_H
#define KIRA_FOLIO_PIN_H

/*
 * N155 Kira-FolioPin: Compositor Work-Area Surface Pinning & Occlusion Culling
 *
 * Pure ISO C11, zero static mutable globals (0 B .bss), zero heap allocations,
 * zero libm dependencies, stack-safe structs.
 *
 * Provides:
 *   - Overflow-safe 64-bit clamping of surface coordinates into the compositor
 *     work area so no window overlaps the top bar or dock
 *   - Upsert management for up to KIRA_FOLIO_MAX_SURFACES (16) pinned surfaces
 *   - Higher-Z opaque surface full-occlusion visibility culling
 *   - Deterministic built-in self-test (kira_folio_selftest)
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FOLIO_MAX_SURFACES 16u

typedef struct {
    uint32_t id;
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    uint16_t z_order;
    uint8_t  pinned;
    uint8_t  opaque;
    uint8_t  visible;
    uint8_t  _pad;
} kira_folio_surface_t;

typedef struct {
    kira_folio_surface_t surfaces[KIRA_FOLIO_MAX_SURFACES];
    uint32_t             count;
    int32_t              work_x;
    int32_t              work_y;
    int32_t              work_w;
    int32_t              work_h;
} kira_folio_ctx_t;

/*
 * Initializes a FolioPin compositor context with the given work area.
 * Returns 0 on success, or a negative error code if ctx is NULL or work area
 * dimensions are non-positive or overflow int32_t bounds.
 */
int kira_folio_init(kira_folio_ctx_t *ctx,
                    int32_t work_x,
                    int32_t work_y,
                    int32_t work_w,
                    int32_t work_h);

/*
 * Clamps surface coordinates and size inside the context work area (preventing
 * top-bar/dock overlap and signed integer overflow) and updates an existing
 * surface with the same id or inserts a new one.
 * Returns 0 on success, or a negative error code on invalid input or capacity
 * overflow.
 */
int kira_folio_pin_surface(kira_folio_ctx_t *ctx,
                           uint32_t id,
                           int32_t x,
                           int32_t y,
                           int32_t w,
                           int32_t h,
                           uint16_t z_order,
                           uint8_t opaque);

/*
 * Marks any surface completely covered by a higher z_order opaque surface as
 * visible = 0 (and visible = 1 otherwise).
 * Returns the number of visible surfaces, or 0 if ctx is NULL.
 */
uint32_t kira_folio_cull_occluded(kira_folio_ctx_t *ctx);

/*
 * Runs deterministic built-in verification of clamping, overflow safety,
 * z-order occlusion culling, duplicate id updates, capacity bounds, and
 * null-pointer checks.
 * Returns 0 on PASS, or a negative error code on failure.
 */
int kira_folio_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FOLIO_PIN_H */
