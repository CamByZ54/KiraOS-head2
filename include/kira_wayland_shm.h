#ifndef KIRA_WAYLAND_SHM_H
#define KIRA_WAYLAND_SHM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Wayland wl_shm Shared-Memory Pool &
 * Double-Buffered Surface Swapchain
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_wlshm_ / KIRA_WLSHM_.
 *
 * Implements:
 *   - Anonymous shared-memory backing fd via memfd_create(MFD_CLOEXEC |
 *     MFD_ALLOW_SEALING) + F_SEAL_SHRINK (with mkstemp + unlink fallback)
 *   - Refcounted wl_shm_pool lifecycle: create, monotonic grow-only resize,
 *     and safe pool-destroy-before-buffer-destroy lifetime management
 *   - wl_buffer creation with strict integer-overflow and pool-bounds validation
 *   - Double-buffered surface swapchain with acquire_back, commit, release_front,
 *     compositor busy-flag tracking, and cross-mmap fd pixel verification
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Pool and swapchain constants */
#define KIRA_WLSHM_MAX_POOL_BYTES        (256UL * 1024UL * 1024UL)
#define KIRA_WLSHM_SWAPCHAIN_BUFFERS     2U
#define KIRA_WLSHM_BUFFER_ALIGN          64U

/* Standard Wayland wl_shm_format pixel formats */
typedef enum {
    KIRA_WLSHM_FORMAT_ARGB8888    = 0x00000000U, /* 32-bit ARGB (4 Bpp) */
    KIRA_WLSHM_FORMAT_XRGB8888    = 0x00000001U, /* 32-bit XRGB (4 Bpp) */
    KIRA_WLSHM_FORMAT_RGB565      = 0x36314752U, /* 16-bit RGB565 (2 Bpp, 'RG16') */
    KIRA_WLSHM_FORMAT_ABGR8888    = 0x34324241U, /* 32-bit ABGR (4 Bpp, 'AB24') */
    KIRA_WLSHM_FORMAT_XBGR8888    = 0x34324258U, /* 32-bit XBGR (4 Bpp, 'XB24') */
    KIRA_WLSHM_FORMAT_ARGB2101010 = 0x30335241U, /* 32-bit ARGB10 (4 Bpp, 'AR30') */
    KIRA_WLSHM_FORMAT_XRGB2101010 = 0x30335258U  /* 32-bit XRGB10 (4 Bpp, 'XR30') */
} kira_wlshm_format_t;

/* Return status codes */
typedef enum {
    KIRA_WLSHM_OK                     =  0,
    KIRA_WLSHM_ERR_INVALID_ARG        = -1,
    KIRA_WLSHM_ERR_NO_MEM             = -2,
    KIRA_WLSHM_ERR_IO                 = -3,
    KIRA_WLSHM_ERR_OVERFLOW           = -4,
    KIRA_WLSHM_ERR_OUT_OF_BOUNDS      = -5,
    KIRA_WLSHM_ERR_SHRINK_FORBIDDEN   = -6,
    KIRA_WLSHM_ERR_BUSY               = -7,
    KIRA_WLSHM_ERR_STATE              = -8,
    KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT = -9
} kira_wlshm_status_t;

/* Shared-memory pool (wl_shm_pool) */
typedef struct kira_wlshm_pool {
    int      fd;
    void    *data;
    size_t   size;
    uint32_t buffer_count;
    uint32_t resize_count;
    uint32_t refcount;
} kira_wlshm_pool_t;

/* Shared-memory buffer (wl_buffer backed by a wl_shm_pool slice) */
typedef struct kira_wlshm_buffer {
    kira_wlshm_pool_t  *pool;
    size_t              offset;
    uint32_t            width;
    uint32_t            height;
    uint32_t            stride;
    kira_wlshm_format_t format;
    size_t              byte_size;
    bool                busy;
    uint32_t            id;
} kira_wlshm_buffer_t;

/* Double-buffered Wayland surface swapchain */
typedef struct kira_wlshm_swapchain {
    kira_wlshm_pool_t   *pool;
    kira_wlshm_buffer_t *buffers[KIRA_WLSHM_SWAPCHAIN_BUFFERS];
    uint32_t             width;
    uint32_t             height;
    uint32_t             stride;
    kira_wlshm_format_t  format;
    int                  front_idx;
    int                  back_idx;
    uint64_t             frame_serial;
    uint64_t             release_count;
    bool                 initialized;
} kira_wlshm_swapchain_t;

/* Format helpers */
bool        kira_wlshm_format_valid(kira_wlshm_format_t format);
uint32_t    kira_wlshm_format_bpp(kira_wlshm_format_t format);
const char *kira_wlshm_format_name(kira_wlshm_format_t format);
const char *kira_wlshm_status_str(kira_wlshm_status_t status);

/* wl_shm_pool operations */
kira_wlshm_pool_t  *kira_wlshm_pool_create(size_t bytes);
kira_wlshm_status_t kira_wlshm_pool_resize(kira_wlshm_pool_t *pool, size_t new_bytes);
void                kira_wlshm_pool_destroy(kira_wlshm_pool_t *pool);

int                 kira_wlshm_pool_fd(const kira_wlshm_pool_t *pool);
void               *kira_wlshm_pool_data(const kira_wlshm_pool_t *pool);
size_t              kira_wlshm_pool_size(const kira_wlshm_pool_t *pool);

/* wl_buffer operations */
kira_wlshm_buffer_t *kira_wlshm_buffer_create(kira_wlshm_pool_t *pool,
                                              size_t offset,
                                              uint32_t width,
                                              uint32_t height,
                                              uint32_t stride,
                                              kira_wlshm_format_t format);

kira_wlshm_buffer_t *kira_wlshm_buffer_create_ex(kira_wlshm_pool_t *pool,
                                                 size_t offset,
                                                 uint32_t width,
                                                 uint32_t height,
                                                 uint32_t stride,
                                                 kira_wlshm_format_t format,
                                                 kira_wlshm_status_t *out_status);

void                kira_wlshm_buffer_destroy(kira_wlshm_buffer_t *buf);
void               *kira_wlshm_buffer_data(const kira_wlshm_buffer_t *buf);

kira_wlshm_status_t kira_wlshm_buffer_write_pixel(kira_wlshm_buffer_t *buf,
                                                  uint32_t x,
                                                  uint32_t y,
                                                  uint32_t pixel);
kira_wlshm_status_t kira_wlshm_buffer_read_pixel(const kira_wlshm_buffer_t *buf,
                                                 uint32_t x,
                                                 uint32_t y,
                                                 uint32_t *out_pixel);
kira_wlshm_status_t kira_wlshm_buffer_fill(kira_wlshm_buffer_t *buf, uint32_t pixel);

/* Double-buffered swapchain operations */
kira_wlshm_status_t kira_wlshm_swapchain_init(kira_wlshm_swapchain_t *sc,
                                              uint32_t width,
                                              uint32_t height,
                                              kira_wlshm_format_t format);

void                kira_wlshm_swapchain_destroy(kira_wlshm_swapchain_t *sc);

kira_wlshm_status_t kira_wlshm_swapchain_acquire_back(kira_wlshm_swapchain_t *sc,
                                                      kira_wlshm_buffer_t **out_buf);

kira_wlshm_status_t kira_wlshm_swapchain_commit(kira_wlshm_swapchain_t *sc,
                                                kira_wlshm_buffer_t **out_committed);

kira_wlshm_status_t kira_wlshm_swapchain_release_front(kira_wlshm_swapchain_t *sc);

kira_wlshm_status_t kira_wlshm_swapchain_resize(kira_wlshm_swapchain_t *sc,
                                                uint32_t new_width,
                                                uint32_t new_height);

kira_wlshm_buffer_t *kira_wlshm_swapchain_front(const kira_wlshm_swapchain_t *sc);
kira_wlshm_buffer_t *kira_wlshm_swapchain_back(const kira_wlshm_swapchain_t *sc);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_SHM_H */
