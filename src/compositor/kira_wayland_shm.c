#define _GNU_SOURCE

#include "kira_wayland_shm.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

static uint32_t g_kira_wlshm_next_buf_id = 1U;

/* Overflow-safe alignment upward to a power-of-two boundary */
static bool kira_wlshm_align_up(size_t value, size_t align, size_t *out) {
    if (align == 0U || (align & (align - 1U)) != 0U) {
        return false;
    }
    size_t mask = align - 1U;
    if (value > SIZE_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

/* Create an anonymous fd sized to `bytes` (prefer memfd_create + F_SEAL_SHRINK) */
static int kira_wlshm_create_anon_fd(size_t bytes) {
    if (bytes == 0U || bytes > KIRA_WLSHM_MAX_POOL_BYTES) {
        return -1;
    }

    int fd = -1;
    bool used_memfd = false;

#if defined(__linux__) && defined(MFD_CLOEXEC) && defined(MFD_ALLOW_SEALING)
    fd = memfd_create("kira-wl-shm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd >= 0) {
        used_memfd = true;
    }
#endif

    if (fd < 0) {
        const char *dir = getenv("XDG_RUNTIME_DIR");
        if (dir == NULL || dir[0] == '\0') {
            dir = getenv("TMPDIR");
        }
        if (dir == NULL || dir[0] == '\0') {
            dir = "/tmp";
        }

        char path[256];
        int n = snprintf(path, sizeof(path), "%s/kira_wlshm_XXXXXX", dir);
        if (n > 0 && (size_t)n < sizeof(path)) {
            fd = mkstemp(path);
        }
        if (fd < 0) {
            /* Fallback directly to /tmp if XDG_RUNTIME_DIR/TMPDIR is unwritable */
            snprintf(path, sizeof(path), "/tmp/kira_wlshm_XXXXXX");
            fd = mkstemp(path);
            if (fd < 0) {
                return -1;
            }
        }

        /* Immediately unlink so the backing inode is anonymous and auto-reclaimed */
        (void)unlink(path);

        /* Prevent fd leakage across exec */
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0) {
            (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }

    int rc;
    do {
        rc = ftruncate(fd, (off_t)bytes);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        close(fd);
        return -1;
    }

#if defined(__linux__) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK)
    if (used_memfd) {
        /* Prevent external truncation from triggering SIGBUS on mapped pages */
        (void)fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK);
    }
#else
    (void)used_memfd;
#endif

    return fd;
}

/* Drop a pool reference and release mapping/fd/storage when refcount reaches 0 */
static void kira_wlshm_pool_unref(kira_wlshm_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    if (pool->refcount > 0U) {
        pool->refcount--;
    }
    if (pool->refcount == 0U) {
        if (pool->data != NULL && pool->size > 0U) {
            munmap(pool->data, pool->size);
        }
        if (pool->fd >= 0) {
            close(pool->fd);
        }
        pool->data = NULL;
        pool->fd = -1;
        pool->size = 0U;
        free(pool);
    }
}

/* ---------------- Format & Status Helpers ---------------- */

bool kira_wlshm_format_valid(kira_wlshm_format_t format) {
    return kira_wlshm_format_bpp(format) != 0U;
}

uint32_t kira_wlshm_format_bpp(kira_wlshm_format_t format) {
    switch (format) {
        case KIRA_WLSHM_FORMAT_ARGB8888:
        case KIRA_WLSHM_FORMAT_XRGB8888:
        case KIRA_WLSHM_FORMAT_ABGR8888:
        case KIRA_WLSHM_FORMAT_XBGR8888:
        case KIRA_WLSHM_FORMAT_ARGB2101010:
        case KIRA_WLSHM_FORMAT_XRGB2101010:
            return 4U;
        case KIRA_WLSHM_FORMAT_RGB565:
            return 2U;
        default:
            return 0U;
    }
}

const char *kira_wlshm_format_name(kira_wlshm_format_t format) {
    switch (format) {
        case KIRA_WLSHM_FORMAT_ARGB8888:    return "ARGB8888";
        case KIRA_WLSHM_FORMAT_XRGB8888:    return "XRGB8888";
        case KIRA_WLSHM_FORMAT_RGB565:      return "RGB565";
        case KIRA_WLSHM_FORMAT_ABGR8888:    return "ABGR8888";
        case KIRA_WLSHM_FORMAT_XBGR8888:    return "XBGR8888";
        case KIRA_WLSHM_FORMAT_ARGB2101010: return "ARGB2101010";
        case KIRA_WLSHM_FORMAT_XRGB2101010: return "XRGB2101010";
        default:                            return "UNKNOWN";
    }
}

const char *kira_wlshm_status_str(kira_wlshm_status_t status) {
    switch (status) {
        case KIRA_WLSHM_OK:                     return "OK";
        case KIRA_WLSHM_ERR_INVALID_ARG:        return "INVALID_ARG";
        case KIRA_WLSHM_ERR_NO_MEM:             return "NO_MEM";
        case KIRA_WLSHM_ERR_IO:                 return "IO";
        case KIRA_WLSHM_ERR_OVERFLOW:           return "OVERFLOW";
        case KIRA_WLSHM_ERR_OUT_OF_BOUNDS:      return "OUT_OF_BOUNDS";
        case KIRA_WLSHM_ERR_SHRINK_FORBIDDEN:   return "SHRINK_FORBIDDEN";
        case KIRA_WLSHM_ERR_BUSY:               return "BUSY";
        case KIRA_WLSHM_ERR_STATE:              return "STATE";
        case KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT: return "UNSUPPORTED_FORMAT";
        default:                                return "UNKNOWN_STATUS";
    }
}

/* ---------------- wl_shm_pool Operations ---------------- */

kira_wlshm_pool_t *kira_wlshm_pool_create(size_t bytes) {
    if (bytes == 0U || bytes > KIRA_WLSHM_MAX_POOL_BYTES) {
        return NULL;
    }

    int fd = kira_wlshm_create_anon_fd(bytes);
    if (fd < 0) {
        return NULL;
    }

    void *mapping = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) {
        close(fd);
        return NULL;
    }

    kira_wlshm_pool_t *pool = (kira_wlshm_pool_t *)calloc(1U, sizeof(*pool));
    if (pool == NULL) {
        munmap(mapping, bytes);
        close(fd);
        return NULL;
    }

    pool->fd = fd;
    pool->data = mapping;
    pool->size = bytes;
    pool->buffer_count = 0U;
    pool->resize_count = 0U;
    pool->refcount = 1U;
    return pool;
}

kira_wlshm_status_t kira_wlshm_pool_resize(kira_wlshm_pool_t *pool, size_t new_bytes) {
    if (pool == NULL || pool->fd < 0 || pool->data == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (new_bytes == 0U) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (new_bytes < pool->size) {
        /* Per Wayland wl_shm_pool.resize: pools may only grow, never shrink */
        return KIRA_WLSHM_ERR_SHRINK_FORBIDDEN;
    }
    if (new_bytes > KIRA_WLSHM_MAX_POOL_BYTES) {
        return KIRA_WLSHM_ERR_OUT_OF_BOUNDS;
    }
    if (new_bytes == pool->size) {
        return KIRA_WLSHM_OK;
    }

    size_t old_size = pool->size;
    int rc;
    do {
        rc = ftruncate(pool->fd, (off_t)new_bytes);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        return KIRA_WLSHM_ERR_IO;
    }

    void *new_map = mmap(NULL, new_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, pool->fd, 0);
    if (new_map == MAP_FAILED) {
        /* Roll back backing file size on mmap failure (best-effort if F_SEAL_SHRINK is set) */
        do {
            rc = ftruncate(pool->fd, (off_t)old_size);
        } while (rc < 0 && errno == EINTR);
        (void)rc;
        return KIRA_WLSHM_ERR_NO_MEM;
    }

    munmap(pool->data, old_size);
    pool->data = new_map;
    pool->size = new_bytes;
    pool->resize_count++;
    return KIRA_WLSHM_OK;
}

void kira_wlshm_pool_destroy(kira_wlshm_pool_t *pool) {
    kira_wlshm_pool_unref(pool);
}

int kira_wlshm_pool_fd(const kira_wlshm_pool_t *pool) {
    return (pool != NULL) ? pool->fd : -1;
}

void *kira_wlshm_pool_data(const kira_wlshm_pool_t *pool) {
    return (pool != NULL) ? pool->data : NULL;
}

size_t kira_wlshm_pool_size(const kira_wlshm_pool_t *pool) {
    return (pool != NULL) ? pool->size : 0U;
}

/* ---------------- wl_buffer Operations ---------------- */

kira_wlshm_buffer_t *kira_wlshm_buffer_create_ex(kira_wlshm_pool_t *pool,
                                                 size_t offset,
                                                 uint32_t width,
                                                 uint32_t height,
                                                 uint32_t stride,
                                                 kira_wlshm_format_t format,
                                                 kira_wlshm_status_t *out_status) {
    kira_wlshm_status_t status = KIRA_WLSHM_OK;

    if (pool == NULL || pool->data == NULL || pool->fd < 0) {
        status = KIRA_WLSHM_ERR_INVALID_ARG;
        goto fail;
    }
    if (width == 0U || height == 0U || stride == 0U) {
        status = KIRA_WLSHM_ERR_INVALID_ARG;
        goto fail;
    }
    if (pool->refcount == UINT32_MAX) {
        status = KIRA_WLSHM_ERR_OVERFLOW;
        goto fail;
    }

    uint32_t bpp = kira_wlshm_format_bpp(format);
    if (bpp == 0U) {
        status = KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT;
        goto fail;
    }

    /* Check width * bpp overflow against uint32_t / size_t */
    if ((size_t)width > SIZE_MAX / (size_t)bpp) {
        status = KIRA_WLSHM_ERR_OVERFLOW;
        goto fail;
    }
    size_t min_stride = (size_t)width * (size_t)bpp;
    if ((size_t)stride < min_stride) {
        status = KIRA_WLSHM_ERR_INVALID_ARG;
        goto fail;
    }

    /* Check stride * height overflow */
    if ((size_t)stride > SIZE_MAX / (size_t)height) {
        status = KIRA_WLSHM_ERR_OVERFLOW;
        goto fail;
    }
    size_t byte_size = (size_t)stride * (size_t)height;

    /* Check offset + byte_size overflow */
    if (offset > SIZE_MAX - byte_size) {
        status = KIRA_WLSHM_ERR_OVERFLOW;
        goto fail;
    }
    size_t end_offset = offset + byte_size;

    /* Validate strictly within pool bounds */
    if (end_offset > pool->size) {
        status = KIRA_WLSHM_ERR_OUT_OF_BOUNDS;
        goto fail;
    }

    kira_wlshm_buffer_t *buf = (kira_wlshm_buffer_t *)calloc(1U, sizeof(*buf));
    if (buf == NULL) {
        status = KIRA_WLSHM_ERR_NO_MEM;
        goto fail;
    }

    buf->pool = pool;
    buf->offset = offset;
    buf->width = width;
    buf->height = height;
    buf->stride = stride;
    buf->format = format;
    buf->byte_size = byte_size;
    buf->busy = false;
    buf->id = g_kira_wlshm_next_buf_id++;

    pool->buffer_count++;
    pool->refcount++;

    if (out_status != NULL) {
        *out_status = KIRA_WLSHM_OK;
    }
    return buf;

fail:
    if (out_status != NULL) {
        *out_status = status;
    }
    return NULL;
}

kira_wlshm_buffer_t *kira_wlshm_buffer_create(kira_wlshm_pool_t *pool,
                                              size_t offset,
                                              uint32_t width,
                                              uint32_t height,
                                              uint32_t stride,
                                              kira_wlshm_format_t format) {
    return kira_wlshm_buffer_create_ex(pool, offset, width, height, stride, format, NULL);
}

void kira_wlshm_buffer_destroy(kira_wlshm_buffer_t *buf) {
    if (buf == NULL) {
        return;
    }
    kira_wlshm_pool_t *pool = buf->pool;
    if (pool != NULL) {
        if (pool->buffer_count > 0U) {
            pool->buffer_count--;
        }
        buf->pool = NULL;
        kira_wlshm_pool_unref(pool);
    }
    free(buf);
}

void *kira_wlshm_buffer_data(const kira_wlshm_buffer_t *buf) {
    if (buf == NULL || buf->pool == NULL || buf->pool->data == NULL) {
        return NULL;
    }
    if (buf->offset > buf->pool->size || buf->byte_size > buf->pool->size - buf->offset) {
        return NULL;
    }
    return (uint8_t *)buf->pool->data + buf->offset;
}

kira_wlshm_status_t kira_wlshm_buffer_write_pixel(kira_wlshm_buffer_t *buf,
                                                  uint32_t x,
                                                  uint32_t y,
                                                  uint32_t pixel) {
    if (buf == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (buf->busy) {
        return KIRA_WLSHM_ERR_BUSY;
    }
    if (x >= buf->width || y >= buf->height) {
        return KIRA_WLSHM_ERR_OUT_OF_BOUNDS;
    }
    uint8_t *base = (uint8_t *)kira_wlshm_buffer_data(buf);
    if (base == NULL) {
        return KIRA_WLSHM_ERR_STATE;
    }

    uint32_t bpp = kira_wlshm_format_bpp(buf->format);
    size_t pos = (size_t)y * (size_t)buf->stride + (size_t)x * (size_t)bpp;
    if (bpp == 4U) {
        memcpy(base + pos, &pixel, sizeof(uint32_t));
    } else if (bpp == 2U) {
        uint16_t p16 = (uint16_t)(pixel & 0xFFFFU);
        memcpy(base + pos, &p16, sizeof(uint16_t));
    } else {
        return KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT;
    }
    return KIRA_WLSHM_OK;
}

kira_wlshm_status_t kira_wlshm_buffer_read_pixel(const kira_wlshm_buffer_t *buf,
                                                 uint32_t x,
                                                 uint32_t y,
                                                 uint32_t *out_pixel) {
    if (buf == NULL || out_pixel == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (x >= buf->width || y >= buf->height) {
        return KIRA_WLSHM_ERR_OUT_OF_BOUNDS;
    }
    const uint8_t *base = (const uint8_t *)kira_wlshm_buffer_data(buf);
    if (base == NULL) {
        return KIRA_WLSHM_ERR_STATE;
    }

    uint32_t bpp = kira_wlshm_format_bpp(buf->format);
    size_t pos = (size_t)y * (size_t)buf->stride + (size_t)x * (size_t)bpp;
    if (bpp == 4U) {
        uint32_t p32 = 0U;
        memcpy(&p32, base + pos, sizeof(uint32_t));
        *out_pixel = p32;
    } else if (bpp == 2U) {
        uint16_t p16 = 0U;
        memcpy(&p16, base + pos, sizeof(uint16_t));
        *out_pixel = (uint32_t)p16;
    } else {
        return KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT;
    }
    return KIRA_WLSHM_OK;
}

kira_wlshm_status_t kira_wlshm_buffer_fill(kira_wlshm_buffer_t *buf, uint32_t pixel) {
    if (buf == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (buf->busy) {
        return KIRA_WLSHM_ERR_BUSY;
    }
    uint8_t *base = (uint8_t *)kira_wlshm_buffer_data(buf);
    if (base == NULL) {
        return KIRA_WLSHM_ERR_STATE;
    }

    uint32_t bpp = kira_wlshm_format_bpp(buf->format);
    if (bpp == 4U) {
        for (uint32_t y = 0U; y < buf->height; y++) {
            uint8_t *row = base + (size_t)y * (size_t)buf->stride;
            for (uint32_t x = 0U; x < buf->width; x++) {
                memcpy(row + (size_t)x * 4U, &pixel, sizeof(uint32_t));
            }
        }
    } else if (bpp == 2U) {
        uint16_t p16 = (uint16_t)(pixel & 0xFFFFU);
        for (uint32_t y = 0U; y < buf->height; y++) {
            uint8_t *row = base + (size_t)y * (size_t)buf->stride;
            for (uint32_t x = 0U; x < buf->width; x++) {
                memcpy(row + (size_t)x * 2U, &p16, sizeof(uint16_t));
            }
        }
    } else {
        return KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT;
    }
    return KIRA_WLSHM_OK;
}

/* ---------------- Double-Buffered Swapchain ---------------- */

static kira_wlshm_status_t kira_wlshm_compute_swapchain_layout(uint32_t width,
                                                               uint32_t height,
                                                               kira_wlshm_format_t format,
                                                               uint32_t *out_stride,
                                                               size_t *out_slot_bytes,
                                                               size_t *out_total_bytes) {
    if (width == 0U || height == 0U) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    uint32_t bpp = kira_wlshm_format_bpp(format);
    if (bpp == 0U) {
        return KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT;
    }
    if (width > UINT32_MAX / bpp) {
        return KIRA_WLSHM_ERR_OVERFLOW;
    }
    uint32_t stride = width * bpp;
    if ((size_t)stride > SIZE_MAX / (size_t)height) {
        return KIRA_WLSHM_ERR_OVERFLOW;
    }
    size_t raw_slot = (size_t)stride * (size_t)height;
    size_t aligned_slot = 0U;
    if (!kira_wlshm_align_up(raw_slot, KIRA_WLSHM_BUFFER_ALIGN, &aligned_slot)) {
        return KIRA_WLSHM_ERR_OVERFLOW;
    }
    if (aligned_slot > SIZE_MAX / KIRA_WLSHM_SWAPCHAIN_BUFFERS) {
        return KIRA_WLSHM_ERR_OVERFLOW;
    }
    size_t total = aligned_slot * KIRA_WLSHM_SWAPCHAIN_BUFFERS;
    if (total > KIRA_WLSHM_MAX_POOL_BYTES) {
        return KIRA_WLSHM_ERR_OUT_OF_BOUNDS;
    }

    *out_stride = stride;
    *out_slot_bytes = aligned_slot;
    *out_total_bytes = total;
    return KIRA_WLSHM_OK;
}

kira_wlshm_status_t kira_wlshm_swapchain_init(kira_wlshm_swapchain_t *sc,
                                              uint32_t width,
                                              uint32_t height,
                                              kira_wlshm_format_t format) {
    if (sc == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    memset(sc, 0, sizeof(*sc));
    sc->front_idx = -1;
    sc->back_idx = -1;

    uint32_t stride = 0U;
    size_t slot_bytes = 0U;
    size_t total_bytes = 0U;
    kira_wlshm_status_t st = kira_wlshm_compute_swapchain_layout(
        width, height, format, &stride, &slot_bytes, &total_bytes);
    if (st != KIRA_WLSHM_OK) {
        return st;
    }

    kira_wlshm_pool_t *pool = kira_wlshm_pool_create(total_bytes);
    if (pool == NULL) {
        return KIRA_WLSHM_ERR_NO_MEM;
    }

    for (uint32_t i = 0U; i < KIRA_WLSHM_SWAPCHAIN_BUFFERS; i++) {
        kira_wlshm_status_t bst = KIRA_WLSHM_OK;
        sc->buffers[i] = kira_wlshm_buffer_create_ex(
            pool, (size_t)i * slot_bytes, width, height, stride, format, &bst);
        if (sc->buffers[i] == NULL) {
            for (uint32_t j = 0U; j < i; j++) {
                kira_wlshm_buffer_destroy(sc->buffers[j]);
                sc->buffers[j] = NULL;
            }
            kira_wlshm_pool_destroy(pool);
            return (bst != KIRA_WLSHM_OK) ? bst : KIRA_WLSHM_ERR_NO_MEM;
        }
    }

    sc->pool = pool;
    sc->width = width;
    sc->height = height;
    sc->stride = stride;
    sc->format = format;
    sc->front_idx = -1;
    sc->back_idx = -1;
    sc->frame_serial = 0U;
    sc->release_count = 0U;
    sc->initialized = true;
    return KIRA_WLSHM_OK;
}

void kira_wlshm_swapchain_destroy(kira_wlshm_swapchain_t *sc) {
    if (sc == NULL) {
        return;
    }
    for (uint32_t i = 0U; i < KIRA_WLSHM_SWAPCHAIN_BUFFERS; i++) {
        kira_wlshm_buffer_destroy(sc->buffers[i]);
        sc->buffers[i] = NULL;
    }
    kira_wlshm_pool_destroy(sc->pool);
    sc->pool = NULL;
    sc->front_idx = -1;
    sc->back_idx = -1;
    sc->initialized = false;
}

kira_wlshm_status_t kira_wlshm_swapchain_acquire_back(kira_wlshm_swapchain_t *sc,
                                                      kira_wlshm_buffer_t **out_buf) {
    if (sc == NULL || !sc->initialized || out_buf == NULL) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (sc->back_idx >= 0) {
        /* A back buffer is already acquired and awaiting commit */
        return KIRA_WLSHM_ERR_STATE;
    }

    /* Prefer the slot that is NOT the current front buffer for ping-pong double buffering */
    int preferred = (sc->front_idx == 0) ? 1 : 0;
    int alternate = 1 - preferred;

    int chosen = -1;
    if (!sc->buffers[preferred]->busy) {
        chosen = preferred;
    } else if (!sc->buffers[alternate]->busy) {
        chosen = alternate;
    }

    if (chosen < 0) {
        return KIRA_WLSHM_ERR_BUSY;
    }

    sc->back_idx = chosen;
    *out_buf = sc->buffers[chosen];
    return KIRA_WLSHM_OK;
}

kira_wlshm_status_t kira_wlshm_swapchain_commit(kira_wlshm_swapchain_t *sc,
                                                kira_wlshm_buffer_t **out_committed) {
    if (sc == NULL || !sc->initialized) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (sc->back_idx < 0 || sc->back_idx >= (int)KIRA_WLSHM_SWAPCHAIN_BUFFERS) {
        return KIRA_WLSHM_ERR_STATE;
    }

    int idx = sc->back_idx;
    sc->buffers[idx]->busy = true;
    sc->front_idx = idx;
    sc->back_idx = -1;
    sc->frame_serial++;

    if (out_committed != NULL) {
        *out_committed = sc->buffers[idx];
    }
    return KIRA_WLSHM_OK;
}

kira_wlshm_status_t kira_wlshm_swapchain_release_front(kira_wlshm_swapchain_t *sc) {
    if (sc == NULL || !sc->initialized) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (sc->front_idx < 0 || sc->front_idx >= (int)KIRA_WLSHM_SWAPCHAIN_BUFFERS) {
        return KIRA_WLSHM_ERR_STATE;
    }

    /*
     * In pipelined double-buffering, committing a new front buffer leaves the
     * previous front buffer busy until the compositor finishes scanning it out.
     * Release the older busy buffer first (if busy), otherwise release the
     * current front buffer.
     */
    int other = 1 - sc->front_idx;
    if (sc->buffers[other]->busy) {
        sc->buffers[other]->busy = false;
        sc->release_count++;
        return KIRA_WLSHM_OK;
    }
    if (sc->buffers[sc->front_idx]->busy) {
        sc->buffers[sc->front_idx]->busy = false;
        sc->release_count++;
        return KIRA_WLSHM_OK;
    }
    return KIRA_WLSHM_ERR_STATE;
}

kira_wlshm_status_t kira_wlshm_swapchain_resize(kira_wlshm_swapchain_t *sc,
                                                uint32_t new_width,
                                                uint32_t new_height) {
    if (sc == NULL || !sc->initialized) {
        return KIRA_WLSHM_ERR_INVALID_ARG;
    }
    if (sc->back_idx >= 0) {
        return KIRA_WLSHM_ERR_STATE;
    }
    for (uint32_t i = 0U; i < KIRA_WLSHM_SWAPCHAIN_BUFFERS; i++) {
        if (sc->buffers[i]->busy) {
            return KIRA_WLSHM_ERR_BUSY;
        }
    }

    uint32_t stride = 0U;
    size_t slot_bytes = 0U;
    size_t total_bytes = 0U;
    kira_wlshm_status_t st = kira_wlshm_compute_swapchain_layout(
        new_width, new_height, sc->format, &stride, &slot_bytes, &total_bytes);
    if (st != KIRA_WLSHM_OK) {
        return st;
    }

    /* Grow backing pool if needed (never shrinks per wl_shm_pool spec) */
    if (total_bytes > sc->pool->size) {
        st = kira_wlshm_pool_resize(sc->pool, total_bytes);
        if (st != KIRA_WLSHM_OK) {
            return st;
        }
    }

    kira_wlshm_buffer_t *new_bufs[KIRA_WLSHM_SWAPCHAIN_BUFFERS] = {NULL, NULL};
    for (uint32_t i = 0U; i < KIRA_WLSHM_SWAPCHAIN_BUFFERS; i++) {
        kira_wlshm_status_t bst = KIRA_WLSHM_OK;
        new_bufs[i] = kira_wlshm_buffer_create_ex(
            sc->pool, (size_t)i * slot_bytes, new_width, new_height, stride, sc->format, &bst);
        if (new_bufs[i] == NULL) {
            for (uint32_t j = 0U; j < i; j++) {
                kira_wlshm_buffer_destroy(new_bufs[j]);
            }
            return (bst != KIRA_WLSHM_OK) ? bst : KIRA_WLSHM_ERR_NO_MEM;
        }
    }

    for (uint32_t i = 0U; i < KIRA_WLSHM_SWAPCHAIN_BUFFERS; i++) {
        kira_wlshm_buffer_destroy(sc->buffers[i]);
        sc->buffers[i] = new_bufs[i];
    }

    sc->width = new_width;
    sc->height = new_height;
    sc->stride = stride;
    sc->front_idx = -1;
    sc->back_idx = -1;
    return KIRA_WLSHM_OK;
}

kira_wlshm_buffer_t *kira_wlshm_swapchain_front(const kira_wlshm_swapchain_t *sc) {
    if (sc == NULL || !sc->initialized || sc->front_idx < 0) {
        return NULL;
    }
    return sc->buffers[sc->front_idx];
}

kira_wlshm_buffer_t *kira_wlshm_swapchain_back(const kira_wlshm_swapchain_t *sc) {
    if (sc == NULL || !sc->initialized || sc->back_idx < 0) {
        return NULL;
    }
    return sc->buffers[sc->back_idx];
}
