#define _GNU_SOURCE

#include "kira_wayland_shm.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_pool_create_resize_and_fd_sharing(void) {
    /* Invalid pool sizes */
    assert(kira_wlshm_pool_create(0U) == NULL);
    assert(kira_wlshm_pool_create(KIRA_WLSHM_MAX_POOL_BYTES + 1U) == NULL);

    /* Create 4 KiB pool */
    kira_wlshm_pool_t *pool = kira_wlshm_pool_create(4096U);
    assert(pool != NULL);
    assert(kira_wlshm_pool_fd(pool) >= 0);
    assert(kira_wlshm_pool_data(pool) != NULL);
    assert(kira_wlshm_pool_size(pool) == 4096U);
    assert(pool->refcount == 1U);

    /* Verify anonymous fd via fstat (st_size == 4096, st_nlink <= 1) */
    struct stat st;
    assert(fstat(kira_wlshm_pool_fd(pool), &st) == 0);
    assert(st.st_size == 4096);
    assert(st.st_nlink <= 1);

#if defined(__linux__) && defined(F_GET_SEALS) && defined(F_SEAL_SHRINK)
    /* When backed by memfd_create, F_SEAL_SHRINK must prevent external truncation */
    int seals = fcntl(kira_wlshm_pool_fd(pool), F_GET_SEALS);
    if (seals >= 0) {
        assert((seals & F_SEAL_SHRINK) != 0);
        errno = 0;
        assert(ftruncate(kira_wlshm_pool_fd(pool), 2048) == -1);
        assert(errno == EPERM);
    }
#endif

    /* Write sentinel bytes into pool */
    uint8_t *ptr = (uint8_t *)kira_wlshm_pool_data(pool);
    const char magic[] = "KIRA_WLSHM_V010";
    memcpy(ptr, magic, sizeof(magic));

    /* Shrinking a wl_shm_pool is forbidden by Wayland spec */
    assert(kira_wlshm_pool_resize(pool, 2048U) == KIRA_WLSHM_ERR_SHRINK_FORBIDDEN);
    assert(kira_wlshm_pool_size(pool) == 4096U);

    /* Same-size resize is a clean no-op */
    assert(kira_wlshm_pool_resize(pool, 4096U) == KIRA_WLSHM_OK);
    assert(pool->resize_count == 0U);

    /* Grow pool to 16 KiB and verify prior bytes survive + new bytes visible via separate mmap */
    assert(kira_wlshm_pool_resize(pool, 16384U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_pool_size(pool) == 16384U);
    assert(pool->resize_count == 1U);

    assert(fstat(kira_wlshm_pool_fd(pool), &st) == 0);
    assert(st.st_size == 16384);

    uint8_t *grown = (uint8_t *)kira_wlshm_pool_data(pool);
    assert(memcmp(grown, magic, sizeof(magic)) == 0);

    const uint32_t tail_val = 0xDEADBEEFU;
    memcpy(grown + 16380U, &tail_val, sizeof(tail_val));

    /* Independent compositor mmap on the same backing fd sees both regions */
    void *peer_map = mmap(NULL, 16384U, PROT_READ, MAP_SHARED, kira_wlshm_pool_fd(pool), 0);
    assert(peer_map != MAP_FAILED);
    assert(memcmp(peer_map, magic, sizeof(magic)) == 0);
    uint32_t observed_tail = 0U;
    memcpy(&observed_tail, (const uint8_t *)peer_map + 16380U, sizeof(observed_tail));
    assert(observed_tail == tail_val);
    assert(munmap(peer_map, 16384U) == 0);

    kira_wlshm_pool_destroy(pool);
    kira_wlshm_pool_destroy(NULL);
}

static void test_buffer_validation_overflow_and_bounds(void) {
    kira_wlshm_pool_t *pool = kira_wlshm_pool_create(4096U);
    assert(pool != NULL);
    assert(pool->refcount == 1U);

    kira_wlshm_status_t st = KIRA_WLSHM_OK;

    /* Invalid dimensions and unsupported format */
    assert(kira_wlshm_buffer_create_ex(pool, 0U, 0U, 16U, 64U, KIRA_WLSHM_FORMAT_ARGB8888, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_INVALID_ARG);

    assert(kira_wlshm_buffer_create_ex(pool, 0U, 16U, 0U, 64U, KIRA_WLSHM_FORMAT_ARGB8888, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_INVALID_ARG);

    assert(kira_wlshm_buffer_create_ex(pool, 0U, 16U, 16U, 64U, (kira_wlshm_format_t)0x99999999U, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_UNSUPPORTED_FORMAT);

    /* Stride smaller than width * bpp */
    assert(kira_wlshm_buffer_create_ex(pool, 0U, 16U, 16U, 60U, KIRA_WLSHM_FORMAT_ARGB8888, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_INVALID_ARG);

    /* Offset + byte_size integer overflow */
    assert(kira_wlshm_buffer_create_ex(pool, SIZE_MAX - 16U, 4U, 4U, 16U, KIRA_WLSHM_FORMAT_ARGB8888, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_OVERFLOW);

    /* Pool-bounds overrun (32x32x4 = 4096, plus offset 4 exceeds 4096) */
    assert(kira_wlshm_buffer_create_ex(pool, 4U, 32U, 32U, 128U, KIRA_WLSHM_FORMAT_ARGB8888, &st) == NULL);
    assert(st == KIRA_WLSHM_ERR_OUT_OF_BOUNDS);

    /* Failed creations must not alter refcount */
    assert(pool->refcount == 1U);

    /* Valid exact-fit buffer (32x32 ARGB8888 = 4096 bytes) */
    kira_wlshm_buffer_t *buf = kira_wlshm_buffer_create(
        pool, 0U, 32U, 32U, 128U, KIRA_WLSHM_FORMAT_ARGB8888);
    assert(buf != NULL);
    assert(pool->buffer_count == 1U);
    assert(pool->refcount == 2U);

    /* Pixel read/write and bounds checking */
    assert(kira_wlshm_buffer_write_pixel(buf, 32U, 0U, 0xFF112233U) == KIRA_WLSHM_ERR_OUT_OF_BOUNDS);
    assert(kira_wlshm_buffer_write_pixel(buf, 5U, 7U, 0xFF112233U) == KIRA_WLSHM_OK);
    uint32_t px = 0U;
    assert(kira_wlshm_buffer_read_pixel(buf, 5U, 7U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF112233U);

    /* RGB565 (2 Bpp) buffer inside same pool after resizing */
    assert(kira_wlshm_pool_resize(pool, 8192U) == KIRA_WLSHM_OK);
    /* Verify original buffer still sees its pixel after pool remap */
    px = 0U;
    assert(kira_wlshm_buffer_read_pixel(buf, 5U, 7U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF112233U);

    kira_wlshm_buffer_t *buf16 = kira_wlshm_buffer_create(
        pool, 4096U, 16U, 16U, 32U, KIRA_WLSHM_FORMAT_RGB565);
    assert(buf16 != NULL);
    assert(pool->refcount == 3U);
    assert(kira_wlshm_buffer_fill(buf16, 0xF800U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_read_pixel(buf16, 15U, 15U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xF800U);

    kira_wlshm_buffer_destroy(buf16);
    assert(pool->refcount == 2U);
    kira_wlshm_buffer_destroy(buf);
    assert(pool->buffer_count == 0U);
    assert(pool->refcount == 1U);
    kira_wlshm_pool_destroy(pool);
}

static void test_pool_destroy_before_buffer_destroy(void) {
    /*
     * Regression test (RFC-W16-T2-A): destroying a wl_shm_pool while buffers
     * still reference it must keep the backing mapping and fd alive until the
     * last buffer is destroyed (eliminating pool-destroy-before-buffer UAF).
     */
    kira_wlshm_pool_t *pool = kira_wlshm_pool_create(8192U);
    assert(pool != NULL);
    assert(pool->refcount == 1U);

    kira_wlshm_buffer_t *buf_a = kira_wlshm_buffer_create(
        pool, 0U, 32U, 32U, 128U, KIRA_WLSHM_FORMAT_ARGB8888);
    assert(buf_a != NULL);
    assert(pool->refcount == 2U);

    kira_wlshm_buffer_t *buf_b = kira_wlshm_buffer_create(
        pool, 4096U, 32U, 32U, 128U, KIRA_WLSHM_FORMAT_XRGB8888);
    assert(buf_b != NULL);
    assert(pool->refcount == 3U);
    assert(pool->buffer_count == 2U);

    assert(kira_wlshm_buffer_fill(buf_a, 0xFFAA5511U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_write_pixel(buf_a, 3U, 9U, 0xFF123456U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_fill(buf_b, 0xFF224466U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_write_pixel(buf_b, 31U, 31U, 0xFFABCDEFU) == KIRA_WLSHM_OK);

    /* Client destroys pool handle first while both buffers remain live */
    kira_wlshm_pool_destroy(pool);

    /* Pool must still be alive with refcount == 2 for buf_a and buf_b */
    assert(buf_a->pool == buf_b->pool);
    assert(buf_a->pool->refcount == 2U);
    assert(kira_wlshm_buffer_data(buf_a) != NULL);
    assert(kira_wlshm_buffer_data(buf_b) != NULL);

    /* Verify pixel data in both buffers remains intact and writable */
    uint32_t px = 0U;
    assert(kira_wlshm_buffer_read_pixel(buf_a, 0U, 0U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFFAA5511U);
    assert(kira_wlshm_buffer_read_pixel(buf_a, 3U, 9U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF123456U);
    assert(kira_wlshm_buffer_write_pixel(buf_a, 4U, 10U, 0xFF765432U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_read_pixel(buf_a, 4U, 10U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF765432U);

    assert(kira_wlshm_buffer_read_pixel(buf_b, 0U, 0U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF224466U);
    assert(kira_wlshm_buffer_read_pixel(buf_b, 31U, 31U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFFABCDEFU);

    /* Destroy buf_a; buf_b must still retain the last pool reference */
    kira_wlshm_buffer_destroy(buf_a);
    assert(buf_b->pool->refcount == 1U);
    assert(buf_b->pool->buffer_count == 1U);
    assert(kira_wlshm_buffer_data(buf_b) != NULL);
    assert(kira_wlshm_buffer_read_pixel(buf_b, 31U, 31U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFFABCDEFU);
    assert(kira_wlshm_buffer_write_pixel(buf_b, 1U, 2U, 0xFF00FF00U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_read_pixel(buf_b, 1U, 2U, &px) == KIRA_WLSHM_OK);
    assert(px == 0xFF00FF00U);

    /* Destroy final buffer -> drops refcount to 0 and unmaps/closes/frees pool */
    kira_wlshm_buffer_destroy(buf_b);
}

static void test_double_buffered_swapchain_and_mmap_verify(void) {
    kira_wlshm_swapchain_t sc;
    assert(kira_wlshm_swapchain_init(&sc, 64U, 32U, KIRA_WLSHM_FORMAT_XRGB8888) == KIRA_WLSHM_OK);
    assert(sc.initialized);
    assert(sc.stride == 256U);
    assert(sc.pool->refcount == 1U + KIRA_WLSHM_SWAPCHAIN_BUFFERS);
    assert(kira_wlshm_swapchain_front(&sc) == NULL);
    assert(kira_wlshm_swapchain_back(&sc) == NULL);

    /* Cannot commit before acquiring, cannot release before committing */
    assert(kira_wlshm_swapchain_commit(&sc, NULL) == KIRA_WLSHM_ERR_STATE);
    assert(kira_wlshm_swapchain_release_front(&sc) == KIRA_WLSHM_ERR_STATE);

    /* Open an independent compositor read-only mmap on the swapchain pool fd */
    size_t pool_sz = kira_wlshm_pool_size(sc.pool);
    int dup_fd = dup(kira_wlshm_pool_fd(sc.pool));
    assert(dup_fd >= 0);
    const uint8_t *compositor_view = (const uint8_t *)mmap(
        NULL, pool_sz, PROT_READ, MAP_SHARED, dup_fd, 0);
    assert(compositor_view != MAP_FAILED);

    /* Frame 1: acquire slot 0, fill with color A, commit */
    kira_wlshm_buffer_t *b0 = NULL;
    assert(kira_wlshm_swapchain_acquire_back(&sc, &b0) == KIRA_WLSHM_OK);
    assert(b0 == sc.buffers[0]);
    assert(!b0->busy);
    /* Double-acquire while uncommitted must fail */
    kira_wlshm_buffer_t *dummy = NULL;
    assert(kira_wlshm_swapchain_acquire_back(&sc, &dummy) == KIRA_WLSHM_ERR_STATE);

    const uint32_t frame1_color = 0xFF336699U;
    assert(kira_wlshm_buffer_fill(b0, frame1_color) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_write_pixel(b0, 10U, 5U, 0xFFCAFE01U) == KIRA_WLSHM_OK);

    kira_wlshm_buffer_t *committed1 = NULL;
    assert(kira_wlshm_swapchain_commit(&sc, &committed1) == KIRA_WLSHM_OK);
    assert(committed1 == b0);
    assert(b0->busy);
    assert(sc.frame_serial == 1U);
    assert(kira_wlshm_swapchain_front(&sc) == b0);
    /* Writing to a busy committed buffer is rejected */
    assert(kira_wlshm_buffer_write_pixel(b0, 0U, 0U, 0U) == KIRA_WLSHM_ERR_BUSY);

    /* Compositor verifies Frame 1 pixels across its independent mmap fd */
    uint32_t seen_px = 0U;
    memcpy(&seen_px,
           compositor_view + b0->offset + (size_t)5U * b0->stride + (size_t)10U * 4U,
           sizeof(seen_px));
    assert(seen_px == 0xFFCAFE01U);
    memcpy(&seen_px, compositor_view + b0->offset, sizeof(seen_px));
    assert(seen_px == frame1_color);

    /* Frame 2 (pipelined while Frame 1 is still busy): must acquire slot 1 */
    kira_wlshm_buffer_t *b1 = NULL;
    assert(kira_wlshm_swapchain_acquire_back(&sc, &b1) == KIRA_WLSHM_OK);
    assert(b1 == sc.buffers[1]);
    assert(b1 != b0);
    assert(!b1->busy);

    const uint32_t frame2_color = 0xFF99CC33U;
    assert(kira_wlshm_buffer_fill(b1, frame2_color) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_write_pixel(b1, 63U, 31U, 0xFFBEEF02U) == KIRA_WLSHM_OK);

    kira_wlshm_buffer_t *committed2 = NULL;
    assert(kira_wlshm_swapchain_commit(&sc, &committed2) == KIRA_WLSHM_OK);
    assert(committed2 == b1);
    assert(b0->busy && b1->busy);
    assert(sc.frame_serial == 2U);
    assert(kira_wlshm_swapchain_front(&sc) == b1);

    /* Both slots busy -> 3rd acquire must return KIRA_WLSHM_ERR_BUSY */
    assert(kira_wlshm_swapchain_acquire_back(&sc, &dummy) == KIRA_WLSHM_ERR_BUSY);

    /* Compositor verifies Frame 2 pixels across its independent mmap fd */
    memcpy(&seen_px,
           compositor_view + b1->offset + (size_t)31U * b1->stride + (size_t)63U * 4U,
           sizeof(seen_px));
    assert(seen_px == 0xFFBEEF02U);

    /* Compositor releases older front (slot 0) -> slot 0 becomes free while slot 1 stays busy */
    assert(kira_wlshm_swapchain_release_front(&sc) == KIRA_WLSHM_OK);
    assert(!b0->busy && b1->busy);
    assert(sc.release_count == 1U);

    /* Frame 3 acquires slot 0 again */
    kira_wlshm_buffer_t *b2 = NULL;
    assert(kira_wlshm_swapchain_acquire_back(&sc, &b2) == KIRA_WLSHM_OK);
    assert(b2 == sc.buffers[0]);
    assert(kira_wlshm_buffer_write_pixel(b2, 0U, 0U, 0xFF777777U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_swapchain_commit(&sc, NULL) == KIRA_WLSHM_OK);
    assert(sc.frame_serial == 3U);

    /* Release both busy slots before testing swapchain resize */
    assert(kira_wlshm_swapchain_release_front(&sc) == KIRA_WLSHM_OK);
    assert(kira_wlshm_swapchain_release_front(&sc) == KIRA_WLSHM_OK);
    assert(kira_wlshm_swapchain_release_front(&sc) == KIRA_WLSHM_ERR_STATE);

    assert(munmap((void *)compositor_view, pool_sz) == 0);
    close(dup_fd);

    /* Resize swapchain upward (triggers wl_shm_pool_resize) and verify a fresh commit */
    assert(kira_wlshm_swapchain_resize(&sc, 128U, 64U) == KIRA_WLSHM_OK);
    assert(sc.width == 128U && sc.height == 64U && sc.stride == 512U);
    assert(sc.pool->resize_count == 1U);
    assert(sc.pool->refcount == 1U + KIRA_WLSHM_SWAPCHAIN_BUFFERS);

    kira_wlshm_buffer_t *b_big = NULL;
    assert(kira_wlshm_swapchain_acquire_back(&sc, &b_big) == KIRA_WLSHM_OK);
    assert(kira_wlshm_buffer_write_pixel(b_big, 127U, 63U, 0xFF123456U) == KIRA_WLSHM_OK);
    assert(kira_wlshm_swapchain_commit(&sc, NULL) == KIRA_WLSHM_OK);
    uint32_t big_px = 0U;
    assert(kira_wlshm_buffer_read_pixel(b_big, 127U, 63U, &big_px) == KIRA_WLSHM_OK);
    assert(big_px == 0xFF123456U);

    kira_wlshm_swapchain_destroy(&sc);
}

int main(void) {
    assert(kira_wlshm_format_valid(KIRA_WLSHM_FORMAT_ARGB8888));
    assert(kira_wlshm_format_bpp(KIRA_WLSHM_FORMAT_RGB565) == 2U);
    assert(strcmp(kira_wlshm_format_name(KIRA_WLSHM_FORMAT_XRGB8888), "XRGB8888") == 0);
    assert(strcmp(kira_wlshm_status_str(KIRA_WLSHM_OK), "OK") == 0);

    test_pool_create_resize_and_fd_sharing();
    test_buffer_validation_overflow_and_bounds();
    test_pool_destroy_before_buffer_destroy();
    test_double_buffered_swapchain_and_mmap_verify();

    printf("PASS: test_wayland_shm (pool create/resize, F_SEAL_SHRINK, refcounted UAF lifecycle, overflow/bounds, double-buffered swapchain + cross-mmap fd verified)\n");
    return 0;
}
