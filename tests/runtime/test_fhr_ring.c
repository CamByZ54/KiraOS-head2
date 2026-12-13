#define _GNU_SOURCE

#include "kira_fhr_ring.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

static int g_failures = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

static void test_size_and_seals(void) {
    CHECK(sizeof(kira_fhr_shm_t) <= 8192U, "kira_fhr_shm_t fits within 2 pages (8192 bytes)");

    int fd = -1;
    kira_fhr_shm_t *shm = NULL;
    CHECK(kira_fhr_ring_create(&fd, &shm) == 0, "kira_fhr_ring_create succeeds");
    CHECK(fd >= 0 && shm != NULL, "valid memfd and mapped pointer returned");
    CHECK(shm->magic == KIRA_FHR_MAGIC, "magic matches KIRA_FHR_MAGIC");
    CHECK(shm->version == 1U, "version initialized to 1");
    CHECK(atomic_load(&shm->focus_epoch) == 0U, "initial focus_epoch is 0");

    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 8192, "memfd size is exactly 8192 bytes");

    int seals = fcntl(fd, F_GET_SEALS);
    CHECK(seals >= 0, "F_GET_SEALS succeeds");
    CHECK((seals & (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) ==
              (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL),
          "memfd has F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL");

    kira_fhr_ring_destroy(fd, shm);
}

static void test_spsc_input_order_and_bounds(void) {
    int fd = -1;
    kira_fhr_shm_t *shm = NULL;
    CHECK(kira_fhr_ring_create(&fd, &shm) == 0, "ring create for SPSC test");

    kira_fhr_input_ev_t out;
    CHECK(kira_fhr_ring_pop_input(shm, &out) == -EAGAIN, "empty ring pop returns -EAGAIN");

    for (uint32_t i = 0; i < KIRA_FHR_RING_CAP; i++) {
        kira_fhr_input_ev_t ev = {
            .kind = (i % 2U == 0U) ? (uint32_t)KIRA_EV_KEY : (uint32_t)KIRA_EV_AXIS,
            .code = 100U + i,
            .value = (int32_t)(i * 3U) - 50,
            .focus_epoch = 0U,
            .mono_ns = 1000000ULL + (uint64_t)i * 1000ULL,
        };
        CHECK(kira_fhr_ring_push_input(shm, &ev) == 0, "push input succeeds until capacity");
    }

    kira_fhr_input_ev_t extra = {
        .kind = (uint32_t)KIRA_EV_KEY,
        .code = 999U,
        .value = 1,
        .focus_epoch = 0U,
        .mono_ns = 9999999ULL,
    };
    CHECK(kira_fhr_ring_push_input(shm, &extra) == -EAGAIN, "full ring push returns -EAGAIN");

    for (uint32_t i = 0; i < KIRA_FHR_RING_CAP; i++) {
        CHECK(kira_fhr_ring_pop_input(shm, &out) == 0, "pop input succeeds in FIFO order");
        CHECK(out.kind == ((i % 2U == 0U) ? (uint32_t)KIRA_EV_KEY : (uint32_t)KIRA_EV_AXIS),
              "FIFO event kind matches");
        CHECK(out.code == 100U + i, "FIFO event code matches");
        CHECK(out.value == (int32_t)(i * 3U) - 50, "FIFO event value matches");
        CHECK(out.mono_ns == 1000000ULL + (uint64_t)i * 1000ULL, "FIFO event timestamp matches");
    }

    CHECK(kira_fhr_ring_pop_input(shm, &out) == -EAGAIN, "drained ring pop returns -EAGAIN");

    kira_fhr_ring_destroy(fd, shm);
}

static void test_focus_neutral_epoch(void) {
    int fd = -1;
    kira_fhr_shm_t *shm = NULL;
    CHECK(kira_fhr_ring_create(&fd, &shm) == 0, "ring create for focus neutral test");

    CHECK(atomic_load(&shm->focus_epoch) == 0U, "initial epoch is 0");
    CHECK(kira_fhr_ring_emit_focus_neutral(shm, 5000000ULL) == 0, "first focus neutral emit succeeds");
    CHECK(atomic_load(&shm->focus_epoch) == 1U, "focus_epoch incremented to 1");

    CHECK(kira_fhr_ring_emit_focus_neutral(shm, 6000000ULL) == 0, "second focus neutral emit succeeds");
    CHECK(atomic_load(&shm->focus_epoch) == 2U, "focus_epoch incremented to 2");

    kira_fhr_input_ev_t ev1, ev2;
    CHECK(kira_fhr_ring_pop_input(shm, &ev1) == 0, "pop first focus neutral frame");
    CHECK(ev1.kind == (uint32_t)KIRA_EV_FOCUS_NEUTRAL, "ev1 kind is KIRA_EV_FOCUS_NEUTRAL");
    CHECK(ev1.code == 0U && ev1.value == 0, "ev1 is all-release neutral frame");
    CHECK(ev1.focus_epoch == 1U && ev1.mono_ns == 5000000ULL, "ev1 epoch=1 and timestamp match");

    CHECK(kira_fhr_ring_pop_input(shm, &ev2) == 0, "pop second focus neutral frame");
    CHECK(ev2.kind == (uint32_t)KIRA_EV_FOCUS_NEUTRAL, "ev2 kind is KIRA_EV_FOCUS_NEUTRAL");
    CHECK(ev2.focus_epoch == 2U && ev2.mono_ns == 6000000ULL, "ev2 epoch=2 and timestamp match");

    kira_fhr_ring_destroy(fd, shm);
}

static void test_haptic_rate_limit(void) {
    int fd = -1;
    kira_fhr_shm_t *shm = NULL;
    CHECK(kira_fhr_ring_create(&fd, &shm) == 0, "ring create for haptic rate limit test");

    kira_fhr_haptic_ev_t h0 = {
        .left_motor = 1000U,
        .right_motor = 500U,
        .duration_ms = 16U,
        .mono_ns = 10000000ULL,
    };
    kira_fhr_haptic_ev_t h_1ms = {
        .left_motor = 2000U,
        .right_motor = 1000U,
        .duration_ms = 16U,
        .mono_ns = 11000000ULL, /* +1 ms */
    };
    kira_fhr_haptic_ev_t h_4ms = {
        .left_motor = 3000U,
        .right_motor = 1500U,
        .duration_ms = 32U,
        .mono_ns = 14000000ULL, /* +4 ms */
    };

    CHECK(kira_fhr_ring_push_haptic(shm, &h0) == 0, "initial haptic push succeeds");
    CHECK(shm->last_haptic_ns == 10000000ULL, "last_haptic_ns updated");
    CHECK(atomic_load(&shm->hap_head) == 1U, "hap_head is 1");

    CHECK(kira_fhr_ring_push_haptic(shm, &h_1ms) == -EBUSY, "haptic push at +1 ms returns -EBUSY");
    CHECK(atomic_load(&shm->hap_head) == 1U, "hap_head unchanged on -EBUSY");

    CHECK(kira_fhr_ring_push_haptic(shm, &h_4ms) == 0, "haptic push at +4 ms returns 0");
    CHECK(shm->last_haptic_ns == 14000000ULL, "last_haptic_ns updated to 14 ms");
    CHECK(atomic_load(&shm->hap_head) == 2U, "hap_head is 2");
    CHECK(shm->haptics[1].left_motor == 3000U && shm->haptics[1].right_motor == 1500U,
          "haptic payload stored in ring slot 1");

    kira_fhr_ring_destroy(fd, shm);
}

static void test_selftest_and_destroy_null(void) {
    CHECK(kira_fhr_selftest() == 0, "kira_fhr_selftest returns 0");
    kira_fhr_ring_destroy(-1, NULL);
}

int main(void) {
    test_size_and_seals();
    test_spsc_input_order_and_bounds();
    test_focus_neutral_epoch();
    test_haptic_rate_limit();
    test_selftest_and_destroy_null();

    if (g_failures != 0) {
        fprintf(stderr, "test_fhr_ring: %d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }

    printf("test_fhr_ring: ALL PASSED (sizeof(kira_fhr_shm_t)=%zu <= 8192)\n",
           sizeof(kira_fhr_shm_t));
    return EXIT_SUCCESS;
}
