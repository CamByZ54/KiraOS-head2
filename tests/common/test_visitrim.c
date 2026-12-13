#define _GNU_SOURCE
#include "kira_visitrim.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

_Static_assert(sizeof(kira_vis_ledger_page_t) <= 4096U,
               "kira_vis_ledger_page_t must fit within one 4 KiB page");
_Static_assert(sizeof(kira_ai_phase_page_t) <= 4096U,
               "kira_ai_phase_page_t must fit within one 4 KiB page");

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void test_page_sizes(void) {
    CHECK(sizeof(kira_vis_ledger_page_t) <= 4096U);
    CHECK(sizeof(kira_ai_phase_page_t) <= 4096U);
    CHECK(KIRA_VIS_SEQLOCK_RETRIES <= 3U);
    CHECK(KIRA_VIS_REFAULT_HYST_MS == 2000U);
}

static void test_shm_create_sealed(void) {
    int fd = -1;
    void *map = NULL;

    /* Invalid parameter rejection */
    CHECK(kira_vis_shm_create_sealed(NULL, 4096U, &fd, &map) == -EINVAL);
    CHECK(kira_vis_shm_create_sealed("", 4096U, &fd, &map) == -EINVAL);
    CHECK(kira_vis_shm_create_sealed("kira_bad0", 0U, &fd, &map) == -EINVAL);
    CHECK(kira_vis_shm_create_sealed("kira_bad1", 4095U, &fd, &map) == -EINVAL);
    CHECK(kira_vis_shm_create_sealed("kira_bad2", 4096U, NULL, &map) == -EINVAL);
    CHECK(kira_vis_shm_create_sealed("kira_bad3", 4096U, &fd, NULL) == -EINVAL);

    /* Valid sealed 4 KiB SHM creation */
    CHECK(kira_vis_shm_create_sealed("kira_test_vis_shm", 4096U, &fd, &map) == 0);
    CHECK(fd >= 0);
    CHECK(map != NULL);

    int seals = fcntl(fd, F_GET_SEALS);
    CHECK(seals >= 0);
    CHECK((seals & (F_SEAL_SHRINK | F_SEAL_GROW)) == (F_SEAL_SHRINK | F_SEAL_GROW));

    /* Verify seals actually block grow and shrink */
    errno = 0;
    CHECK(ftruncate(fd, 8192) == -1);
    CHECK(errno == EPERM);

    errno = 0;
    CHECK(ftruncate(fd, 2048) == -1);
    CHECK(errno == EPERM);

    CHECK(munmap(map, 4096U) == 0);
    CHECK(close(fd) == 0);
}

static void test_seqlock_odd_isolation(void) {
    int vis_fd = -1, ai_fd = -1;
    void *vis_map = NULL, *ai_map = NULL;

    CHECK(kira_vis_shm_create_sealed("compositor_vis.shm", 4096U, &vis_fd, &vis_map) == 0);
    CHECK(kira_vis_shm_create_sealed("ai_phase.shm", 4096U, &ai_fd, &ai_map) == 0);

    kira_vis_ledger_page_t *vis_pg = (kira_vis_ledger_page_t *)vis_map;
    kira_ai_phase_page_t *ai_pg = (kira_ai_phase_page_t *)ai_map;

    memset(vis_pg, 0, sizeof(*vis_pg));
    memset(ai_pg, 0, sizeof(*ai_pg));

    /* Populate compositor_vis.shm with even seq */
    vis_pg->magic = KIRA_VIS_SHM_MAGIC;
    vis_pg->slot_count = 2U;
    vis_pg->slots[0] = (kira_vis_slot_t){
        .pid = 1001,
        .vis_state = KIRA_VIS_FOCUSED,
        .starttime_ticks = 11111U,
        .last_trim_ms = 0U,
        .last_refault_ms = 0U,
        .trimmed_bytes = 0U
    };
    vis_pg->slots[1] = (kira_vis_slot_t){
        .pid = 1002,
        .vis_state = KIRA_VIS_OCCLUDED,
        .starttime_ticks = 22222U,
        .last_trim_ms = 1000U,
        .last_refault_ms = 500U,
        .trimmed_bytes = 4096U
    };
    atomic_store_explicit(&vis_pg->seq, 2U, memory_order_release);

    /* Populate ai_phase.shm with FORCED ODD seq (writer stalled mid-write) */
    ai_pg->magic = KIRA_VIS_SHM_MAGIC;
    ai_pg->phase = KIRA_AI_PHASE_DECODE;
    ai_pg->gguf_pid = (int32_t)getpid();
    ai_pg->hot_va_start = 0x7f0000000000ULL;
    ai_pg->hot_va_end = 0x7f0010000000ULL;
    ai_pg->active_rss_kib = 524288U;
    ai_pg->updated_ms = 9999U;
    atomic_store_explicit(&ai_pg->seq, 1U, memory_order_release);

    /* Odd seq on ai_phase.shm must fail fast with -EAGAIN in <=3 retries */
    kira_ai_phase_page_t ai_out;
    memset(&ai_out, 0, sizeof(ai_out));
    uint64_t t0 = monotonic_ms();
    int rc = kira_vis_read_ai_phase(ai_pg, &ai_out);
    uint64_t elapsed = monotonic_ms() - t0;
    CHECK(rc == -EAGAIN);
    CHECK(elapsed < 100U);

    /* compositor_vis.shm reads must NOT stall and must return exact snapshot */
    kira_vis_slot_t snap[4];
    size_t n = 0U;
    t0 = monotonic_ms();
    CHECK(kira_vis_read_vis_snapshot(vis_pg, snap, 4U, &n) == 0);
    elapsed = monotonic_ms() - t0;
    CHECK(elapsed < 100U);
    CHECK(n == 2U);
    CHECK(snap[0].pid == 1001);
    CHECK(snap[0].vis_state == KIRA_VIS_FOCUSED);
    CHECK(snap[1].pid == 1002);
    CHECK(snap[1].vis_state == KIRA_VIS_OCCLUDED);
    CHECK(snap[1].trimmed_bytes == 4096U);

    /* Capacity clamp check */
    n = 0U;
    CHECK(kira_vis_read_vis_snapshot(vis_pg, snap, 1U, &n) == 0);
    CHECK(n == 1U);
    CHECK(snap[0].pid == 1001);

    /* Once ai_phase.shm seq becomes even, read succeeds */
    atomic_store_explicit(&ai_pg->seq, 2U, memory_order_release);
    CHECK(kira_vis_read_ai_phase(ai_pg, &ai_out) == 0);
    CHECK(ai_out.phase == KIRA_AI_PHASE_DECODE);
    CHECK(ai_out.gguf_pid == (int32_t)getpid());
    CHECK(ai_out.hot_va_start == 0x7f0000000000ULL);
    CHECK(ai_out.hot_va_end == 0x7f0010000000ULL);
    CHECK(ai_out.active_rss_kib == 524288U);
    CHECK(ai_out.updated_ms == 9999U);

    /* Odd seq on compositor_vis.shm returns -EAGAIN and zeroes *out_n */
    atomic_store_explicit(&vis_pg->seq, 3U, memory_order_release);
    n = 99U;
    CHECK(kira_vis_read_vis_snapshot(vis_pg, snap, 4U, &n) == -EAGAIN);
    CHECK(n == 0U);

    /* Bad magic & NULL checks */
    atomic_store_explicit(&vis_pg->seq, 4U, memory_order_release);
    vis_pg->magic = 0xDEADBEEFU;
    CHECK(kira_vis_read_vis_snapshot(vis_pg, snap, 4U, &n) == -EINVAL);
    CHECK(kira_vis_read_vis_snapshot(NULL, snap, 4U, &n) == -EINVAL);
    CHECK(kira_vis_read_vis_snapshot(vis_pg, NULL, 4U, &n) == -EINVAL);
    CHECK(kira_vis_read_vis_snapshot(vis_pg, snap, 4U, NULL) == -EINVAL);

    ai_pg->magic = 0xBAD00000U;
    CHECK(kira_vis_read_ai_phase(ai_pg, &ai_out) == -EINVAL);
    CHECK(kira_vis_read_ai_phase(NULL, &ai_out) == -EINVAL);
    CHECK(kira_vis_read_ai_phase(ai_pg, NULL) == -EINVAL);

    CHECK(munmap(vis_map, 4096U) == 0);
    CHECK(close(vis_fd) == 0);
    CHECK(munmap(ai_map, 4096U) == 0);
    CHECK(close(ai_fd) == 0);
}

static void test_proc_starttime(void) {
    uint64_t st1 = 0U, st2 = 0U;
    pid_t me = getpid();

    CHECK(kira_vis_read_proc_starttime(me, &st1) == 0);
    CHECK(st1 > 0U);
    CHECK(kira_vis_read_proc_starttime(me, &st2) == 0);
    CHECK(st1 == st2);

    /* Error handling */
    CHECK(kira_vis_read_proc_starttime(0, &st1) == -EINVAL);
    CHECK(kira_vis_read_proc_starttime(-1, &st1) == -EINVAL);
    CHECK(kira_vis_read_proc_starttime(me, NULL) == -EINVAL);
    CHECK(kira_vis_read_proc_starttime(INT_MAX, &st1) < 0);
}

static void test_trim_pid_advise(void) {
    pid_t me = getpid();
    uint64_t st = 0U;
    CHECK(kira_vis_read_proc_starttime(me, &st) == 0);
    CHECK(st > 0U);

    kira_vis_slot_t slot = {
        .pid = (int32_t)me,
        .vis_state = KIRA_VIS_OCCLUDED,
        .starttime_ticks = st,
        .last_trim_ms = 1000U,
        .last_refault_ms = 1000U,
        .trimmed_bytes = 0U
    };
    uint64_t bytes = 12345U;

    /* Invalid arguments */
    CHECK(kira_vis_trim_pid_advise(-1, me, st, 5000U, NULL, KIRA_AI_PHASE_IDLE, &bytes) == -EINVAL);
    CHECK(kira_vis_trim_pid_advise(-1, 0, st, 5000U, &slot, KIRA_AI_PHASE_IDLE, &bytes) == -EINVAL);
    CHECK(kira_vis_trim_pid_advise(-1, -5, st, 5000U, &slot, KIRA_AI_PHASE_IDLE, &bytes) == -EINVAL);

    /* 5a. Mismatched expected_starttime returns -ESRCH */
    bytes = 777U;
    CHECK(kira_vis_trim_pid_advise(-1, me, st + 1U, 5000U, &slot, KIRA_AI_PHASE_IDLE, &bytes) == -ESRCH);
    CHECK(bytes == 0U);

    bytes = 777U;
    CHECK(kira_vis_trim_pid_advise(-1, me, st - 1U, 5000U, &slot, KIRA_AI_PHASE_PREFILL, &bytes) == -ESRCH);
    CHECK(bytes == 0U);

    /* 5b. KIRA_VIS_FOCUSED is never trimmed (bytes == 0) */
    kira_vis_slot_t focused = slot;
    focused.vis_state = KIRA_VIS_FOCUSED;
    bytes = 9999U;
    CHECK(kira_vis_trim_pid_advise(-1, me, st, 10000U, &focused, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
    CHECK(bytes == 0U);

    /* Even with a real pidfd if available, KIRA_VIS_FOCUSED must never be trimmed */
    int pfd = -1;
#ifdef __NR_pidfd_open
    pfd = (int)syscall(__NR_pidfd_open, me, 0U);
#endif
    if (pfd >= 0) {
        bytes = 9999U;
        CHECK(kira_vis_trim_pid_advise(pfd, me, st, 10000U, &focused, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
        CHECK(bytes == 0U);
    }

    /* 5c. Refault hysteresis: now_ms - last_refault_ms < 2000 is skipped (bytes == 0) */
    kira_vis_slot_t recent_refault = slot;
    recent_refault.vis_state = KIRA_VIS_MINIMIZED;
    recent_refault.last_trim_ms = 0U;
    recent_refault.last_refault_ms = 5000U;

    bytes = 8888U;
    CHECK(kira_vis_trim_pid_advise(pfd, me, st, 6999U, &recent_refault, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
    CHECK(bytes == 0U);

    /* Also check clock-before-refault guard (now_ms < last_refault_ms) */
    bytes = 8888U;
    CHECK(kira_vis_trim_pid_advise(pfd, me, st, 4999U, &recent_refault, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
    CHECK(bytes == 0U);

    /* 5d. Valid KIRA_VIS_OCCLUDED / KIRA_VIS_MINIMIZED handles ENOSYS/EPERM cleanly */
    kira_vis_slot_t occluded = {
        .pid = (int32_t)me,
        .vis_state = KIRA_VIS_OCCLUDED,
        .starttime_ticks = st,
        .last_trim_ms = 1000U,
        .last_refault_ms = 1000U,
        .trimmed_bytes = 0U
    };
    kira_vis_slot_t minimized = occluded;
    minimized.vis_state = KIRA_VIS_MINIMIZED;

    /* Dry-run (pidfd == -1) */
    bytes = 555U;
    CHECK(kira_vis_trim_pid_advise(-1, me, st, 5000U, &occluded, KIRA_AI_PHASE_IDLE, &bytes) == 0);
    CHECK(bytes == 0U);

    bytes = 555U;
    CHECK(kira_vis_trim_pid_advise(-1, me, st, 5000U, &minimized, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
    CHECK(bytes == 0U);

    /* Live pidfd path (tolerates ENOSYS/EPERM/EACCES/EINVAL or real success) */
    if (pfd >= 0) {
        bytes = 0U;
        CHECK(kira_vis_trim_pid_advise(pfd, me, st, 5000U, &occluded, KIRA_AI_PHASE_IDLE, &bytes) == 0);
        bytes = 0U;
        CHECK(kira_vis_trim_pid_advise(pfd, me, st, 5000U, &minimized, KIRA_AI_PHASE_PREFILL, &bytes) == 0);
        CHECK(close(pfd) == 0);
    }
}

static void test_selftest(void) {
    CHECK(kira_visitrim_selftest() == 0);
}

int main(void) {
    test_page_sizes();
    test_shm_create_sealed();
    test_seqlock_odd_isolation();
    test_proc_starttime();
    test_trim_pid_advise();
    test_selftest();
    printf("PASS: test_visitrim (all 6 test suites passed)\n");
    return 0;
}
