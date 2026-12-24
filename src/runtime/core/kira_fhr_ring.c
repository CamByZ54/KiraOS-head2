#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fhr_ring.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define KIRA_FHR_RING_MASK (KIRA_FHR_RING_CAP - 1U)

/*
 * Contract: kira_fhr_ring_create
 *   requires:   out_memfd != NULL && out_shm != NULL.
 *   ensures:    on 0, creates a sealed memfd of KIRA_FHR_SHM_SIZE bytes mapped RW,
 *               initializes header/rings, and writes *out_memfd and *out_shm;
 *               on error, sets *out_memfd = -1, *out_shm = NULL (if non-NULL) and returns -errno/-EINVAL.
 *   terminates: always (O(1) bounded syscalls and memset).
 *   effects:    allocates memfd and mmap region; writes *out_memfd, *out_shm.
 */
int kira_fhr_ring_create(int *out_memfd, kira_fhr_shm_t **out_shm) {
    if (!out_memfd || !out_shm) {
        return -EINVAL;
    }

    *out_memfd = -1;
    *out_shm = NULL;

    int fd = memfd_create("kira-fhr", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return errno ? -errno : -EIO;
    }

    if (ftruncate(fd, (off_t)KIRA_FHR_SHM_SIZE) < 0) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }

    if (fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }

    void *addr = mmap(NULL, KIRA_FHR_SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (addr == MAP_FAILED) {
        int err = errno ? -errno : -EIO;
        close(fd);
        return err;
    }

    /* Best-effort tier-matched HugePage advisory for the shared ring mapping. */
    (void)kira_huge_advise_tier(addr, KIRA_FHR_SHM_SIZE,
                                kira_huge_select_tier(KIRA_FHR_SHM_SIZE));

    kira_fhr_shm_t *shm = (kira_fhr_shm_t *)addr;
    memset(shm, 0, sizeof(*shm));
    shm->magic = KIRA_FHR_MAGIC;
    shm->version = KIRA_FHR_VERSION;
    atomic_init(&shm->focus_epoch, 0U);
    atomic_init(&shm->want_wake, 0U);
    atomic_init(&shm->in_head, 0U);
    atomic_init(&shm->in_tail, 0U);
    atomic_init(&shm->hap_head, 0U);
    atomic_init(&shm->hap_tail, 0U);
    shm->last_haptic_ns = 0ULL;

    *out_memfd = fd;
    *out_shm = shm;
    return 0;
}

/*
 * Contract: kira_fhr_ring_destroy
 *   requires:   shm == NULL, MAP_FAILED, or valid KIRA_FHR_SHM_SIZE mapping; memfd < 0 or open fd.
 *   ensures:    unmaps shm if valid and closes memfd if >= 0.
 *   terminates: always (O(1)).
 *   effects:    releases mmap region and closes memfd.
 */
void kira_fhr_ring_destroy(int memfd, kira_fhr_shm_t *shm) {
    if (shm && shm != MAP_FAILED) {
        (void)munmap(shm, KIRA_FHR_SHM_SIZE);
    }
    if (memfd >= 0) {
        (void)close(memfd);
    }
}

/*
 * Contract: kira_fhr_ring_push_input
 *   requires:   shm != NULL with shm->magic == KIRA_FHR_MAGIC, ev != NULL.
 *   ensures:    returns -EINVAL on invalid args/magic, -EAGAIN if ring full,
 *               or 0 after writing *ev and advancing in_head with release semantics.
 *   terminates: always (O(1)).
 *   effects:    mutates shm->inputs and shm->in_head.
 */
int kira_fhr_ring_push_input(kira_fhr_shm_t *shm, const kira_fhr_input_ev_t *ev) {
    if (!shm || !ev || shm->magic != KIRA_FHR_MAGIC || shm->version != KIRA_FHR_VERSION) {
        return -EINVAL;
    }

    uint32_t head = atomic_load_explicit(&shm->in_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&shm->in_tail, memory_order_acquire);
    if ((uint32_t)(head - tail) >= KIRA_FHR_RING_CAP) {
        return -EAGAIN;
    }

    shm->inputs[head & KIRA_FHR_RING_MASK] = *ev;
    atomic_store_explicit(&shm->in_head, head + 1U, memory_order_release);
    return 0;
}

/*
 * Contract: kira_fhr_ring_pop_input
 *   requires:   shm != NULL with shm->magic == KIRA_FHR_MAGIC, out_ev != NULL.
 *   ensures:    returns -EINVAL on invalid args/magic, -EAGAIN if ring empty,
 *               or 0 after reading *out_ev and advancing in_tail with release semantics.
 *   terminates: always (O(1)).
 *   effects:    writes *out_ev and mutates shm->in_tail.
 */
int kira_fhr_ring_pop_input(kira_fhr_shm_t *shm, kira_fhr_input_ev_t *out_ev) {
    if (!shm || !out_ev || shm->magic != KIRA_FHR_MAGIC || shm->version != KIRA_FHR_VERSION) {
        return -EINVAL;
    }

    uint32_t tail = atomic_load_explicit(&shm->in_tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&shm->in_head, memory_order_acquire);
    if (head == tail) {
        return -EAGAIN;
    }

    *out_ev = shm->inputs[tail & KIRA_FHR_RING_MASK];
    atomic_store_explicit(&shm->in_tail, tail + 1U, memory_order_release);
    return 0;
}

/*
 * Contract: kira_fhr_ring_emit_focus_neutral
 *   requires:   shm != NULL with shm->magic == KIRA_FHR_MAGIC.
 *   ensures:    returns -EINVAL on invalid args/magic, -EAGAIN if ring full,
 *               or 0 after incrementing focus_epoch and pushing KIRA_EV_FOCUS_NEUTRAL.
 *   terminates: always (O(1)).
 *   effects:    mutates shm->focus_epoch, shm->inputs, and shm->in_head.
 */
int kira_fhr_ring_emit_focus_neutral(kira_fhr_shm_t *shm, uint64_t now_ns) {
    if (!shm || shm->magic != KIRA_FHR_MAGIC || shm->version != KIRA_FHR_VERSION) {
        return -EINVAL;
    }

    uint32_t head = atomic_load_explicit(&shm->in_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&shm->in_tail, memory_order_acquire);
    if ((uint32_t)(head - tail) >= KIRA_FHR_RING_CAP) {
        return -EAGAIN;
    }

    uint32_t new_epoch = atomic_fetch_add_explicit(&shm->focus_epoch, 1U, memory_order_acq_rel) + 1U;
    kira_fhr_input_ev_t ev = {
        .kind = (uint32_t)KIRA_EV_FOCUS_NEUTRAL,
        .code = 0U,
        .value = 0,
        .focus_epoch = new_epoch,
        .mono_ns = now_ns,
    };

    shm->inputs[head & KIRA_FHR_RING_MASK] = ev;
    atomic_store_explicit(&shm->in_head, head + 1U, memory_order_release);
    return 0;
}

/*
 * Contract: kira_fhr_ring_push_haptic
 *   requires:   shm != NULL with shm->magic == KIRA_FHR_MAGIC, ev != NULL.
 *   ensures:    enforces KIRA_FHR_HAPTIC_MIN_INTERVAL_NS rate limit (-EBUSY) and
 *               ring capacity (-EAGAIN); on 0, enqueues *ev and updates last_haptic_ns.
 *   terminates: always (O(1)).
 *   effects:    mutates shm->haptics, shm->last_haptic_ns, and shm->hap_head.
 */
int kira_fhr_ring_push_haptic(kira_fhr_shm_t *shm, const kira_fhr_haptic_ev_t *ev) {
    if (!shm || !ev || shm->magic != KIRA_FHR_MAGIC || shm->version != KIRA_FHR_VERSION) {
        return -EINVAL;
    }

    uint32_t head = atomic_load_explicit(&shm->hap_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&shm->hap_tail, memory_order_acquire);

    if (head != 0U || shm->last_haptic_ns != 0ULL) {
        if (ev->mono_ns < shm->last_haptic_ns ||
            (ev->mono_ns - shm->last_haptic_ns) < KIRA_FHR_HAPTIC_MIN_INTERVAL_NS) {
            return -EBUSY;
        }
    }

    if ((uint32_t)(head - tail) >= KIRA_FHR_RING_CAP) {
        return -EAGAIN;
    }

    shm->haptics[head & KIRA_FHR_RING_MASK] = *ev;
    shm->last_haptic_ns = ev->mono_ns;
    atomic_store_explicit(&shm->hap_head, head + 1U, memory_order_release);
    return 0;
}

/*
 * Contract: kira_fhr_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff memfd ring creation, push/pop, focus_epoch, and
 *               haptic rate-limiting checks all succeed; negative errno otherwise.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates and destroys a temporary memfd/mmap ring.
 */
int kira_fhr_selftest(void) {
    int memfd = -1;
    kira_fhr_shm_t *shm = NULL;
    int rc = kira_fhr_ring_create(&memfd, &shm);
    if (rc != 0) {
        return rc;
    }

    if (shm->magic != KIRA_FHR_MAGIC || shm->version != KIRA_FHR_VERSION) {
        kira_fhr_ring_destroy(memfd, shm);
        return -EIO;
    }

    kira_fhr_input_ev_t in_ev = {
        .kind = (uint32_t)KIRA_EV_KEY,
        .code = 30U,
        .value = 1,
        .focus_epoch = 0U,
        .mono_ns = 1000000ULL,
    };
    kira_fhr_input_ev_t out_ev;

    rc = kira_fhr_ring_push_input(shm, &in_ev);
    if (rc != 0) {
        kira_fhr_ring_destroy(memfd, shm);
        return rc;
    }

    rc = kira_fhr_ring_emit_focus_neutral(shm, 2000000ULL);
    if (rc != 0) {
        kira_fhr_ring_destroy(memfd, shm);
        return rc;
    }

    if (atomic_load_explicit(&shm->focus_epoch, memory_order_acquire) != 1U) {
        kira_fhr_ring_destroy(memfd, shm);
        return -EIO;
    }

    rc = kira_fhr_ring_pop_input(shm, &out_ev);
    if (rc != 0 || out_ev.kind != (uint32_t)KIRA_EV_KEY || out_ev.code != 30U || out_ev.value != 1) {
        kira_fhr_ring_destroy(memfd, shm);
        return rc != 0 ? rc : -EIO;
    }

    rc = kira_fhr_ring_pop_input(shm, &out_ev);
    if (rc != 0 || out_ev.kind != (uint32_t)KIRA_EV_FOCUS_NEUTRAL || out_ev.focus_epoch != 1U ||
        out_ev.mono_ns != 2000000ULL) {
        kira_fhr_ring_destroy(memfd, shm);
        return rc != 0 ? rc : -EIO;
    }

    if (kira_fhr_ring_pop_input(shm, &out_ev) != -EAGAIN) {
        kira_fhr_ring_destroy(memfd, shm);
        return -EIO;
    }

    kira_fhr_haptic_ev_t h1 = { .left_motor = 1200U, .right_motor = 800U, .duration_ms = 20U, .mono_ns = 10000000ULL };
    kira_fhr_haptic_ev_t h2 = { .left_motor = 1200U, .right_motor = 800U, .duration_ms = 20U, .mono_ns = 11000000ULL };
    kira_fhr_haptic_ev_t h3 = { .left_motor = 2400U, .right_motor = 1600U, .duration_ms = 25U, .mono_ns = 14000000ULL };

    if (kira_fhr_ring_push_haptic(shm, &h1) != 0 ||
        kira_fhr_ring_push_haptic(shm, &h2) != -EBUSY ||
        kira_fhr_ring_push_haptic(shm, &h3) != 0) {
        kira_fhr_ring_destroy(memfd, shm);
        return -EIO;
    }

    kira_fhr_ring_destroy(memfd, shm);
    return 0;
}
