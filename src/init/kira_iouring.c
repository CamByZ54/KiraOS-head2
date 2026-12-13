#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_iouring.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if defined(__linux__)
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/io_uring.h>
#endif

#if defined(__linux__) && defined(SYS_io_uring_setup) && \
    defined(SYS_io_uring_enter) && defined(SYS_io_uring_register)
#define KIRA_IOURING_HAS_KERNEL_UAPI 1

#ifndef IORING_SETUP_CQSIZE
#define IORING_SETUP_CQSIZE (1U << 3)
#endif
#ifndef IORING_SETUP_SINGLE_ISSUER
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#endif
#ifndef IORING_SETUP_DEFER_TASKRUN
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)
#endif
#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP (1U << 0)
#endif
#ifndef IORING_REGISTER_RING_FDS
#define IORING_REGISTER_RING_FDS 20U
#endif
#ifndef IORING_UNREGISTER_RING_FDS
#define IORING_UNREGISTER_RING_FDS 21U
#endif
#ifndef IORING_ENTER_GETEVENTS
#define IORING_ENTER_GETEVENTS (1U << 0)
#endif
#ifndef IORING_ENTER_REGISTERED_RING
#define IORING_ENTER_REGISTERED_RING (1U << 4)
#endif
#ifndef IOSQE_IO_DRAIN
#define IOSQE_IO_DRAIN (1U << 1)
#endif
#ifndef IOSQE_IO_LINK
#define IOSQE_IO_LINK (1U << 2)
#endif

#define KIRA_IOURING_KERNEL_BATCH_MAX 64U
#else
#define KIRA_IOURING_HAS_KERNEL_UAPI 0
#endif

static bool kira_iouring_is_pow2(uint32_t n) {
    return (n >= KIRA_IOURING_MIN_ENTRIES) &&
           (n <= KIRA_IOURING_MAX_ENTRIES) &&
           ((n & (n - 1U)) == 0U);
}

static uint64_t kira_iouring_current_tid(void) {
#if defined(__linux__) && defined(SYS_gettid)
    long tid = syscall(SYS_gettid);
    if (tid > 0) {
        return (uint64_t)tid;
    }
#endif
    return (uint64_t)getpid();
}

#if KIRA_IOURING_HAS_KERNEL_UAPI
static uint32_t kira_iouring_load_acquire_u32(const uint32_t *ptr) {
    const volatile uint32_t *vptr = (const volatile uint32_t *)ptr;
    uint32_t val = *vptr;
    atomic_thread_fence(memory_order_acquire);
    return val;
}

static void kira_iouring_store_release_u32(uint32_t *ptr, uint32_t val) {
    atomic_thread_fence(memory_order_release);
    volatile uint32_t *vptr = (volatile uint32_t *)ptr;
    *vptr = val;
}

static void kira_iouring_kernel_cleanup(kira_iouring_t *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->ring_fd >= 0 && ring->ring_fd_registered && ring->reg_ring_idx >= 0) {
        struct io_uring_rsrc_update up;
        memset(&up, 0, sizeof(up));
        up.offset = (uint32_t)ring->reg_ring_idx;
        (void)syscall(SYS_io_uring_register,
                      (unsigned int)ring->ring_fd,
                      (unsigned int)IORING_UNREGISTER_RING_FDS,
                      &up,
                      1U);
    }
    if (ring->sqes_mmap != NULL && ring->sqes_mmap != MAP_FAILED && ring->sqes_mmap_len > 0U) {
        (void)munmap(ring->sqes_mmap, ring->sqes_mmap_len);
    }
    if (ring->cq_mmap != NULL && ring->cq_mmap != MAP_FAILED &&
        ring->cq_mmap != ring->sq_mmap && ring->cq_mmap_len > 0U) {
        (void)munmap(ring->cq_mmap, ring->cq_mmap_len);
    }
    if (ring->sq_mmap != NULL && ring->sq_mmap != MAP_FAILED && ring->sq_mmap_len > 0U) {
        (void)munmap(ring->sq_mmap, ring->sq_mmap_len);
    }
    if (ring->ring_fd >= 0) {
        (void)close(ring->ring_fd);
    }
    ring->ring_fd            = -1;
    ring->reg_ring_idx       = -1;
    ring->ring_fd_registered = false;
    ring->backend            = (uint8_t)KIRA_IOURING_BACKEND_POSIX;
    ring->sq_mmap            = NULL;
    ring->sq_mmap_len        = 0U;
    ring->cq_mmap            = NULL;
    ring->cq_mmap_len        = 0U;
    ring->sqes_mmap          = NULL;
    ring->sqes_mmap_len      = 0U;
    ring->k_sq_head          = NULL;
    ring->k_sq_tail          = NULL;
    ring->k_sq_mask          = NULL;
    ring->k_sq_array         = NULL;
    ring->k_cq_head          = NULL;
    ring->k_cq_tail          = NULL;
    ring->k_cq_mask          = NULL;
    ring->k_cqes             = NULL;
}

static bool kira_iouring_range_ok(size_t offset, size_t need, size_t total) {
    return (offset <= total) && (need <= total - offset);
}

static int kira_iouring_kernel_setup(kira_iouring_t *ring,
                                     uint32_t sq,
                                     uint32_t cq,
                                     uint32_t flags) {
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));

    params.flags      = IORING_SETUP_CQSIZE;
    params.cq_entries = (cq >= sq) ? cq : sq;
    if ((flags & KIRA_IOURING_SETUP_DEFER_TASKRUN) != 0U) {
        params.flags |= IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    } else if ((flags & KIRA_IOURING_SETUP_SINGLE_ISSUER) != 0U) {
        params.flags |= IORING_SETUP_SINGLE_ISSUER;
    }

    long fd = syscall(SYS_io_uring_setup, (unsigned int)sq, &params);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -ENOSYS;
    }

    int ring_fd = (int)fd;
    int high_fd = fcntl(ring_fd, F_DUPFD_CLOEXEC, 128);
    if (high_fd >= 0) {
        (void)close(ring_fd);
        ring_fd = high_fd;
    }
    ring->ring_fd = ring_fd;

    if (params.sq_entries == 0U || params.cq_entries == 0U ||
        params.sq_entries > KIRA_IOURING_MAX_ENTRIES ||
        params.cq_entries > (KIRA_IOURING_MAX_ENTRIES * 2U)) {
        kira_iouring_kernel_cleanup(ring);
        return -EINVAL;
    }

    size_t sq_array_bytes = (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cq_entries_bytes = (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    size_t sqes_bytes = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);

    if ((size_t)params.sq_off.array > SIZE_MAX - sq_array_bytes ||
        (size_t)params.cq_off.cqes > SIZE_MAX - cq_entries_bytes) {
        kira_iouring_kernel_cleanup(ring);
        return -EINVAL;
    }

    size_t sq_ring_sz = (size_t)params.sq_off.array + sq_array_bytes;
    size_t cq_ring_sz = (size_t)params.cq_off.cqes + cq_entries_bytes;
    bool single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0U;
    if (single_mmap) {
        if (cq_ring_sz > sq_ring_sz) {
            sq_ring_sz = cq_ring_sz;
        }
        cq_ring_sz = sq_ring_sz;
    }

    void *sq_ptr = mmap(NULL,
                        sq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE,
                        ring->ring_fd,
                        (off_t)IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
        int err = errno;
        kira_iouring_kernel_cleanup(ring);
        return (err > 0) ? -err : -ENOMEM;
    }
    ring->sq_mmap     = sq_ptr;
    ring->sq_mmap_len = sq_ring_sz;

    void *cq_ptr = sq_ptr;
    if (!single_mmap) {
        cq_ptr = mmap(NULL,
                      cq_ring_sz,
                      PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE,
                      ring->ring_fd,
                      (off_t)IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) {
            int err = errno;
            kira_iouring_kernel_cleanup(ring);
            return (err > 0) ? -err : -ENOMEM;
        }
    }
    ring->cq_mmap     = cq_ptr;
    ring->cq_mmap_len = cq_ring_sz;

    void *sqes_ptr = mmap(NULL,
                          sqes_bytes,
                          PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE,
                          ring->ring_fd,
                          (off_t)IORING_OFF_SQES);
    if (sqes_ptr == MAP_FAILED) {
        int err = errno;
        kira_iouring_kernel_cleanup(ring);
        return (err > 0) ? -err : -ENOMEM;
    }
    ring->sqes_mmap     = sqes_ptr;
    ring->sqes_mmap_len = sqes_bytes;

    if (!kira_iouring_range_ok((size_t)params.sq_off.head, sizeof(uint32_t), sq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.sq_off.tail, sizeof(uint32_t), sq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.sq_off.ring_mask, sizeof(uint32_t), sq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.sq_off.array, sq_array_bytes, sq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.cq_off.head, sizeof(uint32_t), cq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.cq_off.tail, sizeof(uint32_t), cq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.cq_off.ring_mask, sizeof(uint32_t), cq_ring_sz) ||
        !kira_iouring_range_ok((size_t)params.cq_off.cqes, cq_entries_bytes, cq_ring_sz)) {
        kira_iouring_kernel_cleanup(ring);
        return -EINVAL;
    }

    uint8_t *sq_base = (uint8_t *)sq_ptr;
    uint8_t *cq_base = (uint8_t *)cq_ptr;

    ring->k_sq_head  = (uint32_t *)(void *)(sq_base + params.sq_off.head);
    ring->k_sq_tail  = (uint32_t *)(void *)(sq_base + params.sq_off.tail);
    ring->k_sq_mask  = (uint32_t *)(void *)(sq_base + params.sq_off.ring_mask);
    ring->k_sq_array = (uint32_t *)(void *)(sq_base + params.sq_off.array);
    ring->k_cq_head  = (uint32_t *)(void *)(cq_base + params.cq_off.head);
    ring->k_cq_tail  = (uint32_t *)(void *)(cq_base + params.cq_off.tail);
    ring->k_cq_mask  = (uint32_t *)(void *)(cq_base + params.cq_off.ring_mask);
    ring->k_cqes     = (void *)(cq_base + params.cq_off.cqes);

    struct io_uring_rsrc_update rsrc_update;
    memset(&rsrc_update, 0, sizeof(rsrc_update));
    rsrc_update.offset = (uint32_t)-1;
    rsrc_update.data   = (uint64_t)(unsigned int)ring->ring_fd;

    long reg_rc = syscall(SYS_io_uring_register,
                          (unsigned int)ring->ring_fd,
                          (unsigned int)IORING_REGISTER_RING_FDS,
                          &rsrc_update,
                          1U);
    if (reg_rc == 1L && rsrc_update.offset != (uint32_t)-1 &&
        rsrc_update.offset <= (uint32_t)INT32_MAX) {
        ring->reg_ring_idx       = (int32_t)rsrc_update.offset;
        ring->ring_fd_registered = true;
    } else {
        ring->reg_ring_idx       = -1;
        ring->ring_fd_registered = false;
    }

    ring->backend      = (uint8_t)KIRA_IOURING_BACKEND_KERNEL;
    ring->kernel_errno = 0;
    return 0;
}
#endif /* KIRA_IOURING_HAS_KERNEL_UAPI */

int kira_iouring_init_flags(kira_iouring_t *ring, uint32_t sq, uint32_t cq, uint32_t flags) {
    if (ring == NULL) {
        return -EINVAL;
    }

    const uint32_t known_flags = KIRA_IOURING_SETUP_SINGLE_ISSUER |
                                 KIRA_IOURING_SETUP_DEFER_TASKRUN |
                                 KIRA_IOURING_SETUP_SQPOLL |
                                 KIRA_IOURING_SETUP_REQUIRE_KERNEL;
    if ((flags & ~known_flags) != 0U) {
        return -EINVAL;
    }
    if ((flags & KIRA_IOURING_SETUP_SQPOLL) != 0U) {
        return -EPERM;
    }
    if (!kira_iouring_is_pow2(sq) || !kira_iouring_is_pow2(cq)) {
        return -EINVAL;
    }

    memset(ring, 0, sizeof(*ring));
    ring->ring_fd      = -1;
    ring->reg_ring_idx = -1;
    ring->backend      = (uint8_t)KIRA_IOURING_BACKEND_POSIX;
    ring->kernel_errno = 0;

    kira_iouring_sqe_t *sq_buf =
        (kira_iouring_sqe_t *)calloc((size_t)sq, sizeof(kira_iouring_sqe_t));
    if (sq_buf == NULL) {
        return -ENOMEM;
    }

    kira_iouring_cqe_t *cq_buf =
        (kira_iouring_cqe_t *)calloc((size_t)cq, sizeof(kira_iouring_cqe_t));
    if (cq_buf == NULL) {
        free(sq_buf);
        return -ENOMEM;
    }

    ring->sq.ring    = sq_buf;
    ring->sq.entries = sq;
    ring->sq.mask    = sq - 1U;
    ring->sq.head    = 0U;
    ring->sq.tail    = 0U;

    ring->cq.ring    = cq_buf;
    ring->cq.entries = cq;
    ring->cq.mask    = cq - 1U;
    ring->cq.head    = 0U;
    ring->cq.tail    = 0U;

    ring->link_cancel_active   = false;
    ring->setup_flags          = flags;
    ring->owner_tid            = kira_iouring_current_tid();
    ring->restrictions.sealed  = false;
    ring->revoked_before_epoch = 0ULL;

#if KIRA_IOURING_HAS_KERNEL_UAPI
    int krc = kira_iouring_kernel_setup(ring, sq, cq, flags);
    if (krc < 0) {
        if ((flags & KIRA_IOURING_SETUP_REQUIRE_KERNEL) != 0U) {
            free(sq_buf);
            free(cq_buf);
            memset(ring, 0, sizeof(*ring));
            return krc;
        }
        ring->backend      = (uint8_t)KIRA_IOURING_BACKEND_POSIX;
        ring->kernel_errno = -krc;
    }
#else
    if ((flags & KIRA_IOURING_SETUP_REQUIRE_KERNEL) != 0U) {
        free(sq_buf);
        free(cq_buf);
        memset(ring, 0, sizeof(*ring));
        return -ENOSYS;
    }
    ring->backend      = (uint8_t)KIRA_IOURING_BACKEND_POSIX;
    ring->kernel_errno = ENOSYS;
#endif

    ring->initialized = true;
    return 0;
}

int kira_iouring_init_ex(kira_iouring_t *ring, uint32_t sq_entries, uint32_t cq_entries) {
    return kira_iouring_init_flags(ring, sq_entries, cq_entries, 0U);
}

int kira_iouring_init(kira_iouring_t *ring, uint32_t entries) {
    return kira_iouring_init_ex(ring, entries, entries);
}

int kira_iouring_register_restrictions(kira_iouring_t *ring,
                                       const kira_iouring_restrictions_t *r) {
    if (ring == NULL || !ring->initialized || r == NULL) {
        return -EINVAL;
    }
    if (ring->restrictions.sealed) {
        return -EEXIST;
    }
    if ((ring->setup_flags & KIRA_IOURING_SETUP_SINGLE_ISSUER) != 0U) {
        if (kira_iouring_current_tid() != ring->owner_tid) {
            return -EEXIST;
        }
    }

    ring->restrictions.allowed_ops_mask  = r->allowed_ops_mask;
    ring->restrictions.allowed_sqe_flags = r->allowed_sqe_flags;
    ring->restrictions.sealed            = true;
    return 0;
}

void kira_iouring_destroy(kira_iouring_t *ring) {
    if (ring == NULL) {
        return;
    }
#if KIRA_IOURING_HAS_KERNEL_UAPI
    if (ring->backend == (uint8_t)KIRA_IOURING_BACKEND_KERNEL) {
        kira_iouring_kernel_cleanup(ring);
    }
#endif
    free(ring->sq.ring);
    free(ring->cq.ring);
    memset(ring, 0, sizeof(*ring));
}

uint32_t kira_iouring_sq_ready(const kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return 0U;
    }
    return (uint32_t)(ring->sq.tail - ring->sq.head);
}

uint32_t kira_iouring_sq_space_left(const kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return 0U;
    }
    uint32_t used = (uint32_t)(ring->sq.tail - ring->sq.head);
    if (used >= ring->sq.entries) {
        return 0U;
    }
    return ring->sq.entries - used;
}

uint32_t kira_iouring_cq_ready(const kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return 0U;
    }
    return (uint32_t)(ring->cq.tail - ring->cq.head);
}

uint32_t kira_iouring_cq_space_left(const kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return 0U;
    }
    uint32_t used = (uint32_t)(ring->cq.tail - ring->cq.head);
    if (used >= ring->cq.entries) {
        return 0U;
    }
    return ring->cq.entries - used;
}

kira_iouring_sqe_t *kira_iouring_get_sqe(kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return NULL;
    }
    if ((uint32_t)(ring->sq.tail - ring->sq.head) >= ring->sq.entries) {
        return NULL;
    }
    uint32_t slot = ring->sq.tail & ring->sq.mask;
    kira_iouring_sqe_t *sqe = &ring->sq.ring[slot];
    memset(sqe, 0, sizeof(*sqe));
    ring->sq.tail++;
    return sqe;
}

int kira_iouring_prep_nop(kira_iouring_t *ring, uint64_t user_data) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }
    kira_iouring_sqe_t *sqe = kira_iouring_get_sqe(ring);
    if (sqe == NULL) {
        return -EAGAIN;
    }
    sqe->opcode    = (uint8_t)KIRA_IOURING_OP_NOP;
    sqe->flags     = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    sqe->fd        = -1;
    sqe->user_data = user_data;
    return 0;
}

int kira_iouring_prep_read(kira_iouring_t *ring,
                           int fd,
                           void *buf,
                           uint32_t len,
                           uint64_t offset,
                           uint64_t user_data) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }
    if (fd < 0 || (len > 0U && buf == NULL) || len > (uint32_t)INT32_MAX) {
        return -EINVAL;
    }
    kira_iouring_sqe_t *sqe = kira_iouring_get_sqe(ring);
    if (sqe == NULL) {
        return -EAGAIN;
    }
    sqe->opcode       = (uint8_t)KIRA_IOURING_OP_READ;
    sqe->flags        = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    sqe->fd           = (int32_t)fd;
    sqe->buf.read_buf = buf;
    sqe->len          = len;
    sqe->offset       = offset;
    sqe->user_data    = user_data;
    return 0;
}

int kira_iouring_prep_write(kira_iouring_t *ring,
                            int fd,
                            const void *buf,
                            uint32_t len,
                            uint64_t offset,
                            uint64_t user_data) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }
    if (fd < 0 || (len > 0U && buf == NULL) || len > (uint32_t)INT32_MAX) {
        return -EINVAL;
    }
    kira_iouring_sqe_t *sqe = kira_iouring_get_sqe(ring);
    if (sqe == NULL) {
        return -EAGAIN;
    }
    sqe->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    sqe->flags         = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    sqe->fd            = (int32_t)fd;
    sqe->buf.write_buf = buf;
    sqe->len           = len;
    sqe->offset        = offset;
    sqe->user_data     = user_data;
    return 0;
}

int kira_iouring_prep_fsync(kira_iouring_t *ring,
                            int fd,
                            uint16_t fsync_flags,
                            uint64_t user_data) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }
    if (fd < 0) {
        return -EINVAL;
    }
    if ((fsync_flags & (uint16_t)(~KIRA_IOURING_FSYNC_DATASYNC)) != 0U) {
        return -EINVAL;
    }
    kira_iouring_sqe_t *sqe = kira_iouring_get_sqe(ring);
    if (sqe == NULL) {
        return -EAGAIN;
    }
    sqe->opcode    = (uint8_t)KIRA_IOURING_OP_FSYNC;
    sqe->flags     = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    sqe->op_flags  = fsync_flags;
    sqe->fd        = (int32_t)fd;
    sqe->user_data = user_data;
    return 0;
}

static void kira_iouring_post_cqe(kira_iouring_t *ring,
                                  uint64_t user_data,
                                  int32_t res,
                                  uint32_t flags,
                                  uint8_t sqe_flags) {
    bool is_linked = (sqe_flags & KIRA_IOURING_SQE_FLAG_IO_LINK) != 0U;
    if (is_linked && res < 0) {
        ring->link_cancel_active = true;
    } else if (!is_linked) {
        ring->link_cancel_active = false;
    }

    uint32_t cq_slot = ring->cq.tail & ring->cq.mask;
    kira_iouring_cqe_t *cqe = &ring->cq.ring[cq_slot];
    cqe->user_data = user_data;
    cqe->res       = res;
    cqe->flags     = flags;
    ring->cq.tail++;

    ring->stats.submitted++;
    ring->stats.completed++;
    if (res < 0) {
        ring->stats.errors++;
    }
}

static int32_t kira_iouring_exec_sqe(kira_iouring_t *ring, const kira_iouring_sqe_t *sqe) {
    if (ring->restrictions.sealed) {
        if (sqe->opcode >= 32U ||
            (ring->restrictions.allowed_ops_mask & (1U << (uint32_t)sqe->opcode)) == 0U) {
            return -EACCES;
        }
        if ((sqe->flags & (uint8_t)(~ring->restrictions.allowed_sqe_flags)) != 0U) {
            return -EACCES;
        }
    }

    switch ((kira_iouring_op_t)sqe->opcode) {
        case KIRA_IOURING_OP_NOP:
            return 0;

        case KIRA_IOURING_OP_READ: {
            if (sqe->fd < 0 || (sqe->len > 0U && sqe->buf.read_buf == NULL) ||
                sqe->len > (uint32_t)INT32_MAX) {
                return -EINVAL;
            }
            ssize_t n;
            do {
                n = pread((int)sqe->fd, sqe->buf.read_buf, (size_t)sqe->len, (off_t)sqe->offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                return -errno;
            }
            ring->stats.bytes_read += (uint64_t)n;
            return (int32_t)n;
        }

        case KIRA_IOURING_OP_WRITE: {
            if (sqe->fd < 0 || (sqe->len > 0U && sqe->buf.write_buf == NULL) ||
                sqe->len > (uint32_t)INT32_MAX) {
                return -EINVAL;
            }
            ssize_t n;
            do {
                n = pwrite((int)sqe->fd, sqe->buf.write_buf, (size_t)sqe->len, (off_t)sqe->offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                return -errno;
            }
            ring->stats.bytes_written += (uint64_t)n;
            return (int32_t)n;
        }

        case KIRA_IOURING_OP_FSYNC: {
            if (sqe->fd < 0) {
                return -EINVAL;
            }
            int rc;
            do {
                if ((sqe->op_flags & KIRA_IOURING_FSYNC_DATASYNC) != 0U) {
                    rc = fdatasync((int)sqe->fd);
                } else {
                    rc = fsync((int)sqe->fd);
                }
            } while (rc < 0 && errno == EINTR);
            if (rc < 0) {
                return -errno;
            }
            return 0;
        }

        default:
            return -EINVAL;
    }
}

#if KIRA_IOURING_HAS_KERNEL_UAPI
static bool kira_iouring_local_reject_sqe(const kira_iouring_t *ring,
                                          const kira_iouring_sqe_t *sqe,
                                          int32_t *out_err) {
    if (ring->link_cancel_active) {
        *out_err = -ECANCELED;
        return true;
    }
    if (ring->revoked_before_epoch > 0ULL &&
        sqe->intent_epoch <= ring->revoked_before_epoch) {
        *out_err = -ECANCELED;
        return true;
    }
    if (ring->restrictions.sealed) {
        if (sqe->opcode >= 32U ||
            (ring->restrictions.allowed_ops_mask & (1U << (uint32_t)sqe->opcode)) == 0U) {
            *out_err = -EACCES;
            return true;
        }
        if ((sqe->flags & (uint8_t)(~ring->restrictions.allowed_sqe_flags)) != 0U) {
            *out_err = -EACCES;
            return true;
        }
    }

    if (sqe->opcode != (uint8_t)KIRA_IOURING_OP_NOP &&
        ring->ring_fd >= 0 && sqe->fd == ring->ring_fd) {
        *out_err = -EBADF;
        return true;
    }

    switch ((kira_iouring_op_t)sqe->opcode) {
        case KIRA_IOURING_OP_NOP:
            return false;
        case KIRA_IOURING_OP_READ:
            if (sqe->fd < 0 || (sqe->len > 0U && sqe->buf.read_buf == NULL) ||
                sqe->len > (uint32_t)INT32_MAX) {
                *out_err = -EINVAL;
                return true;
            }
            return false;
        case KIRA_IOURING_OP_WRITE:
            if (sqe->fd < 0 || (sqe->len > 0U && sqe->buf.write_buf == NULL) ||
                sqe->len > (uint32_t)INT32_MAX) {
                *out_err = -EINVAL;
                return true;
            }
            return false;
        case KIRA_IOURING_OP_FSYNC:
            if (sqe->fd < 0) {
                *out_err = -EINVAL;
                return true;
            }
            return false;
        default:
            *out_err = -EINVAL;
            return true;
    }
}

static int kira_iouring_submit_kernel(kira_iouring_t *ring) {
    int submitted = 0;
    struct io_uring_sqe *k_sqes = (struct io_uring_sqe *)ring->sqes_mmap;
    const struct io_uring_cqe *k_cqes = (const struct io_uring_cqe *)ring->k_cqes;
    uint32_t k_sq_mask = *ring->k_sq_mask;
    uint32_t k_cq_mask = *ring->k_cq_mask;
    uint32_t k_sq_cap  = k_sq_mask + 1U;

    bool use_reg = ring->ring_fd_registered &&
                   (ring->reg_ring_idx >= 0) &&
                   (kira_iouring_current_tid() == ring->owner_tid);
    unsigned int enter_fd = use_reg ? (unsigned int)ring->reg_ring_idx
                                    : (unsigned int)ring->ring_fd;
    unsigned int enter_flags = IORING_ENTER_GETEVENTS |
                               (use_reg ? (unsigned int)IORING_ENTER_REGISTERED_RING : 0U);

    while (ring->sq.head != ring->sq.tail) {
        uint32_t cq_used = (uint32_t)(ring->cq.tail - ring->cq.head);
        if (cq_used >= ring->cq.entries) {
            ring->stats.cq_overflow++;
            break;
        }
        uint32_t cq_space = ring->cq.entries - cq_used;

        uint32_t head_slot = ring->sq.head & ring->sq.mask;
        kira_iouring_sqe_t first_sqe = ring->sq.ring[head_slot];
        int32_t local_err = 0;
        if (kira_iouring_local_reject_sqe(ring, &first_sqe, &local_err)) {
            ring->sq.head++;
            kira_iouring_post_cqe(ring,
                                  first_sqe.user_data,
                                  local_err,
                                  KIRA_IOURING_CQE_FLAG_NONE,
                                  first_sqe.flags);
            submitted++;
            continue;
        }

        uint32_t k_sq_head = kira_iouring_load_acquire_u32(ring->k_sq_head);
        uint32_t k_sq_tail = *ring->k_sq_tail;
        uint32_t k_sq_used = (uint32_t)(k_sq_tail - k_sq_head);
        uint32_t k_sq_space = (k_sq_used < k_sq_cap) ? (k_sq_cap - k_sq_used) : 0U;
        if (k_sq_space == 0U) {
            break;
        }

        uint32_t max_batch = cq_space;
        if (k_sq_space < max_batch) {
            max_batch = k_sq_space;
        }
        if (KIRA_IOURING_KERNEL_BATCH_MAX < max_batch) {
            max_batch = KIRA_IOURING_KERNEL_BATCH_MAX;
        }

        uint8_t batch_ops[KIRA_IOURING_KERNEL_BATCH_MAX];
        uint8_t batch_flags[KIRA_IOURING_KERNEL_BATCH_MAX];
        uint32_t to_submit = 0U;
        bool prev_linked = false;
        struct io_uring_sqe *prev_ksqe = NULL;

        while (to_submit < max_batch && ring->sq.head != ring->sq.tail) {
            uint32_t slot = ring->sq.head & ring->sq.mask;
            kira_iouring_sqe_t sqe = ring->sq.ring[slot];
            int32_t reject_err = 0;
            if (kira_iouring_local_reject_sqe(ring, &sqe, &reject_err)) {
                break;
            }

            uint32_t k_idx = (k_sq_tail + to_submit) & k_sq_mask;
            struct io_uring_sqe *ksqe = &k_sqes[k_idx];
            memset(ksqe, 0, sizeof(*ksqe));

            switch ((kira_iouring_op_t)sqe.opcode) {
                case KIRA_IOURING_OP_NOP:
                    ksqe->opcode = IORING_OP_NOP;
                    ksqe->fd     = -1;
                    break;
                case KIRA_IOURING_OP_READ:
                    ksqe->opcode = IORING_OP_READ;
                    ksqe->fd     = sqe.fd;
                    ksqe->addr   = (uint64_t)(uintptr_t)sqe.buf.read_buf;
                    ksqe->len    = sqe.len;
                    ksqe->off    = sqe.offset;
                    break;
                case KIRA_IOURING_OP_WRITE:
                    ksqe->opcode = IORING_OP_WRITE;
                    ksqe->fd     = sqe.fd;
                    ksqe->addr   = (uint64_t)(uintptr_t)sqe.buf.write_buf;
                    ksqe->len    = sqe.len;
                    ksqe->off    = sqe.offset;
                    break;
                case KIRA_IOURING_OP_FSYNC:
                    ksqe->opcode      = IORING_OP_FSYNC;
                    ksqe->fd          = sqe.fd;
                    ksqe->fsync_flags = ((sqe.op_flags & KIRA_IOURING_FSYNC_DATASYNC) != 0U)
                                            ? IORING_FSYNC_DATASYNC
                                            : 0U;
                    break;
                default:
                    break;
            }
            ksqe->user_data = sqe.user_data;

            if (to_submit > 0U) {
                if (prev_linked && prev_ksqe != NULL) {
                    prev_ksqe->flags |= IOSQE_IO_LINK;
                } else {
                    ksqe->flags |= IOSQE_IO_DRAIN;
                }
            }

            ring->k_sq_array[k_idx] = k_idx;
            batch_ops[to_submit]    = sqe.opcode;
            batch_flags[to_submit]  = sqe.flags;
            prev_linked             = (sqe.flags & KIRA_IOURING_SQE_FLAG_IO_LINK) != 0U;
            prev_ksqe               = ksqe;
            to_submit++;
            ring->sq.head++;
        }

        if (to_submit == 0U) {
            break;
        }

        uint32_t k_cq_head_start = *ring->k_cq_head;
        uint32_t new_k_sq_tail   = k_sq_tail + to_submit;
        kira_iouring_store_release_u32(ring->k_sq_tail, new_k_sq_tail);

        uint32_t pending_submit = to_submit;
        uint32_t pending_wait   = to_submit;
        for (;;) {
            long erc = syscall(SYS_io_uring_enter,
                               enter_fd,
                               pending_submit,
                               pending_wait,
                               enter_flags,
                               NULL,
                               (size_t)0U);
            if (erc >= 0) {
                uint32_t k_cq_tail_now = kira_iouring_load_acquire_u32(ring->k_cq_tail);
                uint32_t ready_cqes = (uint32_t)(k_cq_tail_now - k_cq_head_start);
                if (ready_cqes >= to_submit) {
                    break;
                }
                uint32_t k_sq_head_now = kira_iouring_load_acquire_u32(ring->k_sq_head);
                pending_submit = (uint32_t)(new_k_sq_tail - k_sq_head_now);
                pending_wait   = to_submit - ready_cqes;
                continue;
            }
            if (errno == EINTR) {
                uint32_t k_sq_head_now = kira_iouring_load_acquire_u32(ring->k_sq_head);
                uint32_t k_cq_tail_now = kira_iouring_load_acquire_u32(ring->k_cq_tail);
                uint32_t ready_cqes    = (uint32_t)(k_cq_tail_now - k_cq_head_start);
                if (ready_cqes >= to_submit) {
                    break;
                }
                pending_submit = (uint32_t)(new_k_sq_tail - k_sq_head_now);
                pending_wait   = to_submit - ready_cqes;
                continue;
            }
            int err = errno;
            return (submitted > 0) ? submitted : ((err > 0) ? -err : -EIO);
        }

        uint32_t k_cq_head = k_cq_head_start;
        uint32_t k_cq_tail = kira_iouring_load_acquire_u32(ring->k_cq_tail);
        uint32_t drained = 0U;

        while (drained < to_submit && k_cq_head != k_cq_tail) {
            const struct io_uring_cqe *kcqe = &k_cqes[k_cq_head & k_cq_mask];
            int32_t res = (int32_t)kcqe->res;
            if (res > 0) {
                if (batch_ops[drained] == (uint8_t)KIRA_IOURING_OP_READ) {
                    ring->stats.bytes_read += (uint64_t)res;
                } else if (batch_ops[drained] == (uint8_t)KIRA_IOURING_OP_WRITE) {
                    ring->stats.bytes_written += (uint64_t)res;
                }
            }
            kira_iouring_post_cqe(ring,
                                  (uint64_t)kcqe->user_data,
                                  res,
                                  (uint32_t)kcqe->flags,
                                  batch_flags[drained]);
            k_cq_head++;
            drained++;
            submitted++;
        }

        kira_iouring_store_release_u32(ring->k_cq_head, k_cq_head);
    }

    return submitted;
}
#endif /* KIRA_IOURING_HAS_KERNEL_UAPI */

int kira_iouring_submit(kira_iouring_t *ring) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }

    if ((ring->setup_flags & KIRA_IOURING_SETUP_SINGLE_ISSUER) != 0U) {
        if (kira_iouring_current_tid() != ring->owner_tid) {
            return -EEXIST;
        }
    }

    uint32_t pending = (uint32_t)(ring->sq.tail - ring->sq.head);
    if (pending == 0U) {
        return 0;
    }

    if ((uint32_t)(ring->cq.tail - ring->cq.head) >= ring->cq.entries) {
        ring->stats.cq_overflow++;
        return -EAGAIN;
    }

#if KIRA_IOURING_HAS_KERNEL_UAPI
    if (ring->backend == (uint8_t)KIRA_IOURING_BACKEND_KERNEL) {
        return kira_iouring_submit_kernel(ring);
    }
#endif

    int submitted = 0;

    while (ring->sq.head != ring->sq.tail) {
        if ((uint32_t)(ring->cq.tail - ring->cq.head) >= ring->cq.entries) {
            ring->stats.cq_overflow++;
            break;
        }

        uint32_t sq_slot = ring->sq.head & ring->sq.mask;
        kira_iouring_sqe_t sqe = ring->sq.ring[sq_slot];
        ring->sq.head++;

        int32_t res;
        if (ring->link_cancel_active) {
            res = -ECANCELED;
        } else if (ring->revoked_before_epoch > 0ULL &&
                   sqe.intent_epoch <= ring->revoked_before_epoch) {
            res = -ECANCELED;
        } else {
            res = kira_iouring_exec_sqe(ring, &sqe);
        }

        kira_iouring_post_cqe(ring,
                              sqe.user_data,
                              res,
                              KIRA_IOURING_CQE_FLAG_NONE,
                              sqe.flags);
        submitted++;
    }

    return submitted;
}

int kira_iouring_submit_epoch(kira_iouring_t *ring, uint64_t intent_epoch) {
    if (ring == NULL || !ring->initialized) {
        return -EINVAL;
    }

    if ((ring->setup_flags & KIRA_IOURING_SETUP_SINGLE_ISSUER) != 0U) {
        if (kira_iouring_current_tid() != ring->owner_tid) {
            return -EEXIST;
        }
    }

    if (intent_epoch <= ring->revoked_before_epoch) {
        return -ESHUTDOWN;
    }

    uint32_t pending = (uint32_t)(ring->sq.tail - ring->sq.head);
    for (uint32_t i = 0U; i < pending; i++) {
        uint32_t slot = (ring->sq.head + i) & ring->sq.mask;
        if (ring->sq.ring[slot].intent_epoch == 0ULL) {
            ring->sq.ring[slot].intent_epoch = intent_epoch;
        }
    }

    return kira_iouring_submit(ring);
}

size_t kira_iouring_cancel_epoch(kira_iouring_t *ring, uint64_t max_epoch) {
    if (ring == NULL || !ring->initialized) {
        return 0U;
    }

    if (max_epoch > ring->revoked_before_epoch) {
        ring->revoked_before_epoch = max_epoch;
    }

    uint32_t pending = (uint32_t)(ring->sq.tail - ring->sq.head);
    uint32_t write_idx = ring->sq.head;
    size_t canceled = 0U;

    for (uint32_t i = 0U; i < pending; i++) {
        uint32_t read_idx = ring->sq.head + i;
        kira_iouring_sqe_t sqe = ring->sq.ring[read_idx & ring->sq.mask];

        if (sqe.intent_epoch <= ring->revoked_before_epoch) {
            if ((uint32_t)(ring->cq.tail - ring->cq.head) >= ring->cq.entries) {
                ring->stats.cq_overflow++;
                ring->sq.ring[write_idx & ring->sq.mask] = sqe;
                write_idx++;
            } else {
                uint32_t cq_slot = ring->cq.tail & ring->cq.mask;
                kira_iouring_cqe_t *cqe = &ring->cq.ring[cq_slot];
                cqe->user_data = sqe.user_data;
                cqe->res       = -ECANCELED;
                cqe->flags     = KIRA_IOURING_CQE_FLAG_NONE;
                ring->cq.tail++;

                ring->stats.completed++;
                ring->stats.errors++;
                canceled++;
            }
        } else {
            if (write_idx != read_idx) {
                ring->sq.ring[write_idx & ring->sq.mask] = sqe;
            }
            write_idx++;
        }
    }

    ring->sq.tail = write_idx;
    return canceled;
}

int kira_iouring_pop_cqe(kira_iouring_t *ring, kira_iouring_cqe_t *out_cqe) {
    if (ring == NULL || !ring->initialized || out_cqe == NULL) {
        return -EINVAL;
    }
    if (ring->cq.head == ring->cq.tail) {
        return -EAGAIN;
    }
    uint32_t slot = ring->cq.head & ring->cq.mask;
    *out_cqe = ring->cq.ring[slot];
    ring->cq.head++;
    return 0;
}

int kira_iouring_peek_cqe(const kira_iouring_t *ring, kira_iouring_cqe_t *out_cqe) {
    if (ring == NULL || !ring->initialized || out_cqe == NULL) {
        return -EINVAL;
    }
    if (ring->cq.head == ring->cq.tail) {
        return -EAGAIN;
    }
    uint32_t slot = ring->cq.head & ring->cq.mask;
    *out_cqe = ring->cq.ring[slot];
    return 0;
}

int kira_iouring_pop_cqe_batch(kira_iouring_t *ring,
                               kira_iouring_cqe_t *out_cqes,
                               uint32_t max_count) {
    if (ring == NULL || !ring->initialized || (max_count > 0U && out_cqes == NULL)) {
        return -EINVAL;
    }
    int count = 0;
    while ((uint32_t)count < max_count && ring->cq.head != ring->cq.tail) {
        uint32_t slot = ring->cq.head & ring->cq.mask;
        out_cqes[count] = ring->cq.ring[slot];
        ring->cq.head++;
        count++;
    }
    return count;
}

int kira_iouring_get_stats(const kira_iouring_t *ring, kira_iouring_stats_t *out_stats) {
    if (ring == NULL || !ring->initialized || out_stats == NULL) {
        return -EINVAL;
    }
    *out_stats = ring->stats;
    return 0;
}

/* ============================================================================
 * Kira-AsyncIO-Port Implementation (Zero Heap, Zero Static .bss)
 * ============================================================================ */

static bool kira_asyncio_lane_cap_valid(uint32_t n) {
    return (n >= KIRA_ASYNCIO_MIN_LANE_CAPACITY) &&
           (n <= KIRA_ASYNCIO_MAX_LANE_CAPACITY) &&
           ((n & (n - 1U)) == 0U);
}

static void kira_asyncio_sat_inc(uint64_t *counter) {
    if (*counter < UINT64_MAX) {
        (*counter)++;
    }
}

static uint64_t kira_asyncio_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

static uint32_t kira_asyncio_token_cookie(uint32_t port_cookie,
                                          uint32_t generation,
                                          uint32_t lane,
                                          uint32_t slot_idx) {
    uint64_t msg = ((uint64_t)port_cookie << 32U) |
                   (((uint64_t)generation & 0xFFFFFFULL) << 8U) |
                   (((uint64_t)lane & 0x03ULL) << 6U) |
                   ((uint64_t)slot_idx & 0x3FULL);
    return (uint32_t)(kira_asyncio_mix64(msg) & 0xFFFFFFULL);
}

static uint64_t kira_asyncio_make_token(uint32_t port_cookie,
                                        uint32_t generation,
                                        uint32_t lane,
                                        uint32_t slot_idx) {
    uint32_t gen24 = generation & 0xFFFFFFU;
    uint32_t tag24 = kira_asyncio_token_cookie(port_cookie, gen24, lane, slot_idx);
    return ((uint64_t)gen24 << 40U) |
           ((uint64_t)tag24 << 16U) |
           (((uint64_t)lane & 0xFFULL) << 8U) |
           ((uint64_t)slot_idx & 0xFFULL);
}

static int32_t kira_asyncio_find_worker(const uint64_t *ids, uint32_t count, uint64_t worker_id) {
    for (uint32_t i = 0U; i < count; i++) {
        if (ids[i] == worker_id) {
            return (int32_t)i;
        }
    }
    return -1;
}

static bool kira_asyncio_remove_unordered(uint64_t *ids, uint32_t *count, uint64_t worker_id) {
    int32_t idx = kira_asyncio_find_worker(ids, *count, worker_id);
    if (idx < 0) {
        return false;
    }
    uint32_t last = *count - 1U;
    ids[(uint32_t)idx] = ids[last];
    ids[last] = 0ULL;
    *count = last;
    return true;
}

static bool kira_asyncio_remove_ordered(uint64_t *ids, uint32_t *count, uint64_t worker_id) {
    int32_t idx = kira_asyncio_find_worker(ids, *count, worker_id);
    if (idx < 0) {
        return false;
    }
    for (uint32_t i = (uint32_t)idx; i + 1U < *count; i++) {
        ids[i] = ids[i + 1U];
    }
    (*count)--;
    ids[*count] = 0ULL;
    return true;
}

static void kira_asyncio_update_peak_workers(kira_asyncio_port_t *port) {
    if (port->active_workers > port->stats.peak_active_workers) {
        port->stats.peak_active_workers = port->active_workers;
    }
}

int kira_asyncio_port_init_ex(kira_asyncio_port_t *port,
                              const kira_asyncio_port_config_t *cfg) {
    if (port == NULL || cfg == NULL) {
        return -EINVAL;
    }

    uint32_t lane_cap = (cfg->lane_capacity == 0U)
                            ? KIRA_ASYNCIO_MAX_LANE_CAPACITY
                            : cfg->lane_capacity;
    if (!kira_asyncio_lane_cap_valid(lane_cap)) {
        return -EINVAL;
    }

    uint32_t cpus = (cfg->cpu_count == 0U) ? KIRA_ASYNCIO_DEFAULT_CPUS : cfg->cpu_count;
    if (cpus > KIRA_ASYNCIO_MAX_WORKERS) {
        cpus = KIRA_ASYNCIO_MAX_WORKERS;
    }

    uint32_t req_max = (cfg->max_active_workers == 0U) ? cpus : cfg->max_active_workers;
    uint32_t eff_max = (req_max < cpus) ? req_max : cpus;
    if (eff_max < 1U) {
        eff_max = 1U;
    }
    if (eff_max > KIRA_ASYNCIO_MAX_WORKERS) {
        eff_max = KIRA_ASYNCIO_MAX_WORKERS;
    }

    memset(port, 0, sizeof(*port));

    for (uint32_t i = 0U; i < (uint32_t)KIRA_ASYNCIO_PRIO_COUNT; i++) {
        port->lanes[i].capacity = lane_cap;
        port->lanes[i].mask     = lane_cap - 1U;
        port->lanes[i].head     = 0U;
        port->lanes[i].tail     = 0U;
    }

    port->max_active_workers = eff_max;
    port->cpu_count          = cpus;
    port->lane_capacity      = lane_cap;
    port->allowed_ops_mask   = cfg->allowed_ops_mask;
    port->next_generation    = 1U;

    uint64_t seed_mix = (uint64_t)(uintptr_t)port ^
                        ((uint64_t)cfg->cookie_seed << 32U) ^
                        ((uint64_t)eff_max << 16U) ^
                        (uint64_t)cpus ^
                        ((uint64_t)lane_cap << 8U);
    uint32_t cookie = (uint32_t)(kira_asyncio_mix64(seed_mix) & 0xFFFFFFFFULL);
    if (cookie == 0U) {
        cookie = 0x9E3779B9U;
    }
    port->port_cookie = cookie;
    port->initialized = true;
    return 0;
}

int kira_asyncio_port_init(kira_asyncio_port_t *port,
                           uint32_t max_active_workers,
                           uint32_t cpu_count,
                           uint32_t lane_capacity) {
    kira_asyncio_port_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_active_workers = max_active_workers;
    cfg.cpu_count          = cpu_count;
    cfg.lane_capacity      = lane_capacity;
    cfg.allowed_ops_mask   = KIRA_ASYNCIO_CAP_ALL;
    cfg.cookie_seed        = 0x4B495241U;
    return kira_asyncio_port_init_ex(port, &cfg);
}

void kira_asyncio_port_reset(kira_asyncio_port_t *port) {
    if (port == NULL) {
        return;
    }
    memset(port, 0, sizeof(*port));
}

int kira_asyncio_port_post(kira_asyncio_port_t *port,
                           kira_asyncio_priority_t priority,
                           uint16_t op_kind,
                           uint64_t completion_key,
                           uint64_t user_data,
                           int32_t result,
                           uint32_t bytes_transferred,
                           uint64_t *out_cancel_id) {
    if (port == NULL || !port->initialized) {
        return -EINVAL;
    }
    if ((uint32_t)priority >= (uint32_t)KIRA_ASYNCIO_PRIO_COUNT) {
        return -EINVAL;
    }
    if (op_kind >= 32U || (port->allowed_ops_mask & KIRA_ASYNCIO_OP_BIT(op_kind)) == 0U) {
        kira_asyncio_sat_inc(&port->stats.policy_denied);
        return -EACCES;
    }

    kira_asyncio_lane_t *lane = &port->lanes[(uint32_t)priority];
    uint32_t used = (uint32_t)(lane->tail - lane->head);
    if (used >= lane->capacity) {
        kira_asyncio_sat_inc(&port->stats.backpressure_drops);
        return -EAGAIN;
    }

    uint32_t slot_idx = lane->tail & lane->mask;
    uint32_t gen = port->next_generation;
    port->next_generation = (gen >= 0xFFFFFFU) ? 1U : (gen + 1U);

    uint64_t token = kira_asyncio_make_token(port->port_cookie, gen, (uint32_t)priority, slot_idx);

    kira_asyncio_packet_t *pkt = &lane->slots[slot_idx];
    pkt->completion_key    = completion_key;
    pkt->user_data         = user_data;
    pkt->cancel_id         = token;
    pkt->result            = result;
    pkt->bytes_transferred = bytes_transferred;
    pkt->op_kind           = op_kind;
    pkt->priority          = (uint8_t)priority;
    pkt->state             = (uint8_t)KIRA_ASYNCIO_SLOT_QUEUED;
    pkt->flags             = KIRA_ASYNCIO_PKT_FLAG_NONE;

    lane->tail++;
    if (port->total_queued < UINT32_MAX) {
        port->total_queued++;
    }
    if (port->total_queued > port->stats.peak_queue_depth) {
        port->stats.peak_queue_depth = port->total_queued;
    }

    kira_asyncio_sat_inc(&port->stats.posted);
    kira_asyncio_sat_inc(&port->stats.lane_posted[(uint32_t)priority]);

    if (out_cancel_id != NULL) {
        *out_cancel_id = token;
    }
    return 0;
}

int kira_asyncio_port_cancel(kira_asyncio_port_t *port, uint64_t cancel_id) {
    if (port == NULL || !port->initialized || cancel_id == 0ULL) {
        if (port != NULL && port->initialized) {
            kira_asyncio_sat_inc(&port->stats.cancel_invalid);
        }
        return -EINVAL;
    }

    uint32_t gen      = (uint32_t)((cancel_id >> 40U) & 0xFFFFFFULL);
    uint32_t tag      = (uint32_t)((cancel_id >> 16U) & 0xFFFFFFULL);
    uint32_t lane_idx = (uint32_t)((cancel_id >> 8U) & 0xFFULL);
    uint32_t slot_idx = (uint32_t)(cancel_id & 0xFFULL);

    if (gen == 0U ||
        lane_idx >= (uint32_t)KIRA_ASYNCIO_PRIO_COUNT ||
        slot_idx >= port->lane_capacity) {
        kira_asyncio_sat_inc(&port->stats.cancel_invalid);
        return -EINVAL;
    }

    uint32_t expected_tag = kira_asyncio_token_cookie(port->port_cookie, gen, lane_idx, slot_idx);
    if (tag != expected_tag) {
        kira_asyncio_sat_inc(&port->stats.cancel_invalid);
        return -EINVAL;
    }

    kira_asyncio_packet_t *pkt = &port->lanes[lane_idx].slots[slot_idx];
    if (pkt->cancel_id != cancel_id || pkt->state == (uint8_t)KIRA_ASYNCIO_SLOT_EMPTY) {
        kira_asyncio_sat_inc(&port->stats.cancel_stale);
        return -ENOENT;
    }
    if (pkt->state == (uint8_t)KIRA_ASYNCIO_SLOT_CANCELED) {
        return -EALREADY;
    }

    pkt->state             = (uint8_t)KIRA_ASYNCIO_SLOT_CANCELED;
    pkt->result            = -ECANCELED;
    pkt->bytes_transferred = 0U;
    pkt->flags            |= KIRA_ASYNCIO_PKT_FLAG_CANCELED;

    kira_asyncio_sat_inc(&port->stats.canceled);
    return 0;
}

int kira_asyncio_port_worker_park(kira_asyncio_port_t *port, uint64_t worker_id) {
    if (port == NULL || !port->initialized || worker_id == 0ULL) {
        return -EINVAL;
    }
    if (kira_asyncio_find_worker(port->parked_stack, port->parked_count, worker_id) >= 0) {
        return -EEXIST;
    }
    if (port->parked_count >= KIRA_ASYNCIO_MAX_WORKERS) {
        return -ENOSPC;
    }

    (void)kira_asyncio_remove_unordered(port->active_worker_ids, &port->active_workers, worker_id);
    (void)kira_asyncio_remove_unordered(port->blocked_worker_ids, &port->blocked_workers, worker_id);

    port->parked_stack[port->parked_count++] = worker_id;
    return 0;
}

int kira_asyncio_port_wake_next(kira_asyncio_port_t *port, uint64_t *out_worker_id) {
    if (port == NULL || !port->initialized || out_worker_id == NULL) {
        return -EINVAL;
    }
    if (port->active_workers >= port->max_active_workers) {
        kira_asyncio_sat_inc(&port->stats.concurrency_throttled);
        return -EBUSY;
    }
    if (port->parked_count == 0U) {
        return -EAGAIN;
    }

    uint64_t woken = port->parked_stack[--port->parked_count];
    port->parked_stack[port->parked_count] = 0ULL;
    port->active_worker_ids[port->active_workers++] = woken;
    kira_asyncio_update_peak_workers(port);
    kira_asyncio_sat_inc(&port->stats.lifo_wakeups);

    *out_worker_id = woken;
    return 0;
}

int kira_asyncio_port_worker_block(kira_asyncio_port_t *port,
                                   uint64_t worker_id,
                                   uint64_t *out_replacement_worker_id) {
    if (port == NULL || !port->initialized || worker_id == 0ULL) {
        return -EINVAL;
    }
    if (out_replacement_worker_id != NULL) {
        *out_replacement_worker_id = 0ULL;
    }
    if (port->blocked_workers >= KIRA_ASYNCIO_MAX_WORKERS) {
        return -ENOSPC;
    }
    if (!kira_asyncio_remove_unordered(port->active_worker_ids, &port->active_workers, worker_id)) {
        return -ENOENT;
    }

    port->blocked_worker_ids[port->blocked_workers++] = worker_id;
    kira_asyncio_sat_inc(&port->stats.blocker_handoffs);

    if (out_replacement_worker_id != NULL &&
        port->total_queued > 0U &&
        port->parked_count > 0U &&
        port->active_workers < port->max_active_workers) {
        uint64_t replacement = port->parked_stack[--port->parked_count];
        port->parked_stack[port->parked_count] = 0ULL;
        port->active_worker_ids[port->active_workers++] = replacement;
        kira_asyncio_update_peak_workers(port);
        kira_asyncio_sat_inc(&port->stats.lifo_wakeups);
        *out_replacement_worker_id = replacement;
    }

    return 0;
}

int kira_asyncio_port_worker_unblock(kira_asyncio_port_t *port, uint64_t worker_id) {
    if (port == NULL || !port->initialized || worker_id == 0ULL) {
        return -EINVAL;
    }
    if (kira_asyncio_find_worker(port->blocked_worker_ids, port->blocked_workers, worker_id) < 0) {
        return -ENOENT;
    }

    if (port->active_workers < port->max_active_workers) {
        (void)kira_asyncio_remove_unordered(port->blocked_worker_ids,
                                            &port->blocked_workers,
                                            worker_id);
        port->active_worker_ids[port->active_workers++] = worker_id;
        kira_asyncio_update_peak_workers(port);
        return 0;
    }

    if (port->parked_count >= KIRA_ASYNCIO_MAX_WORKERS) {
        return -ENOSPC;
    }
    (void)kira_asyncio_remove_unordered(port->blocked_worker_ids,
                                        &port->blocked_workers,
                                        worker_id);
    port->parked_stack[port->parked_count++] = worker_id;
    kira_asyncio_sat_inc(&port->stats.concurrency_throttled);
    return -EBUSY;
}

int kira_asyncio_port_worker_leave(kira_asyncio_port_t *port, uint64_t worker_id) {
    if (port == NULL || !port->initialized || worker_id == 0ULL) {
        return -EINVAL;
    }
    if (kira_asyncio_remove_unordered(port->active_worker_ids, &port->active_workers, worker_id) ||
        kira_asyncio_remove_unordered(port->blocked_worker_ids, &port->blocked_workers, worker_id) ||
        kira_asyncio_remove_ordered(port->parked_stack, &port->parked_count, worker_id)) {
        return 0;
    }
    return -ENOENT;
}

int kira_asyncio_port_dequeue(kira_asyncio_port_t *port,
                              uint64_t worker_id,
                              kira_asyncio_packet_t *out_pkt) {
    if (port == NULL || !port->initialized || worker_id == 0ULL || out_pkt == NULL) {
        return -EINVAL;
    }

    if (kira_asyncio_find_worker(port->blocked_worker_ids, port->blocked_workers, worker_id) >= 0) {
        kira_asyncio_sat_inc(&port->stats.concurrency_throttled);
        return -EBUSY;
    }

    bool already_active =
        (kira_asyncio_find_worker(port->active_worker_ids, port->active_workers, worker_id) >= 0);

    if (!already_active && port->active_workers >= port->max_active_workers) {
        kira_asyncio_sat_inc(&port->stats.concurrency_throttled);
        return -EBUSY;
    }

    uint32_t chosen_lane = (uint32_t)KIRA_ASYNCIO_PRIO_COUNT;
    for (uint32_t p = 0U; p < (uint32_t)KIRA_ASYNCIO_PRIO_COUNT; p++) {
        if ((uint32_t)(port->lanes[p].tail - port->lanes[p].head) > 0U) {
            chosen_lane = p;
            break;
        }
    }
    if (chosen_lane >= (uint32_t)KIRA_ASYNCIO_PRIO_COUNT) {
        return -EAGAIN;
    }

    if (!already_active) {
        (void)kira_asyncio_remove_ordered(port->parked_stack, &port->parked_count, worker_id);
        port->active_worker_ids[port->active_workers++] = worker_id;
        kira_asyncio_update_peak_workers(port);
    }

    kira_asyncio_lane_t *lane = &port->lanes[chosen_lane];
    uint32_t slot_idx = lane->head & lane->mask;
    kira_asyncio_packet_t *slot = &lane->slots[slot_idx];

    *out_pkt = *slot;
    memset(slot, 0, sizeof(*slot));

    lane->head++;
    if (port->total_queued > 0U) {
        port->total_queued--;
    }

    kira_asyncio_sat_inc(&port->stats.dequeued);
    kira_asyncio_sat_inc(&port->stats.lane_dequeued[chosen_lane]);
    return 0;
}

int kira_asyncio_port_drain_iouring(kira_asyncio_port_t *port,
                                    kira_iouring_t *ring,
                                    kira_asyncio_priority_t priority,
                                    uint64_t completion_key,
                                    uint32_t max_items) {
    if (port == NULL || !port->initialized ||
        ring == NULL || !ring->initialized ||
        (uint32_t)priority >= (uint32_t)KIRA_ASYNCIO_PRIO_COUNT) {
        return -EINVAL;
    }
    if (max_items == 0U) {
        return 0;
    }
    if ((port->allowed_ops_mask & KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_IOURING)) == 0U) {
        kira_asyncio_sat_inc(&port->stats.policy_denied);
        return -EACCES;
    }
    if (kira_iouring_cq_ready(ring) == 0U) {
        return 0;
    }

    kira_asyncio_lane_t *lane = &port->lanes[(uint32_t)priority];
    if ((uint32_t)(lane->tail - lane->head) >= lane->capacity) {
        kira_asyncio_sat_inc(&port->stats.backpressure_drops);
        return -EAGAIN;
    }

    int bridged = 0;
    while ((uint32_t)bridged < max_items && kira_iouring_cq_ready(ring) > 0U) {
        if ((uint32_t)(lane->tail - lane->head) >= lane->capacity) {
            kira_asyncio_sat_inc(&port->stats.backpressure_drops);
            break;
        }
        kira_iouring_cqe_t cqe;
        if (kira_iouring_peek_cqe(ring, &cqe) != 0) {
            break;
        }
        uint32_t bytes = (cqe.res > 0) ? (uint32_t)cqe.res : 0U;
        int rc = kira_asyncio_port_post(port,
                                        priority,
                                        (uint16_t)KIRA_ASYNCIO_OP_IOURING,
                                        completion_key,
                                        cqe.user_data,
                                        cqe.res,
                                        bytes,
                                        NULL);
        if (rc != 0) {
            break;
        }
        (void)kira_iouring_pop_cqe(ring, &cqe);
        bridged++;
    }

    return bridged;
}

uint32_t kira_asyncio_port_lane_depth(const kira_asyncio_port_t *port,
                                      kira_asyncio_priority_t priority) {
    if (port == NULL || !port->initialized ||
        (uint32_t)priority >= (uint32_t)KIRA_ASYNCIO_PRIO_COUNT) {
        return 0U;
    }
    const kira_asyncio_lane_t *lane = &port->lanes[(uint32_t)priority];
    return (uint32_t)(lane->tail - lane->head);
}

uint32_t kira_asyncio_port_total_depth(const kira_asyncio_port_t *port) {
    if (port == NULL || !port->initialized) {
        return 0U;
    }
    return port->total_queued;
}

uint32_t kira_asyncio_port_active_workers(const kira_asyncio_port_t *port) {
    if (port == NULL || !port->initialized) {
        return 0U;
    }
    return port->active_workers;
}

uint32_t kira_asyncio_port_parked_workers(const kira_asyncio_port_t *port) {
    if (port == NULL || !port->initialized) {
        return 0U;
    }
    return port->parked_count;
}

int kira_asyncio_port_get_stats(const kira_asyncio_port_t *port,
                                kira_asyncio_stats_t *out_stats) {
    if (port == NULL || !port->initialized || out_stats == NULL) {
        return -EINVAL;
    }
    *out_stats = port->stats;
    return 0;
}
