/*
 * KiraOS v3.0.0 - Vulkan Timeline Semaphore (VK_KHR_timeline_semaphore) &
 * Render-Graph Barrier Dependency Scheduler (VK_KHR_synchronization2)
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_vk_sync2.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sched.h>
#endif
#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__AVX2__)
#include <immintrin.h>
#endif

_Static_assert(sizeof(kira_vksync_graph_arena_t) <= 64u,
               "kira_vksync_graph_arena_t handle must stay <= 64 B");
_Static_assert(sizeof(kira_vksync_graph_t) < 32768u,
               "kira_vksync_graph_t must stay < 32 KiB for safe caller/test stack frames");
_Static_assert(sizeof(kira_vksync_schedule_t) < 32768u,
               "kira_vksync_schedule_t must stay < 32 KiB for safe caller/test stack frames");
_Static_assert(sizeof(kira_vksync_sem_pool_t) < 16384u,
               "kira_vksync_sem_pool_t must stay < 16 KiB");
_Static_assert(_Alignof(kira_vksync_waiter_t) >= 4u,
               "kira_vksync_waiter_t must be >= 4-byte aligned for ring lock");

/* =========================================================================
 * Self-Contained FIPS 180-4 SHA-256 & Constant-Time Helpers
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buffer[64];
    size_t   buffer_len;
} vksync_sha256_ctx_t;

/*
 * Contract: vksync_rotr32
 *   requires:   none (n is reduced modulo 32).
 *   ensures:    rotates 32-bit word x right by (n & 31) bits without shift UB.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t vksync_rotr32(uint32_t x, uint32_t n) {
    n &= 31u;
    return (n == 0u) ? x : ((x >> n) | (x << (32u - n)));
}

/*
 * Contract: vksync_write_le32
 *   requires:   p != NULL with at least 4 writable bytes.
 *   ensures:    encodes v as 4 little-endian bytes at p[0..3].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..3].
 */
static void vksync_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: vksync_write_le64
 *   requires:   p != NULL with at least 8 writable bytes.
 *   ensures:    encodes v as 8 little-endian bytes at p[0..7].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..7].
 */
static void vksync_write_le64(uint8_t *p, uint64_t v) {
    vksync_write_le32(p + 0u, (uint32_t)(v & 0xFFFFFFFFu));
    vksync_write_le32(p + 4u, (uint32_t)(v >> 32));
}

/*
 * Contract: vksync_sha256_transform
 *   requires:   state != NULL && block != NULL (8 words, 64 bytes).
 *   ensures:    applies one FIPS 180-4 SHA-256 compression round to state.
 *   terminates: always (64 fixed rounds).
 *   effects:    mutates state[0..7].
 */
static void vksync_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        size_t j = (size_t)i * 4u;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1u] << 16) |
               ((uint32_t)block[j + 2u] << 8) |
               ((uint32_t)block[j + 3u]);
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = vksync_rotr32(w[i - 15u], 7u) ^ vksync_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = vksync_rotr32(w[i - 2u], 17u) ^ vksync_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = vksync_rotr32(e, 6u) ^ vksync_rotr32(e, 11u) ^ vksync_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = vksync_rotr32(a, 2u) ^ vksync_rotr32(a, 13u) ^ vksync_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*
 * Contract: vksync_sha256_init
 *   requires:   ctx != NULL.
 *   ensures:    initializes SHA-256 IV and counters.
 *   terminates: always (constant-time).
 *   effects:    mutates *ctx.
 */
static void vksync_sha256_init(vksync_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0u;
    ctx->buffer_len = 0u;
}

/*
 * Contract: vksync_sha256_update
 *   requires:   ctx != NULL; if len > 0, data != NULL.
 *   ensures:    absorbs data[0..len-1] into SHA-256 state.
 *   terminates: always, in O(len) steps.
 *   effects:    mutates *ctx.
 */
static void vksync_sha256_update(vksync_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0u) {
        return;
    }
    if (ctx->buffer_len >= 64u) {
        return;
    }
    const uint64_t max_bytes = UINT64_MAX >> 3;
    if (ctx->total_len > max_bytes || (uint64_t)len > (max_bytes - ctx->total_len)) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buffer_len > 0u) {
        size_t need = 64u - ctx->buffer_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        off += take;
        if (ctx->buffer_len == 64u) {
            vksync_sha256_transform(ctx->state, ctx->buffer);
            ctx->buffer_len = 0u;
        }
    }
    while (off + 64u <= len) {
        vksync_sha256_transform(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->buffer_len = len - off;
        memcpy(ctx->buffer, data + off, ctx->buffer_len);
    }
}

/*
 * Contract: vksync_sha256_final
 *   requires:   ctx != NULL && out != NULL.
 *   ensures:    pads message, finalizes digest, and writes 32-byte out.
 *   terminates: always (constant-time).
 *   effects:    mutates *ctx and out[0..31].
 */
static void vksync_sha256_final(vksync_sha256_ctx_t *ctx, uint8_t out[KIRA_VKSYNC_SHA256_SIZE]) {
    if (ctx == NULL || out == NULL) {
        return;
    }
    if (ctx->buffer_len >= 64u) {
        ctx->buffer_len = 0u;
    }
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buffer[ctx->buffer_len++] = 0x80u;
    if (ctx->buffer_len > 56u) {
        while (ctx->buffer_len < 64u) {
            ctx->buffer[ctx->buffer_len++] = 0u;
        }
        vksync_sha256_transform(ctx->state, ctx->buffer);
        ctx->buffer_len = 0u;
    }
    while (ctx->buffer_len < 56u) {
        ctx->buffer[ctx->buffer_len++] = 0u;
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        ctx->buffer[56u + i] = (uint8_t)((bit_len >> ((7u - i) * 8u)) & 0xFFu);
    }
    vksync_sha256_transform(ctx->state, ctx->buffer);

    for (uint32_t i = 0u; i < 8u; ++i) {
        out[i * 4u + 0u] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4u + 1u] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4u + 2u] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4u + 3u] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

/*
 * Contract: vksync_ct_memcmp
 *   requires:   if len > 0, a != NULL && b != NULL.
 *   ensures:    returns 0 iff a[0..len-1] == b[0..len-1] in constant time.
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
static int vksync_ct_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0u) ? 0 : 1;
}

/* =========================================================================
 * Internal Helpers & Intrusive Waiter Ring Operations
 * ========================================================================= */

/*
 * Contract: copy_name
 *   requires:   dst != NULL, fallback != NULL.
 *   ensures:    dst is NUL-terminated and bounded by KIRA_VKSYNC_NAME_MAX.
 *   terminates: O(KIRA_VKSYNC_NAME_MAX).
 *   effects:    writes dst[0..KIRA_VKSYNC_NAME_MAX-1].
 */
static void copy_name(char dst[KIRA_VKSYNC_NAME_MAX], const char *src, const char *fallback) {
    const char *text = (src != NULL && src[0] != '\0') ? src : fallback;
    size_t len = strlen(text);
    if (len >= KIRA_VKSYNC_NAME_MAX) {
        len = KIRA_VKSYNC_NAME_MAX - 1u;
    }
    memcpy(dst, text, len);
    dst[len] = '\0';
}

#define KIRA_VKSYNC_MAX_EINTR_RETRIES 16u

/*
 * Contract: vksync_notify_eventfd
 *   requires:   none (no-op if fd < 0 or non-Linux).
 *   ensures:    writes 1 to eventfd counter, retrying on EINTR up to KIRA_VKSYNC_MAX_EINTR_RETRIES.
 *   terminates: always (bounded non-blocking syscall).
 *   effects:    increments kernel eventfd counter on fd.
 */
static void vksync_notify_eventfd(int fd) {
#if defined(__linux__)
    if (fd < 0) {
        return;
    }
    const uint64_t inc = 1ULL;
    for (uint32_t tries = 0u; tries < KIRA_VKSYNC_MAX_EINTR_RETRIES; ++tries) {
        ssize_t n = write(fd, &inc, sizeof(inc));
        if (n >= 0 || errno != EINTR) {
            break;
        }
    }
#else
    (void)fd;
#endif
}

/*
 * Contract: vksync_drain_eventfd
 *   requires:   none (no-op if fd < 0 or non-Linux).
 *   ensures:    reads and clears eventfd counter if readable, retrying on EINTR up to KIRA_VKSYNC_MAX_EINTR_RETRIES.
 *   terminates: always (bounded non-blocking syscall).
 *   effects:    resets kernel eventfd counter on fd.
 */
static void vksync_drain_eventfd(int fd) {
#if defined(__linux__)
    if (fd < 0) {
        return;
    }
    uint64_t val = 0ULL;
    for (uint32_t tries = 0u; tries < KIRA_VKSYNC_MAX_EINTR_RETRIES; ++tries) {
        ssize_t n = read(fd, &val, sizeof(val));
        if (n >= 0 || errno != EINTR) {
            break;
        }
    }
#else
    (void)fd;
#endif
}

#define KIRA_VKSYNC_RING_LOCK_BIT          ((uintptr_t)1u)
#define KIRA_VKSYNC_RING_LOCK_SPIN_ITERS   64u
#define KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS 1024u
#define KIRA_VKSYNC_DISPATCH_BATCH         64u

/*
 * Contract: vksync_cpu_relax
 *   requires:   none.
 *   ensures:    emits a CPU spin-wait pause hint when supported by the target ISA.
 *   terminates: always (constant-time).
 *   effects:    none (pipeline/compiler hint only).
 */
static inline void vksync_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ volatile("yield" ::: "memory");
#endif
}

/*
 * Contract: waiter_ring_lock
 *   requires:   sem != NULL && out_head != NULL.
 *   ensures:    acquires single-word atomic lock bit on sem->waiter_head within
 *               KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS using bounded spin-pause followed by
 *               sched_yield() adaptive backoff and writes unlocked head to *out_head,
 *               or sets *out_head = NULL and returns false fail-closed on contention.
 *   terminates: always, bounded by KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS.
 *   effects:    sets bit 0 on sem->waiter_head via acquire CAS, may yield CPU, writes *out_head.
 */
static bool waiter_ring_lock(kira_vksync_sem_t *sem, kira_vksync_waiter_t **out_head) {
    if (out_head != NULL) {
        *out_head = NULL;
    }
    if (sem == NULL || out_head == NULL) {
        return false;
    }
    uintptr_t cur = __atomic_load_n((uintptr_t *)&sem->waiter_head, __ATOMIC_RELAXED);
    for (uint32_t attempt = 0u; attempt < KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS; ++attempt) {
        if ((cur & KIRA_VKSYNC_RING_LOCK_BIT) == 0u) {
            uintptr_t locked = cur | KIRA_VKSYNC_RING_LOCK_BIT;
            if (__atomic_compare_exchange_n((uintptr_t *)&sem->waiter_head, &cur, locked,
                                              true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                *out_head = (kira_vksync_waiter_t *)cur;
                return true;
            }
        }
        if (attempt < KIRA_VKSYNC_RING_LOCK_SPIN_ITERS) {
            vksync_cpu_relax();
        } else {
#if defined(__unix__) || defined(__APPLE__)
            (void)sched_yield();
#endif
        }
        cur = __atomic_load_n((uintptr_t *)&sem->waiter_head, __ATOMIC_RELAXED);
    }
    *out_head = NULL;
    return false;
}

/*
 * Contract: waiter_ring_unlock
 *   requires:   sem != NULL, (uintptr_t)head aligned >= 4 bytes.
 *   ensures:    stores unlocked head pointer and clears ring lock bit.
 *   terminates: always (constant-time).
 *   effects:    releases sem->waiter_head via release store.
 */
static void waiter_ring_unlock(kira_vksync_sem_t *sem, kira_vksync_waiter_t *head) {
    uintptr_t clean = ((uintptr_t)head) & ~KIRA_VKSYNC_RING_LOCK_BIT;
    __atomic_store_n((uintptr_t *)&sem->waiter_head, clean, __ATOMIC_RELEASE);
}

/*
 * Contract: vksync_deadline_expired
 *   requires:   none.
 *   ensures:    returns true iff deadline_ns is bounded (0 < deadline_ns) and
 *               now_ns >= deadline_ns via overflow-free unsigned comparison
 *               (handles deadline_ns == UINT64_MAX and now_ns == UINT64_MAX).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool vksync_deadline_expired(uint64_t deadline_ns, uint64_t now_ns) {
    return (deadline_ns != 0u) && (now_ns >= deadline_ns);
}

/*
 * Contract: vksync_waiter_link_valid
 *   requires:   none (fail-closed on NULL pointers).
 *   ensures:    returns true iff w belongs to sem (sem_id < KIRA_VKSYNC_MAX_SEMAPHORES),
 *               w/next/prev are non-NULL and lock-bit-clean (aligned), has consistent
 *               self-link state, and satisfies prev->next == w && next->prev == w.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool vksync_waiter_link_valid(const kira_vksync_sem_t *sem,
                                            const kira_vksync_waiter_t *w) {
    if (sem == NULL || w == NULL) {
        return false;
    }
    if (w->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || w->sem_id != sem->id ||
        w->next == NULL || w->prev == NULL) {
        return false;
    }
    if ((((uintptr_t)w | (uintptr_t)w->next | (uintptr_t)w->prev) &
         KIRA_VKSYNC_RING_LOCK_BIT) != 0u) {
        return false;
    }
    if ((w->next == w) != (w->prev == w)) {
        return false;
    }
    return (w->prev->next == w) && (w->next->prev == w);
}

/*
 * Contract: waiter_ring_push
 *   requires:   sem != NULL && w != NULL && w->next == NULL && w->prev == NULL &&
 *               w->sem_id == sem->id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    appends w to intrusive doubly-linked circular waiter ring under lock
 *               and returns true, or returns false fail-closed on misaligned pointer,
 *               invalid sem_id, lock timeout, or corrupted existing ring head.
 *   terminates: always, bounded by KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS.
 *   effects:    mutates sem->waiter_head and w->next/prev on success.
 */
static bool waiter_ring_push(kira_vksync_sem_t *sem, kira_vksync_waiter_t *w) {
    if (sem == NULL || w == NULL || w->next != NULL || w->prev != NULL ||
        w->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || w->sem_id != sem->id ||
        (((uintptr_t)w) & KIRA_VKSYNC_RING_LOCK_BIT) != 0u) {
        return false;
    }
    kira_vksync_waiter_t *head = NULL;
    if (!waiter_ring_lock(sem, &head)) {
        return false;
    }
    if (head == NULL) {
        w->next = w;
        w->prev = w;
        head = w;
    } else {
        if (!vksync_waiter_link_valid(sem, head)) {
            waiter_ring_unlock(sem, head);
            return false;
        }
        kira_vksync_waiter_t *tail = head->prev;
        w->next = head;
        w->prev = tail;
        tail->next = w;
        head->prev = w;
    }
    waiter_ring_unlock(sem, head);
    return true;
}

/*
 * Contract: waiter_ring_unlink_locked
 *   requires:   head_inout != NULL && sem != NULL && w != NULL (fail-closed otherwise).
 *   ensures:    validates doubly-linked ring invariant and sem->id ownership; if valid,
 *               removes w from *head_inout, clears w->next/prev, and returns true;
 *               otherwise leaves links unmodified and returns false.
 *   terminates: always (constant-time).
 *   effects:    mutates *head_inout and adjacent waiter links on success.
 */
static bool waiter_ring_unlink_locked(kira_vksync_waiter_t **head_inout,
                                      const kira_vksync_sem_t *sem,
                                      kira_vksync_waiter_t *w) {
    if (head_inout == NULL || *head_inout == NULL || !vksync_waiter_link_valid(sem, w)) {
        return false;
    }
    if (w->next == w) {
        if (*head_inout != w) {
            return false;
        }
        *head_inout = NULL;
    } else {
        w->prev->next = w->next;
        w->next->prev = w->prev;
        if (*head_inout == w) {
            *head_inout = w->next;
        }
    }
    w->next = NULL;
    w->prev = NULL;
    return true;
}

/*
 * Contract: waiter_ring_unlink
 *   requires:   sem != NULL && w != NULL.
 *   ensures:    safely removes w from sem's waiter ring under ring lock and returns true,
 *               or returns false fail-closed on lock timeout or corrupted/foreign waiter.
 *   terminates: always, bounded by KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS.
 *   effects:    mutates sem->waiter_head and adjacent waiter links on success.
 */
static bool waiter_ring_unlink(kira_vksync_sem_t *sem, kira_vksync_waiter_t *w) {
    if (sem == NULL || w == NULL) {
        return false;
    }
    kira_vksync_waiter_t *head = NULL;
    if (!waiter_ring_lock(sem, &head)) {
        return false;
    }
    bool ok = waiter_ring_unlink_locked(&head, sem, w);
    waiter_ring_unlock(sem, head);
    return ok;
}

/*
 * Contract: waiter_ring_dispatch
 *   requires:   sem != NULL.
 *   ensures:    under ring lock, validates waiter links fail-closed and unlinks all
 *               waiters satisfied by sem->value / materialized_value or failed by
 *               poison_status in FIFO ring order, then invokes callbacks outside the
 *               lock (reentrancy-safe).
 *   terminates: always, bounded by 4096 ring iterations and lock attempt cap.
 *   effects:    mutates sem->waiter_head, waiter states, and invokes callbacks.
 */
static void waiter_ring_dispatch(kira_vksync_sem_t *sem) {
    if (sem == NULL) {
        return;
    }
    uintptr_t raw = __atomic_load_n((uintptr_t *)&sem->waiter_head, __ATOMIC_ACQUIRE);
    if ((raw & ~KIRA_VKSYNC_RING_LOCK_BIT) == 0u) {
        return;
    }

    size_t total_guard = 0u;
    while (total_guard < 4096u) {
        kira_vksync_waiter_t *batch[KIRA_VKSYNC_DISPATCH_BATCH];
        uint64_t batch_vals[KIRA_VKSYNC_DISPATCH_BATCH];
        size_t batch_count = 0u;

        kira_vksync_waiter_t *head = NULL;
        if (!waiter_ring_lock(sem, &head)) {
            break;
        }
        const bool poisoned = (sem->poison_status != KIRA_VKSYNC_OK);
        const kira_vksync_status_t fail_st = (kira_vksync_status_t)sem->poison_status;
        kira_vksync_waiter_t *cur = head;
        size_t pass_guard = 0u;

        while (cur != NULL && head != NULL &&
               batch_count < KIRA_VKSYNC_DISPATCH_BATCH &&
               pass_guard < 4096u) {
            if (!vksync_waiter_link_valid(sem, cur)) {
                break;
            }
            const bool was_head = (cur == head);
            kira_vksync_waiter_t *next = (cur->next != cur) ? cur->next : NULL;
            const bool wrapped = (next == head);
            uint64_t obs_val = cur->wait_avail ? sem->materialized_value : sem->value;

            if (poisoned || obs_val >= cur->wait_value) {
                if (!waiter_ring_unlink_locked(&head, sem, cur)) {
                    break;
                }
                cur->completed = true;
                cur->result = poisoned ? fail_st : KIRA_VKSYNC_OK;
                batch[batch_count] = cur;
                batch_vals[batch_count] = obs_val;
                batch_count++;
                if (head == NULL || wrapped) {
                    break;
                }
                cur = was_head ? head : next;
            } else {
                if (wrapped || next == NULL) {
                    break;
                }
                cur = next;
            }
            pass_guard++;
            total_guard++;
        }
        waiter_ring_unlock(sem, head);

        for (size_t i = 0u; i < batch_count; ++i) {
            if (batch[i]->callback != NULL) {
                batch[i]->callback(batch[i], batch[i]->result, batch_vals[i],
                                   batch[i]->user_ctx);
            }
        }
        if (batch_count < KIRA_VKSYNC_DISPATCH_BATCH) {
            break;
        }
    }
}

/*
 * Contract: kira_vksync_stage_valid_for_queue
 *   requires:   none (fail-closed on zero stage_mask or unknown queue).
 *   ensures:    returns true iff stage_mask != 0 and all bits in stage_mask are valid for queue.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_vksync_stage_valid_for_queue(kira_vksync_queue_t queue,
                                       kira_vksync_stage2_t stage_mask) {
    if (stage_mask == KIRA_VKSYNC_STAGE2_NONE) {
        return false;
    }

    const kira_vksync_stage2_t common_stages =
        KIRA_VKSYNC_STAGE2_TOP_OF_PIPE |
        KIRA_VKSYNC_STAGE2_BOTTOM_OF_PIPE |
        KIRA_VKSYNC_STAGE2_HOST |
        KIRA_VKSYNC_STAGE2_ALL_COMMANDS;

    const kira_vksync_stage2_t transfer_stages =
        common_stages |
        KIRA_VKSYNC_STAGE2_ALL_TRANSFER |
        KIRA_VKSYNC_STAGE2_COPY;

    const kira_vksync_stage2_t compute_stages =
        transfer_stages |
        KIRA_VKSYNC_STAGE2_DRAW_INDIRECT |
        KIRA_VKSYNC_STAGE2_COMPUTE_SHADER |
        KIRA_VKSYNC_STAGE2_CLEAR;

    const kira_vksync_stage2_t graphics_stages =
        compute_stages |
        KIRA_VKSYNC_STAGE2_VERTEX_INPUT |
        KIRA_VKSYNC_STAGE2_VERTEX_SHADER |
        KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER |
        KIRA_VKSYNC_STAGE2_EARLY_FRAGMENT_TESTS |
        KIRA_VKSYNC_STAGE2_LATE_FRAGMENT_TESTS |
        KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT |
        KIRA_VKSYNC_STAGE2_ALL_GRAPHICS |
        KIRA_VKSYNC_STAGE2_RESOLVE |
        KIRA_VKSYNC_STAGE2_BLIT;

    switch (queue) {
        case KIRA_VKSYNC_QUEUE_GRAPHICS:
            return (stage_mask & ~graphics_stages) == 0ULL;
        case KIRA_VKSYNC_QUEUE_COMPUTE:
            return (stage_mask & ~compute_stages) == 0ULL;
        case KIRA_VKSYNC_QUEUE_TRANSFER:
            return (stage_mask & ~transfer_stages) == 0ULL;
        default:
            return false;
    }
}

/*
 * Contract: vksync_access_valid_for_usage
 *   requires:   none (fail-closed on unknown access bits or read-with-write-access).
 *   ensures:    returns true iff all bits in access_mask are defined VK_ACCESS_2 flags
 *               and USAGE_READ does not carry write-access flags.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool vksync_access_valid_for_usage(kira_vksync_usage_t usage,
                                                 kira_vksync_access2_t access_mask) {
    const kira_vksync_access2_t valid_access =
        KIRA_VKSYNC_ACCESS2_INDIRECT_COMMAND_READ |
        KIRA_VKSYNC_ACCESS2_INDEX_READ |
        KIRA_VKSYNC_ACCESS2_VERTEX_ATTRIBUTE_READ |
        KIRA_VKSYNC_ACCESS2_UNIFORM_READ |
        KIRA_VKSYNC_ACCESS2_INPUT_ATTACHMENT_READ |
        KIRA_VKSYNC_ACCESS2_SHADER_READ |
        KIRA_VKSYNC_ACCESS2_SHADER_WRITE |
        KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_READ |
        KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE |
        KIRA_VKSYNC_ACCESS2_DEPTH_STENCIL_READ |
        KIRA_VKSYNC_ACCESS2_DEPTH_STENCIL_WRITE |
        KIRA_VKSYNC_ACCESS2_TRANSFER_READ |
        KIRA_VKSYNC_ACCESS2_TRANSFER_WRITE |
        KIRA_VKSYNC_ACCESS2_HOST_READ |
        KIRA_VKSYNC_ACCESS2_HOST_WRITE |
        KIRA_VKSYNC_ACCESS2_MEMORY_READ |
        KIRA_VKSYNC_ACCESS2_MEMORY_WRITE |
        KIRA_VKSYNC_ACCESS2_SHADER_SAMPLED_READ |
        KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_READ |
        KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE;

    const kira_vksync_access2_t write_access =
        KIRA_VKSYNC_ACCESS2_SHADER_WRITE |
        KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE |
        KIRA_VKSYNC_ACCESS2_DEPTH_STENCIL_WRITE |
        KIRA_VKSYNC_ACCESS2_TRANSFER_WRITE |
        KIRA_VKSYNC_ACCESS2_HOST_WRITE |
        KIRA_VKSYNC_ACCESS2_MEMORY_WRITE |
        KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE;

    if ((access_mask & ~valid_access) != 0ULL) {
        return false;
    }
    if (usage == KIRA_VKSYNC_USAGE_READ && (access_mask & write_access) != 0ULL) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_vksync_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_status_str(kira_vksync_status_t status) {
    switch (status) {
        case KIRA_VKSYNC_OK:                   return "OK";
        case KIRA_VKSYNC_ERR_INVALID_ARG:      return "ERR_INVALID_ARG";
        case KIRA_VKSYNC_ERR_NOT_FOUND:        return "ERR_NOT_FOUND";
        case KIRA_VKSYNC_ERR_CAPACITY:         return "ERR_CAPACITY";
        case KIRA_VKSYNC_ERR_NON_MONOTONIC:    return "ERR_NON_MONOTONIC";
        case KIRA_VKSYNC_ERR_CYCLE_DEADLOCK:   return "ERR_CYCLE_DEADLOCK";
        case KIRA_VKSYNC_ERR_UNSATISFIED_WAIT: return "ERR_UNSATISFIED_WAIT";
        case KIRA_VKSYNC_ERR_INVALID_STAGE:    return "ERR_INVALID_STAGE";
        case KIRA_VKSYNC_ERR_POISONED:         return "ERR_POISONED";
        case KIRA_VKSYNC_ERR_TIMEOUT:          return "ERR_TIMEOUT";
        default:                               return "ERR_UNKNOWN";
    }
}

/*
 * Contract: kira_vksync_queue_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated queue name.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_queue_name(kira_vksync_queue_t queue) {
    switch (queue) {
        case KIRA_VKSYNC_QUEUE_GRAPHICS: return "GRAPHICS";
        case KIRA_VKSYNC_QUEUE_COMPUTE:  return "COMPUTE";
        case KIRA_VKSYNC_QUEUE_TRANSFER: return "TRANSFER";
        default:                         return "UNKNOWN";
    }
}

/*
 * Contract: kira_vksync_hazard_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated hazard name.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_hazard_name(kira_vksync_hazard_t hazard) {
    switch (hazard) {
        case KIRA_VKSYNC_HAZARD_NONE:   return "NONE";
        case KIRA_VKSYNC_HAZARD_RAW:    return "RAW";
        case KIRA_VKSYNC_HAZARD_WAR:    return "WAR";
        case KIRA_VKSYNC_HAZARD_WAW:    return "WAW";
        case KIRA_VKSYNC_HAZARD_LAYOUT: return "LAYOUT";
        default:                        return "UNKNOWN";
    }
}

/* =========================================================================
 * Part 1: Monotonic 64-bit Timeline Semaphore Pool
 * ========================================================================= */

/*
 * Contract: kira_vksync_sem_pool_init
 *   requires:   pool != NULL (no-op if NULL).
 *   ensures:    zero-initializes semaphore pool state.
 *   terminates: always (constant-time).
 *   effects:    zeroes *pool.
 */
void kira_vksync_sem_pool_init(kira_vksync_sem_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_vksync_sem_create
 *   requires:   pool != NULL && out_sem_id != NULL.
 *   ensures:    allocates a timeline semaphore slot with initial_value or returns CAPACITY.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_SEMAPHORES) worst-case steps.
 *   effects:    mutates pool slot, active_count, and writes *out_sem_id.
 */
kira_vksync_status_t kira_vksync_sem_create(kira_vksync_sem_pool_t *pool,
                                            uint64_t initial_value,
                                            const char *name,
                                            uint32_t *out_sem_id) {
    if (out_sem_id != NULL) {
        *out_sem_id = KIRA_VKSYNC_INVALID_ID;
    }
    if (pool == NULL || out_sem_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pool->active_count >= KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    for (uint32_t i = 0; i < KIRA_VKSYNC_MAX_SEMAPHORES; ++i) {
        if (!pool->slots[i].active) {
            kira_vksync_sem_t *sem = &pool->slots[i];
            sem->active = true;
            sem->id = i;
            sem->value = initial_value;
            sem->materialized_value = initial_value;
            sem->signal_count = 0u;
            sem->poison_status = KIRA_VKSYNC_OK;
            sem->has_event_fd = false;
            sem->event_fd = -1;
            sem->signal_hook = NULL;
            sem->wait_hook = NULL;
            sem->hook_ctx = NULL;
            sem->waiter_head = NULL;
            copy_name(sem->name, name, "timeline_sem");
            pool->active_count++;
            *out_sem_id = i;
            return KIRA_VKSYNC_OK;
        }
    }
    return KIRA_VKSYNC_ERR_CAPACITY;
}

/*
 * Contract: kira_vksync_sem_destroy
 *   requires:   pool != NULL.
 *   ensures:    deactivates semaphore slot and cancels armed waiters on OK.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_WAITERS) steps.
 *   effects:    mutates pool slot, active_count, and waiters.
 */
kira_vksync_status_t kira_vksync_sem_destroy(kira_vksync_sem_pool_t *pool,
                                             uint32_t sem_id) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    const uint64_t cur_val = sem->value;
    for (size_t guard = 0u; guard < 4096u; ++guard) {
        kira_vksync_waiter_t *batch[KIRA_VKSYNC_DISPATCH_BATCH];
        size_t batch_count = 0u;
        kira_vksync_waiter_t *head = NULL;
        if (!waiter_ring_lock(sem, &head)) {
            return KIRA_VKSYNC_ERR_TIMEOUT;
        }
        while (head != NULL && batch_count < KIRA_VKSYNC_DISPATCH_BATCH) {
            kira_vksync_waiter_t *w = head;
            if (!waiter_ring_unlink_locked(&head, sem, w)) {
                head = NULL;
                break;
            }
            w->completed = true;
            w->result = KIRA_VKSYNC_ERR_NOT_FOUND;
            batch[batch_count++] = w;
        }
        waiter_ring_unlock(sem, head);
        for (size_t i = 0u; i < batch_count; ++i) {
            if (batch[i]->callback != NULL) {
                batch[i]->callback(batch[i], KIRA_VKSYNC_ERR_NOT_FOUND,
                                   cur_val, batch[i]->user_ctx);
            }
        }
        if (batch_count < KIRA_VKSYNC_DISPATCH_BATCH) {
            break;
        }
    }
    memset(sem, 0, sizeof(*sem));
    if (pool->active_count > 0u) {
        pool->active_count--;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_signal
 *   requires:   pool != NULL.
 *   ensures:    validates pool->active_count <= KIRA_VKSYNC_MAX_SEMAPHORES, slot active
 *               and unpoisoned, sem->materialized_value <= sem->value, and strict monotonic
 *               advance value > max(sem->value, sem->materialized_value); dispatches waiters.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_WAITERS) steps.
 *   effects:    updates semaphore value/signal_count and invokes ready waiter callbacks.
 */
kira_vksync_status_t kira_vksync_sem_signal(kira_vksync_sem_pool_t *pool,
                                            uint32_t sem_id,
                                            uint64_t value) {
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }

    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (sem->poison_status != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    /* Fail closed if internal monotonicity invariant is corrupted. */
    if (sem->materialized_value > sem->value) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    /* VK_KHR_timeline_semaphore requires strictly monotonically increasing signals */
    if (value <= sem->value || value <= sem->materialized_value) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    sem->value = value;
    sem->materialized_value = value;
    if (sem->signal_count < UINT64_MAX) {
        sem->signal_count++;
    }
    waiter_ring_dispatch(sem);
    if (sem->has_event_fd) {
        vksync_notify_eventfd(sem->event_fd);
    }
    if (sem->signal_hook != NULL) {
        (void)sem->signal_hook(sem_id, value, sem->has_event_fd ? sem->event_fd : -1, sem->hook_ctx);
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_submit_pending
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    monotonically advances sem->value > current without advancing
 *               sem->materialized_value, dispatches non-avail waiters, or fails
 *               closed with ERR_NOT_FOUND / ERR_POISONED / ERR_NON_MONOTONIC.
 *   terminates: always, bounded by 4096 waiter ring steps.
 *   effects:    updates sem->value, sem->signal_count, and dispatches waiters.
 */
kira_vksync_status_t kira_vksync_sem_submit_pending(kira_vksync_sem_pool_t *pool,
                                                    uint32_t sem_id,
                                                    uint64_t value) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (sem->poison_status != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    if (value <= sem->value || value <= sem->materialized_value) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    sem->value = value;
    if (sem->signal_count < UINT64_MAX) {
        sem->signal_count++;
    }
    waiter_ring_dispatch(sem);
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_materialize
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    monotonically advances sem->materialized_value in (prev, sem->value],
 *               wakes wait_avail waiters, and notifies eventfd/signal_hook.
 *   terminates: always, bounded by 4096 waiter ring steps.
 *   effects:    updates sem->materialized_value and notifies waiters/eventfd/hook.
 */
kira_vksync_status_t kira_vksync_sem_materialize(kira_vksync_sem_pool_t *pool,
                                                 uint32_t sem_id,
                                                 uint64_t materialized_value) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (sem->poison_status != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    if (materialized_value > sem->value) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (materialized_value <= sem->materialized_value) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    sem->materialized_value = materialized_value;
    waiter_ring_dispatch(sem);
    if (sem->has_event_fd) {
        vksync_notify_eventfd(sem->event_fd);
    }
    if (sem->signal_hook != NULL) {
        (void)sem->signal_hook(sem_id, materialized_value,
                               sem->has_event_fd ? sem->event_fd : -1, sem->hook_ctx);
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_poison
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    records non-OK poison_status (defaulting to ERR_POISONED if reason == OK)
 *               and fails all armed waiters with poison_status.
 *   terminates: always, bounded by 4096 waiter ring steps.
 *   effects:    sets sem->poison_status, dispatches waiters, and notifies eventfd.
 */
kira_vksync_status_t kira_vksync_sem_poison(kira_vksync_sem_pool_t *pool,
                                            uint32_t sem_id,
                                            kira_vksync_status_t reason) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    sem->poison_status = (reason != KIRA_VKSYNC_OK) ? (int32_t)reason : (int32_t)KIRA_VKSYNC_ERR_POISONED;
    waiter_ring_dispatch(sem);
    if (sem->has_event_fd) {
        vksync_notify_eventfd(sem->event_fd);
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_query_poison
 *   requires:   pool != NULL && out_poison_status != NULL.
 *   ensures:    writes slot poison_status to *out_poison_status or returns ERR_NOT_FOUND.
 *   terminates: always (constant-time).
 *   effects:    writes *out_poison_status.
 */
kira_vksync_status_t kira_vksync_sem_query_poison(const kira_vksync_sem_pool_t *pool,
                                                  uint32_t sem_id,
                                                  int32_t *out_poison_status) {
    if (pool == NULL || out_poison_status == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    *out_poison_status = pool->slots[sem_id].poison_status;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_query
 *   requires:   pool != NULL && out_value != NULL.
 *   ensures:    writes current 64-bit timeline value to *out_value or returns ERR_NOT_FOUND.
 *   terminates: always (constant-time).
 *   effects:    writes *out_value.
 */
kira_vksync_status_t kira_vksync_sem_query(const kira_vksync_sem_pool_t *pool,
                                           uint32_t sem_id,
                                           uint64_t *out_value) {
    if (pool == NULL || out_value == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    *out_value = 0u;
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    *out_value = pool->slots[sem_id].value;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_is_signaled
 *   requires:   pool != NULL (returns false if NULL/inactive/poisoned).
 *   ensures:    returns true iff sem_id is active, unpoisoned, and value >= wait_value.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vksync_sem_is_signaled(const kira_vksync_sem_pool_t *pool,
                                 uint32_t sem_id,
                                 uint64_t wait_value) {
    if (pool == NULL || sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES) {
        return false;
    }
    const kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (!sem->active || sem->poison_status != KIRA_VKSYNC_OK) {
        return false;
    }
    return sem->value >= wait_value;
}

/*
 * Contract: kira_vksync_sem_wait_all
 *   requires:   pool != NULL; if count > 0, sem_ids != NULL && wait_values != NULL.
 *   ensures:    returns true iff all count semaphores are signaled >= wait_values[i].
 *   terminates: always, in O(count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_all(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count) {
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return false;
    }
    if (count == 0u) {
        return true;
    }
    if (sem_ids == NULL || wait_values == NULL) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!kira_vksync_sem_is_signaled(pool, sem_ids[i], wait_values[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_vksync_sem_wait_any
 *   requires:   pool != NULL && count > 0 && sem_ids != NULL && wait_values != NULL.
 *   ensures:    returns true iff at least one semaphore is signaled >= wait_values[i].
 *   terminates: always, in O(count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_any(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count) {
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES ||
        count == 0u || sem_ids == NULL || wait_values == NULL) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (kira_vksync_sem_is_signaled(pool, sem_ids[i], wait_values[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_vksync_sem_wait_arm
 *   requires:   pool != NULL && out_waiter != NULL.
 *   ensures:    completes out_waiter immediately if signaled/poisoned, else links into ring.
 *   terminates: always (constant-time).
 *   effects:    initializes *out_waiter, links into sem->waiter_head, or invokes cb.
 */
kira_vksync_status_t kira_vksync_sem_wait_arm(kira_vksync_sem_pool_t *pool,
                                              uint32_t sem_id,
                                              uint64_t wait_value,
                                              uint64_t deadline_ns,
                                              bool wait_avail,
                                              kira_vksync_wait_cb_t cb,
                                              void *user_ctx,
                                              kira_vksync_waiter_t *out_waiter) {
    if (pool == NULL || out_waiter == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(out_waiter, 0, sizeof(*out_waiter));
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }

    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    out_waiter->sem_id = sem_id;
    out_waiter->wait_value = wait_value;
    out_waiter->deadline_ns = deadline_ns;
    out_waiter->wait_avail = wait_avail;
    out_waiter->callback = cb;
    out_waiter->user_ctx = user_ctx;

    uint64_t obs_val = wait_avail ? sem->materialized_value : sem->value;
    if (sem->poison_status != KIRA_VKSYNC_OK) {
        out_waiter->completed = true;
        out_waiter->result = KIRA_VKSYNC_ERR_POISONED;
        if (cb != NULL) {
            cb(out_waiter, KIRA_VKSYNC_ERR_POISONED, obs_val, user_ctx);
        }
        return KIRA_VKSYNC_ERR_POISONED;
    }

    if (obs_val >= wait_value) {
        out_waiter->completed = true;
        out_waiter->result = KIRA_VKSYNC_OK;
        if (cb != NULL) {
            cb(out_waiter, KIRA_VKSYNC_OK, obs_val, user_ctx);
        }
        return KIRA_VKSYNC_OK;
    }

    if (!waiter_ring_push(sem, out_waiter)) {
        out_waiter->completed = true;
        out_waiter->result = KIRA_VKSYNC_ERR_TIMEOUT;
        return KIRA_VKSYNC_ERR_TIMEOUT;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_wait_cancel
 *   requires:   pool != NULL && waiter != NULL.
 *   ensures:    unlinks waiter from its semaphore waiter ring if active.
 *   terminates: always, bounded by KIRA_VKSYNC_RING_LOCK_MAX_ATTEMPTS.
 *   effects:    mutates sem->waiter_head and waiter->next/prev.
 */
kira_vksync_status_t kira_vksync_sem_wait_cancel(kira_vksync_sem_pool_t *pool,
                                                 kira_vksync_waiter_t *waiter) {
    if (pool == NULL || waiter == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (waiter->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES ||
        !pool->slots[waiter->sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (!waiter_ring_unlink(&pool->slots[waiter->sem_id], waiter)) {
        return KIRA_VKSYNC_ERR_TIMEOUT;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_poll_deadlines
 *   requires:   pool != NULL (returns 0 if NULL, empty, or active_count > MAX_SEMAPHORES).
 *   ensures:    validates waiter ring links fail-closed and unlinks in FIFO ring order
 *               every armed waiter with 0 < deadline_ns <= now_ns (overflow-free unsigned
 *               comparison, including UINT64_MAX), marks completed/ERR_TIMEOUT, invokes
 *               callbacks outside the ring lock, and returns the saturated expired count.
 *   terminates: always, bounded by O(KIRA_VKSYNC_MAX_SEMAPHORES * 4096) and lock retries.
 *   effects:    mutates sem->waiter_head, expired waiter states, and invokes callbacks.
 */
uint32_t kira_vksync_sem_poll_deadlines(kira_vksync_sem_pool_t *pool,
                                        uint64_t now_ns) {
    if (pool == NULL || pool->active_count == 0u ||
        pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return 0u;
    }
    uint32_t expired = 0u;
    uint32_t seen_active = 0u;
    const uint32_t target_active = pool->active_count;
    for (uint32_t i = 0u; i < KIRA_VKSYNC_MAX_SEMAPHORES && seen_active < target_active; ++i) {
        kira_vksync_sem_t *sem = &pool->slots[i];
        if (!sem->active) {
            continue;
        }
        seen_active++;
        uintptr_t raw_head = __atomic_load_n((uintptr_t *)&sem->waiter_head, __ATOMIC_ACQUIRE);
        if ((raw_head & ~KIRA_VKSYNC_RING_LOCK_BIT) == 0u) {
            continue;
        }
        size_t total_guard = 0u;
        while (total_guard < 4096u) {
            kira_vksync_waiter_t *batch[KIRA_VKSYNC_DISPATCH_BATCH];
            uint64_t batch_vals[KIRA_VKSYNC_DISPATCH_BATCH];
            size_t batch_count = 0u;

            kira_vksync_waiter_t *head = NULL;
            if (!waiter_ring_lock(sem, &head)) {
                break;
            }
            kira_vksync_waiter_t *cur = head;
            size_t pass_guard = 0u;
            while (cur != NULL && head != NULL &&
                   batch_count < KIRA_VKSYNC_DISPATCH_BATCH &&
                   pass_guard < 4096u) {
                if (!vksync_waiter_link_valid(sem, cur)) {
                    break;
                }
                const bool was_head = (cur == head);
                kira_vksync_waiter_t *next = (cur->next != cur) ? cur->next : NULL;
                const bool wrapped = (next == head);
                if (vksync_deadline_expired(cur->deadline_ns, now_ns)) {
                    uint64_t obs_val = cur->wait_avail ? sem->materialized_value : sem->value;
                    if (!waiter_ring_unlink_locked(&head, sem, cur)) {
                        break;
                    }
                    cur->completed = true;
                    cur->result = KIRA_VKSYNC_ERR_TIMEOUT;
                    batch[batch_count] = cur;
                    batch_vals[batch_count] = obs_val;
                    batch_count++;
                    if (expired < UINT32_MAX) {
                        expired++;
                    }
                    if (head == NULL || wrapped) {
                        break;
                    }
                    cur = was_head ? head : next;
                } else {
                    if (wrapped || next == NULL) {
                        break;
                    }
                    cur = next;
                }
                pass_guard++;
                total_guard++;
            }
            waiter_ring_unlock(sem, head);

            for (size_t bi = 0u; bi < batch_count; ++bi) {
                if (batch[bi]->callback != NULL) {
                    batch[bi]->callback(batch[bi], KIRA_VKSYNC_ERR_TIMEOUT,
                                        batch_vals[bi], batch[bi]->user_ctx);
                }
            }
            if (batch_count < KIRA_VKSYNC_DISPATCH_BATCH) {
                break;
            }
        }
    }
    return expired;
}

/* =========================================================================
 * Part 1c: Study 151 Lane 8 - Wait Groups (WAIT_ANY / WAIT_ALL) &
 *          64-Bucket Hierarchical Timer Wheel (NT KWAIT_BLOCK analog)
 * ========================================================================= */

#define KIRA_VKSYNC_TW_BUCKETS       64u
#define KIRA_VKSYNC_TW_MASK          (KIRA_VKSYNC_TW_BUCKETS - 1u)
#define KIRA_VKSYNC_TW_DEFAULT_TICK  1000000ULL /* 1 ms integer tick (0-float) */

typedef enum {
    KIRA_VKSYNC_WAIT_ANY = 0,
    KIRA_VKSYNC_WAIT_ALL = 1
} kira_vksync_wait_mode_t;

typedef enum {
    KIRA_VKSYNC_WG_INIT      = 0,
    KIRA_VKSYNC_WG_ARMED     = 1,
    KIRA_VKSYNC_WG_COMPLETED = 2,
    KIRA_VKSYNC_WG_TIMED_OUT = 3,
    KIRA_VKSYNC_WG_CANCELLED = 4,
    KIRA_VKSYNC_WG_POISONED  = 5
} kira_vksync_wg_state_t;

typedef struct kira_vksync_wait_node kira_vksync_wait_node_t;
typedef struct kira_vksync_wait_group kira_vksync_wait_group_t;
typedef struct kira_vksync_timer_wheel kira_vksync_timer_wheel_t;

typedef void (*kira_vksync_wg_cb_t)(kira_vksync_wait_group_t *group,
                                    kira_vksync_wg_state_t terminal_state,
                                    uint32_t satisfied_index,
                                    kira_vksync_status_t status,
                                    void *user_ctx);

/* Circular group waiter node (analog of NT KWAIT_BLOCK.NextWaitBlock) */
struct kira_vksync_wait_node {
    kira_vksync_waiter_t waiter;
    kira_vksync_wait_group_t *group;
    kira_vksync_wait_node_t *next_group_node;
    uint32_t index;
    uint32_t sem_id;
    uint64_t wait_value;
    bool wait_avail;
    bool armed;
};

struct kira_vksync_wait_group {
    int32_t state; /* atomic kira_vksync_wg_state_t */
    kira_vksync_wait_mode_t mode;
    uint32_t node_count;
    uint32_t remaining; /* atomic countdown for WAIT_ALL */
    uint32_t satisfied_index;
    kira_vksync_status_t terminal_status;
    uint64_t deadline_ns; /* 0 = unbounded, >0 = monotonic ns deadline */
    kira_vksync_wg_cb_t callback;
    void *user_ctx;
    kira_vksync_wait_node_t *nodes_head;
    kira_vksync_sem_pool_t *pool;
    kira_vksync_timer_wheel_t *wheel;
    kira_vksync_wait_group_t *wheel_prev;
    kira_vksync_wait_group_t *wheel_next;
    uint32_t wheel_bucket;
};

/* 64-bucket hierarchical timer wheel with occupancy bitmap for O(1) amortized poll/unlink */
struct kira_vksync_timer_wheel {
    uint64_t tick_ns;
    uint64_t base_tick;
    uint64_t active_bitmap;
    uint32_t armed_count;
    kira_vksync_wait_group_t *buckets[KIRA_VKSYNC_TW_BUCKETS];
};

_Static_assert(sizeof(kira_vksync_wait_node_t) < 4096u,
               "kira_vksync_wait_node_t must stay compact");
_Static_assert(sizeof(kira_vksync_wait_group_t) < 4096u,
               "kira_vksync_wait_group_t must stay compact");
_Static_assert(sizeof(kira_vksync_timer_wheel_t) < 4096u,
               "kira_vksync_timer_wheel_t must stay compact");

/*
 * Contract: vksync_tw_init
 *   requires:   wheel != NULL.
 *   ensures:    zero-initializes 64-bucket timer wheel and sets tick_ns (default 1 ms).
 *   terminates: always (constant-time).
 *   effects:    mutates *wheel.
 */
static void vksync_tw_init(kira_vksync_timer_wheel_t *wheel,
                           uint64_t tick_ns,
                           uint64_t start_ns) {
    if (wheel == NULL) {
        return;
    }
    memset(wheel, 0, sizeof(*wheel));
    wheel->tick_ns = (tick_ns > 0ULL) ? tick_ns : KIRA_VKSYNC_TW_DEFAULT_TICK;
    wheel->base_tick = start_ns / wheel->tick_ns;
}

/*
 * Contract: vksync_tw_unlink
 *   requires:   wheel != NULL && group != NULL.
 *   ensures:    removes group from its timer wheel bucket in O(1) and updates active_bitmap.
 *   terminates: always (constant-time).
 *   effects:    mutates *wheel and group->wheel* linkage fields.
 */
static void vksync_tw_unlink(kira_vksync_timer_wheel_t *wheel,
                             kira_vksync_wait_group_t *group) {
    if (wheel == NULL || group == NULL || group->wheel != wheel) {
        return;
    }
    const uint32_t b = group->wheel_bucket;
    if (b >= KIRA_VKSYNC_TW_BUCKETS) {
        return;
    }
    if (group->wheel_prev != NULL) {
        group->wheel_prev->wheel_next = group->wheel_next;
    } else if (wheel->buckets[b] == group) {
        wheel->buckets[b] = group->wheel_next;
    }
    if (group->wheel_next != NULL) {
        group->wheel_next->wheel_prev = group->wheel_prev;
    }
    if (wheel->buckets[b] == NULL) {
        wheel->active_bitmap &= ~(1ULL << b);
    }
    if (wheel->armed_count > 0u) {
        wheel->armed_count--;
    }
    group->wheel = NULL;
    group->wheel_prev = NULL;
    group->wheel_next = NULL;
    group->wheel_bucket = UINT32_MAX;
}

/*
 * Contract: vksync_tw_insert
 *   requires:   wheel != NULL && group != NULL && group->deadline_ns > 0.
 *   ensures:    inserts group into bucket (deadline_tick & 63) in O(1) and sets active_bitmap bit.
 *   terminates: always (constant-time).
 *   effects:    mutates *wheel and group->wheel* linkage fields.
 */
static void vksync_tw_insert(kira_vksync_timer_wheel_t *wheel,
                             kira_vksync_wait_group_t *group) {
    if (wheel == NULL || group == NULL || group->deadline_ns == 0ULL) {
        return;
    }
    if (wheel->tick_ns == 0ULL) {
        wheel->tick_ns = KIRA_VKSYNC_TW_DEFAULT_TICK;
    }
    if (group->wheel != NULL) {
        vksync_tw_unlink(group->wheel, group);
    }
    uint64_t tick = group->deadline_ns / wheel->tick_ns;
    if (tick < wheel->base_tick) {
        tick = wheel->base_tick;
    }
    const uint32_t b = (uint32_t)(tick & KIRA_VKSYNC_TW_MASK);
    group->wheel = wheel;
    group->wheel_bucket = b;
    group->wheel_prev = NULL;
    group->wheel_next = wheel->buckets[b];
    if (wheel->buckets[b] != NULL) {
        wheel->buckets[b]->wheel_prev = group;
    }
    wheel->buckets[b] = group;
    wheel->active_bitmap |= (1ULL << b);
    if (wheel->armed_count < UINT32_MAX) {
        wheel->armed_count++;
    }
}

/*
 * Contract: vksync_wg_try_finish
 *   requires:   group != NULL; next_state is a terminal state (>= COMPLETED).
 *   ensures:    atomically CAS-transitions group->state from expected_state to next_state;
 *               only the single winning caller unlinks timer wheel / sibling nodes and
 *               invokes group->callback (strict at-most-once delivery).
 *   terminates: always, bounded by group->node_count.
 *   effects:    mutates *group, unlinks from timer wheel and semaphore rings, invokes callback.
 */
static bool vksync_wg_try_finish(kira_vksync_wait_group_t *group,
                                 kira_vksync_wg_state_t expected_state,
                                 kira_vksync_wg_state_t next_state,
                                 uint32_t satisfied_idx,
                                 kira_vksync_status_t status) {
    if (group == NULL) {
        return false;
    }
    int32_t expected = (int32_t)expected_state;
    if (!__atomic_compare_exchange_n(&group->state, &expected, (int32_t)next_state,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return false;
    }
    group->satisfied_index = satisfied_idx;
    group->terminal_status = status;

    if (group->wheel != NULL) {
        vksync_tw_unlink(group->wheel, group);
    }

    if (group->pool != NULL && group->nodes_head != NULL && group->node_count > 0u) {
        kira_vksync_wait_node_t *cur = group->nodes_head;
        const uint32_t max_steps = group->node_count;
        uint32_t guard = 0u;
        do {
            if (cur->armed) {
                cur->armed = false;
                (void)kira_vksync_sem_wait_cancel(group->pool, &cur->waiter);
            }
            cur = cur->next_group_node;
            guard++;
        } while (cur != NULL && cur != group->nodes_head && guard < max_steps);
    }

    if (group->callback != NULL) {
        group->callback(group, next_state, satisfied_idx, status, group->user_ctx);
    }
    return true;
}

/*
 * Contract: vksync_wg_node_cb
 *   requires:   none (no-op if user_ctx == NULL or node->group == NULL).
 *   ensures:    bridges per-semaphore waiter completion into the wait group's unified
 *               atomic CAS terminal state transition (at-most-once callback delivery).
 *   terminates: always (bounded by sibling unlink in vksync_wg_try_finish).
 *   effects:    mutates node->armed, group->remaining, and may complete *group.
 */
static void vksync_wg_node_cb(kira_vksync_waiter_t *waiter,
                              kira_vksync_status_t status,
                              uint64_t current_value,
                              void *user_ctx) {
    (void)waiter;
    (void)current_value;
    kira_vksync_wait_node_t *node = (kira_vksync_wait_node_t *)user_ctx;
    if (node == NULL || node->group == NULL) {
        return;
    }
    kira_vksync_wait_group_t *group = node->group;
    node->armed = false;

    if (status == KIRA_VKSYNC_ERR_POISONED) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                   KIRA_VKSYNC_WG_POISONED, node->index,
                                   KIRA_VKSYNC_ERR_POISONED);
        return;
    }
    if (status == KIRA_VKSYNC_ERR_TIMEOUT) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                   KIRA_VKSYNC_WG_TIMED_OUT, node->index,
                                   KIRA_VKSYNC_ERR_TIMEOUT);
        return;
    }
    if (status != KIRA_VKSYNC_OK) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                   KIRA_VKSYNC_WG_POISONED, node->index,
                                   status);
        return;
    }

    if (group->mode == KIRA_VKSYNC_WAIT_ANY) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                   KIRA_VKSYNC_WG_COMPLETED, node->index,
                                   KIRA_VKSYNC_OK);
    } else {
        uint32_t rem = __atomic_load_n(&group->remaining, __ATOMIC_ACQUIRE);
        while (rem > 0u) {
            if (__atomic_compare_exchange_n(&group->remaining, &rem, rem - 1u,
                                            true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (rem == 1u) {
                    (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                               KIRA_VKSYNC_WG_COMPLETED, node->index,
                                               KIRA_VKSYNC_OK);
                }
                break;
            }
        }
    }
}

/*
 * Contract: kira_vksync_wg_arm
 *   requires:   pool != NULL && group != NULL && nodes != NULL && count > 0;
 *               mode is KIRA_VKSYNC_WAIT_ANY or KIRA_VKSYNC_WAIT_ALL.
 *   ensures:    links nodes[0..count-1] into a circular next_group_node ring; if already
 *               satisfied or poisoned, transitions atomically INIT -> terminal and invokes
 *               cb at most once; otherwise transitions INIT -> ARMED, optionally registers
 *               with wheel when deadline_ns > 0, and arms unsatisfied semaphore waiters.
 *   terminates: always, in O(count) steps.
 *   effects:    mutates *group, nodes[0..count-1], semaphore waiter rings, optional *wheel,
 *               and invokes cb at most once.
 */
static kira_vksync_status_t kira_vksync_wg_arm(
    kira_vksync_sem_pool_t *pool,
    kira_vksync_wait_group_t *group,
    kira_vksync_wait_node_t *nodes,
    size_t count,
    kira_vksync_wait_mode_t mode,
    uint64_t deadline_ns,
    kira_vksync_timer_wheel_t *wheel,
    kira_vksync_wg_cb_t cb,
    void *user_ctx) {
    if (pool == NULL || group == NULL || nodes == NULL || count == 0u ||
        count > (size_t)UINT32_MAX ||
        (mode != KIRA_VKSYNC_WAIT_ANY && mode != KIRA_VKSYNC_WAIT_ALL)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    memset(group, 0, sizeof(*group));
    __atomic_store_n(&group->state, (int32_t)KIRA_VKSYNC_WG_INIT, __ATOMIC_RELEASE);
    group->mode = mode;
    group->node_count = (uint32_t)count;
    group->satisfied_index = KIRA_VKSYNC_INVALID_ID;
    group->terminal_status = KIRA_VKSYNC_OK;
    group->deadline_ns = deadline_ns;
    group->callback = cb;
    group->user_ctx = user_ctx;
    group->nodes_head = &nodes[0];
    group->pool = pool;
    group->wheel_bucket = UINT32_MAX;

    uint32_t satisfied_count = 0u;
    uint32_t first_sat = KIRA_VKSYNC_INVALID_ID;
    uint32_t first_poison = KIRA_VKSYNC_INVALID_ID;

    for (size_t i = 0u; i < count; ++i) {
        kira_vksync_wait_node_t *n = &nodes[i];
        if (n->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[n->sem_id].active) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        memset(&n->waiter, 0, sizeof(n->waiter));
        n->group = group;
        n->next_group_node = &nodes[(i + 1u) % count];
        n->index = (uint32_t)i;
        n->armed = false;

        const kira_vksync_sem_t *sem = &pool->slots[n->sem_id];
        if (sem->poison_status != KIRA_VKSYNC_OK) {
            if (first_poison == KIRA_VKSYNC_INVALID_ID) {
                first_poison = (uint32_t)i;
            }
            continue;
        }
        uint64_t obs_val = n->wait_avail ? sem->materialized_value : sem->value;
        if (obs_val >= n->wait_value) {
            satisfied_count++;
            if (first_sat == KIRA_VKSYNC_INVALID_ID) {
                first_sat = (uint32_t)i;
            }
        }
    }

    if (first_poison != KIRA_VKSYNC_INVALID_ID) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_INIT,
                                   KIRA_VKSYNC_WG_POISONED, first_poison,
                                   KIRA_VKSYNC_ERR_POISONED);
        return KIRA_VKSYNC_ERR_POISONED;
    }

    if (mode == KIRA_VKSYNC_WAIT_ANY && first_sat != KIRA_VKSYNC_INVALID_ID) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_INIT,
                                   KIRA_VKSYNC_WG_COMPLETED, first_sat,
                                   KIRA_VKSYNC_OK);
        return KIRA_VKSYNC_OK;
    }

    if (mode == KIRA_VKSYNC_WAIT_ALL && satisfied_count == (uint32_t)count) {
        (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_INIT,
                                   KIRA_VKSYNC_WG_COMPLETED, (uint32_t)(count - 1u),
                                   KIRA_VKSYNC_OK);
        return KIRA_VKSYNC_OK;
    }

    uint32_t rem = (mode == KIRA_VKSYNC_WAIT_ALL)
        ? ((uint32_t)count - satisfied_count)
        : 1u;
    __atomic_store_n(&group->remaining, rem, __ATOMIC_RELEASE);

    int32_t expected_init = (int32_t)KIRA_VKSYNC_WG_INIT;
    if (!__atomic_compare_exchange_n(&group->state, &expected_init,
                                     (int32_t)KIRA_VKSYNC_WG_ARMED,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return KIRA_VKSYNC_ERR_TIMEOUT;
    }

    if (wheel != NULL && deadline_ns > 0ULL) {
        vksync_tw_insert(wheel, group);
    }

    for (size_t i = 0u; i < count; ++i) {
        if (__atomic_load_n(&group->state, __ATOMIC_ACQUIRE) != (int32_t)KIRA_VKSYNC_WG_ARMED) {
            break;
        }
        kira_vksync_wait_node_t *n = &nodes[i];
        const kira_vksync_sem_t *sem = &pool->slots[n->sem_id];
        uint64_t obs_val = n->wait_avail ? sem->materialized_value : sem->value;
        if (mode == KIRA_VKSYNC_WAIT_ALL &&
            sem->poison_status == KIRA_VKSYNC_OK &&
            obs_val >= n->wait_value) {
            continue;
        }
        uint64_t w_deadline = (wheel != NULL) ? 0ULL : deadline_ns;
        n->armed = true;
        kira_vksync_status_t st = kira_vksync_sem_wait_arm(
            pool, n->sem_id, n->wait_value, w_deadline, n->wait_avail,
            vksync_wg_node_cb, n, &n->waiter);
        if (st == KIRA_VKSYNC_ERR_POISONED) {
            n->armed = false;
            (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                       KIRA_VKSYNC_WG_POISONED, n->index,
                                       KIRA_VKSYNC_ERR_POISONED);
            return KIRA_VKSYNC_ERR_POISONED;
        }
        if (st != KIRA_VKSYNC_OK) {
            n->armed = false;
            (void)vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                                       KIRA_VKSYNC_WG_TIMED_OUT, n->index,
                                       st);
            return st;
        }
        if (n->waiter.completed) {
            n->armed = false;
        }
    }

    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_wg_cancel
 *   requires:   group != NULL.
 *   ensures:    atomically CAS-transitions group from ARMED to CANCELLED, unlinks timer
 *               wheel and all armed sibling waiter nodes, and invokes cb at most once.
 *               Returns OK if cancel won the terminal CAS, ERR_TIMEOUT if already terminal.
 *   terminates: always, bounded by group->node_count.
 *   effects:    mutates *group, unlinks timer wheel / semaphore rings, may invoke cb.
 */
static kira_vksync_status_t kira_vksync_wg_cancel(kira_vksync_wait_group_t *group) {
    if (group == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (!vksync_wg_try_finish(group, KIRA_VKSYNC_WG_ARMED,
                              KIRA_VKSYNC_WG_CANCELLED, KIRA_VKSYNC_INVALID_ID,
                              KIRA_VKSYNC_ERR_TIMEOUT)) {
        return KIRA_VKSYNC_ERR_TIMEOUT;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_timer_wheel_poll
 *   requires:   wheel != NULL.
 *   ensures:    advances wheel->base_tick toward now_ns/tick_ns using the 64-bit
 *               active_bitmap for O(1) empty-bucket skipping, unlinks and expires every
 *               group with 0 < deadline_ns <= now_ns via atomic CAS ARMED -> TIMED_OUT,
 *               and returns the count of newly timed-out wait groups.
 *   terminates: always, bounded by 64 buckets and armed entries per bucket.
 *   effects:    mutates *wheel, expired wait groups, semaphore rings, and invokes callbacks.
 */
static uint32_t kira_vksync_timer_wheel_poll(kira_vksync_timer_wheel_t *wheel,
                                             uint64_t now_ns) {
    if (wheel == NULL || wheel->active_bitmap == 0ULL) {
        return 0u;
    }
    if (wheel->tick_ns == 0ULL) {
        wheel->tick_ns = KIRA_VKSYNC_TW_DEFAULT_TICK;
    }
    const uint64_t now_tick = now_ns / wheel->tick_ns;
    const uint64_t delta = (now_tick >= wheel->base_tick)
        ? (now_tick - wheel->base_tick)
        : 0ULL;
    const uint64_t steps = (delta >= (uint64_t)KIRA_VKSYNC_TW_BUCKETS)
        ? (uint64_t)KIRA_VKSYNC_TW_BUCKETS
        : (delta + 1ULL);

    uint32_t expired = 0u;
    uint64_t scan_mask = 0ULL;
    if (steps >= (uint64_t)KIRA_VKSYNC_TW_BUCKETS) {
        scan_mask = wheel->active_bitmap;
    } else {
        for (uint64_t s = 0ULL; s < steps; ++s) {
            uint32_t b = (uint32_t)((wheel->base_tick + s) & KIRA_VKSYNC_TW_MASK);
            scan_mask |= (1ULL << b);
        }
        scan_mask &= wheel->active_bitmap;
    }

    while (scan_mask != 0ULL) {
        uint32_t b = (uint32_t)__builtin_ctzll(scan_mask);
        scan_mask &= (scan_mask - 1ULL);

        kira_vksync_wait_group_t *cur = wheel->buckets[b];
        uint32_t bucket_guard = 0u;
        while (cur != NULL && bucket_guard < 4096u) {
            if (cur->wheel != wheel || cur->wheel_bucket != b) {
                break;
            }
            kira_vksync_wait_group_t *next = cur->wheel_next;
            if (vksync_deadline_expired(cur->deadline_ns, now_ns)) {
                vksync_tw_unlink(wheel, cur);
                if (vksync_wg_try_finish(cur, KIRA_VKSYNC_WG_ARMED,
                                         KIRA_VKSYNC_WG_TIMED_OUT,
                                         KIRA_VKSYNC_INVALID_ID,
                                         KIRA_VKSYNC_ERR_TIMEOUT)) {
                    if (expired < UINT32_MAX) {
                        expired++;
                    }
                }
            }
            cur = next;
            bucket_guard++;
        }
    }

    if (now_tick > wheel->base_tick) {
        wheel->base_tick = now_tick;
    }
    return expired;
}


/*
 * Contract: kira_vksync_sem_attach_eventfd
 *   requires:   pool != NULL.
 *   ensures:    attaches event_fd (>= 0) or detaches (< 0) on active sem_id slot.
 *   terminates: always (constant-time).
 *   effects:    mutates sem->has_event_fd and sem->event_fd.
 */
kira_vksync_status_t kira_vksync_sem_attach_eventfd(kira_vksync_sem_pool_t *pool,
                                                    uint32_t sem_id,
                                                    int event_fd) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (event_fd >= 0) {
        sem->has_event_fd = true;
        sem->event_fd = event_fd;
    } else {
        sem->has_event_fd = false;
        sem->event_fd = -1;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_set_timeline_hooks
 *   requires:   pool != NULL.
 *   ensures:    registers external signal_hook/wait_hook and hook_ctx on active sem_id.
 *   terminates: always (constant-time).
 *   effects:    mutates sem->signal_hook, sem->wait_hook, and sem->hook_ctx.
 */
kira_vksync_status_t kira_vksync_sem_set_timeline_hooks(
    kira_vksync_sem_pool_t *pool,
    uint32_t sem_id,
    kira_vksync_timeline_signal_hook_t signal_hook,
    kira_vksync_timeline_wait_hook_t wait_hook,
    void *hook_ctx) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    sem->signal_hook = signal_hook;
    sem->wait_hook = wait_hook;
    sem->hook_ctx = hook_ctx;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_wait_eventfd
 *   requires:   pool != NULL.
 *   ensures:    returns OK iff sem reaches wait_value (via fast path, wait_hook, or eventfd poll),
 *               ERR_POISONED if poisoned, or ERR_TIMEOUT on expiry.
 *   terminates: always, bounded by timeout_ns or single hook invocation.
 *   effects:    may invoke sem->wait_hook and poll/drain sem->event_fd.
 */
kira_vksync_status_t kira_vksync_sem_wait_eventfd(kira_vksync_sem_pool_t *pool,
                                                  uint32_t sem_id,
                                                  uint64_t wait_value,
                                                  uint64_t timeout_ns,
                                                  bool wait_avail) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }

    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    if (sem->poison_status != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }

    uint64_t obs_val = wait_avail ? sem->materialized_value : sem->value;
    if (obs_val >= wait_value) {
        return KIRA_VKSYNC_OK;
    }

    if (sem->wait_hook != NULL) {
        kira_vksync_status_t hst = sem->wait_hook(
            sem_id, wait_value, timeout_ns, wait_avail,
            sem->has_event_fd ? sem->event_fd : -1, sem->hook_ctx);
        if (sem->poison_status != KIRA_VKSYNC_OK) {
            return KIRA_VKSYNC_ERR_POISONED;
        }
        obs_val = wait_avail ? sem->materialized_value : sem->value;
        if (hst == KIRA_VKSYNC_OK && obs_val >= wait_value) {
            return KIRA_VKSYNC_OK;
        }
        if (hst != KIRA_VKSYNC_OK && hst != KIRA_VKSYNC_ERR_TIMEOUT) {
            return hst;
        }
    }

#if defined(__linux__)
    if (sem->has_event_fd && sem->event_fd < 0) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem->has_event_fd && sem->event_fd >= 0 && timeout_ns > 0u) {
        uint64_t ms_u64 = timeout_ns / 1000000ULL;
        if (ms_u64 == 0u) {
            ms_u64 = 1u;
        }
        int timeout_ms = (ms_u64 > (uint64_t)INT_MAX) ? INT_MAX : (int)ms_u64;
        struct pollfd pfd;
        pfd.fd = sem->event_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = -1;
        for (uint32_t tries = 0u; tries < KIRA_VKSYNC_MAX_EINTR_RETRIES; ++tries) {
            prc = poll(&pfd, 1, timeout_ms);
            if (prc >= 0 || errno != EINTR) {
                break;
            }
        }

        if (prc > 0 && (pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (prc > 0 && (pfd.revents & POLLIN) != 0) {
            vksync_drain_eventfd(sem->event_fd);
            if (sem->poison_status != KIRA_VKSYNC_OK) {
                return KIRA_VKSYNC_ERR_POISONED;
            }
            obs_val = wait_avail ? sem->materialized_value : sem->value;
            if (obs_val >= wait_value) {
                return KIRA_VKSYNC_OK;
            }
        }
    }
#endif

    return KIRA_VKSYNC_ERR_TIMEOUT;
}

/*
 * Contract: kira_vksync_drm_point_validate
 *   requires:   pt != NULL.
 *   ensures:    validates syncobj handle, timeline point, and monotonic constraints.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
kira_vksync_status_t kira_vksync_drm_point_validate(
    const kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt) {
    if (pool == NULL || pt == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->syncobj_handle == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((pt->flags & ~KIRA_VKSYNC_DRM_POINT_FLAG_VALID_MASK) != 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->is_signal && (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL) != 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[pt->sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (pool->slots[pt->sem_id].poison_status != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }

    const bool is_binary = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_BINARY) != 0u;
    if (is_binary) {
        if (pt->point != 0u) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        return KIRA_VKSYNC_OK;
    }

    if (pt->is_signal) {
        if (pt->point == 0u) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        const uint64_t current_value = pool->slots[pt->sem_id].value;
        if (pt->point <= current_value) {
            return KIRA_VKSYNC_ERR_NON_MONOTONIC;
        }
    }

    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_drm_point_is_ready
 *   requires:   pt != NULL.
 *   ensures:    returns true iff point is valid, non-poisoned, and signaled >= point.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vksync_drm_point_is_ready(
    const kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt) {
    if (kira_vksync_drm_point_validate(pool, pt) != KIRA_VKSYNC_OK) {
        return false;
    }
    if (pt->is_signal) {
        return true;
    }
    const kira_vksync_sem_t *sem = &pool->slots[pt->sem_id];
    const bool is_binary = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_BINARY) != 0u;
    const bool wait_avail = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL) != 0u;
    const uint64_t obs_val = wait_avail ? sem->materialized_value : sem->value;
    const uint64_t target_val = is_binary ? 1ULL : pt->point;
    return obs_val >= target_val;
}

/*
 * Contract: kira_vksync_drm_point_signal
 *   requires:   pool != NULL && pt != NULL && pt->is_signal == true.
 *   ensures:    validates DRM syncobj point and advances timeline semaphore monotonically,
 *               triggering attached eventfd and timeline signal hooks.
 *   terminates: always (constant-time).
 *   effects:    mutates semaphore value and notifies waiters/eventfd/signal_hook.
 */
kira_vksync_status_t kira_vksync_drm_point_signal(
    kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt) {
    if (pool == NULL || pt == NULL || !pt->is_signal) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    kira_vksync_status_t vst = kira_vksync_drm_point_validate(pool, pt);
    if (vst != KIRA_VKSYNC_OK) {
        return vst;
    }
    const bool is_binary = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_BINARY) != 0u;
    uint64_t target_val = pt->point;
    if (is_binary) {
        uint64_t cur = pool->slots[pt->sem_id].value;
        if (cur == UINT64_MAX) {
            return KIRA_VKSYNC_ERR_NON_MONOTONIC;
        }
        target_val = cur + 1ULL;
    }
    return kira_vksync_sem_signal(pool, pt->sem_id, target_val);
}

/*
 * Contract: kira_vksync_drm_point_wait
 *   requires:   pool != NULL && pt != NULL && pt->is_signal == false.
 *   ensures:    validates DRM syncobj wait point and waits via fast path, wait_hook, or eventfd.
 *   terminates: always, bounded by timeout_ns.
 *   effects:    may invoke wait_hook and poll/drain attached eventfd.
 */
kira_vksync_status_t kira_vksync_drm_point_wait(
    kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt,
    uint64_t timeout_ns) {
    if (pool == NULL || pt == NULL || pt->is_signal) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    kira_vksync_status_t vst = kira_vksync_drm_point_validate(pool, pt);
    if (vst != KIRA_VKSYNC_OK) {
        return vst;
    }
    const bool is_binary = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_BINARY) != 0u;
    const bool wait_avail = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL) != 0u;
    const uint64_t target_val = is_binary ? 1ULL : pt->point;
    return kira_vksync_sem_wait_eventfd(pool, pt->sem_id, target_val, timeout_ns, wait_avail);
}

/* =========================================================================
 * Part 1c: /dev/ntsync Fence Bridge (Probing, Monotonic Signal & Bounded Wait)
 * ========================================================================= */

typedef struct {
    uint32_t syncobj_handle;
    uint32_t sem_id;
    uint64_t last_signaled_point;
    int event_fd;
    bool ntsync_available;
    bool armed;
} vksync_ntsync_bridge_t;

/*
 * Contract: vksync_ntsync_probe_dev
 *   requires:   none.
 *   ensures:    returns true iff /dev/ntsync is accessible as a character device.
 *   terminates: always (single open/fstat/close).
 *   effects:    read-only device node probe on Linux.
 */
static bool vksync_ntsync_probe_dev(void) {
#if defined(__linux__)
    int fd = open("/dev/ntsync", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    bool is_chr = (fstat(fd, &st) == 0 && S_ISCHR(st.st_mode));
    close(fd);
    return is_chr;
#else
    return false;
#endif
}

/*
 * Contract: vksync_ntsync_bridge_init
 *   requires:   bridge != NULL && pool != NULL && syncobj_handle != 0.
 *   ensures:    initializes ntsync fence bridge, probes /dev/ntsync, binds sem_id
 *               and optional event_fd, or fails closed on invalid/poisoned semaphore.
 *   terminates: always (constant-time).
 *   effects:    mutates *bridge and optionally attaches event_fd on sem_id.
 */
static kira_vksync_status_t vksync_ntsync_bridge_init(
    vksync_ntsync_bridge_t *bridge,
    kira_vksync_sem_pool_t *pool,
    uint32_t sem_id,
    uint32_t syncobj_handle,
    int event_fd) {
    if (bridge == NULL || pool == NULL || syncobj_handle == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(bridge, 0, sizeof(*bridge));
    bridge->event_fd = -1;

    uint64_t cur_val = 0u;
    kira_vksync_status_t qst = kira_vksync_sem_query(pool, sem_id, &cur_val);
    if (qst != KIRA_VKSYNC_OK) {
        return qst;
    }
    int32_t poison = KIRA_VKSYNC_OK;
    kira_vksync_status_t pst = kira_vksync_sem_query_poison(pool, sem_id, &poison);
    if (pst != KIRA_VKSYNC_OK) {
        return pst;
    }
    if (poison != KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }

    if (event_fd >= 0) {
#if defined(__linux__)
        if (fcntl(event_fd, F_GETFD) < 0) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
#endif
        kira_vksync_status_t ast = kira_vksync_sem_attach_eventfd(pool, sem_id, event_fd);
        if (ast != KIRA_VKSYNC_OK) {
            return ast;
        }
        bridge->event_fd = event_fd;
    }

    bridge->syncobj_handle = syncobj_handle;
    bridge->sem_id = sem_id;
    bridge->last_signaled_point = cur_val;
    bridge->ntsync_available = vksync_ntsync_probe_dev();
    bridge->armed = true;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_ntsync_bridge_signal
 *   requires:   bridge != NULL && pool != NULL && bridge->armed.
 *   ensures:    enforces strict monotonic fence point advance (point > last_signaled_point)
 *               and signals DRM syncobj / eventfd bridge.
 *   terminates: always, bounded by active waiters on sem_id.
 *   effects:    mutates bridge->last_signaled_point and semaphore state.
 */
static kira_vksync_status_t vksync_ntsync_bridge_signal(
    vksync_ntsync_bridge_t *bridge,
    kira_vksync_sem_pool_t *pool,
    uint64_t point) {
    if (bridge == NULL || pool == NULL || !bridge->armed || bridge->syncobj_handle == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (point == 0u || point <= bridge->last_signaled_point) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    kira_vksync_drm_point_t pt = {
        bridge->syncobj_handle,
        bridge->sem_id,
        point,
        KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE,
        true
    };
    kira_vksync_status_t st = kira_vksync_drm_point_signal(pool, &pt);
    if (st == KIRA_VKSYNC_OK) {
        bridge->last_signaled_point = point;
    }
    return st;
}

/*
 * Contract: vksync_ntsync_bridge_wait
 *   requires:   bridge != NULL && pool != NULL && bridge->armed.
 *   ensures:    waits for fence point via fast path, timeline wait_hook, or bounded eventfd poll.
 *   terminates: always, bounded by timeout_ns.
 *   effects:    may invoke wait_hook and poll/drain bridge eventfd.
 */
static kira_vksync_status_t vksync_ntsync_bridge_wait(
    const vksync_ntsync_bridge_t *bridge,
    kira_vksync_sem_pool_t *pool,
    uint64_t point,
    uint64_t timeout_ns,
    bool wait_avail) {
    if (bridge == NULL || pool == NULL || !bridge->armed || bridge->syncobj_handle == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    uint32_t flags = KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE;
    if (wait_avail) {
        flags |= KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL;
    }
    kira_vksync_drm_point_t pt = {
        bridge->syncobj_handle,
        bridge->sem_id,
        point,
        flags,
        false
    };
    return kira_vksync_drm_point_wait(pool, &pt, timeout_ns);
}

/* =========================================================================
 * Part 2: HugePage-Backed Graph Arena & Render-Graph Construction API
 * ========================================================================= */

/*
 * Contract: kira_vksync_graph_arena_create
 *   requires:   arena != NULL.
 *   ensures:    allocates 2 MiB HugePage-backed graph buffer and initializes <= 64 B handle.
 *   terminates: always (constant-time).
 *   effects:    allocates memory via kira_huge_alloc and initializes *arena.
 */
kira_vksync_status_t kira_vksync_graph_arena_create(kira_vksync_graph_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(arena, 0, sizeof(*arena));
    size_t alloc_sz = (sizeof(kira_vksync_graph_t) < KIRA_HUGEPAGE_SIZE)
                          ? KIRA_HUGEPAGE_SIZE
                          : sizeof(kira_vksync_graph_t);
    kira_huge_buf_t buf = {0};
    if (!kira_huge_alloc(alloc_sz, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, alloc_sz)) {
        kira_huge_free(&buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    arena->arena_ptr = buf.ptr;
    arena->mapped_len = buf.mapped_len;
    arena->hugepage_hint = buf.hugepage_hint;
    arena->tier = (uint32_t)kira_huge_select_tier(buf.mapped_len);
    arena->graph = (kira_vksync_graph_t *)buf.ptr;
    arena->magic = KIRA_VKSYNC_GRAPH_ARENA_MAGIC;
    arena->flags = buf.hugepage_hint ? 1u : 0u;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_arena_destroy
 *   requires:   arena != NULL (no-op if NULL).
 *   ensures:    frees HugePage-backed graph buffer and zeroes *arena.
 *   terminates: always (constant-time).
 *   effects:    frees memory via kira_huge_free and zeroes *arena.
 */
void kira_vksync_graph_arena_destroy(kira_vksync_graph_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_buf_t buf = {
        arena->arena_ptr,
        arena->mapped_len,
        arena->hugepage_hint
    };
    kira_huge_free(&buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_vksync_graph_arena_reset
 *   requires:   arena != NULL with valid magic (no-op otherwise).
 *   ensures:    zeroes or MADV_DONTNEEDs the arena graph backing memory.
 *   terminates: always (constant-time syscall or memset).
 *   effects:    clears arena->graph contents.
 */
void kira_vksync_graph_arena_reset(kira_vksync_graph_arena_t *arena) {
    if (arena == NULL || arena->magic != KIRA_VKSYNC_GRAPH_ARENA_MAGIC ||
        arena->graph == NULL) {
        return;
    }
    if (arena->mapped_len > 0u &&
        kira_huge_dontneed(arena->arena_ptr, arena->mapped_len)) {
        return;
    }
    memset(arena->graph, 0, sizeof(*arena->graph));
}

/*
 * Contract: kira_vksync_graph_arena_ptr
 *   requires:   none (returns NULL if arena is NULL or magic mismatch).
 *   ensures:    returns arena->graph pointer iff arena magic is valid.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
kira_vksync_graph_t *kira_vksync_graph_arena_ptr(const kira_vksync_graph_arena_t *arena) {
    if (arena == NULL || arena->magic != KIRA_VKSYNC_GRAPH_ARENA_MAGIC) {
        return NULL;
    }
    return arena->graph;
}

/*
 * Contract: kira_vksync_graph_arena_compile
 *   requires:   arena != NULL (valid magic) && out_schedule != NULL.
 *   ensures:    compiles arena's graph into *out_schedule via kira_vksync_graph_compile.
 *   terminates: always, bounded by O(pass_count^2 + resource_count * pass_count).
 *   effects:    writes *out_schedule and allocates/frees temporary compile workspace.
 */
kira_vksync_status_t kira_vksync_graph_arena_compile(
    const kira_vksync_graph_arena_t *arena,
    kira_vksync_sem_pool_t *sem_pool,
    kira_vksync_schedule_t *out_schedule) {
    const kira_vksync_graph_t *g = kira_vksync_graph_arena_ptr(arena);
    if (g == NULL) {
        if (out_schedule != NULL) {
            memset(out_schedule, 0, sizeof(*out_schedule));
            for (uint32_t q = 0u; q < KIRA_VKSYNC_QUEUE_COUNT; ++q) {
                out_schedule->queue_sem_ids[q] = KIRA_VKSYNC_INVALID_ID;
            }
        }
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    return kira_vksync_graph_compile(g, sem_pool, out_schedule);
}

/*
 * Contract: kira_vksync_graph_init
 *   requires:   graph != NULL (no-op if NULL).
 *   ensures:    zero-initializes render-graph resource, pass, and dependency counts.
 *   terminates: always (constant-time).
 *   effects:    zeroes *graph.
 */
void kira_vksync_graph_init(kira_vksync_graph_t *graph) {
    if (graph == NULL) {
        return;
    }
    memset(graph, 0, sizeof(*graph));
}

/*
 * Contract: kira_vksync_graph_add_resource
 *   requires:   graph != NULL && out_res_id != NULL && valid type/layout/queue.
 *   ensures:    registers resource slot in graph and writes *out_res_id, or returns CAPACITY.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->resources[id], graph->resource_count, and *out_res_id.
 */
kira_vksync_status_t kira_vksync_graph_add_resource(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_res_type_t type,
    kira_vksync_layout_t initial_layout,
    kira_vksync_queue_t initial_queue,
    uint32_t *out_res_id) {
    if (graph == NULL || out_res_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (type != KIRA_VKSYNC_RES_BUFFER && type != KIRA_VKSYNC_RES_IMAGE) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (type == KIRA_VKSYNC_RES_IMAGE &&
        (uint32_t)initial_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((uint32_t)initial_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->resource_count >= KIRA_VKSYNC_MAX_RESOURCES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    uint32_t id = graph->resource_count++;
    kira_vksync_resource_t *res = &graph->resources[id];
    res->id = id;
    res->type = type;
    res->initial_layout = (type == KIRA_VKSYNC_RES_IMAGE)
                              ? initial_layout
                              : KIRA_VKSYNC_LAYOUT_UNDEFINED;
    res->initial_queue = initial_queue;
    copy_name(res->name, name, "resource");

    *out_res_id = id;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_add_pass
 *   requires:   graph != NULL && out_pass_id != NULL && valid queue.
 *   ensures:    registers pass slot in graph and writes *out_pass_id, or returns CAPACITY.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[id], graph->pass_count, and *out_pass_id.
 */
kira_vksync_status_t kira_vksync_graph_add_pass(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_queue_t queue,
    uint32_t *out_pass_id) {
    if (graph == NULL || out_pass_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((uint32_t)queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->pass_count >= KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    uint32_t id = graph->pass_count++;
    kira_vksync_pass_t *pass = &graph->passes[id];
    memset(pass, 0, sizeof(*pass));
    pass->id = id;
    pass->queue = queue;
    copy_name(pass->name, name, "pass");

    *out_pass_id = id;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_use_resource
 *   requires:   graph != NULL, valid pass_id/resource_id/usage/stage_mask/layout.
 *   ensures:    appends resource usage entry to pass->uses or returns error status.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].uses and use_count.
 */
kira_vksync_status_t kira_vksync_graph_pass_use_resource(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t resource_id,
    kira_vksync_usage_t usage,
    kira_vksync_stage2_t stage_mask,
    kira_vksync_access2_t access_mask,
    kira_vksync_layout_t layout) {
    if (graph == NULL ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count || resource_id >= graph->resource_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (usage != KIRA_VKSYNC_USAGE_READ &&
        usage != KIRA_VKSYNC_USAGE_WRITE &&
        usage != KIRA_VKSYNC_USAGE_READ_WRITE) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (!vksync_access_valid_for_usage(usage, access_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->resources[resource_id].type == KIRA_VKSYNC_RES_IMAGE &&
        (uint32_t)layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->use_count >= KIRA_VKSYNC_MAX_USAGES_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_vksync_res_use_t *use = &pass->uses[pass->use_count++];
    use->resource_id = resource_id;
    use->usage = usage;
    use->stage_mask = stage_mask;
    use->access_mask = access_mask;
    use->layout = (graph->resources[resource_id].type == KIRA_VKSYNC_RES_IMAGE)
                      ? layout
                      : KIRA_VKSYNC_LAYOUT_UNDEFINED;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_add_dependency
 *   requires:   graph != NULL && src_pass_id < pass_count && dst_pass_id < pass_count.
 *   ensures:    appends explicit edge (src_pass_id -> dst_pass_id) or returns error status.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->explicit_deps and explicit_dep_count.
 */
kira_vksync_status_t kira_vksync_graph_add_dependency(
    kira_vksync_graph_t *graph,
    uint32_t src_pass_id,
    uint32_t dst_pass_id) {
    if (graph == NULL || graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (src_pass_id >= graph->pass_count || dst_pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (graph->explicit_dep_count >= KIRA_VKSYNC_MAX_EXPLICIT_DEPS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    graph->explicit_deps[graph->explicit_dep_count].src_pass = src_pass_id;
    graph->explicit_deps[graph->explicit_dep_count].dst_pass = dst_pass_id;
    graph->explicit_dep_count++;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_wait_sem
 *   requires:   graph != NULL && pass_id < pass_count && sem_id != INVALID_ID && valid stage.
 *   ensures:    appends timeline semaphore wait operation to pass->waits.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].waits and wait_count.
 */
kira_vksync_status_t kira_vksync_graph_pass_wait_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t wait_value,
    kira_vksync_stage2_t stage_mask) {
    if (graph == NULL ||
        sem_id == KIRA_VKSYNC_INVALID_ID ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->wait_count >= KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_sem_op_t *op = &pass->waits[pass->wait_count++];
    op->sem_id = sem_id;
    op->value = wait_value;
    op->stage_mask = stage_mask;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_signal_sem
 *   requires:   graph != NULL && pass_id < pass_count && sem_id != INVALID_ID && valid stage.
 *   ensures:    appends timeline semaphore signal operation to pass->signals.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].signals and signal_count.
 */
kira_vksync_status_t kira_vksync_graph_pass_signal_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t signal_value,
    kira_vksync_stage2_t stage_mask) {
    if (graph == NULL ||
        sem_id == KIRA_VKSYNC_INVALID_ID ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->signal_count >= KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_sem_op_t *op = &pass->signals[pass->signal_count++];
    op->sem_id = sem_id;
    op->value = signal_value;
    op->stage_mask = stage_mask;
    return KIRA_VKSYNC_OK;
}

/* =========================================================================
 * Part 3: Render-Graph Compiler (Hazard Analysis, Cycle Detection,
 *         Topological Sort, Minimal Barrier Coalescing, Split Barriers,
 *         Cross-Queue Sync & Schedule SHA-256 Digest)
 * ========================================================================= */

typedef struct {
    bool has_writer;
    uint32_t last_writer_pass;
    kira_vksync_stage2_t last_writer_stage;
    kira_vksync_access2_t last_writer_access;

    kira_vksync_layout_t current_layout;
    kira_vksync_queue_t current_queue;

    uint32_t reader_count;
    uint32_t reader_passes[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_stage2_t reader_stages[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_access2_t reader_accesses[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_queue_t reader_queues[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_layout_t reader_layouts[KIRA_VKSYNC_MAX_PASSES];
} res_tracker_t;

_Static_assert(sizeof(res_tracker_t) < 65536u,
               "res_tracker_t must stay < 64 KiB");

/*
 * Contract: hazard_priority
 *   requires:   none.
 *   ensures:    returns deterministic precedence rank in [0..4] for hazard coalescing.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int hazard_priority(kira_vksync_hazard_t h) {
    switch (h) {
        case KIRA_VKSYNC_HAZARD_RAW:    return 4;
        case KIRA_VKSYNC_HAZARD_WAW:    return 3;
        case KIRA_VKSYNC_HAZARD_LAYOUT: return 2;
        case KIRA_VKSYNC_HAZARD_WAR:    return 1;
        default:                        return 0;
    }
}

/*
 * Contract: emit_or_coalesce_barrier
 *   requires:   sched != NULL && cand != NULL.
 *   ensures:    merges cand into compatible existing barrier or appends a new barrier entry.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_BARRIERS) steps.
 *   effects:    mutates sched->barriers, barrier_count, and coalesced_count.
 */
static kira_vksync_status_t emit_or_coalesce_barrier(
    kira_vksync_schedule_t *sched,
    const kira_vksync_barrier2_t *cand) {
    if (sched == NULL || cand == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sched->barrier_count > KIRA_VKSYNC_MAX_BARRIERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    for (uint32_t i = 0; i < sched->barrier_count; ++i) {
        kira_vksync_barrier2_t *b = &sched->barriers[i];
        if (b->dst_pass == cand->dst_pass &&
            b->resource_id == cand->resource_id &&
            b->old_layout == cand->old_layout &&
            b->new_layout == cand->new_layout &&
            b->src_queue == cand->src_queue &&
            b->dst_queue == cand->dst_queue) {
            b->src_stage_mask |= cand->src_stage_mask;
            b->src_access_mask |= cand->src_access_mask;
            b->dst_stage_mask |= cand->dst_stage_mask;
            b->dst_access_mask |= cand->dst_access_mask;
            if (hazard_priority(cand->hazard) > hazard_priority(b->hazard)) {
                b->hazard = cand->hazard;
            }
            if (sched->coalesced_count < UINT32_MAX) {
                sched->coalesced_count++;
            }
            return KIRA_VKSYNC_OK;
        }
    }

    if (sched->barrier_count >= KIRA_VKSYNC_MAX_BARRIERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    sched->barriers[sched->barrier_count] = *cand;
    sched->barriers[sched->barrier_count].is_split_barrier = false;
    sched->barriers[sched->barrier_count].split_event_id = KIRA_VKSYNC_INVALID_ID;
    sched->barrier_count++;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: add_edge
 *   requires:   adj, edge_src_stage, edge_dst_stage != NULL; src, dst < KIRA_VKSYNC_MAX_PASSES.
 *   ensures:    records directed edge src -> dst and unions stage masks.
 *   terminates: always (constant-time).
 *   effects:    mutates adj[src][dst], edge_src_stage[src][dst], edge_dst_stage[src][dst].
 */
static void add_edge(bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     kira_vksync_stage2_t edge_src_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     kira_vksync_stage2_t edge_dst_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     uint32_t src,
                     uint32_t dst,
                     kira_vksync_stage2_t src_stage,
                     kira_vksync_stage2_t dst_stage) {
    if (src >= KIRA_VKSYNC_MAX_PASSES || dst >= KIRA_VKSYNC_MAX_PASSES) {
        return;
    }
    adj[src][dst] = true;
    edge_src_stage[src][dst] |= src_stage;
    edge_dst_stage[src][dst] |= dst_stage;
}

/*
 * Contract: vksync_ctz64
 *   requires:   none.
 *   ensures:    returns number of trailing zero bits in x, or 64 if x == 0.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t vksync_ctz64(uint64_t x) {
    if (x == 0u) {
        return 64u;
    }
    uint32_t n = 0u;
    if ((x & UINT64_C(0x00000000FFFFFFFF)) == 0u) { n += 32u; x >>= 32u; }
    if ((x & UINT64_C(0x000000000000FFFF)) == 0u) { n += 16u; x >>= 16u; }
    if ((x & UINT64_C(0x00000000000000FF)) == 0u) { n += 8u;  x >>= 8u;  }
    if ((x & UINT64_C(0x000000000000000F)) == 0u) { n += 4u;  x >>= 4u;  }
    if ((x & UINT64_C(0x0000000000000003)) == 0u) { n += 2u;  x >>= 2u;  }
    if ((x & UINT64_C(0x0000000000000001)) == 0u) { n += 1u; }
    return n;
}

_Static_assert(KIRA_VKSYNC_MAX_PASSES <= 64u,
               "kahn_topo_sort ready_mask requires KIRA_VKSYNC_MAX_PASSES <= 64");

/*
 * Contract: kahn_topo_sort
 *   requires:   n <= KIRA_VKSYNC_MAX_PASSES and non-NULL output arrays.
 *   ensures:    produces deterministic topological order/ranks or ERR_CYCLE_DEADLOCK with cycle nodes.
 *   terminates: always, in O(n^2) steps.
 *   effects:    writes out_order, out_rank, out_cycle_passes, and *out_cycle_count.
 */
static kira_vksync_status_t kahn_topo_sort(
    uint32_t n,
    bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_order[KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_rank[KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_cycle_passes[KIRA_VKSYNC_MAX_PASSES],
    uint32_t *out_cycle_count) {
    if (n > KIRA_VKSYNC_MAX_PASSES ||
        adj == NULL ||
        out_order == NULL ||
        out_rank == NULL ||
        out_cycle_passes == NULL ||
        out_cycle_count == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    uint32_t in_deg[KIRA_VKSYNC_MAX_PASSES];
    bool visited[KIRA_VKSYNC_MAX_PASSES];
    memset(in_deg, 0, sizeof(in_deg));
    memset(visited, 0, sizeof(visited));
    memset(out_rank, 0, sizeof(uint32_t) * KIRA_VKSYNC_MAX_PASSES);
    *out_cycle_count = 0u;

    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t v = 0; v < n; ++v) {
            if (adj[u][v]) {
                in_deg[v]++;
            }
        }
    }

    uint64_t ready_mask = 0u;
    for (uint32_t p = 0; p < n; ++p) {
        if (in_deg[p] == 0u) {
            ready_mask |= (UINT64_C(1) << p);
        }
    }

    uint32_t ordered_count = 0u;
    while (ordered_count < n) {
        if (ready_mask == 0u) {
            *out_cycle_count = 0u;
            for (uint32_t p = 0; p < n; ++p) {
                if (!visited[p]) {
                    out_cycle_passes[(*out_cycle_count)++] = p;
                }
            }
            return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
        }

        uint32_t next_pass = vksync_ctz64(ready_mask);
        if (next_pass >= n) {
            return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
        }
        ready_mask &= (ready_mask - UINT64_C(1));
        visited[next_pass] = true;
        out_rank[next_pass] = ordered_count;
        out_order[ordered_count++] = next_pass;

        for (uint32_t v = 0; v < n; ++v) {
            if (adj[next_pass][v] && in_deg[v] > 0u) {
                if (--in_deg[v] == 0u && !visited[v]) {
                    ready_mask |= (UINT64_C(1) << v);
                }
            }
        }
    }

    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_compute_schedule_sha256
 *   requires:   sched != NULL && out_digest != NULL.
 *   ensures:    computes domain-separated SHA-256 over canonical schedule fields.
 *   terminates: always, in O(ordered_count + barrier_count + queue_sync_count) steps.
 *   effects:    writes out_digest[0..31].
 */
static void vksync_compute_schedule_sha256(
    const kira_vksync_schedule_t *sched,
    uint8_t out_digest[KIRA_VKSYNC_SHA256_SIZE]) {
    static const uint8_t domain_tag[20] = "KIRA-VKSYNC-SCHED-V1";
    vksync_sha256_ctx_t ctx;
    vksync_sha256_init(&ctx);
    vksync_sha256_update(&ctx, domain_tag, sizeof(domain_tag));

    uint8_t hdr_buf[32];
    vksync_write_le32(hdr_buf + 0u, sched->ordered_count);
    vksync_write_le32(hdr_buf + 4u, sched->barrier_count);
    vksync_write_le32(hdr_buf + 8u, sched->queue_sync_count);
    vksync_write_le32(hdr_buf + 12u, sched->raw_count);
    vksync_write_le32(hdr_buf + 16u, sched->war_count);
    vksync_write_le32(hdr_buf + 20u, sched->waw_count);
    vksync_write_le32(hdr_buf + 24u, sched->coalesced_count);
    vksync_write_le32(hdr_buf + 28u, sched->split_barrier_count);
    vksync_sha256_update(&ctx, hdr_buf, sizeof(hdr_buf));

    for (uint32_t i = 0u; i < sched->ordered_count && i < KIRA_VKSYNC_MAX_PASSES; ++i) {
        uint8_t pbuf[4];
        vksync_write_le32(pbuf, sched->ordered_passes[i]);
        vksync_sha256_update(&ctx, pbuf, sizeof(pbuf));
    }

    for (uint32_t i = 0u; i < sched->barrier_count && i < KIRA_VKSYNC_MAX_BARRIERS; ++i) {
        const kira_vksync_barrier2_t *b = &sched->barriers[i];
        uint8_t bbuf[76];
        vksync_write_le32(bbuf + 0u, b->src_pass);
        vksync_write_le32(bbuf + 4u, b->dst_pass);
        vksync_write_le32(bbuf + 8u, b->resource_id);
        vksync_write_le32(bbuf + 12u, (uint32_t)b->hazard);
        vksync_write_le64(bbuf + 16u, b->src_stage_mask);
        vksync_write_le64(bbuf + 24u, b->src_access_mask);
        vksync_write_le64(bbuf + 32u, b->dst_stage_mask);
        vksync_write_le64(bbuf + 40u, b->dst_access_mask);
        vksync_write_le32(bbuf + 48u, (uint32_t)b->old_layout);
        vksync_write_le32(bbuf + 52u, (uint32_t)b->new_layout);
        vksync_write_le32(bbuf + 56u, b->is_split_barrier ? 1u : 0u);
        vksync_write_le32(bbuf + 60u, b->split_event_id);
        vksync_write_le32(bbuf + 64u, (uint32_t)b->src_queue);
        vksync_write_le32(bbuf + 68u, (uint32_t)b->dst_queue);
        vksync_write_le32(bbuf + 72u, b->is_queue_transfer ? 1u : 0u);
        vksync_sha256_update(&ctx, bbuf, sizeof(bbuf));
    }

    for (uint32_t i = 0u; i < sched->queue_sync_count && i < KIRA_VKSYNC_MAX_SEM_TRANSFERS; ++i) {
        const kira_vksync_queue_sync_t *qs = &sched->queue_syncs[i];
        uint8_t qbuf[48];
        vksync_write_le32(qbuf + 0u, qs->src_pass);
        vksync_write_le32(qbuf + 4u, qs->dst_pass);
        vksync_write_le32(qbuf + 8u, (uint32_t)qs->src_queue);
        vksync_write_le32(qbuf + 12u, (uint32_t)qs->dst_queue);
        vksync_write_le32(qbuf + 16u, qs->sem_id);
        vksync_write_le32(qbuf + 20u, 0u);
        vksync_write_le64(qbuf + 24u, qs->signal_value);
        vksync_write_le64(qbuf + 32u, qs->src_stage_mask);
        vksync_write_le64(qbuf + 40u, qs->dst_stage_mask);
        vksync_sha256_update(&ctx, qbuf, sizeof(qbuf));
    }

    vksync_sha256_final(&ctx, out_digest);
}

/*
 * Contract: kira_vksync_schedule_verify_digest
 *   requires:   schedule != NULL.
 *   ensures:    returns true iff schedule bounds are valid and SHA-256 digest matches.
 *   terminates: always, in O(ordered_count + barrier_count + queue_sync_count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_schedule_verify_digest(const kira_vksync_schedule_t *schedule) {
    if (schedule == NULL) {
        return false;
    }
    if (schedule->ordered_count > KIRA_VKSYNC_MAX_PASSES ||
        schedule->barrier_count > KIRA_VKSYNC_MAX_BARRIERS ||
        schedule->queue_sync_count > KIRA_VKSYNC_MAX_SEM_TRANSFERS) {
        return false;
    }
    uint8_t expected[KIRA_VKSYNC_SHA256_SIZE];
    vksync_compute_schedule_sha256(schedule, expected);
    return vksync_ct_memcmp(expected, schedule->schedule_sha256, KIRA_VKSYNC_SHA256_SIZE) == 0;
}

/*
 * Contract: kira_vksync_graph_compile
 *   requires:   graph != NULL && out_schedule != NULL.
 *   ensures:    detects cycles/deadlocks, resolves hazards into barriers and queue syncs,
 *               topologically orders passes, and signs schedule_sha256; rolls back
 *               auto-created queue semaphores on failure.
 *   terminates: always, bounded by O(pass_count^2 + resource_count * pass_count).
 *   effects:    allocates/frees HugePage workspace and writes *out_schedule.
 */
kira_vksync_status_t kira_vksync_graph_compile(
    const kira_vksync_graph_t *graph,
    kira_vksync_sem_pool_t *sem_pool,
    kira_vksync_schedule_t *out_schedule) {
    if (graph == NULL || out_schedule == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    memset(out_schedule, 0, sizeof(*out_schedule));
    for (uint32_t q = 0; q < KIRA_VKSYNC_QUEUE_COUNT; ++q) {
        out_schedule->queue_sem_ids[q] = KIRA_VKSYNC_INVALID_ID;
    }

    if (sem_pool != NULL && sem_pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    if (graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES ||
        graph->explicit_dep_count > KIRA_VKSYNC_MAX_EXPLICIT_DEPS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    const uint32_t n = graph->pass_count;
    for (uint32_t r = 0; r < graph->resource_count; ++r) {
        const kira_vksync_resource_t *res = &graph->resources[r];
        if (res->type != KIRA_VKSYNC_RES_BUFFER && res->type != KIRA_VKSYNC_RES_IMAGE) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (res->type == KIRA_VKSYNC_RES_IMAGE &&
            (uint32_t)res->initial_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if ((uint32_t)res->initial_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
    }
    for (uint32_t p = 0; p < n; ++p) {
        const kira_vksync_pass_t *pass = &graph->passes[p];
        if ((uint32_t)pass->queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (pass->use_count > KIRA_VKSYNC_MAX_USAGES_PER_PASS ||
            pass->wait_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS ||
            pass->signal_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        for (uint32_t u = 0; u < pass->use_count; ++u) {
            const kira_vksync_res_use_t *use = &pass->uses[u];
            if (use->resource_id >= graph->resource_count) {
                return KIRA_VKSYNC_ERR_NOT_FOUND;
            }
            if (use->usage != KIRA_VKSYNC_USAGE_READ &&
                use->usage != KIRA_VKSYNC_USAGE_WRITE &&
                use->usage != KIRA_VKSYNC_USAGE_READ_WRITE) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!vksync_access_valid_for_usage(use->usage, use->access_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, use->stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
            if (graph->resources[use->resource_id].type == KIRA_VKSYNC_RES_IMAGE &&
                (uint32_t)use->layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
        }
        for (uint32_t wi = 0; wi < pass->wait_count; ++wi) {
            if (pass->waits[wi].sem_id == KIRA_VKSYNC_INVALID_ID) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, pass->waits[wi].stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
        }
        for (uint32_t si = 0; si < pass->signal_count; ++si) {
            if (pass->signals[si].sem_id == KIRA_VKSYNC_INVALID_ID) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, pass->signals[si].stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
        }
    }
    for (uint32_t i = 0; i < graph->explicit_dep_count; ++i) {
        if (graph->explicit_deps[i].src_pass >= n ||
            graph->explicit_deps[i].dst_pass >= n) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
    }

    if (n == 0u) {
        vksync_compute_schedule_sha256(out_schedule, out_schedule->schedule_sha256);
        return KIRA_VKSYNC_OK;
    }

    typedef struct {
        uint32_t sem_id;
        uint64_t value;
    } sem_sim_entry_t;
    typedef struct {
        bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        kira_vksync_stage2_t edge_src_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        kira_vksync_stage2_t edge_dst_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        res_tracker_t trackers[KIRA_VKSYNC_MAX_RESOURCES];
        sem_sim_entry_t sim_sems[KIRA_VKSYNC_MAX_PASSES * KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS];
    } vksync_compile_ws_t;

    kira_huge_buf_t ws_buf = { 0 };
    if (!kira_huge_alloc_tier(sizeof(vksync_compile_ws_t), KIRA_HUGE_TIER_NONE, true, &ws_buf) ||
        !kira_huge_truss_buf_valid(&ws_buf, sizeof(vksync_compile_ws_t))) {
        kira_huge_free(&ws_buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    vksync_compile_ws_t *ws = (vksync_compile_ws_t *)ws_buf.ptr;
    #define adj (ws->adj)
    #define edge_src_stage (ws->edge_src_stage)
    #define edge_dst_stage (ws->edge_dst_stage)
    #define trackers (ws->trackers)
    #define sim_sems (ws->sim_sems)
    kira_vksync_status_t ws_ret_st = KIRA_VKSYNC_OK;

    /* Phase 1: Explicit pass-to-pass dependencies */
    for (uint32_t i = 0; i < graph->explicit_dep_count; ++i) {
        const uint32_t src = graph->explicit_deps[i].src_pass;
        const uint32_t dst = graph->explicit_deps[i].dst_pass;
        add_edge(adj, edge_src_stage, edge_dst_stage,
                 src, dst,
                 KIRA_VKSYNC_STAGE2_ALL_COMMANDS,
                 KIRA_VKSYNC_STAGE2_ALL_COMMANDS);
    }

    /* Phase 2: Explicit timeline semaphore wait -> producer signal edges */
    for (uint32_t dst = 0; dst < n; ++dst) {
        const kira_vksync_pass_t *dst_pass = &graph->passes[dst];
        for (uint32_t wi = 0; wi < dst_pass->wait_count; ++wi) {
            const kira_vksync_sem_op_t *w = &dst_pass->waits[wi];

            bool already_signaled = false;
            if (sem_pool != NULL) {
                int32_t p_status = KIRA_VKSYNC_OK;
                kira_vksync_status_t pst = kira_vksync_sem_query_poison(sem_pool, w->sem_id, &p_status);
                if (pst != KIRA_VKSYNC_OK) {
                    { ws_ret_st = pst; goto compile_out; }
                }
                if (p_status != KIRA_VKSYNC_OK) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_POISONED; goto compile_out; }
                }
                uint64_t cur_val = 0u;
                kira_vksync_status_t qst = kira_vksync_sem_query(sem_pool, w->sem_id, &cur_val);
                if (qst != KIRA_VKSYNC_OK) {
                    { ws_ret_st = qst; goto compile_out; }
                }
                if (cur_val >= w->value) {
                    already_signaled = true;
                }
            }

            if (already_signaled) {
                continue;
            }

            uint32_t best_src = KIRA_VKSYNC_INVALID_ID;
            uint64_t best_val = UINT64_MAX;
            kira_vksync_stage2_t best_src_stage = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;

            for (uint32_t src = 0; src < n; ++src) {
                const kira_vksync_pass_t *src_pass = &graph->passes[src];
                for (uint32_t si = 0; si < src_pass->signal_count; ++si) {
                    const kira_vksync_sem_op_t *s = &src_pass->signals[si];
                    if (s->sem_id == w->sem_id && s->value >= w->value) {
                        if (best_src == KIRA_VKSYNC_INVALID_ID || s->value < best_val) {
                            best_src = src;
                            best_val = s->value;
                            best_src_stage = s->stage_mask;
                        }
                    }
                }
            }

            if (best_src == KIRA_VKSYNC_INVALID_ID) {
                { ws_ret_st = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT; goto compile_out; }
            }

            add_edge(adj, edge_src_stage, edge_dst_stage,
                     best_src, dst, best_src_stage, w->stage_mask);
        }
    }

    /* Phase 3: Preliminary Kahn's topological sort */
    uint32_t eval_order[KIRA_VKSYNC_MAX_PASSES];
    uint32_t eval_rank[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_status_t pre_st = kahn_topo_sort(
        n, adj, eval_order, eval_rank,
        out_schedule->cycle_passes, &out_schedule->cycle_pass_count);
    if (pre_st != KIRA_VKSYNC_OK) {
        { ws_ret_st = pre_st; goto compile_out; }
    }

    for (uint32_t r = 0; r < graph->resource_count; ++r) {
        trackers[r].current_layout = graph->resources[r].initial_layout;
        trackers[r].current_queue = graph->resources[r].initial_queue;
    }

    /* Phase 4: Resource hazard tracking (RAW, WAR, WAW, layout transitions) */
    for (uint32_t ord = 0; ord < n; ++ord) {
        const uint32_t p = eval_order[ord];
        const kira_vksync_pass_t *pass = &graph->passes[p];
        for (uint32_t u_idx = 0; u_idx < pass->use_count; ++u_idx) {
            const kira_vksync_res_use_t *use = &pass->uses[u_idx];
            const kira_vksync_resource_t *res = &graph->resources[use->resource_id];
            res_tracker_t *tr = &trackers[use->resource_id];

            const bool is_read = (use->usage == KIRA_VKSYNC_USAGE_READ ||
                                  use->usage == KIRA_VKSYNC_USAGE_READ_WRITE);
            const bool is_write = (use->usage == KIRA_VKSYNC_USAGE_WRITE ||
                                   use->usage == KIRA_VKSYNC_USAGE_READ_WRITE);
            const bool is_image = (res->type == KIRA_VKSYNC_RES_IMAGE);

            if (is_read && !is_write) {
                if (tr->has_writer && tr->last_writer_pass != p) {
                    const kira_vksync_queue_t src_q = graph->passes[tr->last_writer_pass].queue;
                    add_edge(adj, edge_src_stage, edge_dst_stage,
                             tr->last_writer_pass, p,
                             tr->last_writer_stage, use->stage_mask);
                    out_schedule->raw_count++;

                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = tr->last_writer_pass;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = KIRA_VKSYNC_HAZARD_RAW;
                    b.src_stage_mask = tr->last_writer_stage;
                    b.src_access_mask = tr->last_writer_access;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = src_q;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (src_q != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                } else if (is_image && tr->current_layout != use->layout) {
                    if (tr->reader_count > 0u) {
                        for (uint32_t ri = 0; ri < tr->reader_count; ++ri) {
                            uint32_t rp = tr->reader_passes[ri];
                            if (rp == p) {
                                continue;
                            }
                            add_edge(adj, edge_src_stage, edge_dst_stage,
                                     rp, p, tr->reader_stages[ri], use->stage_mask);

                            kira_vksync_barrier2_t b;
                            memset(&b, 0, sizeof(b));
                            b.src_pass = rp;
                            b.dst_pass = p;
                            b.resource_id = use->resource_id;
                            b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                            b.src_stage_mask = tr->reader_stages[ri];
                            b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                            b.dst_stage_mask = use->stage_mask;
                            b.dst_access_mask = use->access_mask;
                            b.old_layout = tr->reader_layouts[ri];
                            b.new_layout = use->layout;
                            b.src_queue = tr->reader_queues[ri];
                            b.dst_queue = pass->queue;
                            b.is_queue_transfer = (tr->reader_queues[ri] != pass->queue);

                            kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                            if (st != KIRA_VKSYNC_OK) {
                                { ws_ret_st = st; goto compile_out; }
                            }
                        }
                        tr->reader_count = 0u;
                    } else {
                        kira_vksync_barrier2_t b;
                        memset(&b, 0, sizeof(b));
                        b.src_pass = KIRA_VKSYNC_INVALID_ID;
                        b.dst_pass = p;
                        b.resource_id = use->resource_id;
                        b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                        b.src_stage_mask = KIRA_VKSYNC_STAGE2_TOP_OF_PIPE;
                        b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                        b.dst_stage_mask = use->stage_mask;
                        b.dst_access_mask = use->access_mask;
                        b.old_layout = tr->current_layout;
                        b.new_layout = use->layout;
                        b.src_queue = tr->current_queue;
                        b.dst_queue = pass->queue;
                        b.is_queue_transfer = (tr->current_queue != pass->queue);

                        kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                        if (st != KIRA_VKSYNC_OK) {
                            { ws_ret_st = st; goto compile_out; }
                        }
                    }
                }

                if (tr->reader_count >= KIRA_VKSYNC_MAX_PASSES) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                }
                {
                    uint32_t ri = tr->reader_count++;
                    tr->reader_passes[ri] = p;
                    tr->reader_stages[ri] = use->stage_mask;
                    tr->reader_accesses[ri] = use->access_mask;
                    tr->reader_queues[ri] = pass->queue;
                    tr->reader_layouts[ri] = use->layout;
                }
                tr->current_layout = use->layout;
                tr->current_queue = pass->queue;
            } else if (is_write) {
                if (tr->reader_count > 0u) {
                    for (uint32_t ri = 0; ri < tr->reader_count; ++ri) {
                        uint32_t rp = tr->reader_passes[ri];
                        if (rp == p) {
                            continue;
                        }
                        add_edge(adj, edge_src_stage, edge_dst_stage,
                                 rp, p, tr->reader_stages[ri], use->stage_mask);
                        out_schedule->war_count++;

                        const bool layout_changed = (is_image && tr->reader_layouts[ri] != use->layout);
                        const bool queue_changed = (tr->reader_queues[ri] != pass->queue);

                        kira_vksync_barrier2_t b;
                        memset(&b, 0, sizeof(b));
                        b.src_pass = rp;
                        b.dst_pass = p;
                        b.resource_id = use->resource_id;
                        b.hazard = KIRA_VKSYNC_HAZARD_WAR;
                        b.src_stage_mask = tr->reader_stages[ri];
                        b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                        b.dst_stage_mask = use->stage_mask;
                        b.dst_access_mask = (layout_changed || queue_changed || is_read)
                                                ? use->access_mask
                                                : KIRA_VKSYNC_ACCESS2_NONE;
                        b.old_layout = tr->reader_layouts[ri];
                        b.new_layout = use->layout;
                        b.src_queue = tr->reader_queues[ri];
                        b.dst_queue = pass->queue;
                        b.is_queue_transfer = queue_changed;

                        kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                        if (st != KIRA_VKSYNC_OK) {
                            { ws_ret_st = st; goto compile_out; }
                        }
                    }
                } else if (tr->has_writer && tr->last_writer_pass != p) {
                    const kira_vksync_queue_t src_q = graph->passes[tr->last_writer_pass].queue;
                    add_edge(adj, edge_src_stage, edge_dst_stage,
                             tr->last_writer_pass, p,
                             tr->last_writer_stage, use->stage_mask);
                    out_schedule->waw_count++;
                    if (is_read) {
                        out_schedule->raw_count++;
                    }

                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = tr->last_writer_pass;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = is_read ? KIRA_VKSYNC_HAZARD_RAW : KIRA_VKSYNC_HAZARD_WAW;
                    b.src_stage_mask = tr->last_writer_stage;
                    b.src_access_mask = tr->last_writer_access;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = src_q;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (src_q != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                } else if (is_image && tr->current_layout != use->layout) {
                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = KIRA_VKSYNC_INVALID_ID;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                    b.src_stage_mask = KIRA_VKSYNC_STAGE2_TOP_OF_PIPE;
                    b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = tr->current_queue;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (tr->current_queue != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                }

                tr->has_writer = true;
                tr->last_writer_pass = p;
                tr->last_writer_stage = use->stage_mask;
                tr->last_writer_access = use->access_mask;
                tr->current_layout = use->layout;
                tr->current_queue = pass->queue;
                tr->reader_count = 0u;
            }
        }
    }

    /* Phase 5: Final Kahn's topological sort over complete dependency graph */
    uint32_t topo_rank[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_status_t final_st = kahn_topo_sort(
        n, adj, out_schedule->ordered_passes, topo_rank,
        out_schedule->cycle_passes, &out_schedule->cycle_pass_count);
    if (final_st != KIRA_VKSYNC_OK) {
        { ws_ret_st = final_st; goto compile_out; }
    }
    out_schedule->ordered_count = n;

    /* Sort emitted barriers by topological execution rank of dst_pass */
    for (uint32_t i = 1u; i < out_schedule->barrier_count; ++i) {
        kira_vksync_barrier2_t key = out_schedule->barriers[i];
        if (key.dst_pass >= n) {
            { ws_ret_st = KIRA_VKSYNC_ERR_INVALID_ARG; goto compile_out; }
        }
        uint32_t key_rank = topo_rank[key.dst_pass];
        uint32_t j = i;
        while (j > 0u) {
            uint32_t prev_dst = out_schedule->barriers[j - 1u].dst_pass;
            if (prev_dst >= n) {
                { ws_ret_st = KIRA_VKSYNC_ERR_INVALID_ARG; goto compile_out; }
            }
            if (topo_rank[prev_dst] <= key_rank) {
                break;
            }
            out_schedule->barriers[j] = out_schedule->barriers[j - 1u];
            j--;
        }
        out_schedule->barriers[j] = key;
    }

    /* Synthesize split barriers (SetEvent2/WaitEvents2) for non-adjacent same-queue deps */
    for (uint32_t i = 0u; i < out_schedule->barrier_count; ++i) {
        kira_vksync_barrier2_t *b = &out_schedule->barriers[i];
        if (b->src_pass != KIRA_VKSYNC_INVALID_ID &&
            b->src_pass < n &&
            b->dst_pass < n &&
            !b->is_queue_transfer &&
            topo_rank[b->dst_pass] > topo_rank[b->src_pass] &&
            out_schedule->split_barrier_count < KIRA_VKSYNC_MAX_BARRIERS &&
            (topo_rank[b->dst_pass] - topo_rank[b->src_pass]) > 1u) {
            b->is_split_barrier = true;
            b->split_event_id = out_schedule->split_barrier_count++;
        }
    }

    /* Phase 5b: Verify strict monotonic progression of explicit semaphore signals */
    {
        uint32_t sim_sem_count = 0u;

        for (uint32_t idx = 0; idx < n; ++idx) {
            const uint32_t p = out_schedule->ordered_passes[idx];
            const kira_vksync_pass_t *pass = &graph->passes[p];
            for (uint32_t si = 0; si < pass->signal_count; ++si) {
                const kira_vksync_sem_op_t *sig = &pass->signals[si];
                if (sig->sem_id == KIRA_VKSYNC_INVALID_ID) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_INVALID_ARG; goto compile_out; }
                }
                uint32_t found_idx = UINT32_MAX;
                for (uint32_t k = 0; k < sim_sem_count; ++k) {
                    if (sim_sems[k].sem_id == sig->sem_id) {
                        found_idx = k;
                        break;
                    }
                }
                if (found_idx == UINT32_MAX) {
                    if (sim_sem_count >= KIRA_VKSYNC_MAX_PASSES * KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
                        { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                    }
                    if (sem_pool != NULL) {
                        int32_t p_status = KIRA_VKSYNC_OK;
                        kira_vksync_status_t pst =
                            kira_vksync_sem_query_poison(sem_pool, sig->sem_id, &p_status);
                        if (pst != KIRA_VKSYNC_OK) {
                            { ws_ret_st = pst; goto compile_out; }
                        }
                        if (p_status != KIRA_VKSYNC_OK) {
                            { ws_ret_st = KIRA_VKSYNC_ERR_POISONED; goto compile_out; }
                        }
                        uint64_t cur_val = 0u;
                        kira_vksync_status_t qst =
                            kira_vksync_sem_query(sem_pool, sig->sem_id, &cur_val);
                        if (qst != KIRA_VKSYNC_OK) {
                            { ws_ret_st = qst; goto compile_out; }
                        }
                        if (sig->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES) {
                            { ws_ret_st = KIRA_VKSYNC_ERR_NOT_FOUND; goto compile_out; }
                        }
                        if (sig->value <= cur_val ||
                            sig->value <= sem_pool->slots[sig->sem_id].materialized_value) {
                            { ws_ret_st = KIRA_VKSYNC_ERR_NON_MONOTONIC; goto compile_out; }
                        }
                    }
                    sim_sems[sim_sem_count].sem_id = sig->sem_id;
                    sim_sems[sim_sem_count].value = sig->value;
                    sim_sem_count++;
                } else {
                    if (sig->value <= sim_sems[found_idx].value) {
                        { ws_ret_st = KIRA_VKSYNC_ERR_NON_MONOTONIC; goto compile_out; }
                    }
                    sim_sems[found_idx].value = sig->value;
                }
            }
        }
    }

    /* Phase 6: Synthesize minimal cross-queue timeline semaphore syncs */
    uint64_t queue_timeline[KIRA_VKSYNC_QUEUE_COUNT] = { 0u, 0u, 0u };
    uint64_t pass_signal_val[KIRA_VKSYNC_MAX_PASSES];
    memset(pass_signal_val, 0, sizeof(pass_signal_val));

    for (uint32_t idx = 0; idx < n; ++idx) {
        const uint32_t src = out_schedule->ordered_passes[idx];
        const kira_vksync_queue_t src_q = graph->passes[src].queue;

        bool has_cross_queue_out = false;
        for (uint32_t dst = 0; dst < n; ++dst) {
            if (adj[src][dst] && graph->passes[dst].queue != src_q) {
                has_cross_queue_out = true;
                break;
            }
        }
        if (!has_cross_queue_out) {
            continue;
        }

        if (out_schedule->queue_sem_ids[src_q] == KIRA_VKSYNC_INVALID_ID) {
            if (sem_pool != NULL) {
                uint32_t created_id = KIRA_VKSYNC_INVALID_ID;
                kira_vksync_status_t st = kira_vksync_sem_create(
                    sem_pool, 0u, kira_vksync_queue_name(src_q), &created_id);
                if (st != KIRA_VKSYNC_OK) {
                    { ws_ret_st = st; goto compile_out; }
                }
                out_schedule->queue_sem_ids[src_q] = created_id;
            } else {
                out_schedule->queue_sem_ids[src_q] = 0x80000000u + (uint32_t)src_q;
            }
        }

        queue_timeline[src_q]++;
        pass_signal_val[src] = queue_timeline[src_q];
    }

    for (uint32_t idx = 0; idx < n; ++idx) {
        const uint32_t dst = out_schedule->ordered_passes[idx];
        const kira_vksync_queue_t dst_q = graph->passes[dst].queue;

        for (uint32_t sq = 0; sq < KIRA_VKSYNC_QUEUE_COUNT; ++sq) {
            if ((kira_vksync_queue_t)sq == dst_q) {
                continue;
            }
            uint32_t best_src = KIRA_VKSYNC_INVALID_ID;
            uint64_t max_val = 0u;
            kira_vksync_stage2_t merged_dst_stage = KIRA_VKSYNC_STAGE2_NONE;
            kira_vksync_stage2_t best_src_stage = KIRA_VKSYNC_STAGE2_NONE;

            for (uint32_t src = 0; src < n; ++src) {
                if (adj[src][dst] && graph->passes[src].queue == (kira_vksync_queue_t)sq) {
                    merged_dst_stage |= edge_dst_stage[src][dst];
                    if (pass_signal_val[src] > max_val) {
                        max_val = pass_signal_val[src];
                        best_src = src;
                        best_src_stage = edge_src_stage[src][dst];
                    }
                }
            }

            if (best_src != KIRA_VKSYNC_INVALID_ID) {
                if (out_schedule->queue_sync_count >= KIRA_VKSYNC_MAX_SEM_TRANSFERS) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                }
                kira_vksync_queue_sync_t *qs =
                    &out_schedule->queue_syncs[out_schedule->queue_sync_count++];
                qs->src_pass = best_src;
                qs->dst_pass = dst;
                qs->src_queue = (kira_vksync_queue_t)sq;
                qs->dst_queue = dst_q;
                qs->sem_id = out_schedule->queue_sem_ids[sq];
                qs->signal_value = max_val;
                qs->src_stage_mask = best_src_stage;
                qs->dst_stage_mask = merged_dst_stage;
            }
        }
    }

    vksync_compute_schedule_sha256(out_schedule, out_schedule->schedule_sha256);
    { ws_ret_st = KIRA_VKSYNC_OK; goto compile_out; }
compile_out:
    #undef adj
    #undef edge_src_stage
    #undef edge_dst_stage
    #undef trackers
    #undef sim_sems
    if (ws_ret_st != KIRA_VKSYNC_OK && sem_pool != NULL) {
        for (uint32_t q = 0; q < KIRA_VKSYNC_QUEUE_COUNT; ++q) {
            if (out_schedule->queue_sem_ids[q] != KIRA_VKSYNC_INVALID_ID) {
                (void)kira_vksync_sem_destroy(sem_pool, out_schedule->queue_sem_ids[q]);
                out_schedule->queue_sem_ids[q] = KIRA_VKSYNC_INVALID_ID;
            }
        }
    }
    kira_huge_free(&ws_buf);
    return ws_ret_st;
}

/*
 * Contract: vksync_barrier_validate
 *   requires:   graph != NULL && b != NULL.
 *   ensures:    validates barrier pass/resource IDs, queue families, transfer flag,
 *               VK_PIPELINE_STAGE_2 / VK_ACCESS_2 masks, hazard enum, and image layouts.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static kira_vksync_status_t vksync_barrier_validate(
    const kira_vksync_graph_t *graph,
    const kira_vksync_barrier2_t *b) {
    if (graph == NULL || b == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (b->dst_pass >= graph->pass_count ||
        (b->src_pass != KIRA_VKSYNC_INVALID_ID && b->src_pass >= graph->pass_count) ||
        b->resource_id >= graph->resource_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if ((uint32_t)b->src_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT ||
        (uint32_t)b->dst_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (b->is_queue_transfer != (b->src_queue != b->dst_queue)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (b->dst_queue != graph->passes[b->dst_pass].queue ||
        (b->src_pass != KIRA_VKSYNC_INVALID_ID &&
         b->src_queue != graph->passes[b->src_pass].queue)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((uint32_t)b->hazard > (uint32_t)KIRA_VKSYNC_HAZARD_LAYOUT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (!kira_vksync_stage_valid_for_queue(b->src_queue, b->src_stage_mask) ||
        !kira_vksync_stage_valid_for_queue(b->dst_queue, b->dst_stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (!vksync_access_valid_for_usage(KIRA_VKSYNC_USAGE_READ_WRITE, b->src_access_mask) ||
        !vksync_access_valid_for_usage(KIRA_VKSYNC_USAGE_READ_WRITE, b->dst_access_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->resources[b->resource_id].type == KIRA_VKSYNC_RES_IMAGE) {
        if ((uint32_t)b->old_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC ||
            (uint32_t)b->new_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
    }
    if (b->is_split_barrier &&
        (b->is_queue_transfer ||
         b->src_pass == KIRA_VKSYNC_INVALID_ID ||
         b->src_pass == b->dst_pass ||
         b->split_event_id >= KIRA_VKSYNC_MAX_BARRIERS)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_schedule_execute
 *   requires:   graph != NULL && schedule != NULL && sem_pool != NULL.
 *   ensures:    validates pass/barrier/queue-sync bounds, schedule_sha256 digest,
 *               full ordered_passes permutation, semaphore existence/poison, wait
 *               satisfaction, and strict monotonic signal progression in a zero-mutation
 *               pre-validation phase before signaling any semaphore in sem_pool;
 *               fails closed with zero partial mutation on any pre-validation error.
 *   terminates: always, bounded by O(ordered_count * (waits + signals + queue_syncs^2)).
 *   effects:    signals timeline semaphores in sem_pool iff pre-validation succeeds.
 */
kira_vksync_status_t kira_vksync_schedule_execute(
    const kira_vksync_graph_t *graph,
    const kira_vksync_schedule_t *schedule,
    kira_vksync_sem_pool_t *sem_pool) {
    if (graph == NULL || schedule == NULL || sem_pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES ||
        schedule->ordered_count > KIRA_VKSYNC_MAX_PASSES ||
        schedule->barrier_count > KIRA_VKSYNC_MAX_BARRIERS ||
        schedule->queue_sync_count > KIRA_VKSYNC_MAX_SEM_TRANSFERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (schedule->ordered_count != graph->pass_count) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (!kira_vksync_schedule_verify_digest(schedule)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    for (uint32_t bi = 0; bi < schedule->barrier_count; ++bi) {
        kira_vksync_status_t bst = vksync_barrier_validate(graph, &schedule->barriers[bi]);
        if (bst != KIRA_VKSYNC_OK) {
            return bst;
        }
    }

    for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
        const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
        if (qs->src_pass >= graph->pass_count || qs->dst_pass >= graph->pass_count) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        if ((uint32_t)qs->src_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT ||
            (uint32_t)qs->dst_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT ||
            qs->src_queue == qs->dst_queue ||
            qs->src_queue != graph->passes[qs->src_pass].queue ||
            qs->dst_queue != graph->passes[qs->dst_pass].queue ||
            qs->sem_id == KIRA_VKSYNC_INVALID_ID) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (!kira_vksync_stage_valid_for_queue(qs->src_queue, qs->src_stage_mask) ||
            !kira_vksync_stage_valid_for_queue(qs->dst_queue, qs->dst_stage_mask)) {
            return KIRA_VKSYNC_ERR_INVALID_STAGE;
        }
        if (qs->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !sem_pool->slots[qs->sem_id].active) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        if (sem_pool->slots[qs->sem_id].poison_status != KIRA_VKSYNC_OK) {
            return KIRA_VKSYNC_ERR_POISONED;
        }
    }

    /* Fail-closed zero-mutation pre-validation: verify full pass permutation,
     * semaphore liveness/poison, wait satisfaction, and monotonic signals
     * before mutating any semaphore in sem_pool. */
    bool executed[KIRA_VKSYNC_MAX_PASSES];
    memset(executed, 0, sizeof(executed));
    uint64_t sim_val[KIRA_VKSYNC_MAX_SEMAPHORES];
    for (uint32_t si = 0; si < KIRA_VKSYNC_MAX_SEMAPHORES; ++si) {
        sim_val[si] = sem_pool->slots[si].value;
    }

    for (uint32_t i = 0; i < schedule->ordered_count; ++i) {
        const uint32_t p = schedule->ordered_passes[i];
        if (p >= graph->pass_count) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        if (executed[p]) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        executed[p] = true;

        const kira_vksync_pass_t *pass = &graph->passes[p];
        if ((uint32_t)pass->queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (pass->wait_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS ||
            pass->signal_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }

        for (uint32_t wi = 0; wi < pass->wait_count; ++wi) {
            const kira_vksync_sem_op_t *w = &pass->waits[wi];
            if (!kira_vksync_stage_valid_for_queue(pass->queue, w->stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
            if (w->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !sem_pool->slots[w->sem_id].active) {
                return KIRA_VKSYNC_ERR_NOT_FOUND;
            }
            if (sem_pool->slots[w->sem_id].poison_status != KIRA_VKSYNC_OK) {
                return KIRA_VKSYNC_ERR_POISONED;
            }
            if (sim_val[w->sem_id] < w->value) {
                return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            }
        }

        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->dst_pass == p) {
                if (sim_val[qs->sem_id] < qs->signal_value) {
                    return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
                }
            }
        }

        for (uint32_t si = 0; si < pass->signal_count; ++si) {
            const kira_vksync_sem_op_t *s = &pass->signals[si];
            if (!kira_vksync_stage_valid_for_queue(pass->queue, s->stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
            if (s->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !sem_pool->slots[s->sem_id].active) {
                return KIRA_VKSYNC_ERR_NOT_FOUND;
            }
            if (sem_pool->slots[s->sem_id].poison_status != KIRA_VKSYNC_OK) {
                return KIRA_VKSYNC_ERR_POISONED;
            }
            if (s->value <= sim_val[s->sem_id] ||
                s->value <= sem_pool->slots[s->sem_id].materialized_value) {
                return KIRA_VKSYNC_ERR_NON_MONOTONIC;
            }
            sim_val[s->sem_id] = s->value;
        }

        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->src_pass != p) {
                continue;
            }
            bool already_signaled = false;
            for (uint32_t qj = 0; qj < qi; ++qj) {
                const kira_vksync_queue_sync_t *prev = &schedule->queue_syncs[qj];
                if (prev->src_pass == p &&
                    prev->sem_id == qs->sem_id &&
                    prev->signal_value >= qs->signal_value) {
                    already_signaled = true;
                    break;
                }
            }
            if (!already_signaled) {
                if (qs->signal_value <= sim_val[qs->sem_id] ||
                    qs->signal_value <= sem_pool->slots[qs->sem_id].materialized_value) {
                    return KIRA_VKSYNC_ERR_NON_MONOTONIC;
                }
                sim_val[qs->sem_id] = qs->signal_value;
            }
        }
    }

    /* Commit phase: all pre-validation checks succeeded. */
    for (uint32_t i = 0; i < schedule->ordered_count; ++i) {
        const uint32_t p = schedule->ordered_passes[i];
        const kira_vksync_pass_t *pass = &graph->passes[p];

        for (uint32_t wi = 0; wi < pass->wait_count; ++wi) {
            const kira_vksync_sem_op_t *w = &pass->waits[wi];
            int32_t p_status = KIRA_VKSYNC_OK;
            kira_vksync_status_t pst = kira_vksync_sem_query_poison(sem_pool, w->sem_id, &p_status);
            if (pst != KIRA_VKSYNC_OK) {
                return pst;
            }
            if (p_status != KIRA_VKSYNC_OK) {
                return KIRA_VKSYNC_ERR_POISONED;
            }
            if (!kira_vksync_sem_is_signaled(sem_pool, w->sem_id, w->value)) {
                return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            }
        }

        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->dst_pass == p) {
                int32_t p_status = KIRA_VKSYNC_OK;
                kira_vksync_status_t pst = kira_vksync_sem_query_poison(sem_pool, qs->sem_id, &p_status);
                if (pst != KIRA_VKSYNC_OK) {
                    return pst;
                }
                if (p_status != KIRA_VKSYNC_OK) {
                    return KIRA_VKSYNC_ERR_POISONED;
                }
                if (!kira_vksync_sem_is_signaled(sem_pool, qs->sem_id, qs->signal_value)) {
                    return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
                }
            }
        }

        for (uint32_t si = 0; si < pass->signal_count; ++si) {
            const kira_vksync_sem_op_t *s = &pass->signals[si];
            kira_vksync_status_t st = kira_vksync_sem_signal(sem_pool, s->sem_id, s->value);
            if (st != KIRA_VKSYNC_OK) {
                return st;
            }
        }

        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->src_pass != p) {
                continue;
            }
            bool already_signaled = false;
            for (uint32_t qj = 0; qj < qi; ++qj) {
                const kira_vksync_queue_sync_t *prev = &schedule->queue_syncs[qj];
                if (prev->src_pass == p &&
                    prev->sem_id == qs->sem_id &&
                    prev->signal_value >= qs->signal_value) {
                    already_signaled = true;
                    break;
                }
            }
            if (!already_signaled) {
                kira_vksync_status_t st =
                    kira_vksync_sem_signal(sem_pool, qs->sem_id, qs->signal_value);
                if (st != KIRA_VKSYNC_OK) {
                    return st;
                }
            }
        }
    }

    return KIRA_VKSYNC_OK;
}

/* =========================================================================
 * 0-Float INT8 Pressure & Anomaly Guards
 * ========================================================================= */

/*
 * Contract: vksync_pool_pressure_i8
 *   requires:   none (fail-closed 127 on NULL, corrupted pool, or any poisoned slot).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0..126] for
 *               healthy pools using overflow-safe 64-bit math; returns sentinel 127
 *               strictly on NULL, out-of-range active_count, or poisoned slot.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_SEMAPHORES) steps.
 *   effects:    none (pure).
 */
static int8_t vksync_pool_pressure_i8(const kira_vksync_sem_pool_t *pool) {
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return 127;
    }
    for (uint32_t i = 0u; i < KIRA_VKSYNC_MAX_SEMAPHORES; ++i) {
        if (pool->slots[i].active && pool->slots[i].poison_status != KIRA_VKSYNC_OK) {
            return 127;
        }
    }
    uint64_t sat_q7 = ((uint64_t)pool->active_count * 95ULL) /
                      (uint64_t)KIRA_VKSYNC_MAX_SEMAPHORES;
    return (sat_q7 > 126ULL) ? (int8_t)126 : (int8_t)sat_q7;
}

/*
 * Contract: vksync_schedule_anomaly_i8
 *   requires:   none (fail-closed 127 on NULL, cycle deadlock, stale pass count, or bounds error).
 *   ensures:    returns deterministic 0-float INT8 Q7 anomaly score in [0..126] for valid
 *               compiled render-graph schedules using overflow-safe 64-bit math; returns
 *               sentinel 127 strictly on invalid, cyclic, or out-of-bounds input.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t vksync_schedule_anomaly_i8(const kira_vksync_graph_t *graph,
                                         const kira_vksync_schedule_t *sched) {
    if (graph == NULL || sched == NULL ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        sched->ordered_count > KIRA_VKSYNC_MAX_PASSES ||
        sched->ordered_count > graph->pass_count ||
        sched->barrier_count > KIRA_VKSYNC_MAX_BARRIERS ||
        sched->queue_sync_count > KIRA_VKSYNC_MAX_SEM_TRANSFERS ||
        sched->cycle_pass_count > 0u) {
        return 127;
    }
    uint64_t pass_q7 = ((uint64_t)sched->ordered_count * 40ULL) /
                       (uint64_t)KIRA_VKSYNC_MAX_PASSES;
    uint64_t bar_q7 = ((uint64_t)sched->barrier_count * 55ULL) /
                      (uint64_t)KIRA_VKSYNC_MAX_BARRIERS;
    uint64_t qs_q7 = ((uint64_t)sched->queue_sync_count * 31ULL) /
                     (uint64_t)KIRA_VKSYNC_MAX_SEM_TRANSFERS;
    uint64_t total = pass_q7 + bar_q7 + qs_q7;
    return (total > 126ULL) ? (int8_t)126 : (int8_t)total;
}

/*
 * Contract: vksync_wait_all_validate_contract
 *   requires:   pool != NULL; if count > 0, sem_ids != NULL && wait_values != NULL.
 *   ensures:    enforces strict ascending sem_id lock order (AB-BA/duplicate prevention),
 *               rejects inactive/poisoned slots and saturated UINT64_MAX targets when
 *               unsignaled, and computes a 0-float INT8 readiness score [0, 127] plus
 *               maximum remaining 64-bit timeline delta.
 *   terminates: always, in O(count) steps.
 *   effects:    writes *out_readiness_i8 and *out_max_delta if non-NULL.
 */
static kira_vksync_status_t vksync_wait_all_validate_contract(
    const kira_vksync_sem_pool_t *pool,
    const uint32_t *sem_ids,
    const uint64_t *wait_values,
    size_t count,
    int8_t *out_readiness_i8,
    uint64_t *out_max_delta) {
    if (out_readiness_i8 != NULL) {
        *out_readiness_i8 = 0;
    }
    if (out_max_delta != NULL) {
        *out_max_delta = 0ULL;
    }
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (count == 0u) {
        if (out_readiness_i8 != NULL) {
            *out_readiness_i8 = 127;
        }
        return KIRA_VKSYNC_OK;
    }
    if (sem_ids == NULL || wait_values == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    size_t ready = 0u;
    uint64_t max_rem = 0ULL;

    for (size_t i = 0u; i < count; ++i) {
        const uint32_t id = sem_ids[i];
        if (i > 0u && id <= sem_ids[i - 1u]) {
            return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
        }
        if (id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[id].active) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        const kira_vksync_sem_t *sem = &pool->slots[id];
        if (sem->poison_status != KIRA_VKSYNC_OK) {
            return KIRA_VKSYNC_ERR_POISONED;
        }
        const uint64_t target = wait_values[i];
        const uint64_t cur = sem->value;
        if (target == UINT64_MAX && cur < UINT64_MAX) {
            return KIRA_VKSYNC_ERR_NON_MONOTONIC;
        }
        if (cur >= target) {
            ready++;
        } else {
            const uint64_t rem = target - cur;
            if (rem > max_rem) {
                max_rem = rem;
            }
        }
    }

    if (out_max_delta != NULL) {
        *out_max_delta = max_rem;
    }
    if (out_readiness_i8 != NULL) {
        if (ready == count) {
            *out_readiness_i8 = 127;
        } else {
            uint64_t scaled = ((uint64_t)ready * 127ULL) / (uint64_t)count;
            *out_readiness_i8 = (scaled >= 127ULL) ? (int8_t)126 : (int8_t)scaled;
        }
    }
    return (ready == count) ? KIRA_VKSYNC_OK : KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
}

/* =========================================================================
 * Per-Queue Atomic Stage/Access Masks, 2 MiB HugePage Growable Barrier Arena,
 * 0-Float INT8 Barrier Cost Guard & SHA-256 Contract Digest Ring
 * ========================================================================= */

#define KIRA_VKSYNC_BARRIER_REC_ALIGN    64u
#define KIRA_VKSYNC_DIGEST_RING_CAP      64u
#define KIRA_VKSYNC_DIGEST_RING_MASK     (KIRA_VKSYNC_DIGEST_RING_CAP - 1u)
#define KIRA_VKSYNC_ARENA_MAX_SLAB_COUNT 4096u

typedef struct {
    uint64_t stage_mask[KIRA_VKSYNC_QUEUE_COUNT];
    uint64_t access_mask[KIRA_VKSYNC_QUEUE_COUNT];
    uint64_t transition_count[KIRA_VKSYNC_QUEUE_COUNT];
} vksync_queue_masks_t;

typedef struct {
    uint64_t seq;
    uint64_t src_stage_mask;
    uint64_t dst_stage_mask;
    uint64_t src_access_mask;
    uint64_t dst_access_mask;
    uint32_t res_id;
    uint32_t src_queue;
    uint32_t dst_queue;
    uint32_t flags;
    int8_t   cost_i8;
    uint8_t  reserved[7];
} vksync_barrier_rec_t;

_Static_assert(sizeof(vksync_barrier_rec_t) == 64u,
               "vksync_barrier_rec_t must be exactly 64 bytes");

typedef struct vksync_barrier_slab {
    kira_huge_buf_t             buf;
    size_t                      data_offset;
    size_t                      capacity_recs;
    size_t                      used_recs;
    struct vksync_barrier_slab *next;
} vksync_barrier_slab_t;

typedef struct {
    vksync_barrier_slab_t *head;
    vksync_barrier_slab_t *tail;
    uint64_t               total_recs;
    size_t                 total_mapped_bytes;
    size_t                 slab_count;
    size_t                 next_slab_bytes;
    vksync_queue_masks_t   queue_masks;
} vksync_barrier_arena_t;

typedef struct {
    uint64_t seq;
    uint64_t stage_mask;
    uint64_t access_mask;
    uint32_t queue_id;
    uint32_t barrier_count;
    int8_t   cost_i8;
    uint8_t  valid;
    uint8_t  reserved[6];
    uint8_t  prev_digest[KIRA_VKSYNC_SHA256_SIZE];
    uint8_t  digest[KIRA_VKSYNC_SHA256_SIZE];
} vksync_digest_entry_t;

typedef struct {
    vksync_digest_entry_t entries[KIRA_VKSYNC_DIGEST_RING_CAP];
    uint64_t              next_seq;
    uint32_t              write_idx;
    uint32_t              valid_count;
    uint8_t               last_digest[KIRA_VKSYNC_SHA256_SIZE];
} vksync_digest_ring_t;

_Static_assert(sizeof(vksync_digest_ring_t) < 16384u,
               "vksync_digest_ring_t must stay < 16 KiB for safe stack frames");

/*
 * Contract: vksync_queue_masks_reset
 *   requires:   qm != NULL (no-op if NULL).
 *   ensures:    atomically clears per-queue stage, access, and transition counters.
 *   terminates: always (O(KIRA_VKSYNC_QUEUE_COUNT)).
 *   effects:    mutates *qm via release stores.
 */
static void vksync_queue_masks_reset(vksync_queue_masks_t *qm) {
    if (qm == NULL) {
        return;
    }
    for (uint32_t q = 0u; q < KIRA_VKSYNC_QUEUE_COUNT; ++q) {
        __atomic_store_n(&qm->stage_mask[q], 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&qm->access_mask[q], 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&qm->transition_count[q], 0ULL, __ATOMIC_RELEASE);
    }
}

/*
 * Contract: vksync_queue_masks_record
 *   requires:   qm != NULL, queue < KIRA_VKSYNC_QUEUE_COUNT, stage_mask valid for queue,
 *               access_mask containing only defined VK_ACCESS_2 bits.
 *   ensures:    lock-free atomic OR of stage_mask and access_mask into queue's mask
 *               slot and atomic increment of transition_count; returns false fail-closed
 *               on NULL, invalid queue, invalid stage mask, or invalid access mask bits.
 *   terminates: always (O(1) lock-free atomics).
 *   effects:    atomically updates qm->stage_mask[queue], access_mask[queue], transition_count[queue].
 */
static bool vksync_queue_masks_record(vksync_queue_masks_t *qm,
                                      kira_vksync_queue_t queue,
                                      kira_vksync_stage2_t stage_mask,
                                      kira_vksync_access2_t access_mask) {
    if (qm == NULL || (uint32_t)queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return false;
    }
    if (!kira_vksync_stage_valid_for_queue(queue, stage_mask) ||
        !vksync_access_valid_for_usage(KIRA_VKSYNC_USAGE_READ_WRITE, access_mask)) {
        return false;
    }
    const uint32_t qi = (uint32_t)queue;
    (void)__atomic_fetch_or(&qm->stage_mask[qi], (uint64_t)stage_mask, __ATOMIC_ACQ_REL);
    (void)__atomic_fetch_or(&qm->access_mask[qi], (uint64_t)access_mask, __ATOMIC_ACQ_REL);
    (void)__atomic_fetch_add(&qm->transition_count[qi], 1ULL, __ATOMIC_ACQ_REL);
    return true;
}

/*
 * Contract: vksync_queue_masks_snapshot
 *   requires:   qm != NULL, queue < KIRA_VKSYNC_QUEUE_COUNT.
 *   ensures:    reads per-queue stage_mask, access_mask, and transition_count via
 *               acquire loads into non-NULL output pointers; returns false fail-closed
 *               on NULL qm or out-of-range queue.
 *   terminates: always (O(1) lock-free atomics).
 *   effects:    writes non-NULL output pointers.
 */
static bool vksync_queue_masks_snapshot(const vksync_queue_masks_t *qm,
                                        kira_vksync_queue_t queue,
                                        uint64_t *out_stage,
                                        uint64_t *out_access,
                                        uint64_t *out_count) {
    if (qm == NULL || (uint32_t)queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return false;
    }
    const uint32_t qi = (uint32_t)queue;
    if (out_stage != NULL) {
        *out_stage = __atomic_load_n(&qm->stage_mask[qi], __ATOMIC_ACQUIRE);
    }
    if (out_access != NULL) {
        *out_access = __atomic_load_n(&qm->access_mask[qi], __ATOMIC_ACQUIRE);
    }
    if (out_count != NULL) {
        *out_count = __atomic_load_n(&qm->transition_count[qi], __ATOMIC_ACQUIRE);
    }
    return true;
}

/*
 * Contract: vksync_barrier_cost_i8
 *   requires:   none (fail-closed 127 on NULL barrier, invalid queue, or invalid stage/access).
 *   ensures:    returns deterministic 0-float INT8 barrier transition cost in [0, 126]
 *               reflecting cross-queue ownership transfer, ALL_COMMANDS stalls, broad
 *               memory access, layout transition, non-split full barriers, and hazard
 *               class; returns 127 exclusively on validation failure.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t vksync_barrier_cost_i8(const kira_vksync_barrier2_t *b,
                                     kira_vksync_queue_t src_q,
                                     kira_vksync_queue_t dst_q) {
    if (b == NULL) {
        return 127;
    }
    if ((uint32_t)src_q >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT ||
        (uint32_t)dst_q >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return 127;
    }
    if (!kira_vksync_stage_valid_for_queue(src_q, b->src_stage_mask) ||
        !kira_vksync_stage_valid_for_queue(dst_q, b->dst_stage_mask)) {
        return 127;
    }
    if (!vksync_access_valid_for_usage(KIRA_VKSYNC_USAGE_READ_WRITE, b->src_access_mask) ||
        !vksync_access_valid_for_usage(KIRA_VKSYNC_USAGE_READ_WRITE, b->dst_access_mask)) {
        return 127;
    }

    uint32_t cost = 8u;
    if (src_q != dst_q) {
        cost += 36u;
    }
    if (((b->src_stage_mask | b->dst_stage_mask) & KIRA_VKSYNC_STAGE2_ALL_COMMANDS) != 0ULL) {
        cost += 28u;
    }
    const kira_vksync_access2_t broad_mem =
        KIRA_VKSYNC_ACCESS2_MEMORY_READ | KIRA_VKSYNC_ACCESS2_MEMORY_WRITE;
    if (((b->src_access_mask | b->dst_access_mask) & broad_mem) != 0ULL) {
        cost += 18u;
    }
    if (b->old_layout != b->new_layout) {
        cost += 16u;
    }
    if (!b->is_split_barrier) {
        cost += 10u;
    }
    if (b->hazard == KIRA_VKSYNC_HAZARD_RAW || b->hazard == KIRA_VKSYNC_HAZARD_WAW) {
        cost += 10u;
    } else if (b->hazard == KIRA_VKSYNC_HAZARD_LAYOUT) {
        cost += 6u;
    } else if (b->hazard == KIRA_VKSYNC_HAZARD_WAR) {
        cost += 4u;
    }
    return (cost > 126u) ? (int8_t)126 : (int8_t)cost;
}

/*
 * Contract: vksync_hazard_pressure_i8
 *   requires:   max_barriers > 0, barrier_count <= max_barriers,
 *               high_cost_count <= barrier_count, xq_count <= barrier_count.
 *   ensures:    returns deterministic 0-float INT8 hazard-pressure score in [0, 126]
 *               reflecting barrier saturation, high-cost ratio, cross-queue ownership
 *               transfer ratio, and coalescing relief; returns 127 fail-closed on
 *               invalid counts or saturation overflow.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t vksync_hazard_pressure_i8(uint32_t barrier_count,
                                        uint32_t max_barriers,
                                        uint32_t high_cost_count,
                                        uint32_t xq_count,
                                        uint32_t coalesced_count) {
    if (max_barriers == 0u ||
        barrier_count > max_barriers ||
        high_cost_count > barrier_count ||
        xq_count > barrier_count) {
        return 127;
    }
    if (barrier_count == 0u) {
        return 0;
    }

    /* Fixed-point integer ratios scaled to [0, 64], [0, 32], [0, 24] */
    const uint64_t fill_term = ((uint64_t)barrier_count * 64ULL) / (uint64_t)max_barriers;
    const uint64_t heavy_term = ((uint64_t)high_cost_count * 32ULL) / (uint64_t)barrier_count;
    const uint64_t xq_term = ((uint64_t)xq_count * 24ULL) / (uint64_t)barrier_count;
    const uint64_t raw_score = fill_term + heavy_term + xq_term;

    /* Coalescing relief bounded to [0, 16] */
    const uint64_t denom = (uint64_t)barrier_count + (uint64_t)coalesced_count;
    const uint64_t relief = (coalesced_count > 0u && denom > 0u)
                                ? (((uint64_t)coalesced_count * 16ULL) / denom)
                                : 0ULL;
    const uint64_t pressure = (raw_score > relief) ? (raw_score - relief) : 0ULL;
    return (pressure > 126ULL) ? (int8_t)126 : (int8_t)pressure;
}

/*
 * Contract: vksync_barrier_arena_grow
 *   requires:   arena != NULL && min_bytes >= KIRA_HUGEPAGE_SIZE.
 *   ensures:    allocates and chains a new 2 MiB HugePage-aligned slab (>= min_bytes,
 *               no 4 MiB cap) holding 64-byte aligned vksync_barrier_rec_t entries.
 *   terminates: always (O(1) mmap/alloc).
 *   effects:    allocates HugePage slab and updates arena->head/tail/slab_count/total_mapped_bytes.
 */
static kira_vksync_status_t vksync_barrier_arena_grow(vksync_barrier_arena_t *arena,
                                                      size_t min_bytes) {
    if (arena == NULL || arena->slab_count >= KIRA_VKSYNC_ARENA_MAX_SLAB_COUNT) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    size_t req = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    size_t slab_bytes = kira_huge_align_up(req, KIRA_HUGEPAGE_SIZE);
    if (slab_bytes == 0u ||
        slab_bytes > SIZE_MAX - arena->total_mapped_bytes) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc_tier(slab_bytes, KIRA_HUGE_TIER_2M, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, slab_bytes)) {
        kira_huge_free(&buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    const size_t hdr_sz = kira_huge_align_up(sizeof(vksync_barrier_slab_t),
                                             KIRA_VKSYNC_BARRIER_REC_ALIGN);
    const size_t eff_bytes = (buf.mapped_len > 0u) ? buf.mapped_len : slab_bytes;
    if ((buf.mapped_len > 0u &&
         (!kira_huge_truss_is_aligned(buf.ptr, KIRA_HUGEPAGE_SIZE) ||
          (buf.mapped_len & (KIRA_HUGEPAGE_SIZE - 1u)) != 0u)) ||
        !kira_huge_truss_is_aligned(buf.ptr, KIRA_VKSYNC_BARRIER_REC_ALIGN) ||
        hdr_sz == 0u || eff_bytes <= hdr_sz ||
        eff_bytes > SIZE_MAX - arena->total_mapped_bytes ||
        (eff_bytes - hdr_sz) < sizeof(vksync_barrier_rec_t)) {
        kira_huge_free(&buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    vksync_barrier_slab_t *slab = (vksync_barrier_slab_t *)buf.ptr;
    slab->buf = buf;
    slab->data_offset = hdr_sz;
    slab->capacity_recs = (eff_bytes - hdr_sz) / sizeof(vksync_barrier_rec_t);
    slab->used_recs = 0u;
    slab->next = NULL;

    if (arena->tail != NULL) {
        arena->tail->next = slab;
        arena->tail = slab;
    } else {
        arena->head = slab;
        arena->tail = slab;
    }
    arena->slab_count++;
    arena->total_mapped_bytes += eff_bytes;
    if (slab_bytes <= SIZE_MAX / 2u) {
        const size_t doubled = slab_bytes * 2u;
        if (doubled > arena->next_slab_bytes) {
            arena->next_slab_bytes = doubled;
        }
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_barrier_arena_init
 *   requires:   arena != NULL.
 *   ensures:    zero-initializes arena and preallocates initial 2 MiB HugePage slab.
 *   terminates: always (O(1)).
 *   effects:    allocates initial 2 MiB slab and initializes *arena.
 */
static kira_vksync_status_t vksync_barrier_arena_init(vksync_barrier_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(arena, 0, sizeof(*arena));
    vksync_queue_masks_reset(&arena->queue_masks);
    arena->next_slab_bytes = KIRA_HUGEPAGE_SIZE;
    return vksync_barrier_arena_grow(arena, KIRA_HUGEPAGE_SIZE);
}

/*
 * Contract: vksync_barrier_arena_destroy
 *   requires:   arena != NULL (no-op if NULL).
 *   ensures:    frees all chained HugePage slabs and zeroes *arena.
 *   terminates: always (O(slab_count)).
 *   effects:    frees slab mappings and zeroes *arena.
 */
static void vksync_barrier_arena_destroy(vksync_barrier_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    vksync_barrier_slab_t *cur = arena->head;
    size_t guard = 0u;
    while (cur != NULL && guard < KIRA_VKSYNC_ARENA_MAX_SLAB_COUNT) {
        vksync_barrier_slab_t *next = cur->next;
        kira_huge_buf_t buf = cur->buf;
        kira_huge_free(&buf);
        cur = next;
        guard++;
    }
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: vksync_barrier_arena_append
 *   requires:   arena != NULL && b != NULL; src_q, dst_q valid queues.
 *   ensures:    validates barrier via 0-float INT8 cost guard (rejects cost == 127),
 *               grows chained 2 MiB HugePage slab arena if tail is full (no 4 MiB cap),
 *               writes 64-byte aligned barrier record, and updates per-queue atomic masks.
 *   terminates: always (amortized O(1)).
 *   effects:    may allocate new HugePage slab; mutates arena records, counters, queue_masks,
 *               and *out_cost_i8 when non-NULL.
 */
static kira_vksync_status_t vksync_barrier_arena_append(
    vksync_barrier_arena_t *arena,
    const kira_vksync_barrier2_t *b,
    kira_vksync_queue_t src_q,
    kira_vksync_queue_t dst_q,
    int8_t *out_cost_i8) {
    if (out_cost_i8 != NULL) {
        *out_cost_i8 = 127;
    }
    if (arena == NULL || b == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (arena->total_recs == UINT64_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const int8_t cost = vksync_barrier_cost_i8(b, src_q, dst_q);
    if (cost == 127) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (arena->tail == NULL || arena->tail->used_recs >= arena->tail->capacity_recs) {
        const size_t grow_sz = (arena->next_slab_bytes >= KIRA_HUGEPAGE_SIZE)
                                   ? arena->next_slab_bytes
                                   : KIRA_HUGEPAGE_SIZE;
        kira_vksync_status_t gst = vksync_barrier_arena_grow(arena, grow_sz);
        if (gst != KIRA_VKSYNC_OK) {
            return gst;
        }
    }

    vksync_barrier_slab_t *slab = arena->tail;
    uint8_t *base = (uint8_t *)slab->buf.ptr + slab->data_offset;
    vksync_barrier_rec_t *recs = (vksync_barrier_rec_t *)base;
    vksync_barrier_rec_t *rec = &recs[slab->used_recs];

    rec->seq = arena->total_recs + 1ULL;
    rec->src_stage_mask = (uint64_t)b->src_stage_mask;
    rec->dst_stage_mask = (uint64_t)b->dst_stage_mask;
    rec->src_access_mask = (uint64_t)b->src_access_mask;
    rec->dst_access_mask = (uint64_t)b->dst_access_mask;
    rec->res_id = b->resource_id;
    rec->src_queue = (uint32_t)src_q;
    rec->dst_queue = (uint32_t)dst_q;
    rec->flags = ((uint32_t)b->hazard & 0xFFu) |
                 ((b->old_layout != b->new_layout) ? (1u << 8) : 0u) |
                 (b->is_split_barrier ? (1u << 9) : 0u);
    rec->cost_i8 = cost;
    memset(rec->reserved, 0, sizeof(rec->reserved));

    slab->used_recs++;
    arena->total_recs++;
    (void)vksync_queue_masks_record(&arena->queue_masks, src_q,
                                    b->src_stage_mask, b->src_access_mask);
    (void)vksync_queue_masks_record(&arena->queue_masks, dst_q,
                                    b->dst_stage_mask, b->dst_access_mask);

    if (out_cost_i8 != NULL) {
        *out_cost_i8 = cost;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_barrier_arena_get
 *   requires:   arena != NULL && out_rec != NULL.
 *   ensures:    copies the index-th 64-byte barrier record (0-based) into *out_rec,
 *               or returns NOT_FOUND if index >= arena->total_recs.
 *   terminates: always (O(slab_count)).
 *   effects:    writes *out_rec on OK.
 */
static kira_vksync_status_t vksync_barrier_arena_get(const vksync_barrier_arena_t *arena,
                                                     uint64_t index,
                                                     vksync_barrier_rec_t *out_rec) {
    if (arena == NULL || out_rec == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (index >= arena->total_recs) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    uint64_t rem = index;
    const vksync_barrier_slab_t *cur = arena->head;
    size_t guard = 0u;
    while (cur != NULL && guard < KIRA_VKSYNC_ARENA_MAX_SLAB_COUNT) {
        if (cur->buf.ptr == NULL || cur->used_recs > cur->capacity_recs) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        if (rem < (uint64_t)cur->used_recs) {
            const uint8_t *base = (const uint8_t *)cur->buf.ptr + cur->data_offset;
            const vksync_barrier_rec_t *recs = (const vksync_barrier_rec_t *)base;
            *out_rec = recs[rem];
            return KIRA_VKSYNC_OK;
        }
        rem -= (uint64_t)cur->used_recs;
        cur = cur->next;
        guard++;
    }
    return KIRA_VKSYNC_ERR_NOT_FOUND;
}

/*
 * Contract: vksync_digest_entry_hash
 *   requires:   entry != NULL && out_digest != NULL (32 writable bytes).
 *   ensures:    computes domain-separated FIPS 180-4 SHA-256 digest over entry's
 *               prev_digest and little-endian metadata fields.
 *   terminates: always (constant-time).
 *   effects:    writes out_digest[0..31].
 */
static void vksync_digest_entry_hash(const vksync_digest_entry_t *entry,
                                     uint8_t out_digest[KIRA_VKSYNC_SHA256_SIZE]) {
    static const uint8_t domain_tag[20] = "KIRA-VKSYNC-PROOF-V1";
    uint8_t wire[36];
    vksync_write_le64(wire + 0u, entry->seq);
    vksync_write_le64(wire + 8u, entry->stage_mask);
    vksync_write_le64(wire + 16u, entry->access_mask);
    vksync_write_le32(wire + 24u, entry->queue_id);
    vksync_write_le32(wire + 28u, entry->barrier_count);
    wire[32] = (uint8_t)entry->cost_i8;
    wire[33] = entry->valid;
    wire[34] = 0u;
    wire[35] = 0u;

    vksync_sha256_ctx_t ctx;
    vksync_sha256_init(&ctx);
    vksync_sha256_update(&ctx, domain_tag, sizeof(domain_tag));
    vksync_sha256_update(&ctx, entry->prev_digest, KIRA_VKSYNC_SHA256_SIZE);
    vksync_sha256_update(&ctx, wire, sizeof(wire));
    vksync_sha256_final(&ctx, out_digest);
}

/*
 * Contract: vksync_digest_ring_init
 *   requires:   ring != NULL (no-op if NULL).
 *   ensures:    zero-initializes contract digest ring state and sets next_seq = 1.
 *   terminates: always (O(sizeof(*ring))).
 *   effects:    zeroes *ring and sets next_seq = 1.
 */
static void vksync_digest_ring_init(vksync_digest_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    memset(ring, 0, sizeof(*ring));
    ring->next_seq = 1ULL;
}

/*
 * Contract: vksync_digest_ring_push
 *   requires:   ring != NULL, cost_i8 in [0, 126].
 *   ensures:    appends a hash-chained SHA-256 transition proof record to the
 *               power-of-2 ring, wrapping cleanly and advancing next_seq.
 *   terminates: always (O(1)).
 *   effects:    mutates ring->entries[write_idx], last_digest, write_idx, valid_count, next_seq.
 */
static kira_vksync_status_t vksync_digest_ring_push(vksync_digest_ring_t *ring,
                                                    uint32_t queue_id,
                                                    uint32_t barrier_count,
                                                    uint64_t stage_mask,
                                                    uint64_t access_mask,
                                                    int8_t cost_i8) {
    if (ring == NULL || queue_id >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT ||
        cost_i8 < 0 || cost_i8 >= 127) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (ring->next_seq == UINT64_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const uint32_t slot = ring->write_idx & KIRA_VKSYNC_DIGEST_RING_MASK;
    vksync_digest_entry_t *e = &ring->entries[slot];
    memset(e, 0, sizeof(*e));
    e->seq = ring->next_seq++;
    e->stage_mask = stage_mask;
    e->access_mask = access_mask;
    e->queue_id = queue_id;
    e->barrier_count = barrier_count;
    e->cost_i8 = cost_i8;
    e->valid = 1u;
    memcpy(e->prev_digest, ring->last_digest, KIRA_VKSYNC_SHA256_SIZE);
    vksync_digest_entry_hash(e, e->digest);
    memcpy(ring->last_digest, e->digest, KIRA_VKSYNC_SHA256_SIZE);

    ring->write_idx = (slot + 1u) & KIRA_VKSYNC_DIGEST_RING_MASK;
    if (ring->valid_count < KIRA_VKSYNC_DIGEST_RING_CAP) {
        ring->valid_count++;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_digest_ring_verify
 *   requires:   none (fail-closed false on NULL or corrupted metadata).
 *   ensures:    replays all valid entries in chronological order and verifies
 *               strictly monotonic seq, contiguous prev_digest chaining, and
 *               constant-time SHA-256 equality against every stored digest and
 *               ring->last_digest.
 *   terminates: always (bounded by KIRA_VKSYNC_DIGEST_RING_CAP).
 *   effects:    none (pure).
 */
static bool vksync_digest_ring_verify(const vksync_digest_ring_t *ring) {
    if (ring == NULL || ring->valid_count > KIRA_VKSYNC_DIGEST_RING_CAP ||
        ring->write_idx >= KIRA_VKSYNC_DIGEST_RING_CAP) {
        return false;
    }
    if (ring->valid_count == 0u) {
        return true;
    }
    const uint32_t start = (ring->write_idx + KIRA_VKSYNC_DIGEST_RING_CAP -
                            ring->valid_count) & KIRA_VKSYNC_DIGEST_RING_MASK;
    uint8_t computed[KIRA_VKSYNC_SHA256_SIZE];
    uint64_t prev_seq = 0ULL;

    for (uint32_t i = 0u; i < ring->valid_count; ++i) {
        const uint32_t idx = (start + i) & KIRA_VKSYNC_DIGEST_RING_MASK;
        const vksync_digest_entry_t *e = &ring->entries[idx];
        if (e->valid != 1u || e->cost_i8 < 0 || e->cost_i8 >= 127) {
            return false;
        }
        if (i > 0u) {
            if (e->seq != prev_seq + 1ULL) {
                return false;
            }
            const uint32_t prev_idx = (idx + KIRA_VKSYNC_DIGEST_RING_CAP - 1u) &
                                      KIRA_VKSYNC_DIGEST_RING_MASK;
            if (vksync_ct_memcmp(e->prev_digest, ring->entries[prev_idx].digest,
                                 KIRA_VKSYNC_SHA256_SIZE) != 0) {
                return false;
            }
        }
        vksync_digest_entry_hash(e, computed);
        if (vksync_ct_memcmp(computed, e->digest, KIRA_VKSYNC_SHA256_SIZE) != 0) {
            return false;
        }
        prev_seq = e->seq;
    }
    const uint32_t last_idx = (ring->write_idx + KIRA_VKSYNC_DIGEST_RING_CAP - 1u) &
                              KIRA_VKSYNC_DIGEST_RING_MASK;
    return vksync_ct_memcmp(ring->entries[last_idx].digest,
                            ring->last_digest, KIRA_VKSYNC_SHA256_SIZE) == 0;
}

/* =========================================================================
 * Study 155: HugePage-Compatible Owner & Abandonment Ledger and
 * Bounded INT8 Priority-Boost Dispatch
 * ========================================================================= */

typedef struct {
    uint64_t owner_id;
    uint64_t handoff_seq;
    uint32_t sem_id;
    uint8_t  abandoned;
    int8_t   boost_prio_i8;
    uint8_t  reserved[2];
} kira_vksync_owner_slot_t;

typedef struct {
    uint64_t waiter_id;
    uint64_t wait_value;
    int8_t   base_prio_i8;
    int8_t   eff_prio_i8;
    uint8_t  blocked;
    uint8_t  woken;
    uint8_t  reserved[4];
} kira_vksync_owner_waiter_t;

typedef struct {
    kira_huge_buf_t slot_buf;
    uint32_t        slot_count;
    uint32_t        slot_capacity;
    uint64_t        abandoned_events;
    uint64_t        handoff_events;
    uint64_t        boost_events;
} kira_vksync_owner_ledger_t;

_Static_assert(sizeof(kira_vksync_owner_ledger_t) <= 64u,
               "kira_vksync_owner_ledger_t handle must stay <= 64 B");

/*
 * Contract: vksync_owner_clamp_prio_i8
 *   requires:   none.
 *   ensures:    clamps integer priority p into bounded INT8 range [0, 126]
 *               (127 is reserved for error sentinel).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline int8_t vksync_owner_clamp_prio_i8(int32_t p) {
    if (p < 0) {
        return 0;
    }
    if (p > 126) {
        return 126;
    }
    return (int8_t)p;
}

/*
 * Contract: kira_vksync_owner_ledger_init
 *   requires:   ledger != NULL && initial_cap > 0.
 *   ensures:    zero-initializes *ledger and allocates initial_cap owner slots
 *               via kira_huge_alloc with overflow checks and no fixed upper cap.
 *   terminates: always (O(1) allocation).
 *   effects:    allocates ledger->slot_buf and initializes *ledger.
 */
static kira_vksync_status_t kira_vksync_owner_ledger_init(
    kira_vksync_owner_ledger_t *ledger,
    size_t initial_cap) {
    if (ledger == NULL || initial_cap == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (initial_cap > (size_t)UINT32_MAX ||
        initial_cap > (SIZE_MAX / sizeof(kira_vksync_owner_slot_t))) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    memset(ledger, 0, sizeof(*ledger));
    const size_t bytes = initial_cap * sizeof(kira_vksync_owner_slot_t);
    if (!kira_huge_alloc(bytes, true, &ledger->slot_buf)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ledger->slot_capacity = (uint32_t)initial_cap;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_owner_ledger_destroy
 *   requires:   none (safe no-op if ledger == NULL).
 *   ensures:    releases HugePage/heap slot backing memory and clears *ledger.
 *   terminates: always (O(1)).
 *   effects:    frees ledger->slot_buf and zeroes *ledger.
 */
static void kira_vksync_owner_ledger_destroy(kira_vksync_owner_ledger_t *ledger) {
    if (ledger == NULL) {
        return;
    }
    kira_huge_free(&ledger->slot_buf);
    memset(ledger, 0, sizeof(*ledger));
}

/*
 * Contract: kira_vksync_owner_ledger_grow
 *   requires:   ledger != NULL && ledger->slot_buf.ptr != NULL.
 *   ensures:    ensures ledger->slot_capacity >= min_cap via dynamic growth
 *               (no fixed 4096 ceiling and no 4 MiB cap), preserving existing slots.
 *   terminates: always (O(slot_capacity) copy).
 *   effects:    may reallocate ledger->slot_buf and update slot_capacity.
 */
static kira_vksync_status_t kira_vksync_owner_ledger_grow(
    kira_vksync_owner_ledger_t *ledger,
    size_t min_cap) {
    if (ledger == NULL || ledger->slot_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (min_cap <= (size_t)ledger->slot_capacity) {
        return KIRA_VKSYNC_OK;
    }
    if (min_cap > (size_t)UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    size_t new_cap = (ledger->slot_capacity > 0u) ? (size_t)ledger->slot_capacity : 64u;
    while (new_cap < min_cap) {
        if (new_cap > ((size_t)UINT32_MAX / 2u)) {
            new_cap = min_cap;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap > (SIZE_MAX / sizeof(kira_vksync_owner_slot_t))) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_huge_buf_t next_buf = { 0 };
    const size_t next_bytes = new_cap * sizeof(kira_vksync_owner_slot_t);
    if (!kira_huge_alloc(next_bytes, true, &next_buf)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t copy_bytes = (size_t)ledger->slot_count * sizeof(kira_vksync_owner_slot_t);
    if (copy_bytes > 0u) {
        memcpy(next_buf.ptr, ledger->slot_buf.ptr, copy_bytes);
    }
    kira_huge_free(&ledger->slot_buf);
    ledger->slot_buf = next_buf;
    ledger->slot_capacity = (uint32_t)new_cap;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_owner_find_or_add_slot
 *   requires:   ledger != NULL && ledger->slot_buf.ptr != NULL && out_slot != NULL.
 *   ensures:    returns the slot matching sem_id, or appends a new zeroed slot
 *               (growing dynamically if full) and stores it in *out_slot.
 *   terminates: always (O(slot_count)).
 *   effects:    may grow ledger->slot_buf and increment ledger->slot_count.
 */
static kira_vksync_status_t vksync_owner_find_or_add_slot(
    kira_vksync_owner_ledger_t *ledger,
    uint32_t sem_id,
    kira_vksync_owner_slot_t **out_slot) {
    if (ledger == NULL || ledger->slot_buf.ptr == NULL || out_slot == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    *out_slot = NULL;
    kira_vksync_owner_slot_t *slots = (kira_vksync_owner_slot_t *)ledger->slot_buf.ptr;
    for (uint32_t i = 0u; i < ledger->slot_count; ++i) {
        if (slots[i].sem_id == sem_id) {
            *out_slot = &slots[i];
            return KIRA_VKSYNC_OK;
        }
    }
    if (ledger->slot_count == UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (ledger->slot_count >= ledger->slot_capacity) {
        kira_vksync_status_t gr = kira_vksync_owner_ledger_grow(ledger, ledger->slot_count + 1u);
        if (gr != KIRA_VKSYNC_OK) {
            return gr;
        }
        slots = (kira_vksync_owner_slot_t *)ledger->slot_buf.ptr;
    }
    kira_vksync_owner_slot_t *s = &slots[ledger->slot_count++];
    memset(s, 0, sizeof(*s));
    s->sem_id = sem_id;
    *out_slot = s;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_owner_ledger_acquire
 *   requires:   ledger != NULL && owner_id != 0.
 *   ensures:    records active owner_id and clamped INT8 priority on sem_id's
 *               ledger slot; returns ERR_POISONED if the slot is abandoned, or
 *               ERR_UNSATISFIED_WAIT if held by another active owner.
 *   terminates: always (O(slot_count)).
 *   effects:    may append/grow ledger slots and update owner/priority metadata.
 */
static kira_vksync_status_t kira_vksync_owner_ledger_acquire(
    kira_vksync_owner_ledger_t *ledger,
    uint32_t sem_id,
    uint64_t owner_id,
    int8_t prio_i8) {
    if (ledger == NULL || owner_id == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    kira_vksync_owner_slot_t *slot = NULL;
    kira_vksync_status_t st = vksync_owner_find_or_add_slot(ledger, sem_id, &slot);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }
    if (slot->abandoned != 0u) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    if (slot->owner_id != 0u && slot->owner_id != owner_id) {
        return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
    }
    slot->owner_id = owner_id;
    slot->boost_prio_i8 = vksync_owner_clamp_prio_i8((int32_t)prio_i8);
    slot->handoff_seq++;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_pick_priority_waiter
 *   requires:   if waiter_count > 0 then waiters != NULL; out_idx != NULL.
 *   ensures:    scans all waiter_count entries (no fixed ceiling), selects the
 *               blocked waiter with wait_value <= obs_value having the highest
 *               bounded INT8 effective priority (ties broken by earliest index),
 *               and returns true with *out_idx set; otherwise returns false.
 *   terminates: always (O(waiter_count)).
 *   effects:    writes *out_idx; may raise eff_prio_i8 up to clamped owner_prio_i8.
 */
static bool kira_vksync_pick_priority_waiter(
    kira_vksync_owner_waiter_t *waiters,
    size_t waiter_count,
    uint64_t obs_value,
    int8_t owner_prio_i8,
    size_t *out_idx) {
    if (out_idx == NULL) {
        return false;
    }
    *out_idx = 0u;
    if (waiters == NULL || waiter_count == 0u) {
        return false;
    }
    const int8_t boost_cap = vksync_owner_clamp_prio_i8((int32_t)owner_prio_i8);
    bool found = false;
    int8_t best_prio = -1;
    int8_t best_base = -1;
    size_t best_idx = 0u;

    for (size_t i = 0u; i < waiter_count; ++i) {
        if (waiters[i].blocked == 0u || waiters[i].wait_value > obs_value) {
            continue;
        }
        const int8_t base = vksync_owner_clamp_prio_i8((int32_t)waiters[i].base_prio_i8);
        int8_t eff = base;
        if (waiters[i].eff_prio_i8 > eff && waiters[i].eff_prio_i8 <= 126) {
            eff = waiters[i].eff_prio_i8;
        }
        if (boost_cap > eff) {
            eff = boost_cap;
        }
        if (!found || eff > best_prio || (eff == best_prio && base > best_base)) {
            found = true;
            best_prio = eff;
            best_base = base;
            best_idx = i;
        }
    }
    if (found) {
        if (best_prio > waiters[best_idx].eff_prio_i8) {
            waiters[best_idx].eff_prio_i8 = best_prio;
        }
        *out_idx = best_idx;
    }
    return found;
}

/*
 * Contract: kira_vksync_release_or_abandon
 *   requires:   ledger != NULL && owner_id != 0; if waiter_count > 0 then waiters != NULL.
 *   ensures:    when owner_alive is false, marks slot abandoned, clears owner_id,
 *               poisons sem (if non-NULL), dispatches waiters, and returns ERR_POISONED;
 *               when owner_alive is true and owner_id matches, promotes the highest-
 *               priority blocked waiter to become the next owner (or clears owner_id),
 *               dispatches waiters, and returns OK.
 *   terminates: always (O(slot_count + waiter_count)).
 *   effects:    mutates ledger slot/counters, waiter state, and optionally sem state.
 */
static kira_vksync_status_t kira_vksync_release_or_abandon(
    kira_vksync_owner_ledger_t *ledger,
    kira_vksync_sem_t *sem,
    uint64_t owner_id,
    bool owner_alive,
    kira_vksync_owner_waiter_t *waiters,
    size_t waiter_count,
    size_t *out_picked_idx) {
    if (out_picked_idx != NULL) {
        *out_picked_idx = 0u;
    }
    if (ledger == NULL || ledger->slot_buf.ptr == NULL || owner_id == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (waiter_count > 0u && waiters == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    const uint32_t sem_id = (sem != NULL) ? sem->id : 0u;
    kira_vksync_owner_slot_t *slot = NULL;
    kira_vksync_status_t st = vksync_owner_find_or_add_slot(ledger, sem_id, &slot);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }

    if (!owner_alive) {
        slot->abandoned = 1u;
        slot->owner_id = 0u;
        slot->handoff_seq++;
        ledger->abandoned_events++;
        if (sem != NULL) {
            if (sem->poison_status == KIRA_VKSYNC_OK) {
                sem->poison_status = KIRA_VKSYNC_ERR_POISONED;
            }
            waiter_ring_dispatch(sem);
        }
        return KIRA_VKSYNC_ERR_POISONED;
    }

    if (slot->abandoned != 0u) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    if (slot->owner_id != owner_id) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    const uint64_t obs_val = (sem != NULL) ? sem->value : UINT64_MAX;
    size_t picked = 0u;
    if (kira_vksync_pick_priority_waiter(waiters, waiter_count, obs_val,
                                         slot->boost_prio_i8, &picked)) {
        waiters[picked].blocked = 0u;
        waiters[picked].woken = 1u;
        slot->owner_id = waiters[picked].waiter_id;
        slot->boost_prio_i8 = waiters[picked].eff_prio_i8;
        slot->handoff_seq++;
        ledger->handoff_events++;
        if (waiters[picked].eff_prio_i8 > waiters[picked].base_prio_i8) {
            ledger->boost_events++;
        }
        if (out_picked_idx != NULL) {
            *out_picked_idx = picked;
        }
    } else {
        slot->owner_id = 0u;
        slot->boost_prio_i8 = 0;
        slot->handoff_seq++;
        ledger->handoff_events++;
    }

    if (sem != NULL) {
        waiter_ring_dispatch(sem);
    }
    return KIRA_VKSYNC_OK;
}

/* =========================================================================
 * Study 156: 2 MiB HugePage Multi-Wait Ledger with O(1) Hash Lookup,
 * Canonical Ascending Lock Ordering & Strict Poison Separation
 * ========================================================================= */

#define KIRA_VKSYNC_MWAIT_INIT_SLOTS 32768u /* 1 MiB slots + 512 KiB htab inside 2 MiB slab */

typedef struct {
    uint64_t owner_id;
    uint64_t seq;
    uint32_t sem_id;
    uint32_t lock_word;
    uint8_t  abandoned;
    uint8_t  active;
    int8_t   guard_i8;
    uint8_t  reserved[5];
} kira_vksync_mwait_slot_t;

typedef struct {
    uint32_t sem_id;
    uint32_t slot_idx_plus1; /* 0 = empty; otherwise slot index + 1 */
} kira_vksync_mwait_hent_t;

typedef struct {
    kira_huge_buf_t slab_buf;
    uint32_t        slot_count;
    uint32_t        slot_capacity;
    uint32_t        hash_mask;
    uint32_t        hash_count;
    uint64_t        abandon_events;
    uint64_t        poll_calls;
    int8_t          guard_i8;
    uint8_t         reserved[7];
} kira_vksync_mwait_ledger_t;

_Static_assert(sizeof(kira_vksync_mwait_slot_t) == 32u,
               "kira_vksync_mwait_slot_t must remain 32 bytes");
_Static_assert(sizeof(kira_vksync_mwait_hent_t) == 8u,
               "kira_vksync_mwait_hent_t must remain 8 bytes");
_Static_assert(sizeof(kira_vksync_mwait_ledger_t) <= 64u,
               "kira_vksync_mwait_ledger_t handle must stay <= 64 B");

/*
 * Contract: vksync_mwait_hash_u32
 *   requires:   none.
 *   ensures:    returns a well-mixed 32-bit hash of x for power-of-2 open addressing.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t vksync_mwait_hash_u32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/*
 * Contract: vksync_mwait_compute_guard_i8
 *   requires:   none.
 *   ensures:    computes 0-float INT8 occupancy/abandonment guard in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline int8_t vksync_mwait_compute_guard_i8(uint32_t active_slots,
                                                   uint32_t slot_cap,
                                                   uint64_t abandon_events) {
    const uint64_t occ = (slot_cap > 0u)
                             ? (((uint64_t)active_slots * 64ULL) / (uint64_t)slot_cap)
                             : 0ULL;
    const uint64_t abn = (abandon_events > 63ULL) ? 63ULL : abandon_events;
    const uint64_t total = occ + abn;
    return (total > 127ULL) ? (int8_t)127 : (int8_t)total;
}

/*
 * Contract: vksync_mwait_slots_ptr
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    returns typed base pointer to the slot array inside the 2 MiB slab.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vksync_mwait_slot_t *vksync_mwait_slots_ptr(
    const kira_vksync_mwait_ledger_t *ledger) {
    return (kira_vksync_mwait_slot_t *)ledger->slab_buf.ptr;
}

/*
 * Contract: vksync_mwait_htab_ptr
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    returns typed base pointer to the power-of-2 hash table following slots.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vksync_mwait_hent_t *vksync_mwait_htab_ptr(
    const kira_vksync_mwait_ledger_t *ledger) {
    uint8_t *base = (uint8_t *)ledger->slab_buf.ptr;
    const size_t slots_bytes = (size_t)ledger->slot_capacity * sizeof(kira_vksync_mwait_slot_t);
    return (kira_vksync_mwait_hent_t *)(void *)(base + slots_bytes);
}

/*
 * Contract: kira_vksync_mwait_ledger_init
 *   requires:   ledger != NULL.
 *   ensures:    zero-initializes *ledger and allocates a 2 MiB HugePage slab via
 *               kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, ...)
 *               backing KIRA_VKSYNC_MWAIT_INIT_SLOTS slots and a 2x power-of-2 hash table.
 *   terminates: always (O(1) allocation).
 *   effects:    allocates ledger->slab_buf and initializes *ledger.
 */
static kira_vksync_status_t kira_vksync_mwait_ledger_init(
    kira_vksync_mwait_ledger_t *ledger) {
    if (ledger == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(ledger, 0, sizeof(*ledger));
    const size_t slot_cap = KIRA_VKSYNC_MWAIT_INIT_SLOTS;
    if (!kira_huge_truss_is_pow2(slot_cap) || slot_cap > (UINT32_MAX / 2u)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t hash_cap = slot_cap * 2u;
    if (slot_cap > (SIZE_MAX / sizeof(kira_vksync_mwait_slot_t)) ||
        hash_cap > (SIZE_MAX / sizeof(kira_vksync_mwait_hent_t))) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t slots_bytes = slot_cap * sizeof(kira_vksync_mwait_slot_t);
    const size_t htab_bytes = hash_cap * sizeof(kira_vksync_mwait_hent_t);
    if (slots_bytes > SIZE_MAX - htab_bytes) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t need_bytes = slots_bytes + htab_bytes;
    if (need_bytes > KIRA_HUGEPAGE_SIZE) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &ledger->slab_buf) ||
        !kira_huge_truss_buf_valid(&ledger->slab_buf, KIRA_HUGEPAGE_SIZE) ||
        (ledger->slab_buf.mapped_len > 0u &&
         (!kira_huge_truss_is_aligned(ledger->slab_buf.ptr, KIRA_HUGEPAGE_SIZE) ||
          (ledger->slab_buf.mapped_len & (KIRA_HUGEPAGE_SIZE - 1u)) != 0u))) {
        kira_huge_free(&ledger->slab_buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ledger->slot_capacity = (uint32_t)slot_cap;
    ledger->hash_mask = (uint32_t)(hash_cap - 1u);
    ledger->guard_i8 = 0;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_mwait_ledger_destroy
 *   requires:   none (safe no-op if ledger == NULL).
 *   ensures:    releases 2 MiB HugePage slab backing memory and zeroes *ledger.
 *   terminates: always (O(1)).
 *   effects:    frees ledger->slab_buf and zeroes *ledger.
 */
static void kira_vksync_mwait_ledger_destroy(kira_vksync_mwait_ledger_t *ledger) {
    if (ledger == NULL) {
        return;
    }
    kira_huge_free(&ledger->slab_buf);
    memset(ledger, 0, sizeof(*ledger));
}

/*
 * Contract: vksync_mwait_ledger_grow
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    doubles slot capacity and power-of-2 hash table inside a new 2 MiB-aligned
 *               HugePage slab (no 4 MiB cap) and rehashes all existing entries.
 *   terminates: always (O(slot_count + hash_cap)).
 *   effects:    reallocates ledger->slab_buf and updates slot_capacity/hash_mask.
 */
static kira_vksync_status_t vksync_mwait_ledger_grow(kira_vksync_mwait_ledger_t *ledger) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (!kira_huge_truss_is_pow2((size_t)ledger->slot_capacity) ||
        ledger->slot_count > ledger->slot_capacity ||
        ledger->slot_capacity > (UINT32_MAX / 4u)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t new_slot_cap = (size_t)ledger->slot_capacity * 2u;
    const size_t new_hash_cap = new_slot_cap * 2u;
    if (new_slot_cap > (SIZE_MAX / sizeof(kira_vksync_mwait_slot_t)) ||
        new_hash_cap > (SIZE_MAX / sizeof(kira_vksync_mwait_hent_t))) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t slots_bytes = new_slot_cap * sizeof(kira_vksync_mwait_slot_t);
    const size_t htab_bytes = new_hash_cap * sizeof(kira_vksync_mwait_hent_t);
    if (slots_bytes > SIZE_MAX - htab_bytes) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t slab_bytes = kira_huge_align_up(slots_bytes + htab_bytes, KIRA_HUGEPAGE_SIZE);
    if (slab_bytes == 0u) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_huge_buf_t next_buf = { 0 };
    if (!kira_huge_alloc_tier(slab_bytes, KIRA_HUGE_TIER_2M, true, &next_buf) ||
        !kira_huge_truss_buf_valid(&next_buf, slab_bytes) ||
        (next_buf.mapped_len > 0u &&
         (!kira_huge_truss_is_aligned(next_buf.ptr, KIRA_HUGEPAGE_SIZE) ||
          (next_buf.mapped_len & (KIRA_HUGEPAGE_SIZE - 1u)) != 0u))) {
        kira_huge_free(&next_buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_mwait_slot_t *old_slots = vksync_mwait_slots_ptr(ledger);
    kira_vksync_mwait_slot_t *new_slots = (kira_vksync_mwait_slot_t *)next_buf.ptr;
    const uint32_t new_mask = (uint32_t)(new_hash_cap - 1u);
    kira_vksync_mwait_hent_t *new_htab =
        (kira_vksync_mwait_hent_t *)(void *)((uint8_t *)next_buf.ptr + slots_bytes);

    if (ledger->slot_count > 0u) {
        memcpy(new_slots, old_slots,
               (size_t)ledger->slot_count * sizeof(kira_vksync_mwait_slot_t));
    }
    for (uint32_t i = 0u; i < ledger->slot_count; ++i) {
        uint32_t idx = vksync_mwait_hash_u32(new_slots[i].sem_id) & new_mask;
        for (size_t probe = 0u; probe < new_hash_cap; ++probe) {
            if (new_htab[idx].slot_idx_plus1 == 0u) {
                new_htab[idx].sem_id = new_slots[i].sem_id;
                new_htab[idx].slot_idx_plus1 = i + 1u;
                break;
            }
            idx = (idx + 1u) & new_mask;
        }
    }

    kira_huge_free(&ledger->slab_buf);
    ledger->slab_buf = next_buf;
    ledger->slot_capacity = (uint32_t)new_slot_cap;
    ledger->hash_mask = new_mask;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_mwait_find_slot
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    performs O(1) expected open-addressed lookup for sem_id -> slot_idx;
 *               returns pointer to matching slot or NULL if absent.
 *   terminates: always (bounded by hash_mask + 1).
 *   effects:    none (read-only).
 */
static kira_vksync_mwait_slot_t *vksync_mwait_find_slot(
    const kira_vksync_mwait_ledger_t *ledger,
    uint32_t sem_id) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL || ledger->hash_mask == 0u) {
        return NULL;
    }
    const kira_vksync_mwait_hent_t *htab = vksync_mwait_htab_ptr(ledger);
    kira_vksync_mwait_slot_t *slots = vksync_mwait_slots_ptr(ledger);
    const uint32_t mask = ledger->hash_mask;
    uint32_t idx = vksync_mwait_hash_u32(sem_id) & mask;
    for (uint32_t probe = 0u; probe <= mask; ++probe) {
        const uint32_t ent = htab[idx].slot_idx_plus1;
        if (ent == 0u) {
            return NULL;
        }
        if (htab[idx].sem_id == sem_id) {
            const uint32_t si = ent - 1u;
            return (si < ledger->slot_count) ? &slots[si] : NULL;
        }
        idx = (idx + 1u) & mask;
    }
    return NULL;
}

/*
 * Contract: vksync_mwait_find_or_add_slot
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL && out_slot != NULL.
 *   ensures:    returns existing slot for sem_id in O(1) expected time, or appends and
 *               indexes a new slot (growing 2 MiB-aligned slab if full).
 *   terminates: always (bounded by hash_mask + 1; O(slot_count) only on grow).
 *   effects:    may grow ledger->slab_buf, insert into hash table, and update guard_i8.
 */
static kira_vksync_status_t vksync_mwait_find_or_add_slot(
    kira_vksync_mwait_ledger_t *ledger,
    uint32_t sem_id,
    kira_vksync_mwait_slot_t **out_slot) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL || out_slot == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    *out_slot = NULL;
    kira_vksync_mwait_slot_t *existing = vksync_mwait_find_slot(ledger, sem_id);
    if (existing != NULL) {
        *out_slot = existing;
        return KIRA_VKSYNC_OK;
    }
    if (ledger->slot_count >= ledger->slot_capacity) {
        kira_vksync_status_t gr = vksync_mwait_ledger_grow(ledger);
        if (gr != KIRA_VKSYNC_OK) {
            return gr;
        }
    }
    const uint32_t si = ledger->slot_count;
    kira_vksync_mwait_slot_t *slots = vksync_mwait_slots_ptr(ledger);
    kira_vksync_mwait_hent_t *htab = vksync_mwait_htab_ptr(ledger);
    kira_vksync_mwait_slot_t *slot = &slots[si];
    memset(slot, 0, sizeof(*slot));
    slot->sem_id = sem_id;
    slot->active = 1u;
    slot->guard_i8 = 0;

    const uint32_t mask = ledger->hash_mask;
    uint32_t idx = vksync_mwait_hash_u32(sem_id) & mask;
    for (uint32_t probe = 0u; probe <= mask; ++probe) {
        if (htab[idx].slot_idx_plus1 == 0u) {
            htab[idx].sem_id = sem_id;
            htab[idx].slot_idx_plus1 = si + 1u;
            ledger->slot_count++;
            ledger->hash_count++;
            ledger->guard_i8 = vksync_mwait_compute_guard_i8(
                ledger->slot_count, ledger->slot_capacity, ledger->abandon_events);
            *out_slot = slot;
            return KIRA_VKSYNC_OK;
        }
        idx = (idx + 1u) & mask;
    }
    return KIRA_VKSYNC_ERR_CAPACITY;
}

/*
 * Contract: kira_vksync_mwait_owner_abandon
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL && owner_id != 0.
 *   ensures:    marks sem_id's ledger slot abandoned in O(1) expected time, clears
 *               owner_id, sets per-slot guard_i8 to 127, poisons pool->slots[sem_id]
 *               if active, dispatches waiters, and returns KIRA_VKSYNC_ERR_POISONED
 *               (strictly distinct from KIRA_VKSYNC_ERR_UNSATISFIED_WAIT).
 *   terminates: always (O(1) hash lookup + waiter ring dispatch on pool slot).
 *   effects:    mutates ledger slot/counters/guard_i8 and optionally poisons sem slot.
 */
static kira_vksync_status_t kira_vksync_mwait_owner_abandon(
    kira_vksync_mwait_ledger_t *ledger,
    kira_vksync_sem_pool_t *pool,
    uint32_t sem_id,
    uint64_t owner_id) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL || owner_id == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    kira_vksync_mwait_slot_t *slot = NULL;
    kira_vksync_status_t st = vksync_mwait_find_or_add_slot(ledger, sem_id, &slot);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }
    if (slot->owner_id != 0u && slot->owner_id != owner_id) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    slot->owner_id = 0u;
    slot->abandoned = 1u;
    slot->seq++;
    slot->guard_i8 = 127;
    ledger->abandon_events++;
    ledger->guard_i8 = vksync_mwait_compute_guard_i8(
        ledger->slot_count, ledger->slot_capacity, ledger->abandon_events);

    if (pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES && pool->slots[sem_id].active) {
        kira_vksync_sem_t *sem = &pool->slots[sem_id];
        if (sem->poison_status == KIRA_VKSYNC_OK) {
            sem->poison_status = (int32_t)KIRA_VKSYNC_ERR_POISONED;
        }
        waiter_ring_dispatch(sem);
    }
    return KIRA_VKSYNC_ERR_POISONED;
}

/*
 * Contract: kira_vksync_mwait_poll_all
 *   requires:   pool != NULL; if count > 0 then sem_ids != NULL && wait_values != NULL.
 *   ensures:    evaluates all unique sem_id targets in strict canonical ascending sem_id
 *               order using O(1) hash lookups in ledger (when non-NULL) and zero VLAs;
 *               returns KIRA_VKSYNC_ERR_POISONED if ANY target is abandoned or poisoned
 *               (even when earlier targets are pending), KIRA_VKSYNC_ERR_NOT_FOUND if any
 *               target is invalid/inactive, KIRA_VKSYNC_ERR_UNSATISFIED_WAIT if none are
 *               poisoned and at least one is pending, or KIRA_VKSYNC_OK iff all satisfied.
 *   terminates: always, in O(count^2) worst-case with zero heap/VLA allocation.
 *   effects:    increments ledger->poll_calls (if non-NULL) and writes *out_satisfied.
 */
static kira_vksync_status_t kira_vksync_mwait_poll_all(
    kira_vksync_mwait_ledger_t *ledger,
    const kira_vksync_sem_pool_t *pool,
    const uint32_t *sem_ids,
    const uint64_t *wait_values,
    size_t count,
    size_t *out_satisfied) {
    if (out_satisfied != NULL) {
        *out_satisfied = 0u;
    }
    if (pool == NULL || pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (ledger != NULL) {
        ledger->poll_calls++;
    }
    if (count == 0u) {
        return KIRA_VKSYNC_OK;
    }
    if (sem_ids == NULL || wait_values == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    bool has_prev = false;
    uint32_t prev_id = 0u;
    bool any_pending = false;
    size_t satisfied = 0u;

    for (size_t step = 0u; step < count; ++step) {
        bool found_next = false;
        uint32_t cur_id = 0u;
        uint64_t req_val = 0u;

        for (size_t i = 0u; i < count; ++i) {
            const uint32_t cid = sem_ids[i];
            if (has_prev && cid <= prev_id) {
                continue;
            }
            if (!found_next || cid < cur_id) {
                found_next = true;
                cur_id = cid;
                req_val = wait_values[i];
            } else if (cid == cur_id && wait_values[i] > req_val) {
                req_val = wait_values[i];
            }
        }
        if (!found_next) {
            break;
        }
        has_prev = true;
        prev_id = cur_id;

        if (cur_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[cur_id].active) {
            if (out_satisfied != NULL) {
                *out_satisfied = satisfied;
            }
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }

        if (ledger != NULL) {
            const kira_vksync_mwait_slot_t *slot = vksync_mwait_find_slot(ledger, cur_id);
            if (slot != NULL && slot->abandoned != 0u) {
                if (out_satisfied != NULL) {
                    *out_satisfied = satisfied;
                }
                return KIRA_VKSYNC_ERR_POISONED;
            }
        }
        const kira_vksync_sem_t *sem = &pool->slots[cur_id];
        if (sem->poison_status != KIRA_VKSYNC_OK) {
            if (out_satisfied != NULL) {
                *out_satisfied = satisfied;
            }
            return KIRA_VKSYNC_ERR_POISONED;
        }
        if (sem->value < req_val) {
            any_pending = true;
        } else {
            satisfied++;
        }
    }

    if (out_satisfied != NULL) {
        *out_satisfied = satisfied;
    }
    return any_pending ? KIRA_VKSYNC_ERR_UNSATISFIED_WAIT : KIRA_VKSYNC_OK;
}

/* =========================================================================
 * Unified Dispatcher Wait Ledger, Iterative Heapsort & SHA-256 Proof
 * ========================================================================= */

#define KIRA_VKSYNC_DISP_INLINE_CAP 4u
#define KIRA_VKSYNC_DISP_SEM_NONE   UINT32_MAX

typedef enum {
    KIRA_VKSYNC_DISP_TIMELINE     = 1u,
    KIRA_VKSYNC_DISP_EVENT_NOTIFY = 2u,
    KIRA_VKSYNC_DISP_EVENT_SYNC   = 3u,
    KIRA_VKSYNC_DISP_MUTANT       = 4u
} kira_vksync_disp_kind_t;

typedef struct {
    uint64_t signal_state;  /*  0: timeline value, event signaled (0/1), or mutant avail */
    uint64_t owner_tid;     /*  8: mutant/object owner TID (0 = unowned) */
    uint64_t wait_count;    /* 16: cumulative satisfied waits */
    uint64_t abandon_seq;   /* 24: monotonic sequence when abandoned/poisoned */
    uint32_t obj_id;        /* 32: stable dispatcher object ID */
    uint32_t kind;          /* 36: kira_vksync_disp_kind_t */
    uint32_t sem_id;        /* 40: optional linked pool sem_id (UINT32_MAX = none) */
    uint32_t flags;         /* 44: reserved flags */
    uint32_t recursion;     /* 48: mutant recursion count */
    int32_t  poison_status; /* 52: KIRA_VKSYNC_OK or poison error status */
    int8_t   base_prio_i8;  /* 56: base priority in [0, 127] */
    int8_t   eff_prio_i8;   /* 57: effective priority in [0, 127] */
    int8_t   guard_i8;      /* 58: 0-float INT8 guard in [0, 127] */
    uint8_t  abandoned;     /* 59: non-zero iff owner abandoned */
    uint8_t  active;        /* 60: non-zero iff slot allocated */
    uint8_t  reserved[3];   /* 61..63: zero padding */
} kira_vksync_disp_slot_t;

typedef struct {
    uint64_t target_value; /*  0: required timeline value (0 for events/mutants) */
    uint32_t obj_id;       /*  8: target dispatcher object ID */
    uint32_t orig_index;   /* 12: caller-supplied index before sorting */
    uint32_t wait_type;    /* 16: KIRA_VKSYNC_WAIT_ALL or KIRA_VKSYNC_WAIT_ANY */
    uint8_t  satisfied;    /* 20: 1 iff satisfied in check phase */
    uint8_t  poisoned;     /* 21: 1 iff abandoned or poisoned */
    uint8_t  deduped;      /* 22: 1 iff folded into earlier canonical entry */
    uint8_t  reserved;     /* 23: zero padding */
} kira_vksync_wait_block_t;

typedef struct {
    kira_vksync_wait_block_t  inline_blocks[KIRA_VKSYNC_DISP_INLINE_CAP];
    kira_vksync_wait_block_t *blocks;
    kira_huge_buf_t           huge_buf;
    size_t                    count;
    bool                      using_heap;
} kira_vksync_disp_wait_ctx_t;

typedef struct {
    uint64_t proof_seq;
    uint64_t caller_tid;
    uint32_t wait_mode;
    uint32_t status;
    uint32_t input_count;
    uint32_t unique_count;
    uint32_t satisfied_count;
    uint32_t winner_orig_index;
    int8_t   guard_i8;
    uint8_t  poisoned;
    uint8_t  reserved[6];
    uint8_t  sha256[KIRA_VKSYNC_SHA256_SIZE];
} kira_vksync_disp_proof_t;

typedef struct {
    kira_huge_buf_t slab_buf;
    uint32_t        slot_count;
    uint32_t        slot_capacity;
    uint32_t        next_obj_id;
    uint32_t        reserved0;
    uint64_t        wait_calls;
    uint64_t        satisfy_events;
    uint64_t        abandon_events;
    uint64_t        proof_seq;
    int8_t          guard_i8;
    uint8_t         reserved1[7];
} kira_vksync_disp_ledger_t;

_Static_assert(sizeof(kira_vksync_disp_slot_t) == 64u,
               "kira_vksync_disp_slot_t must be exactly 64 bytes");
_Static_assert(sizeof(kira_vksync_wait_block_t) == 24u,
               "kira_vksync_wait_block_t must be exactly 24 bytes");
_Static_assert(sizeof(kira_vksync_disp_ledger_t) <= 80u,
               "kira_vksync_disp_ledger_t handle must stay compact");

/*
 * Contract: vksync_disp_slots_ptr
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    returns typed base pointer to the dispatcher slot array.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vksync_disp_slot_t *vksync_disp_slots_ptr(
    const kira_vksync_disp_ledger_t *ledger) {
    return (kira_vksync_disp_slot_t *)ledger->slab_buf.ptr;
}

/*
 * Contract: vksync_disp_compute_guard_i8
 *   requires:   none.
 *   ensures:    computes 0-float INT8 occupancy/abandonment guard in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline int8_t vksync_disp_compute_guard_i8(uint32_t active_slots,
                                                  uint32_t slot_cap,
                                                  uint64_t abandon_events) {
    const uint64_t occ = (slot_cap > 0u)
                             ? (((uint64_t)active_slots * 64ULL) / (uint64_t)slot_cap)
                             : 0ULL;
    const uint64_t abn = (abandon_events > 63ULL) ? 63ULL : abandon_events;
    const uint64_t total = occ + abn;
    return (total > 127ULL) ? (int8_t)127 : (int8_t)total;
}

/*
 * Contract: vksync_disp_wb_less
 *   requires:   a != NULL && b != NULL.
 *   ensures:    strict weak ordering: obj_id asc, target_value desc, orig_index asc.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool vksync_disp_wb_less(const kira_vksync_wait_block_t *a,
                                       const kira_vksync_wait_block_t *b) {
    if (a->obj_id != b->obj_id) {
        return a->obj_id < b->obj_id;
    }
    if (a->target_value != b->target_value) {
        return a->target_value > b->target_value;
    }
    return a->orig_index < b->orig_index;
}

/*
 * Contract: vksync_disp_sift_down
 *   requires:   arr != NULL && root < heap_len.
 *   ensures:    restores max-heap property iteratively with O(1) stack space.
 *   terminates: always, in O(log heap_len) iterations.
 *   effects:    permutes elements of arr[0..heap_len-1].
 */
static void vksync_disp_sift_down(kira_vksync_wait_block_t *arr,
                                  size_t root,
                                  size_t heap_len) {
    while (root < heap_len) {
        if (root > (SIZE_MAX - 1u) / 2u) {
            break;
        }
        const size_t left = (2u * root) + 1u;
        if (left >= heap_len) {
            break;
        }
        size_t largest = left;
        if (left + 1u < heap_len &&
            vksync_disp_wb_less(&arr[largest], &arr[left + 1u])) {
            largest = left + 1u;
        }
        if (!vksync_disp_wb_less(&arr[root], &arr[largest])) {
            break;
        }
        const kira_vksync_wait_block_t tmp = arr[root];
        arr[root] = arr[largest];
        arr[largest] = tmp;
        root = largest;
    }
}

/*
 * Contract: vksync_disp_heapsort
 *   requires:   if n > 0 then arr != NULL.
 *   ensures:    sorts arr[0..n-1] in canonical vksync_disp_wb_less order using
 *               purely iterative heapsort (zero recursion, zero VLAs).
 *   terminates: always, in O(n log n) worst-case steps.
 *   effects:    permutes arr[0..n-1].
 */
static void vksync_disp_heapsort(kira_vksync_wait_block_t *arr, size_t n) {
    if (arr == NULL || n < 2u) {
        return;
    }
    for (size_t i = n / 2u; i > 0u; --i) {
        vksync_disp_sift_down(arr, i - 1u, n);
    }
    for (size_t end = n; end > 1u; --end) {
        const kira_vksync_wait_block_t tmp = arr[0];
        arr[0] = arr[end - 1u];
        arr[end - 1u] = tmp;
        vksync_disp_sift_down(arr, 0u, end - 1u);
    }
}

/*
 * Contract: vksync_disp_wait_ctx_prepare
 *   requires:   ctx != NULL.
 *   ensures:    uses inline[4] fast path for count <= 4; otherwise allocates a
 *               2 MiB MADV_HUGEPAGE-tier buffer (no 4 MiB cap, zero VLAs,
 *               overflow-checked against SIZE_MAX and UINT32_MAX sentinel).
 *   terminates: always (O(1) allocation).
 *   effects:    initializes *ctx and allocates HugePage-tier memory iff count > 4.
 */
static kira_vksync_status_t vksync_disp_wait_ctx_prepare(
    kira_vksync_disp_wait_ctx_t *ctx,
    size_t count) {
    if (ctx == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (count >= (size_t)UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ctx->count = count;
    if (count <= KIRA_VKSYNC_DISP_INLINE_CAP) {
        ctx->blocks = ctx->inline_blocks;
        ctx->using_heap = false;
        return KIRA_VKSYNC_OK;
    }
    if (count > SIZE_MAX / sizeof(kira_vksync_wait_block_t)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t alloc_bytes = count * sizeof(kira_vksync_wait_block_t);
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &ctx->huge_buf) ||
        !kira_huge_truss_buf_valid(&ctx->huge_buf, alloc_bytes)) {
        kira_huge_free(&ctx->huge_buf);
        ctx->count = 0u;
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ctx->blocks = (kira_vksync_wait_block_t *)ctx->huge_buf.ptr;
    ctx->using_heap = true;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_disp_wait_ctx_release
 *   requires:   ctx != NULL.
 *   ensures:    releases HugePage-tier wait-block buffer if allocated and resets *ctx.
 *   terminates: always (O(1) free/munmap).
 *   effects:    frees backing buffer when using_heap is true and zeroes metadata.
 */
static void vksync_disp_wait_ctx_release(kira_vksync_disp_wait_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->using_heap && ctx->huge_buf.ptr != NULL) {
        kira_huge_free(&ctx->huge_buf);
    }
    ctx->blocks = NULL;
    ctx->count = 0u;
    ctx->using_heap = false;
}

/*
 * Contract: kira_vksync_disp_ledger_init
 *   requires:   ledger != NULL.
 *   ensures:    allocates initial growable dispatcher slab (no 4 MiB cap) and
 *               initializes counters and 0-float INT8 guard.
 *   terminates: always.
 *   effects:    initializes *ledger and allocates slab_buf.
 */
static kira_vksync_status_t kira_vksync_disp_ledger_init(
    kira_vksync_disp_ledger_t *ledger) {
    if (ledger == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(ledger, 0, sizeof(*ledger));
    const size_t init_bytes = 64u * sizeof(kira_vksync_disp_slot_t);
    if (!kira_huge_alloc(init_bytes, true, &ledger->slab_buf) ||
        ledger->slab_buf.ptr == NULL) {
        memset(ledger, 0, sizeof(*ledger));
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ledger->slot_capacity = (uint32_t)(init_bytes / sizeof(kira_vksync_disp_slot_t));
    ledger->next_obj_id = 1u;
    ledger->guard_i8 = vksync_disp_compute_guard_i8(0u, ledger->slot_capacity, 0ULL);
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_disp_ledger_destroy
 *   requires:   ledger != NULL (no-op if NULL).
 *   ensures:    frees slab_buf and zeroes *ledger.
 *   terminates: always.
 *   effects:    mutates *ledger and frees slab memory.
 */
static void kira_vksync_disp_ledger_destroy(kira_vksync_disp_ledger_t *ledger) {
    if (ledger == NULL) {
        return;
    }
    kira_huge_free(&ledger->slab_buf);
    memset(ledger, 0, sizeof(*ledger));
}

/*
 * Contract: vksync_disp_ledger_grow
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    doubles slot slab capacity with overflow checks and no 4 MiB cap.
 *   terminates: always.
 *   effects:    replaces ledger->slab_buf and updates slot_capacity.
 */
static kira_vksync_status_t vksync_disp_ledger_grow(
    kira_vksync_disp_ledger_t *ledger) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (ledger->slot_capacity > UINT32_MAX / 2u) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const uint32_t new_cap = (ledger->slot_capacity == 0u)
                                 ? 64u
                                 : (ledger->slot_capacity * 2u);
    const uint64_t max_slots_64 = (uint64_t)SIZE_MAX / (uint64_t)sizeof(kira_vksync_disp_slot_t);
    if ((uint64_t)new_cap > max_slots_64) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    const size_t new_bytes = (size_t)new_cap * sizeof(kira_vksync_disp_slot_t);
    kira_huge_buf_t next_buf;
    memset(&next_buf, 0, sizeof(next_buf));
    if (!kira_huge_alloc(new_bytes, true, &next_buf) || next_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (ledger->slot_count > 0u) {
        memcpy(next_buf.ptr,
               ledger->slab_buf.ptr,
               (size_t)ledger->slot_count * sizeof(kira_vksync_disp_slot_t));
    }
    kira_huge_free(&ledger->slab_buf);
    ledger->slab_buf = next_buf;
    ledger->slot_capacity = new_cap;
    ledger->guard_i8 = vksync_disp_compute_guard_i8(
        ledger->slot_count, ledger->slot_capacity, ledger->abandon_events);
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_disp_find_slot
 *   requires:   ledger != NULL && ledger->slab_buf.ptr != NULL.
 *   ensures:    returns pointer to active slot matching obj_id, or NULL.
 *   terminates: always, in O(slot_count).
 *   effects:    none (read-only).
 */
static kira_vksync_disp_slot_t *vksync_disp_find_slot(
    const kira_vksync_disp_ledger_t *ledger,
    uint32_t obj_id) {
    if (ledger == NULL || ledger->slab_buf.ptr == NULL || obj_id == 0u) {
        return NULL;
    }
    kira_vksync_disp_slot_t *slots = vksync_disp_slots_ptr(ledger);
    for (uint32_t i = 0u; i < ledger->slot_count; ++i) {
        if (slots[i].active != 0u && slots[i].obj_id == obj_id) {
            return &slots[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_vksync_disp_create
 *   requires:   ledger != NULL && out_obj_id != NULL; kind valid dispatcher enum.
 *   ensures:    allocates and initializes a 64 B dispatcher slot, growing slab
 *               dynamically when full.
 *   terminates: always.
 *   effects:    appends slot in ledger and writes *out_obj_id.
 */
static kira_vksync_status_t kira_vksync_disp_create(
    kira_vksync_disp_ledger_t *ledger,
    kira_vksync_disp_kind_t kind,
    uint64_t initial_state,
    uint32_t linked_sem_id,
    int8_t base_prio_i8,
    uint32_t *out_obj_id) {
    if (out_obj_id != NULL) {
        *out_obj_id = 0u;
    }
    if (ledger == NULL || ledger->slab_buf.ptr == NULL || out_obj_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (kind < KIRA_VKSYNC_DISP_TIMELINE || kind > KIRA_VKSYNC_DISP_MUTANT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (ledger->next_obj_id == 0u || ledger->next_obj_id == UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (ledger->slot_count >= ledger->slot_capacity) {
        kira_vksync_status_t gr = vksync_disp_ledger_grow(ledger);
        if (gr != KIRA_VKSYNC_OK) {
            return gr;
        }
    }
    kira_vksync_disp_slot_t *slot = &vksync_disp_slots_ptr(ledger)[ledger->slot_count++];
    memset(slot, 0, sizeof(*slot));
    slot->obj_id = ledger->next_obj_id++;
    slot->kind = (uint32_t)kind;
    slot->sem_id = linked_sem_id;
    slot->signal_state = (kind == KIRA_VKSYNC_DISP_MUTANT) ? 1ULL : initial_state;
    slot->poison_status = (int32_t)KIRA_VKSYNC_OK;
    slot->base_prio_i8 = (base_prio_i8 < 0) ? (int8_t)0
                         : ((base_prio_i8 > 126) ? (int8_t)126 : base_prio_i8);
    slot->eff_prio_i8 = slot->base_prio_i8;
    slot->active = 1u;
    slot->guard_i8 = vksync_disp_compute_guard_i8(
        ledger->slot_count, ledger->slot_capacity, ledger->abandon_events);
    ledger->guard_i8 = slot->guard_i8;
    *out_obj_id = slot->obj_id;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_disp_signal
 *   requires:   ledger != NULL; obj_id identifies an active slot.
 *   ensures:    advances timeline monotonically, signals event, or releases mutant.
 *   terminates: always.
 *   effects:    mutates target slot state.
 */
static kira_vksync_status_t kira_vksync_disp_signal(
    kira_vksync_disp_ledger_t *ledger,
    uint32_t obj_id,
    uint64_t new_value,
    uint64_t caller_tid) {
    kira_vksync_disp_slot_t *slot = vksync_disp_find_slot(ledger, obj_id);
    if (slot == NULL) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (slot->abandoned != 0u || slot->poison_status != (int32_t)KIRA_VKSYNC_OK) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    switch ((kira_vksync_disp_kind_t)slot->kind) {
        case KIRA_VKSYNC_DISP_TIMELINE:
            if (new_value < slot->signal_state) {
                return KIRA_VKSYNC_ERR_NON_MONOTONIC;
            }
            slot->signal_state = new_value;
            return KIRA_VKSYNC_OK;
        case KIRA_VKSYNC_DISP_EVENT_NOTIFY:
        case KIRA_VKSYNC_DISP_EVENT_SYNC:
            slot->signal_state = (new_value != 0u) ? 1ULL : 0ULL;
            return KIRA_VKSYNC_OK;
        case KIRA_VKSYNC_DISP_MUTANT:
            if (slot->owner_tid == 0u || slot->owner_tid != caller_tid) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (slot->recursion > 1u) {
                slot->recursion--;
            } else {
                slot->recursion = 0u;
                slot->owner_tid = 0u;
                slot->signal_state = 1ULL;
                slot->eff_prio_i8 = slot->base_prio_i8;
            }
            return KIRA_VKSYNC_OK;
        default:
            return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
}

/*
 * Contract: kira_vksync_disp_abandon
 *   requires:   ledger != NULL; obj_id identifies an active slot.
 *   ensures:    marks slot abandoned/poisoned with monotonic abandon_seq and
 *               updates 0-float INT8 guard.
 *   terminates: always.
 *   effects:    mutates target slot and ledger abandon counters.
 */
static kira_vksync_status_t kira_vksync_disp_abandon(
    kira_vksync_disp_ledger_t *ledger,
    uint32_t obj_id,
    uint64_t owner_tid) {
    kira_vksync_disp_slot_t *slot = vksync_disp_find_slot(ledger, obj_id);
    if (slot == NULL) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    slot->abandoned = 1u;
    slot->poison_status = (int32_t)KIRA_VKSYNC_ERR_POISONED;
    slot->owner_tid = owner_tid;
    slot->recursion = 0u;
    if (ledger->abandon_events < UINT64_MAX) {
        ledger->abandon_events++;
    }
    slot->abandon_seq = ledger->abandon_events;
    slot->guard_i8 = vksync_disp_compute_guard_i8(
        ledger->slot_count, ledger->slot_capacity, ledger->abandon_events);
    ledger->guard_i8 = slot->guard_i8;
    return KIRA_VKSYNC_ERR_POISONED;
}

/*
 * Contract: vksync_disp_emit_proof
 *   requires:   out_proof != NULL && sorted != NULL.
 *   ensures:    computes deterministic replayable FIPS 180-4 SHA-256 digest over
 *               the proof header and canonical unique wait blocks.
 *   terminates: always, in O(count).
 *   effects:    writes *out_proof.
 */
static void vksync_disp_emit_proof(
    kira_vksync_disp_proof_t *out_proof,
    uint64_t proof_seq,
    uint64_t caller_tid,
    uint32_t wait_mode,
    kira_vksync_status_t status,
    size_t input_count,
    size_t unique_count,
    size_t satisfied_count,
    uint32_t winner_orig_index,
    int8_t guard_i8,
    bool poisoned,
    const kira_vksync_wait_block_t *sorted,
    size_t sorted_count) {
    static const uint8_t domain_tag[] = "KIRA_VKSYNC_DISP_PROOF_V1";
    memset(out_proof, 0, sizeof(*out_proof));
    out_proof->proof_seq = proof_seq;
    out_proof->caller_tid = caller_tid;
    out_proof->wait_mode = wait_mode;
    out_proof->status = (uint32_t)status;
    out_proof->input_count = (uint32_t)input_count;
    out_proof->unique_count = (uint32_t)unique_count;
    out_proof->satisfied_count = (uint32_t)satisfied_count;
    out_proof->winner_orig_index = winner_orig_index;
    out_proof->guard_i8 = guard_i8;
    out_proof->poisoned = poisoned ? 1u : 0u;

    vksync_sha256_ctx_t ctx;
    vksync_sha256_init(&ctx);
    vksync_sha256_update(&ctx, domain_tag, sizeof(domain_tag) - 1u);

    uint8_t hdr[42];
    vksync_write_le64(hdr + 0u, out_proof->proof_seq);
    vksync_write_le64(hdr + 8u, out_proof->caller_tid);
    vksync_write_le32(hdr + 16u, out_proof->wait_mode);
    vksync_write_le32(hdr + 20u, out_proof->status);
    vksync_write_le32(hdr + 24u, out_proof->input_count);
    vksync_write_le32(hdr + 28u, out_proof->unique_count);
    vksync_write_le32(hdr + 32u, out_proof->satisfied_count);
    vksync_write_le32(hdr + 36u, out_proof->winner_orig_index);
    hdr[40] = (uint8_t)out_proof->guard_i8;
    hdr[41] = out_proof->poisoned;
    vksync_sha256_update(&ctx, hdr, sizeof(hdr));

    for (size_t i = 0u; i < sorted_count; ++i) {
        if (sorted[i].deduped != 0u) {
            continue;
        }
        uint8_t rec[18];
        vksync_write_le32(rec + 0u, sorted[i].obj_id);
        vksync_write_le64(rec + 4u, sorted[i].target_value);
        vksync_write_le32(rec + 12u, sorted[i].orig_index);
        rec[16] = sorted[i].satisfied;
        rec[17] = sorted[i].poisoned;
        vksync_sha256_update(&ctx, rec, sizeof(rec));
    }
    vksync_sha256_final(&ctx, out_proof->sha256);
}

/*
 * Contract: kira_vksync_disp_wait_eval
 *   requires:   ledger != NULL; if count > 0 then obj_ids != NULL.
 *   ensures:    sorts targets via iterative O(n log n) heapsort using inline[4]
 *               fast path or heap slab (no VLAs, no recursion), deduplicates
 *               identical obj_ids keeping max target_value, executes two-phase
 *               check-then-satisfy for WAIT_ALL or WAIT_ANY with strict
 *               poison/abandoned priority (no mutation on poison/pending), and
 *               emits replayable SHA-256 kira_vksync_disp_proof_t when requested.
 *   terminates: always, in O(n log n + n * slot_count) worst-case.
 *   effects:    mutates satisfied dispatcher slots only when wait succeeds;
 *               updates ledger counters and optional output parameters.
 */
static kira_vksync_status_t kira_vksync_disp_wait_eval(
    kira_vksync_disp_ledger_t *ledger,
    const kira_vksync_sem_pool_t *pool,
    const uint32_t *obj_ids,
    const uint64_t *target_values,
    size_t count,
    uint64_t caller_tid,
    kira_vksync_wait_mode_t wait_mode,
    size_t *out_satisfied,
    uint32_t *out_winner_index,
    kira_vksync_disp_proof_t *out_proof) {
    if (out_satisfied != NULL) {
        *out_satisfied = 0u;
    }
    if (out_winner_index != NULL) {
        *out_winner_index = UINT32_MAX;
    }
    if (ledger == NULL || ledger->slab_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (wait_mode != KIRA_VKSYNC_WAIT_ALL && wait_mode != KIRA_VKSYNC_WAIT_ANY) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (count >= (size_t)UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (ledger->wait_calls < UINT64_MAX) {
        ledger->wait_calls++;
    }
    if (count == 0u) {
        if (ledger->proof_seq < UINT64_MAX) {
            ledger->proof_seq++;
        }
        if (out_proof != NULL) {
            kira_vksync_wait_block_t empty_wb;
            memset(&empty_wb, 0, sizeof(empty_wb));
            vksync_disp_emit_proof(out_proof, ledger->proof_seq, caller_tid,
                                   (uint32_t)wait_mode, KIRA_VKSYNC_OK,
                                   0u, 0u, 0u, UINT32_MAX,
                                   ledger->guard_i8, false, &empty_wb, 0u);
        }
        return KIRA_VKSYNC_OK;
    }
    if (obj_ids == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    kira_vksync_disp_wait_ctx_t wctx;
    kira_vksync_status_t st = vksync_disp_wait_ctx_prepare(&wctx, count);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }
    for (size_t i = 0u; i < count; ++i) {
        wctx.blocks[i].target_value = (target_values != NULL) ? target_values[i] : 0ULL;
        wctx.blocks[i].obj_id = obj_ids[i];
        wctx.blocks[i].orig_index = (uint32_t)i;
        wctx.blocks[i].wait_type = (uint32_t)wait_mode;
        wctx.blocks[i].satisfied = 0u;
        wctx.blocks[i].poisoned = 0u;
        wctx.blocks[i].deduped = 0u;
        wctx.blocks[i].reserved = 0u;
    }

    /* Canonical iterative O(n log n) heapsort + deduplication */
    vksync_disp_heapsort(wctx.blocks, count);
    size_t unique_count = 0u;
    for (size_t i = 0u; i < count; ++i) {
        if (i > 0u && wctx.blocks[i].obj_id == wctx.blocks[i - 1u].obj_id) {
            wctx.blocks[i].deduped = 1u;
            continue;
        }
        unique_count++;
    }

    /* Phase 1: check-only scan across canonical ascending unique obj_ids */
    bool any_poisoned = false;
    bool missing = false;
    size_t satisfied_count = 0u;
    size_t winner_pos = count;
    uint32_t winner_orig_index = UINT32_MAX;

    for (size_t i = 0u; i < count; ++i) {
        if (wctx.blocks[i].deduped != 0u) {
            continue;
        }
        const kira_vksync_disp_slot_t *slot =
            vksync_disp_find_slot(ledger, wctx.blocks[i].obj_id);
        if (slot == NULL) {
            missing = true;
            break;
        }

        bool is_poisoned = (slot->abandoned != 0u ||
                            slot->poison_status != (int32_t)KIRA_VKSYNC_OK);
        uint64_t eff_val = slot->signal_state;
        if (pool != NULL && slot->sem_id != KIRA_VKSYNC_DISP_SEM_NONE &&
            slot->sem_id < KIRA_VKSYNC_MAX_SEMAPHORES &&
            pool->slots[slot->sem_id].active) {
            if (pool->slots[slot->sem_id].poison_status != KIRA_VKSYNC_OK) {
                is_poisoned = true;
            }
            if (pool->slots[slot->sem_id].value > eff_val) {
                eff_val = pool->slots[slot->sem_id].value;
            }
        }
        if (is_poisoned) {
            wctx.blocks[i].poisoned = 1u;
            any_poisoned = true;
            continue;
        }

        bool sat = false;
        switch ((kira_vksync_disp_kind_t)slot->kind) {
            case KIRA_VKSYNC_DISP_TIMELINE:
                sat = (eff_val >= wctx.blocks[i].target_value);
                break;
            case KIRA_VKSYNC_DISP_EVENT_NOTIFY:
            case KIRA_VKSYNC_DISP_EVENT_SYNC:
                sat = (slot->signal_state != 0u);
                break;
            case KIRA_VKSYNC_DISP_MUTANT:
                sat = (caller_tid != 0u &&
                       (slot->owner_tid == 0u || slot->owner_tid == caller_tid));
                break;
            default:
                sat = false;
                break;
        }
        if (sat) {
            wctx.blocks[i].satisfied = 1u;
            satisfied_count++;
            if (wctx.blocks[i].orig_index < winner_orig_index) {
                winner_orig_index = wctx.blocks[i].orig_index;
                winner_pos = i;
            }
        }
    }

    /* Phase 2: determine outcome and satisfy atomically with zero mutation on fail */
    kira_vksync_status_t result = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
    if (missing) {
        result = KIRA_VKSYNC_ERR_NOT_FOUND;
    } else if (any_poisoned) {
        result = KIRA_VKSYNC_ERR_POISONED;
    } else if (wait_mode == KIRA_VKSYNC_WAIT_ALL) {
        if (satisfied_count == unique_count) {
            for (size_t i = 0u; i < count; ++i) {
                if (wctx.blocks[i].deduped != 0u) {
                    continue;
                }
                kira_vksync_disp_slot_t *slot =
                    vksync_disp_find_slot(ledger, wctx.blocks[i].obj_id);
                if (slot == NULL) {
                    continue;
                }
                if (slot->wait_count < UINT64_MAX) {
                    slot->wait_count++;
                }
                if (slot->kind == KIRA_VKSYNC_DISP_EVENT_SYNC) {
                    slot->signal_state = 0ULL;
                } else if (slot->kind == KIRA_VKSYNC_DISP_MUTANT) {
                    if (slot->owner_tid == 0u) {
                        slot->owner_tid = caller_tid;
                        slot->recursion = 1u;
                        slot->signal_state = 0ULL;
                    } else if (slot->recursion < UINT32_MAX) {
                        slot->recursion++;
                    }
                }
            }
            if (ledger->satisfy_events < UINT64_MAX) {
                ledger->satisfy_events++;
            }
            result = KIRA_VKSYNC_OK;
        }
    } else {
        if (satisfied_count > 0u && winner_pos < count) {
            kira_vksync_disp_slot_t *slot =
                vksync_disp_find_slot(ledger, wctx.blocks[winner_pos].obj_id);
            if (slot != NULL) {
                if (slot->wait_count < UINT64_MAX) {
                    slot->wait_count++;
                }
                if (slot->kind == KIRA_VKSYNC_DISP_EVENT_SYNC) {
                    slot->signal_state = 0ULL;
                } else if (slot->kind == KIRA_VKSYNC_DISP_MUTANT) {
                    if (slot->owner_tid == 0u) {
                        slot->owner_tid = caller_tid;
                        slot->recursion = 1u;
                        slot->signal_state = 0ULL;
                    } else if (slot->recursion < UINT32_MAX) {
                        slot->recursion++;
                    }
                }
            }
            if (ledger->satisfy_events < UINT64_MAX) {
                ledger->satisfy_events++;
            }
            result = KIRA_VKSYNC_OK;
        }
    }

    if (ledger->proof_seq < UINT64_MAX) {
        ledger->proof_seq++;
    }
    if (out_satisfied != NULL) {
        *out_satisfied = satisfied_count;
    }
    if (out_winner_index != NULL && result == KIRA_VKSYNC_OK) {
        *out_winner_index = winner_orig_index;
    }
    if (out_proof != NULL) {
        vksync_disp_emit_proof(out_proof, ledger->proof_seq, caller_tid,
                               (uint32_t)wait_mode, result,
                               count, unique_count, satisfied_count,
                               (result == KIRA_VKSYNC_OK) ? winner_orig_index : UINT32_MAX,
                               ledger->guard_i8, any_poisoned,
                               wctx.blocks, count);
    }

    vksync_disp_wait_ctx_release(&wctx);
    return result;
}

/* =========================================================================
 * Study 158: HugePage Wait-For Graph Arena, Iterative O(V+E) Deadlock
 * Cycle Rejection, Scoped Owner Abandonment & 0-Float INT8 Contention Score
 * ========================================================================= */

#define KIRA_VKSYNC_WGRAPH_MAGIC          0x4B565747u /* "KVWG" */
#define KIRA_VKSYNC_WGRAPH_SLAB_HDR_BYTES 64u
#define KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS \
    ((uint32_t)((KIRA_HUGEPAGE_SIZE - KIRA_VKSYNC_WGRAPH_SLAB_HDR_BYTES) / 64u))
#define KIRA_VKSYNC_WGRAPH_CONTENTION_FAIL 127

enum {
    KIRA_VKSYNC_WBLK_FREE      = 0u,
    KIRA_VKSYNC_WBLK_ACTIVE    = 1u,
    KIRA_VKSYNC_WBLK_SATISFIED = 2u,
    KIRA_VKSYNC_WBLK_ABANDONED = 3u
};

/* Exact 64-byte runtime wait-block record (NT KWAIT_BLOCK analog). */
typedef struct {
    uint64_t waiter_tid;
    uint64_t owner_tid;
    uint64_t wait_value;
    uint64_t seq;
    uint32_t sem_id;
    uint32_t block_id;
    uint32_t next_waiter_blk;
    uint32_t next_sem_blk;
    uint8_t  wait_mode;
    uint8_t  state;
    uint8_t  abandoned;
    int8_t   contention_i8;
    uint8_t  reserved[12];
} kira_vksync_wblock_t;

/* Header stored at the base of each chained 2 MiB HugePage slab. */
typedef struct kira_vksync_wgraph_slab {
    kira_huge_buf_t                 buf;
    struct kira_vksync_wgraph_slab *next;
    uint32_t                        capacity;
    uint32_t                        used;
    uint32_t                        slab_index;
    uint32_t                        reserved0;
    uint8_t                         reserved1[16];
} kira_vksync_wgraph_slab_t;

/* Compact <= 64 B handle owning an unbounded chain of 2 MiB HugePage slabs. */
typedef struct {
    kira_vksync_wgraph_slab_t *head;
    kira_vksync_wgraph_slab_t *tail;
    uint64_t                   next_seq;
    uint32_t                   slab_count;
    uint32_t                   total_blocks;
    uint32_t                   active_blocks;
    uint32_t                   abandoned_blocks;
    uint32_t                   cycle_rejects;
    uint32_t                   magic;
    int8_t                     contention_i8;
    uint8_t                    flags;
    uint8_t                    reserved[6];
} kira_vksync_wgraph_arena_t;

_Static_assert(sizeof(kira_vksync_wblock_t) == 64u,
               "kira_vksync_wblock_t must remain exactly 64 bytes");
_Static_assert(sizeof(kira_vksync_wgraph_slab_t) <= KIRA_VKSYNC_WGRAPH_SLAB_HDR_BYTES,
               "kira_vksync_wgraph_slab_t header must fit in 64 bytes");
_Static_assert(sizeof(kira_vksync_wgraph_arena_t) <= 64u,
               "kira_vksync_wgraph_arena_t handle must stay <= 64 B");

/*
 * Contract: kira_vksync_wgraph_contention_score_i8
 *   requires:   none.
 *   ensures:    computes a 0-float INT8 contention score in [0, 126], or returns
 *               127 (fail-closed) when cycle_detected is true.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_vksync_wgraph_contention_score_i8(uint32_t active_edges,
                                                     uint32_t max_depth,
                                                     uint32_t abandon_count,
                                                     bool cycle_detected) {
    if (cycle_detected) {
        return (int8_t)KIRA_VKSYNC_WGRAPH_CONTENTION_FAIL;
    }
    uint32_t score = 0u;
    score += (active_edges > 64u) ? 64u : active_edges;
    uint32_t depth_term = (max_depth > 15u) ? 30u : (max_depth * 2u);
    uint32_t aband_term = (abandon_count > 8u) ? 32u : (abandon_count * 4u);
    score += depth_term;
    score += aband_term;
    if (score > 126u) {
        score = 126u;
    }
    return (int8_t)score;
}

/*
 * Contract: vksync_wgraph_slab_blocks
 *   requires:   slab != NULL && slab->buf.ptr != NULL.
 *   ensures:    returns 64-byte-aligned block array pointer following the 64 B slab header.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vksync_wblock_t *vksync_wgraph_slab_blocks(
    const kira_vksync_wgraph_slab_t *slab) {
    return (kira_vksync_wblock_t *)((uint8_t *)slab->buf.ptr +
                                    KIRA_VKSYNC_WGRAPH_SLAB_HDR_BYTES);
}

/*
 * Contract: vksync_wgraph_alloc_slab
 *   requires:   arena != NULL.
 *   ensures:    allocates and zero-initializes a new 2 MiB HugePage slab with
 *               KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS 64 B blocks, appends it to
 *               arena's slab chain (no 4 MiB cap), and returns OK.
 *   terminates: always (constant-time).
 *   effects:    maps 2 MiB HugePage slab and updates arena->head/tail/slab_count.
 */
static kira_vksync_status_t vksync_wgraph_alloc_slab(
    kira_vksync_wgraph_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (arena->total_blocks > UINT32_MAX - KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_huge_buf_t buf = { 0 };
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &buf)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_wgraph_slab_t *slab = (kira_vksync_wgraph_slab_t *)buf.ptr;
    memset(slab, 0, sizeof(*slab));
    slab->buf = buf;
    slab->next = NULL;
    slab->capacity = KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS;
    slab->used = 0u;
    slab->slab_index = arena->slab_count;

    if (arena->tail == NULL) {
        arena->head = slab;
        arena->tail = slab;
    } else {
        arena->tail->next = slab;
        arena->tail = slab;
    }
    arena->slab_count++;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_wgraph_arena_init
 *   requires:   arena != NULL.
 *   ensures:    initializes *arena and maps its initial 2 MiB HugePage slab.
 *   terminates: always (constant-time).
 *   effects:    mutates *arena and allocates 2 MiB HugePage backing memory.
 */
static kira_vksync_status_t kira_vksync_wgraph_arena_init(
    kira_vksync_wgraph_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(arena, 0, sizeof(*arena));
    arena->next_seq = 1ULL;
    arena->magic = KIRA_VKSYNC_WGRAPH_MAGIC;
    arena->contention_i8 = 0;
    kira_vksync_status_t st = vksync_wgraph_alloc_slab(arena);
    if (st != KIRA_VKSYNC_OK) {
        memset(arena, 0, sizeof(*arena));
        return st;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_wgraph_arena_destroy
 *   requires:   none (safe on NULL or zeroed arena).
 *   ensures:    releases every chained 2 MiB HugePage slab and zeroes *arena.
 *   terminates: always, in O(arena->slab_count).
 *   effects:    frees slab mappings and zeroes *arena.
 */
static void kira_vksync_wgraph_arena_destroy(kira_vksync_wgraph_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_vksync_wgraph_slab_t *cur = arena->head;
    while (cur != NULL) {
        kira_vksync_wgraph_slab_t *next = cur->next;
        kira_huge_buf_t buf = cur->buf;
        kira_huge_free(&buf);
        cur = next;
    }
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_vksync_wgraph_get_block
 *   requires:   arena != NULL with valid magic.
 *   ensures:    returns pointer to block_id inside the chained slabs, or NULL if out of range.
 *   terminates: always, in O(arena->slab_count).
 *   effects:    none (pure).
 */
static kira_vksync_wblock_t *kira_vksync_wgraph_get_block(
    const kira_vksync_wgraph_arena_t *arena,
    uint32_t block_id) {
    if (arena == NULL || arena->magic != KIRA_VKSYNC_WGRAPH_MAGIC ||
        block_id >= arena->total_blocks) {
        return NULL;
    }
    uint32_t slab_idx = block_id / KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS;
    uint32_t offset = block_id % KIRA_VKSYNC_WGRAPH_SLAB_BLOCKS;
    kira_vksync_wgraph_slab_t *slab = arena->head;
    for (uint32_t i = 0u; i < slab_idx && slab != NULL; ++i) {
        slab = slab->next;
    }
    if (slab == NULL || offset >= slab->used) {
        return NULL;
    }
    return &vksync_wgraph_slab_blocks(slab)[offset];
}

/*
 * Contract: vksync_wgraph_tid_visited
 *   requires:   count <= capacity.
 *   ensures:    returns true iff tid is present in visited[0..count-1].
 *   terminates: always, in O(count).
 *   effects:    none (pure).
 */
static bool vksync_wgraph_tid_visited(const uint64_t *visited,
                                      uint32_t count,
                                      uint64_t tid) {
    for (uint32_t i = 0u; i < count; ++i) {
        if (visited[i] == tid) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_vksync_wgraph_has_cycle_dfs
 *   requires:   arena != NULL with valid magic; new_waiter_tid != 0; new_owner_tid != 0.
 *   ensures:    performs an iterative O(V + E) Wait-For DFS starting from new_owner_tid
 *               to determine whether adding edge (new_waiter_tid -> new_owner_tid) would
 *               close a cycle; returns ERR_CYCLE_DEADLOCK on cycle (including self-cycle),
 *               OK if acyclic, or ERR_CAPACITY on workspace allocation failure.
 *               Never recurses and never allocates stack frames >= 64 KiB.
 *   terminates: always, bounded by active_blocks + 1 nodes explored.
 *   effects:    temporarily allocates/frees HugePage workspace when active_blocks > 63.
 */
static kira_vksync_status_t kira_vksync_wgraph_has_cycle_dfs(
    const kira_vksync_wgraph_arena_t *arena,
    uint64_t new_waiter_tid,
    uint64_t new_owner_tid) {
    if (arena == NULL || arena->magic != KIRA_VKSYNC_WGRAPH_MAGIC) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (new_waiter_tid == 0ULL || new_owner_tid == 0ULL) {
        return KIRA_VKSYNC_OK;
    }
    if (new_waiter_tid == new_owner_tid) {
        return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
    }
    if (arena->active_blocks == 0u) {
        return KIRA_VKSYNC_OK;
    }

    uint64_t stack_buf_small[64];
    uint64_t visited_buf_small[64];
    uint64_t *dfs_stack = stack_buf_small;
    uint64_t *visited = visited_buf_small;
    kira_huge_buf_t ws_buf = { NULL, 0u, false };
    uint32_t cap = 64u;

    uint32_t needed = (arena->active_blocks < UINT32_MAX) ? (arena->active_blocks + 1u) : UINT32_MAX;
    if (needed > cap) {
        size_t n_sz = (size_t)needed;
        if (n_sz > (SIZE_MAX / 2u) || (n_sz * 2u) > (SIZE_MAX / sizeof(uint64_t))) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        size_t ws_bytes = n_sz * 2u * sizeof(uint64_t);
        if (!kira_huge_alloc(ws_bytes, false, &ws_buf)) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        dfs_stack = (uint64_t *)ws_buf.ptr;
        visited = dfs_stack + needed;
        cap = needed;
    }

    uint32_t sp = 0u;
    uint32_t visited_count = 0u;
    dfs_stack[sp++] = new_owner_tid;
    kira_vksync_status_t status = KIRA_VKSYNC_OK;

    while (sp > 0u) {
        uint64_t cur_tid = dfs_stack[--sp];
        if (cur_tid == new_waiter_tid) {
            status = KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
            break;
        }
        if (vksync_wgraph_tid_visited(visited, visited_count, cur_tid)) {
            continue;
        }
        if (visited_count < cap) {
            visited[visited_count++] = cur_tid;
        }
        for (kira_vksync_wgraph_slab_t *slab = arena->head; slab != NULL; slab = slab->next) {
            const kira_vksync_wblock_t *blocks = vksync_wgraph_slab_blocks(slab);
            for (uint32_t i = 0u; i < slab->used; ++i) {
                const kira_vksync_wblock_t *blk = &blocks[i];
                if (blk->state != KIRA_VKSYNC_WBLK_ACTIVE ||
                    blk->waiter_tid != cur_tid ||
                    blk->owner_tid == 0ULL) {
                    continue;
                }
                if (blk->owner_tid == new_waiter_tid) {
                    status = KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
                    sp = 0u;
                    break;
                }
                if (!vksync_wgraph_tid_visited(visited, visited_count, blk->owner_tid) &&
                    sp < cap) {
                    dfs_stack[sp++] = blk->owner_tid;
                }
            }
            if (status == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK) {
                break;
            }
        }
    }

    if (ws_buf.ptr != NULL) {
        kira_huge_free(&ws_buf);
    }
    return status;
}

/*
 * Contract: kira_vksync_wgraph_add_wait
 *   requires:   arena != NULL with valid magic; waiter_tid != 0; wait_mode in {WAIT_ANY, WAIT_ALL}.
 *   ensures:    rejects cycles via iterative DFS (ERR_CYCLE_DEADLOCK) before insertion;
 *               allocates a 64 B wblock in the tail 2 MiB slab (chaining a new slab if full,
 *               no 4 MiB cap), updates contention_i8, and writes *out_block_id if non-NULL.
 *   terminates: always, bounded by iterative DFS and slab chain length.
 *   effects:    may chain a new 2 MiB slab and mutate *arena / *out_block_id.
 */
static kira_vksync_status_t kira_vksync_wgraph_add_wait(
    kira_vksync_wgraph_arena_t *arena,
    uint64_t waiter_tid,
    uint64_t owner_tid,
    uint32_t sem_id,
    uint64_t wait_value,
    uint8_t wait_mode,
    uint32_t *out_block_id) {
    if (out_block_id != NULL) {
        *out_block_id = KIRA_VKSYNC_INVALID_ID;
    }
    if (arena == NULL || arena->magic != KIRA_VKSYNC_WGRAPH_MAGIC ||
        waiter_tid == 0ULL ||
        (wait_mode != (uint8_t)KIRA_VKSYNC_WAIT_ANY &&
         wait_mode != (uint8_t)KIRA_VKSYNC_WAIT_ALL)) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (owner_tid != 0ULL) {
        kira_vksync_status_t cyc =
            kira_vksync_wgraph_has_cycle_dfs(arena, waiter_tid, owner_tid);
        if (cyc != KIRA_VKSYNC_OK) {
            if (cyc == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK) {
                if (arena->cycle_rejects < UINT32_MAX) {
                    arena->cycle_rejects++;
                }
                arena->contention_i8 = kira_vksync_wgraph_contention_score_i8(
                    arena->active_blocks, arena->cycle_rejects,
                    arena->abandoned_blocks, true);
            }
            return cyc;
        }
    }

    if (arena->tail == NULL || arena->tail->used >= arena->tail->capacity) {
        kira_vksync_status_t st = vksync_wgraph_alloc_slab(arena);
        if (st != KIRA_VKSYNC_OK) {
            return st;
        }
    }
    if (arena->total_blocks == UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_vksync_wgraph_slab_t *slab = arena->tail;
    uint32_t block_id = arena->total_blocks++;
    kira_vksync_wblock_t *blk = &vksync_wgraph_slab_blocks(slab)[slab->used++];
    memset(blk, 0, sizeof(*blk));
    blk->waiter_tid = waiter_tid;
    blk->owner_tid = owner_tid;
    blk->wait_value = wait_value;
    blk->seq = arena->next_seq++;
    blk->sem_id = sem_id;
    blk->block_id = block_id;
    blk->next_waiter_blk = KIRA_VKSYNC_INVALID_ID;
    blk->next_sem_blk = KIRA_VKSYNC_INVALID_ID;
    blk->wait_mode = wait_mode;
    blk->state = KIRA_VKSYNC_WBLK_ACTIVE;
    blk->abandoned = 0u;

    arena->active_blocks++;
    int8_t score = kira_vksync_wgraph_contention_score_i8(
        arena->active_blocks, arena->cycle_rejects,
        arena->abandoned_blocks, false);
    blk->contention_i8 = score;
    arena->contention_i8 = score;

    if (out_block_id != NULL) {
        *out_block_id = block_id;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_wgraph_release_block
 *   requires:   arena != NULL with valid magic.
 *   ensures:    transitions an ACTIVE wait-block to SATISFIED, decrements active_blocks,
 *               and recomputes arena contention_i8.
 *   terminates: always, in O(arena->slab_count).
 *   effects:    mutates block state and arena counters.
 */
static kira_vksync_status_t kira_vksync_wgraph_release_block(
    kira_vksync_wgraph_arena_t *arena,
    uint32_t block_id) {
    kira_vksync_wblock_t *blk = kira_vksync_wgraph_get_block(arena, block_id);
    if (blk == NULL) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (blk->state != KIRA_VKSYNC_WBLK_ACTIVE) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    blk->state = KIRA_VKSYNC_WBLK_SATISFIED;
    if (arena->active_blocks > 0u) {
        arena->active_blocks--;
    }
    arena->contention_i8 = kira_vksync_wgraph_contention_score_i8(
        arena->active_blocks, arena->cycle_rejects,
        arena->abandoned_blocks, false);
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_wgraph_abandon_owner
 *   requires:   arena != NULL with valid magic; dead_owner_tid != 0.
 *   ensures:    marks ONLY active wait-blocks owned by dead_owner_tid as ABANDONED
 *               (scoped abandonment distinct from global semaphore poison_status),
 *               updates active_blocks/abandoned_blocks/contention_i8, and writes
 *               *out_abandoned_count when non-NULL.
 *               Returns ERR_POISONED if >= 1 block was abandoned, else OK.
 *   terminates: always, in O(arena->total_blocks).
 *   effects:    mutates matching blocks and arena counters.
 */
static kira_vksync_status_t kira_vksync_wgraph_abandon_owner(
    kira_vksync_wgraph_arena_t *arena,
    uint64_t dead_owner_tid,
    uint32_t *out_abandoned_count) {
    if (out_abandoned_count != NULL) {
        *out_abandoned_count = 0u;
    }
    if (arena == NULL || arena->magic != KIRA_VKSYNC_WGRAPH_MAGIC ||
        dead_owner_tid == 0ULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    uint32_t count = 0u;
    for (kira_vksync_wgraph_slab_t *slab = arena->head; slab != NULL; slab = slab->next) {
        kira_vksync_wblock_t *blocks = vksync_wgraph_slab_blocks(slab);
        for (uint32_t i = 0u; i < slab->used; ++i) {
            kira_vksync_wblock_t *blk = &blocks[i];
            if (blk->state == KIRA_VKSYNC_WBLK_ACTIVE &&
                blk->owner_tid == dead_owner_tid) {
                blk->state = KIRA_VKSYNC_WBLK_ABANDONED;
                blk->abandoned = 1u;
                if (arena->active_blocks > 0u) {
                    arena->active_blocks--;
                }
                if (arena->abandoned_blocks < UINT32_MAX) {
                    arena->abandoned_blocks++;
                }
                if (count < UINT32_MAX) {
                    count++;
                }
            }
        }
    }
    arena->contention_i8 = kira_vksync_wgraph_contention_score_i8(
        arena->active_blocks, arena->cycle_rejects,
        arena->abandoned_blocks, false);
    if (out_abandoned_count != NULL) {
        *out_abandoned_count = count;
    }
    return (count > 0u) ? KIRA_VKSYNC_ERR_POISONED : KIRA_VKSYNC_OK;
}

/* =========================================================================
 * 2 MiB HugePage Timeline Barrier Batch Arena & INT8 Pressure Guard
 * ========================================================================= */

#define KIRA_VKSYNC_TLBATCH_MAGIC          0x56544C42u
#define KIRA_VKSYNC_TLBATCH_ENTRY_SIZE     40u
#define KIRA_VKSYNC_TLBATCH_GUARD_FAIL     ((int8_t)127)
#define KIRA_VKSYNC_TLBATCH_GUARD_MAX_OK   ((int8_t)126)

typedef struct {
    uint32_t             sem_id;
    uint32_t             flags;
    uint64_t             wait_value;
    uint64_t             signal_value;
    kira_vksync_stage2_t src_stage;
    kira_vksync_stage2_t dst_stage;
} kira_vksync_tlbatch_entry_t;

_Static_assert(sizeof(kira_vksync_tlbatch_entry_t) == KIRA_VKSYNC_TLBATCH_ENTRY_SIZE,
               "kira_vksync_tlbatch_entry_t must be tightly packed at 40 bytes");

typedef struct {
    kira_huge_buf_t buf;
    uint32_t        capacity;
    uint32_t        count;
    uint32_t        magic;
    int8_t          pressure_i8;
    uint8_t         pad[3];
} kira_vksync_tlbatch_arena_t;

/*
 * Contract: kira_vksync_tl_pressure_guard_i8
 *   requires:   none (all inputs are unsigned integer counts).
 *   ensures:    computes a zero-float INT8 timeline semaphore pressure score
 *               in [0, 126] for valid non-poisoned states, or returns 127
 *               fail-closed when max_sems == 0, active_sems > max_sems, or
 *               poisoned_sems > 0.
 *   terminates: always (constant-time, O(1)).
 *   effects:    none (pure).
 */
static int8_t kira_vksync_tl_pressure_guard_i8(uint32_t active_sems,
                                                 uint32_t max_sems,
                                                 uint32_t pending_waits,
                                                 uint32_t poisoned_sems) {
    if (max_sems == 0u || active_sems > max_sems || poisoned_sems > 0u) {
        return KIRA_VKSYNC_TLBATCH_GUARD_FAIL;
    }
    uint64_t occ_q7 = ((uint64_t)active_sems * 96ULL) / (uint64_t)max_sems;
    uint64_t wait_q7 = ((uint64_t)pending_waits > 30ULL) ? 30ULL : (uint64_t)pending_waits;
    uint64_t total = occ_q7 + wait_q7;
    if (total > (uint64_t)KIRA_VKSYNC_TLBATCH_GUARD_MAX_OK) {
        total = (uint64_t)KIRA_VKSYNC_TLBATCH_GUARD_MAX_OK;
    }
    return (int8_t)total;
}

/*
 * Contract: kira_vksync_tlbatch_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates at least one 2 MiB MADV_HUGEPAGE-backed slab via
 *               kira_huge_alloc_tier with no fixed 4 MiB upper cap, sets
 *               capacity = mapped_len / sizeof(entry), count = 0, and
 *               pressure_i8 = 0; leaves *arena zeroed on failure.
 *   terminates: always, O(1) allocation.
 *   effects:    allocates memory via kira_huge_alloc_tier and mutates *arena.
 */
static kira_vksync_status_t kira_vksync_tlbatch_arena_init(
    kira_vksync_tlbatch_arena_t *arena,
    size_t min_entries) {
    if (arena == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(arena, 0, sizeof(*arena));
    size_t req_bytes = KIRA_HUGEPAGE_SIZE;
    if (min_entries > 0u) {
        if (min_entries > SIZE_MAX / sizeof(kira_vksync_tlbatch_entry_t)) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        size_t need = min_entries * sizeof(kira_vksync_tlbatch_entry_t);
        if (need > req_bytes) {
            req_bytes = need;
        }
    }
    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf) ||
        !kira_huge_truss_buf_valid(&arena->buf, req_bytes)) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    size_t actual_bytes = (arena->buf.mapped_len > 0u) ? arena->buf.mapped_len : req_bytes;
    size_t cap = actual_bytes / sizeof(kira_vksync_tlbatch_entry_t);
    if (cap == 0u) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (cap > (size_t)UINT32_MAX) {
        cap = (size_t)UINT32_MAX;
    }
    arena->capacity = (uint32_t)cap;
    arena->count = 0u;
    arena->magic = KIRA_VKSYNC_TLBATCH_MAGIC;
    arena->pressure_i8 = 0;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_tlbatch_arena_destroy
 *   requires:   none (no-op if arena == NULL).
 *   ensures:    releases the backing hugepage buffer and zeroes *arena.
 *   terminates: always, O(1).
 *   effects:    frees arena->buf and zeroes *arena.
 */
static void kira_vksync_tlbatch_arena_destroy(kira_vksync_tlbatch_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_vksync_tlbatch_arena_push
 *   requires:   arena != NULL && entry != NULL && arena->magic == KIRA_VKSYNC_TLBATCH_MAGIC.
 *   ensures:    rejects fail-closed when pressure_i8 == 127 or entry has invalid
 *               monotonic progression (signal_value < wait_value); otherwise grows
 *               the 2 MiB-tiered slab by doubling when full (no 4 MiB cap, overflow
 *               checked), appends *entry, increments arena->count, and updates
 *               arena->pressure_i8 in [0, 126].
 *   terminates: always, O(1) amortized (O(count) on slab growth).
 *   effects:    may reallocate arena->buf; mutates *arena.
 */
static kira_vksync_status_t kira_vksync_tlbatch_arena_push(
    kira_vksync_tlbatch_arena_t *arena,
    const kira_vksync_tlbatch_entry_t *entry) {
    if (arena == NULL || entry == NULL || arena->magic != KIRA_VKSYNC_TLBATCH_MAGIC ||
        arena->buf.ptr == NULL || arena->capacity == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (arena->pressure_i8 < 0 || arena->pressure_i8 >= KIRA_VKSYNC_TLBATCH_GUARD_FAIL) {
        return KIRA_VKSYNC_ERR_POISONED;
    }
    if (arena->count > arena->capacity) {
        arena->pressure_i8 = KIRA_VKSYNC_TLBATCH_GUARD_FAIL;
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (entry->signal_value < entry->wait_value) {
        arena->pressure_i8 = KIRA_VKSYNC_TLBATCH_GUARD_FAIL;
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    if (arena->count >= arena->capacity) {
        if (arena->capacity > UINT32_MAX / 2u) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        size_t new_cap = (size_t)arena->capacity * 2u;
        if (new_cap > SIZE_MAX / sizeof(kira_vksync_tlbatch_entry_t)) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        size_t new_bytes = new_cap * sizeof(kira_vksync_tlbatch_entry_t);
        kira_huge_buf_t next_buf = { 0 };
        if (!kira_huge_alloc_tier(new_bytes, KIRA_HUGE_TIER_2M, true, &next_buf) ||
            !kira_huge_truss_buf_valid(&next_buf, new_bytes)) {
            kira_huge_free(&next_buf);
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        memcpy(next_buf.ptr, arena->buf.ptr,
               (size_t)arena->count * sizeof(kira_vksync_tlbatch_entry_t));
        kira_huge_free(&arena->buf);
        arena->buf = next_buf;
        size_t actual_bytes = (arena->buf.mapped_len > 0u) ? arena->buf.mapped_len : new_bytes;
        size_t actual_cap = actual_bytes / sizeof(kira_vksync_tlbatch_entry_t);
        if (actual_cap > (size_t)UINT32_MAX) {
            actual_cap = (size_t)UINT32_MAX;
        }
        arena->capacity = (uint32_t)actual_cap;
    }
    kira_vksync_tlbatch_entry_t *entries = (kira_vksync_tlbatch_entry_t *)arena->buf.ptr;
    entries[arena->count++] = *entry;
    arena->pressure_i8 = kira_vksync_tl_pressure_guard_i8(
        arena->count, arena->capacity, 0u, 0u);
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_tlbatch_arena_reset
 *   requires:   arena != NULL && arena->magic == KIRA_VKSYNC_TLBATCH_MAGIC.
 *   ensures:    resets count = 0 and pressure_i8 = 0 without freeing the mapping;
 *               if release_pages is true and mapped_len >= KIRA_HUGEPAGE_SIZE,
 *               advises MADV_DONTNEED via kira_huge_dontneed to trim Peak RSS.
 *   terminates: always, O(1).
 *   effects:    mutates arena->count, arena->pressure_i8; may discard physical pages.
 */
static void kira_vksync_tlbatch_arena_reset(kira_vksync_tlbatch_arena_t *arena,
                                            bool release_pages) {
    if (arena == NULL || arena->magic != KIRA_VKSYNC_TLBATCH_MAGIC) {
        return;
    }
    arena->count = 0u;
    arena->pressure_i8 = 0;
    if (release_pages && arena->buf.ptr != NULL &&
        arena->buf.mapped_len >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len);
    }
}

/* =========================================================================
 * Built-in Layer-3 Selftest
 * ========================================================================= */

typedef struct {
    uint32_t calls;
    kira_vksync_status_t last_status;
    uint64_t last_val;
} vksync_selftest_cb_ctx_t;

/*
 * Contract: vksync_selftest_wait_cb
 *   requires:   none (no-op if user_ctx == NULL).
 *   ensures:    records callback invocation count, status, and observed value.
 *   terminates: always (constant-time).
 *   effects:    mutates *(vksync_selftest_cb_ctx_t *)user_ctx.
 */
static void vksync_selftest_wait_cb(kira_vksync_waiter_t *waiter,
                                    kira_vksync_status_t status,
                                    uint64_t current_value,
                                    void *user_ctx) {
    (void)waiter;
    vksync_selftest_cb_ctx_t *ctx = (vksync_selftest_cb_ctx_t *)user_ctx;
    if (ctx != NULL) {
        ctx->calls++;
        ctx->last_status = status;
        ctx->last_val = current_value;
    }
}

typedef struct {
    uint64_t order[8];
    uint32_t count;
    kira_vksync_status_t last_status;
} vksync_selftest_order_ctx_t;

/*
 * Contract: vksync_selftest_order_cb
 *   requires:   none (no-op if user_ctx == NULL).
 *   ensures:    appends waiter->wait_value to ctx->order (bounded to 8 entries)
 *               and records callback count and last status.
 *   terminates: always (constant-time).
 *   effects:    mutates *(vksync_selftest_order_ctx_t *)user_ctx.
 */
static void vksync_selftest_order_cb(kira_vksync_waiter_t *waiter,
                                     kira_vksync_status_t status,
                                     uint64_t current_value,
                                     void *user_ctx) {
    (void)current_value;
    vksync_selftest_order_ctx_t *ctx = (vksync_selftest_order_ctx_t *)user_ctx;
    if (ctx != NULL) {
        if (ctx->count < 8u && waiter != NULL) {
            ctx->order[ctx->count] = waiter->wait_value;
        }
        ctx->count++;
        ctx->last_status = status;
    }
}

typedef struct {
    uint32_t signal_calls;
    uint32_t wait_calls;
    uint64_t last_signal_val;
    int last_fd;
} vksync_selftest_hook_ctx_t;

/*
 * Contract: vksync_selftest_signal_hook
 *   requires:   user_ctx != NULL.
 *   ensures:    records signal hook invocation metadata.
 *   terminates: always (constant-time).
 *   effects:    mutates *(vksync_selftest_hook_ctx_t *)user_ctx.
 */
static kira_vksync_status_t vksync_selftest_signal_hook(
    uint32_t sem_id,
    uint64_t value,
    int event_fd,
    void *user_ctx) {
    (void)sem_id;
    vksync_selftest_hook_ctx_t *hctx = (vksync_selftest_hook_ctx_t *)user_ctx;
    if (hctx != NULL) {
        hctx->signal_calls++;
        hctx->last_signal_val = value;
        hctx->last_fd = event_fd;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_selftest_wait_hook
 *   requires:   user_ctx != NULL.
 *   ensures:    records wait hook invocation and returns KIRA_VKSYNC_ERR_TIMEOUT.
 *   terminates: always (constant-time).
 *   effects:    mutates *(vksync_selftest_hook_ctx_t *)user_ctx.
 */
static kira_vksync_status_t vksync_selftest_wait_hook(
    uint32_t sem_id,
    uint64_t wait_value,
    uint64_t timeout_ns,
    bool wait_avail,
    int event_fd,
    void *user_ctx) {
    (void)sem_id;
    (void)wait_value;
    (void)timeout_ns;
    (void)wait_avail;
    vksync_selftest_hook_ctx_t *hctx = (vksync_selftest_hook_ctx_t *)user_ctx;
    if (hctx != NULL) {
        hctx->wait_calls++;
        hctx->last_fd = event_fd;
    }
    return KIRA_VKSYNC_ERR_TIMEOUT;
}

typedef struct {
    uint32_t calls;
    kira_vksync_wg_state_t last_state;
    uint32_t last_index;
    kira_vksync_status_t last_status;
} vksync_selftest_wg_ctx_t;

/*
 * Contract: vksync_selftest_wg_cb
 *   requires:   none (no-op if user_ctx == NULL).
 *   ensures:    records wait-group callback invocation count, terminal state, index, and status.
 *   terminates: always (constant-time).
 *   effects:    mutates *(vksync_selftest_wg_ctx_t *)user_ctx.
 */
static void vksync_selftest_wg_cb(kira_vksync_wait_group_t *group,
                                  kira_vksync_wg_state_t terminal_state,
                                  uint32_t satisfied_index,
                                  kira_vksync_status_t status,
                                  void *user_ctx) {
    (void)group;
    vksync_selftest_wg_ctx_t *ctx = (vksync_selftest_wg_ctx_t *)user_ctx;
    if (ctx != NULL) {
        ctx->calls++;
        ctx->last_state = terminal_state;
        ctx->last_index = satisfied_index;
        ctx->last_status = status;
    }
}

/* =========================================================================
 * Study 159 Lane 09: Canonical Multi-Surface Device-Lock &
 * Generation-Stamped Sync Coordinator
 * ========================================================================= */

#define KIRA_VKSYNC_SURF_MAGIC          0x53555246u /* 'SURF' */
#define KIRA_VKSYNC_SURF_INLINE_MAX     8u
#define KIRA_VKSYNC_SURF_DEFAULT_CAP    64u
#define KIRA_VKSYNC_SURF_GUARD_MAX_OK   ((int8_t)126)
#define KIRA_VKSYNC_SURF_GUARD_FAIL     ((int8_t)127)

#define KIRA_VKSYNC_SURF_FLAG_ACTIVE    (1u << 0)
#define KIRA_VKSYNC_SURF_FLAG_LOCKED    (1u << 1)
#define KIRA_VKSYNC_SURF_FLAG_POISONED  (1u << 2)

#define KIRA_VKSYNC_SURF_OP_ACQUIRE     1u
#define KIRA_VKSYNC_SURF_OP_RELEASE     2u
#define KIRA_VKSYNC_SURF_OP_POISON      3u

typedef struct {
    uint64_t timeline_value;   /*  8 B: monotonic timeline value */
    uint64_t generation;       /*  8 B: generation stamp (bumped on register/poison) */
    uint64_t owner_tid;        /*  8 B: exclusive lock owner (0 = unlocked) */
    uint32_t device_id;        /*  4 B: canonical primary sort key */
    uint32_t surface_id;       /*  4 B: canonical secondary sort key */
    uint32_t acquire_seq;      /*  4 B: coordinator sequence stamp on acquire */
    uint32_t lock_depth;       /*  4 B: 0 = unlocked, 1 = locked */
    uint32_t poison_count;     /*  4 B: saturating poison count */
    uint32_t flags;            /*  4 B: KIRA_VKSYNC_SURF_FLAG_* */
    uint32_t reserved0;        /*  4 B */
    uint32_t reserved1;        /*  4 B */
    uint32_t reserved2;        /*  4 B */
    uint32_t reserved3;        /*  4 B */
} kira_vksync_surf_slot_t;

_Static_assert(sizeof(kira_vksync_surf_slot_t) == 64u,
               "kira_vksync_surf_slot_t must be exactly 64 bytes");

typedef struct {
    kira_huge_buf_t slots_buf;      /* 24 B: HugePage-backed slot array */
    uint64_t        epoch;          /*  8 B: monotonic coordinator epoch */
    uint64_t        poison_events;  /*  8 B: saturating total poison events */
    uint64_t        acquire_ops;    /*  8 B: saturating batch_acquire count */
    uint64_t        release_ops;    /*  8 B: saturating batch_release count */
    uint32_t        magic;          /*  4 B: KIRA_VKSYNC_SURF_MAGIC */
    uint32_t        capacity;       /*  4 B: allocated slot capacity */
    uint32_t        count;          /*  4 B: registered active slot count */
    uint32_t        locked_count;   /*  4 B: currently locked slot count */
    uint32_t        poisoned_count; /*  4 B: currently poisoned slot count */
    uint32_t        dup_rejects;    /*  4 B: saturating duplicate reject count */
    int8_t          guard_i8;       /*  1 B: cached INT8 guard [0..126] / 127 */
    uint8_t         pad[3];         /*  3 B */
} kira_vksync_surf_coord_t;

_Static_assert(sizeof(kira_vksync_surf_coord_t) <= 96u,
               "kira_vksync_surf_coord_t must stay <= 96 bytes");

typedef struct {
    uint8_t  sha256[KIRA_VKSYNC_SHA256_SIZE]; /* 32 B: deterministic replay digest */
    uint64_t epoch;                           /*  8 B: coordinator epoch */
    uint64_t owner_tid;                       /*  8 B: caller thread id */
    uint32_t count;                           /*  4 B: surface count */
    uint32_t status;                          /*  4 B: kira_vksync_status_t */
    int8_t   guard_i8;                        /*  1 B: INT8 guard [0..126] / 127 */
    uint8_t  op;                              /*  1 B: KIRA_VKSYNC_SURF_OP_* */
    uint8_t  used_huge;                       /*  1 B: 1 if HugePage fallback used */
    uint8_t  pad;                             /*  1 B */
    uint32_t first_key_hash;                  /*  4 B: compact canonical order fingerprint */
} kira_vksync_surf_proof_t;

_Static_assert(sizeof(kira_vksync_surf_proof_t) <= 64u,
               "kira_vksync_surf_proof_t must stay <= 64 bytes");

typedef struct {
    uint32_t device_id;
    uint32_t surface_id;
    uint32_t slot_index;
    uint32_t orig_index;
} vksync_surf_key_t;

typedef struct {
    vksync_surf_key_t  inline_keys[KIRA_VKSYNC_SURF_INLINE_MAX];
    vksync_surf_key_t *keys;
    kira_huge_buf_t    huge_buf;
    bool               using_huge;
} vksync_surf_ws_t;

/*
 * Contract: vksync_surf_key_cmp
 *   requires:   a != NULL && b != NULL.
 *   ensures:    returns <0, 0, or >0 defining strict total order on (device_id, surface_id).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline int vksync_surf_key_cmp(const vksync_surf_key_t *a,
                                      const vksync_surf_key_t *b) {
    if (a->device_id != b->device_id) {
        return (a->device_id < b->device_id) ? -1 : 1;
    }
    if (a->surface_id != b->surface_id) {
        return (a->surface_id < b->surface_id) ? -1 : 1;
    }
    return 0;
}

/*
 * Contract: vksync_surf_sift_down
 *   requires:   keys != NULL, root < n.
 *   ensures:    restores max-heap property rooted at `root` within keys[0..n-1].
 *   terminates: always, O(log n) iterations.
 *   effects:    permutes elements of keys[0..n-1].
 */
static void vksync_surf_sift_down(vksync_surf_key_t *keys, size_t root, size_t n) {
    while (root < n / 2u) {
        size_t child = root * 2u + 1u;
        if (child + 1u < n && vksync_surf_key_cmp(&keys[child], &keys[child + 1u]) < 0) {
            child++;
        }
        if (vksync_surf_key_cmp(&keys[root], &keys[child]) >= 0) {
            break;
        }
        vksync_surf_key_t tmp = keys[root];
        keys[root] = keys[child];
        keys[child] = tmp;
        root = child;
    }
}

/*
 * Contract: vksync_surf_heapsort
 *   requires:   if n > 0, keys != NULL.
 *   ensures:    sorts keys[0..n-1] in non-decreasing canonical (device_id, surface_id) order.
 *   terminates: always, O(n log n) worst-case, O(1) extra stack space.
 *   effects:    permutes elements of keys[0..n-1].
 */
static void vksync_surf_heapsort(vksync_surf_key_t *keys, size_t n) {
    if (keys == NULL || n < 2u) {
        return;
    }
    for (size_t i = n / 2u; i > 0u; --i) {
        vksync_surf_sift_down(keys, i - 1u, n);
    }
    for (size_t end = n; end > 1u; --end) {
        vksync_surf_key_t tmp = keys[0];
        keys[0] = keys[end - 1u];
        keys[end - 1u] = tmp;
        vksync_surf_sift_down(keys, 0u, end - 1u);
    }
}

/*
 * Contract: vksync_surf_ws_prepare
 *   requires:   ws != NULL, count > 0.
 *   ensures:    uses inline[8] for count <= 8; allocates HugePage-tier heap fallback
 *               for count > 8 with overflow check and no artificial 4 MiB cap.
 *   terminates: always (O(1) plus allocator latency).
 *   effects:    mutates *ws; may allocate ws->huge_buf.
 */
static kira_vksync_status_t vksync_surf_ws_prepare(vksync_surf_ws_t *ws, size_t count) {
    if (ws == NULL || count == 0u || count > (size_t)UINT32_MAX) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(ws, 0, sizeof(*ws));
    if (count <= KIRA_VKSYNC_SURF_INLINE_MAX) {
        ws->keys = ws->inline_keys;
        ws->using_huge = false;
        return KIRA_VKSYNC_OK;
    }
    if (count > SIZE_MAX / sizeof(vksync_surf_key_t)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    size_t bytes = count * sizeof(vksync_surf_key_t);
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_64K, true, &ws->huge_buf) ||
        ws->huge_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    ws->keys = (vksync_surf_key_t *)ws->huge_buf.ptr;
    ws->using_huge = true;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: vksync_surf_ws_release
 *   requires:   none (safe on NULL).
 *   ensures:    releases HugePage heap fallback if allocated and clears *ws.
 *   terminates: always (O(1)).
 *   effects:    frees ws->huge_buf and zeroes pointers in *ws.
 */
static void vksync_surf_ws_release(vksync_surf_ws_t *ws) {
    if (ws == NULL) {
        return;
    }
    if (ws->using_huge) {
        kira_huge_free(&ws->huge_buf);
    }
    ws->keys = NULL;
    ws->using_huge = false;
}

/*
 * Contract: vksync_surf_slots
 *   requires:   coord != NULL.
 *   ensures:    returns typed pointer to slot array or NULL if invalid/uninitialized.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vksync_surf_slot_t *vksync_surf_slots(const kira_vksync_surf_coord_t *coord) {
    if (coord == NULL || coord->magic != KIRA_VKSYNC_SURF_MAGIC ||
        coord->slots_buf.ptr == NULL) {
        return NULL;
    }
    return (kira_vksync_surf_slot_t *)coord->slots_buf.ptr;
}

/*
 * Contract: vksync_surf_find
 *   requires:   coord != NULL.
 *   ensures:    returns slot index for active (device_id, surface_id) or UINT32_MAX if absent.
 *   terminates: always, O(coord->count).
 *   effects:    none (pure).
 */
static uint32_t vksync_surf_find(const kira_vksync_surf_coord_t *coord,
                                 uint32_t device_id,
                                 uint32_t surface_id) {
    const kira_vksync_surf_slot_t *slots = vksync_surf_slots(coord);
    if (slots == NULL) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0u; i < coord->count; ++i) {
        if ((slots[i].flags & KIRA_VKSYNC_SURF_FLAG_ACTIVE) != 0u &&
            slots[i].device_id == device_id &&
            slots[i].surface_id == surface_id) {
            return i;
        }
    }
    return UINT32_MAX;
}

/*
 * Contract: vksync_surf_emit_proof
 *   requires:   out_proof != NULL.
 *   ensures:    populates deterministic FIPS 180-4 SHA-256 replay proof over canonical keys.
 *   terminates: always, O(count).
 *   effects:    mutates *out_proof.
 */
static void vksync_surf_emit_proof(kira_vksync_surf_proof_t *out_proof,
                                   uint64_t epoch,
                                   uint64_t owner_tid,
                                   uint32_t count,
                                   kira_vksync_status_t status,
                                   int8_t guard_i8,
                                   uint8_t op,
                                   bool used_huge,
                                   const vksync_surf_key_t *sorted_keys,
                                   const kira_vksync_surf_slot_t *slots) {
    if (out_proof == NULL) {
        return;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    out_proof->epoch = epoch;
    out_proof->owner_tid = owner_tid;
    out_proof->count = count;
    out_proof->status = (uint32_t)status;
    out_proof->guard_i8 = guard_i8;
    out_proof->op = op;
    out_proof->used_huge = used_huge ? 1u : 0u;

    vksync_sha256_ctx_t ctx;
    vksync_sha256_init(&ctx);
    uint8_t hdr[28];
    vksync_write_le64(hdr + 0u, epoch);
    vksync_write_le64(hdr + 8u, owner_tid);
    vksync_write_le32(hdr + 16u, count);
    vksync_write_le32(hdr + 20u, (uint32_t)status);
    hdr[24] = (uint8_t)guard_i8;
    hdr[25] = op;
    hdr[26] = used_huge ? 1u : 0u;
    hdr[27] = 0u;
    vksync_sha256_update(&ctx, hdr, sizeof(hdr));

    uint32_t fold = 0x811c9dc5u;
    if (sorted_keys != NULL && slots != NULL) {
        for (uint32_t i = 0u; i < count; ++i) {
            uint8_t rec[24];
            const kira_vksync_surf_slot_t *s = &slots[sorted_keys[i].slot_index];
            vksync_write_le32(rec + 0u, sorted_keys[i].device_id);
            vksync_write_le32(rec + 4u, sorted_keys[i].surface_id);
            vksync_write_le64(rec + 8u, s->generation);
            vksync_write_le64(rec + 16u, s->timeline_value);
            vksync_sha256_update(&ctx, rec, sizeof(rec));
            fold ^= sorted_keys[i].device_id;
            fold *= 0x01000193u;
            fold ^= sorted_keys[i].surface_id;
            fold *= 0x01000193u;
        }
    }
    out_proof->first_key_hash = fold;
    vksync_sha256_final(&ctx, out_proof->sha256);
}

/*
 * Contract: kira_vksync_surf_coord_guard_score_i8
 *   requires:   none (fail-closed on NULL or corrupted coordinator).
 *   ensures:    returns pure integer 0-float INT8 guard score in [0..126] when healthy,
 *               or 127 (KIRA_VKSYNC_SURF_GUARD_FAIL) fail-closed if invalid or poisoned.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_vksync_surf_coord_guard_score_i8(const kira_vksync_surf_coord_t *coord) {
    if (coord == NULL || coord->magic != KIRA_VKSYNC_SURF_MAGIC ||
        coord->slots_buf.ptr == NULL || coord->capacity == 0u ||
        coord->count > coord->capacity || coord->locked_count > coord->count ||
        coord->poisoned_count > 0u) {
        return KIRA_VKSYNC_SURF_GUARD_FAIL;
    }
    uint64_t util = ((uint64_t)coord->locked_count * 100ULL) / (uint64_t)coord->capacity;
    uint64_t dup_pen = (coord->dup_rejects > 26u) ? 26ULL : (uint64_t)coord->dup_rejects;
    uint64_t score = util + dup_pen;
    if (score > (uint64_t)KIRA_VKSYNC_SURF_GUARD_MAX_OK) {
        score = (uint64_t)KIRA_VKSYNC_SURF_GUARD_MAX_OK;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_vksync_surf_coord_init
 *   requires:   coord != NULL.
 *   ensures:    initializes HugePage-backed multi-surface coordinator with capacity slots
 *               (default KIRA_VKSYNC_SURF_DEFAULT_CAP when capacity == 0) and no 4 MiB cap.
 *   terminates: always (O(1) plus allocator latency).
 *   effects:    mutates *coord; allocates coord->slots_buf via kira_huge_alloc_tier.
 */
static kira_vksync_status_t kira_vksync_surf_coord_init(
    kira_vksync_surf_coord_t *coord,
    uint32_t capacity) {
    if (coord == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    memset(coord, 0, sizeof(*coord));
    uint32_t cap = (capacity == 0u) ? KIRA_VKSYNC_SURF_DEFAULT_CAP : capacity;
    size_t cap_sz = (size_t)cap;
    if (cap_sz == 0u || cap_sz > SIZE_MAX / sizeof(kira_vksync_surf_slot_t)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    size_t bytes = cap_sz * sizeof(kira_vksync_surf_slot_t);
    if (bytes < KIRA_HUGEPAGE_SIZE) { bytes = KIRA_HUGEPAGE_SIZE; }
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &coord->slots_buf) ||
        coord->slots_buf.ptr == NULL) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    coord->magic = KIRA_VKSYNC_SURF_MAGIC;
    coord->capacity = cap;
    coord->guard_i8 = 0;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_surf_coord_destroy
 *   requires:   none (safe on NULL or already-destroyed coordinator).
 *   ensures:    frees HugePage backing and zeroes *coord.
 *   terminates: always (O(1)).
 *   effects:    frees coord->slots_buf and zeroes *coord.
 */
static void kira_vksync_surf_coord_destroy(kira_vksync_surf_coord_t *coord) {
    if (coord == NULL) {
        return;
    }
    if (coord->slots_buf.ptr != NULL) {
        kira_huge_free(&coord->slots_buf);
    }
    memset(coord, 0, sizeof(*coord));
}

/*
 * Contract: kira_vksync_surf_coord_register
 *   requires:   coord initialized with magic == KIRA_VKSYNC_SURF_MAGIC.
 *   ensures:    registers unique (device_id, surface_id) with strictly monotonic generation
 *               stamp and initial_timeline; rejects duplicates and epoch == UINT64_MAX
 *               exhaustion fail-closed without mutating count or slots.
 *   terminates: always, O(coord->count).
 *   effects:    appends slot in coord->slots_buf; updates count, epoch, dup_rejects, guard_i8.
 */
static kira_vksync_status_t kira_vksync_surf_coord_register(
    kira_vksync_surf_coord_t *coord,
    uint32_t device_id,
    uint32_t surface_id,
    uint64_t initial_timeline,
    uint32_t *out_slot_idx,
    uint64_t *out_generation) {
    kira_vksync_surf_slot_t *slots = vksync_surf_slots(coord);
    if (slots == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (vksync_surf_find(coord, device_id, surface_id) != UINT32_MAX) {
        if (coord->dup_rejects < UINT32_MAX) {
            coord->dup_rejects++;
        }
        coord->guard_i8 = kira_vksync_surf_coord_guard_score_i8(coord);
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (coord->count >= coord->capacity) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (coord->epoch == UINT64_MAX) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    uint32_t idx = coord->count++;
    coord->epoch++;
    kira_vksync_surf_slot_t *s = &slots[idx];
    memset(s, 0, sizeof(*s));
    s->timeline_value = initial_timeline;
    s->generation = coord->epoch;
    s->owner_tid = 0ULL;
    s->device_id = device_id;
    s->surface_id = surface_id;
    s->flags = KIRA_VKSYNC_SURF_FLAG_ACTIVE;
    coord->guard_i8 = kira_vksync_surf_coord_guard_score_i8(coord);

    if (out_slot_idx != NULL) {
        *out_slot_idx = idx;
    }
    if (out_generation != NULL) {
        *out_generation = s->generation;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_surf_coord_batch_acquire
 *   requires:   coord initialized; device_ids != NULL; surface_ids != NULL;
 *               count > 0; owner_tid != 0.
 *   ensures:    bounds-checks count against coord->count, remaining lock capacity, and
 *               UINT32_MAX, and rejects epoch == UINT64_MAX fail-closed; heapsorts
 *               requested surfaces into canonical (device_id, surface_id) order using
 *               inline[8] or HugePage heap fallback (>8) to prevent AB-BA deadlock;
 *               rejects duplicates, missing, poisoned, or already-locked surfaces atomically
 *               without mutating any slot; emits optional canonical indices, generations, and proof.
 *   terminates: always, O(n log n + n * coord->count).
 *   effects:    acquires all listed slots exclusively for owner_tid on OK; updates epoch,
 *               locked_count, acquire_ops, dup_rejects, guard_i8.
 */
static kira_vksync_status_t kira_vksync_surf_coord_batch_acquire(
    kira_vksync_surf_coord_t *coord,
    const uint32_t *device_ids,
    const uint32_t *surface_ids,
    size_t count,
    uint64_t owner_tid,
    uint32_t *out_sorted_slots,
    uint64_t *out_generations,
    kira_vksync_surf_proof_t *out_proof) {
    kira_vksync_surf_slot_t *slots = vksync_surf_slots(coord);
    if (slots == NULL || device_ids == NULL || surface_ids == NULL ||
        count == 0u || owner_tid == 0ULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (count > (size_t)coord->count ||
        count > (size_t)(coord->capacity - coord->locked_count) ||
        count > (size_t)UINT32_MAX) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (coord->epoch == UINT64_MAX) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }

    vksync_surf_ws_t ws;
    kira_vksync_status_t st = vksync_surf_ws_prepare(&ws, count);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }

    for (size_t i = 0u; i < count; ++i) {
        uint32_t slot_idx = vksync_surf_find(coord, device_ids[i], surface_ids[i]);
        if (slot_idx == UINT32_MAX) {
            st = KIRA_VKSYNC_ERR_NOT_FOUND;
            goto cleanup;
        }
        ws.keys[i].device_id = device_ids[i];
        ws.keys[i].surface_id = surface_ids[i];
        ws.keys[i].slot_index = slot_idx;
        ws.keys[i].orig_index = (uint32_t)i;
    }

    vksync_surf_heapsort(ws.keys, count);

    /* Reject duplicates and pre-check poison/lock state before acquiring any slot. */
    for (size_t i = 0u; i < count; ++i) {
        if (i > 0u && vksync_surf_key_cmp(&ws.keys[i - 1u], &ws.keys[i]) == 0) {
            if (coord->dup_rejects < UINT32_MAX) {
                coord->dup_rejects++;
            }
            st = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto cleanup;
        }
        const kira_vksync_surf_slot_t *s = &slots[ws.keys[i].slot_index];
        if ((s->flags & KIRA_VKSYNC_SURF_FLAG_POISONED) != 0u) {
            st = KIRA_VKSYNC_ERR_POISONED;
            goto cleanup;
        }
        if (s->lock_depth != 0u || s->owner_tid != 0ULL) {
            st = KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
            goto cleanup;
        }
    }

    coord->epoch++;
    uint32_t seq32 = (uint32_t)(coord->epoch & 0xFFFFFFFFULL);
    for (size_t i = 0u; i < count; ++i) {
        kira_vksync_surf_slot_t *s = &slots[ws.keys[i].slot_index];
        s->owner_tid = owner_tid;
        s->lock_depth = 1u;
        s->acquire_seq = seq32;
        s->flags |= KIRA_VKSYNC_SURF_FLAG_LOCKED;
        if (out_sorted_slots != NULL) {
            out_sorted_slots[i] = ws.keys[i].slot_index;
        }
        if (out_generations != NULL) {
            out_generations[i] = s->generation;
        }
    }
    coord->locked_count += (uint32_t)count;
    if (coord->acquire_ops < UINT64_MAX) {
        coord->acquire_ops++;
    }
    st = KIRA_VKSYNC_OK;

cleanup:
    coord->guard_i8 = kira_vksync_surf_coord_guard_score_i8(coord);
    if (out_proof != NULL) {
        vksync_surf_emit_proof(out_proof, coord->epoch, owner_tid, (uint32_t)count,
                               st, coord->guard_i8, KIRA_VKSYNC_SURF_OP_ACQUIRE,
                               ws.using_huge, ws.keys, slots);
    }
    vksync_surf_ws_release(&ws);
    return st;
}

/*
 * Contract: kira_vksync_surf_coord_batch_release
 *   requires:   coord initialized; sorted_slots != NULL; count > 0; owner_tid != 0.
 *   ensures:    validates canonical order, ownership, generation stamps, poison status,
 *               and strict monotonic timeline advance (rejecting UINT64_MAX saturation
 *               when signal_values == NULL) before releasing all slots in LIFO
 *               reverse order; emits optional SHA-256 replay proof.
 *   terminates: always, O(count).
 *   effects:    advances timeline_value and unlocks slots in LIFO order; updates epoch,
 *               locked_count, release_ops, guard_i8.
 */
static kira_vksync_status_t kira_vksync_surf_coord_batch_release(
    kira_vksync_surf_coord_t *coord,
    const uint32_t *sorted_slots,
    const uint64_t *expected_gens,
    const uint64_t *signal_values,
    size_t count,
    uint64_t owner_tid,
    kira_vksync_surf_proof_t *out_proof) {
    kira_vksync_surf_slot_t *slots = vksync_surf_slots(coord);
    if (slots == NULL || sorted_slots == NULL || count == 0u ||
        owner_tid == 0ULL || count > (size_t)coord->count) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    vksync_surf_ws_t ws;
    kira_vksync_status_t st = vksync_surf_ws_prepare(&ws, count);
    if (st != KIRA_VKSYNC_OK) {
        return st;
    }

    /* Pre-validate entire batch before mutating any slot. */
    for (size_t i = 0u; i < count; ++i) {
        uint32_t idx = sorted_slots[i];
        if (idx >= coord->count) {
            st = KIRA_VKSYNC_ERR_NOT_FOUND;
            goto cleanup;
        }
        const kira_vksync_surf_slot_t *s = &slots[idx];
        ws.keys[i].device_id = s->device_id;
        ws.keys[i].surface_id = s->surface_id;
        ws.keys[i].slot_index = idx;
        ws.keys[i].orig_index = (uint32_t)i;

        if (i > 0u && vksync_surf_key_cmp(&ws.keys[i - 1u], &ws.keys[i]) >= 0) {
            st = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto cleanup;
        }
        if ((s->flags & KIRA_VKSYNC_SURF_FLAG_POISONED) != 0u) {
            st = KIRA_VKSYNC_ERR_POISONED;
            goto cleanup;
        }
        if (expected_gens != NULL && s->generation != expected_gens[i]) {
            st = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto cleanup;
        }
        if (s->lock_depth == 0u || s->owner_tid != owner_tid) {
            st = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto cleanup;
        }
        if (signal_values != NULL) {
            if (signal_values[i] <= s->timeline_value) {
                st = KIRA_VKSYNC_ERR_NON_MONOTONIC;
                goto cleanup;
            }
        } else if (s->timeline_value == UINT64_MAX) {
            st = KIRA_VKSYNC_ERR_NON_MONOTONIC;
            goto cleanup;
        }
    }

    /* LIFO reverse release + monotonic timeline signal. */
    for (size_t i = count; i > 0u; --i) {
        size_t k = i - 1u;
        kira_vksync_surf_slot_t *s = &slots[sorted_slots[k]];
        if (signal_values != NULL) {
            s->timeline_value = signal_values[k];
        } else {
            s->timeline_value++;
        }
        s->owner_tid = 0ULL;
        s->lock_depth = 0u;
        s->flags &= ~KIRA_VKSYNC_SURF_FLAG_LOCKED;
    }
    if (coord->locked_count >= (uint32_t)count) {
        coord->locked_count -= (uint32_t)count;
    } else {
        coord->locked_count = 0u;
    }
    if (coord->epoch < UINT64_MAX) {
        coord->epoch++;
    }
    if (coord->release_ops < UINT64_MAX) {
        coord->release_ops++;
    }
    st = KIRA_VKSYNC_OK;

cleanup:
    coord->guard_i8 = kira_vksync_surf_coord_guard_score_i8(coord);
    if (out_proof != NULL) {
        vksync_surf_emit_proof(out_proof, coord->epoch, owner_tid, (uint32_t)count,
                               st, coord->guard_i8, KIRA_VKSYNC_SURF_OP_RELEASE,
                               ws.using_huge, ws.keys, slots);
    }
    vksync_surf_ws_release(&ws);
    return st;
}

/*
 * Contract: kira_vksync_surf_coord_poison
 *   requires:   coord initialized.
 *   ensures:    marks (device_id, surface_id) poisoned with a strictly incremented
 *               generation stamp (if expected_gen is 0 or matches current generation),
 *               rejects epoch == UINT64_MAX fail-closed, saturates poisoned_count to
 *               prevent wraparound, and drives guard_i8 to sentinel 127.
 *   terminates: always, O(coord->count).
 *   effects:    mutates target slot flags/generation/poison_count and coord poison counters.
 */
static kira_vksync_status_t kira_vksync_surf_coord_poison(
    kira_vksync_surf_coord_t *coord,
    uint32_t device_id,
    uint32_t surface_id,
    uint64_t expected_gen,
    uint64_t *out_new_gen) {
    kira_vksync_surf_slot_t *slots = vksync_surf_slots(coord);
    if (slots == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    uint32_t idx = vksync_surf_find(coord, device_id, surface_id);
    if (idx == UINT32_MAX) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_surf_slot_t *s = &slots[idx];
    if (expected_gen != 0ULL && s->generation != expected_gen) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (coord->epoch == UINT64_MAX) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    if ((s->flags & KIRA_VKSYNC_SURF_FLAG_POISONED) == 0u &&
        coord->poisoned_count < UINT32_MAX) {
        coord->poisoned_count++;
    }
    s->flags |= KIRA_VKSYNC_SURF_FLAG_POISONED;
    coord->epoch++;
    s->generation = coord->epoch;
    if (s->poison_count < UINT32_MAX) {
        s->poison_count++;
    }
    if (coord->poison_events < UINT64_MAX) {
        coord->poison_events++;
    }
    coord->guard_i8 = kira_vksync_surf_coord_guard_score_i8(coord);
    if (out_new_gen != NULL) {
        *out_new_gen = s->generation;
    }
    return KIRA_VKSYNC_ERR_POISONED;
}

/* =========================================================================
 * Study 161 Lane 8: Deadline-Bounded Timeline Wait & Proof Hash
 * ========================================================================= */

#define KIRA_SYNC2_FLAG_ABANDONED    (1u << 0)
#define KIRA_SYNC2_WAIT_MAX_POLLS    256u
#define KIRA_SYNC2_WAIT_SPIN_POLLS   16u

typedef enum {
    KIRA_SYNC2_STATE_PENDING   = 0u,
    KIRA_SYNC2_STATE_SIGNALED  = 1u,
    KIRA_SYNC2_STATE_ABANDONED = 2u,
    KIRA_SYNC2_STATE_TIMED_OUT = 3u
} kira_sync2_state_t;

typedef struct KiraSync2Node {
    uint64_t fence_id;      /* 64-bit timeline semaphore / fence identifier */
    uint64_t target_value;  /* 64-bit monotonic target value to reach */
    uint64_t current_value; /* 64-bit observed monotonic timeline value */
    uint64_t sampled_ns;    /* 64-bit monotonic timestamp (ns) of last poll */
    uint32_t state;         /* kira_sync2_state_t */
    uint32_t flags;         /* KIRA_SYNC2_FLAG_* */
} KiraSync2Node;

/*
 * Contract: vksync_sync2_now_ns
 *   requires:   none.
 *   ensures:    returns current monotonic time in nanoseconds (or 0 if unavailable)
 *               without signed overflow.
 *   terminates: always (single clock_gettime syscall on POSIX).
 *   effects:    none.
 */
static uint64_t vksync_sync2_now_ns(void) {
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0) {
        uint64_t sec = (uint64_t)ts.tv_sec;
        uint64_t nsec = (uint64_t)ts.tv_nsec;
        if (sec <= (UINT64_MAX - nsec) / 1000000000ULL) {
            return (sec * 1000000000ULL) + nsec;
        }
        return UINT64_MAX;
    }
#endif
    return 0ULL;
}

/*
 * Contract: vksync_sync2_fnv1a_mix_u64
 *   requires:   h != NULL.
 *   ensures:    absorbs 8 little-endian bytes of val into 64-bit FNV-1a state.
 *   terminates: always (8 fixed iterations).
 *   effects:    mutates *h.
 */
static void vksync_sync2_fnv1a_mix_u64(uint64_t *h, uint64_t val) {
    uint64_t acc = *h;
    for (uint32_t b = 0u; b < 8u; ++b) {
        acc ^= (val >> (b * 8u)) & 0xFFULL;
        acc *= 1099511628211ULL;
    }
    *h = acc;
}

/*
 * Contract: vksync_sync2_compute_proof_hash
 *   requires:   n != NULL when count > 0.
 *   ensures:    returns deterministic 64-bit FNV-1a digest over wait parameters,
 *               terminal status, and every node's resolved state.
 *   terminates: always, O(count).
 *   effects:    none (pure).
 */
static uint64_t vksync_sync2_compute_proof_hash(const KiraSync2Node *n,
                                                uint32_t count,
                                                uint64_t deadline_ns,
                                                int status) {
    uint64_t h = 14695981039346656037ULL;
    vksync_sync2_fnv1a_mix_u64(&h, 0x4B53594E43325631ULL); /* 'KSYNC2V1' */
    vksync_sync2_fnv1a_mix_u64(&h, (uint64_t)count);
    vksync_sync2_fnv1a_mix_u64(&h, deadline_ns);
    vksync_sync2_fnv1a_mix_u64(&h, (uint64_t)(int64_t)status);
    for (uint32_t i = 0u; i < count; ++i) {
        vksync_sync2_fnv1a_mix_u64(&h, n[i].fence_id);
        vksync_sync2_fnv1a_mix_u64(&h, n[i].target_value);
        vksync_sync2_fnv1a_mix_u64(&h, n[i].current_value);
        vksync_sync2_fnv1a_mix_u64(&h, n[i].sampled_ns);
        vksync_sync2_fnv1a_mix_u64(&h, (uint64_t)n[i].state);
        vksync_sync2_fnv1a_mix_u64(&h, (uint64_t)n[i].flags);
    }
    return h;
}

/*
 * Contract: kira_vk_sync2_wait
 *   requires:   n != NULL, count > 0, proof_hash may be NULL.
 *   ensures:    validates inputs and monotonic clock progression; performs a
 *               bounded poll loop (never unbounded spin) until every node
 *               reaches current_value >= target_value, any node is abandoned,
 *               or deadline_ns expires. Writes deterministic 64-bit proof_hash
 *               whenever proof_hash != NULL.
 *   terminates: always, bounded by KIRA_SYNC2_WAIT_MAX_POLLS * count.
 *   effects:    updates n[0..count-1].state/sampled_ns and *proof_hash.
 */
int kira_vk_sync2_wait(KiraSync2Node *n, uint32_t count,
                       uint64_t deadline_ns, uint64_t *proof_hash) {
    if (proof_hash != NULL) {
        *proof_hash = 0ULL;
    }
    if (n == NULL || count == 0u) {
        return -EINVAL;
    }

    int status = 0;
    uint64_t prev_now = vksync_sync2_now_ns();

    for (uint32_t poll = 0u; poll < KIRA_SYNC2_WAIT_MAX_POLLS; ++poll) {
        uint64_t now_ns = (poll == 0u) ? prev_now : vksync_sync2_now_ns();
        if (now_ns < prev_now) {
            /* Monotonic clock regression: fail closed without spinning. */
            status = -EIO;
            break;
        }
        prev_now = now_ns;

        uint32_t pending_count = 0u;
        bool saw_abandoned = false;

        for (uint32_t i = 0u; i < count; ++i) {
            KiraSync2Node *node = &n[i];
            if ((node->flags & KIRA_SYNC2_FLAG_ABANDONED) != 0u ||
                node->state == (uint32_t)KIRA_SYNC2_STATE_ABANDONED) {
                node->state = (uint32_t)KIRA_SYNC2_STATE_ABANDONED;
                node->sampled_ns = now_ns;
                saw_abandoned = true;
                continue;
            }
            if (node->current_value >= node->target_value) {
                node->state = (uint32_t)KIRA_SYNC2_STATE_SIGNALED;
                node->sampled_ns = now_ns;
            } else {
                node->state = (uint32_t)KIRA_SYNC2_STATE_PENDING;
                node->sampled_ns = now_ns;
                pending_count++;
            }
        }

        if (saw_abandoned) {
            status = -ECANCELED;
            break;
        }
        if (pending_count == 0u) {
            status = 0;
            break;
        }
        if (deadline_ns == 0ULL || now_ns >= deadline_ns) {
            status = -ETIMEDOUT;
            break;
        }
        if (poll + 1u == KIRA_SYNC2_WAIT_MAX_POLLS) {
            status = -ETIMEDOUT;
            break;
        }

        if (poll < KIRA_SYNC2_WAIT_SPIN_POLLS) {
            vksync_cpu_relax();
        } else {
#if defined(__unix__) || defined(__APPLE__)
            (void)sched_yield();
#endif
        }
    }

    if (status == -ETIMEDOUT) {
        for (uint32_t i = 0u; i < count; ++i) {
            if (n[i].state == (uint32_t)KIRA_SYNC2_STATE_PENDING) {
                n[i].state = (uint32_t)KIRA_SYNC2_STATE_TIMED_OUT;
            }
        }
    }

    if (proof_hash != NULL) {
        *proof_hash = vksync_sync2_compute_proof_hash(n, count, deadline_ns, status);
    }
    return status;
}

/* =========================================================================
 * Study 162 Lane 6: Guarded Recursive Mutant & Pure INT8xINT8 Batch Scorer
 * ========================================================================= */

#define KIRA_VKSYNC_SCORE_I8_MIN_OK  ((int8_t)-126)
#define KIRA_VKSYNC_SCORE_I8_MAX_OK  ((int8_t)126)
#define KIRA_VKSYNC_SCORE_I8_POISON  ((int8_t)127)

typedef struct {
    int32_t  signal_state;     /*  0: 1=unowned, 0=owned, <0=recursion (guarded vs INT32_MIN) */
    int32_t  callback_disable; /*  4: ApcDisable analog nesting counter (>0 defers callbacks) */
    uint64_t owner_tid;        /*  8: owning thread ID (0 when unowned) */
    uint8_t  abandoned;        /* 16: non-zero if owner terminated without releasing */
    uint8_t  reserved[7];      /* 17..23: zero padding */
} kira_vksync_mutant_state_t;  /* 24 B <= 64 B */

_Static_assert(sizeof(kira_vksync_mutant_state_t) <= 64u,
               "kira_vksync_mutant_state_t must stay <= 64 B");

/*
 * Contract: vksync_mutant_acquire_guarded
 *   requires:   m != NULL, tid != 0.
 *   ensures:    acquires unowned mutant (signal_state: 1 -> 0) or recursively
 *               re-acquires for owning tid (signal_state decremented down to
 *               INT32_MIN), increments callback_disable with INT32_MAX guard,
 *               and fails closed on abandonment (-EOWNERDEAD), overflow
 *               (-EOVERFLOW), contention (-EBUSY), or invalid args (-EINVAL)
 *               without partial mutation.
 *   terminates: always (constant-time).
 *   effects:    mutates *m on success (returns 0).
 */
static int vksync_mutant_acquire_guarded(kira_vksync_mutant_state_t *m, uint64_t tid) {
    if (m == NULL || tid == 0u) {
        return -EINVAL;
    }
    if (m->abandoned != 0u) {
        return -EOWNERDEAD;
    }
    if (m->owner_tid == 0u && m->signal_state == 1) {
        if (m->callback_disable < 0 || m->callback_disable == INT32_MAX) {
            return -EOVERFLOW;
        }
        m->owner_tid = tid;
        m->signal_state = 0;
        m->callback_disable += 1;
        return 0;
    }
    if (m->owner_tid == tid && m->signal_state <= 0) {
        if (m->signal_state == INT32_MIN) {
            return -EOVERFLOW;
        }
        if (m->callback_disable < 0 || m->callback_disable == INT32_MAX) {
            return -EOVERFLOW;
        }
        m->signal_state -= 1;
        m->callback_disable += 1;
        return 0;
    }
    return -EBUSY;
}

/*
 * Contract: vksync_mutant_release_guarded
 *   requires:   m != NULL, tid != 0; out_wake_head may be NULL.
 *   ensures:    enforces non-abandoned (-EOWNERDEAD), exact owner match (-EPERM),
 *               signal_state < 1 (-EINVAL), and callback_disable > 0 (-EINVAL).
 *               Decrements callback_disable and increments signal_state; when
 *               signal_state reaches 1, clears owner_tid and sets *out_wake_head
 *               = true for O(1) head-waiter wakeup.
 *   terminates: always (constant-time).
 *   effects:    mutates *m on success (returns 0) and writes *out_wake_head.
 */
static int vksync_mutant_release_guarded(kira_vksync_mutant_state_t *m,
                                         uint64_t tid,
                                         bool *out_wake_head) {
    if (out_wake_head != NULL) {
        *out_wake_head = false;
    }
    if (m == NULL || tid == 0u) {
        return -EINVAL;
    }
    if (m->abandoned != 0u) {
        return -EOWNERDEAD;
    }
    if (m->owner_tid != tid) {
        return -EPERM;
    }
    if (m->signal_state >= 1 || m->callback_disable <= 0) {
        return -EINVAL;
    }
    m->callback_disable -= 1;
    m->signal_state += 1;
    if (m->signal_state == 1) {
        m->owner_tid = 0u;
        if (out_wake_head != NULL) {
            *out_wake_head = true;
        }
    }
    return 0;
}

/*
 * Contract: vksync_score_batch_i8_scalar
 *   requires:   scores != NULL && weights != NULL when count > 0.
 *   ensures:    computes exact 0-float INT8xINT8 dot product clamped to
 *               [-126, 126], returning 127 fail-closed on NULL input, poison
 *               value (127) in either input vector, or accumulator overflow.
 *   terminates: always, O(count).
 *   effects:    none (pure).
 */
static int8_t vksync_score_batch_i8_scalar(const int8_t *scores,
                                           const int8_t *weights,
                                           size_t count) {
    if (scores == NULL || weights == NULL) {
        return KIRA_VKSYNC_SCORE_I8_POISON;
    }
    int64_t acc = 0;
    for (size_t i = 0u; i < count; ++i) {
        int8_t s = scores[i];
        int8_t w = weights[i];
        if (s == KIRA_VKSYNC_SCORE_I8_POISON || w == KIRA_VKSYNC_SCORE_I8_POISON) {
            return KIRA_VKSYNC_SCORE_I8_POISON;
        }
        int64_t prod = (int64_t)s * (int64_t)w;
        if ((prod > 0 && acc > INT64_MAX - prod) ||
            (prod < 0 && acc < INT64_MIN - prod)) {
            return KIRA_VKSYNC_SCORE_I8_POISON;
        }
        acc += prod;
    }
    if (acc > (int64_t)KIRA_VKSYNC_SCORE_I8_MAX_OK) {
        return KIRA_VKSYNC_SCORE_I8_MAX_OK;
    }
    if (acc < (int64_t)KIRA_VKSYNC_SCORE_I8_MIN_OK) {
        return KIRA_VKSYNC_SCORE_I8_MIN_OK;
    }
    return (int8_t)acc;
}

/*
 * Contract: vksync_score_batch_i8
 *   requires:   scores != NULL && weights != NULL when count > 0.
 *   ensures:    computes pure 0-float INT8xINT8 dot product clamped to
 *               [-126, 126] using optional AVX2 widening multiply-add with
 *               bit-exact ISO C11 scalar parity; returns 127 fail-closed on
 *               NULL input, poison element (127), or accumulator overflow.
 *   terminates: always, O(count).
 *   effects:    none (pure).
 */
static int8_t vksync_score_batch_i8(const int8_t *scores,
                                    const int8_t *weights,
                                    size_t count) {
    if (scores == NULL || weights == NULL) {
        return KIRA_VKSYNC_SCORE_I8_POISON;
    }
#if defined(__AVX2__)
    const __m128i poison_v = _mm_set1_epi8((char)KIRA_VKSYNC_SCORE_I8_POISON);
    int64_t acc = 0;
    size_t i = 0u;

    while (i + 16u <= count) {
        __m256i lane_acc = _mm256_setzero_si256();
        size_t chunk_iters = 0u;
        /* Cap each chunk at 32768 iterations so 32-bit lanes cannot overflow
         * (max |pair sum| = 128*128*2 = 32768; 32768 * 32768 = 2^30 < INT32_MAX). */
        while (i + 16u <= count && chunk_iters < 32768u) {
            __m128i vs8 = _mm_loadu_si128((const __m128i *)(const void *)(scores + i));
            __m128i vw8 = _mm_loadu_si128((const __m128i *)(const void *)(weights + i));
            __m128i ps = _mm_cmpeq_epi8(vs8, poison_v);
            __m128i pw = _mm_cmpeq_epi8(vw8, poison_v);
            if (_mm_movemask_epi8(_mm_or_si128(ps, pw)) != 0) {
                return KIRA_VKSYNC_SCORE_I8_POISON;
            }
            __m256i vs16 = _mm256_cvtepi8_epi16(vs8);
            __m256i vw16 = _mm256_cvtepi8_epi16(vw8);
            __m256i prod32 = _mm256_madd_epi16(vs16, vw16);
            lane_acc = _mm256_add_epi32(lane_acc, prod32);
            i += 16u;
            chunk_iters++;
        }
        int32_t lanes[8];
        _mm256_storeu_si256((__m256i *)(void *)lanes, lane_acc);
        for (size_t k = 0u; k < 8u; ++k) {
            int64_t lv = (int64_t)lanes[k];
            if ((lv > 0 && acc > INT64_MAX - lv) ||
                (lv < 0 && acc < INT64_MIN - lv)) {
                return KIRA_VKSYNC_SCORE_I8_POISON;
            }
            acc += lv;
        }
    }

    for (; i < count; ++i) {
        int8_t s = scores[i];
        int8_t w = weights[i];
        if (s == KIRA_VKSYNC_SCORE_I8_POISON || w == KIRA_VKSYNC_SCORE_I8_POISON) {
            return KIRA_VKSYNC_SCORE_I8_POISON;
        }
        int64_t prod = (int64_t)s * (int64_t)w;
        if ((prod > 0 && acc > INT64_MAX - prod) ||
            (prod < 0 && acc < INT64_MIN - prod)) {
            return KIRA_VKSYNC_SCORE_I8_POISON;
        }
        acc += prod;
    }

    if (acc > (int64_t)KIRA_VKSYNC_SCORE_I8_MAX_OK) {
        return KIRA_VKSYNC_SCORE_I8_MAX_OK;
    }
    if (acc < (int64_t)KIRA_VKSYNC_SCORE_I8_MIN_OK) {
        return KIRA_VKSYNC_SCORE_I8_MIN_OK;
    }
    return (int8_t)acc;
#else
    return vksync_score_batch_i8_scalar(scores, weights, count);
#endif
}

/*
 * Contract: kira_vksync_selftest_layer3
 *   requires:   none.
 *   ensures:    verifies timeline semaphore pool (HugePage-backed), waiter ring, poison,
 *               eventfd/DRM syncobj timeline hooks, graph arena, split barriers, and SHA-256.
 *   terminates: always, bounded by fixed selftest steps.
 *   effects:    allocates/frees HugePage buffers and temporary Linux eventfd (if available).
 */
kira_vksync_status_t kira_vksync_selftest_layer3(void) {
    kira_vksync_status_t ret = KIRA_VKSYNC_OK;
    kira_huge_buf_t pool_buf = { 0 };
    kira_huge_buf_t sched_buf = { 0 };

    if (!kira_huge_alloc(sizeof(kira_vksync_sem_pool_t), true, &pool_buf) ||
        !kira_huge_truss_buf_valid(&pool_buf, sizeof(kira_vksync_sem_pool_t)) ||
        !kira_huge_alloc(sizeof(kira_vksync_schedule_t), true, &sched_buf) ||
        !kira_huge_truss_buf_valid(&sched_buf, sizeof(kira_vksync_schedule_t))) {
        kira_huge_free(&pool_buf);
        kira_huge_free(&sched_buf);
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_vksync_sem_pool_t *pool = (kira_vksync_sem_pool_t *)pool_buf.ptr;
    kira_vksync_schedule_t *sched = (kira_vksync_schedule_t *)sched_buf.ptr;
    kira_vksync_sem_pool_init(pool);

    uint32_t sem_id = KIRA_VKSYNC_INVALID_ID;
    if (kira_vksync_sem_create(pool, 0u, "sync_test", &sem_id) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_CAPACITY;
        goto out;
    }

    /* 1. Pending vs materialized_value (WAIT_AVAIL) + intrusive waiter ring */
    vksync_selftest_cb_ctx_t cb_avail = { 0u, KIRA_VKSYNC_OK, 0u };
    vksync_selftest_cb_ctx_t cb_timeout = { 0u, KIRA_VKSYNC_OK, 0u };
    kira_vksync_waiter_t w_avail;
    kira_vksync_waiter_t w_timeout;

    if (kira_vksync_sem_wait_arm(pool, sem_id, 5u, 0u, true,
                                 vksync_selftest_wait_cb, &cb_avail, &w_avail) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }
    if (kira_vksync_sem_wait_arm(pool, sem_id, 99u, 1000u, false,
                                 vksync_selftest_wait_cb, &cb_timeout, &w_timeout) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }

    if (kira_vksync_sem_submit_pending(pool, sem_id, 5u) != KIRA_VKSYNC_OK ||
        cb_avail.calls != 0u) {
        ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
        goto out;
    }
    if (kira_vksync_sem_materialize(pool, sem_id, 5u) != KIRA_VKSYNC_OK ||
        cb_avail.calls != 1u || cb_avail.last_status != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
        goto out;
    }
    if (kira_vksync_sem_poll_deadlines(pool, 1000u) != 1u ||
        cb_timeout.calls != 1u || cb_timeout.last_status != KIRA_VKSYNC_ERR_TIMEOUT) {
        ret = KIRA_VKSYNC_ERR_TIMEOUT;
        goto out;
    }

    /* 1b. Expired-waiter FIFO unlink ordering, UINT64_MAX edges & fail-closed corruption */
    {
        uint32_t dl_sem = KIRA_VKSYNC_INVALID_ID;
        if (kira_vksync_sem_create(pool, 0u, "deadline_edges", &dl_sem) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        vksync_selftest_order_ctx_t ord = { { 0u }, 0u, KIRA_VKSYNC_OK };
        kira_vksync_waiter_t w_head, w_inf, w_mid, w_max, w_tail;
        if (kira_vksync_sem_wait_arm(pool, dl_sem, 101u, 500u, false,
                                     vksync_selftest_order_cb, &ord, &w_head) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_wait_arm(pool, dl_sem, 102u, 0u, false,
                                     vksync_selftest_order_cb, &ord, &w_inf) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_wait_arm(pool, dl_sem, 103u, 500u, false,
                                     vksync_selftest_order_cb, &ord, &w_mid) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_wait_arm(pool, dl_sem, 104u, UINT64_MAX, false,
                                     vksync_selftest_order_cb, &ord, &w_max) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_wait_arm(pool, dl_sem, 105u, 499u, false,
                                     vksync_selftest_order_cb, &ord, &w_tail) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Below earliest deadline: nothing expires */
        if (kira_vksync_sem_poll_deadlines(pool, 498u) != 0u || ord.count != 0u) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }
        /* Expire head (101), middle (103), tail (105) in exact FIFO ring order */
        if (kira_vksync_sem_poll_deadlines(pool, 500u) != 3u ||
            ord.count != 3u || ord.last_status != KIRA_VKSYNC_ERR_TIMEOUT ||
            ord.order[0] != 101u || ord.order[1] != 103u || ord.order[2] != 105u) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }
        /* UINT64_MAX deadline must NOT expire at UINT64_MAX - 1 */
        if (kira_vksync_sem_poll_deadlines(pool, UINT64_MAX - 1u) != 0u ||
            ord.count != 3u || w_max.completed || w_inf.completed) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }
        /* UINT64_MAX deadline expires at UINT64_MAX; unbounded (0) stays armed */
        if (kira_vksync_sem_poll_deadlines(pool, UINT64_MAX) != 1u ||
            ord.count != 4u || ord.order[3] != 104u ||
            !w_max.completed || w_max.result != KIRA_VKSYNC_ERR_TIMEOUT ||
            w_inf.completed) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }
        if (kira_vksync_sem_wait_cancel(pool, &w_inf) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Fail-closed on corrupted pool->active_count */
        const uint32_t saved_active = pool->active_count;
        pool->active_count = KIRA_VKSYNC_MAX_SEMAPHORES + 1u;
        const uint32_t corrupt_pool_exp = kira_vksync_sem_poll_deadlines(pool, UINT64_MAX);
        pool->active_count = saved_active;
        if (corrupt_pool_exp != 0u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Fail-closed on malformed waiter link (asymmetric self-link) */
        vksync_selftest_cb_ctx_t cb_bad = { 0u, KIRA_VKSYNC_OK, 0u };
        kira_vksync_waiter_t w_bad;
        if (kira_vksync_sem_wait_arm(pool, dl_sem, 200u, 10u, false,
                                     vksync_selftest_wait_cb, &cb_bad, &w_bad) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        w_bad.prev = NULL;
        if (kira_vksync_sem_poll_deadlines(pool, UINT64_MAX) != 0u ||
            cb_bad.calls != 0u || w_bad.completed ||
            kira_vksync_sem_wait_cancel(pool, &w_bad) != KIRA_VKSYNC_ERR_TIMEOUT) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_sem_destroy(pool, dl_sem) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 2. Poison propagation */
    uint32_t poison_sem = KIRA_VKSYNC_INVALID_ID;
    if (kira_vksync_sem_create(pool, 1u, "poison_test", &poison_sem) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_CAPACITY;
        goto out;
    }
    vksync_selftest_cb_ctx_t cb_poison = { 0u, KIRA_VKSYNC_OK, 0u };
    kira_vksync_waiter_t w_poison;
    if (kira_vksync_sem_wait_arm(pool, poison_sem, 10u, 0u, false,
                                 vksync_selftest_wait_cb, &cb_poison, &w_poison) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }
    if (kira_vksync_sem_poison(pool, poison_sem, KIRA_VKSYNC_ERR_POISONED) != KIRA_VKSYNC_OK ||
        cb_poison.calls != 1u || cb_poison.last_status != KIRA_VKSYNC_ERR_POISONED ||
        kira_vksync_sem_signal(pool, poison_sem, 2u) != KIRA_VKSYNC_ERR_POISONED) {
        ret = KIRA_VKSYNC_ERR_POISONED;
        goto out;
    }

    /* 2b. eventfd + DRM syncobj-ready timeline wait/signal hooks */
    {
        uint32_t hook_sem = KIRA_VKSYNC_INVALID_ID;
        if (kira_vksync_sem_create(pool, 0u, "drm_hook_test", &hook_sem) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        vksync_selftest_hook_ctx_t hctx = { 0u, 0u, 0u, -1 };
        int efd = -1;
#if defined(__linux__)
        efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
#endif
        if (efd >= 0 &&
            kira_vksync_sem_attach_eventfd(pool, hook_sem, efd) != KIRA_VKSYNC_OK) {
#if defined(__linux__)
            close(efd);
#endif
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_sem_set_timeline_hooks(
                pool, hook_sem, vksync_selftest_signal_hook,
                vksync_selftest_wait_hook, &hctx) != KIRA_VKSYNC_OK) {
#if defined(__linux__)
            if (efd >= 0) {
                close(efd);
            }
#endif
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        kira_vksync_drm_point_t wait_pt = {
            1u, hook_sem, 7u, KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE, false
        };
        if (kira_vksync_drm_point_wait(pool, &wait_pt, 0u) != KIRA_VKSYNC_ERR_TIMEOUT ||
            hctx.wait_calls != 1u) {
#if defined(__linux__)
            if (efd >= 0) {
                close(efd);
            }
#endif
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        kira_vksync_drm_point_t sig_pt = {
            1u, hook_sem, 7u, KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE, true
        };
        if (kira_vksync_drm_point_signal(pool, &sig_pt) != KIRA_VKSYNC_OK ||
            hctx.signal_calls != 1u ||
            hctx.last_signal_val != 7u ||
            kira_vksync_drm_point_wait(pool, &wait_pt, 1000000ULL) != KIRA_VKSYNC_OK) {
#if defined(__linux__)
            if (efd >= 0) {
                close(efd);
            }
#endif
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        (void)kira_vksync_sem_attach_eventfd(pool, hook_sem, -1);
#if defined(__linux__)
        if (efd >= 0) {
            close(efd);
        }
#endif
    }

    /* 2c. /dev/ntsync fence bridge & stage-zero validation */
    {
        if (kira_vksync_stage_valid_for_queue(KIRA_VKSYNC_QUEUE_GRAPHICS,
                                              KIRA_VKSYNC_STAGE2_NONE)) {
            ret = KIRA_VKSYNC_ERR_INVALID_STAGE;
            goto out;
        }
        uint32_t nts_sem = KIRA_VKSYNC_INVALID_ID;
        if (kira_vksync_sem_create(pool, 0u, "ntsync_bridge", &nts_sem) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        vksync_ntsync_bridge_t bridge;
        if (vksync_ntsync_bridge_init(&bridge, pool, nts_sem, 1u, -1) != KIRA_VKSYNC_OK ||
            vksync_ntsync_bridge_signal(&bridge, pool, 4u) != KIRA_VKSYNC_OK ||
            vksync_ntsync_bridge_signal(&bridge, pool, 4u) != KIRA_VKSYNC_ERR_NON_MONOTONIC ||
            vksync_ntsync_bridge_wait(&bridge, pool, 4u, 0u, false) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_NON_MONOTONIC;
            goto out;
        }
    }

    /* 3. HugePage Graph Arena (<= 64 B handle), split barriers, schedule_sha256[32] */
    kira_vksync_graph_arena_t arena;
    if (kira_vksync_graph_arena_create(&arena) != KIRA_VKSYNC_OK) {
        ret = KIRA_VKSYNC_ERR_CAPACITY;
        goto out;
    }
    kira_vksync_graph_t *g = kira_vksync_graph_arena_ptr(&arena);
    uint32_t r_buf = 0u, p0 = 0u, p1 = 0u, p2 = 0u;
    if (kira_vksync_graph_add_resource(g, "buf", KIRA_VKSYNC_RES_BUFFER,
                                       KIRA_VKSYNC_LAYOUT_UNDEFINED,
                                       KIRA_VKSYNC_QUEUE_GRAPHICS, &r_buf) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_add_pass(g, "p0", KIRA_VKSYNC_QUEUE_GRAPHICS, &p0) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_add_pass(g, "p1", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_add_pass(g, "p2", KIRA_VKSYNC_QUEUE_GRAPHICS, &p2) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_pass_use_resource(g, p0, r_buf, KIRA_VKSYNC_USAGE_WRITE,
                                            KIRA_VKSYNC_STAGE2_VERTEX_SHADER,
                                            KIRA_VKSYNC_ACCESS2_SHADER_WRITE,
                                            KIRA_VKSYNC_LAYOUT_UNDEFINED) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_pass_use_resource(g, p2, r_buf, KIRA_VKSYNC_USAGE_READ,
                                            KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER,
                                            KIRA_VKSYNC_ACCESS2_SHADER_READ,
                                            KIRA_VKSYNC_LAYOUT_UNDEFINED) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_add_dependency(g, p0, p1) != KIRA_VKSYNC_OK ||
        kira_vksync_graph_add_dependency(g, p1, p2) != KIRA_VKSYNC_OK) {
        kira_vksync_graph_arena_destroy(&arena);
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }

    kira_vksync_status_t cst = kira_vksync_graph_arena_compile(&arena, NULL, sched);
    int8_t sched_anom = (cst == KIRA_VKSYNC_OK) ? vksync_schedule_anomaly_i8(g, sched) : 127;
    kira_vksync_graph_arena_destroy(&arena);
    if (cst != KIRA_VKSYNC_OK ||
        sched->split_barrier_count == 0u ||
        !kira_vksync_schedule_verify_digest(sched)) {
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }

    /* 4. Verify 0-float INT8 pressure/anomaly guards */
    if (vksync_pool_pressure_i8(NULL) != 127 ||
        vksync_pool_pressure_i8(pool) < 0 ||
        vksync_schedule_anomaly_i8(NULL, sched) != 127 ||
        sched_anom >= 64) {
        ret = KIRA_VKSYNC_ERR_INVALID_ARG;
        goto out;
    }

    /* 5. Verify WaitAll monotonic contract validator */
    {
        uint32_t wa_a = KIRA_VKSYNC_INVALID_ID;
        uint32_t wa_b = KIRA_VKSYNC_INVALID_ID;
        if (kira_vksync_sem_create(pool, 5u, "wa_a", &wa_a) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_create(pool, 3u, "wa_b", &wa_b) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        uint32_t ids_asc[2] = { (wa_a < wa_b) ? wa_a : wa_b, (wa_a < wa_b) ? wa_b : wa_a };
        uint32_t ids_desc[2] = { ids_asc[1], ids_asc[0] };
        uint32_t ids_dup[2] = { ids_asc[0], ids_asc[0] };
        uint64_t vals_ok[2] = { pool->slots[ids_asc[0]].value, pool->slots[ids_asc[1]].value };
        uint64_t vals_wait[2] = { pool->slots[ids_asc[0]].value, pool->slots[ids_asc[1]].value + 7ULL };
        uint64_t vals_sat[2] = { pool->slots[ids_asc[0]].value, UINT64_MAX };
        int8_t ready_i8 = 0;
        uint64_t max_delta = 0ULL;

        if (vksync_wait_all_validate_contract(pool, ids_desc, vals_ok, 2u,
                                              &ready_i8, &max_delta) != KIRA_VKSYNC_ERR_CYCLE_DEADLOCK ||
            vksync_wait_all_validate_contract(pool, ids_dup, vals_ok, 2u,
                                              &ready_i8, &max_delta) != KIRA_VKSYNC_ERR_CYCLE_DEADLOCK ||
            vksync_wait_all_validate_contract(pool, ids_asc, vals_sat, 2u,
                                              &ready_i8, &max_delta) != KIRA_VKSYNC_ERR_NON_MONOTONIC) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (vksync_wait_all_validate_contract(pool, ids_asc, vals_wait, 2u,
                                              &ready_i8, &max_delta) != KIRA_VKSYNC_ERR_UNSATISFIED_WAIT ||
            ready_i8 < 0 || ready_i8 >= 127 || max_delta != 7ULL) {
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }
        if (vksync_wait_all_validate_contract(pool, ids_asc, vals_ok, 2u,
                                              &ready_i8, &max_delta) != KIRA_VKSYNC_OK ||
            ready_i8 != 127 || max_delta != 0ULL) {
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }
    }

    /* 6. Study 151 Lane 8: Wait groups (WAIT_ANY / WAIT_ALL) & 64-bucket timer wheel */
    {
        uint32_t wg_s0 = KIRA_VKSYNC_INVALID_ID;
        uint32_t wg_s1 = KIRA_VKSYNC_INVALID_ID;
        uint32_t wg_s2 = KIRA_VKSYNC_INVALID_ID;
        if (kira_vksync_sem_create(pool, 10u, "wg_s0", &wg_s0) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_create(pool, 20u, "wg_s1", &wg_s1) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_create(pool, 0u,  "wg_s2", &wg_s2) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* 6a. Immediate WAIT_ALL */
        kira_vksync_wait_group_t grp_all;
        kira_vksync_wait_node_t nodes_all[2];
        memset(nodes_all, 0, sizeof(nodes_all));
        nodes_all[0].sem_id = wg_s0; nodes_all[0].wait_value = 10u;
        nodes_all[1].sem_id = wg_s1; nodes_all[1].wait_value = 20u;
        vksync_selftest_wg_ctx_t ctx_all = { 0u, KIRA_VKSYNC_WG_INIT, 0u, KIRA_VKSYNC_OK };
        if (kira_vksync_wg_arm(pool, &grp_all, nodes_all, 2u, KIRA_VKSYNC_WAIT_ALL,
                               0ULL, NULL, vksync_selftest_wg_cb, &ctx_all) != KIRA_VKSYNC_OK ||
            ctx_all.calls != 1u ||
            ctx_all.last_state != KIRA_VKSYNC_WG_COMPLETED ||
            ctx_all.last_status != KIRA_VKSYNC_OK ||
            nodes_all[0].next_group_node != &nodes_all[1] ||
            nodes_all[1].next_group_node != &nodes_all[0]) {
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* 6b. Immediate WAIT_ANY (only second node satisfied) */
        kira_vksync_wait_group_t grp_any;
        kira_vksync_wait_node_t nodes_any[2];
        memset(nodes_any, 0, sizeof(nodes_any));
        nodes_any[0].sem_id = wg_s2; nodes_any[0].wait_value = 5u;
        nodes_any[1].sem_id = wg_s1; nodes_any[1].wait_value = 20u;
        vksync_selftest_wg_ctx_t ctx_any = { 0u, KIRA_VKSYNC_WG_INIT, 0u, KIRA_VKSYNC_OK };
        if (kira_vksync_wg_arm(pool, &grp_any, nodes_any, 2u, KIRA_VKSYNC_WAIT_ANY,
                               0ULL, NULL, vksync_selftest_wg_cb, &ctx_any) != KIRA_VKSYNC_OK ||
            ctx_any.calls != 1u ||
            ctx_any.last_state != KIRA_VKSYNC_WG_COMPLETED ||
            ctx_any.last_index != 1u ||
            ctx_any.last_status != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* 6c. Armed cancel-vs-complete at-most-once: cancel wins */
        kira_vksync_wait_group_t grp_cv;
        kira_vksync_wait_node_t nodes_cv[2];
        memset(nodes_cv, 0, sizeof(nodes_cv));
        nodes_cv[0].sem_id = wg_s2; nodes_cv[0].wait_value = 5u;
        nodes_cv[1].sem_id = wg_s0; nodes_cv[1].wait_value = 50u;
        vksync_selftest_wg_ctx_t ctx_cv = { 0u, KIRA_VKSYNC_WG_INIT, 0u, KIRA_VKSYNC_OK };
        if (kira_vksync_wg_arm(pool, &grp_cv, nodes_cv, 2u, KIRA_VKSYNC_WAIT_ALL,
                               0ULL, NULL, vksync_selftest_wg_cb, &ctx_cv) != KIRA_VKSYNC_OK ||
            ctx_cv.calls != 0u ||
            kira_vksync_wg_cancel(&grp_cv) != KIRA_VKSYNC_OK ||
            kira_vksync_wg_cancel(&grp_cv) != KIRA_VKSYNC_ERR_TIMEOUT ||
            ctx_cv.calls != 1u ||
            ctx_cv.last_state != KIRA_VKSYNC_WG_CANCELLED) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_sem_signal(pool, wg_s2, 5u) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_signal(pool, wg_s0, 50u) != KIRA_VKSYNC_OK ||
            ctx_cv.calls != 1u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 6d. Armed cancel-vs-complete at-most-once: signal wins */
        kira_vksync_wait_group_t grp_sc;
        kira_vksync_wait_node_t nodes_sc[2];
        memset(nodes_sc, 0, sizeof(nodes_sc));
        nodes_sc[0].sem_id = wg_s2; nodes_sc[0].wait_value = 10u;
        nodes_sc[1].sem_id = wg_s1; nodes_sc[1].wait_value = 50u;
        vksync_selftest_wg_ctx_t ctx_sc = { 0u, KIRA_VKSYNC_WG_INIT, 0u, KIRA_VKSYNC_OK };
        if (kira_vksync_wg_arm(pool, &grp_sc, nodes_sc, 2u, KIRA_VKSYNC_WAIT_ANY,
                               0ULL, NULL, vksync_selftest_wg_cb, &ctx_sc) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_signal(pool, wg_s2, 10u) != KIRA_VKSYNC_OK ||
            kira_vksync_wg_cancel(&grp_sc) != KIRA_VKSYNC_ERR_TIMEOUT ||
            kira_vksync_sem_signal(pool, wg_s1, 50u) != KIRA_VKSYNC_OK ||
            ctx_sc.calls != 1u ||
            ctx_sc.last_state != KIRA_VKSYNC_WG_COMPLETED ||
            ctx_sc.last_index != 0u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 6e. 64-bucket hierarchical timer wheel expiration */
        kira_vksync_timer_wheel_t tw;
        const uint64_t tick = 1000ULL;
        vksync_tw_init(&tw, tick, 0ULL);

        kira_vksync_wait_group_t grp_tw[3];
        kira_vksync_wait_node_t nodes_tw[3];
        vksync_selftest_wg_ctx_t ctx_tw[3];
        const uint64_t dls[3] = { 1ULL * tick, 33ULL * tick, 63ULL * tick };
        for (uint32_t i = 0u; i < 3u; ++i) {
            memset(&nodes_tw[i], 0, sizeof(nodes_tw[i]));
            memset(&ctx_tw[i], 0, sizeof(ctx_tw[i]));
            nodes_tw[i].sem_id = wg_s2;
            nodes_tw[i].wait_value = 999ULL + i;
            if (kira_vksync_wg_arm(pool, &grp_tw[i], &nodes_tw[i], 1u,
                                   KIRA_VKSYNC_WAIT_ANY, dls[i], &tw,
                                   vksync_selftest_wg_cb, &ctx_tw[i]) != KIRA_VKSYNC_OK) {
                ret = KIRA_VKSYNC_ERR_TIMEOUT;
                goto out;
            }
        }
        if (tw.armed_count != 3u ||
            kira_vksync_timer_wheel_poll(&tw, 0ULL) != 0u ||
            kira_vksync_timer_wheel_poll(&tw, 1ULL * tick) != 1u ||
            ctx_tw[0].calls != 1u || ctx_tw[0].last_state != KIRA_VKSYNC_WG_TIMED_OUT ||
            ctx_tw[1].calls != 0u || ctx_tw[2].calls != 0u ||
            kira_vksync_timer_wheel_poll(&tw, 33ULL * tick) != 1u ||
            ctx_tw[1].calls != 1u || ctx_tw[1].last_state != KIRA_VKSYNC_WG_TIMED_OUT ||
            ctx_tw[2].calls != 0u ||
            kira_vksync_timer_wheel_poll(&tw, 63ULL * tick) != 1u ||
            ctx_tw[2].calls != 1u || ctx_tw[2].last_state != KIRA_VKSYNC_WG_TIMED_OUT ||
            tw.active_bitmap != 0ULL || tw.armed_count != 0u) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }
    }

    /* 7. Study 153: Tampered digest fails closed & multi-fanout queue_sync edges both signal */
    {
        kira_vksync_sem_pool_init(pool);
        uint32_t mf_s0 = KIRA_VKSYNC_INVALID_ID;
        uint32_t mf_s1 = KIRA_VKSYNC_INVALID_ID;
        kira_vksync_graph_arena_t arena7;
        if (kira_vksync_sem_create(pool, 0u, "mf_s0", &mf_s0) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_create(pool, 0u, "mf_s1", &mf_s1) != KIRA_VKSYNC_OK ||
            kira_vksync_graph_arena_create(&arena7) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        kira_vksync_graph_t *g7 = kira_vksync_graph_arena_ptr(&arena7);
        uint32_t mp0 = 0u, mp1 = 0u, mp2 = 0u;
        if (kira_vksync_graph_add_pass(g7, "mf_p0", KIRA_VKSYNC_QUEUE_GRAPHICS, &mp0) != KIRA_VKSYNC_OK ||
            kira_vksync_graph_add_pass(g7, "mf_p1", KIRA_VKSYNC_QUEUE_COMPUTE, &mp1) != KIRA_VKSYNC_OK ||
            kira_vksync_graph_add_pass(g7, "mf_p2", KIRA_VKSYNC_QUEUE_TRANSFER, &mp2) != KIRA_VKSYNC_OK ||
            kira_vksync_graph_add_dependency(g7, mp0, mp1) != KIRA_VKSYNC_OK ||
            kira_vksync_graph_add_dependency(g7, mp0, mp2) != KIRA_VKSYNC_OK) {
            kira_vksync_graph_arena_destroy(&arena7);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        memset(sched, 0, sizeof(*sched));
        sched->ordered_count = 3u;
        sched->ordered_passes[0] = mp0;
        sched->ordered_passes[1] = mp1;
        sched->ordered_passes[2] = mp2;
        sched->queue_sync_count = 2u;
        sched->queue_syncs[0].src_pass = mp0;
        sched->queue_syncs[0].dst_pass = mp1;
        sched->queue_syncs[0].src_queue = KIRA_VKSYNC_QUEUE_GRAPHICS;
        sched->queue_syncs[0].dst_queue = KIRA_VKSYNC_QUEUE_COMPUTE;
        sched->queue_syncs[0].sem_id = mf_s0;
        sched->queue_syncs[0].signal_value = 1u;
        sched->queue_syncs[0].src_stage_mask = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;
        sched->queue_syncs[0].dst_stage_mask = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;
        sched->queue_syncs[1].src_pass = mp0;
        sched->queue_syncs[1].dst_pass = mp2;
        sched->queue_syncs[1].src_queue = KIRA_VKSYNC_QUEUE_GRAPHICS;
        sched->queue_syncs[1].dst_queue = KIRA_VKSYNC_QUEUE_TRANSFER;
        sched->queue_syncs[1].sem_id = mf_s1;
        sched->queue_syncs[1].signal_value = 1u;
        sched->queue_syncs[1].src_stage_mask = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;
        sched->queue_syncs[1].dst_stage_mask = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;
        vksync_compute_schedule_sha256(sched, sched->schedule_sha256);

        sched->schedule_sha256[0] ^= 0xFFu;
        if (kira_vksync_schedule_execute(g7, sched, pool) != KIRA_VKSYNC_ERR_INVALID_ARG ||
            kira_vksync_sem_is_signaled(pool, mf_s0, 1u) ||
            kira_vksync_sem_is_signaled(pool, mf_s1, 1u)) {
            kira_vksync_graph_arena_destroy(&arena7);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        sched->schedule_sha256[0] ^= 0xFFu;
        if (kira_vksync_schedule_execute(g7, sched, pool) != KIRA_VKSYNC_OK ||
            !kira_vksync_sem_is_signaled(pool, mf_s0, 1u) ||
            !kira_vksync_sem_is_signaled(pool, mf_s1, 1u)) {
            kira_vksync_graph_arena_destroy(&arena7);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }
        kira_vksync_graph_arena_destroy(&arena7);
    }

    /* 8. 2 MiB HugePage growable barrier arena, per-queue atomic masks,
     *    0-float INT8 barrier cost guard, and SHA-256 contract digest ring. */
    {
        vksync_barrier_arena_t bar_arena;
        if (vksync_barrier_arena_init(&bar_arena) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        if (bar_arena.slab_count != 1u ||
            bar_arena.total_mapped_bytes < KIRA_HUGEPAGE_SIZE) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* Grow explicitly with a 6 MiB slab (no 4 MiB cap). */
        if (vksync_barrier_arena_grow(&bar_arena, 6u * 1024u * 1024u) != KIRA_VKSYNC_OK ||
            bar_arena.slab_count != 2u ||
            bar_arena.total_mapped_bytes < 8u * 1024u * 1024u) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* Cheap split same-queue barrier vs expensive cross-queue stall. */
        kira_vksync_barrier2_t b_cheap;
        memset(&b_cheap, 0, sizeof(b_cheap));
        b_cheap.resource_id = 1u;
        b_cheap.hazard = KIRA_VKSYNC_HAZARD_WAR;
        b_cheap.src_stage_mask = KIRA_VKSYNC_STAGE2_VERTEX_SHADER;
        b_cheap.dst_stage_mask = KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER;
        b_cheap.src_access_mask = KIRA_VKSYNC_ACCESS2_SHADER_READ;
        b_cheap.dst_access_mask = KIRA_VKSYNC_ACCESS2_SHADER_WRITE;
        b_cheap.is_split_barrier = true;

        kira_vksync_barrier2_t b_heavy;
        memset(&b_heavy, 0, sizeof(b_heavy));
        b_heavy.resource_id = 2u;
        b_heavy.hazard = KIRA_VKSYNC_HAZARD_RAW;
        b_heavy.src_stage_mask = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;
        b_heavy.dst_stage_mask = KIRA_VKSYNC_STAGE2_COMPUTE_SHADER;
        b_heavy.src_access_mask = KIRA_VKSYNC_ACCESS2_MEMORY_WRITE;
        b_heavy.dst_access_mask = KIRA_VKSYNC_ACCESS2_SHADER_READ;
        b_heavy.old_layout = KIRA_VKSYNC_LAYOUT_UNDEFINED;
        b_heavy.new_layout = KIRA_VKSYNC_LAYOUT_GENERAL;
        b_heavy.is_split_barrier = false;

        kira_vksync_barrier2_t b_bad = b_cheap;
        b_bad.src_stage_mask = KIRA_VKSYNC_STAGE2_NONE;

        int8_t cost_cheap = 127;
        int8_t cost_heavy = 127;
        if (vksync_barrier_cost_i8(NULL, KIRA_VKSYNC_QUEUE_GRAPHICS, KIRA_VKSYNC_QUEUE_GRAPHICS) != 127 ||
            vksync_barrier_cost_i8(&b_bad, KIRA_VKSYNC_QUEUE_GRAPHICS, KIRA_VKSYNC_QUEUE_GRAPHICS) != 127 ||
            vksync_hazard_pressure_i8(1u, 0u, 0u, 0u, 0u) != 127 ||
            vksync_hazard_pressure_i8(5u, 4u, 0u, 0u, 0u) != 127 ||
            vksync_hazard_pressure_i8(2u, 8u, 3u, 0u, 0u) != 127 ||
            vksync_hazard_pressure_i8(0u, 8u, 0u, 0u, 0u) != 0 ||
            vksync_hazard_pressure_i8(2u, 16u, 0u, 0u, 2u) >=
                vksync_hazard_pressure_i8(2u, 16u, 2u, 1u, 0u) ||
            vksync_barrier_arena_append(&bar_arena, &b_bad,
                                        KIRA_VKSYNC_QUEUE_GRAPHICS,
                                        KIRA_VKSYNC_QUEUE_GRAPHICS, NULL) != KIRA_VKSYNC_ERR_INVALID_STAGE ||
            vksync_barrier_arena_append(&bar_arena, &b_cheap,
                                        KIRA_VKSYNC_QUEUE_GRAPHICS,
                                        KIRA_VKSYNC_QUEUE_GRAPHICS, &cost_cheap) != KIRA_VKSYNC_OK ||
            vksync_barrier_arena_append(&bar_arena, &b_heavy,
                                        KIRA_VKSYNC_QUEUE_GRAPHICS,
                                        KIRA_VKSYNC_QUEUE_COMPUTE, &cost_heavy) != KIRA_VKSYNC_OK ||
            cost_cheap < 0 || cost_heavy >= 127 || cost_cheap >= cost_heavy) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        vksync_barrier_rec_t rec_out;
        if (vksync_barrier_arena_get(&bar_arena, 0u, &rec_out) != KIRA_VKSYNC_OK ||
            rec_out.seq != 1ULL || rec_out.res_id != 1u || rec_out.cost_i8 != cost_cheap ||
            vksync_barrier_arena_get(&bar_arena, 1u, &rec_out) != KIRA_VKSYNC_OK ||
            rec_out.seq != 2ULL || rec_out.res_id != 2u || rec_out.cost_i8 != cost_heavy ||
            vksync_barrier_arena_get(&bar_arena, 2u, &rec_out) != KIRA_VKSYNC_ERR_NOT_FOUND) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* Verify per-queue atomic stage/access masks. */
        uint64_t g_stage = 0u, g_access = 0u, g_cnt = 0u;
        uint64_t c_stage = 0u, c_access = 0u, c_cnt = 0u;
        uint64_t t_cnt = 0u;
        if (!vksync_queue_masks_snapshot(&bar_arena.queue_masks, KIRA_VKSYNC_QUEUE_GRAPHICS,
                                         &g_stage, &g_access, &g_cnt) ||
            !vksync_queue_masks_snapshot(&bar_arena.queue_masks, KIRA_VKSYNC_QUEUE_COMPUTE,
                                         &c_stage, &c_access, &c_cnt) ||
            !vksync_queue_masks_snapshot(&bar_arena.queue_masks, KIRA_VKSYNC_QUEUE_TRANSFER,
                                         NULL, NULL, &t_cnt) ||
            g_cnt != 3u || c_cnt != 1u || t_cnt != 0u ||
            (g_stage & KIRA_VKSYNC_STAGE2_VERTEX_SHADER) == 0ULL ||
            (c_stage & KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == 0ULL ||
            (g_access & KIRA_VKSYNC_ACCESS2_MEMORY_WRITE) == 0ULL) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* Verify hash-chained SHA-256 contract digest ring across wrap-around. */
        vksync_digest_ring_t ring;
        vksync_digest_ring_init(&ring);
        for (uint32_t i = 0u; i < KIRA_VKSYNC_DIGEST_RING_CAP + 8u; ++i) {
            if (vksync_digest_ring_push(&ring, i % KIRA_VKSYNC_QUEUE_COUNT,
                                        1u + (i & 7u),
                                        KIRA_VKSYNC_STAGE2_ALL_COMMANDS,
                                        KIRA_VKSYNC_ACCESS2_MEMORY_READ,
                                        (int8_t)(10u + (i % 50u))) != KIRA_VKSYNC_OK) {
                vksync_barrier_arena_destroy(&bar_arena);
                ret = KIRA_VKSYNC_ERR_INVALID_ARG;
                goto out;
            }
        }
        if (ring.valid_count != KIRA_VKSYNC_DIGEST_RING_CAP ||
            !vksync_digest_ring_verify(&ring)) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        ring.entries[3].digest[0] ^= 0x5Au;
        if (vksync_digest_ring_verify(&ring)) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        ring.entries[3].digest[0] ^= 0x5Au;
        if (!vksync_digest_ring_verify(&ring)) {
            vksync_barrier_arena_destroy(&bar_arena);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        vksync_barrier_arena_destroy(&bar_arena);
    }

    /* 9. Owner & abandonment ledger + bounded INT8 priority-boost dispatch. */
    {
        kira_vksync_owner_ledger_t ledger;
        if (kira_vksync_owner_ledger_init(&ledger, 2u) != KIRA_VKSYNC_OK) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        kira_vksync_owner_waiter_t ow[3];
        memset(ow, 0, sizeof(ow));
        ow[0].waiter_id = 101ULL; ow[0].wait_value = 0ULL; ow[0].base_prio_i8 = 10; ow[0].blocked = 1u;
        ow[1].waiter_id = 102ULL; ow[1].wait_value = 0ULL; ow[1].base_prio_i8 = 90; ow[1].blocked = 1u;
        ow[2].waiter_id = 103ULL; ow[2].wait_value = 0ULL; ow[2].base_prio_i8 = 40; ow[2].blocked = 1u;

        kira_vksync_sem_t s1;
        kira_vksync_sem_t s2;
        memset(&s1, 0, sizeof(s1));
        memset(&s2, 0, sizeof(s2));
        s1.id = 1u;
        s2.id = 2u;
        size_t picked = 0u;
        if (kira_vksync_owner_ledger_acquire(&ledger, 1u, 100ULL, 50) != KIRA_VKSYNC_OK ||
            kira_vksync_owner_ledger_acquire(&ledger, 1u, 999ULL, 10) != KIRA_VKSYNC_ERR_UNSATISFIED_WAIT ||
            kira_vksync_release_or_abandon(&ledger, &s1, 999ULL, true, ow, 3u, &picked) != KIRA_VKSYNC_ERR_INVALID_ARG) {
            kira_vksync_owner_ledger_destroy(&ledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Priority-boost wake ordering: 90 -> 40 (boosted to 90) -> 10 (boosted to 90). */
        if (kira_vksync_release_or_abandon(&ledger, &s1, 100ULL, true, ow, 3u, &picked) != KIRA_VKSYNC_OK ||
            picked != 1u || ow[1].woken != 1u || ow[1].eff_prio_i8 != 90) {
            kira_vksync_owner_ledger_destroy(&ledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_release_or_abandon(&ledger, &s1, 102ULL, true, ow, 3u, &picked) != KIRA_VKSYNC_OK ||
            picked != 2u || ow[2].woken != 1u || ow[2].eff_prio_i8 != 90) {
            kira_vksync_owner_ledger_destroy(&ledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_release_or_abandon(&ledger, &s1, 103ULL, true, ow, 3u, &picked) != KIRA_VKSYNC_OK ||
            picked != 0u || ow[0].woken != 1u || ow[0].eff_prio_i8 != 90) {
            kira_vksync_owner_ledger_destroy(&ledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Dead-owner abandonment detection (also exercises dynamic slot growth). */
        if (kira_vksync_owner_ledger_acquire(&ledger, 2u, 200ULL, 20) != KIRA_VKSYNC_OK ||
            kira_vksync_owner_ledger_acquire(&ledger, 3u, 300ULL, 25) != KIRA_VKSYNC_OK ||
            ledger.slot_capacity < 3u ||
            kira_vksync_release_or_abandon(&ledger, &s2, 200ULL, false, NULL, 0u, NULL) != KIRA_VKSYNC_ERR_POISONED ||
            ledger.abandoned_events != 1u ||
            ledger.handoff_events != 3u ||
            ledger.boost_events < 1u ||
            kira_vksync_owner_ledger_acquire(&ledger, 2u, 201ULL, 10) != KIRA_VKSYNC_ERR_POISONED) {
            kira_vksync_owner_ledger_destroy(&ledger);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }
        kira_vksync_owner_ledger_destroy(&ledger);
    }

    /* 10. Study 156: 2 MiB HugePage multi-wait ledger, O(1) abandon -> ERR_POISONED,
     *     clean canonical-order WAIT_ALL poll, and teardown. */
    {
        kira_vksync_mwait_ledger_t mledger;
        if (kira_vksync_mwait_ledger_init(&mledger) != KIRA_VKSYNC_OK ||
            mledger.guard_i8 < 0) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        uint32_t ms_a = 0u;
        uint32_t ms_b = 0u;
        if (kira_vksync_sem_create(pool, 2u, "mwait_a", &ms_a) != KIRA_VKSYNC_OK ||
            kira_vksync_sem_create(pool, 1u, "mwait_b", &ms_b) != KIRA_VKSYNC_OK) {
            kira_vksync_mwait_ledger_destroy(&mledger);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        const uint32_t wait_ids[2] = { ms_b, ms_a }; /* intentionally unsorted */
        const uint64_t wait_vals_pending[2] = { 5u, 2u };
        size_t sat = 0u;
        if (kira_vksync_mwait_poll_all(&mledger, pool, wait_ids, wait_vals_pending, 2u, &sat) !=
                KIRA_VKSYNC_ERR_UNSATISFIED_WAIT ||
            sat != 1u) {
            kira_vksync_mwait_ledger_destroy(&mledger);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }
        if (kira_vksync_sem_signal(pool, ms_b, 5u) != KIRA_VKSYNC_OK ||
            kira_vksync_mwait_poll_all(&mledger, pool, wait_ids, wait_vals_pending, 2u, &sat) !=
                KIRA_VKSYNC_OK ||
            sat != 2u) {
            kira_vksync_mwait_ledger_destroy(&mledger);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* O(1) owner abandon strictly yields ERR_POISONED and never conflates with pending. */
        if (kira_vksync_mwait_owner_abandon(&mledger, pool, ms_b, 777ULL) !=
                KIRA_VKSYNC_ERR_POISONED ||
            mledger.abandon_events != 1u ||
            mledger.guard_i8 < 0) {
            kira_vksync_mwait_ledger_destroy(&mledger);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }
        const uint64_t wait_vals_mixed[2] = { 5u, 10u }; /* ms_a pending, ms_b abandoned */
        if (kira_vksync_mwait_poll_all(&mledger, pool, wait_ids, wait_vals_mixed, 2u, &sat) !=
            KIRA_VKSYNC_ERR_POISONED) {
            kira_vksync_mwait_ledger_destroy(&mledger);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }
        kira_vksync_mwait_ledger_destroy(&mledger);
        if (mledger.slab_buf.ptr != NULL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 11. Unified dispatcher wait ledger: 64 B slots, 24 B wait blocks (inline[4] + heap > 4),
     *     iterative heapsort dedup, two-phase WAIT_ALL/WAIT_ANY, poison priority & SHA-256 proof. */
    {
        kira_vksync_disp_ledger_t dledger;
        if (kira_vksync_disp_ledger_init(&dledger) != KIRA_VKSYNC_OK ||
            dledger.guard_i8 < 0) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        uint32_t d_tl = 0u, d_en = 0u, d_es = 0u, d_mu = 0u, d_extra = 0u;
        if (kira_vksync_disp_create(&dledger, KIRA_VKSYNC_DISP_TIMELINE, 2ULL,
                                    KIRA_VKSYNC_DISP_SEM_NONE, 20, &d_tl) != KIRA_VKSYNC_OK ||
            kira_vksync_disp_create(&dledger, KIRA_VKSYNC_DISP_EVENT_NOTIFY, 1ULL,
                                    KIRA_VKSYNC_DISP_SEM_NONE, 20, &d_en) != KIRA_VKSYNC_OK ||
            kira_vksync_disp_create(&dledger, KIRA_VKSYNC_DISP_EVENT_SYNC, 1ULL,
                                    KIRA_VKSYNC_DISP_SEM_NONE, 20, &d_es) != KIRA_VKSYNC_OK ||
            kira_vksync_disp_create(&dledger, KIRA_VKSYNC_DISP_MUTANT, 0ULL,
                                    KIRA_VKSYNC_DISP_SEM_NONE, 30, &d_mu) != KIRA_VKSYNC_OK ||
            kira_vksync_disp_create(&dledger, KIRA_VKSYNC_DISP_TIMELINE, 10ULL,
                                    KIRA_VKSYNC_DISP_SEM_NONE, 10, &d_extra) != KIRA_VKSYNC_OK) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* Heap slab (> 4) + duplicate d_tl keeping max target_value (5 vs 1) + unsorted order.
         * Phase 1 must fail with UNSATISFIED_WAIT and NOT auto-reset d_es or acquire d_mu. */
        const uint32_t ids_heap[6] = { d_mu, d_tl, d_es, d_en, d_tl, d_extra };
        const uint64_t vals_pending[6] = { 0ULL, 1ULL, 0ULL, 0ULL, 5ULL, 10ULL };
        size_t sat = 0u;
        uint32_t winner = 0u;
        kira_vksync_disp_proof_t p1;
        if (kira_vksync_disp_wait_eval(&dledger, pool, ids_heap, vals_pending, 6u,
                                       42ULL, KIRA_VKSYNC_WAIT_ALL,
                                       &sat, &winner, &p1) != KIRA_VKSYNC_ERR_UNSATISFIED_WAIT ||
            p1.input_count != 6u || p1.unique_count != 5u || sat != 4u ||
            vksync_disp_find_slot(&dledger, d_es)->signal_state != 1ULL ||
            vksync_disp_find_slot(&dledger, d_mu)->owner_tid != 0ULL) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* WAIT_ANY on inline[4] fast path picks lowest orig_index winner (d_en at index 1). */
        const uint32_t ids_any[3] = { d_tl, d_en, d_es };
        const uint64_t vals_any[3] = { 9ULL, 0ULL, 0ULL };
        kira_vksync_disp_proof_t p_any;
        if (kira_vksync_disp_wait_eval(&dledger, pool, ids_any, vals_any, 3u,
                                       42ULL, KIRA_VKSYNC_WAIT_ANY,
                                       &sat, &winner, &p_any) != KIRA_VKSYNC_OK ||
            winner != 1u ||
            vksync_disp_find_slot(&dledger, d_en)->signal_state != 1ULL ||
            vksync_disp_find_slot(&dledger, d_es)->signal_state != 1ULL) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* Advance timeline to 5; WAIT_ALL satisfies, auto-resets d_es, acquires d_mu. */
        if (kira_vksync_disp_signal(&dledger, d_tl, 5ULL, 42ULL) != KIRA_VKSYNC_OK ||
            kira_vksync_disp_wait_eval(&dledger, pool, ids_heap, vals_pending, 6u,
                                       42ULL, KIRA_VKSYNC_WAIT_ALL,
                                       &sat, &winner, &p1) != KIRA_VKSYNC_OK ||
            sat != 5u ||
            vksync_disp_find_slot(&dledger, d_es)->signal_state != 0ULL ||
            vksync_disp_find_slot(&dledger, d_en)->signal_state != 1ULL ||
            vksync_disp_find_slot(&dledger, d_mu)->owner_tid != 42ULL ||
            kira_vksync_disp_signal(&dledger, d_mu, 0ULL, 99ULL) != KIRA_VKSYNC_ERR_INVALID_ARG ||
            kira_vksync_disp_signal(&dledger, d_mu, 0ULL, 42ULL) != KIRA_VKSYNC_OK) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            goto out;
        }

        /* Abandon d_extra: poison priority overrides satisfied siblings in WAIT_ALL & WAIT_ANY. */
        kira_vksync_disp_proof_t p_poison, p_replay;
        if (kira_vksync_disp_abandon(&dledger, d_extra, 42ULL) != KIRA_VKSYNC_ERR_POISONED ||
            kira_vksync_disp_wait_eval(&dledger, pool, ids_heap, vals_pending, 6u,
                                       77ULL, KIRA_VKSYNC_WAIT_ANY,
                                       &sat, &winner, &p_poison) != KIRA_VKSYNC_ERR_POISONED ||
            p_poison.poisoned != 1u || dledger.guard_i8 < 0) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }

        /* Replay SHA-256 proof digest deterministically and verify exact match. */
        const uint32_t ids_rep[2] = { d_en, d_tl };
        const uint64_t vals_rep[2] = { 0ULL, 5ULL };
        if (kira_vksync_disp_wait_eval(&dledger, pool, ids_rep, vals_rep, 2u,
                                       77ULL, KIRA_VKSYNC_WAIT_ALL,
                                       &sat, &winner, &p_replay) != KIRA_VKSYNC_OK) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        kira_vksync_disp_proof_t p_verify;
        kira_vksync_wait_block_t rep_wb[2];
        memset(rep_wb, 0, sizeof(rep_wb));
        rep_wb[0].obj_id = d_tl;
        rep_wb[0].target_value = 5ULL;
        rep_wb[0].orig_index = 1u;
        rep_wb[0].satisfied = 1u;
        rep_wb[1].obj_id = d_en;
        rep_wb[1].target_value = 0ULL;
        rep_wb[1].orig_index = 0u;
        rep_wb[1].satisfied = 1u;
        vksync_disp_heapsort(rep_wb, 2u);
        vksync_disp_emit_proof(&p_verify, p_replay.proof_seq, 77ULL,
                               KIRA_VKSYNC_WAIT_ALL, KIRA_VKSYNC_OK,
                               2u, 2u, 2u, 0u, p_replay.guard_i8, false, rep_wb, 2u);
        if (vksync_ct_memcmp(p_replay.sha256, p_verify.sha256, KIRA_VKSYNC_SHA256_SIZE) != 0) {
            kira_vksync_disp_ledger_destroy(&dledger);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* Hardening assertions: caller_tid==0 cannot acquire mutant, count>=UINT32_MAX
         * fails closed, HugePage-tier wait_ctx releases cleanly, and UINT64_MAX counters
         * saturate without wraparound. */
        {
            const uint32_t ids_mu[1] = { d_mu };
            const uint64_t vals_mu[1] = { 0ULL };
            if (kira_vksync_disp_wait_eval(&dledger, pool, ids_mu, vals_mu, 1u,
                                           0ULL, KIRA_VKSYNC_WAIT_ALL,
                                           &sat, &winner, NULL) != KIRA_VKSYNC_ERR_UNSATISFIED_WAIT ||
                vksync_disp_find_slot(&dledger, d_mu)->owner_tid != 0ULL) {
                kira_vksync_disp_ledger_destroy(&dledger);
                ret = KIRA_VKSYNC_ERR_INVALID_ARG;
                goto out;
            }
            kira_vksync_disp_wait_ctx_t test_wctx;
            if (vksync_disp_wait_ctx_prepare(&test_wctx, (size_t)UINT32_MAX) != KIRA_VKSYNC_ERR_CAPACITY ||
                vksync_disp_wait_ctx_prepare(&test_wctx, 6u) != KIRA_VKSYNC_OK ||
                !test_wctx.using_heap || test_wctx.huge_buf.ptr == NULL) {
                vksync_disp_wait_ctx_release(&test_wctx);
                kira_vksync_disp_ledger_destroy(&dledger);
                ret = KIRA_VKSYNC_ERR_CAPACITY;
                goto out;
            }
            vksync_disp_wait_ctx_release(&test_wctx);
            if (test_wctx.huge_buf.ptr != NULL || test_wctx.blocks != NULL) {
                kira_vksync_disp_ledger_destroy(&dledger);
                ret = KIRA_VKSYNC_ERR_INVALID_ARG;
                goto out;
            }
            uint32_t max_sem = KIRA_VKSYNC_INVALID_ID;
            if (kira_vksync_sem_create(pool, UINT64_MAX, "max_wrap", &max_sem) != KIRA_VKSYNC_OK ||
                kira_vksync_sem_signal(pool, max_sem, UINT64_MAX) != KIRA_VKSYNC_ERR_NON_MONOTONIC ||
                kira_vksync_sem_signal(pool, max_sem, 0ULL) != KIRA_VKSYNC_ERR_NON_MONOTONIC ||
                kira_vksync_sem_destroy(pool, max_sem) != KIRA_VKSYNC_OK) {
                kira_vksync_disp_ledger_destroy(&dledger);
                ret = KIRA_VKSYNC_ERR_NON_MONOTONIC;
                goto out;
            }
            dledger.abandon_events = UINT64_MAX;
            (void)kira_vksync_disp_abandon(&dledger, d_extra, 42ULL);
            if (dledger.abandon_events != UINT64_MAX) {
                kira_vksync_disp_ledger_destroy(&dledger);
                ret = KIRA_VKSYNC_ERR_CAPACITY;
                goto out;
            }
        }

        kira_vksync_disp_ledger_destroy(&dledger);
        if (dledger.slab_buf.ptr != NULL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 12. Study 158: HugePage Wait-For graph arena, iterative O(V+E) cycle rejection,
     * scoped owner abandonment, and 0-float INT8 contention score. */
    {
        kira_vksync_wgraph_arena_t wg;
        uint32_t b1 = KIRA_VKSYNC_INVALID_ID;
        uint32_t b2 = KIRA_VKSYNC_INVALID_ID;
        uint32_t b3 = KIRA_VKSYNC_INVALID_ID;
        uint32_t abandoned_cnt = 0u;

        if (kira_vksync_wgraph_arena_init(&wg) != KIRA_VKSYNC_OK ||
            wg.slab_count != 1u || wg.magic != KIRA_VKSYNC_WGRAPH_MAGIC) {
            kira_vksync_wgraph_arena_destroy(&wg);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        /* Self-cycle rejected with contention_i8 == 127 (fail-closed). */
        if (kira_vksync_wgraph_add_wait(&wg, 10ULL, 10ULL, 1u, 1ULL,
                                        (uint8_t)KIRA_VKSYNC_WAIT_ALL, NULL) != KIRA_VKSYNC_ERR_CYCLE_DEADLOCK ||
            wg.contention_i8 != (int8_t)KIRA_VKSYNC_WGRAPH_CONTENTION_FAIL ||
            wg.cycle_rejects != 1u) {
            kira_vksync_wgraph_arena_destroy(&wg);
            ret = KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
            goto out;
        }
        /* Acyclic chain 1->2->3 succeeds; closing 3->1 is rejected. */
        if (kira_vksync_wgraph_add_wait(&wg, 1ULL, 2ULL, 1u, 1ULL,
                                        (uint8_t)KIRA_VKSYNC_WAIT_ALL, &b1) != KIRA_VKSYNC_OK ||
            kira_vksync_wgraph_add_wait(&wg, 2ULL, 3ULL, 2u, 1ULL,
                                        (uint8_t)KIRA_VKSYNC_WAIT_ANY, &b2) != KIRA_VKSYNC_OK ||
            kira_vksync_wgraph_add_wait(&wg, 4ULL, 5ULL, 3u, 1ULL,
                                        (uint8_t)KIRA_VKSYNC_WAIT_ALL, &b3) != KIRA_VKSYNC_OK ||
            kira_vksync_wgraph_add_wait(&wg, 3ULL, 1ULL, 4u, 1ULL,
                                        (uint8_t)KIRA_VKSYNC_WAIT_ALL, NULL) != KIRA_VKSYNC_ERR_CYCLE_DEADLOCK ||
            wg.contention_i8 != (int8_t)KIRA_VKSYNC_WGRAPH_CONTENTION_FAIL) {
            kira_vksync_wgraph_arena_destroy(&wg);
            ret = KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
            goto out;
        }
        /* Scoped abandonment hits only blocks owned by tid 2; tid 5 stays ACTIVE. */
        if (kira_vksync_wgraph_abandon_owner(&wg, 2ULL, &abandoned_cnt) != KIRA_VKSYNC_ERR_POISONED ||
            abandoned_cnt != 1u ||
            kira_vksync_wgraph_get_block(&wg, b1)->state != KIRA_VKSYNC_WBLK_ABANDONED ||
            kira_vksync_wgraph_get_block(&wg, b2)->state != KIRA_VKSYNC_WBLK_ACTIVE ||
            kira_vksync_wgraph_get_block(&wg, b3)->state != KIRA_VKSYNC_WBLK_ACTIVE ||
            kira_vksync_wgraph_abandon_owner(&wg, 999ULL, &abandoned_cnt) != KIRA_VKSYNC_OK ||
            abandoned_cnt != 0u) {
            kira_vksync_wgraph_arena_destroy(&wg);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }
        /* Releasing b2 and b3 leaves arena healthy with score in [0..126]. */
        if (kira_vksync_wgraph_release_block(&wg, b2) != KIRA_VKSYNC_OK ||
            kira_vksync_wgraph_release_block(&wg, b3) != KIRA_VKSYNC_OK ||
            wg.active_blocks != 0u ||
            wg.contention_i8 < 0 || wg.contention_i8 > 126) {
            kira_vksync_wgraph_arena_destroy(&wg);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        kira_vksync_wgraph_arena_destroy(&wg);
        if (wg.head != NULL || wg.tail != NULL || wg.magic != 0u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 13. 2 MiB HugePage timeline barrier batch arena & zero-float INT8 pressure guard. */
    {
        if (kira_vksync_tl_pressure_guard_i8(0u, 0u, 0u, 0u) != KIRA_VKSYNC_TLBATCH_GUARD_FAIL ||
            kira_vksync_tl_pressure_guard_i8(5u, 4u, 0u, 0u) != KIRA_VKSYNC_TLBATCH_GUARD_FAIL ||
            kira_vksync_tl_pressure_guard_i8(1u, 8u, 0u, 1u) != KIRA_VKSYNC_TLBATCH_GUARD_FAIL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        int8_t ok_p = kira_vksync_tl_pressure_guard_i8(4u, 8u, 10u, 0u);
        if (ok_p < 0 || ok_p > KIRA_VKSYNC_TLBATCH_GUARD_MAX_OK) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        kira_vksync_tlbatch_arena_t tl;
        if (kira_vksync_tlbatch_arena_init(&tl, 0u) != KIRA_VKSYNC_OK ||
            tl.magic != KIRA_VKSYNC_TLBATCH_MAGIC ||
            tl.capacity == 0u ||
            tl.buf.mapped_len < KIRA_HUGEPAGE_SIZE) {
            kira_vksync_tlbatch_arena_destroy(&tl);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        kira_vksync_tlbatch_entry_t good_entry = {
            1u, 0u, 10ULL, 11ULL,
            KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
            KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER
        };
        kira_vksync_tlbatch_entry_t bad_entry = {
            1u, 0u, 12ULL, 11ULL,
            KIRA_VKSYNC_STAGE2_COMPUTE_SHADER,
            KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER
        };
        if (kira_vksync_tlbatch_arena_push(&tl, &good_entry) != KIRA_VKSYNC_OK ||
            tl.count != 1u ||
            tl.pressure_i8 < 0 || tl.pressure_i8 > KIRA_VKSYNC_TLBATCH_GUARD_MAX_OK) {
            kira_vksync_tlbatch_arena_destroy(&tl);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_tlbatch_arena_push(&tl, &bad_entry) != KIRA_VKSYNC_ERR_NON_MONOTONIC ||
            tl.pressure_i8 != KIRA_VKSYNC_TLBATCH_GUARD_FAIL ||
            kira_vksync_tlbatch_arena_push(&tl, &good_entry) != KIRA_VKSYNC_ERR_POISONED) {
            kira_vksync_tlbatch_arena_destroy(&tl);
            ret = KIRA_VKSYNC_ERR_NON_MONOTONIC;
            goto out;
        }
        kira_vksync_tlbatch_arena_reset(&tl, true);
        if (tl.count != 0u || tl.pressure_i8 != 0) {
            kira_vksync_tlbatch_arena_destroy(&tl);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        kira_vksync_tlbatch_arena_destroy(&tl);
        if (tl.buf.ptr != NULL || tl.magic != 0u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 14. Study 159 Lane 09: Canonical Multi-Surface Device-Lock & Generation-Stamped
     * Sync Coordinator (AB/BA canonical order, duplicate reject, >8 HugePage path,
     * LIFO release + monotonic timeline advance, poisoned-surface reject, INT8 guard). */
    {
        if (kira_vksync_surf_coord_guard_score_i8(NULL) != KIRA_VKSYNC_SURF_GUARD_FAIL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        kira_vksync_surf_coord_t sc;
        if (kira_vksync_surf_coord_init(&sc, 32u) != KIRA_VKSYNC_OK ||
            sc.magic != KIRA_VKSYNC_SURF_MAGIC ||
            sc.slots_buf.mapped_len < 32u * sizeof(kira_vksync_surf_slot_t) ||
            kira_vksync_surf_coord_guard_score_i8(&sc) != 0) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* Register 12 surfaces across devices 1, 2, 3 in scrambled order. */
        uint32_t reg_idx[12];
        uint64_t reg_gen[12];
        const uint32_t reg_devs[12]  = { 3u, 1u, 2u, 1u, 3u, 2u, 1u, 3u, 2u, 2u, 1u, 3u };
        const uint32_t reg_surfs[12] = { 4u, 9u, 2u, 1u, 1u, 8u, 5u, 2u, 5u, 1u, 3u, 3u };
        for (size_t i = 0u; i < 12u; ++i) {
            if (kira_vksync_surf_coord_register(&sc, reg_devs[i], reg_surfs[i],
                                                10ULL + (uint64_t)i,
                                                &reg_idx[i], &reg_gen[i]) != KIRA_VKSYNC_OK) {
                kira_vksync_surf_coord_destroy(&sc);
                ret = KIRA_VKSYNC_ERR_CAPACITY;
                goto out;
            }
        }
        /* Duplicate registration must fail closed. */
        if (kira_vksync_surf_coord_register(&sc, 1u, 1u, 99ULL, NULL, NULL) != KIRA_VKSYNC_ERR_INVALID_ARG ||
            sc.dup_rejects != 1u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 14a. Unsorted AB vs BA batch acquire must yield identical canonical slot order. */
        const uint32_t ab_devs[3]  = { 3u, 1u, 2u };
        const uint32_t ab_surfs[3] = { 4u, 1u, 2u };
        const uint32_t ba_devs[3]  = { 2u, 3u, 1u };
        const uint32_t ba_surfs[3] = { 2u, 4u, 1u };
        uint32_t sorted_ab[3], sorted_ba[3];
        uint64_t gens_ab[3], gens_ba[3];
        kira_vksync_surf_proof_t p_ab, p_ba;
        if (kira_vksync_surf_coord_batch_acquire(&sc, ab_devs, ab_surfs, 3u, 101ULL,
                                                 sorted_ab, gens_ab, &p_ab) != KIRA_VKSYNC_OK ||
            p_ab.used_huge != 0u || sc.locked_count != 3u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Verify canonical ordering: (1,1) < (2,2) < (3,4). */
        const kira_vksync_surf_slot_t *sslots = vksync_surf_slots(&sc);
        if (sslots[sorted_ab[0]].device_id != 1u || sslots[sorted_ab[0]].surface_id != 1u ||
            sslots[sorted_ab[1]].device_id != 2u || sslots[sorted_ab[1]].surface_id != 2u ||
            sslots[sorted_ab[2]].device_id != 3u || sslots[sorted_ab[2]].surface_id != 4u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Non-monotonic signal rejected without releasing any slot. */
        const uint64_t bad_sig[3] = { 100ULL, 10ULL, 100ULL };
        if (kira_vksync_surf_coord_batch_release(&sc, sorted_ab, gens_ab, bad_sig,
                                                 3u, 101ULL, NULL) != KIRA_VKSYNC_ERR_NON_MONOTONIC ||
            sc.locked_count != 3u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_NON_MONOTONIC;
            goto out;
        }
        /* LIFO release with monotonic timeline advance. */
        const uint64_t good_sig[3] = { 50ULL, 60ULL, 70ULL };
        if (kira_vksync_surf_coord_batch_release(&sc, sorted_ab, gens_ab, good_sig,
                                                 3u, 101ULL, NULL) != KIRA_VKSYNC_OK ||
            sc.locked_count != 0u ||
            sslots[sorted_ab[0]].timeline_value != 50ULL ||
            sslots[sorted_ab[1]].timeline_value != 60ULL ||
            sslots[sorted_ab[2]].timeline_value != 70ULL) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Re-acquire in reversed BA order; canonical slot order & fingerprint match AB. */
        if (kira_vksync_surf_coord_batch_acquire(&sc, ba_devs, ba_surfs, 3u, 202ULL,
                                                 sorted_ba, gens_ba, &p_ba) != KIRA_VKSYNC_OK ||
            memcmp(sorted_ab, sorted_ba, sizeof(sorted_ab)) != 0 ||
            p_ab.first_key_hash != p_ba.first_key_hash ||
            kira_vksync_surf_coord_batch_release(&sc, sorted_ba, gens_ba, NULL,
                                                 3u, 202ULL, NULL) != KIRA_VKSYNC_OK ||
            sslots[sorted_ba[0]].timeline_value != 51ULL) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 14b. Duplicate surface inside batch acquire must fail closed atomically. */
        const uint32_t dup_devs[3]  = { 1u, 2u, 1u };
        const uint32_t dup_surfs[3] = { 1u, 2u, 1u };
        if (kira_vksync_surf_coord_batch_acquire(&sc, dup_devs, dup_surfs, 3u, 303ULL,
                                                 NULL, NULL, NULL) != KIRA_VKSYNC_ERR_INVALID_ARG ||
            sc.locked_count != 0u || sc.dup_rejects != 2u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 14c. >8 surfaces exercises HugePage heap fallback path and canonical sort. */
        uint32_t big_slots[12];
        uint64_t big_gens[12];
        kira_vksync_surf_proof_t p_big;
        if (kira_vksync_surf_coord_batch_acquire(&sc, reg_devs, reg_surfs, 12u, 404ULL,
                                                 big_slots, big_gens, &p_big) != KIRA_VKSYNC_OK ||
            p_big.used_huge != 1u || sc.locked_count != 12u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }
        for (size_t i = 1u; i < 12u; ++i) {
            const kira_vksync_surf_slot_t *prev = &sslots[big_slots[i - 1u]];
            const kira_vksync_surf_slot_t *curr = &sslots[big_slots[i]];
            if (prev->device_id > curr->device_id ||
                (prev->device_id == curr->device_id && prev->surface_id >= curr->surface_id)) {
                kira_vksync_surf_coord_destroy(&sc);
                ret = KIRA_VKSYNC_ERR_INVALID_ARG;
                goto out;
            }
        }
        int8_t healthy_g = kira_vksync_surf_coord_guard_score_i8(&sc);
        if (healthy_g < 0 || healthy_g > KIRA_VKSYNC_SURF_GUARD_MAX_OK) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        if (kira_vksync_surf_coord_batch_release(&sc, big_slots, big_gens, NULL,
                                                 12u, 404ULL, NULL) != KIRA_VKSYNC_OK ||
            sc.locked_count != 0u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* 14d. Generation-stamped poison rejects stale gen, bumps gen, poisons acquire,
         * and drives INT8 guard fail-closed to 127. */
        uint64_t new_poison_gen = 0ULL;
        if (kira_vksync_surf_coord_poison(&sc, 1u, 1u, reg_gen[3] + 999ULL, NULL) != KIRA_VKSYNC_ERR_INVALID_ARG ||
            kira_vksync_surf_coord_poison(&sc, 1u, 1u, reg_gen[3], &new_poison_gen) != KIRA_VKSYNC_ERR_POISONED ||
            new_poison_gen <= reg_gen[3] ||
            sc.guard_i8 != KIRA_VKSYNC_SURF_GUARD_FAIL ||
            kira_vksync_surf_coord_guard_score_i8(&sc) != KIRA_VKSYNC_SURF_GUARD_FAIL ||
            kira_vksync_surf_coord_batch_acquire(&sc, ab_devs, ab_surfs, 3u, 505ULL,
                                                 NULL, NULL, NULL) != KIRA_VKSYNC_ERR_POISONED ||
            sc.locked_count != 0u) {
            kira_vksync_surf_coord_destroy(&sc);
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }

        kira_vksync_surf_coord_destroy(&sc);
        if (sc.slots_buf.ptr != NULL || sc.magic != 0u) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

    /* 15. Study 161 Lane 8: Deadline-bounded KiraSync2Node wait, abandonment,
     * timeout handling, and deterministic 64-bit proof hash. */
    {
        uint64_t ph1 = 0ULL;
        uint64_t ph2 = 0ULL;
        if (kira_vk_sync2_wait(NULL, 1u, 0ULL, &ph1) != -EINVAL || ph1 != 0ULL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        KiraSync2Node ok_nodes[2] = {
            { 101ULL, 10ULL, 12ULL, 0ULL, (uint32_t)KIRA_SYNC2_STATE_PENDING, 0u },
            { 102ULL, 20ULL, 20ULL, 0ULL, (uint32_t)KIRA_SYNC2_STATE_PENDING, 0u }
        };
        if (kira_vk_sync2_wait(ok_nodes, 0u, 0ULL, &ph1) != -EINVAL || ph1 != 0ULL ||
            kira_vk_sync2_wait(ok_nodes, 2u, 0ULL, &ph1) != 0 ||
            ok_nodes[0].state != (uint32_t)KIRA_SYNC2_STATE_SIGNALED ||
            ok_nodes[1].state != (uint32_t)KIRA_SYNC2_STATE_SIGNALED ||
            ph1 == 0ULL) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
        /* Replaying the same resolved timestamps produces an identical proof hash. */
        ph2 = vksync_sync2_compute_proof_hash(ok_nodes, 2u, 0ULL, 0);
        if (ph1 != ph2) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* Explicit timeout when deadline_ns == 0 and a node is still pending. */
        KiraSync2Node to_nodes[1] = {
            { 201ULL, 50ULL, 49ULL, 0ULL, (uint32_t)KIRA_SYNC2_STATE_PENDING, 0u }
        };
        if (kira_vk_sync2_wait(to_nodes, 1u, 0ULL, &ph1) != -ETIMEDOUT ||
            to_nodes[0].state != (uint32_t)KIRA_SYNC2_STATE_TIMED_OUT ||
            ph1 == 0ULL) {
            ret = KIRA_VKSYNC_ERR_TIMEOUT;
            goto out;
        }

        /* Explicit abandonment handling fails closed with -ECANCELED. */
        KiraSync2Node ab_nodes[2] = {
            { 301ULL, 5ULL, 5ULL, 0ULL, (uint32_t)KIRA_SYNC2_STATE_PENDING, 0u },
            { 302ULL, 9ULL, 1ULL, 0ULL, (uint32_t)KIRA_SYNC2_STATE_PENDING, KIRA_SYNC2_FLAG_ABANDONED }
        };
        if (kira_vk_sync2_wait(ab_nodes, 2u, UINT64_MAX, &ph1) != -ECANCELED ||
            ab_nodes[0].state != (uint32_t)KIRA_SYNC2_STATE_SIGNALED ||
            ab_nodes[1].state != (uint32_t)KIRA_SYNC2_STATE_ABANDONED ||
            ph1 == 0ULL) {
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }
    }

    /* 16. Study 162 Lane 6: Guarded recursive mutant (signal_state down to
     * INT32_MIN, callback_disable nesting, non-owner reject, abandonment) and
     * pure 0-float INT8xINT8 batch scorer (AVX2/scalar bit-exact parity). */
    {
        kira_vksync_mutant_state_t m = { 1, 0, 0u, 0u, { 0u } };
        bool wake = false;

        /* Basic acquire -> recursive acquire -> contending acquire reject ->
         * non-owner release reject -> balanced recursive release with wakeup. */
        if (vksync_mutant_acquire_guarded(NULL, 11u) != -EINVAL ||
            vksync_mutant_acquire_guarded(&m, 0u) != -EINVAL ||
            vksync_mutant_release_guarded(&m, 11u, &wake) != -EPERM ||
            vksync_mutant_acquire_guarded(&m, 11u) != 0 ||
            m.signal_state != 0 || m.owner_tid != 11u || m.callback_disable != 1 ||
            vksync_mutant_acquire_guarded(&m, 11u) != 0 ||
            m.signal_state != -1 || m.callback_disable != 2 ||
            vksync_mutant_acquire_guarded(&m, 22u) != -EBUSY ||
            vksync_mutant_release_guarded(&m, 22u, &wake) != -EPERM || wake ||
            vksync_mutant_release_guarded(&m, 11u, &wake) != 0 ||
            wake || m.signal_state != 0 || m.callback_disable != 1 ||
            vksync_mutant_release_guarded(&m, 11u, &wake) != 0 ||
            !wake || m.signal_state != 1 || m.owner_tid != 0u || m.callback_disable != 0) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }

        /* INT32_MIN recursion overflow reject without mutating state. */
        kira_vksync_mutant_state_t m_ovf = { INT32_MIN, 4, 33u, 0u, { 0u } };
        if (vksync_mutant_acquire_guarded(&m_ovf, 33u) != -EOVERFLOW ||
            m_ovf.signal_state != INT32_MIN || m_ovf.callback_disable != 4 ||
            m_ovf.owner_tid != 33u) {
            ret = KIRA_VKSYNC_ERR_CAPACITY;
            goto out;
        }

        /* Abandonment fails closed for both acquire and release. */
        kira_vksync_mutant_state_t m_ab = { 0, 1, 44u, 1u, { 0u } };
        if (vksync_mutant_acquire_guarded(&m_ab, 44u) != -EOWNERDEAD ||
            vksync_mutant_release_guarded(&m_ab, 44u, &wake) != -EOWNERDEAD ||
            wake) {
            ret = KIRA_VKSYNC_ERR_POISONED;
            goto out;
        }

        /* Pure 0-float INT8xINT8 scorer: NULL/poison fail-closed, clamping,
         * and exact AVX2/scalar parity across 19 elements (16-byte SIMD + tail). */
        static const int8_t s_vec[19] = {
            2, -3, 4, -5, 1, 2, 3, -4, 5, -6, 7, -8, 2, 1, -1, 3, 2, -2, 1
        };
        static const int8_t w_vec[19] = {
            3, 2, -1, -2, 4, -1, 2, 1, -1, -1, 1, 1, -2, 3, 2, 1, 1, 1, 5
        };
        int8_t sc_fast = vksync_score_batch_i8(s_vec, w_vec, 19u);
        int8_t sc_ref = vksync_score_batch_i8_scalar(s_vec, w_vec, 19u);

        int8_t s_poison[19];
        memcpy(s_poison, s_vec, sizeof(s_poison));
        s_poison[17] = KIRA_VKSYNC_SCORE_I8_POISON;

        static const int8_t s_hi[16] = {
            10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10
        };
        static const int8_t w_hi[16] = {
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
        };
        if (sc_fast != sc_ref ||
            sc_fast < KIRA_VKSYNC_SCORE_I8_MIN_OK ||
            sc_fast > KIRA_VKSYNC_SCORE_I8_MAX_OK ||
            vksync_score_batch_i8(NULL, w_vec, 19u) != KIRA_VKSYNC_SCORE_I8_POISON ||
            vksync_score_batch_i8(s_vec, NULL, 19u) != KIRA_VKSYNC_SCORE_I8_POISON ||
            vksync_score_batch_i8(s_poison, w_vec, 19u) != KIRA_VKSYNC_SCORE_I8_POISON ||
            vksync_score_batch_i8(s_hi, w_hi, 16u) != KIRA_VKSYNC_SCORE_I8_MAX_OK ||
            vksync_score_batch_i8(s_hi, w_hi, 16u) != vksync_score_batch_i8_scalar(s_hi, w_hi, 16u)) {
            ret = KIRA_VKSYNC_ERR_INVALID_ARG;
            goto out;
        }
    }

out:
    kira_huge_free(&sched_buf);
    kira_huge_free(&pool_buf);
    return ret;
}
