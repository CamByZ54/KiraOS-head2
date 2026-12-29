#ifndef KIRA_HUGEPAGE_H
#define KIRA_HUGEPAGE_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#endif

/* 2 MiB x86-64/ARM64 PMD transparent huge page size */
#define KIRA_HUGEPAGE_SIZE ((size_t)2U * 1024U * 1024U)

/* Multi-size Transparent Huge Page (mTHP) order tiers (4 KiB base page) */
#define KIRA_MTHP_64K_SIZE  ((size_t)64U * 1024U)
#define KIRA_MTHP_512K_SIZE ((size_t)512U * 1024U)
#define KIRA_MTHP_2M_SIZE   KIRA_HUGEPAGE_SIZE

typedef enum {
    KIRA_HUGE_TIER_NONE = 0,
    KIRA_HUGE_TIER_64K  = 1, /* 64 KiB mTHP (order 4) */
    KIRA_HUGE_TIER_512K = 2, /* 512 KiB mTHP (order 7) */
    KIRA_HUGE_TIER_2M   = 3  /* 2 MiB PMD THP (order 9) */
} kira_huge_tier_t;

typedef enum {
    KIRA_HUGE_FORK_BEST_EFFORT = 0, /* Proceed if MADV_DONTFORK fails; record dontfork_ok = false */
    KIRA_HUGE_FORK_STRICT      = 1  /* Fail closed (munmap + zero *out) if MADV_DONTFORK fails */
} kira_huge_fork_policy_t;

typedef struct kira_huge_buf {
    void            *ptr;
    size_t           mapped_len;    /* > 0 iff allocated via mmap; 0 iff heap malloc/calloc */
    bool             hugepage_hint; /* true iff MADV_HUGEPAGE advisory succeeded */
} kira_huge_buf_t;

typedef struct kira_huge_alloc_meta {
    bool             dontfork_ok;     /* true iff MADV_DONTFORK succeeded on mapped region */
    bool             trim_verified;   /* true iff prefix/suffix munmap trims succeeded */
    int              last_advise_err; /* 0 on success, else errno from trim/madvise */
} kira_huge_alloc_meta_t;

/*
 * Truss contract helper: power-of-two predicate.
 * requires:   none
 * ensures:    returns true iff n != 0 and n is an exact power of two.
 * terminates: O(1)
 * effects:    none (pure)
 */
static inline bool kira_huge_truss_is_pow2(size_t n)
{
    return (n != 0U) && ((n & (n - 1U)) == 0U);
}

/*
 * Truss contract helper: pointer alignment predicate.
 * requires:   align is a power of two.
 * ensures:    returns true iff ptr != NULL and (uintptr_t)ptr % align == 0.
 * terminates: O(1)
 * effects:    none (pure)
 */
static inline bool kira_huge_truss_is_aligned(const void *ptr, size_t align)
{
    if (ptr == NULL || !kira_huge_truss_is_pow2(align)) {
        return false;
    }
    return (((uintptr_t)ptr) & ((uintptr_t)(align - 1U))) == 0U;
}

/*
 * Truss contract helper: non-wrapping [ptr, ptr + len) range predicate.
 * requires:   none
 * ensures:    returns true iff ptr != NULL, len > 0, and ptr + len does not wrap.
 * terminates: O(1)
 * effects:    none (pure)
 */
static inline bool kira_huge_truss_range_valid(const void *ptr, size_t len)
{
    if (ptr == NULL || len == 0U) {
        return false;
    }
    uintptr_t base = (uintptr_t)ptr;
    return (len <= (size_t)(UINTPTR_MAX - base));
}

static inline size_t kira_huge_tier_bytes(kira_huge_tier_t tier)
{
    switch (tier) {
    case KIRA_HUGE_TIER_64K:
        return KIRA_MTHP_64K_SIZE;
    case KIRA_HUGE_TIER_512K:
        return KIRA_MTHP_512K_SIZE;
    case KIRA_HUGE_TIER_2M:
        return KIRA_MTHP_2M_SIZE;
    case KIRA_HUGE_TIER_NONE:
    default:
        return 0U;
    }
}

static inline kira_huge_tier_t kira_huge_select_tier(size_t size)
{
    if (size >= KIRA_MTHP_2M_SIZE) {
        return KIRA_HUGE_TIER_2M;
    }
    if (size >= KIRA_MTHP_512K_SIZE) {
        return KIRA_HUGE_TIER_512K;
    }
    if (size >= KIRA_MTHP_64K_SIZE) {
        return KIRA_HUGE_TIER_64K;
    }
    return KIRA_HUGE_TIER_NONE;
}

/*
 * Truss contract helper: verify allocated buffer postconditions.
 * requires:   none
 * ensures:    returns true iff buf is non-NULL, backed by ptr != NULL,
 *             and satisfies mapped_len >= min_bytes & tier alignment when mapped.
 * terminates: O(1)
 * effects:    none (pure)
 */
static inline bool kira_huge_truss_buf_valid(const kira_huge_buf_t *buf, size_t min_bytes)
{
    if (buf == NULL || buf->ptr == NULL) {
        return false;
    }
    if (buf->mapped_len > 0U) {
        if (buf->mapped_len < min_bytes ||
            !kira_huge_truss_range_valid(buf->ptr, buf->mapped_len)) {
            return false;
        }
        size_t tier_align = kira_huge_tier_bytes(kira_huge_select_tier(buf->mapped_len));
        if (tier_align > 0U && !kira_huge_truss_is_aligned(buf->ptr, tier_align)) {
            return false;
        }
    }
    return true;
}

static inline size_t kira_huge_align_up(size_t n, size_t align)
{
    if (align == 0U || n > SIZE_MAX - (align - 1U)) {
        return 0U;
    }
    return (n + (align - 1U)) & ~(align - 1U);
}

/* Best-effort THP advisory for an existing mapping (e.g. GGUF weights mmap). */
static inline bool kira_huge_advise_region(void *addr, size_t len)
{
    if (!kira_huge_truss_range_valid(addr, len) || len < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
#if defined(__linux__) && defined(MADV_HUGEPAGE)
    if (madvise(addr, len, MADV_HUGEPAGE) == 0) {
        return true;
    }
#endif
    return false;
}

/* Best-effort mTHP tier advisory for an existing mapping (64 KiB, 512 KiB, 2 MiB). */
static inline bool kira_huge_advise_tier(void *addr, size_t len, kira_huge_tier_t tier)
{
    size_t tier_bytes = kira_huge_tier_bytes(tier);
    if (tier_bytes == 0U || !kira_huge_truss_range_valid(addr, len) || len < tier_bytes) {
        return false;
    }
    if (!kira_huge_truss_is_aligned(addr, tier_bytes)) {
        return false;
    }
#if defined(__linux__) && defined(MADV_HUGEPAGE)
    if (madvise(addr, len, MADV_HUGEPAGE) == 0) {
        return true;
    }
#endif
    return false;
}

/*
 * Best-effort synchronous hugepage collapse (Linux 6.1+ MADV_COLLAPSE).
 * requires:   addr != NULL, len >= KIRA_MTHP_64K_SIZE.
 * ensures:    returns true iff MADV_COLLAPSE succeeded.
 * terminates: O(1) syscall
 * effects:    kernel page table collapse advisory on [addr, addr + len).
 */
static inline bool kira_huge_advise_collapse(void *addr, size_t len)
{
    if (!kira_huge_truss_range_valid(addr, len) || len < KIRA_MTHP_64K_SIZE) {
        return false;
    }
#if defined(__linux__) && defined(MADV_COLLAPSE)
    if (madvise(addr, len, MADV_COLLAPSE) == 0) {
        return true;
    }
#endif
    return false;
}

/*
 * Release physical backing pages for [addr, addr + len) via MADV_DONTNEED.
 * requires:   addr != NULL, len > 0, addr is page-aligned.
 * ensures:    returns true iff MADV_DONTNEED succeeded.
 * terminates: O(1) syscall
 * effects:    discards physical pages in [addr, addr + len); subsequent reads zero-fill.
 */
static inline bool kira_huge_dontneed(void *addr, size_t len)
{
    if (!kira_huge_truss_range_valid(addr, len)) {
        return false;
    }
#if (defined(__unix__) || defined(__APPLE__)) && defined(MADV_DONTNEED)
    long psize = sysconf(_SC_PAGESIZE);
    size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096U;
    if (!kira_huge_truss_is_aligned(addr, page_bytes)) {
        return false;
    }
    if (madvise(addr, len, MADV_DONTNEED) == 0) {
        return true;
    }
#endif
    return false;
}

/*
 * Zero a kira_huge_buf_t descriptor safely.
 * requires:   none
 * ensures:    if out != NULL, all fields are reset to zero/false.
 * terminates: O(1)
 * effects:    writes *out if non-NULL.
 */
static inline void kira_huge_buf_zero(kira_huge_buf_t *out)
{
    if (out == NULL) {
        return;
    }
    out->ptr = NULL;
    out->mapped_len = 0U;
    out->hugepage_hint = false;
}

/*
 * Allocate `size` bytes aligned to an mTHP tier (>= min_tier when size >= 64 KiB)
 * with explicit MADV_DONTFORK failure policy and checked prefix/suffix munmap trims.
 * requires:   out != NULL, size > 0.
 * ensures:    on false return, *out is zeroed (if out != NULL); on true return,
 *             *out satisfies kira_huge_truss_buf_valid(out, size). Under
 *             KIRA_HUGE_FORK_STRICT, mapped regions also ensure out->dontfork_ok.
 * terminates: O(1) syscalls
 * effects:    mmap/munmap/madvise or calloc/malloc; writes *out.
 */
static inline bool kira_huge_alloc_tier_policy(
    size_t size,
    kira_huge_tier_t min_tier,
    bool zero_init,
    kira_huge_fork_policy_t fork_policy,
    kira_huge_buf_t *out,
    kira_huge_alloc_meta_t *out_meta)
{
    if (out_meta != NULL) {
        out_meta->dontfork_ok = false;
        out_meta->trim_verified = false;
        out_meta->last_advise_err = 0;
    }
    if (out == NULL || size == 0U) {
        kira_huge_buf_zero(out);
        return false;
    }
    kira_huge_buf_zero(out);

    kira_huge_tier_t auto_tier = kira_huge_select_tier(size);
    kira_huge_tier_t chosen_tier = (min_tier > auto_tier) ? min_tier : auto_tier;
    size_t tier_align = kira_huge_tier_bytes(chosen_tier);
    (void)tier_align;

#if (defined(__unix__) || defined(__APPLE__)) && defined(MAP_ANONYMOUS)
    if (tier_align >= KIRA_MTHP_64K_SIZE && size >= KIRA_MTHP_64K_SIZE) {
        size_t aligned_len = kira_huge_align_up(size, tier_align);
        if (aligned_len != 0U && aligned_len <= SIZE_MAX - tier_align) {
            size_t reserve_len = aligned_len + tier_align;
            void *raw = mmap(NULL, reserve_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (raw != MAP_FAILED) {
                uintptr_t raw_addr = (uintptr_t)raw;
                uintptr_t mask = (uintptr_t)(tier_align - 1U);
                uintptr_t aligned_addr = (raw_addr + mask) & ~mask;
                size_t prefix = (size_t)(aligned_addr - raw_addr);
                size_t suffix = reserve_len - prefix - aligned_len;
                bool trim_ok = true;
                int advise_err = 0;

                if (prefix > 0U && munmap(raw, prefix) != 0) {
                    trim_ok = false;
                    advise_err = (errno != 0) ? errno : EIO;
                }
                if (suffix > 0U && munmap((void *)(aligned_addr + aligned_len), suffix) != 0) {
                    trim_ok = false;
                    if (advise_err == 0) {
                        advise_err = (errno != 0) ? errno : EIO;
                    }
                }

                void *base = (void *)aligned_addr;
                bool dontfork_ok = false;
#ifdef MADV_DONTFORK
                if (madvise(base, aligned_len, MADV_DONTFORK) == 0) {
                    dontfork_ok = true;
                } else {
                    int df_err = (errno != 0) ? errno : EIO;
                    if (advise_err == 0) {
                        advise_err = df_err;
                    }
                    if (fork_policy == KIRA_HUGE_FORK_STRICT) {
                        (void)munmap(base, aligned_len);
                        kira_huge_buf_zero(out);
                        if (out_meta != NULL) {
                            out_meta->last_advise_err = df_err;
                        }
                        return false;
                    }
                }
#else
                if (fork_policy == KIRA_HUGE_FORK_STRICT) {
                    (void)munmap(base, aligned_len);
                    kira_huge_buf_zero(out);
                    if (out_meta != NULL) {
                        out_meta->last_advise_err = ENOTSUP;
                    }
                    return false;
                }
#endif
                out->ptr = base;
                out->mapped_len = aligned_len;
                out->hugepage_hint = kira_huge_advise_tier(base, aligned_len, chosen_tier);
                if (out_meta != NULL) {
                    out_meta->dontfork_ok = dontfork_ok;
                    out_meta->trim_verified = trim_ok;
                    out_meta->last_advise_err = advise_err;
                }
                return true;
            }
        }
    }
#else
    (void)fork_policy;
#endif

    void *heap = zero_init ? calloc(1U, size) : malloc(size);
    if (heap == NULL) {
        kira_huge_buf_zero(out);
        return false;
    }
    out->ptr = heap;
    out->mapped_len = 0U;
    out->hugepage_hint = false;
    return true;
}

/*
 * Allocate `size` bytes aligned to an mTHP tier (>= min_tier when size >= 64 KiB).
 * Uses KIRA_HUGE_FORK_BEST_EFFORT while recording dontfork_ok, trim_verified, and last_advise_err.
 * requires:   out != NULL, size > 0.
 * ensures:    on false return, *out is zeroed; on true return, *out is valid.
 * terminates: O(1) syscalls
 * effects:    mmap/munmap/madvise or calloc/malloc; writes *out.
 */
static inline bool kira_huge_alloc_tier(
    size_t size,
    kira_huge_tier_t min_tier,
    bool zero_init,
    kira_huge_buf_t *out)
{
    return kira_huge_alloc_tier_policy(
        size, min_tier, zero_init, KIRA_HUGE_FORK_BEST_EFFORT, out, NULL);
}

/*
 * Allocate `size` bytes. For requests >= 2 MiB on POSIX, obtains a 2 MiB-aligned
 * anonymous mapping (OS zero-filled) and issues MADV_HUGEPAGE + MADV_DONTFORK.
 * Falls back cleanly to calloc/malloc if < 2 MiB, non-POSIX, or mmap fails.
 */
static inline bool kira_huge_alloc(size_t size, bool zero_init, kira_huge_buf_t *out)
{
    if (out == NULL || size == 0U) {
        return false;
    }
    if (size >= KIRA_HUGEPAGE_SIZE) {
        return kira_huge_alloc_tier(size, KIRA_HUGE_TIER_2M, zero_init, out);
    }
    kira_huge_buf_zero(out);

    void *heap = zero_init ? calloc(1U, size) : malloc(size);
    if (heap == NULL) {
        return false;
    }
    out->ptr = heap;
    return true;
}

static inline void kira_huge_free(kira_huge_buf_t *buf)
{
    if (buf == NULL || buf->ptr == NULL) {
        return;
    }
#if defined(__unix__) || defined(__APPLE__)
    if (buf->mapped_len > 0U) {
        (void)munmap(buf->ptr, buf->mapped_len);
    } else {
        free(buf->ptr);
    }
#else
    free(buf->ptr);
#endif
    kira_huge_buf_zero(buf);
}

/* Self-test for mTHP tiers, MADV_DONTNEED/MADV_COLLAPSE, and truss contracts. */
static inline bool kira_huge_selftest(void)
{
    if (!kira_huge_truss_is_pow2(KIRA_MTHP_64K_SIZE) ||
        !kira_huge_truss_is_pow2(KIRA_MTHP_512K_SIZE) ||
        !kira_huge_truss_is_pow2(KIRA_MTHP_2M_SIZE)) {
        return false;
    }
    if (kira_huge_select_tier(4096U) != KIRA_HUGE_TIER_NONE ||
        kira_huge_select_tier(KIRA_MTHP_64K_SIZE) != KIRA_HUGE_TIER_64K ||
        kira_huge_select_tier(KIRA_MTHP_512K_SIZE) != KIRA_HUGE_TIER_512K ||
        kira_huge_select_tier(KIRA_MTHP_2M_SIZE) != KIRA_HUGE_TIER_2M) {
        return false;
    }

    kira_huge_buf_t buf64;
    if (!kira_huge_alloc_tier(KIRA_MTHP_64K_SIZE, KIRA_HUGE_TIER_64K, true, &buf64)) {
        return false;
    }
    bool ok = kira_huge_truss_buf_valid(&buf64, KIRA_MTHP_64K_SIZE);
    if (ok && buf64.mapped_len > 0U) {
        (void)kira_huge_advise_collapse(buf64.ptr, buf64.mapped_len);
        ok = kira_huge_dontneed(buf64.ptr, buf64.mapped_len);
    }
    kira_huge_free(&buf64);
    if (!ok || buf64.ptr != NULL) {
        return false;
    }

    kira_huge_buf_t strict_buf;
    kira_huge_alloc_meta_t meta;
    if (kira_huge_alloc_tier_policy(KIRA_MTHP_64K_SIZE, KIRA_HUGE_TIER_64K, true,
                                    KIRA_HUGE_FORK_STRICT, &strict_buf, &meta)) {
        bool sok = kira_huge_truss_buf_valid(&strict_buf, KIRA_MTHP_64K_SIZE);
        if (strict_buf.mapped_len > 0U) {
            sok = sok && meta.dontfork_ok && meta.trim_verified;
        }
        kira_huge_free(&strict_buf);
        ok = sok && (strict_buf.ptr == NULL);
    }
    return ok;
}

#endif /* KIRA_HUGEPAGE_H */
