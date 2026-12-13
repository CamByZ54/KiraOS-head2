#ifndef KIRA_HUGEPAGE_H
#define KIRA_HUGEPAGE_H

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

typedef struct kira_huge_buf {
    void  *ptr;
    size_t mapped_len;    /* > 0 iff allocated via mmap; 0 iff heap malloc/calloc */
    bool   hugepage_hint; /* true iff MADV_HUGEPAGE advisory succeeded */
} kira_huge_buf_t;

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
    if (addr == NULL || len < KIRA_HUGEPAGE_SIZE) {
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
 * Allocate `size` bytes. For requests >= 2 MiB on POSIX, obtains a 2 MiB-aligned
 * anonymous mapping (OS zero-filled) and issues MADV_HUGEPAGE + MADV_DONTFORK.
 * Falls back cleanly to calloc/malloc if < 2 MiB, non-POSIX, or mmap fails.
 */
static inline bool kira_huge_alloc(size_t size, bool zero_init, kira_huge_buf_t *out)
{
    if (out == NULL || size == 0U) {
        return false;
    }
    out->ptr = NULL;
    out->mapped_len = 0U;
    out->hugepage_hint = false;

#if (defined(__unix__) || defined(__APPLE__)) && defined(MAP_ANONYMOUS)
    if (size >= KIRA_HUGEPAGE_SIZE) {
        size_t aligned_len = kira_huge_align_up(size, KIRA_HUGEPAGE_SIZE);
        if (aligned_len != 0U && aligned_len <= SIZE_MAX - KIRA_HUGEPAGE_SIZE) {
            size_t reserve_len = aligned_len + KIRA_HUGEPAGE_SIZE;
            void *raw = mmap(NULL, reserve_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (raw != MAP_FAILED) {
                uintptr_t raw_addr = (uintptr_t)raw;
                uintptr_t mask = (uintptr_t)(KIRA_HUGEPAGE_SIZE - 1U);
                uintptr_t aligned_addr = (raw_addr + mask) & ~mask;
                size_t prefix = (size_t)(aligned_addr - raw_addr);
                size_t suffix = reserve_len - prefix - aligned_len;

                if (prefix > 0U) {
                    (void)munmap(raw, prefix);
                }
                if (suffix > 0U) {
                    (void)munmap((void *)(aligned_addr + aligned_len), suffix);
                }

                void *base = (void *)aligned_addr;
#ifdef MADV_DONTFORK
                (void)madvise(base, aligned_len, MADV_DONTFORK);
#endif
                out->ptr = base;
                out->mapped_len = aligned_len;
                out->hugepage_hint = kira_huge_advise_region(base, aligned_len);
                return true;
            }
        }
    }
#endif

    void *heap = zero_init ? calloc(1U, size) : malloc(size);
    if (heap == NULL) {
        return false;
    }
    out->ptr = heap;
    out->mapped_len = 0U;
    out->hugepage_hint = false;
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
    buf->ptr = NULL;
    buf->mapped_len = 0U;
    buf->hugepage_hint = false;
}

#endif /* KIRA_HUGEPAGE_H */
