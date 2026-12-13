#ifndef KIRA_MSEAL_H
#define KIRA_MSEAL_H

/*
 * KiraOS v0.1.0-alpha — Runtime-Probed mseal(2) RO Arena Sealing
 * RFC-W21-T1-A Part 2 (C1 84.5)
 *
 * Pure C11, zero external dependencies.
 * Allocates page-aligned anonymous arenas via mmap(2), transitions them to
 * read-only via mprotect(2), disables process dumpability via
 * prctl(PR_SET_DUMPABLE, 0), and runtime-probes Linux mseal(2) to permanently
 * seal the VMA against remapping, unmapping, or re-enabling write permissions.
 */

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum arena size permitted by kira_mseal_arena_alloc (64 MiB). */
#define KIRA_MSEAL_MAX_BYTES ((size_t)(64UL * 1024UL * 1024UL))

/*
 * Read-only sealable memory arena handle.
 *
 *   base      - Page-aligned mmap(2) base pointer (NULL when unallocated).
 *   len       - Allocated length in bytes, rounded up to the system page size.
 *   locked_ro - True once mprotect(PROT_READ) has succeeded.
 *   msealed   - True once Linux mseal(2) has permanently sealed the VMA.
 */
typedef struct {
    void  *base;
    size_t len;
    bool   locked_ro;
    bool   msealed;
} kira_mseal_arena_t;

/*
 * Allocate a page-aligned read/write anonymous arena of at least `min_bytes`.
 * Rejects NULL `a`, `min_bytes == 0`, or `min_bytes > KIRA_MSEAL_MAX_BYTES`.
 *
 * Returns 0 on success, or a negative errno value on failure.
 */
int kira_mseal_arena_alloc(kira_mseal_arena_t *a, size_t min_bytes);

/*
 * Transition `a` to PROT_READ, disable core dumps / ptrace via
 * prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), and runtime-probe mseal(2) on the VMA.
 *
 * If the running kernel does not implement mseal(2) (-ENOSYS), sets
 * `a->msealed = false` and returns 0 because the RO lock succeeded.
 *
 * Returns 0 on success, or a negative errno value on failure.
 */
int kira_mseal_arena_lock(kira_mseal_arena_t *a);

/*
 * Runtime-probe whether the running kernel supports mseal(2) without leaking
 * any sealed VMA.
 */
bool kira_mseal_kernel_supported(void);

/*
 * Release an arena handle. Only calls munmap(2) when `!a->msealed`, because
 * mseal(2)-sealed VMAs cannot be unmapped until process exit.
 */
void kira_mseal_arena_free(kira_mseal_arena_t *a);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MSEAL_H */
