#ifndef KIRA_TRIE_BIND_H
#define KIRA_TRIE_BIND_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-TrieBind — Mach-O Export Trie ULEB128 Resolver &
 * LC_DYLD_CHAINED_FIXUPS Live Relocator with Hard Execution Gate.
 * Pure ISO C11, zero heap, zero static .bss, strict bounds & overflow checks.
 */

#define KIRA_TRIE_MAX_VISITED_NODES       256u

/* Mach-O Export Trie symbol flags (clean-room definitions). */
#define KIRA_TRIE_EXPORT_KIND_MASK        0x03ULL
#define KIRA_TRIE_EXPORT_KIND_REGULAR     0x00ULL
#define KIRA_TRIE_EXPORT_KIND_THREAD_LOCAL 0x01ULL
#define KIRA_TRIE_EXPORT_KIND_ABSOLUTE    0x02ULL
#define KIRA_TRIE_EXPORT_REEXPORT         0x08ULL
#define KIRA_TRIE_EXPORT_STUB_AND_RESOLVER 0x10ULL

/*
 * Clean-room 64-bit chained pointer bitfield helpers (DYLD_CHAINED_PTR_64):
 *   Bit 63      : bind (0 = rebase, 1 = bind)
 *   Bits 62..51 : next (12-bit stride in 4-byte units; 0 ends chain)
 *   Rebase (bind == 0):
 *     Bits 35..0  : target (36-bit offset from load_base)
 *     Bits 43..36 : high8  (8-bit top byte placed at bits 63..56)
 *     Bits 50..44 : reserved (must be 0)
 *   Bind (bind == 1):
 *     Bits 23..0  : ordinal (24-bit index into imports table)
 *     Bits 31..24 : addend  (8-bit unsigned addend)
 *     Bits 50..32 : reserved (must be 0)
 */
#define KIRA_CHAINED_ENCODE_REBASE(target, high8, next) \
    ((((uint64_t)(target)) & 0x0000000FFFFFFFFFULL) | \
     ((((uint64_t)(high8)) & 0xFFULL) << 36) | \
     ((((uint64_t)(next)) & 0xFFFULL) << 51))

#define KIRA_CHAINED_ENCODE_BIND(ordinal, addend, next) \
    ((1ULL << 63) | \
     (((uint64_t)(ordinal)) & 0xFFFFFFULL) | \
     ((((uint64_t)(addend)) & 0xFFULL) << 24) | \
     ((((uint64_t)(next)) & 0xFFFULL) << 51))

typedef enum {
    KIRA_TRIE_OK            =  0,
    KIRA_TRIE_ERR_ARG       = -1,
    KIRA_TRIE_ERR_TRUNCATED = -2,
    KIRA_TRIE_ERR_OVERFLOW  = -3,
    KIRA_TRIE_ERR_BOUNDS    = -4,
    KIRA_TRIE_ERR_CYCLE     = -5,
    KIRA_TRIE_ERR_ALIGN     = -6,
    KIRA_TRIE_ERR_IMPORT    = -7,
    KIRA_TRIE_ERR_FORMAT    = -8,
    KIRA_TRIE_ERR_MMAP      = -9
} kira_trie_rc_t;

typedef struct {
    uint64_t flags;
    uint64_t address;
    uint64_t other;
    int      found;
} kira_trie_sym_t;

typedef struct {
    uint32_t rebased;
    uint32_t bound;
    uint32_t rejected;
} kira_chained_fixup_stats_t;

/*
 * Contract: kira_trie_read_uleb128
 *   requires:   buf != NULL, pos != NULL, out != NULL.
 *   ensures:    on KIRA_TRIE_OK, *out holds the decoded uint64_t and *pos advances past it;
 *               rejects truncated buffers and >= 64-bit shift overflows.
 *   terminates: bounded by min(10, len - *pos).
 *   effects:    writes *pos and *out.
 */
int kira_trie_read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out);

/*
 * Contract: kira_trie_lookup_symbol
 *   requires:   trie != NULL, symbol != NULL, out != NULL.
 *   ensures:    performs iterative bounded-depth Mach-O export trie lookup, rejecting cycles,
 *               out-of-bounds offsets, and truncated terminal records.
 *   terminates: bounded by KIRA_TRIE_MAX_VISITED_NODES (256) and trie_len.
 *   effects:    writes *out.
 */
int kira_trie_lookup_symbol(const uint8_t *trie, size_t trie_len,
                            const char *symbol, kira_trie_sym_t *out);

/*
 * Contract: kira_chained_apply_fixups
 *   requires:   image_rw != NULL, image_len >= 8, (import_count == 0 || imports != NULL).
 *   ensures:    applies 64-bit chained-pointer rebase & bind fixups in-place with strict
 *               alignment, reserved-bit, ordinal, and overflow checks.
 *   terminates: bounded by image_len / 8 (offset strictly advances >= 8 bytes per step).
 *   effects:    patches image_rw in-place and updates *stats (if non-NULL).
 */
int kira_chained_apply_fixups(uint8_t *image_rw, size_t image_len,
                              uint64_t load_base,
                              const uint64_t *imports, uint32_t import_count,
                              uint32_t page_start_offset,
                              kira_chained_fixup_stats_t *stats);

/*
 * Contract: kira_trie_bind_selftest
 *   requires:   none.
 *   ensures:    verifies ULEB128 overflow, export trie cycle detection, and live mmap/mprotect fixups.
 *   terminates: O(1)
 *   effects:    temporary anonymous mmap/mprotect/munmap in selftest.
 */
int kira_trie_bind_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TRIE_BIND_H */
