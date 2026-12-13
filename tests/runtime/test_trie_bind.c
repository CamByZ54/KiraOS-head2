#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_trie_bind.h"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#ifndef MAP_ANONYMOUS
#  ifdef MAP_ANON
#    define MAP_ANONYMOUS MAP_ANON
#  else
#    define MAP_ANONYMOUS 0x20
#  endif
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr32(p + 4u, (uint32_t)(v >> 32));
}

static uint64_t rd64(const uint8_t *p) {
    uint64_t lo = (uint64_t)p[0]
                | ((uint64_t)p[1] << 8)
                | ((uint64_t)p[2] << 16)
                | ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4]
                | ((uint64_t)p[5] << 8)
                | ((uint64_t)p[6] << 16)
                | ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

int main(void) {
    /* 1. Built-in selftest (includes live mmap/mprotect/munmap gate) */
    CHECK(kira_trie_bind_selftest() == KIRA_TRIE_OK, "built-in kira_trie_bind_selftest");

    /* 2. ULEB128 edge cases: UINT64_MAX, overflow, truncation */
    const uint8_t uleb_max[10] = {
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x01u
    };
    size_t pos = 0u;
    uint64_t val = 0u;
    CHECK(kira_trie_read_uleb128(uleb_max, sizeof(uleb_max), &pos, &val) == KIRA_TRIE_OK &&
          val == UINT64_MAX && pos == 10u,
          "decode ULEB128 UINT64_MAX");

    const uint8_t uleb_ovf_bits[10] = {
        0x80u, 0x80u, 0x80u, 0x80u, 0x80u,
        0x80u, 0x80u, 0x80u, 0x80u, 0x02u
    };
    pos = 0u;
    CHECK(kira_trie_read_uleb128(uleb_ovf_bits, sizeof(uleb_ovf_bits), &pos, &val) == KIRA_TRIE_ERR_OVERFLOW &&
          pos == 0u,
          "reject 64-bit ULEB128 shift overflow (10th byte > 1)");

    const uint8_t uleb_ovf_cont[11] = {
        0x80u, 0x80u, 0x80u, 0x80u, 0x80u,
        0x80u, 0x80u, 0x80u, 0x80u, 0x81u, 0x00u
    };
    pos = 0u;
    CHECK(kira_trie_read_uleb128(uleb_ovf_cont, sizeof(uleb_ovf_cont), &pos, &val) == KIRA_TRIE_ERR_OVERFLOW,
          "reject 11-byte ULEB128 continuation overflow");

    const uint8_t uleb_trunc[2] = { 0x80u, 0x80u };
    pos = 0u;
    CHECK(kira_trie_read_uleb128(uleb_trunc, sizeof(uleb_trunc), &pos, &val) == KIRA_TRIE_ERR_TRUNCATED,
          "reject truncated ULEB128");

    /* 3. Export Trie lookup: regular, reexport, stub+resolver, prefix-only, missing */
    const uint8_t trie[48] = {
        /* [0..4]   Node 0: root -> "_" -> 5 */
        0x00u, 0x01u, '_', '\0', 5u,
        /* [5..18]  Node 1: "_" -> "ma" -> 19, "printf" -> 41 */
        0x00u, 0x02u, 'm', 'a', '\0', 19u, 'p', 'r', 'i', 'n', 't', 'f', '\0', 41u,
        /* [19..30] Node 2: "_ma" -> "in" -> 31, "lloc" -> 36 */
        0x00u, 0x02u, 'i', 'n', '\0', 31u, 'l', 'l', 'o', 'c', '\0', 36u,
        /* [31..35] Node 3: "_main" */
        0x03u, 0x00u, 0x80u, 0x20u, 0x00u,
        /* [36..40] Node 4: "_malloc" (reexport ordinal 2) */
        0x03u, 0x08u, 0x02u, 0x00u, 0x00u,
        /* [41..47] Node 5: "_printf" (stub=0x2000, resolver=0x2100) */
        0x05u, 0x10u, 0x80u, 0x40u, 0x80u, 0x42u, 0x00u
    };

    kira_trie_sym_t sym;
    CHECK(kira_trie_lookup_symbol(trie, sizeof(trie), "_main", &sym) == KIRA_TRIE_OK &&
          sym.found == 1 && sym.flags == KIRA_TRIE_EXPORT_KIND_REGULAR &&
          sym.address == 0x1000ULL && sym.other == 0ULL,
          "lookup regular symbol _main");

    CHECK(kira_trie_lookup_symbol(trie, sizeof(trie), "_malloc", &sym) == KIRA_TRIE_OK &&
          sym.found == 1 && sym.flags == KIRA_TRIE_EXPORT_REEXPORT &&
          sym.other == 2ULL,
          "lookup reexport symbol _malloc");

    CHECK(kira_trie_lookup_symbol(trie, sizeof(trie), "_printf", &sym) == KIRA_TRIE_OK &&
          sym.found == 1 && sym.flags == KIRA_TRIE_EXPORT_STUB_AND_RESOLVER &&
          sym.address == 0x2000ULL && sym.other == 0x2100ULL,
          "lookup stub+resolver symbol _printf");

    CHECK(kira_trie_lookup_symbol(trie, sizeof(trie), "_ma", &sym) == KIRA_TRIE_OK &&
          sym.found == 0,
          "non-terminal prefix _ma reports not found");

    CHECK(kira_trie_lookup_symbol(trie, sizeof(trie), "_does_not_exist", &sym) == KIRA_TRIE_OK &&
          sym.found == 0,
          "missing symbol reports not found");

    /* 4. Cycle rejection (1-node self-cycle and 2-node alternating cycle) */
    const uint8_t cycle1[5] = { 0x00u, 0x01u, 'a', '\0', 0u };
    CHECK(kira_trie_lookup_symbol(cycle1, sizeof(cycle1), "aa", &sym) == KIRA_TRIE_ERR_CYCLE,
          "reject 1-node trie cycle");

    const uint8_t cycle2[10] = {
        0x00u, 0x01u, 'a', '\0', 5u,
        0x00u, 0x01u, 'b', '\0', 0u
    };
    CHECK(kira_trie_lookup_symbol(cycle2, sizeof(cycle2), "aba", &sym) == KIRA_TRIE_ERR_CYCLE,
          "reject 2-node trie cycle");

    /* 5. Live mmap(RW) -> apply chained rebase & bind -> mprotect(RO) -> verify -> munmap */
    const size_t page_sz = 4096u;
    void *page = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(page != MAP_FAILED, "mmap RW anonymous page for live chained fixups");

    if (page != MAP_FAILED) {
        uint8_t *img = (uint8_t *)page;
        memset(img, 0, page_sz);

        const uint64_t load_base = 0x104000000ULL;
        const uint64_t imports[3] = {
            0x7FFF80001000ULL,
            0x7FFF80002000ULL,
            0x7FFF80003000ULL
        };

        /* Chain starting at offset 64:
         *  - offset 64 : rebase(target=0x400, high8=0, next=4 -> +16 -> 80)
         *  - offset 80 : bind(ordinal=1, addend=0x20, next=2 -> +8 -> 88)
         *  - offset 88 : bind(ordinal=2, addend=0x00, next=4 -> +16 -> 104)
         *  - offset 104: rebase(target=0x888, high8=0x55, next=0 -> end)
         */
        wr64(img + 64u,  KIRA_CHAINED_ENCODE_REBASE(0x400ULL, 0x00u, 4u));
        wr64(img + 80u,  KIRA_CHAINED_ENCODE_BIND(1u, 0x20u, 2u));
        wr64(img + 88u,  KIRA_CHAINED_ENCODE_BIND(2u, 0x00u, 4u));
        wr64(img + 104u, KIRA_CHAINED_ENCODE_REBASE(0x888ULL, 0x55u, 0u));

        kira_chained_fixup_stats_t stats;
        int rc = kira_chained_apply_fixups(img, page_sz, load_base, imports, 3u, 64u, &stats);
        CHECK(rc == KIRA_TRIE_OK && stats.rebased == 2u && stats.bound == 2u && stats.rejected == 0u,
              "apply live chained rebase + bind fixups");

        CHECK(mprotect(page, page_sz, PROT_READ) == 0, "mprotect page to PROT_READ");

        const uint8_t *ro = (const uint8_t *)page;
        CHECK(rd64(ro + 64u)  == 0x104000400ULL,         "verify relocated rebase slot 0");
        CHECK(rd64(ro + 80u)  == 0x7FFF80002020ULL,      "verify relocated bind slot 1");
        CHECK(rd64(ro + 88u)  == 0x7FFF80003000ULL,      "verify relocated bind slot 2");
        CHECK(rd64(ro + 104u) == 0x5500000104000888ULL,  "verify relocated high8 rebase slot 3");

        CHECK(munmap(page, page_sz) == 0, "munmap live fixup page");
    }

    /* 6. Chained fixup negative gates: unaligned start, out-of-range import, out-of-bounds stride */
    uint8_t small_img[32];
    memset(small_img, 0, sizeof(small_img));
    kira_chained_fixup_stats_t bad_stats;
    const uint64_t one_import[1] = { 0x12340000ULL };

    CHECK(kira_chained_apply_fixups(small_img, sizeof(small_img), 0x1000ULL,
                                    one_import, 1u, 4u, &bad_stats) == KIRA_TRIE_ERR_ALIGN &&
          bad_stats.rejected == 1u,
          "reject unaligned page_start_offset");

    wr64(small_img + 0u, KIRA_CHAINED_ENCODE_BIND(5u, 0u, 0u));
    CHECK(kira_chained_apply_fixups(small_img, sizeof(small_img), 0x1000ULL,
                                    one_import, 1u, 0u, &bad_stats) == KIRA_TRIE_ERR_IMPORT &&
          bad_stats.rejected == 1u,
          "reject out-of-range import ordinal");

    wr64(small_img + 0u, KIRA_CHAINED_ENCODE_REBASE(0x10ULL, 0u, 100u));
    CHECK(kira_chained_apply_fixups(small_img, sizeof(small_img), 0x1000ULL,
                                    one_import, 1u, 0u, &bad_stats) == KIRA_TRIE_ERR_BOUNDS &&
          bad_stats.rejected == 1u,
          "reject out-of-bounds next stride");

    printf("test_trie_bind: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
