#include "kira_proto_vm.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); g_fail++; } \
} while (0)

static void test_wx_and_sealed_invariants(void) {
    kira_proto_vm_t vm;
    CHECK(kira_pvm_init(&vm, KIRA_PVM_PAGE_4K) == KIRA_PVM_OK, "init 4K ProtoVM");

    /* W^X violations across ELF, PE, Mach-O, and anonymous mappings */
    CHECK(kira_pvm_map(&vm, 0x10000u, 0x4000u,
                       KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_WX_VIOLATION,
          "reject ELF WX mapping");
    CHECK(kira_pvm_map(&vm, 0x20000u, 0x4000u,
                       KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_PE, 0u) == KIRA_PVM_ERR_WX_VIOLATION,
          "reject PE RWX mapping");
    CHECK(kira_pvm_map(&vm, 0x30000u, 0x4000u,
                       KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 1u) == KIRA_PVM_ERR_WX_VIOLATION,
          "reject Mach-O RWX mapping");
    CHECK(vm.wx_violations_blocked == 3u, "wx_violations_blocked tracks all 3 attempts");

    /* Map RW JIT buffer and verify mprotect transitions */
    CHECK(kira_pvm_map(&vm, 0x40000u, 0x4000u,
                       KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_OK,
          "map RW ELF region");
    CHECK(kira_pvm_mprotect(&vm, 0x40000u,
                            KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC) == KIRA_PVM_ERR_WX_VIOLATION,
          "mprotect rejects RW -> RWX");
    CHECK(kira_pvm_mprotect(&vm, 0x40000u,
                            KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC) == KIRA_PVM_OK,
          "mprotect allows W^X-compliant RW -> RX flip");

    /* Sealed region rejects both mprotect and unmap */
    CHECK(kira_pvm_map(&vm, 0x50000u, 0x4000u,
                       KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                       KIRA_PVM_FLAG_SHARED | KIRA_PVM_FLAG_SEALED,
                       KIRA_PVM_ABI_PE, 0x10u) == KIRA_PVM_OK,
          "map sealed PE .text");
    CHECK(kira_pvm_mprotect(&vm, 0x50000u, KIRA_PVM_PROT_READ) == KIRA_PVM_ERR_SEALED,
          "mprotect rejected on sealed VAD");
    CHECK(kira_pvm_unmap(&vm, 0x50000u) == KIRA_PVM_ERR_SEALED,
          "unmap rejected on sealed VAD");
}

static void test_overlap_and_alignment(void) {
    kira_proto_vm_t vm;
    CHECK(kira_pvm_init(&vm, 8192u) == KIRA_PVM_ERR_INVALID, "reject unsupported 8K page size");
    CHECK(kira_pvm_init(&vm, KIRA_PVM_PAGE_4K) == KIRA_PVM_OK, "init 4K VM");

    /* Base region [0x20000, 0x30000) */
    CHECK(kira_pvm_map(&vm, 0x20000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_ELF, 1u) == KIRA_PVM_OK,
          "map base region [0x20000, 0x30000)");

    /* All 5 overlap geometries must fail */
    CHECK(kira_pvm_map(&vm, 0x20000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERLAP,
          "reject exact overlap");
    CHECK(kira_pvm_map(&vm, 0x18000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERLAP,
          "reject left-edge overlap");
    CHECK(kira_pvm_map(&vm, 0x28000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERLAP,
          "reject right-edge overlap");
    CHECK(kira_pvm_map(&vm, 0x24000u, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERLAP,
          "reject interior containment overlap");
    CHECK(kira_pvm_map(&vm, 0x10000u, 0x30000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERLAP,
          "reject superset overlap");
    CHECK(vm.overlap_rejects == 5u, "overlap_rejects equals 5");

    /* Adjacent non-overlapping intervals succeed */
    CHECK(kira_pvm_map(&vm, 0x10000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_OK,
          "allow left-adjacent region [0x10000, 0x20000)");
    CHECK(kira_pvm_map(&vm, 0x30000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_OK,
          "allow right-adjacent region [0x30000, 0x40000)");

    /* 16 KiB iOS / Mach-O alignment enforcement even on 4 KiB host */
    CHECK(kira_pvm_map(&vm, 0x51000u, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 2u) == KIRA_PVM_ERR_ALIGN,
          "Mach-O rejects 4K-only base alignment");
    CHECK(kira_pvm_map(&vm, 0x50000u, 0x1000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_IOS_16K | KIRA_PVM_FLAG_SHARED,
                       KIRA_PVM_ABI_ANON, 2u) == KIRA_PVM_ERR_ALIGN,
          "IOS_16K flag rejects 4K-only size");
    CHECK(kira_pvm_map(&vm, 0x50000u, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 2u) == KIRA_PVM_OK,
          "16K-aligned Mach-O mapping succeeds");

    /* Null-page guard and uint64 overflow guard */
    CHECK(kira_pvm_map(&vm, 0u, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_INVALID,
          "null-page base=0 rejected");
    CHECK(kira_pvm_map(&vm, UINT64_MAX - 0xFFFULL, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_OVERFLOW,
          "address wraparound overflow rejected");
}

static void test_cow_accounting_and_find(void) {
    kira_proto_vm_t vm;
    CHECK(kira_pvm_init(&vm, KIRA_PVM_PAGE_16K) == KIRA_PVM_OK, "init 16K VM");

    /* Map 64 KiB (4 x 16 KiB pages) CoW section */
    CHECK(kira_pvm_map(&vm, 0x400000u, 0x10000u,
                       KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                       KIRA_PVM_FLAG_COW, KIRA_PVM_ABI_MACHO, 0x99u) == KIRA_PVM_OK,
          "map 64 KiB CoW section");
    CHECK(vm.total_shared_bytes == 0x10000u && vm.total_private_dirty_bytes == 0u,
          "CoW section starts 100% shared");

    /* Fault 1 page -> 16 KiB private dirty, 48 KiB shared */
    CHECK(kira_pvm_cow_fault(&vm, 0x400000u, 1u) == KIRA_PVM_OK, "CoW fault 1 page");
    const kira_pvm_vad_t *v = kira_pvm_find(&vm, 0x40FFFFu);
    CHECK(v != NULL && v->base == 0x400000u &&
          v->shared_bytes == 0xC000u && v->private_dirty_bytes == 0x4000u &&
          v->cow_faults == 1u,
          "find last byte & verify CoW split");
    CHECK(kira_pvm_find(&vm, 0x410000u) == NULL, "1 byte past end is unmapped");

    /* Fault remaining 3 pages -> 0 shared, 64 KiB private dirty */
    CHECK(kira_pvm_cow_fault(&vm, 0x404000u, 3u) == KIRA_PVM_OK, "CoW fault remaining 3 pages");
    CHECK(v->shared_bytes == 0u && v->private_dirty_bytes == 0x10000u,
          "full CoW privatization preserves invariant");

    /* Faulting again on already-privatized pages does not underflow shared_bytes */
    CHECK(kira_pvm_cow_fault(&vm, 0x400000u, 1u) == KIRA_PVM_OK, "repeat CoW fault safe");
    CHECK(v->shared_bytes == 0u && v->private_dirty_bytes == 0x10000u,
          "repeat CoW fault keeps shared=0, private=64K");

    /* Out-of-range and overflow CoW faults rejected */
    CHECK(kira_pvm_cow_fault(&vm, 0x40C000u, 2u) == KIRA_PVM_ERR_RANGE,
          "out-of-range CoW fault rejected");
    CHECK(kira_pvm_cow_fault(&vm, 0x400000u, UINT64_MAX) == KIRA_PVM_ERR_OVERFLOW,
          "overflow CoW fault rejected");

    /* Non-CoW region rejects CoW fault */
    CHECK(kira_pvm_map(&vm, 0x500000u, 0x10000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_MACHO, 0x9Au) == KIRA_PVM_OK,
          "map read-only shared section");
    CHECK(kira_pvm_cow_fault(&vm, 0x500000u, 1u) == KIRA_PVM_ERR_NO_COW,
          "CoW fault on non-CoW region rejected");

    /* Unmap restores totals cleanly */
    CHECK(kira_pvm_unmap(&vm, 0x400000u) == KIRA_PVM_OK, "unmap CoW section");
    CHECK(kira_pvm_unmap(&vm, 0x500000u) == KIRA_PVM_OK, "unmap shared section");
    kira_pvm_stats_t st;
    CHECK(kira_pvm_get_stats(&vm, &st) == KIRA_PVM_OK &&
          st.active_regions == 0u && st.total_mapped_bytes == 0u &&
          st.total_shared_bytes == 0u && st.total_private_dirty_bytes == 0u,
          "all byte counters return to 0 after unmap");
}

static void test_jetsam_mglru_hints_and_capacity(void) {
    kira_proto_vm_t vm;
    CHECK(kira_pvm_init(&vm, KIRA_PVM_PAGE_4K) == KIRA_PVM_OK, "init 4K VM for Jetsam test");

    /* Pressure band classification */
    CHECK(kira_pvm_classify_pressure(65u, 100u, 0u) == KIRA_PVM_PRESSURE_NORMAL, "65% RAM = NORMAL");
    CHECK(kira_pvm_classify_pressure(82u, 200u, 0u) == KIRA_PVM_PRESSURE_WARN, "82% RAM = WARN");
    CHECK(kira_pvm_classify_pressure(50u, 1600u, 0u) == KIRA_PVM_PRESSURE_WARN, "PSI some 16% = WARN");
    CHECK(kira_pvm_classify_pressure(91u, 100u, 0u) == KIRA_PVM_PRESSURE_CRITICAL, "91% RAM = CRITICAL");
    CHECK(kira_pvm_classify_pressure(50u, 100u, 1100u) == KIRA_PVM_PRESSURE_CRITICAL, "PSI full 11% = CRITICAL");

    /* Map 4 distinct regions: RX code, cold data, CoW shared data, and PINNED secret */
    CHECK(kira_pvm_map(&vm, 0x100000u, 0x8000u, KIRA_PVM_PROT_READ | KIRA_PVM_PROT_EXEC,
                       KIRA_PVM_FLAG_SHARED, KIRA_PVM_ABI_ELF, 1u) == KIRA_PVM_OK, "map RX code");
    CHECK(kira_pvm_map(&vm, 0x110000u, 0x8000u, KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                       KIRA_PVM_FLAG_PRIVATE | KIRA_PVM_FLAG_COLD_CAND, KIRA_PVM_ABI_ANON, 0u) == KIRA_PVM_OK,
          "map cold private data");
    CHECK(kira_pvm_map(&vm, 0x120000u, 0x8000u, KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                       KIRA_PVM_FLAG_COW, KIRA_PVM_ABI_PE, 2u) == KIRA_PVM_OK, "map CoW data");
    CHECK(kira_pvm_map(&vm, 0x130000u, 0x4000u, KIRA_PVM_PROT_READ | KIRA_PVM_PROT_WRITE,
                       KIRA_PVM_FLAG_PRIVATE | KIRA_PVM_FLAG_PINNED | KIRA_PVM_FLAG_COLD_CAND,
                       KIRA_PVM_ABI_ANON, 0u) == KIRA_PVM_OK, "map PINNED region");

    kira_pvm_hint_t hints[8];
    size_t count = 99u;

    /* NORMAL -> 0 hints */
    CHECK(kira_pvm_recommend_hints(&vm, KIRA_PVM_PRESSURE_NORMAL, hints, 8u, &count) == KIRA_PVM_OK && count == 0u,
          "NORMAL emits 0 hints");

    /* WARN -> MADV_COLD for cold_cand and CoW shared; PINNED skipped */
    CHECK(kira_pvm_recommend_hints(&vm, KIRA_PVM_PRESSURE_WARN, hints, 8u, &count) == KIRA_PVM_OK && count == 2u,
          "WARN emits 2 MADV_COLD hints");
    CHECK(hints[0].advice == KIRA_PVM_ADVICE_COLD && hints[1].advice == KIRA_PVM_ADVICE_COLD,
          "WARN uses MADV_COLD");

    /* CRITICAL -> MADV_COLD for RX code, MADV_PAGEOUT for cold & CoW data, PINNED skipped */
    CHECK(kira_pvm_recommend_hints(&vm, KIRA_PVM_PRESSURE_CRITICAL, hints, 8u, &count) == KIRA_PVM_OK && count == 3u,
          "CRITICAL emits 3 hints (skips PINNED)");
    CHECK(hints[0].base == 0x100000u && hints[0].advice == KIRA_PVM_ADVICE_COLD,
          "CRITICAL advises MADV_COLD on RX code");
    CHECK(hints[1].base == 0x110000u && hints[1].advice == KIRA_PVM_ADVICE_PAGEOUT,
          "CRITICAL advises MADV_PAGEOUT on cold private data");
    CHECK(hints[2].base == 0x120000u && hints[2].advice == KIRA_PVM_ADVICE_PAGEOUT,
          "CRITICAL advises MADV_PAGEOUT on CoW data");

    /* Truncated buffer reports total count safely */
    kira_pvm_hint_t one_hint[1];
    CHECK(kira_pvm_recommend_hints(&vm, KIRA_PVM_PRESSURE_CRITICAL, one_hint, 1u, &count) == KIRA_PVM_OK &&
          count == 3u && one_hint[0].base == 0x100000u,
          "truncated hint buffer reports total count safely");

    /* Capacity test: saturate all 64 regions */
    kira_proto_vm_t cap_vm;
    CHECK(kira_pvm_init(&cap_vm, KIRA_PVM_PAGE_4K) == KIRA_PVM_OK, "init capacity VM");
    bool all_ok = true;
    for (uint32_t i = 0u; i < KIRA_PVM_MAX_REGIONS; ++i) {
        uint64_t base = 0x1000000ULL + (uint64_t)i * 0x4000ULL;
        if (kira_pvm_map(&cap_vm, base, 0x4000u, KIRA_PVM_PROT_READ,
                         KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) != KIRA_PVM_OK) {
            all_ok = false;
        }
    }
    CHECK(all_ok && cap_vm.active_regions == KIRA_PVM_MAX_REGIONS, "fill all 64 VAD slots");
    CHECK(kira_pvm_map(&cap_vm, 0x9000000ULL, 0x4000u, KIRA_PVM_PROT_READ,
                       KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 0u) == KIRA_PVM_ERR_FULL,
          "65th VAD mapping fails with FULL");
}

int main(void) {
    CHECK(kira_proto_vm_selftest() == 0, "built-in kira_proto_vm_selftest");
    test_wx_and_sealed_invariants();
    test_overlap_and_alignment();
    test_cow_accounting_and_find();
    test_jetsam_mglru_hints_and_capacity();

    printf("test_proto_vm: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
