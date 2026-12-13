#include "kira_proc_maps.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void test_synthetic_maps_and_wx_audit(void) {
    const char *sample_maps =
        "55a000000000-55a000004000 r--p 00000000 08:01 1048576 /usr/bin/kira_init\n"
        "55a000004000-55a000014000 r-xp 00004000 08:01 1048576 /usr/bin/kira_init\n"
        "55a000014000-55a000016000 rw-p 00014000 08:01 1048576 /usr/bin/kira_init\n"
        "55a001000000-55a001021000 rw-p 00000000 00:00 0       [heap]\n"
        "7f1000000000-7f1000010000 rw-p 00000000 00:00 0 \n"
        "7f1000020000-7f1000028000 rwxp 00000000 00:00 0       \n"
        "7f1000100000-7f1000200000 r-xp 00026000 00:2a 2097152 /usr/lib/libc.so.6 (deleted)\n"
        "7f1000300000-7f1000304000 r--p 00000000 00:00 0       [vvar]\n"
        "7f1000304000-7f1000306000 r-xp 00000000 00:00 0       [vdso]\n"
        "7fff00000000-7fff00021000 rw-p 00000000 00:00 0       [stack]\n"
        "malformed-line-should-be-skipped\n"
        "\n";

    kira_pmaps_region_t regions[32];
    size_t n = kira_pmaps_parse(sample_maps, regions, 32);
    assert(n == 10);

    /* Region 0: file header */
    assert(regions[0].start == 0x55a000000000ULL);
    assert(regions[0].end == 0x55a000004000ULL);
    assert(regions[0].size == 0x4000ULL);
    assert(regions[0].offset == 0x0ULL);
    assert(regions[0].dev_major == 0x08u);
    assert(regions[0].dev_minor == 0x01u);
    assert(regions[0].inode == 1048576ULL);
    assert(strcmp(regions[0].perms_str, "r--p") == 0);
    assert(regions[0].perms == (KIRA_PMAPS_PERM_READ | KIRA_PMAPS_PERM_PRIVATE));
    assert(regions[0].kind == KIRA_PMAPS_KIND_FILE);
    assert(!regions[0].is_anonymous);
    assert(!regions[0].is_wx_violation);
    assert(strcmp(regions[0].pathname, "/usr/bin/kira_init") == 0);

    /* Region 3: [heap] */
    assert(regions[3].kind == KIRA_PMAPS_KIND_HEAP);
    assert(strcmp(regions[3].pathname, "[heap]") == 0);
    assert(regions[3].size == 0x21000ULL);

    /* Region 4: unnamed anonymous */
    assert(regions[4].kind == KIRA_PMAPS_KIND_ANONYMOUS);
    assert(regions[4].is_anonymous);
    assert(regions[4].pathname[0] == '\0');
    assert(regions[4].size == 0x10000ULL);

    /* Region 5: intentional rwxp W^X violation */
    assert(regions[5].kind == KIRA_PMAPS_KIND_ANONYMOUS);
    assert(regions[5].is_anonymous);
    assert(strcmp(regions[5].perms_str, "rwxp") == 0);
    assert(regions[5].is_wx_violation);
    assert(regions[5].size == 0x8000ULL);

    /* Region 6: deleted mapped library */
    assert(regions[6].kind == KIRA_PMAPS_KIND_FILE);
    assert(regions[6].dev_major == 0x00u);
    assert(regions[6].dev_minor == 0x2au);
    assert(regions[6].is_deleted);

    /* Region 8: [vdso] & Region 9: [stack] */
    assert(regions[8].kind == KIRA_PMAPS_KIND_VDSO);
    assert(regions[9].kind == KIRA_PMAPS_KIND_STACK);

    /* Address & kind lookup helpers */
    const kira_pmaps_region_t *hit =
        kira_pmaps_find_by_addr(regions, n, 0x7f1000020100ULL);
    assert(hit == &regions[5]);
    assert(kira_pmaps_find_by_addr(regions, n, 0x1000ULL) == NULL);
    assert(kira_pmaps_find_by_kind(regions, n, KIRA_PMAPS_KIND_HEAP) == &regions[3]);
    assert(strcmp(kira_pmaps_kind_name(KIRA_PMAPS_KIND_VDSO), "vdso") == 0);

    /* Security audit summary */
    kira_pmaps_audit_summary_t summary;
    assert(kira_pmaps_audit(regions, n, &summary) == 0);

    uint64_t expected_total =
        0x4000ULL + 0x10000ULL + 0x2000ULL + 0x21000ULL + 0x10000ULL +
        0x8000ULL + 0x100000ULL + 0x4000ULL + 0x2000ULL + 0x21000ULL;
    uint64_t expected_exec = 0x10000ULL + 0x8000ULL + 0x100000ULL + 0x2000ULL;
    uint64_t expected_write = 0x2000ULL + 0x21000ULL + 0x10000ULL + 0x8000ULL + 0x21000ULL;
    uint64_t expected_anon = 0x10000ULL + 0x8000ULL;

    assert(summary.region_count == 10);
    assert(summary.total_virtual_bytes == expected_total);
    assert(summary.executable_bytes == expected_exec);
    assert(summary.writable_bytes == expected_write);
    assert(summary.anonymous_bytes == expected_anon);
    assert(summary.anonymous_region_count == 2);
    assert(summary.mapped_file_count == 4);
    assert(summary.distinct_file_count == 2);
    assert(summary.wx_violation_count == 1);
    assert(summary.wx_violation_indices[0] == 5);
    assert(!summary.wx_clean);
    assert(summary.has_heap);
    assert(summary.has_stack);
    assert(summary.has_vdso);
    assert(summary.deleted_region_count == 1);
    assert(summary.deleted_wx_count == 0);
    assert(!summary.policy_clean);

    /* Error / edge cases */
    assert(kira_pmaps_parse(NULL, regions, 32) == 0);
    assert(kira_pmaps_parse(sample_maps, NULL, 32) == 0);
    assert(kira_pmaps_parse(sample_maps, regions, 0) == 0);
    assert(kira_pmaps_audit(regions, n, NULL) == -1);
    assert(kira_pmaps_audit(NULL, 1, &summary) == -1);
    assert(kira_pmaps_audit(NULL, 0, &summary) == 0);
    assert(summary.wx_clean);
    assert(summary.policy_clean);
    assert(summary.deleted_region_count == 0);
    assert(summary.deleted_wx_count == 0);
}

static void test_tiered_wx_audit(void) {
    /* Case 1: Plain rwxp JIT page + benign deleted r-xp library */
    const char *jit_maps =
        "55a000000000-55a000010000 r-xp 00000000 08:01 100 /usr/bin/jit_runtime\n"
        "7f2000000000-7f2000010000 rwxp 00000000 00:00 0\n"
        "7f2000100000-7f2000120000 r-xp 00000000 00:2a 200 /usr/lib/libfoo.so.1 (deleted)\n"
        "7f2000200000-7f2000204000 rw-p 00000000 00:2a 201 /tmp/shm_cache (deleted)\n"
        "7fff00000000-7fff00021000 rw-p 00000000 00:00 0       [stack]\n";

    kira_pmaps_region_t jit_regions[16];
    size_t jit_n = kira_pmaps_parse(jit_maps, jit_regions, 16);
    assert(jit_n == 5);

    kira_pmaps_audit_summary_t strict_jit;
    assert(kira_pmaps_audit_tiered(jit_regions, jit_n, KIRA_PMAPS_TIER_STRICT, &strict_jit) == 0);
    assert(strict_jit.wx_violation_count == 1);
    assert(!strict_jit.wx_clean);
    assert(strict_jit.deleted_region_count == 2);
    assert(strict_jit.deleted_wx_count == 0);
    assert(!strict_jit.policy_clean);

    kira_pmaps_audit_summary_t compat_jit;
    assert(kira_pmaps_audit_tiered(jit_regions, jit_n, KIRA_PMAPS_TIER_JIT_COMPAT, &compat_jit) == 0);
    assert(compat_jit.wx_violation_count == 1);
    assert(!compat_jit.wx_clean);
    assert(compat_jit.deleted_region_count == 2);
    assert(compat_jit.deleted_wx_count == 0);
    assert(compat_jit.policy_clean);

    /* Case 2: Fileless memory execution ((deleted) + rwxp) must FAIL in BOTH tiers */
    const char *fileless_maps =
        "55a000000000-55a000010000 r-xp 00000000 08:01 100 /usr/bin/app\n"
        "7f3000000000-7f3000010000 rwxp 00000000 00:00 0\n"
        "7f3000100000-7f3000108000 rwxp 00000000 00:05 999 /memfd:payload (deleted)\n"
        "7f3000200000-7f3000210000 r--p 00000000 00:2a 300 /usr/lib/old.so (deleted)\n";

    kira_pmaps_region_t fileless_regions[16];
    size_t fileless_n = kira_pmaps_parse(fileless_maps, fileless_regions, 16);
    assert(fileless_n == 4);

    kira_pmaps_audit_summary_t strict_fileless;
    assert(kira_pmaps_audit_tiered(fileless_regions, fileless_n,
                                   KIRA_PMAPS_TIER_STRICT, &strict_fileless) == 0);
    assert(strict_fileless.wx_violation_count == 2);
    assert(!strict_fileless.wx_clean);
    assert(strict_fileless.deleted_region_count == 2);
    assert(strict_fileless.deleted_wx_count == 1);
    assert(!strict_fileless.policy_clean);

    kira_pmaps_audit_summary_t compat_fileless;
    assert(kira_pmaps_audit_tiered(fileless_regions, fileless_n,
                                   KIRA_PMAPS_TIER_JIT_COMPAT, &compat_fileless) == 0);
    assert(compat_fileless.wx_violation_count == 2);
    assert(!compat_fileless.wx_clean);
    assert(compat_fileless.deleted_region_count == 2);
    assert(compat_fileless.deleted_wx_count == 1);
    assert(!compat_fileless.policy_clean);

    /* Case 3: Clean process with deleted non-W^X region passes BOTH tiers */
    const char *clean_maps =
        "55a000000000-55a000010000 r-xp 00000000 08:01 100 /usr/bin/clean_daemon\n"
        "7f4000000000-7f4000004000 r--p 00000000 00:2a 400 /usr/lib/libold.so (deleted)\n";

    kira_pmaps_region_t clean_regions[8];
    size_t clean_n = kira_pmaps_parse(clean_maps, clean_regions, 8);
    assert(clean_n == 2);

    kira_pmaps_audit_summary_t clean_strict;
    assert(kira_pmaps_audit_tiered(clean_regions, clean_n,
                                   KIRA_PMAPS_TIER_STRICT, &clean_strict) == 0);
    assert(clean_strict.wx_violation_count == 0);
    assert(clean_strict.wx_clean);
    assert(clean_strict.deleted_region_count == 1);
    assert(clean_strict.deleted_wx_count == 0);
    assert(clean_strict.policy_clean);

    kira_pmaps_audit_summary_t clean_compat;
    assert(kira_pmaps_audit_tiered(clean_regions, clean_n,
                                   KIRA_PMAPS_TIER_JIT_COMPAT, &clean_compat) == 0);
    assert(clean_compat.deleted_region_count == 1);
    assert(clean_compat.deleted_wx_count == 0);
    assert(clean_compat.policy_clean);

    /* Error handling for invalid tier and NULL arguments */
    assert(kira_pmaps_audit_tiered(clean_regions, clean_n,
                                   (kira_pmaps_policy_tier_t)99, &clean_strict) == -1);
    assert(kira_pmaps_audit_tiered(clean_regions, clean_n,
                                   KIRA_PMAPS_TIER_STRICT, NULL) == -1);
    assert(kira_pmaps_audit_tiered(NULL, 1,
                                   KIRA_PMAPS_TIER_JIT_COMPAT, &clean_compat) == -1);
}

static size_t test_live_proc_self_maps(kira_pmaps_audit_summary_t *out_summary) {
    kira_pmaps_region_t regions[512];
    size_t n = kira_pmaps_read_self(regions, 512);
    assert(n > 0);

    assert(kira_pmaps_audit(regions, n, out_summary) == 0);
    assert(out_summary->region_count == n);
    assert(out_summary->total_virtual_bytes > 0);
    assert(out_summary->executable_bytes > 0);
    assert(out_summary->writable_bytes > 0);
    assert(out_summary->mapped_file_count > 0);

    /* Verify [stack] or [vdso] parsed cleanly on live Linux */
    const kira_pmaps_region_t *stack =
        kira_pmaps_find_by_kind(regions, n, KIRA_PMAPS_KIND_STACK);
    const kira_pmaps_region_t *vdso =
        kira_pmaps_find_by_kind(regions, n, KIRA_PMAPS_KIND_VDSO);
    assert(stack != NULL);
    assert(stack->size > 0);
    assert(out_summary->has_stack);
    if (vdso != NULL) {
        assert(vdso->size > 0);
        assert(out_summary->has_vdso);
    }

    /* Verify a stack variable's address falls inside [stack] */
    int stack_probe = 42;
    const kira_pmaps_region_t *found =
        kira_pmaps_find_by_addr(regions, n, (uint64_t)(uintptr_t)&stack_probe);
    assert(found != NULL);
    assert(found->kind == KIRA_PMAPS_KIND_STACK);

    return n;
}

int main(void) {
    test_synthetic_maps_and_wx_audit();
    test_tiered_wx_audit();

    kira_pmaps_audit_summary_t live_summary;
    size_t live_regions = test_live_proc_self_maps(&live_summary);

    printf("PASS: test_proc_maps (synthetic=10 regions, wx_caught=1, tiered_wx=ok; "
           "live=/proc/self/maps regions=%zu, vbytes=%" PRIu64 ", "
           "files=%zu, stack=%s, vdso=%s, wx_violations=%zu, deleted=%zu)\n",
           live_regions,
           live_summary.total_virtual_bytes,
           live_summary.mapped_file_count,
           live_summary.has_stack ? "yes" : "no",
           live_summary.has_vdso ? "yes" : "no",
           live_summary.wx_violation_count,
           live_summary.deleted_region_count);
    return 0;
}
