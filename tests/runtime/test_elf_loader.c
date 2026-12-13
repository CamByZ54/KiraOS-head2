#include "kira_elf_loader.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t read_u64_le(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static const char *stack_vaddr_to_cstr(const uint8_t *stack_buf,
                                       size_t stack_sz,
                                       uint64_t stack_top_vaddr,
                                       uint64_t vaddr) {
    uint64_t base = stack_top_vaddr - (uint64_t)stack_sz;
    assert(vaddr >= base && vaddr < stack_top_vaddr);
    return (const char *)(stack_buf + (size_t)(vaddr - base));
}

static void test_plan_pie_and_apply(void) {
    const uint64_t pie_base = 0x555555554000ULL;

    /* Realistic PIE ELF64 program headers including non-PT_LOAD entries */
    kira_elr_phdr_t phdrs[] = {
        {
            .p_type   = KIRA_ELR_PT_PHDR,
            .p_flags  = KIRA_ELR_PF_R,
            .p_offset = 0x40,
            .p_vaddr  = 0x40,
            .p_paddr  = 0x40,
            .p_filesz = 0x230,
            .p_memsz  = 0x230,
            .p_align  = 8
        },
        {
            .p_type   = KIRA_ELR_PT_INTERP,
            .p_flags  = KIRA_ELR_PF_R,
            .p_offset = 0x300,
            .p_vaddr  = 0x300,
            .p_paddr  = 0x300,
            .p_filesz = 28,
            .p_memsz  = 28,
            .p_align  = 1
        },
        /* Segment 0: RO ELF header + rodata */
        {
            .p_type   = KIRA_ELR_PT_LOAD,
            .p_flags  = KIRA_ELR_PF_R,
            .p_offset = 0x0000,
            .p_vaddr  = 0x0000,
            .p_paddr  = 0x0000,
            .p_filesz = 0x0820,
            .p_memsz  = 0x0820,
            .p_align  = 0x1000
        },
        /* Segment 1: RX .text */
        {
            .p_type   = KIRA_ELR_PT_LOAD,
            .p_flags  = KIRA_ELR_PF_R | KIRA_ELR_PF_X,
            .p_offset = 0x1000,
            .p_vaddr  = 0x1000,
            .p_paddr  = 0x1000,
            .p_filesz = 0x1240,
            .p_memsz  = 0x1240,
            .p_align  = 0x1000
        },
        /* Segment 2: RW .data + .bss with non-zero intra-page offset 0x280 */
        {
            .p_type   = KIRA_ELR_PT_LOAD,
            .p_flags  = KIRA_ELR_PF_R | KIRA_ELR_PF_W,
            .p_offset = 0x2280,
            .p_vaddr  = 0x3280,
            .p_paddr  = 0x3280,
            .p_filesz = 0x0400,
            .p_memsz  = 0x1900, /* spills into next page for BSS */
            .p_align  = 0x1000
        },
        {
            .p_type   = KIRA_ELR_PT_GNU_STACK,
            .p_flags  = KIRA_ELR_PF_R | KIRA_ELR_PF_W,
            .p_offset = 0,
            .p_vaddr  = 0,
            .p_paddr  = 0,
            .p_filesz = 0,
            .p_memsz  = 0,
            .p_align  = 16
        }
    };

    kira_elr_plan_t plan;
    int rc = kira_elr_plan_segments(phdrs, sizeof(phdrs) / sizeof(phdrs[0]), pie_base, &plan);
    assert(rc == KIRA_ELR_OK);
    assert(plan.count == 3U);
    assert(plan.pie_base == pie_base);
    assert(!plan.has_wx_segment);

    /* Segment 0 checks */
    assert(plan.segments[0].map_vaddr == pie_base + 0x0000ULL);
    assert(plan.segments[0].map_size == 0x1000ULL);
    assert(plan.segments[0].file_offset == 0x0000ULL);
    assert(plan.segments[0].copy_bytes == 0x0820ULL);
    assert(plan.segments[0].bss_zero_start == pie_base + 0x0820ULL);
    assert(plan.segments[0].bss_zero_len == 0ULL);
    assert(plan.segments[0].prot_flags == KIRA_ELR_PROT_READ);

    /* Segment 1 checks (spans 2 pages: 0x1000..0x3000) */
    assert(plan.segments[1].map_vaddr == pie_base + 0x1000ULL);
    assert(plan.segments[1].map_size == 0x2000ULL);
    assert(plan.segments[1].file_offset == 0x1000ULL);
    assert(plan.segments[1].copy_bytes == 0x1240ULL);
    assert(plan.segments[1].bss_zero_len == 0ULL);
    assert(plan.segments[1].prot_flags == (KIRA_ELR_PROT_READ | KIRA_ELR_PROT_EXEC));

    /* Segment 2 checks (unaligned start 0x3280 -> map_vaddr 0x3000, end 0x4B80 -> 0x5000) */
    assert(plan.segments[2].map_vaddr == pie_base + 0x3000ULL);
    assert(plan.segments[2].map_size == 0x2000ULL);
    assert(plan.segments[2].vaddr == pie_base + 0x3280ULL);
    assert(plan.segments[2].page_offset == 0x280ULL);
    assert(plan.segments[2].file_offset == 0x2000ULL);
    assert(plan.segments[2].raw_file_offset == 0x2280ULL);
    assert(plan.segments[2].copy_bytes == 0x0400ULL);
    assert(plan.segments[2].bss_zero_start == pie_base + 0x3680ULL);
    assert(plan.segments[2].bss_zero_len == 0x1500ULL);
    assert(plan.segments[2].prot_flags == (KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE));

    assert(plan.min_vaddr == pie_base);
    assert(plan.max_vaddr == pie_base + 0x5000ULL);
    assert(plan.total_span == 0x5000ULL);

    /* Materialize segments into a poisoned memory buffer and verify exact bytes + BSS zeroing */
    size_t elf_sz = 0x3000U;
    uint8_t *elf_buf = (uint8_t *)calloc(1U, elf_sz);
    assert(elf_buf != NULL);
    memset(elf_buf + 0x0000, 0x11, 0x0820);
    memset(elf_buf + 0x1000, 0x22, 0x1240);
    memset(elf_buf + 0x2280, 0x33, 0x0400);

    size_t mem_sz = (size_t)plan.total_span;
    uint8_t *mem_buf = (uint8_t *)malloc(mem_sz);
    assert(mem_buf != NULL);
    memset(mem_buf, 0xAA, mem_sz); /* poison */

    rc = kira_elr_apply_segments(&plan, elf_buf, elf_sz, mem_buf, mem_sz, plan.min_vaddr);
    assert(rc == KIRA_ELR_OK);

    /* Verify copied bytes */
    for (size_t i = 0; i < 0x0820; ++i) assert(mem_buf[i] == 0x11);
    for (size_t i = 0; i < 0x1240; ++i) assert(mem_buf[0x1000 + i] == 0x22);
    /* Verify leading intra-page padding before 0x3280 is zeroed */
    for (size_t i = 0; i < 0x0280; ++i) assert(mem_buf[0x3000 + i] == 0x00);
    /* Verify .data copied bytes */
    for (size_t i = 0; i < 0x0400; ++i) assert(mem_buf[0x3280 + i] == 0x33);
    /* Verify entire .bss (0x3680 .. 0x4B80) is zeroed */
    for (size_t i = 0; i < 0x1500; ++i) assert(mem_buf[0x3680 + i] == 0x00);

    free(elf_buf);
    free(mem_buf);
}

static void test_plan_rejects_malformed_and_overlapping(void) {
    kira_elr_plan_t plan;

    /* 1. NULL args / empty */
    assert(kira_elr_plan_segments(NULL, 1, 0, &plan) == KIRA_ELR_ERR_ARGS);
    kira_elr_phdr_t dummy = {0};
    assert(kira_elr_plan_segments(&dummy, 0, 0, &plan) == KIRA_ELR_ERR_NO_LOAD);
    assert(kira_elr_plan_segments(&dummy, 1, 0, NULL) == KIRA_ELR_ERR_ARGS);

    /* 2. No PT_LOAD segments */
    kira_elr_phdr_t note_only = { .p_type = KIRA_ELR_PT_NOTE, .p_memsz = 64 };
    assert(kira_elr_plan_segments(&note_only, 1, 0, &plan) == KIRA_ELR_ERR_NO_LOAD);

    /* 3. Misaligned pie_base */
    kira_elr_phdr_t valid = {
        .p_type = KIRA_ELR_PT_LOAD, .p_flags = KIRA_ELR_PF_R,
        .p_offset = 0, .p_vaddr = 0, .p_filesz = 64, .p_memsz = 64, .p_align = 0x1000
    };
    assert(kira_elr_plan_segments(&valid, 1, 0x123ULL, &plan) == KIRA_ELR_ERR_ALIGN);

    /* 4. p_filesz > p_memsz */
    kira_elr_phdr_t bad_sz = valid;
    bad_sz.p_filesz = 128;
    bad_sz.p_memsz = 64;
    assert(kira_elr_plan_segments(&bad_sz, 1, 0, &plan) == KIRA_ELR_ERR_MALFORMED);

    /* 5. p_memsz == 0 */
    kira_elr_phdr_t zero_mem = valid;
    zero_mem.p_filesz = 0;
    zero_mem.p_memsz = 0;
    assert(kira_elr_plan_segments(&zero_mem, 1, 0, &plan) == KIRA_ELR_ERR_MALFORMED);

    /* 6. Non-power-of-two p_align */
    kira_elr_phdr_t bad_align = valid;
    bad_align.p_align = 3000;
    assert(kira_elr_plan_segments(&bad_align, 1, 0, &plan) == KIRA_ELR_ERR_ALIGN);

    /* 7. vaddr/offset page congruence violation */
    kira_elr_phdr_t bad_cong = valid;
    bad_cong.p_offset = 0x100;
    bad_cong.p_vaddr = 0x200;
    assert(kira_elr_plan_segments(&bad_cong, 1, 0, &plan) == KIRA_ELR_ERR_ALIGN);

    /* 8. Integer overflow */
    kira_elr_phdr_t ovf = valid;
    ovf.p_vaddr = UINT64_MAX - 0xFFFULL;
    ovf.p_offset = 0;
    ovf.p_memsz = 0x2000ULL;
    ovf.p_filesz = 0;
    ovf.p_align = 0x1000;
    assert(kira_elr_plan_segments(&ovf, 1, 0, &plan) == KIRA_ELR_ERR_OVERFLOW);

    /* 9. Overlapping mapped pages (even when raw vaddrs don't directly overlap) */
    kira_elr_phdr_t overlap_pair[2] = {
        {
            .p_type = KIRA_ELR_PT_LOAD, .p_flags = KIRA_ELR_PF_R | KIRA_ELR_PF_X,
            .p_offset = 0x0000, .p_vaddr = 0x400000, .p_filesz = 0x400, .p_memsz = 0x400, .p_align = 0x1000
        },
        {
            .p_type = KIRA_ELR_PT_LOAD, .p_flags = KIRA_ELR_PF_R | KIRA_ELR_PF_W,
            .p_offset = 0x0800, .p_vaddr = 0x400800, .p_filesz = 0x200, .p_memsz = 0x200, .p_align = 0x1000
        }
    };
    assert(kira_elr_plan_segments(overlap_pair, 2, 0, &plan) == KIRA_ELR_ERR_OVERLAP);

    /* 10. W+X detection (with and without PF_R) */
    kira_elr_phdr_t wx_seg = valid;
    wx_seg.p_flags = KIRA_ELR_PF_R | KIRA_ELR_PF_W | KIRA_ELR_PF_X;
    assert(kira_elr_plan_segments(&wx_seg, 1, 0x400000ULL, &plan) == KIRA_ELR_OK);
    assert(plan.has_wx_segment);
    assert(plan.segments[0].prot_flags ==
           (KIRA_ELR_PROT_READ | KIRA_ELR_PROT_WRITE | KIRA_ELR_PROT_EXEC));

    wx_seg.p_flags = KIRA_ELR_PF_W | KIRA_ELR_PF_X;
    assert(kira_elr_plan_segments(&wx_seg, 1, 0x400000ULL, &plan) == KIRA_ELR_OK);
    assert(plan.has_wx_segment);

    /* 11. p_offset + p_filesz overflow */
    kira_elr_phdr_t off_ovf = valid;
    off_ovf.p_offset = UINT64_MAX - 0xFFFULL;
    off_ovf.p_vaddr = 0x0000ULL;
    off_ovf.p_filesz = 0x2000ULL;
    off_ovf.p_memsz = 0x2000ULL;
    assert(kira_elr_plan_segments(&off_ovf, 1, 0, &plan) == KIRA_ELR_ERR_OVERFLOW);
}

static void test_apply_segments_hardening(void) {
    uint8_t elf_buf[0x2000];
    uint8_t mem_buf[0x2000];
    memset(elf_buf, 0x42, sizeof(elf_buf));
    memset(mem_buf, 0xAA, sizeof(mem_buf));

    const uint64_t base = 0x400000ULL;
    kira_elr_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    plan.count = 1U;
    plan.segments[0].map_vaddr = base;
    plan.segments[0].map_size = 0x1000ULL;
    plan.segments[0].vaddr = base;
    plan.segments[0].raw_file_offset = 0ULL;
    plan.segments[0].copy_bytes = 0x100ULL;

    /* 1. vaddr < map_vaddr (unsigned underflow attack) */
    kira_elr_plan_t bad = plan;
    bad.segments[0].vaddr = base - 0x10ULL;
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_BOUNDS);
    assert(mem_buf[0] == 0xAAu);

    /* 2. vaddr + copy_bytes > map_vaddr + map_size (heap OOB memcpy) */
    bad = plan;
    bad.segments[0].vaddr = base + 0xF80ULL;
    bad.segments[0].copy_bytes = 0x100ULL;
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_BOUNDS);
    assert(mem_buf[0] == 0xAAu);

    /* 3. bss_zero_start < map_vaddr or bss extends past seg_end */
    bad = plan;
    bad.segments[0].bss_zero_start = base - 0x20ULL;
    bad.segments[0].bss_zero_len = 0x40ULL;
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_BOUNDS);

    bad = plan;
    bad.segments[0].bss_zero_start = base + 0xF00ULL;
    bad.segments[0].bss_zero_len = 0x200ULL;
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_BOUNDS);

    /* 4. Zero-sized segment in forged plan */
    bad = plan;
    bad.segments[0].map_size = 0ULL;
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_MALFORMED);

    /* 5. Overlapping segments in forged plan */
    bad = plan;
    bad.count = 2U;
    bad.segments[1] = bad.segments[0];
    assert(kira_elr_apply_segments(&bad, elf_buf, sizeof(elf_buf), mem_buf, sizeof(mem_buf), base) ==
           KIRA_ELR_ERR_OVERLAP);
    assert(mem_buf[0] == 0xAAu);
}

static void test_build_stack_full_abi(void) {
    uint8_t stack_buf[16384];
    memset(stack_buf, 0xCC, sizeof(stack_buf));
    const uint64_t stack_top = 0x00007FFFFFFFE000ULL;
    const uint64_t stack_base = stack_top - sizeof(stack_buf);

    const char *argv[] = {
        "/bin/kira-init",
        "--mode=userspace",
        "--verbose",
        NULL
    };
    const char *envp[] = {
        "PATH=/usr/bin:/bin",
        "HOME=/root",
        "KIRA_VERSION=2.9.0",
        NULL
    };
    const kira_elr_auxv_t auxv[] = {
        { KIRA_ELR_AT_PHDR,   0x555555554040ULL },
        { KIRA_ELR_AT_PHENT,  56ULL },
        { KIRA_ELR_AT_PHNUM,  6ULL },
        { KIRA_ELR_AT_PAGESZ, 4096ULL },
        { KIRA_ELR_AT_ENTRY,  0x555555555120ULL },
        { KIRA_ELR_AT_RANDOM, 0ULL }, /* auto-allocate 16 random bytes on stack */
        { KIRA_ELR_AT_NULL,   0ULL }
    };

    uint64_t sp = 0ULL;
    int rc = kira_elr_build_stack(stack_buf,
                                  sizeof(stack_buf),
                                  stack_top,
                                  argv,
                                  envp,
                                  auxv,
                                  sizeof(auxv) / sizeof(auxv[0]),
                                  &sp);
    assert(rc == KIRA_ELR_OK);
    assert(sp >= stack_base && sp < stack_top);
    assert((sp % 16ULL) == 0ULL);

    /* Deserialize directly from initial RSP */
    const uint8_t *p = stack_buf + (size_t)(sp - stack_base);

    /* argc */
    uint64_t got_argc = read_u64_le(p);
    p += 8;
    assert(got_argc == 3ULL);

    /* argv[0..2] + NULL */
    for (size_t i = 0; i < 3; ++i) {
        uint64_t ptr = read_u64_le(p);
        p += 8;
        const char *s = stack_vaddr_to_cstr(stack_buf, sizeof(stack_buf), stack_top, ptr);
        assert(strcmp(s, argv[i]) == 0);
    }
    assert(read_u64_le(p) == 0ULL);
    p += 8;

    /* envp[0..2] + NULL */
    for (size_t i = 0; i < 3; ++i) {
        uint64_t ptr = read_u64_le(p);
        p += 8;
        const char *s = stack_vaddr_to_cstr(stack_buf, sizeof(stack_buf), stack_top, ptr);
        assert(strcmp(s, envp[i]) == 0);
    }
    assert(read_u64_le(p) == 0ULL);
    p += 8;

    /* auxv pairs */
    uint64_t at_random_addr = 0ULL;
    for (size_t i = 0; i < 6; ++i) {
        uint64_t a_type = read_u64_le(p);
        uint64_t a_val = read_u64_le(p + 8);
        p += 16;
        assert(a_type == auxv[i].a_type);
        if (a_type == KIRA_ELR_AT_RANDOM) {
            assert(a_val >= stack_base && a_val + 16ULL <= stack_top);
            assert((a_val % 16ULL) == 0ULL);
            at_random_addr = a_val;
        } else {
            assert(a_val == auxv[i].a_val);
        }
    }
    /* AT_NULL terminator */
    assert(read_u64_le(p) == KIRA_ELR_AT_NULL);
    assert(read_u64_le(p + 8) == 0ULL);

    /* Verify auto-allocated AT_RANDOM bytes are non-zero */
    assert(at_random_addr != 0ULL);
    const uint8_t *rbytes = stack_buf + (size_t)(at_random_addr - stack_base);
    uint64_t r0 = read_u64_le(rbytes);
    uint64_t r1 = read_u64_le(rbytes + 8);
    assert(r0 != 0ULL && r1 != 0ULL);
}

static void test_build_stack_alignment_parity_and_edges(void) {
    uint8_t stack_buf[4096];
    const uint64_t stack_top = 0x00007FFFFFFF0000ULL;
    const uint64_t stack_base = stack_top - sizeof(stack_buf);

    /* Test even/odd combinations of argc and string lengths for strict 16-byte RSP alignment */
    const char *argv_1[] = { "a", NULL };
    const char *argv_2[] = { "a", "bb", NULL };
    const char *envp_1[] = { "X=1", NULL };
    const kira_elr_auxv_t auxv_no_null[] = {
        { KIRA_ELR_AT_PAGESZ, 4096ULL },
        { KIRA_ELR_AT_RANDOM, 0x00007FFFFFFEFFF0ULL } /* explicit non-zero AT_RANDOM */
    };

    uint64_t sp1 = 0, sp2 = 0, sp3 = 0;
    assert(kira_elr_build_stack(stack_buf, sizeof(stack_buf), stack_top,
                                argv_1, envp_1, auxv_no_null, 2, &sp1) == KIRA_ELR_OK);
    assert((sp1 % 16ULL) == 0ULL);

    /* Verify explicit AT_RANDOM preserved and AT_NULL auto-appended */
    const uint8_t *p = stack_buf + (size_t)(sp1 - stack_base);
    assert(read_u64_le(p) == 1ULL);
    p += 8 * (1 + 1 + 1 + 1 + 1); /* argc + argv[0] + NULL + envp[0] + NULL */
    assert(read_u64_le(p) == KIRA_ELR_AT_PAGESZ && read_u64_le(p + 8) == 4096ULL);
    p += 16;
    assert(read_u64_le(p) == KIRA_ELR_AT_RANDOM && read_u64_le(p + 8) == 0x00007FFFFFFEFFF0ULL);
    p += 16;
    assert(read_u64_le(p) == KIRA_ELR_AT_NULL && read_u64_le(p + 8) == 0ULL);

    assert(kira_elr_build_stack(stack_buf, sizeof(stack_buf), stack_top,
                                argv_2, NULL, auxv_no_null, 2, &sp2) == KIRA_ELR_OK);
    assert((sp2 % 16ULL) == 0ULL);

    /* Empty argv, envp, auxv */
    assert(kira_elr_build_stack(stack_buf, sizeof(stack_buf), stack_top,
                                NULL, NULL, NULL, 0, &sp3) == KIRA_ELR_OK);
    assert((sp3 % 16ULL) == 0ULL);
    p = stack_buf + (size_t)(sp3 - stack_base);
    assert(read_u64_le(p) == 0ULL);       /* argc */
    assert(read_u64_le(p + 8) == 0ULL);   /* argv[0] = NULL */
    assert(read_u64_le(p + 16) == 0ULL);  /* envp[0] = NULL */
    assert(read_u64_le(p + 24) == KIRA_ELR_AT_NULL);
    assert(read_u64_le(p + 32) == 0ULL);

    /* Overflow check on tiny stack */
    uint8_t tiny[32];
    uint64_t sp_tiny = 0;
    assert(kira_elr_build_stack(tiny, sizeof(tiny), 0x10000ULL,
                                argv_2, envp_1, auxv_no_null, 2, &sp_tiny) ==
           KIRA_ELR_ERR_STACK_OVERFLOW);

    /* Invalid args */
    assert(kira_elr_build_stack(NULL, 4096, stack_top, NULL, NULL, NULL, 0, &sp3) ==
           KIRA_ELR_ERR_ARGS);
    assert(kira_elr_build_stack(stack_buf, 4096, stack_top, NULL, NULL, NULL, 1, &sp3) ==
           KIRA_ELR_ERR_ARGS);
    assert(kira_elr_build_stack(stack_buf, 4096, 100ULL, NULL, NULL, NULL, 0, &sp3) ==
           KIRA_ELR_ERR_ARGS);
    assert(strcmp(kira_elr_strerror(KIRA_ELR_OK), "OK") == 0);
}

int main(void) {
    test_plan_pie_and_apply();
    test_plan_rejects_malformed_and_overlapping();
    test_apply_segments_hardening();
    test_build_stack_full_abi();
    test_build_stack_alignment_parity_and_edges();

    printf("PASS: test_elf_loader (PT_LOAD mapper, BSS zeroing, overlap/alignment/apply hardening, x86_64 16B-aligned stack/auxv ABI)\n");
    return 0;
}
