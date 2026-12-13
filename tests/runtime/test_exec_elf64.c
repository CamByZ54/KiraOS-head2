#include "kira_exec_elf64.h"

#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                         \
    if (cond) {                                                       \
        g_pass++;                                                     \
    } else {                                                          \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        g_fail++;                                                     \
    }                                                                 \
} while (0)

/*
 * Build a minimal valid ELF64 x86_64 PIE image containing one PT_LOAD
 * (PF_R | PF_X) segment starting at offset 0 (covering ehdr, phdr, and code).
 * Code placed at file/vaddr offset 0x100:
 *   89 f8       mov eax, edi
 *   01 f0       add eax, esi
 *   c3          ret
 */
static size_t build_minimal_add_elf(uint8_t *buf, size_t cap) {
    static const uint8_t code[] = { 0x89, 0xf8, 0x01, 0xf0, 0xc3 };
    const size_t code_off = 0x100U;
    const size_t total_len = code_off + sizeof(code);

    if (cap < total_len) {
        return 0U;
    }
    memset(buf, 0, total_len);

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_entry = code_off;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 1U;

    Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X;
    ph.p_offset = 0ULL;
    ph.p_vaddr = 0ULL;
    ph.p_paddr = 0ULL;
    ph.p_filesz = total_len;
    ph.p_memsz = total_len;
    ph.p_align = 4096ULL;

    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    memcpy(buf + code_off, code, sizeof(code));
    return total_len;
}

static void test_live_load_run_and_unload(void) {
    uint8_t img_buf[512];
    size_t img_len = build_minimal_add_elf(img_buf, sizeof(img_buf));
    CHECK(img_len > 0U, "built minimal ELF64 image");

    kira_exec_elf64_image_t img;
    int rc = kira_exec_elf64_load(img_buf, img_len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_OK, "kira_exec_elf64_load succeeded");
    CHECK(img.loaded, "image marked loaded");
    CHECK(img.region_count == 1U, "exactly 1 PT_LOAD region tracked");
    CHECK(img.regions[0].prot == (PROT_READ | PROT_EXEC),
          "code region transitioned to PROT_READ|PROT_EXEC");

    /* Verify auxiliary vector population */
    long host_ps = sysconf(_SC_PAGESIZE);
    uint64_t expected_ps = (host_ps > 0) ? (uint64_t)host_ps : 4096ULL;
    CHECK(img.auxv.at_phnum == 1ULL, "AT_PHNUM == 1");
    CHECK(img.auxv.at_entry == (uint64_t)img.entry_addr, "AT_ENTRY matches entry_addr");
    CHECK(img.auxv.at_pagesz == expected_ps, "AT_PAGESZ matches host page size");
    CHECK(img.auxv.at_phdr == (uint64_t)((uintptr_t)img.reservation_base + sizeof(Elf64_Ehdr)),
          "AT_PHDR points to mapped program header table");
    CHECK(img.auxv.count == 5U, "auxv contains 4 entries + AT_NULL");
    CHECK(img.auxv.entries[4].type == AT_NULL, "auxv terminated with AT_NULL");

    /* Execute mapped x86_64 code live: fn(19, 23) == 42 */
    int64_t ret = 0;
    rc = kira_exec_elf64_run_fn(&img, 19, 23, 0, 0, &ret);
    CHECK(rc == KIRA_EXEC_ELF64_OK, "kira_exec_elf64_run_fn succeeded");
    CHECK(ret == 42, "live mapped x86_64 code returned fn(19, 23) == 42");

    /* Second invocation with different operands */
    rc = kira_exec_elf64_run_fn(&img, 100, -58, 0, 0, &ret);
    CHECK(rc == KIRA_EXEC_ELF64_OK && ret == 42, "live code returned fn(100, -58) == 42");

    /* Unload cleanly and verify idempotency */
    kira_exec_elf64_unload(&img);
    CHECK(!img.loaded && img.reservation_base == NULL, "image cleared after unload");
    CHECK(kira_exec_elf64_run_fn(&img, 1, 2, 0, 0, &ret) == KIRA_EXEC_ELF64_ERR_ARGS,
          "run_fn rejected after unload");
    kira_exec_elf64_unload(&img);
    kira_exec_elf64_unload(NULL);
}

static void test_multisegment_rodata_and_bss(void) {
    /*
     * Three PT_LOAD segments on separate pages:
     *   Seg 0 (vaddr 0x0000): PF_R|PF_X  (header + code: mov eax, edi; sub eax, esi; ret)
     *   Seg 1 (vaddr 0x1000): PF_R       (rodata constant 0xCAFEBABE)
     *   Seg 2 (vaddr 0x2000): PF_R|PF_W  (data filesz=4, memsz=256 -> 252 bytes BSS zero-fill)
     */
    static const uint8_t code[] = { 0x89, 0xf8, 0x29, 0xf0, 0xc3 };
    const size_t code_off = 0x200U;
    const size_t ro_off = 0x240U;
    const size_t rw_off = 0x280U;
    const size_t total_len = 0x300U;

    uint8_t buf[0x300];
    memset(buf, 0, sizeof(buf));

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_entry = code_off;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 3U;

    Elf64_Phdr ph[3];
    memset(ph, 0, sizeof(ph));

    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_offset = 0ULL;
    ph[0].p_vaddr = 0x0000ULL;
    ph[0].p_filesz = code_off + sizeof(code);
    ph[0].p_memsz = code_off + sizeof(code);
    ph[0].p_align = 4096ULL;

    ph[1].p_type = PT_LOAD;
    ph[1].p_flags = PF_R;
    ph[1].p_offset = ro_off;
    ph[1].p_vaddr = 0x1000ULL;
    ph[1].p_filesz = 4ULL;
    ph[1].p_memsz = 4ULL;
    ph[1].p_align = 4096ULL;

    ph[2].p_type = PT_LOAD;
    ph[2].p_flags = PF_R | PF_W;
    ph[2].p_offset = rw_off;
    ph[2].p_vaddr = 0x2000ULL;
    ph[2].p_filesz = 4ULL;
    ph[2].p_memsz = 256ULL;
    ph[2].p_align = 4096ULL;

    uint32_t ro_val = 0xCAFEBABEU;
    uint32_t rw_val = 0x12345678U;
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), ph, sizeof(ph));
    memcpy(buf + code_off, code, sizeof(code));
    memcpy(buf + ro_off, &ro_val, sizeof(ro_val));
    memcpy(buf + rw_off, &rw_val, sizeof(rw_val));

    kira_exec_elf64_image_t img;
    int rc = kira_exec_elf64_load(buf, total_len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_OK, "multi-segment ELF64 loaded");
    CHECK(img.region_count == 3U, "3 PT_LOAD regions mapped");
    CHECK(img.regions[0].prot == (PROT_READ | PROT_EXEC), "seg 0 is RX");
    CHECK(img.regions[1].prot == PROT_READ, "seg 1 is RO");
    CHECK(img.regions[2].prot == (PROT_READ | PROT_WRITE), "seg 2 is RW");

    /* Verify rodata bytes copied */
    uint32_t mapped_ro = 0;
    memcpy(&mapped_ro, img.regions[1].addr, sizeof(mapped_ro));
    CHECK(mapped_ro == 0xCAFEBABEU, "rodata segment contents match");

    /* Verify data bytes copied and BSS zero-filled */
    uint32_t mapped_rw = 0;
    memcpy(&mapped_rw, img.regions[2].addr, sizeof(mapped_rw));
    CHECK(mapped_rw == 0x12345678U, "data segment initialized bytes match");

    const uint8_t *bss = (const uint8_t *)img.regions[2].addr + 4U;
    bool all_zero = true;
    for (size_t i = 0; i < 252U; ++i) {
        if (bss[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    CHECK(all_zero, "BSS tail zero-filled");

    /* Verify RW segment is writable */
    uint8_t *rw_ptr = (uint8_t *)img.regions[2].addr;
    rw_ptr[128] = 0xABU;
    CHECK(rw_ptr[128] == 0xABU, "RW segment writable");

    int64_t ret = 0;
    rc = kira_exec_elf64_run_fn(&img, 50, 8, 0, 0, &ret);
    CHECK(rc == KIRA_EXEC_ELF64_OK && ret == 42, "multi-segment code returned 50 - 8 == 42");

    kira_exec_elf64_unload(&img);
}

static void test_reject_rwe_wx_violation(void) {
    uint8_t buf[512];
    size_t len = build_minimal_add_elf(buf, sizeof(buf));
    Elf64_Phdr ph;
    memcpy(&ph, buf + sizeof(Elf64_Ehdr), sizeof(ph));
    ph.p_flags = PF_R | PF_W | PF_X;
    memcpy(buf + sizeof(Elf64_Ehdr), &ph, sizeof(ph));

    kira_exec_elf64_image_t img;
    int rc = kira_exec_elf64_load(buf, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_WX, "RWE (PF_W|PF_X) segment rejected with ERR_WX");
    CHECK(!img.loaded && img.reservation_base == NULL, "no mapping left on ERR_WX");
}

static void test_reject_truncated_elf(void) {
    uint8_t buf[512];
    size_t len = build_minimal_add_elf(buf, sizeof(buf));
    kira_exec_elf64_image_t img;

    /* Truncated inside ELF64 header */
    int rc = kira_exec_elf64_load(buf, sizeof(Elf64_Ehdr) - 1U, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_TRUNCATED, "truncated header rejected");

    /* Truncated inside program header table */
    rc = kira_exec_elf64_load(buf, sizeof(Elf64_Ehdr) + 8U, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_TRUNCATED, "truncated phdr table rejected");

    /* Truncated inside PT_LOAD segment payload */
    rc = kira_exec_elf64_load(buf, len - 2U, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_TRUNCATED, "truncated segment payload rejected");
}

static void test_reject_bad_magic(void) {
    uint8_t buf[512];
    size_t len = build_minimal_add_elf(buf, sizeof(buf));
    buf[0] = 'X';

    kira_exec_elf64_image_t img;
    int rc = kira_exec_elf64_load(buf, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_BAD_MAGIC, "bad ELF magic rejected");
}

static void test_reject_filesz_gt_memsz(void) {
    uint8_t buf[512];
    size_t len = build_minimal_add_elf(buf, sizeof(buf));
    Elf64_Phdr ph;
    memcpy(&ph, buf + sizeof(Elf64_Ehdr), sizeof(ph));
    ph.p_filesz = len;
    ph.p_memsz = len - 1U;
    memcpy(buf + sizeof(Elf64_Ehdr), &ph, sizeof(ph));

    kira_exec_elf64_image_t img;
    int rc = kira_exec_elf64_load(buf, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_FILESZ_GT_MEMSZ,
          "p_filesz > p_memsz rejected");
}

static void test_reject_uint64_overflows(void) {
    uint8_t buf[512];
    size_t len = build_minimal_add_elf(buf, sizeof(buf));
    kira_exec_elf64_image_t img;

    /* 1. e_phoff == UINT64_MAX overflow */
    uint8_t case1[512];
    memcpy(case1, buf, len);
    Elf64_Ehdr eh;
    memcpy(&eh, case1, sizeof(eh));
    eh.e_phoff = UINT64_MAX;
    memcpy(case1, &eh, sizeof(eh));
    int rc = kira_exec_elf64_load(case1, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_OVERFLOW, "e_phoff=UINT64_MAX overflow rejected");

    /* 2. p_offset == UINT64_MAX overflow */
    uint8_t case2[512];
    memcpy(case2, buf, len);
    Elf64_Phdr ph;
    memcpy(&ph, case2 + sizeof(Elf64_Ehdr), sizeof(ph));
    ph.p_offset = UINT64_MAX;
    memcpy(case2 + sizeof(Elf64_Ehdr), &ph, sizeof(ph));
    rc = kira_exec_elf64_load(case2, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_OVERFLOW, "p_offset=UINT64_MAX overflow rejected");

    /* 3. p_vaddr == UINT64_MAX overflow */
    uint8_t case3[512];
    memcpy(case3, buf, len);
    memcpy(&ph, case3 + sizeof(Elf64_Ehdr), sizeof(ph));
    ph.p_vaddr = UINT64_MAX;
    memcpy(case3 + sizeof(Elf64_Ehdr), &ph, sizeof(ph));
    rc = kira_exec_elf64_load(case3, len, &img);
    CHECK(rc == KIRA_EXEC_ELF64_ERR_OVERFLOW, "p_vaddr=UINT64_MAX overflow rejected");
}

int main(void) {
    test_live_load_run_and_unload();
    test_multisegment_rodata_and_bss();
    test_reject_rwe_wx_violation();
    test_reject_truncated_elf();
    test_reject_bad_magic();
    test_reject_filesz_gt_memsz();
    test_reject_uint64_overflows();

    printf("test_exec_elf64: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
