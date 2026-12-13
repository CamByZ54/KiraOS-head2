/*
 * KiraOS Freestanding Kernel ELF64 User-Guest Validator & W^X Mapper Test Suite
 *
 * Host-verified under -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror and
 * -fsanitize=address,undefined linking kernel/exec/kira_kexec.c and
 * kernel/mm/pmm_vmm.c with -DKIRA_KERNEL_HOST_TEST=1.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

#include "kira_vmm.h"
#include "kira_kexec.h"

/* Static allocations keep test stack frames well below 64 KiB */
static kira_pmm_t       s_pmm;
static kira_vmm_space_t s_vmm;

static void put_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24) & 0xFFU);
    buf[off + 4U] = (uint8_t)((v >> 32) & 0xFFU);
    buf[off + 5U] = (uint8_t)((v >> 40) & 0xFFU);
    buf[off + 6U] = (uint8_t)((v >> 48) & 0xFFU);
    buf[off + 7U] = (uint8_t)((v >> 56) & 0xFFU);
}

static void write_ehdr(uint8_t *buf, uint16_t type, uint16_t machine,
                       uint64_t entry, uint64_t phoff, uint16_t phnum) {
    memset(buf, 0, KIRA_ELF64_EHDR_SIZE);
    buf[0] = KIRA_ELF_MAGIC0;
    buf[1] = KIRA_ELF_MAGIC1;
    buf[2] = KIRA_ELF_MAGIC2;
    buf[3] = KIRA_ELF_MAGIC3;
    buf[4] = KIRA_ELFCLASS64;
    buf[5] = KIRA_ELFDATA2LSB;
    buf[6] = KIRA_EV_CURRENT;

    put_u16_le(buf, 16U, type);
    put_u16_le(buf, 18U, machine);
    put_u32_le(buf, 20U, KIRA_EV_CURRENT);
    put_u64_le(buf, 24U, entry);
    put_u64_le(buf, 32U, phoff);
    put_u16_le(buf, 52U, KIRA_ELF64_EHDR_SIZE);
    put_u16_le(buf, 54U, KIRA_ELF64_PHDR_SIZE);
    put_u16_le(buf, 56U, phnum);
}

static void write_phdr(uint8_t *buf, size_t off, uint32_t type, uint32_t flags,
                       uint64_t file_off, uint64_t vaddr,
                       uint64_t filesz, uint64_t memsz, uint64_t align) {
    memset(buf + off, 0, KIRA_ELF64_PHDR_SIZE);
    put_u32_le(buf, off + 0U, type);
    put_u32_le(buf, off + 4U, flags);
    put_u64_le(buf, off + 8U, file_off);
    put_u64_le(buf, off + 16U, vaddr);
    put_u64_le(buf, off + 24U, vaddr);
    put_u64_le(buf, off + 32U, filesz);
    put_u64_le(buf, off + 40U, memsz);
    put_u64_le(buf, off + 48U, align);
}

static void reset_mm(uint32_t frames_2m) {
    kira_pmm_init(&s_pmm, 0x00100000ULL, 16U, 0x02000000ULL, frames_2m);
    assert(kira_vmm_init(&s_vmm) == KIRA_VMM_OK);
}

static void test_valid_user_elf64_mapping(void) {
    uint8_t img[512];
    memset(img, 0, sizeof(img));

    /* Two PT_LOAD segments: .text (R|X) at 0x00400000, .data (R|W) at 0x00600000 */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400100ULL,
               KIRA_ELF64_EHDR_SIZE, 2U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00400000ULL, 128ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE + KIRA_ELF64_PHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_W,
               384ULL, 0x00600000ULL, 64ULL, 0x2000ULL, KIRA_PAGE_SIZE_2M);

    kira_kexec_image_info_t info;
    assert(kira_kexec_validate_elf64(img, sizeof(img), &info) == KIRA_KEXEC_OK);
    assert(info.entry_vaddr == 0x00400100ULL);
    assert(info.load_seg_count == 2U);
    assert(info.segments[0].vmm_prot ==
           (KIRA_VMM_PROT_USER | KIRA_VMM_PROT_READ | KIRA_VMM_PROT_EXEC));
    assert(info.segments[1].vmm_prot ==
           (KIRA_VMM_PROT_USER | KIRA_VMM_PROT_READ | KIRA_VMM_PROT_WRITE));

    reset_mm(8U);
    kira_kexec_map_result_t res;
    memset(&res, 0, sizeof(res));
    assert(kira_kexec_map_guest(&s_vmm, &s_pmm, img, sizeof(img), &res) == KIRA_KEXEC_OK);
    assert(res.entry_vaddr == 0x00400100ULL);
    assert(res.mapped_segments == 2U);
    assert(res.mapped_pages_2m == 2U);
    assert(res.wx_audit_ok);
    assert(s_vmm.mapped_2m_count == 2U);
    assert(s_pmm.free_2m == 6U);

    uint64_t paddr_exec = 0ULL, pte_exec = 0ULL;
    assert(kira_vmm_translate(&s_vmm, 0x00400100ULL, &paddr_exec, &pte_exec) == KIRA_VMM_OK);
    assert((pte_exec & KIRA_PTE_PRESENT) != 0ULL);
    assert((pte_exec & KIRA_PTE_USER) != 0ULL);
    assert((pte_exec & KIRA_PTE_HUGE_2M) != 0ULL);
    assert((pte_exec & KIRA_PTE_WRITE) == 0ULL);
    assert((pte_exec & KIRA_PTE_NX) == 0ULL);

    uint64_t paddr_data = 0ULL, pte_data = 0ULL;
    assert(kira_vmm_translate(&s_vmm, 0x00600040ULL, &paddr_data, &pte_data) == KIRA_VMM_OK);
    assert((pte_data & KIRA_PTE_PRESENT) != 0ULL);
    assert((pte_data & KIRA_PTE_USER) != 0ULL);
    assert((pte_data & KIRA_PTE_HUGE_2M) != 0ULL);
    assert((pte_data & KIRA_PTE_WRITE) != 0ULL);
    assert((pte_data & KIRA_PTE_NX) != 0ULL);

    assert(kira_vmm_audit_wx(&s_vmm) == KIRA_VMM_OK);
}

static void test_reject_rwe_segments(void) {
    uint8_t img[512];
    memset(img, 0, sizeof(img));

    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_W | KIRA_PF_X,
               256ULL, 0x00400000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);

    reset_mm(4U);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_WX);
    assert(kira_kexec_map_guest(&s_vmm, &s_pmm, img, sizeof(img), NULL) == KIRA_KEXEC_ERR_WX);
    assert(s_vmm.mapped_2m_count == 0U);
    assert(s_pmm.free_2m == 4U);

    /* Also reject W|X without R */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_W | KIRA_PF_X,
               256ULL, 0x00400000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_WX);
}

static void test_reject_kernel_half_and_overflow(void) {
    uint8_t img[512];
    memset(img, 0, sizeof(img));
    reset_mm(4U);

    /* Direct kernel-half injection at 0xffffffff80000000 */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0xffffffff80000000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_KERNEL_ADDR);
    assert(kira_kexec_map_guest(&s_vmm, &s_pmm, img, sizeof(img), NULL) == KIRA_KEXEC_ERR_KERNEL_ADDR);

    /* Non-canonical / user-limit boundary vaddr */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, KIRA_KEXEC_USER_LIMIT, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_KERNEL_ADDR);

    /* User-half start crossing into kernel-half ceiling */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00007ffffff00000ULL, 64ULL, 0x00200000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_KERNEL_ADDR);

    /* Kernel-half entry point */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0xffffffff80001000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00400000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_KERNEL_ADDR);

    /* Integer overflow in vaddr + memsz */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00007fffff000000ULL, 64ULL, 0xfffffffffff00000ULL,
               KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_OVERFLOW);

    /* Integer overflow in p_offset + p_filesz */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               0xfffffffffffffff0ULL, 0x00400000ULL, 0x100ULL, 0x1000ULL,
               KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_BOUNDS);
    assert(s_vmm.mapped_2m_count == 0U);
    assert(s_pmm.free_2m == 4U);
}

static void test_reject_truncated_and_malformed(void) {
    uint8_t img[512];
    memset(img, 0, sizeof(img));

    /* NULL and truncated ELF headers */
    assert(kira_kexec_validate_elf64(NULL, sizeof(img), NULL) == KIRA_KEXEC_ERR_INVAL);
    assert(kira_kexec_validate_elf64(img, 0U, NULL) == KIRA_KEXEC_ERR_TRUNCATED);
    assert(kira_kexec_validate_elf64(img, 32U, NULL) == KIRA_KEXEC_ERR_TRUNCATED);
    assert(kira_kexec_validate_elf64(img, 63U, NULL) == KIRA_KEXEC_ERR_TRUNCATED);

    /* Bad magic */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    img[0] = 0x00U;
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_MAGIC);

    /* Non-ELF64 (ELFCLASS32) */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    img[4] = 1U;
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_CLASS);

    /* Non-x86_64 (EM_AARCH64 = 183) */
    write_ehdr(img, KIRA_ET_EXEC, 183U, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_ARCH);

    /* Truncated program header table */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 2U);
    assert(kira_kexec_validate_elf64(img, KIRA_ELF64_EHDR_SIZE + 60U, NULL)
           == KIRA_KEXEC_ERR_TRUNCATED);

    /* Zero-size PT_LOAD segment */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 1U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00400000ULL, 0ULL, 0ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_EMPTY);

    /* Out-of-bounds p_filesz > p_memsz and p_offset + p_filesz > image_len */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00400000ULL, 0x2000ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_BOUNDS);

    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               480ULL, 0x00400000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_BOUNDS);
}

static void test_overlap_and_rollback_on_nomem(void) {
    uint8_t img[512];
    memset(img, 0, sizeof(img));

    /* Two segments colliding in the same 2 MiB page must be rejected */
    write_ehdr(img, KIRA_ET_EXEC, KIRA_EM_X86_64, 0x00400000ULL,
               KIRA_ELF64_EHDR_SIZE, 2U);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_X,
               256ULL, 0x00400000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    write_phdr(img, KIRA_ELF64_EHDR_SIZE + KIRA_ELF64_PHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_W,
               320ULL, 0x00408000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    assert(kira_kexec_validate_elf64(img, sizeof(img), NULL) == KIRA_KEXEC_ERR_OVERLAP);

    /* PMM exhaustion mid-mapping must roll back completely */
    write_phdr(img, KIRA_ELF64_EHDR_SIZE + KIRA_ELF64_PHDR_SIZE,
               KIRA_PT_LOAD, KIRA_PF_R | KIRA_PF_W,
               320ULL, 0x00600000ULL, 64ULL, 0x1000ULL, KIRA_PAGE_SIZE_2M);
    reset_mm(1U); /* Only 1 frame available for 2 segments */
    assert(kira_kexec_map_guest(&s_vmm, &s_pmm, img, sizeof(img), NULL) == KIRA_KEXEC_ERR_NOMEM);
    assert(s_vmm.mapped_2m_count == 0U);
    assert(s_pmm.free_2m == 1U);
    assert(kira_vmm_audit_wx(&s_vmm) == KIRA_VMM_OK);
}

int main(void) {
    test_valid_user_elf64_mapping();
    test_reject_rwe_segments();
    test_reject_kernel_half_and_overflow();
    test_reject_truncated_and_malformed();
    test_overlap_and_rollback_on_nomem();
    printf("[PASS] test_kernel_kexec: all ELF64 user-guest validation and W^X mapping tests passed\n");
    return 0;
}
