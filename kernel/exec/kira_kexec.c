/*
 * KiraOS Freestanding Kernel ELF64 User-Guest Validator & W^X Page-Table Mapper
 *
 * Pure integer-only freestanding implementation. Decodes ELF64 little-endian
 * headers directly from byte buffers without libc dependencies, validates strict
 * user-half virtual address bounds and W^X segment permissions, maps 2 MiB
 * huge pages via kira_vmm_map_2m, and audits the resulting address space with
 * kira_vmm_audit_wx.
 */

#include "kira_kexec.h"

typedef struct {
    uint64_t vaddr;
    uint64_t paddr;
} kira_kexec_mapped_page_t;

static uint16_t read_u16_le(const uint8_t *buf, size_t off) {
    return (uint16_t)(((uint16_t)buf[off]) |
                      ((uint16_t)buf[off + 1U] << 8));
}

static uint32_t read_u32_le(const uint8_t *buf, size_t off) {
    return ((uint32_t)buf[off]) |
           ((uint32_t)buf[off + 1U] << 8) |
           ((uint32_t)buf[off + 2U] << 16) |
           ((uint32_t)buf[off + 3U] << 24);
}

static uint64_t read_u64_le(const uint8_t *buf, size_t off) {
    return ((uint64_t)buf[off]) |
           ((uint64_t)buf[off + 1U] << 8) |
           ((uint64_t)buf[off + 2U] << 16) |
           ((uint64_t)buf[off + 3U] << 24) |
           ((uint64_t)buf[off + 4U] << 32) |
           ((uint64_t)buf[off + 5U] << 40) |
           ((uint64_t)buf[off + 6U] << 48) |
           ((uint64_t)buf[off + 7U] << 56);
}

static void zero_image_info(kira_kexec_image_info_t *info) {
    info->entry_vaddr = 0ULL;
    info->elf_type = 0U;
    info->phdr_count = 0U;
    info->load_seg_count = 0U;
    for (uint32_t i = 0U; i < KIRA_KEXEC_MAX_LOAD_SEGS; i++) {
        info->segments[i].vaddr = 0ULL;
        info->segments[i].memsz = 0ULL;
        info->segments[i].filesz = 0ULL;
        info->segments[i].offset = 0ULL;
        info->segments[i].align = 0ULL;
        info->segments[i].elf_flags = 0U;
        info->segments[i].vmm_prot = 0U;
    }
}

static int compute_2m_range(uint64_t vaddr, uint64_t memsz,
                            uint64_t *out_start, uint64_t *out_end) {
    if (memsz == 0ULL) {
        return KIRA_KEXEC_ERR_EMPTY;
    }
    if (vaddr >= KIRA_KEXEC_USER_LIMIT) {
        return KIRA_KEXEC_ERR_KERNEL_ADDR;
    }
    if (memsz > UINT64_MAX - vaddr) {
        return KIRA_KEXEC_ERR_OVERFLOW;
    }
    uint64_t seg_end = vaddr + memsz;
    if (seg_end > KIRA_KEXEC_USER_LIMIT) {
        return KIRA_KEXEC_ERR_KERNEL_ADDR;
    }
    if (seg_end > UINT64_MAX - (KIRA_PAGE_SIZE_2M - 1ULL)) {
        return KIRA_KEXEC_ERR_OVERFLOW;
    }
    uint64_t page_start = vaddr & KIRA_PAGE_MASK_2M;
    uint64_t page_end = (seg_end + (KIRA_PAGE_SIZE_2M - 1ULL)) & KIRA_PAGE_MASK_2M;
    if (page_end <= page_start) {
        return KIRA_KEXEC_ERR_OVERFLOW;
    }
    if (page_end > KIRA_KEXEC_USER_LIMIT) {
        return KIRA_KEXEC_ERR_KERNEL_ADDR;
    }
    *out_start = page_start;
    *out_end = page_end;
    return KIRA_KEXEC_OK;
}

int kira_kexec_validate_elf64(const uint8_t *image, size_t image_len,
                              kira_kexec_image_info_t *out_info) {
    if (image == NULL) {
        return KIRA_KEXEC_ERR_INVAL;
    }
    if (image_len < KIRA_ELF64_EHDR_SIZE) {
        return KIRA_KEXEC_ERR_TRUNCATED;
    }

    if (image[0] != KIRA_ELF_MAGIC0 ||
        image[1] != KIRA_ELF_MAGIC1 ||
        image[2] != KIRA_ELF_MAGIC2 ||
        image[3] != KIRA_ELF_MAGIC3) {
        return KIRA_KEXEC_ERR_MAGIC;
    }

    if (image[4] != KIRA_ELFCLASS64 ||
        image[5] != KIRA_ELFDATA2LSB ||
        image[6] != KIRA_EV_CURRENT) {
        return KIRA_KEXEC_ERR_CLASS;
    }

    uint16_t e_type      = read_u16_le(image, 16U);
    uint16_t e_machine   = read_u16_le(image, 18U);
    uint32_t e_version   = read_u32_le(image, 20U);
    uint64_t e_entry     = read_u64_le(image, 24U);
    uint64_t e_phoff     = read_u64_le(image, 32U);
    uint16_t e_ehsize    = read_u16_le(image, 52U);
    uint16_t e_phentsize = read_u16_le(image, 54U);
    uint16_t e_phnum     = read_u16_le(image, 56U);

    if (e_version != KIRA_EV_CURRENT) {
        return KIRA_KEXEC_ERR_CLASS;
    }
    if (e_type != KIRA_ET_EXEC && e_type != KIRA_ET_DYN) {
        return KIRA_KEXEC_ERR_TYPE;
    }
    if (e_machine != KIRA_EM_X86_64) {
        return KIRA_KEXEC_ERR_ARCH;
    }
    if (e_ehsize < KIRA_ELF64_EHDR_SIZE) {
        return KIRA_KEXEC_ERR_TRUNCATED;
    }
    if (e_phentsize != KIRA_ELF64_PHDR_SIZE ||
        e_phnum == 0U ||
        e_phnum > KIRA_KEXEC_MAX_PHDRS) {
        return KIRA_KEXEC_ERR_PHDR;
    }

    uint64_t ph_table_bytes = (uint64_t)e_phnum * (uint64_t)e_phentsize;
    if (e_phoff > (uint64_t)image_len ||
        ph_table_bytes > (uint64_t)image_len - e_phoff) {
        return KIRA_KEXEC_ERR_TRUNCATED;
    }

    if (e_entry >= KIRA_KEXEC_USER_LIMIT) {
        return KIRA_KEXEC_ERR_KERNEL_ADDR;
    }

    kira_kexec_image_info_t info;
    zero_image_info(&info);
    info.entry_vaddr = e_entry;
    info.elf_type = e_type;
    info.phdr_count = e_phnum;

    bool entry_in_exec = false;

    for (uint16_t i = 0U; i < e_phnum; i++) {
        size_t ph_off = (size_t)(e_phoff + ((uint64_t)i * (uint64_t)e_phentsize));
        uint32_t p_type   = read_u32_le(image, ph_off + 0U);
        uint32_t p_flags  = read_u32_le(image, ph_off + 4U);
        uint64_t p_offset = read_u64_le(image, ph_off + 8U);
        uint64_t p_vaddr  = read_u64_le(image, ph_off + 16U);
        uint64_t p_filesz = read_u64_le(image, ph_off + 32U);
        uint64_t p_memsz  = read_u64_le(image, ph_off + 40U);
        uint64_t p_align  = read_u64_le(image, ph_off + 48U);

        if (p_type != KIRA_PT_LOAD) {
            continue;
        }
        if (info.load_seg_count >= KIRA_KEXEC_MAX_LOAD_SEGS) {
            return KIRA_KEXEC_ERR_PHDR;
        }
        if (p_memsz == 0ULL) {
            return KIRA_KEXEC_ERR_EMPTY;
        }
        if (p_filesz > p_memsz) {
            return KIRA_KEXEC_ERR_BOUNDS;
        }
        if (p_offset > (uint64_t)image_len ||
            p_filesz > (uint64_t)image_len - p_offset) {
            return KIRA_KEXEC_ERR_BOUNDS;
        }

        /* Strict W^X: reject any writable + executable PT_LOAD segment */
        if ((p_flags & KIRA_PF_W) != 0U && (p_flags & KIRA_PF_X) != 0U) {
            return KIRA_KEXEC_ERR_WX;
        }
        if ((p_flags & (KIRA_PF_R | KIRA_PF_W | KIRA_PF_X)) == 0U) {
            return KIRA_KEXEC_ERR_INVAL;
        }

        uint64_t page_start = 0ULL;
        uint64_t page_end = 0ULL;
        int rc = compute_2m_range(p_vaddr, p_memsz, &page_start, &page_end);
        if (rc != KIRA_KEXEC_OK) {
            return rc;
        }

        /* Reject overlapping 2 MiB page ranges across distinct PT_LOAD segments */
        for (uint32_t j = 0U; j < info.load_seg_count; j++) {
            uint64_t prev_start = 0ULL;
            uint64_t prev_end = 0ULL;
            (void)compute_2m_range(info.segments[j].vaddr,
                                   info.segments[j].memsz,
                                   &prev_start, &prev_end);
            if (page_start < prev_end && prev_start < page_end) {
                return KIRA_KEXEC_ERR_OVERLAP;
            }
        }

        uint32_t prot = KIRA_VMM_PROT_USER;
        if ((p_flags & KIRA_PF_R) != 0U) {
            prot |= KIRA_VMM_PROT_READ;
        }
        if ((p_flags & KIRA_PF_W) != 0U) {
            prot |= KIRA_VMM_PROT_WRITE;
        }
        if ((p_flags & KIRA_PF_X) != 0U) {
            prot |= KIRA_VMM_PROT_EXEC;
        }

        uint64_t seg_end = p_vaddr + p_memsz;
        if (e_entry != 0ULL &&
            e_entry >= p_vaddr &&
            e_entry < seg_end &&
            (p_flags & KIRA_PF_X) != 0U) {
            entry_in_exec = true;
        }

        kira_kexec_segment_t *seg = &info.segments[info.load_seg_count++];
        seg->vaddr = p_vaddr;
        seg->memsz = p_memsz;
        seg->filesz = p_filesz;
        seg->offset = p_offset;
        seg->align = p_align;
        seg->elf_flags = p_flags;
        seg->vmm_prot = prot;
    }

    if (info.load_seg_count == 0U) {
        return KIRA_KEXEC_ERR_EMPTY;
    }
    if (e_entry != 0ULL && !entry_in_exec) {
        return KIRA_KEXEC_ERR_BOUNDS;
    }

    if (out_info != NULL) {
        *out_info = info;
    }
    return KIRA_KEXEC_OK;
}

static void rollback_mappings(kira_vmm_space_t *vmm, kira_pmm_t *pmm,
                              const kira_kexec_mapped_page_t *mapped,
                              uint32_t count) {
    for (uint32_t i = count; i > 0U; i--) {
        (void)kira_vmm_unmap_2m(vmm, mapped[i - 1U].vaddr);
        (void)kira_pmm_free_2m(pmm, mapped[i - 1U].paddr);
    }
}

int kira_kexec_map_guest(kira_vmm_space_t *vmm, kira_pmm_t *pmm,
                         const uint8_t *image, size_t image_len,
                         kira_kexec_map_result_t *out_result) {
    if (vmm == NULL || pmm == NULL || image == NULL) {
        return KIRA_KEXEC_ERR_INVAL;
    }

    kira_kexec_image_info_t info;
    int rc = kira_kexec_validate_elf64(image, image_len, &info);
    if (rc != KIRA_KEXEC_OK) {
        return rc;
    }

    kira_kexec_mapped_page_t mapped[KIRA_PMM_MAX_2M_FRAMES];
    uint32_t mapped_count = 0U;

    for (uint32_t s = 0U; s < info.load_seg_count; s++) {
        const kira_kexec_segment_t *seg = &info.segments[s];
        uint64_t page_start = 0ULL;
        uint64_t page_end = 0ULL;
        rc = compute_2m_range(seg->vaddr, seg->memsz, &page_start, &page_end);
        if (rc != KIRA_KEXEC_OK) {
            rollback_mappings(vmm, pmm, mapped, mapped_count);
            return rc;
        }

        for (uint64_t va = page_start; va < page_end; va += KIRA_PAGE_SIZE_2M) {
            if (mapped_count >= KIRA_PMM_MAX_2M_FRAMES) {
                rollback_mappings(vmm, pmm, mapped, mapped_count);
                return KIRA_KEXEC_ERR_NOMEM;
            }

            uint64_t paddr = 0ULL;
            int alloc_rc = kira_pmm_alloc_2m(pmm, &paddr);
            if (alloc_rc != KIRA_VMM_OK) {
                rollback_mappings(vmm, pmm, mapped, mapped_count);
                return KIRA_KEXEC_ERR_NOMEM;
            }

            int map_rc = kira_vmm_map_2m(vmm, va, paddr, seg->vmm_prot);
            if (map_rc != KIRA_VMM_OK) {
                (void)kira_pmm_free_2m(pmm, paddr);
                rollback_mappings(vmm, pmm, mapped, mapped_count);
                if (map_rc == KIRA_VMM_ERR_WX) {
                    return KIRA_KEXEC_ERR_WX;
                }
                if (map_rc == KIRA_VMM_ERR_NOMEM) {
                    return KIRA_KEXEC_ERR_NOMEM;
                }
                return KIRA_KEXEC_ERR_MAP;
            }

            mapped[mapped_count].vaddr = va;
            mapped[mapped_count].paddr = paddr;
            mapped_count++;
        }
    }

    if (kira_vmm_audit_wx(vmm) != KIRA_VMM_OK) {
        rollback_mappings(vmm, pmm, mapped, mapped_count);
        return KIRA_KEXEC_ERR_WX;
    }

    if (out_result != NULL) {
        out_result->entry_vaddr = info.entry_vaddr;
        out_result->mapped_segments = info.load_seg_count;
        out_result->mapped_pages_2m = mapped_count;
        out_result->wx_audit_ok = true;
    }
    return KIRA_KEXEC_OK;
}
