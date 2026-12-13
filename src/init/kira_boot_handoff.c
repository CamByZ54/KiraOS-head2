#include "kira_boot_handoff.h"

#include <string.h>

_Static_assert(offsetof(kira_boot_handoff_t, handoff_crc64) + sizeof(uint64_t) ==
                   sizeof(kira_boot_handoff_t),
               "handoff_crc64 must be the trailing field with no tail padding");

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return ((uint64_t)read_le32(p)) |
           ((uint64_t)read_le32(p + 4) << 32);
}

static uint8_t acpi_byte_checksum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0u;
    for (size_t i = 0u; i < len; ++i) {
        sum += buf[i];
    }
    return (uint8_t)(sum & 0xFFu);
}

static int validate_invariants(const kira_boot_handoff_t *h) {
    if (h == NULL) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->magic != KIRA_BOOT_HANDOFF_MAGIC ||
        h->abi_version != KIRA_BOOT_ABI_VERSION ||
        h->struct_size != (uint32_t)sizeof(kira_boot_handoff_t)) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->paging_levels != 4u && h->paging_levels != 5u) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->boot_slot != KIRA_BOOT_SLOT_A && h->boot_slot != KIRA_BOOT_SLOT_B) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->acpi.verified != 1u || h->acpi.rsdp_phys == 0ULL) {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }
    if (h->acpi.revision == 0u) {
        if (h->acpi.length != 20u || h->acpi.rsdt_phys == 0ULL) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
    } else if (h->acpi.revision >= 2u) {
        if (h->acpi.length < 36u ||
            (h->acpi.xsdt_phys == 0ULL && h->acpi.rsdt_phys == 0ULL)) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
    } else {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }
    if (h->verified_boot.rollback_index < h->verified_boot.tpm_nv_floor) {
        return KIRA_BOOT_ERR_ROLLBACK_BLOCKED;
    }
    if (h->cmdline_len >= KIRA_BOOT_CMDLINE_MAX) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->cmdline[h->cmdline_len] != '\0') {
        return KIRA_BOOT_ERR_INVAL;
    }
    for (uint32_t i = 0u; i < h->cmdline_len; ++i) {
        if (h->cmdline[i] == '\0') {
            return KIRA_BOOT_ERR_INVAL;
        }
    }
    if (h->mem_region_count > KIRA_BOOT_MAX_MEM_REGIONS) {
        return KIRA_BOOT_ERR_MEMMAP_OVERFLOW;
    }

    uint64_t prev_end = 0ULL;
    for (uint32_t i = 0u; i < h->mem_region_count; ++i) {
        const kira_mem_region_t *r = &h->mem_regions[i];
        if (r->byte_length == 0ULL ||
            (r->phys_base & (KIRA_BOOT_PAGE_SIZE - 1ULL)) != 0ULL ||
            (r->byte_length & (KIRA_BOOT_PAGE_SIZE - 1ULL)) != 0ULL ||
            r->kind >= KIRA_MEM_KIND_MAX) {
            return KIRA_BOOT_ERR_INVAL;
        }
        if (r->byte_length > UINT64_MAX - r->phys_base) {
            return KIRA_BOOT_ERR_OVERFLOW;
        }
        if (i > 0u && prev_end > r->phys_base) {
            return KIRA_BOOT_ERR_OVERLAP;
        }
        prev_end = r->phys_base + r->byte_length;
    }

    return KIRA_BOOT_OK;
}

int kira_boot_handoff_init(kira_boot_handoff_t *h,
                           uint64_t hhdm_offset,
                           uint32_t paging_levels,
                           uint32_t boot_slot) {
    if (h == NULL) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (paging_levels != 4u && paging_levels != 5u) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (boot_slot != KIRA_BOOT_SLOT_A && boot_slot != KIRA_BOOT_SLOT_B) {
        return KIRA_BOOT_ERR_INVAL;
    }

    memset(h, 0, sizeof(*h));
    h->magic         = KIRA_BOOT_HANDOFF_MAGIC;
    h->abi_version   = KIRA_BOOT_ABI_VERSION;
    h->struct_size   = (uint32_t)sizeof(kira_boot_handoff_t);
    h->hhdm_offset   = hhdm_offset;
    h->paging_levels = paging_levels;
    h->boot_slot     = boot_slot;
    return KIRA_BOOT_OK;
}

uint32_t kira_boot_map_uefi_mem_type(uint32_t uefi_mem_type) {
    switch (uefi_mem_type) {
        case 1u:  /* EfiLoaderCode */
        case 2u:  /* EfiLoaderData */
        case 3u:  /* EfiBootServicesCode */
        case 4u:  /* EfiBootServicesData */
            return KIRA_MEM_BOOTLOADER_RECLAIM;
        case 7u:  /* EfiConventionalMemory */
            return KIRA_MEM_USABLE;
        case 8u:  /* EfiUnusableMemory */
            return KIRA_MEM_BAD;
        case 9u:  /* EfiACPIReclaimMemory */
            return KIRA_MEM_ACPI_RECLAIM;
        case 10u: /* EfiACPIMemoryNVS */
            return KIRA_MEM_ACPI_NVS;
        default:
            return KIRA_MEM_RESERVED;
    }
}

int kira_boot_add_mem_region(kira_boot_handoff_t *h,
                             uint64_t phys_base,
                             uint64_t byte_length,
                             uint32_t kind,
                             uint32_t flags) {
    if (h == NULL || h->magic != KIRA_BOOT_HANDOFF_MAGIC) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->mem_region_count > KIRA_BOOT_MAX_MEM_REGIONS) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (byte_length == 0ULL ||
        (phys_base & (KIRA_BOOT_PAGE_SIZE - 1ULL)) != 0ULL ||
        (byte_length & (KIRA_BOOT_PAGE_SIZE - 1ULL)) != 0ULL ||
        kind >= KIRA_MEM_KIND_MAX) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (byte_length > UINT64_MAX - phys_base) {
        return KIRA_BOOT_ERR_OVERFLOW;
    }

    const uint64_t new_base = phys_base;
    const uint64_t new_end  = phys_base + byte_length;
    const uint32_t count    = h->mem_region_count;

    /* Pass 1: reject any overlap with a conflicting kind or flags. */
    for (uint32_t i = 0u; i < count; ++i) {
        const kira_mem_region_t *r = &h->mem_regions[i];
        const uint64_t cur_base = r->phys_base;
        const uint64_t cur_end  = r->phys_base + r->byte_length;
        if (cur_base < new_end && new_base < cur_end) {
            if (r->kind != kind || r->flags != flags) {
                return KIRA_BOOT_ERR_OVERLAP;
            }
        }
    }

    /* Pass 2: find contiguous span of same-kind/same-flags adjacent or overlapping regions. */
    uint32_t merge_first = count;
    uint32_t merge_last  = count;
    for (uint32_t i = 0u; i < count; ++i) {
        const kira_mem_region_t *r = &h->mem_regions[i];
        const uint64_t cur_base = r->phys_base;
        const uint64_t cur_end  = r->phys_base + r->byte_length;
        if (r->kind == kind && r->flags == flags &&
            cur_base <= new_end && new_base <= cur_end) {
            if (merge_first == count) {
                merge_first = i;
            }
            merge_last = i + 1u;
        }
    }

    if (merge_first < count) {
        uint64_t merged_base = new_base;
        uint64_t merged_end  = new_end;
        if (h->mem_regions[merge_first].phys_base < merged_base) {
            merged_base = h->mem_regions[merge_first].phys_base;
        }
        const uint64_t last_end = h->mem_regions[merge_last - 1u].phys_base +
                                  h->mem_regions[merge_last - 1u].byte_length;
        if (last_end > merged_end) {
            merged_end = last_end;
        }

        h->mem_regions[merge_first].phys_base   = merged_base;
        h->mem_regions[merge_first].byte_length = merged_end - merged_base;
        h->mem_regions[merge_first].kind        = kind;
        h->mem_regions[merge_first].flags       = flags;

        const uint32_t collapsed = (merge_last - merge_first) - 1u;
        if (collapsed > 0u) {
            const uint32_t tail_count = count - merge_last;
            if (tail_count > 0u) {
                memmove(&h->mem_regions[merge_first + 1u],
                        &h->mem_regions[merge_last],
                        (size_t)tail_count * sizeof(kira_mem_region_t));
            }
            memset(&h->mem_regions[count - collapsed],
                   0,
                   (size_t)collapsed * sizeof(kira_mem_region_t));
            h->mem_region_count = count - collapsed;
        }
        return KIRA_BOOT_OK;
    }

    /* No coalescing possible: insert in sorted order if capacity remains. */
    if (count >= KIRA_BOOT_MAX_MEM_REGIONS) {
        return KIRA_BOOT_ERR_MEMMAP_OVERFLOW;
    }

    uint32_t ins = 0u;
    while (ins < count && h->mem_regions[ins].phys_base < new_base) {
        ++ins;
    }
    if (ins < count) {
        memmove(&h->mem_regions[ins + 1u],
                &h->mem_regions[ins],
                (size_t)(count - ins) * sizeof(kira_mem_region_t));
    }

    h->mem_regions[ins].phys_base   = new_base;
    h->mem_regions[ins].byte_length = byte_length;
    h->mem_regions[ins].kind        = kind;
    h->mem_regions[ins].flags       = flags;
    h->mem_region_count             = count + 1u;
    return KIRA_BOOT_OK;
}

int kira_boot_verify_rsdp(const uint8_t *rsdp_bytes,
                          size_t rsdp_len,
                          kira_acpi_handoff_t *out_acpi) {
    static const char k_rsdp_sig[8] = {'R', 'S', 'D', ' ', 'P', 'T', 'R', ' '};

    if (rsdp_bytes == NULL || rsdp_len < 20u) {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }
    if (memcmp(rsdp_bytes, k_rsdp_sig, 8u) != 0) {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }
    /* Mandatory ACPI 1.0 20-byte checksum */
    if (acpi_byte_checksum(rsdp_bytes, 20u) != 0u) {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }

    const uint8_t revision   = rsdp_bytes[15];
    const uint32_t rsdt_phys = read_le32(rsdp_bytes + 16);
    uint64_t xsdt_phys       = 0ULL;
    uint32_t ext_len         = 20u;

    if (revision == 0u) {
        if (rsdt_phys == 0u) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
    } else if (revision >= 2u) {
        if (rsdp_len < 36u) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
        ext_len = read_le32(rsdp_bytes + 20);
        if (ext_len < 36u || ext_len > rsdp_len || ext_len > 4096u) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
        /* Mandatory ACPI 2.0+ full extended checksum */
        if (acpi_byte_checksum(rsdp_bytes, ext_len) != 0u) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
        xsdt_phys = read_le64(rsdp_bytes + 24);
        if (xsdt_phys == 0ULL && rsdt_phys == 0u) {
            return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
        }
    } else {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }

    if (out_acpi != NULL) {
        memset(out_acpi, 0, sizeof(*out_acpi));
        out_acpi->rsdt_phys = (uint64_t)rsdt_phys;
        out_acpi->xsdt_phys = xsdt_phys;
        out_acpi->revision  = (uint32_t)revision;
        out_acpi->length    = ext_len;
        out_acpi->verified  = 1u;
        memcpy(out_acpi->oem_id, rsdp_bytes + 9, 6u);
        out_acpi->oem_id[6] = '\0';
        out_acpi->oem_id[7] = '\0';
    }

    return KIRA_BOOT_OK;
}

int kira_boot_set_acpi_rsdp(kira_boot_handoff_t *h,
                            uint64_t rsdp_phys,
                            const uint8_t *rsdp_bytes,
                            size_t rsdp_len) {
    if (h == NULL || h->magic != KIRA_BOOT_HANDOFF_MAGIC) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (rsdp_phys == 0ULL) {
        return KIRA_BOOT_ERR_ACPI_BAD_RSDP;
    }

    kira_acpi_handoff_t verified;
    int rc = kira_boot_verify_rsdp(rsdp_bytes, rsdp_len, &verified);
    if (rc != KIRA_BOOT_OK) {
        return rc;
    }

    verified.rsdp_phys = rsdp_phys;
    h->acpi            = verified;
    return KIRA_BOOT_OK;
}

int kira_boot_set_verified_state(kira_boot_handoff_t *h,
                                 const kira_verified_boot_state_t *state) {
    if (h == NULL || h->magic != KIRA_BOOT_HANDOFF_MAGIC || state == NULL) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (state->rollback_index < state->tpm_nv_floor) {
        return KIRA_BOOT_ERR_ROLLBACK_BLOCKED;
    }

    h->verified_boot          = *state;
    h->verified_boot.reserved = 0u;
    return KIRA_BOOT_OK;
}

int kira_boot_set_cmdline(kira_boot_handoff_t *h, const char *cmdline) {
    if (h == NULL || h->magic != KIRA_BOOT_HANDOFF_MAGIC || cmdline == NULL) {
        return KIRA_BOOT_ERR_INVAL;
    }

    size_t len = 0u;
    while (len < KIRA_BOOT_CMDLINE_MAX && cmdline[len] != '\0') {
        ++len;
    }
    if (len >= KIRA_BOOT_CMDLINE_MAX) {
        return KIRA_BOOT_ERR_INVAL;
    }

    memset(h->cmdline, 0, sizeof(h->cmdline));
    if (len > 0u) {
        memcpy(h->cmdline, cmdline, len);
    }
    h->cmdline_len = (uint32_t)len;
    return KIRA_BOOT_OK;
}

uint64_t kira_boot_crc64(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint64_t crc         = 0xFFFFFFFFFFFFFFFFULL;

    if (bytes == NULL && len > 0u) {
        return 0ULL;
    }

    for (size_t i = 0u; i < len; ++i) {
        crc ^= (uint64_t)bytes[i];
        for (unsigned bit = 0u; bit < 8u; ++bit) {
            uint64_t mask = (uint64_t)(-(int64_t)(crc & 1ULL));
            crc           = (crc >> 1) ^ (0xC96C5795D7870F42ULL & mask);
        }
    }
    return crc ^ 0xFFFFFFFFFFFFFFFFULL;
}

int kira_boot_handoff_finalize(kira_boot_handoff_t *h) {
    int rc = validate_invariants(h);
    if (rc != KIRA_BOOT_OK) {
        return rc;
    }
    h->handoff_crc64 = kira_boot_crc64(h, offsetof(kira_boot_handoff_t, handoff_crc64));
    return KIRA_BOOT_OK;
}

int kira_boot_handoff_validate(const kira_boot_handoff_t *h) {
    if (h == NULL) {
        return KIRA_BOOT_ERR_INVAL;
    }
    if (h->magic != KIRA_BOOT_HANDOFF_MAGIC ||
        h->abi_version != KIRA_BOOT_ABI_VERSION ||
        h->struct_size != (uint32_t)sizeof(kira_boot_handoff_t)) {
        return KIRA_BOOT_ERR_INVAL;
    }

    const uint64_t expected_crc =
        kira_boot_crc64(h, offsetof(kira_boot_handoff_t, handoff_crc64));
    if (h->handoff_crc64 != expected_crc) {
        return KIRA_BOOT_ERR_CRC_MISMATCH;
    }

    return validate_invariants(h);
}

int kira_boot_handoff_selftest(void) {
    kira_boot_handoff_t h;
    if (kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) != KIRA_BOOT_OK) {
        return -1;
    }

    /* Out-of-order insertion + coalescing */
    if (kira_boot_add_mem_region(&h, 0x200000ULL, 0x100000ULL, KIRA_MEM_USABLE, 0u) != KIRA_BOOT_OK ||
        kira_boot_add_mem_region(&h, 0x100000ULL, 0x100000ULL, KIRA_MEM_USABLE, 0u) != KIRA_BOOT_OK ||
        h.mem_region_count != 1u ||
        h.mem_regions[0].phys_base != 0x100000ULL ||
        h.mem_regions[0].byte_length != 0x200000ULL) {
        return -2;
    }

    /* Conflicting overlap and uint64 overflow rejection */
    if (kira_boot_add_mem_region(&h, 0x180000ULL, 0x10000ULL, KIRA_MEM_RESERVED, 0u) !=
            KIRA_BOOT_ERR_OVERLAP ||
        kira_boot_add_mem_region(&h, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL, KIRA_MEM_USABLE, 0u) !=
            KIRA_BOOT_ERR_OVERFLOW) {
        return -3;
    }

    /* Valid ACPI v2 RSDP */
    uint8_t rsdp[36];
    memset(rsdp, 0, sizeof(rsdp));
    memcpy(rsdp, "RSD PTR ", 8u);
    memcpy(rsdp + 9, "KIRAOS", 6u);
    rsdp[15] = 2u;
    rsdp[20] = 36u;
    rsdp[24] = 0x00u;
    rsdp[25] = 0x10u;
    rsdp[26] = 0x00u;
    rsdp[27] = 0x10u; /* xsdt_phys = 0x10001000 */
    rsdp[8]  = (uint8_t)(0u - acpi_byte_checksum(rsdp, 20u));
    rsdp[32] = (uint8_t)(0u - acpi_byte_checksum(rsdp, 36u));

    if (kira_boot_set_acpi_rsdp(&h, 0x000E0000ULL, rsdp, sizeof(rsdp)) != KIRA_BOOT_OK) {
        return -4;
    }

    /* Anti-rollback enforcement */
    kira_verified_boot_state_t vb;
    memset(&vb, 0, sizeof(vb));
    vb.rollback_index      = 4u;
    vb.tpm_nv_floor        = 5u;
    vb.secure_boot_enabled = 1u;
    if (kira_boot_set_verified_state(&h, &vb) != KIRA_BOOT_ERR_ROLLBACK_BLOCKED) {
        return -5;
    }
    vb.rollback_index = 5u;
    if (kira_boot_set_verified_state(&h, &vb) != KIRA_BOOT_OK) {
        return -6;
    }

    if (kira_boot_set_cmdline(&h, "root=PARTUUID=kira-a ro quiet") != KIRA_BOOT_OK) {
        return -7;
    }
    if (kira_boot_handoff_finalize(&h) != KIRA_BOOT_OK) {
        return -8;
    }
    if (kira_boot_handoff_validate(&h) != KIRA_BOOT_OK) {
        return -9;
    }

    /* CRC64 tamper detection */
    h.cmdline[0] ^= 0x01;
    if (kira_boot_handoff_validate(&h) != KIRA_BOOT_ERR_CRC_MISMATCH) {
        return -10;
    }

    return KIRA_BOOT_OK;
}
