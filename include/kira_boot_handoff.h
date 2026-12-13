#ifndef KIRA_BOOT_HANDOFF_H
#define KIRA_BOOT_HANDOFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ASCII "KIRABOOT" in little-endian byte order */
#define KIRA_BOOT_HANDOFF_MAGIC       0x544F4F424152494BULL
#define KIRA_BOOT_ABI_VERSION         1u
#define KIRA_BOOT_PAGE_SIZE           4096ULL
#define KIRA_BOOT_MAX_MEM_REGIONS     256u
#define KIRA_BOOT_CMDLINE_MAX         512u
#define KIRA_BOOT_DIGEST_LEN          32u
#define KIRA_BOOT_ACPI_OEM_ID_LEN     8u

#define KIRA_BOOT_SLOT_A              0u
#define KIRA_BOOT_SLOT_B              1u

/* Status and error codes */
#define KIRA_BOOT_OK                  0
#define KIRA_BOOT_ERR_INVAL          -1
#define KIRA_BOOT_ERR_OVERFLOW       -2
#define KIRA_BOOT_ERR_OVERLAP        -3
#define KIRA_BOOT_ERR_MEMMAP_OVERFLOW -4
#define KIRA_BOOT_ERR_ACPI_BAD_RSDP  -5
#define KIRA_BOOT_ERR_ROLLBACK_BLOCKED -6
#define KIRA_BOOT_ERR_CRC_MISMATCH   -7

/* Normalized physical memory region classes (8 classes) */
typedef enum kira_mem_kind {
    KIRA_MEM_USABLE               = 0u,
    KIRA_MEM_RESERVED             = 1u,
    KIRA_MEM_ACPI_RECLAIM         = 2u,
    KIRA_MEM_ACPI_NVS             = 3u,
    KIRA_MEM_BAD                  = 4u,
    KIRA_MEM_BOOTLOADER_RECLAIM   = 5u,
    KIRA_MEM_KERNEL_AND_MODULES   = 6u,
    KIRA_MEM_FRAMEBUFFER          = 7u,
    KIRA_MEM_KIND_MAX             = 8u
} kira_mem_kind_t;

/* Pointer-free physical memory descriptor (24 bytes, naturally aligned) */
typedef struct kira_mem_region {
    uint64_t phys_base;
    uint64_t byte_length;
    uint32_t kind;
    uint32_t flags;
} kira_mem_region_t;

/* Pointer-free verified ACPI RSDP handoff metadata */
typedef struct kira_acpi_handoff {
    uint64_t rsdp_phys;
    uint64_t rsdt_phys;
    uint64_t xsdt_phys;
    uint32_t revision;
    uint32_t length;
    uint32_t verified;
    uint32_t reserved;
    char     oem_id[KIRA_BOOT_ACPI_OEM_ID_LEN];
} kira_acpi_handoff_t;

/* Pointer-free verified boot & TPM 2.0 anti-rollback state */
typedef struct kira_verified_boot_state {
    uint64_t rollback_index;
    uint64_t tpm_nv_floor;
    uint32_t pcr_mask;
    uint32_t secure_boot_enabled;
    uint32_t measured_boot_active;
    uint32_t reserved;
    uint8_t  kernel_digest[KIRA_BOOT_DIGEST_LEN];
    uint8_t  initramfs_digest[KIRA_BOOT_DIGEST_LEN];
} kira_verified_boot_state_t;

/*
 * Pointer-free, position-independent UEFI/ACPI boot handoff block.
 * Contains zero pointers so it remains valid across identity-map to
 * higher-half kernel transitions without pointer fixups.
 */
typedef struct kira_boot_handoff {
    uint64_t                   magic;
    uint32_t                   abi_version;
    uint32_t                   struct_size;
    uint64_t                   hhdm_offset;
    uint32_t                   paging_levels; /* 4 (PML4) or 5 (PML5) */
    uint32_t                   boot_slot;     /* KIRA_BOOT_SLOT_A or B */
    kira_acpi_handoff_t        acpi;
    kira_verified_boot_state_t verified_boot;
    uint32_t                   mem_region_count;
    uint32_t                   cmdline_len;
    kira_mem_region_t          mem_regions[KIRA_BOOT_MAX_MEM_REGIONS];
    char                       cmdline[KIRA_BOOT_CMDLINE_MAX];
    uint64_t                   handoff_crc64;
} kira_boot_handoff_t;

/*
 * Initialize a caller-owned handoff block with magic, ABI version, size,
 * HHDM offset, paging levels (4 or 5), and A/B boot slot.
 */
int kira_boot_handoff_init(kira_boot_handoff_t *h,
                           uint64_t hhdm_offset,
                           uint32_t paging_levels,
                           uint32_t boot_slot);

/*
 * Normalize a standard UEFI EFI_MEMORY_TYPE (0..14) into one of the 8
 * kira_mem_kind_t classes. Unknown types map conservatively to KIRA_MEM_RESERVED.
 */
uint32_t kira_boot_map_uefi_mem_type(uint32_t uefi_mem_type);

/*
 * Insert a 4 KiB-aligned physical memory region into the sorted, coalesced
 * handoff memory map. Rejects unaligned or zero-length ranges, uint64
 * end-address overflow, conflicting overlaps, and capacity overflow (>256).
 */
int kira_boot_add_mem_region(kira_boot_handoff_t *h,
                             uint64_t phys_base,
                             uint64_t byte_length,
                             uint32_t kind,
                             uint32_t flags);

/*
 * Verify an ACPI v1 (20-byte) or v2+ (extended) RSDP buffer.
 * Enforces "RSD PTR " signature, v1 20-byte checksum, and (for revision >= 2)
 * extended length and full extended checksum.
 */
int kira_boot_verify_rsdp(const uint8_t *rsdp_bytes,
                          size_t rsdp_len,
                          kira_acpi_handoff_t *out_acpi);

/*
 * Verify and record an ACPI RSDP into the handoff block.
 */
int kira_boot_set_acpi_rsdp(kira_boot_handoff_t *h,
                            uint64_t rsdp_phys,
                            const uint8_t *rsdp_bytes,
                            size_t rsdp_len);

/*
 * Record verified boot & TPM 2.0 anti-rollback state.
 * Fails closed with KIRA_BOOT_ERR_ROLLBACK_BLOCKED if
 * state->rollback_index < state->tpm_nv_floor.
 */
int kira_boot_set_verified_state(kira_boot_handoff_t *h,
                                 const kira_verified_boot_state_t *state);

/*
 * Copy a NUL-terminated kernel command line into the bounded cmdline[512]
 * buffer. Rejects strings >= 512 bytes instead of silently truncating.
 */
int kira_boot_set_cmdline(kira_boot_handoff_t *h, const char *cmdline);

/*
 * Compute CRC-64-XZ over an arbitrary byte buffer.
 */
uint64_t kira_boot_crc64(const void *data, size_t len);

/*
 * Verify all invariants and seal h->handoff_crc64 prior to kernel entry.
 */
int kira_boot_handoff_finalize(kira_boot_handoff_t *h);

/*
 * Validate magic, ABI version, struct size, CRC64 integrity, ACPI state,
 * anti-rollback policy, memory map ordering/non-overlap, and cmdline bounds.
 */
int kira_boot_handoff_validate(const kira_boot_handoff_t *h);

/*
 * Built-in self-test using stack-allocated structs (0 B static .bss).
 * Returns KIRA_BOOT_OK (0) on success, negative error code on failure.
 */
int kira_boot_handoff_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BOOT_HANDOFF_H */
