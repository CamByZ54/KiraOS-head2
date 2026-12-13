#ifndef KIRA_KERNEL_BOOTINFO_H
#define KIRA_KERNEL_BOOTINFO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Matches include/kira_boot_handoff.h KIRA_BOOT_HANDOFF_MAGIC ("KIRABOOT") */
#define KIRA_BOOTINFO_MAGIC          0x544F4F424152494BULL
#define KIRA_BOOTINFO_ABI_VERSION    1U
#define KIRA_BOOTINFO_MAX_MEM_REGIONS 32U

/* Memory map region types */
#define KIRA_MEM_USABLE              1U
#define KIRA_MEM_RESERVED            2U
#define KIRA_MEM_ACPI_RECLAIMABLE    3U
#define KIRA_MEM_KERNEL_AND_MODULES  4U
#define KIRA_MEM_FRAMEBUFFER         5U

/* Boot flags */
#define KIRA_BOOT_FLAG_UEFI          (1U << 0)
#define KIRA_BOOT_FLAG_SECURE_BOOT   (1U << 1)
#define KIRA_BOOT_FLAG_SERIAL_COM1   (1U << 2)
#define KIRA_BOOT_FLAG_HUGEPAGE_2M   (1U << 3)

typedef struct {
    uint64_t base_addr;
    uint64_t length;
    uint32_t type;
    uint32_t reserved;
} kira_mem_region_t;

typedef struct {
    uint64_t phys_addr;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t bpp;
} kira_fb_info_t;

/* Fixed-size pointer-free kernel boot handoff block (192 bytes) */
typedef struct {
    uint64_t magic;
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t flags;
    uint32_t region_count;
    uint64_t regions_phys_addr;
    uint64_t kernel_phys_base;
    uint64_t kernel_virt_base;
    uint64_t kernel_size_bytes;
    uint64_t acpi_rsdp_phys;
    uint64_t total_usable_bytes;
    kira_fb_info_t fb;
    uint8_t  cmdline[88];
    uint32_t checksum_crc32;
    uint32_t reserved0;
} kira_bootinfo_t;

_Static_assert(sizeof(kira_bootinfo_t) == 192U, "kira_bootinfo_t must be 192 bytes");

/* Validation error codes */
#define KIRA_BOOT_OK                 0
#define KIRA_BOOT_ERR_NULL          -1
#define KIRA_BOOT_ERR_MAGIC         -2
#define KIRA_BOOT_ERR_VERSION       -3
#define KIRA_BOOT_ERR_SIZE          -4
#define KIRA_BOOT_ERR_REGIONS       -5
#define KIRA_BOOT_ERR_ALIGNMENT     -6

int kira_bootinfo_validate(const kira_bootinfo_t *info);

/* GDT, TSS, and COM1 16550A serial interface */
#define KIRA_GDT_KERNEL_CODE_SEL    0x08U
#define KIRA_GDT_KERNEL_DATA_SEL    0x10U
#define KIRA_GDT_USER_DATA_SEL      0x1BU
#define KIRA_GDT_USER_CODE_SEL      0x23U
#define KIRA_GDT_TSS_SEL            0x28U

typedef struct __attribute__((packed)) {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist1;
    uint64_t ist2;
    uint64_t ist3;
    uint64_t ist4;
    uint64_t ist5;
    uint64_t ist6;
    uint64_t ist7;
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} kira_tss64_t;

_Static_assert(sizeof(kira_tss64_t) == 104U, "x86-64 TSS must be 104 bytes");

void kira_gdt_init(uint64_t kernel_rsp0, uint64_t ist1_df_stack);
const kira_tss64_t *kira_gdt_get_tss(void);

void kira_serial_init(void);
void kira_serial_putc(char c);
void kira_serial_puts(const char *s);
void kira_serial_put_hex(uint64_t val);

#ifdef KIRA_KERNEL_HOST_TEST
size_t kira_serial_test_read(char *out, size_t max_len);
void kira_serial_test_reset(void);
#endif

#endif /* KIRA_KERNEL_BOOTINFO_H */
