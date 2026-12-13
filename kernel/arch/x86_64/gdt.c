/*
 * KiraOS x86-64 Bootinfo Validation, 7-Slot GDT/TSS, and COM1 16550A Serial
 */

#include "kira_bootinfo.h"

#define COM1_PORT 0x3F8U

/* 7-slot GDT: null, kcode, kdata, udata, ucode, tss_low, tss_high */
static uint64_t g_gdt[7];
static kira_tss64_t g_tss;

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint64_t base;
} kira_gdtr_t;

int kira_bootinfo_validate(const kira_bootinfo_t *info) {
    if (info == NULL) {
        return KIRA_BOOT_ERR_NULL;
    }
    if (info->magic != KIRA_BOOTINFO_MAGIC) {
        return KIRA_BOOT_ERR_MAGIC;
    }
    if (info->abi_version != KIRA_BOOTINFO_ABI_VERSION) {
        return KIRA_BOOT_ERR_VERSION;
    }
    if (info->struct_size != (uint32_t)sizeof(kira_bootinfo_t)) {
        return KIRA_BOOT_ERR_SIZE;
    }
    if (info->region_count == 0U || info->region_count > KIRA_BOOTINFO_MAX_MEM_REGIONS) {
        return KIRA_BOOT_ERR_REGIONS;
    }
    if ((info->kernel_phys_base & 0xFFFULL) != 0ULL ||
        (info->kernel_virt_base & 0xFFFULL) != 0ULL) {
        return KIRA_BOOT_ERR_ALIGNMENT;
    }
    return KIRA_BOOT_OK;
}

static void write_tss_descriptor(uint64_t tss_addr, uint32_t tss_limit) {
    uint64_t low = 0ULL;
    low |= (uint64_t)(tss_limit & 0xFFFFU);
    low |= (tss_addr & 0xFFFFFFULL) << 16;
    low |= (uint64_t)0x89U << 40; /* Present, 64-bit available TSS */
    low |= (uint64_t)((tss_limit >> 16) & 0x0FU) << 48;
    low |= ((tss_addr >> 24) & 0xFFULL) << 56;

    uint64_t high = (tss_addr >> 32) & 0xFFFFFFFFULL;

    g_gdt[5] = low;
    g_gdt[6] = high;
}

void kira_gdt_init(uint64_t kernel_rsp0, uint64_t ist1_df_stack) {
    uint8_t *tss_bytes = (uint8_t *)&g_tss;
    for (size_t i = 0; i < sizeof(g_tss); i++) {
        tss_bytes[i] = 0U;
    }
    g_tss.rsp0 = kernel_rsp0;
    g_tss.ist1 = ist1_df_stack;
    g_tss.iomap_base = (uint16_t)sizeof(kira_tss64_t);

    g_gdt[0] = 0x0000000000000000ULL; /* Null */
    g_gdt[1] = 0x00AF9A000000FFFFULL; /* Kernel 64-bit code (0x08) */
    g_gdt[2] = 0x00AF92000000FFFFULL; /* Kernel data (0x10) */
    g_gdt[3] = 0x00AFF2000000FFFFULL; /* User data (0x18 | 3 = 0x1B) */
    g_gdt[4] = 0x00AFFA000000FFFFULL; /* User 64-bit code (0x20 | 3 = 0x23) */
    write_tss_descriptor((uint64_t)(uintptr_t)&g_tss, (uint32_t)(sizeof(kira_tss64_t) - 1U));

#ifndef KIRA_KERNEL_HOST_TEST
    kira_gdtr_t gdtr;
    gdtr.limit = (uint16_t)(sizeof(g_gdt) - 1U);
    gdtr.base = (uint64_t)(uintptr_t)&g_gdt[0];

    __asm__ volatile ("lgdt %0" : : "m"(gdtr) : "memory");
    __asm__ volatile (
        "pushq $0x08\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "lretq\n\t"
        "1:\n\t"
        "movw $0x10, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%fs\n\t"
        "movw %%ax, %%gs\n\t"
        "movw %%ax, %%ss\n\t"
        : : : "rax", "memory"
    );
    uint16_t tss_sel = KIRA_GDT_TSS_SEL;
    __asm__ volatile ("ltr %0" : : "r"(tss_sel) : "memory");
#endif
}

const kira_tss64_t *kira_gdt_get_tss(void) {
    return &g_tss;
}

#ifdef KIRA_KERNEL_HOST_TEST

#define SERIAL_TEST_BUF_CAP 2048U
static char g_serial_test_buf[SERIAL_TEST_BUF_CAP];
static size_t g_serial_test_len = 0U;

void kira_serial_test_reset(void) {
    g_serial_test_len = 0U;
    g_serial_test_buf[0] = '\0';
}

size_t kira_serial_test_read(char *out, size_t max_len) {
    if (out == NULL || max_len == 0U) {
        return 0U;
    }
    size_t n = g_serial_test_len;
    if (n >= max_len) {
        n = max_len - 1U;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = g_serial_test_buf[i];
    }
    out[n] = '\0';
    return n;
}

void kira_serial_init(void) {
    kira_serial_test_reset();
}

void kira_serial_putc(char c) {
    if (g_serial_test_len + 1U < SERIAL_TEST_BUF_CAP) {
        g_serial_test_buf[g_serial_test_len++] = c;
        g_serial_test_buf[g_serial_test_len] = '\0';
    }
}

#else

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

void kira_serial_init(void) {
    outb((uint16_t)(COM1_PORT + 1U), 0x00U); /* Disable interrupts */
    outb((uint16_t)(COM1_PORT + 3U), 0x80U); /* Enable DLAB */
    outb((uint16_t)(COM1_PORT + 0U), 0x03U); /* 38400 baud divisor low */
    outb((uint16_t)(COM1_PORT + 1U), 0x00U); /* divisor high */
    outb((uint16_t)(COM1_PORT + 3U), 0x03U); /* 8N1 */
    outb((uint16_t)(COM1_PORT + 2U), 0xC7U); /* Enable FIFO */
    outb((uint16_t)(COM1_PORT + 4U), 0x0BU); /* IRQs enabled, RTS/DSR set */
}

void kira_serial_putc(char c) {
    for (uint32_t spin = 0; spin < 100000U; spin++) {
        if ((inb((uint16_t)(COM1_PORT + 5U)) & 0x20U) != 0U) {
            break;
        }
    }
    outb((uint16_t)COM1_PORT, (uint8_t)c);
}

#endif /* KIRA_KERNEL_HOST_TEST */

void kira_serial_puts(const char *s) {
    if (s == NULL) {
        return;
    }
    while (*s != '\0') {
        if (*s == '\n') {
            kira_serial_putc('\r');
        }
        kira_serial_putc(*s++);
    }
}

void kira_serial_put_hex(uint64_t val) {
    static const char hex[] = "0123456789ABCDEF";
    kira_serial_puts("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        kira_serial_putc(hex[(val >> (unsigned int)shift) & 0xFU]);
    }
}
