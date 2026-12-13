#ifndef KIRA_ABI_CONTRACT_H
#define KIRA_ABI_CONTRACT_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ABICONT_MAGIC     "KIRACNT1"
#define KIRA_ABICONT_NOTE_TYPE 0x4B495241U

#define KIRA_ABI_FLAG_BIND_NOW       (1U << 0)
#define KIRA_ABI_FLAG_CET_IBT        (1U << 1)
#define KIRA_ABI_FLAG_CET_SHSTK      (1U << 2)
#define KIRA_ABI_FLAG_STACK_CLASH    (1U << 3)
#define KIRA_ABI_FLAG_AUTO_ZERO_INIT (1U << 4)
#define KIRA_ABI_FLAG_GC_SECTIONS    (1U << 5)

typedef struct {
    char     magic[8];
    char     binary_id[16];
    uint32_t contract_ver;
    uint32_t hardening_flags;
    uint32_t max_elf_bytes;
    uint32_t max_bss_bytes;
    uint32_t max_und_dynsyms;
    uint8_t  reserved[84];
} kira_abi_contract_t;

_Static_assert(sizeof(kira_abi_contract_t) == 128U, "128B ABI contract");

static inline int kira_abi_contract_validate(const kira_abi_contract_t *c,
                                             uint32_t actual_elf_bytes,
                                             uint32_t actual_bss_bytes,
                                             uint32_t actual_und_dynsyms) {
    if (!c || memcmp(c->magic, KIRA_ABICONT_MAGIC, 8U) != 0) {
        return -EINVAL;
    }

    if ((c->hardening_flags & KIRA_ABI_FLAG_BIND_NOW) == 0U) {
        return -EPERM;
    }

    if (actual_elf_bytes > c->max_elf_bytes ||
        actual_bss_bytes > c->max_bss_bytes ||
        actual_und_dynsyms > c->max_und_dynsyms) {
        return -E2BIG;
    }

    return 0;
}

static inline int kira_abi_contract_w32_selftest(void) {
    kira_abi_contract_t valid;
    memset(&valid, 0, sizeof(valid));
    memcpy(valid.magic, KIRA_ABICONT_MAGIC, 8U);
    memcpy(valid.binary_id, "kira-run", 8U);
    valid.contract_ver    = 1U;
    valid.hardening_flags = KIRA_ABI_FLAG_BIND_NOW |
                            KIRA_ABI_FLAG_CET_IBT |
                            KIRA_ABI_FLAG_CET_SHSTK |
                            KIRA_ABI_FLAG_STACK_CLASH |
                            KIRA_ABI_FLAG_AUTO_ZERO_INIT |
                            KIRA_ABI_FLAG_GC_SECTIONS;
    valid.max_elf_bytes   = 1048576U;
    valid.max_bss_bytes   = 65536U;
    valid.max_und_dynsyms = 256U;

    /* 1. Valid contract passes */
    if (kira_abi_contract_validate(&valid, 524288U, 16384U, 64U) != 0) {
        return -1;
    }

    /* 2. NULL contract fails */
    if (kira_abi_contract_validate(NULL, 0U, 0U, 0U) != -EINVAL) {
        return -2;
    }

    /* 3. Bad magic fails */
    kira_abi_contract_t bad_magic = valid;
    bad_magic.magic[0] = 'X';
    if (kira_abi_contract_validate(&bad_magic, 524288U, 16384U, 64U) != -EINVAL) {
        return -3;
    }

    /* 4. Missing BIND_NOW fails */
    kira_abi_contract_t no_bind_now = valid;
    no_bind_now.hardening_flags &= ~KIRA_ABI_FLAG_BIND_NOW;
    if (kira_abi_contract_validate(&no_bind_now, 524288U, 16384U, 64U) != -EPERM) {
        return -4;
    }

    /* 5. Exceeded ELF byte budget fails */
    if (kira_abi_contract_validate(&valid, valid.max_elf_bytes + 1U, 16384U, 64U) != -E2BIG) {
        return -5;
    }

    /* 6. Exceeded BSS byte budget fails */
    if (kira_abi_contract_validate(&valid, 524288U, valid.max_bss_bytes + 1U, 64U) != -E2BIG) {
        return -6;
    }

    /* 7. Exceeded undefined dynsym budget fails */
    if (kira_abi_contract_validate(&valid, 524288U, 16384U, valid.max_und_dynsyms + 1U) != -E2BIG) {
        return -7;
    }

    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ABI_CONTRACT_H */
