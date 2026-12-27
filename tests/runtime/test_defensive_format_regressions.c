/*
 * KiraOS Defensive Format Parser Regression Harness
 *
 * Replayable pure ISO C11 regression suite covering:
 *   1. Boundary and truncated-header rejections (ELF64, PE32+, Mach-O 64/Fat,
 *      APK/ZIP, IPA/ZIP).
 *   2. Path traversal and smuggling rejections (APK entry paths, package IDs,
 *      IPA entry paths, Payload bundle paths, CFBundleExecutable values).
 *   3. Integer-overflow and wraparound rejections across offsets, sizes, table
 *      counts, RVA translation, signing blocks, and ZIP Central Directory bounds.
 *
 * Keeps stack frames well below 64 KiB by placing parser result structs in
 * static storage. Compiles cleanly under:
 *   -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kira_apk.h"
#include "kira_elf.h"
#include "kira_ipa.h"
#include "kira_macho.h"
#include "kira_pe.h"

/* Static result structs keep stack usage far below 64 KiB. */
static kira_elf_info_t        g_elf_info;
static kira_elf_16k_report_t  g_elf_16k;
static kira_pe_info_t         g_pe_info;
static kira_pe_security_t     g_pe_sec;
static kira_pe_map_plan_t     g_pe_plan;
static kira_macho_fat_index_t g_macho_idx;
static kira_macho_slice_t     g_macho_slice;
static kira_ipa_info_t        g_ipa_info;
static kira_ipa_macho_info_t  g_ipa_macho;

static uint64_t g_checks = 0U;

#define REG_CHECK(cond)                                                        \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                           \
        }                                                                      \
        g_checks++;                                                            \
    } while (0)

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void wr_be64(uint8_t *p, uint64_t v) {
    wr_be32(p, (uint32_t)(v >> 32));
    wr_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

/* -------------------------------------------------------------------------- */
/* Minimal valid seed builders                                                */
/* -------------------------------------------------------------------------- */

static size_t build_seed_elf64(uint8_t *buf, size_t cap) {
    const size_t total = 256U;
    REG_CHECK(cap >= total);
    memset(buf, 0, total);
    buf[0] = 0x7FU;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = KIRA_ELF_CLASS64;
    buf[5] = KIRA_ELF_DATA2LSB;
    buf[6] = KIRA_ELF_EV_CURRENT;
    wr_le16(buf + 16, KIRA_ELF_ET_DYN);
    wr_le16(buf + 18, KIRA_ELF_EM_X86_64);
    wr_le32(buf + 20, KIRA_ELF_EV_CURRENT);
    wr_le64(buf + 24, 0x1000ULL);
    wr_le64(buf + 32, KIRA_ELF_EHDR_SIZE);
    wr_le16(buf + 52, KIRA_ELF_EHDR_SIZE);
    wr_le16(buf + 54, KIRA_ELF_PHDR_SIZE);
    wr_le16(buf + 56, 1U);
    wr_le16(buf + 58, KIRA_ELF_SHDR_SIZE);
    wr_le16(buf + 60, 0U);

    uint8_t *p0 = buf + KIRA_ELF_EHDR_SIZE;
    wr_le32(p0 + 0, KIRA_ELF_PT_LOAD);
    wr_le32(p0 + 4, KIRA_ELF_PF_R | KIRA_ELF_PF_X);
    wr_le64(p0 + 8, 0ULL);
    wr_le64(p0 + 16, 0ULL);
    wr_le64(p0 + 24, 0ULL);
    wr_le64(p0 + 32, 192ULL);
    wr_le64(p0 + 40, 192ULL);
    wr_le64(p0 + 48, 0x4000ULL);
    return total;
}

static size_t build_seed_pe32plus(uint8_t *buf, size_t cap) {
    const size_t total = 1024U;
    REG_CHECK(cap >= total);
    memset(buf, 0, total);
    wr_le16(buf + 0, KIRA_PE_DOS_MAGIC);
    wr_le32(buf + 0x3C, 0x80U);

    size_t pe = 0x80U;
    wr_le32(buf + pe, KIRA_PE_NT_SIGNATURE);
    size_t coff = pe + 4U;
    wr_le16(buf + coff + 0, KIRA_PE_MACHINE_AMD64);
    wr_le16(buf + coff + 2, 1U);
    wr_le16(buf + coff + 16, 240U);
    wr_le16(buf + coff + 18,
            KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE);

    size_t opt = coff + 20U;
    wr_le16(buf + opt + 0, KIRA_PE_MAGIC_PE32_PLUS);
    wr_le32(buf + opt + 16, 0x1000U);
    wr_le32(buf + opt + 20, 0x1000U);
    wr_le64(buf + opt + 24, 0x0000000140000000ULL);
    wr_le32(buf + opt + 32, 0x1000U);
    wr_le32(buf + opt + 36, 0x200U);
    wr_le32(buf + opt + 56, 0x2000U);
    wr_le32(buf + opt + 60, 0x200U);
    wr_le16(buf + opt + 68, KIRA_PE_SUBSYS_WINDOWS_CUI);
    wr_le16(buf + opt + 70,
            KIRA_PE_DLLCHAR_NX_COMPAT | KIRA_PE_DLLCHAR_DYNAMIC_BASE);
    wr_le32(buf + opt + 108, 16U);

    size_t sec = opt + 240U;
    memcpy(buf + sec, ".text", 5U);
    wr_le32(buf + sec + 8, 0x100U);
    wr_le32(buf + sec + 12, 0x1000U);
    wr_le32(buf + sec + 16, 0x200U);
    wr_le32(buf + sec + 20, 0x200U);
    wr_le32(buf + sec + 36,
            KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ |
                KIRA_PE_SCN_MEM_EXECUTE);
    return total;
}

static size_t build_seed_macho64(uint8_t *buf, size_t cap) {
    const size_t total = 256U;
    REG_CHECK(cap >= total);
    memset(buf, 0, total);
    wr_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(buf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(buf + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    wr_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    wr_le32(buf + 16, 1U);
    wr_le32(buf + 20, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
    wr_le32(buf + 24, KIRA_MACHO_MH_PIE);

    uint8_t *lc = buf + KIRA_MACHO_HEADER64_SIZE;
    wr_le32(lc + 0, KIRA_MACHO_LC_SEGMENT_64);
    wr_le32(lc + 4, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
    memcpy(lc + 8, "__TEXT", 6U);
    wr_le64(lc + 24, 0x100000000ULL);
    wr_le64(lc + 32, 0x4000ULL);
    wr_le64(lc + 40, 0ULL);
    wr_le64(lc + 48, total);
    wr_le32(lc + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(lc + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(lc + 64, 0U);
    return total;
}

/* -------------------------------------------------------------------------- */
/* 1. ELF64 boundary, truncation & integer-overflow regressions               */
/* -------------------------------------------------------------------------- */

static void test_elf64_defensive_regressions(void) {
    uint8_t buf[256];
    size_t seed_len = build_seed_elf64(buf, sizeof(buf));
    REG_CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_OK);

    /* NULL argument rejections */
    REG_CHECK(kira_elf_parse(NULL, 64U, &g_elf_info) == KIRA_ELF_ERR_ARGS);
    REG_CHECK(kira_elf_parse(buf, seed_len, NULL) == KIRA_ELF_ERR_ARGS);
    REG_CHECK(kira_elf_check_16k_compat_buf(NULL, 64U, &g_elf_16k) < 0);

    /* Truncated header byte-by-byte: 0 .. 63 */
    for (size_t n = 0U; n < KIRA_ELF_EHDR_SIZE; n++) {
        REG_CHECK(kira_elf_parse(buf, n, &g_elf_info) != KIRA_ELF_OK);
        REG_CHECK(kira_elf_check_16k_compat_buf(buf, n, &g_elf_16k) !=
                  KIRA_ELF_OK);
    }

    /* Bad class / data / version */
    uint8_t work[256];
    memcpy(work, buf, seed_len);
    work[KIRA_ELF_EI_CLASS] = KIRA_ELF_CLASS32;
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) == KIRA_ELF_ERR_CLASS);

    memcpy(work, buf, seed_len);
    work[KIRA_ELF_EI_DATA] = KIRA_ELF_DATANONE;
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) == KIRA_ELF_ERR_DATA);

    memcpy(work, buf, seed_len);
    work[KIRA_ELF_EI_VERSION] = KIRA_ELF_EV_NONE;
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) ==
              KIRA_ELF_ERR_VERSION);

    /* Integer overflow in e_phoff */
    memcpy(work, buf, seed_len);
    wr_le64(work + 32, UINT64_MAX - 16ULL);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* Integer overflow in e_phoff + e_phnum * e_phentsize */
    memcpy(work, buf, seed_len);
    wr_le64(work + 32, UINT64_MAX - 55ULL);
    wr_le16(work + 56, 2U);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* Integer overflow in e_shoff + e_shnum * e_shentsize */
    memcpy(work, buf, seed_len);
    wr_le64(work + 40, UINT64_MAX - 8ULL);
    wr_le16(work + 60, 4U);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* PT_LOAD p_offset + p_filesz overflow */
    memcpy(work, buf, seed_len);
    wr_le64(work + KIRA_ELF_EHDR_SIZE + 8U, UINT64_MAX - 31ULL);
    wr_le64(work + KIRA_ELF_EHDR_SIZE + 32U, 64ULL);
    wr_le64(work + KIRA_ELF_EHDR_SIZE + 40U, 64ULL);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* PT_LOAD p_filesz > p_memsz invalid segment */
    memcpy(work, buf, seed_len);
    wr_le64(work + KIRA_ELF_EHDR_SIZE + 32U, 128ULL);
    wr_le64(work + KIRA_ELF_EHDR_SIZE + 40U, 64ULL);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* PT_INTERP missing NUL terminator */
    memcpy(work, buf, seed_len);
    uint8_t *ph = work + KIRA_ELF_EHDR_SIZE;
    wr_le32(ph + 0, KIRA_ELF_PT_INTERP);
    wr_le32(ph + 4, KIRA_ELF_PF_R);
    wr_le64(ph + 8, 160ULL);
    wr_le64(ph + 32, 16ULL);
    wr_le64(ph + 40, 16ULL);
    memset(work + 160, 'A', 16U);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);

    /* PT_DYNAMIC offset + size wraparound */
    memcpy(work, buf, seed_len);
    wr_le32(ph + 0, KIRA_ELF_PT_DYNAMIC);
    wr_le64(ph + 8, UINT64_MAX - 15ULL);
    wr_le64(ph + 32, 32ULL);
    wr_le64(ph + 40, 32ULL);
    REG_CHECK(kira_elf_parse(work, seed_len, &g_elf_info) != KIRA_ELF_OK);
}

/* -------------------------------------------------------------------------- */
/* 2. PE32+ boundary, truncation & integer-overflow regressions               */
/* -------------------------------------------------------------------------- */

static void test_pe32plus_defensive_regressions(void) {
    uint8_t buf[1024];
    size_t seed_len = build_seed_pe32plus(buf, sizeof(buf));
    REG_CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_OK);

    /* NULL argument rejections */
    REG_CHECK(kira_pe_parse(NULL, 64U, &g_pe_info) == KIRA_PE_ERR_ARGS);
    REG_CHECK(kira_pe_parse(buf, seed_len, NULL) == KIRA_PE_ERR_ARGS);

    /* Truncated DOS/PE headers: 0 .. 127 */
    for (size_t n = 0U; n < 0x80U; n++) {
        REG_CHECK(kira_pe_parse(buf, n, &g_pe_info) != KIRA_PE_OK);
    }

    /* Truncated right before optional header finishes */
    REG_CHECK(kira_pe_parse(buf, 0x80U + 4U + 20U + 239U, &g_pe_info) !=
              KIRA_PE_OK);

    uint8_t work[1024];
    /* Bad DOS magic */
    memcpy(work, buf, seed_len);
    wr_le16(work, 0x4141U);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) ==
              KIRA_PE_ERR_DOS_MAGIC);

    /* e_lfanew uint32 wraparound / overflow */
    memcpy(work, buf, seed_len);
    wr_le32(work + 0x3C, UINT32_MAX);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) != KIRA_PE_OK);

    memcpy(work, buf, seed_len);
    wr_le32(work + 0x3C, 0xFFFFFFFCU);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) != KIRA_PE_OK);

    /* Bad PE signature */
    memcpy(work, buf, seed_len);
    wr_le32(work + 0x80U, 0x00005050U);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) ==
              KIRA_PE_ERR_PE_MAGIC);

    /* Bad optional header magic */
    memcpy(work, buf, seed_len);
    wr_le16(work + 0x80U + 4U + 20U, 0x0999U);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) ==
              KIRA_PE_ERR_OPT_MAGIC);

    /* Excessive NumberOfSections overflows buffer */
    memcpy(work, buf, seed_len);
    wr_le16(work + 0x80U + 4U + 2U, 0xFFFFU);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) != KIRA_PE_OK);

    /* Section PointerToRawData + SizeOfRawData uint32 wraparound */
    size_t sec = 0x80U + 4U + 20U + 240U;
    memcpy(work, buf, seed_len);
    wr_le32(work + sec + 16U, 0x400U);
    wr_le32(work + sec + 20U, 0xFFFFFE00U);
    REG_CHECK(kira_pe_parse(work, seed_len, &g_pe_info) != KIRA_PE_OK);

    /* RVA translation rejects out-of-range / UINT32_MAX */
    size_t off = 0U;
    REG_CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_OK);
    REG_CHECK(!kira_pe_rva_to_offset(&g_pe_info, UINT32_MAX, &off));
    REG_CHECK(!kira_pe_rva_to_offset(&g_pe_info, 0xFFFFF000U, &off));

    /* W+X section rejected by map plan builder */
    memcpy(work, buf, seed_len);
    wr_le32(work + sec + 36U,
            KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ |
                KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE);
    if (kira_pe_parse(work, seed_len, &g_pe_info) == KIRA_PE_OK) {
        kira_pe_get_security(&g_pe_info, &g_pe_sec);
        REG_CHECK(g_pe_sec.has_wx_section);
        REG_CHECK(kira_pe_build_map_plan(&g_pe_info, 4096U, &g_pe_plan) ==
                  KIRA_PE_ERR_WX_VIOLATION);
    }
}

/* -------------------------------------------------------------------------- */
/* 3. Mach-O 64 & Fat32/Fat64 boundary & integer-overflow regressions         */
/* -------------------------------------------------------------------------- */

static void test_macho_defensive_regressions(void) {
    uint8_t buf[256];
    size_t seed_len = build_seed_macho64(buf, sizeof(buf));
    REG_CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) ==
              KIRA_MACHO_OK);

    /* Truncated Thin64 headers: 0 .. 31 */
    for (size_t n = 0U; n < KIRA_MACHO_HEADER64_SIZE; n++) {
        REG_CHECK(kira_macho_parse(buf, n, &g_macho_idx, &g_macho_slice) !=
                  KIRA_MACHO_OK);
        REG_CHECK(kira_macho_parse_slice(buf, n, &g_macho_slice) !=
                  KIRA_MACHO_OK);
    }

    uint8_t work[256];
    /* Bad magic */
    memcpy(work, buf, seed_len);
    wr_le32(work, 0xDEADBEEFU);
    REG_CHECK(kira_macho_parse(work, seed_len, &g_macho_idx, &g_macho_slice) ==
              KIRA_MACHO_ERR_MAGIC);

    /* Excessive ncmds */
    memcpy(work, buf, seed_len);
    wr_le32(work + 16U, KIRA_MACHO_MAX_LOAD_CMDS + 1U);
    REG_CHECK(kira_macho_parse(work, seed_len, &g_macho_idx, &g_macho_slice) !=
              KIRA_MACHO_OK);

    /* sizeofcmds uint32 overflow */
    memcpy(work, buf, seed_len);
    wr_le32(work + 20U, UINT32_MAX - 3U);
    REG_CHECK(kira_macho_parse(work, seed_len, &g_macho_idx, &g_macho_slice) !=
              KIRA_MACHO_OK);

    /* LC_SEGMENT_64 fileoff + filesize uint64 overflow */
    memcpy(work, buf, seed_len);
    wr_le64(work + KIRA_MACHO_HEADER64_SIZE + 40U, UINT64_MAX - 31ULL);
    wr_le64(work + KIRA_MACHO_HEADER64_SIZE + 48U, 64ULL);
    REG_CHECK(kira_macho_parse(work, seed_len, &g_macho_idx, &g_macho_slice) !=
              KIRA_MACHO_OK);

    /* LC_SEGMENT_64 W+X rejected by kira_macho_verify_truss_wx */
    memcpy(work, buf, seed_len);
    wr_le32(work + KIRA_MACHO_HEADER64_SIZE + 56U,
            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE |
                KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(work + KIRA_MACHO_HEADER64_SIZE + 60U,
            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE |
                KIRA_MACHO_VM_PROT_EXECUTE);
    if (kira_macho_parse(work, seed_len, &g_macho_idx, &g_macho_slice) ==
        KIRA_MACHO_OK) {
        REG_CHECK(kira_macho_verify_truss_wx(&g_macho_slice) ==
                  KIRA_MACHO_ERR_WX_VIOLATION);
    }

    /* Fat32 truncated header & arch table */
    uint8_t fat32[64];
    memset(fat32, 0, sizeof(fat32));
    wr_be32(fat32 + 0, KIRA_MACHO_FAT_MAGIC);
    wr_be32(fat32 + 4, 1U);
    for (size_t n = 0U; n < KIRA_MACHO_FAT_HEADER_SIZE + KIRA_MACHO_FAT_ARCH_SIZE;
         n++) {
        REG_CHECK(kira_macho_parse(fat32, n, &g_macho_idx, &g_macho_slice) !=
                  KIRA_MACHO_OK);
    }

    /* Fat32 count == 0 and count > KIRA_MACHO_MAX_FAT_ARCHS */
    wr_be32(fat32 + 4, 0U);
    REG_CHECK(kira_macho_parse(fat32, sizeof(fat32), &g_macho_idx,
                               &g_macho_slice) == KIRA_MACHO_ERR_FAT_COUNT);
    wr_be32(fat32 + 4, KIRA_MACHO_MAX_FAT_ARCHS + 1U);
    REG_CHECK(kira_macho_parse(fat32, sizeof(fat32), &g_macho_idx,
                               &g_macho_slice) == KIRA_MACHO_ERR_FAT_COUNT);

    /* Fat64 offset + size uint64 overflow */
    uint8_t fat64[128];
    memset(fat64, 0, sizeof(fat64));
    wr_be32(fat64 + 0, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(fat64 + 4, 1U);
    wr_be32(fat64 + 8, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_be64(fat64 + 16, UINT64_MAX - 15ULL);
    wr_be64(fat64 + 24, 64ULL);
    REG_CHECK(kira_macho_parse(fat64, sizeof(fat64), &g_macho_idx,
                               &g_macho_slice) != KIRA_MACHO_OK);
}

/* -------------------------------------------------------------------------- */
/* 4. APK / ZIP path traversal, truncation & integer-overflow regressions     */
/* -------------------------------------------------------------------------- */

static void test_apk_defensive_regressions(void) {
    /* Valid relative APK entry paths */
    REG_CHECK(kira_apk_is_safe_zip_entry("classes.dex") == 1);
    REG_CHECK(kira_apk_is_safe_zip_entry("AndroidManifest.xml") == 1);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib/arm64-v8a/libnative.so") == 1);

    /* Path traversal & smuggling rejections */
    REG_CHECK(kira_apk_is_safe_zip_entry(NULL) == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("../evil.so") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib/../classes.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("a/b/../../c") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("/etc/passwd") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib\\arm64-v8a\\evil.so") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("classes.dex\n") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("classes\r.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("classes\x01.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("C:evil.so") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("C:/evil.so") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("%2e%2e/evil.so") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib%2fclasses.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib%5cclasses.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("classes%00.dex") == 0);
    REG_CHECK(kira_apk_is_safe_zip_entry("lib//libnative.so") == 0);

    /* Overlong path (> ZIP_MAX_ENTRY_NAME = 4096) */
    char overlong[4098];
    memset(overlong, 'a', sizeof(overlong) - 1U);
    overlong[sizeof(overlong) - 1U] = '\0';
    REG_CHECK(kira_apk_is_safe_zip_entry(overlong) == 0);

    /* Package ID validation rejections */
    REG_CHECK(kira_apk_validate_package_id(NULL) == KIRA_APK_ERR_ARGS);
    REG_CHECK(kira_apk_validate_package_id("") != KIRA_APK_OK);
    REG_CHECK(kira_apk_validate_package_id(".com.example") != KIRA_APK_OK);
    REG_CHECK(kira_apk_validate_package_id("com.example.") != KIRA_APK_OK);
    REG_CHECK(kira_apk_validate_package_id("com..example") != KIRA_APK_OK);
    REG_CHECK(kira_apk_validate_package_id("com.example;id") != KIRA_APK_OK);
    REG_CHECK(kira_apk_validate_package_id("com.example.app") == KIRA_APK_OK);

    /* APK Signing Block v2/v3 truncation & overflow */
    uint8_t sig_block[64];
    memset(sig_block, 0, sizeof(sig_block));
    memcpy(sig_block + sizeof(sig_block) - 16U, "APK Sig Block 42", 16U);
    uint32_t sig_flags = 0U;
    REG_CHECK(kira_apk_verify_signing_block(NULL, 64U, &sig_flags) !=
              KIRA_APK_OK);
    for (size_t n = 0U; n < 32U; n++) {
        REG_CHECK(kira_apk_verify_signing_block(sig_block, n, &sig_flags) !=
                  KIRA_APK_OK);
    }

    /* Mismatched / overflowing declared block size */
    wr_le64(sig_block + sizeof(sig_block) - 24U, UINT64_MAX - 7ULL);
    REG_CHECK(kira_apk_verify_signing_block(sig_block, sizeof(sig_block),
                                            &sig_flags) != KIRA_APK_OK);

    wr_le64(sig_block + sizeof(sig_block) - 24U, 0ULL);
    REG_CHECK(kira_apk_verify_signing_block(sig_block, sizeof(sig_block),
                                            &sig_flags) != KIRA_APK_OK);

    /* kira_apk_inspect NULL / nonexistent */
    kira_apk_info_t info;
    REG_CHECK(kira_apk_inspect(NULL, &info) == KIRA_APK_ERR_ARGS);
    REG_CHECK(kira_apk_inspect("/nonexistent/kira_missing.apk", &info) !=
              KIRA_APK_OK);
}

/* -------------------------------------------------------------------------- */
/* 5. IPA / ZIP path traversal, truncation & integer-overflow regressions     */
/* -------------------------------------------------------------------------- */

static void test_ipa_defensive_regressions(void) {
    /* Safe relative IPA entry */
    const char *good = "Payload/Demo.app/Info.plist";
    REG_CHECK(kira_ipa_is_safe_entry((const uint8_t *)good, strlen(good)) == 1);

    /* Traversal & smuggling rejections */
    const char *bad_paths[] = {
        "",
        "../Info.plist",
        "Payload/../evil",
        "Payload/Demo.app/../../etc/passwd",
        "/abs/path/Info.plist",
        "Payload\\Demo.app\\bin",
        "Payload/Demo.app/bad\nname",
        "Payload/Demo.app/bad\rname"
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        const char *p = bad_paths[i];
        REG_CHECK(kira_ipa_is_safe_entry((const uint8_t *)p, strlen(p)) == 0);
    }
    REG_CHECK(kira_ipa_is_safe_entry(NULL, 4U) == 0);

    /* Embedded NUL byte rejection */
    const uint8_t nul_entry[] = {'P', 'a', 'y', '\0', 'x'};
    REG_CHECK(kira_ipa_is_safe_entry(nul_entry, sizeof(nul_entry)) == 0);

    /* Overlong path (>= KIRA_IPA_PATH_MAX) */
    uint8_t long_entry[KIRA_IPA_PATH_MAX + 8U];
    memset(long_entry, 'z', sizeof(long_entry));
    REG_CHECK(kira_ipa_is_safe_entry(long_entry, sizeof(long_entry)) == 0);

    /* Payload entry validator rejections */
    char app_name[KIRA_IPA_APP_NAME_MAX];
    REG_CHECK(kira_ipa_validate_payload_entry(
                  (const uint8_t *)"Payload/Demo.app/Demo", 21U, app_name,
                  sizeof(app_name)) == KIRA_IPA_OK);
    REG_CHECK(kira_ipa_validate_payload_entry(
                  (const uint8_t *)"Payload/Demo.app/../../escape", 29U,
                  app_name, sizeof(app_name)) != KIRA_IPA_OK);
    REG_CHECK(kira_ipa_validate_payload_entry(
                  (const uint8_t *)"Payload/.app/Demo", 17U, app_name,
                  sizeof(app_name)) != KIRA_IPA_OK);
    REG_CHECK(kira_ipa_validate_payload_entry(
                  (const uint8_t *)"Other/Demo.app/Demo", 19U, app_name,
                  sizeof(app_name)) != KIRA_IPA_OK);

    /* Truncated ZIP/IPA EOCD boundary: 0 .. 21 */
    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    wr_le32(eocd + 0, KIRA_IPA_ZIP_SIG_EOCD);
    for (size_t n = 0U; n < sizeof(eocd); n++) {
        REG_CHECK(kira_ipa_scan_buffer(eocd, n, &g_ipa_info) != KIRA_IPA_OK);
    }

    /* EOCD cd_offset + cd_size uint32 wraparound */
    wr_le16(eocd + 8, 1U);
    wr_le16(eocd + 10, 1U);
    wr_le32(eocd + 12, 0x00000100U); /* cd_size */
    wr_le32(eocd + 16, 0xFFFFFFF0U); /* cd_offset -> wraps past UINT32_MAX */
    REG_CHECK(kira_ipa_scan_buffer(eocd, sizeof(eocd), &g_ipa_info) !=
              KIRA_IPA_OK);

    /* kira_ipa_extract_entry bounds & integer-overflow checks */
    uint8_t out_buf[32];
    size_t out_len = 0U;
    REG_CHECK(kira_ipa_extract_entry(eocd, sizeof(eocd), UINT32_MAX, 16U, 16U,
                                     out_buf, sizeof(out_buf), &out_len, NULL,
                                     NULL) != KIRA_IPA_OK);
    REG_CHECK(kira_ipa_extract_entry(eocd, sizeof(eocd), 0U, 16U, 64U, out_buf,
                                     sizeof(out_buf), &out_len, NULL,
                                     NULL) != KIRA_IPA_OK);

    /* CFBundleExecutable traversal rejection */
    const char *evil_plist =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleExecutable</key><string>../evil</string>"
        "</dict></plist>";
    char exec_out[64];
    char bid_out[64];
    REG_CHECK(kira_ipa_parse_info_plist_executable(
                  (const uint8_t *)evil_plist, strlen(evil_plist), exec_out,
                  sizeof(exec_out), bid_out, sizeof(bid_out)) != KIRA_IPA_OK);

    /* IPA Mach-O inspection: truncated & sizeofcmds overflow */
    uint8_t macho[64];
    memset(macho, 0, sizeof(macho));
    wr_le32(macho + 0, KIRA_IPA_MACHO_MAGIC_64);
    for (size_t n = 0U; n < 32U; n++) {
        REG_CHECK(kira_ipa_inspect_macho(macho, n, &g_ipa_macho) !=
                  KIRA_IPA_OK);
    }
    wr_le32(macho + 4, KIRA_IPA_CPU_TYPE_ARM64);
    wr_le32(macho + 16, 1U);
    wr_le32(macho + 20, 0xFFFFFFF0U);
    REG_CHECK(kira_ipa_inspect_macho(macho, sizeof(macho), &g_ipa_macho) !=
              KIRA_IPA_OK);
}

int main(void) {
    test_elf64_defensive_regressions();
    test_pe32plus_defensive_regressions();
    test_macho_defensive_regressions();
    test_apk_defensive_regressions();
    test_ipa_defensive_regressions();

    printf("PASS defensive_format_regressions: checks=%" PRIu64
           " (ELF64, PE32+, Mach-O 64/Fat, APK, IPA)\n",
           g_checks);
    return 0;
}
