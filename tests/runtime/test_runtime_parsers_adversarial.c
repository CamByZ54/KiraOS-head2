/*
 * KiraOS Runtime Binary Parsers Adversarial & Mutational Fuzz Harness
 *
 * Exercises ELF64 (src/common/kira_elf.c), PE32+ (src/runtime/win32/kira_pe.c),
 * Mach-O 64 / Fat (src/runtime/apple/kira_macho.c), and Android DEX
 * (src/runtime/android/kira_dex.c) against:
 *   1. Targeted deterministic adversarial edge cases:
 *      - Truncated headers (0 bytes through header_size - 1, Thin64 & Fat64)
 *      - UINT64_MAX / UINT32_MAX / INT32_MAX offset and size overflows
 *      - Overlapping and RWE (W+X) segments / sections / fat slices
 *      - Invalid section, program header, load command, and fat arch counts
 *   2. Deterministic mutational fuzzing (6,000 exact-sized heap allocations,
 *      1,500 per parser) designed to trigger ASan/UBSan on any 1-byte OOB
 *      read, integer overflow, or memory leak.
 */

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kira_dex.h"
#include "kira_elf.h"
#include "kira_macho.h"
#include "kira_pe.h"

#define FUZZ_ITERS_PER_PARSER 1500U
#define FUZZ_MAX_BUF_LEN      2048U
#define ADV_RNG_SEED          0x9E3779B97F4A7C15ULL

/* Static output structs keep harness stack frames well below 64 KiB */
static kira_elf_info_t       g_elf_info;
static kira_elf_16k_report_t g_elf_16k;
static kira_pe_info_t        g_pe_info;
static kira_pe_security_t    g_pe_sec;
static kira_macho_fat_index_t g_macho_idx;
static kira_macho_slice_t     g_macho_slice;
static kira_macho_security_t g_macho_sec;
static kira_dex_info_t       g_dex_info;

static uint64_t g_rng_state = ADV_RNG_SEED;
static uint64_t g_targeted_checks = 0U;
static uint64_t g_fuzz_total_runs = 0U;
static uint64_t g_fuzz_accepted = 0U;
static uint64_t g_fuzz_rejected = 0U;

/* -------------------------------------------------------------------------- */
/* Deterministic PRNG & little/big-endian writers                             */
/* -------------------------------------------------------------------------- */

static uint64_t rng_next(void) {
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound) {
    if (bound == 0U) {
        return 0U;
    }
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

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

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                           \
        }                                                                      \
        g_targeted_checks++;                                                   \
    } while (0)

/* -------------------------------------------------------------------------- */
/* Minimal valid seed builders                                                */
/* -------------------------------------------------------------------------- */

static size_t build_seed_elf64(uint8_t *buf, size_t cap) {
    const size_t total = 512U;
    assert(cap >= total);
    memset(buf, 0, total);

    /* ELF64 header */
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
    wr_le64(buf + 24, 0x1000ULL);              /* e_entry */
    wr_le64(buf + 32, KIRA_ELF_EHDR_SIZE);     /* e_phoff = 64 */
    wr_le64(buf + 40, 0ULL);                   /* e_shoff */
    wr_le16(buf + 52, KIRA_ELF_EHDR_SIZE);     /* e_ehsize */
    wr_le16(buf + 54, KIRA_ELF_PHDR_SIZE);     /* e_phentsize */
    wr_le16(buf + 56, 3U);                     /* e_phnum = 3 */
    wr_le16(buf + 58, KIRA_ELF_SHDR_SIZE);     /* e_shentsize */
    wr_le16(buf + 60, 0U);                     /* e_shnum */

    /* PHDR 0: PT_LOAD R-X */
    uint8_t *p0 = buf + KIRA_ELF_EHDR_SIZE;
    wr_le32(p0 + 0, KIRA_ELF_PT_LOAD);
    wr_le32(p0 + 4, KIRA_ELF_PF_R | KIRA_ELF_PF_X);
    wr_le64(p0 + 8, 0ULL);
    wr_le64(p0 + 16, 0x0ULL);
    wr_le64(p0 + 24, 0x0ULL);
    wr_le64(p0 + 32, 256ULL);
    wr_le64(p0 + 40, 256ULL);
    wr_le64(p0 + 48, 0x4000ULL);

    /* PHDR 1: PT_INTERP */
    uint8_t *p1 = p0 + KIRA_ELF_PHDR_SIZE;
    const char *interp = "/lib64/ld-linux-x86-64.so.2";
    size_t interp_off = 320U;
    size_t interp_len = strlen(interp) + 1U;
    memcpy(buf + interp_off, interp, interp_len);
    wr_le32(p1 + 0, KIRA_ELF_PT_INTERP);
    wr_le32(p1 + 4, KIRA_ELF_PF_R);
    wr_le64(p1 + 8, interp_off);
    wr_le64(p1 + 16, interp_off);
    wr_le64(p1 + 24, interp_off);
    wr_le64(p1 + 32, interp_len);
    wr_le64(p1 + 40, interp_len);
    wr_le64(p1 + 48, 1ULL);

    /* PHDR 2: PT_GNU_STACK RW- */
    uint8_t *p2 = p1 + KIRA_ELF_PHDR_SIZE;
    wr_le32(p2 + 0, KIRA_ELF_PT_GNU_STACK);
    wr_le32(p2 + 4, KIRA_ELF_PF_R | KIRA_ELF_PF_W);
    wr_le64(p2 + 48, 16ULL);

    return total;
}

static size_t build_seed_pe32plus(uint8_t *buf, size_t cap) {
    const size_t total = 1536U;
    assert(cap >= total);
    memset(buf, 0, total);

    /* DOS header */
    wr_le16(buf + 0, KIRA_PE_DOS_MAGIC);
    wr_le32(buf + 0x3C, 0x80U); /* e_lfanew */

    /* PE signature + COFF header at 0x80 */
    size_t pe = 0x80U;
    wr_le32(buf + pe, KIRA_PE_NT_SIGNATURE);
    size_t coff = pe + 4U;
    wr_le16(buf + coff + 0, KIRA_PE_MACHINE_AMD64);
    wr_le16(buf + coff + 2, 2U);       /* NumberOfSections */
    wr_le16(buf + coff + 16, 240U);    /* SizeOfOptionalHeader (112 + 16*8) */
    wr_le16(buf + coff + 18, KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE);

    /* Optional Header PE32+ at coff + 20 */
    size_t opt = coff + 20U;
    wr_le16(buf + opt + 0, KIRA_PE_MAGIC_PE32_PLUS);
    wr_le32(buf + opt + 16, 0x1000U);                 /* AddressOfEntryPoint */
    wr_le32(buf + opt + 20, 0x1000U);                 /* BaseOfCode */
    wr_le64(buf + opt + 24, 0x0000000140000000ULL);   /* ImageBase */
    wr_le32(buf + opt + 32, 0x1000U);                 /* SectionAlignment */
    wr_le32(buf + opt + 36, 0x200U);                  /* FileAlignment */
    wr_le32(buf + opt + 56, 0x4000U);                 /* SizeOfImage */
    wr_le32(buf + opt + 60, 0x200U);                  /* SizeOfHeaders */
    wr_le16(buf + opt + 68, KIRA_PE_SUBSYS_WINDOWS_GUI);
    wr_le16(buf + opt + 70, KIRA_PE_DLLCHAR_NX_COMPAT | KIRA_PE_DLLCHAR_DYNAMIC_BASE);
    wr_le32(buf + opt + 108, 16U);                    /* NumberOfRvaAndSizes */

    /* Import directory -> .rdata at RVA 0x2000 */
    wr_le32(buf + opt + 112U + KIRA_PE_DIR_IMPORT * 8U, 0x2000U);
    wr_le32(buf + opt + 112U + KIRA_PE_DIR_IMPORT * 8U + 4U, 40U);

    /* Section Table at opt + 240 */
    size_t sec = opt + 240U;
    /* Section 0: .text */
    memcpy(buf + sec + 0, ".text", 5U);
    wr_le32(buf + sec + 8, 0x100U);
    wr_le32(buf + sec + 12, 0x1000U);
    wr_le32(buf + sec + 16, 0x100U);
    wr_le32(buf + sec + 20, 0x200U);
    wr_le32(buf + sec + 36, KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_EXECUTE);

    /* Section 1: .rdata (aligned to FileAlignment=0x200) */
    size_t sec1 = sec + 40U;
    memcpy(buf + sec1 + 0, ".rdata", 6U);
    wr_le32(buf + sec1 + 8, 0x100U);
    wr_le32(buf + sec1 + 12, 0x2000U);
    wr_le32(buf + sec1 + 16, 0x100U);
    wr_le32(buf + sec1 + 20, 0x400U);
    wr_le32(buf + sec1 + 36, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

    /* Import descriptor at file offset 0x400 (RVA 0x2000) */
    wr_le32(buf + 0x400 + 12U, 0x2040U); /* Name RVA -> offset 0x440 */
    memcpy(buf + 0x440, "d3d12.dll", 10U);

    return total;
}

static size_t build_seed_macho64(uint8_t *buf, size_t cap) {
    const size_t total = 512U;
    assert(cap >= total);
    memset(buf, 0, total);

    /* mach_header_64 (32 bytes) */
    wr_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(buf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(buf + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    wr_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    wr_le32(buf + 16, 2U); /* ncmds */

    /* LC 0: LC_SEGMENT_64 (72 bytes + 1 section_64 of 80 bytes = 152 bytes) */
    uint32_t seg_cmdsize = KIRA_MACHO_SEG64_CMD_MIN_SIZE + KIRA_MACHO_SECT64_SIZE;
    /* LC 1: LC_MAIN (24 bytes) */
    uint32_t main_cmdsize = KIRA_MACHO_MAIN_CMD_SIZE;
    uint32_t sizeofcmds = seg_cmdsize + main_cmdsize;

    wr_le32(buf + 20, sizeofcmds);
    wr_le32(buf + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);

    uint8_t *lc0 = buf + KIRA_MACHO_HEADER64_SIZE;
    wr_le32(lc0 + 0, KIRA_MACHO_LC_SEGMENT_64);
    wr_le32(lc0 + 4, seg_cmdsize);
    memcpy(lc0 + 8, "__TEXT", 6U);
    wr_le64(lc0 + 24, 0x100000000ULL); /* vmaddr */
    wr_le64(lc0 + 32, 0x4000ULL);      /* vmsize */
    wr_le64(lc0 + 40, 0ULL);           /* fileoff */
    wr_le64(lc0 + 48, 512ULL);         /* filesize */
    wr_le32(lc0 + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(lc0 + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(lc0 + 64, 1U);             /* nsects */

    /* section_64 at lc0 + 72 */
    uint8_t *s0 = lc0 + KIRA_MACHO_SEG64_CMD_MIN_SIZE;
    memcpy(s0 + 0, "__text", 6U);
    memcpy(s0 + 16, "__TEXT", 6U);
    wr_le64(s0 + 32, 0x100000100ULL);  /* addr */
    wr_le64(s0 + 40, 64ULL);           /* size */
    wr_le32(s0 + 48, 256U);            /* offset */
    wr_le32(s0 + 52, 2U);              /* align */

    uint8_t *lc1 = lc0 + seg_cmdsize;
    wr_le32(lc1 + 0, KIRA_MACHO_LC_MAIN);
    wr_le32(lc1 + 4, main_cmdsize);
    wr_le64(lc1 + 8, 256ULL);          /* entryoff */
    wr_le64(lc1 + 16, 0ULL);           /* stacksize */

    return total;
}

static size_t build_seed_dex(uint8_t *buf, size_t cap) {
    const size_t total = 256U;
    assert(cap >= total);
    memset(buf, 0, total);

    memcpy(buf + 0, "dex\n039\0", 8U);
    wr_le32(buf + 32, (uint32_t)total);          /* file_size */
    wr_le32(buf + 36, KIRA_DEX_HEADER_SIZE);     /* header_size = 112 */
    wr_le32(buf + 40, KIRA_DEX_ENDIAN_CONSTANT); /* endian_tag */
    wr_le32(buf + 52, 192U);                     /* map_off */
    wr_le32(buf + 56, 2U);                       /* string_ids_size */
    wr_le32(buf + 60, 112U);                     /* string_ids_off */
    wr_le32(buf + 64, 1U);                       /* type_ids_size */
    wr_le32(buf + 68, 120U);                     /* type_ids_off */
    wr_le32(buf + 96, 1U);                       /* class_defs_size */
    wr_le32(buf + 100, 128U);                    /* class_defs_off */
    wr_le32(buf + 104, 64U);                     /* data_size */
    wr_le32(buf + 108, 192U);                    /* data_off */

    uint32_t csum = kira_dex_adler32(buf + KIRA_DEX_CHECKSUM_START,
                                     total - KIRA_DEX_CHECKSUM_START);
    wr_le32(buf + 8, csum);
    return total;
}

/* -------------------------------------------------------------------------- */
/* Targeted adversarial test suites                                           */
/* -------------------------------------------------------------------------- */

static void test_targeted_elf64(void) {
    uint8_t seed[512];
    size_t seed_len = build_seed_elf64(seed, sizeof(seed));
    CHECK(kira_elf_parse(seed, seed_len, &g_elf_info) == KIRA_ELF_OK);
    CHECK(g_elf_info.is_pie && g_elf_info.nx_stack && !g_elf_info.has_wx_segment);

    /* 1. Truncated headers (0..63 bytes) */
    for (size_t t = 0U; t < KIRA_ELF_EHDR_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        CHECK(tmp != NULL);
        if (t > 0U) {
            memcpy(tmp, seed, t);
        }
        CHECK(kira_elf_parse(tmp, t, &g_elf_info) == KIRA_ELF_ERR_TRUNCATED);
        CHECK(kira_elf_check_16k_compat_buf(tmp, t, &g_elf_16k) < 0);
        free(tmp);
    }

    /* 2. UINT64_MAX offsets (e_phoff, e_shoff, p_offset, p_filesz, p_vaddr) */
    uint8_t buf[512];
    memcpy(buf, seed, seed_len);
    wr_le64(buf + 32, UINT64_MAX);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_PHDR_BOUNDS);
    CHECK(kira_elf_check_16k_compat_buf(buf, seed_len, &g_elf_16k) < 0);

    memcpy(buf, seed, seed_len);
    wr_le64(buf + 40, UINT64_MAX);
    wr_le16(buf + 60, 1U);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_SHDR_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le64(buf + KIRA_ELF_EHDR_SIZE + 8, UINT64_MAX);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_SEG_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le64(buf + KIRA_ELF_EHDR_SIZE + 32, UINT64_MAX);
    wr_le64(buf + KIRA_ELF_EHDR_SIZE + 40, UINT64_MAX);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_SEG_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le64(buf + KIRA_ELF_EHDR_SIZE + 16, UINT64_MAX - 16ULL);
    wr_le64(buf + KIRA_ELF_EHDR_SIZE + 40, 256ULL);
    CHECK(kira_elf_check_16k_compat_buf(buf, seed_len, &g_elf_16k) < 0);

    /* 3. RWE (W+X) PT_LOAD + executable PT_GNU_STACK + overlapping PT_LOAD */
    memcpy(buf, seed, seed_len);
    wr_le32(buf + KIRA_ELF_EHDR_SIZE + 4, KIRA_ELF_PF_R | KIRA_ELF_PF_W | KIRA_ELF_PF_X);
    wr_le32(buf + KIRA_ELF_EHDR_SIZE + 2U * KIRA_ELF_PHDR_SIZE + 4,
            KIRA_ELF_PF_R | KIRA_ELF_PF_W | KIRA_ELF_PF_X);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_OK);
    CHECK(g_elf_info.has_wx_segment);
    CHECK(!g_elf_info.nx_stack);

    /* 4. Invalid section / phdr counts & entry sizes */
    memcpy(buf, seed, seed_len);
    wr_le16(buf + 56, 0xFFFFU);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_PHDR_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le16(buf + 60, 0xFFFFU);
    wr_le64(buf + 40, 64ULL);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_SHDR_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le16(buf + 54, 16U);
    CHECK(kira_elf_parse(buf, seed_len, &g_elf_info) == KIRA_ELF_ERR_PHDR_TABLE);
}

static void test_targeted_pe32plus(void) {
    uint8_t seed[1536];
    size_t seed_len = build_seed_pe32plus(seed, sizeof(seed));
    CHECK(kira_pe_parse(seed, seed_len, &g_pe_info) == KIRA_PE_OK);
    kira_pe_get_security(&g_pe_info, &g_pe_sec);
    CHECK(g_pe_sec.nx_compat && !g_pe_sec.has_wx_section);

    /* 1. Truncated headers (0..63 bytes) */
    for (size_t t = 0U; t < 64U; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        CHECK(tmp != NULL);
        if (t > 0U) {
            memcpy(tmp, seed, t);
        }
        CHECK(kira_pe_parse(tmp, t, &g_pe_info) == KIRA_PE_ERR_TRUNCATED);
        free(tmp);
    }

    /* 2. Overflow / negative e_lfanew & UINT32_MAX section offsets */
    uint8_t buf[1536];
    const uint32_t bad_lfanew[] = { 0U, 63U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFFU };
    for (size_t i = 0U; i < sizeof(bad_lfanew) / sizeof(bad_lfanew[0]); i++) {
        memcpy(buf, seed, seed_len);
        wr_le32(buf + 0x3C, bad_lfanew[i]);
        CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_PE_OFFSET);
    }

    /* Section raw_offset + raw_size 32-bit wraparound */
    size_t sec0 = 0x80U + 4U + 20U + 240U;
    memcpy(buf, seed, seed_len);
    wr_le32(buf + sec0 + 16, 0x200U);
    wr_le32(buf + sec0 + 20, 0xFFFFFF00U);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_SECTIONS);

    /* Section virtual_address + virtual_size 32-bit wraparound */
    memcpy(buf, seed, seed_len);
    wr_le32(buf + sec0 + 8, 0x2000U);
    wr_le32(buf + sec0 + 12, 0xFFFFF000U);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_SECTIONS);

    /* 3a. RWE section + non-NX */
    memcpy(buf, seed, seed_len);
    wr_le16(buf + 0x80U + 24U + 70U, 0U); /* clear NX_COMPAT */
    wr_le32(buf + sec0 + 36,
            KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_WRITE | KIRA_PE_SCN_MEM_EXECUTE);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_OK);
    kira_pe_get_security(&g_pe_info, &g_pe_sec);
    CHECK(!g_pe_sec.nx_compat && g_pe_sec.has_wx_section);

    /* 3b. Overlapping RVAs rejected fail-closed */
    wr_le32(buf + sec0 + 40U + 12U, 0x1000U); /* overlap .rdata RVA with .text */
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_SECTIONS);

    /* 4. Invalid section count, SizeOfOptionalHeader & data directory count */
    memcpy(buf, seed, seed_len);
    wr_le16(buf + 0x80U + 4U + 2U, KIRA_PE_MAX_SECTIONS + 1U);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_SECTIONS);

    memcpy(buf, seed, seed_len);
    wr_le16(buf + 0x80U + 4U + 2U, 0xFFFFU);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_SECTIONS);

    memcpy(buf, seed, seed_len);
    wr_le16(buf + 0x80U + 4U + 16U, 0xFFFFU);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) < 0);

    memcpy(buf, seed, seed_len);
    wr_le32(buf + 0x80U + 24U + 108U, 0xFFFFFFFFU);
    CHECK(kira_pe_parse(buf, seed_len, &g_pe_info) == KIRA_PE_ERR_OPT_HEADER);
}

static void test_targeted_macho64(void) {
    uint8_t seed[512];
    size_t seed_len = build_seed_macho64(seed, sizeof(seed));
    CHECK(kira_macho_parse(seed, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_OK);
    CHECK(kira_macho_get_security_info(&g_macho_slice, &g_macho_sec) == KIRA_MACHO_OK);
    CHECK(g_macho_sec.has_pie && !g_macho_sec.has_wx_segment && !g_macho_sec.allows_stack_exec);
    CHECK(kira_macho_verify_truss_wx(&g_macho_slice) == KIRA_MACHO_OK);

    /* 1. Truncated headers (0..31 bytes for Thin64, 0..7 bytes for Fat32/Fat64) */
    for (size_t t = 0U; t < KIRA_MACHO_HEADER64_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        CHECK(tmp != NULL);
        if (t > 0U) {
            memcpy(tmp, seed, t);
        }
        int rc = kira_macho_parse(tmp, t, &g_macho_idx, &g_macho_slice);
        CHECK(rc == KIRA_MACHO_ERR_TRUNCATED);
        free(tmp);
    }

    uint8_t fat_hdr[8];
    wr_be32(fat_hdr, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(fat_hdr + 4U, 1U);
    for (size_t t = 0U; t < KIRA_MACHO_FAT_HEADER_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        CHECK(tmp != NULL);
        if (t > 0U) {
            memcpy(tmp, fat_hdr, t);
        }
        CHECK(kira_macho_parse(tmp, t, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_TRUNCATED);
        free(tmp);
    }

    /* 2. UINT64_MAX vmaddr/vmsize/fileoff/entryoff & sizeofcmds overflows */
    uint8_t buf[512];
    uint8_t *lc0 = buf + KIRA_MACHO_HEADER64_SIZE;

    memcpy(buf, seed, seed_len);
    wr_le64(lc0 + 24, UINT64_MAX - 8ULL);
    wr_le64(lc0 + 32, 64ULL);
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_SEG_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le64(lc0 + 40, UINT64_MAX);
    wr_le64(lc0 + 48, 16ULL);
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_SEG_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le64(lc0 + 152U + 8U, UINT64_MAX); /* LC_MAIN entryoff */
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_MAIN_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le32(buf + 20, UINT32_MAX); /* sizeofcmds overflow */
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_LC_BOUNDS);

    /* 3. RWE segment + executable stack flag */
    memcpy(buf, seed, seed_len);
    wr_le32(buf + 24, KIRA_MACHO_MH_ALLOW_STACK_EXECUTION);
    wr_le32(lc0 + 56, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE);
    wr_le32(lc0 + 60, KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_WRITE | KIRA_MACHO_VM_PROT_EXECUTE);
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_OK);
    CHECK(g_macho_slice.has_wx_segment);
    CHECK(g_macho_slice.allows_stack_exec);
    CHECK(kira_macho_verify_truss_wx(&g_macho_slice) == KIRA_MACHO_ERR_WX_VIOLATION);

    /* 4. Invalid ncmds, nsects, and Fat64 overlapping / UINT64_MAX slices */
    memcpy(buf, seed, seed_len);
    wr_le32(buf + 16, KIRA_MACHO_MAX_LOAD_CMDS + 1U);
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_LC_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le32(lc0 + 64, 0xFFFFFFFFU); /* nsects */
    CHECK(kira_macho_parse(buf, seed_len, &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_SEG_BOUNDS);

    /* Fat64 overlapping slices */
    uint8_t fat[1024];
    memset(fat, 0, sizeof(fat));
    wr_be32(fat + 0, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(fat + 4, 2U);
    /* Arch 0: offset 128, size 512 */
    wr_be32(fat + 8, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_be32(fat + 12, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    wr_be64(fat + 16, 128ULL);
    wr_be64(fat + 24, 512ULL);
    wr_be32(fat + 32, 12U);
    /* Arch 1: overlaps Arch 0 at offset 256, size 512 */
    wr_be32(fat + 40, KIRA_MACHO_CPU_TYPE_X86_64);
    wr_be32(fat + 44, KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL);
    wr_be64(fat + 48, 256ULL);
    wr_be64(fat + 56, 512ULL);
    wr_be32(fat + 64, 12U);
    CHECK(kira_macho_parse(fat, sizeof(fat), &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_FAT_OVERLAP);

    /* Fat64 UINT64_MAX offset */
    wr_be64(fat + 48, UINT64_MAX);
    CHECK(kira_macho_parse(fat, sizeof(fat), &g_macho_idx, &g_macho_slice) == KIRA_MACHO_ERR_FAT_BOUNDS);
}

static void test_targeted_dex(void) {
    uint8_t seed[256];
    size_t seed_len = build_seed_dex(seed, sizeof(seed));
    CHECK(kira_dex_parse(seed, seed_len, &g_dex_info) == KIRA_DEX_OK);
    CHECK(g_dex_info.checksum_valid && g_dex_info.version == 39U);

    /* 1. Truncated headers (0..111 bytes) */
    for (size_t t = 0U; t < KIRA_DEX_HEADER_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        CHECK(tmp != NULL);
        if (t > 0U) {
            memcpy(tmp, seed, t);
        }
        CHECK(kira_dex_parse(tmp, t, &g_dex_info) == KIRA_DEX_ERR_TRUNCATED);
        CHECK(kira_dex_parse_header_only(tmp, t, &g_dex_info) == KIRA_DEX_ERR_TRUNCATED);
        free(tmp);
    }

    /* 2. UINT32_MAX file_size & section count/offset overflows */
    uint8_t buf[256];
    memcpy(buf, seed, seed_len);
    wr_le32(buf + 32, UINT32_MAX);
    CHECK(kira_dex_parse(buf, seed_len, &g_dex_info) == KIRA_DEX_ERR_FILE_SIZE);

    memcpy(buf, seed, seed_len);
    wr_le32(buf + 56, UINT32_MAX); /* string_ids_size */
    wr_le32(buf + 60, 112U);
    wr_le32(buf + 8, kira_dex_adler32(buf + 12, seed_len - 12U));
    CHECK(kira_dex_parse(buf, seed_len, &g_dex_info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le32(buf + 96, 1U);
    wr_le32(buf + 100, UINT32_MAX); /* class_defs_off */
    wr_le32(buf + 8, kira_dex_adler32(buf + 12, seed_len - 12U));
    CHECK(kira_dex_parse(buf, seed_len, &g_dex_info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    memcpy(buf, seed, seed_len);
    wr_le32(buf + 36, 0xFFFFFFFFU); /* header_size overflow */
    wr_le32(buf + 8, kira_dex_adler32(buf + 12, seed_len - 12U));
    CHECK(kira_dex_parse(buf, seed_len, &g_dex_info) < 0);

    /* 3. Invalid ULEB128 (>5 bytes / 32-bit overflow / truncated) */
    const uint8_t uleb_ovf[5] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x10U };
    const uint8_t uleb_long[6] = { 0x81U, 0x81U, 0x81U, 0x81U, 0x81U, 0x01U };
    uint32_t uval = 0U;
    size_t ulen = 0U;
    CHECK(kira_dex_decode_uleb128(uleb_ovf, sizeof(uleb_ovf), 0U, &uval, &ulen) == KIRA_DEX_ERR_ULEB128);
    CHECK(kira_dex_decode_uleb128(uleb_long, sizeof(uleb_long), 0U, &uval, &ulen) == KIRA_DEX_ERR_ULEB128);
    CHECK(kira_dex_decode_uleb128(uleb_ovf, 2U, 0U, &uval, &ulen) == KIRA_DEX_ERR_TRUNCATED);
}

/* -------------------------------------------------------------------------- */
/* Mutational engine                                                          */
/* -------------------------------------------------------------------------- */

static size_t mutate_buffer(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t max_len) {
    static const uint64_t k_interesting_u64[] = {
        0ULL, 1ULL, 0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
        UINT64_MAX - 64ULL, UINT64_MAX - 7ULL, UINT64_MAX
    };
    static const uint32_t k_interesting_u32[] = {
        0U, 1U, 7U, 64U, 0xFFFFU, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFF0U, 0xFFFFFFFFU
    };

    size_t len = seed_len;
    if (len > max_len) {
        len = max_len;
    }
    memcpy(out, seed, len);

    /* Optionally resize (truncate or extend with PRNG noise) */
    uint32_t size_mode = rng_u32(10U);
    if (size_mode == 0U) {
        len = rng_u32((uint32_t)(len + 1U));
    } else if (size_mode == 1U && len < max_len) {
        size_t extra = 1U + (size_t)rng_u32((uint32_t)(max_len - len));
        for (size_t i = 0U; i < extra; i++) {
            out[len + i] = (uint8_t)rng_next();
        }
        len += extra;
    }

    if (len == 0U) {
        return 0U;
    }

    /* Apply 1..6 stacked mutations */
    uint32_t ops = 1U + rng_u32(6U);
    for (uint32_t k = 0U; k < ops; k++) {
        uint32_t op = rng_u32(7U);
        size_t pos = (size_t)rng_u32((uint32_t)len);

        if (op == 0U) {
            /* Single bit flip */
            out[pos] ^= (uint8_t)(1U << rng_u32(8U));
        } else if (op == 1U) {
            /* Random byte overwrite */
            out[pos] = (uint8_t)rng_next();
        } else if (op == 2U && len >= 4U) {
            /* Interesting 32-bit boundary value (LE or BE) */
            size_t p = (size_t)rng_u32((uint32_t)(len - 3U));
            uint32_t v = k_interesting_u32[rng_u32(
                (uint32_t)(sizeof(k_interesting_u32) / sizeof(k_interesting_u32[0])))];
            if ((rng_next() & 1ULL) != 0ULL) {
                wr_le32(out + p, v);
            } else {
                wr_be32(out + p, v);
            }
        } else if (op == 3U && len >= 8U) {
            /* Interesting 64-bit boundary value (LE or BE) */
            size_t p = (size_t)rng_u32((uint32_t)(len - 7U));
            uint64_t v = k_interesting_u64[rng_u32(
                (uint32_t)(sizeof(k_interesting_u64) / sizeof(k_interesting_u64[0])))];
            if ((rng_next() & 1ULL) != 0ULL) {
                wr_le64(out + p, v);
            } else {
                wr_be64(out + p, v);
            }
        } else if (op == 4U) {
            /* Zero or 0xFF burst */
            size_t span = 1U + (size_t)rng_u32((uint32_t)(len - pos < 32U ? len - pos : 32U));
            memset(out + pos, (rng_next() & 1ULL) ? 0xFF : 0x00, span);
        } else if (op == 5U && len >= 2U) {
            /* Random slice copy */
            size_t src = (size_t)rng_u32((uint32_t)len);
            size_t max_copy = len - (src > pos ? src : pos);
            if (max_copy > 0U) {
                size_t span = 1U + (size_t)rng_u32((uint32_t)(max_copy < 48U ? max_copy : 48U));
                memmove(out + pos, out + src, span);
            }
        } else {
            /* Preserve magic bytes on some iterations to reach deeper parser paths */
            size_t keep = len < 8U ? len : 8U;
            memcpy(out, seed, keep);
        }
    }

    return len;
}

static void fuzz_elf64(void) {
    uint8_t seed[512];
    size_t seed_len = build_seed_elf64(seed, sizeof(seed));
    uint8_t work[FUZZ_MAX_BUF_LEN];

    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; i++) {
        size_t mlen = mutate_buffer(seed, seed_len, work, sizeof(work));
        /* Keep ELF magic on 60% of iterations to stress PHDR/SHDR/DYNAMIC loops */
        if (mlen >= 4U && (i % 5U) < 3U) {
            memcpy(work, seed, 4U);
        }
        uint8_t *exact = (uint8_t *)malloc(mlen > 0U ? mlen : 1U);
        CHECK(exact != NULL);
        if (mlen > 0U) {
            memcpy(exact, work, mlen);
        }

        int rc = kira_elf_parse(exact, mlen, &g_elf_info);
        if (rc == KIRA_ELF_OK) {
            g_fuzz_accepted++;
            CHECK(g_elf_info.stored_phdr_count <= KIRA_ELF_MAX_PHDRS);
            (void)kira_elf_find_phdr(&g_elf_info, KIRA_ELF_PT_LOAD, 0U, NULL);
        } else {
            g_fuzz_rejected++;
        }
        (void)kira_elf_check_16k_compat_buf(exact, mlen, &g_elf_16k);

        free(exact);
        g_fuzz_total_runs++;
    }
}

static void fuzz_pe32plus(void) {
    uint8_t seed[1536];
    size_t seed_len = build_seed_pe32plus(seed, sizeof(seed));
    uint8_t work[FUZZ_MAX_BUF_LEN];

    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; i++) {
        size_t mlen = mutate_buffer(seed, seed_len, work, sizeof(work));
        /* Keep MZ + PE signature on 60% of iterations to stress Optional/Section/Import paths */
        if (mlen >= 0x84U && (i % 5U) < 3U) {
            work[0] = 'M';
            work[1] = 'Z';
            wr_le32(work + 0x3C, 0x80U);
            wr_le32(work + 0x80, KIRA_PE_NT_SIGNATURE);
        }
        uint8_t *exact = (uint8_t *)malloc(mlen > 0U ? mlen : 1U);
        CHECK(exact != NULL);
        if (mlen > 0U) {
            memcpy(exact, work, mlen);
        }

        int rc = kira_pe_parse(exact, mlen, &g_pe_info);
        if (rc == KIRA_PE_OK) {
            g_fuzz_accepted++;
            CHECK(g_pe_info.section_count <= KIRA_PE_MAX_SECTIONS);
            CHECK(g_pe_info.import_count <= KIRA_PE_MAX_IMPORTS);
            kira_pe_get_security(&g_pe_info, &g_pe_sec);
            size_t out_off = 0U;
            (void)kira_pe_rva_to_offset(&g_pe_info, g_pe_info.entry_rva, &out_off);
        } else {
            g_fuzz_rejected++;
        }

        free(exact);
        g_fuzz_total_runs++;
    }
}

static void fuzz_macho64(void) {
    uint8_t seed_thin[512];
    size_t thin_len = build_seed_macho64(seed_thin, sizeof(seed_thin));

    /* Build a valid 2-slice Fat64 seed as well */
    uint8_t seed_fat[1280];
    memset(seed_fat, 0, sizeof(seed_fat));
    wr_be32(seed_fat + 0, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(seed_fat + 4, 2U);
    wr_be32(seed_fat + 8, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_be32(seed_fat + 12, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    wr_be64(seed_fat + 16, 128ULL);
    wr_be64(seed_fat + 24, thin_len);
    wr_be32(seed_fat + 32, 12U);
    wr_be32(seed_fat + 40, KIRA_MACHO_CPU_TYPE_X86_64);
    wr_be32(seed_fat + 44, KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL);
    wr_be64(seed_fat + 48, 128ULL + thin_len);
    wr_be64(seed_fat + 56, thin_len);
    wr_be32(seed_fat + 64, 12U);
    memcpy(seed_fat + 128U, seed_thin, thin_len);
    memcpy(seed_fat + 128U + thin_len, seed_thin, thin_len);
    wr_le32(seed_fat + 128U + thin_len + 4U, KIRA_MACHO_CPU_TYPE_X86_64);
    wr_le32(seed_fat + 128U + thin_len + 8U, KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL);

    CHECK(kira_macho_parse(seed_fat, sizeof(seed_fat), &g_macho_idx, &g_macho_slice) == KIRA_MACHO_OK);

    uint8_t work[FUZZ_MAX_BUF_LEN];
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; i++) {
        bool use_fat = ((i % 3U) == 0U);
        const uint8_t *base = use_fat ? seed_fat : seed_thin;
        size_t base_len = use_fat ? sizeof(seed_fat) : thin_len;

        size_t mlen = mutate_buffer(base, base_len, work, sizeof(work));
        if (mlen >= 4U && (i % 5U) < 3U) {
            memcpy(work, base, 4U);
        }
        uint8_t *exact = (uint8_t *)malloc(mlen > 0U ? mlen : 1U);
        CHECK(exact != NULL);
        if (mlen > 0U) {
            memcpy(exact, work, mlen);
        }

        int rc = kira_macho_parse(exact, mlen, &g_macho_idx, &g_macho_slice);
        if (rc == KIRA_MACHO_OK) {
            g_fuzz_accepted++;
            CHECK(g_macho_idx.slice_count <= KIRA_MACHO_MAX_FAT_ARCHS);
            (void)kira_macho_get_security_info(&g_macho_slice, &g_macho_sec);
            (void)kira_macho_verify_truss_wx(&g_macho_slice);
            for (uint32_t s = 0U; s < g_macho_idx.slice_count; s++) {
                uint64_t off = g_macho_idx.slices[s].slice_offset;
                uint64_t sz = g_macho_idx.slices[s].slice_size;
                if (off <= (uint64_t)mlen && sz <= (uint64_t)mlen - off) {
                    if (kira_macho_parse_slice(exact + (size_t)off, (size_t)sz, &g_macho_slice) == KIRA_MACHO_OK) {
                        (void)kira_macho_get_security_info(&g_macho_slice, &g_macho_sec);
                    }
                }
            }
        } else {
            g_fuzz_rejected++;
        }

        free(exact);
        g_fuzz_total_runs++;
    }
}

static void fuzz_dex(void) {
    uint8_t seed[256];
    size_t seed_len = build_seed_dex(seed, sizeof(seed));
    uint8_t work[FUZZ_MAX_BUF_LEN];

    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; i++) {
        size_t mlen = mutate_buffer(seed, seed_len, work, sizeof(work));
        /* Repair magic + Adler-32 on 40% of iterations to stress section bounds */
        if (mlen >= KIRA_DEX_HEADER_SIZE && (i % 5U) < 2U) {
            memcpy(work, "dex\n039\0", 8U);
            uint32_t fsz = (uint32_t)mlen;
            if ((i % 4U) == 0U) {
                wr_le32(work + 32, fsz);
                wr_le32(work + 36, KIRA_DEX_HEADER_SIZE);
                wr_le32(work + 40, KIRA_DEX_ENDIAN_CONSTANT);
            }
            uint32_t csum = kira_dex_adler32(work + KIRA_DEX_CHECKSUM_START,
                                             mlen - KIRA_DEX_CHECKSUM_START);
            wr_le32(work + 8, csum);
        }

        uint8_t *exact = (uint8_t *)malloc(mlen > 0U ? mlen : 1U);
        CHECK(exact != NULL);
        if (mlen > 0U) {
            memcpy(exact, work, mlen);
        }

        int rc = kira_dex_parse(exact, mlen, &g_dex_info);
        if (rc == KIRA_DEX_OK) {
            g_fuzz_accepted++;
        } else {
            g_fuzz_rejected++;
        }
        (void)kira_dex_parse_header_only(exact, mlen, &g_dex_info);

        /* Also fuzz ULEB128 decoder across mutated bytes */
        uint32_t uval = 0U;
        size_t ulen = 0U;
        size_t off = (mlen > 0U) ? (size_t)rng_u32((uint32_t)mlen) : 0U;
        (void)kira_dex_decode_uleb128(exact, mlen, off, &uval, &ulen);

        free(exact);
        g_fuzz_total_runs++;
    }
}

int main(void) {
    test_targeted_elf64();
    test_targeted_pe32plus();
    test_targeted_macho64();
    test_targeted_dex();

    fuzz_elf64();
    fuzz_pe32plus();
    fuzz_macho64();
    fuzz_dex();

    printf("PASS runtime_parsers_adversarial (seed=0x%016" PRIX64 "):"
           " targeted_checks=%" PRIu64
           " fuzz_runs=%" PRIu64 " (ELF64=%u PE32+=%u MachO64=%u DEX=%u)"
           " accepted=%" PRIu64 " rejected=%" PRIu64 "\n",
           (uint64_t)ADV_RNG_SEED,
           g_targeted_checks,
           g_fuzz_total_runs,
           FUZZ_ITERS_PER_PARSER,
           FUZZ_ITERS_PER_PARSER,
           FUZZ_ITERS_PER_PARSER,
           FUZZ_ITERS_PER_PARSER,
           g_fuzz_accepted,
           g_fuzz_rejected);
    return 0;
}
