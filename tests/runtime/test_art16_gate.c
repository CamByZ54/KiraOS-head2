/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Unit tests for RFC-W39 N149 Kira-ART16Gate
 * (Android 15-17 16 KiB ELF/RELRO + .dm DexMetadata + gbm_gralloc Page-Alignment Gate)
 */

#include "kira_art16_gate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_checks;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr64le(uint8_t *p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32le(p + 4, (uint32_t)(v >> 32));
}

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} test_phdr_t;

static size_t build_elf64(uint8_t *buf, size_t cap, const test_phdr_t *phdrs, uint16_t phnum) {
    size_t needed = 64U + (size_t)phnum * 56U;
    CHECK(needed <= cap, "synthetic ELF64 buffer capacity sufficient");
    memset(buf, 0, needed);

    buf[0] = 0x7FU;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[4] = 2U; /* ELFCLASS64 */
    buf[5] = 1U; /* ELFDATA2LSB */
    buf[6] = 1U; /* EV_CURRENT */
    wr16le(buf + 16U, 3U);     /* ET_DYN */
    wr16le(buf + 18U, 183U);   /* EM_AARCH64 */
    wr32le(buf + 20U, 1U);     /* e_version */
    wr64le(buf + 32U, 64ULL);  /* e_phoff */
    wr16le(buf + 52U, 64U);    /* e_ehsize */
    wr16le(buf + 54U, 56U);    /* e_phentsize */
    wr16le(buf + 56U, phnum);  /* e_phnum */

    for (uint16_t i = 0U; i < phnum; ++i) {
        uint8_t *p = buf + 64U + (size_t)i * 56U;
        wr32le(p + 0U,  phdrs[i].p_type);
        wr32le(p + 4U,  phdrs[i].p_flags);
        wr64le(p + 8U,  phdrs[i].p_offset);
        wr64le(p + 16U, phdrs[i].p_vaddr);
        wr64le(p + 24U, phdrs[i].p_vaddr);
        wr64le(p + 32U, phdrs[i].p_filesz);
        wr64le(p + 40U, phdrs[i].p_memsz);
        wr64le(p + 48U, phdrs[i].p_align);
    }
    return needed;
}

static size_t append_zip_lfh(uint8_t *buf,
                             size_t cap,
                             size_t off,
                             const char *name,
                             uint16_t method,
                             uint32_t crc32,
                             const uint8_t *payload,
                             uint32_t comp_sz,
                             uint32_t uncomp_sz) {
    size_t nlen = strlen(name);
    size_t total = off + 30U + nlen + (size_t)comp_sz;
    CHECK(total <= cap, "synthetic ZIP buffer capacity sufficient");

    wr32le(buf + off + 0U,  0x04034B50U);
    wr16le(buf + off + 4U,  20U);
    wr16le(buf + off + 6U,  0U);
    wr16le(buf + off + 8U,  method);
    wr16le(buf + off + 10U, 0U);
    wr16le(buf + off + 12U, 0U);
    wr32le(buf + off + 14U, crc32);
    wr32le(buf + off + 18U, comp_sz);
    wr32le(buf + off + 22U, uncomp_sz);
    wr16le(buf + off + 26U, (uint16_t)nlen);
    wr16le(buf + off + 28U, 0U);
    memcpy(buf + off + 30U, name, nlen);
    if (payload != NULL && comp_sz > 0U) {
        memcpy(buf + off + 30U + nlen, payload, (size_t)comp_sz);
    }
    return total;
}

static void test_elf64_16k_valid(void) {
    uint8_t buf[512];
    kira_art16_report_t rep;

    /* 1. Compliant 16 KiB ELF64 with 2 PT_LOAD (16 KiB & 64 KiB) + 16 KiB-aligned RELRO */
    const test_phdr_t phdrs_aligned[3] = {
        { 1U,          5U, 0x0000ULL, 0x0000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL },
        { 1U,          6U, 0x4000ULL, 0x8000ULL, 0x6000ULL, 0x8000ULL, 0x10000ULL },
        { 0x6474E552U, 4U, 0x4000ULL, 0x8000ULL, 0x4000ULL, 0x4000ULL, 1ULL }
    };
    size_t len = build_elf64(buf, sizeof(buf), phdrs_aligned, 3U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_OK,
          "compliant 16 KiB ELF64 passes");
    CHECK(rep.pt_load_count == 2U, "pt_load_count == 2");
    CHECK(rep.min_load_align == 0x4000ULL, "min_load_align == 16384");
    CHECK(rep.relro_aligned, "relro_aligned is true");
    CHECK(rep.status == KIRA_ART16_OK, "report status is OK");

    /* 2. Compliant when RELRO ends mid-page BUT occupies entire remainder of RW PT_LOAD */
    const test_phdr_t phdrs_full_relro[3] = {
        { 1U,          5U, 0x0000ULL, 0x0000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL },
        { 1U,          6U, 0x4000ULL, 0x8000ULL, 0x1200ULL, 0x1200ULL, 0x4000ULL },
        { 0x6474E552U, 4U, 0x4000ULL, 0x8000ULL, 0x1200ULL, 0x1200ULL, 1ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_full_relro, 3U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_OK,
          "RELRO occupying full RW PT_LOAD remainder passes");
    CHECK(rep.relro_aligned, "full-remainder RELRO sets relro_aligned=true");

    /* 3. Compliant ELF64 with no PT_GNU_RELRO and NULL out pointer */
    const test_phdr_t phdrs_no_relro[1] = {
        { 1U, 5U, 0x0123ULL, 0x10123ULL, 0x2000ULL, 0x2000ULL, 0x4000ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_no_relro, 1U);
    CHECK(kira_art16_verify_elf64(buf, len, NULL) == KIRA_ART16_OK,
          "congruent non-zero offset/vaddr mod 16 KiB passes with NULL report");
}

static void test_elf64_misaligned_and_invalid(void) {
    uint8_t buf[512];
    kira_art16_report_t rep;

    /* 1. Legacy 4 KiB PT_LOAD p_align (0x1000) -> ERR_ALIGN_LOAD */
    const test_phdr_t phdrs_4k[2] = {
        { 1U, 5U, 0x0000ULL, 0x0000ULL, 0x2000ULL, 0x2000ULL, 0x1000ULL },
        { 1U, 6U, 0x2000ULL, 0x4000ULL, 0x1000ULL, 0x1000ULL, 0x4000ULL }
    };
    size_t len = build_elf64(buf, sizeof(buf), phdrs_4k, 2U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_ALIGN_LOAD,
          "4 KiB PT_LOAD p_align rejected");
    CHECK(rep.min_load_align == 0x1000ULL, "min_load_align records 4096");
    CHECK(rep.status == KIRA_ART16_ERR_ALIGN_LOAD, "report status records ERR_ALIGN_LOAD");

    /* 2. Non-congruent p_offset % 16384 != p_vaddr % 16384 -> ERR_ALIGN_LOAD */
    const test_phdr_t phdrs_incongruent[1] = {
        { 1U, 5U, 0x1000ULL, 0x2000ULL, 0x2000ULL, 0x2000ULL, 0x4000ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_incongruent, 1U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_ALIGN_LOAD,
          "p_offset % 16384 != p_vaddr % 16384 rejected");

    /* 3. Non-power-of-two p_align -> ERR_ALIGN_LOAD */
    const test_phdr_t phdrs_nonpow2[1] = {
        { 1U, 5U, 0x0000ULL, 0x0000ULL, 0x2000ULL, 0x2000ULL, 0x6000ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_nonpow2, 1U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_ALIGN_LOAD,
          "non-power-of-two p_align rejected");

    /* 4. Unaligned PT_GNU_RELRO ending mid-page with trailing RW .data -> ERR_ALIGN_RELRO */
    const test_phdr_t phdrs_bad_relro[3] = {
        { 1U,          5U, 0x0000ULL, 0x0000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL },
        { 1U,          6U, 0x4000ULL, 0x8000ULL, 0x6000ULL, 0x8000ULL, 0x4000ULL },
        { 0x6474E552U, 4U, 0x4000ULL, 0x8000ULL, 0x1800ULL, 0x1800ULL, 1ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_bad_relro, 3U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_ALIGN_RELRO,
          "mid-page RELRO with trailing RW data rejected");
    CHECK(!rep.relro_aligned, "relro_aligned is false on bad RELRO");

    /* 5. PT_GNU_RELRO outside any PT_LOAD -> ERR_ALIGN_RELRO */
    const test_phdr_t phdrs_oob_relro[2] = {
        { 1U,          6U, 0x0000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL, 0x4000ULL },
        { 0x6474E552U, 4U, 0x0000ULL, 0x10000ULL, 0x4000ULL, 0x4000ULL, 1ULL }
    };
    len = build_elf64(buf, sizeof(buf), phdrs_oob_relro, 2U);
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_ALIGN_RELRO,
          "RELRO outside PT_LOAD bounds rejected");

    /* 6. Invalid inputs: NULL, truncated, 32-bit ELF, big-endian ELF, bad magic */
    CHECK(kira_art16_verify_elf64(NULL, 64U, &rep) == KIRA_ART16_ERR_INVAL,
          "NULL ELF pointer rejected");
    CHECK(kira_art16_verify_elf64(buf, 32U, &rep) == KIRA_ART16_ERR_INVAL,
          "truncated ELF header rejected");
    CHECK(kira_art16_verify_elf64(buf, len - 1U, &rep) == KIRA_ART16_ERR_INVAL,
          "truncated phdr table rejected");
    buf[4] = 1U; /* ELFCLASS32 */
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_INVAL,
          "ELF32 rejected");
    buf[4] = 2U;
    buf[5] = 2U; /* ELFDATA2MSB */
    CHECK(kira_art16_verify_elf64(buf, len, &rep) == KIRA_ART16_ERR_INVAL,
          "big-endian ELF64 rejected");
}

static void test_apk_so_zip_offset(void) {
    CHECK(kira_art16_verify_apk_so_offset(0x4000ULL, 0U, 16384U) == KIRA_ART16_OK,
          "16 KiB aligned stored .so passes");
    CHECK(kira_art16_verify_apk_so_offset(0x100000ULL, 0U, 16384U) == KIRA_ART16_OK,
          "1 MiB aligned stored .so passes");
    CHECK(kira_art16_verify_apk_so_offset(0x1000ULL, 0U, 16384U) == KIRA_ART16_ERR_ZIP_OFFSET,
          "4 KiB aligned .so rejected for 16 KiB page size");
    CHECK(kira_art16_verify_apk_so_offset(0x4004ULL, 0U, 16384U) == KIRA_ART16_ERR_ZIP_OFFSET,
          "unaligned offset rejected");
    CHECK(kira_art16_verify_apk_so_offset(0x4000ULL, 8U, 16384U) == KIRA_ART16_ERR_ZIP_OFFSET,
          "DEFLATE compressed .so rejected");
    CHECK(kira_art16_verify_apk_so_offset(0x4000ULL, 0U, 0U) == KIRA_ART16_ERR_INVAL,
          "zero page_size rejected");
    CHECK(kira_art16_verify_apk_so_offset(0x4000ULL, 0U, 12000U) == KIRA_ART16_ERR_INVAL,
          "non-power-of-two page_size rejected");
}

static void test_dm_header_verification(void) {
    uint8_t dm[512];
    const uint8_t prof_v015[16] = { 'p', 'r', 'o', 0, '0', '1', '5', 0, 10, 20, 30, 40, 50, 60, 70, 80 };
    const uint8_t prof_v010[12] = { 'p', 'r', 'o', 0, '0', '1', '0', 0, 1, 2, 3, 4 };
    const uint8_t vdex_dummy[8] = { 'v', 'd', 'e', 'x', '0', '2', '7', 0 };

    uint32_t crc_v015 = kira_art16_crc32(prof_v015, sizeof(prof_v015));
    uint32_t crc_v010 = kira_art16_crc32(prof_v010, sizeof(prof_v010));
    uint32_t crc_vdex = kira_art16_crc32(vdex_dummy, sizeof(vdex_dummy));

    /* 1. Valid multi-entry .dm (primary.vdex + primary.prof v015 stored) */
    size_t off = append_zip_lfh(dm, sizeof(dm), 0U, "primary.vdex", 0U, crc_vdex,
                                vdex_dummy, (uint32_t)sizeof(vdex_dummy), (uint32_t)sizeof(vdex_dummy));
    off = append_zip_lfh(dm, sizeof(dm), off, "primary.prof", 0U, crc_v015,
                         prof_v015, (uint32_t)sizeof(prof_v015), (uint32_t)sizeof(prof_v015));
    CHECK(kira_art16_verify_dm_header(dm, off, crc_v015) == KIRA_ART16_OK,
          "valid multi-entry .dm with primary.prof v015 passes");
    CHECK(kira_art16_verify_dm_header(dm, off, 0U) == KIRA_ART16_OK,
          "valid .dm with expected_dex_crc32=0 passes self-CRC check");
    CHECK(kira_art16_verify_dm_header(dm, off, crc_v015 ^ 0xFFU) == KIRA_ART16_ERR_DM_CORRUPT,
          "CRC32 mismatch against expected_dex_crc32 rejected");

    /* Flip a payload byte -> stored CRC32 integrity mismatch */
    dm[off - 1U] ^= 0x01U;
    CHECK(kira_art16_verify_dm_header(dm, off, 0U) == KIRA_ART16_ERR_DM_CORRUPT,
          "corrupted payload byte caught by CRC32");

    /* 2. Valid baseline.prof v010 */
    off = append_zip_lfh(dm, sizeof(dm), 0U, "assets/dexopt/baseline.prof", 0U, crc_v010,
                         prof_v010, (uint32_t)sizeof(prof_v010), (uint32_t)sizeof(prof_v010));
    CHECK(kira_art16_verify_dm_header(dm, off, crc_v010) == KIRA_ART16_OK,
          "valid baseline.prof v010 passes");

    /* 3. Bad profile magic inside stored primary.prof */
    const uint8_t bad_prof[8] = { 'b', 'a', 'd', 0, '0', '1', '5', 0 };
    uint32_t bad_crc = kira_art16_crc32(bad_prof, sizeof(bad_prof));
    off = append_zip_lfh(dm, sizeof(dm), 0U, "primary.prof", 0U, bad_crc,
                         bad_prof, (uint32_t)sizeof(bad_prof), (uint32_t)sizeof(bad_prof));
    CHECK(kira_art16_verify_dm_header(dm, off, bad_crc) == KIRA_ART16_ERR_DM_CORRUPT,
          "invalid ART profile magic rejected");

    /* 4. Path traversal entry rejected */
    off = append_zip_lfh(dm, sizeof(dm), 0U, "../primary.prof", 0U, crc_v015,
                         prof_v015, (uint32_t)sizeof(prof_v015), (uint32_t)sizeof(prof_v015));
    CHECK(kira_art16_verify_dm_header(dm, off, crc_v015) == KIRA_ART16_ERR_DM_CORRUPT,
          "zip-slip path traversal in .dm rejected");

    /* 5. ZIP without any profile entry rejected */
    off = append_zip_lfh(dm, sizeof(dm), 0U, "primary.vdex", 0U, crc_vdex,
                         vdex_dummy, (uint32_t)sizeof(vdex_dummy), (uint32_t)sizeof(vdex_dummy));
    CHECK(kira_art16_verify_dm_header(dm, off, 0U) == KIRA_ART16_ERR_DM_CORRUPT,
          ".dm missing primary.prof/baseline.prof rejected");

    /* 6. NULL, empty, truncated, bad ZIP magic */
    CHECK(kira_art16_verify_dm_header(NULL, 64U, 0U) == KIRA_ART16_ERR_INVAL,
          "NULL .dm rejected");
    CHECK(kira_art16_verify_dm_header(dm, 0U, 0U) == KIRA_ART16_ERR_INVAL,
          "zero-length .dm rejected");
    CHECK(kira_art16_verify_dm_header(dm, 16U, 0U) == KIRA_ART16_ERR_DM_CORRUPT,
          "truncated .dm rejected");
    dm[0] = 0U;
    CHECK(kira_art16_verify_dm_header(dm, 40U, 0U) == KIRA_ART16_ERR_DM_CORRUPT,
          "bad ZIP magic rejected");
}

static void test_gralloc_stride_and_overflow(void) {
    /* 1. Valid 1920x1080 RGBA8888 (7680 * 1080 = 8294400 -> 16 KiB aligned = 8306688) */
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8306688ULL) == KIRA_ART16_OK,
          "1080p RGBA8888 16 KiB aligned buffer passes");

    /* 2. Valid 3840x2160 RGBA8888 with padded stride 16384 (16384 * 2160 = 35389440) */
    CHECK(kira_art16_verify_gralloc_stride(3840U, 2160U, 4U, 16384U, 35389440ULL) == KIRA_ART16_OK,
          "4K RGBA8888 padded stride passes");

    /* 3. Unaligned alloc_size (only 4 KiB aligned, not 16 KiB) */
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8294400ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "4 KiB-only aligned alloc_size rejected");

    /* 4. Under-allocated buffer */
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8290304ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "under-allocated 16 KiB aligned buffer rejected");

    /* 5. Stride smaller than width * bpp or not a multiple of bpp */
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7676U, 8306688ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "stride < width * bpp rejected");
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7682U, 8306688ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "stride not multiple of bpp rejected");
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 0U, 8306688ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "zero stride rejected (Waydroid #2457)");

    /* 6. 32-bit multiplication wrap-around overflow traps (must be caught in 64-bit) */
    /* 0x40000001 * 4 wraps to 4 in 32-bit! */
    CHECK(kira_art16_verify_gralloc_stride(0x40000001U, 1U, 4U, 64U, 16384ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "width * bpp 32-bit wrap-around caught in 64-bit");
    /* stride * height wraps in 32-bit: 0x00010000 * 0x00010001 = 0x100010000 > UINT32_MAX */
    CHECK(kira_art16_verify_gralloc_stride(16384U, 65537U, 4U, 65536U, 65536ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "stride * height 32-bit wrap-around caught in 64-bit");
    /* Maximum u32 * u32 -> near 2^64, alloc_size insufficient */
    CHECK(kira_art16_verify_gralloc_stride(0xFFFFFFFFU, 0xFFFFFFFFU, 4U, 0xFFFFFFFFU, 0xFFFF000000000000ULL) == KIRA_ART16_ERR_GRALLOC_STRIDE,
          "extreme u32x u32 overflow case safely rejected");

    /* 7. Invalid zero dimensions */
    CHECK(kira_art16_verify_gralloc_stride(0U, 1080U, 4U, 7680U, 8306688ULL) == KIRA_ART16_ERR_INVAL,
          "zero width returns ERR_INVAL");
    CHECK(kira_art16_verify_gralloc_stride(1920U, 0U, 4U, 7680U, 8306688ULL) == KIRA_ART16_ERR_INVAL,
          "zero height returns ERR_INVAL");
    CHECK(kira_art16_verify_gralloc_stride(1920U, 1080U, 0U, 7680U, 8306688ULL) == KIRA_ART16_ERR_INVAL,
          "zero bpp returns ERR_INVAL");
}

int main(void) {
    test_elf64_16k_valid();
    test_elf64_misaligned_and_invalid();
    test_apk_so_zip_offset();
    test_dm_header_verification();
    test_gralloc_stride_and_overflow();

    CHECK(kira_art16_selftest() == 0, "kira_art16_selftest() == 0");

    printf("PASS: test_art16_gate (%d checks)\n", g_checks);
    return 0;
}
