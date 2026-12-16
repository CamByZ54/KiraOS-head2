#define _POSIX_C_SOURCE 200809L

#include "kira_macho.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Little-endian & big-endian builders for constructing synthetic Mach-O / Fat binaries */
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

static size_t align8(size_t n) {
    return (n + 7U) & ~7U;
}

static size_t append_dylib_cmd(uint8_t *dst,
                               uint32_t cmd,
                               const char *path,
                               uint32_t current_ver,
                               uint32_t compat_ver) {
    size_t path_len = strlen(path) + 1U;
    size_t cmdsize = align8(KIRA_MACHO_DYLIB_CMD_MIN_SIZE + path_len);
    memset(dst, 0, cmdsize);
    put_le32(dst + 0, cmd);
    put_le32(dst + 4, (uint32_t)cmdsize);
    put_le32(dst + 8, KIRA_MACHO_DYLIB_CMD_MIN_SIZE);
    put_le32(dst + 12, 2U);
    put_le32(dst + 16, current_ver);
    put_le32(dst + 20, compat_ver);
    memcpy(dst + KIRA_MACHO_DYLIB_CMD_MIN_SIZE, path, path_len);
    return cmdsize;
}

static size_t append_main_cmd(uint8_t *dst, uint64_t entryoff, uint64_t stacksize) {
    memset(dst, 0, KIRA_MACHO_MAIN_CMD_SIZE);
    put_le32(dst + 0, KIRA_MACHO_LC_MAIN);
    put_le32(dst + 4, KIRA_MACHO_MAIN_CMD_SIZE);
    put_le64(dst + 8, entryoff);
    put_le64(dst + 16, stacksize);
    return KIRA_MACHO_MAIN_CMD_SIZE;
}

static size_t append_seg64_cmd(uint8_t *dst,
                               const char *segname,
                               uint64_t vmaddr,
                               uint64_t vmsize,
                               uint64_t fileoff,
                               uint64_t filesize,
                               uint32_t maxprot,
                               uint32_t initprot) {
    memset(dst, 0, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
    put_le32(dst + 0, KIRA_MACHO_LC_SEGMENT_64);
    put_le32(dst + 4, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
    size_t nlen = strlen(segname);
    if (nlen > 16U) {
        nlen = 16U;
    }
    memcpy(dst + 8, segname, nlen);
    put_le64(dst + 24, vmaddr);
    put_le64(dst + 32, vmsize);
    put_le64(dst + 40, fileoff);
    put_le64(dst + 48, filesize);
    put_le32(dst + 56, maxprot);
    put_le32(dst + 60, initprot);
    put_le32(dst + 64, 0U);
    put_le32(dst + 68, 0U);
    return KIRA_MACHO_SEG64_CMD_MIN_SIZE;
}

/* Build a valid thin Mach-O 64-bit executable */
static size_t build_macho64_exec(uint8_t *buf,
                                 size_t buf_cap,
                                 uint32_t cputype,
                                 uint32_t cpusubtype,
                                 uint64_t entryoff,
                                 uint64_t stacksize,
                                 const char *dylib1,
                                 const char *dylib2) {
    assert(buf_cap >= 1024U);
    memset(buf, 0, 1024U);

    size_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint32_t ncmds = 0;

    pos += append_seg64_cmd(buf + pos,
                            "__TEXT",
                            0x100000000ULL,
                            0x4000ULL,
                            0ULL,
                            512ULL,
                            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE,
                            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    ncmds++;

    pos += append_main_cmd(buf + pos, entryoff, stacksize);
    ncmds++;

    if (dylib1) {
        pos += append_dylib_cmd(buf + pos,
                                KIRA_MACHO_LC_LOAD_DYLIB,
                                dylib1,
                                (1319U << 16) | (100U << 8) | 3U,
                                (1U << 16) | (0U << 8) | 0U);
        ncmds++;
    }
    if (dylib2) {
        pos += append_dylib_cmd(buf + pos,
                                KIRA_MACHO_LC_LOAD_WEAK_DYLIB,
                                dylib2,
                                (2U << 16) | (5U << 8) | 1U,
                                (1U << 16) | (0U << 8) | 0U);
        ncmds++;
    }

    uint32_t sizeofcmds = (uint32_t)(pos - KIRA_MACHO_HEADER64_SIZE);

    put_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    put_le32(buf + 4, cputype);
    put_le32(buf + 8, cpusubtype);
    put_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    put_le32(buf + 16, ncmds);
    put_le32(buf + 20, sizeofcmds);
    put_le32(buf + 24, KIRA_MACHO_MH_NOUNDEFS | KIRA_MACHO_MH_DYLDLINK |
                       KIRA_MACHO_MH_TWOLEVEL | KIRA_MACHO_MH_PIE);
    put_le32(buf + 28, 0U);

    return 1024U;
}

/* Build a valid thin Mach-O 64-bit dynamic library (MH_DYLIB) */
static size_t build_macho64_dylib(uint8_t *buf, size_t buf_cap, uint32_t cputype) {
    assert(buf_cap >= 512U);
    memset(buf, 0, 512U);

    size_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint32_t ncmds = 0;

    pos += append_dylib_cmd(buf + pos,
                            KIRA_MACHO_LC_ID_DYLIB,
                            "@rpath/libkira_core.dylib",
                            (1U << 16) | (8U << 8) | 0U,
                            (1U << 16) | (0U << 8) | 0U);
    ncmds++;

    pos += append_dylib_cmd(buf + pos,
                            KIRA_MACHO_LC_LOAD_DYLIB,
                            "/usr/lib/libSystem.B.dylib",
                            (1336U << 16) | (0U << 8) | 0U,
                            (1U << 16) | (0U << 8) | 0U);
    ncmds++;

    /* LC_UUID */
    put_le32(buf + pos + 0, KIRA_MACHO_LC_UUID);
    put_le32(buf + pos + 4, KIRA_MACHO_UUID_CMD_SIZE);
    for (uint8_t i = 0; i < 16U; i++) {
        buf[pos + 8 + i] = (uint8_t)(0xA0U + i);
    }
    pos += KIRA_MACHO_UUID_CMD_SIZE;
    ncmds++;

    uint32_t sizeofcmds = (uint32_t)(pos - KIRA_MACHO_HEADER64_SIZE);

    put_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    put_le32(buf + 4, cputype);
    put_le32(buf + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    put_le32(buf + 12, KIRA_MACHO_MH_DYLIB);
    put_le32(buf + 16, ncmds);
    put_le32(buf + 20, sizeofcmds);
    put_le32(buf + 24, KIRA_MACHO_MH_NOUNDEFS | KIRA_MACHO_MH_DYLDLINK | KIRA_MACHO_MH_TWOLEVEL);
    put_le32(buf + 28, 0U);

    return 512U;
}

static void test_thin_x86_64_execute(void) {
    uint8_t bin[1024];
    size_t len = build_macho64_exec(bin,
                                    sizeof(bin),
                                    KIRA_MACHO_CPU_TYPE_X86_64,
                                    KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL,
                                    0x240ULL,
                                    0x100000ULL,
                                    "/usr/lib/libSystem.B.dylib",
                                    "/System/Library/Frameworks/Metal.framework/Metal");

    assert(kira_macho_detect_format(bin, len) == KIRA_MACHO_FMT_THIN64);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    int rc = kira_macho_parse(bin, len, &idx, &s);
    assert(rc == KIRA_MACHO_OK);
    assert(idx.format == KIRA_MACHO_FMT_THIN64);
    assert(!idx.is_fat);
    assert(idx.slice_count == 1U);

    assert(s.magic == KIRA_MACHO_MAGIC_64);
    assert(!s.is_big_endian);
    assert(s.cputype == KIRA_MACHO_CPU_TYPE_X86_64);
    assert(strcmp(kira_macho_cputype_str(s.cputype), "x86_64") == 0);
    assert(s.filetype == KIRA_MACHO_MH_EXECUTE);
    assert(strcmp(kira_macho_filetype_str(s.filetype), "MH_EXECUTE") == 0);
    assert(s.is_pie);
    assert(!s.has_wx_segment);

    assert(s.has_main);
    assert(s.entryoff == 0x240ULL);
    assert(s.stacksize == 0x100000ULL);

    assert(s.dylib_count == 2U);
    assert(s.total_dylib_count == 2U);
    assert(s.dylibs[0].cmd == KIRA_MACHO_LC_LOAD_DYLIB);
    assert(strcmp(s.dylibs[0].path, "/usr/lib/libSystem.B.dylib") == 0);
    assert(s.dylibs[1].cmd == KIRA_MACHO_LC_LOAD_WEAK_DYLIB);
    assert(kira_macho_has_dylib(&s, "libSystem.B.dylib"));
    assert(kira_macho_has_dylib(&s, "Metal.framework"));
    assert(!kira_macho_has_dylib(&s, "NonExistent.dylib"));

    char ver[32];
    assert(kira_macho_format_version(s.dylibs[0].current_version, ver, sizeof(ver)) == KIRA_MACHO_OK);
    assert(strcmp(ver, "1319.100.3") == 0);

    assert(s.segment_count == 1U);
    assert(strcmp(s.segments[0].segname, "__TEXT") == 0);

    char summary[512];
    assert(kira_macho_format_summary(&idx, &s, summary, sizeof(summary)) == KIRA_MACHO_OK);
    assert(strstr(summary, "x86_64") != NULL);
    assert(strstr(summary, "MH_EXECUTE") != NULL);
}

static void test_thin_arm64_dylib(void) {
    uint8_t bin[512];
    size_t len = build_macho64_dylib(bin, sizeof(bin), KIRA_MACHO_CPU_TYPE_ARM64);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    int rc = kira_macho_parse(bin, len, &idx, &s);
    assert(rc == KIRA_MACHO_OK);
    assert(!idx.is_fat);
    assert(idx.slice_count == 1U);

    assert(s.cputype == KIRA_MACHO_CPU_TYPE_ARM64);
    assert(strcmp(kira_macho_cputype_str(s.cputype), "ARM64") == 0);
    assert(s.filetype == KIRA_MACHO_MH_DYLIB);
    assert(strcmp(kira_macho_filetype_str(s.filetype), "MH_DYLIB") == 0);
    assert(!s.has_main);
    assert(s.has_id_dylib);
    assert(strcmp(s.id_dylib.path, "@rpath/libkira_core.dylib") == 0);
    assert(s.dylib_count == 1U);
    assert(strcmp(s.dylibs[0].path, "/usr/lib/libSystem.B.dylib") == 0);
    assert(s.has_uuid);
    assert(s.uuid[0] == 0xA0U && s.uuid[15] == 0xAFU);
}

static void test_universal_fat32_x86_64_and_arm64(void) {
    uint8_t slice_x64[1024];
    uint8_t slice_arm64[1024];
    size_t len_x64 = build_macho64_exec(slice_x64,
                                        sizeof(slice_x64),
                                        KIRA_MACHO_CPU_TYPE_X86_64,
                                        KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL,
                                        0x300ULL,
                                        0ULL,
                                        "/usr/lib/libSystem.B.dylib",
                                        NULL);
    size_t len_arm = build_macho64_exec(slice_arm64,
                                        sizeof(slice_arm64),
                                        KIRA_MACHO_CPU_TYPE_ARM64,
                                        KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL,
                                        0x380ULL,
                                        0x200000ULL,
                                        "/usr/lib/libSystem.B.dylib",
                                        "/usr/lib/libc++.1.dylib");

    /* Universal Fat layout: 8-byte header + 2*20-byte fat_arch + slices at 0x100 and 0x500 */
    uint8_t fat[0x900];
    memset(fat, 0, sizeof(fat));

    put_be32(fat + 0, KIRA_MACHO_FAT_MAGIC);
    put_be32(fat + 4, 2U);

    /* Slice 0: x86_64 at 0x100 */
    put_be32(fat + 8 + 0, KIRA_MACHO_CPU_TYPE_X86_64);
    put_be32(fat + 8 + 4, KIRA_MACHO_CPU_SUBTYPE_X86_64_ALL);
    put_be32(fat + 8 + 8, 0x100U);
    put_be32(fat + 8 + 12, (uint32_t)len_x64);
    put_be32(fat + 8 + 16, 12U);

    /* Slice 1: ARM64 at 0x500 */
    put_be32(fat + 28 + 0, KIRA_MACHO_CPU_TYPE_ARM64);
    put_be32(fat + 28 + 4, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    put_be32(fat + 28 + 8, 0x500U);
    put_be32(fat + 28 + 12, (uint32_t)len_arm);
    put_be32(fat + 28 + 16, 14U);

    memcpy(fat + 0x100, slice_x64, len_x64);
    memcpy(fat + 0x500, slice_arm64, len_arm);

    assert(kira_macho_detect_format(fat, sizeof(fat)) == KIRA_MACHO_FMT_FAT32);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t primary;
    int rc = kira_macho_parse(fat, sizeof(fat), &idx, &primary);
    assert(rc == KIRA_MACHO_OK);
    assert(idx.is_fat);
    assert(idx.format == KIRA_MACHO_FMT_FAT32);
    assert(idx.slice_count == 2U);

    const kira_macho_fat_arch_t *x64_arch = kira_macho_find_slice(&idx, KIRA_MACHO_CPU_TYPE_X86_64);
    const kira_macho_fat_arch_t *arm_arch = kira_macho_find_slice(&idx, KIRA_MACHO_CPU_TYPE_ARM64);
    assert(x64_arch != NULL);
    assert(arm_arch != NULL);
    assert(kira_macho_find_slice(&idx, KIRA_MACHO_CPU_TYPE_POWERPC64) == NULL);

    assert(x64_arch->slice_offset == 0x100ULL);
    assert(arm_arch->slice_offset == 0x500ULL);

    kira_macho_slice_t x64_slice;
    assert(kira_macho_parse_slice(fat + x64_arch->slice_offset,
                                  (size_t)x64_arch->slice_size,
                                  &x64_slice) == KIRA_MACHO_OK);
    assert(x64_slice.entryoff == 0x300ULL);
    assert(x64_slice.dylib_count == 1U);

    kira_macho_slice_t arm_slice;
    assert(kira_macho_parse_slice(fat + arm_arch->slice_offset,
                                  (size_t)arm_arch->slice_size,
                                  &arm_slice) == KIRA_MACHO_OK);
    assert(arm_slice.entryoff == 0x380ULL);
    assert(arm_slice.stacksize == 0x200000ULL);
    assert(arm_slice.dylib_count == 2U);
    assert(kira_macho_has_dylib(&arm_slice, "libc++.1.dylib"));
}

static void test_universal_fat64(void) {
    uint8_t slice_arm64[512];
    size_t len_arm = build_macho64_dylib(slice_arm64, sizeof(slice_arm64), KIRA_MACHO_CPU_TYPE_ARM64);

    uint8_t fat64[0x400];
    memset(fat64, 0, sizeof(fat64));
    put_be32(fat64 + 0, KIRA_MACHO_FAT_MAGIC_64);
    put_be32(fat64 + 4, 1U);
    put_be32(fat64 + 8 + 0, KIRA_MACHO_CPU_TYPE_ARM64);
    put_be32(fat64 + 8 + 4, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    put_be64(fat64 + 8 + 8, 0x100ULL);
    put_be64(fat64 + 8 + 16, (uint64_t)len_arm);
    put_be32(fat64 + 8 + 24, 14U);
    put_be32(fat64 + 8 + 28, 0U);
    memcpy(fat64 + 0x100, slice_arm64, len_arm);

    assert(kira_macho_detect_format(fat64, sizeof(fat64)) == KIRA_MACHO_FMT_FAT64);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t primary;
    assert(kira_macho_parse(fat64, sizeof(fat64), &idx, &primary) == KIRA_MACHO_OK);
    assert(idx.is_fat && idx.format == KIRA_MACHO_FMT_FAT64);
    assert(idx.slice_count == 1U);
    assert(primary.filetype == KIRA_MACHO_MH_DYLIB);
}

static void test_big_endian_macho64(void) {
    uint8_t be_bin[128];
    memset(be_bin, 0, sizeof(be_bin));
    /* Header: BE magic 0xFEEDFACF, PowerPC64, MH_EXECUTE, 1 cmd (LC_MAIN) */
    put_be32(be_bin + 0, KIRA_MACHO_MAGIC_64);
    put_be32(be_bin + 4, KIRA_MACHO_CPU_TYPE_POWERPC64);
    put_be32(be_bin + 8, 0U);
    put_be32(be_bin + 12, KIRA_MACHO_MH_EXECUTE);
    put_be32(be_bin + 16, 1U);
    put_be32(be_bin + 20, KIRA_MACHO_MAIN_CMD_SIZE);
    put_be32(be_bin + 24, KIRA_MACHO_MH_PIE);
    put_be32(be_bin + 28, 0U);

    /* LC_MAIN in big-endian */
    put_be32(be_bin + 32 + 0, KIRA_MACHO_LC_MAIN);
    put_be32(be_bin + 32 + 4, KIRA_MACHO_MAIN_CMD_SIZE);
    put_be64(be_bin + 32 + 8, 0x60ULL);
    put_be64(be_bin + 32 + 16, 0x8000ULL);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    assert(kira_macho_parse(be_bin, sizeof(be_bin), &idx, &s) == KIRA_MACHO_OK);
    assert(s.is_big_endian);
    assert(s.cputype == KIRA_MACHO_CPU_TYPE_POWERPC64);
    assert(s.has_main);
    assert(s.entryoff == 0x60ULL);
    assert(s.stacksize == 0x8000ULL);
}

static void test_bounds_and_malformed_inputs(void) {
    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    uint8_t buf[1024];

    /* NULL args */
    assert(kira_macho_parse(NULL, 100, &idx, &s) == KIRA_MACHO_ERR_ARGS);
    assert(kira_macho_parse(buf, 100, NULL, &s) == KIRA_MACHO_ERR_ARGS);

    /* Truncated magic / header */
    memset(buf, 0, sizeof(buf));
    assert(kira_macho_parse(buf, 2, &idx, &s) == KIRA_MACHO_ERR_TRUNCATED);
    put_le32(buf, KIRA_MACHO_MAGIC_64);
    assert(kira_macho_parse(buf, 16, &idx, &s) == KIRA_MACHO_ERR_TRUNCATED);

    /* Bad magic */
    put_le32(buf, 0x12345678U);
    assert(kira_macho_parse(buf, 64, &idx, &s) == KIRA_MACHO_ERR_MAGIC);

    /* sizeofcmds exceeds buffer (including UINT32_MAX overflow & off-by-one OOB) */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le32(buf + 20, 0xFFFF0000U);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);
    put_le32(buf + 20, 0xFFFFFFFFU);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);
    put_le32(buf + 20, (uint32_t)(sizeof(buf) - KIRA_MACHO_HEADER64_SIZE + 1U));
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);

    /* ncmds * 8 > sizeofcmds rejection */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le32(buf + 16, 100U);
    put_le32(buf + 20, 64U);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);

    /* Load command with cmdsize == 0 (infinite-loop DoS rejection) */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le32(buf + 32 + 4, 0U);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_INVALID);

    /* Load command with cmdsize < 8 (infinite-loop / underflow guard) */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le32(buf + 32 + 4, 4U);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_INVALID);

    /* Load command cmdsize exceeding sizeofcmds */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le32(buf + 32 + 4, 9999U);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);

    /* LC_MAIN with entryoff >= slice_size */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x2000ULL, 0, NULL, NULL);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_MAIN_BOUNDS);

    /* LC_SEGMENT_64 with fileoff + filesize overflow and OOB zero-size fileoff */
    build_macho64_exec(buf, sizeof(buf), KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    put_le64(buf + 32 + 40, UINT64_MAX - 16ULL);
    put_le64(buf + 32 + 48, 64ULL);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_SEG_BOUNDS);
    put_le64(buf + 32 + 40, 0xFFFFULL);
    put_le64(buf + 32 + 48, 0ULL);
    assert(kira_macho_parse(buf, sizeof(buf), &idx, &s) == KIRA_MACHO_ERR_SEG_BOUNDS);

    /* LC_LOAD_DYLIB with unterminated path string and OOB name offset */
    memset(buf, 0, sizeof(buf));
    put_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    put_le32(buf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    put_le32(buf + 8, 0U);
    put_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    put_le32(buf + 16, 1U);
    put_le32(buf + 20, 32U);
    put_le32(buf + 32 + 0, KIRA_MACHO_LC_LOAD_DYLIB);
    put_le32(buf + 32 + 4, 32U);
    put_le32(buf + 32 + 8, 24U);
    memset(buf + 32 + 24, 'A', 8); /* no NUL terminator! */
    assert(kira_macho_parse(buf, 128, &idx, &s) == KIRA_MACHO_ERR_DYLIB_STR);
    put_le32(buf + 32 + 8, 32U); /* name_off == cmdsize (OOB) */
    assert(kira_macho_parse(buf, 128, &idx, &s) == KIRA_MACHO_ERR_DYLIB_STR);
    put_le32(buf + 32 + 8, 8U); /* name_off < 24 (inside header) */
    assert(kira_macho_parse(buf, 128, &idx, &s) == KIRA_MACHO_ERR_DYLIB_STR);

    /* LC_LOAD_DYLINKER with '..' path traversal */
    memset(buf, 0, sizeof(buf));
    put_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    put_le32(buf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    put_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    put_le32(buf + 16, 1U);
    put_le32(buf + 20, 32U);
    put_le32(buf + 32 + 0, KIRA_MACHO_LC_LOAD_DYLINKER);
    put_le32(buf + 32 + 4, 32U);
    put_le32(buf + 32 + 8, 12U);
    memcpy(buf + 32 + 12, "/usr/lib/../dyld", 17U);
    assert(kira_macho_parse(buf, 128, &idx, &s) == KIRA_MACHO_ERR_DYLIB_STR);

    /* LC_ENCRYPTION_INFO_64 with cryptoff + cryptsize overflow / OOB */
    memset(buf, 0, sizeof(buf));
    put_le32(buf + 0, KIRA_MACHO_MAGIC_64);
    put_le32(buf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    put_le32(buf + 12, KIRA_MACHO_MH_EXECUTE);
    put_le32(buf + 16, 1U);
    put_le32(buf + 20, 24U);
    put_le32(buf + 32 + 0, KIRA_MACHO_LC_ENCRYPTION_INFO_64);
    put_le32(buf + 32 + 4, 24U);
    put_le32(buf + 32 + 8, 0xFFFFF000U);  /* cryptoff */
    put_le32(buf + 32 + 12, 0x00002000U); /* wraps 32-bit and exceeds slice_size */
    put_le32(buf + 32 + 16, 1U);
    assert(kira_macho_parse(buf, 128, &idx, &s) == KIRA_MACHO_ERR_LC_BOUNDS);

    /* Fat binary with overlapping slices */
    uint8_t fat[0x400];
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, KIRA_MACHO_FAT_MAGIC);
    put_be32(fat + 4, 2U);
    put_be32(fat + 8 + 0, KIRA_MACHO_CPU_TYPE_X86_64);
    put_be32(fat + 8 + 8, 0x100U);
    put_be32(fat + 8 + 12, 0x200U);
    put_be32(fat + 28 + 0, KIRA_MACHO_CPU_TYPE_ARM64);
    put_be32(fat + 28 + 8, 0x180U); /* overlaps [0x100, 0x300) */
    put_be32(fat + 28 + 12, 0x200U);
    assert(kira_macho_parse(fat, sizeof(fat), &idx, &s) == KIRA_MACHO_ERR_FAT_OVERLAP);

    /* Fat binary with slice CPU mismatch */
    uint8_t slice_x64[1024];
    size_t len_x64 = build_macho64_exec(slice_x64, sizeof(slice_x64),
                                        KIRA_MACHO_CPU_TYPE_X86_64, 3, 0x200, 0, NULL, NULL);
    uint8_t bad_fat[0x600];
    memset(bad_fat, 0, sizeof(bad_fat));
    put_be32(bad_fat + 0, KIRA_MACHO_FAT_MAGIC);
    put_be32(bad_fat + 4, 1U);
    put_be32(bad_fat + 8 + 0, KIRA_MACHO_CPU_TYPE_ARM64); /* claims ARM64 */
    put_be32(bad_fat + 8 + 8, 0x100U);
    put_be32(bad_fat + 8 + 12, (uint32_t)len_x64);
    memcpy(bad_fat + 0x100, slice_x64, len_x64);          /* actually x86_64 */
    assert(kira_macho_parse(bad_fat, sizeof(bad_fat), &idx, &s) == KIRA_MACHO_ERR_FAT_MISMATCH);

    /* Fat binary with 0 slices or nfat_arch > KIRA_MACHO_MAX_FAT_ARCHS */
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, KIRA_MACHO_FAT_MAGIC);
    put_be32(fat + 4, 0U);
    assert(kira_macho_parse(fat, sizeof(fat), &idx, &s) == KIRA_MACHO_ERR_FAT_COUNT);
    put_be32(fat + 4, KIRA_MACHO_MAX_FAT_ARCHS + 1U);
    assert(kira_macho_parse(fat, sizeof(fat), &idx, &s) == KIRA_MACHO_ERR_FAT_COUNT);
}

static void test_security_summary_and_pie(void) {
    uint8_t bin[1024];
    memset(bin, 0, sizeof(bin));

    size_t pos = KIRA_MACHO_HEADER64_SIZE;
    uint32_t ncmds = 0;

    pos += append_seg64_cmd(bin + pos,
                            "__TEXT",
                            0x100000000ULL,
                            0x4000ULL,
                            0ULL,
                            512ULL,
                            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE,
                            KIRA_MACHO_VM_PROT_READ | KIRA_MACHO_VM_PROT_EXECUTE);
    ncmds++;

    /* Append LC_CODE_SIGNATURE pointing to bytes [512, 640) */
    put_le32(bin + pos + 0, KIRA_MACHO_LC_CODE_SIGNATURE);
    put_le32(bin + pos + 4, KIRA_MACHO_LINKEDIT_CMD_SIZE);
    put_le32(bin + pos + 8, 512U);
    put_le32(bin + pos + 12, 128U);
    pos += KIRA_MACHO_LINKEDIT_CMD_SIZE;
    ncmds++;

    uint32_t sizeofcmds = (uint32_t)(pos - KIRA_MACHO_HEADER64_SIZE);
    put_le32(bin + 0, KIRA_MACHO_MAGIC_64);
    put_le32(bin + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    put_le32(bin + 8, KIRA_MACHO_CPU_SUBTYPE_ARM64_ALL);
    put_le32(bin + 12, KIRA_MACHO_MH_EXECUTE);
    put_le32(bin + 16, ncmds);
    put_le32(bin + 20, sizeofcmds);
    put_le32(bin + 24, KIRA_MACHO_MH_PIE | KIRA_MACHO_MH_NO_HEAP_EXECUTION);
    put_le32(bin + 28, 0U);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    /* Without __LINKEDIT, LC_CODE_SIGNATURE must fail __LINKEDIT containment */
    assert(kira_macho_parse(bin, sizeof(bin), &idx, &s) == KIRA_MACHO_ERR_LINKEDIT);

    /* Add __LINKEDIT covering [512, 640) */
    pos += append_seg64_cmd(bin + pos,
                            "__LINKEDIT",
                            0x100004000ULL,
                            0x4000ULL,
                            512ULL,
                            128ULL,
                            KIRA_MACHO_VM_PROT_READ,
                            KIRA_MACHO_VM_PROT_READ);
    ncmds++;
    sizeofcmds = (uint32_t)(pos - KIRA_MACHO_HEADER64_SIZE);
    put_le32(bin + 16, ncmds);
    put_le32(bin + 20, sizeofcmds);

    assert(kira_macho_parse(bin, sizeof(bin), &idx, &s) == KIRA_MACHO_OK);

    assert(kira_macho_has_pie(&s));
    assert(!kira_macho_has_pie(NULL));

    kira_macho_security_t sec;
    assert(kira_macho_get_security_info(NULL, &sec) == KIRA_MACHO_ERR_ARGS);
    assert(kira_macho_get_security_info(&s, NULL) == KIRA_MACHO_ERR_ARGS);
    assert(kira_macho_get_security_info(&s, &sec) == KIRA_MACHO_OK);
    assert(sec.has_pie);
    assert(sec.no_heap_exec);
    assert(!sec.allows_stack_exec);
    assert(sec.has_code_signature);
    assert(!sec.has_wx_segment);

    /* Clear MH_PIE & MH_NO_HEAP_EXECUTION and verify detection flips */
    put_le32(bin + 24, KIRA_MACHO_MH_ALLOW_STACK_EXECUTION);
    assert(kira_macho_parse(bin, sizeof(bin), &idx, &s) == KIRA_MACHO_OK);
    assert(!kira_macho_has_pie(&s));
    assert(kira_macho_get_security_info(&s, &sec) == KIRA_MACHO_OK);
    assert(!sec.has_pie);
    assert(!sec.no_heap_exec);
    assert(sec.allows_stack_exec);
    assert(sec.has_code_signature);
    assert(kira_macho_verify_truss_wx(&s) == KIRA_MACHO_ERR_WX_VIOLATION);

    /* Verify W^X segment rejection */
    put_le32(bin + 24, KIRA_MACHO_MH_PIE);
    put_le32(bin + KIRA_MACHO_HEADER64_SIZE + 56, 7U);
    put_le32(bin + KIRA_MACHO_HEADER64_SIZE + 60, 7U); /* R|W|X */
    assert(kira_macho_parse(bin, sizeof(bin), &idx, &s) == KIRA_MACHO_OK);
    assert(s.has_wx_segment);
    assert(kira_macho_verify_truss_wx(&s) == KIRA_MACHO_ERR_WX_VIOLATION);
}

static void test_file_roundtrip(void) {
    const char *tmp_path = "/tmp/kira_test_macho_bin";
    const char *sym_path = "/tmp/kira_test_macho_sym";
    uint8_t bin[1024];
    size_t len = build_macho64_exec(bin,
                                    sizeof(bin),
                                    KIRA_MACHO_CPU_TYPE_ARM64,
                                    KIRA_MACHO_CPU_SUBTYPE_ARM64E,
                                    0x180ULL,
                                    0x40000ULL,
                                    "/usr/lib/libSystem.B.dylib",
                                    NULL);

    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    assert(fwrite(bin, 1, len, fp) == len);
    fclose(fp);

    kira_macho_fat_index_t idx;
    kira_macho_slice_t s;
    assert(kira_macho_parse_file(tmp_path, &idx, &s) == KIRA_MACHO_OK);
    assert(idx.slice_count == 1U);
    assert(s.cputype == KIRA_MACHO_CPU_TYPE_ARM64);
    assert(s.entryoff == 0x180ULL);
    assert(kira_macho_has_dylib(&s, "libSystem.B.dylib"));
    assert(kira_macho_has_pie(&s));

    /* Reject symlink via O_NOFOLLOW */
    unlink(sym_path);
    assert(symlink(tmp_path, sym_path) == 0);
    assert(kira_macho_parse_file(sym_path, &idx, &s) == KIRA_MACHO_ERR_IO);
    unlink(sym_path);

    /* Reject non-regular files (directory and /dev/null) */
    assert(kira_macho_parse_file(".", &idx, &s) == KIRA_MACHO_ERR_IO);
    assert(kira_macho_parse_file("/dev/null", &idx, &s) == KIRA_MACHO_ERR_IO);

    remove(tmp_path);
    assert(kira_macho_parse_file("/tmp/kira_nonexistent_macho_xyz", &idx, &s) == KIRA_MACHO_ERR_IO);
}

int main(void) {
    test_thin_x86_64_execute();
    test_thin_arm64_dylib();
    test_universal_fat32_x86_64_and_arm64();
    test_universal_fat64();
    test_big_endian_macho64();
    test_bounds_and_malformed_inputs();
    test_security_summary_and_pie();
    test_file_roundtrip();

    printf("test_macho: all 8 test suites passed (0 warnings, strict bounds verified)\n");
    return 0;
}
