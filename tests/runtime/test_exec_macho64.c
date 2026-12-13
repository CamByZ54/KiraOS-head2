#include "kira_exec_macho64.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_u64_le(uint8_t *p, uint64_t v) {
    write_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_u32_le(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static void write_seg64(uint8_t *p,
                        const char *name,
                        uint64_t vmaddr,
                        uint64_t vmsize,
                        uint64_t fileoff,
                        uint64_t filesize,
                        uint32_t maxprot,
                        uint32_t initprot) {
    memset(p, 0, sizeof(kira_macho64_segment_cmd_t));
    write_u32_le(p + 0, KIRA_MACHO64_LC_SEGMENT_64);
    write_u32_le(p + 4, (uint32_t)sizeof(kira_macho64_segment_cmd_t));
    size_t nlen = strlen(name);
    if (nlen > 16U) {
        nlen = 16U;
    }
    memcpy(p + 8, name, nlen);
    write_u64_le(p + 24, vmaddr);
    write_u64_le(p + 32, vmsize);
    write_u64_le(p + 40, fileoff);
    write_u64_le(p + 48, filesize);
    write_u32_le(p + 56, maxprot);
    write_u32_le(p + 60, initprot);
    write_u32_le(p + 64, 0U); /* nsects */
    write_u32_le(p + 68, 0U); /* flags */
}

static size_t build_minimal_macho64(uint8_t *buf,
                                    size_t cap,
                                    uint32_t magic,
                                    uint32_t cputype,
                                    uint32_t pagezero_prot,
                                    uint32_t text_prot,
                                    uint32_t data_prot) {
    const char *dylib_path = "/usr/lib/libSystem.B.dylib";
    size_t dylib_str_len = strlen(dylib_path) + 1U;
    size_t dylib_cmdsize = sizeof(kira_macho64_dylib_cmd_t) + dylib_str_len;
    dylib_cmdsize = (dylib_cmdsize + 7U) & ~7U;

    size_t sizeofcmds = (3U * sizeof(kira_macho64_segment_cmd_t)) +
                        sizeof(kira_macho64_entry_point_cmd_t) +
                        dylib_cmdsize;

    const size_t text_fileoff = 0U;
    const size_t entry_fileoff = 0x400U;
    const size_t text_filesize = 0x1000U;
    const size_t data_fileoff = 0x1000U;
    const size_t data_filesize = 0x1000U;
    const size_t total_size = data_fileoff + data_filesize;

    assert(total_size <= cap);
    memset(buf, 0, total_size);

    /* Mach-O 64 header */
    write_u32_le(buf + 0, magic);
    write_u32_le(buf + 4, cputype);
    write_u32_le(buf + 8, 3U); /* CPU_SUBTYPE_X86_64_ALL */
    write_u32_le(buf + 12, 2U); /* MH_EXECUTE */
    write_u32_le(buf + 16, 5U); /* ncmds */
    write_u32_le(buf + 20, (uint32_t)sizeofcmds);
    write_u32_le(buf + 24, 0x200000U); /* MH_PIE */
    write_u32_le(buf + 28, 0U);

    size_t off = sizeof(kira_macho64_header_t);

    /* 1. __PAGEZERO */
    write_seg64(buf + off, "__PAGEZERO",
                0x0000000000000000ULL, 0x0000000100000000ULL,
                0U, 0U,
                KIRA_MACHO64_VM_PROT_NONE, pagezero_prot);
    off += sizeof(kira_macho64_segment_cmd_t);

    /* 2. __TEXT (RX) */
    write_seg64(buf + off, "__TEXT",
                0x0000000100000000ULL, text_filesize,
                text_fileoff, text_filesize,
                KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_EXECUTE,
                text_prot);
    off += sizeof(kira_macho64_segment_cmd_t);

    /* 3. __DATA (RW) */
    write_seg64(buf + off, "__DATA",
                0x0000000100001000ULL, data_filesize,
                data_fileoff, data_filesize,
                KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE,
                data_prot);
    off += sizeof(kira_macho64_segment_cmd_t);

    /* 4. LC_MAIN */
    write_u32_le(buf + off + 0, KIRA_MACHO64_LC_MAIN);
    write_u32_le(buf + off + 4, (uint32_t)sizeof(kira_macho64_entry_point_cmd_t));
    write_u64_le(buf + off + 8, entry_fileoff);
    write_u64_le(buf + off + 16, 0U);
    off += sizeof(kira_macho64_entry_point_cmd_t);

    /* 5. LC_LOAD_DYLIB */
    write_u32_le(buf + off + 0, KIRA_MACHO64_LC_LOAD_DYLIB);
    write_u32_le(buf + off + 4, (uint32_t)dylib_cmdsize);
    write_u32_le(buf + off + 8, (uint32_t)sizeof(kira_macho64_dylib_cmd_t));
    write_u32_le(buf + off + 12, 2U);
    write_u32_le(buf + off + 16, 0x05000000U);
    write_u32_le(buf + off + 20, 0x00010000U);
    memcpy(buf + off + sizeof(kira_macho64_dylib_cmd_t), dylib_path, dylib_str_len);
    off += dylib_cmdsize;

    assert(off == sizeof(kira_macho64_header_t) + sizeofcmds);
    assert(off < entry_fileoff);

    /* Real x86_64 machine code:
     *   endbr64                (f3 0f 1e fa)
     *   lea rax, [rdi + 100]   (48 8d 47 64)
     *   ret                    (c3)
     */
    static const uint8_t x86_64_code[] = {
        0xF3U, 0x0FU, 0x1EU, 0xFAU,
        0x48U, 0x8DU, 0x47U, 0x64U,
        0xC3U
    };
    memcpy(buf + entry_fileoff, x86_64_code, sizeof(x86_64_code));

    /* Sample initialized data in __DATA */
    static const uint8_t sample_data[] = { 0x4BU, 0x49U, 0x52U, 0x41U };
    memcpy(buf + data_fileoff, sample_data, sizeof(sample_data));

    return total_size;
}

static void test_live_load_and_execute(void) {
    uint8_t *buf = calloc(1U, 0x2000U);
    assert(buf != NULL);

    size_t len = build_minimal_macho64(
        buf, 0x2000U,
        KIRA_MACHO64_MAGIC,
        KIRA_MACHO64_CPU_TYPE_X86_64,
        KIRA_MACHO64_VM_PROT_NONE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_EXECUTE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE);

    kira_exec_macho64_image_t img;
    int rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_OK);
    assert(img.loaded);
    assert(img.has_pagezero);
    assert(img.has_main);
    assert(img.segment_count == 3U);
    assert(img.dylib_count == 1U);
    assert(strcmp(img.dylibs[0], "/usr/lib/libSystem.B.dylib") == 0);

    /* Verify __DATA is mapped RW and contains initialized bytes */
    assert(strcmp(img.segments[2].segname, "__DATA") == 0);
    assert(img.segments[2].is_mapped);
    uint8_t *data_ptr = (uint8_t *)img.segments[2].mapped_base;
    assert(memcmp(data_ptr, "KIRA", 4U) == 0);
    data_ptr[4] = 0x55U;
    assert(data_ptr[4] == 0x55U);

    /* Execute live x86_64 entry point: entry(50) == 150 */
    int64_t result = 0;
    rc = kira_exec_macho64_run(&img, 50, &result);
    assert(rc == KIRA_MACHO64_OK);
    assert(result == 150);

    /* Verify second invocation with negative input: entry(-25) == 75 */
    rc = kira_exec_macho64_run(&img, -25, &result);
    assert(rc == KIRA_MACHO64_OK);
    assert(result == 75);

    kira_exec_macho64_unload(&img);
    assert(!img.loaded);
    assert(img.segment_count == 0U);
    free(buf);
    printf("PASS: test_live_load_and_execute (entry(50) == 150)\n");
}

static void test_reject_rwe_segment(void) {
    uint8_t *buf = calloc(1U, 0x2000U);
    assert(buf != NULL);

    size_t len = build_minimal_macho64(
        buf, 0x2000U,
        KIRA_MACHO64_MAGIC,
        KIRA_MACHO64_CPU_TYPE_X86_64,
        KIRA_MACHO64_VM_PROT_NONE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE | KIRA_MACHO64_VM_PROT_EXECUTE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE);

    kira_exec_macho64_image_t img;
    int rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_ERR_WX_VIOLATION);
    assert(!img.loaded);

    free(buf);
    printf("PASS: test_reject_rwe_segment\n");
}

static void test_reject_nonzero_pagezero(void) {
    uint8_t *buf = calloc(1U, 0x2000U);
    assert(buf != NULL);

    size_t len = build_minimal_macho64(
        buf, 0x2000U,
        KIRA_MACHO64_MAGIC,
        KIRA_MACHO64_CPU_TYPE_X86_64,
        KIRA_MACHO64_VM_PROT_READ,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_EXECUTE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE);

    kira_exec_macho64_image_t img;
    int rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_ERR_BAD_PAGEZERO);
    assert(!img.loaded);

    free(buf);
    printf("PASS: test_reject_nonzero_pagezero\n");
}

static void test_reject_truncated_load_commands(void) {
    uint8_t *buf = calloc(1U, 0x2000U);
    assert(buf != NULL);

    size_t len = build_minimal_macho64(
        buf, 0x2000U,
        KIRA_MACHO64_MAGIC,
        KIRA_MACHO64_CPU_TYPE_X86_64,
        KIRA_MACHO64_VM_PROT_NONE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_EXECUTE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE);

    /* Case A: sizeofcmds claims more bytes than buffer length */
    kira_exec_macho64_image_t img;
    int rc = kira_exec_macho64_load(buf, sizeof(kira_macho64_header_t) + 16U, &img);
    assert(rc == KIRA_MACHO64_ERR_TRUNCATED);
    assert(!img.loaded);

    /* Case B: first load command's cmdsize exceeds sizeofcmds */
    write_u32_le(buf + sizeof(kira_macho64_header_t) + 4U, 0x10000U);
    rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_ERR_TRUNCATED);
    assert(!img.loaded);

    free(buf);
    printf("PASS: test_reject_truncated_load_commands\n");
}

static void test_reject_invalid_magic_and_cpu(void) {
    uint8_t *buf = calloc(1U, 0x2000U);
    assert(buf != NULL);

    size_t len = build_minimal_macho64(
        buf, 0x2000U,
        0xCAFEBABEU,
        KIRA_MACHO64_CPU_TYPE_X86_64,
        KIRA_MACHO64_VM_PROT_NONE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_EXECUTE,
        KIRA_MACHO64_VM_PROT_READ | KIRA_MACHO64_VM_PROT_WRITE);

    kira_exec_macho64_image_t img;
    int rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_ERR_BAD_MAGIC);

    /* Fix magic, set unsupported CPU type */
    write_u32_le(buf + 0, KIRA_MACHO64_MAGIC);
    write_u32_le(buf + 4, 0x00000012U); /* CPU_TYPE_POWERPC */
    rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_ERR_UNSUPPORTED_CPU);

    /* ARM64 image loads cleanly (validation passes), but run rejects arch mismatch on x86_64 */
    write_u32_le(buf + 4, KIRA_MACHO64_CPU_TYPE_ARM64);
    rc = kira_exec_macho64_load(buf, len, &img);
    assert(rc == KIRA_MACHO64_OK);
    int64_t out = 0;
    rc = kira_exec_macho64_run(&img, 10, &out);
    assert(rc == KIRA_MACHO64_ERR_ARCH_MISMATCH);
    kira_exec_macho64_unload(&img);

    free(buf);
    printf("PASS: test_reject_invalid_magic_and_cpu\n");
}

int main(void) {
    test_live_load_and_execute();
    test_reject_rwe_segment();
    test_reject_nonzero_pagezero();
    test_reject_truncated_load_commands();
    test_reject_invalid_magic_and_cpu();
    printf("ALL MACHO64 TESTS PASSED\n");
    return 0;
}
