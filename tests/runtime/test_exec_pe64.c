#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_exec_pe64.h"
#include "kira_hugepage.h"
#include "kira_pe.h"
#include "../../src/runtime/win32/kira_pe.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void put_u16(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_u32(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_u64(uint8_t *buf, size_t off, uint64_t v) {
    put_u32(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    put_u32(buf, off + 4, (uint32_t)(v >> 32));
}

typedef struct {
    const char *name;
    uint32_t    va;
    uint32_t    vsize;
    uint32_t    raw_off;
    uint32_t    raw_size;
    uint32_t    chars;
} test_sec_spec_t;

/*
 * Build a valid minimal PE32+ header + section table into caller-allocated buf.
 * Layout:
 *   0x000..0x03F : DOS header (e_lfanew = 0x80)
 *   0x080..0x083 : "PE\0\0"
 *   0x084..0x097 : COFF header (20 bytes)
 *   0x098..0x187 : PE32+ Optional header (240 bytes, 16 data directories)
 *   0x188..      : Section headers (40 bytes each)
 *   size_of_headers = 0x400
 */
static void write_pe64_headers(uint8_t *buf,
                               uint32_t entry_rva,
                               uint64_t image_base,
                               uint32_t size_of_image,
                               const test_sec_spec_t *secs,
                               uint16_t num_secs,
                               uint32_t imp_rva,
                               uint32_t imp_size,
                               uint32_t reloc_rva,
                               uint32_t reloc_size) {
    /* DOS header */
    put_u16(buf, 0x00, KIRA_PE64_DOS_MAGIC);
    put_u32(buf, 0x3C, 0x80U);

    /* PE signature */
    put_u32(buf, 0x80, KIRA_PE64_PE_SIGNATURE);

    /* COFF header at 0x84 */
    put_u16(buf, 0x84 + 0, KIRA_PE64_MACHINE_AMD64);
    put_u16(buf, 0x84 + 2, num_secs);
    put_u16(buf, 0x84 + 16, 240U); /* SizeOfOptionalHeader */
    put_u16(buf, 0x84 + 18, 0x0022U); /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */

    /* Optional header (PE32+) at 0x98 */
    const size_t opt = 0x98U;
    put_u16(buf, opt + 0, KIRA_PE64_OPT_MAGIC_PE32PLUS);
    put_u32(buf, opt + 16, entry_rva);
    put_u64(buf, opt + 24, image_base);
    put_u32(buf, opt + 32, 0x1000U); /* SectionAlignment */
    put_u32(buf, opt + 36, 0x200U);  /* FileAlignment */
    put_u32(buf, opt + 56, size_of_image);
    put_u32(buf, opt + 60, 0x400U);  /* SizeOfHeaders */
    put_u16(buf, opt + 68, 3U);      /* WINDOWS_CUI */
    put_u16(buf, opt + 70, 0x0140U); /* DYNAMIC_BASE | NX_COMPAT */
    put_u32(buf, opt + 108, 16U);    /* NumberOfRvaAndSizes */

    /* Data Directories at opt + 112 */
    put_u32(buf, opt + 112U + KIRA_PE64_DIR_IMPORT * 8U, imp_rva);
    put_u32(buf, opt + 112U + KIRA_PE64_DIR_IMPORT * 8U + 4U, imp_size);
    put_u32(buf, opt + 112U + KIRA_PE64_DIR_BASERELOC * 8U, reloc_rva);
    put_u32(buf, opt + 112U + KIRA_PE64_DIR_BASERELOC * 8U + 4U, reloc_size);

    /* Section table at 0x188 */
    for (uint16_t i = 0; i < num_secs; i++) {
        size_t sh = 0x188U + (size_t)i * 40U;
        size_t nlen = strlen(secs[i].name);
        if (nlen > 8U) {
            nlen = 8U;
        }
        memcpy(buf + sh, secs[i].name, nlen);
        put_u32(buf, sh + 8, secs[i].vsize);
        put_u32(buf, sh + 12, secs[i].va);
        put_u32(buf, sh + 16, secs[i].raw_size);
        put_u32(buf, sh + 20, secs[i].raw_off);
        put_u32(buf, sh + 36, secs[i].chars);
    }
}

static void test_live_entry_const_and_math(void) {
    const size_t pe_len = 0x800U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc minimal PE buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t secs[1] = {
        { ".text", 0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0x1000U, 0x0000000140000000ULL, 0x2000U,
                       secs, 1U, 0U, 0U, 0U, 0U);

    /* mov eax, 0x1337; ret */
    const uint8_t code_const[] = { 0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3 };
    memcpy(pe + 0x400U, code_const, sizeof(code_const));

    kira_pe64_image_t img;
    kira_pe64_status_t st = kira_exec_pe64_load(pe, pe_len, &img);
    EXPECT(st == KIRA_PE64_OK, "load minimal PE32+ returning 0x1337");
    EXPECT(img.loaded, "image marked loaded");
    EXPECT(img.section_count == 1U, "section_count == 1");
    EXPECT(img.sections[0].mmap_prot == (PROT_READ | PROT_EXEC),
           ".text transitioned to PROT_READ|PROT_EXEC");

    uint64_t ret = 0U;
    st = kira_exec_pe64_call_entry(&img, 0U, 0U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK, "invoke entry point returning 0x1337");
    EXPECT(ret == 0x1337ULL, "entry point returned 0x1337");
    kira_exec_pe64_unload(&img);
    EXPECT(!img.loaded && img.base == NULL, "unload clears image");

    /* Replace .text with Win64 ABI math: return a * 3 + b (rcx * 3 + rdx) */
    memset(pe + 0x400U, 0, 0x200U);
    const uint8_t code_math[] = {
        0x48, 0x8D, 0x04, 0x49, /* lea rax, [rcx + rcx*2] */
        0x48, 0x01, 0xD0,       /* add rax, rdx */
        0xC3                    /* ret */
    };
    memcpy(pe + 0x400U, code_math, sizeof(code_math));

    st = kira_exec_pe64_load(pe, pe_len, &img);
    EXPECT(st == KIRA_PE64_OK, "load Win64 math PE32+");

    st = kira_exec_pe64_call_entry(&img, 100U, 37U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == 337ULL, "a*3 + b with (100, 37) == 337");

    st = kira_exec_pe64_call_entry(&img, 0x1000U, 0x42U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == 0x3042ULL, "a*3 + b with (0x1000, 0x42) == 0x3042");

    kira_exec_pe64_unload(&img);
    free(pe);
}

static void test_dir64_reloc_and_section_perms(void) {
    const size_t pe_len = 0xC00U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc reloc PE buffer");
    if (pe == NULL) {
        return;
    }

    const uint64_t pref_base = 0x0000000140000000ULL;
    const test_sec_spec_t secs[4] = {
        { ".text",  0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE },
        { ".rdata", 0x2000U, 0x200U, 0x600U, 0x200U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ },
        { ".data",  0x3000U, 0x200U, 0x800U, 0x200U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_WRITE },
        { ".reloc", 0x4000U, 0x200U, 0xA00U, 0x200U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ }
    };

    write_pe64_headers(pe, 0x1000U, pref_base, 0x5000U,
                       secs, 4U, 0U, 0U, 0x4000U, 12U);

    /* .text at 0x1000:
     *   0x1000: mov rax, [rip + 0x1FF9]  ; loads relocated ptr at 0x3000
     *   0x1007: mov rax, [rax]           ; derefs ptr into .rdata (0x2000)
     *   0x100A: inc qword ptr [rip + 0x1FF7] ; increments counter at 0x3008
     *   0x1011: ret
     */
    const uint8_t code[] = {
        0x48, 0x8B, 0x05, 0xF9, 0x1F, 0x00, 0x00,
        0x48, 0x8B, 0x00,
        0x48, 0xFF, 0x05, 0xF7, 0x1F, 0x00, 0x00,
        0xC3
    };
    memcpy(pe + 0x400U, code, sizeof(code));

    /* .rdata at 0x2000: magic constant */
    const uint64_t magic = 0xCAFEBABE12345678ULL;
    put_u64(pe, 0x600U, magic);

    /* .data at 0x3000: preferred VA of .rdata (to be DIR64-relocated) + counter */
    put_u64(pe, 0x800U, pref_base + 0x2000ULL);
    put_u64(pe, 0x808U, 0ULL);

    /* .reloc at 0x4000: page_rva = 0x3000, block_size = 12, [DIR64@0x000, ABS@0] */
    put_u32(pe, 0xA00U + 0U, 0x3000U);
    put_u32(pe, 0xA00U + 4U, 12U);
    put_u16(pe, 0xA00U + 8U, (uint16_t)((KIRA_PE64_REL_BASED_DIR64 << 12) | 0x000U));
    put_u16(pe, 0xA00U + 10U, (uint16_t)(KIRA_PE64_REL_BASED_ABSOLUTE << 12));

    kira_pe64_image_t img;
    kira_pe64_status_t st = kira_exec_pe64_load(pe, pe_len, &img);
    EXPECT(st == KIRA_PE64_OK, "load PE32+ with DIR64 relocations");
    EXPECT(img.relocs_applied == 1U, "exactly 1 DIR64 relocation applied");
    EXPECT(img.sections[0].mmap_prot == (PROT_READ | PROT_EXEC), ".text is RX");
    EXPECT(img.sections[1].mmap_prot == PROT_READ, ".rdata is R");
    EXPECT(img.sections[2].mmap_prot == (PROT_READ | PROT_WRITE), ".data is RW");

    uint64_t ret = 0U;
    st = kira_exec_pe64_call_entry(&img, 0U, 0U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == magic, "relocated pointer dereference returned magic");

    st = kira_exec_pe64_call_entry(&img, 0U, 0U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == magic, "second invocation returned magic");

    uint64_t counter = 0U;
    memcpy(&counter, (const uint8_t *)img.base + 0x3008U, sizeof(counter));
    EXPECT(counter == 2ULL, ".data counter incremented to 2 across calls");

    kira_exec_pe64_unload(&img);
    free(pe);
}

static void test_iat_resolution_and_live_stubs(void) {
    /* Direct resolve_import API checks */
    uint64_t addr = 0U;
    EXPECT(kira_exec_pe64_resolve_import("kernel32.dll", "GetCurrentProcessId", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve kernel32.dll!GetCurrentProcessId");
    EXPECT(kira_exec_pe64_resolve_import("KERNEL32.DLL", "GetTickCount64", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve KERNEL32.DLL!GetTickCount64 (case-insensitive DLL)");
    EXPECT(kira_exec_pe64_resolve_import("Kernel32.dll", "ExitProcess", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve Kernel32.dll!ExitProcess");
    EXPECT(kira_exec_pe64_resolve_import("kernel32.dll", "NoSuchFunc", &addr) == KIRA_PE64_ERR_IMPORT,
           "reject unknown function");
    EXPECT(kira_exec_pe64_resolve_import("unknown.dll", "ExitProcess", &addr) == KIRA_PE64_ERR_IMPORT,
           "reject unknown DLL");
    EXPECT(kira_exec_pe64_resolve_import(NULL, "ExitProcess", &addr) == KIRA_PE64_ERR_INVALID_ARG,
           "reject NULL dll_name");

    /* Build live PE32+ with Import Directory & IAT in .rdata */
    const size_t pe_len = 0xA00U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc IAT PE buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t secs[2] = {
        { ".text",  0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE },
        { ".rdata", 0x2000U, 0x400U, 0x600U, 0x400U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ }
    };

    /* Import directory at 0x2000 (2 descriptors: 1 active + 1 null = 40 bytes) */
    write_pe64_headers(pe, 0x1000U, 0x0000000140000000ULL, 0x3000U,
                       secs, 2U, 0x2000U, 40U, 0U, 0U);

    /* .text at 0x1000:
     *   rcx == 0 -> call IAT[0] (GetCurrentProcessId)
     *   rcx == 1 -> call IAT[1] (GetTickCount64)
     *   rcx == 2 -> mov rcx, rdx; call IAT[2] (ExitProcess)
     */
    const uint8_t code[] = {
        0x48, 0x83, 0xEC, 0x28,             /* 0x1000: sub rsp, 0x28 */
        0x48, 0x83, 0xF9, 0x01,             /* 0x1004: cmp rcx, 1 */
        0x74, 0x11,                         /* 0x1008: je 0x101B */
        0x48, 0x83, 0xF9, 0x02,             /* 0x100A: cmp rcx, 2 */
        0x74, 0x16,                         /* 0x100E: je 0x1026 */
        0xFF, 0x15, 0xEA, 0x10, 0x00, 0x00, /* 0x1010: call [rip + 0x10EA] (0x2100) */
        0x48, 0x83, 0xC4, 0x28,             /* 0x1016: add rsp, 0x28 */
        0xC3,                               /* 0x101A: ret */
        0xFF, 0x15, 0xE7, 0x10, 0x00, 0x00, /* 0x101B: call [rip + 0x10E7] (0x2108) */
        0x48, 0x83, 0xC4, 0x28,             /* 0x1021: add rsp, 0x28 */
        0xC3,                               /* 0x1025: ret */
        0x48, 0x89, 0xD1,                   /* 0x1026: mov rcx, rdx */
        0xFF, 0x15, 0xE1, 0x10, 0x00, 0x00, /* 0x1029: call [rip + 0x10E1] (0x2110) */
        0x48, 0x83, 0xC4, 0x28,             /* 0x102F: add rsp, 0x28 */
        0xC3                                /* 0x1033: ret */
    };
    memcpy(pe + 0x400U, code, sizeof(code));

    /* .rdata layout (file offset 0x600 == RVA 0x2000):
     *   +0x000 (RVA 0x2000): IMAGE_IMPORT_DESCRIPTOR (20 bytes) + NULL descriptor
     *   +0x080 (RVA 0x2080): ILT (4 * 8 bytes)
     *   +0x100 (RVA 0x2100): IAT (4 * 8 bytes)
     *   +0x180 (RVA 0x2180): "KERNEL32.dll\0"
     *   +0x1A0 (RVA 0x21A0): Hint(0) + "GetCurrentProcessId\0"
     *   +0x1C0 (RVA 0x21C0): Hint(0) + "GetTickCount64\0"
     *   +0x1E0 (RVA 0x21E0): Hint(0) + "ExitProcess\0"
     */
    const size_t rdata = 0x600U;
    put_u32(pe, rdata + 0x00U, 0x2080U); /* OriginalFirstThunk (ILT) */
    put_u32(pe, rdata + 0x0CU, 0x2180U); /* Name ("KERNEL32.dll") */
    put_u32(pe, rdata + 0x10U, 0x2100U); /* FirstThunk (IAT) */

    put_u64(pe, rdata + 0x80U, 0x21A0ULL);
    put_u64(pe, rdata + 0x88U, 0x21C0ULL);
    put_u64(pe, rdata + 0x90U, 0x21E0ULL);
    put_u64(pe, rdata + 0x98U, 0ULL);

    memcpy(pe + rdata + 0x180U, "KERNEL32.dll", 13U);
    memcpy(pe + rdata + 0x1A2U, "GetCurrentProcessId", 20U);
    memcpy(pe + rdata + 0x1C2U, "GetTickCount64", 15U);
    memcpy(pe + rdata + 0x1E2U, "ExitProcess", 12U);

    kira_pe64_image_t img;
    kira_pe64_status_t st = kira_exec_pe64_load(pe, pe_len, &img);
    EXPECT(st == KIRA_PE64_OK, "load PE32+ with kernel32.dll IAT");
    EXPECT(img.imports_resolved == 3U, "resolved all 3 IAT imports");

    uint64_t ret = 0U;
    st = kira_exec_pe64_call_entry(&img, 0U, 0U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == (uint64_t)getpid(),
           "live IAT call to GetCurrentProcessId matches getpid()");

    uint64_t tick1 = 0U, tick2 = 0U;
    st = kira_exec_pe64_call_entry(&img, 1U, 0U, 0U, 0U, &tick1);
    EXPECT(st == KIRA_PE64_OK && tick1 > 0U, "live IAT call to GetTickCount64 > 0");
    st = kira_exec_pe64_call_entry(&img, 1U, 0U, 0U, 0U, &tick2);
    EXPECT(st == KIRA_PE64_OK && tick2 >= tick1, "GetTickCount64 is monotonic");

    st = kira_exec_pe64_call_entry(&img, 2U, 42U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == 42ULL,
           "live IAT call to ExitProcess(42) trapped cleanly");

    kira_exec_pe64_unload(&img);
    free(pe);
}

static void test_security_and_validation_rejections(void) {
    const size_t pe_len = 0x800U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc validation PE buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t valid_sec[1] = {
        { ".text", 0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    kira_pe64_image_t img;

    /* 1. RWE section rejected (strict W^X) */
    const test_sec_spec_t rwe_sec[1] = {
        { ".text", 0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ |
          KIRA_PE64_SCN_MEM_WRITE | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, rwe_sec, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_WX_VIOLATION,
           "reject RWE section under strict W^X");

    /* 2. Bad e_lfanew (too small and out of bounds) */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u32(pe, 0x3C, 0x10U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_LFANEW,
           "reject e_lfanew < 64");

    put_u32(pe, 0x3C, 0xFFFFFF00U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_LFANEW,
           "reject out-of-bounds e_lfanew");

    /* 3. Truncated headers */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, 32U, &img) == KIRA_PE64_ERR_TRUNCATED,
           "reject 32-byte truncated DOS header");
    EXPECT(kira_exec_pe64_load(pe, 0x90U, &img) == KIRA_PE64_ERR_TRUNCATED,
           "reject truncated COFF/Optional header");
    EXPECT(kira_exec_pe64_load(pe, 0x190U, &img) == KIRA_PE64_ERR_TRUNCATED,
           "reject truncated section table");

    /* 4. Bad DOS magic */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u16(pe, 0x00, 0x4D5AU);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_DOS_MAGIC,
           "reject invalid DOS magic");

    /* 5. Bad PE signature */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u32(pe, 0x80, 0x58004550U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_PE_SIG,
           "reject invalid PE signature");

    /* 6. Invalid machine type (i386 & ARM64) */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u16(pe, 0x84, 0x014CU);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_MACHINE,
           "reject i386 machine type");

    put_u16(pe, 0x84, 0xAA64U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_MACHINE,
           "reject ARM64 machine type");

    /* 7. Invalid Optional Header magic (PE32 0x10B instead of PE32+ 0x20B) */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u16(pe, 0x98, 0x010BU);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_OPT_MAGIC,
           "reject PE32 optional header magic");

    /* 8. Entry point outside executable section */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1800U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject entry point outside executable section");

    /* 9. NULL arguments */
    EXPECT(kira_exec_pe64_load(NULL, pe_len, &img) == KIRA_PE64_ERR_INVALID_ARG,
           "reject NULL pe_bytes");
    EXPECT(kira_exec_pe64_call_entry(NULL, 0U, 0U, 0U, 0U, NULL) == KIRA_PE64_ERR_INVALID_ARG,
           "reject NULL img in call_entry");

    free(pe);
}

static void test_large_2mib_hugepage_and_ordinals(void) {
    /* 1. Verify Layer-3 PE selftest passes */
    EXPECT(kira_pe_selftest_layer3() == 0, "kira_pe_selftest_layer3() passes");

    /* 2. Verify ordinal & expanded KnownDlls import resolution */
    uint64_t addr = 0U;
    EXPECT(kira_exec_pe64_resolve_import("kernel32.dll", "#1", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve kernel32.dll ordinal #1 (GetCurrentProcessId)");
    EXPECT(kira_exec_pe64_resolve_import("kernel32.dll", "GetCurrentThreadId", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve kernel32.dll!GetCurrentThreadId");
    EXPECT(kira_exec_pe64_resolve_import("kernel32.dll", "QueryPerformanceCounter", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve kernel32.dll!QueryPerformanceCounter");
    EXPECT(kira_exec_pe64_resolve_import("ntdll.dll", "RtlExitUserProcess", &addr) == KIRA_PE64_OK && addr != 0U,
           "resolve ntdll.dll!RtlExitUserProcess");

    /* 3. Load & execute a 6 MiB PE32+ image (NO 4 MiB cap; 2 MiB HugePage tier) */
    const size_t pe_len = 0x800U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc 6 MiB virtual PE32+ header buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t secs[2] = {
        { ".text", 0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE },
        { ".data", 0x2000U, 0x5FE000U, 0x600U, 0x200U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_WRITE }
    };
    write_pe64_headers(pe, 0x1000U, 0x0000000140000000ULL, 0x00600000U,
                       secs, 2U, 0U, 0U, 0U, 0U);

    /* mov rax, 0x600000; ret */
    const uint8_t code[] = { 0xB8, 0x00, 0x00, 0x60, 0x00, 0xC3 };
    memcpy(pe + 0x400U, code, sizeof(code));

    kira_pe64_image_t img;
    kira_pe64_status_t st = kira_exec_pe64_load(pe, pe_len, &img);
    EXPECT(st == KIRA_PE64_OK, "load 6 MiB PE32+ image (no 4 MiB cap)");
    EXPECT(img.mapped_size >= 0x00600000U, "mapped_size >= 6 MiB");
    EXPECT(((uintptr_t)img.base & (KIRA_HUGEPAGE_SIZE - 1U)) == 0U,
           "6 MiB PE32+ image base is 2 MiB HugePage aligned");

    uint64_t ret = 0U;
    st = kira_exec_pe64_call_entry(&img, 0U, 0U, 0U, 0U, &ret);
    EXPECT(st == KIRA_PE64_OK && ret == 0x600000ULL, "6 MiB PE32+ entry returned 0x600000");

    kira_exec_pe64_unload(&img);
    free(pe);
}


static void test_adversarial_pe_headers_and_directories(void) {
    const size_t pe_len = 0x800U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc adversarial header PE buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t valid_sec[1] = {
        { ".text", 0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    kira_pe64_image_t img;

    /* 1. Overlapping sections in VA space */
    const test_sec_spec_t overlap_secs[2] = {
        { ".text", 0x1000U, 0x1500U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE },
        { ".data", 0x2000U, 0x200U, 0x600U, 0x200U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_WRITE }
    };
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x3000U, overlap_secs, 2U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject overlapping section virtual ranges");

    /* 2. Section VA inside PE headers (header-overwrite attack) */
    memset(pe, 0, pe_len);
    const test_sec_spec_t hdr_sec[1] = {
        { ".text", 0x0200U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0x0200U, 0x140000000ULL, 0x2000U, hdr_sec, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject section VA overlapping PE headers");

    /* 3. Integer overflow in section raw_offset + raw_size */
    memset(pe, 0, pe_len);
    const test_sec_spec_t raw_ovf[1] = {
        { ".text", 0x1000U, 0x200U, 0xFFFFFF00U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, raw_ovf, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject section raw_offset + raw_size uint32 overflow");

    /* 4. Integer overflow in section virtual_address + virtual_size */
    memset(pe, 0, pe_len);
    const test_sec_spec_t va_ovf[1] = {
        { ".text", 0xFFFFF000U, 0x2000U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0xFFFFF000U, 0x140000000ULL, 0x2000U, va_ovf, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject section virtual_address + virtual_size uint32 overflow");

    /* 5. Non-power-of-two section_alignment */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u32(pe, 0x98U + 32U, 0x1800U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject non-power-of-two section_alignment");

    /* 6. Unaligned section virtual_address */
    memset(pe, 0, pe_len);
    const test_sec_spec_t unaligned_sec[1] = {
        { ".text", 0x1004U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE }
    };
    write_pe64_headers(pe, 0x1004U, 0x140000000ULL, 0x2000U, unaligned_sec, 1U, 0U, 0U, 0U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject unaligned section virtual_address");

    /* 7. Negative e_lfanew (high bit set) & zero sections */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u32(pe, 0x3CU, 0x80000080U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_LFANEW,
           "reject negative signed e_lfanew");

    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x2000U, valid_sec, 1U, 0U, 0U, 0U, 0U);
    put_u16(pe, 0x84U + 2U, 0U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BAD_SECTIONS,
           "reject zero section count");

    free(pe);
}

static void test_adversarial_reloc_and_import_attacks(void) {
    const size_t pe_len = 0xA00U;
    uint8_t *pe = (uint8_t *)calloc(1U, pe_len);
    EXPECT(pe != NULL, "calloc adversarial reloc/import PE buffer");
    if (pe == NULL) {
        return;
    }

    const test_sec_spec_t secs[2] = {
        { ".text",  0x1000U, 0x200U, 0x400U, 0x200U,
          KIRA_PE64_SCN_CNT_CODE | KIRA_PE64_SCN_MEM_READ | KIRA_PE64_SCN_MEM_EXECUTE },
        { ".rdata", 0x2000U, 0x400U, 0x600U, 0x400U,
          KIRA_PE64_SCN_CNT_INITIALIZED_DATA | KIRA_PE64_SCN_MEM_READ }
    };
    const uint8_t ret_stub[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    kira_pe64_image_t img;

    /* 1. Truncated relocation block (block_size = 4 < 8) */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x3000U, secs, 2U, 0U, 0U, 0x2000U, 8U);
    memcpy(pe + 0x400U, ret_stub, sizeof(ret_stub));
    put_u32(pe, 0x600U, 0x2000U);
    put_u32(pe, 0x604U, 4U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject relocation block_size < 8");

    /* 2. Odd relocation block_size */
    put_u32(pe, 0x604U, 11U);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x3000U, secs, 2U, 0U, 0U, 0x2000U, 12U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_BOUNDS,
           "reject odd relocation block_size");

    /* 3. Relocation target RVA outside all sections */
    memset(pe + 0x600U, 0, 0x400U);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x3000U, secs, 2U, 0U, 0U, 0x2000U, 12U);
    put_u32(pe, 0x600U, 0x2800U); /* beyond .rdata end (0x2400) */
    put_u32(pe, 0x604U, 12U);
    put_u16(pe, 0x608U, (uint16_t)((KIRA_PE64_REL_BASED_DIR64 << 12) | 0x000U));
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_RELOC,
           "reject out-of-section DIR64 relocation target");

    /* 4. Import descriptor with ordinal #0 (invalid) */
    memset(pe, 0, pe_len);
    write_pe64_headers(pe, 0x1000U, 0x140000000ULL, 0x3000U, secs, 2U, 0x2000U, 40U, 0U, 0U);
    memcpy(pe + 0x400U, ret_stub, sizeof(ret_stub));
    put_u32(pe, 0x600U + 0x00U, 0x2080U);
    put_u32(pe, 0x600U + 0x0CU, 0x2180U);
    put_u32(pe, 0x600U + 0x10U, 0x2100U);
    put_u64(pe, 0x600U + 0x80U, (1ULL << 63)); /* ordinal #0 */
    memcpy(pe + 0x600U + 0x180U, "KERNEL32.dll", 13U);
    EXPECT(kira_exec_pe64_load(pe, pe_len, &img) == KIRA_PE64_ERR_IMPORT,
           "reject ordinal #0 import");

    /* 5. Import descriptor with OOB hint/name RVA (caught by kira_pe_parse -> BOUNDS or IAT -> IMPORT) */
    put_u64(pe, 0x600U + 0x80U, 0x2FFFF0ULL);
    {
        int imp_rc = kira_exec_pe64_load(pe, pe_len, &img);
        EXPECT(imp_rc == KIRA_PE64_ERR_IMPORT || imp_rc == KIRA_PE64_ERR_BOUNDS,
               "reject out-of-bounds import hint/name RVA");
    }

    free(pe);
}

static void test_layer3_pe_compat_and_path_traversal(void) {
    kira_pe_info_t info;
    EXPECT(kira_pe_parse(NULL, 0U, &info) == KIRA_PE_ERR_ARGS,
           "kira_pe_parse rejects NULL buffer");
    EXPECT(kira_pe_parse_file(NULL, &info) == KIRA_PE_ERR_ARGS,
           "kira_pe_parse_file rejects NULL path");
    EXPECT(kira_pe_parse_file("/tmp/../etc/passwd", &info) == KIRA_PE_ERR_ARGS,
           "kira_pe_parse_file rejects .. path traversal");
    EXPECT(kira_pe_parse_file("bad\x01.exe", &info) == KIRA_PE_ERR_ARGS,
           "kira_pe_parse_file rejects control character in path");

    const uint8_t sample[] = { 0x4DU, 0x5AU, 0x90U, 0x00U };
    uint64_t h1 = kira_pe_hash_bytes_fast(sample, sizeof(sample));
    uint64_t h2 = kira_pe_hash_bytes_fast(sample, sizeof(sample));
    EXPECT(h1 != 0ULL && h1 == h2, "kira_pe_hash_bytes_fast is deterministic and non-zero");
    EXPECT(kira_pe_truss_anomaly_score_i8(NULL) == 127,
           "kira_pe_truss_anomaly_score_i8(NULL) == 127");
}

int main(void) {
    test_live_entry_const_and_math();
    test_dir64_reloc_and_section_perms();
    test_iat_resolution_and_live_stubs();
    test_security_and_validation_rejections();
    test_large_2mib_hugepage_and_ordinals();
    test_adversarial_pe_headers_and_directories();
    test_adversarial_reloc_and_import_attacks();
    test_layer3_pe_compat_and_path_traversal();

    printf("test_exec_pe64: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
