#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_pe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (cond) {                                                      \
        g_pass++;                                                    \
    } else {                                                         \
        g_fail++;                                                    \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    }                                                                \
} while (0)

static void wr_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0U] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3U] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    wr_u32_le(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(buf, off + 4U, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

typedef struct {
    bool        is_pe32_plus;
    uint16_t    machine;
    uint16_t    characteristics;
    uint16_t    subsystem;
    uint32_t    entry_rva;
    uint64_t    image_base;
    const char *imports[8];
    size_t      import_count;
    bool        use_delay_import;
} synth_pe_spec_t;

/*
 * Builds a standards-compliant synthetic PE32 or PE32+ executable in `out_buf`
 * with 3 sections (.text, .rdata, .rsrc) and an optional Import or Delay-Import
 * Directory located inside .rdata.
 */
static size_t build_synthetic_pe(uint8_t *out_buf, size_t cap, const synth_pe_spec_t *spec) {
    const size_t total_size = 0x1000U; /* 4096 bytes: headers + 3 x 512B sections */
    if (cap < total_size) {
        return 0U;
    }
    memset(out_buf, 0, total_size);

    /* DOS Header */
    wr_u16_le(out_buf, 0x00U, KIRA_PE_DOS_MAGIC);
    const uint32_t pe_off = 0x80U;
    wr_u32_le(out_buf, 0x3CU, pe_off);

    /* PE Signature */
    wr_u32_le(out_buf, pe_off, KIRA_PE_NT_SIGNATURE);

    /* COFF Header (20 bytes at pe_off + 4) */
    const size_t coff_off = pe_off + 4U;
    const uint16_t opt_size = spec->is_pe32_plus ? 240U : 224U;
    wr_u16_le(out_buf, coff_off + 0U, spec->machine);
    wr_u16_le(out_buf, coff_off + 2U, 3U); /* .text, .rdata, .rsrc */
    wr_u32_le(out_buf, coff_off + 4U, 0x6934A100U);
    wr_u16_le(out_buf, coff_off + 16U, opt_size);
    wr_u16_le(out_buf, coff_off + 18U, spec->characteristics);

    /* Optional Header */
    const size_t opt_off = coff_off + 20U;
    wr_u16_le(out_buf, opt_off + 0U,
              spec->is_pe32_plus ? KIRA_PE_MAGIC_PE32_PLUS : KIRA_PE_MAGIC_PE32);
    out_buf[opt_off + 2U] = 14U; /* Linker major */
    out_buf[opt_off + 3U] = 38U; /* Linker minor */
    wr_u32_le(out_buf, opt_off + 16U, spec->entry_rva);
    wr_u32_le(out_buf, opt_off + 20U, 0x1000U); /* BaseOfCode */

    size_t dd_off = 0U;
    if (spec->is_pe32_plus) {
        wr_u64_le(out_buf, opt_off + 24U, spec->image_base);
        wr_u32_le(out_buf, opt_off + 108U, 16U); /* NumberOfRvaAndSizes */
        dd_off = opt_off + 112U;
    } else {
        wr_u32_le(out_buf, opt_off + 28U, (uint32_t)spec->image_base);
        wr_u32_le(out_buf, opt_off + 92U, 16U);  /* NumberOfRvaAndSizes */
        dd_off = opt_off + 96U;
    }

    wr_u32_le(out_buf, opt_off + 32U, 0x1000U); /* SectionAlignment */
    wr_u32_le(out_buf, opt_off + 36U, 0x0200U); /* FileAlignment */
    wr_u32_le(out_buf, opt_off + 56U, 0x4000U); /* SizeOfImage */
    wr_u32_le(out_buf, opt_off + 60U, 0x0400U); /* SizeOfHeaders */
    wr_u16_le(out_buf, opt_off + 68U, spec->subsystem);
    wr_u16_le(out_buf, opt_off + 70U,
              KIRA_PE_DLLCHAR_DYNAMIC_BASE | KIRA_PE_DLLCHAR_NX_COMPAT);

    /* Section Table (immediately after Optional Header) */
    const size_t sec_off = opt_off + opt_size;

    /* Section 0: .text (RVA 0x1000, Raw 0x0400, Size 0x0200) */
    memcpy(out_buf + sec_off + 0U, ".text", 5U);
    wr_u32_le(out_buf, sec_off + 8U,  0x0180U);
    wr_u32_le(out_buf, sec_off + 12U, 0x1000U);
    wr_u32_le(out_buf, sec_off + 16U, 0x0200U);
    wr_u32_le(out_buf, sec_off + 20U, 0x0400U);
    wr_u32_le(out_buf, sec_off + 36U,
              KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_EXECUTE | KIRA_PE_SCN_MEM_READ);

    /* Section 1: .rdata (RVA 0x2000, Raw 0x0600, Size 0x0400) */
    const size_t s1 = sec_off + 40U;
    memcpy(out_buf + s1, ".rdata", 6U);
    wr_u32_le(out_buf, s1 + 8U,  0x0380U);
    wr_u32_le(out_buf, s1 + 12U, 0x2000U);
    wr_u32_le(out_buf, s1 + 16U, 0x0400U);
    wr_u32_le(out_buf, s1 + 20U, 0x0600U);
    wr_u32_le(out_buf, s1 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

    /* Section 2: .rsrc (RVA 0x3000, Raw 0x0A00, Size 0x0200) */
    const size_t s2 = sec_off + 80U;
    memcpy(out_buf + s2, ".rsrc", 5U);
    wr_u32_le(out_buf, s2 + 8U,  0x0100U);
    wr_u32_le(out_buf, s2 + 12U, 0x3000U);
    wr_u32_le(out_buf, s2 + 16U, 0x0200U);
    wr_u32_le(out_buf, s2 + 20U, 0x0A00U);
    wr_u32_le(out_buf, s2 + 36U, KIRA_PE_SCN_CNT_INIT_DATA | KIRA_PE_SCN_MEM_READ);

    /* Populate Import or Delay-Import Directory inside .rdata (raw 0x0600, RVA 0x2000) */
    if (spec->import_count > 0U) {
        const size_t rdata_raw = 0x0600U;
        const uint32_t rdata_rva = 0x2000U;
        size_t str_cursor = 0x0200U; /* Strings start at offset +0x200 inside .rdata */

        if (!spec->use_delay_import) {
            /* Standard Import Directory (index 1) */
            wr_u32_le(out_buf, dd_off + KIRA_PE_DIR_IMPORT * 8U, rdata_rva);
            wr_u32_le(out_buf, dd_off + KIRA_PE_DIR_IMPORT * 8U + 4U,
                      (uint32_t)((spec->import_count + 1U) * 20U));

            for (size_t i = 0U; i < spec->import_count; i++) {
                size_t d_off = rdata_raw + i * 20U;
                size_t nlen = strlen(spec->imports[i]) + 1U;
                memcpy(out_buf + rdata_raw + str_cursor, spec->imports[i], nlen);
                wr_u32_le(out_buf, d_off + 12U, rdata_rva + (uint32_t)str_cursor);
                wr_u32_le(out_buf, d_off + 16U, rdata_rva + 0x01C0U); /* FirstThunk */
                str_cursor += nlen;
            }
        } else {
            /* Delay-Load Import Directory (index 13) */
            wr_u32_le(out_buf, dd_off + KIRA_PE_DIR_DELAY_IMPORT * 8U, rdata_rva);
            wr_u32_le(out_buf, dd_off + KIRA_PE_DIR_DELAY_IMPORT * 8U + 4U,
                      (uint32_t)((spec->import_count + 1U) * 32U));

            for (size_t i = 0U; i < spec->import_count; i++) {
                size_t d_off = rdata_raw + i * 32U;
                size_t nlen = strlen(spec->imports[i]) + 1U;
                memcpy(out_buf + rdata_raw + str_cursor, spec->imports[i], nlen);
                wr_u32_le(out_buf, d_off + 0U, 1U); /* grAttrs bit 0 = RVA-based */
                wr_u32_le(out_buf, d_off + 4U, rdata_rva + (uint32_t)str_cursor);
                str_cursor += nlen;
            }
        }
    }

    return total_size;
}

static void test_pe32_plus_d3d12_game(void) {
    uint8_t buf[0x1000];
    synth_pe_spec_t spec = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_LARGE_ADDR_AWARE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1040U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "KERNEL32.dll", "USER32.dll", "d3d12.dll", "dxgi.dll", "XINPUT1_4.dll" },
        .import_count    = 5U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(buf, sizeof(buf), &spec);
    CHECK(len == sizeof(buf), "synthetic PE32+ D3D12 build succeeded");

    kira_pe_info_t info;
    int rc = kira_pe_parse(buf, len, &info);
    CHECK(rc == KIRA_PE_OK, "PE32+ D3D12 parse returns KIRA_PE_OK");
    CHECK(info.dos_magic == KIRA_PE_DOS_MAGIC, "DOS MZ magic parsed");
    CHECK(info.pe_offset == 0x80U, "PE header offset parsed");
    CHECK(info.machine == KIRA_PE_MACHINE_AMD64, "Machine is x64 (AMD64)");
    CHECK(strcmp(kira_pe_machine_str(info.machine), "x64") == 0, "Machine string is x64");
    CHECK(info.format == KIRA_PE_FMT_PE32_PLUS, "Format is PE32+");
    CHECK(strcmp(kira_pe_format_str(info.format), "PE32+") == 0, "Format string is PE32+");
    CHECK(info.entry_rva == 0x1040U, "Entry RVA matches 0x1040");
    CHECK(info.image_base == 0x0000000140000000ULL, "64-bit ImageBase matches 0x140000000");
    CHECK(info.subsystem == KIRA_PE_SUBSYS_WINDOWS_GUI, "Subsystem is Windows GUI");
    CHECK(info.section_count == 3U, "Section count is 3");
    CHECK(info.has_text_section && info.has_rdata_section && info.has_rsrc_section,
          "Detected .text, .rdata, and .rsrc sections");
    CHECK(kira_pe_find_section(&info, ".text") != NULL, "kira_pe_find_section locates .text");
    CHECK(kira_pe_find_section(&info, ".rdata") != NULL, "kira_pe_find_section locates .rdata");
    CHECK(kira_pe_find_section(&info, ".rsrc") != NULL, "kira_pe_find_section locates .rsrc");

    size_t file_off = 0U;
    CHECK(kira_pe_rva_to_offset(&info, 0x2010U, &file_off) && file_off == 0x0610U,
          "RVA 0x2010 maps to raw offset 0x0610 inside .rdata");

    CHECK(info.import_count == 5U, "Parsed all 5 imported DLLs");
    CHECK((info.gfx_api_mask & KIRA_PE_GFX_D3D12) != 0U, "Detected D3D12 API");
    CHECK((info.gfx_api_mask & KIRA_PE_GFX_DXGI) != 0U, "Detected DXGI API");
    CHECK(info.has_game_input, "Detected XInput game controller API");
    CHECK(info.has_win32_gui, "Detected Win32 GUI API");
    CHECK(info.app_class == KIRA_PE_CLASS_GAME_3D, "Classified as 3D Game");
    CHECK(info.route == KIRA_PE_ROUTE_PROTON_VKD3D, "Routed to Proton + VKD3D-Proton");

    char api_buf[128];
    kira_pe_format_gfx_apis(info.gfx_api_mask, api_buf, sizeof(api_buf));
    CHECK(strcmp(api_buf, "D3D12, DXGI") == 0, "Formatted GFX APIs string matches 'D3D12, DXGI'");
}

static void test_pe32_x86_dxvk_and_arm64_vulkan(void) {
    uint8_t buf[0x1000];
    kira_pe_info_t info;

    /* 1. PE32 x86 Direct3D 11 -> Proton + DXVK */
    synth_pe_spec_t dx11 = {
        .is_pe32_plus    = false,
        .machine         = KIRA_PE_MACHINE_I386,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_32BIT_MACHINE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x00400000ULL,
        .imports         = { "d3d11.dll", "d3d9.dll", "kernel32.dll" },
        .import_count    = 3U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(buf, sizeof(buf), &dx11);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "PE32 x86 D3D11 parse succeeded");
    CHECK(info.format == KIRA_PE_FMT_PE32, "Format is PE32");
    CHECK(info.machine == KIRA_PE_MACHINE_I386, "Machine is x86");
    CHECK(info.image_base == 0x00400000ULL, "32-bit ImageBase is 0x00400000");
    CHECK((info.gfx_api_mask & (KIRA_PE_GFX_D3D11 | KIRA_PE_GFX_D3D9)) ==
          (KIRA_PE_GFX_D3D11 | KIRA_PE_GFX_D3D9), "Detected D3D11 + D3D9");
    CHECK(info.route == KIRA_PE_ROUTE_PROTON_DXVK, "D3D11/D3D9 routed to Proton + DXVK");

    /* 2. PE32+ ARM64 Vulkan -> Proton Native Vulkan */
    synth_pe_spec_t vk = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_ARM64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1020U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "vulkan-1.dll", "user32.dll" },
        .import_count    = 2U,
        .use_delay_import = false
    };
    len = build_synthetic_pe(buf, sizeof(buf), &vk);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "PE32+ ARM64 Vulkan parse succeeded");
    CHECK(info.machine == KIRA_PE_MACHINE_ARM64, "Machine is ARM64");
    CHECK(strcmp(kira_pe_machine_str(info.machine), "ARM64") == 0, "Machine string is ARM64");
    CHECK((info.gfx_api_mask & KIRA_PE_GFX_VULKAN) != 0U, "Detected Vulkan API");
    CHECK(info.route == KIRA_PE_ROUTE_PROTON_VULKAN, "Routed to Proton Native Vulkan");

    /* 3. PE32+ OpenGL -> Proton + Wine OpenGL */
    synth_pe_spec_t gl = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "OPENGL32.DLL", "gdi32.dll" },
        .import_count    = 2U,
        .use_delay_import = false
    };
    len = build_synthetic_pe(buf, sizeof(buf), &gl);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "PE32+ OpenGL parse succeeded");
    CHECK((info.gfx_api_mask & KIRA_PE_GFX_OPENGL) != 0U, "Detected OpenGL API");
    CHECK(info.route == KIRA_PE_ROUTE_PROTON_WINE_GL, "Routed to Proton + Wine OpenGL");
}

static void test_subsystems_dll_and_delay_imports(void) {
    uint8_t buf[0x1000];
    kira_pe_info_t info;

    /* Console CUI app */
    synth_pe_spec_t cui = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_CUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "kernel32.dll" },
        .import_count    = 1U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(buf, sizeof(buf), &cui);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "CUI app parse succeeded");
    CHECK(info.subsystem == KIRA_PE_SUBSYS_WINDOWS_CUI, "Subsystem is Windows CUI");
    CHECK(info.app_class == KIRA_PE_CLASS_CONSOLE_APP, "Classified as Console App");
    CHECK(info.route == KIRA_PE_ROUTE_WINE_CLI, "Routed to Wine Console");

    /* Standard GUI app without 3D API */
    synth_pe_spec_t gui = cui;
    gui.subsystem = KIRA_PE_SUBSYS_WINDOWS_GUI;
    gui.imports[0] = "user32.dll";
    len = build_synthetic_pe(buf, sizeof(buf), &gui);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "Win32 GUI app parse succeeded");
    CHECK(info.app_class == KIRA_PE_CLASS_GUI_APP, "Classified as Windows GUI App");
    CHECK(info.route == KIRA_PE_ROUTE_WINE_GUI, "Routed to Wine GUI");

    /* DLL */
    synth_pe_spec_t dll = gui;
    dll.characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE | KIRA_PE_CHAR_DLL;
    len = build_synthetic_pe(buf, sizeof(buf), &dll);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "DLL parse succeeded");
    CHECK(info.is_dll, "is_dll is true");
    CHECK(info.app_class == KIRA_PE_CLASS_DLL, "Classified as DLL");
    CHECK(info.route == KIRA_PE_ROUTE_NONE, "DLL route is None");

    /* Delay-load D3D11 import */
    synth_pe_spec_t delay = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "d3d11.dll", "xaudio2_9.dll" },
        .import_count    = 2U,
        .use_delay_import = true
    };
    len = build_synthetic_pe(buf, sizeof(buf), &delay);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "Delay-import PE32+ parse succeeded");
    CHECK((info.gfx_api_mask & KIRA_PE_GFX_D3D11) != 0U, "Delay-loaded d3d11.dll detected");
    CHECK(info.has_game_audio, "Delay-loaded xaudio2_9.dll detected");
    CHECK(info.route == KIRA_PE_ROUTE_PROTON_DXVK, "Delay-loaded D3D11 routed to Proton + DXVK");
}

static void test_malformed_pe_rejection(void) {
    uint8_t valid[0x1000];
    synth_pe_spec_t spec = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x0000000140000000ULL,
        .import_count    = 0U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(valid, sizeof(valid), &spec);
    kira_pe_info_t info;

    /* 1. NULL args */
    CHECK(kira_pe_parse(NULL, len, &info) == KIRA_PE_ERR_ARGS, "Rejects NULL buffer");
    CHECK(kira_pe_parse(valid, len, NULL) == KIRA_PE_ERR_ARGS, "Rejects NULL output");

    /* 2. Truncated buffer */
    CHECK(kira_pe_parse(valid, 32U, &info) == KIRA_PE_ERR_TRUNCATED, "Rejects <64B truncated buffer");

    /* 3. Bad DOS magic (ELF header) */
    uint8_t bad[0x1000];
    memcpy(bad, valid, len);
    bad[0] = 0x7FU;
    bad[1] = 'E';
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_DOS_MAGIC, "Rejects non-MZ (ELF) header");

    /* 4. Out-of-bounds / negative / overflow e_lfanew */
    memcpy(bad, valid, len);
    wr_u32_le(bad, 0x3CU, 0xFFFFFFFFU);
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_PE_OFFSET, "Rejects overflowing e_lfanew");

    memcpy(bad, valid, len);
    wr_u32_le(bad, 0x3CU, 0x80000000U);
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_PE_OFFSET, "Rejects negative e_lfanew");

    memcpy(bad, valid, len);
    wr_u32_le(bad, 0x3CU, 0x10U); /* Inside DOS header */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_PE_OFFSET, "Rejects e_lfanew < 64");

    /* 5. Corrupt PE signature */
    memcpy(bad, valid, len);
    wr_u32_le(bad, 0x80U, 0x0000454EU); /* "NE\0\0" */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_PE_MAGIC, "Rejects invalid PE signature");

    /* 6. Truncated Optional Header size */
    memcpy(bad, valid, len);
    wr_u16_le(bad, 0x80U + 4U + 16U, 64U); /* Too small for PE32+ */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_OPT_HEADER, "Rejects undersized Optional Header");

    memcpy(bad, valid, len);
    wr_u16_le(bad, 0x80U + 4U + 16U, 0xFFFFU); /* Extends past EOF */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_OPT_HEADER, "Rejects out-of-bounds Optional Header");

    /* 7. Invalid Optional Header magic */
    memcpy(bad, valid, len);
    wr_u16_le(bad, 0x80U + 4U + 20U, 0x9999U);
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_OPT_MAGIC, "Rejects unknown Optional Header magic");

    /* 8. Section table extends past EOF */
    memcpy(bad, valid, len);
    wr_u16_le(bad, 0x80U + 4U + 2U, 200U); /* 200 * 40 = 8000 bytes > 4096 */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_SECTIONS, "Rejects truncated section table");

    /* 9. DataDirectory count exceeds SizeOfOptionalHeader capacity */
    const size_t opt_off = 0x80U + 4U + 20U;
    const size_t sec_off = opt_off + 240U;
    memcpy(bad, valid, len);
    wr_u32_le(bad, opt_off + 108U, 0xFFFFFFFFU);
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_OPT_HEADER,
          "Rejects overflowing NumberOfRvaAndSizes");

    memcpy(bad, valid, len);
    wr_u32_le(bad, opt_off + 108U, 17U); /* 240 - 112 = 128B -> max 16 dirs */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_OPT_HEADER,
          "Rejects NumberOfRvaAndSizes exceeding Optional Header bounds");

    /* 10. Section raw_offset + raw_size past EOF or 32-bit wraparound */
    memcpy(bad, valid, len);
    wr_u32_le(bad, sec_off + 16U, 0x2000U); /* raw_offset 0x0400 + 0x2000 > 0x1000 */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_SECTIONS,
          "Rejects section raw data extending past EOF");

    memcpy(bad, valid, len);
    wr_u32_le(bad, sec_off + 16U, 0x0200U);
    wr_u32_le(bad, sec_off + 20U, 0xFFFFFF00U); /* raw_offset + raw_size wraps uint32 */
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_SECTIONS,
          "Rejects section raw_offset + raw_size 32-bit wraparound");

    /* 11. Section virtual_address + virtual_size 32-bit wraparound */
    memcpy(bad, valid, len);
    wr_u32_le(bad, sec_off + 8U,  0x0200U);
    wr_u32_le(bad, sec_off + 12U, 0xFFFFFF00U);
    CHECK(kira_pe_parse(bad, len, &info) == KIRA_PE_ERR_SECTIONS,
          "Rejects section virtual_address + virtual_size 32-bit wraparound");

    /* 12. Corrupted section_count clamped safely in helpers */
    CHECK(kira_pe_parse(valid, len, &info) == KIRA_PE_OK, "Parsed valid PE for helper clamping");
    info.section_count = 9999U;
    CHECK(kira_pe_find_section(&info, ".nonexistent") == NULL,
          "kira_pe_find_section clamps corrupted section_count");
    size_t off_out = 0U;
    CHECK(!kira_pe_rva_to_offset(&info, 0x9000U, &off_out),
          "kira_pe_rva_to_offset clamps corrupted section_count");
}

static void test_security_flags(void) {
    uint8_t buf[0x1000];
    synth_pe_spec_t spec = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1000U,
        .image_base      = 0x0000000140000000ULL,
        .import_count    = 0U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(buf, sizeof(buf), &spec);
    const size_t opt_off = 0x80U + 4U + 20U;
    const size_t sec_off = opt_off + 240U;

    /* 1. NULL safety */
    kira_pe_security_t sec;
    memset(&sec, 0xFF, sizeof(sec));
    kira_pe_get_security(NULL, &sec);
    CHECK(!sec.nx_compat && !sec.dynamic_base && !sec.high_entropy &&
          !sec.guard_cf && !sec.no_seh && !sec.has_wx_section,
          "kira_pe_get_security(NULL, &sec) zeroes output");

    /* 2. Default synthetic PE: NX_COMPAT + DYNAMIC_BASE, no W+X sections */
    kira_pe_info_t info;
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "Parsed default PE for security check");
    kira_pe_get_security(&info, NULL); /* Must be a safe no-op */
    kira_pe_get_security(&info, &sec);
    CHECK(sec.nx_compat, "Default PE has nx_compat");
    CHECK(sec.dynamic_base, "Default PE has dynamic_base");
    CHECK(!sec.high_entropy, "Default PE lacks high_entropy");
    CHECK(!sec.guard_cf, "Default PE lacks guard_cf");
    CHECK(!sec.no_seh, "Default PE lacks no_seh");
    CHECK(!sec.has_wx_section, "Default PE has no W+X section");

    /* 3. All DLL security mitigations enabled */
    wr_u16_le(buf, opt_off + 70U,
              KIRA_PE_DLLCHAR_HIGH_ENTROPY | KIRA_PE_DLLCHAR_DYNAMIC_BASE |
              KIRA_PE_DLLCHAR_NX_COMPAT | KIRA_PE_DLLCHAR_NO_SEH |
              KIRA_PE_DLLCHAR_GUARD_CF);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "Parsed fully hardened PE");
    kira_pe_get_security(&info, &sec);
    CHECK(sec.nx_compat && sec.dynamic_base && sec.high_entropy &&
          sec.guard_cf && sec.no_seh,
          "Detected all 5 DLL security characteristics");
    CHECK(!sec.has_wx_section, "Fully hardened PE has no W+X section");

    /* 4. W+X section detection and cleared DLL mitigations */
    wr_u16_le(buf, opt_off + 70U, 0U);
    wr_u32_le(buf, sec_off + 36U,
              KIRA_PE_SCN_CNT_CODE | KIRA_PE_SCN_MEM_EXECUTE |
              KIRA_PE_SCN_MEM_READ | KIRA_PE_SCN_MEM_WRITE);
    CHECK(kira_pe_parse(buf, len, &info) == KIRA_PE_OK, "Parsed PE with W+X .text section");
    kira_pe_get_security(&info, &sec);
    CHECK(!sec.nx_compat && !sec.dynamic_base && !sec.high_entropy &&
          !sec.guard_cf && !sec.no_seh,
          "Cleared DLL characteristics report all false");
    CHECK(sec.has_wx_section, "Detected W+X section in .text");
}

static void test_file_io_and_helpers(void) {
    uint8_t buf[0x1000];
    synth_pe_spec_t spec = {
        .is_pe32_plus    = true,
        .machine         = KIRA_PE_MACHINE_AMD64,
        .characteristics = KIRA_PE_CHAR_EXECUTABLE_IMAGE,
        .subsystem       = KIRA_PE_SUBSYS_WINDOWS_GUI,
        .entry_rva       = 0x1080U,
        .image_base      = 0x0000000140000000ULL,
        .imports         = { "d3d12.dll" },
        .import_count    = 1U,
        .use_delay_import = false
    };
    size_t len = build_synthetic_pe(buf, sizeof(buf), &spec);

    const char *tmp_path = "/tmp/kira_pe_unit_test.exe";
    const char *sym_path = "/tmp/kira_pe_unit_test_symlink.exe";
    const char *fifo_path = "/tmp/kira_pe_unit_test.fifo";
    unlink(sym_path);
    unlink(fifo_path);

    FILE *fp = fopen(tmp_path, "wb");
    CHECK(fp != NULL, "Created temp synthetic .exe file");
    if (fp != NULL) {
        size_t nw = fwrite(buf, 1U, len, fp);
        fclose(fp);
        CHECK(nw == len, "Wrote full synthetic .exe to disk");

        kira_pe_info_t info;
        int rc = kira_pe_parse_file(tmp_path, &info);
        CHECK(rc == KIRA_PE_OK, "kira_pe_parse_file parsed temp .exe");
        CHECK(info.route == KIRA_PE_ROUTE_PROTON_VKD3D, "File parse routed D3D12 to VKD3D-Proton");

        /* Symlink rejection (O_NOFOLLOW) and output zeroing */
        CHECK(symlink(tmp_path, sym_path) == 0, "Created symlink to synthetic .exe");
        kira_pe_info_t sym_info;
        memset(&sym_info, 0xAA, sizeof(sym_info));
        CHECK(kira_pe_parse_file(sym_path, &sym_info) == KIRA_PE_ERR_IO,
              "kira_pe_parse_file rejects symlinks with KIRA_PE_ERR_IO");
        CHECK(sym_info.dos_magic == 0U && sym_info.section_count == 0U,
              "kira_pe_parse_file zeroes output on error");
        unlink(sym_path);

        remove(tmp_path);
    }

    /* Non-regular file rejection: directory & FIFO */
    kira_pe_info_t nonreg;
    CHECK(kira_pe_parse_file("/tmp", &nonreg) == KIRA_PE_ERR_IO,
          "kira_pe_parse_file rejects directory with KIRA_PE_ERR_IO");
    if (mkfifo(fifo_path, 0600) == 0) {
        CHECK(kira_pe_parse_file(fifo_path, &nonreg) == KIRA_PE_ERR_IO,
              "kira_pe_parse_file rejects FIFO cleanly with KIRA_PE_ERR_IO");
        unlink(fifo_path);
    }

    kira_pe_info_t missing;
    CHECK(kira_pe_parse_file("/tmp/kira_pe_does_not_exist_12345.exe", &missing) == KIRA_PE_ERR_IO,
          "Missing file returns KIRA_PE_ERR_IO");

    CHECK(strcmp(kira_pe_subsystem_str(KIRA_PE_SUBSYS_WINDOWS_GUI), "Windows GUI") == 0,
          "Subsystem string GUI");
    CHECK(strcmp(kira_pe_subsystem_str(KIRA_PE_SUBSYS_WINDOWS_CUI), "Windows CUI") == 0,
          "Subsystem string CUI");
    CHECK(strcmp(kira_pe_class_str(KIRA_PE_CLASS_GAME_3D), "3D Game / GPU App") == 0,
          "Class string 3D Game");
    CHECK(strcmp(kira_pe_route_str(KIRA_PE_ROUTE_PROTON_DXVK), "Proton + DXVK") == 0,
          "Route string DXVK");
    CHECK(strcmp(kira_pe_strerror(KIRA_PE_ERR_DOS_MAGIC), "Invalid DOS MZ header") == 0,
          "Error string DOS magic");
}

int main(void) {
    test_pe32_plus_d3d12_game();
    test_pe32_x86_dxvk_and_arm64_vulkan();
    test_subsystems_dll_and_delay_imports();
    test_malformed_pe_rejection();
    test_security_flags();
    test_file_io_and_helpers();

    printf("kira_pe tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
