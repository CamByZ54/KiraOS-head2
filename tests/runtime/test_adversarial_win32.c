/*
 * KiraOS Win32 Runtime Adversarial & Deterministic Fuzz Harness
 *
 * Exercises all Win32 runtime modules in src/runtime/win32/ and include/kira_*.h:
 *   1. PE32+ parser & W^X mapping planner (kira_pe.h / kira_pe.c)
 *   2. VDF / AppManifest / LibraryFolders parser (kira_vdf.h / kira_vdf.c)
 *   3. Windows .reg parser & Sealed Hive v1/v2 (kira_reg.h / kira_reg.c)
 *   4. ShimDB lookup, hashing, and path traversal defense (kira_shimdb.h / kira_shimdb.c)
 *   5. DXVK cache header/inspect, conf parser, and env/budget guards (kira_dxvk.h / kira_dxvk.c)
 *   6. Steam Compat, Gaming, and GameMode path/input sanitization
 *   7. Deterministic, replayable mutational fuzzing (fixed seeds)
 */

#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kira_dxvk.h"
#include "kira_gamemode.h"
#include "kira_gaming.h"
#include "kira_pe.h"
#include "kira_reg.h"
#include "kira_shimdb.h"
#include "kira_steam_compat.h"
#include "kira_vdf.h"

#define FUZZ_SEED_PE   0x9E3779B97F4A7C15ULL
#define FUZZ_SEED_VDF  0xD1B54A32D192ED03ULL
#define FUZZ_SEED_REG  0x94D049BB133111EBULL
#define FUZZ_SEED_DXVK 0xBF58476D1CE4E5B9ULL

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rand_u32(uint64_t *state) {
    return (uint32_t)(xorshift64(state) >> 32);
}

static void wr_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off + 0] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off + 0] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    wr_u32_le(buf, off + 0, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(buf, off + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

/* Build a minimal valid 512-byte PE32+ image for mutation testing */
static void build_minimal_pe64(uint8_t buf[1024]) {
    memset(buf, 0, 1024);
    /* DOS header */
    buf[0] = 'M';
    buf[1] = 'Z';
    wr_u32_le(buf, 0x3C, 0x80U); /* e_lfanew = 0x80 */

    /* PE signature */
    buf[0x80] = 'P';
    buf[0x81] = 'E';
    buf[0x82] = 0;
    buf[0x83] = 0;

    /* COFF File Header (20 bytes at 0x84) */
    wr_u16_le(buf, 0x84 + 0, 0x8664U); /* AMD64 */
    wr_u16_le(buf, 0x84 + 2, 1U);      /* NumberOfSections = 1 */
    wr_u16_le(buf, 0x84 + 16, 240U);   /* SizeOfOptionalHeader = 240 */
    wr_u16_le(buf, 0x84 + 18, 0x0022U);

    /* Optional Header PE32+ (at 0x98, 240 bytes -> ends at 0x188) */
    wr_u16_le(buf, 0x98 + 0, 0x020BU);          /* PE32+ magic */
    wr_u32_le(buf, 0x98 + 16, 0x1000U);         /* AddressOfEntryPoint */
    wr_u64_le(buf, 0x98 + 24, 0x140000000ULL);  /* ImageBase */
    wr_u32_le(buf, 0x98 + 32, 0x1000U);         /* SectionAlignment */
    wr_u32_le(buf, 0x98 + 36, 0x0200U);         /* FileAlignment */
    wr_u32_le(buf, 0x98 + 56, 0x2000U);         /* SizeOfImage */
    wr_u32_le(buf, 0x98 + 60, 0x0200U);         /* SizeOfHeaders */
    wr_u16_le(buf, 0x98 + 68, 3U);              /* Subsystem: CONSOLE */
    wr_u32_le(buf, 0x98 + 108, 16U);            /* NumberOfRvaAndSizes */

    /* Section Header #0 (at 0x188, 40 bytes -> ends at 0x1B0) */
    memcpy(buf + 0x188, ".text\0\0\0", 8);
    wr_u32_le(buf, 0x188 + 8, 0x200U);  /* VirtualSize */
    wr_u32_le(buf, 0x188 + 12, 0x1000U);/* VirtualAddress */
    wr_u32_le(buf, 0x188 + 16, 0x200U); /* SizeOfRawData */
    wr_u32_le(buf, 0x188 + 20, 0x200U); /* PointerToRawData */
    wr_u32_le(buf, 0x188 + 36, 0x60000020U); /* CNT_CODE | MEM_EXECUTE | MEM_READ */
}

/* =========================================================================
 * 1. PE32+ Adversarial Tests
 * ========================================================================= */
static void test_pe_adversarial(void) {
    kira_pe_info_t info;
    uint8_t valid[1024];
    build_minimal_pe64(valid);
    assert(kira_pe_parse(valid, sizeof(valid), &info) == KIRA_PE_OK);
    assert(info.format == KIRA_PE_FMT_PE32_PLUS);
    assert(info.section_count == 1U);

    /* NULL / empty / truncated DOS */
    assert(kira_pe_parse(NULL, 0, &info) == KIRA_PE_ERR_ARGS);
    assert(kira_pe_parse(valid, 0, &info) == KIRA_PE_ERR_TRUNCATED);
    assert(kira_pe_parse(valid, 63, &info) == KIRA_PE_ERR_TRUNCATED);

    /* Truncated at every prefix length < full headers */
    for (size_t cut = 1U; cut < 0x1B0U; cut++) {
        int rc = kira_pe_parse(valid, cut, &info);
        assert(rc != KIRA_PE_OK);
    }

    /* e_lfanew overflow / out-of-bounds */
    uint8_t bad[1024];
    memcpy(bad, valid, sizeof(bad));
    wr_u32_le(bad, 0x3C, 0xFFFFFFFCU);
    assert(kira_pe_parse(bad, sizeof(bad), &info) != KIRA_PE_OK);

    memcpy(bad, valid, sizeof(bad));
    wr_u32_le(bad, 0x3C, 0x10U); /* e_lfanew < 64 inside DOS header */
    assert(kira_pe_parse(bad, sizeof(bad), &info) != KIRA_PE_OK);

    /* Section table count overflow (> KIRA_PE_MAX_SECTIONS or past EOF) */
    memcpy(bad, valid, sizeof(bad));
    wr_u16_le(bad, 0x84 + 2, 0xFFFFU);
    assert(kira_pe_parse(bad, sizeof(bad), &info) != KIRA_PE_OK);

    /* Section VirtualAddress + VirtualSize wraparound */
    memcpy(bad, valid, sizeof(bad));
    wr_u32_le(bad, 0x188 + 8, 0x80000000U);
    wr_u32_le(bad, 0x188 + 12, 0x90000000U);
    assert(kira_pe_parse(bad, sizeof(bad), &info) != KIRA_PE_OK);

    /* Section PointerToRawData + SizeOfRawData wraparound */
    memcpy(bad, valid, sizeof(bad));
    wr_u32_le(bad, 0x188 + 16, 0x80000000U);
    wr_u32_le(bad, 0x188 + 20, 0x90000000U);
    assert(kira_pe_parse(bad, sizeof(bad), &info) != KIRA_PE_OK);

    /* kira_pe_build_map_plan W^X violation */
    kira_pe_info_t crafted;
    kira_pe_map_plan_t plan;
    memset(&crafted, 0, sizeof(crafted));
    crafted.image_base = 0x140000000ULL;
    crafted.section_count = 1U;
    crafted.sections[0].virtual_address = 0x1000U;
    crafted.sections[0].virtual_size = 0x1000U;
    crafted.sections[0].characteristics = KIRA_PE_SCN_MEM_EXECUTE | KIRA_PE_SCN_MEM_WRITE;
    assert(kira_pe_build_map_plan(&crafted, 4096U, &plan) == KIRA_PE_ERR_WX_VIOLATION);

    /* kira_pe_build_map_plan uint32 total_rx_bytes overflow across sections */
    memset(&crafted, 0, sizeof(crafted));
    crafted.image_base = 0x140000000ULL;
    crafted.section_count = 2U;
    crafted.sections[0].virtual_address = 0x1000U;
    crafted.sections[0].virtual_size = 0x90000000U;
    crafted.sections[0].characteristics = KIRA_PE_SCN_MEM_EXECUTE | KIRA_PE_SCN_MEM_READ;
    crafted.sections[1].virtual_address = 0x90001000U;
    crafted.sections[1].virtual_size = 0x80000000U;
    crafted.sections[1].characteristics = KIRA_PE_SCN_MEM_EXECUTE | KIRA_PE_SCN_MEM_READ;
    assert(kira_pe_build_map_plan(&crafted, 4096U, &plan) == KIRA_PE_ERR_SECTIONS);

    /* kira_pe_apply_map_plan virt_size overflow & W^X rejection */
    {
        _Alignas(4096) uint8_t dummy_arena[4096];
        kira_pe_map_plan_t bad_plan;
        memset(&bad_plan, 0, sizeof(bad_plan));
        bad_plan.image_base = 0x140000000ULL;
        bad_plan.image_size = 4096U;
        bad_plan.page_size = 4096U;
        bad_plan.wx_enforced = true;
        bad_plan.region_count = 1U;
        bad_plan.regions[0].va_start = 0x140000100ULL;
        bad_plan.regions[0].rva_start = 0x100U;
        bad_plan.regions[0].virt_size = UINT32_MAX;
        bad_plan.regions[0].init_prot = PROT_READ;
        bad_plan.regions[0].final_prot = PROT_READ;
        assert(kira_pe_apply_map_plan(&bad_plan, dummy_arena, sizeof(dummy_arena), false) == KIRA_PE_ERR_SECTIONS);

        /* Range wraparound with SIZE_MAX must also fail closed */
        assert(kira_pe_apply_map_plan(&bad_plan, dummy_arena, SIZE_MAX, false) != KIRA_PE_OK);

        bad_plan.regions[0].rva_start = 0U;
        bad_plan.regions[0].virt_size = 4096U;
        bad_plan.regions[0].final_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        assert(kira_pe_apply_map_plan(&bad_plan, dummy_arena, sizeof(dummy_arena), false) == KIRA_PE_ERR_WX_VIOLATION);
    }

    /* Crafted malformed PE data directory edge cases */
    {
        /* Export directory RVA out of bounds */
        memcpy(bad, valid, sizeof(bad));
        wr_u32_le(bad, 0x98 + 112 + 0, 0x7FFF0000U);
        wr_u32_le(bad, 0x98 + 112 + 4, 40U);
        (void)kira_pe_parse(bad, sizeof(bad), &info);

        /* Import directory RVA out of bounds */
        memcpy(bad, valid, sizeof(bad));
        wr_u32_le(bad, 0x98 + 112 + 8, 0x7FFF0000U);
        wr_u32_le(bad, 0x98 + 112 + 12, 20U);
        (void)kira_pe_parse(bad, sizeof(bad), &info);

        /* Security directory (file offset + size) out of bounds */
        memcpy(bad, valid, sizeof(bad));
        wr_u32_le(bad, 0x98 + 112 + 32, 0x7FFF0000U);
        wr_u32_le(bad, 0x98 + 112 + 36, 0x1000U);
        (void)kira_pe_parse(bad, sizeof(bad), &info);

        /* BaseReloc directory RVA out of bounds */
        memcpy(bad, valid, sizeof(bad));
        wr_u32_le(bad, 0x98 + 112 + 40, 0x7FFF0000U);
        wr_u32_le(bad, 0x98 + 112 + 44, 16U);
        (void)kira_pe_parse(bad, sizeof(bad), &info);
    }

    /* kira_pe_build_map_plan image_base + virtual_address uint64 overflow */
    memset(&crafted, 0, sizeof(crafted));
    crafted.image_base = UINT64_MAX - 0x100ULL;
    crafted.section_count = 1U;
    crafted.sections[0].virtual_address = 0x1000U;
    crafted.sections[0].virtual_size = 0x1000U;
    crafted.sections[0].characteristics = KIRA_PE_SCN_MEM_READ;
    assert(kira_pe_build_map_plan(&crafted, 4096U, &plan) == KIRA_PE_ERR_SECTIONS);

    /* kira_pe_build_map_plan iat_rva + iat_size uint32 wraparound must NOT falsely match */
    memset(&crafted, 0, sizeof(crafted));
    crafted.image_base = 0x140000000ULL;
    crafted.section_count = 1U;
    crafted.sections[0].virtual_address = 0x1000U;
    crafted.sections[0].virtual_size = 0x2000U;
    crafted.sections[0].characteristics = KIRA_PE_SCN_MEM_READ;
    crafted.has_iat_dir = true;
    crafted.iat_isolated = true;
    crafted.iat_rva = 0xFFFFFF00U;
    crafted.iat_size = 0x200U; /* wraps to 0x100 in 32-bit if unguarded */
    assert(kira_pe_build_map_plan(&crafted, 4096U, &plan) == KIRA_PE_OK);
    assert((plan.regions[0].flags & KIRA_PE_REGION_IAT_ISOLATED) == 0U);

    /* Deterministic mutational fuzzing (2,000 iterations) */
    uint64_t seed = FUZZ_SEED_PE;
    for (uint32_t iter = 0U; iter < 2000U; iter++) {
        uint8_t mut[1024];
        memcpy(mut, valid, sizeof(mut));
        uint32_t flips = 1U + (rand_u32(&seed) % 8U);
        for (uint32_t f = 0U; f < flips; f++) {
            uint32_t pos = rand_u32(&seed) % (uint32_t)sizeof(mut);
            mut[pos] ^= (uint8_t)(rand_u32(&seed) & 0xFFU);
        }
        size_t len = 1U + (rand_u32(&seed) % (uint32_t)sizeof(mut));
        int rc = kira_pe_parse(mut, len, &info);
        if (rc == KIRA_PE_OK) {
            assert(info.section_count <= KIRA_PE_MAX_SECTIONS);
            kira_pe_classify(&info);
            kira_pe_security_t sec;
            kira_pe_get_security(&info, &sec);
        }
    }
}

/* =========================================================================
 * 2. VDF Adversarial Tests
 * ========================================================================= */
static void test_vdf_adversarial(void) {
    kira_vdf_node_t *root = NULL;

    /* Embedded NUL byte */
    const char nul_vdf[] = "\"AppState\"\0{ \"appid\" \"420\" }";
    assert(kira_vdf_parse(nul_vdf, sizeof(nul_vdf) - 1U, &root) != KIRA_VDF_OK);
    assert(root == NULL);

    /* Unterminated quote / unmatched brace */
    const char bad_q[] = "\"AppState\" { \"appid\" \"420 }";
    assert(kira_vdf_parse(bad_q, strlen(bad_q), &root) != KIRA_VDF_OK);
    const char bad_b[] = "\"AppState\" { \"appid\" \"420\" ";
    assert(kira_vdf_parse(bad_b, strlen(bad_b), &root) != KIRA_VDF_OK);

    /* Depth > KIRA_VDF_MAX_DEPTH */
    char deep[512];
    size_t dp = 0U;
    for (size_t i = 0U; i < KIRA_VDF_MAX_DEPTH + 4U; i++) {
        int n = snprintf(deep + dp, sizeof(deep) - dp, "\"k\" { ");
        assert(n > 0);
        dp += (size_t)n;
    }
    for (size_t i = 0U; i < KIRA_VDF_MAX_DEPTH + 4U; i++) {
        int n = snprintf(deep + dp, sizeof(deep) - dp, "} ");
        assert(n > 0);
        dp += (size_t)n;
    }
    assert(kira_vdf_parse(deep, dp, &root) == KIRA_VDF_ERR_DEPTH);

    /* Integer overflow in get_u64 / get_u32 */
    const char ovf_vdf[] = "\"R\" { \"big64\" \"18446744073709551616\" \"big32\" \"4294967296\" }";
    assert(kira_vdf_parse(ovf_vdf, strlen(ovf_vdf), &root) == KIRA_VDF_OK);
    const kira_vdf_node_t *rnode = kira_vdf_find(root, "R");
    assert(rnode != NULL);
    uint64_t u64 = 0U;
    uint32_t u32 = 0U;
    assert(kira_vdf_get_u64(rnode, "big64", &u64) != 0);
    assert(kira_vdf_get_u32(rnode, "big32", &u32) != 0);
    kira_vdf_free(root);
    root = NULL;

    /* Path traversal in AppManifest installdir */
    const char *trav_acfs[] = {
        "\"AppState\" { \"appid\" \"730\" \"name\" \"CS2\" \"installdir\" \"../../etc\" \"StateFlags\" \"4\" }",
        "\"AppState\" { \"appid\" \"730\" \"name\" \"CS2\" \"installdir\" \"/etc/passwd\" \"StateFlags\" \"4\" }",
        "\"AppState\" { \"appid\" \"730\" \"name\" \"CS2\" \"installdir\" \"foo\\\\..\\\\bar\" \"StateFlags\" \"4\" }"
    };
    for (size_t i = 0U; i < sizeof(trav_acfs) / sizeof(trav_acfs[0]); i++) {
        kira_vdf_appmanifest_t app;
        assert(kira_vdf_parse_appmanifest(trav_acfs[i], strlen(trav_acfs[i]), &app) == KIRA_VDF_ERR_FORMAT);
    }

    /* Path traversal in LibraryFolders */
    const char trav_lib[] =
        "\"libraryfolders\" { \"0\" { \"path\" \"/home/user/../../etc\" \"apps\" { \"730\" \"100\" } } }";
    kira_vdf_library_list_t libs;
    assert(kira_vdf_parse_libraryfolders(trav_lib, strlen(trav_lib), &libs) == KIRA_VDF_ERR_FORMAT);

    /* Deterministic mutational fuzzing (2,000 iterations) */
    uint64_t seed = FUZZ_SEED_VDF;
    for (uint32_t iter = 0U; iter < 2000U; iter++) {
        char fbuf[256];
        size_t flen = 1U + (rand_u32(&seed) % 255U);
        for (size_t i = 0U; i < flen; i++) {
            uint32_t r = rand_u32(&seed) & 0x7FU;
            fbuf[i] = (r == 0U) ? '"' : (char)r;
        }
        int rc = kira_vdf_parse(fbuf, flen, &root);
        if (rc == KIRA_VDF_OK) {
            assert(root != NULL);
            kira_vdf_free(root);
            root = NULL;
        } else {
            assert(root == NULL);
        }
    }
}

/* =========================================================================
 * 3. Registry & Sealed Hive Adversarial Tests
 * ========================================================================= */
static void test_reg_adversarial(void) {
    kira_reg_t reg;
    kira_reg_error_t err;
    kira_reg_init(&reg);

    /* Embedded NUL */
    const char nul_reg[] = "WINE REGISTRY Version 2\n[Software\\Test]\n\"A\"\0=\"B\"\n";
    assert(kira_reg_parse(&reg, nul_reg, sizeof(nul_reg) - 1U, &err) == KIRA_REG_ERR_SYNTAX);

    /* Timestamp overflow */
    const char ts_ovf[] = "WINE REGISTRY Version 2\n[Software\\\\Test] 9223372036854775808\n\"A\"=\"B\"\n";
    assert(kira_reg_parse(&reg, ts_ovf, strlen(ts_ovf), &err) == KIRA_REG_ERR_OVERFLOW);

    /* DWORD > 8 hex digits overflow */
    const char dw_ovf[] = "WINE REGISTRY Version 2\n[Software\\\\Test]\n\"D\"=dword:123456789\n";
    assert(kira_reg_parse(&reg, dw_ovf, strlen(dw_ovf), &err) == KIRA_REG_ERR_OVERFLOW);

    /* Embedded NUL escape \x00 in quoted string */
    const char esc_nul[] = "WINE REGISTRY Version 2\n[Software\\\\Test]\n\"A\"=\"hello\\x00world\"\n";
    assert(kira_reg_parse(&reg, esc_nul, strlen(esc_nul), &err) == KIRA_REG_ERR_SYNTAX);

    /* Unterminated section header */
    const char bad_sec[] = "WINE REGISTRY Version 2\n[Software\\\\Test\n\"A\"=\"B\"\n";
    assert(kira_reg_parse(&reg, bad_sec, strlen(bad_sec), &err) == KIRA_REG_ERR_SYNTAX);

    kira_reg_free(&reg);

    /* Hive v2 tamper & bounds checks */
    kira_hive_v2_t hv;
    assert(kira_hive_v2_init(&hv) == KIRA_REG_OK);
    assert(kira_hive_v2_put(&hv, "k1", 2U, "secret_payload", 14U) == KIRA_REG_OK);
    assert(kira_hive_verify(&hv) == KIRA_REG_OK);

    /* Undersized cap */
    char small[4];
    uint32_t out_len = 0U;
    assert(kira_hive_v2_get(&hv, "k1", 2U, small, sizeof(small), &out_len) == KIRA_REG_ERR_OVERFLOW);
    assert(out_len == 14U);

    /* Corrupt cell magic in bin 0 -> must fail closed */
    uint8_t *bin0 = (uint8_t *)hv.bins[0].ptr;
    bin0[sizeof(kira_hive_bin_hdr_t)] ^= 0x01U;
    assert(kira_hive_verify(&hv) == KIRA_REG_ERR_IO);
    assert(kira_hive_v2_get(&hv, "k1", 2U, small, sizeof(small), &out_len) == KIRA_REG_ERR_IO);
    bin0[sizeof(kira_hive_bin_hdr_t)] ^= 0x01U;
    assert(kira_hive_verify(&hv) == KIRA_REG_OK);
    kira_hive_v2_free(&hv);

    /* Deterministic mutational fuzzing (2,000 iterations) */
    uint64_t seed = FUZZ_SEED_REG;
    for (uint32_t iter = 0U; iter < 2000U; iter++) {
        char rbuf[256];
        size_t rlen = 1U + (rand_u32(&seed) % 255U);
        for (size_t i = 0U; i < rlen; i++) {
            uint32_t r = rand_u32(&seed) & 0x7FU;
            rbuf[i] = (r == 0U) ? '\n' : (char)r;
        }
        kira_reg_init(&reg);
        (void)kira_reg_parse(&reg, rbuf, rlen, &err);
        kira_reg_free(&reg);
    }
}

/* =========================================================================
 * 4. ShimDB Path Traversal & Malformed Input Tests
 * ========================================================================= */
static void test_shimdb_adversarial(void) {
    kira_shim_plan_t plan;

    const char *bad_paths[] = {
        "",
        ".",
        "..",
        "../../evil.exe",
        "C:\\Windows\\..\\evil.exe",
        "D:/Games/./app.exe",
        "C:\\Games\\dx12_openworld_profile.exe\n",
        "C:\\Games\\dx12_openworld_profile.exe\\",
        "C:\\Games\\/"
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        assert(kira_shimdb_lookup(bad_paths[i], 8192U, 1U, &plan) == -1);
        assert(kira_shimdb_hash_basename(bad_paths[i]) == 0U);
        assert(kira_shimdb_crc32c_basename(bad_paths[i]) == 0U);
        assert(kira_shimdb_hash64_basename(bad_paths[i]) == 0ULL);
    }

    assert(kira_shimdb_lookup(NULL, 8192U, 1U, &plan) == -1);
    assert(kira_shimdb_lookup("dx12_openworld_profile.exe", 8192U, 1U, NULL) == -1);
    assert(kira_shimdb_selftest() == 0);
    assert(kira_shimdb_layer3_selftest() == 0);
}

/* =========================================================================
 * 5. DXVK Header/Inspect/Conf/Path Adversarial Tests
 * ========================================================================= */
static void test_dxvk_adversarial(void) {
    kira_dxvk_cache_header_t hdr;
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    /* Truncated & bad magic */
    assert(kira_dxvk_cache_header_parse(NULL, 0, &hdr) != KIRA_DXVK_OK);
    assert(kira_dxvk_cache_header_parse(buf, 4, &hdr) != KIRA_DXVK_OK);
    assert(kira_dxvk_cache_header_parse(buf, sizeof(buf), &hdr) != KIRA_DXVK_OK);

    /* Path traversal & shell metacharacter guards */
    assert(kira_dxvk_validate_cache_dir("../evil") != 0);
    assert(kira_dxvk_validate_cache_dir("/tmp/dxvk;rm -rf /") != 0);
    assert(kira_dxvk_validate_cache_dir("/tmp/dxvk\nline") != 0);
    assert(kira_dxvk_validate_cache_budget(KIRA_DXVK_MAX_CACHE_BYTES + 1ULL) != KIRA_DXVK_OK);

    /* Conf parser: control chars & NULLs */
    kira_dxvk_conf_t conf;
    kira_dxvk_conf_init(&conf);
    const char bad_conf[] = "dxvk.enableAsync = true\nd3d11.maxFrameLatency = \x01\n";
    assert(kira_dxvk_conf_parse(bad_conf, strlen(bad_conf), &conf) != KIRA_DXVK_OK);

    /* Deterministic mutational fuzzing (1,000 iterations) */
    uint64_t seed = FUZZ_SEED_DXVK;
    for (uint32_t iter = 0U; iter < 1000U; iter++) {
        uint8_t fbuf[128];
        size_t flen = rand_u32(&seed) % (uint32_t)sizeof(fbuf);
        for (size_t i = 0U; i < flen; i++) {
            fbuf[i] = (uint8_t)(rand_u32(&seed) & 0xFFU);
        }
        kira_dxvk_cache_report_t creport;
        (void)kira_dxvk_cache_inspect(fbuf, flen, true, &creport);
        kira_dxvk_conf_init(&conf);
        (void)kira_dxvk_conf_parse((const char *)fbuf, flen, &conf);
    }
}

/* =========================================================================
 * 6. Steam Compat, Gaming & GameMode Traversal/Sanitization Tests
 * ========================================================================= */
static void test_steam_gaming_gamemode_adversarial(void) {
    /* Steam ACF traversal */
    kira_steam_game_t game;
    const char *bad_acf =
        "\"AppState\"\n{\n"
        "  \"appid\" \"570\"\n"
        "  \"name\" \"Dota 2\"\n"
        "  \"installdir\" \"../../root\"\n"
        "  \"StateFlags\" \"4\"\n"
        "}\n";
    assert(kira_steam_parse_acf(bad_acf, &game) != KIRA_STEAM_OK);

    /* Steam prefix path hardening */
    assert(kira_steam_compat_validate_prefix_path("../prefix") != 0);
    assert(kira_steam_compat_validate_prefix_path("/tmp/pfx/../../etc") != 0);
    assert(kira_steam_compat_validate_prefix_path("/tmp/pfx\n") != 0);

    /* Gaming cache path validation */
    assert(kira_gaming_validate_cache_path("../cache") != 0);
    assert(kira_gaming_validate_cache_path("/tmp/cache|cat") != 0);
    assert(kira_gaming_validate_shader_cache_path("/tmp/shader\x02") != 0);
    assert(kira_gaming_w29_selftest() == 0);
    assert(kira_gaming_w30_selftest() == 0);

    /* GameMode shader cache validation */
    assert(kira_gamemode_validate_shader_cache("../gm", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/tmp/gm/../../etc", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/tmp/gm$HOME", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm;rm", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm|cat", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm&id", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm$HOME", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm`id`", 4U) != 0);
    assert(kira_gamemode_validate_shader_cache("/var/cache/gm\\evil", 4U) != 0);
}

/* =========================================================================
 * 7. Symlink / O_NOFOLLOW, Truncated Header & Launch-Plan Adversarial Tests
 * ========================================================================= */
static void test_symlink_and_overflow_adversarial(void) {
    char tmpdir[] = "/tmp/kira_adv_XXXXXX";
    char *dir = mkdtemp(tmpdir);
    assert(dir != NULL);

    char real_file[256];
    char sym_file[256];
    char icd_dir[256];
    char icd_sym[256];

    assert(snprintf(real_file, sizeof(real_file), "%s/target.bin", dir) > 0);
    assert(snprintf(sym_file, sizeof(sym_file), "%s/link.bin", dir) > 0);
    assert(snprintf(icd_dir, sizeof(icd_dir), "%s/icds", dir) > 0);
    assert(snprintf(icd_sym, sizeof(icd_sym), "%s/evil.json", icd_dir) > 0);

    int fd = open(real_file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    const char icd_json[] = "{\"ICD\":{\"library_path\":\"/usr/lib/libvulkan_test.so\",\"api_version\":\"1.3.0\"}}";
    assert(write(fd, icd_json, sizeof(icd_json) - 1U) == (ssize_t)(sizeof(icd_json) - 1U));
    close(fd);

    assert(symlink(real_file, sym_file) == 0);
    assert(mkdir(icd_dir, 0700) == 0);
    assert(symlink(real_file, icd_sym) == 0);

    /* O_NOFOLLOW must reject symlinks in PE, Reg (read & write), and Vulkan ICD scan */
    kira_pe_info_t pe;
    assert(kira_pe_parse_file(sym_file, &pe) == KIRA_PE_ERR_IO);

    kira_reg_t reg;
    kira_reg_init(&reg);
    kira_reg_error_t rerr;
    assert(kira_reg_parse_file(&reg, sym_file, &rerr) == KIRA_REG_ERR_IO);
    assert(kira_reg_write_file(&reg, sym_file) == KIRA_REG_ERR_IO);
    kira_reg_free(&reg);

    kira_dxvk_cache_report_t crep;

    kira_vulkan_icd_t icds[4];
    assert(kira_gaming_scan_vulkan_icds(icd_dir, icds, 4U) == 0U);

    (void)unlink(icd_sym);
    (void)rmdir(icd_dir);
    (void)unlink(sym_file);
    (void)unlink(real_file);
    (void)rmdir(dir);

    /* DXVK cache: valid 24-byte header followed by chunk with overflowing data_size (0xFFFFFFFF) */
    uint8_t dxvk_ovf[32];
    memset(dxvk_ovf, 0, sizeof(dxvk_ovf));
    memcpy(dxvk_ovf, "DXVK", 4U);
    dxvk_ovf[4] = 8U; /* version = 8 */
    dxvk_ovf[8] = 8U; /* header_size = 8 (total header 24) */
    /* chunk sha1[0..19] = 0, data_size = 0xFFFFFFFF at offset 44 -> truncated at 32 bytes */
    assert(kira_dxvk_cache_inspect(dxvk_ovf, sizeof(dxvk_ovf), false, &crep) != KIRA_DXVK_OK);

    /* ShimDB: truncated SDB ("sdbf") blob must fail closed */
    uint8_t sdb_trunc[16];
    memset(sdb_trunc, 0, sizeof(sdb_trunc));
    memcpy(sdb_trunc + 8U, "sdbf", 4U);
    kira_shim_plan_t splan;
    assert(kira_shimdb_lookup_blob(sdb_trunc, 11U, "game.exe", NULL, 8192U, 1U, &splan) == -1);
    assert(kira_shimdb_lookup_blob(sdb_trunc, sizeof(sdb_trunc), "game.exe", NULL, 8192U, 1U, &splan) == -1);

    /* Gaming launch plan: reject leading '-', '..' traversal, and control bytes in exe_path */
    kira_gaming_env_t genv;
    memset(&genv, 0, sizeof(genv));
    genv.primary_gpu_index = -1;
    genv.tools.has_wine = true;
    snprintf(genv.tools.wine_path, sizeof(genv.tools.wine_path), "/usr/bin/wine");

    kira_game_launch_req_t greq;
    memset(&greq, 0, sizeof(greq));
    kira_launch_plan_t gplan;

    greq.exe_path = "-evil.exe";
    assert(kira_gaming_build_launch_plan(&genv, &greq, &gplan) == KIRA_GAMING_ERR_INVALID_ARG);
    greq.exe_path = "C:\\Games\\..\\evil.exe";
    assert(kira_gaming_build_launch_plan(&genv, &greq, &gplan) == KIRA_GAMING_ERR_INVALID_ARG);
    greq.exe_path = "C:\\Games\\evil\x01.exe";
    assert(kira_gaming_build_launch_plan(&genv, &greq, &gplan) == KIRA_GAMING_ERR_INVALID_ARG);
}

int main(void) {
    test_pe_adversarial();
    test_vdf_adversarial();
    test_reg_adversarial();
    test_shimdb_adversarial();
    test_dxvk_adversarial();
    test_steam_gaming_gamemode_adversarial();
    test_symlink_and_overflow_adversarial();

    printf("test_adversarial_win32: ALL PASSED (deterministic + 7000 fuzz iterations)\n");
    return 0;
}
