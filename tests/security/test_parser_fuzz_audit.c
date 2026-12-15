/*
 * KiraOS Security & Parser Fuzzing Audit Harness
 *
 * Exercises 16 untrusted-input parsers with deterministic structure-aware
 * adversarial cases (truncated headers, integer overflows, path traversal)
 * and mutational fuzzing (128,000+ inputs) under ASan + UBSan and
 * _FORTIFY_SOURCE=3 + -fstack-protector-strong + -fstack-clash-protection.
 */
#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kira_elf.h"
#include "kira_pe.h"
#include "kira_macho.h"
#include "kira_plist.h"
#include "kira_dyld4_fixups.h"
#include "kira_dex.h"
#include "kira_tar.h"
#include "kira_zip.h"
#include "kira_x509.h"
#include "kira_http.h"
#include "kira_dns.h"
#include "kira_toml.h"
#include "kira_jpeg.h"
#include "kira_svg.h"
#include "kira_gguf.h"
#include "kira_jsonrpc.h"

#define FUZZ_ITERS_PER_PARSER 8000U
#define FUZZ_MAX_LEN          2048U
#define FUZZ_DEFAULT_SEED     UINT64_C(0x4B49524146555A5A)

static uint64_t g_rng_state = FUZZ_DEFAULT_SEED;
static uint64_t g_adv_checks = 0U;

#define ADV_CHECK(cond)                                                        \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[security-fuzz] FAIL at %s:%d: %s\n",             \
                    __FILE__, __LINE__, #cond);                                \
            exit(1);                                                           \
        }                                                                      \
        g_adv_checks++;                                                        \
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

static uint64_t fuzz_next_u64(void) {
    uint64_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng_state = x;
    return x;
}

static uint32_t fuzz_u32(void) {
    return (uint32_t)(fuzz_next_u64() >> 32);
}

static size_t fuzz_mutate(uint8_t *buf, size_t max_len,
                          const uint8_t *seed, size_t seed_len,
                          uint32_t iter) {
    if (iter == 0U) {
        return 0U;
    }
    if (iter == 1U) {
        buf[0] = 0x00U;
        return 1U;
    }
    if (iter == 2U) {
        memset(buf, 0xFF, 64U);
        return 64U;
    }

    size_t len = 0U;
    uint32_t mode = iter & 7U;
    if (seed != NULL && seed_len > 0U && mode < 6U) {
        size_t copy_len = seed_len < max_len ? seed_len : max_len;
        memcpy(buf, seed, copy_len);
        len = copy_len;
        if (mode == 1U && len > 1U) {
            /* Truncate at random boundary */
            len = (size_t)(fuzz_u32() % (uint32_t)len);
        } else if (mode == 2U && len < max_len) {
            /* Extend with random / high-bit bytes */
            size_t extra = (size_t)(fuzz_u32() % (uint32_t)(max_len - len + 1U));
            for (size_t i = 0U; i < extra; ++i) {
                buf[len + i] = (uint8_t)fuzz_u32();
            }
            len += extra;
        }
        /* Apply 1..8 targeted mutations */
        uint32_t muts = 1U + (fuzz_u32() & 7U);
        for (uint32_t m = 0U; m < muts && len > 0U; ++m) {
            size_t pos = (size_t)(fuzz_u32() % (uint32_t)len);
            uint32_t op = fuzz_u32() & 3U;
            if (op == 0U) {
                buf[pos] ^= (uint8_t)(1U << (fuzz_u32() & 7U));
            } else if (op == 1U) {
                static const uint8_t interesting[8] = {
                    0x00U, 0x01U, 0x7FU, 0x80U, 0xFEU, 0xFFU, 0x2FU, 0x2EU
                };
                buf[pos] = interesting[fuzz_u32() & 7U];
            } else if (op == 2U && pos + 4U <= len) {
                uint32_t v = (fuzz_u32() & 1U) ? 0xFFFFFFFFU : 0x7FFFFFFFU;
                memcpy(buf + pos, &v, 4U);
            } else {
                buf[pos] = (uint8_t)fuzz_u32();
            }
        }
    } else {
        len = (size_t)(fuzz_u32() % (uint32_t)(max_len + 1U));
        for (size_t i = 0U; i < len; ++i) {
            buf[i] = (uint8_t)fuzz_u32();
        }
    }
    return len;
}

/* -------------------------------------------------------------------------- */
/* Deterministic targeted adversarial checks:                                 */
/*   - Truncated headers (PE / Mach-O / ELF / DEX / plist / dyld4)            */
/*   - Integer overflows (32-bit & 64-bit wraparound, ULEB128, counts)        */
/*   - Path traversal (dyld4 bundle confinement & rpath, tar, zip)            */
/* -------------------------------------------------------------------------- */

static void audit_targeted_truncated_and_overflow(void) {
    /* 1. ELF64 truncated headers & UINT64_MAX offsets */
    uint8_t elf_seed[64];
    memset(elf_seed, 0, sizeof(elf_seed));
    elf_seed[0] = 0x7FU; elf_seed[1] = 'E'; elf_seed[2] = 'L'; elf_seed[3] = 'F';
    elf_seed[4] = KIRA_ELF_CLASS64; elf_seed[5] = KIRA_ELF_DATA2LSB; elf_seed[6] = KIRA_ELF_EV_CURRENT;
    wr_le16(elf_seed + 16, KIRA_ELF_ET_DYN);
    wr_le16(elf_seed + 18, KIRA_ELF_EM_X86_64);
    wr_le32(elf_seed + 20, KIRA_ELF_EV_CURRENT);
    wr_le16(elf_seed + 52, KIRA_ELF_EHDR_SIZE);
    wr_le16(elf_seed + 54, KIRA_ELF_PHDR_SIZE);
    wr_le16(elf_seed + 58, KIRA_ELF_SHDR_SIZE);

    kira_elf_info_t *elf_info = (kira_elf_info_t *)calloc(1U, sizeof(*elf_info));
    ADV_CHECK(elf_info != NULL);
    for (size_t t = 0U; t < KIRA_ELF_EHDR_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, elf_seed, t); }
        ADV_CHECK(kira_elf_parse(tmp, t, elf_info) == KIRA_ELF_ERR_TRUNCATED);
        free(tmp);
    }
    wr_le16(elf_seed + 56, 1U);
    wr_le64(elf_seed + 32, UINT64_MAX);
    ADV_CHECK(kira_elf_parse(elf_seed, sizeof(elf_seed), elf_info) == KIRA_ELF_ERR_PHDR_BOUNDS);
    wr_le16(elf_seed + 56, 0U);
    wr_le64(elf_seed + 32, 0ULL);
    wr_le64(elf_seed + 40, UINT64_MAX);
    wr_le16(elf_seed + 60, 1U);
    ADV_CHECK(kira_elf_parse(elf_seed, sizeof(elf_seed), elf_info) == KIRA_ELF_ERR_SHDR_BOUNDS);
    free(elf_info);

    /* 2. PE32+ truncated headers & e_lfanew / section overflow */
    uint8_t pe_seed[128];
    memset(pe_seed, 0, sizeof(pe_seed));
    wr_le16(pe_seed, KIRA_PE_DOS_MAGIC);
    wr_le32(pe_seed + 0x3C, 0x40U);
    wr_le32(pe_seed + 0x40, KIRA_PE_NT_SIGNATURE);
    wr_le16(pe_seed + 0x44, KIRA_PE_MACHINE_AMD64);

    kira_pe_info_t *pe_info = (kira_pe_info_t *)calloc(1U, sizeof(*pe_info));
    ADV_CHECK(pe_info != NULL);
    for (size_t t = 0U; t < 64U; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, pe_seed, t); }
        ADV_CHECK(kira_pe_parse(tmp, t, pe_info) == KIRA_PE_ERR_TRUNCATED);
        free(tmp);
    }
    wr_le32(pe_seed + 0x3C, 0xFFFFFFFFU);
    ADV_CHECK(kira_pe_parse(pe_seed, sizeof(pe_seed), pe_info) == KIRA_PE_ERR_PE_OFFSET);
    wr_le32(pe_seed + 0x3C, 0x7FFFFFFFU);
    ADV_CHECK(kira_pe_parse(pe_seed, sizeof(pe_seed), pe_info) == KIRA_PE_ERR_PE_OFFSET);
    free(pe_info);

    /* 3. Mach-O Thin64 & Fat64 truncated headers & integer overflow */
    uint8_t macho_seed[128];
    memset(macho_seed, 0, sizeof(macho_seed));
    wr_le32(macho_seed + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(macho_seed + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(macho_seed + 12, KIRA_MACHO_MH_EXECUTE);
    wr_le32(macho_seed + 16, 1U);
    wr_le32(macho_seed + 20, KIRA_MACHO_SEG64_CMD_MIN_SIZE);
    wr_le32(macho_seed + 32, KIRA_MACHO_LC_SEGMENT_64);
    wr_le32(macho_seed + 36, KIRA_MACHO_SEG64_CMD_MIN_SIZE);

    kira_macho_fat_index_t *m_idx = (kira_macho_fat_index_t *)calloc(1U, sizeof(*m_idx));
    kira_macho_slice_t *m_slice = (kira_macho_slice_t *)calloc(1U, sizeof(*m_slice));
    ADV_CHECK(m_idx != NULL && m_slice != NULL);

    for (size_t t = 0U; t < KIRA_MACHO_HEADER64_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, macho_seed, t); }
        ADV_CHECK(kira_macho_parse(tmp, t, m_idx, m_slice) == KIRA_MACHO_ERR_TRUNCATED);
        free(tmp);
    }
    wr_le64(macho_seed + 32 + 24, UINT64_MAX - 8ULL);
    wr_le64(macho_seed + 32 + 32, 64ULL);
    ADV_CHECK(kira_macho_parse(macho_seed, sizeof(macho_seed), m_idx, m_slice) == KIRA_MACHO_ERR_SEG_BOUNDS);

    uint8_t fat64[128];
    memset(fat64, 0, sizeof(fat64));
    wr_be32(fat64 + 0, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(fat64 + 4, 1U);
    for (size_t t = 0U; t < KIRA_MACHO_FAT_HEADER_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, fat64, t); }
        ADV_CHECK(kira_macho_parse(tmp, t, m_idx, m_slice) == KIRA_MACHO_ERR_TRUNCATED);
        free(tmp);
    }
    wr_be64(fat64 + 16, UINT64_MAX);
    wr_be64(fat64 + 24, 64ULL);
    ADV_CHECK(kira_macho_parse(fat64, sizeof(fat64), m_idx, m_slice) == KIRA_MACHO_ERR_FAT_BOUNDS);
    free(m_idx);
    free(m_slice);

    /* 4. DEX truncated headers, UINT32_MAX overflows & ULEB128 overflow */
    uint8_t dex_seed[128];
    memset(dex_seed, 0, sizeof(dex_seed));
    memcpy(dex_seed, "dex\n039\0", 8U);
    wr_le32(dex_seed + 32, (uint32_t)sizeof(dex_seed));
    wr_le32(dex_seed + 36, KIRA_DEX_HEADER_SIZE);
    wr_le32(dex_seed + 40, KIRA_DEX_ENDIAN_CONSTANT);

    kira_dex_info_t *dex_info = (kira_dex_info_t *)calloc(1U, sizeof(*dex_info));
    ADV_CHECK(dex_info != NULL);
    for (size_t t = 0U; t < KIRA_DEX_HEADER_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, dex_seed, t); }
        ADV_CHECK(kira_dex_parse(tmp, t, dex_info) == KIRA_DEX_ERR_TRUNCATED);
        free(tmp);
    }
    wr_le32(dex_seed + 32, UINT32_MAX);
    ADV_CHECK(kira_dex_parse(dex_seed, sizeof(dex_seed), dex_info) == KIRA_DEX_ERR_FILE_SIZE);
    const uint8_t uleb_ovf[5] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x10U };
    uint32_t u32_val = 0U;
    size_t u_used = 0U;
    ADV_CHECK(kira_dex_decode_uleb128(uleb_ovf, sizeof(uleb_ovf), 0U, &u32_val, &u_used) == KIRA_DEX_ERR_ULEB128);
    free(dex_info);

    /* 5. plist (bplist00 & XML) truncated headers, trailer overflow & XXE */
    uint8_t bplist_seed[40];
    memset(bplist_seed, 0, sizeof(bplist_seed));
    memcpy(bplist_seed, "bplist00", 8U);
    kira_plist_info_t *pl_info = (kira_plist_info_t *)calloc(1U, sizeof(*pl_info));
    ADV_CHECK(pl_info != NULL);
    for (size_t t = 1U; t < 40U; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t);
        ADV_CHECK(tmp != NULL);
        memcpy(tmp, bplist_seed, t);
        ADV_CHECK(kira_plist_parse_buf(tmp, t, pl_info) < 0);
        free(tmp);
    }
    /* Trailer with UINT64_MAX num_objects & offset_table_offset */
    bplist_seed[8 + 6] = 1U;
    bplist_seed[8 + 7] = 1U;
    wr_be64(bplist_seed + 16, UINT64_MAX);
    wr_be64(bplist_seed + 24, 0ULL);
    wr_be64(bplist_seed + 32, UINT64_MAX);
    ADV_CHECK(kira_plist_parse_buf(bplist_seed, sizeof(bplist_seed), pl_info) < 0);

    static const char xml_trunc[] = "<?xml version=\"1.0\"?><plist><dict><key>CFBundle";
    ADV_CHECK(kira_plist_parse_buf((const uint8_t *)xml_trunc, sizeof(xml_trunc) - 1U, pl_info) < 0);

    static const char xml_xxe[] =
        "<?xml version=\"1.0\"?><!DOCTYPE plist [<!ENTITY x \"boom\">]>"
        "<plist><dict><key>k</key><string>&x;</string></dict></plist>";
    ADV_CHECK(kira_plist_parse_buf((const uint8_t *)xml_xxe, sizeof(xml_xxe) - 1U, pl_info) < 0);
    free(pl_info);

    /* 6. dyld4 truncated fixups header, integer overflows & ULEB128 64-bit overflow */
    uint8_t dyld_hdr[KIRA_DYLD4_FIXUPS_HDR_SIZE];
    memset(dyld_hdr, 0, sizeof(dyld_hdr));
    wr_le32(dyld_hdr + 4, 28U);
    wr_le32(dyld_hdr + 20, KIRA_DYLD4_CHAINED_IMPORT);
    kira_dyld4_fixups_hdr_t dhdr;
    for (size_t t = 0U; t < KIRA_DYLD4_FIXUPS_HDR_SIZE; t++) {
        uint8_t *tmp = (uint8_t *)malloc(t > 0U ? t : 1U);
        ADV_CHECK(tmp != NULL);
        if (t > 0U) { memcpy(tmp, dyld_hdr, t); }
        ADV_CHECK(kira_dyld4_parse_fixups_header(tmp, t, &dhdr) == KIRA_DYLD4_ERR_TRUNCATED);
        free(tmp);
    }
    wr_le32(dyld_hdr + 4, UINT32_MAX);
    wr_le32(dyld_hdr + 16, UINT32_MAX);
    ADV_CHECK(kira_dyld4_parse_fixups_header(dyld_hdr, sizeof(dyld_hdr), &dhdr) < 0);

    const uint8_t uleb64_ovf[11] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x01U
    };
    size_t io_off = 0U;
    uint64_t u64_val = 0U;
    ADV_CHECK(kira_dyld4_read_uleb128(uleb64_ovf, sizeof(uleb64_ovf), &io_off, &u64_val) < 0);
}

static void audit_targeted_path_traversal(void) {
    /* 1. dyld4 bundle confinement */
    static const char *const bad_rel[] = {
        "../etc/passwd",
        "..\\windows\\win.ini",
        "Contents/../../etc/shadow",
        "/etc/passwd",
        "C:\\Windows\\System32\\cmd.exe",
        "./sub/../../../escape"
    };
    for (size_t i = 0U; i < sizeof(bad_rel) / sizeof(bad_rel[0]); i++) {
        ADV_CHECK(kira_dyld4_verify_bundle_confinement("/Applications/Kira.app",
                                                       bad_rel[i],
                                                       KIRA_DYLD4_O_NOFOLLOW) < 0);
    }
    ADV_CHECK(kira_dyld4_verify_bundle_confinement("/Applications/Kira.app",
                                                   "Contents/MacOS/KiraApp",
                                                   KIRA_DYLD4_O_NOFOLLOW) == KIRA_DYLD4_OK);

    /* 2. dyld4 @rpath traversal */
    kira_dyld4_rpath_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.policy_flags = KIRA_DYLD4_POLICY_HARDENED_RUNTIME;
    pol.trust_domain_id = 1U;
    pol.permitted_count = 1U;
    pol.permitted_prefixes[0] = "/Applications/Kira.app/Contents/Frameworks";
    const char rpaths[1][256] = { "/Applications/Kira.app/Contents/Frameworks" };
    char resolved[256];
    static const char *const bad_rpath_names[] = {
        "@rpath/../../evil.dylib",
        "@loader_path/../outside.dylib",
        "@executable_path/..\\evil.dylib"
    };
    for (size_t i = 0U; i < sizeof(bad_rpath_names) / sizeof(bad_rpath_names[0]); i++) {
        ADV_CHECK(kira_dyld4_resolve_rpath(bad_rpath_names[i],
                                           "/Applications/Kira.app/Contents/MacOS",
                                           "/Applications/Kira.app/Contents/MacOS",
                                           rpaths, 1U, &pol, 1U,
                                           resolved, sizeof(resolved)) < 0);
    }

    /* 3. TAR path traversal */
    static const char *const bad_tar_paths[] = {
        "../etc/passwd",
        "/etc/shadow",
        "a/../../b",
        "foo\\..\\bar",
        ""
    };
    for (size_t i = 0U; i < sizeof(bad_tar_paths) / sizeof(bad_tar_paths[0]); i++) {
        ADV_CHECK(kira_tar_validate_path(bad_tar_paths[i]) == KIRA_TAR_ERR_UNSAFE_PATH);
    }
    ADV_CHECK(kira_tar_validate_path("usr/bin/kira") == KIRA_TAR_OK);

    /* 4. ZIP path traversal */
    static const char *const bad_zip_paths[] = {
        "../evil",
        "/abs/path",
        "C:\\evil",
        "a\\..\\..\\b",
        ""
    };
    for (size_t i = 0U; i < sizeof(bad_zip_paths) / sizeof(bad_zip_paths[0]); i++) {
        ADV_CHECK(kira_zip_path_is_safe(bad_zip_paths[i], strlen(bad_zip_paths[i])) == 0);
    }
    ADV_CHECK(kira_zip_path_is_safe("foo\0bar", 7U) == 0);
    ADV_CHECK(kira_zip_path_is_safe("assets/icon.png", 15U) == 1);
}

static void fuzz_elf(uint8_t *buf) {
    static const uint8_t seed[64] = {
        0x7FU, 'E', 'L', 'F', 2U, 1U, 1U, 0U,
        0,0,0,0,0,0,0,0, 3U,0, 0x3EU,0, 1U,0,0,0
    };
    kira_elf_info_t *info = (kira_elf_info_t *)calloc(1U, sizeof(*info));
    kira_elf_16k_report_t *rep = (kira_elf_16k_report_t *)calloc(1U, sizeof(*rep));
    if (!info || !rep) { free(info); free(rep); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_elf_parse(buf, n, info);
        (void)kira_elf_check_16k_compat_buf(buf, n, rep);
    }
    free(info);
    free(rep);
}

static void fuzz_pe(uint8_t *buf) {
    uint8_t seed[128];
    memset(seed, 0, sizeof(seed));
    seed[0] = 'M'; seed[1] = 'Z';
    seed[0x3C] = 0x40U;
    seed[0x40] = 'P'; seed[0x41] = 'E'; seed[0x42] = 0; seed[0x43] = 0;
    seed[0x44] = 0x64U; seed[0x45] = 0x86U;
    kira_pe_info_t *info = (kira_pe_info_t *)calloc(1U, sizeof(*info));
    if (!info) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_pe_parse(buf, n, info) == 0) {
            kira_pe_classify(info);
        }
    }
    free(info);
}

static void fuzz_macho(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0xCFU, 0xFAU, 0xEDU, 0xFEU, 0x0CU, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U
    };
    kira_macho_fat_index_t *idx = (kira_macho_fat_index_t *)calloc(1U, sizeof(*idx));
    kira_macho_slice_t *slice = (kira_macho_slice_t *)calloc(1U, sizeof(*slice));
    kira_macho_security_t sec;
    if (!idx || !slice) { free(idx); free(slice); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_macho_detect_format(buf, n);
        if (kira_macho_parse(buf, n, idx, slice) == KIRA_MACHO_OK) {
            (void)kira_macho_get_security_info(slice, &sec);
            (void)kira_macho_verify_truss_wx(slice);
        }
    }
    free(idx);
    free(slice);
}

static void fuzz_plist(uint8_t *buf) {
    static const char xml_seed[] =
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
        "<key>CFBundleIdentifier</key><string>org.kiraos.app</string>"
        "<key>com.apple.security.app-sandbox</key><true/>"
        "</dict></plist>";
    static const uint8_t bplist_seed[32] = {
        'b', 'p', 'l', 'i', 's', 't', '0', '0',
        0x00U, 0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0
    };
    kira_plist_info_t *info = (kira_plist_info_t *)calloc(1U, sizeof(*info));
    kira_plist_entitlements_t *ent = (kira_plist_entitlements_t *)calloc(1U, sizeof(*ent));
    if (!info || !ent) { free(info); free(ent); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        const uint8_t *s = (i & 1U) ? bplist_seed : (const uint8_t *)xml_seed;
        size_t slen = (i & 1U) ? sizeof(bplist_seed) : (sizeof(xml_seed) - 1U);
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, s, slen, i);
        (void)kira_plist_parse_buf(buf, n, info);
        memset(ent, 0, sizeof(*ent));
        (void)kira_plist_parse_entitlements(buf, n, ent);
    }
    free(info);
    free(ent);
}

static void fuzz_dyld4(uint8_t *buf) {
    uint8_t seed[64];
    memset(seed, 0, sizeof(seed));
    seed[4] = 32U; /* starts_offset */
    seed[16] = 1U; /* imports_format = DYLD_CHAINED_IMPORT */
    kira_dyld4_fixups_hdr_t hdr;
    uint32_t seg_count = 0U;
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_dyld4_parse_fixups_header(buf, n, &hdr) == 0) {
            (void)kira_dyld4_parse_starts_in_image(buf, n, &hdr, &seg_count);
        }
        (void)kira_dyld4_check_fairplay_failclosed(buf, n, NULL);
    }
}

static void fuzz_dex(uint8_t *buf) {
    uint8_t seed[112];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "dex\n035\0", 8U);
    seed[32] = 112U; /* file_size */
    seed[36] = 112U; /* header_size */
    seed[40] = 0x78U; seed[41] = 0x56U; seed[42] = 0x34U; seed[43] = 0x12U;
    kira_dex_info_t *info = (kira_dex_info_t *)calloc(1U, sizeof(*info));
    if (!info) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_dex_parse(buf, n, info);
        uint32_t val = 0U;
        size_t used = 0U;
        (void)kira_dex_decode_uleb128(buf, n, 0U, &val, &used);
    }
    free(info);
}

static void fuzz_tar(uint8_t *buf) {
    uint8_t seed[512];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "hello.txt", 9U);
    memcpy(seed + 100, "0000644\0", 8U);
    memcpy(seed + 124, "00000000000\0", 12U);
    memcpy(seed + 257, "ustar", 5U);
    kira_tar_reader_t *r = (kira_tar_reader_t *)calloc(1U, sizeof(*r));
    kira_tar_entry_t *e = (kira_tar_entry_t *)calloc(1U, sizeof(*e));
    if (!r || !e) { free(r); free(e); abort(); }
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_tar_reader_open_mem(r, buf, n) == 0) {
            for (int step = 0; step < 8; ++step) {
                if (kira_tar_reader_next(r, e) <= 0) break;
            }
            kira_tar_reader_close(r);
        }
    }
    free(r);
    free(e);
}

static void fuzz_zip(uint8_t *buf) {
    uint8_t seed[64];
    memset(seed, 0, sizeof(seed));
    seed[0] = 'P'; seed[1] = 'K'; seed[2] = 3U; seed[3] = 4U;
    seed[32] = 'P'; seed[33] = 'K'; seed[34] = 5U; seed[35] = 6U;
    kira_zip_reader_t *r = (kira_zip_reader_t *)calloc(1U, sizeof(*r));
    if (!r) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_zip_reader_open_mem(r, buf, n) == 0) {
            kira_zip_reader_close(r);
        }
    }
    free(r);
}

static void fuzz_x509(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0x30U, 0x1EU, 0x30U, 0x14U, 0xA0U, 0x03U, 0x02U, 0x01U,
        0x02U, 0x02U, 0x01U, 0x01U, 0x30U, 0x05U, 0x06U, 0x03U,
        0x2BU, 0x65U, 0x70U
    };
    kira_x509_cert_t *cert = (kira_x509_cert_t *)calloc(1U, sizeof(*cert));
    kira_asn1_tlv_t tlv;
    if (!cert) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        size_t consumed = 0U;
        (void)kira_asn1_read_tlv(buf, n, &consumed, &tlv);
        (void)kira_x509_parse_der(buf, n, cert);
    }
    free(cert);
}

static void fuzz_http(uint8_t *buf) {
    static const char seed[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    kira_http_response_t *resp = (kira_http_response_t *)calloc(1U, sizeof(*resp));
    kira_http_url_t *url = (kira_http_url_t *)calloc(1U, sizeof(*url));
    uint8_t *chunk_out = (uint8_t *)malloc(FUZZ_MAX_LEN);
    if (!resp || !url || !chunk_out) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN - 1U,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        buf[n] = '\0';
        (void)kira_http_parse_url((const char *)buf, url);
        (void)kira_http_parse_response((const char *)buf, n, resp);
        size_t out_len = 0U, consumed = 0U;
        (void)kira_http_decode_chunked(buf, n, chunk_out, FUZZ_MAX_LEN, &out_len, &consumed);
    }
    free(resp);
    free(url);
    free(chunk_out);
}

static void fuzz_dns(uint8_t *buf) {
    static const uint8_t seed[32] = {
        0x12U, 0x34U, 0x81U, 0x80U, 0x00U, 0x01U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x04U, 'k', 'i', 'r', 'a',
        0x02U, 'o', 's', 0x00U, 0x00U, 0x01U, 0x00U, 0x01U,
        0xC0U, 0x0CU, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U
    };
    kira_dns_message_t *msg = (kira_dns_message_t *)calloc(1U, sizeof(*msg));
    char name[256];
    if (!msg) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        size_t next_off = 0U;
        (void)kira_dns_decode_name(buf, n, 12U, name, sizeof(name), &next_off);
        (void)kira_dns_decode_message(buf, n, msg);
    }
    free(msg);
}

static void fuzz_toml(uint8_t *buf) {
    static const char seed[] =
        "[kira]\nname = \"KiraOS\"\nport = 8080\nenabled = true\n";
    kira_toml_table_t *tbl = (kira_toml_table_t *)calloc(1U, sizeof(*tbl));
    if (!tbl) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        kira_toml_init(tbl);
        (void)kira_toml_parse(tbl, (const char *)buf, n);
        kira_toml_free(tbl);
    }
    free(tbl);
}

static void fuzz_jpeg(uint8_t *buf) {
    static const uint8_t seed[24] = {
        0xFFU, 0xD8U, 0xFFU, 0xE0U, 0x00U, 0x10U, 'J', 'F', 'I', 'F', 0x00U,
        0x01U, 0x01U, 0x00U, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U, 0x00U,
        0xFFU, 0xD9U, 0x00U, 0x00U
    };
    kira_jpeg_info_t info;
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        (void)kira_jpeg_inspect(buf, n, &info);
        (void)kira_jpeg_inspect_strict(buf, n, &info);
    }
}

static void fuzz_svg(uint8_t *buf) {
    static const char seed[] =
        "<svg viewBox=\"0 0 100 100\"><rect x=\"1\" y=\"2\" width=\"10\" height=\"20\" fill=\"#ff00aa\"/></svg>";
    kira_svg_doc_t *doc = (kira_svg_doc_t *)calloc(1U, sizeof(*doc));
    if (!doc) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        kira_svg_doc_init(doc);
        (void)kira_svg_parse(doc, (const char *)buf, n);
        kira_svg_doc_free(doc);
    }
    free(doc);
}

static void fuzz_gguf(uint8_t *buf) {
    static const uint8_t seed[32] = {
        'G', 'G', 'U', 'F', 3U, 0U, 0U, 0U,
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
    };
    kira_gguf_file_t *gguf = (kira_gguf_file_t *)calloc(1U, sizeof(*gguf));
    if (!gguf) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN, seed, sizeof(seed), i);
        if (kira_gguf_parse(buf, n, gguf) == 0) {
            kira_gguf_free(gguf);
        }
    }
    free(gguf);
}

static void fuzz_jsonrpc(uint8_t *buf) {
    static const char seed[] =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"kira_status\",\"params\":{\"a\":[1,true,null,\"hi\\n\"]}}";
    char *unesc = (char *)malloc(FUZZ_MAX_LEN);
    if (!unesc) abort();
    for (uint32_t i = 0U; i < FUZZ_ITERS_PER_PARSER; ++i) {
        size_t n = fuzz_mutate(buf, FUZZ_MAX_LEN - 1U,
                               (const uint8_t *)seed, sizeof(seed) - 1U, i);
        buf[n] = '\0';
        (void)kira_json_validate_value((const char *)buf, n);
        size_t out_len = 0U;
        (void)kira_json_unescape_str((const char *)buf, n, unesc, FUZZ_MAX_LEN, &out_len);
    }
    free(unesc);
}

int main(int argc, char **argv) {
    uint64_t seed = FUZZ_DEFAULT_SEED;
    if (argc >= 2 && argv[1][0] != '\0') {
        uint64_t parsed = (uint64_t)strtoull(argv[1], NULL, 0);
        if (parsed != 0ULL) {
            seed = parsed;
        }
    }
    g_rng_state = seed;

    audit_targeted_truncated_and_overflow();
    audit_targeted_path_traversal();

    uint8_t *buf = (uint8_t *)malloc(FUZZ_MAX_LEN + 1U);
    if (!buf) {
        return 1;
    }

    fuzz_elf(buf);
    fuzz_pe(buf);
    fuzz_macho(buf);
    fuzz_plist(buf);
    fuzz_dyld4(buf);
    fuzz_dex(buf);
    fuzz_tar(buf);
    fuzz_zip(buf);
    fuzz_x509(buf);
    fuzz_http(buf);
    fuzz_dns(buf);
    fuzz_toml(buf);
    fuzz_jpeg(buf);
    fuzz_svg(buf);
    fuzz_gguf(buf);
    fuzz_jsonrpc(buf);

    free(buf);
    printf("[security-fuzz] PASS (seed=0x%016" PRIX64 "): %" PRIu64
           " targeted adversarial checks + 16 untrusted-input parsers x %u mutations (%u total inputs) cleanly survived with 0 crashes/ASan/UBSan findings\n",
           seed, g_adv_checks, FUZZ_ITERS_PER_PARSER, 16U * FUZZ_ITERS_PER_PARSER);
    return 0;
}
