#include "kira_exec_dispatch.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void wr_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void wr_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static size_t build_elf64(uint8_t *buf, size_t cap, bool is_le,
                          uint16_t e_type, uint16_t e_machine) {
    assert(cap >= 64U);
    memset(buf, 0, 64U);
    buf[0] = 0x7FU;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2U; /* ELFCLASS64 */
    buf[5] = is_le ? 1U : 2U;
    buf[6] = 1U; /* EV_CURRENT */
    if (is_le) {
        wr_u16_le(buf + 16U, e_type);
        wr_u16_le(buf + 18U, e_machine);
    } else {
        wr_u16_be(buf + 16U, e_type);
        wr_u16_be(buf + 18U, e_machine);
    }
    return 64U;
}

static size_t build_pe32_plus(uint8_t *buf, size_t cap, uint16_t machine,
                              uint16_t opt_magic) {
    assert(cap >= 256U);
    memset(buf, 0, 256U);
    buf[0] = 'M';
    buf[1] = 'Z';
    uint32_t pe_off = 0x40U;
    wr_u32_le(buf + 60U, pe_off);
    buf[pe_off + 0U] = 'P';
    buf[pe_off + 1U] = 'E';
    buf[pe_off + 2U] = 0x00U;
    buf[pe_off + 3U] = 0x00U;
    wr_u16_le(buf + pe_off + 4U, machine);
    wr_u16_le(buf + pe_off + 20U, 112U); /* SizeOfOptionalHeader */
    wr_u16_le(buf + pe_off + 24U, opt_magic);
    return 256U;
}

static size_t build_macho64(uint8_t *buf, size_t cap, bool is_le, uint32_t cputype) {
    assert(cap >= 32U);
    memset(buf, 0, 32U);
    if (is_le) {
        wr_u32_le(buf + 0U, 0xFEEDFACFU);
        wr_u32_le(buf + 4U, cputype);
    } else {
        wr_u32_be(buf + 0U, 0xFEEDFACFU);
        wr_u32_be(buf + 4U, cputype);
    }
    return 32U;
}

static size_t build_macho_fat(uint8_t *buf, size_t cap, bool is_fat64,
                              const uint32_t *cpus, uint32_t count) {
    size_t entry_sz = is_fat64 ? 32U : 20U;
    size_t total = 8U + (size_t)count * entry_sz;
    assert(cap >= total);
    memset(buf, 0, total);
    wr_u32_be(buf + 0U, is_fat64 ? 0xCAFEBABFU : 0xCAFEBABEU);
    wr_u32_be(buf + 4U, count);
    for (uint32_t i = 0U; i < count; ++i) {
        wr_u32_be(buf + 8U + (size_t)i * entry_sz, cpus[i]);
    }
    return total;
}

static size_t build_dex(uint8_t *buf, size_t cap, const char ver[3], bool is_le) {
    assert(cap >= 0x70U);
    memset(buf, 0, 0x70U);
    buf[0] = 'd';
    buf[1] = 'e';
    buf[2] = 'x';
    buf[3] = '\n';
    buf[4] = (uint8_t)ver[0];
    buf[5] = (uint8_t)ver[1];
    buf[6] = (uint8_t)ver[2];
    buf[7] = '\0';
    if (is_le) {
        wr_u32_le(buf + 32U, 0x70U);
        wr_u32_le(buf + 36U, 0x70U);
        wr_u32_le(buf + 40U, 0x12345678U);
    } else {
        wr_u32_be(buf + 32U, 0x70U);
        wr_u32_be(buf + 36U, 0x70U);
        wr_u32_le(buf + 40U, 0x78563412U);
    }
    return 0x70U;
}

static size_t build_zip_two_entries(uint8_t *buf, size_t cap,
                                    const char *name1, const char *name2,
                                    bool with_central_dir) {
    size_t n1 = strlen(name1);
    size_t n2 = strlen(name2);
    size_t lfh1_off = 0U;
    size_t lfh1_sz = 30U + n1 + 4U; /* 4-byte dummy payload */
    size_t lfh2_off = lfh1_sz;
    size_t lfh2_sz = 30U + n2 + 4U;
    size_t cd_off = lfh1_sz + lfh2_sz;
    size_t cd1_sz = 46U + n1;
    size_t cd2_sz = 46U + n2;
    size_t cd_sz = cd1_sz + cd2_sz;
    size_t total = with_central_dir ? (cd_off + cd_sz + 22U) : cd_off;
    assert(cap >= total);
    memset(buf, 0, total);

    /* Local file header 1 */
    wr_u32_le(buf + lfh1_off, 0x04034B50U);
    wr_u32_le(buf + lfh1_off + 18U, 4U);
    wr_u32_le(buf + lfh1_off + 22U, 4U);
    wr_u16_le(buf + lfh1_off + 26U, (uint16_t)n1);
    memcpy(buf + lfh1_off + 30U, name1, n1);

    /* Local file header 2 */
    wr_u32_le(buf + lfh2_off, 0x04034B50U);
    wr_u32_le(buf + lfh2_off + 18U, 4U);
    wr_u32_le(buf + lfh2_off + 22U, 4U);
    wr_u16_le(buf + lfh2_off + 26U, (uint16_t)n2);
    memcpy(buf + lfh2_off + 30U, name2, n2);

    if (with_central_dir) {
        size_t pos = cd_off;
        wr_u32_le(buf + pos, 0x02014B50U);
        wr_u16_le(buf + pos + 28U, (uint16_t)n1);
        wr_u32_le(buf + pos + 42U, (uint32_t)lfh1_off);
        memcpy(buf + pos + 46U, name1, n1);
        pos += cd1_sz;

        wr_u32_le(buf + pos, 0x02014B50U);
        wr_u16_le(buf + pos + 28U, (uint16_t)n2);
        wr_u32_le(buf + pos + 42U, (uint32_t)lfh2_off);
        memcpy(buf + pos + 46U, name2, n2);
        pos += cd2_sz;

        /* EOCD */
        wr_u32_le(buf + pos, 0x06054B50U);
        wr_u16_le(buf + pos + 8U, 2U);
        wr_u16_le(buf + pos + 10U, 2U);
        wr_u32_le(buf + pos + 12U, (uint32_t)cd_sz);
        wr_u32_le(buf + pos + 16U, (uint32_t)cd_off);
    }

    return total;
}

static void test_all_seven_formats(void) {
    uint8_t buf[512] = {0};
    kira_exec_info_t info;
    size_t n;

    /* 1a. ELF64 x86_64 */
    n = build_elf64(buf, sizeof(buf), true, 3U, 62U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ELF64);
    assert(info.arch == KIRA_ARCH_X86_64);
    assert(info.route == KIRA_ROUTE_NATIVE_WX);
    assert(info.host_native_x86_64 == true);
    assert(info.requires_translation == false);
    assert(info.requires_vm == false);
    assert(info.requires_abi_shim == false);

    /* 1b. ELF64 aarch64 (LE & BE) */
    n = build_elf64(buf, sizeof(buf), true, 2U, 183U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ELF64);
    assert(info.arch == KIRA_ARCH_AARCH64);
    assert(info.route == KIRA_ROUTE_NATIVE_WX);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_translation == true);

    n = build_elf64(buf, sizeof(buf), false, 3U, 183U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ELF64);
    assert(info.arch == KIRA_ARCH_AARCH64);

    /* 2a. PE32+ AMD64 */
    n = build_pe32_plus(buf, sizeof(buf), 0x8664U, 0x020BU);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_PE32_PLUS);
    assert(info.arch == KIRA_ARCH_X86_64);
    assert(info.route == KIRA_ROUTE_WIN64_SHIM);
    assert(info.host_native_x86_64 == true);
    assert(info.requires_translation == false);
    assert(info.requires_vm == false);
    assert(info.requires_abi_shim == true);

    /* 2b. PE32+ ARM64 */
    n = build_pe32_plus(buf, sizeof(buf), 0xAA64U, 0x020BU);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_PE32_PLUS);
    assert(info.arch == KIRA_ARCH_AARCH64);
    assert(info.route == KIRA_ROUTE_WIN64_SHIM);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_translation == true);
    assert(info.requires_abi_shim == true);

    /* 3a. Mach-O 64 x86_64 (LE & BE) */
    n = build_macho64(buf, sizeof(buf), true, 0x01000007U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO64);
    assert(info.arch == KIRA_ARCH_X86_64);
    assert(info.route == KIRA_ROUTE_DARWIN_SHIM);
    assert(info.host_native_x86_64 == true);
    assert(info.requires_translation == false);
    assert(info.requires_abi_shim == true);

    n = build_macho64(buf, sizeof(buf), false, 0x01000007U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO64);
    assert(info.arch == KIRA_ARCH_X86_64);

    /* 3b. Mach-O 64 arm64 */
    n = build_macho64(buf, sizeof(buf), true, 0x0100000CU);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO64);
    assert(info.arch == KIRA_ARCH_AARCH64);
    assert(info.route == KIRA_ROUTE_DARWIN_SHIM);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_translation == true);

    /* 4. Mach-O Universal Fat (0xCAFEBABE universal, arm64-only, and 64-bit fat) */
    const uint32_t univ_cpus[2] = {0x01000007U, 0x0100000CU};
    n = build_macho_fat(buf, sizeof(buf), false, univ_cpus, 2U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO_FAT);
    assert(info.arch == KIRA_ARCH_UNIVERSAL);
    assert(info.route == KIRA_ROUTE_DARWIN_SHIM);
    assert(info.host_native_x86_64 == true);
    assert(info.requires_translation == false);
    assert(info.fat_arch_count == 2U);

    const uint32_t arm_only[1] = {0x0100000CU};
    n = build_macho_fat(buf, sizeof(buf), false, arm_only, 1U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO_FAT);
    assert(info.arch == KIRA_ARCH_AARCH64);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_translation == true);

    n = build_macho_fat(buf, sizeof(buf), true, univ_cpus, 2U);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_MACHO_FAT);
    assert(info.arch == KIRA_ARCH_UNIVERSAL);

    /* 5. Android DEX */
    n = build_dex(buf, sizeof(buf), "039", true);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ANDROID_DEX);
    assert(info.arch == KIRA_ARCH_DALVIK_BYTECODE);
    assert(info.route == KIRA_ROUTE_DALVIK_VM);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_vm == true);
    assert(info.dex_version == 39U);

    n = build_dex(buf, sizeof(buf), "035", false);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ANDROID_DEX);
    assert(info.dex_version == 35U);

    /* 6. Android APK (both AndroidManifest.xml and classes.dex, with/without CD) */
    n = build_zip_two_entries(buf, sizeof(buf), "META-INF/MANIFEST.MF",
                              "AndroidManifest.xml", true);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ANDROID_APK);
    assert(info.route == KIRA_ROUTE_DALVIK_VM);
    assert(info.requires_vm == true);
    assert(info.host_native_x86_64 == false);

    n = build_zip_two_entries(buf, sizeof(buf), "res/layout.xml",
                              "classes.dex", false);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_ANDROID_APK);
    assert(info.route == KIRA_ROUTE_DALVIK_VM);

    /* 7. iOS IPA (Payload/ prefix, with/without CD) */
    n = build_zip_two_entries(buf, sizeof(buf), "iTunesMetadata.plist",
                              "Payload/Demo.app/Demo", true);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_IOS_IPA);
    assert(info.arch == KIRA_ARCH_AARCH64);
    assert(info.route == KIRA_ROUTE_IPA_SANDBOX);
    assert(info.host_native_x86_64 == false);
    assert(info.requires_translation == true);
    assert(info.requires_abi_shim == true);

    n = build_zip_two_entries(buf, sizeof(buf), "Payload/App.app/Info.plist",
                              "META-INF/com.apple.ZipMetadata.plist", false);
    assert(kira_exec_classify(buf, n, &info) == 0);
    assert(info.format == KIRA_BIN_IOS_IPA);
    assert(info.route == KIRA_ROUTE_IPA_SANDBOX);
}

static void test_malformed_and_edge_cases(void) {
    uint8_t buf[512] = {0};
    kira_exec_info_t info;

    /* NULL out pointer */
    assert(kira_exec_classify(buf, 64U, NULL) == -1);

    /* NULL buffer / zero-byte / tiny buffers */
    assert(kira_exec_classify(NULL, 0U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    assert(kira_exec_classify(NULL, 128U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    const uint8_t tiny[3] = {0x7FU, 'E', 'L'};
    assert(kira_exec_classify(tiny, sizeof(tiny), &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Truncated ELF64 */
    (void)build_elf64(buf, sizeof(buf), true, 3U, 62U);
    assert(kira_exec_classify(buf, 63U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* ELF32 rejected */
    buf[4] = 1U;
    assert(kira_exec_classify(buf, 64U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* PE32 (0x010B) rejected; overflow e_lfanew rejected */
    size_t pe_len = build_pe32_plus(buf, sizeof(buf), 0x8664U, 0x010BU);
    assert(kira_exec_classify(buf, pe_len, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    pe_len = build_pe32_plus(buf, sizeof(buf), 0x8664U, 0x020BU);
    wr_u32_le(buf + 60U, 0xFFFFFFFFU);
    assert(kira_exec_classify(buf, pe_len, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Truncated Mach-O 64 */
    (void)build_macho64(buf, sizeof(buf), true, 0x01000007U);
    assert(kira_exec_classify(buf, 31U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Java .class file (0xCAFEBABE with major version 52) must NOT be Mach-O Fat */
    memset(buf, 0, 128U);
    wr_u32_be(buf + 0U, 0xCAFEBABEU);
    wr_u16_be(buf + 4U, 0U);
    wr_u16_be(buf + 6U, 52U);
    assert(kira_exec_classify(buf, 128U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Truncated DEX and bad DEX endian tag */
    (void)build_dex(buf, sizeof(buf), "035", true);
    assert(kira_exec_classify(buf, 0x6FU, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);
    wr_u32_le(buf + 40U, 0xDEADBEEFU);
    assert(kira_exec_classify(buf, 0x70U, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Plain ZIP (not APK or IPA) */
    size_t zip_len = build_zip_two_entries(buf, sizeof(buf), "README.txt",
                                           "docs/guide.md", true);
    assert(kira_exec_classify(buf, zip_len, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* ZIP with overflow comp_size in local header */
    zip_len = build_zip_two_entries(buf, sizeof(buf), "a.txt", "b.txt", false);
    wr_u32_le(buf + 18U, 0xFFFFFFFFU);
    assert(kira_exec_classify(buf, zip_len, &info) == 0);
    assert(info.format == KIRA_BIN_UNKNOWN && info.route == KIRA_ROUTE_REJECT);

    /* Name helpers including out-of-range values */
    assert(strcmp(kira_exec_format_name(KIRA_BIN_ELF64), "ELF64") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_PE32_PLUS), "PE32+") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_MACHO64), "Mach-O 64") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_MACHO_FAT), "Mach-O Universal Fat") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_ANDROID_DEX), "Android DEX") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_ANDROID_APK), "Android APK") == 0);
    assert(strcmp(kira_exec_format_name(KIRA_BIN_IOS_IPA), "iOS IPA") == 0);
    assert(strcmp(kira_exec_format_name((kira_bin_format_t)99), "UNKNOWN") == 0);

    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_NATIVE_WX), "KIRA_ROUTE_NATIVE_WX") == 0);
    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_WIN64_SHIM), "KIRA_ROUTE_WIN64_SHIM") == 0);
    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_DARWIN_SHIM), "KIRA_ROUTE_DARWIN_SHIM") == 0);
    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_DALVIK_VM), "KIRA_ROUTE_DALVIK_VM") == 0);
    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_IPA_SANDBOX), "KIRA_ROUTE_IPA_SANDBOX") == 0);
    assert(strcmp(kira_exec_route_name(KIRA_ROUTE_REJECT), "KIRA_ROUTE_REJECT") == 0);
    assert(strcmp(kira_exec_route_name((kira_exec_route_t)99), "KIRA_ROUTE_REJECT") == 0);

    assert(strcmp(kira_exec_arch_name(KIRA_ARCH_X86_64), "x86_64") == 0);
    assert(strcmp(kira_exec_arch_name((kira_bin_arch_t)99), "unknown") == 0);
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13U;
    x ^= x >> 7U;
    x ^= x << 17U;
    *state = x;
    return x;
}

static void test_fuzz_1000_mutated_buffers(void) {
    uint8_t seeds[7][320];
    size_t seed_lens[7];
    const uint32_t fat_cpus[2] = {0x01000007U, 0x0100000CU};

    seed_lens[0] = build_elf64(seeds[0], sizeof(seeds[0]), true, 3U, 62U);
    seed_lens[1] = build_pe32_plus(seeds[1], sizeof(seeds[1]), 0x8664U, 0x020BU);
    seed_lens[2] = build_macho64(seeds[2], sizeof(seeds[2]), true, 0x0100000CU);
    seed_lens[3] = build_macho_fat(seeds[3], sizeof(seeds[3]), false, fat_cpus, 2U);
    seed_lens[4] = build_dex(seeds[4], sizeof(seeds[4]), "039", true);
    seed_lens[5] = build_zip_two_entries(seeds[5], sizeof(seeds[5]),
                                         "META-INF/MANIFEST.MF", "AndroidManifest.xml", true);
    seed_lens[6] = build_zip_two_entries(seeds[6], sizeof(seeds[6]),
                                         "Payload/App.app/App", "Info.plist", true);

    uint8_t work[512];
    uint64_t rng = 0x20261213A5A55A5AULL;
    size_t classified_known = 0U;
    size_t classified_rejected = 0U;

    for (uint32_t iter = 0U; iter < 1000U; ++iter) {
        size_t len = 0U;
        if ((iter % 4U) == 0U) {
            /* Pure deterministic pseudo-random bytes */
            len = (size_t)(xorshift64(&rng) % (sizeof(work) + 1U));
            for (size_t i = 0U; i < len; ++i) {
                work[i] = (uint8_t)(xorshift64(&rng) & 0xFFU);
            }
        } else {
            /* Mutated copy of one of the 7 valid binary format seeds */
            size_t sidx = iter % 7U;
            size_t base_len = seed_lens[sidx];
            memcpy(work, seeds[sidx], base_len);
            len = (size_t)(xorshift64(&rng) % (base_len + 32U));
            if (len > sizeof(work)) {
                len = sizeof(work);
            }
            for (size_t i = base_len; i < len; ++i) {
                work[i] = (uint8_t)(xorshift64(&rng) & 0xFFU);
            }
            uint32_t mutations = 1U + (uint32_t)(xorshift64(&rng) % 8U);
            for (uint32_t m = 0U; m < mutations && len > 0U; ++m) {
                size_t pos = (size_t)(xorshift64(&rng) % len);
                work[pos] ^= (uint8_t)(xorshift64(&rng) & 0xFFU);
            }
        }

        /* Exact-sized heap copy so ASan detects any 1-byte out-of-bounds read. */
        uint8_t *exact = len > 0U ? (uint8_t *)malloc(len) : NULL;
        if (len > 0U) {
            assert(exact != NULL);
            memcpy(exact, work, len);
        }

        kira_exec_info_t info;
        assert(kira_exec_classify(exact, len, &info) == 0);
        assert(kira_exec_format_name(info.format) != NULL);
        assert(kira_exec_route_name(info.route) != NULL);
        assert(kira_exec_arch_name(info.arch) != NULL);

        if (info.format == KIRA_BIN_UNKNOWN) {
            assert(info.route == KIRA_ROUTE_REJECT);
            assert(info.host_native_x86_64 == false);
            ++classified_rejected;
        } else {
            assert(info.route != KIRA_ROUTE_REJECT);
            ++classified_known;
        }

        free(exact);
    }

    printf("fuzz_1000: passed (known=%zu, rejected=%zu)\n",
           classified_known, classified_rejected);
}

int main(void) {
    test_all_seven_formats();
    test_malformed_and_edge_cases();
    test_fuzz_1000_mutated_buffers();
    printf("test_exec_dispatch: ALL PASS\n");
    return 0;
}
