#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_argbuf_vk.h"
#include "kira_darwin_abi.h"
#include "kira_dyld4_fixups.h"
#include "kira_dyld_cache.h"
#include "kira_ios_sandbox.h"
#include "kira_ios_uikit_bridge.h"
#include "kira_ipa.h"
#include "kira_mac_bundle.h"
#include "kira_mach_bridge.h"
#include "kira_mach_guard.h"
#include "kira_macho.h"
#include "kira_mesh_icb.h"
#include "kira_metal_vk.h"
#include "kira_plist.h"
#include "kira_scene_fsm.h"
#include "kira_trie_bind.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t g_tests_run = 0U;
static uint32_t g_tests_failed = 0U;

#define ADV_CHECK(cond, msg)                                                   \
    do {                                                                       \
        g_tests_run++;                                                         \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            g_tests_failed++;                                                  \
        }                                                                      \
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

/* Deterministic xorshift32 for replayable adversarial fuzzing */
static uint32_t adv_prng_next(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void test_macho_adversarial(void) {
    kira_macho_fat_index_t idx;
    kira_macho_slice_t slice;

    /* 1. Truncated Mach-O header (< 32 B) */
    uint8_t trunc_hdr[16];
    memset(trunc_hdr, 0, sizeof(trunc_hdr));
    wr_le32(trunc_hdr, KIRA_MACHO_MAGIC_64);
    ADV_CHECK(kira_macho_parse(trunc_hdr, sizeof(trunc_hdr), &idx, &slice) == KIRA_MACHO_ERR_TRUNCATED,
              "truncated 64-bit Mach-O header must fail");

    /* 2. Bad magic */
    uint8_t bad_magic[32];
    memset(bad_magic, 0xAA, sizeof(bad_magic));
    ADV_CHECK(kira_macho_parse(bad_magic, sizeof(bad_magic), &idx, &slice) == KIRA_MACHO_ERR_MAGIC,
              "invalid Mach-O magic must fail");

    /* 3. sizeofcmds overflow / exceeds buffer */
    uint8_t bad_cmds[64];
    memset(bad_cmds, 0, sizeof(bad_cmds));
    wr_le32(bad_cmds + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(bad_cmds + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(bad_cmds + 12, KIRA_MACHO_MH_EXECUTE);
    wr_le32(bad_cmds + 16, 1U);
    wr_le32(bad_cmds + 20, 0xFFFFFFF0U); /* sizeofcmds overflow */
    ADV_CHECK(kira_macho_parse_slice(bad_cmds, sizeof(bad_cmds), &slice) != KIRA_MACHO_OK,
              "Mach-O sizeofcmds overflow must fail");

    /* 4. Fat32 overlapping slices */
    uint8_t fat_overlap[128];
    memset(fat_overlap, 0, sizeof(fat_overlap));
    wr_be32(fat_overlap + 0, KIRA_MACHO_FAT_MAGIC);
    wr_be32(fat_overlap + 4, 2U);
    /* arch 0: off=48, size=48 */
    wr_be32(fat_overlap + 8, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_be32(fat_overlap + 16, 48U);
    wr_be32(fat_overlap + 20, 48U);
    /* arch 1: off=64, size=48 (overlaps arch 0) */
    wr_be32(fat_overlap + 28, KIRA_MACHO_CPU_TYPE_X86_64);
    wr_be32(fat_overlap + 36, 64U);
    wr_be32(fat_overlap + 40, 48U);
    ADV_CHECK(kira_macho_parse_fat_index(fat_overlap, sizeof(fat_overlap), &idx) != KIRA_MACHO_OK,
              "Fat Mach-O overlapping slices must fail");

    /* 5. LC_SEGMENT_64 vmaddr + vmsize wraparound */
    uint8_t seg_ovf[104];
    memset(seg_ovf, 0, sizeof(seg_ovf));
    wr_le32(seg_ovf + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(seg_ovf + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(seg_ovf + 12, KIRA_MACHO_MH_EXECUTE);
    wr_le32(seg_ovf + 16, 1U);
    wr_le32(seg_ovf + 20, 72U);
    wr_le32(seg_ovf + 32, KIRA_MACHO_LC_SEGMENT_64);
    wr_le32(seg_ovf + 36, 72U);
    memcpy(seg_ovf + 40, "__TEXT", 6U);
    wr_le64(seg_ovf + 56, 0xFFFFFFFFFFFFF000ULL); /* vmaddr */
    wr_le64(seg_ovf + 64, 0x2000ULL);             /* vmsize wraps UINT64_MAX */
    ADV_CHECK(kira_macho_parse_slice(seg_ovf, sizeof(seg_ovf), &slice) == KIRA_MACHO_ERR_SEG_BOUNDS,
              "LC_SEGMENT_64 vmaddr+vmsize overflow must fail");

    /* 6. Fat64 truncated & nfat_arch overflow */
    uint8_t fat64_trunc[16];
    memset(fat64_trunc, 0, sizeof(fat64_trunc));
    wr_be32(fat64_trunc + 0, KIRA_MACHO_FAT_MAGIC_64);
    wr_be32(fat64_trunc + 4, 0x10000000U);
    ADV_CHECK(kira_macho_parse_fat_index(fat64_trunc, sizeof(fat64_trunc), &idx) != KIRA_MACHO_OK,
              "Fat64 Mach-O nfat_arch overflow must fail");

    /* 7. LC_SEGMENT_64 fileoff + filesize overflow */
    wr_le64(seg_ovf + 56, 0x100000000ULL);
    wr_le64(seg_ovf + 64, 0x1000ULL);
    wr_le64(seg_ovf + 72, 0xFFFFFFFFFFFFF800ULL); /* fileoff */
    wr_le64(seg_ovf + 80, 0x1000ULL);             /* filesize wraps */
    ADV_CHECK(kira_macho_parse_slice(seg_ovf, sizeof(seg_ovf), &slice) != KIRA_MACHO_OK,
              "LC_SEGMENT_64 fileoff+filesize overflow must fail");

    /* 8. LC_SEGMENT_64 nsects overflow (> cmdsize) */
    wr_le64(seg_ovf + 72, 0ULL);
    wr_le64(seg_ovf + 80, 64ULL);
    wr_le32(seg_ovf + 96, 0xFFFFFFFFU); /* nsects */
    ADV_CHECK(kira_macho_parse_slice(seg_ovf, sizeof(seg_ovf), &slice) != KIRA_MACHO_OK,
              "LC_SEGMENT_64 nsects overflow must fail");
}

static void test_ipa_adversarial(void) {
    kira_ipa_info_t info;
    uint8_t tiny[10];
    memset(tiny, 0, sizeof(tiny));

    /* 1. Truncated ZIP */
    ADV_CHECK(kira_ipa_scan_buffer(tiny, sizeof(tiny), &info) == KIRA_IPA_ERR_TRUNCATED,
              "truncated IPA (< 22 B) must fail");

    /* 2. Zip-Slip path validation */
    const char *bad_paths[] = {
        "../etc/passwd",
        "Payload/App.app/../../evil",
        "/etc/passwd",
        "\\windows\\system32",
        "C:boot.ini",
        "Payload/App.app/./Info.plist",
        "Payload//App.app/Info.plist",
        "Payload/App.app/bad\x01name"
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        ADV_CHECK(kira_ipa_is_safe_entry((const uint8_t *)bad_paths[i], strlen(bad_paths[i])) == 0,
                  "Zip-Slip path must be rejected");
    }

    /* Embedded NUL and overlong UTF-8 */
    const uint8_t emb_nul[] = { 'a', '\0', 'b' };
    const uint8_t overlong[] = { 0xC0U, 0xAFU, 'a' };
    const uint8_t c1_ctrl[] = { 0xC2U, 0x85U, 'a' };
    ADV_CHECK(kira_ipa_is_safe_entry(emb_nul, sizeof(emb_nul)) == 0, "embedded NUL rejected");
    ADV_CHECK(kira_ipa_is_safe_entry(overlong, sizeof(overlong)) == 0, "overlong UTF-8 rejected");
    ADV_CHECK(kira_ipa_is_safe_entry(c1_ctrl, sizeof(c1_ctrl)) == 0, "UTF-8 C1 control rejected");

    /* 3. Info.plist CFBundleExecutable traversal */
    char exec_out[128];
    const char *evil_plist =
        "<plist><dict><key>CFBundleExecutable</key><string>../../bin/sh</string></dict></plist>";
    ADV_CHECK(kira_ipa_parse_info_plist_executable((const uint8_t *)evil_plist,
                                                   strlen(evil_plist),
                                                   exec_out, sizeof(exec_out),
                                                   NULL, 0U) == KIRA_IPA_ERR_ZIP_SLIP,
              "Info.plist CFBundleExecutable traversal must be rejected");

    /* 4. Craft minimal ZIP with symlink posix_type 0xA000 in CDFH */
    uint8_t zip_buf[256];
    memset(zip_buf, 0, sizeof(zip_buf));
    const char *ename = "Payload/Test.app/link";
    size_t elen = strlen(ename);
    /* LFH at 0 */
    wr_le32(zip_buf + 0, KIRA_IPA_ZIP_SIG_LFH);
    wr_le16(zip_buf + 26, (uint16_t)elen);
    memcpy(zip_buf + 30, ename, elen);
    size_t cd_off = 30U + elen;
    /* CDFH at cd_off */
    wr_le32(zip_buf + cd_off, KIRA_IPA_ZIP_SIG_CDFH);
    wr_le16(zip_buf + cd_off + 4U, (3U << 8) | 20U); /* Unix host_os=3 */
    wr_le16(zip_buf + cd_off + 28U, (uint16_t)elen);
    wr_le32(zip_buf + cd_off + 38U, (0xA000U << 16)); /* S_IFLNK */
    memcpy(zip_buf + cd_off + 46U, ename, elen);
    size_t cd_sz = 46U + elen;
    size_t eocd_off = cd_off + cd_sz;
    wr_le32(zip_buf + eocd_off, KIRA_IPA_ZIP_SIG_EOCD);
    wr_le16(zip_buf + eocd_off + 8U, 1U);
    wr_le16(zip_buf + eocd_off + 10U, 1U);
    wr_le32(zip_buf + eocd_off + 12U, (uint32_t)cd_sz);
    wr_le32(zip_buf + eocd_off + 16U, (uint32_t)cd_off);
    ADV_CHECK(kira_ipa_scan_buffer(zip_buf, eocd_off + 22U, &info) == KIRA_IPA_ERR_ZIP_SLIP,
              "ZIP symlink entry (0xA000) must be rejected as ZIP_SLIP");

    /* 5. Zip-bomb ratio rejection */
    wr_le32(zip_buf + cd_off + 38U, (0x8000U << 16)); /* regular file */
    wr_le16(zip_buf + cd_off + 10U, 8U);              /* deflate */
    wr_le32(zip_buf + cd_off + 20U, 1U);              /* comp_sz = 1 */
    wr_le32(zip_buf + cd_off + 24U, 100000000U);      /* uncomp_sz = 100 MB */
    wr_le16(zip_buf + 8U, 8U);
    wr_le32(zip_buf + 18U, 1U);
    wr_le32(zip_buf + 22U, 100000000U);
    ADV_CHECK(kira_ipa_scan_buffer(zip_buf, eocd_off + 22U, &info) == KIRA_IPA_ERR_ZIP_BOMB,
              "ZIP bomb ratio must be rejected");

    /* 6. EOCD cd_offset + cd_size overflow / out-of-bounds */
    wr_le32(zip_buf + eocd_off + 12U, 0xFFFFFF00U); /* cd_sz */
    wr_le32(zip_buf + eocd_off + 16U, 0x00000200U); /* cd_off wraps 32-bit or exceeds buf */
    ADV_CHECK(kira_ipa_scan_buffer(zip_buf, eocd_off + 22U, &info) != KIRA_IPA_OK,
              "ZIP EOCD cd_offset+cd_size overflow must fail");

    /* 7. Valid relative path acceptance */
    const char *good_path = "Payload/MyApp.app/Info.plist";
    ADV_CHECK(kira_ipa_is_safe_entry((const uint8_t *)good_path, strlen(good_path)) == 1,
              "valid Payload relative path must be accepted");
}

static void test_plist_adversarial(void) {
    kira_plist_info_t pinfo;

    /* 1. Truncated bplist00 */
    const uint8_t trunc_bp[16] = { 'b', 'p', 'l', 'i', 's', 't', '0', '0', 0 };
    ADV_CHECK(kira_plist_parse_buf(trunc_bp, sizeof(trunc_bp), &pinfo) == KIRA_PLIST_ERR_TRUNCATED,
              "truncated bplist00 must fail");

    /* 2. bplist00 negative 64-bit count / overflow */
    uint8_t bp_neg[56];
    memset(bp_neg, 0, sizeof(bp_neg));
    memcpy(bp_neg, "bplist00", 8U);
    bp_neg[8] = 0xDFU;
    bp_neg[9] = 0x13U; /* 8-byte int */
    wr_be64(bp_neg + 10U, 0x8000000000000001ULL);
    bp_neg[23] = 18U; /* offset table at 23: 1 byte */
    uint8_t *tr = bp_neg + 24U;
    tr[6] = 1U;
    tr[7] = 1U;
    wr_be64(tr + 8U, 1ULL);
    wr_be64(tr + 16U, 0ULL);
    wr_be64(tr + 24U, 23ULL);
    bp_neg[23] = 8U;
    ADV_CHECK(kira_plist_parse_buf(bp_neg, sizeof(bp_neg), &pinfo) != KIRA_PLIST_OK,
              "bplist00 negative 64-bit count must fail");

    /* 3. XML raw NUL byte */
    const uint8_t xml_nul[] = "<plist><dict><key>CFBundleIdentifier</key><string>a\0b</string></dict></plist>";
    ADV_CHECK(kira_plist_parse_buf(xml_nul, sizeof(xml_nul) - 1U, &pinfo) != KIRA_PLIST_OK,
              "XML plist with embedded NUL must fail");

    /* 4. bplist00 cycle detection: array at obj 0 references obj 0 */
    uint8_t bp_cyc[43];
    memset(bp_cyc, 0, sizeof(bp_cyc));
    memcpy(bp_cyc, "bplist00", 8U);
    bp_cyc[8] = 0xA1U; /* 1-element array */
    bp_cyc[9] = 0x00U; /* ref to obj 0 (self-cycle) */
    bp_cyc[10] = 8U;   /* offset table: obj 0 at offset 8 */
    uint8_t *ctr = bp_cyc + 11U;
    ctr[6] = 1U;       /* offset_int_size = 1 */
    ctr[7] = 1U;       /* object_ref_size = 1 */
    wr_be64(ctr + 8U, 1ULL);   /* num_objects = 1 */
    wr_be64(ctr + 16U, 0ULL);  /* top_object = 0 */
    wr_be64(ctr + 24U, 10ULL); /* offset_table_offset = 10 */
    ADV_CHECK(kira_plist_parse_buf(bp_cyc, sizeof(bp_cyc), &pinfo) != KIRA_PLIST_OK,
              "bplist00 self-referential cycle must fail");

    /* 5. bplist00 invalid offset_int_size = 3 */
    ctr[6] = 3U;
    ADV_CHECK(kira_plist_parse_buf(bp_cyc, sizeof(bp_cyc), &pinfo) != KIRA_PLIST_OK,
              "bplist00 invalid offset_int_size (3) must fail");

    /* 6. XML plist unclosed tag / malformed */
    const char *xml_unclosed = "<plist><dict><key>CFBundleIdentifier</key><string>com.kira.test";
    ADV_CHECK(kira_plist_parse_buf((const uint8_t *)xml_unclosed, strlen(xml_unclosed), &pinfo) != KIRA_PLIST_OK,
              "XML plist with unclosed tags must fail");
}

static void test_dyld4_and_cache_adversarial(void) {
    kira_dyld4_fixups_hdr_t fhdr;
    uint8_t fbuf[64];
    memset(fbuf, 0, sizeof(fbuf));

    /* 1. Truncated dyld4 fixups header */
    ADV_CHECK(kira_dyld4_parse_fixups_header(fbuf, 12U, &fhdr) == KIRA_DYLD4_ERR_TRUNCATED,
              "truncated dyld4 fixups header must fail");

    /* 2. Overlapping starts_offset and imports_offset */
    wr_le32(fbuf + 0, 0U);  /* version */
    wr_le32(fbuf + 4, 28U); /* starts_offset */
    wr_le32(fbuf + 8, 28U); /* imports_offset overlaps starts */
    wr_le32(fbuf + 12, 48U);
    wr_le32(fbuf + 16, 1U); /* imports_count */
    wr_le32(fbuf + 20, KIRA_DYLD4_CHAINED_IMPORT);
    wr_le32(fbuf + 24, KIRA_DYLD4_SYMBOLS_UNCOMPRESSED);
    ADV_CHECK(kira_dyld4_parse_fixups_header(fbuf, sizeof(fbuf), &fhdr) == KIRA_DYLD4_ERR_BOUNDS,
              "dyld4 overlapping starts/imports must fail");

    /* 3. dyld4 reserved bits non-zero */
    kira_dyld4_decoded_ptr_t dec;
    uint64_t bad_ptr = (1ULL << 45); /* reserved bit in DYLD_CHAINED_PTR_64 */
    ADV_CHECK(kira_dyld4_decode_ptr64(bad_ptr, KIRA_DYLD4_PTR_64, 0U, 4096U, 4U, &dec) != KIRA_DYLD4_OK,
              "dyld4 pointer with non-zero reserved bits must fail");

    /* 4. dyld4 rpath traversal & bundle confinement */
    kira_dyld4_rpath_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.policy_flags = KIRA_DYLD4_POLICY_HARDENED_RUNTIME;
    pol.trust_domain_id = 1U;
    char resolved[256];
    const char rpaths[1][256] = { "/app/Frameworks" };
    ADV_CHECK(kira_dyld4_resolve_rpath("@rpath/../../etc/passwd", "/app", "/app",
                                      rpaths, 1U, &pol, 1U, resolved, sizeof(resolved)) == KIRA_DYLD4_ERR_PATH_ESCAPE,
              "dyld4 @rpath traversal must be rejected");
    ADV_CHECK(kira_dyld4_verify_bundle_confinement("/apps/MyApp.app", "Contents/MacOS/App", 0U) == KIRA_DYLD4_ERR_NOFOLLOW,
              "dyld4 bundle confinement without O_NOFOLLOW must fail");
    ADV_CHECK(kira_dyld4_verify_bundle_confinement("/apps/MyApp.app", "../etc/passwd", KIRA_DYLD4_O_NOFOLLOW) == KIRA_DYLD4_ERR_PATH_ESCAPE,
              "dyld4 bundle confinement '..' escape must fail");

    /* 5. dyld4 FairPlay fail-closed */
    uint8_t fairplay_macho[64];
    memset(fairplay_macho, 0, sizeof(fairplay_macho));
    wr_le32(fairplay_macho + 0, KIRA_MACHO_MAGIC_64);
    wr_le32(fairplay_macho + 4, KIRA_MACHO_CPU_TYPE_ARM64);
    wr_le32(fairplay_macho + 16, 1U);
    wr_le32(fairplay_macho + 20, 24U);
    wr_le32(fairplay_macho + 32, KIRA_MACHO_LC_ENCRYPTION_INFO_64);
    wr_le32(fairplay_macho + 36, 24U);
    wr_le32(fairplay_macho + 48, 1U); /* cryptid = 1 */
    kira_dyld4_fairplay_info_t fp_info;
    ADV_CHECK(kira_dyld4_check_fairplay_failclosed(fairplay_macho, sizeof(fairplay_macho), &fp_info) == KIRA_DYLD4_ERR_ENCRYPTED,
              "dyld4 FairPlay cryptid != 0 must fail closed");

    /* 6. dyld_cache truncated & bad suffix */
    kira_dyld_header_t chdr;
    kira_dyld_mapping_t cmaps[4];
    uint8_t cbuf[32];
    memset(cbuf, 0, sizeof(cbuf));
    ADV_CHECK(kira_dyld_parse_header(cbuf, sizeof(cbuf), &chdr, cmaps, 4U) == KIRA_DYLD_ERR_TRUNCATED,
              "truncated dyld_cache header must fail");
    ADV_CHECK(kira_dyld_validate_subcache_suffix("../evil", 8U) == KIRA_DYLD_ERR_SUFFIX,
              "dyld_cache subcache suffix traversal must fail");
    ADV_CHECK(kira_dyld_validate_subcache_suffix("a", 2U) == KIRA_DYLD_ERR_SUFFIX,
              "dyld_cache subcache suffix without leading dot must fail");
    ADV_CHECK(kira_dyld_validate_subcache_suffix("./evil", 7U) == KIRA_DYLD_ERR_SUFFIX,
              "dyld_cache subcache suffix with slash must fail");
    ADV_CHECK(kira_dyld_validate_subcache_suffix(".01", 4U) == KIRA_DYLD_OK,
              "dyld_cache valid subcache suffix '.01' must pass");

    /* 7. dyld_cache mappingCount integer overflow */
    uint8_t cache_ovf[512];
    memset(cache_ovf, 0, sizeof(cache_ovf));
    memcpy(cache_ovf, "dyld_v1   arm64", 15U);
    wr_le32(cache_ovf + 16U, 400U);        /* mappingOffset */
    wr_le32(cache_ovf + 20U, 0xFFFFFFFFU); /* mappingCount overflow */
    ADV_CHECK(kira_dyld_parse_header(cache_ovf, sizeof(cache_ovf), &chdr, cmaps, 4U) != KIRA_DYLD_OK,
              "dyld_cache mappingCount overflow must fail");

    /* 8. dyld4 exports trie cycle & ULEB128 overflow */
    const uint8_t dyld4_uleb_ovf[10] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
        0x80U, 0x80U, 0x80U, 0x80U, 0x02U
    };
    size_t dpos = 0U;
    uint64_t dval = 0U;
    ADV_CHECK(kira_dyld4_read_uleb128(dyld4_uleb_ovf, sizeof(dyld4_uleb_ovf), &dpos, &dval) == KIRA_DYLD4_ERR_OVERFLOW,
              "dyld4 ULEB128 64-bit overflow must fail");
    const uint8_t dyld4_trie_cyc[5] = { 0x00U, 0x01U, 'a', 0x00U, 0U };
    kira_dyld4_export_info_t dsym;
    ADV_CHECK(kira_dyld4_exports_trie_lookup(dyld4_trie_cyc, sizeof(dyld4_trie_cyc), "aa", &dsym) == KIRA_DYLD4_ERR_CHAIN_CYCLE,
              "dyld4 exports trie cycle must fail");

    /* 9. dyld4 chained fixups chain step cap / cycle guard */
    uint8_t chain_reg[32];
    memset(chain_reg, 0, sizeof(chain_reg));
    /* next = 2 (4-byte stride -> +8 bytes), 4 slots in 32 bytes, cap max_steps = 2 */
    for (size_t s = 0U; s < 4U; s++) {
        wr_le64(chain_reg + s * 8U, (2ULL << 51)); /* next=2 at bit 51 */
    }
    uint32_t chain_cnt = 0U;
    ADV_CHECK(kira_dyld4_validate_chain(chain_reg, sizeof(chain_reg), 0U,
                                        KIRA_DYLD4_PTR_64, 16U, 2U, &chain_cnt) != KIRA_DYLD4_OK,
              "dyld4 chain exceeding max_steps must fail");
}

static void test_mac_bundle_darwin_trie_adversarial(void) {
    /* 1. mac_bundle executable name traversal */
    ADV_CHECK(kira_mac_bundle_validate_executable_name("../sh") == KIRA_BUNDLE_ERR_TRAVERSAL,
              "mac_bundle '..' exec name rejected");
    ADV_CHECK(kira_mac_bundle_validate_executable_name("a/b") == KIRA_BUNDLE_ERR_TRAVERSAL,
              "mac_bundle '/' exec name rejected");
    ADV_CHECK(kira_mac_bundle_validate_executable_name(".") == KIRA_BUNDLE_ERR_TRAVERSAL,
              "mac_bundle '.' exec name rejected");

    /* 2. DMG koly truncated/overflow */
    uint8_t koly[KIRA_DMG_KOLY_SIZE];
    memset(koly, 0, sizeof(koly));
    wr_be32(koly + 0, KIRA_DMG_KOLY_MAGIC);
    wr_be32(koly + 4, KIRA_DMG_KOLY_VERSION);
    wr_be32(koly + 8, KIRA_DMG_KOLY_SIZE);
    wr_be64(koly + 24, 0ULL);
    wr_be64(koly + 32, 4096ULL);
    wr_be64(koly + 216, 2048ULL); /* xml overlaps data fork */
    wr_be64(koly + 224, 512ULL);
    wr_be64(koly + 492, 100ULL);
    kira_dmg_koly_t kout;
    ADV_CHECK(kira_dmg_parse_koly(koly, 8192ULL, &kout) == KIRA_BUNDLE_ERR_FORMAT,
              "DMG koly overlapping forks must fail");

    /* 3. Darwin LC_RPATH traversal */
    uint8_t rpath_cmd[32];
    memset(rpath_cmd, 0, sizeof(rpath_cmd));
    wr_le32(rpath_cmd + 0, KIRA_DARWIN_LC_RPATH);
    wr_le32(rpath_cmd + 4, 32U);
    wr_le32(rpath_cmd + 8, 12U);
    memcpy(rpath_cmd + 12, "@rpath/../etc", 14U);
    kira_darwin_rpath_info_t rinfo;
    ADV_CHECK(kira_darwin_validate_lc_rpath(rpath_cmd, sizeof(rpath_cmd), &rinfo) == KIRA_DARWIN_ERR_BAD_RPATH,
              "Darwin LC_RPATH '..' traversal must fail");

    /* 4. TrieBind ULEB128 overflow & cycle */
    const uint8_t uleb_ovf[10] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
        0x80U, 0x80U, 0x80U, 0x80U, 0x02U
    };
    size_t pos = 0U;
    uint64_t val = 0U;
    ADV_CHECK(kira_trie_read_uleb128(uleb_ovf, sizeof(uleb_ovf), &pos, &val) == KIRA_TRIE_ERR_OVERFLOW,
              "ULEB128 64-bit overflow must fail");
    const uint8_t cyc[5] = { 0x00U, 0x01U, 'a', '\0', 0U };
    kira_trie_sym_t sym;
    ADV_CHECK(kira_trie_lookup_symbol(cyc, sizeof(cyc), "aa", &sym) == KIRA_TRIE_ERR_CYCLE,
              "export trie cycle must fail");

    /* 5. Darwin LC_DYLD_CHAINED_FIXUPS symbols_offset overlap checks */
    uint8_t fix_cmd[16];
    uint8_t fix_img[128];
    kira_darwin_fixups_info_t finfo;
    memset(fix_cmd, 0, sizeof(fix_cmd));
    memset(fix_img, 0, sizeof(fix_img));
    wr_le32(fix_cmd + 0U, KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS);
    wr_le32(fix_cmd + 4U, 16U);
    wr_le32(fix_cmd + 8U, 16U);
    wr_le32(fix_cmd + 12U, 96U);
    /* header at offset 16: starts=28, seg_count=1 (seg_table_end=8 -> [28,36)), seg_off[0]=12 ([40,62)), imports=64 (count=2, 8B -> [64,72)) */
    wr_le32(fix_img + 16U + 4U, 28U);
    wr_le32(fix_img + 16U + 8U, 64U);
    wr_le32(fix_img + 16U + 16U, 2U);
    wr_le32(fix_img + 16U + 20U, 1U);
    wr_le32(fix_img + 16U + 28U, 1U);
    wr_le32(fix_img + 16U + 32U, 12U);
    wr_le32(fix_img + 16U + 12U, 32U); /* overlaps starts table [28,36) */
    ADV_CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd), fix_img, sizeof(fix_img), &finfo) == KIRA_DARWIN_ERR_BOUNDS,
              "Darwin fixups symbols_offset overlapping starts table must fail");
    wr_le32(fix_img + 16U + 12U, 44U); /* overlaps seg_off starts info [40,62) */
    ADV_CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd), fix_img, sizeof(fix_img), &finfo) == KIRA_DARWIN_ERR_BOUNDS,
              "Darwin fixups symbols_offset overlapping segment starts must fail");
    wr_le32(fix_img + 16U + 12U, 68U); /* overlaps imports [64,72) */
    ADV_CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd), fix_img, sizeof(fix_img), &finfo) == KIRA_DARWIN_ERR_BOUNDS,
              "Darwin fixups symbols_offset overlapping imports table must fail");

    /* 6. mac_bundle Mach-O slice cmd==0, unaligned cmdsize, and overlapping LC_CODE_SIGNATURE */
    uint8_t bad_slice[80];
    kira_mac_macho_slice_t sl;
    memset(bad_slice, 0, sizeof(bad_slice));
    wr_le32(bad_slice + 0U, 0xFEEDFACFU); /* MH_MAGIC_64 */
    wr_le32(bad_slice + 4U, KIRA_MACHO_CPU_ARM64);
    wr_le32(bad_slice + 16U, 1U);         /* ncmds = 1 */
    wr_le32(bad_slice + 20U, 16U);        /* sizeofcmds = 16 */
    wr_le32(bad_slice + 32U, 0U);         /* cmd = 0 (invalid) */
    wr_le32(bad_slice + 36U, 16U);
    ADV_CHECK(kira_mac_bundle_select_macho_slice(bad_slice, sizeof(bad_slice), KIRA_MACHO_CPU_ARM64, false, &sl) == KIRA_BUNDLE_ERR_FORMAT,
              "mac_bundle Mach-O slice with cmd==0 must fail");
    wr_le32(bad_slice + 32U, 0x0000001DU); /* KIRA_LC_CODE_SIGNATURE */
    wr_le32(bad_slice + 36U, 12U);         /* unaligned cmdsize for 64-bit */
    wr_le32(bad_slice + 20U, 12U);
    ADV_CHECK(kira_mac_bundle_select_macho_slice(bad_slice, sizeof(bad_slice), KIRA_MACHO_CPU_ARM64, false, &sl) == KIRA_BUNDLE_ERR_FORMAT,
              "mac_bundle Mach-O slice with unaligned cmdsize must fail");
    wr_le32(bad_slice + 20U, 16U);
    wr_le32(bad_slice + 36U, 16U);
    wr_le32(bad_slice + 40U, 32U); /* dataoff < cmds_end (48) overlaps load commands */
    wr_le32(bad_slice + 44U, 16U);
    ADV_CHECK(kira_mac_bundle_select_macho_slice(bad_slice, sizeof(bad_slice), KIRA_MACHO_CPU_ARM64, false, &sl) == KIRA_BUNDLE_ERR_FORMAT,
              "mac_bundle Mach-O slice with LC_CODE_SIGNATURE overlapping load commands must fail");
}

static void test_ios_sandbox_and_metal_adversarial(void) {
    /* 1. iOS sandbox container path traversal & canonicalization */
    ADV_CHECK(kira_ios_container_validate_path("/var/mobile/Containers/Data/Application/1234", "../etc/passwd") != KIRA_IOS_SB_OK,
              "iOS container '..' traversal must fail");
    ADV_CHECK(kira_ios_container_validate_path("/private/var/mobile/Library/Keychains", "Documents/x") != KIRA_IOS_SB_OK,
              "iOS Keychains container root must be rejected");
    ADV_CHECK(kira_ios_sandbox_guard_container_path("Documents/../../secret") != KIRA_IOS_SB_OK,
              "iOS sandbox guard traversal must fail");
    ADV_CHECK(kira_ios_sandbox_guard_container_path("Documents/notes.txt") == KIRA_IOS_SB_OK,
              "iOS sandbox guard valid Documents/ path must pass");

    char canon[256];
    ADV_CHECK(kira_ios_container_canonicalize_root("/etc/../var/mobile/Containers/Data/Application/A", canon, sizeof(canon)) != KIRA_IOS_SB_OK,
              "iOS container canonicalize '..' must fail");

    /* 2. Metal .metallib truncated & bad magic */
    uint8_t mtlb_trunc[8];
    memset(mtlb_trunc, 0, sizeof(mtlb_trunc));
    kira_metal_mtlb_t mtlb;
    ADV_CHECK(kira_metal_mtlb_parse(mtlb_trunc, sizeof(mtlb_trunc), &mtlb) != KIRA_METAL_OK,
              "truncated .metallib header must fail");
}

static void test_replayable_prng_fuzz(void) {
    uint32_t seed = 0xA991E001U;
    uint8_t buf[256];

    for (uint32_t iter = 0U; iter < 512U; iter++) {
        size_t len = (size_t)(adv_prng_next(&seed) % (uint32_t)sizeof(buf));
        for (size_t i = 0U; i < len; i++) {
            buf[i] = (uint8_t)(adv_prng_next(&seed) & 0xFFU);
        }

        /* Exercise every parser on fuzzed/truncated bytes to ensure safe termination */
        kira_macho_fat_index_t midx;
        kira_macho_slice_t mslice;
        (void)kira_macho_parse(buf, len, &midx, &mslice);

        kira_ipa_info_t iinfo;
        (void)kira_ipa_scan_buffer(buf, len, &iinfo);
        (void)kira_ipa_inspect_macho(buf, len, &(kira_ipa_macho_info_t){0});

        kira_plist_info_t pinfo;
        if (len > 0U) {
            (void)kira_plist_parse_buf(buf, len, &pinfo);
            (void)kira_plist_parse_entitlements(buf, len, &(kira_plist_entitlements_t){0});
        }

        kira_dyld4_fixups_hdr_t fhdr;
        (void)kira_dyld4_parse_fixups_header(buf, len, &fhdr);
        (void)kira_dyld4_check_fairplay_failclosed(buf, len, NULL);

        kira_dyld_header_t dhdr;
        kira_dyld_mapping_t dmaps[4];
        (void)kira_dyld_parse_header(buf, len, &dhdr, dmaps, 4U);

        kira_trie_sym_t sym;
        (void)kira_trie_lookup_symbol(buf, len, "_main", &sym);

        kira_dyld4_export_info_t dsym;
        (void)kira_dyld4_exports_trie_lookup(buf, len, "_main", &dsym);

        kira_metal_mtlb_t mtlb;
        (void)kira_metal_mtlb_parse(buf, len, &mtlb);
    }
    ADV_CHECK(1, "replayable PRNG fuzzing (512 iterations x 8 parsers) completed safely");
}

static void test_module_selftests(void) {
    ADV_CHECK(kira_argbuf_vk_selftest() == 0, "kira_argbuf_vk_selftest");
    ADV_CHECK(kira_darwin_abi_selftest() == 0, "kira_darwin_abi_selftest");
    ADV_CHECK(kira_dyld4_fixups_selftest() == 0, "kira_dyld4_fixups_selftest");
    ADV_CHECK(kira_dyld4_fixups_bounds_selftest() == 0, "kira_dyld4_fixups_bounds_selftest");
    ADV_CHECK(kira_dyld4_layer3_selftest() == 0, "kira_dyld4_layer3_selftest");
    ADV_CHECK(kira_dyld_cache_selftest() == 0, "kira_dyld_cache_selftest");
    ADV_CHECK(kira_ios_sandbox_selftest() == 0, "kira_ios_sandbox_selftest");
    ADV_CHECK(kira_ios_uikit_bridge_selftest() == 0, "kira_ios_uikit_bridge_selftest");
    ADV_CHECK(kira_ipa_selftest() == 0, "kira_ipa_selftest");
    ADV_CHECK(kira_ipa_loader_selftest() == 0, "kira_ipa_loader_selftest");
    ADV_CHECK(kira_mac_bundle_selftest() == 0, "kira_mac_bundle_selftest");
    ADV_CHECK(kira_mac_bundle_loader_selftest() == 0, "kira_mac_bundle_loader_selftest");
    ADV_CHECK(kira_mach_bridge_selftest() == 0, "kira_mach_bridge_selftest");
    ADV_CHECK(kira_mach_guard_selftest() == 0, "kira_mach_guard_selftest");
    ADV_CHECK(kira_macho_selftest() == 0, "kira_macho_selftest");
    ADV_CHECK(kira_mesh_icb_selftest() == 0, "kira_mesh_icb_selftest");
    ADV_CHECK(kira_metal_vk_selftest() == 0, "kira_metal_vk_selftest");
    ADV_CHECK(kira_plist_selftest() == 0, "kira_plist_selftest");
    ADV_CHECK(kira_scene_fsm_selftest() == 0, "kira_scene_fsm_selftest");
    ADV_CHECK(kira_trie_bind_selftest() == 0, "kira_trie_bind_selftest");
}

int main(void) {
    test_macho_adversarial();
    test_ipa_adversarial();
    test_plist_adversarial();
    test_dyld4_and_cache_adversarial();
    test_mac_bundle_darwin_trie_adversarial();
    test_ios_sandbox_and_metal_adversarial();
    test_replayable_prng_fuzz();
    test_module_selftests();

    printf("test_adversarial_apple: %u/%u checks passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0U) ? 0 : 1;
}
