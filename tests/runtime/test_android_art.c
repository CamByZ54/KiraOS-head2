#define _POSIX_C_SOURCE 200809L

#include "kira_android_art.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void test_vdex_roundtrip_and_checksums(void) {
    /* Two synthetic DEX Adler-32 checksums (little-endian) */
    const uint8_t checksums_raw[8] = {
        0x78, 0x56, 0x34, 0x12,
        0xEF, 0xBE, 0xAD, 0xDE
    };
    const uint8_t verifier_deps_raw[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    const uint8_t type_lut_raw[4]      = {0xAA, 0xBB, 0xCC, 0xDD};

    kira_art_vdex_section_input_t inputs[4] = {
        {KIRA_ART_VDEX_SECTION_CHECKSUM,          checksums_raw,     sizeof(checksums_raw)},
        {KIRA_ART_VDEX_SECTION_DEX_FILE,          NULL,              0U},
        {KIRA_ART_VDEX_SECTION_VERIFIER_DEPS,     verifier_deps_raw, sizeof(verifier_deps_raw)},
        {KIRA_ART_VDEX_SECTION_TYPE_LOOKUP_TABLE, type_lut_raw,      sizeof(type_lut_raw)}
    };

    uint8_t buf[512];
    size_t  written = 0U;
    int rc = kira_art_vdex_build("027", inputs, 4U, buf, sizeof(buf), &written);
    assert(rc == KIRA_ART_OK);
    assert(written > KIRA_ART_VDEX_HEADER_SIZE + 4U * KIRA_ART_VDEX_SECTION_SIZE);

    /* Verify raw magic & verifier version bytes */
    assert(memcmp(buf, "vdex", 4U) == 0);
    assert(memcmp(buf + 4U, "027\0", 4U) == 0);

    kira_art_vdex_header_t hdr;
    rc = kira_art_vdex_parse(buf, written, &hdr);
    assert(rc == KIRA_ART_OK);
    assert(strcmp(hdr.magic, "vdex") == 0);
    assert(strcmp(hdr.verifier_version, "027") == 0);
    assert(hdr.verifier_version_num == 27U);
    assert(hdr.number_of_sections == 4U);
    assert(hdr.total_size == written);

    const kira_art_vdex_section_t *cs_sec =
        kira_art_vdex_find_section(&hdr, KIRA_ART_VDEX_SECTION_CHECKSUM);
    assert(cs_sec != NULL);
    assert(cs_sec->size == 8U);
    assert((cs_sec->offset % 4U) == 0U);

    const kira_art_vdex_section_t *dex_sec =
        kira_art_vdex_find_section(&hdr, KIRA_ART_VDEX_SECTION_DEX_FILE);
    assert(dex_sec != NULL);
    assert(dex_sec->offset == 0U);
    assert(dex_sec->size == 0U);

    const kira_art_vdex_section_t *vd_sec =
        kira_art_vdex_find_section(&hdr, KIRA_ART_VDEX_SECTION_VERIFIER_DEPS);
    assert(vd_sec != NULL);
    assert(vd_sec->size == sizeof(verifier_deps_raw));
    assert(memcmp(buf + vd_sec->offset, verifier_deps_raw, sizeof(verifier_deps_raw)) == 0);

    const kira_art_vdex_section_t *lut_sec =
        kira_art_vdex_find_section(&hdr, KIRA_ART_VDEX_SECTION_TYPE_LOOKUP_TABLE);
    assert(lut_sec != NULL);
    assert(lut_sec->size == sizeof(type_lut_raw));
    assert(memcmp(buf + lut_sec->offset, type_lut_raw, sizeof(type_lut_raw)) == 0);

    uint32_t checksums[4];
    size_t   cs_count = 0U;
    rc = kira_art_vdex_read_checksums(buf, written, &hdr, checksums, 4U, &cs_count);
    assert(rc == KIRA_ART_OK);
    assert(cs_count == 2U);
    assert(checksums[0] == 0x12345678U);
    assert(checksums[1] == 0xDEADBEEFU);
}

static void test_vdex_error_cases(void) {
    kira_art_vdex_header_t hdr;
    uint8_t tiny[8] = {'v', 'd', 'e', 'x', '0', '2', '7', '\0'};
    assert(kira_art_vdex_parse(tiny, sizeof(tiny), &hdr) == KIRA_ART_ERR_TRUNCATED);

    uint8_t bad_magic[12] = {'x', 'd', 'e', 'x', '0', '2', '7', '\0', 0, 0, 0, 0};
    assert(kira_art_vdex_parse(bad_magic, sizeof(bad_magic), &hdr) == KIRA_ART_ERR_BAD_MAGIC);

    uint8_t bad_ver[12] = {'v', 'd', 'e', 'x', '0', '2', 'A', '\0', 0, 0, 0, 0};
    assert(kira_art_vdex_parse(bad_ver, sizeof(bad_ver), &hdr) == KIRA_ART_ERR_BAD_VERSION);

    /* Out-of-bounds section offset/size */
    uint8_t oob[24];
    memset(oob, 0, sizeof(oob));
    memcpy(oob, "vdex027", 8U);
    oob[8]  = 1U;   /* 1 section */
    oob[12] = 0U;   /* section_kind = 0 */
    oob[16] = 24U;  /* offset = 24 */
    oob[20] = 16U;  /* size = 16 -> exceeds buffer len 24 */
    assert(kira_art_vdex_parse(oob, sizeof(oob), &hdr) == KIRA_ART_ERR_OUT_OF_BOUNDS);

    /* Overlapping VDEX sections rejected */
    uint8_t overlap[64];
    memset(overlap, 0, sizeof(overlap));
    memcpy(overlap, "vdex027", 8U);
    overlap[8]  = 2U; /* 2 sections -> dir_end = 12 + 24 = 36 */
    overlap[12] = KIRA_ART_VDEX_SECTION_CHECKSUM;
    overlap[16] = 36U; /* offset 36 */
    overlap[20] = 12U; /* [36..48) */
    overlap[24] = KIRA_ART_VDEX_SECTION_VERIFIER_DEPS;
    overlap[28] = 44U; /* offset 44 -> overlaps [36..48) */
    overlap[32] = 8U;  /* [44..52) */
    assert(kira_art_vdex_parse(overlap, sizeof(overlap), &hdr) == KIRA_ART_ERR_OVERLAP);

    /* Duplicate VDEX section kind rejected */
    uint8_t dup_kind[64];
    memset(dup_kind, 0, sizeof(dup_kind));
    memcpy(dup_kind, "vdex027", 8U);
    dup_kind[8]  = 2U;
    dup_kind[12] = KIRA_ART_VDEX_SECTION_CHECKSUM;
    dup_kind[16] = 36U;
    dup_kind[20] = 4U;
    dup_kind[24] = KIRA_ART_VDEX_SECTION_CHECKSUM; /* duplicate kind */
    dup_kind[28] = 40U;
    dup_kind[32] = 4U;
    assert(kira_art_vdex_parse(dup_kind, sizeof(dup_kind), &hdr) == KIRA_ART_ERR_OVERLAP);

    /* Buffer too small on build */
    uint8_t small[8];
    size_t  written = 0U;
    assert(kira_art_vdex_build("027", NULL, 0U, small, sizeof(small), &written) ==
           KIRA_ART_ERR_BUF_TOO_SMALL);
}

static void test_oat_roundtrip_and_kv_metadata(void) {
    const kira_art_oat_kv_input_t kvs[] = {
        {"compiler-filter",    "speed-profile"},
        {"pic",                "true"},
        {"debuggable",         "false"},
        {"concurrent-copying", "true"},
        {"dex2oat-cmdline",    "--instruction-set=x86_64 --compiler-filter=speed-profile"}
    };

    kira_art_oat_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.version                         = "238";
    spec.instruction_set                 = KIRA_ART_ISA_X86_64;
    spec.instruction_set_features_bitmap = 0x0000001FU;
    spec.dex_file_count                  = 3U;
    spec.oat_dex_files_offset            = 0x00000200U;
    spec.executable_offset               = 0x00001000U;
    spec.nterp_trampoline_offset         = 0x00001080U;
    spec.kv_pairs                        = kvs;
    spec.kv_count                        = sizeof(kvs) / sizeof(kvs[0]);
    spec.compute_adler32                 = true;

    uint8_t buf[1024];
    size_t  written = 0U;
    int rc = kira_art_oat_build(&spec, buf, sizeof(buf), &written);
    assert(rc == KIRA_ART_OK);
    assert(written > KIRA_ART_OAT_HEADER_SIZE);

    /* Verify raw magic & version bytes */
    assert(memcmp(buf, "oat\n", 4U) == 0);
    assert(memcmp(buf + 4U, "238\0", 4U) == 0);
    assert(kira_art_oat_verify_checksum(buf, written));

    kira_art_oat_header_t hdr;
    rc = kira_art_oat_parse(buf, written, &hdr);
    assert(rc == KIRA_ART_OK);
    assert(strcmp(hdr.magic, "oat\n") == 0);
    assert(strcmp(hdr.version, "238") == 0);
    assert(hdr.version_num == 238U);
    assert(hdr.instruction_set == KIRA_ART_ISA_X86_64);
    assert(strcmp(kira_art_isa_name(hdr.instruction_set), "x86_64") == 0);
    assert(hdr.instruction_set_features_bitmap == 0x0000001FU);
    assert(hdr.dex_file_count == 3U);
    assert(hdr.oat_dex_files_offset == 0x00000200U);
    assert(hdr.executable_offset == 0x00001000U);
    assert(hdr.nterp_trampoline_offset == 0x00001080U);
    assert(hdr.kv_count == 5U);
    assert(hdr.header_total_size == written);

    const char *cf = kira_art_oat_get_kv(&hdr, "compiler-filter");
    assert(cf != NULL && strcmp(cf, "speed-profile") == 0);
    assert(kira_art_parse_compiler_filter(cf) == KIRA_ART_FILTER_SPEED_PROFILE);
    assert(kira_art_filter_has_aot_code(KIRA_ART_FILTER_SPEED_PROFILE));
    assert(!kira_art_filter_has_aot_code(KIRA_ART_FILTER_VERIFY));

    assert(kira_art_oat_is_pic(&hdr));
    assert(!kira_art_oat_is_debuggable(&hdr));
    assert(strcmp(kira_art_oat_get_kv(&hdr, "concurrent-copying"), "true") == 0);
    assert(kira_art_oat_get_kv(&hdr, "nonexistent-key") == NULL);

    /* Flip a byte in KV store and verify checksum fails */
    buf[written - 2U] ^= 0x01U;
    assert(!kira_art_oat_verify_checksum(buf, written));
}

static void test_oat_all_isas_and_errors(void) {
    const kira_art_isa_t isas[] = {
        KIRA_ART_ISA_ARM,
        KIRA_ART_ISA_ARM64,
        KIRA_ART_ISA_X86,
        KIRA_ART_ISA_X86_64
    };
    const char *expected_names[] = {"arm", "arm64", "x86", "x86_64"};

    for (size_t i = 0; i < 4U; ++i) {
        const kira_art_oat_kv_input_t kv = {"compiler-filter", "verify"};
        kira_art_oat_build_spec_t spec;
        memset(&spec, 0, sizeof(spec));
        spec.version         = "225";
        spec.instruction_set = isas[i];
        spec.dex_file_count  = (uint32_t)(i + 1U);
        spec.kv_pairs        = &kv;
        spec.kv_count        = 1U;
        spec.compute_adler32 = true;

        uint8_t buf[256];
        size_t  written = 0U;
        assert(kira_art_oat_build(&spec, buf, sizeof(buf), &written) == KIRA_ART_OK);

        kira_art_oat_header_t hdr;
        assert(kira_art_oat_parse(buf, written, &hdr) == KIRA_ART_OK);
        assert(hdr.instruction_set == isas[i]);
        assert(strcmp(kira_art_isa_name(hdr.instruction_set), expected_names[i]) == 0);
        assert(hdr.dex_file_count == (uint32_t)(i + 1U));
    }

    /* Malformed OAT tests */
    kira_art_oat_header_t hdr;
    uint8_t raw[128];
    memset(raw, 0, sizeof(raw));
    memcpy(raw, "oat\n238", 8U);

    /* Invalid ISA = 99 */
    raw[12] = 99U;
    assert(kira_art_oat_parse(raw, KIRA_ART_OAT_HEADER_SIZE, &hdr) == KIRA_ART_ERR_BAD_ISA);

    /* Out-of-bounds OAT offsets: oat_dex_files_offset inside header (< 64) */
    raw[12] = (uint8_t)KIRA_ART_ISA_ARM64;
    raw[24] = 16U;
    assert(kira_art_oat_parse(raw, KIRA_ART_OAT_HEADER_SIZE, &hdr) == KIRA_ART_ERR_OUT_OF_BOUNDS);
    raw[24] = 0U;

    /* Out-of-bounds OAT offset: executable_offset beyond full buffer length */
    raw[28] = 200U; /* buffer len = 128 > header_total_size (64), offset 200 > 128 */
    assert(kira_art_oat_parse(raw, sizeof(raw), &hdr) == KIRA_ART_ERR_OUT_OF_BOUNDS);

    /* Trampoline offset before executable_offset */
    raw[28] = 96U; /* executable_offset = 96 */
    raw[56] = 80U; /* nterp_trampoline_offset = 80 < 96 */
    assert(kira_art_oat_parse(raw, sizeof(raw), &hdr) == KIRA_ART_ERR_OUT_OF_BOUNDS);
    raw[28] = 0U;
    raw[56] = 0U;

    /* Unterminated KV pair */
    raw[60] = 6U; /* key_value_store_size = 6 */
    memcpy(raw + 64U, "pic\0tr", 6U); /* missing NUL terminator on value */
    assert(kira_art_oat_parse(raw, 70U, &hdr) == KIRA_ART_ERR_BAD_KV);

    /* Truncated KV store */
    assert(kira_art_oat_parse(raw, 66U, &hdr) == KIRA_ART_ERR_TRUNCATED);

    /* Bad magic */
    raw[3] = 'X';
    assert(kira_art_oat_parse(raw, 70U, &hdr) == KIRA_ART_ERR_BAD_MAGIC);

    /* Utility string checks */
    assert(strcmp(kira_art_vdex_section_name(KIRA_ART_VDEX_SECTION_VERIFIER_DEPS), "verifier_deps") == 0);
    assert(strcmp(kira_art_compiler_filter_name(KIRA_ART_FILTER_SPEED), "speed") == 0);
    assert(strcmp(kira_art_strerror(KIRA_ART_OK), "ok") == 0);
    assert(strcmp(kira_art_strerror(KIRA_ART_ERR_OVERLAP), "overlapping or duplicate section") == 0);
    assert(strcmp(kira_art_strerror(KIRA_ART_ERR_IO), "file I/O or unsafe path error") == 0);
}

static void test_parse_file_hardening(void) {
    const char *vdex_path = "build/test_art_tmp.vdex";
    const char *oat_path  = "build/test_art_tmp.oat";
    const char *link_path = "build/test_art_tmp.link";

    /* 1. Valid VDEX temp file */
    const uint8_t csum_raw[4] = {0x11, 0x22, 0x33, 0x44};
    kira_art_vdex_section_input_t sec = {KIRA_ART_VDEX_SECTION_CHECKSUM, csum_raw, sizeof(csum_raw)};
    uint8_t vdex_buf[128];
    size_t  vdex_len = 0U;
    assert(kira_art_vdex_build("027", &sec, 1U, vdex_buf, sizeof(vdex_buf), &vdex_len) == KIRA_ART_OK);

    FILE *fp = fopen(vdex_path, "wb");
    assert(fp != NULL);
    assert(fwrite(vdex_buf, 1U, vdex_len, fp) == vdex_len);
    assert(fclose(fp) == 0);

    kira_art_file_info_t info;
    assert(kira_art_parse_file(vdex_path, &info) == KIRA_ART_OK);
    assert(info.format == KIRA_ART_FORMAT_VDEX);
    assert(info.file_size == vdex_len);
    assert(info.vdex.verifier_version_num == 27U);
    assert(info.vdex.number_of_sections == 1U);

    /* 2. Symlink to valid VDEX file must be rejected (O_NOFOLLOW) */
    (void)unlink(link_path);
    assert(symlink("test_art_tmp.vdex", link_path) == 0);
    assert(kira_art_parse_file(link_path, &info) == KIRA_ART_ERR_IO);

    /* 3. Directory path must be rejected (S_ISREG) */
    assert(kira_art_parse_file("build", &info) == KIRA_ART_ERR_IO);

    /* 4. Valid OAT temp file */
    const kira_art_oat_kv_input_t kv = {"compiler-filter", "speed"};
    kira_art_oat_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.version         = "238";
    spec.instruction_set = KIRA_ART_ISA_X86_64;
    spec.dex_file_count  = 1U;
    spec.kv_pairs        = &kv;
    spec.kv_count        = 1U;
    spec.compute_adler32 = true;

    uint8_t oat_buf[256];
    size_t  oat_len = 0U;
    assert(kira_art_oat_build(&spec, oat_buf, sizeof(oat_buf), &oat_len) == KIRA_ART_OK);

    fp = fopen(oat_path, "wb");
    assert(fp != NULL);
    assert(fwrite(oat_buf, 1U, oat_len, fp) == oat_len);
    assert(fclose(fp) == 0);

    assert(kira_art_parse_file(oat_path, &info) == KIRA_ART_OK);
    assert(info.format == KIRA_ART_FORMAT_OAT);
    assert(info.file_size == oat_len);
    assert(info.oat_checksum_valid);
    assert(info.oat.version_num == 238U);
    assert(info.oat.instruction_set == KIRA_ART_ISA_X86_64);

    /* Clean up temp files */
    (void)unlink(link_path);
    (void)unlink(vdex_path);
    (void)unlink(oat_path);
}

static size_t build_test_zip_lfh(uint8_t    *dst,
                                 size_t      cap,
                                 const char *name,
                                 uint16_t    extra_len,
                                 uint32_t    comp_len,
                                 uint32_t    uncomp_len) {
    size_t name_len = strlen(name);
    size_t total    = 30U + name_len + (size_t)extra_len + (size_t)comp_len;
    if (total > cap) {
        return 0U;
    }
    memset(dst, 0, total);
    /* Local file header signature 0x04034b50 LE */
    dst[0] = 0x50U; dst[1] = 0x4bU; dst[2] = 0x03U; dst[3] = 0x04U;
    /* comp_len LE at offset 18 */
    dst[18] = (uint8_t)(comp_len & 0xFFU);
    dst[19] = (uint8_t)((comp_len >> 8) & 0xFFU);
    dst[20] = (uint8_t)((comp_len >> 16) & 0xFFU);
    dst[21] = (uint8_t)((comp_len >> 24) & 0xFFU);
    /* uncomp_len LE at offset 22 */
    dst[22] = (uint8_t)(uncomp_len & 0xFFU);
    dst[23] = (uint8_t)((uncomp_len >> 8) & 0xFFU);
    dst[24] = (uint8_t)((uncomp_len >> 16) & 0xFFU);
    dst[25] = (uint8_t)((uncomp_len >> 24) & 0xFFU);
    /* name_len LE at offset 26 */
    dst[26] = (uint8_t)(name_len & 0xFFU);
    dst[27] = (uint8_t)((name_len >> 8) & 0xFFU);
    /* extra_len LE at offset 28 */
    dst[28] = (uint8_t)(extra_len & 0xFFU);
    dst[29] = (uint8_t)((extra_len >> 8) & 0xFFU);
    memcpy(dst + 30U, name, name_len);
    return total;
}

static void test_dm_profile_validator_w28(void) {
    /* Built-in Wave 28 selftest */
    assert(kira_art_w28_selftest() == 0);

    kira_art_dm_verdict_t v;
    uint8_t buf[512];

    /* 1. NULL and truncated buffers */
    assert(kira_art_validate_dm_profile(NULL, 64U, &v) == -EINVAL);
    assert(kira_art_validate_dm_profile(buf, 64U, NULL) == -EINVAL);
    assert(kira_art_validate_dm_profile(buf, 29U, &v) == -EINVAL);

    /* 2. Multi-entry valid .dm with primary.prof + primary.vdex + CD header */
    size_t n1 = build_test_zip_lfh(buf, sizeof(buf), "primary.prof", 4U, 32U, 512U);
    assert(n1 > 0U);
    size_t n2 = build_test_zip_lfh(buf + n1, sizeof(buf) - n1, "primary.vdex", 0U, 64U, 1024U);
    assert(n2 > 0U);
    /* Append Central Directory signature 0x02014b50 LE */
    buf[n1 + n2 + 0U] = 0x50U;
    buf[n1 + n2 + 1U] = 0x4bU;
    buf[n1 + n2 + 2U] = 0x01U;
    buf[n1 + n2 + 3U] = 0x02U;
    assert(kira_art_validate_dm_profile(buf, n1 + n2 + 4U, &v) == 0);
    assert(v.valid);
    assert(v.has_primary_prof);
    assert(v.has_primary_vdex);
    assert(!v.rejected_zip_bomb);
    assert(!v.rejected_path_traversal);
    assert(v.entry_count == 2U);
    assert(v.total_uncomp_bytes == 1536U);

    /* 3. Valid ZIP with neither primary.prof nor primary.vdex -> -ENOENT */
    size_t n_other = build_test_zip_lfh(buf, sizeof(buf), "secondary.prof", 0U, 16U, 32U);
    assert(n_other > 0U);
    assert(kira_art_validate_dm_profile(buf, n_other, &v) == -ENOENT);
    assert(!v.valid);
    assert(v.entry_count == 1U);
    assert(!v.has_primary_prof && !v.has_primary_vdex);

    /* 4. Path traversal rejections */
    const char *bad_paths[] = {
        "../evil.prof",
        "/etc/primary.prof",
        "\\windows\\primary.prof",
        "dir/../primary.prof"
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        size_t nb = build_test_zip_lfh(buf, sizeof(buf), bad_paths[i], 0U, 8U, 16U);
        assert(nb > 0U);
        assert(kira_art_validate_dm_profile(buf, nb, &v) == -EPERM);
        assert(v.rejected_path_traversal);
        assert(!v.valid);
    }

    /* 5. ZIP-bomb rejections: >32x ratio, comp==0 && uncomp>0, >16MiB single, >16MiB cumulative */
    size_t nb1 = build_test_zip_lfh(buf, sizeof(buf), "primary.prof", 0U, 10U, 1000U);
    assert(nb1 > 0U);
    assert(kira_art_validate_dm_profile(buf, nb1, &v) == -EFBIG);
    assert(v.rejected_zip_bomb);
    assert(!v.valid);

    size_t nb2 = build_test_zip_lfh(buf, sizeof(buf), "primary.prof", 0U, 0U, 64U);
    assert(nb2 > 0U);
    assert(kira_art_validate_dm_profile(buf, nb2, &v) == -EFBIG);
    assert(v.rejected_zip_bomb);

    size_t nb3 = build_test_zip_lfh(buf, sizeof(buf), "primary.prof", 0U, 16U,
                                    KIRA_ART_DM_MAX_UNCOMP_BYTES + 1U);
    assert(nb3 > 0U);
    assert(kira_art_validate_dm_profile(buf, nb3, &v) == -EFBIG);
    assert(v.rejected_zip_bomb);

    /* 6. Truncated entry payload rejected with -EINVAL */
    size_t nt = build_test_zip_lfh(buf, sizeof(buf), "primary.prof", 0U, 64U, 128U);
    assert(nt > 10U);
    assert(kira_art_validate_dm_profile(buf, nt - 1U, &v) == -EINVAL);
}

int main(void) {
    test_vdex_roundtrip_and_checksums();
    test_vdex_error_cases();
    test_oat_roundtrip_and_kv_metadata();
    test_oat_all_isas_and_errors();
    test_parse_file_hardening();
    test_dm_profile_validator_w28();

    printf("PASS: test_android_art (VDEX v027 overlap/dup checks + OAT v238 OOB checks + kira_art_parse_file O_NOFOLLOW)\n");
    return 0;
}
