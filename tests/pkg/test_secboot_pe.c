#include "kira_secboot_pe.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/*
 * Builds a synthetic PE32+ UEFI application binary with:
 * - DOS header ("MZ", e_lfanew = 0x80)
 * - PE\0\0 signature + COFF header (AMD64, 3 sections including out-of-order raw offsets + 1 empty .bss)
 * - PE32+ Optional Header (magic 0x020B, SizeOfHeaders = 0x400, 16 data directories)
 * - Optional trailing overlay bytes
 * - Optional Authenticode Certificate Table at the end of the file
 */
typedef struct synthetic_pe_cfg {
    uint32_t checksum;
    bool     reverse_section_table_order;
    bool     include_overlay;
    bool     include_signature;
    uint8_t  text_fill;
    uint8_t  sig_fill;
} synthetic_pe_cfg_t;

static size_t build_synthetic_pe32_plus(uint8_t *buf, size_t cap, const synthetic_pe_cfg_t *cfg) {
    const uint32_t e_lfanew       = 0x80U;
    const uint16_t opt_hdr_size   = 240U; /* 112 fixed + 16 * 8 data directories */
    const uint32_t size_of_hdrs   = 0x400U;
    const uint32_t sec1_raw_ptr   = 0x400U;
    const uint32_t sec1_raw_size  = 0x200U;
    const uint32_t sec2_raw_ptr   = 0x600U;
    const uint32_t sec2_raw_size  = 0x200U;
    const uint32_t overlay_size   = cfg->include_overlay ? 0x60U : 0U;
    const uint32_t sig_size       = cfg->include_signature ? 0x100U : 0U;
    const uint32_t total_size     = sec2_raw_ptr + sec2_raw_size + overlay_size + sig_size;

    assert(total_size <= cap);
    memset(buf, 0, total_size);

    /* DOS Header */
    put_le16(buf + 0x00U, KIRA_SBPE_DOS_MAGIC);
    put_le32(buf + 0x3CU, e_lfanew);

    /* DOS stub pattern */
    for (size_t i = 0x40U; i < e_lfanew; ++i) {
        buf[i] = (uint8_t)(i ^ 0x5AU);
    }

    /* PE Signature + COFF Header */
    put_le32(buf + e_lfanew, KIRA_SBPE_NT_SIGNATURE);
    size_t coff_off = e_lfanew + 4U;
    put_le16(buf + coff_off + 0U, 0x8664U); /* AMD64 */
    put_le16(buf + coff_off + 2U, 3U);      /* 3 sections (.text, .rdata, .bss) */
    put_le16(buf + coff_off + 16U, opt_hdr_size);
    put_le16(buf + coff_off + 18U, 0x0022U);

    /* PE32+ Optional Header */
    size_t opt_off = coff_off + 20U;
    put_le16(buf + opt_off + 0U, KIRA_SBPE_OPT_MAGIC_PE32_PLUS);
    put_le32(buf + opt_off + 56U, 0x3000U); /* SizeOfImage */
    put_le32(buf + opt_off + 60U, size_of_hdrs);
    put_le32(buf + opt_off + 64U, cfg->checksum);
    put_le16(buf + opt_off + 68U, KIRA_SBPE_SUBSYS_EFI_APP);
    put_le32(buf + opt_off + 108U, 16U); /* NumberOfRvaAndSizes */

    /* Security Data Directory (index 4 at opt_off + 144) */
    size_t sec_dir_off = opt_off + 112U + (KIRA_SBPE_DIR_ENTRY_SECURITY * 8U);
    if (cfg->include_signature) {
        uint32_t cert_off = sec2_raw_ptr + sec2_raw_size + overlay_size;
        put_le32(buf + sec_dir_off + 0U, cert_off);
        put_le32(buf + sec_dir_off + 4U, sig_size);
    }

    /* Section Table (3 entries) */
    size_t st_off = opt_off + opt_hdr_size;
    uint8_t *sh0 = buf + st_off + 0U;
    uint8_t *sh1 = buf + st_off + 40U;
    uint8_t *sh2 = buf + st_off + 80U;

    if (!cfg->reverse_section_table_order) {
        memcpy(sh0, ".text\0\0\0", 8U);
        put_le32(sh0 + 16U, sec1_raw_size);
        put_le32(sh0 + 20U, sec1_raw_ptr);

        memcpy(sh1, ".rdata\0\0", 8U);
        put_le32(sh1 + 16U, sec2_raw_size);
        put_le32(sh1 + 20U, sec2_raw_ptr);
    } else {
        /* Intentionally list .rdata before .text in section table to verify sorting by PointerToRawData */
        memcpy(sh0, ".rdata\0\0", 8U);
        put_le32(sh0 + 16U, sec2_raw_size);
        put_le32(sh0 + 20U, sec2_raw_ptr);

        memcpy(sh1, ".text\0\0\0", 8U);
        put_le32(sh1 + 16U, sec1_raw_size);
        put_le32(sh1 + 20U, sec1_raw_ptr);
    }

    /* Empty .bss section (SizeOfRawData == 0, must be skipped) */
    memcpy(sh2, ".bss\0\0\0\0", 8U);
    put_le32(sh2 + 16U, 0U);
    put_le32(sh2 + 20U, 0U);

    /* Populate section payloads */
    memset(buf + sec1_raw_ptr, cfg->text_fill, sec1_raw_size);
    for (size_t i = 0; i < sec2_raw_size; ++i) {
        buf[sec2_raw_ptr + i] = (uint8_t)(0xA0U + (i & 0x3FU));
    }

    /* Populate trailing overlay (non-signature) bytes */
    if (cfg->include_overlay) {
        size_t ov_off = sec2_raw_ptr + sec2_raw_size;
        for (size_t i = 0; i < overlay_size; ++i) {
            buf[ov_off + i] = (uint8_t)(0x33U + i);
        }
    }

    /* Populate Authenticode WIN_CERTIFICATE blob */
    if (cfg->include_signature) {
        size_t cert_off = sec2_raw_ptr + sec2_raw_size + overlay_size;
        put_le32(buf + cert_off + 0U, sig_size); /* dwLength */
        put_le16(buf + cert_off + 4U, 0x0200U);  /* wRevision = WIN_CERT_REVISION_2_0 */
        put_le16(buf + cert_off + 6U, 0x0002U);  /* wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA */
        memset(buf + cert_off + 8U, cfg->sig_fill, sig_size - 8U);
    }

    return total_size;
}

static void test_sha256_nist_vectors(void) {
    uint8_t digest[KIRA_SBPE_SHA256_LEN];
    char hex[KIRA_SBPE_SHA256_HEX_LEN];

    /* Empty string */
    kira_sbpe_sha256_compute((const uint8_t *)"", 0U, digest);
    kira_sbpe_sha256_hex(digest, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* "abc" */
    kira_sbpe_sha256_compute((const uint8_t *)"abc", 3U, digest);
    kira_sbpe_sha256_hex(digest, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Multi-block NIST vector */
    const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_sbpe_sha256_compute((const uint8_t *)msg, strlen(msg), digest);
    kira_sbpe_sha256_hex(digest, hex);
    assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
}

static void test_authenticode_invariants_and_reference(void) {
    uint8_t buf_unsigned[4096];
    uint8_t buf_signed[4096];
    uint8_t buf_tampered_text[4096];
    uint8_t buf_with_overlay[4096];

    synthetic_pe_cfg_t cfg_base = {
        .checksum = 0x11223344U,
        .reverse_section_table_order = false,
        .include_overlay = false,
        .include_signature = false,
        .text_fill = 0x90U,
        .sig_fill = 0x00U
    };
    size_t len_unsigned = build_synthetic_pe32_plus(buf_unsigned, sizeof(buf_unsigned), &cfg_base);

    /* Signed variant: different CheckSum + appended WIN_CERTIFICATE blob + populated Security Dir */
    synthetic_pe_cfg_t cfg_signed = cfg_base;
    cfg_signed.checksum = 0xDEADBEEFU;
    cfg_signed.include_signature = true;
    cfg_signed.sig_fill = 0x7EU;
    size_t len_signed = build_synthetic_pe32_plus(buf_signed, sizeof(buf_signed), &cfg_signed);

    uint8_t hash_unsigned[KIRA_SBPE_SHA256_LEN];
    uint8_t hash_signed[KIRA_SBPE_SHA256_LEN];
    kira_sbpe_image_info_t info_u, info_s;

    assert(kira_sbpe_authenticode_sha256(buf_unsigned, len_unsigned, hash_unsigned, &info_u) == KIRA_SBPE_OK);
    assert(kira_sbpe_authenticode_sha256(buf_signed, len_signed, hash_signed, &info_s) == KIRA_SBPE_OK);

    /* Core Authenticode invariant: CheckSum, Security Directory, and Certificate Table do NOT affect PeImageHash */
    assert(memcmp(hash_unsigned, hash_signed, KIRA_SBPE_SHA256_LEN) == 0);
    assert(info_u.total_hashed_bytes == info_s.total_hashed_bytes);
    assert(info_s.cert_table_size == 0x100U);
    assert(info_s.subsystem == KIRA_SBPE_SUBSYS_EFI_APP);

    /* Independently verify exact byte-stream concatenation against standalone SHA-256 */
    uint8_t expected_stream[4096];
    size_t pos = 0U;
    size_t opt_off = 0x80U + 4U + 20U;
    size_t csum_off = opt_off + 64U;
    size_t secdir_off = opt_off + 144U;
    memcpy(expected_stream + pos, buf_unsigned, csum_off);
    pos += csum_off;
    memcpy(expected_stream + pos, buf_unsigned + csum_off + 4U, secdir_off - (csum_off + 4U));
    pos += (secdir_off - (csum_off + 4U));
    memcpy(expected_stream + pos, buf_unsigned + secdir_off + 8U, 0x400U - (secdir_off + 8U));
    pos += (0x400U - (secdir_off + 8U));
    memcpy(expected_stream + pos, buf_unsigned + 0x400U, 0x200U);
    pos += 0x200U;
    memcpy(expected_stream + pos, buf_unsigned + 0x600U, 0x200U);
    pos += 0x200U;

    uint8_t ref_hash[KIRA_SBPE_SHA256_LEN];
    kira_sbpe_sha256_compute(expected_stream, pos, ref_hash);
    assert(memcmp(hash_unsigned, ref_hash, KIRA_SBPE_SHA256_LEN) == 0);
    assert(info_u.total_hashed_bytes == pos);

    /* Tampering with .text must change PeImageHash */
    synthetic_pe_cfg_t cfg_tampered = cfg_signed;
    cfg_tampered.text_fill = 0xCCU;
    size_t len_tampered = build_synthetic_pe32_plus(buf_tampered_text, sizeof(buf_tampered_text), &cfg_tampered);
    uint8_t hash_tampered[KIRA_SBPE_SHA256_LEN];
    assert(kira_sbpe_authenticode_sha256(buf_tampered_text, len_tampered, hash_tampered, NULL) == KIRA_SBPE_OK);
    assert(memcmp(hash_signed, hash_tampered, KIRA_SBPE_SHA256_LEN) != 0);

    /* Trailing non-signature overlay bytes MUST be hashed (and remain invariant when signature is added) */
    synthetic_pe_cfg_t cfg_ov = cfg_base;
    cfg_ov.include_overlay = true;
    size_t len_ov = build_synthetic_pe32_plus(buf_with_overlay, sizeof(buf_with_overlay), &cfg_ov);
    uint8_t hash_ov_unsigned[KIRA_SBPE_SHA256_LEN];
    kira_sbpe_image_info_t info_ov;
    assert(kira_sbpe_authenticode_sha256(buf_with_overlay, len_ov, hash_ov_unsigned, &info_ov) == KIRA_SBPE_OK);
    assert(info_ov.trailing_hashed_bytes == 0x60U);
    assert(memcmp(hash_ov_unsigned, hash_unsigned, KIRA_SBPE_SHA256_LEN) != 0);

    cfg_ov.include_signature = true;
    cfg_ov.checksum = 0x55AA55AAU;
    size_t len_ov_signed = build_synthetic_pe32_plus(buf_signed, sizeof(buf_signed), &cfg_ov);
    uint8_t hash_ov_signed[KIRA_SBPE_SHA256_LEN];
    assert(kira_sbpe_authenticode_sha256(buf_signed, len_ov_signed, hash_ov_signed, NULL) == KIRA_SBPE_OK);
    assert(memcmp(hash_ov_unsigned, hash_ov_signed, KIRA_SBPE_SHA256_LEN) == 0);
}

static void test_section_sorting_by_raw_offset(void) {
    uint8_t buf_rev[4096];
    synthetic_pe_cfg_t cfg_rev = {
        .checksum = 0x01020304U,
        .reverse_section_table_order = true,
        .include_overlay = false,
        .include_signature = false,
        .text_fill = 0x90U,
        .sig_fill = 0x00U
    };
    size_t len_rev = build_synthetic_pe32_plus(buf_rev, sizeof(buf_rev), &cfg_rev);

    uint8_t hash_rev[KIRA_SBPE_SHA256_LEN];
    assert(kira_sbpe_authenticode_sha256(buf_rev, len_rev, hash_rev, NULL) == KIRA_SBPE_OK);

    /* Manually hash buf_rev headers + sections sorted by PointerToRawData (0x400 then 0x600) */
    uint8_t expected[4096];
    size_t pos = 0U;
    size_t opt_off = 0x80U + 4U + 20U;
    size_t csum_off = opt_off + 64U;
    size_t secdir_off = opt_off + 144U;
    memcpy(expected + pos, buf_rev, csum_off);
    pos += csum_off;
    memcpy(expected + pos, buf_rev + csum_off + 4U, secdir_off - (csum_off + 4U));
    pos += (secdir_off - (csum_off + 4U));
    memcpy(expected + pos, buf_rev + secdir_off + 8U, 0x400U - (secdir_off + 8U));
    pos += (0x400U - (secdir_off + 8U));
    /* Sorted: 0x400 first, then 0x600 */
    memcpy(expected + pos, buf_rev + 0x400U, 0x200U);
    pos += 0x200U;
    memcpy(expected + pos, buf_rev + 0x600U, 0x200U);
    pos += 0x200U;

    uint8_t ref_hash[KIRA_SBPE_SHA256_LEN];
    kira_sbpe_sha256_compute(expected, pos, ref_hash);
    assert(memcmp(hash_rev, ref_hash, KIRA_SBPE_SHA256_LEN) == 0);
}

static void test_db_dbx_policy_evaluation(void) {
    uint8_t buf[4096];
    synthetic_pe_cfg_t cfg = {
        .checksum = 0xCAFEBABEU,
        .reverse_section_table_order = false,
        .include_overlay = true,
        .include_signature = true,
        .text_fill = 0x48U,
        .sig_fill = 0xABU
    };
    size_t len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);

    uint8_t pe_hash[KIRA_SBPE_SHA256_LEN];
    assert(kira_sbpe_authenticode_sha256(buf, len, pe_hash, NULL) == KIRA_SBPE_OK);

    kira_sbpe_hash_t other_hash;
    memset(other_hash.bytes, 0x55, sizeof(other_hash.bytes));

    kira_sbpe_hash_t matching_hash;
    memcpy(matching_hash.bytes, pe_hash, KIRA_SBPE_SHA256_LEN);

    kira_sbpe_hash_t db_list[2]  = { other_hash, matching_hash };
    kira_sbpe_hash_t dbx_list[1] = { matching_hash };
    kira_sbpe_hash_t dbx_other[1] = { other_hash };

    /* 1. In db only -> ALLOWED_DB */
    assert(kira_sbpe_eval_policy(pe_hash, db_list, 2U, dbx_other, 1U) == KIRA_SBPE_POLICY_ALLOWED_DB);

    /* 2. In BOTH db and dbx -> DENIED_DBX (revoked overrides allow!) */
    assert(kira_sbpe_eval_policy(pe_hash, db_list, 2U, dbx_list, 1U) == KIRA_SBPE_POLICY_DENIED_DBX);

    /* 3. In dbx only -> DENIED_DBX */
    assert(kira_sbpe_eval_policy(pe_hash, NULL, 0U, dbx_list, 1U) == KIRA_SBPE_POLICY_DENIED_DBX);

    /* 4. In neither db nor dbx -> UNKNOWN_UNTRUSTED */
    assert(kira_sbpe_eval_policy(pe_hash, &other_hash, 1U, dbx_other, 1U) == KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED);
    assert(kira_sbpe_eval_policy(pe_hash, NULL, 0U, NULL, 0U) == KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED);

    /* 5. End-to-end kira_sbpe_verify_image */
    uint8_t out_hash[KIRA_SBPE_SHA256_LEN];
    kira_sbpe_policy_result_t policy = KIRA_SBPE_POLICY_UNKNOWN_UNTRUSTED;
    assert(kira_sbpe_verify_image(buf, len, db_list, 2U, dbx_list, 1U, out_hash, &policy, NULL) == KIRA_SBPE_OK);
    assert(policy == KIRA_SBPE_POLICY_DENIED_DBX);
    assert(memcmp(out_hash, pe_hash, KIRA_SBPE_SHA256_LEN) == 0);
    assert(strcmp(kira_sbpe_policy_str(policy), "DENIED_DBX") == 0);
}

static void test_malformed_pe_rejections(void) {
    uint8_t buf[4096];
    uint8_t hash[KIRA_SBPE_SHA256_LEN];
    synthetic_pe_cfg_t cfg = {
        .checksum = 0U,
        .reverse_section_table_order = false,
        .include_overlay = false,
        .include_signature = false,
        .text_fill = 0x90U,
        .sig_fill = 0x00U
    };
    size_t len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);

    /* NULL arguments */
    assert(kira_sbpe_authenticode_sha256(NULL, len, hash, NULL) == KIRA_SBPE_ERR_NULL_ARG);
    assert(kira_sbpe_authenticode_sha256(buf, len, NULL, NULL) == KIRA_SBPE_ERR_NULL_ARG);

    /* Truncated image */
    assert(kira_sbpe_authenticode_sha256(buf, 32U, hash, NULL) == KIRA_SBPE_ERR_TRUNCATED);

    /* Bad DOS magic */
    buf[0] = 'X';
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_DOS_MAGIC);
    buf[0] = 'M';

    /* Bad PE signature */
    buf[0x80U] = 'X';
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_PE_SIG);
    buf[0x80U] = 'P';

    /* PE32 (0x010B) rejected as unsupported magic (PE32+ required) */
    size_t opt_off = 0x80U + 4U + 20U;
    put_le16(buf + opt_off, 0x010BU);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_UNSUPPORTED_MAGIC);
    put_le16(buf + opt_off, KIRA_SBPE_OPT_MAGIC_PE32_PLUS);

    /* Out-of-bounds Certificate Table */
    size_t sec_dir_off = opt_off + 144U;
    put_le32(buf + sec_dir_off + 0U, (uint32_t)len);
    put_le32(buf + sec_dir_off + 4U, 0x40U);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);
}

static void test_secboot_pe_bounds_hardening(void) {
    uint8_t buf[4096];
    uint8_t hash[KIRA_SBPE_SHA256_LEN];
    synthetic_pe_cfg_t cfg = {
        .checksum = 0x12345678U,
        .reverse_section_table_order = false,
        .include_overlay = false,
        .include_signature = true,
        .text_fill = 0x90U,
        .sig_fill = 0x5AU
    };

    const size_t opt_off     = 0x80U + 4U + 20U;
    const size_t sec_dir_off = opt_off + 144U;
    const size_t st_off      = opt_off + 240U;
    const size_t cert_off    = 0x800U;

    /* 1. Overflowed Security directory size (32-bit wraparound offset + size) */
    size_t len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + sec_dir_off + 0U, (uint32_t)cert_off);
    put_le32(buf + sec_dir_off + 4U, 0xFFFFFFFFU);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    put_le32(buf + sec_dir_off + 0U, 0xFFFFFFF0U);
    put_le32(buf + sec_dir_off + 4U, 0x00000020U);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 2. Security directory overlapping PE headers (sec_dir_offset < size_of_headers == 0x400) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + sec_dir_off + 0U, 0x100U);
    put_le32(buf + sec_dir_off + 4U, (uint32_t)(len - 0x100U));
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    put_le32(buf + sec_dir_off + 0U, 0x0U);
    put_le32(buf + sec_dir_off + 4U, (uint32_t)len);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3. Truncated / misaligned WIN_CERTIFICATE header */
    /* 3a. Security directory size < 8 bytes (truncated WIN_CERTIFICATE header) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + sec_dir_off + 0U, (uint32_t)cert_off);
    put_le32(buf + sec_dir_off + 4U, 4U);
    assert(kira_sbpe_authenticode_sha256(buf, cert_off + 4U, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3b. WIN_CERTIFICATE.dwLength < 8 */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + cert_off + 0U, 4U);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3c. WIN_CERTIFICATE.dwLength > sec_dir_size */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + cert_off + 0U, 0x104U);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3d. WIN_CERTIFICATE.dwLength == 0xFFFFFFFFU (overflow) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + cert_off + 0U, 0xFFFFFFFFU);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3e. Misaligned Security directory offset (not 8-byte aligned) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + sec_dir_off + 0U, (uint32_t)(cert_off + 4U));
    put_le32(buf + sec_dir_off + 4U, 0xFCU);
    put_le32(buf + cert_off + 4U, 0xFCU);
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 3f. Multi-entry WIN_CERTIFICATE with truncated trailing entry (< 8 bytes remaining) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + cert_off + 0U, 0xF8U);
    /* Remaining 8 bytes start at cert_off + 0xF8; shrink image by 4 bytes so only 4 bytes remain */
    put_le32(buf + sec_dir_off + 4U, 0xFCU);
    assert(kira_sbpe_authenticode_sha256(buf, cert_off + 0xFCU, hash, NULL) == KIRA_SBPE_ERR_BAD_SECURITY_DIR);

    /* 4. Overflowed section table entry (PointerToRawData + SizeOfRawData > image_len) */
    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + st_off + 16U, 0xFFFFFFFFU); /* SizeOfRawData */
    put_le32(buf + st_off + 20U, 0x400U);      /* PointerToRawData */
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECTION);

    len = build_synthetic_pe32_plus(buf, sizeof(buf), &cfg);
    put_le32(buf + st_off + 16U, 0x00000020U); /* SizeOfRawData */
    put_le32(buf + st_off + 20U, 0xFFFFFFF0U); /* PointerToRawData */
    assert(kira_sbpe_authenticode_sha256(buf, len, hash, NULL) == KIRA_SBPE_ERR_BAD_SECTION);
}

int main(void) {
    test_sha256_nist_vectors();
    test_authenticode_invariants_and_reference();
    test_section_sorting_by_raw_offset();
    test_db_dbx_policy_evaluation();
    test_malformed_pe_rejections();
    test_secboot_pe_bounds_hardening();

    printf("PASS: test_secboot_pe (6 test suites: NIST SHA-256, PE32+ Authenticode invariants & overlay, section sorting, db/dbx policy precedence, malformed PE validation, bounds hardening)\n");
    return 0;
}
