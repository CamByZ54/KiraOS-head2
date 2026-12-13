#include "kira_ota_verity_bundle.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)((seed * 31U + (i * 17U) + (i >> 5)) & 0xFFU);
    }
}

static void test_sha256_known_vector(void) {
    /* FIPS 180-4 test vector: SHA-256("abc") */
    static const uint8_t expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t out[32];
    kira_otab_sha256((const uint8_t *)"abc", 3U, out);
    assert(memcmp(out, expected, 32U) == 0);
}

static void test_spl_validation(void) {
    assert(kira_otab_spl_is_valid(20261207U));
    assert(kira_otab_spl_is_valid(20240229U));  /* leap year */
    assert(!kira_otab_spl_is_valid(20260229U)); /* non-leap year */
    assert(!kira_otab_spl_is_valid(20261301U)); /* invalid month */
    assert(!kira_otab_spl_is_valid(20260015U)); /* month 0 */
    assert(!kira_otab_spl_is_valid(20260431U)); /* April 31 */
    assert(!kira_otab_spl_is_valid(19991231U)); /* year out of range */
}

static void test_bundle_roundtrip_and_verity(void) {
    uint8_t kernel_img[6000];
    uint8_t initramfs_img[4096];
    uint8_t rootfs_img[18000];
    uint8_t bootloader_img[2048];
    fill_pattern(kernel_img, sizeof(kernel_img), 0x11U);
    fill_pattern(initramfs_img, sizeof(initramfs_img), 0x22U);
    fill_pattern(rootfs_img, sizeof(rootfs_img), 0x33U);
    fill_pattern(bootloader_img, sizeof(bootloader_img), 0x44U);

    const uint8_t salt_k[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    const uint8_t salt_r[16] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20,
        0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0
    };

    kira_otab_bundle_t bundle;
    assert(kira_otab_bundle_init(&bundle, "3.0.0", 20261207U, 20260101U, 1796635740ULL) == KIRA_OTAB_OK);

    kira_otab_part_entry_t pe;
    uint64_t off = 0;

    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_KERNEL,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED | KIRA_OTAB_PFLAG_CRITICAL,
           off, kernel_img, sizeof(kernel_img), 4096U, salt_k, sizeof(salt_k)) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_OK);
    off += sizeof(kernel_img);

    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_INITRAMFS,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED,
           off, initramfs_img, sizeof(initramfs_img), 4096U, salt_k, sizeof(salt_k)) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_OK);
    off += sizeof(initramfs_img);

    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_ROOTFS,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED | KIRA_OTAB_PFLAG_CRITICAL,
           off, rootfs_img, sizeof(rootfs_img), 512U, salt_r, sizeof(salt_r)) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_OK);
    off += sizeof(rootfs_img);

    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_BOOTLOADER,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED | KIRA_OTAB_PFLAG_CRITICAL,
           off, bootloader_img, sizeof(bootloader_img), 1024U, salt_k, sizeof(salt_k)) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_OK);

    /* Duplicate partition type must be rejected */
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_ERR_INVALID_PART_COUNT);

    /* Serialize unsigned first */
    size_t wire_size = kira_otab_encoded_size(&bundle);
    assert(wire_size == KIRA_OTAB_WIRE_HEADER_SIZE + 4U * KIRA_OTAB_WIRE_ENTRY_SIZE);
    uint8_t wire[1024];
    size_t written = 0;

    assert(kira_otab_encode(&bundle, wire, wire_size - 1U, &written) == KIRA_OTAB_ERR_BUFFER_TOO_SMALL);
    assert(kira_otab_encode(&bundle, wire, sizeof(wire), &written) == KIRA_OTAB_OK);
    assert(written == wire_size);
    assert(memcmp(wire, KIRA_OTAB_MAGIC, KIRA_OTAB_MAGIC_LEN) == 0);

    /* Sign and serialize with release key */
    const uint8_t release_key[] = "kiraos-v3.0.0-release-signing-key";
    assert(kira_otab_encode_signed(&bundle, release_key, sizeof(release_key) - 1U,
                                   wire, sizeof(wire), &written) == KIRA_OTAB_OK);
    assert(written == wire_size);

    /* Decode and verify every field */
    kira_otab_bundle_t decoded;
    assert(kira_otab_decode(wire, written, &decoded) == KIRA_OTAB_OK);
    assert(decoded.format_version == KIRA_OTAB_FORMAT_VERSION);
    assert(strcmp(decoded.target_version, "3.0.0") == 0);
    assert(decoded.security_patch_level == 20261207U);
    assert(decoded.min_compatible_spl == 20260101U);
    assert(decoded.build_timestamp == 1796635740ULL);
    assert(decoded.partition_count == 4U);

    /* Verify HMAC signature */
    assert(kira_otab_verify_signature(&decoded, release_key, sizeof(release_key) - 1U) == KIRA_OTAB_OK);
    const uint8_t wrong_key[] = "wrong-key";
    assert(kira_otab_verify_signature(&decoded, wrong_key, sizeof(wrong_key) - 1U) == KIRA_OTAB_ERR_SIGNATURE_INVALID);

    /* Verify all 4 partition payloads + dm-verity root hashes */
    const kira_otab_part_entry_t *pk = kira_otab_find_partition(&decoded, KIRA_OTAB_PART_KERNEL);
    const kira_otab_part_entry_t *pi = kira_otab_find_partition(&decoded, KIRA_OTAB_PART_INITRAMFS);
    const kira_otab_part_entry_t *pr = kira_otab_find_partition(&decoded, KIRA_OTAB_PART_ROOTFS);
    const kira_otab_part_entry_t *pb = kira_otab_find_partition(&decoded, KIRA_OTAB_PART_BOOTLOADER);
    assert(pk && strcmp(pk->name, "kernel") == 0);
    assert(pi && strcmp(pi->name, "initramfs") == 0);
    assert(pr && strcmp(pr->name, "rootfs") == 0);
    assert(pb && strcmp(pb->name, "bootloader") == 0);

    assert(kira_otab_verify_partition_payload(pk, kernel_img, sizeof(kernel_img)) == KIRA_OTAB_OK);
    assert(kira_otab_verify_partition_payload(pi, initramfs_img, sizeof(initramfs_img)) == KIRA_OTAB_OK);
    assert(kira_otab_verify_partition_payload(pr, rootfs_img, sizeof(rootfs_img)) == KIRA_OTAB_OK);
    assert(kira_otab_verify_partition_payload(pb, bootloader_img, sizeof(bootloader_img)) == KIRA_OTAB_OK);

    /* Corrupt 1 byte in rootfs payload -> payload digest mismatch */
    rootfs_img[12345] ^= 0x01U;
    assert(kira_otab_verify_partition_payload(pr, rootfs_img, sizeof(rootfs_img)) == KIRA_OTAB_ERR_PAYLOAD_DIGEST);

    /* Corrupt only verity_root_hash in entry -> dm-verity root hash mismatch */
    rootfs_img[12345] ^= 0x01U;
    kira_otab_part_entry_t bad_verity = *pr;
    bad_verity.verity_root_hash[0] ^= 0x80U;
    assert(kira_otab_verify_partition_payload(&bad_verity, rootfs_img, sizeof(rootfs_img)) == KIRA_OTAB_ERR_VERITY_MISMATCH);

    /* Tamper tests on serialized KIRAOTA3 wire buffer */
    uint8_t tampered[1024];
    memcpy(tampered, wire, written);
    tampered[0] = 'X';
    assert(kira_otab_decode(tampered, written, &decoded) == KIRA_OTAB_ERR_BAD_MAGIC);

    memcpy(tampered, wire, written);
    tampered[12] ^= 0x01U; /* flip bit in SPL */
    assert(kira_otab_decode(tampered, written, &decoded) == KIRA_OTAB_ERR_MANIFEST_DIGEST);

    memcpy(tampered, wire, written);
    tampered[KIRA_OTAB_WIRE_HEADER_SIZE + 96U] ^= 0x40U; /* flip bit in verity_root_hash */
    assert(kira_otab_decode(tampered, written, &decoded) == KIRA_OTAB_ERR_MANIFEST_DIGEST);

    /* Truncation check */
    assert(kira_otab_decode(wire, written - 1U, &decoded) == KIRA_OTAB_ERR_TRUNCATED);
}

static void test_anti_rollback_and_ab_slot_selection(void) {
    kira_otab_bundle_t bundle;
    assert(kira_otab_bundle_init(&bundle, "3.0.0", 20261207U, 20260601U, 1796635740ULL) == KIRA_OTAB_OK);

    /* Upgrade from older SPL on Slot A -> eligible, selects inactive Slot B */
    kira_otab_eligibility_t e1 = kira_otab_check_eligibility(&bundle, 20261101U, KIRA_OTAB_SLOT_A);
    assert(e1.eligible);
    assert(e1.status == KIRA_OTAB_OK);
    assert(e1.current_slot == KIRA_OTAB_SLOT_A);
    assert(e1.target_slot == KIRA_OTAB_SLOT_B);

    /* Same-SPL re-flash on Slot B -> eligible, selects inactive Slot A */
    kira_otab_eligibility_t e2 = kira_otab_check_eligibility(&bundle, 20261207U, KIRA_OTAB_SLOT_B);
    assert(e2.eligible);
    assert(e2.status == KIRA_OTAB_OK);
    assert(e2.current_slot == KIRA_OTAB_SLOT_B);
    assert(e2.target_slot == KIRA_OTAB_SLOT_A);

    /* Anti-rollback: bundle SPL (20261207) < device SPL (20261208) -> STRICTLY BLOCKED */
    kira_otab_eligibility_t e3 = kira_otab_check_eligibility(&bundle, 20261208U, KIRA_OTAB_SLOT_A);
    assert(!e3.eligible);
    assert(e3.status == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
    assert(e3.target_slot == KIRA_OTAB_SLOT_INVALID);

    /* Anti-rollback: device SPL (20270101) far newer -> STRICTLY BLOCKED */
    kira_otab_eligibility_t e4 = kira_otab_check_eligibility(&bundle, 20270101U, KIRA_OTAB_SLOT_B);
    assert(!e4.eligible);
    assert(e4.status == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
    assert(e4.target_slot == KIRA_OTAB_SLOT_INVALID);

    /* Minimum compatible SPL floor check (20260531 < 20260601) -> BLOCKED */
    kira_otab_eligibility_t e5 = kira_otab_check_eligibility(&bundle, 20260531U, KIRA_OTAB_SLOT_A);
    assert(!e5.eligible);
    assert(e5.status == KIRA_OTAB_ERR_MIN_SPL_UNMET);

    /* Invalid slot -> rejected */
    kira_otab_eligibility_t e6 = kira_otab_check_eligibility(&bundle, 20261101U, KIRA_OTAB_SLOT_INVALID);
    assert(!e6.eligible);
    assert(e6.status == KIRA_OTAB_ERR_INVALID_SLOT);
}

static void recompute_wire_manifest_sha256(uint8_t *wire, uint32_t part_count) {
    kira_otab_sha256_ctx_t ctx;
    uint8_t digest[KIRA_OTAB_SHA256_LEN];
    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, wire, 64U);
    kira_otab_sha256_update(&ctx, wire + KIRA_OTAB_WIRE_HEADER_SIZE,
                            (size_t)part_count * KIRA_OTAB_WIRE_ENTRY_SIZE);
    kira_otab_sha256_final(&ctx, digest);
    memcpy(wire + 64U, digest, KIRA_OTAB_SHA256_LEN);
}

static void put_le32_test(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64_test(uint8_t *dst, uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static void test_zero_verity_root_rejection(void) {
    uint8_t img[4096];
    fill_pattern(img, sizeof(img), 0x55U);
    const uint8_t salt[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};

    kira_otab_part_entry_t pe;
    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_ROOTFS,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED | KIRA_OTAB_PFLAG_CRITICAL,
           0U, img, sizeof(img), 4096U, salt, sizeof(salt)) == KIRA_OTAB_OK);

    /* Valid bundle serialized first */
    kira_otab_bundle_t bundle;
    assert(kira_otab_bundle_init(&bundle, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &pe) == KIRA_OTAB_OK);

    uint8_t wire[512];
    size_t written = 0U;
    assert(kira_otab_encode(&bundle, wire, sizeof(wire), &written) == KIRA_OTAB_OK);

    /* 1. All-zero verity_root_hash rejected by verify_partition_payload (flag set & flag cleared) */
    kira_otab_part_entry_t zero_pe = pe;
    memset(zero_pe.verity_root_hash, 0, sizeof(zero_pe.verity_root_hash));
    assert(kira_otab_verify_partition_payload(&zero_pe, img, sizeof(img)) == KIRA_OTAB_ERR_VERITY_MISMATCH);
    zero_pe.flags &= ~KIRA_OTAB_PFLAG_VERITY_PROTECTED;
    assert(kira_otab_verify_partition_payload(&zero_pe, img, sizeof(img)) == KIRA_OTAB_ERR_VERITY_MISMATCH);

    /* 2. All-zero verity_root_hash rejected by bundle_add_partition */
    kira_otab_bundle_t b2;
    assert(kira_otab_bundle_init(&b2, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&b2, &zero_pe) == KIRA_OTAB_ERR_VERITY_MISMATCH);

    /* 3. All-zero verity_root_hash rejected by encode even if mutated in-memory */
    memset(bundle.partitions[0].verity_root_hash, 0, KIRA_OTAB_SHA256_LEN);
    assert(kira_otab_encode(&bundle, wire, sizeof(wire), &written) == KIRA_OTAB_ERR_VERITY_MISMATCH);

    /* 4. All-zero verity_root_hash in wire buffer with valid manifest digest rejected by decode */
    uint8_t crafted[512];
    memcpy(crafted, wire, written);
    memset(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 96U, 0, KIRA_OTAB_SHA256_LEN);
    recompute_wire_manifest_sha256(crafted, 1U);
    kira_otab_bundle_t decoded;
    assert(kira_otab_decode(crafted, written, &decoded) == KIRA_OTAB_ERR_VERITY_MISMATCH);
}

static void test_strict_rollback_check(void) {
    /* Upgrades and equal security versions allowed */
    assert(kira_otavb_check_rollback(0ULL, 0ULL) == KIRA_OTAB_OK);
    assert(kira_otavb_check_rollback(1ULL, 1ULL) == KIRA_OTAB_OK);
    assert(kira_otavb_check_rollback(1ULL, 2ULL) == KIRA_OTAB_OK);
    assert(kira_otavb_check_rollback(20261207ULL, 20261208ULL) == KIRA_OTAB_OK);
    assert(kira_otavb_check_rollback(UINT64_MAX, UINT64_MAX) == KIRA_OTAB_OK);

    /* Any downgrade strictly rejected */
    assert(kira_otavb_check_rollback(1ULL, 0ULL) == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
    assert(kira_otavb_check_rollback(20261208ULL, 20261207ULL) == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
    assert(kira_otavb_check_rollback(UINT64_MAX, UINT64_MAX - 1ULL) == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
    assert(kira_otavb_check_rollback(UINT64_MAX, 0ULL) == KIRA_OTAB_ERR_ROLLBACK_BLOCKED);
}

static void test_payload_and_header_overflow_rejection(void) {
    uint8_t img[64];
    fill_pattern(img, sizeof(img), 0x77U);
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    /* 1. build_partition_entry rejects payload_offset + payload_len overflow */
    kira_otab_part_entry_t pe;
    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_KERNEL,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED,
           UINT64_MAX - 15ULL, img, sizeof(img), 4096U, salt, sizeof(salt)) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* Build a valid entry to derive overflow test cases */
    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_KERNEL,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED,
           0U, img, sizeof(img), 4096U, salt, sizeof(salt)) == KIRA_OTAB_OK);

    /* 2. verify_partition_payload rejects overflowed payload_offset + byte_size */
    kira_otab_part_entry_t ovf_pe = pe;
    ovf_pe.payload_offset = UINT64_MAX - 10ULL;
    assert(kira_otab_verify_partition_payload(&ovf_pe, img, sizeof(img)) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* 3. compute_verity_root rejects SIZE_MAX data_len overflow */
    uint8_t root_out[KIRA_OTAB_SHA256_LEN];
    assert(kira_otab_compute_verity_root(img, SIZE_MAX, 4096U, salt, sizeof(salt), root_out) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* 4. bundle_add_partition rejects offset+size overflow, header+payload overflow, and cumulative overflow */
    kira_otab_bundle_t bundle;
    assert(kira_otab_bundle_init(&bundle, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&bundle, &ovf_pe) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    kira_otab_part_entry_t hdr_ovf_pe = pe;
    hdr_ovf_pe.payload_offset = 0ULL;
    hdr_ovf_pe.byte_size = UINT64_MAX - 16ULL;
    assert(kira_otab_bundle_add_partition(&bundle, &hdr_ovf_pe) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    kira_otab_part_entry_t half1 = pe;
    half1.type = KIRA_OTAB_PART_KERNEL;
    half1.payload_offset = 0ULL;
    half1.byte_size = (UINT64_MAX / 2ULL) + 1024ULL;
    assert(kira_otab_bundle_add_partition(&bundle, &half1) == KIRA_OTAB_OK);

    kira_otab_part_entry_t half2 = pe;
    half2.type = KIRA_OTAB_PART_ROOTFS;
    half2.payload_offset = 0ULL;
    half2.byte_size = (UINT64_MAX / 2ULL) + 1024ULL;
    assert(kira_otab_bundle_add_partition(&bundle, &half2) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* 5. decode rejects wire buffer with overflowed payload_offset + byte_size & header+payload overflow */
    kira_otab_bundle_t valid_b;
    assert(kira_otab_bundle_init(&valid_b, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&valid_b, &pe) == KIRA_OTAB_OK);
    uint8_t wire[512];
    size_t written = 0U;
    assert(kira_otab_encode(&valid_b, wire, sizeof(wire), &written) == KIRA_OTAB_OK);

    uint8_t crafted[512];
    memcpy(crafted, wire, written);
    put_le64_test(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 16U, UINT64_MAX - 8ULL); /* payload_offset */
    put_le64_test(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 24U, 64ULL);             /* byte_size */
    recompute_wire_manifest_sha256(crafted, 1U);
    kira_otab_bundle_t decoded;
    assert(kira_otab_decode(crafted, written, &decoded) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    memcpy(crafted, wire, written);
    put_le64_test(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 16U, 0ULL);              /* payload_offset */
    put_le64_test(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 24U, UINT64_MAX - 16ULL);/* header+payload overflow */
    recompute_wire_manifest_sha256(crafted, 1U);
    assert(kira_otab_decode(crafted, written, &decoded) == KIRA_OTAB_ERR_PAYLOAD_SIZE);
}

static void test_single_block_verity_root_parity(void) {
    /* Cross-module 1-block dm-verity root KATs (must match test_dmverity.c identically) */
    static const uint8_t expected_1blk_4096_salted[32] = {
        0x18, 0xe8, 0x76, 0x1d, 0x74, 0x0d, 0x2e, 0x13,
        0x30, 0x27, 0xd6, 0xb9, 0xae, 0x76, 0xeb, 0xd3,
        0x86, 0xb0, 0x37, 0x43, 0xf4, 0xb9, 0x49, 0x61,
        0xaf, 0x69, 0x55, 0x95, 0xc5, 0x34, 0x23, 0x4f
    };
    static const uint8_t expected_1blk_512_unsalted[32] = {
        0xf0, 0xdd, 0x82, 0x2b, 0x3c, 0xe1, 0x74, 0x73,
        0x81, 0xad, 0xbd, 0x6c, 0x7f, 0x81, 0x56, 0x4b,
        0x08, 0x46, 0x29, 0x4b, 0x4f, 0x3a, 0xef, 0xaa,
        0x84, 0xa6, 0xb8, 0x8d, 0xbc, 0x89, 0x8e, 0x06
    };

    const uint8_t salt16[16] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    };
    uint8_t blk4096[4096];
    for (size_t i = 0; i < sizeof(blk4096); ++i) {
        blk4096[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }

    uint8_t root4096[KIRA_OTAB_SHA256_LEN];
    assert(kira_otab_compute_verity_root(blk4096, sizeof(blk4096), 4096U,
                                         salt16, sizeof(salt16), root4096) == KIRA_OTAB_OK);
    assert(memcmp(root4096, expected_1blk_4096_salted, KIRA_OTAB_SHA256_LEN) == 0);

    /* Confirm 1-block root is NOT the raw unpadded leaf digest SHA256(salt || blk) */
    uint8_t raw_leaf[KIRA_OTAB_SHA256_LEN];
    kira_otab_sha256_ctx_t ctx;
    kira_otab_sha256_init(&ctx);
    kira_otab_sha256_update(&ctx, salt16, sizeof(salt16));
    kira_otab_sha256_update(&ctx, blk4096, sizeof(blk4096));
    kira_otab_sha256_final(&ctx, raw_leaf);
    assert(memcmp(root4096, raw_leaf, KIRA_OTAB_SHA256_LEN) != 0);

    /* Unsalted 1-block 512B image */
    uint8_t blk512[512];
    for (size_t i = 0; i < sizeof(blk512); ++i) {
        blk512[i] = (uint8_t)((i * 53U + 7U) & 0xFFU);
    }
    uint8_t root512[KIRA_OTAB_SHA256_LEN];
    assert(kira_otab_compute_verity_root(blk512, sizeof(blk512), 512U,
                                         NULL, 0U, root512) == KIRA_OTAB_OK);
    assert(memcmp(root512, expected_1blk_512_unsalted, KIRA_OTAB_SHA256_LEN) == 0);

    /* Partition entry roundtrip with 1-block image */
    kira_otab_part_entry_t pe;
    assert(kira_otab_build_partition_entry(&pe, KIRA_OTAB_PART_INITRAMFS,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED, 0ULL, blk4096, sizeof(blk4096),
           4096U, salt16, sizeof(salt16)) == KIRA_OTAB_OK);
    assert(memcmp(pe.verity_root_hash, expected_1blk_4096_salted, KIRA_OTAB_SHA256_LEN) == 0);
    assert(kira_otab_verify_partition_payload(&pe, blk4096, sizeof(blk4096)) == KIRA_OTAB_OK);
}

static void test_invalid_verity_block_size_and_overlap_rejection(void) {
    uint8_t img[4096];
    fill_pattern(img, sizeof(img), 0x99U);
    const uint8_t salt[8] = {0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};

    /* Valid boundary block sizes: 512 and 65536 */
    kira_otab_part_entry_t pe_min, pe_max;
    assert(kira_otab_build_partition_entry(&pe_min, KIRA_OTAB_PART_KERNEL,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED, 0ULL, img, sizeof(img),
           512U, salt, sizeof(salt)) == KIRA_OTAB_OK);
    assert(kira_otab_build_partition_entry(&pe_max, KIRA_OTAB_PART_ROOTFS,
           KIRA_OTAB_PFLAG_VERITY_PROTECTED, 4096ULL, img, sizeof(img),
           65536U, salt, sizeof(salt)) == KIRA_OTAB_OK);

    /* Invalid block sizes: 0 (on entry/wire), <512, non-power-of-two, >65536 */
    const uint32_t bad_nonzero_bs[] = {
        1U, 32U, 256U, 511U, 513U, 1000U, 3000U, 65535U, 65537U, 131072U
    };
    uint8_t root_out[KIRA_OTAB_SHA256_LEN];
    kira_otab_part_entry_t tmp_pe;
    for (size_t i = 0; i < sizeof(bad_nonzero_bs) / sizeof(bad_nonzero_bs[0]); ++i) {
        uint32_t bs = bad_nonzero_bs[i];
        assert(kira_otab_compute_verity_root(img, sizeof(img), bs, salt, sizeof(salt), root_out) ==
               KIRA_OTAB_ERR_INVALID_ARG);
        assert(kira_otab_build_partition_entry(&tmp_pe, KIRA_OTAB_PART_KERNEL,
               KIRA_OTAB_PFLAG_VERITY_PROTECTED, 0ULL, img, sizeof(img),
               bs, salt, sizeof(salt)) == KIRA_OTAB_ERR_INVALID_ARG);
        assert(kira_otab_build_partition_entry(&tmp_pe, KIRA_OTAB_PART_KERNEL,
               0U, 0ULL, img, sizeof(img),
               bs, salt, sizeof(salt)) == KIRA_OTAB_ERR_INVALID_ARG);
    }

    /* Zero & invalid verity_block_size rejected by add_partition, verify_partition_payload, encode, decode */
    const uint32_t bad_entry_bs[] = {0U, 256U, 3000U, 131072U};
    for (size_t i = 0; i < sizeof(bad_entry_bs) / sizeof(bad_entry_bs[0]); ++i) {
        kira_otab_part_entry_t bad_pe = pe_min;
        bad_pe.verity_block_size = bad_entry_bs[i];

        assert(kira_otab_verify_partition_payload(&bad_pe, img, sizeof(img)) == KIRA_OTAB_ERR_INVALID_ARG);

        kira_otab_bundle_t b;
        assert(kira_otab_bundle_init(&b, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
        assert(kira_otab_bundle_add_partition(&b, &bad_pe) == KIRA_OTAB_ERR_INVALID_ARG);

        /* Mutate in-memory after valid add -> encode must reject */
        assert(kira_otab_bundle_add_partition(&b, &pe_min) == KIRA_OTAB_OK);
        uint8_t wire[512];
        size_t written = 0U;
        assert(kira_otab_encode(&b, wire, sizeof(wire), &written) == KIRA_OTAB_OK);

        b.partitions[0].verity_block_size = bad_entry_bs[i];
        assert(kira_otab_encode(&b, wire, sizeof(wire), &written) == KIRA_OTAB_ERR_INVALID_ARG);

        /* Crafted wire buffer with valid manifest digest -> decode must reject */
        uint8_t crafted[512];
        memcpy(crafted, wire, written);
        put_le32_test(crafted + KIRA_OTAB_WIRE_HEADER_SIZE + 8U, bad_entry_bs[i]);
        recompute_wire_manifest_sha256(crafted, 1U);
        kira_otab_bundle_t decoded;
        assert(kira_otab_decode(crafted, written, &decoded) == KIRA_OTAB_ERR_INVALID_ARG);
    }

    /* Overlapping partition payload ranges rejected on add, encode, and decode */
    kira_otab_bundle_t ob;
    assert(kira_otab_bundle_init(&ob, "0.1.0-alpha", 20261208U, 20260101U, 1796722000ULL) == KIRA_OTAB_OK);
    assert(kira_otab_bundle_add_partition(&ob, &pe_min) == KIRA_OTAB_OK); /* [0, 4096) */

    /* Partial overlap [2048, 6144) */
    kira_otab_part_entry_t ov_partial = pe_max;
    ov_partial.payload_offset = 2048ULL;
    assert(kira_otab_bundle_add_partition(&ob, &ov_partial) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* Identical range [0, 4096) */
    kira_otab_part_entry_t ov_same = pe_max;
    ov_same.payload_offset = 0ULL;
    assert(kira_otab_bundle_add_partition(&ob, &ov_same) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* Contained range [1024, 2048) */
    kira_otab_part_entry_t ov_inside = pe_max;
    ov_inside.payload_offset = 1024ULL;
    ov_inside.byte_size = 1024ULL;
    assert(kira_otab_bundle_add_partition(&ob, &ov_inside) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* Adjacent non-overlapping [4096, 8192) succeeds */
    assert(kira_otab_bundle_add_partition(&ob, &pe_max) == KIRA_OTAB_OK);

    uint8_t wire2[1024];
    size_t written2 = 0U;
    assert(kira_otab_encode(&ob, wire2, sizeof(wire2), &written2) == KIRA_OTAB_OK);

    /* In-memory mutation creating overlap -> encode rejects */
    ob.partitions[1].payload_offset = 4095ULL;
    assert(kira_otab_encode(&ob, wire2, sizeof(wire2), &written2) == KIRA_OTAB_ERR_PAYLOAD_SIZE);

    /* Crafted wire buffer with overlapping second partition -> decode rejects */
    uint8_t crafted2[1024];
    memcpy(crafted2, wire2, written2);
    put_le64_test(crafted2 + KIRA_OTAB_WIRE_HEADER_SIZE + KIRA_OTAB_WIRE_ENTRY_SIZE + 16U, 4095ULL);
    recompute_wire_manifest_sha256(crafted2, 2U);
    kira_otab_bundle_t decoded2;
    assert(kira_otab_decode(crafted2, written2, &decoded2) == KIRA_OTAB_ERR_PAYLOAD_SIZE);
}

int main(void) {
    test_sha256_known_vector();
    test_spl_validation();
    test_bundle_roundtrip_and_verity();
    test_anti_rollback_and_ab_slot_selection();
    test_zero_verity_root_rejection();
    test_strict_rollback_check();
    test_payload_and_header_overflow_rejection();
    test_single_block_verity_root_parity();
    test_invalid_verity_block_size_and_overlap_rejection();

    printf("PASS: test_ota_verity_bundle (KIRAOTA3 codec, dm-verity 1-block parity, block-size/overlap guards, zero-hash rejection, HMAC signature, strict anti-rollback, overflow guards & A/B slot selection)\n");
    return 0;
}
