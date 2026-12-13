#include "kira_luks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

static void fill_test_salt(uint8_t salt[KIRA_LUKS2_SALT_SIZE], uint8_t seed) {
    for (size_t i = 0U; i < KIRA_LUKS2_SALT_SIZE; i++) {
        salt[i] = (uint8_t)((seed + i * 37U) & 0xFFU);
    }
}

static void digest_to_hex(const uint8_t d[32], char out[65]) {
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0U; i < 32U; i++) {
        out[i * 2U]      = k_hex[(d[i] >> 4U) & 0x0FU];
        out[i * 2U + 1U] = k_hex[d[i] & 0x0FU];
    }
    out[64] = '\0';
}

/* -------------------------------------------------------------------------- */
/* Test 1: FIPS 180-4 SHA-256 Known-Answer Vectors                            */
/* -------------------------------------------------------------------------- */
static void test_sha256_vectors(void) {
    uint8_t d[32];
    char hex[65];

    /* Empty string */
    kira_luks_sha256((const uint8_t *)"", 0U, d);
    digest_to_hex(d, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "SHA-256 empty string vector");

    /* "abc" */
    kira_luks_sha256((const uint8_t *)"abc", 3U, d);
    digest_to_hex(d, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256 'abc' vector");

    /* Two-block NIST vector */
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_luks_sha256((const uint8_t *)m2, strlen(m2), d);
    digest_to_hex(d, hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
          "SHA-256 448-bit two-block vector");

    /* Streaming update consistency */
    kira_luks_sha256_ctx_t ctx;
    kira_luks_sha256_init(&ctx);
    kira_luks_sha256_update(&ctx, (const uint8_t *)m2, 13U);
    kira_luks_sha256_update(&ctx, (const uint8_t *)(m2 + 13U), strlen(m2) - 13U);
    kira_luks_sha256_final(&ctx, d);
    digest_to_hex(d, hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
          "SHA-256 streaming matches one-shot");
}

/* -------------------------------------------------------------------------- */
/* Test 2: Standard 4096-byte Primary Binary Header Roundtrip & Layout        */
/* -------------------------------------------------------------------------- */
static void test_primary_binary_header_roundtrip(void) {
    kira_luks_header_t spec;
    kira_luks_header_init_defaults(&spec);
    spec.hdr_size = 16384ULL;
    spec.seqid = 7ULL;
    snprintf(spec.label, sizeof(spec.label), "%s", "KiraOS-RootFS");
    snprintf(spec.uuid, sizeof(spec.uuid), "%s", "550e8400-e29b-41d4-a716-446655440000");
    snprintf(spec.subsystem, sizeof(spec.subsystem), "%s", "kira-dmcrypt");
    fill_test_salt(spec.salt, 0x11U);

    uint8_t raw[KIRA_LUKS2_HDR_BIN_SIZE];
    int rc = kira_luks_build_header(&spec, raw, NULL, 0U);
    CHECK(rc == KIRA_LUKS_OK, "build primary 4096-byte LUKS2 header");

    /* Verify exact big-endian on-disk wire layout */
    CHECK(memcmp(raw + 0x000U, "LUKS\xba\xbe", 6U) == 0, "magic at 0x000 is LUKS\\xba\\xbe");
    CHECK(raw[0x006U] == 0x00U && raw[0x007U] == 0x02U, "version at 0x006 is big-endian 2");
    CHECK(raw[0x008U] == 0x00U && raw[0x00DU] == 0x00U &&
          raw[0x00EU] == 0x40U && raw[0x00FU] == 0x00U,
          "hdr_size at 0x008 is big-endian 16384 (0x4000)");
    CHECK(raw[0x017U] == 0x07U, "seqid at 0x010 is big-endian 7");
    CHECK(strcmp((const char *)(raw + 0x018U), "KiraOS-RootFS") == 0, "label at 0x018");
    CHECK(strcmp((const char *)(raw + 0x048U), "sha256") == 0, "csum_alg at 0x048");
    CHECK(memcmp(raw + 0x068U, spec.salt, KIRA_LUKS2_SALT_SIZE) == 0, "salt at 0x068");
    CHECK(strcmp((const char *)(raw + 0x0A8U), "550e8400-e29b-41d4-a716-446655440000") == 0,
          "uuid at 0x0A8");
    CHECK(strcmp((const char *)(raw + 0x0D0U), "kira-dmcrypt") == 0, "subsystem at 0x0D0");
    CHECK(raw[0x107U] == 0x00U, "hdr_offset at 0x100 is 0 for primary");

    /* Parse and verify */
    kira_luks_header_t parsed;
    rc = kira_luks_parse_header(raw, sizeof(raw), &parsed);
    CHECK(rc == KIRA_LUKS_OK, "parse primary 4096-byte LUKS2 header");
    CHECK(parsed.role == KIRA_LUKS_ROLE_PRIMARY, "parsed role is PRIMARY");
    CHECK(parsed.version == 2U, "parsed version == 2");
    CHECK(parsed.hdr_size == 16384ULL, "parsed hdr_size == 16384");
    CHECK(parsed.seqid == 7ULL, "parsed seqid == 7");
    CHECK(strcmp(parsed.label, "KiraOS-RootFS") == 0, "parsed label matches");
    CHECK(strcmp(parsed.csum_alg, "sha256") == 0, "parsed csum_alg == sha256");
    CHECK(strcmp(parsed.uuid, "550e8400-e29b-41d4-a716-446655440000") == 0, "parsed uuid matches");
    CHECK(strcmp(parsed.subsystem, "kira-dmcrypt") == 0, "parsed subsystem matches");
    CHECK(parsed.hdr_offset == 0ULL, "parsed hdr_offset == 0");
    CHECK(parsed.checksum_verified == true, "checksum_verified is true");
    CHECK(parsed.hashed_bytes == KIRA_LUKS2_HDR_BIN_SIZE, "hashed_bytes == 4096");

    /* Verify summary formatting */
    char summary[512];
    CHECK(kira_luks_format_summary(&parsed, summary, sizeof(summary)) == KIRA_LUKS_OK,
          "format summary succeeds");
    CHECK(strstr(summary, "LUKS2 (primary)") != NULL, "summary contains LUKS2 (primary)");
    CHECK(strstr(summary, "KiraOS-RootFS") != NULL, "summary contains label");
    CHECK(strstr(summary, "verified=yes") != NULL, "summary contains verified=yes");
}

/* -------------------------------------------------------------------------- */
/* Test 3: Full LUKS2 Header Area (Binary + JSON Area) Checksum Verification  */
/* -------------------------------------------------------------------------- */
static void test_full_header_area_with_json(void) {
    kira_luks_header_t spec;
    kira_luks_header_init_defaults(&spec);
    spec.hdr_size = 16384ULL;
    spec.seqid = 42ULL;
    snprintf(spec.label, sizeof(spec.label), "%s", "KiraOS-Data");
    snprintf(spec.uuid, sizeof(spec.uuid), "%s", "123e4567-e89b-12d3-a456-426614174000");
    fill_test_salt(spec.salt, 0x5AU);

    const char *json =
        "{\"keyslots\":{\"0\":{\"type\":\"luks2\",\"key_size\":64}},"
        "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"16777216\"}},"
        "\"digests\":{},\"config\":{\"json_size\":\"12288\",\"keyslots_size\":\"16744448\"}}";

    uint8_t area[16384];
    int rc = kira_luks_build_area(&spec, json, area, sizeof(area));
    CHECK(rc == KIRA_LUKS_OK, "build full 16 KiB LUKS2 header area");

    kira_luks_header_t parsed;
    rc = kira_luks_parse_header(area, sizeof(area), &parsed);
    CHECK(rc == KIRA_LUKS_OK, "parse full 16 KiB LUKS2 header area");
    CHECK(parsed.hashed_bytes == 16384U, "full area hashed_bytes == 16384");
    CHECK(parsed.checksum_verified == true, "full area checksum verified");

    /* Flip 1 bit inside the JSON area -> must fail SHA-256 checksum */
    area[4096 + 10] ^= 0x01U;
    rc = kira_luks_parse_header(area, sizeof(area), &parsed);
    CHECK(rc == KIRA_LUKS_ERR_CHECKSUM, "reject 1-bit corruption in JSON area");

    /* Truncated full area (8192 bytes when hdr_size == 16384) -> must fail */
    area[4096 + 10] ^= 0x01U;
    rc = kira_luks_parse_header(area, 8192U, &parsed);
    CHECK(rc == KIRA_LUKS_ERR_TRUNCATED, "reject truncated full area (8192 < 16384)");
}

/* -------------------------------------------------------------------------- */
/* Test 4: Secondary Header & Dual-Header Pair Inspection                     */
/* -------------------------------------------------------------------------- */
static void test_secondary_and_pair_inspection(void) {
    kira_luks_header_t p_spec;
    kira_luks_header_init_defaults(&p_spec);
    p_spec.hdr_size = 16384ULL;
    p_spec.seqid = 10ULL;
    snprintf(p_spec.label, sizeof(p_spec.label), "%s", "KiraOS-Vault");
    snprintf(p_spec.uuid, sizeof(p_spec.uuid), "%s", "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11");
    fill_test_salt(p_spec.salt, 0x22U);

    kira_luks_header_t s_spec = p_spec;
    s_spec.role = KIRA_LUKS_ROLE_SECONDARY;
    s_spec.hdr_offset = 16384ULL;
    s_spec.seqid = 11ULL; /* Secondary is newer (simulates interrupted header update) */
    fill_test_salt(s_spec.salt, 0x33U);

    uint8_t primary_raw[KIRA_LUKS2_HDR_BIN_SIZE];
    uint8_t secondary_raw[KIRA_LUKS2_HDR_BIN_SIZE];
    CHECK(kira_luks_build_header(&p_spec, primary_raw, NULL, 0U) == KIRA_LUKS_OK,
          "build primary header for pair test");
    CHECK(kira_luks_build_header(&s_spec, secondary_raw, NULL, 0U) == KIRA_LUKS_OK,
          "build secondary header for pair test");
    CHECK(memcmp(secondary_raw, "SKUL\xba\xbe", 6U) == 0, "secondary magic is SKUL\\xba\\xbe");

    kira_luks_pair_report_t report;
    int rc = kira_luks_inspect_pair(primary_raw, sizeof(primary_raw),
                                    secondary_raw, sizeof(secondary_raw),
                                    &report);
    CHECK(rc == KIRA_LUKS_OK, "inspect valid primary+secondary pair");
    CHECK(report.status == KIRA_LUKS_PAIR_BOTH_VALID, "pair status BOTH_VALID");
    CHECK(report.uuid_match == true, "pair UUIDs match");
    CHECK(report.seqid_match == false, "pair detects seqid mismatch (10 vs 11)");
    CHECK(report.active_role == KIRA_LUKS_ROLE_SECONDARY,
          "pair selects secondary with higher seqid as active");

    /* Corrupt primary -> fallback to secondary */
    uint8_t bad_primary[KIRA_LUKS2_HDR_BIN_SIZE];
    memcpy(bad_primary, primary_raw, sizeof(bad_primary));
    bad_primary[0x070U] ^= 0x80U; /* corrupt salt byte */
    rc = kira_luks_inspect_pair(bad_primary, sizeof(bad_primary),
                                secondary_raw, sizeof(secondary_raw),
                                &report);
    CHECK(rc == KIRA_LUKS_OK, "pair inspection succeeds with secondary fallback");
    CHECK(report.status == KIRA_LUKS_PAIR_SECONDARY_ONLY, "pair status SECONDARY_ONLY");
    CHECK(report.primary_rc == KIRA_LUKS_ERR_CHECKSUM, "primary failed with ERR_CHECKSUM");
    CHECK(report.active_role == KIRA_LUKS_ROLE_SECONDARY, "active role is SECONDARY");

    /* Corrupt both -> fail with NO_VALID_HDR */
    uint8_t bad_secondary[KIRA_LUKS2_HDR_BIN_SIZE];
    memcpy(bad_secondary, secondary_raw, sizeof(bad_secondary));
    bad_secondary[0] = 'X';
    rc = kira_luks_inspect_pair(bad_primary, sizeof(bad_primary),
                                bad_secondary, sizeof(bad_secondary),
                                &report);
    CHECK(rc == KIRA_LUKS_ERR_NO_VALID_HDR, "reject pair when both headers corrupted");

    /* UUID mismatch between valid primary and valid secondary -> reject */
    snprintf(s_spec.uuid, sizeof(s_spec.uuid), "%s", "ffffffff-ffff-4fff-8fff-ffffffffffff");
    CHECK(kira_luks_build_header(&s_spec, secondary_raw, NULL, 0U) == KIRA_LUKS_OK,
          "rebuild secondary with mismatched UUID");
    rc = kira_luks_inspect_pair(primary_raw, sizeof(primary_raw),
                                secondary_raw, sizeof(secondary_raw),
                                &report);
    CHECK(rc == KIRA_LUKS_ERR_UUID_MISMATCH, "reject pair with mismatched UUIDs");
}

/* -------------------------------------------------------------------------- */
/* Test 5: Adversarial & Corrupted Header Rejection                           */
/* -------------------------------------------------------------------------- */
static void test_reject_corrupted_and_invalid_headers(void) {
    kira_luks_header_t spec;
    kira_luks_header_init_defaults(&spec);
    spec.hdr_size = 32768ULL;
    spec.seqid = 3ULL;
    snprintf(spec.label, sizeof(spec.label), "%s", "StrictTest");
    snprintf(spec.uuid, sizeof(spec.uuid), "%s", "f47ac10b-58cc-4372-a567-0e02b2c3d479");
    fill_test_salt(spec.salt, 0x77U);

    uint8_t base[KIRA_LUKS2_HDR_BIN_SIZE];
    CHECK(kira_luks_build_header(&spec, base, NULL, 0U) == KIRA_LUKS_OK, "build baseline header");

    kira_luks_header_t parsed;
    uint8_t mutated[KIRA_LUKS2_HDR_BIN_SIZE];

    /* Null / truncated */
    CHECK(kira_luks_parse_header(NULL, sizeof(base), &parsed) == KIRA_LUKS_ERR_ARGS,
          "reject NULL buffer");
    CHECK(kira_luks_parse_header(base, 4095U, &parsed) == KIRA_LUKS_ERR_TRUNCATED,
          "reject 4095-byte truncated header");

    /* Bad magic */
    memcpy(mutated, base, sizeof(base));
    mutated[5] = 0xBFU;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_MAGIC,
          "reject corrupted magic byte");

    /* Bad version (LUKS1 = 1) */
    memcpy(mutated, base, sizeof(base));
    mutated[0x007U] = 0x01U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_VERSION,
          "reject LUKS version 1");

    /* Bad hdr_size (not power of 2: 24576) */
    memcpy(mutated, base, sizeof(base));
    mutated[0x00EU] = 0x60U;
    mutated[0x00FU] = 0x00U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_HDR_SIZE,
          "reject non-power-of-two hdr_size");

    /* Bad seqid == 0 */
    memcpy(mutated, base, sizeof(base));
    memset(mutated + KIRA_LUKS2_OFF_SEQID, 0, 8U);
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_SEQID,
          "reject seqid == 0");

    /* Bad checksum algorithm */
    memcpy(mutated, base, sizeof(base));
    memset(mutated + KIRA_LUKS2_OFF_CSUM_ALG, 0, KIRA_LUKS2_CSUM_ALG_SIZE);
    memcpy(mutated + KIRA_LUKS2_OFF_CSUM_ALG, "md5", 3U);
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_UNSUPPORTED_ALG,
          "reject unsupported csum_alg 'md5'");

    /* Non-NUL-terminated label */
    memcpy(mutated, base, sizeof(base));
    memset(mutated + KIRA_LUKS2_OFF_LABEL, 'A', KIRA_LUKS2_LABEL_SIZE);
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_STRING,
          "reject unterminated label field");

    /* Malformed UUID */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_UUID + 8U] = 'X';
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_UUID,
          "reject malformed UUID");

    /* Non-zero hdr_offset on primary header */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_HDR_OFFSET + 7U] = 0x01U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_OFFSET,
          "reject non-zero hdr_offset on primary header");

    /* Non-zero reserved padding in _padding[184] */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_PAD1 + 50U] = 0x01U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_PADDING,
          "reject non-zero reserved padding at 0x108");

    /* Non-zero trailing bytes in csum[32..63] */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_CSUM + 40U] = 0xFFU;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_PADDING,
          "reject non-zero trailing csum padding");

    /* Non-zero reserved padding in _padding4096 */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_PAD2 + 1024U] = 0x42U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_PADDING,
          "reject non-zero reserved padding at 0x200..0xFFF");

    /* Corrupted embedded SHA-256 checksum (1 bit flipped in digest) */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_CSUM + 15U] ^= 0x04U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_CHECKSUM,
          "reject 1-bit corruption in embedded SHA-256 checksum");

    /* Corrupted salt (valid fields & padding, but checksum invalid) */
    memcpy(mutated, base, sizeof(base));
    mutated[KIRA_LUKS2_OFF_SALT + 0U] ^= 0x01U;
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_CHECKSUM,
          "reject 1-bit corruption in salt via SHA-256 verification");

    /* All-zero salt in header build and parse */
    kira_luks_header_t zero_salt_spec = spec;
    memset(zero_salt_spec.salt, 0, sizeof(zero_salt_spec.salt));
    CHECK(kira_luks_build_header(&zero_salt_spec, mutated, NULL, 0U) == KIRA_LUKS_ERR_SALT,
          "reject all-zero salt in kira_luks_build_header");

    memcpy(mutated, base, sizeof(base));
    memset(mutated + KIRA_LUKS2_OFF_SALT, 0, KIRA_LUKS2_SALT_SIZE);
    CHECK(kira_luks_parse_header(mutated, sizeof(mutated), &parsed) == KIRA_LUKS_ERR_SALT,
          "reject all-zero salt in kira_luks_parse_header");

    /* Error string helper sanity */
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_OK), "ok") == 0, "strerror(OK) == 'ok'");
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_ERR_CHECKSUM), "SHA-256 header checksum mismatch") == 0,
          "strerror(ERR_CHECKSUM) matches");
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_ERR_SALT), "invalid or all-zero salt") == 0,
          "strerror(ERR_SALT) matches");
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_ERR_KEY_SIZE), "invalid key length") == 0,
          "strerror(ERR_KEY_SIZE) matches");
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_ERR_ITERATIONS), "invalid KDF iteration count") == 0,
          "strerror(ERR_ITERATIONS) matches");
    CHECK(strcmp(kira_luks_strerror(KIRA_LUKS_ERR_KEYSLOT_BOUNDS),
                 "keyslot area out of bounds or overflow") == 0,
          "strerror(ERR_KEYSLOT_BOUNDS) matches");
}

/* -------------------------------------------------------------------------- */
/* Test 6: Volatile Secret Zeroization (kira_luks_memzero)                    */
/* -------------------------------------------------------------------------- */
static void test_memzero_volatile(void) {
    uint8_t secret[64];
    for (size_t i = 0U; i < sizeof(secret); i++) {
        secret[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
    }

    /* Zero-length call must be a safe no-op */
    kira_luks_memzero(secret, 0U);
    CHECK(secret[0] == 0xA5U, "kira_luks_memzero with len=0 leaves buffer intact");

    /* NULL pointer must be a safe no-op */
    kira_luks_memzero(NULL, 32U);

    /* Full wipe must zero every byte even under -O2 */
    kira_luks_memzero(secret, sizeof(secret));
    volatile const uint8_t *vp = secret;
    uint8_t acc = 0U;
    for (size_t i = 0U; i < sizeof(secret); i++) {
        acc |= vp[i];
    }
    CHECK(acc == 0U, "kira_luks_memzero wipes entire buffer under -O2");
}

/* -------------------------------------------------------------------------- */
/* Test 7: Keyslot Bounds, Overflow & Zero-Iteration/Salt/KeyLen Rejection    */
/* -------------------------------------------------------------------------- */
static void test_keyslot_bounds_and_kdf_hardening(void) {
    const uint64_t hdr_size = 16384ULL;
    const uint64_t dev_size = 16777216ULL; /* 16 MiB */

    kira_luks_keyslot_t valid;
    memset(&valid, 0, sizeof(valid));
    valid.id = 0U;
    valid.area_offset = 32768ULL; /* Immediately after primary + secondary 16 KiB headers */
    valid.area_size = 262144ULL;  /* 256 KiB */
    valid.key_size = 64U;
    valid.kdf_iterations = 100000U;
    valid.salt_len = 32U;
    fill_test_salt(valid.salt, 0x91U);

    CHECK(kira_luks_validate_keyslot(&valid, hdr_size, dev_size) == KIRA_LUKS_OK,
          "accept valid keyslot within device bounds");
    CHECK(kira_luks_validate_keyslot(NULL, hdr_size, dev_size) == KIRA_LUKS_ERR_ARGS,
          "reject NULL keyslot");
    CHECK(kira_luks_validate_keyslot(&valid, 12345ULL, dev_size) == KIRA_LUKS_ERR_HDR_SIZE,
          "reject invalid hdr_size in keyslot validation");

    /* Zero iterations */
    kira_luks_keyslot_t bad = valid;
    bad.kdf_iterations = 0U;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_ITERATIONS,
          "reject keyslot with zero KDF iterations");

    /* Zero key length & oversized key length */
    bad = valid;
    bad.key_size = 0U;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEY_SIZE,
          "reject keyslot with zero key_size");
    bad.key_size = KIRA_LUKS2_MAX_KEY_SIZE + 1U;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEY_SIZE,
          "reject keyslot with oversized key_size");

    /* Zero salt length, oversized salt length, all-zero salt */
    bad = valid;
    bad.salt_len = 0U;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_SALT,
          "reject keyslot with zero salt_len");
    bad.salt_len = KIRA_LUKS2_SALT_SIZE + 1U;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_SALT,
          "reject keyslot with oversized salt_len");
    bad = valid;
    memset(bad.salt, 0, sizeof(bad.salt));
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_SALT,
          "reject keyslot with all-zero salt bytes");

    /* Keyslot overlapping header area (offset < 2 * hdr_size) */
    bad = valid;
    bad.area_offset = hdr_size; /* overlaps secondary header */
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject keyslot overlapping secondary header area");

    /* Zero area_size or area_size < key_size */
    bad = valid;
    bad.area_size = 0ULL;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject keyslot with zero area_size");
    bad.area_size = 32ULL; /* smaller than key_size=64 */
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject keyslot with area_size < key_size");

    /* Integer overflow in area_offset + area_size */
    bad = valid;
    bad.area_offset = UINT64_MAX - 4095ULL;
    bad.area_size = 8192ULL;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, UINT64_MAX) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject overflowed keyslot area (offset + size wraps uint64)");

    bad = valid;
    bad.area_offset = 65536ULL;
    bad.area_size = UINT64_MAX;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, UINT64_MAX) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject overflowed keyslot area (size == UINT64_MAX)");

    /* Exceeds device_size */
    bad = valid;
    bad.area_offset = dev_size - 4096ULL;
    bad.area_size = 8192ULL;
    CHECK(kira_luks_validate_keyslot(&bad, hdr_size, dev_size) == KIRA_LUKS_ERR_KEYSLOT_BOUNDS,
          "reject keyslot extending past device_size");
}

/* -------------------------------------------------------------------------- */
/* Test 8: PBKDF2-HMAC-SHA256 Known-Answer Vectors & Parameter Rejection      */
/* -------------------------------------------------------------------------- */
static void test_pbkdf2_sha256(void) {
    uint8_t dk[32];
    char hex[65];

    /* RFC 6070 / PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1, dkLen=32 */
    int rc = kira_luks_pbkdf2_sha256((const uint8_t *)"password", 8U,
                                     (const uint8_t *)"salt", 4U,
                                     1U, dk, sizeof(dk));
    CHECK(rc == KIRA_LUKS_OK, "PBKDF2-HMAC-SHA256 c=1 succeeds");
    digest_to_hex(dk, hex);
    CHECK(strcmp(hex, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") == 0,
          "PBKDF2-HMAC-SHA256 c=1 vector matches");

    /* PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=2, dkLen=32 */
    rc = kira_luks_pbkdf2_sha256((const uint8_t *)"password", 8U,
                                 (const uint8_t *)"salt", 4U,
                                 2U, dk, sizeof(dk));
    CHECK(rc == KIRA_LUKS_OK, "PBKDF2-HMAC-SHA256 c=2 succeeds");
    digest_to_hex(dk, hex);
    CHECK(strcmp(hex, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43") == 0,
          "PBKDF2-HMAC-SHA256 c=2 vector matches");

    /* Parameter rejection */
    uint8_t zero_salt[16] = { 0 };
    CHECK(kira_luks_pbkdf2_sha256(NULL, 8U, (const uint8_t *)"salt", 4U, 1U, dk, 32U) == KIRA_LUKS_ERR_ARGS,
          "PBKDF2 rejects NULL passphrase");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 0U, (const uint8_t *)"salt", 4U, 1U, dk, 32U) == KIRA_LUKS_ERR_ARGS,
          "PBKDF2 rejects empty passphrase");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, NULL, 4U, 1U, dk, 32U) == KIRA_LUKS_ERR_SALT,
          "PBKDF2 rejects NULL salt");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, (const uint8_t *)"salt", 0U, 1U, dk, 32U) == KIRA_LUKS_ERR_SALT,
          "PBKDF2 rejects zero-length salt");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, zero_salt, sizeof(zero_salt), 1U, dk, 32U) == KIRA_LUKS_ERR_SALT,
          "PBKDF2 rejects all-zero salt");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, (const uint8_t *)"salt", 4U, 0U, dk, 32U) == KIRA_LUKS_ERR_ITERATIONS,
          "PBKDF2 rejects zero iterations");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, (const uint8_t *)"salt", 4U, 1U, dk, 0U) == KIRA_LUKS_ERR_KEY_SIZE,
          "PBKDF2 rejects zero key_len");
    CHECK(kira_luks_pbkdf2_sha256((const uint8_t *)"pw", 2U, (const uint8_t *)"salt", 4U, 1U, dk, KIRA_LUKS2_MAX_KEY_SIZE + 1U) == KIRA_LUKS_ERR_KEY_SIZE,
          "PBKDF2 rejects oversized key_len");

    kira_luks_memzero(dk, sizeof(dk));
}

/* -------------------------------------------------------------------------- */
/* Test 9: Ephemeral Swap Cipher Gate & Unauthenticated S4 Block (N22 Part 2) */
/* -------------------------------------------------------------------------- */
static void test_ephemeral_swap_gate_and_key_wipe(void) {
    /* Valid ephemeral swap configuration */
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 256U, 0) == 0,
          "accept aes-xts-plain64 with 256-bit key and S4 blocked");

    /* Reject NULL, empty, and non-matching cipher strings */
    CHECK(kira_luks_validate_ephemeral_swap(NULL, 256U, 0) == -1,
          "reject NULL cipher");
    CHECK(kira_luks_validate_ephemeral_swap("", 256U, 0) == -1,
          "reject empty cipher");
    CHECK(kira_luks_validate_ephemeral_swap("aes-cbc-essiv:sha256", 256U, 0) == -1,
          "reject aes-cbc-essiv:sha256 cipher");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain", 256U, 0) == -1,
          "reject truncated aes-xts-plain cipher");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64 ", 256U, 0) == -1,
          "reject cipher with trailing whitespace");
    CHECK(kira_luks_validate_ephemeral_swap("AES-XTS-PLAIN64", 256U, 0) == -1,
          "reject uppercase cipher mismatch");

    /* Reject key sizes other than 256 bits */
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 0U, 0) == -1,
          "reject 0-bit ephemeral swap key");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 128U, 0) == -1,
          "reject 128-bit ephemeral swap key");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 192U, 0) == -1,
          "reject 192-bit ephemeral swap key");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 512U, 0) == -1,
          "reject 512-bit ephemeral swap key");

    /* Strictly block unauthenticated S4 hibernation (any non-zero value) */
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 256U, 1) == -1,
          "reject unauthenticated S4 hibernation (allow_unauth_s4=1)");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 256U, -1) == -1,
          "reject unauthenticated S4 hibernation (allow_unauth_s4=-1)");
    CHECK(kira_luks_validate_ephemeral_swap("aes-xts-plain64", 256U, 42) == -1,
          "reject unauthenticated S4 hibernation (allow_unauth_s4=42)");

    /* Ephemeral key wipe: NULL and zero-length safe no-ops */
    unsigned char key[32];
    for (size_t i = 0U; i < sizeof(key); i++) {
        key[i] = (unsigned char)(0x5AU ^ (unsigned char)i);
    }
    kira_luks_wipe_ephemeral_key(NULL, sizeof(key));
    kira_luks_wipe_ephemeral_key(key, 0U);
    CHECK(key[0] == 0x5AU && key[31] == (unsigned char)(0x5AU ^ 31U),
          "wipe with len=0 leaves ephemeral key untouched");

    /* Partial wipe zeroes only requested prefix */
    kira_luks_wipe_ephemeral_key(key, 16U);
    volatile const unsigned char *vp = key;
    unsigned char head_acc = 0U;
    for (size_t i = 0U; i < 16U; i++) {
        head_acc |= vp[i];
    }
    CHECK(head_acc == 0U, "partial wipe zeroes first 16 bytes under -O2");
    CHECK(vp[16] == (unsigned char)(0x5AU ^ 16U) && vp[31] == (unsigned char)(0x5AU ^ 31U),
          "partial wipe preserves bytes past len");

    /* Full 32-byte ephemeral key wipe */
    kira_luks_wipe_ephemeral_key(key, sizeof(key));
    unsigned char full_acc = 0U;
    for (size_t i = 0U; i < sizeof(key); i++) {
        full_acc |= vp[i];
    }
    CHECK(full_acc == 0U, "full wipe zeroes entire 32-byte ephemeral key under -O2");
}

int main(void) {
    test_sha256_vectors();
    test_primary_binary_header_roundtrip();
    test_full_header_area_with_json();
    test_secondary_and_pair_inspection();
    test_reject_corrupted_and_invalid_headers();
    test_memzero_volatile();
    test_keyslot_bounds_and_kdf_hardening();
    test_pbkdf2_sha256();
    test_ephemeral_swap_gate_and_key_wipe();

    printf("KiraOS LUKS2 Inspector tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
