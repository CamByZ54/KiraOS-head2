#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_prov_gate.h"

/*
 * Standalone unit test suite for N145 Kira-ProvGate.
 * Compile:
 *   gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Iinclude \
 *       tests/unit/test_kira_prov_gate.c src/pkg/kira_prov_gate.c \
 *       src/common/kira_crypto.c src/common/kira_ed25519.c -o build/test_kira_prov_gate
 */

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_failed++;                                                       \
        }                                                                     \
    } while (0)

static void make_signed_profile(const uint8_t seed[KIRA_ED25519_SEED_SIZE],
                                const uint8_t pk[KIRA_PROV_PK_LEN],
                                kira_prov_profile_t *prof,
                                uint8_t out_raw[KIRA_PROV_PROFILE_WIRE_SIZE]) {
    uint8_t msg[KIRA_PROV_PROFILE_TRANSCRIPT_LEN];
    int rc = kira_prov_profile_build_transcript(prof, msg);
    CHECK(rc == KIRA_PROV_OK, "build profile transcript");
    kira_ed25519_sign(seed, pk, msg, sizeof(msg), prof->ed25519_sig);
    rc = kira_prov_profile_encode(prof, out_raw);
    CHECK(rc == KIRA_PROV_OK, "encode signed profile");
}

static void init_base_profile(kira_prov_profile_t *prof,
                              const uint8_t cdhash[KIRA_PROV_SHA256_LEN]) {
    memset(prof, 0, sizeof(*prof));
    prof->magic            = KIRA_PROV_PROFILE_MAGIC;
    prof->version          = KIRA_PROV_GATE_VERSION;
    prof->trust_state      = (uint8_t)KIRA_PROV_PKG_VERIFIED;
    prof->flags            = (uint16_t)(KIRA_PROV_FLAG_HARDENED_RUNTIME |
                                        KIRA_PROV_FLAG_LIBRARY_VALIDATION);
    prof->policy_epoch     = 10u;
    prof->origin_id        = 1001u;
    prof->not_before_unix  = 1700000000ULL;
    prof->expires_unix     = 1900000000ULL;
    prof->entitlement_mask = KIRA_ENT_APP_SANDBOX | KIRA_ENT_NETWORK_CLIENT |
                             KIRA_ENT_HARDENED_RUNTIME;
    memcpy(prof->team_id, "TEAM1234AB", 10u);
    memcpy(prof->bundle_id, "org.kiraos.sample.app", 21u);
    memcpy(prof->cdhash_sha256, cdhash, KIRA_PROV_SHA256_LEN);
}

int main(void) {
    uint8_t pkg_seed[KIRA_ED25519_SEED_SIZE];
    uint8_t pkg_pk[KIRA_PROV_PK_LEN];
    uint8_t dev_seed[KIRA_ED25519_SEED_SIZE];
    uint8_t dev_pk[KIRA_PROV_PK_LEN];
    uint8_t sys_seed[KIRA_ED25519_SEED_SIZE];
    uint8_t sys_pk[KIRA_PROV_PK_LEN];

    for (size_t i = 0u; i < KIRA_ED25519_SEED_SIZE; i++) {
        pkg_seed[i] = (uint8_t)(0x11u + i);
        dev_seed[i] = (uint8_t)(0x44u + i);
        sys_seed[i] = (uint8_t)(0x77u + i);
    }
    kira_ed25519_derive_public(pkg_seed, pkg_pk);
    kira_ed25519_derive_public(dev_seed, dev_pk);
    kira_ed25519_derive_public(sys_seed, sys_pk);

    kira_prov_policy_t pol;
    kira_prov_policy_init_strict(&pol);
    pol.min_policy_epoch = 5u;
    memcpy(pol.pkg_root_pk, pkg_pk, KIRA_PROV_PK_LEN);
    memcpy(pol.dev_local_pk, dev_pk, KIRA_PROV_PK_LEN);
    memcpy(pol.sys_root_pk, sys_pk, KIRA_PROV_PK_LEN);

    static const uint8_t k_cd_blob[24] = "KiraOS-MachO-CodeDir-v1";
    uint8_t cdhash[KIRA_PROV_SHA256_LEN];
    CHECK(kira_prov_compute_cdhash(k_cd_blob, sizeof(k_cd_blob), cdhash) == KIRA_PROV_OK,
          "compute SHA-256 CDHash");

    /* ---- 1. Valid profile acceptance ---- */
    kira_prov_profile_t prof;
    uint8_t raw[KIRA_PROV_PROFILE_WIRE_SIZE];
    init_base_profile(&prof, cdhash);
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);

    kira_prov_verdict_t v = kira_prov_gate_verify_profile(raw, sizeof(raw),
                                                          cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_OK, "valid PKG_VERIFIED profile accepted");
    CHECK(v.origin_id == 1001u, "valid profile preserves origin_id");
    CHECK(v.state == (uint8_t)KIRA_PROV_PKG_VERIFIED, "valid profile preserves trust_state");
    CHECK(v.denied_entitlements == 0ULL, "valid profile has zero denied entitlements");

    /* Exact not_before boundary is inclusive */
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1700000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_OK, "not_before inclusive boundary accepted");

    /* ---- 2. Expired & not-yet-valid profile rejection ---- */
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1900000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_EXPIRED, "exact expiry timestamp rejected");

    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1950000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_EXPIRED, "past expiry timestamp rejected");

    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1699999999ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_NOT_YET_VALID, "before not_before timestamp rejected");

    /* ---- 3. Tampered CDHash & tampered signature rejection ---- */
    uint8_t bad_cdhash[KIRA_PROV_SHA256_LEN];
    memcpy(bad_cdhash, cdhash, sizeof(bad_cdhash));
    bad_cdhash[31] ^= 0x80u;
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), bad_cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_CDHASH_MISMATCH, "1-bit tampered CDHash rejected");

    uint8_t bad_sig_raw[KIRA_PROV_PROFILE_WIRE_SIZE];
    memcpy(bad_sig_raw, raw, sizeof(raw));
    bad_sig_raw[KIRA_PROV_PROFILE_WIRE_SIZE - 1u] ^= 0x01u;
    v = kira_prov_gate_verify_profile(bad_sig_raw, sizeof(bad_sig_raw),
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_SIG_INVALID, "1-bit tampered Ed25519 signature rejected");

    /* ---- 4. Forbidden SIP entitlement denial ---- */
    uint64_t mapped_bit = 0ULL;
    CHECK(kira_prov_entitlement_from_key("get-task-allow", &mapped_bit) == KIRA_PROV_OK &&
          mapped_bit == KIRA_ENT_GET_TASK_ALLOW, "map get-task-allow");
    CHECK(kira_prov_entitlement_from_key("cs.allow-unsigned-executable-memory", &mapped_bit) == KIRA_PROV_OK &&
          mapped_bit == KIRA_ENT_CS_ALLOW_UNSIGNED_EXEC_MEM, "map cs.allow-unsigned-executable-memory");
    CHECK(kira_prov_entitlement_from_key("private.security.no-sandbox", &mapped_bit) == KIRA_PROV_OK &&
          mapped_bit == KIRA_ENT_PRIVATE_NO_SANDBOX, "map private.security.no-sandbox");

    const uint64_t sip_cases[3] = {
        KIRA_ENT_GET_TASK_ALLOW,
        KIRA_ENT_CS_ALLOW_UNSIGNED_EXEC_MEM,
        KIRA_ENT_PRIVATE_NO_SANDBOX
    };
    for (size_t i = 0u; i < 3u; i++) {
        init_base_profile(&prof, cdhash);
        prof.entitlement_mask |= sip_cases[i];
        make_signed_profile(pkg_seed, pkg_pk, &prof, raw);
        v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
        CHECK(v.err_code == KIRA_PROV_ERR_SIP_ENTITLEMENT, "forbidden SIP entitlement denied");
        CHECK(v.denied_entitlements == sip_cases[i], "denied_entitlements pinpoints exact bit");
    }

    /* Unknown entitlement bit rejected fail-closed */
    init_base_profile(&prof, cdhash);
    prof.entitlement_mask |= (1ULL << 60);
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_SIP_ENTITLEMENT, "unknown entitlement bit denied fail-closed");
    CHECK(v.denied_entitlements == (1ULL << 60), "unknown bit reported in denied_entitlements");

    /* ---- 5. Trust state, DEV_LOCAL policy, and epoch rollback ---- */
    init_base_profile(&prof, cdhash);
    prof.policy_epoch = 4u;
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_EPOCH_ROLLBACK, "policy_epoch rollback rejected");

    init_base_profile(&prof, cdhash);
    prof.trust_state = (uint8_t)KIRA_PROV_REVOKED;
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_REVOKED, "REVOKED state denied");

    init_base_profile(&prof, cdhash);
    prof.trust_state = (uint8_t)KIRA_PROV_QUARANTINED;
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_QUARANTINED, "QUARANTINED state denied");

    init_base_profile(&prof, cdhash);
    prof.trust_state = (uint8_t)KIRA_PROV_DEV_LOCAL;
    prof.flags = (uint16_t)KIRA_PROV_FLAG_NONE;
    make_signed_profile(dev_seed, dev_pk, &prof, raw);
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_DEV_DISALLOWED, "DEV_LOCAL denied under strict policy");

    pol.allow_dev_local = 1u;
    pol.require_sandbox_for_dev = 1u;
    v = kira_prov_gate_verify_profile(raw, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_OK, "DEV_LOCAL accepted when explicitly allowed");
    CHECK((v.flags & (uint16_t)KIRA_PROV_FLAG_SANDBOX_REQ) != 0u,
          "DEV_LOCAL enforces KIRA_PROV_FLAG_SANDBOX_REQ");
    pol.allow_dev_local = 0u;

    /* ---- 6. Truncated & malformed input safety ---- */
    init_base_profile(&prof, cdhash);
    make_signed_profile(pkg_seed, pkg_pk, &prof, raw);

    v = kira_prov_gate_verify_profile(NULL, sizeof(raw), cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_INVALID_ARG, "NULL raw buffer safely rejected");

    v = kira_prov_gate_verify_profile(raw, 0u, cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_TRUNCATED, "0-byte buffer rejected as truncated");

    v = kira_prov_gate_verify_profile(raw, KIRA_PROV_PROFILE_WIRE_SIZE - 1u,
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_TRUNCATED, "215-byte buffer rejected as truncated");

    uint8_t oversized[KIRA_PROV_PROFILE_WIRE_SIZE + 1u];
    memcpy(oversized, raw, sizeof(raw));
    oversized[KIRA_PROV_PROFILE_WIRE_SIZE] = 0u;
    v = kira_prov_gate_verify_profile(oversized, sizeof(oversized),
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_MALFORMED, "oversized buffer rejected as malformed");

    uint8_t malformed[KIRA_PROV_PROFILE_WIRE_SIZE];
    memcpy(malformed, raw, sizeof(raw));
    malformed[0] ^= 0xFFu;
    v = kira_prov_gate_verify_profile(malformed, sizeof(malformed),
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_BAD_MAGIC, "bad magic rejected");

    memcpy(malformed, raw, sizeof(raw));
    malformed[4] = 99u;
    v = kira_prov_gate_verify_profile(malformed, sizeof(malformed),
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_BAD_VERSION, "bad version rejected");

    /* Non-zero byte after NUL in team_id padding */
    memcpy(malformed, raw, sizeof(raw));
    malformed[40u + 15u] = (uint8_t)'X';
    v = kira_prov_gate_verify_profile(malformed, sizeof(malformed),
                                      cdhash, 1800000000ULL, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_MALFORMED, "dirty padding after NUL rejected");

    /* ---- 7. RFC N145 112-byte xattr record tests ---- */
    kira_prov_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic        = KIRA_PROV_MAGIC;
    rec.version      = KIRA_PROV_GATE_VERSION;
    rec.state        = (uint8_t)KIRA_PROV_SEALED_SYS;
    rec.flags        = (uint16_t)KIRA_PROV_FLAG_NONE;
    rec.policy_epoch = 10u;
    rec.origin_id    = 55u;
    memcpy(rec.fsverity_sha256, cdhash, KIRA_PROV_SHA256_LEN);

    uint8_t rec_msg[KIRA_PROV_TRANSCRIPT_LEN];
    uint8_t rec_raw[KIRA_PROV_RECORD_SIZE];
    CHECK(kira_prov_record_build_transcript(&rec, cdhash, rec_msg) == KIRA_PROV_OK,
          "build 54B xattr transcript");
    kira_ed25519_sign(sys_seed, sys_pk, rec_msg, sizeof(rec_msg), rec.ed25519_sig);
    CHECK(kira_prov_record_encode(&rec, rec_raw) == KIRA_PROV_OK,
          "encode 112B xattr record");

    v = kira_prov_gate_eval_record(rec_raw, sizeof(rec_raw), cdhash, &pol);
    CHECK(v.err_code == KIRA_PROV_OK && v.origin_id == 55u, "valid 112B SEALED_SYS record accepted");

    v = kira_prov_gate_eval_record(rec_raw, sizeof(rec_raw), bad_cdhash, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_CDHASH_MISMATCH, "cross-file fs-verity digest replay rejected");

    v = kira_prov_gate_eval_record(rec_raw, KIRA_PROV_RECORD_SIZE - 1u, cdhash, &pol);
    CHECK(v.err_code == KIRA_PROV_ERR_TRUNCATED, "truncated 111B xattr record rejected");

    /* ---- 8. Built-in self-test ---- */
    CHECK(kira_prov_gate_selftest() == 0, "kira_prov_gate_selftest() == 0");

    kira_secure_zero(pkg_seed, sizeof(pkg_seed));
    kira_secure_zero(dev_seed, sizeof(dev_seed));
    kira_secure_zero(sys_seed, sizeof(sys_seed));

    printf("test_kira_prov_gate: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
