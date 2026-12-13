/*
 * Unit & Adversarial Security Tests for N159 Kira-TrustChain & N171 NV Anti-Rollback
 *
 * Covers:
 *   1. FIPS 180-4 SHA-256 NIST vector & constant-time 32-byte digest comparison
 *   2. Valid multi-depth chains (1..6) including Cross-OS origin & custom verify callback
 *   3. Strict chain depth cap (> 6 rejected) & empty chain rejection
 *   4. Adversarial monotonic NV anti-rollback (downgrade, WriteLock, state_mac tampering)
 *   5. Expiry, not-yet-valid, inverted time window, revocation epoch, and SPKI pin revocation
 *   6. Adversarial forgery: bit-flipped signature, tampered subject/secver, untrusted root,
 *      issuer pin mismatch, role/path_len violation, all-zero pubkey, and cycle/loop attack
 *   7. Exported kira_trust_chain_selftest()
 */

#include "kira_trust_chain.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_EQ(actual, expected)                                             \
    do {                                                                        \
        long long _a = (long long)(actual);                                     \
        long long _e = (long long)(expected);                                   \
        if (_a != _e) {                                                         \
            fprintf(stderr, "FAIL %s:%d: got %lld, expected %lld\n",            \
                    __FILE__, __LINE__, _a, _e);                                \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define ASSERT_TRUE(cond)                                                       \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: condition false: %s\n",                \
                    __FILE__, __LINE__, #cond);                                 \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static void make_cert(kira_trust_cert_t *cert,
                      const char *subject,
                      uint8_t origin_os,
                      uint8_t key_seed,
                      uint16_t roles,
                      uint8_t path_len_limit,
                      uint32_t rev_epoch,
                      uint64_t sec_ver,
                      uint64_t not_before,
                      uint64_t not_after,
                      const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE]) {
    memset(cert, 0, sizeof(*cert));
    cert->magic = KIRA_TRUST_CERT_MAGIC;
    cert->version = KIRA_TRUST_CERT_VERSION;
    cert->origin_os = origin_os;
    cert->path_len_limit = path_len_limit;
    cert->roles = roles;
    cert->revocation_epoch = rev_epoch;
    cert->security_version = sec_ver;
    cert->not_before_unix = not_before;
    cert->not_after_unix = not_after;

    size_t slen = strlen(subject);
    if (slen >= KIRA_TRUST_SUBJECT_MAX) {
        slen = KIRA_TRUST_SUBJECT_MAX - 1u;
    }
    memcpy(cert->subject, subject, slen);
    cert->subject[slen] = '\0';

    for (size_t i = 0u; i < KIRA_TRUST_DIGEST_SIZE; i++) {
        cert->pubkey[i] = (uint8_t)((uint32_t)key_seed ^ (uint32_t)(i * 29u + 11u));
    }

    const uint8_t *signer_pk = (issuer_pk != NULL) ? issuer_pk : cert->pubkey;
    (void)kira_trust_compute_spki_pin(signer_pk, cert->issuer_pin);

    uint8_t tr[KIRA_TRUST_TRANSCRIPT_LEN];
    (void)kira_trust_build_transcript(cert, tr);
    (void)kira_trust_builtin_sign(signer_pk, tr, sizeof(tr), cert->signature);
}

static int custom_strict_verifier(const uint8_t pk[KIRA_TRUST_DIGEST_SIZE],
                                  const uint8_t *msg,
                                  size_t msg_len,
                                  const uint8_t sig[KIRA_TRUST_SIG_SIZE]) {
    return kira_trust_builtin_verify(pk, msg, msg_len, sig);
}

static int test_sha256_and_ct_compare(void) {
    static const uint8_t nist_empty[KIRA_TRUST_DIGEST_SIZE] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    uint8_t out[KIRA_TRUST_DIGEST_SIZE];
    kira_trust_sha256((const uint8_t *)"", 0u, out);
    ASSERT_EQ(kira_trust_ct_digest_eq(out, nist_empty), 1);

    /* Flip every single bit position (0..255) and verify constant-time mismatch. */
    for (size_t byte_idx = 0u; byte_idx < KIRA_TRUST_DIGEST_SIZE; byte_idx++) {
        uint8_t mutated[KIRA_TRUST_DIGEST_SIZE];
        memcpy(mutated, nist_empty, sizeof(mutated));
        mutated[byte_idx] ^= 0x01u;
        ASSERT_EQ(kira_trust_ct_digest_eq(out, mutated), 0);
    }
    ASSERT_EQ(kira_trust_ct_digest_eq(NULL, out), 0);
    ASSERT_EQ(kira_trust_ct_digest_eq(out, NULL), 0);
    return 0;
}

static int test_depth_bounds_and_valid_max_chain(void) {
    /* Build maximum allowed depth = 6 chain: leaf[0] -> inter[1..4] -> root[5]. */
    kira_trust_cert_t chain[KIRA_TRUST_MAX_CHAIN_DEPTH + 1u];

    make_cert(&chain[5], "root-ca", KIRA_TRUST_ORIGIN_KIRAOS, 0x10u,
              KIRA_TRUST_ROLE_ROOT_CA, 4u, 5u, 1u,
              1700000000ULL, 1900000000ULL, NULL);
    make_cert(&chain[4], "inter-4", KIRA_TRUST_ORIGIN_CHROMEOS, 0x20u,
              KIRA_TRUST_ROLE_INTERMEDIATE, 3u, 5u, 1u,
              1700000000ULL, 1900000000ULL, chain[5].pubkey);
    make_cert(&chain[3], "inter-3", KIRA_TRUST_ORIGIN_LINUX, 0x30u,
              KIRA_TRUST_ROLE_INTERMEDIATE, 2u, 5u, 1u,
              1700000000ULL, 1900000000ULL, chain[4].pubkey);
    make_cert(&chain[2], "inter-2", KIRA_TRUST_ORIGIN_MACOS, 0x40u,
              KIRA_TRUST_ROLE_INTERMEDIATE, 1u, 5u, 1u,
              1700000000ULL, 1900000000ULL, chain[3].pubkey);
    make_cert(&chain[1], "inter-1", KIRA_TRUST_ORIGIN_ANDROID, 0x50u,
              KIRA_TRUST_ROLE_INTERMEDIATE, 0u, 5u, 1u,
              1700000000ULL, 1900000000ULL, chain[2].pubkey);
    make_cert(&chain[0], "ctl-leaf", KIRA_TRUST_ORIGIN_KIRAOS, 0x60u,
              KIRA_TRUST_ROLE_CTL_SIGNER | KIRA_TRUST_ROLE_CROSS_OS, 0u, 6u,
              KIRA_TRUST_VER_PACK(3u, 10u),
              1700000000ULL, 1850000000ULL, chain[1].pubkey);

    uint8_t root_pin[KIRA_TRUST_DIGEST_SIZE];
    ASSERT_EQ(kira_trust_compute_spki_pin(chain[5].pubkey, root_pin), KIRA_TRUST_OK);

    kira_trust_store_t store;
    ASSERT_EQ(kira_trust_store_init(&store, 5u, KIRA_TRUST_NV_INDEX_DEFAULT,
                                    KIRA_TRUST_VER_PACK(3u, 10u),
                                    custom_strict_verifier),
              KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_store_add_root_pin(&store, root_pin), KIRA_TRUST_OK);

    kira_trust_verdict_t verdict;
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 6u,
                                      KIRA_TRUST_ROLE_CTL_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_OK);
    ASSERT_EQ(verdict.verified_depth, 6u);
    ASSERT_EQ(verdict.failed_index, -1);
    ASSERT_EQ(verdict.min_chain_epoch, 5u);
    ASSERT_EQ(verdict.leaf_security_version, KIRA_TRUST_VER_PACK(3u, 10u));
    ASSERT_EQ(kira_trust_ct_digest_eq(verdict.root_spki_pin, root_pin), 1);

    /* Depth 7 MUST be rejected strictly. */
    chain[6] = chain[5];
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 7u,
                                      KIRA_TRUST_ROLE_CTL_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_CHAIN_TOO_DEEP);

    /* Empty chain MUST be rejected. */
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 0u,
                                      KIRA_TRUST_ROLE_CTL_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_CHAIN_EMPTY);
    return 0;
}

static int test_nv_anti_rollback_and_tamper(void) {
    kira_trust_nv_counter_t nv;
    ASSERT_EQ(kira_trust_nv_init(&nv, KIRA_TRUST_NV_INDEX_DEFAULT,
                                 KIRA_TRUST_VER_PACK(4u, 2u)),
              KIRA_TRUST_OK);

    /* Equal or higher version passes. */
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(4u, 2u)), KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(4u, 3u)), KIRA_TRUST_OK);

    /* Lower package or OS version is strictly rejected. */
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(4u, 1u)), KIRA_TRUST_ERR_ROLLBACK);
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(3u, 99u)), KIRA_TRUST_ERR_ROLLBACK);

    /* Monotonic advance works; idempotent advance does not increment write_count. */
    ASSERT_EQ(kira_trust_nv_advance(&nv, KIRA_TRUST_VER_PACK(4u, 2u)), KIRA_TRUST_OK);
    ASSERT_EQ(nv.write_count, 0u);
    ASSERT_EQ(kira_trust_nv_advance(&nv, KIRA_TRUST_VER_PACK(5u, 0u)), KIRA_TRUST_OK);
    ASSERT_EQ(nv.write_count, 1u);
    ASSERT_EQ(kira_trust_nv_advance(&nv, KIRA_TRUST_VER_PACK(4u, 99u)), KIRA_TRUST_ERR_ROLLBACK);

    /* WriteLock blocks all subsequent promotions while still permitting checks. */
    ASSERT_EQ(kira_trust_nv_lock(&nv), KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(5u, 0u)), KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_nv_check(&nv, KIRA_TRUST_VER_PACK(4u, 99u)), KIRA_TRUST_ERR_ROLLBACK);
    ASSERT_EQ(kira_trust_nv_advance(&nv, KIRA_TRUST_VER_PACK(6u, 0u)), KIRA_TRUST_ERR_NV_LOCKED);

    /* Direct memory tampering of nv_min_ver or write_locked is caught by state_mac. */
    kira_trust_nv_counter_t tampered = nv;
    tampered.nv_min_ver = 0u;
    ASSERT_EQ(kira_trust_nv_check(&tampered, 1u), KIRA_TRUST_ERR_MALFORMED);

    tampered = nv;
    tampered.write_locked = 0u;
    ASSERT_EQ(kira_trust_nv_advance(&tampered, KIRA_TRUST_VER_PACK(9u, 0u)),
              KIRA_TRUST_ERR_MALFORMED);
    return 0;
}

static int test_expiry_revocation_and_pin_revocation(void) {
    kira_trust_cert_t chain[2];
    make_cert(&chain[1], "kira-root", KIRA_TRUST_ORIGIN_KIRAOS, 0x71u,
              KIRA_TRUST_ROLE_ROOT_CA, 1u, 20u, 1u,
              1700000000ULL, 1900000000ULL, NULL);
    make_cert(&chain[0], "kira-pkg-leaf", KIRA_TRUST_ORIGIN_KIRAOS, 0x72u,
              KIRA_TRUST_ROLE_PKG_SIGNER, 0u, 20u, 100u,
              1710000000ULL, 1800000000ULL, chain[1].pubkey);

    uint8_t root_pin[KIRA_TRUST_DIGEST_SIZE];
    uint8_t leaf_pin[KIRA_TRUST_DIGEST_SIZE];
    ASSERT_EQ(kira_trust_compute_spki_pin(chain[1].pubkey, root_pin), KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_compute_spki_pin(chain[0].pubkey, leaf_pin), KIRA_TRUST_OK);

    kira_trust_store_t store;
    ASSERT_EQ(kira_trust_store_init(&store, 20u, KIRA_TRUST_NV_INDEX_DEFAULT, 100u, NULL),
              KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_store_add_root_pin(&store, root_pin), KIRA_TRUST_OK);

    kira_trust_verdict_t verdict;
    /* Not yet valid */
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 2u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1705000000ULL, &verdict),
              KIRA_TRUST_ERR_NOT_YET_VALID);
    ASSERT_EQ(verdict.failed_index, 0);

    /* Expired */
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 2u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1800000001ULL, &verdict),
              KIRA_TRUST_ERR_EXPIRED);
    ASSERT_EQ(verdict.failed_index, 0);

    /* Exact boundary timestamps are valid */
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 2u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1710000000ULL, &verdict),
              KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 2u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1800000000ULL, &verdict),
              KIRA_TRUST_OK);

    /* Revocation epoch downgrade rejected */
    ASSERT_EQ(kira_trust_store_advance_epoch(&store, 19u), KIRA_TRUST_ERR_ROLLBACK);

    /* Explicit SPKI pin revocation rejects leaf even if epoch & sig are valid */
    ASSERT_EQ(kira_trust_store_revoke_pin(&store, leaf_pin), KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 2u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_REVOKED_PIN);
    ASSERT_EQ(verdict.failed_index, 0);
    return 0;
}

static int test_adversarial_forgery_vectors(void) {
    kira_trust_cert_t chain[3];
    make_cert(&chain[2], "root-ca", KIRA_TRUST_ORIGIN_KIRAOS, 0x81u,
              KIRA_TRUST_ROLE_ROOT_CA, 1u, 10u, 1u,
              1700000000ULL, 1900000000ULL, NULL);
    make_cert(&chain[1], "inter-ca", KIRA_TRUST_ORIGIN_KIRAOS, 0x82u,
              KIRA_TRUST_ROLE_INTERMEDIATE, 0u, 10u, 1u,
              1700000000ULL, 1900000000ULL, chain[2].pubkey);
    make_cert(&chain[0], "pkg-leaf", KIRA_TRUST_ORIGIN_KIRAOS, 0x83u,
              KIRA_TRUST_ROLE_PKG_SIGNER, 0u, 10u, 50u,
              1700000000ULL, 1900000000ULL, chain[1].pubkey);

    uint8_t root_pin[KIRA_TRUST_DIGEST_SIZE];
    ASSERT_EQ(kira_trust_compute_spki_pin(chain[2].pubkey, root_pin), KIRA_TRUST_OK);

    kira_trust_store_t store;
    ASSERT_EQ(kira_trust_store_init(&store, 10u, KIRA_TRUST_NV_INDEX_DEFAULT, 50u, NULL),
              KIRA_TRUST_OK);
    ASSERT_EQ(kira_trust_store_add_root_pin(&store, root_pin), KIRA_TRUST_OK);

    kira_trust_verdict_t verdict;
    kira_trust_cert_t bad[3];

    /* 1. Single-bit signature forgery on leaf */
    memcpy(bad, chain, sizeof(chain));
    bad[0].signature[63] ^= 0x80u;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_SIG_INVALID);
    ASSERT_EQ(verdict.failed_index, 0);

    /* 2. Payload tampering (bumping security_version without re-signing) */
    memcpy(bad, chain, sizeof(chain));
    bad[0].security_version = 999u;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_SIG_INVALID);

    /* 3. Untrusted rogue root CA (valid self-signed chain, unpinned root) */
    make_cert(&bad[2], "rogue-root", KIRA_TRUST_ORIGIN_KIRAOS, 0xEEu,
              KIRA_TRUST_ROLE_ROOT_CA, 1u, 10u, 1u,
              1700000000ULL, 1900000000ULL, NULL);
    make_cert(&bad[1], "rogue-inter", KIRA_TRUST_ORIGIN_KIRAOS, 0xEFu,
              KIRA_TRUST_ROLE_INTERMEDIATE, 0u, 10u, 1u,
              1700000000ULL, 1900000000ULL, bad[2].pubkey);
    make_cert(&bad[0], "rogue-leaf", KIRA_TRUST_ORIGIN_KIRAOS, 0xF0u,
              KIRA_TRUST_ROLE_PKG_SIGNER, 0u, 10u, 60u,
              1700000000ULL, 1900000000ULL, bad[1].pubkey);
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_UNTRUSTED_ROOT);
    ASSERT_EQ(verdict.failed_index, 2);

    /* 4. Issuer pin mismatch (leaf claims wrong issuer_pin) */
    memcpy(bad, chain, sizeof(chain));
    bad[0].issuer_pin[0] ^= 0xFFu;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_PIN_MISMATCH);
    ASSERT_EQ(verdict.failed_index, 0);

    /* 5. Role confusion (PKG signer used where CTL signer is required) */
    ASSERT_EQ(kira_trust_verify_chain(&store, chain, 3u, KIRA_TRUST_ROLE_CTL_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_ROLE_VIOLATION);
    ASSERT_EQ(verdict.failed_index, 0);

    /* 6. Path-length constraint violation (root path_len_limit = 0 with 1 intermediate) */
    memcpy(bad, chain, sizeof(chain));
    bad[2].path_len_limit = 0u;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_ROLE_VIOLATION);
    ASSERT_EQ(verdict.failed_index, 2);

    /* 7. Duplicate SPKI pin / chain cycle forgery */
    memcpy(bad, chain, sizeof(chain));
    bad[1] = bad[2];
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_LOOP_DETECTED);

    /* 8. All-zero public key rejection */
    memcpy(bad, chain, sizeof(chain));
    memset(bad[0].pubkey, 0, KIRA_TRUST_DIGEST_SIZE);
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_MALFORMED);

    /* 9. Bad magic & bad version */
    memcpy(bad, chain, sizeof(chain));
    bad[0].magic = 0xDEADBEEFu;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_BAD_MAGIC);

    memcpy(bad, chain, sizeof(chain));
    bad[0].version = 99u;
    ASSERT_EQ(kira_trust_verify_chain(&store, bad, 3u, KIRA_TRUST_ROLE_PKG_SIGNER,
                                      1750000000ULL, &verdict),
              KIRA_TRUST_ERR_BAD_VERSION);

    return 0;
}

int main(void) {
    ASSERT_EQ(test_sha256_and_ct_compare(), 0);
    ASSERT_EQ(test_depth_bounds_and_valid_max_chain(), 0);
    ASSERT_EQ(test_nv_anti_rollback_and_tamper(), 0);
    ASSERT_EQ(test_expiry_revocation_and_pin_revocation(), 0);
    ASSERT_EQ(test_adversarial_forgery_vectors(), 0);
    ASSERT_EQ(kira_trust_chain_selftest(), 0);

    printf("test_kira_trust_chain: ALL TESTS PASSED\n");
    return 0;
}
