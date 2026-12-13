/*
 * Standalone unit tests for Kira-CredBroker zero-raw-secret scoped credential broker.
 */

#include "kira_keyseal.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/pkg/kira_keyseal.c"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_EQ(actual, expected, msg)                                             \
    do {                                                                            \
        long long _a = (long long)(actual);                                         \
        long long _e = (long long)(expected);                                       \
        if (_a == _e) {                                                             \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            fprintf(stderr, "FAIL: %s (got %lld, expected %lld)\n", (msg), _a, _e); \
        }                                                                           \
    } while (0)

#define CHECK_TRUE(cond, msg)                                                       \
    do {                                                                            \
        if (cond) {                                                                 \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            fprintf(stderr, "FAIL: %s\n", (msg));                                   \
        }                                                                           \
    } while (0)

static bool is_all_zero(const void *ptr, size_t len) {
    const uint8_t *p = (const uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool contains_bytes(const void *haystack, size_t hlen,
                           const void *needle, size_t nlen) {
    if (nlen == 0u || hlen < nlen) {
        return false;
    }
    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *n = (const uint8_t *)needle;
    for (size_t i = 0u; i <= hlen - nlen; ++i) {
        if (memcmp(h + i, n, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static void fill_bytes(uint8_t *dst, size_t len, uint8_t seed) {
    for (size_t i = 0u; i < len; ++i) {
        dst[i] = (uint8_t)(seed + (uint8_t)(i * 13u));
    }
}

static void test_selftests_and_init(void) {
    CHECK_EQ(kira_keyseal_selftest(), 0, "existing kira_keyseal_selftest passes");
    CHECK_EQ(kira_credbroker_selftest(), 0, "kira_credbroker_selftest passes");

    kira_credbroker_t broker;
    uint8_t master[32];
    fill_bytes(master, sizeof(master), 0x21u);

    CHECK_EQ(kira_credbroker_init(NULL, master, KIRA_KEK_TIER_TPM2_PCR, 100u),
             KIRA_CREDBROKER_ERR_INVALID, "init rejects NULL broker");
    CHECK_EQ(kira_credbroker_init(&broker, NULL, KIRA_KEK_TIER_TPM2_PCR, 100u),
             KIRA_CREDBROKER_ERR_INVALID, "init rejects NULL master_key");
    CHECK_EQ(kira_credbroker_init(&broker, master, KIRA_KEK_TIER_NONE, 100u),
             KIRA_CREDBROKER_ERR_INVALID, "init rejects KIRA_KEK_TIER_NONE");
    CHECK_EQ(kira_credbroker_init(&broker, master, KIRA_KEK_TIER_PASSPHRASE, 100u),
             KIRA_CREDBROKER_OK, "init succeeds with passphrase tier");
    CHECK_TRUE(!is_all_zero(broker.vault_key, sizeof(broker.vault_key)),
               "vault_key derived non-zero");
    CHECK_TRUE(memcmp(broker.vault_key, broker.handle_mac_key, 32u) != 0,
               "vault_key and handle_mac_key are domain-separated");

    kira_credbroker_destroy(&broker);
    CHECK_TRUE(is_all_zero(&broker, sizeof(broker)), "destroy zeroizes entire broker");
}

static void test_zero_raw_secret_and_assertions(void) {
    kira_credbroker_t broker;
    uint8_t master[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce1[KIRA_CREDBROKER_NONCE_LEN];
    uint8_t nonce2[KIRA_CREDBROKER_NONCE_LEN];
    fill_bytes(master, sizeof(master), 0x42u);
    fill_bytes(salt, sizeof(salt), 0x10u);
    fill_bytes(nonce1, sizeof(nonce1), 0xA0u);
    fill_bytes(nonce2, sizeof(nonce2), 0xB0u);

    const kira_cred_caller_t caller = { 1000u, 9001u, "org.kiraos.mail" };
    const char *secret = "TOP-SECRET-OAUTH-REFRESH-TOKEN-991827";
    const char *payload = "POST /oauth/token HTTP/2";
    kira_cred_handle_t handle;
    kira_cred_assertion_t a1;
    kira_cred_assertion_t a2;

    CHECK_EQ(kira_credbroker_init(&broker, master, KIRA_KEK_TIER_TPM2_PCR, 5000u),
             KIRA_CREDBROKER_OK, "init broker for assertion tests");
    CHECK_EQ(kira_credbroker_issue(&broker, &caller, "accounts.example.org",
                                   KIRA_CRED_SCOPE_SIGN | KIRA_CRED_SCOPE_AUTH,
                                   KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_FIDO2_HMAC,
                                   5000u, 10000u, salt,
                                   (const uint8_t *)secret, strlen(secret),
                                   &handle),
             KIRA_CREDBROKER_OK, "issue scoped handle");

    CHECK_TRUE(!contains_bytes(&handle, sizeof(handle), secret, strlen(secret)),
               "opaque handle never leaks raw secret");
    CHECK_TRUE(!contains_bytes(&broker.slots[handle.slot_index].sealed_secret,
                               sizeof(kira_keyseal_blob_t), secret, strlen(secret)),
               "sealed slot ciphertext never stores plaintext secret");

    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "accounts.example.org",
                                            &handle, KIRA_CRED_SCOPE_SIGN, false,
                                            5500u, nonce1,
                                            (const uint8_t *)payload, strlen(payload),
                                            &a1),
             KIRA_CREDBROKER_OK, "sign assertion with non-empty payload");
    CHECK_TRUE(!contains_bytes(&a1, sizeof(a1), secret, strlen(secret)),
               "signed assertion never leaks raw secret");
    CHECK_EQ(a1.nonce_seq, 1u, "first assertion has nonce_seq == 1");

    CHECK_EQ(kira_credbroker_verify_assertion(&broker, &caller, "accounts.example.org",
                                              &handle, 5600u,
                                              (const uint8_t *)payload, strlen(payload),
                                              &a1),
             KIRA_CREDBROKER_OK, "verify valid assertion");

    /* Empty payload support */
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "accounts.example.org",
                                            &handle, KIRA_CRED_SCOPE_AUTH, false,
                                            5700u, nonce2, NULL, 0u, &a2),
             KIRA_CREDBROKER_OK, "sign assertion with empty payload");
    CHECK_EQ(a2.nonce_seq, 2u, "second assertion increments nonce_seq == 2");
    CHECK_EQ(kira_credbroker_verify_assertion(&broker, &caller, "accounts.example.org",
                                              &handle, 5800u, NULL, 0u, &a2),
             KIRA_CREDBROKER_OK, "verify empty-payload assertion");

    /* Tampering checks */
    kira_cred_assertion_t tampered = a1;
    tampered.tag[0] ^= 0x01u;
    CHECK_EQ(kira_credbroker_verify_assertion(&broker, &caller, "accounts.example.org",
                                              &handle, 5800u,
                                              (const uint8_t *)payload, strlen(payload),
                                              &tampered),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "tampered assertion tag rejected");

    tampered = a1;
    tampered.nonce_seq += 1u;
    CHECK_EQ(kira_credbroker_verify_assertion(&broker, &caller, "accounts.example.org",
                                              &handle, 5800u,
                                              (const uint8_t *)payload, strlen(payload),
                                              &tampered),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "tampered nonce_seq rejected");

    const char *alt_payload = "POST /oauth/token HTTP/1";
    CHECK_EQ(kira_credbroker_verify_assertion(&broker, &caller, "accounts.example.org",
                                              &handle, 5800u,
                                              (const uint8_t *)alt_payload, strlen(alt_payload),
                                              &a1),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "mismatched payload rejected");

    kira_credbroker_destroy(&broker);
}

static void test_isolation_and_handle_forgery(void) {
    kira_credbroker_t broker;
    kira_credbroker_t other_broker;
    uint8_t master1[32], master2[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce[KIRA_CREDBROKER_NONCE_LEN];
    fill_bytes(master1, sizeof(master1), 0x11u);
    fill_bytes(master2, sizeof(master2), 0x99u);
    fill_bytes(salt, sizeof(salt), 0x33u);
    fill_bytes(nonce, sizeof(nonce), 0x55u);

    const kira_cred_caller_t owner     = { 1000u, 300u, "org.kiraos.vault" };
    const kira_cred_caller_t bad_uid   = { 1001u, 300u, "org.kiraos.vault" };
    const kira_cred_caller_t bad_pid   = { 1000u, 301u, "org.kiraos.vault" };
    const kira_cred_caller_t bad_app   = { 1000u, 300u, "org.evil.scraper" };
    const char *secret = "sspi-kerberos-session-key";
    const char *msg = "krb5-ap-req";

    kira_cred_handle_t handle;
    kira_cred_assertion_t assertion;

    CHECK_EQ(kira_credbroker_init(&broker, master1, KIRA_KEK_TIER_PASSPHRASE, 100u),
             KIRA_CREDBROKER_OK, "init primary broker");
    CHECK_EQ(kira_credbroker_init(&other_broker, master2, KIRA_KEK_TIER_PASSPHRASE, 100u),
             KIRA_CREDBROKER_OK, "init secondary broker");

    /* KEK tier gate */
    CHECK_EQ(kira_credbroker_issue(&broker, &owner, "corp.internal",
                                   KIRA_CRED_SCOPE_SSPI, KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_TPM2_PCR,
                                   100u, 5000u, salt,
                                   (const uint8_t *)secret, strlen(secret),
                                   &handle),
             KIRA_CREDBROKER_ERR_KEK_TIER_LOW, "reject issue when broker KEK tier too low");

    CHECK_EQ(kira_credbroker_issue(&broker, &owner, "corp.internal",
                                   KIRA_CRED_SCOPE_SSPI, KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_PASSPHRASE,
                                   100u, 5000u, salt,
                                   (const uint8_t *)secret, strlen(secret),
                                   &handle),
             KIRA_CREDBROKER_OK, "issue SSPI-scoped handle");

    /* Caller/domain/scope isolation */
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &bad_uid, "corp.internal", &handle,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_SCOPE_DENY, "wrong uid denied");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &bad_pid, "corp.internal", &handle,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_SCOPE_DENY, "wrong pid denied");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &bad_app, "corp.internal", &handle,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_SCOPE_DENY, "wrong app_id denied");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &owner, "other.internal", &handle,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_SCOPE_DENY, "wrong domain denied");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &owner, "corp.internal", &handle,
                                            KIRA_CRED_SCOPE_PASSKEY, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_SCOPE_DENY, "ungranted scope denied");

    /* Handle forgery checks */
    kira_cred_handle_t forged = handle;
    forged.handle_mac[0] ^= 0x80u;
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &owner, "corp.internal", &forged,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "forged handle_mac rejected");

    forged = handle;
    forged.scope_mask |= KIRA_CRED_SCOPE_SIGN;
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &owner, "corp.internal", &forged,
                                            KIRA_CRED_SCOPE_SIGN, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "elevated scope_mask in handle rejected");

    forged = handle;
    forged.expiry_ms += 99999u;
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &owner, "corp.internal", &forged,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_AUTH_FAIL, "extended expiry_ms in handle rejected");

    /* Cross-broker handle rejected */
    CHECK_EQ(kira_credbroker_sign_assertion(&other_broker, &owner, "corp.internal", &handle,
                                            KIRA_CRED_SCOPE_SSPI, false, 200u, nonce,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_NOT_FOUND, "handle from another broker rejected");

    kira_credbroker_destroy(&broker);
    kira_credbroker_destroy(&other_broker);
}

static void test_replay_consent_single_use_and_generation(void) {
    kira_credbroker_t broker;
    uint8_t master[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce1[KIRA_CREDBROKER_NONCE_LEN];
    uint8_t nonce2[KIRA_CREDBROKER_NONCE_LEN];
    fill_bytes(master, sizeof(master), 0x71u);
    fill_bytes(salt, sizeof(salt), 0x22u);
    fill_bytes(nonce1, sizeof(nonce1), 0xC1u);
    fill_bytes(nonce2, sizeof(nonce2), 0xC2u);

    const kira_cred_caller_t caller = { 1000u, 777u, "org.kiraos.passkey" };
    const char *secret = "ctap2-resident-key-seed";
    const char *msg = "clientDataHash";
    kira_cred_handle_t h1, h2, h_single;
    kira_cred_assertion_t assertion;

    CHECK_EQ(kira_credbroker_init(&broker, master, KIRA_KEK_TIER_FIDO2_HMAC, 1000u),
             KIRA_CREDBROKER_OK, "init broker for replay/consent tests");

    CHECK_EQ(kira_credbroker_issue(&broker, &caller, "github.com",
                                   KIRA_CRED_SCOPE_PASSKEY,
                                   KIRA_CRED_FLAG_REQUIRE_PRESENCE,
                                   KIRA_KEK_TIER_FIDO2_HMAC,
                                   1000u, 10000u, salt,
                                   (const uint8_t *)secret, strlen(secret), &h1),
             KIRA_CREDBROKER_OK, "issue presence-gated handle");

    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "github.com", &h1,
                                            KIRA_CRED_SCOPE_PASSKEY, false, 1100u, nonce1,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_CONSENT_REQUIRED, "missing user presence rejected");

    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "github.com", &h1,
                                            KIRA_CRED_SCOPE_PASSKEY, true, 1100u, nonce1,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_OK, "sign succeeds with user presence");

    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "github.com", &h1,
                                            KIRA_CRED_SCOPE_PASSKEY, true, 1200u, nonce1,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_REPLAY, "replayed challenge_nonce rejected");

    /* Revoke h1 and re-issue into same slot -> generation bumps */
    CHECK_EQ(kira_credbroker_revoke(&broker, &caller, &h1),
             KIRA_CREDBROKER_OK, "revoke h1");
    CHECK_TRUE(is_all_zero(&broker.slots[h1.slot_index].sealed_secret,
                           sizeof(kira_keyseal_blob_t)),
               "revoked slot sealed_secret volatile-wiped");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "github.com", &h1,
                                            KIRA_CRED_SCOPE_PASSKEY, true, 1300u, nonce2,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_REVOKED, "revoked handle rejected with ERR_REVOKED");

    CHECK_EQ(kira_credbroker_issue(&broker, &caller, "github.com",
                                   KIRA_CRED_SCOPE_PASSKEY,
                                   KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_FIDO2_HMAC,
                                   1400u, 10000u, salt,
                                   (const uint8_t *)secret, strlen(secret), &h2),
             KIRA_CREDBROKER_OK, "re-issue into freed slot");
    CHECK_EQ(h2.slot_index, h1.slot_index, "freed slot reused");
    CHECK_TRUE(h2.generation > h1.generation, "generation strictly incremented on reuse");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "github.com", &h1,
                                            KIRA_CRED_SCOPE_PASSKEY, true, 1500u, nonce2,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_NOT_FOUND, "stale generation handle rejected after slot reuse");

    /* Single-use handle auto-revokes and wipes after one assertion */
    CHECK_EQ(kira_credbroker_issue(&broker, &caller, "onetime.example",
                                   KIRA_CRED_SCOPE_AUTH,
                                   KIRA_CRED_FLAG_SINGLE_USE,
                                   KIRA_KEK_TIER_PASSPHRASE,
                                   1600u, 5000u, salt,
                                   (const uint8_t *)secret, strlen(secret), &h_single),
             KIRA_CREDBROKER_OK, "issue single-use handle");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "onetime.example", &h_single,
                                            KIRA_CRED_SCOPE_AUTH, false, 1700u, nonce1,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_OK, "single-use first sign succeeds");
    CHECK_TRUE(is_all_zero(&broker.slots[h_single.slot_index].sealed_secret,
                           sizeof(kira_keyseal_blob_t)),
               "single-use slot wiped immediately after first sign");
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &caller, "onetime.example", &h_single,
                                            KIRA_CRED_SCOPE_AUTH, false, 1800u, nonce2,
                                            (const uint8_t *)msg, strlen(msg), &assertion),
             KIRA_CREDBROKER_ERR_REVOKED, "single-use second sign rejected");

    kira_credbroker_destroy(&broker);
}

static void test_expiry_clock_skew_capacity_and_lock(void) {
    kira_credbroker_t broker;
    uint8_t master[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce[KIRA_CREDBROKER_NONCE_LEN];
    fill_bytes(master, sizeof(master), 0x33u);
    fill_bytes(salt, sizeof(salt), 0x44u);
    fill_bytes(nonce, sizeof(nonce), 0x66u);

    const kira_cred_caller_t c1 = { 1000u, 100u, "org.kiraos.app1" };
    const kira_cred_caller_t c2 = { 1000u, 200u, "org.kiraos.app2" };
    const char *secret = "bounded-slot-secret";
    kira_cred_handle_t handles[KIRA_CREDBROKER_MAX_SLOTS];
    kira_cred_handle_t overflow_handle;
    kira_cred_assertion_t assertion;

    CHECK_EQ(kira_credbroker_init(&broker, master, KIRA_KEK_TIER_TPM2_PCR, 2000u),
             KIRA_CREDBROKER_OK, "init broker for expiry/capacity tests");

    /* Clock rollback protection */
    CHECK_EQ(kira_credbroker_issue(&broker, &c1, "dom.local",
                                   KIRA_CRED_SCOPE_SIGN, KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_PASSPHRASE,
                                   1999u, 1000u, salt,
                                   (const uint8_t *)secret, strlen(secret), &overflow_handle),
             KIRA_CREDBROKER_ERR_CLOCK_SKEW, "clock rollback rejected on issue");

    /* Fill all 32 slots */
    for (uint32_t i = 0u; i < KIRA_CREDBROKER_MAX_SLOTS; ++i) {
        const kira_cred_caller_t *who = (i < 16u) ? &c1 : &c2;
        uint64_t ttl = (i < 8u) ? 500u : 5000u;
        CHECK_EQ(kira_credbroker_issue(&broker, who, "dom.local",
                                       KIRA_CRED_SCOPE_SIGN, KIRA_CRED_FLAG_NONE,
                                       KIRA_KEK_TIER_PASSPHRASE,
                                       2000u, ttl, salt,
                                       (const uint8_t *)secret, strlen(secret), &handles[i]),
                 KIRA_CREDBROKER_OK, "fill bounded handle slot");
    }
    CHECK_EQ(broker.active_count, KIRA_CREDBROKER_MAX_SLOTS, "active_count == 32");

    /* 33rd handle rejected with ERR_FULL */
    CHECK_EQ(kira_credbroker_issue(&broker, &c1, "dom.local",
                                   KIRA_CRED_SCOPE_SIGN, KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_PASSPHRASE,
                                   2100u, 5000u, salt,
                                   (const uint8_t *)secret, strlen(secret), &overflow_handle),
             KIRA_CREDBROKER_ERR_FULL, "33rd handle rejected when table full");

    /* Handle 0 valid at expiry_ms - 1 (2499), expired at 2500 */
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &c1, "dom.local", &handles[0],
                                            KIRA_CRED_SCOPE_SIGN, false, 2499u, nonce,
                                            (const uint8_t *)"ok", 2u, &assertion),
             KIRA_CREDBROKER_OK, "handle valid 1ms before expiry");

    nonce[0] ^= 0x01u;
    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &c1, "dom.local", &handles[0],
                                            KIRA_CRED_SCOPE_SIGN, false, 2500u, nonce,
                                            (const uint8_t *)"late", 4u, &assertion),
             KIRA_CREDBROKER_ERR_EXPIRED, "handle expired at exact expiry_ms");
    CHECK_TRUE(is_all_zero(&broker.slots[handles[0].slot_index].sealed_secret,
                           sizeof(kira_keyseal_blob_t)),
               "expired slot secret wiped on expiry");

    /* Sweep remaining 7 short-lived slots */
    CHECK_EQ(kira_credbroker_sweep_expired(&broker, 2500u), 7u,
             "sweep_expired scrubs remaining 7 expired slots");
    CHECK_EQ(broker.active_count, 24u, "active_count == 24 after sweep");

    /* App-wide revocation scrubs remaining 8 handles for c1 */
    CHECK_EQ(kira_credbroker_revoke_app(&broker, 1000u, "org.kiraos.app1"), 8u,
             "revoke_app revokes all remaining handles for app1");
    CHECK_EQ(broker.active_count, 16u, "active_count == 16 after app1 revoke");

    /* Lock broker: wipes all keys & slots, blocks further calls */
    kira_credbroker_lock(&broker);
    CHECK_TRUE(broker.locked, "broker marked locked");
    CHECK_EQ(broker.active_count, 0u, "active_count == 0 after lock");
    CHECK_TRUE(is_all_zero(broker.vault_key, sizeof(broker.vault_key)),
               "vault_key wiped on lock");
    CHECK_TRUE(is_all_zero(broker.handle_mac_key, sizeof(broker.handle_mac_key)),
               "handle_mac_key wiped on lock");
    CHECK_TRUE(is_all_zero(broker.slots, sizeof(broker.slots)),
               "all slots wiped on lock");

    CHECK_EQ(kira_credbroker_sign_assertion(&broker, &c2, "dom.local", &handles[16],
                                            KIRA_CRED_SCOPE_SIGN, false, 2600u, nonce,
                                            (const uint8_t *)"x", 1u, &assertion),
             KIRA_CREDBROKER_ERR_LOCKED, "locked broker rejects sign_assertion");
    CHECK_EQ(kira_credbroker_revoke(&broker, &c2, &handles[16]),
             KIRA_CREDBROKER_ERR_LOCKED, "locked broker rejects revoke");

    kira_credbroker_destroy(&broker);
    CHECK_TRUE(is_all_zero(&broker, sizeof(broker)), "destroy wipes locked broker cleanly");
}

int main(void) {
    test_selftests_and_init();
    test_zero_raw_secret_and_assertions();
    test_isolation_and_handle_forgery();
    test_replay_consent_single_use_and_generation();
    test_expiry_clock_skew_capacity_and_lock();

    if (g_fail != 0) {
        fprintf(stderr, "test_cred_broker: FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("test_cred_broker: PASS (%d/%d assertions)\n", g_pass, g_pass + g_fail);
    return 0;
}
