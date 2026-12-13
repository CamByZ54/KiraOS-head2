#include "kira_mach_cap.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (!(cond)) {                                                   \
            fprintf(stderr, "FAIL [line %d]: %s\n", __LINE__, (msg));    \
            return 1;                                                    \
        }                                                                \
    } while (0)

static void fill_secret(uint8_t out[KIRA_MACH_CAP_KEY_LEN]) {
    for (size_t i = 0u; i < KIRA_MACH_CAP_KEY_LEN; ++i) {
        out[i] = (uint8_t)(0xC3u ^ (uint8_t)(i * 13u + 5u));
    }
}

static int test_mint_and_validate(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    fill_secret(secret);

    kira_mach_cap_table_t table;
    CHECK(sizeof(table) <= 4096u, "capability table must be <= 4 KiB");
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK,
          "table init");

    kira_mach_cap_desc_t cap;
    CHECK(kira_mach_cap_mint(&table, 1000u,
                             (uint16_t)(KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_RECEIVE),
                             KIRA_MACH_SANDBOX_LINUX | KIRA_MACH_SANDBOX_ANDROID,
                             &cap) == KIRA_MACH_CAP_OK,
          "mint SEND|RECEIVE port");
    CHECK(table.active_count == 1u, "active_count == 1");

    /* Valid use in matching OS sandbox */
    CHECK(kira_mach_cap_validate(&table, &cap, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_LINUX) == KIRA_MACH_CAP_OK,
          "validate SEND in Linux sandbox");
    CHECK(kira_mach_cap_validate(&table, &cap, KIRA_MACH_RIGHT_RECEIVE,
                                 1000u, KIRA_MACH_SANDBOX_ANDROID) == KIRA_MACH_CAP_OK,
          "validate RECEIVE in Android sandbox");

    /* Cross-OS sandbox mismatch denied */
    CHECK(kira_mach_cap_validate(&table, &cap, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_WINDOWS) == KIRA_MACH_CAP_ERR_SANDBOX_DENY,
          "reject mismatched Windows sandbox");

    /* Wrong UID denied */
    CHECK(kira_mach_cap_validate(&table, &cap, KIRA_MACH_RIGHT_SEND,
                                 2000u, KIRA_MACH_SANDBOX_LINUX) == KIRA_MACH_CAP_ERR_NO_RIGHTS,
          "reject unauthorized UID");

    /* Missing right denied */
    CHECK(kira_mach_cap_validate(&table, &cap, KIRA_MACH_RIGHT_VAULT_SEAL,
                                 1000u, KIRA_MACH_SANDBOX_LINUX) == KIRA_MACH_CAP_ERR_NO_RIGHTS,
          "reject missing VAULT_SEAL right");

    /* Forged 128-bit token rejected */
    kira_mach_cap_desc_t forged = cap;
    forged.token[15] ^= 0x01u;
    CHECK(kira_mach_cap_validate(&table, &forged, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_LINUX) == KIRA_MACH_CAP_ERR_FORGED,
          "reject forged 128-bit token");

    kira_mach_cap_table_wipe(&table);
    return 0;
}

static int test_send_once_burn(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    fill_secret(secret);

    kira_mach_cap_table_t table;
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK,
          "table init");

    kira_mach_cap_desc_t once_cap;
    CHECK(kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_SEND_ONCE,
                             KIRA_MACH_SANDBOX_MACOS, &once_cap) == KIRA_MACH_CAP_OK,
          "mint SEND_ONCE port");
    CHECK(table.active_count == 1u, "active_count == 1 before burn");

    /* First use succeeds and auto-revokes */
    CHECK(kira_mach_cap_validate(&table, &once_cap, KIRA_MACH_RIGHT_SEND_ONCE,
                                 1000u, KIRA_MACH_SANDBOX_MACOS) == KIRA_MACH_CAP_OK,
          "first SEND_ONCE validation succeeds");
    CHECK(table.active_count == 0u, "active_count == 0 after SEND_ONCE burn");

    /* Second use MUST fail as revoked */
    CHECK(kira_mach_cap_validate(&table, &once_cap, KIRA_MACH_RIGHT_SEND_ONCE,
                                 1000u, KIRA_MACH_SANDBOX_MACOS) == KIRA_MACH_CAP_ERR_REVOKED,
          "second SEND_ONCE validation rejected");

    kira_mach_cap_table_wipe(&table);
    return 0;
}

static int test_revocation_and_stale_generation(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    fill_secret(secret);

    kira_mach_cap_table_t table;
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK,
          "table init");

    kira_mach_cap_desc_t cap_v1;
    CHECK(kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_SEND,
                             KIRA_MACH_SANDBOX_IOS, &cap_v1) == KIRA_MACH_CAP_OK,
          "mint cap_v1");

    CHECK(kira_mach_cap_revoke(&table, &cap_v1) == KIRA_MACH_CAP_OK,
          "revoke cap_v1");
    CHECK(table.active_count == 0u, "active_count == 0 after revoke");

    CHECK(kira_mach_cap_validate(&table, &cap_v1, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_IOS) == KIRA_MACH_CAP_ERR_REVOKED,
          "revoked descriptor fails");

    /* Re-mint into the same slot 0: generation must advance and reject cap_v1 as stale */
    kira_mach_cap_desc_t cap_v2;
    CHECK(kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_SEND,
                             KIRA_MACH_SANDBOX_IOS, &cap_v2) == KIRA_MACH_CAP_OK,
          "mint cap_v2 in reused slot");
    CHECK(cap_v2.slot == cap_v1.slot, "slot reused");
    CHECK(cap_v2.generation > cap_v1.generation, "generation monotonically increased");

    CHECK(kira_mach_cap_validate(&table, &cap_v1, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_IOS) == KIRA_MACH_CAP_ERR_STALE_GEN,
          "stale generation rejected after slot reuse");
    CHECK(kira_mach_cap_validate(&table, &cap_v2, KIRA_MACH_RIGHT_SEND,
                                 1000u, KIRA_MACH_SANDBOX_IOS) == KIRA_MACH_CAP_OK,
          "fresh cap_v2 succeeds");

    kira_mach_cap_table_wipe(&table);
    return 0;
}

static int test_sip_delegation_policy(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    fill_secret(secret);

    kira_mach_cap_table_t table;
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK,
          "table init with SIP enforced");

    /* SIP-guarded system port owned by root */
    kira_mach_cap_desc_t sip_cap;
    CHECK(kira_mach_cap_mint(&table, 0u,
                             (uint16_t)(KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_SIP_GUARDED),
                             KIRA_MACH_SANDBOX_MACOS | KIRA_MACH_SANDBOX_SIP_SYSTEM,
                             &sip_cap) == KIRA_MACH_CAP_OK,
          "mint SIP_GUARDED port");

    kira_mach_cap_desc_t out_cap;
    /* Non-root caller attempting to delegate SIP_GUARDED port -> SIP denied */
    CHECK(kira_mach_cap_delegate(&table, &sip_cap, 1000u, 1001u,
                                 KIRA_MACH_RIGHT_SEND,
                                 KIRA_MACH_SANDBOX_MACOS,
                                 &out_cap) == KIRA_MACH_CAP_ERR_SIP_DENIED,
          "non-root SIP delegation denied");

    /* Root delegating SIP_GUARDED port to non-SIP sandbox -> SIP denied */
    CHECK(kira_mach_cap_delegate(&table, &sip_cap, 0u, 1001u,
                                 KIRA_MACH_RIGHT_SEND,
                                 KIRA_MACH_SANDBOX_MACOS,
                                 &out_cap) == KIRA_MACH_CAP_ERR_SIP_DENIED,
          "root delegation to non-SIP sandbox denied");

    /* Root delegating SIP_GUARDED port to SIP_SYSTEM target -> allowed */
    CHECK(kira_mach_cap_delegate(&table, &sip_cap, 0u, 0u,
                                 KIRA_MACH_RIGHT_SEND,
                                 KIRA_MACH_SANDBOX_MACOS | KIRA_MACH_SANDBOX_SIP_SYSTEM,
                                 &out_cap) == KIRA_MACH_CAP_OK,
          "authorized SIP_SYSTEM delegation succeeds");

    /* Non-SIP user port: normal subset delegation allowed, escalation blocked */
    kira_mach_cap_desc_t user_cap;
    CHECK(kira_mach_cap_mint(&table, 1000u,
                             (uint16_t)(KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_RECEIVE),
                             KIRA_MACH_SANDBOX_LINUX, &user_cap) == KIRA_MACH_CAP_OK,
          "mint user port");

    CHECK(kira_mach_cap_delegate(&table, &user_cap, 1000u, 1002u,
                                 KIRA_MACH_RIGHT_VAULT_SEAL,
                                 KIRA_MACH_SANDBOX_LINUX,
                                 &out_cap) == KIRA_MACH_CAP_ERR_NO_RIGHTS,
          "rights escalation blocked");

    CHECK(kira_mach_cap_delegate(&table, &user_cap, 1000u, 1002u,
                                 KIRA_MACH_RIGHT_SEND,
                                 KIRA_MACH_SANDBOX_LINUX,
                                 &out_cap) == KIRA_MACH_CAP_OK,
          "subset delegation succeeds");

    kira_mach_cap_table_wipe(&table);
    return 0;
}

static int test_vault_seal_roundtrip(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    fill_secret(secret);

    uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN];
    for (size_t i = 0u; i < sizeof(nonce); ++i) {
        nonce[i] = (uint8_t)(0x10u + (uint8_t)i);
    }

    kira_mach_cap_table_t table;
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK,
          "table init");

    kira_mach_cap_desc_t vault_cap;
    CHECK(kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_VAULT_SEAL,
                             KIRA_MACH_SANDBOX_IOS | KIRA_MACH_SANDBOX_STRICT,
                             &vault_cap) == KIRA_MACH_CAP_OK,
          "mint VAULT_SEAL port");

    const char *secret_payload = "enclave-root-key-material-2026";
    size_t payload_len = strlen(secret_payload);
    kira_mach_vault_seal_t seal;

    CHECK(kira_mach_cap_vault_seal(&table, &vault_cap, nonce,
                                   (const uint8_t *)secret_payload,
                                   payload_len, &seal) == KIRA_MACH_CAP_OK,
          "vault seal");
    CHECK(memcmp(seal.ciphertext, secret_payload, payload_len) != 0,
          "ciphertext differs from plaintext");

    uint8_t recovered[KIRA_MACH_VAULT_MAX_PAYLOAD];
    size_t recovered_len = 0u;
    CHECK(kira_mach_cap_vault_verify_and_unseal(&table, &vault_cap, &seal,
                                                recovered, sizeof(recovered),
                                                &recovered_len) == KIRA_MACH_CAP_OK,
          "vault verify and unseal");
    CHECK(recovered_len == payload_len, "recovered length matches");
    CHECK(kira_ct_memcmp(recovered, secret_payload, payload_len) == 0,
          "recovered plaintext matches");

    /* Tamper ciphertext -> AUTH_FAIL */
    seal.ciphertext[4] ^= 0x40u;
    CHECK(kira_mach_cap_vault_verify_and_unseal(&table, &vault_cap, &seal,
                                                recovered, sizeof(recovered),
                                                &recovered_len) == KIRA_MACH_CAP_ERR_AUTH_FAIL,
          "tampered ciphertext fails MAC verification");

    /* Revoked vault port cannot unseal */
    seal.ciphertext[4] ^= 0x40u;
    CHECK(kira_mach_cap_revoke(&table, &vault_cap) == KIRA_MACH_CAP_OK,
          "revoke vault port");
    CHECK(kira_mach_cap_vault_verify_and_unseal(&table, &vault_cap, &seal,
                                                recovered, sizeof(recovered),
                                                &recovered_len) == KIRA_MACH_CAP_ERR_REVOKED,
          "revoked vault port cannot unseal");

    kira_secure_zero(recovered, sizeof(recovered));
    kira_mach_cap_table_wipe(&table);
    return 0;
}

int main(void) {
    if (test_mint_and_validate() != 0) {
        return 1;
    }
    if (test_send_once_burn() != 0) {
        return 1;
    }
    if (test_revocation_and_stale_generation() != 0) {
        return 1;
    }
    if (test_sip_delegation_policy() != 0) {
        return 1;
    }
    if (test_vault_seal_roundtrip() != 0) {
        return 1;
    }
    CHECK(kira_mach_cap_selftest() == 0, "kira_mach_cap_selftest() == 0");

    printf("PASS: test_kira_mach_cap (6/6 suites)\n");
    return 0;
}
