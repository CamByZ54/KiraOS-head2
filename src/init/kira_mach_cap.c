/*
 * N152 Kira-MachCap: Darwin/Mach-Inspired Capability Ports & Secure-Enclave
 * Vault Boundary for kira-init / kira-ctl.
 *
 * Pure ISO C11, zero static .bss globals, zero heap allocations.
 */

#include "kira_mach_cap.h"

#include <string.h>

static void store_be16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v >> 8u);
    out[1] = (uint8_t)(v & 0xFFu);
}

static void store_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24u);
    out[1] = (uint8_t)(v >> 16u);
    out[2] = (uint8_t)(v >> 8u);
    out[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t next_gen(kira_mach_cap_table_t *table) {
    table->next_generation += 1u;
    if (table->next_generation == 0u) {
        table->next_generation = 1u;
    }
    return table->next_generation;
}

static void compute_port_token(const uint8_t enclave_secret[KIRA_MACH_CAP_KEY_LEN],
                               uint16_t slot,
                               uint16_t rights,
                               uint32_t generation,
                               uint32_t owner_uid,
                               uint32_t sandbox_flags,
                               uint8_t out_token[KIRA_MACH_CAP_TOKEN_LEN]) {
    uint8_t msg[32];
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    const uint8_t domain[16] = {
        'K', 'I', 'R', 'A', '-', 'M', 'A', 'C',
        'H', 'C', 'A', 'P', '-', 'V', '1', 0x00u
    };

    memcpy(msg, domain, sizeof(domain));
    store_be16(msg + 16u, slot);
    store_be16(msg + 18u, rights);
    store_be32(msg + 20u, generation);
    store_be32(msg + 24u, owner_uid);
    store_be32(msg + 28u, sandbox_flags);

    kira_hmac_sha256(enclave_secret, KIRA_MACH_CAP_KEY_LEN,
                     msg, sizeof(msg), digest);
    memcpy(out_token, digest, KIRA_MACH_CAP_TOKEN_LEN);

    kira_secure_zero(msg, sizeof(msg));
    kira_secure_zero(digest, sizeof(digest));
}

static kira_mach_cap_err_t verify_cap_readonly(const kira_mach_cap_table_t *table,
                                               const kira_mach_cap_desc_t *cap,
                                               const kira_mach_cap_entry_t **out_entry) {
    if (table == NULL || cap == NULL || table->magic != KIRA_MACH_CAP_MAGIC) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }
    if (cap->slot >= KIRA_MACH_CAP_MAX_PORTS || cap->generation == 0u) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    const kira_mach_cap_entry_t *entry = &table->entries[cap->slot];
    if (entry->active == 0u) {
        if (entry->burned != 0u) {
            return KIRA_MACH_CAP_ERR_REVOKED;
        }
        return KIRA_MACH_CAP_ERR_REVOKED;
    }
    if (cap->generation != entry->generation) {
        return KIRA_MACH_CAP_ERR_STALE_GEN;
    }

    /* Recompute 128-bit HMAC token from authoritative table state + descriptor */
    uint8_t expected[KIRA_MACH_CAP_TOKEN_LEN];
    compute_port_token(table->enclave_secret,
                       cap->slot,
                       entry->rights,
                       entry->generation,
                       entry->owner_uid,
                       entry->sandbox_flags,
                       expected);

    int cmp_desc = kira_ct_memcmp(cap->token, expected, KIRA_MACH_CAP_TOKEN_LEN);
    int cmp_slot = kira_ct_memcmp(entry->token, expected, KIRA_MACH_CAP_TOKEN_LEN);
    kira_secure_zero(expected, sizeof(expected));

    if (cmp_desc != 0 || cmp_slot != 0 ||
        cap->rights != entry->rights ||
        cap->owner_uid != entry->owner_uid ||
        cap->sandbox_flags != entry->sandbox_flags) {
        return KIRA_MACH_CAP_ERR_FORGED;
    }

    if (out_entry != NULL) {
        *out_entry = entry;
    }
    return KIRA_MACH_CAP_OK;
}

static void revoke_slot_internal(kira_mach_cap_table_t *table, uint16_t slot) {
    kira_mach_cap_entry_t *entry = &table->entries[slot];
    kira_secure_zero(entry->token, KIRA_MACH_CAP_TOKEN_LEN);
    entry->active = 0u;
    entry->burned = 1u;
    entry->rights = 0u;
    entry->generation = next_gen(table);
    if (table->active_count > 0u) {
        table->active_count -= 1u;
    }
}

static void vault_xor_keystream(const uint8_t enc_key[KIRA_SHA256_DIGEST_SIZE],
                                const uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN],
                                const uint8_t *in,
                                uint8_t *out,
                                size_t len) {
    uint8_t ctr_input[KIRA_SHA256_DIGEST_SIZE + KIRA_MACH_VAULT_NONCE_LEN + 4u];
    uint8_t keystream[KIRA_SHA256_DIGEST_SIZE];

    memcpy(ctr_input, enc_key, KIRA_SHA256_DIGEST_SIZE);
    memcpy(ctr_input + KIRA_SHA256_DIGEST_SIZE, nonce, KIRA_MACH_VAULT_NONCE_LEN);

    size_t off = 0u;
    uint32_t counter = 0u;
    while (off < len) {
        store_be32(ctr_input + KIRA_SHA256_DIGEST_SIZE + KIRA_MACH_VAULT_NONCE_LEN,
                   counter);
        counter += 1u;
        kira_sha256(ctr_input, sizeof(ctr_input), keystream);

        size_t chunk = len - off;
        if (chunk > KIRA_SHA256_DIGEST_SIZE) {
            chunk = KIRA_SHA256_DIGEST_SIZE;
        }
        for (size_t i = 0u; i < chunk; ++i) {
            out[off + i] = (uint8_t)(in[off + i] ^ keystream[i]);
        }
        off += chunk;
    }

    kira_secure_zero(ctr_input, sizeof(ctr_input));
    kira_secure_zero(keystream, sizeof(keystream));
}

static void serialize_vault_mac_input(const kira_mach_vault_seal_t *seal,
                                      uint8_t *buf,
                                      size_t *out_len) {
    size_t pos = 0u;
    store_be32(buf + pos, seal->magic);          pos += 4u;
    store_be16(buf + pos, seal->slot);           pos += 2u;
    store_be16(buf + pos, seal->payload_len);    pos += 2u;
    store_be32(buf + pos, seal->generation);     pos += 4u;
    store_be32(buf + pos, seal->owner_uid);      pos += 4u;
    store_be32(buf + pos, seal->sandbox_flags);  pos += 4u;
    memcpy(buf + pos, seal->nonce, KIRA_MACH_VAULT_NONCE_LEN);
    pos += KIRA_MACH_VAULT_NONCE_LEN;
    memcpy(buf + pos, seal->ciphertext, seal->payload_len);
    pos += seal->payload_len;
    *out_len = pos;
}

kira_mach_cap_err_t kira_mach_cap_table_init(
    kira_mach_cap_table_t *table,
    const uint8_t enclave_secret[KIRA_MACH_CAP_KEY_LEN],
    bool sip_enforced) {
    if (table == NULL || enclave_secret == NULL) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }
    memset(table, 0, sizeof(*table));
    table->magic = KIRA_MACH_CAP_MAGIC;
    table->next_generation = 0u;
    table->active_count = 0u;
    table->sip_enforced = sip_enforced ? 1u : 0u;
    memcpy(table->enclave_secret, enclave_secret, KIRA_MACH_CAP_KEY_LEN);
    return KIRA_MACH_CAP_OK;
}

void kira_mach_cap_table_wipe(kira_mach_cap_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_secure_zero(table, sizeof(*table));
}

kira_mach_cap_err_t kira_mach_cap_mint(
    kira_mach_cap_table_t *table,
    uint32_t owner_uid,
    uint16_t rights,
    uint32_t sandbox_flags,
    kira_mach_cap_desc_t *out_cap) {
    if (table == NULL || out_cap == NULL || table->magic != KIRA_MACH_CAP_MAGIC) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }
    if (rights == 0u || (rights & ~KIRA_MACH_RIGHT_ALL) != 0u) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    uint16_t chosen = KIRA_MACH_CAP_MAX_PORTS;
    for (uint16_t i = 0u; i < KIRA_MACH_CAP_MAX_PORTS; ++i) {
        if (table->entries[i].active == 0u) {
            chosen = i;
            break;
        }
    }
    if (chosen >= KIRA_MACH_CAP_MAX_PORTS) {
        return KIRA_MACH_CAP_ERR_TABLE_FULL;
    }

    uint32_t gen = next_gen(table);
    kira_mach_cap_entry_t *entry = &table->entries[chosen];
    entry->generation = gen;
    entry->owner_uid = owner_uid;
    entry->sandbox_flags = sandbox_flags;
    entry->rights = rights;
    entry->active = 1u;
    entry->burned = 0u;

    compute_port_token(table->enclave_secret,
                       chosen,
                       rights,
                       gen,
                       owner_uid,
                       sandbox_flags,
                       entry->token);

    out_cap->slot = chosen;
    out_cap->rights = rights;
    out_cap->generation = gen;
    out_cap->owner_uid = owner_uid;
    out_cap->sandbox_flags = sandbox_flags;
    memcpy(out_cap->token, entry->token, KIRA_MACH_CAP_TOKEN_LEN);

    table->active_count += 1u;
    return KIRA_MACH_CAP_OK;
}

kira_mach_cap_err_t kira_mach_cap_validate(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    uint16_t required_rights,
    uint32_t caller_uid,
    uint32_t caller_sandbox_flags) {
    if (required_rights == 0u || (required_rights & ~KIRA_MACH_RIGHT_ALL) != 0u) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    const kira_mach_cap_entry_t *entry = NULL;
    kira_mach_cap_err_t err = verify_cap_readonly(table, cap, &entry);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }

    if (caller_uid != 0u && caller_uid != entry->owner_uid) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    uint32_t port_os = entry->sandbox_flags & KIRA_MACH_SANDBOX_OS_MASK;
    uint32_t caller_os = caller_sandbox_flags & KIRA_MACH_SANDBOX_OS_MASK;
    if (port_os != 0u && caller_os != 0u && (port_os & caller_os) == 0u) {
        return KIRA_MACH_CAP_ERR_SANDBOX_DENY;
    }

    if ((entry->rights & required_rights) != required_rights) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    /* Strict SEND_ONCE auto-revocation on first valid use */
    if ((entry->rights & KIRA_MACH_RIGHT_SEND_ONCE) != 0u) {
        revoke_slot_internal(table, cap->slot);
    }

    return KIRA_MACH_CAP_OK;
}

kira_mach_cap_err_t kira_mach_cap_revoke(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap) {
    const kira_mach_cap_entry_t *entry = NULL;
    kira_mach_cap_err_t err = verify_cap_readonly(table, cap, &entry);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }
    revoke_slot_internal(table, cap->slot);
    return KIRA_MACH_CAP_OK;
}

kira_mach_cap_err_t kira_mach_cap_delegate(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *src_cap,
    uint32_t caller_uid,
    uint32_t target_uid,
    uint16_t delegated_rights,
    uint32_t target_sandbox_flags,
    kira_mach_cap_desc_t *out_cap) {
    if (out_cap == NULL || delegated_rights == 0u ||
        (delegated_rights & ~KIRA_MACH_RIGHT_ALL) != 0u) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    const kira_mach_cap_entry_t *entry = NULL;
    kira_mach_cap_err_t err = verify_cap_readonly(table, src_cap, &entry);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }

    /* Strict enclave ports cannot be delegated */
    if ((entry->sandbox_flags & KIRA_MACH_SANDBOX_STRICT) != 0u) {
        return KIRA_MACH_CAP_ERR_SIP_DENIED;
    }

    /* SIP policy enforcement for SIP_GUARDED ports or rights */
    bool is_sip_port = ((entry->rights & KIRA_MACH_RIGHT_SIP_GUARDED) != 0u) ||
                       ((delegated_rights & KIRA_MACH_RIGHT_SIP_GUARDED) != 0u);
    if (table->sip_enforced != 0u && is_sip_port) {
        bool caller_is_root = (caller_uid == 0u);
        bool src_sip_sys = ((entry->sandbox_flags & KIRA_MACH_SANDBOX_SIP_SYSTEM) != 0u);
        bool dst_sip_sys = ((target_sandbox_flags & KIRA_MACH_SANDBOX_SIP_SYSTEM) != 0u);
        if (!caller_is_root || !src_sip_sys || !dst_sip_sys) {
            return KIRA_MACH_CAP_ERR_SIP_DENIED;
        }
    }

    if (caller_uid != 0u && caller_uid != entry->owner_uid) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    /* SEND_ONCE tokens are non-duplicable; block delegation */
    if ((entry->rights & KIRA_MACH_RIGHT_SEND_ONCE) != 0u) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    /* Strictly forbid rights escalation */
    if ((delegated_rights & ~entry->rights) != 0u) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    return kira_mach_cap_mint(table, target_uid, delegated_rights,
                              target_sandbox_flags, out_cap);
}

kira_mach_cap_err_t kira_mach_cap_derive_key(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const char *purpose,
    uint8_t out_key[KIRA_SHA256_DIGEST_SIZE]) {
    if (purpose == NULL || purpose[0] == '\0' || out_key == NULL) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    const kira_mach_cap_entry_t *entry = NULL;
    kira_mach_cap_err_t err = verify_cap_readonly(table, cap, &entry);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }
    if ((entry->rights & KIRA_MACH_RIGHT_VAULT_SEAL) == 0u) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }

    size_t purpose_len = strlen(purpose);
    if (purpose_len > 64u) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    uint8_t kdf_msg[16u + 16u + KIRA_MACH_CAP_TOKEN_LEN + 64u];
    const uint8_t label[16] = {
        'K', 'I', 'R', 'A', '-', 'S', 'E', 'C',
        'E', 'N', 'C', '-', 'K', 'D', 'F', '1'
    };
    size_t pos = 0u;
    memcpy(kdf_msg + pos, label, sizeof(label));          pos += sizeof(label);
    store_be16(kdf_msg + pos, cap->slot);                 pos += 2u;
    store_be16(kdf_msg + pos, entry->rights);             pos += 2u;
    store_be32(kdf_msg + pos, entry->generation);         pos += 4u;
    store_be32(kdf_msg + pos, entry->owner_uid);          pos += 4u;
    store_be32(kdf_msg + pos, entry->sandbox_flags);      pos += 4u;
    memcpy(kdf_msg + pos, entry->token, KIRA_MACH_CAP_TOKEN_LEN);
    pos += KIRA_MACH_CAP_TOKEN_LEN;
    memcpy(kdf_msg + pos, purpose, purpose_len);
    pos += purpose_len;

    kira_hmac_sha256(table->enclave_secret, KIRA_MACH_CAP_KEY_LEN,
                     kdf_msg, pos, out_key);
    kira_secure_zero(kdf_msg, sizeof(kdf_msg));
    return KIRA_MACH_CAP_OK;
}

kira_mach_cap_err_t kira_mach_cap_vault_seal(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    kira_mach_vault_seal_t *out_seal) {
    if (nonce == NULL || plaintext == NULL || out_seal == NULL ||
        plaintext_len == 0u || plaintext_len > KIRA_MACH_VAULT_MAX_PAYLOAD) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }

    uint8_t enc_key[KIRA_SHA256_DIGEST_SIZE];
    uint8_t mac_key[KIRA_SHA256_DIGEST_SIZE];
    kira_mach_cap_err_t err = kira_mach_cap_derive_key(table, cap, "vault-enc-v1", enc_key);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }
    err = kira_mach_cap_derive_key(table, cap, "vault-mac-v1", mac_key);
    if (err != KIRA_MACH_CAP_OK) {
        kira_secure_zero(enc_key, sizeof(enc_key));
        return err;
    }

    memset(out_seal, 0, sizeof(*out_seal));
    out_seal->magic = KIRA_MACH_VAULT_MAGIC;
    out_seal->slot = cap->slot;
    out_seal->payload_len = (uint16_t)plaintext_len;
    out_seal->generation = cap->generation;
    out_seal->owner_uid = cap->owner_uid;
    out_seal->sandbox_flags = cap->sandbox_flags;
    memcpy(out_seal->nonce, nonce, KIRA_MACH_VAULT_NONCE_LEN);

    vault_xor_keystream(enc_key, nonce, plaintext, out_seal->ciphertext, plaintext_len);

    uint8_t mac_buf[20u + KIRA_MACH_VAULT_NONCE_LEN + KIRA_MACH_VAULT_MAX_PAYLOAD];
    size_t mac_len = 0u;
    serialize_vault_mac_input(out_seal, mac_buf, &mac_len);
    kira_hmac_sha256(mac_key, sizeof(mac_key), mac_buf, mac_len, out_seal->mac);

    kira_secure_zero(mac_buf, sizeof(mac_buf));
    kira_secure_zero(enc_key, sizeof(enc_key));
    kira_secure_zero(mac_key, sizeof(mac_key));
    return KIRA_MACH_CAP_OK;
}

kira_mach_cap_err_t kira_mach_cap_vault_verify_and_unseal(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const kira_mach_vault_seal_t *seal,
    uint8_t *out_plaintext,
    size_t out_cap,
    size_t *out_len) {
    if (seal == NULL || out_plaintext == NULL || out_len == NULL) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }
    if (seal->magic != KIRA_MACH_VAULT_MAGIC ||
        seal->payload_len == 0u ||
        seal->payload_len > KIRA_MACH_VAULT_MAX_PAYLOAD) {
        return KIRA_MACH_CAP_ERR_INVALID;
    }
    if (out_cap < seal->payload_len) {
        return KIRA_MACH_CAP_ERR_BUFFER_SMALL;
    }

    const kira_mach_cap_entry_t *entry = NULL;
    kira_mach_cap_err_t err = verify_cap_readonly(table, cap, &entry);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }
    if ((entry->rights & KIRA_MACH_RIGHT_VAULT_SEAL) == 0u) {
        return KIRA_MACH_CAP_ERR_NO_RIGHTS;
    }
    if (seal->slot != cap->slot ||
        seal->generation != cap->generation ||
        seal->owner_uid != cap->owner_uid ||
        seal->sandbox_flags != cap->sandbox_flags) {
        return KIRA_MACH_CAP_ERR_AUTH_FAIL;
    }

    uint8_t enc_key[KIRA_SHA256_DIGEST_SIZE];
    uint8_t mac_key[KIRA_SHA256_DIGEST_SIZE];
    err = kira_mach_cap_derive_key(table, cap, "vault-enc-v1", enc_key);
    if (err != KIRA_MACH_CAP_OK) {
        return err;
    }
    err = kira_mach_cap_derive_key(table, cap, "vault-mac-v1", mac_key);
    if (err != KIRA_MACH_CAP_OK) {
        kira_secure_zero(enc_key, sizeof(enc_key));
        return err;
    }

    uint8_t mac_buf[20u + KIRA_MACH_VAULT_NONCE_LEN + KIRA_MACH_VAULT_MAX_PAYLOAD];
    size_t mac_len = 0u;
    serialize_vault_mac_input(seal, mac_buf, &mac_len);
    int mac_ok = kira_hmac_sha256_verify(mac_key, sizeof(mac_key),
                                         mac_buf, mac_len, seal->mac);
    kira_secure_zero(mac_buf, sizeof(mac_buf));
    kira_secure_zero(mac_key, sizeof(mac_key));

    if (mac_ok != 0) {
        kira_secure_zero(enc_key, sizeof(enc_key));
        return KIRA_MACH_CAP_ERR_AUTH_FAIL;
    }

    vault_xor_keystream(enc_key, seal->nonce, seal->ciphertext,
                        out_plaintext, seal->payload_len);
    kira_secure_zero(enc_key, sizeof(enc_key));
    *out_len = seal->payload_len;
    return KIRA_MACH_CAP_OK;
}

int kira_mach_cap_selftest(void) {
    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN];
    for (size_t i = 0u; i < sizeof(secret); ++i) {
        secret[i] = (uint8_t)(0x5Au ^ (uint8_t)(i * 7u));
    }
    for (size_t i = 0u; i < sizeof(nonce); ++i) {
        nonce[i] = (uint8_t)(0xA1u + (uint8_t)i);
    }

    kira_mach_cap_table_t table;
    if (kira_mach_cap_table_init(&table, secret, true) != KIRA_MACH_CAP_OK) {
        return -1;
    }

    /* 1. Mint & validate SEND_ONCE port; verify strict one-shot auto-revocation */
    kira_mach_cap_desc_t oneshot;
    if (kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_SEND_ONCE,
                           KIRA_MACH_SANDBOX_MACOS, &oneshot) != KIRA_MACH_CAP_OK) {
        kira_mach_cap_table_wipe(&table);
        return -2;
    }
    if (kira_mach_cap_validate(&table, &oneshot, KIRA_MACH_RIGHT_SEND_ONCE,
                               1000u, KIRA_MACH_SANDBOX_MACOS) != KIRA_MACH_CAP_OK) {
        kira_mach_cap_table_wipe(&table);
        return -3;
    }
    if (kira_mach_cap_validate(&table, &oneshot, KIRA_MACH_RIGHT_SEND_ONCE,
                               1000u, KIRA_MACH_SANDBOX_MACOS) != KIRA_MACH_CAP_ERR_REVOKED) {
        kira_mach_cap_table_wipe(&table);
        return -4;
    }

    /* 2. Re-mint into same slot and confirm stale generation rejection */
    kira_mach_cap_desc_t vault_cap;
    if (kira_mach_cap_mint(&table, 1000u,
                           (uint16_t)(KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_VAULT_SEAL | KIRA_MACH_RIGHT_SIP_GUARDED),
                           KIRA_MACH_SANDBOX_LINUX | KIRA_MACH_SANDBOX_IOS,
                           &vault_cap) != KIRA_MACH_CAP_OK) {
        kira_mach_cap_table_wipe(&table);
        return -5;
    }
    if (kira_mach_cap_validate(&table, &oneshot, KIRA_MACH_RIGHT_SEND_ONCE,
                               1000u, KIRA_MACH_SANDBOX_MACOS) != KIRA_MACH_CAP_ERR_STALE_GEN) {
        kira_mach_cap_table_wipe(&table);
        return -6;
    }

    /* 3. SIP delegation denial for non-root / non-SIP-system caller */
    kira_mach_cap_desc_t delegated;
    if (kira_mach_cap_delegate(&table, &vault_cap, 1000u, 1001u,
                               KIRA_MACH_RIGHT_SEND, KIRA_MACH_SANDBOX_LINUX,
                               &delegated) != KIRA_MACH_CAP_ERR_SIP_DENIED) {
        kira_mach_cap_table_wipe(&table);
        return -7;
    }

    /* 4. Secure-Enclave vault seal & verify round-trip + tamper detection */
    const char *msg = "kira-enclave-machcap-v1";
    kira_mach_vault_seal_t seal;
    if (kira_mach_cap_vault_seal(&table, &vault_cap, nonce,
                                 (const uint8_t *)msg, strlen(msg),
                                 &seal) != KIRA_MACH_CAP_OK) {
        kira_mach_cap_table_wipe(&table);
        return -8;
    }
    uint8_t plain[64];
    size_t plain_len = 0u;
    if (kira_mach_cap_vault_verify_and_unseal(&table, &vault_cap, &seal,
                                              plain, sizeof(plain),
                                              &plain_len) != KIRA_MACH_CAP_OK ||
        plain_len != strlen(msg) ||
        kira_ct_memcmp(plain, msg, plain_len) != 0) {
        kira_secure_zero(plain, sizeof(plain));
        kira_mach_cap_table_wipe(&table);
        return -9;
    }

    seal.ciphertext[0] ^= 0x80u;
    if (kira_mach_cap_vault_verify_and_unseal(&table, &vault_cap, &seal,
                                              plain, sizeof(plain),
                                              &plain_len) != KIRA_MACH_CAP_ERR_AUTH_FAIL) {
        kira_secure_zero(plain, sizeof(plain));
        kira_mach_cap_table_wipe(&table);
        return -10;
    }

    kira_secure_zero(plain, sizeof(plain));
    kira_mach_cap_table_wipe(&table);
    return 0;
}
