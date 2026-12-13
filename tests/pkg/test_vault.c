/*
 * KiraOS v0.1.0-alpha Self-Contained Authenticated Credential Vault Test Suite
 * Validates RFC 8439 ChaCha20 test vector, PBKDF2/HMAC authentication,
 * lock/unlock lifecycle, secure zeroization on lock, secret put/get/del/list,
 * in-memory & serialized tamper rejection, passphrase rotation, and file I/O.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_vault.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif

static int g_passed = 0;
static int g_failed = 0;

static void check(const char *name, bool cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_passed++;
    } else {
        fprintf(stderr, "[FAIL] %s\n", name);
        g_failed++;
    }
}

static bool is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        if (buf[i] != 0U) {
            return false;
        }
    }
    return true;
}

/* Official RFC 8439 Section 2.4.2 ChaCha20 Encryption Test Vector */
static void test_rfc8439_chacha20_vector(void) {
    const uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    const uint8_t nonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
    };
    const char *plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    const uint8_t expected[114] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
        0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
        0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
        0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
        0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
        0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
        0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
        0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
        0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
        0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
        0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
        0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
        0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
        0x87, 0x4d
    };

    size_t len = strlen(plaintext);
    uint8_t ciphertext[114];
    uint8_t decrypted[114];

    kira_vault_chacha20_xor(key, nonce, 1U, (const uint8_t *)plaintext, ciphertext, len);
    check("RFC 8439 ChaCha20 encryption matches test vector",
          len == sizeof(expected) && memcmp(ciphertext, expected, sizeof(expected)) == 0);

    kira_vault_chacha20_xor(key, nonce, 1U, ciphertext, decrypted, len);
    check("RFC 8439 ChaCha20 decryption round-trip",
          memcmp(decrypted, plaintext, len) == 0);
}

static void test_zeroize_and_ct_memcmp(void) {
    uint8_t a[32];
    uint8_t b[32];
    for (size_t i = 0U; i < sizeof(a); ++i) {
        a[i] = (uint8_t)(i + 1U);
        b[i] = (uint8_t)(i + 1U);
    }

    check("ct_memcmp equal buffers returns 0", kira_vault_ct_memcmp(a, b, sizeof(a)) == 0);
    b[31] ^= 0x01U;
    check("ct_memcmp 1-bit difference returns non-zero", kira_vault_ct_memcmp(a, b, sizeof(a)) != 0);

    kira_vault_secure_zero(a, sizeof(a));
    check("secure_zero wipes buffer completely", is_all_zero(a, sizeof(a)));
}

static void test_lock_unlock_and_zeroization(void) {
    kira_vault_t vault;
    const char *pass = "KiraOS-Master-Passphrase!2026";
    const char *wrong = "KiraOS-Wrong-Passphrase!2026";

    kira_vault_status_t st = kira_vault_init(&vault, pass, strlen(pass), 1000U);
    check("vault_init succeeds", st == KIRA_VAULT_OK);
    check("vault starts unlocked", kira_vault_is_unlocked(&vault));
    check("enc_key and mac_key populated when unlocked",
          !is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          !is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));

    const char *secret_val = "sk-kira-live-9876543210";
    st = kira_vault_put(&vault, "api_token", (const uint8_t *)secret_val, strlen(secret_val));
    check("put succeeds while unlocked", st == KIRA_VAULT_OK);

    st = kira_vault_lock(&vault);
    check("vault_lock succeeds", st == KIRA_VAULT_OK);
    check("vault reports locked", !kira_vault_is_unlocked(&vault));
    check("enc_key securely zeroized on lock", is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE));
    check("mac_key securely zeroized on lock", is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));

    /* All operations must fail while locked */
    uint8_t buf[128];
    size_t out_len = 0U;
    char names[4][KIRA_VAULT_MAX_NAME_LEN];
    size_t count = 0U;

    check("put rejected while locked",
          kira_vault_put(&vault, "x", (const uint8_t *)"y", 1U) == KIRA_VAULT_ERR_LOCKED);
    check("get rejected while locked",
          kira_vault_get(&vault, "api_token", buf, sizeof(buf), &out_len) == KIRA_VAULT_ERR_LOCKED);
    check("del rejected while locked",
          kira_vault_del(&vault, "api_token") == KIRA_VAULT_ERR_LOCKED);
    check("list rejected while locked",
          kira_vault_list(&vault, names, 4U, &count) == KIRA_VAULT_ERR_LOCKED);

    /* Wrong passphrase fails and keeps keys zeroed */
    check("unlock with wrong passphrase rejected",
          kira_vault_unlock(&vault, wrong, strlen(wrong)) == KIRA_VAULT_ERR_AUTH);
    check("vault remains locked after failed unlock", !kira_vault_is_unlocked(&vault));
    check("keys remain zeroed after failed unlock",
          is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));

    /* Correct passphrase unlocks and recovers secret */
    check("unlock with correct passphrase succeeds",
          kira_vault_unlock(&vault, pass, strlen(pass)) == KIRA_VAULT_OK);
    check("vault unlocked after correct passphrase", kira_vault_is_unlocked(&vault));

    memset(buf, 0, sizeof(buf));
    st = kira_vault_get(&vault, "api_token", buf, sizeof(buf), &out_len);
    check("secret recovered intact after lock/unlock cycle",
          st == KIRA_VAULT_OK && out_len == strlen(secret_val) &&
          memcmp(buf, secret_val, out_len) == 0);

    kira_vault_destroy(&vault);
    check("vault_destroy zeroizes entire struct",
          is_all_zero((const uint8_t *)&vault, sizeof(vault)));
}

static void test_crud_and_edge_cases(void) {
    kira_vault_t vault;
    const char *pass = "crud-test-pass";
    check("crud init", kira_vault_init(&vault, pass, strlen(pass), 500U) == KIRA_VAULT_OK);

    /* Binary secret with embedded NUL bytes */
    const uint8_t bin_secret[16] = {
        0x00, 0xFF, 0x10, 0x00, 0xAB, 0xCD, 0xEF, 0x00,
        0x42, 0x24, 0x00, 0x99, 0x01, 0x02, 0x03, 0x04
    };
    check("put binary secret",
          kira_vault_put(&vault, "ssh_key", bin_secret, sizeof(bin_secret)) == KIRA_VAULT_OK);

    /* Verify ciphertext at rest is not plaintext */
    check("stored ciphertext differs from plaintext",
          memcmp(vault.entries[0].ciphertext, bin_secret, sizeof(bin_secret)) != 0);

    /* Empty secret */
    check("put empty secret",
          kira_vault_put(&vault, "empty_token", NULL, 0U) == KIRA_VAULT_OK);

    /* Max-length secret (1024 bytes) */
    uint8_t max_sec[KIRA_VAULT_MAX_SECRET_LEN];
    for (size_t i = 0U; i < sizeof(max_sec); ++i) {
        max_sec[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }
    check("put max-length secret (1024B)",
          kira_vault_put(&vault, "max_blob", max_sec, sizeof(max_sec)) == KIRA_VAULT_OK);

    /* Oversized secret rejected */
    check("put oversized secret rejected",
          kira_vault_put(&vault, "too_big", max_sec, KIRA_VAULT_MAX_SECRET_LEN + 1U) == KIRA_VAULT_ERR_INVALID);

    /* Retrieve and verify all three */
    uint8_t out[KIRA_VAULT_MAX_SECRET_LEN];
    size_t out_len = 0U;

    check("get binary secret",
          kira_vault_get(&vault, "ssh_key", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == sizeof(bin_secret) && memcmp(out, bin_secret, sizeof(bin_secret)) == 0);

    check("get empty secret",
          kira_vault_get(&vault, "empty_token", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == 0U);

    check("get buffer too small reports required length",
          kira_vault_get(&vault, "max_blob", out, 16U, &out_len) == KIRA_VAULT_ERR_BUFFER_TOO_SMALL &&
          out_len == KIRA_VAULT_MAX_SECRET_LEN);

    check("get max-length secret",
          kira_vault_get(&vault, "max_blob", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == sizeof(max_sec) && memcmp(out, max_sec, sizeof(max_sec)) == 0);

    /* Overwrite existing secret uses a fresh nonce */
    uint8_t old_nonce[KIRA_VAULT_NONCE_SIZE];
    memcpy(old_nonce, vault.entries[0].nonce, sizeof(old_nonce));
    const char *updated = "updated-ssh-key";
    check("overwrite existing secret succeeds",
          kira_vault_put(&vault, "ssh_key", (const uint8_t *)updated, strlen(updated)) == KIRA_VAULT_OK);
    check("overwrite rotates nonce",
          memcmp(old_nonce, vault.entries[0].nonce, sizeof(old_nonce)) != 0);
    check("count unchanged after overwrite", kira_vault_count(&vault) == 3U);

    /* List */
    char listed[8][KIRA_VAULT_MAX_NAME_LEN];
    size_t listed_count = 0U;
    check("list returns 3 active secrets",
          kira_vault_list(&vault, listed, 8U, &listed_count) == KIRA_VAULT_OK &&
          listed_count == 3U);

    /* Delete & zeroize slot */
    check("delete existing secret succeeds", kira_vault_del(&vault, "ssh_key") == KIRA_VAULT_OK);
    check("deleted slot is securely zeroed",
          !vault.entries[0].in_use &&
          is_all_zero(vault.entries[0].ciphertext, KIRA_VAULT_MAX_SECRET_LEN) &&
          is_all_zero(vault.entries[0].mac_tag, KIRA_VAULT_TAG_SIZE));
    check("get after delete returns NOT_FOUND",
          kira_vault_get(&vault, "ssh_key", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_NOT_FOUND);
    check("delete missing returns NOT_FOUND",
          kira_vault_del(&vault, "ssh_key") == KIRA_VAULT_ERR_NOT_FOUND);
    check("count decremented after delete", kira_vault_count(&vault) == 2U);

    /* Fill to full capacity (64 entries) */
    bool fill_ok = true;
    for (size_t i = 2U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        char kname[32];
        snprintf(kname, sizeof(kname), "key_%zu", i);
        if (kira_vault_put(&vault, kname, (const uint8_t *)"val", 3U) != KIRA_VAULT_OK) {
            fill_ok = false;
            break;
        }
    }
    check("fill vault to max capacity (64 entries)", fill_ok && kira_vault_count(&vault) == KIRA_VAULT_MAX_ENTRIES);
    check("65th secret returns ERR_FULL",
          kira_vault_put(&vault, "overflow_key", (const uint8_t *)"x", 1U) == KIRA_VAULT_ERR_FULL);

    kira_vault_destroy(&vault);
}

static void test_tamper_rejection(void) {
    kira_vault_t vault;
    const char *pass = "tamper-test-pass";
    check("tamper init", kira_vault_init(&vault, pass, strlen(pass), 500U) == KIRA_VAULT_OK);

    const char *sec_a = "top-secret-alpha";
    const char *sec_b = "top-secret-bravo";
    check("put alpha & bravo",
          kira_vault_put(&vault, "alpha", (const uint8_t *)sec_a, strlen(sec_a)) == KIRA_VAULT_OK &&
          kira_vault_put(&vault, "bravo", (const uint8_t *)sec_b, strlen(sec_b)) == KIRA_VAULT_OK);

    uint8_t out[64];
    size_t out_len = 0U;

    /* 1. Flip 1 bit in ciphertext */
    vault.entries[0].ciphertext[0] ^= 0x01U;
    check("1-bit ciphertext tamper rejected",
          kira_vault_get(&vault, "alpha", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_TAMPERED);
    vault.entries[0].ciphertext[0] ^= 0x01U; /* restore */

    /* 2. Flip 1 bit in nonce */
    vault.entries[0].nonce[5] ^= 0x80U;
    check("1-bit nonce tamper rejected",
          kira_vault_get(&vault, "alpha", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_TAMPERED);
    vault.entries[0].nonce[5] ^= 0x80U; /* restore */

    /* 3. Flip 1 bit in MAC tag */
    vault.entries[0].mac_tag[31] ^= 0x04U;
    check("1-bit MAC tag tamper rejected",
          kira_vault_get(&vault, "alpha", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_TAMPERED);
    vault.entries[0].mac_tag[31] ^= 0x04U; /* restore */

    /* 4. Cross-entry substitution attack: copy bravo's nonce+ciphertext+tag into alpha */
    kira_vault_entry_t saved_alpha = vault.entries[0];
    memcpy(vault.entries[0].nonce, vault.entries[1].nonce, KIRA_VAULT_NONCE_SIZE);
    memcpy(vault.entries[0].ciphertext, vault.entries[1].ciphertext, KIRA_VAULT_MAX_SECRET_LEN);
    memcpy(vault.entries[0].mac_tag, vault.entries[1].mac_tag, KIRA_VAULT_TAG_SIZE);
    vault.entries[0].secret_len = vault.entries[1].secret_len;
    check("cross-entry substitution attack rejected (AAD binds secret name)",
          kira_vault_get(&vault, "alpha", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_TAMPERED);
    vault.entries[0] = saved_alpha; /* restore */

    /* Confirm restored alpha still decrypts cleanly */
    check("restored alpha decrypts cleanly",
          kira_vault_get(&vault, "alpha", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == strlen(sec_a) && memcmp(out, sec_a, out_len) == 0);

    kira_vault_destroy(&vault);
}

static void test_passphrase_rotation(void) {
    kira_vault_t vault;
    const char *old_pass = "old-passphrase-1";
    const char *new_pass = "new-passphrase-2";

    check("rotation init", kira_vault_init(&vault, old_pass, strlen(old_pass), 500U) == KIRA_VAULT_OK);
    check("rotation put",
          kira_vault_put(&vault, "wifi_psk", (const uint8_t *)"Hunter2-KiraNet", 15U) == KIRA_VAULT_OK);

    uint8_t old_salt[KIRA_VAULT_SALT_SIZE];
    memcpy(old_salt, vault.salt, sizeof(old_salt));

    check("change_passphrase rejects wrong old passphrase",
          kira_vault_change_passphrase(&vault, "wrong", 5U, new_pass, strlen(new_pass)) == KIRA_VAULT_ERR_AUTH);

    check("change_passphrase succeeds with valid old passphrase",
          kira_vault_change_passphrase(&vault, old_pass, strlen(old_pass), new_pass, strlen(new_pass)) == KIRA_VAULT_OK);
    check("salt rotated on passphrase change",
          memcmp(old_salt, vault.salt, sizeof(old_salt)) != 0);

    kira_vault_lock(&vault);
    check("old passphrase no longer unlocks vault",
          kira_vault_unlock(&vault, old_pass, strlen(old_pass)) == KIRA_VAULT_ERR_AUTH);
    check("new passphrase unlocks vault",
          kira_vault_unlock(&vault, new_pass, strlen(new_pass)) == KIRA_VAULT_OK);

    uint8_t out[64];
    size_t out_len = 0U;
    check("secret intact after passphrase rotation",
          kira_vault_get(&vault, "wifi_psk", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == 15U && memcmp(out, "Hunter2-KiraNet", 15U) == 0);

    kira_vault_destroy(&vault);
}

static void test_serialization_and_file_persistence(void) {
    kira_vault_t vault;
    const char *pass = "persist-pass-2026";
    check("persist init", kira_vault_init(&vault, pass, strlen(pass), 500U) == KIRA_VAULT_OK);
    check("persist put secrets",
          kira_vault_put(&vault, "db_url", (const uint8_t *)"postgres://kira:secret@localhost/os", 35U) == KIRA_VAULT_OK &&
          kira_vault_put(&vault, "oauth_refresh", (const uint8_t *)"rt_0192837465", 13U) == KIRA_VAULT_OK);

    /* Query required size, then serialize */
    size_t req_len = 0U;
    check("serialize size query",
          kira_vault_serialize(&vault, NULL, 0U, &req_len) == KIRA_VAULT_ERR_BUFFER_TOO_SMALL &&
          req_len > 96U);

    uint8_t *blob = (uint8_t *)malloc(req_len);
    check("allocate blob buffer", blob != NULL);

    size_t actual_len = 0U;
    check("serialize succeeds",
          kira_vault_serialize(&vault, blob, req_len, &actual_len) == KIRA_VAULT_OK &&
          actual_len == req_len);

    /* Deserialize round-trip */
    kira_vault_t loaded;
    check("deserialize succeeds with correct passphrase",
          kira_vault_deserialize(&loaded, blob, actual_len, pass, strlen(pass)) == KIRA_VAULT_OK);
    check("deserialized entry count matches", kira_vault_count(&loaded) == 2U);

    uint8_t out[64];
    size_t out_len = 0U;
    check("deserialized db_url matches",
          kira_vault_get(&loaded, "db_url", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == 35U && memcmp(out, "postgres://kira:secret@localhost/os", 35U) == 0);
    check("deserialized oauth_refresh matches",
          kira_vault_get(&loaded, "oauth_refresh", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == 13U && memcmp(out, "rt_0192837465", 13U) == 0);
    kira_vault_destroy(&loaded);

    /* Wrong passphrase on deserialize */
    check("deserialize rejects wrong passphrase",
          kira_vault_deserialize(&loaded, blob, actual_len, "badpass", 7U) == KIRA_VAULT_ERR_AUTH);

    /* Tamper blob payload byte */
    blob[actual_len - 40U] ^= 0x01U;
    check("deserialize rejects 1-bit payload tamper",
          kira_vault_deserialize(&loaded, blob, actual_len, pass, strlen(pass)) == KIRA_VAULT_ERR_TAMPERED);
    blob[actual_len - 40U] ^= 0x01U;

    /* Tamper trailing envelope MAC byte */
    blob[actual_len - 1U] ^= 0x80U;
    check("deserialize rejects 1-bit envelope MAC tamper",
          kira_vault_deserialize(&loaded, blob, actual_len, pass, strlen(pass)) == KIRA_VAULT_ERR_TAMPERED);
    blob[actual_len - 1U] ^= 0x80U;

    /* Corrupt magic header */
    blob[0] = 'X';
    check("deserialize rejects invalid magic",
          kira_vault_deserialize(&loaded, blob, actual_len, pass, strlen(pass)) == KIRA_VAULT_ERR_FORMAT);
    blob[0] = 'K';

    free(blob);

    /* File save/load round-trip */
    const char *tmp_path = "/tmp/kira_vault_v080_test.kvlt";
    check("save_file succeeds", kira_vault_save_file(&vault, tmp_path) == KIRA_VAULT_OK);

    kira_vault_t from_file;
    check("load_file succeeds",
          kira_vault_load_file(&from_file, tmp_path, pass, strlen(pass)) == KIRA_VAULT_OK);
    check("load_file secret matches",
          kira_vault_get(&from_file, "oauth_refresh", out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == 13U && memcmp(out, "rt_0192837465", 13U) == 0);

    remove(tmp_path);
    kira_vault_destroy(&from_file);
    kira_vault_destroy(&vault);
}

static void test_memzero_and_key_bounds(void) {
    /* Verify kira_vault_memzero() directly */
    uint8_t buf[64];
    for (size_t i = 0U; i < sizeof(buf); ++i) {
        buf[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
    }

    /* NULL and zero-length calls must be safe no-ops */
    kira_vault_memzero(NULL, 32U);
    kira_vault_memzero(buf, 0U);
    check("memzero zero-length preserves buffer", buf[0] == 0xA5U && buf[63] == (uint8_t)(0xA5U ^ 63U));

    /* Partial zeroization scrubs exact prefix only */
    kira_vault_memzero(buf, 16U);
    check("memzero partial wipes prefix and preserves tail",
          is_all_zero(buf, 16U) && buf[16] == (uint8_t)(0xA5U ^ 16U));

    /* Full zeroization scrubs entire buffer */
    kira_vault_memzero(buf, sizeof(buf));
    check("memzero wipes entire buffer completely", is_all_zero(buf, sizeof(buf)));

    /* Key name bounds: NULL, empty, max valid (63), and oversized (64, 80) */
    kira_vault_t vault;
    const char *pass = "bounds-and-lock-zero-pass";
    check("bounds test vault_init succeeds",
          kira_vault_init(&vault, pass, strlen(pass), 500U) == KIRA_VAULT_OK);

    const uint8_t secret[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t out[16];
    size_t out_len = 0U;

    check("put rejects NULL key name",
          kira_vault_put(&vault, NULL, secret, sizeof(secret)) == KIRA_VAULT_ERR_INVALID);
    check("get rejects NULL key name",
          kira_vault_get(&vault, NULL, out, sizeof(out), &out_len) == KIRA_VAULT_ERR_INVALID);
    check("del rejects NULL key name",
          kira_vault_del(&vault, NULL) == KIRA_VAULT_ERR_INVALID);

    check("put rejects empty key name",
          kira_vault_put(&vault, "", secret, sizeof(secret)) == KIRA_VAULT_ERR_INVALID);
    check("get rejects empty key name",
          kira_vault_get(&vault, "", out, sizeof(out), &out_len) == KIRA_VAULT_ERR_INVALID);
    check("del rejects empty key name",
          kira_vault_del(&vault, "") == KIRA_VAULT_ERR_INVALID);

    char max_valid_name[KIRA_VAULT_MAX_NAME_LEN];
    memset(max_valid_name, 'k', KIRA_VAULT_MAX_NAME_LEN - 1U);
    max_valid_name[KIRA_VAULT_MAX_NAME_LEN - 1U] = '\0';

    char oversized_exact[KIRA_VAULT_MAX_NAME_LEN + 1U];
    memset(oversized_exact, 'x', KIRA_VAULT_MAX_NAME_LEN);
    oversized_exact[KIRA_VAULT_MAX_NAME_LEN] = '\0';

    char oversized_long[81];
    memset(oversized_long, 'y', 80U);
    oversized_long[80] = '\0';

    check("put accepts max-length key name (63 chars)",
          kira_vault_put(&vault, max_valid_name, secret, sizeof(secret)) == KIRA_VAULT_OK);
    check("get accepts max-length key name (63 chars)",
          kira_vault_get(&vault, max_valid_name, out, sizeof(out), &out_len) == KIRA_VAULT_OK &&
          out_len == sizeof(secret) && memcmp(out, secret, sizeof(secret)) == 0);

    check("put rejects oversized key name (64 chars)",
          kira_vault_put(&vault, oversized_exact, secret, sizeof(secret)) == KIRA_VAULT_ERR_INVALID);
    check("get rejects oversized key name (64 chars)",
          kira_vault_get(&vault, oversized_exact, out, sizeof(out), &out_len) == KIRA_VAULT_ERR_INVALID);
    check("del rejects oversized key name (64 chars)",
          kira_vault_del(&vault, oversized_exact) == KIRA_VAULT_ERR_INVALID);
    check("put rejects oversized key name (80 chars)",
          kira_vault_put(&vault, oversized_long, secret, sizeof(secret)) == KIRA_VAULT_ERR_INVALID);
    check("entry count unaffected by rejected key names", kira_vault_count(&vault) == 1U);

    /* Lock-time memory zeroization across repeated unlock/lock cycles */
    check("keys non-zero before lock",
          !is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          !is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));
    check("lock succeeds on cycle 1", kira_vault_lock(&vault) == KIRA_VAULT_OK);
    check("enc_key and mac_key zeroized on lock cycle 1",
          is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));

    check("unlock succeeds on cycle 2",
          kira_vault_unlock(&vault, pass, strlen(pass)) == KIRA_VAULT_OK);
    check("keys repopulated after unlock",
          !is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          !is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));
    check("lock succeeds on cycle 2", kira_vault_lock(&vault) == KIRA_VAULT_OK);
    check("enc_key and mac_key zeroized on lock cycle 2",
          is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));

    kira_vault_destroy(&vault);
    check("destroy zeroizes entire vault after bounds test",
          is_all_zero((const uint8_t *)&vault, sizeof(vault)));
}

static void test_w18_hardening_regressions(void) {
    const char *pass = "w18-hardening-passphrase";
    const char *new_pass = "w18-hardening-new-pass";

    /* 1. KIRA_VAULT_ERR_ENTROPY strerror mapping */
    check("KIRA_VAULT_ERR_ENTROPY has dedicated strerror",
          KIRA_VAULT_ERR_ENTROPY == -10 &&
          strcmp(kira_vault_strerror(KIRA_VAULT_ERR_ENTROPY), "Unknown vault error") != 0);

    /* 2. KDF iteration cap: 0xFFFFFFFF and MAX+1 rejected immediately */
    kira_vault_t bad_v;
    check("init rejects kdf_iterations = 0xFFFFFFFF immediately",
          kira_vault_init(&bad_v, pass, strlen(pass), 0xFFFFFFFFU) == KIRA_VAULT_ERR_INVALID);
    check("init rejects kdf_iterations = MAX + 1 immediately",
          kira_vault_init(&bad_v, pass, strlen(pass), KIRA_VAULT_MAX_KDF_ITER + 1U) == KIRA_VAULT_ERR_INVALID);

    kira_vault_t vault;
    check("w18 vault init succeeds",
          kira_vault_init(&vault, pass, strlen(pass), 500U) == KIRA_VAULT_OK);
    check("w18 vault put succeeds",
          kira_vault_put(&vault, "secret_k", (const uint8_t *)"super-secret-value", 18U) == KIRA_VAULT_OK);

    /* Patch serialized blob header [8..11] to kdf_iterations = 0xFFFFFFFF */
    size_t req_len = 0U;
    check("w18 serialize size query",
          kira_vault_serialize(&vault, NULL, 0U, &req_len) == KIRA_VAULT_ERR_BUFFER_TOO_SMALL);
    uint8_t *blob = (uint8_t *)malloc(req_len);
    check("w18 allocate blob", blob != NULL);
    size_t actual_len = 0U;
    check("w18 serialize succeeds",
          kira_vault_serialize(&vault, blob, req_len, &actual_len) == KIRA_VAULT_OK);

    blob[8]  = 0xFFU;
    blob[9]  = 0xFFU;
    blob[10] = 0xFFU;
    blob[11] = 0xFFU;
    check("deserialize rejects kdf_iterations = 0xFFFFFFFF immediately",
          kira_vault_deserialize(&bad_v, blob, actual_len, pass, strlen(pass)) == KIRA_VAULT_ERR_FORMAT);
    free(blob);

    /* In-memory kdf_iterations = 0xFFFFFFFF rejected on unlock & change_passphrase */
    kira_vault_t capped_v = vault;
    capped_v.kdf_iterations = 0xFFFFFFFFU;
    check("unlock rejects kdf_iterations = 0xFFFFFFFF immediately",
          kira_vault_unlock(&capped_v, pass, strlen(pass)) == KIRA_VAULT_ERR_FORMAT);
    check("change_passphrase rejects kdf_iterations = 0xFFFFFFFF immediately",
          kira_vault_change_passphrase(&capped_v, pass, strlen(pass),
                                       new_pass, strlen(new_pass)) == KIRA_VAULT_ERR_FORMAT);
    kira_vault_destroy(&capped_v);

    /* 3. out_buf zeroed on KIRA_VAULT_ERR_TAMPERED */
    uint8_t out_buf[64];
    size_t out_len = 99U;
    memset(out_buf, 0xCC, sizeof(out_buf));
    vault.entries[0].ciphertext[0] ^= 0x01U;
    check("tampered get returns ERR_TAMPERED and zeroes out_buf",
          kira_vault_get(&vault, "secret_k", out_buf, sizeof(out_buf), &out_len) == KIRA_VAULT_ERR_TAMPERED &&
          is_all_zero(out_buf, sizeof(out_buf)) && out_len == 0U);
    vault.entries[0].ciphertext[0] ^= 0x01U;

    memset(out_buf, 0xDD, sizeof(out_buf));
    out_len = 77U;
    size_t saved_len = vault.entries[0].secret_len;
    vault.entries[0].secret_len = KIRA_VAULT_MAX_SECRET_LEN + 1U;
    check("oversized secret_len tamper zeroes out_buf",
          kira_vault_get(&vault, "secret_k", out_buf, sizeof(out_buf), &out_len) == KIRA_VAULT_ERR_TAMPERED &&
          is_all_zero(out_buf, sizeof(out_buf)) && out_len == 0U);
    vault.entries[0].secret_len = saved_len;

    /* 4. Atomic 0600 persistence & symlink / non-regular file rejection */
    const char *save_path = "kira_vault_w18_0600_test.kvlt";
    const char *link_path = "kira_vault_w18_symlink_test.kvlt";
    unlink(save_path);
    unlink(link_path);

    check("atomic save_file succeeds", kira_vault_save_file(&vault, save_path) == KIRA_VAULT_OK);

    struct stat st;
    check("saved vault file is regular with mode 0600",
          stat(save_path, &st) == 0 && S_ISREG(st.st_mode) && ((st.st_mode & 0777) == 0600));

    /* Atomic overwrite preserves 0600 and updates content */
    check("put second secret before atomic overwrite",
          kira_vault_put(&vault, "second_k", (const uint8_t *)"v2-value", 8U) == KIRA_VAULT_OK);
    check("atomic overwrite save_file succeeds", kira_vault_save_file(&vault, save_path) == KIRA_VAULT_OK);
    check("overwritten vault file remains regular with mode 0600",
          stat(save_path, &st) == 0 && S_ISREG(st.st_mode) && ((st.st_mode & 0777) == 0600));

    kira_vault_t reloaded;
    check("load_file reads atomically overwritten vault",
          kira_vault_load_file(&reloaded, save_path, pass, strlen(pass)) == KIRA_VAULT_OK &&
          kira_vault_count(&reloaded) == 2U);
    kira_vault_destroy(&reloaded);

    /* Symlink rejection on load_file */
    check("create symlink to vault file", symlink(save_path, link_path) == 0);
    check("load_file rejects symlink via O_NOFOLLOW",
          kira_vault_load_file(&reloaded, link_path, pass, strlen(pass)) == KIRA_VAULT_ERR_IO);

    /* Non-regular file (directory) rejection on load_file */
    check("load_file rejects directory via S_ISREG",
          kira_vault_load_file(&reloaded, ".", pass, strlen(pass)) == KIRA_VAULT_ERR_IO);

    unlink(link_path);
    unlink(save_path);

    /* 5. Atomic passphrase rotation leaves vault unchanged on tamper error */
    uint8_t orig_salt[KIRA_VAULT_SALT_SIZE];
    uint8_t orig_verifier[KIRA_VAULT_TAG_SIZE];
    memcpy(orig_salt, vault.salt, sizeof(orig_salt));
    memcpy(orig_verifier, vault.auth_verifier, sizeof(orig_verifier));

    vault.entries[0].mac_tag[0] ^= 0x80U;
    check("change_passphrase rejects tampered entry without mutating vault",
          kira_vault_change_passphrase(&vault, pass, strlen(pass),
                                       new_pass, strlen(new_pass)) == KIRA_VAULT_ERR_TAMPERED &&
          memcmp(orig_salt, vault.salt, sizeof(orig_salt)) == 0 &&
          memcmp(orig_verifier, vault.auth_verifier, sizeof(orig_verifier)) == 0);
    vault.entries[0].mac_tag[0] ^= 0x80U;

    kira_vault_destroy(&vault);
}

static void test_w20_secure_zero_and_harden_process(void) {
    /* 1. kira_vault_secure_zero NULL/zero-length safety & partial/full wipe */
    unsigned char secret_buf[48];
    for (size_t i = 0U; i < sizeof(secret_buf); ++i) {
        secret_buf[i] = (unsigned char)(0x5AU ^ (unsigned char)i);
    }

    kira_vault_secure_zero(NULL, 32U);
    kira_vault_secure_zero(secret_buf, 0U);
    check("w20 secure_zero(buf, 0) preserves buffer",
          secret_buf[0] == 0x5AU && secret_buf[47] == (unsigned char)(0x5AU ^ 47U));

    kira_vault_secure_zero(secret_buf, 16U);
    const volatile unsigned char *vp = (const volatile unsigned char *)secret_buf;
    bool prefix_zero = true;
    for (size_t i = 0U; i < 16U; ++i) {
        if (vp[i] != 0U) {
            prefix_zero = false;
            break;
        }
    }
    check("w20 secure_zero partial wipe clears prefix and preserves tail",
          prefix_zero && vp[16] == (unsigned char)(0x5AU ^ 16U));

    kira_vault_secure_zero(secret_buf, sizeof(secret_buf));
    bool all_zero = true;
    for (size_t i = 0U; i < sizeof(secret_buf); ++i) {
        if (vp[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    check("w20 secure_zero full wipe clears all bytes", all_zero);

    /* 2. Key/secret teardown paths wipe sensitive material */
    kira_vault_t vault;
    const char *pass = "w20-teardown-passphrase";
    check("w20 vault init succeeds",
          kira_vault_init(&vault, pass, strlen(pass), 256U) == KIRA_VAULT_OK);
    check("w20 vault put succeeds",
          kira_vault_put(&vault, "session_key", (const uint8_t *)"top-secret-session", 18U) == KIRA_VAULT_OK);
    check("w20 vault lock wipes enc_key and mac_key",
          kira_vault_lock(&vault) == KIRA_VAULT_OK &&
          is_all_zero(vault.enc_key, KIRA_VAULT_KEY_SIZE) &&
          is_all_zero(vault.mac_key, KIRA_VAULT_KEY_SIZE));
    kira_vault_destroy(&vault);
    check("w20 vault destroy wipes entire vault structure",
          is_all_zero((const uint8_t *)&vault, sizeof(vault)));

    /* 3. kira_vault_harden_process disables core dumps (PR_SET_DUMPABLE=0) */
    check("w20 kira_vault_harden_process returns 0",
          kira_vault_harden_process() == 0);
#if defined(__linux__) && defined(PR_GET_DUMPABLE)
    check("w20 PR_GET_DUMPABLE is 0 after harden_process",
          prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) == 0);
    check("w20 kira_vault_harden_process is idempotent",
          kira_vault_harden_process() == 0 &&
          prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) == 0);
#endif
}

int main(void) {
    printf("=== KiraOS v0.1.0-alpha Credential Vault Test Suite ===\n");
    test_rfc8439_chacha20_vector();
    test_zeroize_and_ct_memcmp();
    test_lock_unlock_and_zeroization();
    test_crud_and_edge_cases();
    test_tamper_rejection();
    test_passphrase_rotation();
    test_serialization_and_file_persistence();
    test_memzero_and_key_bounds();
    test_w18_hardening_regressions();
    test_w20_secure_zero_and_harden_process();

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
