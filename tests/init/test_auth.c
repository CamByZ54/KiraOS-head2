/*
 * test_auth.c — Comprehensive Test Suite for KiraOS v0.8.0 Zero-Systemd Auth Manager
 */
#include "kira_auth.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void digest_to_hex(const uint8_t digest[KIRA_AUTH_HASH_LEN], char out[65]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < KIRA_AUTH_HASH_LEN; ++i) {
        out[i * 2]     = hex[(digest[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = hex[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

static void test_embedded_sha256_nist_vectors(void) {
    uint8_t digest[KIRA_AUTH_HASH_LEN];
    char hex[65];

    /* Vector 1: "" */
    kira_auth_sha256((const uint8_t *)"", 0, digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* Vector 2: "abc" */
    kira_auth_sha256((const uint8_t *)"abc", 3, digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Vector 3: 56-byte NIST vector (forces two-block padding) */
    const char *v3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_auth_sha256((const uint8_t *)v3, strlen(v3), digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    printf("[PASS] Embedded FIPS 180-4 SHA-256 NIST test vectors\n");
}

static void test_salted_iterated_hash_and_ct_equal(void) {
    const uint8_t salt_a[KIRA_AUTH_SALT_LEN] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };
    const uint8_t salt_b[KIRA_AUTH_SALT_LEN] = {
        16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1
    };
    uint8_t h1[KIRA_AUTH_HASH_LEN];
    uint8_t h2[KIRA_AUTH_HASH_LEN];
    uint8_t h3[KIRA_AUTH_HASH_LEN];
    uint8_t h4[KIRA_AUTH_HASH_LEN];

    assert(kira_auth_hash_password("hunter2!", salt_a, 1024, h1) == KIRA_AUTH_OK);
    assert(kira_auth_hash_password("hunter2!", salt_a, 1024, h2) == KIRA_AUTH_OK);
    assert(kira_auth_hash_password("hunter2!", salt_b, 1024, h3) == KIRA_AUTH_OK);
    assert(kira_auth_hash_password("hunter2!", salt_a, 1025, h4) == KIRA_AUTH_OK);

    /* Deterministic for identical inputs */
    assert(kira_auth_ct_equal(h1, h2, KIRA_AUTH_HASH_LEN));
    /* Different salt produces different digest */
    assert(!kira_auth_ct_equal(h1, h3, KIRA_AUTH_HASH_LEN));
    /* Different iteration count produces different digest */
    assert(!kira_auth_ct_equal(h1, h4, KIRA_AUTH_HASH_LEN));
    /* Single-bit difference rejected */
    h2[31] ^= 0x01u;
    assert(!kira_auth_ct_equal(h1, h2, KIRA_AUTH_HASH_LEN));

    /* Invalid inputs rejected */
    assert(kira_auth_hash_password("", salt_a, 1024, h1) == KIRA_AUTH_ERR_INVALID);
    assert(kira_auth_hash_password("pw", salt_a, 0, h1) == KIRA_AUTH_ERR_INVALID);
    assert(!kira_auth_ct_equal(NULL, h1, KIRA_AUTH_HASH_LEN));

    /* Memory zeroing */
    kira_auth_memzero(h1, sizeof(h1));
    uint8_t zeros[KIRA_AUTH_HASH_LEN] = {0};
    assert(kira_auth_ct_equal(h1, zeros, KIRA_AUTH_HASH_LEN));

    printf("[PASS] Salted iterated SHA-256 hashing, constant-time compare & memzero\n");
}

static void test_user_account_lifecycle(void) {
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 256,
        .max_failed_attempts = 3,
        .lockout_base_ms = 2000,
        .lockout_max_ms = 16000,
        .session_ttl_ms = 60000
    };
    kira_auth_init(&mgr, &pol);

    assert(kira_auth_user_count(&mgr) == 0);
    assert(kira_auth_user_add(&mgr, 0, "root", "/root", "RootPass#0", KIRA_AUTH_ROLE_ADMIN) == KIRA_AUTH_OK);
    assert(kira_auth_user_add(&mgr, 1000, "kira", "/home/kira", "KiraPass#1", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_OK);
    assert(kira_auth_user_count(&mgr) == 2);

    /* Duplicate UID or username rejected */
    assert(kira_auth_user_add(&mgr, 1000, "other", "/home/other", "pw", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_EXISTS);
    assert(kira_auth_user_add(&mgr, 1001, "kira", "/home/kira2", "pw", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_EXISTS);

    /* Invalid usernames / home dirs / empty passwords rejected */
    assert(kira_auth_user_add(&mgr, 1002, "bad user", "/home/u", "pw", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_INVALID);
    assert(kira_auth_user_add(&mgr, 1002, "bad:user", "/home/u", "pw", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_INVALID);
    assert(kira_auth_user_add(&mgr, 1002, "valid", "relative/path", "pw", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_INVALID);
    assert(kira_auth_user_add(&mgr, 1002, "valid", "/home/valid", "", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_ERR_INVALID);

    const kira_auth_user_t *u = kira_auth_user_find_by_name(&mgr, "kira");
    assert(u != NULL);
    assert(u->uid == 1000);
    assert(strcmp(u->home_dir, "/home/kira") == 0);
    assert(u->role == KIRA_AUTH_ROLE_USER);
    assert(u->enabled);
    assert(kira_auth_user_find_by_uid(&mgr, 1000) == u);

    /* Password update rotates salt and hash */
    uint8_t old_hash[KIRA_AUTH_HASH_LEN];
    memcpy(old_hash, u->password_hash, sizeof(old_hash));
    assert(kira_auth_user_set_password(&mgr, 1000, "NewKiraPass#2") == KIRA_AUTH_OK);
    assert(!kira_auth_ct_equal(old_hash, u->password_hash, KIRA_AUTH_HASH_LEN));

    /* Old password fails, new password succeeds */
    kira_auth_session_t sess;
    assert(kira_auth_login(&mgr, "kira", "KiraPass#1", "tty1", 10000, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "kira", "NewKiraPass#2", "tty1", 10001, &sess) == KIRA_AUTH_OK);
    assert(kira_auth_session_count(&mgr) == 1);

    /* Removing user revokes active sessions */
    assert(kira_auth_user_remove(&mgr, 1000) == KIRA_AUTH_OK);
    assert(kira_auth_user_count(&mgr) == 1);
    assert(kira_auth_session_count(&mgr) == 0);
    assert(kira_auth_user_find_by_uid(&mgr, 1000) == NULL);
    assert(kira_auth_user_remove(&mgr, 1000) == KIRA_AUTH_ERR_NOT_FOUND);

    kira_auth_destroy(&mgr);
    printf("[PASS] User account creation, validation, password rotation & removal\n");
}

static void test_failed_attempt_lockout_backoff(void) {
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 128,
        .max_failed_attempts = 3,
        .lockout_base_ms = 5000,
        .lockout_max_ms = 20000,
        .session_ttl_ms = 60000
    };
    kira_auth_init(&mgr, &pol);
    assert(kira_auth_user_add(&mgr, 1000, "alice", "/home/alice", "Secret!42", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_OK);

    /* Backoff formula verification */
    assert(kira_auth_compute_backoff_ms(&pol, 0) == 0);
    assert(kira_auth_compute_backoff_ms(&pol, 2) == 0);
    assert(kira_auth_compute_backoff_ms(&pol, 3) == 5000);
    assert(kira_auth_compute_backoff_ms(&pol, 4) == 10000);
    assert(kira_auth_compute_backoff_ms(&pol, 5) == 20000);
    assert(kira_auth_compute_backoff_ms(&pol, 6) == 20000); /* capped at max */

    kira_auth_session_t sess;
    uint64_t t = 100000;

    /* 2 failures: not locked yet */
    assert(kira_auth_login(&mgr, "alice", "wrong1", "seat0", t, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "alice", t) == 0);
    assert(kira_auth_login(&mgr, "alice", "wrong2", "seat0", t + 100, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "alice", t + 100) == 0);

    /* 3rd failure: triggers 5000 ms lockout */
    assert(kira_auth_login(&mgr, "alice", "wrong3", "seat0", t + 200, &sess) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "alice", t + 200) == 5000);

    /* Even the correct password is rejected during lockout window */
    assert(kira_auth_login(&mgr, "alice", "Secret!42", "seat0", t + 3000, &sess) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "alice", t + 3000) == 2200);

    /* After 5000 ms elapses, another failure triggers 10000 ms lockout */
    assert(kira_auth_login(&mgr, "alice", "wrong4", "seat0", t + 5200, &sess) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "alice", t + 5200) == 10000);

    /* After 10000 ms elapses, valid password succeeds and resets counters */
    assert(kira_auth_login(&mgr, "alice", "Secret!42", "seat0", t + 15200, &sess) == KIRA_AUTH_OK);
    const kira_auth_user_t *u = kira_auth_user_find_by_name(&mgr, "alice");
    assert(u->failed_attempts == 0);
    assert(u->locked_until_ms == 0);

    /* Admin clear_lockout unlocks immediately */
    assert(kira_auth_login(&mgr, "alice", "x", "seat0", t + 20000, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "alice", "x", "seat0", t + 20001, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "alice", "x", "seat0", t + 20002, &sess) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_user_clear_lockout(&mgr, 1000) == KIRA_AUTH_OK);
    assert(kira_auth_login(&mgr, "alice", "Secret!42", "seat0", t + 20003, &sess) == KIRA_AUTH_OK);

    kira_auth_destroy(&mgr);
    printf("[PASS] Exponential failed-attempt lockout backoff & admin unlock\n");
}

static void test_multi_user_sessions_and_expiry(void) {
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 128,
        .max_failed_attempts = 3,
        .lockout_base_ms = 5000,
        .lockout_max_ms = 30000,
        .session_ttl_ms = 10000
    };
    kira_auth_init(&mgr, &pol);

    assert(kira_auth_user_add(&mgr, 1000, "alice", "/home/alice", "AlicePW", KIRA_AUTH_ROLE_ADMIN) == KIRA_AUTH_OK);
    assert(kira_auth_user_add(&mgr, 1001, "bob", "/home/bob", "BobPW", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_OK);

    kira_auth_session_t s_alice1, s_alice2, s_bob, out;
    assert(kira_auth_login(&mgr, "alice", "AlicePW", "wayland-0", 1000, &s_alice1) == KIRA_AUTH_OK);
    assert(kira_auth_login(&mgr, "alice", "AlicePW", "tty2",      2000, &s_alice2) == KIRA_AUTH_OK);
    assert(kira_auth_login(&mgr, "bob",   "BobPW",   "seat1",     3000, &s_bob)    == KIRA_AUTH_OK);

    /* Tokens must be distinct 64-char hex strings */
    assert(strlen(s_alice1.token) == KIRA_AUTH_TOKEN_HEX_LEN);
    assert(strcmp(s_alice1.token, s_alice2.token) != 0);
    assert(strcmp(s_alice1.token, s_bob.token) != 0);
    assert(kira_auth_session_count(&mgr) == 3);
    assert(kira_auth_user_session_count(&mgr, 1000) == 2);
    assert(kira_auth_user_session_count(&mgr, 1001) == 1);

    /* Validate active sessions */
    assert(kira_auth_session_validate(&mgr, s_alice1.token, 5000, &out) == KIRA_AUTH_OK);
    assert(out.uid == 1000);
    assert(out.last_active_ms == 5000);
    assert(strcmp(out.seat, "wayland-0") == 0);

    /* Unknown token fails */
    char fake_token[KIRA_AUTH_TOKEN_HEX_LEN + 1];
    memset(fake_token, 'a', KIRA_AUTH_TOKEN_HEX_LEN);
    fake_token[KIRA_AUTH_TOKEN_HEX_LEN] = '\0';
    assert(kira_auth_session_validate(&mgr, fake_token, 5000, &out) == KIRA_AUTH_ERR_NOT_FOUND);

    /* Session 1 expires at t = 11000 */
    assert(kira_auth_session_validate(&mgr, s_alice1.token, 11000, &out) == KIRA_AUTH_ERR_EXPIRED);
    assert(kira_auth_session_count(&mgr) == 2);

    /* Session 2 expires at t = 12000; purge removes it while keeping Bob (expires 13000) */
    assert(kira_auth_purge_expired(&mgr, 12500) == 1);
    assert(kira_auth_session_count(&mgr) == 1);
    assert(kira_auth_session_validate(&mgr, s_bob.token, 12500, &out) == KIRA_AUTH_OK);

    /* Explicit logout */
    assert(kira_auth_logout(&mgr, s_bob.token) == KIRA_AUTH_OK);
    assert(kira_auth_session_count(&mgr) == 0);
    assert(kira_auth_logout(&mgr, s_bob.token) == KIRA_AUTH_ERR_NOT_FOUND);

    /* Disabled account cannot log in and loses existing sessions */
    assert(kira_auth_login(&mgr, "bob", "BobPW", "seat1", 20000, &s_bob) == KIRA_AUTH_OK);
    assert(kira_auth_user_set_enabled(&mgr, 1001, false) == KIRA_AUTH_OK);
    assert(kira_auth_session_count(&mgr) == 0);
    assert(kira_auth_login(&mgr, "bob", "BobPW", "seat1", 20001, &s_bob) == KIRA_AUTH_ERR_DISABLED);

    kira_auth_destroy(&mgr);
    printf("[PASS] Multi-user concurrent sessions, TTL expiry, logout & disable\n");
}

static void test_lock_screen_state_machine(void) {
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 128,
        .max_failed_attempts = 2,
        .lockout_base_ms = 4000,
        .lockout_max_ms = 16000,
        .session_ttl_ms = 60000
    };
    kira_auth_init(&mgr, &pol);

    assert(kira_auth_user_add(&mgr, 1000, "kira", "/home/kira", "UnlockMe99", KIRA_AUTH_ROLE_ADMIN) == KIRA_AUTH_OK);
    assert(kira_auth_user_add(&mgr, 1001, "guest", "/home/guest", "Guest123", KIRA_AUTH_ROLE_GUEST) == KIRA_AUTH_OK);

    kira_auth_session_t s_kira, s_guest, out;
    assert(kira_auth_login(&mgr, "kira",  "UnlockMe99", "wayland-0", 1000, &s_kira)  == KIRA_AUTH_OK);
    assert(kira_auth_login(&mgr, "guest", "Guest123",   "seat1",     1000, &s_guest) == KIRA_AUTH_OK);

    assert(!kira_auth_is_screen_locked(&mgr, s_kira.token));
    /* Unlocking an already-unlocked session returns ERR_STATE */
    assert(kira_auth_unlock_screen(&mgr, s_kira.token, "UnlockMe99", 1100) == KIRA_AUTH_ERR_STATE);

    /* Lock kira's screen */
    assert(kira_auth_lock_screen(&mgr, s_kira.token, 2000) == KIRA_AUTH_OK);
    assert(kira_auth_is_screen_locked(&mgr, s_kira.token));
    assert(!kira_auth_is_screen_locked(&mgr, s_guest.token));

    /* Validating a locked session reports SCREEN_LOCKED */
    assert(kira_auth_session_validate(&mgr, s_kira.token, 2100, &out) == KIRA_AUTH_ERR_SCREEN_LOCKED);
    assert(out.state == KIRA_SESSION_LOCKED);
    assert(out.locked_ms == 2000);

    /* Wrong password (including another user's password) fails & triggers lockout */
    assert(kira_auth_unlock_screen(&mgr, s_kira.token, "Guest123", 2200) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_is_screen_locked(&mgr, s_kira.token));
    assert(kira_auth_unlock_screen(&mgr, s_kira.token, "WrongAgain", 2300) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_is_screen_locked(&mgr, s_kira.token));

    /* Even correct password blocked until lockout expires at 2300 + 4000 = 6300 */
    assert(kira_auth_unlock_screen(&mgr, s_kira.token, "UnlockMe99", 5000) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_unlock_screen(&mgr, s_kira.token, "UnlockMe99", 6300) == KIRA_AUTH_OK);
    assert(!kira_auth_is_screen_locked(&mgr, s_kira.token));
    assert(kira_auth_session_validate(&mgr, s_kira.token, 6400, &out) == KIRA_AUTH_OK);
    assert(out.state == KIRA_SESSION_ACTIVE);

    /* Lock all sessions (e.g. system suspend) */
    assert(kira_auth_lock_all_sessions(&mgr, 7000) == 2);
    assert(kira_auth_is_screen_locked(&mgr, s_kira.token));
    assert(kira_auth_is_screen_locked(&mgr, s_guest.token));

    char status[256];
    int n = kira_auth_format_status(&mgr, status, sizeof(status));
    assert(n > 0);
    assert(strstr(status, "KiraAuth[zero-systemd]") != NULL);
    assert(strstr(status, "locked=2") != NULL);

    printf("[PASS] Lock-screen state machine, unlock backoff & lock-all:\n");
    printf("       %s\n", status);

    kira_auth_destroy(&mgr);
}

static void test_memzero_and_ct_single_bit_regression(void) {
    /* 1. Verify kira_auth_memzero() wipes every byte across multiple lengths */
    const size_t test_lens[] = {1, KIRA_AUTH_SALT_LEN, KIRA_AUTH_HASH_LEN,
                                KIRA_AUTH_TOKEN_HEX_LEN, 73};
    for (size_t t = 0; t < sizeof(test_lens) / sizeof(test_lens[0]); ++t) {
        size_t len = test_lens[t];
        uint8_t buf[96];
        /* Fill entire buffer with non-zero canary pattern */
        for (size_t i = 0; i < sizeof(buf); ++i) {
            buf[i] = (uint8_t)(0xA5u ^ (uint8_t)(i + 1u));
            if (buf[i] == 0) {
                buf[i] = 0x5Au;
            }
        }

        kira_auth_memzero(buf, len);

        const volatile uint8_t *vbuf = (const volatile uint8_t *)buf;
        for (size_t i = 0; i < len; ++i) {
            assert(vbuf[i] == 0u);
        }
        /* Trailing canary bytes must remain untouched */
        for (size_t i = len; i < sizeof(buf); ++i) {
            assert(vbuf[i] != 0u);
        }
    }

    /* NULL / zero-length no-op safety */
    uint8_t guard[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    kira_auth_memzero(NULL, 32);
    kira_auth_memzero(guard, 0);
    assert(guard[0] == 0xDEu && guard[3] == 0xEFu);

    /* 2. Exhaustive 1-bit secret mismatch across 32-byte hash (256 bit positions) */
    uint8_t hash_a[KIRA_AUTH_HASH_LEN];
    uint8_t hash_b[KIRA_AUTH_HASH_LEN];
    const uint8_t salt[KIRA_AUTH_SALT_LEN] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
    };
    assert(kira_auth_hash_password("TopSecret#2026", salt, 128, hash_a) == KIRA_AUTH_OK);
    memcpy(hash_b, hash_a, sizeof(hash_a));
    assert(kira_auth_ct_equal(hash_a, hash_b, sizeof(hash_a)));

    for (size_t byte_idx = 0; byte_idx < KIRA_AUTH_HASH_LEN; ++byte_idx) {
        for (unsigned bit = 0; bit < 8u; ++bit) {
            hash_b[byte_idx] ^= (uint8_t)(1u << bit);
            assert(!kira_auth_ct_equal(hash_a, hash_b, KIRA_AUTH_HASH_LEN));
            hash_b[byte_idx] ^= (uint8_t)(1u << bit);
            assert(kira_auth_ct_equal(hash_a, hash_b, KIRA_AUTH_HASH_LEN));
        }
    }
    kira_auth_memzero(hash_a, sizeof(hash_a));
    kira_auth_memzero(hash_b, sizeof(hash_b));

    /* 3. Exhaustive 1-bit secret mismatch across 64-byte token (512 bit positions) */
    uint8_t tok_a[KIRA_AUTH_TOKEN_HEX_LEN];
    uint8_t tok_b[KIRA_AUTH_TOKEN_HEX_LEN];
    for (size_t i = 0; i < KIRA_AUTH_TOKEN_HEX_LEN; ++i) {
        tok_a[i] = (uint8_t)('0' + (i % 10));
        tok_b[i] = tok_a[i];
    }
    assert(kira_auth_ct_equal(tok_a, tok_b, KIRA_AUTH_TOKEN_HEX_LEN));
    for (size_t byte_idx = 0; byte_idx < KIRA_AUTH_TOKEN_HEX_LEN; ++byte_idx) {
        for (unsigned bit = 0; bit < 8u; ++bit) {
            tok_b[byte_idx] ^= (uint8_t)(1u << bit);
            assert(!kira_auth_ct_equal(tok_a, tok_b, KIRA_AUTH_TOKEN_HEX_LEN));
            tok_b[byte_idx] ^= (uint8_t)(1u << bit);
        }
    }
    kira_auth_memzero(tok_a, sizeof(tok_a));
    kira_auth_memzero(tok_b, sizeof(tok_b));

    /* 4. Live session token 1-bit flip & password 1-bit flip + teardown zeroization */
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 128,
        .max_failed_attempts = 5,
        .lockout_base_ms = 5000,
        .lockout_max_ms = 20000,
        .session_ttl_ms = 60000
    };
    kira_auth_init(&mgr, &pol);
    assert(kira_auth_user_add(&mgr, 1000, "audit", "/home/audit", "PassWord!1", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_OK);

    /* 1-bit flip in password ('1' = 0x31 -> '0' = 0x30) fails cleanly */
    kira_auth_session_t sess;
    assert(kira_auth_login(&mgr, "audit", "PassWord!0", "seat0", 1000, &sess) == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "audit", "PassWord!1", "seat0", 1001, &sess) == KIRA_AUTH_OK);

    /* 1-bit flip in session token fails validate and find cleanly */
    char flipped_tok[KIRA_AUTH_TOKEN_HEX_LEN + 1];
    memcpy(flipped_tok, sess.token, sizeof(flipped_tok));
    flipped_tok[0] = (char)(flipped_tok[0] ^ 0x01);
    assert(kira_auth_session_find(&mgr, flipped_tok) == NULL);
    assert(kira_auth_session_validate(&mgr, flipped_tok, 1002, NULL) == KIRA_AUTH_ERR_NOT_FOUND);
    flipped_tok[0] = (char)(flipped_tok[0] ^ 0x01);
    flipped_tok[KIRA_AUTH_TOKEN_HEX_LEN - 1] = (char)(flipped_tok[KIRA_AUTH_TOKEN_HEX_LEN - 1] ^ 0x01);
    assert(kira_auth_session_find(&mgr, flipped_tok) == NULL);
    assert(kira_auth_session_validate(&mgr, flipped_tok, 1002, NULL) == KIRA_AUTH_ERR_NOT_FOUND);

    /* Teardown via kira_auth_destroy() must scrub every byte of mgr */
    kira_auth_destroy(&mgr);
    const volatile uint8_t *vmgr = (const volatile uint8_t *)&mgr;
    for (size_t i = 0; i < sizeof(mgr); ++i) {
        assert(vmgr[i] == 0u);
    }

    kira_auth_memzero(&sess, sizeof(sess));
    kira_auth_memzero(flipped_tok, sizeof(flipped_tok));
    printf("[PASS] Volatile memzero full-wipe & exhaustive 1-bit constant-time mismatch regression\n");
}

static bool is_all_zero_volatile(const void *ptr, size_t len) {
    const volatile unsigned char *p = (const volatile unsigned char *)ptr;
    for (size_t i = 0; i < len; ++i) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

static void test_overflow_guards_and_failure_secret_hygiene(void) {
    kira_auth_mgr_t mgr;
    kira_auth_policy_t pol = {
        .hash_iterations = 128,
        .max_failed_attempts = 2,
        .lockout_base_ms = 5000,
        .lockout_max_ms = 20000,
        .session_ttl_ms = 60000
    };
    kira_auth_init(&mgr, &pol);
    assert(kira_auth_user_add(&mgr, 1000, "hardened", "/home/hardened",
                              "StrongPass!99", KIRA_AUTH_ROLE_USER) == KIRA_AUTH_OK);

    /* 1. Backoff computation handles UINT32_MAX & zero-policy edge cases without overflow */
    assert(kira_auth_compute_backoff_ms(&pol, UINT32_MAX) == 20000ULL);
    kira_auth_policy_t zero_pol = {0};
    assert(kira_auth_compute_backoff_ms(&zero_pol, 10) == 0ULL);

    /* 2. Failed-attempt uint32_t counter saturation (must NOT wrap UINT32_MAX -> 0) */
    mgr.users[0].failed_attempts = UINT32_MAX;
    mgr.users[0].locked_until_ms = 0;
    kira_auth_session_t out_sess;
    assert(kira_auth_login(&mgr, "hardened", "WrongPass", "seat0", 10000ULL, &out_sess)
           == KIRA_AUTH_ERR_LOCKED);
    assert(mgr.users[0].failed_attempts == UINT32_MAX);
    assert(mgr.users[0].locked_until_ms == 30000ULL);

    /* 3. Lockout timestamp uint64_t overflow saturation (now + delay must saturate to UINT64_MAX) */
    assert(kira_auth_user_clear_lockout(&mgr, 1000) == KIRA_AUTH_OK);
    uint64_t near_max = UINT64_MAX - 1000ULL;
    assert(kira_auth_login(&mgr, "hardened", "Wrong1", "seat0", near_max, &out_sess)
           == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "hardened", "Wrong2", "seat0", near_max, &out_sess)
           == KIRA_AUTH_ERR_LOCKED);
    assert(mgr.users[0].locked_until_ms == UINT64_MAX);
    /* Correct password must still be rejected while locked near UINT64_MAX */
    assert(kira_auth_login(&mgr, "hardened", "StrongPass!99", "seat0",
                           UINT64_MAX - 500ULL, &out_sess) == KIRA_AUTH_ERR_LOCKED);
    assert(kira_auth_lockout_remaining_ms(&mgr, "hardened", UINT64_MAX - 500ULL) == 500ULL);

    /* 4. Session TTL expiry uint64_t overflow saturation (must NOT wrap to 0 / no-expiry) */
    assert(kira_auth_user_clear_lockout(&mgr, 1000) == KIRA_AUTH_OK);
    kira_auth_session_t live_sess;
    assert(kira_auth_login(&mgr, "hardened", "StrongPass!99", "seat0",
                           UINT64_MAX - 500ULL, &live_sess) == KIRA_AUTH_OK);
    assert(live_sess.expires_ms == UINT64_MAX);
    assert(kira_auth_session_validate(&mgr, live_sess.token,
                                      UINT64_MAX - 100ULL, &out_sess) == KIRA_AUTH_OK);

    /* 5. Auth failure paths must wipe caller-supplied out_session buffer */
    out_sess = live_sess;
    assert(!is_all_zero_volatile(&out_sess, sizeof(out_sess)));
    assert(kira_auth_login(&mgr, "hardened", "BadPass", "seat0", 50000ULL, &out_sess)
           == KIRA_AUTH_ERR_BAD_CRED);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    out_sess = live_sess;
    assert(kira_auth_login(&mgr, "nonexistent", "BadPass", "seat0", 50001ULL, &out_sess)
           == KIRA_AUTH_ERR_BAD_CRED);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    out_sess = live_sess;
    assert(kira_auth_login(&mgr, "hardened", "BadPass2", "seat0", 50002ULL, &out_sess)
           == KIRA_AUTH_ERR_LOCKED);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    out_sess = live_sess;
    assert(kira_auth_login(&mgr, "", "BadPass2", "seat0", 50003ULL, &out_sess)
           == KIRA_AUTH_ERR_INVALID);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    /* Validate failure paths must wipe out_session and expired slots */
    out_sess = live_sess;
    assert(kira_auth_session_validate(&mgr, "short_token", 50004ULL, &out_sess)
           == KIRA_AUTH_ERR_NOT_FOUND);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    char overlong_tok[KIRA_AUTH_TOKEN_HEX_LEN + 8];
    memset(overlong_tok, 'f', sizeof(overlong_tok) - 1);
    overlong_tok[sizeof(overlong_tok) - 1] = '\0';
    assert(kira_auth_session_find(&mgr, overlong_tok) == NULL);

    out_sess = live_sess;
    assert(kira_auth_session_validate(&mgr, NULL, 50004ULL, &out_sess)
           == KIRA_AUTH_ERR_INVALID);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));

    /* Trigger session expiry at UINT64_MAX and verify both out_sess and internal slot are zeroed */
    out_sess = live_sess;
    assert(kira_auth_session_validate(&mgr, live_sess.token, UINT64_MAX, &out_sess)
           == KIRA_AUTH_ERR_EXPIRED);
    assert(is_all_zero_volatile(&out_sess, sizeof(out_sess)));
    assert(is_all_zero_volatile(&mgr.sessions[0], sizeof(mgr.sessions[0])));

    /* 6. Manager audit counters saturate at UINT64_MAX and next_session_id wraps safely to 1 */
    assert(kira_auth_user_clear_lockout(&mgr, 1000) == KIRA_AUTH_OK);
    mgr.total_logins = UINT64_MAX;
    mgr.total_failures = UINT64_MAX;
    mgr.total_lockouts = UINT64_MAX;
    mgr.total_logouts = UINT64_MAX;
    mgr.next_session_id = UINT64_MAX;

    assert(kira_auth_login(&mgr, "hardened", "StrongPass!99", "seat0", 1000ULL, &live_sess)
           == KIRA_AUTH_OK);
    assert(live_sess.session_id == UINT64_MAX);
    assert(mgr.next_session_id == 1ULL);
    assert(mgr.total_logins == UINT64_MAX);

    assert(kira_auth_logout(&mgr, live_sess.token) == KIRA_AUTH_OK);
    assert(mgr.total_logouts == UINT64_MAX);
    assert(is_all_zero_volatile(&mgr.sessions[0], sizeof(mgr.sessions[0])));

    assert(kira_auth_login(&mgr, "hardened", "WrongA", "seat0", 1001ULL, NULL)
           == KIRA_AUTH_ERR_BAD_CRED);
    assert(kira_auth_login(&mgr, "hardened", "WrongB", "seat0", 1002ULL, NULL)
           == KIRA_AUTH_ERR_LOCKED);
    assert(mgr.total_failures == UINT64_MAX);
    assert(mgr.total_lockouts == UINT64_MAX);

    /* 7. User removal & manager teardown scrub all credential material */
    assert(kira_auth_user_remove(&mgr, 1000) == KIRA_AUTH_OK);
    assert(is_all_zero_volatile(&mgr.users[0], sizeof(mgr.users[0])));

    kira_auth_destroy(&mgr);
    assert(is_all_zero_volatile(&mgr, sizeof(mgr)));

    kira_auth_memzero(&live_sess, sizeof(live_sess));
    kira_auth_memzero(overlong_tok, sizeof(overlong_tok));
    printf("[PASS] Overflow guards (u32/u64 saturation) & failure/teardown secret hygiene\n");
}

int main(void) {
    printf("=== KiraOS v0.8.0 Zero-Systemd Multi-User Auth & Session Tests ===\n");
    test_embedded_sha256_nist_vectors();
    test_salted_iterated_hash_and_ct_equal();
    test_user_account_lifecycle();
    test_failed_attempt_lockout_backoff();
    test_multi_user_sessions_and_expiry();
    test_lock_screen_state_machine();
    test_memzero_and_ct_single_bit_regression();
    test_overflow_guards_and_failure_secret_hygiene();
    printf("=== ALL 8 AUTH & SESSION TEST SUITES PASSED (100%%) ===\n");
    return 0;
}
