/*
 * Adversarial hardening test suite for Team 1 Darwin / Linux 7 security modules:
 *   - kira_sip_gate (SIP CSR, canonical path validation, pending queue, CodeDirectory DER/JIT)
 *   - kira_seclave_vault (lock-state transitions, biometric backoff/overflow, zeroization)
 *   - kira_linux7_landlock (ABI v1-v8 rulesets, W^X mseal, scx clamp, pidfd, Darwin VFS)
 *   - kira_mach_cap (HMAC capability ports, ABA generation, SIP delegation, enclave vault)
 */

#include "kira_sip_gate.h"
#include "kira_seclave_vault.h"
#include "kira_linux7_landlock.h"
#include "kira_mach_cap.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void test_sip_gate_hardening(void) {
    CHECK(kira_sip_gate_selftest() == 0, "sip_gate builtin selftest");
    CHECK(kira_seclave_sip_w48_selftest() == 0, "sip_gate extended selftest");

    /* Regression: tiny output buffers must never trigger memcmp over-read */
    char tiny2[2] = {0, 0};
    char tiny4[4] = {0, 0, 0, 0};
    char tiny8[8] = {0};
    CHECK(kira_sip_validate_canonical_path("/", 1u, tiny2, sizeof(tiny2)) == KIRA_SIP_OK &&
          strcmp(tiny2, "/") == 0, "validate_canonical_path root in 2-byte buffer");
    CHECK(kira_sip_validate_canonical_path("/a", 2u, tiny4, sizeof(tiny4)) == KIRA_SIP_OK &&
          strcmp(tiny4, "/a") == 0, "validate_canonical_path /a in 4-byte buffer");
    CHECK(kira_sip_validate_canonical_path("/etc", 4u, tiny8, sizeof(tiny8)) == KIRA_SIP_OK &&
          strcmp(tiny8, "/etc") == 0, "validate_canonical_path /etc in 8-byte buffer");
    CHECK(kira_sip_validate_canonical_path("/a", 2u, tiny2, sizeof(tiny2)) == KIRA_SIP_ERR_INVAL,
          "validate_canonical_path rejects len >= cap");

    /* Protected prefix boundaries and deep path overflow */
    CHECK(kira_sip_is_protected_path("/System"), "exact /System protected");
    CHECK(kira_sip_is_protected_path("/etc/kira"), "exact /etc/kira protected");
    CHECK(!kira_sip_is_protected_path("/etc/kira2"), "sibling /etc/kira2 not protected");
    CHECK(!kira_sip_is_protected_path("/usr2/bin"), "sibling /usr2/bin not protected");
    CHECK(kira_sip_is_protected_path("relative/path"), "relative path fails closed");
    CHECK(kira_sip_is_protected_path(NULL), "NULL path fails closed");

    char deep_path[300];
    char deep_out[300];
    size_t pos = 0u;
    for (size_t i = 0u; i < 130u; ++i) {
        deep_path[pos++] = '/';
        deep_path[pos++] = 'a';
    }
    deep_path[pos] = '\0';
    CHECK(kira_sip_validate_canonical_path(deep_path, pos, deep_out, sizeof(deep_out)) ==
          KIRA_SIP_ERR_OVERFLOW, "segment depth > 128 rejected");

    /* Non-NUL-terminated event path must fail closed */
    kira_sip_gate_t gate;
    CHECK(kira_sip_gate_init(&gate, 100, KIRA_CSR_ENFORCING_DEFAULT, 50u) == KIRA_SIP_OK,
          "sip gate init");
    kira_sip_fanotify_event_t ev;
    kira_sip_response_t resp;
    memset(&ev, 0, sizeof(ev));
    ev.pid = 200;
    ev.core_id = 0u;
    ev.op = KIRA_SIP_OP_WRITE_PERM;
    ev.event_ts_ms = 1000ULL;
    memset(ev.path, 'x', sizeof(ev.path));
    ev.path[0] = '/';
    CHECK(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_OK &&
          resp.decision == KIRA_SIP_DECISION_DENY &&
          resp.reason == KIRA_SIP_REASON_INVALID_PATH,
          "non-NUL-terminated ev.path fails closed");

    /* Reentrancy deadlock guard on active core */
    memset(ev.path, 0, sizeof(ev.path));
    memcpy(ev.path, "/System/Library", 16u);
    CHECK(kira_sip_core_enter(&gate, 0u) == KIRA_SIP_OK, "core_enter(0)");
    CHECK(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_OK &&
          resp.decision == KIRA_SIP_DECISION_ALLOW &&
          resp.reason == KIRA_SIP_REASON_RECURSION_BYPASS,
          "same-core recursion bypass");
    CHECK(kira_sip_core_leave(&gate, 0u) == KIRA_SIP_OK, "core_leave(0)");
    CHECK(kira_sip_core_enter(&gate, KIRA_SIP_MAX_CORES) == KIRA_SIP_ERR_INVAL,
          "invalid core_id rejected");

    /* Pending queue capacity, overflow, wrap-around, and corrupted index guard */
    for (uint32_t i = 0u; i < KIRA_SIP_MAX_PENDING; ++i) {
        CHECK(kira_sip_enqueue_pending(&gate, &ev) == KIRA_SIP_OK, "enqueue pending slot");
    }
    CHECK(kira_sip_enqueue_pending(&gate, &ev) == KIRA_SIP_ERR_OVERFLOW,
          "enqueue past KIRA_SIP_MAX_PENDING overflows fail-closed");
    kira_sip_response_t resps[4];
    size_t drained = 0u;
    CHECK(kira_sip_drain_pending(&gate, 1010ULL, resps, 4u, &drained) == KIRA_SIP_OK &&
          drained == 4u, "drain partial pending queue");
    for (uint32_t i = 0u; i < 4u; ++i) {
        CHECK(kira_sip_enqueue_pending(&gate, &ev) == KIRA_SIP_OK, "enqueue wrap-around");
    }
    gate.pending_head = KIRA_SIP_MAX_PENDING;
    CHECK(kira_sip_drain_pending(&gate, 1010ULL, resps, 4u, &drained) == KIRA_SIP_ERR_INVAL,
          "corrupted pending_head rejected");
    gate.pending_head = 0u;
    gate.pending_count = KIRA_SIP_MAX_PENDING + 1u;
    CHECK(kira_sip_drain_pending(&gate, 1010ULL, resps, 4u, &drained) == KIRA_SIP_ERR_INVAL,
          "corrupted pending_count rejected");

    /* CodeDirectory DER parser adversarial inputs & parity bounds */
    kira_codedir_ctx_t cd;
    uint8_t cdhash[KIRA_SIP_DIGEST_LEN];
    memset(cdhash, 0x42, sizeof(cdhash));
    CHECK(kira_codedir_init(&cd, cdhash, KIRA_CS_HARD) == KIRA_SIP_ERR_DENIED,
          "codedir requires both CS_HARD and CS_KILL");
    CHECK(kira_codedir_init(&cd, cdhash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_OK,
          "codedir init with CS_HARD | CS_KILL");

    /* Valid DER: SEQUENCE { SEQUENCE { UTF8String("jit"), BOOLEAN(true) } } */
    const uint8_t valid_der[] = {
        0x30u, 0x0Au,
        0x30u, 0x08u,
        0x0Cu, 0x03u, 'j', 'i', 't',
        0x01u, 0x01u, 0xFFu
    };
    /* Indefinite length BER */
    const uint8_t indef_der[] = { 0x30u, 0x80u, 0x00u, 0x00u };
    /* Non-minimal long-form length (< 128) */
    const uint8_t nonmin_der[] = { 0x30u, 0x81u, 0x00u };
    /* Non-canonical BOOLEAN (0x01 instead of 0xFF) */
    const uint8_t badbool_der[] = {
        0x30u, 0x0Au, 0x30u, 0x08u, 0x0Cu, 0x03u, 'j', 'i', 't', 0x01u, 0x01u, 0x01u
    };
    /* Invalid UTF-8 surrogate (ED A0 80) */
    const uint8_t badutf8_der[] = {
        0x30u, 0x0Au, 0x30u, 0x08u, 0x0Cu, 0x03u, 0xEDu, 0xA0u, 0x80u, 0x01u, 0x01u, 0xFFu
    };
    /* Trailing byte */
    const uint8_t trail_der[] = {
        0x30u, 0x0Au, 0x30u, 0x08u, 0x0Cu, 0x03u, 'j', 'i', 't', 0x01u, 0x01u, 0xFFu, 0x00u
    };

    CHECK(kira_codedir_parse_der_entitlements(&cd, indef_der, sizeof(indef_der)) == KIRA_SIP_ERR_INVAL,
          "DER rejects BER indefinite length");
    CHECK(kira_codedir_parse_der_entitlements(&cd, nonmin_der, sizeof(nonmin_der)) == KIRA_SIP_ERR_INVAL,
          "DER rejects non-minimal length");
    CHECK(kira_codedir_parse_der_entitlements(&cd, badbool_der, sizeof(badbool_der)) == KIRA_SIP_ERR_INVAL,
          "DER rejects non-canonical BOOLEAN");
    CHECK(kira_codedir_parse_der_entitlements(&cd, badutf8_der, sizeof(badutf8_der)) == KIRA_SIP_ERR_INVAL,
          "DER rejects UTF-8 surrogate");
    CHECK(kira_codedir_parse_der_entitlements(&cd, trail_der, sizeof(trail_der)) == KIRA_SIP_ERR_INVAL,
          "DER rejects trailing bytes");
    CHECK(kira_codedir_parse_der_entitlements(&cd, valid_der, sizeof(valid_der)) == KIRA_SIP_OK,
          "DER accepts valid canonical entitlement");

    uint32_t kh = kira_codedir_hash_key((const uint8_t *)"jit", 3u);
    uint8_t bv = 1u;
    CHECK(kira_codedir_verify_xml_der_parity(&cd, &kh, &bv, 1u) == KIRA_SIP_OK,
          "XML/DER parity matches");
    bv = 0u;
    CHECK(kira_codedir_verify_xml_der_parity(&cd, &kh, &bv, 1u) == KIRA_SIP_ERR_DENIED,
          "XML/DER parity rejects bool mismatch");

    /* Regression: corrupted entitlement_count > MAX must fail safely without OOB/shift UB */
    cd.entitlement_count = 33u;
    CHECK(kira_codedir_verify_xml_der_parity(&cd, &kh, &bv, 33u) == KIRA_SIP_ERR_INVAL,
          "corrupted entitlement_count rejected");

    /* JIT W^X gate */
    CHECK(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT, KIRA_PROT_WRITE | KIRA_PROT_EXEC,
                                   true, true, false) == KIRA_SIP_ERR_DENIED,
          "JIT gate denies simultaneous W+X");
    CHECK(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM, KIRA_PROT_READ,
                                   true, true, true) == KIRA_SIP_ERR_DENIED,
          "JIT gate denies third-party unsigned mem");
    CHECK(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT, KIRA_PROT_EXEC,
                                   true, false, true) == KIRA_SIP_ERR_DENIED,
          "JIT gate denies unfrozen callback allowlist");
    CHECK(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT, KIRA_PROT_EXEC,
                                   true, true, true) == KIRA_SIP_OK,
          "JIT gate allows dual-memfd frozen RX JIT");
}

static void test_seclave_vault_hardening(void) {
    CHECK(kira_seclave_vault_selftest() == 0, "seclave_vault builtin selftest");

    kira_seclave_vault_t v;
    uint8_t key[KIRA_SECLAVE_KEY_LEN];
    uint8_t out[KIRA_SECLAVE_KEY_LEN];
    memset(key, 0xA5, sizeof(key));

    CHECK(kira_seclave_vault_init(&v, 99ULL) == KIRA_SECLAVE_OK, "vault init");

    /* Invalid transitions and labels */
    uint32_t h = 0u;
    CHECK(kira_seclave_vault_create_key(&v, "", KIRA_SECLAVE_WHEN_UNLOCKED, key, &h) ==
          KIRA_SECLAVE_ERR_INVAL, "empty label rejected");
    CHECK(kira_seclave_vault_set_lock_state(&v, LOCKED_AFTER_FIRST_UNLOCK, 10ULL) ==
          KIRA_SECLAVE_ERR_LOCKED, "BFU -> LAFU forbidden");

    /* Fill all 16 slots, including overlong label truncation */
    const char *long_label = "abcdefghijklmnopqrstuvwxyz0123456789_overflow";
    uint32_t handles[KIRA_SECLAVE_MAX_KEYS];
    for (uint32_t i = 0u; i < KIRA_SECLAVE_MAX_KEYS; ++i) {
        CHECK(kira_seclave_vault_create_key(&v, long_label, KIRA_SECLAVE_WHEN_UNLOCKED,
                                            key, &handles[i]) == KIRA_SECLAVE_OK,
              "create key up to capacity");
    }
    CHECK(v.slots[0].label[KIRA_SECLAVE_LABEL_MAX - 1u] == '\0', "overlong label NUL-terminated");
    CHECK(kira_seclave_vault_create_key(&v, "extra", KIRA_SECLAVE_WHEN_UNLOCKED, key, &h) ==
          KIRA_SECLAVE_ERR_FULL, "17th key returns ERR_FULL");

    /* Unlock, then verify UNLOCKED -> BFU is forbidden */
    CHECK(kira_seclave_vault_set_lock_state(&v, UNLOCKED, 100ULL) == KIRA_SECLAVE_OK, "unlock");
    CHECK(kira_seclave_vault_set_lock_state(&v, LOCKED_BEFORE_FIRST_UNLOCK, 110ULL) ==
          KIRA_SECLAVE_ERR_INVAL, "UNLOCKED -> BFU forbidden");

    /* Out buffer zeroized on access failure */
    memset(out, 0xCC, sizeof(out));
    CHECK(kira_seclave_vault_access_key(&v, 9999u, 120ULL, out) == KIRA_SECLAVE_ERR_NOT_FOUND,
          "unknown handle rejected");
    uint8_t acc = 0u;
    for (size_t i = 0u; i < sizeof(out); ++i) {
        acc |= out[i];
    }
    CHECK(acc == 0u, "out_key scrubbed on failed access");

    /* uint64_t overflow checks near UINT64_MAX */
    CHECK(kira_seclave_vault_auth_bio(&v, 1, UINT64_MAX - 10ULL, 100ULL) == KIRA_SECLAVE_ERR_INVAL,
          "bio lease expiry overflow rejected");
    for (uint32_t i = 0u; i < KIRA_SECLAVE_MAX_FAILS; ++i) {
        int rc = kira_seclave_vault_auth_bio(&v, 0, UINT64_MAX - 5ULL, 0ULL);
        if (i + 1u < KIRA_SECLAVE_MAX_FAILS) {
            CHECK(rc == KIRA_SECLAVE_ERR_BIO_FAIL, "pre-threshold bio fail");
        } else {
            CHECK(rc == KIRA_SECLAVE_ERR_LOCKED_OUT && v.lockout_until_ms == UINT64_MAX,
                  "lockout backoff saturates at UINT64_MAX without wrap");
        }
    }
    CHECK(kira_seclave_vault_access_key(&v, handles[0], UINT64_MAX - 1ULL, out) ==
          KIRA_SECLAVE_ERR_LOCKED_OUT, "access denied during saturated lockout");
    CHECK(kira_seclave_vault_zeroize(&v) == KIRA_SECLAVE_OK, "vault zeroize");
}

static void test_linux7_landlock_hardening(void) {
    CHECK(kira_linux7_landlock_selftest() == 0, "linux7_landlock builtin selftest");

    kira_ll7_ruleset_t rs;
    CHECK(kira_ll7_ruleset_init(&rs, 8U, KIRA_LL_ALL_FLAGS_MASK) == 0, "ruleset init v8");
    CHECK(kira_ll7_ruleset_init(&rs, 8U, KIRA_LL_ALL_FLAGS_MASK | (1U << 31)) < 0,
          "unknown scope flag rejected");

    /* Path length boundary: 255 chars accepted, 256 chars rejected */
    char path255[256];
    char path256[257];
    path255[0] = '/';
    memset(path255 + 1, 'a', 254u);
    path255[255] = '\0';
    path256[0] = '/';
    memset(path256 + 1, 'a', 255u);
    path256[256] = '\0';
    CHECK(kira_ll7_add_path_rule(&rs, path255, KIRA_LL_FS_READ) == 0, "255-byte path accepted");
    CHECK(kira_ll7_add_path_rule(&rs, path256, KIRA_LL_FS_READ) < 0, "256-byte path rejected");
    CHECK(kira_ll7_add_path_rule(&rs, "/..", KIRA_LL_FS_READ) < 0, "/.. traversal rejected");

    /* Corrupted rule_count rejected by enforce_self */
    kira_ll7_enforce_result_t res;
    rs.rule_count = KIRA_LL7_MAX_RULES + 1U;
    CHECK(kira_ll7_enforce_self(&rs, NULL, 0U, NULL, 0U, true, &res) == -22,
          "corrupted rule_count rejected with -EINVAL");

    /* Darwin VFS sandbox hardening */
    kira_darwin_vfs_ctx_t ctx;
    CHECK(kira_darwin_vfs_init(&ctx, 5U, true) < 0, "Darwin VFS rejects ABI < 6");
    CHECK(kira_darwin_vfs_init(&ctx, 9U, true) < 0, "Darwin VFS rejects ABI > 8");
    CHECK(kira_darwin_vfs_init(&ctx, 8U, false) < 0, "Darwin VFS requires NO_NEW_PRIVS");
    CHECK(kira_darwin_vfs_init(&ctx, 8U, true) == 0 && ctx.audit_enabled && ctx.tsync_enabled,
          "Darwin VFS v8 enables audit + tsync");

    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, -1, "/var/data", KIRA_LL_FS_READ, false) < 0,
          "SBPL rejects negative opath_fd");
    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, 3, "/var/data", KIRA_LL_FS_READ, true) < 0,
          "SBPL rejects symlink");
    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, 3, "/tmp/stage", KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC,
                                        false) < 0, "SBPL rejects W+X on /tmp");
    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, 3, "/var/tmp/stage",
                                        KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
          "SBPL rejects W+X on /var/tmp");
    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, 3, "/Users/kira/Downloads/app",
                                        KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC, false) < 0,
          "SBPL rejects W+X on Downloads");
    CHECK(kira_darwin_vfs_add_sbpl_rule(&ctx, 3, "/opt/app/data",
                                        KIRA_LL_FS_WRITE | KIRA_LL_FS_EXEC | KIRA_LL_FS_REFER,
                                        false) == 0 &&
          ctx.rules[0].access_mask == KIRA_LL_FS_WRITE,
          "SBPL strips EXEC|REFER on writable path");

    CHECK(kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_NOEXEC | KIRA_VFS_MNT_NOSUID,
                                       32U, true) < 0, "stage_bundle rejects missing NODEV");
    CHECK(kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_REQUIRED_MASK, 0U, true) < 0,
          "stage_bundle rejects 0 MB tmpfs");
    CHECK(kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_REQUIRED_MASK, 65U, true) < 0,
          "stage_bundle rejects > 64 MB tmpfs");
    CHECK(kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_REQUIRED_MASK, 32U, false) < 0,
          "stage_bundle rejects missing security taint");
    CHECK(kira_darwin_vfs_stage_bundle(&ctx, KIRA_VFS_MNT_REQUIRED_MASK, 32U, true) == 0,
          "stage_bundle accepts hardened mount");

    CHECK(kira_darwin_vfs_quarantine_exec_gate(&ctx, -1, 4, KIRA_MEMFD_SEAL_REQUIRED_MASK, true) < 0,
          "quarantine_exec_gate rejects path-only event_fd < 0");
    CHECK(kira_darwin_vfs_quarantine_exec_gate(&ctx, 3, 4,
                                               KIRA_MEMFD_SEAL_REQUIRED_MASK & ~KIRA_MEMFD_SEAL_WRITE,
                                               true) < 0,
          "quarantine_exec_gate rejects missing SEAL_WRITE");
    CHECK(kira_darwin_vfs_quarantine_exec_gate(&ctx, 3, 4, KIRA_MEMFD_SEAL_REQUIRED_MASK,
                                               false) < 0,
          "quarantine_exec_gate rejects unverified taint");
    CHECK(kira_darwin_vfs_quarantine_exec_gate(&ctx, 3, 4, KIRA_MEMFD_SEAL_REQUIRED_MASK,
                                               true) == 0,
          "quarantine_exec_gate accepts sealed verified memfd");
}

static void test_mach_cap_hardening(void) {
    CHECK(kira_mach_cap_selftest() == 0, "mach_cap builtin selftest");

    uint8_t secret[KIRA_MACH_CAP_KEY_LEN];
    uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN];
    memset(secret, 0x3C, sizeof(secret));
    memset(nonce, 0x77, sizeof(nonce));

    kira_mach_cap_table_t table;
    CHECK(kira_mach_cap_table_init(&table, secret, true) == KIRA_MACH_CAP_OK, "mach_cap init");

    /* Fill all 64 slots -> 65th fails with TABLE_FULL */
    kira_mach_cap_desc_t caps[KIRA_MACH_CAP_MAX_PORTS];
    for (uint16_t i = 0u; i < KIRA_MACH_CAP_MAX_PORTS; ++i) {
        CHECK(kira_mach_cap_mint(&table, 1000u,
                                 (uint16_t)(KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_VAULT_SEAL),
                                 KIRA_MACH_SANDBOX_MACOS, &caps[i]) == KIRA_MACH_CAP_OK,
              "mint port up to 64");
    }
    kira_mach_cap_desc_t extra;
    CHECK(kira_mach_cap_mint(&table, 1000u, KIRA_MACH_RIGHT_SEND, KIRA_MACH_SANDBOX_MACOS,
                             &extra) == KIRA_MACH_CAP_ERR_TABLE_FULL,
          "65th port returns TABLE_FULL");

    /* Forgery and cross-OS sandbox checks */
    kira_mach_cap_desc_t forged = caps[0];
    forged.token[15] ^= 0x01u;
    CHECK(kira_mach_cap_validate(&table, &forged, KIRA_MACH_RIGHT_SEND, 1000u,
                                 KIRA_MACH_SANDBOX_MACOS) == KIRA_MACH_CAP_ERR_FORGED,
          "1-bit token flip detected");
    forged = caps[0];
    forged.slot = KIRA_MACH_CAP_MAX_PORTS;
    CHECK(kira_mach_cap_validate(&table, &forged, KIRA_MACH_RIGHT_SEND, 1000u,
                                 KIRA_MACH_SANDBOX_MACOS) == KIRA_MACH_CAP_ERR_INVALID,
          "out-of-range slot rejected");
    CHECK(kira_mach_cap_validate(&table, &caps[0], KIRA_MACH_RIGHT_SEND, 1000u,
                                 KIRA_MACH_SANDBOX_LINUX) == KIRA_MACH_CAP_ERR_SANDBOX_DENY,
          "cross-OS sandbox mismatch denied");

    /* Revoke slot 0 -> mint STRICT port -> delegation denied */
    CHECK(kira_mach_cap_revoke(&table, &caps[0]) == KIRA_MACH_CAP_OK, "revoke slot 0");
    kira_mach_cap_desc_t strict_cap;
    CHECK(kira_mach_cap_mint(&table, 0u, KIRA_MACH_RIGHT_SEND, KIRA_MACH_SANDBOX_STRICT,
                             &strict_cap) == KIRA_MACH_CAP_OK, "mint STRICT port");
    CHECK(kira_mach_cap_delegate(&table, &strict_cap, 0u, 1000u, KIRA_MACH_RIGHT_SEND,
                                 KIRA_MACH_SANDBOX_MACOS, &extra) == KIRA_MACH_CAP_ERR_SIP_DENIED,
          "STRICT port cannot be delegated");

    /* Rights escalation blocked */
    CHECK(kira_mach_cap_revoke(&table, &caps[1]) == KIRA_MACH_CAP_OK, "revoke slot 1");
    CHECK(kira_mach_cap_delegate(&table, &caps[2], 1000u, 1001u, KIRA_MACH_RIGHT_RECEIVE,
                                 KIRA_MACH_SANDBOX_MACOS, &extra) == KIRA_MACH_CAP_ERR_NO_RIGHTS,
          "rights escalation blocked");

    /* Vault payload boundary (0, 128, 129) and small output buffer */
    uint8_t payload[KIRA_MACH_VAULT_MAX_PAYLOAD + 1u];
    uint8_t out_plain[KIRA_MACH_VAULT_MAX_PAYLOAD];
    size_t out_len = 0u;
    kira_mach_vault_seal_t seal;
    memset(payload, 0x5E, sizeof(payload));

    CHECK(kira_mach_cap_vault_seal(&table, &caps[2], nonce, payload, 0u, &seal) ==
          KIRA_MACH_CAP_ERR_INVALID, "0-byte vault payload rejected");
    CHECK(kira_mach_cap_vault_seal(&table, &caps[2], nonce, payload,
                                   KIRA_MACH_VAULT_MAX_PAYLOAD + 1u, &seal) ==
          KIRA_MACH_CAP_ERR_INVALID, "129-byte vault payload rejected");
    CHECK(kira_mach_cap_vault_seal(&table, &caps[2], nonce, payload,
                                   KIRA_MACH_VAULT_MAX_PAYLOAD, &seal) == KIRA_MACH_CAP_OK,
          "max 128-byte vault payload sealed");
    CHECK(kira_mach_cap_vault_verify_and_unseal(&table, &caps[2], &seal,
                                                out_plain, 64u, &out_len) ==
          KIRA_MACH_CAP_ERR_BUFFER_SMALL, "small output buffer rejected");
    CHECK(kira_mach_cap_vault_verify_and_unseal(&table, &caps[2], &seal,
                                                out_plain, sizeof(out_plain), &out_len) ==
          KIRA_MACH_CAP_OK && out_len == KIRA_MACH_VAULT_MAX_PAYLOAD &&
          memcmp(out_plain, payload, KIRA_MACH_VAULT_MAX_PAYLOAD) == 0,
          "max 128-byte vault payload unsealed");

    /* Overlong purpose (>64 bytes) rejected in KDF */
    char long_purpose[66];
    memset(long_purpose, 'p', 65u);
    long_purpose[65] = '\0';
    uint8_t dk[KIRA_SHA256_DIGEST_SIZE];
    CHECK(kira_mach_cap_derive_key(&table, &caps[2], long_purpose, dk) == KIRA_MACH_CAP_ERR_INVALID,
          "KDF purpose > 64 bytes rejected");

    /* Table wipe invalidates all tokens */
    kira_mach_cap_table_wipe(&table);
    CHECK(kira_mach_cap_validate(&table, &caps[2], KIRA_MACH_RIGHT_SEND, 1000u,
                                 KIRA_MACH_SANDBOX_MACOS) == KIRA_MACH_CAP_ERR_INVALID,
          "wiped table rejects further validation");
}

int main(void) {
    test_sip_gate_hardening();
    test_seclave_vault_hardening();
    test_linux7_landlock_hardening();
    test_mach_cap_hardening();

    printf("test_t1_darwin_linux7_hardening: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
