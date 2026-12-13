/*
 * KiraOS v0.1.0-alpha — N166 Kira-SIPGate Unit & Adversarial Test Suite
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */

#include "kira_sip_gate.h"

#include <stdio.h>
#include <string.h>

#define KIRA_TEST_ASSERT(cond)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static void make_digest(uint8_t out[KIRA_SIP_DIGEST_LEN], uint8_t seed) {
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        out[i] = (uint8_t)((seed * 31u + (uint8_t)i * 7u + 1u) & 0xFFu);
    }
}

static int test_csr_policy_and_lock(void) {
    kira_sip_gate_t gate;

    /* Invalid init parameters fail closed. */
    KIRA_TEST_ASSERT(kira_sip_gate_init(NULL, 100, 0u, 100u) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 0, 0u, 100u) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, -5, 0u, 100u) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 100, 0x80000000u, 100u) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 100, 0u, KIRA_SIP_MAX_TIMEOUT_MS + 1u) == KIRA_SIP_ERR_INVAL);

    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 100, KIRA_CSR_ENFORCING_DEFAULT, 0u) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(gate.timeout_ms == KIRA_SIP_DEFAULT_TIMEOUT_MS);
    KIRA_TEST_ASSERT(!kira_sip_csr_check(&gate, KIRA_CSR_ALLOW_UNRESTRICTED_FS));
    KIRA_TEST_ASSERT(!kira_sip_csr_check(&gate, 0u));
    KIRA_TEST_ASSERT(!kira_sip_csr_check(&gate, 0x80000000u));

    /* Set valid flags, reject unknown flags, verify one-way lock latch. */
    kira_csr_config_t dev_flags = KIRA_CSR_ALLOW_UNRESTRICTED_FS |
                                  KIRA_CSR_ALLOW_UNAUTHENTICATED_ROOT;
    KIRA_TEST_ASSERT(kira_sip_set_csr_config(&gate, dev_flags) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_csr_check(&gate, KIRA_CSR_ALLOW_UNRESTRICTED_FS));
    KIRA_TEST_ASSERT(kira_sip_csr_check(&gate, dev_flags));
    KIRA_TEST_ASSERT(!kira_sip_csr_check(&gate, KIRA_CSR_ALLOW_TASK_FOR_PID));
    KIRA_TEST_ASSERT(kira_sip_set_csr_config(&gate, dev_flags | (1u << 20)) == KIRA_SIP_ERR_INVAL);

    KIRA_TEST_ASSERT(kira_sip_lock_csr(&gate) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_set_csr_config(&gate, KIRA_CSR_ENFORCING_DEFAULT) == KIRA_SIP_ERR_LOCKED);
    return 0;
}

static int test_protected_paths_and_traversal(void) {
    char norm[KIRA_SIP_MAX_PATH_LEN];

    /* Protected exact & nested paths. */
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/System"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/System/Volumes/Preboot"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/usr"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/usr/lib/libkira.so"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/boot"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/boot/efi/EFI/kira"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/etc/kira"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/etc/kira/sip_policy.toml"));

    /* Adversarial traversal & redundant slash bypass attempts. */
    KIRA_TEST_ASSERT(kira_sip_normalize_path("/var/tmp/../../etc/kira/keys", norm, sizeof(norm)) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(strcmp(norm, "/etc/kira/keys") == 0);
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/var/tmp/../../etc/kira/keys"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("///System//./Library/Extensions"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/../../../boot/initramfs.cpio"));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("/home/user/../../usr/bin/su"));

    /* Sibling prefix lookalikes must NOT be falsely flagged. */
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/System2/file"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/usr_local/bin/tool"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/bootable/image"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/etc/kira_backup/file"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/etc/hosts"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/tmp/work"));
    KIRA_TEST_ASSERT(!kira_sip_is_protected_path("/"));

    /* Malformed/relative/empty/overlong paths fail closed (protected). */
    KIRA_TEST_ASSERT(kira_sip_is_protected_path(NULL));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path(""));
    KIRA_TEST_ASSERT(kira_sip_is_protected_path("usr/bin/sh"));

    char overlong[KIRA_SIP_MAX_PATH_LEN + 8u];
    memset(overlong, 'a', sizeof(overlong) - 1u);
    overlong[0] = '/';
    overlong[sizeof(overlong) - 1u] = '\0';
    KIRA_TEST_ASSERT(kira_sip_normalize_path(overlong, norm, sizeof(norm)) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_sip_is_protected_path(overlong));
    return 0;
}

static int test_amfi_and_verity_allowlist(void) {
    kira_sip_gate_t gate;
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 100, KIRA_CSR_ENFORCING_DEFAULT, 250u) == KIRA_SIP_OK);

    /* Reject all-zero digest and invalid entitlement masks. */
    uint8_t zero[KIRA_SIP_DIGEST_LEN];
    memset(zero, 0, sizeof(zero));
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, zero, KIRA_AMFI_ENT_EXEC_SIGNED, 0u, "zero") == KIRA_SIP_ERR_INVAL);

    uint8_t d1[KIRA_SIP_DIGEST_LEN];
    make_digest(d1, 1u);
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, d1, (1ULL << 60), 0u, "bad-ent") == KIRA_SIP_ERR_INVAL);

    /* Add valid entry, reject duplicate, verify constant-time match & bit flips. */
    kira_amfi_entitlement_t ents = KIRA_AMFI_ENT_EXEC_SIGNED | KIRA_AMFI_ENT_ALLOW_JIT;
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, d1, ents, KIRA_SIP_ALLOW_FLAG_PLATFORM, "/usr/bin/app") == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, d1, ents, 0u, "/usr/bin/app") == KIRA_SIP_ERR_EXISTS);

    kira_amfi_entitlement_t granted = KIRA_AMFI_ENT_NONE;
    KIRA_TEST_ASSERT(kira_sip_verify_digest(&gate, d1, KIRA_AMFI_ENT_EXEC_SIGNED, &granted) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(granted == ents);
    KIRA_TEST_ASSERT(kira_sip_verify_digest(&gate, d1, KIRA_AMFI_ENT_PLATFORM_BINARY, &granted) == KIRA_SIP_ERR_DENIED);

    /* Single-bit flips at first, middle, and last byte must fail. */
    uint8_t flipped[KIRA_SIP_DIGEST_LEN];
    memcpy(flipped, d1, KIRA_SIP_DIGEST_LEN);
    flipped[0] ^= 0x80u;
    KIRA_TEST_ASSERT(!kira_sip_ct_digest_eq(d1, flipped));
    KIRA_TEST_ASSERT(kira_sip_verify_digest(&gate, flipped, KIRA_AMFI_ENT_EXEC_SIGNED, NULL) == KIRA_SIP_ERR_NOT_FOUND);

    memcpy(flipped, d1, KIRA_SIP_DIGEST_LEN);
    flipped[15] ^= 0x04u;
    KIRA_TEST_ASSERT(!kira_sip_ct_digest_eq(d1, flipped));

    memcpy(flipped, d1, KIRA_SIP_DIGEST_LEN);
    flipped[31] ^= 0x01u;
    KIRA_TEST_ASSERT(!kira_sip_ct_digest_eq(d1, flipped));

    /* Revocation removes trust immediately. */
    KIRA_TEST_ASSERT(kira_sip_allowlist_revoke(&gate, d1) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_verify_digest(&gate, d1, KIRA_AMFI_ENT_EXEC_SIGNED, NULL) == KIRA_SIP_ERR_NOT_FOUND);
    KIRA_TEST_ASSERT(kira_sip_allowlist_revoke(&gate, d1) == KIRA_SIP_ERR_NOT_FOUND);
    KIRA_TEST_ASSERT(gate.allow_count == 0u);

    /* Fill allowlist to capacity and verify overflow returns KIRA_SIP_ERR_FULL. */
    for (uint8_t i = 0u; i < KIRA_SIP_MAX_ALLOWLIST; ++i) {
        uint8_t di[KIRA_SIP_DIGEST_LEN];
        make_digest(di, (uint8_t)(i + 10u));
        KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, di, KIRA_AMFI_ENT_EXEC_SIGNED, 0u, NULL) == KIRA_SIP_OK);
    }
    uint8_t extra[KIRA_SIP_DIGEST_LEN];
    make_digest(extra, 250u);
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, extra, KIRA_AMFI_ENT_EXEC_SIGNED, 0u, NULL) == KIRA_SIP_ERR_FULL);
    return 0;
}

static int test_fanotify_auth_timeout_and_overflow(void) {
    kira_sip_gate_t gate;
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 200, KIRA_CSR_ENFORCING_DEFAULT, 150u) == KIRA_SIP_OK);

    uint8_t d_ok[KIRA_SIP_DIGEST_LEN];
    make_digest(d_ok, 77u);
    KIRA_TEST_ASSERT(kira_sip_allowlist_add(&gate, d_ok,
                                            KIRA_AMFI_ENT_EXEC_SIGNED | KIRA_AMFI_ENT_SYSTEM_EXTENSION,
                                            0u, "/usr/libexec/ext") == KIRA_SIP_OK);

    kira_sip_fanotify_event_t ev;
    kira_sip_response_t resp;
    memset(&ev, 0, sizeof(ev));
    ev.pid = 900;
    ev.core_id = 0u;
    ev.op = KIRA_SIP_OP_PRE_CONTENT;
    ev.event_ts_ms = 5000ULL;
    ev.required_entitlements = KIRA_AMFI_ENT_SYSTEM_EXTENSION;
    ev.has_verity_digest = true;
    memcpy(ev.verity_digest, d_ok, KIRA_SIP_DIGEST_LEN);
    memcpy(ev.path, "/usr/libexec/ext", 17u);

    /* Exact boundary (elapsed == 150 ms) is allowed. */
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 5150ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_ALLOW);
    KIRA_TEST_ASSERT(resp.fan_response == KIRA_FAN_ALLOW);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_VERITY_ALLOWLIST_MATCH);

    /* 1 ms past timeout fails closed. */
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 5151ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_DENY);
    KIRA_TEST_ASSERT(resp.fan_response == KIRA_FAN_DENY);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED);

    /* Clock skew (now_ms < event_ts_ms) fails closed. */
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 4999ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_DENY);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED);

    /* Pending queue overflow fails closed. */
    for (uint32_t i = 0u; i < KIRA_SIP_MAX_PENDING; ++i) {
        ev.pid = (int32_t)(1000u + i);
        KIRA_TEST_ASSERT(kira_sip_enqueue_pending(&gate, &ev) == KIRA_SIP_OK);
    }
    ev.pid = 2000;
    KIRA_TEST_ASSERT(kira_sip_enqueue_pending(&gate, &ev) == KIRA_SIP_ERR_OVERFLOW);
    KIRA_TEST_ASSERT(gate.stats.overflow_deny_count == 1u);

    kira_sip_response_t batch[KIRA_SIP_MAX_PENDING];
    size_t drained = 0u;
    KIRA_TEST_ASSERT(kira_sip_drain_pending(&gate, 5100ULL, batch, KIRA_SIP_MAX_PENDING, &drained) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(drained == KIRA_SIP_MAX_PENDING);
    KIRA_TEST_ASSERT(gate.pending_count == 0u);
    for (size_t i = 0u; i < drained; ++i) {
        KIRA_TEST_ASSERT(batch[i].decision == KIRA_SIP_DECISION_ALLOW);
    }

    /* CSR executable override allows unsigned EXEC_PERM when explicitly enabled. */
    ev.op = KIRA_SIP_OP_EXEC_PERM;
    ev.has_verity_digest = false;
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 5050ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_DENY);

    KIRA_TEST_ASSERT(kira_sip_set_csr_config(&gate, KIRA_CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 5050ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_ALLOW);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_CSR_OVERRIDE_ALLOW);
    return 0;
}

static int test_dual_core_deadlock_guard(void) {
    kira_sip_gate_t gate;
    KIRA_TEST_ASSERT(kira_sip_gate_init(&gate, 300, KIRA_CSR_ENFORCING_DEFAULT, 100u) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_register_worker_pid(&gate, 0u, 301) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_register_worker_pid(&gate, 1u, 302) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_sip_register_worker_pid(&gate, 2u, 303) == KIRA_SIP_ERR_INVAL);

    kira_sip_fanotify_event_t ev;
    kira_sip_response_t resp;
    memset(&ev, 0, sizeof(ev));
    ev.op = KIRA_SIP_OP_WRITE_PERM;
    ev.event_ts_ms = 1000ULL;
    memcpy(ev.path, "/System/Library/Kernels/kernel", 31u);

    /* Self PID and both dual-core worker PIDs bypass immediately. */
    int32_t bypass_pids[3] = { 300, 301, 302 };
    for (size_t i = 0u; i < 3u; ++i) {
        ev.pid = bypass_pids[i];
        ev.core_id = (uint32_t)(i % KIRA_SIP_MAX_CORES);
        KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_OK);
        KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_ALLOW);
        KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_SELF_PID_BYPASS);
    }

    /* Core 0 active reentrancy bypasses on core 0 while core 1 still enforces DENY. */
    KIRA_TEST_ASSERT(kira_sip_core_enter(&gate, 0u) == KIRA_SIP_OK);
    ev.pid = 777;
    ev.core_id = 0u;
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_ALLOW);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_RECURSION_BYPASS);

    ev.core_id = 1u;
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_DENY);
    KIRA_TEST_ASSERT(resp.reason == KIRA_SIP_REASON_SIP_PROTECTED_PATH);

    KIRA_TEST_ASSERT(kira_sip_core_leave(&gate, 0u) == KIRA_SIP_OK);

    /* Invalid core_id fails closed. */
    ev.core_id = KIRA_SIP_MAX_CORES;
    KIRA_TEST_ASSERT(kira_sip_evaluate_event(&gate, &ev, 1010ULL, &resp) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(resp.decision == KIRA_SIP_DECISION_DENY);
    return 0;
}

int main(void) {
    KIRA_TEST_ASSERT(kira_sip_gate_selftest() == 0);
    KIRA_TEST_ASSERT(test_csr_policy_and_lock() == 0);
    KIRA_TEST_ASSERT(test_protected_paths_and_traversal() == 0);
    KIRA_TEST_ASSERT(test_amfi_and_verity_allowlist() == 0);
    KIRA_TEST_ASSERT(test_fanotify_auth_timeout_and_overflow() == 0);
    KIRA_TEST_ASSERT(test_dual_core_deadlock_guard() == 0);

    printf("[test_kira_sip_gate] ALL PASS (6 suites)\n");
    return 0;
}
