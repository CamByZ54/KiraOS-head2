#define _POSIX_C_SOURCE 200809L

#include "kira_capsule.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
    printf("[PASS] %s\n", #fn); \
} while (0)

typedef struct {
    int      calls;
    uint64_t last_epoch;
    int      rc_to_return;
} mock_cancel_ctx_t;

static int mock_cancel_cb(uint64_t epoch, void *ud)
{
    mock_cancel_ctx_t *ctx = (mock_cancel_ctx_t *)ud;
    ctx->calls++;
    ctx->last_epoch = epoch;
    return ctx->rc_to_return;
}

typedef struct {
    int      calls;
    int      rc_to_return;
    uint8_t  expected_transcript[KIRA_HACT_TRANSCRIPT_LEN];
    bool     check_transcript;
    uint8_t  expected_sig[64];
    bool     check_sig;
} mock_sig_ctx_t;

static int mock_sig_verify_cb(const uint8_t msg[76], size_t msg_len,
                              const uint8_t sig64[64], void *ud)
{
    mock_sig_ctx_t *ctx = (mock_sig_ctx_t *)ud;
    ctx->calls++;
    assert(msg_len == KIRA_HACT_TRANSCRIPT_LEN);
    if (ctx->check_transcript) {
        if (memcmp(msg, ctx->expected_transcript, KIRA_HACT_TRANSCRIPT_LEN) != 0) {
            return -1;
        }
    }
    if (ctx->check_sig) {
        if (memcmp(sig64, ctx->expected_sig, 64u) != 0) {
            return -1;
        }
    }
    return ctx->rc_to_return;
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(seed + i * 7u);
    }
}

/* 1. Atomic 3-way revocation with mock pipe FD and with directory+cgroup.kill */
static void test_atomic_3way_revocation_pipe_and_dir(void)
{
    /* Part A: mock pipe FD representing cgroup_fd */
    int pipefds[2] = { -1, -1 };
    assert(pipe(pipefds) == 0);

    kira_capsule_t cap;
    assert(kira_capsule_init(&cap, 10u, pipefds[1], 42) == KIRA_CAPSULE_OK);
    assert(cap.intent_epoch == 10u);
    assert(cap.cgroup_fd == pipefds[1]);
    assert(cap.pidfd == 42);
    assert(!cap.revoked);
    assert(cap.revoked_count == 0u);
    assert(kira_capsule_is_active(&cap));
    assert(kira_capsule_check_epoch(&cap, 10u) == KIRA_CAPSULE_OK);

    mock_cancel_ctx_t cancel_ctx = { 0, 0u, 0 };
    assert(kira_capsule_revoke(&cap, mock_cancel_cb, &cancel_ctx) == KIRA_CAPSULE_OK);

    /* Verify all 3 revocation legs */
    assert(cap.intent_epoch == 11u);
    assert(cap.revoked == true);
    assert(cap.revoked_count == 1u);
    assert(cancel_ctx.calls == 1);
    assert(cancel_ctx.last_epoch == 11u);

    char killed_byte = 0;
    assert(read(pipefds[0], &killed_byte, 1u) == 1);
    assert(killed_byte == '1');

    close(pipefds[0]);
    close(pipefds[1]);

    /* Part B: non-cgroup invalid/closed mock FD is handled gracefully */
    kira_capsule_t cap_mock;
    assert(kira_capsule_init(&cap_mock, 1u, 99999, -1) == KIRA_CAPSULE_OK);
    mock_cancel_ctx_t cancel_ctx2 = { 0, 0u, 0 };
    assert(kira_capsule_revoke(&cap_mock, mock_cancel_cb, &cancel_ctx2) == KIRA_CAPSULE_OK);
    assert(cap_mock.intent_epoch == 2u);
    assert(cap_mock.revoked == true);
    assert(cap_mock.revoked_count == 1u);
    assert(cancel_ctx2.calls == 1);

    /* Part C: directory FD containing cgroup.kill file */
    const char *dir_path = "./build/test_cg_dir_capsule";
    const char *kill_path = "./build/test_cg_dir_capsule/cgroup.kill";
    (void)unlink(kill_path);
    (void)rmdir(dir_path);
    assert(mkdir(dir_path, 0700) == 0);
    int create_fd = open(kill_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(create_fd >= 0);
    close(create_fd);

    int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY);
    assert(dir_fd >= 0);

    kira_capsule_t cap_dir;
    assert(kira_capsule_init(&cap_dir, 50u, dir_fd, -1) == KIRA_CAPSULE_OK);
    mock_cancel_ctx_t cancel_ctx3 = { 0, 0u, 0 };
    assert(kira_capsule_revoke(&cap_dir, mock_cancel_cb, &cancel_ctx3) == KIRA_CAPSULE_OK);
    assert(cap_dir.intent_epoch == 51u);
    assert(cap_dir.revoked == true);
    assert(cancel_ctx3.calls == 1);

    int verify_fd = open(kill_path, O_RDONLY);
    assert(verify_fd >= 0);
    char buf[4] = { 0 };
    assert(read(verify_fd, buf, sizeof(buf)) == 1);
    assert(buf[0] == '1');
    close(verify_fd);
    close(dir_fd);
    (void)unlink(kill_path);
    (void)rmdir(dir_path);
}

/* 2. Post-revoke denial & cancel_cb failure still latches revocation */
static void test_post_revoke_denial(void)
{
    kira_capsule_t cap;
    assert(kira_capsule_init(&cap, 100u, -1, -1) == KIRA_CAPSULE_OK);
    assert(kira_capsule_check_epoch(&cap, 100u) == KIRA_CAPSULE_OK);
    assert(kira_capsule_check_epoch(&cap, 99u) == KIRA_CAPSULE_ERR_REVOKED);

    /* Revoke with failing cancel_cb: must still mark revoked and bump epoch */
    mock_cancel_ctx_t cancel_ctx = { 0, 0u, -1 };
    assert(kira_capsule_revoke(&cap, mock_cancel_cb, &cancel_ctx) == KIRA_CAPSULE_ERR_CANCEL_FAILED);
    assert(cap.revoked == true);
    assert(cap.intent_epoch == 101u);
    assert(cap.revoked_count == 1u);
    assert(!kira_capsule_is_active(&cap));

    /* Post-revoke denial for both old and new epoch */
    assert(kira_capsule_check_epoch(&cap, 100u) == KIRA_CAPSULE_ERR_REVOKED);
    assert(kira_capsule_check_epoch(&cap, 101u) == KIRA_CAPSULE_ERR_REVOKED);

    /* Second revocation increments epoch and revoked_count monotonically */
    assert(kira_capsule_revoke(&cap, NULL, NULL) == KIRA_CAPSULE_OK);
    assert(cap.intent_epoch == 102u);
    assert(cap.revoked_count == 2u);
    assert(!kira_capsule_is_active(&cap));
}

/* 3. Valid IB-HACT verification, canonical 76-byte transcript check, and nonce replay rejection */
static void test_hact_verify_and_nonce_replay(void)
{
    kira_hact_ticket_t ticket;
    memset(&ticket, 0, sizeof(ticket));
    fill_pattern(ticket.intent_hash, 32u, 0x11u);
    fill_pattern(ticket.tool_sha256, 32u, 0x55u);
    ticket.boot_ram_nonce = 0x0102030405060708ULL;
    ticket.taint_mask     = 0x00000005u; /* allowed bits */
    fill_pattern(ticket.sig_raw64, 64u, 0xA0u);

    uint8_t expected_tool[32];
    memcpy(expected_tool, ticket.tool_sha256, 32u);

    /* Build expected canonical 76-byte transcript manually to verify exact LE encoding */
    uint8_t manual_tx[76];
    memcpy(manual_tx, ticket.intent_hash, 32u);
    memcpy(manual_tx + 32, ticket.tool_sha256, 32u);
    manual_tx[64] = 0x08u; manual_tx[65] = 0x07u; manual_tx[66] = 0x06u; manual_tx[67] = 0x05u;
    manual_tx[68] = 0x04u; manual_tx[69] = 0x03u; manual_tx[70] = 0x02u; manual_tx[71] = 0x01u;
    manual_tx[72] = 0x05u; manual_tx[73] = 0x00u; manual_tx[74] = 0x00u; manual_tx[75] = 0x00u;

    kira_hact_nonce_state_t nonce_state = { .boot_id = 0xDEADBEEFULL, .last_seen_nonce = 0u };
    mock_sig_ctx_t sig_ctx;
    memset(&sig_ctx, 0, sizeof(sig_ctx));
    memcpy(sig_ctx.expected_transcript, manual_tx, 76u);
    sig_ctx.check_transcript = true;
    memcpy(sig_ctx.expected_sig, ticket.sig_raw64, 64u);
    sig_ctx.check_sig = true;
    sig_ctx.rc_to_return = 0;

    /* Valid ticket passes and advances last_seen_nonce */
    assert(kira_hact_verify(&ticket, expected_tool, 0xFFFF0000u, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_OK);
    assert(sig_ctx.calls == 1);
    assert(nonce_state.last_seen_nonce == 0x0102030405060708ULL);

    /* Exact replay rejected before calling sig_verify_cb */
    assert(kira_hact_verify(&ticket, expected_tool, 0xFFFF0000u, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_NONCE_REPLAY);
    assert(sig_ctx.calls == 1);

    /* Older (smaller) nonce rejected */
    ticket.boot_ram_nonce = 0x0102030405060707ULL;
    assert(kira_hact_verify(&ticket, expected_tool, 0xFFFF0000u, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_NONCE_REPLAY);
    assert(sig_ctx.calls == 1);
    assert(nonce_state.last_seen_nonce == 0x0102030405060708ULL);
}

/* 4. Tool hash mismatch rejection (single-bit flip) */
static void test_hact_tool_hash_mismatch(void)
{
    kira_hact_ticket_t ticket;
    memset(&ticket, 0, sizeof(ticket));
    fill_pattern(ticket.intent_hash, 32u, 0x22u);
    fill_pattern(ticket.tool_sha256, 32u, 0x66u);
    ticket.boot_ram_nonce = 10u;
    ticket.taint_mask = 0u;

    uint8_t expected_tool[32];
    memcpy(expected_tool, ticket.tool_sha256, 32u);
    expected_tool[31] ^= 0x01u; /* 1-bit mismatch */

    kira_hact_nonce_state_t nonce_state = { .boot_id = 1u, .last_seen_nonce = 5u };
    mock_sig_ctx_t sig_ctx;
    memset(&sig_ctx, 0, sizeof(sig_ctx));
    sig_ctx.rc_to_return = 0;

    assert(kira_hact_verify(&ticket, expected_tool, 0u, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_TOOL_MISMATCH);
    assert(sig_ctx.calls == 0);
    assert(nonce_state.last_seen_nonce == 5u);
}

/* 5. Forbidden taint rejection */
static void test_hact_forbidden_taint_rejection(void)
{
    kira_hact_ticket_t ticket;
    memset(&ticket, 0, sizeof(ticket));
    fill_pattern(ticket.intent_hash, 32u, 0x33u);
    fill_pattern(ticket.tool_sha256, 32u, 0x77u);
    ticket.boot_ram_nonce = 20u;
    ticket.taint_mask = (1u << 3) | (1u << 12);

    uint8_t expected_tool[32];
    memcpy(expected_tool, ticket.tool_sha256, 32u);

    kira_hact_nonce_state_t nonce_state = { .boot_id = 1u, .last_seen_nonce = 10u };
    mock_sig_ctx_t sig_ctx;
    memset(&sig_ctx, 0, sizeof(sig_ctx));
    sig_ctx.rc_to_return = 0;

    /* Bit 12 is forbidden */
    assert(kira_hact_verify(&ticket, expected_tool, (1u << 12), &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_TAINT_FORBIDDEN);
    assert(sig_ctx.calls == 0);
    assert(nonce_state.last_seen_nonce == 10u);
}

/* 6. Signature failure must NOT advance last_seen_nonce (DoS-resistant anti-replay) */
static void test_hact_sig_failure_does_not_advance_nonce(void)
{
    kira_hact_ticket_t ticket;
    memset(&ticket, 0, sizeof(ticket));
    fill_pattern(ticket.intent_hash, 32u, 0x44u);
    fill_pattern(ticket.tool_sha256, 32u, 0x88u);
    ticket.boot_ram_nonce = 500u;
    ticket.taint_mask = 0x01u;
    fill_pattern(ticket.sig_raw64, 64u, 0xCCu);

    uint8_t expected_tool[32];
    memcpy(expected_tool, ticket.tool_sha256, 32u);

    kira_hact_nonce_state_t nonce_state = { .boot_id = 7u, .last_seen_nonce = 100u };
    mock_sig_ctx_t sig_ctx;
    memset(&sig_ctx, 0, sizeof(sig_ctx));
    sig_ctx.rc_to_return = -1; /* forged / invalid signature */

    assert(kira_hact_verify(&ticket, expected_tool, 0xFEu, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_SIG_INVALID);
    assert(sig_ctx.calls == 1);
    assert(nonce_state.last_seen_nonce == 100u); /* MUST NOT advance */

    /* Subsequent legitimate ticket with nonce 101 (< 500) must still succeed! */
    ticket.boot_ram_nonce = 101u;
    sig_ctx.rc_to_return = 0;
    assert(kira_hact_verify(&ticket, expected_tool, 0xFEu, &nonce_state,
                            mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_OK);
    assert(sig_ctx.calls == 2);
    assert(nonce_state.last_seen_nonce == 101u);
}

/* 7. NULL argument validation & strerror sanity */
static void test_invalid_args_and_strerror(void)
{
    uint8_t tool[32] = { 0 };
    uint8_t tx[KIRA_HACT_TRANSCRIPT_LEN] = { 0 };
    kira_hact_ticket_t t;
    memset(&t, 0, sizeof(t));
    kira_hact_nonce_state_t ns = { 0u, 0u };
    mock_sig_ctx_t sig_ctx = { 0 };

    assert(kira_capsule_init(NULL, 1u, -1, -1) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_capsule_revoke(NULL, NULL, NULL) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(!kira_capsule_is_active(NULL));
    assert(kira_capsule_check_epoch(NULL, 1u) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_build_transcript(NULL, tx) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_build_transcript(&t, NULL) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_verify(NULL, tool, 0u, &ns, mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_verify(&t, NULL, 0u, &ns, mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_verify(&t, tool, 0u, NULL, mock_sig_verify_cb, &sig_ctx) == KIRA_CAPSULE_ERR_INVALID_ARG);
    assert(kira_hact_verify(&t, tool, 0u, &ns, NULL, &sig_ctx) == KIRA_CAPSULE_ERR_INVALID_ARG);

    assert(strcmp(kira_capsule_strerror(KIRA_CAPSULE_OK), "ok") == 0);
    assert(kira_capsule_strerror(KIRA_CAPSULE_ERR_SIG_INVALID) != NULL);
}

/* 8. Wave 12 N11+N16 Monotonic Net & MemBudget Attenuation */
static void test_attenuate_resources_monotonic(void)
{
    const uint64_t mib = 1024ULL * 1024ULL;

    /* Exact equality is allowed across all dimensions */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib) == 0);

    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_NONE, KIRA_CAP_MEM_WORKER, 1ULL,
        KIRA_CAP_NET_NONE, KIRA_CAP_MEM_WORKER, 1ULL) == 0);

    /* Strict narrowing in net mode, mem tier, and mem budget */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_BACKGROUND, 256ULL * mib) == 0);

    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_BACKGROUND, 256ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_WORKER,      64ULL * mib) == 0);

    /* Partial narrowing (one dimension narrows, others stay equal) */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_FOREGROUND, 512ULL * mib) == 0);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_WORKER,     512ULL * mib) == 0);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 128ULL * mib) == 0);
}

/* 9. Wave 12 N11+N16 Escalation and Invalid Budget Rejection */
static void test_attenuate_resources_escalation_rejected(void)
{
    const uint64_t mib = 1024ULL * 1024ULL;

    /* Network mode escalation: NONE -> ALLOWLIST must fail */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_FOREGROUND, 512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib) == -1);

    /* Memory tier escalation: WORKER -> BACKGROUND and BACKGROUND -> FOREGROUND must fail */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_WORKER,     512ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_BACKGROUND, 256ULL * mib) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_BACKGROUND, 512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_WORKER,     512ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 512ULL * mib) == -1);

    /* Memory max budget escalation: child_mem_max > parent_mem_max must fail */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_WORKER,     256ULL * mib + 1ULL) == -1);

    /* Zero child or parent memory budget must fail */
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_WORKER,     0ULL) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 0ULL,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_WORKER,     0ULL) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 0ULL,
        KIRA_CAP_NET_NONE,      KIRA_CAP_MEM_WORKER,     1ULL) == -1);

    /* Out-of-range enum values must fail */
    assert(kira_capsule_attenuate_resources(
        2u, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib,
        2u, KIRA_CAP_MEM_FOREGROUND, 128ULL * mib) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, 3u, 256ULL * mib,
        KIRA_CAP_NET_ALLOWLIST, 3u, 128ULL * mib) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib,
        2u,                     KIRA_CAP_MEM_WORKER,     128ULL * mib) == -1);
    assert(kira_capsule_attenuate_resources(
        KIRA_CAP_NET_ALLOWLIST, KIRA_CAP_MEM_FOREGROUND, 256ULL * mib,
        KIRA_CAP_NET_NONE,      3u,                      128ULL * mib) == -1);
}

int main(void)
{
    RUN_TEST(test_atomic_3way_revocation_pipe_and_dir);
    RUN_TEST(test_post_revoke_denial);
    RUN_TEST(test_hact_verify_and_nonce_replay);
    RUN_TEST(test_hact_tool_hash_mismatch);
    RUN_TEST(test_hact_forbidden_taint_rejection);
    RUN_TEST(test_hact_sig_failure_does_not_advance_nonce);
    RUN_TEST(test_invalid_args_and_strerror);
    RUN_TEST(test_attenuate_resources_monotonic);
    RUN_TEST(test_attenuate_resources_escalation_rejected);

    printf("All %d kira_capsule tests passed!\n", g_tests_passed);
    return 0;
}
