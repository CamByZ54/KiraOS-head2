#define _GNU_SOURCE

#include "kira_cap_delegate.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TOOL_READ   (1ULL << 0)
#define TOOL_WRITE  (1ULL << 1)
#define TOOL_EXEC   (1ULL << 2)
#define TOOL_NET    (1ULL << 3)
#define TOOL_ADMIN  (1ULL << 4)

static const uint8_t TEST_KEY[32] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
};

static const uint8_t WRONG_KEY[32] = {
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
};

static kira_cap_tok_t make_root_token(void) {
    kira_cap_tok_t root;
    memset(&root, 0, sizeof(root));
    root.session_epoch = 42ULL;
    root.token_id = 1000ULL;
    root.exp_mono_ns = 1000000000ULL;
    root.tool_mask = TOOL_READ | TOOL_WRITE | TOOL_EXEC;
    root.root_handle_id = 777U;
    root.budget = 5U;
    root.depth = 0U;
    assert(kira_cap_sign(&root, TEST_KEY) == KIRA_CAP_OK);
    return root;
}

static void test_valid_delegation_and_inheritance(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_tok_t child;
    memset(&child, 0, sizeof(child));

    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    int rc = kira_cap_delegate_child(&ledger, &root, 1001ULL, TOOL_READ | TOOL_WRITE,
                                     3U, 900000000ULL, TEST_KEY, &child);
    assert(rc == KIRA_CAP_OK);
    assert(child.session_epoch == root.session_epoch);
    assert(child.root_handle_id == root.root_handle_id);
    assert(child.token_id == 1001ULL);
    assert(child.tool_mask == (TOOL_READ | TOOL_WRITE));
    assert(child.budget == 3U);
    assert(child.exp_mono_ns == 900000000ULL);
    assert(child.depth == 1U);

    assert(kira_cap_verify_consume(&ledger, &child, 500000000ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &child, 500000001ULL, TOOL_WRITE, TEST_KEY) == KIRA_CAP_OK);
    /* TOOL_EXEC was attenuated out */
    assert(kira_cap_verify_consume(&ledger, &child, 500000002ULL, TOOL_EXEC, TEST_KEY) == KIRA_CAP_ERR_TOOL);
    /* Remaining budget is still 1 after rejected TOOL_EXEC call */
    assert(kira_cap_verify_consume(&ledger, &child, 500000003ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    /* Budget now exhausted */
    assert(kira_cap_verify_consume(&ledger, &child, 500000004ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);

    printf("[PASS] test_valid_delegation_and_inheritance\n");
}

static void test_escalation_rejection(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_tok_t child;
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    /* Tool bit escalation (TOOL_NET not in parent) */
    assert(kira_cap_delegate_child(&ledger, &root, 2001ULL, TOOL_READ | TOOL_NET,
                                   2U, 900000000ULL, TEST_KEY, &child) == KIRA_CAP_ERR_ESCALATION);

    /* Budget escalation (6 > 5) */
    assert(kira_cap_delegate_child(&ledger, &root, 2002ULL, TOOL_READ,
                                   6U, 900000000ULL, TEST_KEY, &child) == KIRA_CAP_ERR_ESCALATION);

    /* Expiry extension (exp > parent->exp_mono_ns) */
    assert(kira_cap_delegate_child(&ledger, &root, 2003ULL, TOOL_READ,
                                   2U, 1000000001ULL, TEST_KEY, &child) == KIRA_CAP_ERR_ESCALATION);

    /* Equal bounds should succeed (monotonic non-increasing) */
    assert(kira_cap_delegate_child(&ledger, &root, 2004ULL, root.tool_mask,
                                   root.budget, root.exp_mono_ns, TEST_KEY, &child) == KIRA_CAP_OK);

    printf("[PASS] test_escalation_rejection\n");
}

static void test_depth_limit_rejection(void) {
    kira_cap_tok_t cur = make_root_token();
    kira_cap_tok_t next;
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    /* Delegate 8 times: depths 1..8 must all succeed */
    for (uint8_t d = 1U; d <= KIRA_CAP_MAX_DEPTH; ++d) {
        int rc = kira_cap_delegate_child(&ledger, &cur, 3000ULL + d, TOOL_READ,
                                         2U, 900000000ULL - d, TEST_KEY, &next);
        assert(rc == KIRA_CAP_OK);
        assert(next.depth == d);
        cur = next;
    }

    /* Depth 8 token is still verifiable and consumable */
    assert(kira_cap_verify_consume(&ledger, &cur, 1000ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);

    /* 9th delegation (depth > 8) must be rejected */
    assert(kira_cap_delegate_child(&ledger, &cur, 3099ULL, TOOL_READ,
                                   1U, 800000000ULL, TEST_KEY, &next) == KIRA_CAP_ERR_DEPTH);

    /* Directly signed token with depth = 9 must also fail closed on verify */
    kira_cap_tok_t forged_depth = cur;
    forged_depth.depth = KIRA_CAP_MAX_DEPTH + 1U;
    forged_depth.token_id = 3100ULL;
    assert(kira_cap_sign(&forged_depth, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &forged_depth, 1000ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_DEPTH);

    printf("[PASS] test_depth_limit_rejection\n");
}

static void test_expiry_rejection(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    /* Exact boundary: now == exp_mono_ns is expired */
    assert(kira_cap_verify_consume(&ledger, &root, root.exp_mono_ns, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_EXPIRED);
    /* Past expiry */
    assert(kira_cap_verify_consume(&ledger, &root, root.exp_mono_ns + 500ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_EXPIRED);
    /* 1 ns before expiry succeeds */
    assert(kira_cap_verify_consume(&ledger, &root, root.exp_mono_ns - 1ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);

    printf("[PASS] test_expiry_rejection\n");
}

static void test_mac_tampering_rejection(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    /* Wrong key rejected */
    assert(kira_cap_verify_consume(&ledger, &root, 100ULL, TOOL_READ, WRONG_KEY) == KIRA_CAP_ERR_MAC);

    /* Tamper MAC bit */
    kira_cap_tok_t t = root;
    t.mac[0] ^= 0x01U;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    /* Tamper last MAC byte */
    t = root;
    t.mac[31] ^= 0x80U;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    /* Tamper each payload field without re-signing */
    t = root; t.session_epoch += 1ULL;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.token_id += 1ULL;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.exp_mono_ns += 1ULL;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.tool_mask |= TOOL_ADMIN;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_ADMIN, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.root_handle_id += 1U;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.budget = 999U;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    t = root; t.depth = 1U;
    assert(kira_cap_verify_consume(&ledger, &t, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_MAC);

    /* Delegating from a tampered parent must also fail closed */
    kira_cap_tok_t child;
    t = root;
    t.tool_mask |= TOOL_ADMIN;
    assert(kira_cap_delegate_child(&ledger, &t, 4001ULL, TOOL_ADMIN, 1U, 500ULL, TEST_KEY, &child) == KIRA_CAP_ERR_MAC);

    printf("[PASS] test_mac_tampering_rejection\n");
}

static void test_budget_one_replay_rejection(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_tok_t oneshot;
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    assert(kira_cap_delegate_child(&ledger, &root, 5001ULL, TOOL_READ,
                                   1U, 800000000ULL, TEST_KEY, &oneshot) == KIRA_CAP_OK);

    /* First consumption succeeds */
    assert(kira_cap_verify_consume(&ledger, &oneshot, 1000ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);

    /* Replaying the exact same valid budget=1 token fails closed */
    assert(kira_cap_verify_consume(&ledger, &oneshot, 1001ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);
    assert(kira_cap_verify_consume(&ledger, &oneshot, 1002ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);

    /* Same token_id in a different session_epoch is tracked independently */
    kira_cap_tok_t next_epoch = oneshot;
    next_epoch.session_epoch = root.session_epoch + 1ULL;
    assert(kira_cap_sign(&next_epoch, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &next_epoch, 1003ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &next_epoch, 1004ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);

    printf("[PASS] test_budget_one_replay_rejection\n");
}

static void test_ledger_saturation_fails_closed(void) {
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    for (uint64_t i = 0; i < KIRA_CAP_LEDGER_SLOTS; ++i) {
        kira_cap_tok_t tok;
        memset(&tok, 0, sizeof(tok));
        tok.session_epoch = 100ULL;
        tok.token_id = 6000ULL + i;
        tok.exp_mono_ns = 999999999ULL;
        tok.tool_mask = TOOL_READ;
        tok.root_handle_id = 1U;
        tok.budget = 1U;
        tok.depth = 0U;
        assert(kira_cap_sign(&tok, TEST_KEY) == KIRA_CAP_OK);
        assert(kira_cap_verify_consume(&ledger, &tok, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    }

    /* 65th distinct token must fail closed rather than evicting exhausted slots */
    kira_cap_tok_t extra;
    memset(&extra, 0, sizeof(extra));
    extra.session_epoch = 100ULL;
    extra.token_id = 6000ULL + KIRA_CAP_LEDGER_SLOTS;
    extra.exp_mono_ns = 999999999ULL;
    extra.tool_mask = TOOL_READ;
    extra.root_handle_id = 1U;
    extra.budget = 2U;
    extra.depth = 0U;
    assert(kira_cap_sign(&extra, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &extra, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_LEDGER_FULL);

    /* Delegation from 65th parent must also fail closed when ledger is full */
    kira_cap_tok_t child;
    assert(kira_cap_delegate_child(&ledger, &extra, 7777ULL, TOOL_READ,
                                   1U, 500000ULL, TEST_KEY, &child) == KIRA_CAP_ERR_LEDGER_FULL);

    printf("[PASS] test_ledger_saturation_fails_closed\n");
}

static void test_null_and_edge_inputs(void) {
    kira_cap_tok_t root = make_root_token();
    kira_cap_tok_t child;
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    assert(kira_cap_sign(NULL, TEST_KEY) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_sign(&root, NULL) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_delegate_child(NULL, &root, 1ULL, TOOL_READ, 1U, 100ULL, TEST_KEY, &child) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_delegate_child(&ledger, NULL, 1ULL, TOOL_READ, 1U, 100ULL, TEST_KEY, &child) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_delegate_child(&ledger, &root, 1ULL, TOOL_READ, 1U, 100ULL, NULL, &child) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_delegate_child(&ledger, &root, 1ULL, TOOL_READ, 1U, 100ULL, TEST_KEY, NULL) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_delegate_child(&ledger, &root, root.token_id, TOOL_READ, 1U, 100ULL, TEST_KEY, &child) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_verify_consume(NULL, &root, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_verify_consume(&ledger, NULL, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_verify_consume(&ledger, &root, 100ULL, TOOL_READ, NULL) == KIRA_CAP_ERR_INVAL);
    assert(kira_cap_verify_consume(&ledger, &root, 100ULL, 0ULL, TEST_KEY) == KIRA_CAP_ERR_TOOL);

    /* Zero-budget token fails closed */
    assert(kira_cap_delegate_child(&ledger, &root, 7001ULL, TOOL_READ, 0U, 500ULL, TEST_KEY, &child) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &child, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);

    printf("[PASS] test_null_and_edge_inputs\n");
}

static void test_w29_atomic_parent_ledger_debit(void) {
    /* Run built-in W29 selftest */
    assert(kira_cap_delegate_w29_selftest() == KIRA_CAP_OK);

    /* Verify consume-then-delegate accounting shares the exact same parent ledger slot */
    kira_cap_tok_t root = make_root_token(); /* budget = 5 */
    kira_cap_tok_t child;
    kira_cap_ledger_t ledger;
    kira_cap_ledger_init(&ledger);

    assert(kira_cap_verify_consume(&ledger, &root, 100ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &root, 101ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_OK);
    /* Remaining parent budget is 3; delegating 4 must fail with KIRA_CAP_ERR_BUDGET */
    assert(kira_cap_delegate_child(&ledger, &root, 8001ULL, TOOL_READ,
                                   4U, 900000000ULL, TEST_KEY, &child) == KIRA_CAP_ERR_BUDGET);
    /* Delegating 3 must succeed and exhaust parent */
    assert(kira_cap_delegate_child(&ledger, &root, 8001ULL, TOOL_READ,
                                   3U, 900000000ULL, TEST_KEY, &child) == KIRA_CAP_OK);
    assert(kira_cap_verify_consume(&ledger, &root, 102ULL, TOOL_READ, TEST_KEY) == KIRA_CAP_ERR_BUDGET);

    printf("[PASS] test_w29_atomic_parent_ledger_debit\n");
}

int main(void) {
    test_valid_delegation_and_inheritance();
    test_escalation_rejection();
    test_depth_limit_rejection();
    test_expiry_rejection();
    test_mac_tampering_rejection();
    test_budget_one_replay_rejection();
    test_ledger_saturation_fails_closed();
    test_null_and_edge_inputs();
    test_w29_atomic_parent_ledger_debit();
    printf("ALL kira_cap_delegate TESTS PASSED\n");
    return 0;
}
