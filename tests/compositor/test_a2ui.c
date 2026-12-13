#include "kira_a2ui.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void test_mint_validation(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t f;
    kira_a2ui_gate_init(&g);

    /* Reject NULL pointers */
    assert(kira_a2ui_mint(NULL, KIRA_A2UI_CARD, "t", "b", "act", 1000U, 100ULL, &f) == -EINVAL);
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "t", "b", "act", 1000U, 100ULL, NULL) == -EINVAL);

    /* Reject invalid kind */
    assert(kira_a2ui_mint(&g, (kira_a2ui_kind_t)0, "t", "b", "act", 1000U, 100ULL, &f) == -EINVAL);
    assert(kira_a2ui_mint(&g, (kira_a2ui_kind_t)5, "t", "b", "act", 1000U, 100ULL, &f) == -EINVAL);

    /* Reject empty/NULL title */
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, NULL, "b", "act", 1000U, 100ULL, &f) == -EINVAL);
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "", "b", "act", 1000U, 100ULL, &f) == -EINVAL);

    /* Reject ttl_ms == 0 or > 300000 */
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "t", "b", "act", 0U, 100ULL, &f) == -EINVAL);
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "t", "b", "act", 300001U, 100ULL, &f) == -EINVAL);

    /* Boundary ttl_ms == 300000 succeeds */
    assert(kira_a2ui_mint(&g, KIRA_A2UI_DECLASS_PILL, "Declassify", "Allow?", "declass.ok", 300000U, 1000ULL, &f) == 0);
    assert(f.kind == KIRA_A2UI_DECLASS_PILL);
    assert(f.ttl_ms == 300000U);
    assert(f.created_ns == 1000ULL);
    printf("PASS: test_mint_validation\n");
}

static void test_valid_mint_consume_and_replay(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t f1;
    kira_a2ui_frame_t f2;
    kira_a2ui_gate_init(&g);

    uint64_t t0 = 1000000000ULL;
    assert(kira_a2ui_mint(&g, KIRA_A2UI_ACTION_PILL, "Approve patch", "Apply diff hunk", "patch.apply", 5000U, t0, &f1) == 0);
    assert(kira_a2ui_mint(&g, KIRA_A2UI_DIFF_HUNK, "Diff hunk", "+line", "patch.apply", 5000U, t0, &f2) == 0);

    /* CSPRNG nonces must differ */
    assert(memcmp(f1.nonce, f2.nonce, KIRA_A2UI_NONCE_LEN) != 0);

    /* Valid single-use consume within TTL */
    assert(kira_a2ui_consume_nonce(&g, f1.nonce, "patch.apply", t0 + 1000000000ULL) == 0);

    /* Immediate replay must fail with -EACCES */
    assert(kira_a2ui_consume_nonce(&g, f1.nonce, "patch.apply", t0 + 1000000001ULL) == -EACCES);

    /* Tampered nonce must fail with -EACCES */
    uint8_t bad_nonce[KIRA_A2UI_NONCE_LEN];
    memcpy(bad_nonce, f2.nonce, KIRA_A2UI_NONCE_LEN);
    bad_nonce[7] ^= 0x01U;
    assert(kira_a2ui_consume_nonce(&g, bad_nonce, "patch.apply", t0 + 1000000000ULL) == -EACCES);

    /* Original f2 nonce still consumes once */
    assert(kira_a2ui_consume_nonce(&g, f2.nonce, "patch.apply", t0 + 4999999999ULL) == 0);
    assert(kira_a2ui_consume_nonce(&g, f2.nonce, "patch.apply", t0 + 4999999999ULL) == -EACCES);

    printf("PASS: test_valid_mint_consume_and_replay\n");
}

static void test_ttl_expiration(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t f;
    kira_a2ui_gate_init(&g);

    uint64_t t0 = 5000000000ULL;
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "Confirm reboot", "System restart", "sys.reboot", 2000U, t0, &f) == 0);

    /* Exact expiration boundary and past expiration return -ETIMEDOUT */
    uint64_t exp_ns = t0 + 2000ULL * 1000000ULL;
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "sys.reboot", exp_ns) == -ETIMEDOUT);
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "sys.reboot", exp_ns + 500000ULL) == -ETIMEDOUT);

    printf("PASS: test_ttl_expiration\n");
}

static void test_mismatched_action_rejection(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t f;
    kira_a2ui_gate_init(&g);

    uint64_t t0 = 2000000000ULL;
    assert(kira_a2ui_mint(&g, KIRA_A2UI_ACTION_PILL, "Grant mic", "Allow audio", "perm.mic.allow", 10000U, t0, &f) == 0);

    /* Mismatched action_id rejected with -EACCES */
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "perm.root.allow", t0 + 1000ULL) == -EACCES);
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "", t0 + 1000ULL) == -EACCES);
    assert(kira_a2ui_consume_nonce(&g, f.nonce, NULL, t0 + 1000ULL) == -EACCES);

    /* Legitimate action_id still succeeds once */
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "perm.mic.allow", t0 + 2000ULL) == 0);
    /* Replay rejected */
    assert(kira_a2ui_consume_nonce(&g, f.nonce, "perm.mic.allow", t0 + 3000ULL) == -EACCES);

    printf("PASS: test_mismatched_action_rejection\n");
}

static void test_ring_eviction(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t first;
    kira_a2ui_frame_t tmp;
    kira_a2ui_gate_init(&g);

    uint64_t t0 = 1000000ULL;
    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "slot0", "first", "act.0", 60000U, t0, &first) == 0);
    for (uint32_t i = 0U; i < KIRA_A2UI_MAX_SLOTS; ++i) {
        assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, "fill", "ring", "act.fill", 60000U, t0 + i + 1ULL, &tmp) == 0);
    }

    /* Slot 0 was evicted by wrap-around; its nonce must be rejected */
    assert(kira_a2ui_consume_nonce(&g, first.nonce, "act.0", t0 + 1000ULL) == -EACCES);
    /* Latest slot still consumes cleanly */
    assert(kira_a2ui_consume_nonce(&g, tmp.nonce, "act.fill", t0 + 1000ULL) == 0);

    printf("PASS: test_ring_eviction\n");
}

static void test_json_xss_and_escaping(void) {
    kira_a2ui_gate_t g;
    kira_a2ui_frame_t f;
    kira_a2ui_gate_init(&g);

    uint64_t t0 = 424242ULL;
    const char *xss_title = "<script>alert(\"xss\")</script>";
    const char *xss_body = "line1\nline2\t\\path\"quote\x01\x1f<img src=x onerror=1>";
    const char *xss_action = "act<\"\\>\r\n";

    assert(kira_a2ui_mint(&g, KIRA_A2UI_CARD, xss_title, xss_body, xss_action, 5000U, t0, &f) == 0);

    char json[1024];
    int n = kira_a2ui_frame_to_json(&f, json, sizeof(json));
    assert(n > 0);
    assert((size_t)n == strlen(json));

    /* Must not contain raw '<', '>', or unescaped control bytes */
    assert(strchr(json, '<') == NULL);
    assert(strchr(json, '>') == NULL);
    for (size_t i = 0U; i < (size_t)n; ++i) {
        unsigned char c = (unsigned char)json[i];
        assert(c >= 0x20U && c != 0x7FU);
    }

    /* Verify expected escaped sequences are present */
    assert(strstr(json, "\"frame_type\":5") != NULL);
    assert(strstr(json, "\\u003cscript\\u003ealert(\\\"xss\\\")\\u003c/script\\u003e") != NULL);
    assert(strstr(json, "line1\\nline2\\t\\\\path\\\"quote\\u0001\\u001f\\u003cimg src=x onerror=1\\u003e") != NULL);
    assert(strstr(json, "act\\u003c\\\"\\\\\\u003e\\r\\n") != NULL);

    /* Insufficient buffer capacity returns -ENOSPC */
    char tiny[16];
    assert(kira_a2ui_frame_to_json(&f, tiny, sizeof(tiny)) == -ENOSPC);

    printf("PASS: test_json_xss_and_escaping\n");
}

int main(void) {
    assert(KIRA_UDS_FRAME_A2UI == 5U);
    assert(KIRA_A2UI_MAX_SLOTS == 64U);
    assert(KIRA_A2UI_NONCE_LEN == 16U);

    test_mint_validation();
    test_valid_mint_consume_and_replay();
    test_ttl_expiration();
    test_mismatched_action_rejection();
    test_ring_eviction();
    test_json_xss_and_escaping();

    printf("ALL KIRA_A2UI TESTS PASSED (6/6)\n");
    return 0;
}
