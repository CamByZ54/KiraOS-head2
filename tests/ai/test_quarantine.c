/*
 * KiraOS v0.1.0-alpha — Unit Tests for KiraQuarantineSlot (RFC-W23-T4 D7)
 */

#include "kira_quarantine.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        ++g_tests_run;                                                         \
        if (!(cond)) {                                                         \
            ++g_tests_failed;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void test_quar_init_clamp_and_no_tools(void) {
    kira_quarantine_slot_t slot;

    /* Over-budget quarantined slot clamps to KIRA_QUAR_MAX_TOKENS (2048). */
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 8192U);
    EXPECT(slot.seq_id == KIRA_SEQ_QUAR, "QUAR seq_id set");
    EXPECT(slot.token_budget == KIRA_QUAR_MAX_TOKENS, "QUAR budget clamped to 2048");
    EXPECT(slot.token_budget == 2048U, "QUAR budget equals 2048");
    EXPECT(slot.tools_allowed == 0U, "QUAR forces tools_allowed == 0");
    EXPECT(slot.taint_mask == 0ULL, "QUAR taint_mask zeroed");
    EXPECT(slot.active == 1U, "QUAR slot active");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "QUAR cannot invoke tools");

    /* Exact boundary 2048. */
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 2048U);
    EXPECT(slot.token_budget == 2048U, "QUAR exact 2048 preserved");
    EXPECT(slot.tools_allowed == 0U, "QUAR exact 2048 tools_allowed == 0");

    /* Under-budget quarantined slot keeps requested count. */
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 512U);
    EXPECT(slot.token_budget == 512U, "QUAR under-budget preserved");
    EXPECT(slot.tools_allowed == 0U, "QUAR under-budget tools_allowed == 0");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "QUAR under-budget forbids tools");

    /* Zero-token quarantined slot. */
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 0U);
    EXPECT(slot.token_budget == 0U, "QUAR 0 tokens preserved");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "QUAR 0 tokens forbids tools");

    /* Tamper check: even if tools_allowed is manually flipped, SEQ_QUAR forbids tools. */
    slot.tools_allowed = 1U;
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "QUAR tamper still forbids tools");
}

static void test_priv_init_and_tools(void) {
    kira_quarantine_slot_t slot;

    kira_quarantine_init(&slot, KIRA_SEQ_PRIV, 16384U);
    EXPECT(slot.seq_id == KIRA_SEQ_PRIV, "PRIV seq_id set");
    EXPECT(slot.token_budget == 16384U, "PRIV budget not clamped to 2048");
    EXPECT(slot.tools_allowed == 1U, "PRIV allows tools");
    EXPECT(slot.taint_mask == 0ULL, "PRIV taint_mask zeroed");
    EXPECT(slot.active == 1U, "PRIV slot active");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 1, "PRIV can invoke tools");

    /* Inactive PRIV slot cannot invoke tools. */
    slot.active = 0U;
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "Inactive PRIV forbids tools");
    slot.active = 1U;

    /* tools_allowed must be strictly 1. */
    slot.tools_allowed = 0U;
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "PRIV tools_allowed=0 forbids tools");
    slot.tools_allowed = 2U;
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "PRIV tools_allowed=2 forbids tools");

    /* NULL slot cannot invoke tools. */
    EXPECT(kira_quarantine_can_invoke_tools(NULL) == 0, "NULL slot forbids tools");
}

static void test_invalid_seq_id_and_null_init(void) {
    kira_quarantine_slot_t slot;

    /* NULL init is a safe no-op. */
    kira_quarantine_init(NULL, KIRA_SEQ_QUAR, 4096U);

    /* Unknown seq_id fails closed. */
    kira_quarantine_init(&slot, 99U, 10000U);
    EXPECT(slot.tools_allowed == 0U, "Unknown seq_id tools_allowed == 0");
    EXPECT(slot.active == 0U, "Unknown seq_id inactive");
    EXPECT(slot.token_budget == KIRA_QUAR_MAX_TOKENS, "Unknown seq_id clamped");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "Unknown seq_id forbids tools");
}

static void test_taint_mask_bounds_and_bits(void) {
    kira_quarantine_slot_t slot;
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 1024U);

    /* NULL slot rejected. */
    EXPECT(kira_quarantine_mark_tainted(NULL, 0U) == -1, "NULL slot mark_tainted returns -1");

    /* Out-of-bounds indices rejected. */
    EXPECT(kira_quarantine_mark_tainted(&slot, 64U) == -1, "arg_index 64 rejected");
    EXPECT(kira_quarantine_mark_tainted(&slot, 65U) == -1, "arg_index 65 rejected");
    EXPECT(kira_quarantine_mark_tainted(&slot, UINT32_MAX) == -1, "arg_index UINT32_MAX rejected");
    EXPECT(slot.taint_mask == 0ULL, "taint_mask unchanged after OOB calls");

    /* Individual boundary bits: 0, 1, 31, 32, 63. */
    EXPECT(kira_quarantine_mark_tainted(&slot, 0U) == 0, "mark bit 0 ok");
    EXPECT(slot.taint_mask == (1ULL << 0U), "bit 0 set");

    EXPECT(kira_quarantine_mark_tainted(&slot, 31U) == 0, "mark bit 31 ok");
    EXPECT(kira_quarantine_mark_tainted(&slot, 32U) == 0, "mark bit 32 ok");
    EXPECT(kira_quarantine_mark_tainted(&slot, 63U) == 0, "mark bit 63 ok");
    EXPECT(slot.taint_mask == ((1ULL << 0U) | (1ULL << 31U) | (1ULL << 32U) | (1ULL << 63U)),
           "boundary bits 0, 31, 32, 63 all set");

    /* Idempotency on already-set bit. */
    uint64_t before = slot.taint_mask;
    EXPECT(kira_quarantine_mark_tainted(&slot, 63U) == 0, "re-mark bit 63 ok");
    EXPECT(slot.taint_mask == before, "re-mark bit 63 idempotent");

    /* Mark all 64 bits. */
    for (uint32_t i = 0U; i < 64U; ++i) {
        EXPECT(kira_quarantine_mark_tainted(&slot, i) == 0, "mark bit 0..63 ok");
    }
    EXPECT(slot.taint_mask == UINT64_MAX, "all 64 taint bits set");

    /* Re-init clears taint_mask. */
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 256U);
    EXPECT(slot.taint_mask == 0ULL, "re-init clears taint_mask");
}

static void test_volatile_wipe(void) {
    kira_quarantine_slot_t slot;
    unsigned char scratch[256];

    for (size_t i = 0U; i < sizeof(scratch); ++i) {
        scratch[i] = (unsigned char)(0xA5U ^ (unsigned char)i);
        if (scratch[i] == 0U) {
            scratch[i] = 0xFFU;
        }
    }

    kira_quarantine_init(&slot, KIRA_SEQ_PRIV, 4096U);
    EXPECT(kira_quarantine_mark_tainted(&slot, 5U) == 0, "taint bit 5 set before wipe");
    EXPECT(kira_quarantine_mark_tainted(&slot, 60U) == 0, "taint bit 60 set before wipe");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 1, "PRIV active before wipe");

    kira_quarantine_wipe(&slot, scratch, sizeof(scratch));

    const volatile unsigned char *vp = (const volatile unsigned char *)scratch;
    int all_zero = 1;
    for (size_t i = 0U; i < sizeof(scratch); ++i) {
        if (vp[i] != 0U) {
            all_zero = 0;
            break;
        }
    }
    EXPECT(all_zero == 1, "volatile wipe zeroes entire scratch buffer");
    EXPECT(slot.taint_mask == 0ULL, "wipe resets taint_mask to 0");
    EXPECT(slot.active == 0U, "wipe resets active to 0");
    EXPECT(slot.tools_allowed == 0U, "wipe resets tools_allowed to 0");
    EXPECT(slot.token_budget == 0U, "wipe resets token_budget to 0");
    EXPECT(kira_quarantine_can_invoke_tools(&slot) == 0, "wiped slot cannot invoke tools");

    /* Edge cases: NULL slot with valid scratch. */
    scratch[0] = 0xDE;
    scratch[1] = 0xAD;
    kira_quarantine_wipe(NULL, scratch, 2U);
    EXPECT(vp[0] == 0U && vp[1] == 0U, "wipe with NULL slot still zeroes scratch");

    /* Edge cases: valid slot with NULL scratch or zero length. */
    kira_quarantine_init(&slot, KIRA_SEQ_PRIV, 1024U);
    EXPECT(kira_quarantine_mark_tainted(&slot, 7U) == 0, "taint bit 7 set");
    kira_quarantine_wipe(&slot, NULL, 128U);
    EXPECT(slot.taint_mask == 0ULL && slot.active == 0U, "wipe with NULL scratch resets slot");

    scratch[0] = 0x42U;
    kira_quarantine_init(&slot, KIRA_SEQ_QUAR, 512U);
    kira_quarantine_wipe(&slot, scratch, 0U);
    EXPECT(vp[0] == 0x42U, "wipe with len 0 leaves scratch untouched");
    EXPECT(slot.active == 0U && slot.taint_mask == 0ULL, "wipe with len 0 resets slot");
}

int main(void) {
    test_quar_init_clamp_and_no_tools();
    test_priv_init_and_tools();
    test_invalid_seq_id_and_null_init();
    test_taint_mask_bounds_and_bits();
    test_volatile_wipe();

    if (g_tests_failed != 0) {
        fprintf(stderr, "test_quarantine: %d/%d assertions FAILED\n",
                g_tests_failed, g_tests_run);
        return EXIT_FAILURE;
    }

    printf("test_quarantine: PASS (%d/%d assertions)\n",
           g_tests_run, g_tests_run);
    return EXIT_SUCCESS;
}
