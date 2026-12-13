#include "kira_barge_ux.h"

#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Vector 1: Compile-time C1/C2 x86_64 ABI & lock-free guarantees */
_Static_assert(sizeof(kira_barge_hot_t) == 64,   "kira_barge_hot_t must be 64 bytes");
_Static_assert(sizeof(kira_warm_sched_t) == 64,  "kira_warm_sched_t must be 64 bytes");
_Static_assert(sizeof(kira_action_card_t) == 256,"kira_action_card_t must be 256 bytes");
_Static_assert(sizeof(kira_barge_ctx_t) == 384,  "kira_barge_ctx_t must be 384 bytes");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,        "32-bit atomics must be always lock-free");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2,      "64-bit atomics must be always lock-free");

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

static bool is_printable_ascii(const char *s, size_t max_len) {
    for (size_t i = 0u; i < max_len && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

static bool is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        if (buf[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    return memcmp(s + (slen - suflen), suffix, suflen) == 0;
}

static void make_state_rev(kira_state_rev_input_t *rev) {
    memset(rev, 0, sizeof(*rev));
    rev->st_dev = 2049ULL;
    rev->st_ino = 987654ULL;
    rev->ctime_sec = 1765500000LL;
    rev->ctime_nsec = 1000LL;
    rev->st_size = 4096ULL;
    rev->has_content_sha256 = 0u;
}

/* Vector 1: Runtime ABI & layout verification */
static void test_v1_abi_layout(void) {
    CHECK(sizeof(kira_barge_hot_t) == 64u, "V1: sizeof(kira_barge_hot_t) == 64");
    CHECK(sizeof(kira_warm_sched_t) == 64u, "V1: sizeof(kira_warm_sched_t) == 64");
    CHECK(sizeof(kira_action_card_t) == 256u, "V1: sizeof(kira_action_card_t) == 256");
    CHECK(sizeof(kira_barge_ctx_t) == 384u, "V1: sizeof(kira_barge_ctx_t) == 384");
    CHECK(offsetof(kira_barge_ctx_t, warm) == 64u, "V1: warm at cache-line 1 (+64)");
    CHECK(offsetof(kira_barge_ctx_t, card) == 128u, "V1: card at cache-line 2 (+128)");
    CHECK(ATOMIC_INT_LOCK_FREE == 2, "V1: ATOMIC_INT_LOCK_FREE == 2");
    CHECK(ATOMIC_LLONG_LOCK_FREE == 2, "V1: ATOMIC_LLONG_LOCK_FREE == 2");
}

/* Vector 2: C2 PREWARMING rewind clamp */
static void test_v2_prewarming_rewind_clamp(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    uint64_t prewarm_word = KIRA_CTRL_PACK(1ULL, KIRA_BG_PREWARMING, KIRA_CANCEL_NONE, 0u);
    atomic_store_explicit(&ctx.hot.ctrl_word, prewarm_word, memory_order_release);
    atomic_store_explicit(&ctx.hot.kv_sys_prefix, 128u, memory_order_release);
    atomic_store_explicit(&ctx.hot.generated_toks, 40u, memory_order_release);
    atomic_store_explicit(&ctx.hot.visible_toks, 0u, memory_order_release);

    CHECK(kira_barge_cancel(&ctx, KIRA_CANCEL_KEY_ESC, 0u, 1000u) == true,
          "V2: barge cancel succeeds in PREWARMING");
    CHECK(kira_barge_should_abort(&ctx) == true,
          "V2: worker sees abort bit after cancel");
    CHECK(kira_barge_compute_kv_rewind(&ctx) == 0u,
          "V2: PREWARMING rewind clamps to 0 (never 128 > 40)");
}

/* Vector 3: SWA/Hybrid checkpoint rewind */
static void test_v3_swa_checkpoint_rewind(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_CHECKPOINT, 0u);

    uint64_t stream_word = KIRA_CTRL_PACK(2ULL, KIRA_BG_STREAMING, KIRA_CANCEL_NONE, 0u);
    atomic_store_explicit(&ctx.hot.ctrl_word, stream_word, memory_order_release);
    atomic_store_explicit(&ctx.hot.kv_sys_prefix, 64u, memory_order_release);
    atomic_store_explicit(&ctx.hot.kv_turn_ckpt, 256u, memory_order_release);
    atomic_store_explicit(&ctx.hot.generated_toks, 320u, memory_order_release);
    atomic_store_explicit(&ctx.hot.visible_toks, 290u, memory_order_release);

    CHECK(kira_barge_cancel(&ctx, KIRA_CANCEL_VOICE_VAD, 290u, 1500u) == true,
          "V3: barge cancel succeeds in STREAMING");
    CHECK(kira_barge_compute_kv_rewind(&ctx) == 256u,
          "V3: KIRA_KV_CHECKPOINT rewinds to checkpoint 256 (not 290)");

    /* Verify partial and bounded RS modes for completeness */
    ctx.hot.kv_cap = (uint8_t)KIRA_KV_PARTIAL_OK;
    CHECK(kira_barge_compute_kv_rewind(&ctx) == 290u,
          "V3: KIRA_KV_PARTIAL_OK allows partial rewind 290");

    ctx.hot.kv_cap = (uint8_t)KIRA_KV_BOUNDED_RS;
    ctx.hot.rs_rewind_max = 32u;
    CHECK(kira_barge_compute_kv_rewind(&ctx) == 290u,
          "V3: KIRA_KV_BOUNDED_RS within lookback returns 290");

    ctx.hot.rs_rewind_max = 16u;
    CHECK(kira_barge_compute_kv_rewind(&ctx) == 256u,
          "V3: KIRA_KV_BOUNDED_RS exceeding lookback falls back to 256");
}

/* Vector 4: C2 Tab never approves Tier-2 */
static void test_v4_tab_never_approves(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    const uint8_t payload[] = "{\"op\":\"delete\",\"path\":\"/tmp/demo.txt\"}";
    kira_state_rev_input_t rev;
    make_state_rev(&rev);
    const char *const diffs[] = {"- /tmp/demo.txt"};

    int rc = kira_card_stage(&ctx.card,
                             (uint16_t)KIRA_BLAST_DELETE_PERM,
                             payload, sizeof(payload) - 1u,
                             &rev,
                             "rm /tmp/demo.txt",
                             diffs, 1u,
                             1000u, 400u);
    CHECK(rc == 0, "V4: kira_card_stage succeeds");

    kira_card_action_t act = kira_card_on_key(&ctx.card,
                                              KIRA_KEY_TAB,
                                              2000u,
                                              payload, sizeof(payload) - 1u,
                                              &rev);
    CHECK(act == KIRA_CARD_ACT_IGNORED, "V4: Tab returns KIRA_CARD_ACT_IGNORED");
    CHECK(ctx.card.status == (uint8_t)KIRA_CARD_ARMING ||
          ctx.card.status == (uint8_t)KIRA_CARD_ARMED,
          "V4: Tab leaves status ARMING/ARMED (never APPROVED)");

    /* Verify 'e' toggles expanded and Esc denies */
    CHECK(kira_card_on_key(&ctx.card, KIRA_KEY_E, 2010u,
                           payload, sizeof(payload) - 1u, &rev) == KIRA_CARD_ACT_EXPANDED,
          "V4: 'e' returns KIRA_CARD_ACT_EXPANDED");
    CHECK(ctx.card.expanded == 1u, "V4: 'e' sets expanded flag");

    CHECK(kira_card_on_key(&ctx.card, KIRA_KEY_ESC, 2020u,
                           payload, sizeof(payload) - 1u, &rev) == KIRA_CARD_ACT_DENIED,
          "V4: Esc returns KIRA_CARD_ACT_DENIED");
    CHECK(ctx.card.status == (uint8_t)KIRA_CARD_DENIED, "V4: Esc sets status DENIED");
}

/* Vector 5: C2 Anti-Mash >= 400 ms guard & single-use digest zeroization */
static void test_v5_anti_mash_guard(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    const uint8_t payload[] = "{\"op\":\"chmod\",\"mode\":\"0600\"}";
    kira_state_rev_input_t rev;
    make_state_rev(&rev);
    const char *const diffs[] = {"chmod 0600 ~/.config/kira.conf"};

    int rc = kira_card_stage(&ctx.card,
                             (uint16_t)KIRA_BLAST_SYS_CONFIG,
                             payload, sizeof(payload) - 1u,
                             &rev,
                             "chmod kira.conf",
                             diffs, 1u,
                             1000u, 100u);
    CHECK(rc == 0, "V5: kira_card_stage succeeds with requested 100 ms");
    CHECK(ctx.card.arm_delay_ms == KIRA_TIER2_MIN_ARM_MS,
          "V5: arm_delay_ms clamped to 400 ms");

    kira_card_action_t early = kira_card_on_key(&ctx.card,
                                                KIRA_KEY_ENTER,
                                                1399u,
                                                payload, sizeof(payload) - 1u,
                                                &rev);
    CHECK(early == KIRA_CARD_ACT_IGNORED,
          "V5: Enter at t+399 ms ignored by anti-mash guard");

    kira_card_action_t ok = kira_card_on_key(&ctx.card,
                                             KIRA_KEY_ENTER,
                                             1400u,
                                             payload, sizeof(payload) - 1u,
                                             &rev);
    CHECK(ok == KIRA_CARD_ACT_APPROVED, "V5: Enter at t+400 ms approved");
    CHECK(ctx.card.status == (uint8_t)KIRA_CARD_APPROVED,
          "V5: status transitions to APPROVED");
    CHECK(is_all_zero(ctx.card.payload_sha256_128, sizeof(ctx.card.payload_sha256_128)),
          "V5: payload_sha256_128 zeroed after approval");

    kira_card_action_t replay = kira_card_on_key(&ctx.card,
                                                 KIRA_KEY_ENTER,
                                                 1450u,
                                                 payload, sizeof(payload) - 1u,
                                                 &rev);
    CHECK(replay != KIRA_CARD_ACT_APPROVED,
          "V5: second Enter fails (strictly single-use)");
}

/* Vector 6: C2 SHA-256 TOCTOU drift detection */
static void test_v6_toctou_drift(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    const uint8_t payload[] = "{\"op\":\"overwrite\",\"target\":\"/etc/hosts\"}";
    kira_state_rev_input_t rev;
    make_state_rev(&rev);
    const char *const diffs[] = {"+ 127.0.0.1 kira.local"};

    /* 6a: ctime_nsec +1 drift */
    int rc = kira_card_stage(&ctx.card,
                             (uint16_t)KIRA_BLAST_SYS_CONFIG,
                             payload, sizeof(payload) - 1u,
                             &rev,
                             "edit /etc/hosts",
                             diffs, 1u,
                             2000u, 400u);
    CHECK(rc == 0, "V6a: kira_card_stage succeeds");

    kira_state_rev_input_t drifted_rev = rev;
    drifted_rev.ctime_nsec += 1LL;
    kira_card_action_t act_rev = kira_card_on_key(&ctx.card,
                                                  KIRA_KEY_ENTER,
                                                  2500u,
                                                  payload, sizeof(payload) - 1u,
                                                  &drifted_rev);
    CHECK(act_rev == KIRA_CARD_ACT_STALE,
          "V6a: ctime_nsec +1 triggers KIRA_CARD_ACT_STALE");
    CHECK(ctx.card.status == (uint8_t)KIRA_CARD_STALE,
          "V6a: card.status == KIRA_CARD_STALE on state drift");

    /* 6b: 1-bit flip in pending_payload */
    rc = kira_card_stage(&ctx.card,
                         (uint16_t)KIRA_BLAST_SYS_CONFIG,
                         payload, sizeof(payload) - 1u,
                         &rev,
                         "edit /etc/hosts",
                         diffs, 1u,
                         3000u, 400u);
    CHECK(rc == 0, "V6b: kira_card_stage succeeds");

    uint8_t mut_payload[sizeof(payload)];
    memcpy(mut_payload, payload, sizeof(payload));
    mut_payload[0] ^= 0x01u;
    kira_card_action_t act_pay = kira_card_on_key(&ctx.card,
                                                  KIRA_KEY_ENTER,
                                                  3500u,
                                                  mut_payload, sizeof(payload) - 1u,
                                                  &rev);
    CHECK(act_pay == KIRA_CARD_ACT_STALE,
          "V6b: 1-bit payload flip triggers KIRA_CARD_ACT_STALE");
    CHECK(ctx.card.status == (uint8_t)KIRA_CARD_STALE,
          "V6b: card.status == KIRA_CARD_STALE on payload drift");
}

/* Vector 7: C2/C3 ANSI + BiDi + Truncation sanitization */
static void test_v7_ansi_bidi_truncation(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    const uint8_t payload[] = "{\"op\":\"exec\",\"cmd\":\"rm -rf /\"}";
    kira_state_rev_input_t rev;
    make_state_rev(&rev);

    const char *long_90b =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/path/to/target.c!";
    const char *const diffs[] = {
        "\x1b[31mrm -rf /\x1b[0m \xE2\x80\xAEtxt.gnp",
        long_90b
    };

    int rc = kira_card_stage(&ctx.card,
                             (uint16_t)KIRA_BLAST_EXEC_SHELL,
                             payload, sizeof(payload) - 1u,
                             &rev,
                             "exec shell",
                             diffs, 2u,
                             4000u, 400u);
    CHECK(rc == 0, "V7: kira_card_stage succeeds");
    CHECK(is_printable_ascii(ctx.card.verb_target, sizeof(ctx.card.verb_target)),
          "V7: verb_target strictly printable ASCII");
    CHECK(is_printable_ascii(ctx.card.diff_lines[0], sizeof(ctx.card.diff_lines[0])),
          "V7: diff_lines[0] strictly printable ASCII");
    CHECK(is_printable_ascii(ctx.card.diff_lines[1], sizeof(ctx.card.diff_lines[1])),
          "V7: diff_lines[1] strictly printable ASCII");
    CHECK(ctx.card.sanitized_dropped >= 3u,
          "V7: sanitized_dropped >= 3 (2 ANSI CSI + 1 BiDi RLO)");
    CHECK(ctx.card.truncated_mask != 0u,
          "V7: truncated_mask != 0 for 90-byte line");
    CHECK(ends_with(ctx.card.diff_lines[1], " [TRUNC:'e']"),
          "V7: truncated diff line ends with \" [TRUNC:'e']\"");
}

/* Vector 8: C2 Tier-1 WAL overflow auto-escalation */
static void test_v8_tier1_wal_escalation(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);
    kira_card_begin_turn(&ctx.card);

    CHECK(kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                  (uint16_t)KIRA_BLAST_LOCAL_FILE, 4096u, 60u)
          == KIRA_TIER_1_UNDO_FIRST,
          "V8: first bounded Tier-1 op stays KIRA_TIER_1_UNDO_FIRST");

    ctx.card.tier1_ops_turn = 1u;
    CHECK(kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                  (uint16_t)KIRA_BLAST_LOCAL_FILE, 4096u, 60u)
          == KIRA_TIER_2_CONFIRM,
          "V8: second Tier-1 op in same turn escalates to Tier-2");

    kira_card_begin_turn(&ctx.card);
    CHECK(ctx.card.tier1_ops_turn == 0u && ctx.card.tier1_wal_bytes_turn == 0u,
          "V8: kira_card_begin_turn resets per-turn counters");

    CHECK(kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                  (uint16_t)KIRA_BLAST_LOCAL_FILE, 70000u, 60u)
          == KIRA_TIER_2_CONFIRM,
          "V8: delta 70000 B (>64 KiB) escalates to Tier-2");

    CHECK(kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                  (uint16_t)KIRA_BLAST_LOCAL_FILE, 4096u, 3u)
          == KIRA_TIER_2_CONFIRM,
          "V8: wal_free == 3 (<4) escalates to Tier-2");

    CHECK(kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                  (uint16_t)KIRA_BLAST_MULTI_TARGET, 4096u, 60u)
          == KIRA_TIER_2_CONFIRM,
          "V8: KIRA_BLAST_MULTI_TARGET escalates to Tier-2");
}

/* Vector 9: C2 Fast-Path allowlist & calc depth guard */
static void test_v9_fastpath_allowlist_and_calc(void) {
    CHECK(kira_fast_classify("open files", 10u) == KIRA_ROUTE_APP_LAUNCH,
          "V9: \"open files\" routes to KIRA_ROUTE_APP_LAUNCH");
    CHECK(kira_fast_classify("open /bin/sh;rm -rf /", 21u) == KIRA_ROUTE_LLM,
          "V9: shell injection \"open /bin/sh;rm -rf /\" falls back to KIRA_ROUTE_LLM");
    CHECK(kira_fast_classify("=(12+8)*3/4", 11u) == KIRA_ROUTE_CALC,
          "V9: \"=(12+8)*3/4\" routes to KIRA_ROUTE_CALC");

    double val = 0.0;
    CHECK(kira_fast_eval_calc("=(12+8)*3/4", 11u, &val) == true,
          "V9: kira_fast_eval_calc succeeds on \"=(12+8)*3/4\"");
    CHECK(fabs(val - 15.0) < 1e-9,
          "V9: \"=(12+8)*3/4\" evaluates to 15.0");

    /* 35 nested parentheses exceeds KIRA_CALC_MAX_DEPTH (32) */
    char deep[80];
    size_t pos = 0u;
    deep[pos++] = '=';
    for (size_t i = 0u; i < 35u; i++) {
        deep[pos++] = '(';
    }
    deep[pos++] = '1';
    for (size_t i = 0u; i < 35u; i++) {
        deep[pos++] = ')';
    }
    deep[pos] = '\0';

    CHECK(kira_fast_eval_calc(deep, pos, &val) == false,
          "V9: 35 nested parens rejected by depth cap 32");
    CHECK(kira_fast_eval_calc("=1/0", 4u, &val) == false,
          "V9: division by zero rejected");
}

/* Vector 10: Prefix-Warm gate with U7 thermal/battery hints */
static void test_v10_prefix_warm_gate(void) {
    kira_barge_ctx_t ctx;
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);

    const uint8_t sys_prompt[] = "You are KiraOS local assistant.";
    const uint8_t schema_v1[]  = "{\"tools\":[\"read_file\"]}";
    const uint8_t schema_v2[]  = "{\"tools\":[\"read_file\",\"list_dir\"]}";

    uint64_t h1 = kira_warm_hash_prefix(sys_prompt, sizeof(sys_prompt) - 1u,
                                        schema_v1, sizeof(schema_v1) - 1u);
    uint64_t h2 = kira_warm_hash_prefix(sys_prompt, sizeof(sys_prompt) - 1u,
                                        schema_v2, sizeof(schema_v2) - 1u);
    CHECK(h1 != 0ULL && h1 != h2,
          "V10: kira_warm_hash_prefix is non-zero and sensitive to schema");

    ctx.warm.warm_prefix_hash = 0ULL;
    ctx.warm.active_prefix_hash = h1;
    ctx.warm.debounce_ms = 180u;
    ctx.warm.cooldown_ms = 1500u;
    ctx.warm.last_focus_ms = 5000u;
    ctx.warm.last_warm_ms = 1000u;

    /* Thermal serious (2) blocks prewarm */
    ctx.warm.thermal_level = 2u;
    ctx.warm.battery_pct = 80u;
    CHECK(kira_warm_should_run(&ctx.warm, 5500u) == false,
          "V10: thermal_level == 2 skips prewarm");

    /* Low battery (14%) blocks prewarm */
    ctx.warm.thermal_level = 0u;
    ctx.warm.battery_pct = 14u;
    CHECK(kira_warm_should_run(&ctx.warm, 5500u) == false,
          "V10: battery_pct == 14 skips prewarm");

    /* Nominal thermal (0), battery 80%, debounce & cooldown satisfied -> true */
    ctx.warm.thermal_level = 0u;
    ctx.warm.battery_pct = 80u;
    CHECK(kira_warm_should_run(&ctx.warm, 5500u) == true,
          "V10: nominal thermal + 80% battery + debounce/cooldown runs prewarm");

    /* Already warm -> false */
    ctx.warm.warm_prefix_hash = h1;
    CHECK(kira_warm_should_run(&ctx.warm, 5500u) == false,
          "V10: matching warm_prefix_hash skips redundant prewarm");
}

int main(void) {
    CHECK(kira_barge_ux_selftest() == 0, "built-in kira_barge_ux_selftest()");

    test_v1_abi_layout();
    test_v2_prewarming_rewind_clamp();
    test_v3_swa_checkpoint_rewind();
    test_v4_tab_never_approves();
    test_v5_anti_mash_guard();
    test_v6_toctou_drift();
    test_v7_ansi_bidi_truncation();
    test_v8_tier1_wal_escalation();
    test_v9_fastpath_allowlist_and_calc();
    test_v10_prefix_warm_gate();

    printf("test_barge_ux: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
