#define _POSIX_C_SOURCE 200809L

#include "kira_ctx_compact.h"

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Vector 1: Compile-time ABI layout verification across all 7 public structs */
_Static_assert(sizeof(kira_ctx_turn_t) == 48, "kira_ctx_turn_t must be 48 bytes");
_Static_assert(sizeof(kira_ctx_digest_t) == 32, "kira_ctx_digest_t must be 32 bytes");
_Static_assert(sizeof(kira_ctx_policy_t) == 32, "kira_ctx_policy_t must be 32 bytes");
_Static_assert(sizeof(kira_ctx_compact_t) == 80, "kira_ctx_compact_t must be 80 bytes");
_Static_assert(sizeof(kira_ctx_compact_result_t) == 16, "kira_ctx_compact_result_t must be 16 bytes");
_Static_assert(sizeof(kira_quota_policy_t) == 48, "kira_quota_policy_t must be 48 bytes");
_Static_assert(sizeof(kira_quota_ledger_t) == 112, "kira_quota_ledger_t must be 112 bytes");

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg)); g_fail++; } \
} while (0)

static kira_ctx_policy_t make_default_ctx_policy(void) {
    kira_ctx_policy_t p;
    memset(&p, 0, sizeof(p));
    p.soft_trigger_tokens = 1000u;
    p.hard_cap_tokens = 2000u;
    p.min_reclaim_tokens = 500u;
    p.stub_token_cost = 12u;
    p.decay_tau_turns = 8.0f;
    p.keep_recent_ok_turns = 8u;
    p.keep_recent_err_obs = 1u;
    p.max_pinned_turns = 4u;
    return p;
}

static kira_quota_policy_t make_default_quota_policy(void) {
    kira_quota_policy_t p;
    memset(&p, 0, sizeof(p));
    p.max_session_in_tokens = 1000000ULL;
    p.max_session_out_tokens = 1000000ULL;
    p.max_tool_calls = 1000u;
    p.max_wall_ms = 600000u;
    p.soft_temp_mc = 78000u;
    p.hard_temp_mc = 88000u;
    p.max_bat_uw = 28000000u;
    p.poll_interval_ms = 0u;
    p.soft_bat_pct = 25u;
    p.hard_bat_pct = 12u;
    p.throttle_out_cap = 256u;
    p.throttle_keep_m = 4u;
    return p;
}

static kira_ctx_turn_t make_turn(uint32_t turn_id, uint64_t tool_hash,
                                 uint32_t action_tokens, uint32_t obs_tokens,
                                 int32_t tool_rc, uint16_t salience_q15,
                                 uint16_t flags) {
    kira_ctx_turn_t t;
    memset(&t, 0, sizeof(t));
    t.tool_hash = tool_hash;
    t.turn_id = turn_id;
    t.obs_tokens = obs_tokens;
    t.action_tokens = action_tokens;
    t.last_access_turn = turn_id;
    t.tool_rc = tool_rc;
    t.salience_q15 = salience_q15;
    t.flags = flags;
    return t;
}

static int write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    if (fputs(content, fp) == EOF) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

/* Vector 1: ABI Layout runtime confirmation */
static void test_vec1_abi_layout(void) {
    CHECK(sizeof(kira_ctx_turn_t) == 48u, "vec1: kira_ctx_turn_t == 48 B");
    CHECK(sizeof(kira_ctx_digest_t) == 32u, "vec1: kira_ctx_digest_t == 32 B");
    CHECK(sizeof(kira_ctx_policy_t) == 32u, "vec1: kira_ctx_policy_t == 32 B");
    CHECK(sizeof(kira_ctx_compact_t) == 80u, "vec1: kira_ctx_compact_t == 80 B");
    CHECK(sizeof(kira_ctx_compact_result_t) == 16u, "vec1: kira_ctx_compact_result_t == 16 B");
    CHECK(sizeof(kira_quota_policy_t) == 48u, "vec1: kira_quota_policy_t == 48 B");
    CHECK(sizeof(kira_quota_ledger_t) == 112u, "vec1: kira_quota_ledger_t == 112 B");
}

/* Vector 2: KV-Cache Hysteresis Hold */
static void test_vec2_kv_hysteresis_hold(void) {
    kira_ctx_turn_t buf[8];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 1000u;
    pol.hard_cap_tokens = 2000u;
    pol.min_reclaim_tokens = 500u;
    pol.stub_token_cost = 12u;
    pol.keep_recent_ok_turns = 2u;

    kira_ctx_init(&ctx, buf, 8u, &pol);

    /* Unprotected turn 0: candidate_reclaim = 212 - 12 = 200 < min_reclaim_tokens (500) */
    kira_ctx_turn_t t0 = make_turn(0u, 0xA0ULL, 100u, 212u, 0, 16384u, KIRA_TURN_HAS_OBS);
    /* Protected recent OK turns 1 & 2 push active_tokens to 1312 (>= soft 1000, < hard 2000) */
    kira_ctx_turn_t t1 = make_turn(1u, 0xA1ULL, 200u, 300u, 0, 16384u, KIRA_TURN_HAS_OBS);
    kira_ctx_turn_t t2 = make_turn(2u, 0xA2ULL, 200u, 300u, 0, 16384u, KIRA_TURN_HAS_OBS);

    CHECK(kira_ctx_record_turn(&ctx, &t0) == 0, "vec2: record t0");
    CHECK(kira_ctx_record_turn(&ctx, &t1) == 0, "vec2: record t1");
    CHECK(kira_ctx_record_turn(&ctx, &t2) == 0, "vec2: record t2");
    CHECK(ctx.active_tokens == 1312u, "vec2: active_tokens between soft and hard");

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 3u, &res);

    CHECK(res.turns_masked == 0u, "vec2: hysteresis holds masking (turns_masked == 0)");
    CHECK(res.turns_evicted == 0u, "vec2: no eviction below hard cap");
    CHECK(res.tokens_reclaimed == 0u, "vec2: zero tokens reclaimed");
    CHECK(res.kv_invalidate_from_turn == UINT32_MAX, "vec2: KV prefix remains 100% valid");
    CHECK((buf[0].flags & KIRA_TURN_MASKED) == 0u, "vec2: turn 0 remains unmasked");
}

/* Vector 3: Retry-Aware Window Preservation */
static void test_vec3_retry_window_preservation(void) {
    kira_ctx_turn_t buf[32];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 500u;
    pol.hard_cap_tokens = 50000u;
    pol.min_reclaim_tokens = 100u;
    pol.stub_token_cost = 12u;
    pol.keep_recent_ok_turns = 8u;
    pol.keep_recent_err_obs = 1u;

    kira_ctx_init(&ctx, buf, 32u, &pol);

    /* Append 8 OK turns followed by 10 KIRA_TURN_RETRY_FAIL turns */
    for (uint32_t i = 0u; i < 8u; i++) {
        kira_ctx_turn_t t = make_turn(i, 0x100ULL + i, 50u, 200u, 0, 16384u, KIRA_TURN_HAS_OBS);
        CHECK(kira_ctx_record_turn(&ctx, &t) == 0, "vec3: record OK turn");
    }
    for (uint32_t i = 8u; i < 18u; i++) {
        kira_ctx_turn_t t = make_turn(i, 0x200ULL + i, 50u, 200u, 1, 8192u,
                                      KIRA_TURN_HAS_OBS | KIRA_TURN_RETRY_FAIL);
        CHECK(kira_ctx_record_turn(&ctx, &t) == 0, "vec3: record retry-fail turn");
    }

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 18u, &res);

    CHECK(res.turns_masked == 9u, "vec3: exactly 9 older retry turns masked");
    CHECK(res.turns_evicted == 0u, "vec3: no turns evicted");
    CHECK((res.epoch_flags & KIRA_EPOCH_STAGE1_RAN) != 0u, "vec3: Stage-1 ran");

    bool all_ok_unmasked = true;
    for (uint32_t i = 0u; i < 8u; i++) {
        if ((buf[i].flags & KIRA_TURN_MASKED) != 0u) {
            all_ok_unmasked = false;
        }
    }
    CHECK(all_ok_unmasked, "vec3: all 8 earlier OK turns stay unmasked in M=8 window");

    bool older_retries_masked = true;
    for (uint32_t i = 8u; i < 17u; i++) {
        if ((buf[i].flags & KIRA_TURN_MASKED) == 0u) {
            older_retries_masked = false;
        }
    }
    CHECK(older_retries_masked, "vec3: 9 earlier retry-fail observations masked");
    CHECK((buf[17].flags & KIRA_TURN_MASKED) == 0u,
          "vec3: single most recent retry-fail observation stays unmasked");
}

/* Vector 4: C1/C2 Stage-2 Infinite-Loop Guard */
static void test_vec4_stage2_infinite_loop_guard(void) {
    kira_ctx_turn_t buf[8];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 200u;
    pol.hard_cap_tokens = 500u;
    pol.min_reclaim_tokens = 50u;
    pol.keep_recent_ok_turns = 2u;
    pol.max_pinned_turns = 8u;

    kira_ctx_init(&ctx, buf, 8u, &pol);

    /* Fill exclusively with KIRA_TURN_PINNED turns exceeding hard_cap_tokens */
    for (uint32_t i = 0u; i < 4u; i++) {
        kira_ctx_turn_t t = make_turn(i, 0x300ULL + i, 100u, 200u, 0, 32768u,
                                      KIRA_TURN_PINNED | KIRA_TURN_HAS_OBS);
        CHECK(kira_ctx_record_turn(&ctx, &t) == 0, "vec4: record pinned turn");
    }
    CHECK(ctx.active_tokens == 1200u, "vec4: pinned sum exceeds hard_cap_tokens");

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 4u, &res);

    CHECK(res.turns_masked == 0u, "vec4: pinned turns never masked");
    CHECK(res.turns_evicted == 0u, "vec4: pinned turns never evicted");
    CHECK((res.epoch_flags & KIRA_EPOCH_CAP_UNMET) != 0u,
          "vec4: KIRA_EPOCH_CAP_UNMET flagged without infinite loop");
    CHECK(ctx.active_tokens == 1200u, "vec4: active_tokens unchanged");
}

/* Vector 5: C2 active_tokens Underflow Guard */
static void test_vec5_active_tokens_underflow_guard(void) {
    /* Case A: obs_tokens < stub_token_cost */
    {
        kira_ctx_turn_t buf[4];
        kira_ctx_compact_t ctx;
        kira_ctx_policy_t pol = make_default_ctx_policy();
        pol.soft_trigger_tokens = 10u;
        pol.hard_cap_tokens = 1000u;
        pol.min_reclaim_tokens = 1u;
        pol.stub_token_cost = 50u;
        pol.keep_recent_ok_turns = 0u;

        kira_ctx_init(&ctx, buf, 4u, &pol);

        kira_ctx_turn_t t0 = make_turn(0u, 0x400ULL, 20u, 10u, 0, 4096u, KIRA_TURN_HAS_OBS);
        CHECK(kira_ctx_record_turn(&ctx, &t0) == 0, "vec5a: record small-obs turn");

        kira_ctx_compact_result_t res;
        kira_ctx_compact_step(&ctx, 1u, &res);

        CHECK(res.turns_masked == 0u, "vec5a: obs_tokens < stub_token_cost skipped");
        CHECK(ctx.active_tokens == 30u, "vec5a: active_tokens does not underflow");
    }

    /* Case B: Mutate stub_token_cost between mask and evict */
    {
        kira_ctx_turn_t buf[4];
        kira_ctx_compact_t ctx;
        kira_ctx_policy_t pol = make_default_ctx_policy();
        pol.soft_trigger_tokens = 100u;
        pol.hard_cap_tokens = 500u;
        pol.min_reclaim_tokens = 50u;
        pol.stub_token_cost = 12u;
        pol.keep_recent_ok_turns = 1u;

        kira_ctx_init(&ctx, buf, 4u, &pol);

        kira_ctx_turn_t t0 = make_turn(0u, 0x410ULL, 20u, 200u, 0, 1000u, KIRA_TURN_HAS_OBS);
        kira_ctx_turn_t t1 = make_turn(1u, 0x411ULL, 100u, 100u, 0, 32000u, KIRA_TURN_HAS_OBS);
        CHECK(kira_ctx_record_turn(&ctx, &t0) == 0, "vec5b: record t0");
        CHECK(kira_ctx_record_turn(&ctx, &t1) == 0, "vec5b: record t1");

        kira_ctx_compact_result_t res1;
        kira_ctx_compact_step(&ctx, 2u, &res1);
        CHECK(res1.turns_masked == 1u, "vec5b: t0 masked in pass 1");

        /* Mutate stub_token_cost and trigger Stage-2 eviction */
        ctx.policy.stub_token_cost = 10000u;
        ctx.policy.hard_cap_tokens = 100u;
        /* Also test extreme latched stub_tokens > active_tokens saturation */
        buf[0].stub_tokens = 50000u;

        kira_ctx_compact_result_t res2;
        kira_ctx_compact_step(&ctx, 3u, &res2);

        CHECK(res2.turns_evicted == 1u, "vec5b: t0 evicted in pass 2");
        CHECK(ctx.active_tokens < 4000000000u,
              "vec5b: active_tokens clamped without uint32_t underflow wrap");
    }
}

/* Vector 6: C1/C2 decay_tau_turns NaN/Zero Guard */
static void test_vec6_decay_tau_nan_zero_guard(void) {
    kira_ctx_turn_t buf[8];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 500u;
    pol.hard_cap_tokens = 650u;
    pol.min_reclaim_tokens = 10u;
    pol.keep_recent_ok_turns = 1u;

    /* 0.0f clamped to 1.0f */
    pol.decay_tau_turns = 0.0f;
    kira_ctx_init(&ctx, buf, 8u, &pol);
    CHECK(ctx.policy.decay_tau_turns == 1.0f, "vec6: decay_tau_turns=0.0f clamped to 1.0f");

    /* Negative value clamped to 1.0f */
    pol.decay_tau_turns = -4.0f;
    kira_ctx_init(&ctx, buf, 8u, &pol);
    CHECK(ctx.policy.decay_tau_turns == 1.0f, "vec6: negative decay_tau_turns clamped to 1.0f");

    /* NAN clamped to 1.0f */
    pol.decay_tau_turns = (float)NAN;
    kira_ctx_init(&ctx, buf, 8u, &pol);
    CHECK(ctx.policy.decay_tau_turns == 1.0f, "vec6: decay_tau_turns=NAN clamped to 1.0f");

    /* Stage-2 deterministically evicts lowest-salience oldest turn (turn_id 10) */
    kira_ctx_turn_t t0 = make_turn(10u, 0x500ULL, 300u, 0u, 0, 1000u, 0u);
    kira_ctx_turn_t t1 = make_turn(11u, 0x501ULL, 300u, 0u, 0, 30000u, 0u);
    kira_ctx_turn_t t2 = make_turn(12u, 0x502ULL, 300u, 0u, 0, 16000u, 0u);
    CHECK(kira_ctx_record_turn(&ctx, &t0) == 0, "vec6: record t0");
    CHECK(kira_ctx_record_turn(&ctx, &t1) == 0, "vec6: record t1");
    CHECK(kira_ctx_record_turn(&ctx, &t2) == 0, "vec6: record t2");

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 13u, &res);

    CHECK(res.turns_evicted == 1u, "vec6: Stage-2 evicted exactly 1 turn");
    CHECK((buf[0].flags & KIRA_TURN_EVICTED) != 0u, "vec6: lowest-salience oldest turn evicted");
    CHECK((buf[1].flags & KIRA_TURN_EVICTED) == 0u, "vec6: high-salience turn preserved");
    CHECK((buf[2].flags & KIRA_TURN_EVICTED) == 0u, "vec6: recent tail turn preserved");
    CHECK(ctx.digest.first_evicted_id == 10u, "vec6: digest recorded turn_id 10");
}

/* Vector 7: C2 Buffer-Full Pinned-Slot Preservation */
static void test_vec7_buffer_full_pinned_preservation(void) {
    kira_ctx_turn_t buf[8];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 10000u;
    pol.hard_cap_tokens = 20000u;
    pol.max_pinned_turns = 4u;

    kira_ctx_init(&ctx, buf, 8u, &pol);

    /* [0..1] PINNED, [2..5] EVICTED, [6..7] live */
    kira_ctx_turn_t p0 = make_turn(100u, 0x1111ULL, 50u, 0u, 0, 32768u, KIRA_TURN_PINNED);
    kira_ctx_turn_t p1 = make_turn(101u, 0x2222ULL, 50u, 0u, 0, 32768u, KIRA_TURN_PINNED);
    CHECK(kira_ctx_record_turn(&ctx, &p0) == 0, "vec7: record pinned [0]");
    CHECK(kira_ctx_record_turn(&ctx, &p1) == 0, "vec7: record pinned [1]");

    for (uint32_t i = 2u; i < 6u; i++) {
        kira_ctx_turn_t e = make_turn(100u + i, 0x3000ULL + i, 50u, 0u, 0, 1000u, 0u);
        CHECK(kira_ctx_record_turn(&ctx, &e) == 0, "vec7: record turn to evict");
        buf[i].flags |= KIRA_TURN_EVICTED;
    }
    for (uint32_t i = 6u; i < 8u; i++) {
        kira_ctx_turn_t l = make_turn(100u + i, 0x4000ULL + i, 50u, 0u, 0, 8000u, 0u);
        CHECK(kira_ctx_record_turn(&ctx, &l) == 0, "vec7: record live turn");
    }
    CHECK(ctx.turn_count == 8u, "vec7: buffer initially full (8/8)");

    /* Appending turn 108 must compact out the 4 EVICTED slots and preserve [0..1] */
    kira_ctx_turn_t t108 = make_turn(108u, 0x8888ULL, 50u, 0u, 0, 8000u, 0u);
    CHECK(kira_ctx_record_turn(&ctx, &t108) == 0, "vec7: record_turn succeeds after compacting evicted");
    CHECK(ctx.turn_count == 5u, "vec7: turn_count == 5 after reclaiming 4 evicted + adding 1");
    CHECK(buf[0].turn_id == 100u && buf[0].tool_hash == 0x1111ULL &&
          (buf[0].flags & KIRA_TURN_PINNED) != 0u, "vec7: pinned slot [0] untouched");
    CHECK(buf[1].turn_id == 101u && buf[1].tool_hash == 0x2222ULL &&
          (buf[1].flags & KIRA_TURN_PINNED) != 0u, "vec7: pinned slot [1] untouched");
    CHECK(buf[2].turn_id == 106u && buf[3].turn_id == 107u && buf[4].turn_id == 108u,
          "vec7: live turns preserved in relative order");

    /* Fill remaining 3 slots with live turns (8/8 live) */
    for (uint32_t id = 109u; id <= 111u; id++) {
        kira_ctx_turn_t l = make_turn(id, 0x5000ULL + id, 50u, 0u, 0, 8000u, 0u);
        CHECK(kira_ctx_record_turn(&ctx, &l) == 0, "vec7: fill remaining live slot");
    }
    CHECK(ctx.turn_count == 8u, "vec7: all 8 slots now live");

    /* Next insert must return -ENOSPC without overwriting slot 0 */
    kira_ctx_turn_t overflow = make_turn(112u, 0x9999ULL, 50u, 0u, 0, 8000u, 0u);
    CHECK(kira_ctx_record_turn(&ctx, &overflow) == -ENOSPC, "vec7: full live buffer returns -ENOSPC");
    CHECK(ctx.turn_count == 8u, "vec7: turn_count remains 8");
    CHECK(buf[0].turn_id == 100u && buf[0].tool_hash == 0x1111ULL &&
          (buf[0].flags & KIRA_TURN_PINNED) != 0u, "vec7: slot [0] not overwritten on -ENOSPC");
}

/* Vector 8: C2 Non-Cancelling Tool Digest */
static void test_vec8_non_cancelling_tool_digest(void) {
    kira_ctx_turn_t buf[8];
    kira_ctx_compact_t ctx;
    kira_ctx_policy_t pol = make_default_ctx_policy();
    pol.soft_trigger_tokens = 100u;
    pol.hard_cap_tokens = 350u;
    pol.min_reclaim_tokens = 10u;
    pol.keep_recent_ok_turns = 1u;

    kira_ctx_init(&ctx, buf, 8u, &pol);

    const uint64_t dup_hash = 0xDEADBEEFCAFEBABEULL;
    kira_ctx_turn_t t0 = make_turn(1u, dup_hash, 300u, 0u, -5, 1000u, 0u);
    kira_ctx_turn_t t1 = make_turn(2u, dup_hash, 300u, 0u, 0, 2000u, 0u);
    kira_ctx_turn_t t2 = make_turn(3u, 0x123456789ABCDEF0ULL, 300u, 0u, 0, 30000u, 0u);
    CHECK(kira_ctx_record_turn(&ctx, &t0) == 0, "vec8: record t0");
    CHECK(kira_ctx_record_turn(&ctx, &t1) == 0, "vec8: record t1");
    CHECK(kira_ctx_record_turn(&ctx, &t2) == 0, "vec8: record t2");

    kira_ctx_compact_result_t res;
    kira_ctx_compact_step(&ctx, 4u, &res);

    CHECK(res.turns_evicted == 2u, "vec8: evicted both duplicate-hash turns");
    CHECK(ctx.digest.evicted_count == 2u, "vec8: digest.evicted_count == 2");
    CHECK(ctx.digest.tool_digest != 0ULL, "vec8: duplicate tool_hash does not XOR-cancel to 0");
    CHECK(ctx.digest.first_evicted_id == 1u, "vec8: first_evicted_id == 1");
    CHECK(ctx.digest.last_evicted_id == 2u, "vec8: last_evicted_id == 2");
    CHECK(ctx.digest.last_err_rc == -5, "vec8: last non-zero error rc preserved");
}

/* Vector 9: C2 64-Bit Battery Power Math */
static void test_vec9_battery_power_math(void) {
    char dir_tmpl[32] = "/tmp/kira_ctx_v9_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != NULL, "vec9: mkdtemp synthetic sysfs dir");
    if (!dir) {
        return;
    }

    char p_temp[128];
    char p_status[128];
    char p_cap[128];
    char p_cur[128];
    char p_volt[128];

    int n0 = snprintf(p_temp, sizeof(p_temp), "%s/temp", dir);
    int n1 = snprintf(p_status, sizeof(p_status), "%s/status", dir);
    int n2 = snprintf(p_cap, sizeof(p_cap), "%s/capacity", dir);
    int n3 = snprintf(p_cur, sizeof(p_cur), "%s/current_now", dir);
    int n4 = snprintf(p_volt, sizeof(p_volt), "%s/voltage_now", dir);
    CHECK(n0 > 0 && n1 > 0 && n2 > 0 && n3 > 0 && n4 > 0, "vec9: format sysfs paths");

    /* Negative discharging current_now (-3.5 A) * voltage_now (12.4 V) = 43.4 W (43400000 uW) */
    CHECK(write_text_file(p_temp, "45000\n") == 0, "vec9: write temp");
    CHECK(write_text_file(p_status, "Discharging\n") == 0, "vec9: write status");
    CHECK(write_text_file(p_cap, "80\n") == 0, "vec9: write capacity");
    CHECK(write_text_file(p_cur, "-3500000\n") == 0, "vec9: write current_now");
    CHECK(write_text_file(p_volt, "12400000\n") == 0, "vec9: write voltage_now");

    kira_quota_policy_t pol = make_default_quota_policy();
    pol.max_bat_uw = 28000000u; /* 28 W cap -> 43.4 W must trip */

    kira_quota_ledger_t led;
    kira_quota_init(&led, &pol);

    kira_budget_state_t st = kira_quota_charge_and_check(&led, 100u, 50u, 1u, p_temp, dir);

    CHECK(led.on_battery == 1u, "vec9: detected Discharging battery");
    CHECK(led.last_power_uw == 43400000u, "vec9: 64-bit math yields 43400000 uW (no 32-bit wrap)");
    CHECK((led.trip_reasons & KIRA_TRIP_POWER_WATTAGE) != 0u,
          "vec9: triggers KIRA_TRIP_POWER_WATTAGE");
    CHECK(st == KIRA_BUDGET_TRIPPED, "vec9: returns KIRA_BUDGET_TRIPPED");

    (void)unlink(p_temp);
    (void)unlink(p_status);
    (void)unlink(p_cap);
    (void)unlink(p_cur);
    (void)unlink(p_volt);
    (void)rmdir(dir);
}

/* Vector 10: C1/C3 Telemetry Bridge to U6 Kira-BargeUX */
static void test_vec10_telemetry_bridge(void) {
    char dir_tmpl[32] = "/tmp/kira_ctx_v10_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != NULL, "vec10: mkdtemp synthetic sysfs dir");
    if (!dir) {
        return;
    }

    char p_temp[128];
    char p_status[128];
    char p_cap[128];
    char p_power[128];

    int n0 = snprintf(p_temp, sizeof(p_temp), "%s/temp", dir);
    int n1 = snprintf(p_status, sizeof(p_status), "%s/status", dir);
    int n2 = snprintf(p_cap, sizeof(p_cap), "%s/capacity", dir);
    int n3 = snprintf(p_power, sizeof(p_power), "%s/power_now", dir);
    CHECK(n0 > 0 && n1 > 0 && n2 > 0 && n3 > 0, "vec10: format sysfs paths");

    /* Hard thermal (90 C >= 88 C) + low battery (12%) -> thermal_level = 2, battery_pct = 12 */
    CHECK(write_text_file(p_temp, "90000\n") == 0, "vec10: write hard temp");
    CHECK(write_text_file(p_status, "Discharging\n") == 0, "vec10: write status");
    CHECK(write_text_file(p_cap, "12\n") == 0, "vec10: write capacity=12");
    CHECK(write_text_file(p_power, "15000000\n") == 0, "vec10: write power_now");

    kira_quota_policy_t pol = make_default_quota_policy();
    kira_quota_ledger_t led;
    kira_quota_init(&led, &pol);

    kira_budget_state_t st = kira_quota_charge_and_check(&led, 0u, 0u, 0u, p_temp, dir);
    CHECK(st == KIRA_BUDGET_TRIPPED, "vec10: hard thermal + 12% battery trips budget");

    uint8_t battery_pct = 0xFFu;
    uint8_t thermal_level = 0xFFu;
    kira_quota_export_barge_hints(&led, &battery_pct, &thermal_level);

    CHECK(battery_pct == 12u, "vec10: exported battery_pct == 12");
    CHECK(thermal_level == 2u, "vec10: exported thermal_level == 2 (hard)");

    /* Soft thermal (80 C >= 78 C, < 88 C) + AC (Charging) -> thermal_level = 1, battery_pct = 100 */
    CHECK(write_text_file(p_temp, "80000\n") == 0, "vec10: write soft temp");
    CHECK(write_text_file(p_status, "Charging\n") == 0, "vec10: write status=Charging");
    CHECK(write_text_file(p_cap, "95\n") == 0, "vec10: write capacity=95");

    kira_quota_init(&led, &pol);
    st = kira_quota_charge_and_check(&led, 0u, 0u, 0u, p_temp, dir);
    CHECK(st == KIRA_BUDGET_THROTTLE, "vec10: soft thermal returns KIRA_BUDGET_THROTTLE");

    kira_quota_export_barge_hints(&led, &battery_pct, &thermal_level);
    CHECK(thermal_level == 1u, "vec10: exported thermal_level == 1 (soft)");
    CHECK(battery_pct <= 100u, "vec10: exported battery_pct clamped <= 100");

    (void)unlink(p_temp);
    (void)unlink(p_status);
    (void)unlink(p_cap);
    (void)unlink(p_power);
    (void)rmdir(dir);
}

int main(void) {
    CHECK(kira_ctx_compact_selftest() == 0, "built-in kira_ctx_compact_selftest");

    test_vec1_abi_layout();
    test_vec2_kv_hysteresis_hold();
    test_vec3_retry_window_preservation();
    test_vec4_stage2_infinite_loop_guard();
    test_vec5_active_tokens_underflow_guard();
    test_vec6_decay_tau_nan_zero_guard();
    test_vec7_buffer_full_pinned_preservation();
    test_vec8_non_cancelling_tool_digest();
    test_vec9_battery_power_math();
    test_vec10_telemetry_bridge();

    printf("test_ctx_compact: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
