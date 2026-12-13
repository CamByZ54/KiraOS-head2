#define _GNU_SOURCE

#include "kira_rope.h"
#include "kira_sampler.h"
#include "kira_skill_cfi.h"
#include "kira_spec_decode.h"

#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] [%s:%d] %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                      \
    } while (0)

/* =========================================================================
 * Test Suite 1: J4 Zero-Alloc Top-nσ + DRY Sampler (kira_sampler.h)
 * ========================================================================= */
static void test_suite_j4_sampler(void) {
    /* 1a. Large vocab_size = 128000 with kira_sampler_sample_zeroalloc */
    const size_t vocab_size = 128000U;
    float *logits = (float *)calloc(vocab_size, sizeof(float));
    CHECK(logits != NULL, "J4: allocate 128000-vocab test logits buffer");
    if (logits != NULL) {
        for (size_t i = 0; i < vocab_size; i++) {
            logits[i] = -2.0f + 0.00001f * (float)(i % 1024U);
        }
        logits[42424U] = 9.5f;
        logits[99999U] = 9.2f;
        logits[127999U] = 8.9f;

        uint32_t recent_small[6] = {10U, 20U, 30U, 42424U, 10U, 20U};
        kira_sampler_params_t p = kira_sampler_params_default();
        p.temperature = 0.7f;
        p.top_k = 64U;
        p.top_p = 0.95f;
        p.min_p = 0.05f;
        p.rep_penalty = 1.15f;

        kira_sampler_ext_t ext;
        ext.top_nsigma = 1.5f;
        ext.dry_multiplier = 0.8f;
        ext.dry_base = 1.75f;
        ext.dry_min_len = 2U;

        kira_sampler_rng_t rng;
        kira_sampler_rng_seed(&rng, 0x30CAFE0004ULL);

        int32_t tok = kira_sampler_sample_zeroalloc(logits, vocab_size,
                                                    recent_small, 6U,
                                                    &p, &ext, &rng);
        CHECK(tok >= 0 && (size_t)tok < vocab_size,
              "J4: vocab_size=128000 zero-alloc sample returns valid token in [0, 128000)");

        /* 1b. 512 unique tokens in recent[] (rep_set[512] capped <= 256 terminates cleanly) */
        uint32_t recent512[512];
        for (uint32_t i = 0; i < 512U; i++) {
            recent512[i] = i * 7U + 3U;
        }
        int32_t tok512 = kira_sampler_sample_zeroalloc(logits, vocab_size,
                                                       recent512, 512U,
                                                       &p, &ext, &rng);
        CHECK(tok512 >= 0 && (size_t)tok512 < vocab_size,
              "J4: 512 unique recent tokens terminate cleanly without infinite probe");

        free(logits);
    }

    /* 1c. NaN / +Inf / -Inf logits safety */
    {
        float mixed[8] = {
            NAN,
            INFINITY,
            -INFINITY,
            1.25f,
            NAN,
            4.50f,
            INFINITY,
            -INFINITY
        };
        kira_sampler_params_t p = kira_sampler_params_default();
        p.temperature = 0.8f;
        p.top_k = 8U;
        p.top_p = 1.0f;
        p.min_p = 0.0f;
        p.rep_penalty = 1.0f;

        kira_sampler_rng_t rng;
        kira_sampler_rng_seed(&rng, 0x30BADF00DULL);

        bool selected_nonfinite = false;
        for (int iter = 0; iter < 64; iter++) {
            int32_t tok = kira_sampler_sample_zeroalloc(mixed, 8U, NULL, 0U,
                                                        &p, NULL, &rng);
            if (tok < 0 || tok >= 8 || !isfinite(mixed[tok])) {
                selected_nonfinite = true;
                break;
            }
        }
        CHECK(!selected_nonfinite,
              "J4: NaN/+Inf/-Inf logits never selected over finite candidates");

        float all_nan[8];
        for (size_t i = 0; i < 8U; i++) {
            all_nan[i] = NAN;
        }
        int32_t nan_tok = kira_sampler_sample_zeroalloc(all_nan, 8U, NULL, 0U,
                                                        &p, NULL, &rng);
        CHECK(nan_tok == KIRA_SAMPLER_INVALID_TOKEN,
              "J4: all-NaN logits returns -1 (KIRA_SAMPLER_INVALID_TOKEN)");
    }

    /* 1d. Built-in W30 selftest */
    CHECK(kira_sampler_w30_selftest() == 0,
          "J4: kira_sampler_w30_selftest() == 0");
}

/* =========================================================================
 * Test Suite 2: J6 Zero-Heap YaRN RoPE (kira_rope.h)
 * ========================================================================= */
static void test_suite_j6_yarn_rope(void) {
    /* 2a. pos=131072, head_dim=128, scale=4.0f -> L2 norm preserved < 1e-4f, attn_mscale > 1.0f */
    kira_rope_yarn_t y;
    memset(&y, 0, sizeof(y));
    int rc = kira_rope_yarn_init(&y, 128U, 10000.0f, 4.0f, 32.0f, 1.0f);
    CHECK(rc == KIRA_ROPE_OK,
          "J6: kira_rope_yarn_init(head_dim=128, scale=4.0f) succeeds");
    CHECK(y.attn_mscale > 1.0f && isfinite(y.attn_mscale),
          "J6: YaRN attn_mscale > 1.0f for scale=4.0f");

    float vec[128];
    float orig[128];
    double sum_sq_before = 0.0;
    for (size_t i = 0; i < 128U; i++) {
        vec[i] = sinf((float)(i + 1U) * 0.37f) + 0.25f * cosf((float)i * 0.19f);
        orig[i] = vec[i];
        sum_sq_before += (double)vec[i] * (double)vec[i];
    }
    float norm_before = (float)sqrt(sum_sq_before);

    rc = kira_rope_yarn_apply(&y, vec, 131072U);
    CHECK(rc == KIRA_ROPE_OK,
          "J6: kira_rope_yarn_apply at pos=131072 succeeds");

    double sum_sq_after = 0.0;
    bool all_finite = true;
    bool changed = false;
    for (size_t i = 0; i < 128U; i++) {
        if (!isfinite(vec[i])) {
            all_finite = false;
        }
        if (fabsf(vec[i] - orig[i]) > 1e-5f) {
            changed = true;
        }
        sum_sq_after += (double)vec[i] * (double)vec[i];
    }
    float norm_after = (float)sqrt(sum_sq_after);
    CHECK(all_finite && changed && fabsf(norm_after - norm_before) < 1e-4f,
          "J6: YaRN RoPE at pos=131072 preserves L2 norm within 1e-4f");

    /* 2b. Invalid arguments rejected */
    kira_rope_yarn_t bad;
    CHECK(kira_rope_yarn_init(&bad, 0U, 10000.0f, 4.0f, 32.0f, 1.0f) != KIRA_ROPE_OK,
          "J6: invalid head_dim=0 rejected");
    CHECK(kira_rope_yarn_init(&bad, 63U, 10000.0f, 4.0f, 32.0f, 1.0f) != KIRA_ROPE_OK,
          "J6: invalid odd head_dim=63 rejected");
    CHECK(kira_rope_yarn_init(&bad, 128U, 10000.0f, 0.5f, 32.0f, 1.0f) != KIRA_ROPE_OK,
          "J6: invalid scale=0.5f (< 1.0f) rejected");

    /* 2c. Built-in W30 selftest */
    CHECK(kira_rope_w30_selftest() == 0,
          "J6: kira_rope_w30_selftest() == 0");
}

/* =========================================================================
 * Test Suite 3: J3 Lossless Micro-Tree Verification (kira_spec_decode.h)
 * ========================================================================= */
static void test_suite_j3_mtree_verify(void) {
    /* 3a. KIRA_SD_QUAR_ISOLATED cross-caller_seq_id returns -EACCES */
    {
        kira_sd_mtree_t t;
        kira_sd_mtree_init(&t, 77U, true);
        CHECK((t.flags & KIRA_SD_QUAR_ISOLATED) != 0U,
              "J3: quarantine_isolated sets KIRA_SD_QUAR_ISOLATED flag");
        CHECK(kira_sd_mtree_add_draft(&t, 1, KIRA_SD_MTREE_NO_PARENT, 30000U) == 0,
              "J3: add root draft node succeeds");

        float target_probs[2 * 4] = {
            0.05f, 0.85f, 0.05f, 0.05f,
            0.10f, 0.10f, 0.70f, 0.10f
        };
        float draft_probs[1] = {0.50f};
        uint64_t rng = 0x123456789ABCDEFULL;
        uint32_t accepted = 99U;
        int32_t bonus = -99;

        int rc = kira_sd_mtree_verify_prob(&t, target_probs, 4U, draft_probs,
                                           78U /* wrong caller_seq_id */,
                                           &rng, &accepted, &bonus);
        CHECK(rc == -EACCES,
              "J3: KIRA_SD_QUAR_ISOLATED cross-caller_seq_id returns -EACCES");
    }

    /* 3b. (count+1) * vocab_size overflow returns -EINVAL */
    {
        kira_sd_mtree_t t;
        kira_sd_mtree_init(&t, 12U, false);
        CHECK(kira_sd_mtree_add_draft(&t, 0, KIRA_SD_MTREE_NO_PARENT, 16384U) == 0,
              "J3: add root node for overflow test");
        CHECK(kira_sd_mtree_add_draft(&t, 1, 0U, 16384U) == 1,
              "J3: add child node for overflow test");

        float dummy_target[4] = {0.25f, 0.25f, 0.25f, 0.25f};
        float dummy_draft[2] = {0.5f, 0.5f};
        uint64_t rng = 0xDEADBEEFCAFEULL;
        uint32_t accepted = 0U;
        int32_t bonus = -1;

        size_t huge_vocab = (SIZE_MAX / 2U) + 1U;
        int rc = kira_sd_mtree_verify_prob(&t, dummy_target, huge_vocab,
                                           dummy_draft, 12U, &rng,
                                           &accepted, &bonus);
        CHECK(rc == -EINVAL,
              "J3: (count+1) * vocab_size overflow returns -EINVAL");

        int rc_cap = kira_sd_mtree_verify_prob(&t, dummy_target,
                                               (size_t)KIRA_SD_MTREE_MAX_VOCAB + 1U,
                                               dummy_draft, 12U, &rng,
                                               &accepted, &bonus);
        CHECK(rc_cap == -EINVAL,
              "J3: vocab_size > KIRA_SD_MTREE_MAX_VOCAB returns -EINVAL");
    }

    /* 3c. Internal-node residual bonus subtraction test */
    {
        /*
         * Tree:
         *   node 0 (root): token 1, q_draft = 0.25f, p_root[1] = 1.0f -> always accepted
         *   node 1 (child of 0): token 2, q_draft = 0.90f, p_node0[2] = 0.0f -> always rejected
         * At internal node 0 (row 1):
         *   target row 1 = [0.0f, 0.0f, 0.0f, 1.0f]  (wait: test non-zero p[2] < q[2]!)
         * Better: set p_node0[2] = 0.05f, q_draft[1] = 1.0f, and p_node0[3] = 0.95f.
         * Wait: if node 1 is rejected (prob 0.95 per draw), residual for token 2 is
         * max(0, p_node0[2] - q_draft[1]) = max(0, 0.05 - 1.0) = 0.0, so whenever
         * node 1 is rejected (accepted == 1), bonus token MUST be token 3 and NEVER token 2!
         */
        kira_sd_mtree_t t;
        kira_sd_mtree_init(&t, 42U, true);
        CHECK(kira_sd_mtree_add_draft(&t, 1, KIRA_SD_MTREE_NO_PARENT, 32767U) == 0,
              "J3: residual test add root node 0 (tok=1)");
        CHECK(kira_sd_mtree_add_draft(&t, 2, 0U, 29000U) == 1,
              "J3: residual test add internal child node 1 (tok=2)");

        /* Rows: 0=virtual root, 1=after node 0, 2=after node 1 */
        float target_probs[3 * 4] = {
            /* row 0 (root): tok 1 has mass 1.0 -> node 0 always accepted */
            0.0f, 1.0f, 0.0f, 0.0f,
            /* row 1 (node 0): tok 2 has 0.05 (<< q=1.0), tok 3 has 0.95 */
            0.0f, 0.0f, 0.05f, 0.95f,
            /* row 2 (node 1): unused when node 1 rejected */
            1.0f, 0.0f, 0.0f, 0.0f
        };
        float draft_probs[2] = {0.25f, 1.0f};

        uint64_t rng = 0x9E3779B97F4A7C15ULL;
        uint32_t rejected_child_trials = 0U;
        bool residual_violation = false;
        for (int trial = 0; trial < 128; trial++) {
            uint32_t accepted = 0U;
            int32_t bonus = -1;
            int rc = kira_sd_mtree_verify_prob(&t, target_probs, 4U, draft_probs,
                                               42U, &rng, &accepted, &bonus);
            if (rc != 0) {
                residual_violation = true;
                break;
            }
            if (accepted == 1U) {
                rejected_child_trials++;
                /* Rejected child tok 2 has residual max(0, 0.05 - 1.0) = 0 -> bonus must be 3 */
                if (bonus != 3) {
                    residual_violation = true;
                    break;
                }
            }
        }
        CHECK(!residual_violation && rejected_child_trials > 50U,
              "J3: internal-node residual bonus subtracts rejected child mass (never picks tok 2)");
    }

    /* 3d. Built-in W30 selftest */
    CHECK(kira_sd_mtree_w30_selftest() == 0,
          "J3: kira_sd_mtree_w30_selftest() == 0");
}

/* =========================================================================
 * Test Suite 4: J7 KiraMCPOriginGuard (kira_skill_cfi.h)
 * ========================================================================= */
static void test_suite_j7_mcp_origin(void) {
    kira_mcp_origin_reset();

    /* Register servers: 0=LOCAL (16-char prefix), 1=PINNED, 2=UNTRUST */
    const char *ns16 = "localfs_01234567"; /* 16 chars */
    CHECK(kira_mcp_origin_register_server(0U, ns16, KIRA_MCP_TRUST_LOCAL, NULL) == 0,
          "J7: register LOCAL server 0 with 16-byte ns_prefix");

    kira_manifest_pin_t pin;
    memset(&pin, 0, sizeof(pin));
    const char *tools_json = "[{\"name\":\"read_file\"}]";
    CHECK(kira_manifest_pin_lock(&pin, "/run/kira/mcp1.sock", 1234U, 1000U, 1ULL,
                                 tools_json, strlen(tools_json)) == 0,
          "J7: lock manifest pin for PINNED server 1");
    CHECK(kira_mcp_origin_register_server(1U, "pinned_srv", KIRA_MCP_TRUST_PINNED, &pin) == 0,
          "J7: register PINNED server 1");
    CHECK(kira_mcp_origin_register_server(2U, "untrust_srv", KIRA_MCP_TRUST_UNTRUST, NULL) == 0,
          "J7: register UNTRUST server 2");

    /* 4a. 84-byte canonical overflow rejected (-ENAMETOOLONG), valid 81-byte canonical accepted */
    char bare_66[67];
    memset(bare_66, 'a', 66U);
    bare_66[66] = '\0'; /* 16 + 2 ("::") + 66 = 84 bytes -> overflow */
    char canon_out[84];
    memset(canon_out, 0, sizeof(canon_out));

    int rc_ovf = kira_mcp_origin_register_tool(0U, bare_66, "Overflow test",
                                               NULL, 0U, canon_out);
    CHECK(rc_ovf == -ENAMETOOLONG,
          "J7: 84-byte canonical overflow rejected with -ENAMETOOLONG");

    char bare_63[64];
    memset(bare_63, 'b', 63U);
    bare_63[63] = '\0'; /* 16 + 2 ("::") + 63 = 81 bytes -> valid */
    int rc_ok81 = kira_mcp_origin_register_tool(0U, bare_63, "Valid 81-byte canonical",
                                                NULL, 0U, canon_out);
    CHECK(rc_ok81 == 0 && strlen(canon_out) == 81U,
          "J7: valid 81-byte canonical accepted");

    /* Register a tool with parameter "path" on server 1 (PINNED) for dispatch checks */
    kira_mcp_param_spec_t path_param;
    memset(&path_param, 0, sizeof(path_param));
    snprintf(path_param.name, sizeof(path_param.name), "%s", "path");
    path_param.type_tag = 1U;
    path_param.required = 1U;

    char canon_read[84];
    memset(canon_read, 0, sizeof(canon_read));
    CHECK(kira_mcp_origin_register_tool(1U, "read_file", "Read a file safely",
                                        &path_param, 1U, canon_read) == 0,
          "J7: register read_file tool on PINNED server 1");

    /* 4b. Duplicate JSON key smuggling rejected */
    const char *smuggle = "{\"path\":\"a\",\"path\":\"/etc/shadow\"}";
    int rc_dup = kira_mcp_origin_check_dispatch(1U, canon_read,
                                                smuggle, strlen(smuggle),
                                                0ULL, (uint16_t)(1U << 1));
    CHECK(rc_dup == -EINVAL,
          "J7: duplicate JSON key smuggling rejected with -EINVAL");

    const char *good_args = "{\"path\":\"a\"}";
    int rc_good = kira_mcp_origin_check_dispatch(1U, canon_read,
                                                 good_args, strlen(good_args),
                                                 0ULL, (uint16_t)(1U << 1));
    CHECK(rc_good == 0,
          "J7: well-formed single-key JSON dispatch accepted");

    /* 4c. Non-ASCII homoglyph in KIRA_MCP_TRUST_UNTRUST description rejected/sanitized */
    const char *homoglyph_desc = "Read \xD0\xB0 file safely"; /* Cyrillic 'а' U+0430 */
    char canon_untrust[84];
    memset(canon_untrust, 0, sizeof(canon_untrust));
    int rc_homoglyph_untrust = kira_mcp_origin_register_tool(2U, "fetch_doc",
                                                             homoglyph_desc,
                                                             NULL, 0U,
                                                             canon_untrust);
    CHECK(rc_homoglyph_untrust == -EINVAL,
          "J7: non-ASCII homoglyph in KIRA_MCP_TRUST_UNTRUST description rejected");

    char canon_local_san[84];
    memset(canon_local_san, 0, sizeof(canon_local_san));
    int rc_homoglyph_local = kira_mcp_origin_register_tool(0U, "fetch_local",
                                                           homoglyph_desc,
                                                           NULL, 0U,
                                                           canon_local_san);
    CHECK(rc_homoglyph_local == 0,
          "J7: non-ASCII homoglyph in KIRA_MCP_TRUST_LOCAL description sanitized cleanly");

    /* 4d. Cross-server taint (origin_server_mask != (1U << server_id)) returns -EACCES */
    int rc_taint = kira_mcp_origin_check_dispatch(1U, canon_read,
                                                  good_args, strlen(good_args),
                                                  1ULL,
                                                  (uint16_t)((1U << 1) | (1U << 2)));
    CHECK(rc_taint == -EACCES,
          "J7: cross-server taint (origin_server_mask != 1U<<server_id) returns -EACCES");

    /* Also verify LOCAL server rejects taint originating from an UNTRUST server */
    int rc_taint_local = kira_mcp_origin_check_dispatch(0U, canon_out,
                                                        "{}", 2U,
                                                        1ULL,
                                                        (uint16_t)(1U << 2));
    CHECK(rc_taint_local == -EACCES,
          "J7: LOCAL server rejects taint from UNTRUST server with -EACCES");

    /* 4e. server_id slot-reuse bumps epoch & invalidates prior tools */
    uint64_t epoch_before = kira_mcp_origin_server_epoch(1U);
    CHECK(epoch_before == 1ULL,
          "J7: server 1 initial epoch == 1");
    CHECK(kira_mcp_origin_register_server(1U, "pinned_srv_v2",
                                          KIRA_MCP_TRUST_PINNED, &pin) == 0,
          "J7: reuse server_id 1 slot succeeds");
    uint64_t epoch_after = kira_mcp_origin_server_epoch(1U);
    CHECK(epoch_after == epoch_before + 1ULL,
          "J7: server_id slot-reuse bumps monotonic epoch");
    int rc_stale = kira_mcp_origin_check_dispatch(1U, canon_read,
                                                  good_args, strlen(good_args),
                                                  0ULL, (uint16_t)(1U << 1));
    CHECK(rc_stale == -ENOENT,
          "J7: prior tools invalidated after server_id slot-reuse (-ENOENT)");

    /* 4f. Built-in W30 selftest */
    CHECK(kira_mcp_origin_w30_selftest() == 0,
          "J7: kira_mcp_origin_w30_selftest() == 0");
}

int main(void) {
    test_suite_j4_sampler();
    test_suite_j6_yarn_rope();
    test_suite_j3_mtree_verify();
    test_suite_j7_mcp_origin();

    printf("test_w30_t4: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
