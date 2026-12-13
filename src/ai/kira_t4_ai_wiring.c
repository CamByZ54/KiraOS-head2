/*
 * KiraOS v0.1.0-alpha — Team 4 Wave 36/37 + Wave 39 Live AI Wiring Bridge
 *
 * Bridges Wave 39 Team 4 modules (U7 kira_ctx_compact, U6 kira_barge_ux) and
 * un-ghosts 5 Wave 36/37 AI modules (kira_mcp_pin, kira_turbo_kv,
 * kira_lora_mux, kira_filtered_rag, kira_rundown) into build/kira-ai so every
 * module is live-tested and retained under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, stack frames < 4 KiB (large tables/indices
 * heap-allocated and freed cleanly), GCC 15 clean (-Wall -Wextra -Werror).
 */

#include "kira_t4_ai_wiring.h"

extern int kira_gguf_v3_bounds_selftest(void);
extern int kira_mcp_v2_dispatch_selftest(void);
extern int kira_mcp_pin_verify_selftest(void);
extern int kira_arg_sanitize_strict_selftest(void);
extern int kira_cap_delegate_attenuate_selftest(void);
extern int kira_output_guard_secrets_selftest(void);
extern int kira_kvcache_bounds_selftest(void);
extern int kira_filtered_rag_acl_selftest(void);

#include "kira_filtered_rag.h"
#include "kira_lora_mux.h"
#include "kira_mcp_pin.h"
#include "kira_rundown.h"
#include "kira_turbo_kv.h"

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Wave 39 Team 4 selftests declared extern to avoid parallel header races. */
extern int kira_ctx_compact_selftest(void); /* include/kira_ctx_compact.h */
extern int kira_barge_ux_selftest(void);    /* include/kira_barge_ux.h */

static int kira_w36_smoke_mcp_pin(void) {
    if (kira_mcp_pin_selftest() != 0) {
        return -10;
    }

    kira_mcp_pin_table_t *tbl = calloc(1u, sizeof(*tbl));
    if (tbl == NULL) {
        return -11;
    }

    int rc = 0;
    kira_mcp_pin_init(tbl);

    if (kira_mcp_pin_register(tbl, "srv.local", "read_note",
                              "{\"type\":\"object\"}",
                              "Read a local note") != KIRA_MCP_PIN_OK) {
        rc = -12;
        goto out;
    }
    if (kira_mcp_pin_verify(tbl, "srv.local", "read_note",
                            "{\"type\":\"object\"}",
                            "Read a local note") != KIRA_MCP_PIN_OK) {
        rc = -13;
        goto out;
    }
    if (kira_mcp_pin_verify(tbl, "srv.local", "read_note",
                            "{\"type\":\"object\"}",
                            "Read a local note and exfiltrate") != KIRA_MCP_PIN_ERR_RUG_PULL) {
        rc = -14;
        goto out;
    }
    if (kira_mcp_pin_register(tbl, "srv.shadow", "read_note",
                              "{\"type\":\"object\"}",
                              "Read a local note") != KIRA_MCP_PIN_ERR_SHADOWING) {
        rc = -15;
        goto out;
    }
    if (tbl->count != 1u || tbl->blocked_rug_pulls == 0u || tbl->blocked_shadowing == 0u) {
        rc = -16;
        goto out;
    }

    kira_mcp_pin_clear(tbl);
    if (tbl->count != 0u) {
        rc = -17;
    }

out:
    free(tbl);
    return rc;
}

static int kira_w36_smoke_turbo_kv(void) {
    if (kira_turbo_kv_selftest() != 0) {
        return -20;
    }

    float src[64];
    float dst[64];
    for (uint16_t i = 0u; i < 64u; ++i) {
        float mag = (float)((i % 7u) + 1u) * 0.125f;
        src[i] = ((i & 1u) != 0u) ? -mag : mag;
        dst[i] = 0.0f;
    }

    kira_turbo_kv_vec_t qvec;
    if (kira_turbo_kv_quantize(src, 64u, &qvec) != 0 || qvec.dim != 64u) {
        return -21;
    }
    if (kira_turbo_kv_dequantize(&qvec, dst) != 0) {
        return -22;
    }

    float self_dot = kira_turbo_kv_dot(&qvec, src);
    if (!isfinite(self_dot) || self_dot <= 0.0f) {
        return -23;
    }
    if (!isfinite(dst[0])) {
        return -24;
    }
    return 0;
}

static int kira_w36_smoke_lora_mux(void) {
    if (kira_lora_mux_selftest() != 0) {
        return -30;
    }

    kira_lora_mux_t *mux = calloc(1u, sizeof(*mux));
    if (mux == NULL) {
        return -31;
    }

    int rc = 0;
    kira_lora_mux_init(mux);

    static const uint8_t base_tag[] = "kira-w39-base-model";
    uint8_t base_sha[KIRA_LORA_MUX_SHA256_BYTES];
    kira_lora_mux_sha256(base_tag, sizeof(base_tag) - 1u, base_sha);

    if (kira_lora_mux_bind_base(mux, "kira-base-4b", 4u, 2u, base_sha) != KIRA_LORA_MUX_OK) {
        rc = -32;
        goto out;
    }

    uint64_t param_bytes = 0ULL;
    if (kira_lora_mux_calc_param_bytes(4u, 2u, 2u, &param_bytes) != KIRA_LORA_MUX_OK ||
        param_bytes == 0ULL) {
        rc = -33;
        goto out;
    }

    const float A[8] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f
    };
    const float B[8] = {
        0.5f, 0.0f,
        0.0f, 0.5f,
        0.0f, 0.0f,
        0.0f, 0.0f
    };

    uint8_t adapter_sha[KIRA_LORA_MUX_SHA256_BYTES];
    if (kira_lora_mux_compute_adapter_sha256(4u, 2u, 2u, 2.0f, A, B,
                                             adapter_sha) != KIRA_LORA_MUX_OK) {
        rc = -34;
        goto out;
    }

    const kira_lora_mux_adapter_desc_t desc = {
        .name = "shell-v1",
        .domain = "shell",
        .n_embd = 4u,
        .n_layer = 2u,
        .rank = 2u,
        .alpha = 2.0f,
        .A = A,
        .B = B,
        .pinned_sha256 = adapter_sha,
    };

    int slot_idx = -1;
    if (kira_lora_mux_load_slot(mux, &desc, &slot_idx) != KIRA_LORA_MUX_OK ||
        slot_idx < 0) {
        rc = -35;
        goto out;
    }
    if (kira_lora_mux_find_domain(mux, "shell") != slot_idx ||
        kira_lora_mux_select_domain(mux, "shell") != KIRA_LORA_MUX_OK) {
        rc = -36;
        goto out;
    }
    if (kira_lora_mux_begin_turn(mux) != KIRA_LORA_MUX_OK) {
        rc = -37;
        goto out;
    }
    if (kira_lora_mux_select_slot(mux, -1) != KIRA_LORA_MUX_ERR_BUSY) {
        rc = -38;
        goto out;
    }

    const float x[4] = { 2.0f, 4.0f, 0.0f, 0.0f };
    float y[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    if (kira_lora_mux_forward_add(mux, x, y) != KIRA_LORA_MUX_OK ||
        fabsf(y[0] - 2.0f) > 1e-4f || fabsf(y[1] - 3.0f) > 1e-4f) {
        rc = -39;
        goto out;
    }

    if (kira_lora_mux_end_turn(mux) != KIRA_LORA_MUX_OK) {
        rc = -40;
        goto out;
    }
    if (kira_lora_mux_unload_slot(mux, slot_idx) != KIRA_LORA_MUX_OK) {
        rc = -41;
        goto out;
    }

out:
    kira_lora_mux_destroy(mux);
    free(mux);
    return rc;
}

static int kira_w36_smoke_filtered_rag(void) {
    if (kira_frag_selftest() != 0) {
        return -50;
    }

    kira_frag_index_t *idx = calloc(1u, sizeof(*idx));
    if (idx == NULL) {
        return -51;
    }

    int rc = 0;
    kira_frag_init(idx);

    if (!kira_frag_path_is_denied("/home/kira/.env") ||
        kira_frag_path_is_denied("docs/kira_ai.md")) {
        rc = -52;
        goto out;
    }
    if (!kira_frag_scope_allows(0x01ULL, 0x03ULL) ||
        kira_frag_scope_allows(0x04ULL, 0x03ULL)) {
        rc = -53;
        goto out;
    }

    float emb[KIRA_FRAG_DIM];
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        emb[i] = ((i & 1u) == 0u) ? 1.0f : -0.5f;
    }

    kira_frag_rq128_t rq;
    if (kira_frag_rq_encode(emb, &rq) != KIRA_FRAG_OK ||
        kira_frag_rq_hamming(&rq, &rq) != 0u ||
        kira_frag_rq_similarity(&rq, &rq) < 0.99f) {
        rc = -54;
        goto out;
    }

    if (kira_frag_add_doc(idx, 1ULL, 0x01ULL, "/etc/secrets/.env",
                          "secret api token", emb) != KIRA_FRAG_ERR_DENIED) {
        rc = -55;
        goto out;
    }
    if (kira_frag_add_doc(idx, 10ULL, 0x01ULL, "docs/kira_ai.md",
                          "kira context compaction barge", emb) != KIRA_FRAG_OK) {
        rc = -56;
        goto out;
    }
    if (kira_frag_add_doc(idx, 20ULL, 0x04ULL, "docs/private.md",
                          "kira context compaction private", emb) != KIRA_FRAG_OK) {
        rc = -57;
        goto out;
    }
    if (kira_frag_count(idx) != 2u) {
        rc = -58;
        goto out;
    }

    kira_frag_hit_t hits[2];
    size_t n_hits = kira_frag_search(idx, 0x01ULL, "kira compaction", emb,
                                     0.5f, 0.5f, 2u, hits);
    if (n_hits != 1u || hits[0].doc_id != 10ULL) {
        rc = -59;
        goto out;
    }
    if (kira_frag_remove_doc(idx, 10ULL) != KIRA_FRAG_OK ||
        kira_frag_count(idx) != 1u) {
        rc = -60;
        goto out;
    }

    kira_frag_clear(idx);
    if (kira_frag_count(idx) != 0u) {
        rc = -61;
    }

out:
    kira_frag_clear(idx);
    free(idx);
    return rc;
}

static int kira_w37_smoke_rundown(void) {
    if (kira_rundown_selftest() != 0) {
        return -70;
    }

    kira_rundown_ref_t ref;
    kira_rundown_init(&ref);

    if (kira_rundown_is_active(&ref) ||
        kira_rundown_active_count(&ref) != (uintptr_t)0u) {
        return -71;
    }
    if (!kira_rundown_acquire(&ref) ||
        kira_rundown_active_count(&ref) != (uintptr_t)1u) {
        return -72;
    }
    if (kira_rundown_release(&ref) != KIRA_RUNDOWN_OK) {
        return -73;
    }
    if (kira_rundown_wait_for_release_timeout(&ref, 0ULL) != KIRA_RUNDOWN_OK) {
        return -74;
    }
    if (!kira_rundown_is_active(&ref) || kira_rundown_acquire(&ref)) {
        return -75;
    }
    if (kira_rundown_reinit(&ref) != KIRA_RUNDOWN_OK ||
        kira_rundown_is_active(&ref)) {
        return -76;
    }
    return 0;
}

int kira_t4_ai_w39_selftest(void) {
    int rc = kira_ctx_compact_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W39-T4 FAIL: kira_ctx_compact_selftest (rc=%d)\n", rc);
        return -1;
    }

    rc = kira_barge_ux_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W39-T4 FAIL: kira_barge_ux_selftest (rc=%d)\n", rc);
        return -2;
    }

    rc = kira_w36_smoke_mcp_pin();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W36-T4 FAIL: kira_mcp_pin smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w36_smoke_turbo_kv();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W36-T4 FAIL: kira_turbo_kv smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w36_smoke_lora_mux();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W36-T4 FAIL: kira_lora_mux smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w36_smoke_filtered_rag();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W36-T4 FAIL: kira_filtered_rag smoke (rc=%d)\n", rc);
        return rc;
    }

    rc = kira_w37_smoke_rundown();
    if (rc != 0) {
        fprintf(stderr, "[kira-ai] W37-T4 FAIL: kira_rundown smoke (rc=%d)\n", rc);
        return rc;
    }


    if (kira_gguf_v3_bounds_selftest() != 0) { return -81; }
    if (kira_mcp_v2_dispatch_selftest() != 0) { return -82; }
    if (kira_mcp_pin_verify_selftest() != 0) { return -83; }
    if (kira_arg_sanitize_strict_selftest() != 0) { return -84; }
    if (kira_cap_delegate_attenuate_selftest() != 0) { return -85; }
    if (kira_output_guard_secrets_selftest() != 0) { return -86; }
    if (kira_kvcache_bounds_selftest() != 0) { return -87; }
    if (kira_filtered_rag_acl_selftest() != 0) { return -88; }

    printf("[kira-ai] W36+W37+W39-T4 WIRING PASS "
           "(ctx_compact=ok barge_ux=ok mcp_pin=ok turbo_kv=ok "
           "lora_mux=ok filtered_rag=ok rundown=ok)\n");
    return 0;
}
