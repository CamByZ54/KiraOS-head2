#include "kira_lora_mux.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (cond) {                                                          \
            g_pass++;                                                        \
        } else {                                                             \
            g_fail++;                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);  \
        }                                                                    \
    } while (0)

static bool all_zero_bytes(const void *ptr, size_t len) {
    const uint8_t *p = (const uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* Deterministic LCG for reproducible weight matrices */
static float next_unit_f32(uint32_t *state) {
    *state = (*state * 1664525u) + 1013904223u;
    int32_t s = (int32_t)(*state >> 8) - 8388608;
    return (float)s / 8388608.0f;
}

static void test_sha256_kat(void) {
    /* FIPS 180-4 SHA-256("") */
    const uint8_t exp_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    /* FIPS 180-4 SHA-256("abc") */
    const uint8_t exp_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    /* Multi-block (112 bytes): "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu" */
    const char *msg_112 =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    const uint8_t exp_112[32] = {
        0xcf, 0x5b, 0x16, 0xa7, 0x78, 0xaf, 0x83, 0x80,
        0x03, 0x6c, 0xe5, 0x9e, 0x7b, 0x04, 0x92, 0x37,
        0x0b, 0x24, 0x9b, 0x11, 0xe8, 0xf0, 0x7a, 0x51,
        0xaf, 0xac, 0x45, 0x03, 0x7a, 0xfe, 0xe9, 0xd1
    };

    uint8_t out[32];
    kira_lora_mux_sha256((const uint8_t *)"", 0u, out);
    CHECK(memcmp(out, exp_empty, 32u) == 0, "SHA-256 empty string KAT");

    kira_lora_mux_sha256((const uint8_t *)"abc", 3u, out);
    CHECK(memcmp(out, exp_abc, 32u) == 0, "SHA-256 'abc' KAT");

    kira_lora_mux_sha256((const uint8_t *)msg_112, strlen(msg_112), out);
    CHECK(memcmp(out, exp_112, 32u) == 0, "SHA-256 112-byte multi-block KAT");
}

static void test_param_byte_overflow(void) {
    uint64_t bytes = 0u;

    /* 3B-class model: n_embd=3072, n_layer=28, rank=16 -> 2*16*3072*4*28 = 11,010,048 B */
    CHECK(kira_lora_mux_calc_param_bytes(3072u, 28u, 16u, &bytes) == KIRA_LORA_MUX_OK,
          "calc_param_bytes valid 3B shape");
    CHECK(bytes == 11010048ULL, "calc_param_bytes exact byte count");

    /* Rank bounds */
    CHECK(kira_lora_mux_calc_param_bytes(64u, 8u, 0u, &bytes) == KIRA_LORA_MUX_ERR_RANK,
          "calc_param_bytes reject rank=0");
    CHECK(kira_lora_mux_calc_param_bytes(64u, 8u, 65u, &bytes) == KIRA_LORA_MUX_ERR_RANK,
          "calc_param_bytes reject rank=65");

    /* Dim bounds */
    CHECK(kira_lora_mux_calc_param_bytes(0u, 8u, 8u, &bytes) == KIRA_LORA_MUX_ERR_DIM,
          "calc_param_bytes reject n_embd=0");
    CHECK(kira_lora_mux_calc_param_bytes(64u, 0u, 8u, &bytes) == KIRA_LORA_MUX_ERR_DIM,
          "calc_param_bytes reject n_layer=0");

    /* Overflow attacks */
    CHECK(kira_lora_mux_calc_param_bytes(UINT32_MAX, UINT32_MAX, 64u, &bytes) ==
          KIRA_LORA_MUX_ERR_OVERFLOW,
          "calc_param_bytes reject UINT32_MAX * UINT32_MAX * 64 overflow");
    CHECK(kira_lora_mux_calc_param_bytes(0x80000000u, 0x80000000u, 64u, &bytes) ==
          KIRA_LORA_MUX_ERR_OVERFLOW,
          "calc_param_bytes reject 2^31 * 2^31 * 64 overflow");
    CHECK(kira_lora_mux_calc_param_bytes(64u, 8u, 8u, NULL) == KIRA_LORA_MUX_ERR_ARGS,
          "calc_param_bytes reject NULL out_bytes");
}

static void test_adversarial_rejections(void) {
    kira_lora_mux_t mux;
    kira_lora_mux_init(&mux);

    const float A[8] = { 1.0f, 0.5f, -0.5f, 0.25f, 0.0f, 1.0f, -1.0f, 0.5f };
    const float B[8] = { 0.5f, 0.25f, -0.25f, 1.0f, 0.75f, -0.5f, 0.5f, 0.25f };
    uint8_t digest[32];
    CHECK(kira_lora_mux_compute_adapter_sha256(4u, 16u, 2u, 8.0f, A, B, digest) == KIRA_LORA_MUX_OK,
          "compute valid adapter digest");

    kira_lora_mux_adapter_desc_t desc = {
        .name = "shell-v1",
        .domain = "shell",
        .n_embd = 4u,
        .n_layer = 16u,
        .rank = 2u,
        .alpha = 8.0f,
        .A = A,
        .B = B,
        .pinned_sha256 = digest
    };

    /* No base bound yet */
    CHECK(kira_lora_mux_load_slot(&mux, &desc, NULL) == KIRA_LORA_MUX_ERR_NO_BASE,
          "reject load before base bound");
    CHECK(kira_lora_mux_begin_turn(&mux) == KIRA_LORA_MUX_ERR_NO_BASE,
          "reject begin_turn before base bound");

    /* Invalid base args */
    CHECK(kira_lora_mux_bind_base(&mux, "", 4u, 16u, NULL) == KIRA_LORA_MUX_ERR_ARGS,
          "reject empty base model_id");
    CHECK(kira_lora_mux_bind_base(&mux, "base", 0u, 16u, NULL) == KIRA_LORA_MUX_ERR_DIM,
          "reject base n_embd=0");
    CHECK(kira_lora_mux_bind_base(&mux, "base", 4u, 0u, NULL) == KIRA_LORA_MUX_ERR_DIM,
          "reject base n_layer=0");

    /* Bind valid base */
    uint8_t base_hash[32];
    memset(base_hash, 0xA5, sizeof(base_hash));
    CHECK(kira_lora_mux_bind_base(&mux, "kira-3b-base", 4u, 16u, base_hash) == KIRA_LORA_MUX_OK,
          "bind valid base model");

    /* Dimension mismatch rejects */
    kira_lora_mux_adapter_desc_t bad = desc;
    bad.n_embd = 8u;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_DIM,
          "reject n_embd mismatch (8 vs 4)");
    bad = desc;
    bad.n_layer = 32u;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_DIM,
          "reject n_layer mismatch (32 vs 16)");

    /* Rank=0 and rank>64 rejects */
    bad = desc;
    bad.rank = 0u;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_RANK,
          "reject rank == 0");
    bad = desc;
    bad.rank = 65u;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_RANK,
          "reject rank == 65 (> 64)");
    bad = desc;
    bad.rank = UINT32_MAX;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_RANK,
          "reject rank == UINT32_MAX");

    /* NaN / +Inf / -Inf alpha rejects */
    bad = desc;
    bad.alpha = NAN;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_ALPHA,
          "reject NaN alpha");
    bad = desc;
    bad.alpha = INFINITY;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_ALPHA,
          "reject +Inf alpha");
    bad = desc;
    bad.alpha = -INFINITY;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_ALPHA,
          "reject -Inf alpha");

    /* Non-finite weights in A and B */
    float A_nan[8];
    memcpy(A_nan, A, sizeof(A));
    A_nan[3] = NAN;
    bad = desc;
    bad.A = A_nan;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_NONFINITE,
          "reject NaN weight in A");

    float B_inf[8];
    memcpy(B_inf, B, sizeof(B));
    B_inf[7] = INFINITY;
    bad = desc;
    bad.B = B_inf;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_NONFINITE,
          "reject Inf weight in B");

    /* SHA-256 tamper rejects: digest bit-flip, weight tamper, alpha tamper */
    uint8_t tampered_digest[32];
    memcpy(tampered_digest, digest, 32u);
    tampered_digest[31] ^= 0x01u;
    bad = desc;
    bad.pinned_sha256 = tampered_digest;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_SHA256,
          "reject 1-bit flipped pinned SHA-256");

    float A_tamper[8];
    memcpy(A_tamper, A, sizeof(A));
    A_tamper[0] += 1e-6f;
    bad = desc;
    bad.A = A_tamper;
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_SHA256,
          "reject tampered A weight against pinned digest");

    bad = desc;
    bad.alpha = 16.0f; /* same A, B, but alpha modified */
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_SHA256,
          "reject tampered alpha against pinned digest");
    CHECK(mux.rejected_tamper == 3u, "rejected_tamper counter incremented accurately");

    /* Invalid domain tag (whitespace / control char / empty) */
    bad = desc;
    bad.domain = "shell evil";
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_ARGS,
          "reject domain with space");
    bad = desc;
    bad.domain = "";
    CHECK(kira_lora_mux_load_slot(&mux, &bad, NULL) == KIRA_LORA_MUX_ERR_ARGS,
          "reject empty domain");

    kira_lora_mux_destroy(&mux);
}

static void test_four_slots_barrier_and_wipe(void) {
    kira_lora_mux_t mux;
    kira_lora_mux_init(&mux);
    CHECK(kira_lora_mux_bind_base(&mux, "qwen2.5-3b-instruct", 4u, 28u, NULL) == KIRA_LORA_MUX_OK,
          "bind 4-slot base model");

    const char *domains[4] = { "shell", "code", "hindi", "summary" };
    const char *names[4]   = { "ad-shell", "ad-code", "ad-hindi", "ad-summary" };
    float A_bank[4][8];
    float B_bank[4][8];
    uint8_t digests[4][32];

    for (int s = 0; s < 4; ++s) {
        for (int i = 0; i < 8; ++i) {
            A_bank[s][i] = (float)(s + 1) * 0.25f;
            B_bank[s][i] = (float)(s + 1) * 0.5f;
        }
        CHECK(kira_lora_mux_compute_adapter_sha256(4u, 28u, 2u, 4.0f,
                                                   A_bank[s], B_bank[s], digests[s]) == KIRA_LORA_MUX_OK,
              "compute slot digest");
        kira_lora_mux_adapter_desc_t desc = {
            .name = names[s],
            .domain = domains[s],
            .n_embd = 4u,
            .n_layer = 28u,
            .rank = 2u,
            .alpha = 4.0f,
            .A = A_bank[s],
            .B = B_bank[s],
            .pinned_sha256 = digests[s]
        };
        int out_idx = -1;
        CHECK(kira_lora_mux_load_slot(&mux, &desc, &out_idx) == KIRA_LORA_MUX_OK && out_idx == s,
              "load 4 domain slots");
    }
    CHECK(mux.loaded_count == 4u, "loaded_count == 4");

    /* Duplicate domain rejected */
    kira_lora_mux_adapter_desc_t dup = {
        .name = "ad-shell-2",
        .domain = "shell",
        .n_embd = 4u,
        .n_layer = 28u,
        .rank = 2u,
        .alpha = 4.0f,
        .A = A_bank[0],
        .B = B_bank[0],
        .pinned_sha256 = digests[0]
    };
    CHECK(kira_lora_mux_load_slot(&mux, &dup, NULL) == KIRA_LORA_MUX_ERR_DUPLICATE,
          "reject duplicate domain");

    /* 5th distinct domain rejected with FULL */
    dup.name = "ad-math";
    dup.domain = "math";
    CHECK(kira_lora_mux_load_slot(&mux, &dup, NULL) == KIRA_LORA_MUX_ERR_FULL,
          "reject 5th slot when bank full");

    /* Domain lookup + hot-swap */
    CHECK(kira_lora_mux_find_domain(&mux, "hindi") == 2, "find hindi at slot 2");
    CHECK(kira_lora_mux_find_domain(&mux, "unknown") == -1, "unknown domain returns -1");
    CHECK(kira_lora_mux_select_domain(&mux, "hindi") == KIRA_LORA_MUX_OK, "select hindi");
    CHECK(mux.active_slot == 2 && mux.swap_count == 1u, "active_slot == 2 after swap");

    /* Turn-boundary swap barrier */
    CHECK(kira_lora_mux_begin_turn(&mux) == KIRA_LORA_MUX_OK, "begin turn");
    CHECK(kira_lora_mux_begin_turn(&mux) == KIRA_LORA_MUX_ERR_BUSY, "reject nested begin_turn");
    CHECK(kira_lora_mux_select_domain(&mux, "code") == KIRA_LORA_MUX_ERR_BUSY,
          "reject domain swap while turn active");
    CHECK(kira_lora_mux_select_slot(&mux, 0) == KIRA_LORA_MUX_ERR_BUSY,
          "reject slot swap while turn active");
    CHECK(kira_lora_mux_select_slot(&mux, -1) == KIRA_LORA_MUX_ERR_BUSY,
          "reject deactivate while turn active");
    CHECK(kira_lora_mux_unload_slot(&mux, 2) == KIRA_LORA_MUX_ERR_BUSY,
          "reject unload while turn active");
    CHECK(kira_lora_mux_bind_base(&mux, "other", 4u, 28u, NULL) == KIRA_LORA_MUX_ERR_BUSY,
          "reject base rebind while turn active");
    CHECK(mux.rejected_busy == 6u, "rejected_busy counted all 6 blocked ops");

    /* Forward works during active turn */
    const float x[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    float y[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    CHECK(kira_lora_mux_forward_add(&mux, x, y) == KIRA_LORA_MUX_OK,
          "forward_add succeeds during active turn");
    /* Non-finite x rejected without mutating y */
    const float x_nan[4] = { 1.0f, NAN, 1.0f, 1.0f };
    float y_saved[4];
    memcpy(y_saved, y, sizeof(y));
    CHECK(kira_lora_mux_forward_add(&mux, x_nan, y) == KIRA_LORA_MUX_ERR_NONFINITE,
          "forward_add rejects NaN x");
    CHECK(memcmp(y, y_saved, sizeof(y)) == 0, "y untouched on non-finite x");

    /* End turn -> swap succeeds */
    CHECK(kira_lora_mux_end_turn(&mux) == KIRA_LORA_MUX_OK, "end turn");
    CHECK(kira_lora_mux_end_turn(&mux) == KIRA_LORA_MUX_ERR_ARGS, "reject double end_turn");
    CHECK(mux.turn_count == 1u, "turn_count == 1");
    CHECK(kira_lora_mux_select_domain(&mux, "code") == KIRA_LORA_MUX_OK,
          "hot-swap succeeds after end_turn");
    CHECK(mux.active_slot == 1 && mux.swap_count == 2u, "active_slot == 1, swap_count == 2");

    /* Volatile wipe on unload */
    CHECK(kira_lora_mux_unload_slot(&mux, 1) == KIRA_LORA_MUX_OK, "unload active slot 1");
    CHECK(mux.active_slot == -1 && mux.loaded_count == 3u, "active_slot reset to -1 on active unload");
    CHECK(all_zero_bytes(&mux.slots[1], sizeof(mux.slots[1])),
          "slot 1 completely zero-wiped on unload");
    CHECK(kira_lora_mux_unload_slot(&mux, 1) == KIRA_LORA_MUX_ERR_NOT_FOUND,
          "double unload returns NOT_FOUND");

    /* Base-only forward is exact no-op */
    float y_base[4] = { 3.5f, -2.0f, 1.25f, 4.0f };
    float y_base_exp[4];
    memcpy(y_base_exp, y_base, sizeof(y_base));
    CHECK(kira_lora_mux_forward_add(&mux, x, y_base) == KIRA_LORA_MUX_OK, "base-only forward_add");
    CHECK(memcmp(y_base, y_base_exp, sizeof(y_base)) == 0, "base-only leaves y unchanged");

    /* Destroy volatile-wipes entire struct */
    kira_lora_mux_destroy(&mux);
    CHECK(all_zero_bytes(&mux.base, sizeof(mux.base)), "base zeroed on destroy");
    CHECK(all_zero_bytes(mux.slots, sizeof(mux.slots)), "all slots zeroed on destroy");
    CHECK(mux.active_slot == -1, "active_slot == -1 after destroy");
}

static void test_max_rank_math_accuracy(void) {
    /* Verify y += (alpha/rank) * (B * (A * x)) against dense double-precision reference
     * at max supported rank=64, n_embd=128 */
    enum { D = 128, R = 64 };
    float A[R * D];
    float B[D * R];
    float x[D];
    float y_mux[D];
    float y_ref[D];

    uint32_t rng = 0xC0FFEE42u;
    for (size_t i = 0u; i < (size_t)(R * D); ++i) {
        A[i] = next_unit_f32(&rng) * 0.25f;
        B[i] = next_unit_f32(&rng) * 0.25f;
    }
    for (size_t i = 0u; i < (size_t)D; ++i) {
        x[i] = next_unit_f32(&rng);
        y_mux[i] = next_unit_f32(&rng);
        y_ref[i] = y_mux[i];
    }

    const float alpha = 32.0f; /* scale = 32 / 64 = 0.5 */
    uint8_t digest[32];
    CHECK(kira_lora_mux_compute_adapter_sha256(D, 24u, R, alpha, A, B, digest) == KIRA_LORA_MUX_OK,
          "compute rank=64 digest");

    kira_lora_mux_t mux;
    kira_lora_mux_init(&mux);
    CHECK(kira_lora_mux_bind_base(&mux, "bench-base", D, 24u, NULL) == KIRA_LORA_MUX_OK,
          "bind D=128 base");

    kira_lora_mux_adapter_desc_t desc = {
        .name = "code-r64",
        .domain = "code",
        .n_embd = D,
        .n_layer = 24u,
        .rank = R,
        .alpha = alpha,
        .A = A,
        .B = B,
        .pinned_sha256 = digest
    };
    int slot = -1;
    CHECK(kira_lora_mux_load_slot(&mux, &desc, &slot) == KIRA_LORA_MUX_OK,
          "load max rank=64 adapter");
    CHECK(fabsf(mux.slots[slot].scale - 0.5f) < 1e-7f, "scale == alpha/rank == 0.5");
    CHECK(kira_lora_mux_select_slot(&mux, slot) == KIRA_LORA_MUX_OK, "select rank=64 slot");
    CHECK(kira_lora_mux_forward_add(&mux, x, y_mux) == KIRA_LORA_MUX_OK, "forward rank=64");

    /* Dense reference: delta_W[o, i] = sum_k B[o, k] * A[k, i]; y_ref[o] += scale * sum_i delta_W[o, i] * x[i] */
    const double scale = (double)alpha / (double)R;
    double max_err = 0.0;
    for (size_t o = 0u; o < (size_t)D; ++o) {
        double sum = 0.0;
        for (size_t i = 0u; i < (size_t)D; ++i) {
            double dw = 0.0;
            for (size_t k = 0u; k < (size_t)R; ++k) {
                dw += (double)B[o * R + k] * (double)A[k * D + i];
            }
            sum += dw * (double)x[i];
        }
        double ref = (double)y_ref[o] + scale * sum;
        double err = fabs((double)y_mux[o] - ref);
        if (err > max_err) {
            max_err = err;
        }
    }
    CHECK(max_err < 1e-5, "rank=64 low-rank forward matches dense reference within 1e-5");

    kira_lora_mux_destroy(&mux);
}

int main(void) {
    CHECK(kira_lora_mux_selftest() == 0, "kira_lora_mux_selftest()");
    test_sha256_kat();
    test_param_byte_overflow();
    test_adversarial_rejections();
    test_four_slots_barrier_and_wipe();
    test_max_rank_math_accuracy();

    printf("test_lora_mux: %d/%d checks PASS (%d failed)\n",
           g_pass, g_pass + g_fail, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
