/*
 * KiraOS Wave 47 Team 4 — Pure ISO C11 AI & QA Unit/Stress Test Suite
 *
 * Self-contained verification of Wave 47 Team 4 AI modules:
 *   - X6 Kira-MCP-Auth (src/ai/kira_mcp_pin.c):
 *       kira_w47_mcp_auth_init, kira_w47_mcp_compute_mac,
 *       kira_w47_mcp_verify_call, kira_w47_mcp_auth_selftest
 *   - X7 Kira-ZeroAlloc-AI-Core (src/ai/kira_gguf.c):
 *       kira_w47_ai_arena_init, kira_w47_ai_arena_alloc,
 *       kira_w47_ai_arena_reset, kira_w47_gguf_validate_v3_hdr,
 *       kira_w47_gguf_zeroalloc_selftest
 *
 * Guarantees: pure ISO C11, 0 B .bss, zero heap allocations, < 0.5 s runtime.
 */

#include <errno.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_mcp_pin.h"
#include "kira_gguf.h"

static void qa_check(int cond, const char *label, int *pass, int *fail) {
    if (cond) {
        (*pass)++;
        printf("[PASS] %s\n", label);
    } else {
        (*fail)++;
        printf("[FAIL] %s\n", label);
    }
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static void make_gguf_hdr(uint8_t out[KIRA_W47_GGUF_V3_HDR_BYTES],
                          uint32_t version,
                          uint64_t tensor_count,
                          uint64_t kv_count) {
    out[0] = (uint8_t)'G';
    out[1] = (uint8_t)'G';
    out[2] = (uint8_t)'U';
    out[3] = (uint8_t)'F';
    wr_le32(out + 4, version);
    wr_le64(out + 8, tensor_count);
    wr_le64(out + 16, kv_count);
}

static void test_mcp_auth_boundaries(int *pass, int *fail) {
    kira_w47_mcp_auth_ctx_t ctx;
    uint8_t zero_key[32];
    uint8_t key[32];
    uint8_t mac[32];
    uint8_t tampered[32];
    size_t i;

    memset(zero_key, 0, sizeof(zero_key));
    for (i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)(0x3AU ^ (uint8_t)(i * 11U + 5U));
    }

    /* Init & weak-key rejection */
    qa_check(kira_w47_mcp_auth_init(NULL, key, KIRA_MCP_CAP_READ) == KIRA_MCP_AUTH_ERR_INVALID,
             "mcp_auth_init rejects NULL ctx", pass, fail);
    qa_check(kira_w47_mcp_auth_init(&ctx, NULL, KIRA_MCP_CAP_READ) == KIRA_MCP_AUTH_ERR_INVALID,
             "mcp_auth_init rejects NULL key", pass, fail);
    qa_check(kira_w47_mcp_auth_init(&ctx, zero_key, KIRA_MCP_CAP_READ) == KIRA_MCP_AUTH_ERR_WEAK_KEY,
             "mcp_auth_init rejects all-zero weak key", pass, fail);
    qa_check(kira_w47_mcp_auth_init(&ctx, key, KIRA_MCP_CAP_READ | KIRA_MCP_CAP_WRITE) == KIRA_MCP_AUTH_OK,
             "mcp_auth_init accepts valid 32B key and RW caps", pass, fail);

    /* Replay-nonce 64-slot sliding window boundaries */
    qa_check(kira_w47_mcp_compute_mac(key, 100ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 100ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             ctx.high_nonce == 100ULL,
             "mcp_verify_call accepts initial nonce 100", pass, fail);

    /* Exact lower edge of 64-slot window: age = 63 (nonce = 37) must succeed */
    qa_check(kira_w47_mcp_compute_mac(key, 37ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 37ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK,
             "mcp_verify_call accepts exact window-edge nonce (high - 63 = 37)", pass, fail);

    /* Exact replay of high_nonce (100) and lower edge (37) must fail */
    qa_check(kira_w47_mcp_compute_mac(key, 100ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 100ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_ERR_REPLAY,
             "mcp_verify_call rejects replay of high_nonce 100", pass, fail);
    qa_check(kira_w47_mcp_compute_mac(key, 37ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 37ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_ERR_REPLAY,
             "mcp_verify_call rejects replay of window-edge nonce 37", pass, fail);

    /* Just outside 64-slot window: age = 64 (nonce = 36) must fail with NONCE_OLD */
    qa_check(kira_w47_mcp_compute_mac(key, 36ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 36ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_ERR_NONCE_OLD,
             "mcp_verify_call rejects expired nonce (high - 64 = 36)", pass, fail);

    /* Advance window by >= 64 slots (100 -> 200) and verify new edge [137..200] */
    qa_check(kira_w47_mcp_compute_mac(key, 200ULL, KIRA_MCP_CAP_WRITE, "fs.write", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 200ULL, KIRA_MCP_CAP_WRITE, "fs.write", mac) == KIRA_MCP_AUTH_OK &&
             ctx.high_nonce == 200ULL && ctx.replay_bitmap == 1ULL,
             "mcp_verify_call advances window on >=64 jump (100 -> 200)", pass, fail);
    qa_check(kira_w47_mcp_compute_mac(key, 136ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 136ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_ERR_NONCE_OLD,
             "mcp_verify_call rejects nonce 136 after window jump to 200", pass, fail);
    qa_check(kira_w47_mcp_compute_mac(key, 137ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
             kira_w47_mcp_verify_call(&ctx, 137ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK,
             "mcp_verify_call accepts nonce 137 at new window edge", pass, fail);

    /* Capability escalation denial (must NOT mutate high_nonce or replay_bitmap) */
    {
        uint64_t saved_high = ctx.high_nonce;
        uint64_t saved_bits = ctx.replay_bitmap;

        qa_check(kira_w47_mcp_compute_mac(key, 201ULL, KIRA_MCP_CAP_EXEC, "sh.exec", mac) == KIRA_MCP_AUTH_OK &&
                 kira_w47_mcp_verify_call(&ctx, 201ULL, KIRA_MCP_CAP_EXEC, "sh.exec", mac) == KIRA_MCP_AUTH_ERR_CAP_DENIED,
                 "mcp_verify_call denies ungranted EXEC capability", pass, fail);
        qa_check(kira_w47_mcp_compute_mac(key, 202ULL, KIRA_MCP_CAP_NET, "net.fetch", mac) == KIRA_MCP_AUTH_OK &&
                 kira_w47_mcp_verify_call(&ctx, 202ULL, KIRA_MCP_CAP_NET, "net.fetch", mac) == KIRA_MCP_AUTH_ERR_CAP_DENIED,
                 "mcp_verify_call denies ungranted NET capability", pass, fail);
        qa_check(kira_w47_mcp_compute_mac(key, 203ULL, KIRA_MCP_CAP_READ | KIRA_MCP_CAP_ADMIN, "sys.admin", mac) == KIRA_MCP_AUTH_OK &&
                 kira_w47_mcp_verify_call(&ctx, 203ULL, KIRA_MCP_CAP_READ | KIRA_MCP_CAP_ADMIN, "sys.admin", mac) == KIRA_MCP_AUTH_ERR_CAP_DENIED,
                 "mcp_verify_call denies combined READ|ADMIN escalation", pass, fail);
        qa_check(ctx.high_nonce == saved_high && ctx.replay_bitmap == saved_bits,
                 "capability denial preserves replay window state without poisoning", pass, fail);
    }

    /* Tampered MAC & cross-field MAC binding (must NOT consume nonce) */
    {
        uint64_t saved_high = ctx.high_nonce;
        uint64_t saved_bits = ctx.replay_bitmap;

        qa_check(kira_w47_mcp_compute_mac(key, 210ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK,
                 "mcp_compute_mac succeeds for nonce 210", pass, fail);

        memcpy(tampered, mac, sizeof(tampered));
        tampered[0] ^= 0x01U;
        qa_check(kira_w47_mcp_verify_call(&ctx, 210ULL, KIRA_MCP_CAP_READ, "fs.read", tampered) == KIRA_MCP_AUTH_ERR_BAD_MAC,
                 "mcp_verify_call rejects 1-bit tampered MAC (byte 0)", pass, fail);

        memcpy(tampered, mac, sizeof(tampered));
        tampered[31] ^= 0x80U;
        qa_check(kira_w47_mcp_verify_call(&ctx, 210ULL, KIRA_MCP_CAP_READ, "fs.read", tampered) == KIRA_MCP_AUTH_ERR_BAD_MAC,
                 "mcp_verify_call rejects 1-bit tampered MAC (byte 31)", pass, fail);

        /* Cross-tool and cross-cap MAC reuse must fail */
        qa_check(kira_w47_mcp_verify_call(&ctx, 210ULL, KIRA_MCP_CAP_READ, "fs.stat", mac) == KIRA_MCP_AUTH_ERR_BAD_MAC,
                 "mcp_verify_call rejects MAC reused across different tool_name", pass, fail);
        qa_check(kira_w47_mcp_verify_call(&ctx, 210ULL, KIRA_MCP_CAP_WRITE, "fs.read", mac) == KIRA_MCP_AUTH_ERR_BAD_MAC,
                 "mcp_verify_call rejects MAC reused across different req_caps", pass, fail);

        /* Replay state must still be untouched, allowing genuine nonce 210 call */
        qa_check(ctx.high_nonce == saved_high && ctx.replay_bitmap == saved_bits &&
                 kira_w47_mcp_verify_call(&ctx, 210ULL, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK,
                 "tampered MAC rejections do not consume nonce 210", pass, fail);
    }

    /* Bad tool names & UINT64_MAX nonce wraparound resistance */
    {
        char overlong[KIRA_MCP_AUTH_TOOL_MAX + 2U];
        memset(overlong, 'a', KIRA_MCP_AUTH_TOOL_MAX + 1U);
        overlong[KIRA_MCP_AUTH_TOOL_MAX + 1U] = '\0';

        qa_check(kira_w47_mcp_verify_call(&ctx, 211ULL, KIRA_MCP_CAP_READ, "", mac) == KIRA_MCP_AUTH_ERR_BAD_TOOL &&
                 kira_w47_mcp_verify_call(&ctx, 211ULL, KIRA_MCP_CAP_READ, "../etc/passwd", mac) == KIRA_MCP_AUTH_ERR_BAD_TOOL &&
                 kira_w47_mcp_verify_call(&ctx, 211ULL, KIRA_MCP_CAP_READ, overlong, mac) == KIRA_MCP_AUTH_ERR_BAD_TOOL,
                 "mcp_verify_call rejects empty, traversal, and overlong (>64B) tool names", pass, fail);

        qa_check(kira_w47_mcp_compute_mac(key, UINT64_MAX, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
                 kira_w47_mcp_verify_call(&ctx, UINT64_MAX, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_OK &&
                 kira_w47_mcp_verify_call(&ctx, UINT64_MAX, KIRA_MCP_CAP_READ, "fs.read", mac) == KIRA_MCP_AUTH_ERR_REPLAY &&
                 ctx.auth_rejects >= 10U,
                 "mcp_verify_call handles UINT64_MAX nonce without wraparound and tracks auth_rejects",
                 pass, fail);
    }
}

static void test_gguf_v3_and_arena_boundaries(int *pass, int *fail) {
    /* 1. GGUF v3 header magic, version, truncation, and DoS overflow caps */
    {
        uint8_t raw[KIRA_W47_GGUF_V3_HDR_BYTES];
        kira_w47_gguf_v3_hdr_t hdr;

        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, 128ULL, 64ULL);

        qa_check(kira_w47_gguf_validate_v3_hdr(NULL, sizeof(raw), &hdr) == -EINVAL &&
                 kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), NULL) == -EINVAL,
                 "gguf_validate_v3_hdr rejects NULL buf or out", pass, fail);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, 0U, &hdr) == -EINVAL &&
                 kira_w47_gguf_validate_v3_hdr(raw, KIRA_W47_GGUF_V3_HDR_BYTES - 1U, &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects truncated buffers (0B and 23B)", pass, fail);

        /* Bad magic variants */
        raw[3] = (uint8_t)'X';
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects corrupted magic (GGUX)", pass, fail);
        raw[0] = (uint8_t)'g';
        raw[1] = (uint8_t)'g';
        raw[2] = (uint8_t)'u';
        raw[3] = (uint8_t)'f';
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects lowercase magic (gguf)", pass, fail);

        /* Bad version variants (v0, v1, v2, v4, UINT32_MAX) */
        make_gguf_hdr(raw, 0U, 1ULL, 1ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects version 0", pass, fail);
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V2, 1ULL, 1ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects legacy version 2", pass, fail);
        make_gguf_hdr(raw, 4U, 1ULL, 1ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects unsupported version 4", pass, fail);
        make_gguf_hdr(raw, UINT32_MAX, 1ULL, 1ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EINVAL,
                 "gguf_validate_v3_hdr rejects version UINT32_MAX", pass, fail);

        /* Exact upper boundary caps must succeed */
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, KIRA_W47_GGUF_MAX_TENSORS, KIRA_W47_GGUF_MAX_KVS);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == 0 &&
                 hdr.version == KIRA_GGUF_VERSION_V3 &&
                 hdr.tensor_count == KIRA_W47_GGUF_MAX_TENSORS &&
                 hdr.kv_count == KIRA_W47_GGUF_MAX_KVS &&
                 hdr.alignment == KIRA_GGUF_DEFAULT_ALIGNMENT,
                 "gguf_validate_v3_hdr accepts exact MAX_TENSORS & MAX_KVS caps", pass, fail);

        /* Integer-overflow / DoS caps (+1 and UINT64_MAX) must return -EOVERFLOW */
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, KIRA_W47_GGUF_MAX_TENSORS + 1ULL, 0ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EOVERFLOW &&
                 hdr.tensor_count == 0ULL,
                 "gguf_validate_v3_hdr rejects tensor_count = MAX_TENSORS + 1 (-EOVERFLOW)", pass, fail);
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, UINT64_MAX, 0ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EOVERFLOW,
                 "gguf_validate_v3_hdr rejects tensor_count = UINT64_MAX (-EOVERFLOW)", pass, fail);
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, 0ULL, KIRA_W47_GGUF_MAX_KVS + 1ULL);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EOVERFLOW &&
                 hdr.kv_count == 0ULL,
                 "gguf_validate_v3_hdr rejects kv_count = MAX_KVS + 1 (-EOVERFLOW)", pass, fail);
        make_gguf_hdr(raw, KIRA_GGUF_VERSION_V3, 0ULL, UINT64_MAX);
        qa_check(kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) == -EOVERFLOW,
                 "gguf_validate_v3_hdr rejects kv_count = UINT64_MAX (-EOVERFLOW)", pass, fail);
    }

    /* 2. Zero-alloc fixed arena alignment, overflow, OOM, and reset */
    {
        _Alignas(64) uint8_t backing[256];
        kira_w47_ai_arena_t arena;
        void *p1;
        void *p8;
        void *p16;
        void *p64;
        void *p_full;
        size_t saved_used;
        size_t saved_peak;
        size_t huge_pow2_align = (SIZE_MAX >> 1) + 1U;

        qa_check(kira_w47_ai_arena_init(NULL, backing, sizeof(backing)) == -EINVAL &&
                 kira_w47_ai_arena_init(&arena, NULL, sizeof(backing)) == -EINVAL &&
                 kira_w47_ai_arena_init(&arena, backing, 0U) == -EINVAL,
                 "ai_arena_init rejects NULL arena, NULL buffer, and 0 capacity", pass, fail);

        qa_check(kira_w47_ai_arena_init(&arena, backing, sizeof(backing)) == 0 &&
                 arena.base == backing && arena.cap == sizeof(backing) &&
                 arena.used == 0U && arena.peak == 0U && arena.oom_count == 0U,
                 "ai_arena_init initializes 256B stack backing cleanly", pass, fail);

        /* Unaligned 1B followed by 8B, 16B, 64B aligned allocations */
        p1  = kira_w47_ai_arena_alloc(&arena, 1U, 1U);
        p8  = kira_w47_ai_arena_alloc(&arena, 8U, 8U);
        p16 = kira_w47_ai_arena_alloc(&arena, 16U, 16U);
        p64 = kira_w47_ai_arena_alloc(&arena, 64U, 64U);

        qa_check(p1 != NULL && p8 != NULL && p16 != NULL && p64 != NULL &&
                 (((uintptr_t)p8 & 7U) == 0U) &&
                 (((uintptr_t)p16 & 15U) == 0U) &&
                 (((uintptr_t)p64 & 63U) == 0U) &&
                 (uintptr_t)p1 < (uintptr_t)p8 &&
                 (uintptr_t)p8 < (uintptr_t)p16 &&
                 (uintptr_t)p16 < (uintptr_t)p64 &&
                 arena.used == 128U && arena.peak == 128U,
                 "ai_arena_alloc enforces 1B/8B/16B/64B power-of-two alignments monotonically", pass, fail);

        /* Invalid alignments & zero-byte allocations */
        qa_check(kira_w47_ai_arena_alloc(&arena, 16U, 0U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 16U, 3U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 16U, 6U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 16U, 48U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 0U, 8U) == NULL &&
                 kira_w47_ai_arena_alloc(NULL, 16U, 8U) == NULL,
                 "ai_arena_alloc rejects non-power-of-two alignments, 0 bytes, and NULL arena", pass, fail);

        /* Integer overflow & OOM boundary checks */
        saved_used = arena.used;
        qa_check(kira_w47_ai_arena_alloc(&arena, SIZE_MAX, 8U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, SIZE_MAX - 15U, 16U) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 16U, huge_pow2_align) == NULL &&
                 kira_w47_ai_arena_alloc(&arena, 129U, 1U) == NULL &&
                 arena.used == saved_used && arena.oom_count == 4U,
                 "ai_arena_alloc catches SIZE_MAX/huge-align overflow & OOM without advancing used", pass, fail);

        /* Exact remaining capacity (128B) succeeds, next 1B OOMs */
        qa_check(kira_w47_ai_arena_alloc(&arena, 128U, 1U) != NULL &&
                 arena.used == 256U && arena.peak == 256U &&
                 kira_w47_ai_arena_alloc(&arena, 1U, 1U) == NULL &&
                 arena.oom_count == 5U,
                 "ai_arena_alloc fills exact capacity (256B) and OOMs on +1B", pass, fail);

        /* Reset clears used, preserves peak, and allows full reuse */
        saved_peak = arena.peak;
        kira_w47_ai_arena_reset(NULL);
        kira_w47_ai_arena_reset(&arena);
        p_full = kira_w47_ai_arena_alloc(&arena, 256U, 64U);
        qa_check(p_full == (void *)backing && arena.used == 256U && arena.peak == saved_peak,
                 "ai_arena_reset rewinds to base, preserves peak, and allows full 256B reuse", pass, fail);
    }
}

int main(void) {
    int pass = 0;
    int fail = 0;
    int iter;
    int all_repeat_ok = 1;

    /* 1. Individual Wave 47 Team 4 module selftests */
    qa_check(kira_w47_mcp_auth_selftest() == 0,
             "kira_w47_mcp_auth_selftest() == 0", &pass, &fail);
    qa_check(kira_w47_gguf_zeroalloc_selftest() == 0,
             "kira_w47_gguf_zeroalloc_selftest() == 0", &pass, &fail);

    /* 2. 16x idempotency stress loop across both selftests */
    for (iter = 0; iter < 16; ++iter) {
        if (kira_w47_mcp_auth_selftest() != 0 ||
            kira_w47_gguf_zeroalloc_selftest() != 0) {
            all_repeat_ok = 0;
            break;
        }
    }
    qa_check(all_repeat_ok,
             "repeated 16x selftest idempotency across MCP-Auth & GGUF-ZeroAlloc",
             &pass, &fail);

    /* 3. Direct boundary & adversarial tests */
    test_mcp_auth_boundaries(&pass, &fail);
    test_gguf_v3_and_arena_boundaries(&pass, &fail);

    printf("Wave 47 Team 4 AI QA Summary: PASS=%d FAIL=%d\n", pass, fail);
    return (fail == 0) ? 0 : 1;
}
