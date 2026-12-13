#include "kira_suffix_spec.h"

#include <string.h>

static void volatile_zero(void *ptr, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (n--) {
        *p++ = 0u;
    }
}

void kira_suffix_wipe(kira_suffix_ctx_t *ctx) {
    if (!ctx) return;
    volatile_zero(ctx, sizeof(*ctx));
}

void kira_suffix_init(kira_suffix_ctx_t *ctx, uint32_t session_id) {
    if (!ctx) return;
    kira_suffix_wipe(ctx);
    ctx->session_id = session_id;
}

int kira_suffix_push(kira_suffix_ctx_t *ctx, uint32_t session_id, uint32_t token) {
    if (!ctx) return -1;
    /* Session switch forces full volatile wipe before accepting new tokens. */
    if (ctx->session_id != session_id) {
        kira_suffix_init(ctx, session_id);
    }
    if (ctx->len >= KIRA_SUFFIX_HISTORY_CAP) {
        memmove(ctx->tokens, ctx->tokens + 1u,
                (KIRA_SUFFIX_HISTORY_CAP - 1u) * sizeof(uint32_t));
        ctx->len = KIRA_SUFFIX_HISTORY_CAP - 1u;
    }
    ctx->tokens[ctx->len++] = token;
    return 0;
}

size_t kira_suffix_propose(const kira_suffix_ctx_t *ctx, uint32_t session_id,
                           uint32_t *out_draft, size_t max_draft) {
    if (!ctx || !out_draft || max_draft == 0u) return 0u;
    if (ctx->session_id != session_id) return 0u;
    if (ctx->len < KIRA_SUFFIX_MIN_MATCH + 1u) return 0u;

    if (max_draft > KIRA_SUFFIX_MAX_DRAFT) {
        max_draft = KIRA_SUFFIX_MAX_DRAFT;
    }

    uint32_t best_match_len = 0u;
    uint32_t best_pos = 0u;
    uint32_t max_window = (ctx->len - 1u < 16u) ? (ctx->len - 1u) : 16u;

    for (uint32_t w = max_window; w >= KIRA_SUFFIX_MIN_MATCH; w--) {
        const uint32_t *needle = ctx->tokens + (ctx->len - w);
        /* Scan backwards for the most recent earlier occurrence with >= 1 follow token. */
        for (uint32_t pos = ctx->len - w; pos > 0u; pos--) {
            uint32_t idx = pos - 1u;
            if (idx + w < ctx->len &&
                memcmp(ctx->tokens + idx, needle, w * sizeof(uint32_t)) == 0) {
                best_match_len = w;
                best_pos = idx + w;
                break;
            }
        }
        if (best_match_len > 0u) break;
    }

    if (best_match_len == 0u || best_pos >= ctx->len) {
        return 0u;
    }

    size_t avail = (size_t)(ctx->len - best_pos);
    size_t count = (avail < max_draft) ? avail : max_draft;
    for (size_t i = 0; i < count; i++) {
        out_draft[i] = ctx->tokens[best_pos + i];
    }
    return count;
}

int kira_suffix_spec_selftest(void) {
    kira_suffix_ctx_t ctx;
    kira_suffix_init(&ctx, 101u);

    const uint32_t seq[] = {10u, 20u, 30u, 40u, 50u, 10u, 20u, 30u};
    for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) {
        if (kira_suffix_push(&ctx, 101u, seq[i]) != 0) return -1;
    }

    uint32_t draft[4];
    size_t n = kira_suffix_propose(&ctx, 101u, draft, 4u);
    if (n < 2u || draft[0] != 40u || draft[1] != 50u) return -2;

    /* Wrong session must never read prior session's tokens */
    if (kira_suffix_propose(&ctx, 202u, draft, 4u) != 0u) return -3;

    /* Pushing under new session wipes prior history */
    if (kira_suffix_push(&ctx, 202u, 99u) != 0) return -4;
    if (ctx.len != 1u || ctx.tokens[0] != 99u || ctx.tokens[1] != 0u) return -5;

    kira_suffix_wipe(&ctx);
    return 0;
}
