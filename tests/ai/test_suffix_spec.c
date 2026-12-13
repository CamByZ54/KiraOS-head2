#include "kira_suffix_spec.h"

#include <stdio.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

int main(void) {
    CHECK(kira_suffix_spec_selftest() == 0, "built-in suffix_spec selftest");

    kira_suffix_ctx_t ctx;
    kira_suffix_init(&ctx, 7u);
    for (uint32_t i = 0; i < 600u; i++) {
        CHECK(kira_suffix_push(&ctx, 7u, i % 16u) == 0, "push cyclic token");
    }
    CHECK(ctx.len == KIRA_SUFFIX_HISTORY_CAP, "ring history bounded at cap");

    uint32_t draft[KIRA_SUFFIX_MAX_DRAFT];
    size_t n = kira_suffix_propose(&ctx, 7u, draft, KIRA_SUFFIX_MAX_DRAFT);
    CHECK(n == KIRA_SUFFIX_MAX_DRAFT, "proposes full draft on cyclic sequence");

    /* Session switch wipes cleanly */
    kira_suffix_init(&ctx, 8u);
    CHECK(ctx.len == 0u && ctx.tokens[0] == 0u, "session switch wipes history");

    printf("test_suffix_spec: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
