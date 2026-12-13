#include "kira_xgram_mask.h"

#include <stdio.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

int main(void) {
    CHECK(kira_xgram_mask_selftest() == 0, "built-in xgram_mask selftest");

    kira_xgram_t g;
    kira_xgram_init(&g);
    CHECK(kira_xgram_allows_token(&g, "{", 1u) == true, "root allows '{'");
    CHECK(kira_xgram_allows_token(&g, "[", 1u) == false, "root rejects '['");
    CHECK(kira_xgram_allows_token(&g, "\0", 1u) == false, "root rejects NUL");

    /* Nested object + array JSON tool call */
    const char *nested = "{\"method\":\"tools/call\",\"args\":{\"list\":[1,2,3]}}";
    for (size_t i = 0; nested[i]; i++) {
        CHECK(kira_xgram_feed_byte(&g, (uint8_t)nested[i]) == 0, "feed nested JSON");
    }
    CHECK(g.state == KIRA_XGRAM_ST_DONE, "nested JSON reaches DONE");

    printf("test_xgram_mask: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
