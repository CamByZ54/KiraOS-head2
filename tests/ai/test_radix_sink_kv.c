#include "kira_radix_sink_kv.h"

#include <stdio.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

int main(void) {
    CHECK(kira_radix_sink_kv_selftest() == 0, "built-in radix_sink_kv selftest");

    kira_rkv_cache_t c;
    CHECK(kira_rkv_init(&c, 0u) == -1, "reject zero quota");
    CHECK(kira_rkv_init(&c, 3u) == 0, "init quota=3");

    /* Fill NS 10 with 3 pinned sinks -> 4th insert must fail rather than evict sink */
    CHECK(kira_rkv_touch(&c, 10u, 1ULL, 4u, true) == 0, "pin sink 1");
    CHECK(kira_rkv_touch(&c, 10u, 2ULL, 4u, true) == 0, "pin sink 2");
    CHECK(kira_rkv_touch(&c, 10u, 3ULL, 4u, true) == 0, "pin sink 3");
    CHECK(kira_rkv_touch(&c, 10u, 4ULL, 16u, false) == -2, "refuse to evict pinned sinks");

    /* NS 20 still has its own independent quota */
    CHECK(kira_rkv_touch(&c, 20u, 99ULL, 32u, false) == 0, "independent NS 20 succeeds");
    CHECK(kira_rkv_lookup(&c, 20u, 99ULL) == true, "NS 20 lookup hits");
    CHECK(kira_rkv_lookup(&c, 10u, 99ULL) == false, "NS 10 cannot see NS 20");

    printf("test_radix_sink_kv: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
