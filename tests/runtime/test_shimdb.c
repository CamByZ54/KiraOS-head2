#include "kira_shimdb.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

int main(void) {
    CHECK(kira_shimdb_selftest() == 0, "built-in shimdb selftest");
    CHECK(kira_shimdb_count() >= 5u, "at least 5 built-in shim profiles");

    kira_shim_plan_t plan;
    CHECK(kira_shimdb_lookup("D:\\Games\\dx12_openworld_profile.exe", 16384u, 2u, &plan) == 0,
          "lookup dx12_openworld_profile.exe");
    CHECK(plan.matched && (plan.quirk_flags & KIRA_SHIM_VKD3D_NO_HVV) != 0u,
          "dx12_openworld_profile sets VKD3D_NO_HVV");
    CHECK(strstr(plan.dll_overrides, "d3d12=n") != NULL,
          "dx12_openworld_profile dll overrides include d3d12=n");

    CHECK(kira_shimdb_lookup("", 8192u, 1u, &plan) == -1, "reject empty exe path");
    CHECK(kira_shimdb_lookup(NULL, 8192u, 1u, &plan) == -1, "reject NULL exe path");

    printf("test_shimdb: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
