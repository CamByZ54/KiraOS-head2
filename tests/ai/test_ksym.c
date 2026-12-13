#define _GNU_SOURCE

#include "kira_ksym.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        }                                                                \
    } while (0)

static void test_cache_path_confinement(void)
{
    const char *xdg = "/home/kira/.cache";

    /* Valid paths strictly inside <xdg>/kiraos/ksym */
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/project.ksym", xdg) == KIRA_KSYM_OK,
          "valid top-level ksym cache path");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/repo1/symbols.ksym", xdg) == KIRA_KSYM_OK,
          "valid nested ksym cache path");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/a.ksym", "/home/kira/.cache/") == KIRA_KSYM_OK,
          "valid xdg_cache_home with trailing slash");

    /* Untrusted repo-tree .ksym paths MUST be rejected */
    CHECK(kira_ksym_validate_cache_path("/home/kira/src/repo/.ksym", xdg) != KIRA_KSYM_OK,
          "reject repo-tree absolute .ksym");
    CHECK(kira_ksym_validate_cache_path("./repo/index.ksym", xdg) != KIRA_KSYM_OK,
          "reject relative repo-tree .ksym");
    CHECK(kira_ksym_validate_cache_path(".ksym", xdg) != KIRA_KSYM_OK,
          "reject bare relative .ksym");
    CHECK(kira_ksym_validate_cache_path("/tmp/index.ksym", xdg) != KIRA_KSYM_OK,
          "reject /tmp .ksym");

    /* Prefix-collision and directory-boundary attacks */
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym", xdg) != KIRA_KSYM_OK,
          "reject directory itself without child");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/", xdg) != KIRA_KSYM_OK,
          "reject trailing slash directory");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym_evil/index.ksym", xdg) != KIRA_KSYM_OK,
          "reject sibling prefix collision ksym_evil");

    /* Path traversal ("..") and dot / empty segment tricks */
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/../escape.ksym", xdg) != KIRA_KSYM_OK,
          "reject parent traversal ..");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/sub/../../escape.ksym", xdg) != KIRA_KSYM_OK,
          "reject nested traversal ..");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/./index.ksym", xdg) != KIRA_KSYM_OK,
          "reject dot segment");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym//index.ksym", xdg) != KIRA_KSYM_OK,
          "reject double slash");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/a..b.ksym", xdg) != KIRA_KSYM_OK,
          "reject literal .. substring");

    /* Control characters */
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/bad\nname.ksym", xdg) != KIRA_KSYM_OK,
          "reject newline control char");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/bad\tname.ksym", xdg) != KIRA_KSYM_OK,
          "reject tab control char");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/bad\x7fname.ksym", xdg) != KIRA_KSYM_OK,
          "reject DEL control char");

    /* NULL / empty / malformed xdg_cache_home */
    CHECK(kira_ksym_validate_cache_path(NULL, xdg) != KIRA_KSYM_OK,
          "reject NULL path");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/a.ksym", NULL) != KIRA_KSYM_OK,
          "reject NULL xdg_cache_home");
    CHECK(kira_ksym_validate_cache_path("", xdg) != KIRA_KSYM_OK,
          "reject empty path");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/kiraos/ksym/a.ksym", "relative/cache") != KIRA_KSYM_OK,
          "reject relative xdg_cache_home");
    CHECK(kira_ksym_validate_cache_path("/kiraos/ksym/a.ksym", "/") != KIRA_KSYM_OK,
          "reject root / xdg_cache_home");
    CHECK(kira_ksym_validate_cache_path("/home/kira/.cache/../.cache/kiraos/ksym/a.ksym", "/home/kira/.cache/../.cache") != KIRA_KSYM_OK,
          "reject .. in xdg_cache_home");
}

static void test_csr_validation(void)
{
    /* Valid 3-node graph: 0->1, 1->2, 2->0 */
    uint32_t ok_rp[4] = {0, 1, 2, 3};
    uint32_t ok_ci[3] = {1, 2, 0};
    kira_ksym_csr_t g_ok = {3, 3, ok_rp, ok_ci, NULL};
    CHECK(kira_ksym_validate_csr(&g_ok) == KIRA_KSYM_OK, "valid 3-node cycle CSR");

    /* Valid empty graph */
    uint32_t empty_rp[1] = {0};
    kira_ksym_csr_t g_empty = {0, 0, empty_rp, NULL, NULL};
    CHECK(kira_ksym_validate_csr(&g_empty) == KIRA_KSYM_OK, "valid empty graph CSR");

    /* NULL struct / NULL row_ptr / NULL col_idx with edges > 0 */
    CHECK(kira_ksym_validate_csr(NULL) != KIRA_KSYM_OK, "reject NULL graph");
    kira_ksym_csr_t g_null_rp = {3, 0, NULL, NULL, NULL};
    CHECK(kira_ksym_validate_csr(&g_null_rp) != KIRA_KSYM_OK, "reject NULL row_ptr");
    kira_ksym_csr_t g_null_ci = {3, 3, ok_rp, NULL, NULL};
    CHECK(kira_ksym_validate_csr(&g_null_ci) != KIRA_KSYM_OK, "reject NULL col_idx with edges > 0");

    /* Non-zero row_ptr[0] */
    uint32_t bad_rp0[4] = {1, 1, 2, 3};
    kira_ksym_csr_t g_rp0 = {3, 3, bad_rp0, ok_ci, NULL};
    CHECK(kira_ksym_validate_csr(&g_rp0) != KIRA_KSYM_OK, "reject row_ptr[0] != 0");

    /* Non-monotonic row_ptr */
    uint32_t bad_mono[4] = {0, 2, 1, 3};
    kira_ksym_csr_t g_mono = {3, 3, bad_mono, ok_ci, NULL};
    CHECK(kira_ksym_validate_csr(&g_mono) != KIRA_KSYM_OK, "reject non-monotonic row_ptr");

    /* row_ptr[num_nodes] != num_edges */
    uint32_t bad_end[4] = {0, 1, 2, 4};
    kira_ksym_csr_t g_end = {3, 3, bad_end, ok_ci, NULL};
    CHECK(kira_ksym_validate_csr(&g_end) != KIRA_KSYM_OK, "reject row_ptr[num_nodes] != num_edges");

    /* Out-of-bounds col_idx[e] == num_nodes */
    uint32_t bad_oob1[3] = {1, 3, 0};
    kira_ksym_csr_t g_oob1 = {3, 3, ok_rp, bad_oob1, NULL};
    CHECK(kira_ksym_validate_csr(&g_oob1) != KIRA_KSYM_OK, "reject col_idx == num_nodes");

    /* Out-of-bounds col_idx[e] == UINT32_MAX */
    uint32_t bad_oob2[3] = {1, 2, UINT32_MAX};
    kira_ksym_csr_t g_oob2 = {3, 3, ok_rp, bad_oob2, NULL};
    CHECK(kira_ksym_validate_csr(&g_oob2) != KIRA_KSYM_OK, "reject col_idx == UINT32_MAX");

    /* Ensure compute_pagerank also rejects malformed CSR before touching memory */
    CHECK(kira_ksym_compute_pagerank(&g_oob1, 15, 0.85f) != KIRA_KSYM_OK,
          "compute_pagerank rejects OOB CSR");
}

static void test_pagerank_convergence(void)
{
    /*
     * 4-node call graph with a hub (node 0) feeding a dangling sink (node 3):
     *   0 -> 3 (dangling)
     *   1 -> 0
     *   2 -> 0, 1
     *   3 -> (no outgoing edges; dangling node)
     *
     * Analytical stationary distribution at d=0.85:
     *   pr[3] ~= 0.39036, pr[0] ~= 0.31754, pr[1] ~= 0.17164, pr[2] ~= 0.12045
     * Expected strict ordering: pr[3] > pr[0] > pr[1] > pr[2], sum ~= 1.0.
     */
    kira_ksym_csr_t g;
    memset(&g, 0, sizeof(g));
    g.num_nodes = 4;
    g.num_edges = 4;
    g.row_ptr = (uint32_t *)malloc(5 * sizeof(uint32_t));
    g.col_idx = (uint32_t *)malloc(4 * sizeof(uint32_t));
    assert(g.row_ptr && g.col_idx);

    g.row_ptr[0] = 0; /* node 0: [0..1) -> {3} */
    g.row_ptr[1] = 1; /* node 1: [1..2) -> {0} */
    g.row_ptr[2] = 2; /* node 2: [2..4) -> {0, 1} */
    g.row_ptr[3] = 4; /* node 3: [4..4) -> {} (dangling) */
    g.row_ptr[4] = 4;

    g.col_idx[0] = 3;
    g.col_idx[1] = 0;
    g.col_idx[2] = 0;
    g.col_idx[3] = 1;

    CHECK(kira_ksym_compute_pagerank(&g, 15, 0.85f) == KIRA_KSYM_OK,
          "15-iter PageRank succeeds on 4-node graph with dangling node");
    CHECK(g.pr != NULL, "g.pr allocated");

    float sum = 0.0f;
    for (uint32_t i = 0; i < g.num_nodes; i++) {
        CHECK(isfinite(g.pr[i]) && g.pr[i] > 0.0f, "PageRank score finite and positive");
        sum += g.pr[i];
    }
    CHECK(fabsf(sum - 1.0f) < 1e-5f, "PageRank sum normalized to ~1.0");
    CHECK(g.pr[3] > g.pr[0] && g.pr[0] > g.pr[1] && g.pr[1] > g.pr[2],
          "PageRank ordering matches hub/dangling topology (3 > 0 > 1 > 2)");

    /* Check closeness to analytical stationary distribution */
    CHECK(fabsf(g.pr[0] - 0.31754f) < 2e-3f, "pr[0] matches analytical stationary value");
    CHECK(fabsf(g.pr[1] - 0.17164f) < 2e-3f, "pr[1] matches analytical stationary value");
    CHECK(fabsf(g.pr[2] - 0.12045f) < 2e-3f, "pr[2] matches analytical stationary value");
    CHECK(fabsf(g.pr[3] - 0.39036f) < 2e-3f, "pr[3] matches analytical stationary value");

    /* Determinism check: running again with defaults (0, 0.0f) yields identical bits */
    float first_run[4];
    memcpy(first_run, g.pr, sizeof(first_run));
    CHECK(kira_ksym_compute_pagerank(&g, 0, 0.0f) == KIRA_KSYM_OK,
          "default-arg PageRank succeeds");
    CHECK(memcmp(first_run, g.pr, sizeof(first_run)) == 0,
          "PageRank is bit-for-bit deterministic");

    /* Verify convergence against 100-iteration reference */
    float pr_15[4];
    memcpy(pr_15, g.pr, sizeof(pr_15));
    CHECK(kira_ksym_compute_pagerank(&g, 100, 0.85f) == KIRA_KSYM_OK,
          "100-iter PageRank reference succeeds");
    float max_diff = 0.0f;
    for (uint32_t i = 0; i < 4; i++) {
        float diff = fabsf(pr_15[i] - g.pr[i]);
        if (diff > max_diff) {
            max_diff = diff;
        }
    }
    CHECK(max_diff < 1e-3f, "15 iterations converged within 1e-3 of 100-iter stationary distribution");

    /* Invalid damping rejected */
    CHECK(kira_ksym_compute_pagerank(&g, 15, -0.5f) != KIRA_KSYM_OK, "reject negative damping");
    CHECK(kira_ksym_compute_pagerank(&g, 15, 1.0f) != KIRA_KSYM_OK, "reject damping >= 1.0");
    CHECK(kira_ksym_compute_pagerank(&g, 15, NAN) != KIRA_KSYM_OK, "reject NaN damping");

    /* Free and verify idempotence */
    kira_ksym_free(&g);
    CHECK(g.row_ptr == NULL && g.col_idx == NULL && g.pr == NULL &&
          g.num_nodes == 0 && g.num_edges == 0,
          "kira_ksym_free resets all fields");
    kira_ksym_free(&g);
    kira_ksym_free(NULL);
    g_pass++;

    /* All-dangling graph: uniform 1/N distribution */
    kira_ksym_csr_t gd;
    memset(&gd, 0, sizeof(gd));
    gd.num_nodes = 5;
    gd.num_edges = 0;
    gd.row_ptr = (uint32_t *)calloc(6, sizeof(uint32_t));
    assert(gd.row_ptr);
    CHECK(kira_ksym_compute_pagerank(&gd, 15, 0.85f) == KIRA_KSYM_OK,
          "all-dangling graph PageRank succeeds");
    for (uint32_t i = 0; i < 5; i++) {
        CHECK(fabsf(gd.pr[i] - 0.2f) < 1e-6f, "all-dangling graph converges to uniform 1/N");
    }
    kira_ksym_free(&gd);
}

int main(void)
{
    test_cache_path_confinement();
    test_csr_validation();
    test_pagerank_convergence();

    printf("test_ksym: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
