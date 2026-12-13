#ifndef KIRA_KSYM_H
#define KIRA_KSYM_H

#include <stdint.h>

/* Status / error codes */
#define KIRA_KSYM_OK        0
#define KIRA_KSYM_ERR_ARGS -1
#define KIRA_KSYM_ERR_PATH -2
#define KIRA_KSYM_ERR_CSR  -3
#define KIRA_KSYM_ERR_OOM  -4

/* PageRank defaults and limits */
#define KIRA_KSYM_DEFAULT_ITERS   15u
#define KIRA_KSYM_DEFAULT_DAMPING 0.85f
#define KIRA_KSYM_PATH_MAX        4096u

typedef struct {
    uint32_t  num_nodes;
    uint32_t  num_edges;
    uint32_t *row_ptr;
    uint32_t *col_idx;
    float    *pr;
} kira_ksym_csr_t;

/*
 * Mandatory cache-path confinement guardrail.
 * Only permits absolute paths strictly inside <xdg_cache_home>/kiraos/ksym,
 * rejecting any "..", "." segments, empty segments ("//"), control characters,
 * or untrusted repo-tree .ksym paths.
 * Returns KIRA_KSYM_OK if valid, or a negative error code otherwise.
 */
int kira_ksym_validate_cache_path(const char *path, const char *xdg_cache_home);

/*
 * Validates CSR graph invariants to prevent out-of-bounds access on untrusted
 * symbol/call-graph indices:
 *   - row_ptr[0] == 0
 *   - monotonic row_ptr[i] <= row_ptr[i + 1] for all 0 <= i < num_nodes
 *   - row_ptr[num_nodes] == num_edges
 *   - col_idx[e] < num_nodes for all 0 <= e < num_edges
 * Returns KIRA_KSYM_OK if valid, or a negative error code otherwise.
 */
int kira_ksym_validate_csr(const kira_ksym_csr_t *g);

/*
 * Computes deterministic PageRank over a validated CSR graph.
 *   - iterations == 0 defaults to KIRA_KSYM_DEFAULT_ITERS (15)
 *   - damping == 0.0f defaults to KIRA_KSYM_DEFAULT_DAMPING (0.85f)
 *   - handles dangling nodes cleanly and normalizes sum(pr) to ~1.0
 *   - allocates g->pr if NULL, or overwrites g->pr if already allocated
 * Returns KIRA_KSYM_OK on success, or a negative error code otherwise.
 */
int kira_ksym_compute_pagerank(kira_ksym_csr_t *g, uint32_t iterations, float damping);

/*
 * Releases heap buffers owned by g and resets all fields to zero/NULL.
 * Safe to call with NULL or repeatedly on the same struct.
 */
void kira_ksym_free(kira_ksym_csr_t *g);

#endif /* KIRA_KSYM_H */
