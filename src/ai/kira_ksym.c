#define _GNU_SOURCE

#include "kira_ksym.h"

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static bool has_control_chars(const char *s, size_t *out_len)
{
    size_t len = 0;

    while (s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
        len++;
        if (len >= KIRA_KSYM_PATH_MAX) {
            return true;
        }
    }

    *out_len = len;
    return false;
}

static bool has_invalid_segments(const char *s, size_t len)
{
    size_t i = 0;

    /* Reject any literal ".." substring anywhere in the path */
    if (strstr(s, "..") != NULL) {
        return true;
    }

    while (i < len) {
        size_t seg_start = i;
        while (i < len && s[i] != '/') {
            i++;
        }
        size_t seg_len = i - seg_start;

        /* Reject empty segments ("//"), "." segments, and ".." segments */
        if (seg_len == 0) {
            return true;
        }
        if (seg_len == 1 && s[seg_start] == '.') {
            return true;
        }
        if (seg_len == 2 && s[seg_start] == '.' && s[seg_start + 1] == '.') {
            return true;
        }

        if (i < len && s[i] == '/') {
            i++;
            /* Reject trailing slash */
            if (i == len) {
                return true;
            }
        }
    }

    return false;
}

int kira_ksym_validate_cache_path(const char *path, const char *xdg_cache_home)
{
    static const char ksym_subdir[] = "/kiraos/ksym/";
    const size_t subdir_len = sizeof(ksym_subdir) - 1u;
    size_t path_len = 0;
    size_t xdg_len = 0;
    size_t norm_xdg_len = 0;

    if (!path || !xdg_cache_home || path[0] == '\0' || xdg_cache_home[0] == '\0') {
        return KIRA_KSYM_ERR_ARGS;
    }

    if (has_control_chars(path, &path_len) || has_control_chars(xdg_cache_home, &xdg_len)) {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Both paths must be absolute */
    if (path[0] != '/' || xdg_cache_home[0] != '/') {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Strip trailing slashes from xdg_cache_home */
    norm_xdg_len = xdg_len;
    while (norm_xdg_len > 1u && xdg_cache_home[norm_xdg_len - 1u] == '/') {
        norm_xdg_len--;
    }

    /* Reject bare root "/" as XDG cache home */
    if (norm_xdg_len <= 1u) {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Validate xdg_cache_home segments (skip leading '/') */
    if (has_invalid_segments(xdg_cache_home + 1u, norm_xdg_len - 1u)) {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Reject any ".." or invalid segments in path (skip leading '/') */
    if (path_len <= 1u || has_invalid_segments(path + 1u, path_len - 1u)) {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Path must be strictly longer than "<norm_xdg>/kiraos/ksym/" */
    if (path_len <= norm_xdg_len + subdir_len) {
        return KIRA_KSYM_ERR_PATH;
    }

    /* Verify exact prefix "<norm_xdg>/kiraos/ksym/" */
    if (memcmp(path, xdg_cache_home, norm_xdg_len) != 0) {
        return KIRA_KSYM_ERR_PATH;
    }
    if (memcmp(path + norm_xdg_len, ksym_subdir, subdir_len) != 0) {
        return KIRA_KSYM_ERR_PATH;
    }

    return KIRA_KSYM_OK;
}

int kira_ksym_validate_csr(const kira_ksym_csr_t *g)
{
    if (!g || !g->row_ptr) {
        return KIRA_KSYM_ERR_ARGS;
    }

    if (g->num_edges > 0u && !g->col_idx) {
        return KIRA_KSYM_ERR_ARGS;
    }

    if (g->row_ptr[0] != 0u) {
        return KIRA_KSYM_ERR_CSR;
    }

    for (uint32_t i = 0; i < g->num_nodes; i++) {
        if (g->row_ptr[i] > g->row_ptr[i + 1u]) {
            return KIRA_KSYM_ERR_CSR;
        }
    }

    if (g->row_ptr[g->num_nodes] != g->num_edges) {
        return KIRA_KSYM_ERR_CSR;
    }

    for (uint32_t e = 0; e < g->num_edges; e++) {
        if (g->col_idx[e] >= g->num_nodes) {
            return KIRA_KSYM_ERR_CSR;
        }
    }

    return KIRA_KSYM_OK;
}

int kira_ksym_compute_pagerank(kira_ksym_csr_t *g, uint32_t iterations, float damping)
{
    int rc = kira_ksym_validate_csr(g);
    if (rc != KIRA_KSYM_OK) {
        return rc;
    }

    if (iterations == 0u) {
        iterations = KIRA_KSYM_DEFAULT_ITERS;
    }

    if (damping == 0.0f) {
        damping = KIRA_KSYM_DEFAULT_DAMPING;
    } else if (!isfinite(damping) || damping < 0.0f || damping >= 1.0f) {
        return KIRA_KSYM_ERR_ARGS;
    }

    if (g->num_nodes == 0u) {
        return KIRA_KSYM_OK;
    }

    uint32_t n = g->num_nodes;
    double d = (double)damping;

    if (!g->pr) {
        g->pr = (float *)calloc((size_t)n, sizeof(float));
        if (!g->pr) {
            return KIRA_KSYM_ERR_OOM;
        }
    }

    double *cur = (double *)malloc((size_t)n * sizeof(double));
    double *next = (double *)malloc((size_t)n * sizeof(double));
    if (!cur || !next) {
        free(cur);
        free(next);
        return KIRA_KSYM_ERR_OOM;
    }

    double init_val = 1.0 / (double)n;
    for (uint32_t i = 0; i < n; i++) {
        cur[i] = init_val;
    }

    for (uint32_t iter = 0; iter < iterations; iter++) {
        double dangling_mass = 0.0;
        for (uint32_t u = 0; u < n; u++) {
            if (g->row_ptr[u] == g->row_ptr[u + 1u]) {
                dangling_mass += cur[u];
            }
        }

        double base = ((1.0 - d) + d * dangling_mass) / (double)n;
        for (uint32_t v = 0; v < n; v++) {
            next[v] = base;
        }

        for (uint32_t u = 0; u < n; u++) {
            uint32_t start = g->row_ptr[u];
            uint32_t end = g->row_ptr[u + 1u];
            uint32_t deg = end - start;
            if (deg > 0u) {
                double share = (d * cur[u]) / (double)deg;
                for (uint32_t e = start; e < end; e++) {
                    next[g->col_idx[e]] += share;
                }
            }
        }

        double sum = 0.0;
        for (uint32_t i = 0; i < n; i++) {
            sum += next[i];
        }
        if (sum > 0.0) {
            for (uint32_t i = 0; i < n; i++) {
                next[i] /= sum;
            }
        }

        double *tmp = cur;
        cur = next;
        next = tmp;
    }

    for (uint32_t i = 0; i < n; i++) {
        g->pr[i] = (float)cur[i];
    }

    free(cur);
    free(next);
    return KIRA_KSYM_OK;
}

void kira_ksym_free(kira_ksym_csr_t *g)
{
    if (!g) {
        return;
    }
    free(g->row_ptr);
    free(g->col_idx);
    free(g->pr);
    g->row_ptr = NULL;
    g->col_idx = NULL;
    g->pr = NULL;
    g->num_nodes = 0u;
    g->num_edges = 0u;
}
