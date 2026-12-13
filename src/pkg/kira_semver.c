#include "kira_semver.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ---- Internal character helpers (locale-independent ASCII) ---- */

static bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

static bool is_ascii_ident_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           c == '-';
}

static bool is_ascii_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_pkg_name_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           c == '-' || c == '_' || c == '.';
}

/* Parse a non-negative uint32_t with no leading zeroes (SemVer numeric rule). */
static int parse_u32_strict(const char **p, uint32_t *out_val) {
    const char *s = *p;
    if (!is_ascii_digit(*s)) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    if (*s == '0' && is_ascii_digit(s[1])) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    uint64_t acc = 0;
    while (is_ascii_digit(*s)) {
        acc = acc * 10U + (uint64_t)(*s - '0');
        if (acc > UINT32_MAX) {
            return KIRA_SEMVER_ERR_OVERFLOW;
        }
        s++;
    }

    *out_val = (uint32_t)acc;
    *p = s;
    return KIRA_SEMVER_OK;
}

/* Validate dot-separated SemVer identifier list (prerelease or build).
 * If reject_leading_zero_numeric is true, numeric-only identifiers cannot
 * have leading zeroes (SemVer 2.0.0 section 9). */
static int parse_ident_list(const char **p,
                            char stop_char,
                            bool reject_leading_zero_numeric,
                            char *out_buf,
                            size_t out_cap) {
    const char *start = *p;
    const char *s = start;

    if (*s == '\0' || *s == stop_char) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    for (;;) {
        const char *seg_start = s;
        bool all_digits = true;

        while (*s != '\0' && *s != '.' && *s != stop_char) {
            if (!is_ascii_ident_char(*s)) {
                return KIRA_SEMVER_ERR_SYNTAX;
            }
            if (!is_ascii_digit(*s)) {
                all_digits = false;
            }
            s++;
        }

        size_t seg_len = (size_t)(s - seg_start);
        if (seg_len == 0U) {
            return KIRA_SEMVER_ERR_SYNTAX;
        }
        if (reject_leading_zero_numeric && all_digits && seg_len > 1U &&
            seg_start[0] == '0') {
            return KIRA_SEMVER_ERR_SYNTAX;
        }

        if (*s == '.') {
            s++;
            if (*s == '\0' || *s == stop_char) {
                return KIRA_SEMVER_ERR_SYNTAX;
            }
            continue;
        }
        break;
    }

    size_t total_len = (size_t)(s - start);
    if (total_len >= out_cap) {
        return KIRA_SEMVER_ERR_BUF_SMALL;
    }

    memcpy(out_buf, start, total_len);
    out_buf[total_len] = '\0';
    *p = s;
    return KIRA_SEMVER_OK;
}

int kira_semver_parse(const char *str, kira_semver_t *out_ver) {
    if (!str || !out_ver) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    kira_semver_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    const char *p = str;
    int rc = parse_u32_strict(&p, &tmp.major);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }
    if (*p != '.') {
        return KIRA_SEMVER_ERR_SYNTAX;
    }
    p++;

    rc = parse_u32_strict(&p, &tmp.minor);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }
    if (*p != '.') {
        return KIRA_SEMVER_ERR_SYNTAX;
    }
    p++;

    rc = parse_u32_strict(&p, &tmp.patch);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }

    if (*p == '-') {
        p++;
        rc = parse_ident_list(&p, '+', true, tmp.prerelease,
                              sizeof(tmp.prerelease));
        if (rc != KIRA_SEMVER_OK) {
            return rc;
        }
    }

    if (*p == '+') {
        p++;
        rc = parse_ident_list(&p, '\0', false, tmp.build, sizeof(tmp.build));
        if (rc != KIRA_SEMVER_OK) {
            return rc;
        }
    }

    if (*p != '\0') {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    *out_ver = tmp;
    return KIRA_SEMVER_OK;
}

int kira_semver_format(const kira_semver_t *ver, char *buf, size_t buf_size) {
    if (!ver || !buf || buf_size == 0U) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    int written = 0;
    bool has_pre = ver->prerelease[0] != '\0';
    bool has_bld = ver->build[0] != '\0';

    if (has_pre && has_bld) {
        written = snprintf(buf, buf_size, "%u.%u.%u-%s+%s",
                           ver->major, ver->minor, ver->patch,
                           ver->prerelease, ver->build);
    } else if (has_pre) {
        written = snprintf(buf, buf_size, "%u.%u.%u-%s",
                           ver->major, ver->minor, ver->patch,
                           ver->prerelease);
    } else if (has_bld) {
        written = snprintf(buf, buf_size, "%u.%u.%u+%s",
                           ver->major, ver->minor, ver->patch,
                           ver->build);
    } else {
        written = snprintf(buf, buf_size, "%u.%u.%u",
                           ver->major, ver->minor, ver->patch);
    }

    if (written < 0 || (size_t)written >= buf_size) {
        return KIRA_SEMVER_ERR_BUF_SMALL;
    }
    return KIRA_SEMVER_OK;
}

static bool ident_is_numeric(const char *s, size_t len) {
    if (len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        if (!is_ascii_digit(s[i])) {
            return false;
        }
    }
    return true;
}

static int compare_prerelease_ident(const char *a, size_t alen,
                                    const char *b, size_t blen) {
    bool a_num = ident_is_numeric(a, alen);
    bool b_num = ident_is_numeric(b, blen);

    if (a_num && b_num) {
        /* Numeric identifiers have no leading zeroes per SemVer 2.0.0,
         * so length comparison followed by lexicographical comparison
         * is exact for arbitrary-precision unsigned integers. */
        if (alen != blen) {
            return (alen < blen) ? -1 : 1;
        }
        int cmp = memcmp(a, b, alen);
        return (cmp < 0) ? -1 : (cmp > 0 ? 1 : 0);
    }

    /* Numeric identifiers always have lower precedence than non-numeric. */
    if (a_num != b_num) {
        return a_num ? -1 : 1;
    }

    /* Both alphanumeric: ASCII lexical sort order. */
    size_t min_len = (alen < blen) ? alen : blen;
    int cmp = memcmp(a, b, min_len);
    if (cmp != 0) {
        return (cmp < 0) ? -1 : 1;
    }
    if (alen != blen) {
        return (alen < blen) ? -1 : 1;
    }
    return 0;
}

static int compare_prerelease(const char *a, const char *b) {
    bool a_empty = (a[0] == '\0');
    bool b_empty = (b[0] == '\0');

    if (a_empty && b_empty) {
        return 0;
    }
    /* Normal release > pre-release */
    if (a_empty) {
        return 1;
    }
    if (b_empty) {
        return -1;
    }

    const char *pa = a;
    const char *pb = b;

    while (*pa != '\0' && *pb != '\0') {
        const char *da = strchr(pa, '.');
        const char *db = strchr(pb, '.');
        size_t alen = da ? (size_t)(da - pa) : strlen(pa);
        size_t blen = db ? (size_t)(db - pb) : strlen(pb);

        int cmp = compare_prerelease_ident(pa, alen, pb, blen);
        if (cmp != 0) {
            return cmp;
        }

        pa = da ? (da + 1) : (pa + alen);
        pb = db ? (db + 1) : (pb + blen);
    }

    /* Larger set of pre-release fields has higher precedence */
    if (*pa == '\0' && *pb == '\0') {
        return 0;
    }
    return (*pa == '\0') ? -1 : 1;
}

int kira_semver_compare(const kira_semver_t *a, const kira_semver_t *b) {
    if (!a || !b) {
        if (a == b) {
            return 0;
        }
        return a ? 1 : -1;
    }

    if (a->major != b->major) {
        return (a->major < b->major) ? -1 : 1;
    }
    if (a->minor != b->minor) {
        return (a->minor < b->minor) ? -1 : 1;
    }
    if (a->patch != b->patch) {
        return (a->patch < b->patch) ? -1 : 1;
    }
    return compare_prerelease(a->prerelease, b->prerelease);
}

bool kira_semver_equals_exact(const kira_semver_t *a, const kira_semver_t *b) {
    if (!a || !b) {
        return false;
    }
    return a->major == b->major &&
           a->minor == b->minor &&
           a->patch == b->patch &&
           strcmp(a->prerelease, b->prerelease) == 0 &&
           strcmp(a->build, b->build) == 0;
}

/* ---- Constraint parser & evaluator ---- */

int kira_semver_constraint_parse(const char *expr,
                                 kira_semver_constraint_t *out_constraint) {
    if (!expr || !out_constraint) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    kira_semver_constraint_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    const char *p = expr;
    while (is_ascii_space(*p)) {
        p++;
    }
    if (*p == '\0') {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    while (*p != '\0') {
        if (tmp.count >= KIRA_SEMVER_MAX_COMPARATORS) {
            return KIRA_SEMVER_ERR_FULL;
        }

        kira_semver_comparator_t comp;
        memset(&comp, 0, sizeof(comp));

        if (*p == '*') {
            comp.op = KIRA_SEMVER_OP_ANY;
            p++;
            /* Wildcard must be followed by separator or end */
            if (*p != '\0' && !is_ascii_space(*p) && *p != ',') {
                return KIRA_SEMVER_ERR_SYNTAX;
            }
        } else {
            if (p[0] == '>' && p[1] == '=') {
                comp.op = KIRA_SEMVER_OP_GTE;
                p += 2;
            } else if (p[0] == '<' && p[1] == '=') {
                comp.op = KIRA_SEMVER_OP_LTE;
                p += 2;
            } else if (p[0] == '!' && p[1] == '=') {
                comp.op = KIRA_SEMVER_OP_NEQ;
                p += 2;
            } else if (p[0] == '=' && p[1] == '=') {
                comp.op = KIRA_SEMVER_OP_EQ;
                p += 2;
            } else if (p[0] == '=') {
                comp.op = KIRA_SEMVER_OP_EQ;
                p += 1;
            } else if (p[0] == '>') {
                comp.op = KIRA_SEMVER_OP_GT;
                p += 1;
            } else if (p[0] == '<') {
                comp.op = KIRA_SEMVER_OP_LT;
                p += 1;
            } else if (p[0] == '^') {
                comp.op = KIRA_SEMVER_OP_CARET;
                p += 1;
            } else if (p[0] == '~') {
                comp.op = KIRA_SEMVER_OP_TILDE;
                p += 1;
            } else if (is_ascii_digit(*p)) {
                comp.op = KIRA_SEMVER_OP_EQ;
            } else {
                return KIRA_SEMVER_ERR_SYNTAX;
            }

            /* Optional spaces between operator and version */
            while (is_ascii_space(*p)) {
                p++;
            }

            const char *ver_start = p;
            while (*p != '\0' && !is_ascii_space(*p) && *p != ',') {
                p++;
            }

            size_t ver_len = (size_t)(p - ver_start);
            if (ver_len == 0U || ver_len >= KIRA_SEMVER_STR_MAX) {
                return KIRA_SEMVER_ERR_SYNTAX;
            }

            char ver_buf[KIRA_SEMVER_STR_MAX];
            memcpy(ver_buf, ver_start, ver_len);
            ver_buf[ver_len] = '\0';

            int rc = kira_semver_parse(ver_buf, &comp.version);
            if (rc != KIRA_SEMVER_OK) {
                return rc;
            }
        }

        tmp.comparators[tmp.count++] = comp;

        /* Skip whitespace and at most one comma separator between comparators */
        while (is_ascii_space(*p)) {
            p++;
        }
        if (*p == ',') {
            p++;
            while (is_ascii_space(*p)) {
                p++;
            }
            if (*p == '\0') {
                /* Trailing comma is invalid */
                return KIRA_SEMVER_ERR_SYNTAX;
            }
        }
    }

    if (tmp.count == 0U) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    *out_constraint = tmp;
    return KIRA_SEMVER_OK;
}

static bool comparator_matches(const kira_semver_t *v,
                               const kira_semver_comparator_t *c) {
    const kira_semver_t *t = &c->version;
    int cmp = 0;

    switch (c->op) {
        case KIRA_SEMVER_OP_ANY:
            return true;

        case KIRA_SEMVER_OP_EQ:
            return kira_semver_compare(v, t) == 0;

        case KIRA_SEMVER_OP_NEQ:
            return kira_semver_compare(v, t) != 0;

        case KIRA_SEMVER_OP_GTE:
            return kira_semver_compare(v, t) >= 0;

        case KIRA_SEMVER_OP_GT:
            return kira_semver_compare(v, t) > 0;

        case KIRA_SEMVER_OP_LTE:
            return kira_semver_compare(v, t) <= 0;

        case KIRA_SEMVER_OP_LT:
            return kira_semver_compare(v, t) < 0;

        case KIRA_SEMVER_OP_CARET:
            /* ^X.Y.Z: >= X.Y.Z and compatible with left-most non-zero tuple:
             *   X > 0:       same major (excludes (X+1).0.0-alpha and up)
             *   X == 0, Y>0: same major (0) and minor
             *   X == 0, Y==0: same major (0), minor (0), and patch */
            cmp = kira_semver_compare(v, t);
            if (cmp < 0) {
                return false;
            }
            if (t->major > 0U) {
                return v->major == t->major;
            }
            if (t->minor > 0U) {
                return v->major == 0U && v->minor == t->minor;
            }
            return v->major == 0U && v->minor == 0U && v->patch == t->patch;

        case KIRA_SEMVER_OP_TILDE:
            /* ~X.Y.Z: >= X.Y.Z and same major.minor (patch updates only,
             * excludes X.(Y+1).0-alpha and up). */
            cmp = kira_semver_compare(v, t);
            if (cmp < 0) {
                return false;
            }
            return v->major == t->major && v->minor == t->minor;
    }

    return false;
}

bool kira_semver_constraint_matches(const kira_semver_t *ver,
                                    const kira_semver_constraint_t *constraint) {
    if (!ver || !constraint || constraint->count == 0U) {
        return false;
    }
    for (size_t i = 0U; i < constraint->count; i++) {
        if (!comparator_matches(ver, &constraint->comparators[i])) {
            return false;
        }
    }
    return true;
}

int kira_semver_satisfies(const char *ver_str,
                          const char *constraint_str,
                          bool *out_matches) {
    if (!ver_str || !constraint_str || !out_matches) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    kira_semver_t ver;
    int rc = kira_semver_parse(ver_str, &ver);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }

    kira_semver_constraint_t con;
    rc = kira_semver_constraint_parse(constraint_str, &con);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }

    *out_matches = kira_semver_constraint_matches(&ver, &con);
    return KIRA_SEMVER_OK;
}

/* ---- Package Dependency Topological Solver ---- */

static bool is_valid_pkg_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    while (name[len] != '\0') {
        if (!is_pkg_name_char(name[len])) {
            return false;
        }
        len++;
        if (len >= KIRA_PKG_NAME_MAX) {
            return false;
        }
    }
    return true;
}

void kira_pkg_graph_init(kira_pkg_graph_t *graph) {
    if (!graph) {
        return;
    }
    memset(graph, 0, sizeof(*graph));
}

int kira_pkg_find(const kira_pkg_graph_t *graph, const char *name) {
    if (!graph || !name) {
        return -1;
    }
    for (size_t i = 0U; i < graph->count; i++) {
        if (strcmp(graph->packages[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int kira_pkg_add(kira_pkg_graph_t *graph,
                 const char *name,
                 const char *version_str) {
    if (!graph || !name || !version_str) {
        return KIRA_SEMVER_ERR_ARGS;
    }
    if (!is_valid_pkg_name(name)) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }
    if (kira_pkg_find(graph, name) >= 0) {
        return KIRA_SEMVER_ERR_DUPLICATE;
    }
    if (graph->count >= KIRA_PKG_MAX_PACKAGES) {
        return KIRA_SEMVER_ERR_FULL;
    }

    kira_semver_t ver;
    int rc = kira_semver_parse(version_str, &ver);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }

    kira_pkg_node_t *node = &graph->packages[graph->count++];
    memset(node, 0, sizeof(*node));
    snprintf(node->name, sizeof(node->name), "%s", name);
    node->version = ver;
    return KIRA_SEMVER_OK;
}

int kira_pkg_add_dep(kira_pkg_graph_t *graph,
                     const char *pkg_name,
                     const char *dep_name,
                     const char *constraint_str) {
    if (!graph || !pkg_name || !dep_name || !constraint_str) {
        return KIRA_SEMVER_ERR_ARGS;
    }
    if (!is_valid_pkg_name(dep_name)) {
        return KIRA_SEMVER_ERR_SYNTAX;
    }

    int idx = kira_pkg_find(graph, pkg_name);
    if (idx < 0) {
        return KIRA_SEMVER_ERR_NOT_FOUND;
    }

    size_t clen = strlen(constraint_str);
    if (clen == 0U || clen >= KIRA_PKG_CONSTRAINT_MAX) {
        return KIRA_SEMVER_ERR_BUF_SMALL;
    }

    /* Validate constraint syntax immediately */
    kira_semver_constraint_t parsed;
    int rc = kira_semver_constraint_parse(constraint_str, &parsed);
    if (rc != KIRA_SEMVER_OK) {
        return rc;
    }

    kira_pkg_node_t *node = &graph->packages[idx];
    if (node->dep_count >= KIRA_PKG_MAX_DEPS) {
        return KIRA_SEMVER_ERR_FULL;
    }

    kira_pkg_dep_t *dep = &node->deps[node->dep_count++];
    snprintf(dep->name, sizeof(dep->name), "%s", dep_name);
    snprintf(dep->constraint, sizeof(dep->constraint), "%s", constraint_str);
    return KIRA_SEMVER_OK;
}

/* Deterministic DFS to extract a canonical cycle among remaining nodes.
 * Explores nodes and outgoing dependency edges (pkg -> dep) in
 * lexicographical order of package name so output is independent of
 * registration order. */
static bool dfs_find_cycle(const kira_pkg_graph_t *graph,
                           const bool active[KIRA_PKG_MAX_PACKAGES],
                           const bool dep_adj[KIRA_PKG_MAX_PACKAGES][KIRA_PKG_MAX_PACKAGES],
                           size_t u,
                           uint8_t state[KIRA_PKG_MAX_PACKAGES],
                           size_t stack[KIRA_PKG_MAX_PACKAGES],
                           size_t depth,
                           kira_pkg_plan_t *out_plan) {
    state[u] = 1U; /* visiting */
    stack[depth] = u;

    /* Collect active dependencies of u and sort by package name */
    size_t neighbors[KIRA_PKG_MAX_PACKAGES];
    size_t ncount = 0U;
    for (size_t v = 0U; v < graph->count; v++) {
        if (active[v] && dep_adj[u][v]) {
            neighbors[ncount++] = v;
        }
    }

    /* Insertion sort neighbors by name for strict determinism */
    for (size_t i = 1U; i < ncount; i++) {
        size_t key = neighbors[i];
        size_t j = i;
        while (j > 0U &&
               strcmp(graph->packages[neighbors[j - 1U]].name,
                      graph->packages[key].name) > 0) {
            neighbors[j] = neighbors[j - 1U];
            j--;
        }
        neighbors[j] = key;
    }

    for (size_t i = 0U; i < ncount; i++) {
        size_t v = neighbors[i];
        if (state[v] == 1U) {
            /* Found back-edge u -> v: extract cycle v -> ... -> u -> v */
            size_t start_pos = 0U;
            while (start_pos <= depth && stack[start_pos] != v) {
                start_pos++;
            }
            out_plan->cycle_len = 0U;
            for (size_t k = start_pos; k <= depth; k++) {
                snprintf(out_plan->cycle[out_plan->cycle_len++],
                         KIRA_PKG_NAME_MAX, "%s",
                         graph->packages[stack[k]].name);
            }
            snprintf(out_plan->cycle[out_plan->cycle_len++],
                     KIRA_PKG_NAME_MAX, "%s",
                     graph->packages[v].name);
            return true;
        }
        if (state[v] == 0U) {
            if (dfs_find_cycle(graph, active, dep_adj, v, state, stack,
                               depth + 1U, out_plan)) {
                return true;
            }
        }
    }

    state[u] = 2U; /* visited */
    return false;
}

static int resolve_subset(const kira_pkg_graph_t *graph,
                          const bool active[KIRA_PKG_MAX_PACKAGES],
                          kira_pkg_plan_t *out_plan) {
    memset(out_plan, 0, sizeof(*out_plan));

    size_t active_count = 0U;
    for (size_t i = 0U; i < graph->count; i++) {
        if (active[i]) {
            active_count++;
        }
    }

    /* dep_adj[u][v] == true means u depends on v (so v must install before u).
     * install_adj[v][u] == true means v unlocks u in Kahn's algorithm. */
    bool dep_adj[KIRA_PKG_MAX_PACKAGES][KIRA_PKG_MAX_PACKAGES];
    bool install_adj[KIRA_PKG_MAX_PACKAGES][KIRA_PKG_MAX_PACKAGES];
    size_t in_degree[KIRA_PKG_MAX_PACKAGES];
    bool done[KIRA_PKG_MAX_PACKAGES];

    memset(dep_adj, 0, sizeof(dep_adj));
    memset(install_adj, 0, sizeof(install_adj));
    memset(in_degree, 0, sizeof(in_degree));
    memset(done, 0, sizeof(done));

    /* Validate all dependencies in lexicographical package order for
     * deterministic error reporting on missing deps or version conflicts. */
    size_t sorted_nodes[KIRA_PKG_MAX_PACKAGES];
    size_t s_count = 0U;
    for (size_t i = 0U; i < graph->count; i++) {
        if (active[i]) {
            sorted_nodes[s_count++] = i;
        }
    }
    for (size_t i = 1U; i < s_count; i++) {
        size_t key = sorted_nodes[i];
        size_t j = i;
        while (j > 0U &&
               strcmp(graph->packages[sorted_nodes[j - 1U]].name,
                      graph->packages[key].name) > 0) {
            sorted_nodes[j] = sorted_nodes[j - 1U];
            j--;
        }
        sorted_nodes[j] = key;
    }

    for (size_t si = 0U; si < s_count; si++) {
        size_t u = sorted_nodes[si];
        const kira_pkg_node_t *node = &graph->packages[u];

        for (size_t d = 0U; d < node->dep_count; d++) {
            const kira_pkg_dep_t *dep = &node->deps[d];
            int dep_idx = kira_pkg_find(graph, dep->name);
            if (dep_idx < 0 || !active[dep_idx]) {
                snprintf(out_plan->failed_pkg, sizeof(out_plan->failed_pkg),
                         "%s", node->name);
                snprintf(out_plan->failed_dep, sizeof(out_plan->failed_dep),
                         "%s", dep->name);
                snprintf(out_plan->failed_constraint,
                         sizeof(out_plan->failed_constraint),
                         "%s", dep->constraint);
                return KIRA_SEMVER_ERR_MISSING_DEP;
            }

            kira_semver_constraint_t con;
            int rc = kira_semver_constraint_parse(dep->constraint, &con);
            if (rc != KIRA_SEMVER_OK) {
                return rc;
            }

            if (!kira_semver_constraint_matches(&graph->packages[dep_idx].version,
                                                &con)) {
                snprintf(out_plan->failed_pkg, sizeof(out_plan->failed_pkg),
                         "%s", node->name);
                snprintf(out_plan->failed_dep, sizeof(out_plan->failed_dep),
                         "%s", dep->name);
                snprintf(out_plan->failed_constraint,
                         sizeof(out_plan->failed_constraint),
                         "%s", dep->constraint);
                return KIRA_SEMVER_ERR_CONFLICT;
            }

            size_t v = (size_t)dep_idx;
            if (!dep_adj[u][v]) {
                dep_adj[u][v] = true;
                install_adj[v][u] = true;
                in_degree[u]++;
            }
        }
    }

    /* Kahn's algorithm with deterministic lexicographical tie-breaking:
     * repeatedly pick the ready (in_degree == 0) package with the
     * lexicographically smallest name. */
    while (out_plan->count < active_count) {
        size_t best = KIRA_PKG_MAX_PACKAGES;
        for (size_t i = 0U; i < graph->count; i++) {
            if (active[i] && !done[i] && in_degree[i] == 0U) {
                if (best == KIRA_PKG_MAX_PACKAGES ||
                    strcmp(graph->packages[i].name,
                           graph->packages[best].name) < 0) {
                    best = i;
                }
            }
        }

        if (best == KIRA_PKG_MAX_PACKAGES) {
            break; /* Cycle detected among remaining nodes */
        }

        done[best] = true;
        out_plan->order_indices[out_plan->count] = best;
        snprintf(out_plan->order_names[out_plan->count], KIRA_PKG_NAME_MAX,
                 "%s", graph->packages[best].name);
        out_plan->count++;

        for (size_t u = 0U; u < graph->count; u++) {
            if (active[u] && !done[u] && install_adj[best][u]) {
                in_degree[u]--;
            }
        }
    }

    if (out_plan->count < active_count) {
        /* Remaining un-emitted nodes contain at least one cycle.
         * Run deterministic DFS starting from lexicographically smallest
         * remaining node to extract the canonical cycle. */
        bool remaining[KIRA_PKG_MAX_PACKAGES];
        uint8_t state[KIRA_PKG_MAX_PACKAGES];
        size_t stack[KIRA_PKG_MAX_PACKAGES];
        memset(remaining, 0, sizeof(remaining));
        memset(state, 0, sizeof(state));
        memset(stack, 0, sizeof(stack));

        for (size_t i = 0U; i < graph->count; i++) {
            if (active[i] && !done[i]) {
                remaining[i] = true;
            }
        }

        for (size_t si = 0U; si < s_count; si++) {
            size_t u = sorted_nodes[si];
            if (remaining[u] && state[u] == 0U) {
                if (dfs_find_cycle(graph, remaining, dep_adj, u, state, stack,
                                   0U, out_plan)) {
                    break;
                }
            }
        }

        out_plan->count = 0U;
        return KIRA_SEMVER_ERR_CYCLE;
    }

    return KIRA_SEMVER_OK;
}

int kira_pkg_resolve(const kira_pkg_graph_t *graph, kira_pkg_plan_t *out_plan) {
    if (!graph || !out_plan) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    bool active[KIRA_PKG_MAX_PACKAGES];
    memset(active, 0, sizeof(active));
    for (size_t i = 0U; i < graph->count; i++) {
        active[i] = true;
    }
    return resolve_subset(graph, active, out_plan);
}

int kira_pkg_resolve_for(const kira_pkg_graph_t *graph,
                         const char *target_pkg,
                         kira_pkg_plan_t *out_plan) {
    if (!graph || !target_pkg || !out_plan) {
        return KIRA_SEMVER_ERR_ARGS;
    }

    memset(out_plan, 0, sizeof(*out_plan));

    int root = kira_pkg_find(graph, target_pkg);
    if (root < 0) {
        return KIRA_SEMVER_ERR_NOT_FOUND;
    }

    /* BFS/DFS to collect transitive closure of target_pkg */
    bool active[KIRA_PKG_MAX_PACKAGES];
    size_t queue[KIRA_PKG_MAX_PACKAGES];
    memset(active, 0, sizeof(active));
    size_t qhead = 0U;
    size_t qtail = 0U;

    active[root] = true;
    queue[qtail++] = (size_t)root;

    while (qhead < qtail) {
        size_t u = queue[qhead++];
        const kira_pkg_node_t *node = &graph->packages[u];
        for (size_t d = 0U; d < node->dep_count; d++) {
            int dep_idx = kira_pkg_find(graph, node->deps[d].name);
            if (dep_idx < 0) {
                snprintf(out_plan->failed_pkg, sizeof(out_plan->failed_pkg),
                         "%s", node->name);
                snprintf(out_plan->failed_dep, sizeof(out_plan->failed_dep),
                         "%s", node->deps[d].name);
                snprintf(out_plan->failed_constraint,
                         sizeof(out_plan->failed_constraint),
                         "%s", node->deps[d].constraint);
                return KIRA_SEMVER_ERR_MISSING_DEP;
            }
            if (!active[dep_idx]) {
                active[dep_idx] = true;
                queue[qtail++] = (size_t)dep_idx;
            }
        }
    }

    return resolve_subset(graph, active, out_plan);
}

const char *kira_semver_strerror(int err) {
    switch (err) {
        case KIRA_SEMVER_OK:              return "ok";
        case KIRA_SEMVER_ERR_ARGS:        return "invalid arguments";
        case KIRA_SEMVER_ERR_SYNTAX:      return "syntax error";
        case KIRA_SEMVER_ERR_OVERFLOW:    return "numeric overflow";
        case KIRA_SEMVER_ERR_BUF_SMALL:   return "buffer too small";
        case KIRA_SEMVER_ERR_FULL:        return "capacity exceeded";
        case KIRA_SEMVER_ERR_DUPLICATE:   return "duplicate entry";
        case KIRA_SEMVER_ERR_NOT_FOUND:   return "package not found";
        case KIRA_SEMVER_ERR_MISSING_DEP: return "missing dependency";
        case KIRA_SEMVER_ERR_CONFLICT:    return "version constraint conflict";
        case KIRA_SEMVER_ERR_CYCLE:       return "dependency cycle detected";
        default:                          return "unknown error";
    }
}
