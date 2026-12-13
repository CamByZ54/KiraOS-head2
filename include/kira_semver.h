#ifndef KIRA_SEMVER_H
#define KIRA_SEMVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.2.0 SemVer 2.0.0 & Package Dependency Topological Solver
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Provides:
 *   - Strict SemVer 2.0.0 parser, formatter, and precedence comparator
 *     (major.minor.patch[-prerelease][+build])
 *   - Version constraint parser and evaluator supporting:
 *     '=', '==', '!=', '>=', '>', '<=', '<', '^', '~', '*', and compound
 *     AND ranges (e.g., ">=1.2.0 <2.0.0" or ">=1.2.0, <2.0.0")
 *   - Deterministic package dependency resolver using Kahn's topological
 *     sort with lexicographical tie-breaking, version constraint validation,
 *     and deterministic cycle extraction
 */

/* Capacity & length limits */
#define KIRA_SEMVER_IDENT_MAX         64U
#define KIRA_SEMVER_STR_MAX           160U
#define KIRA_SEMVER_MAX_COMPARATORS   8U

#define KIRA_PKG_MAX_PACKAGES         64U
#define KIRA_PKG_MAX_DEPS             16U
#define KIRA_PKG_NAME_MAX             48U
#define KIRA_PKG_CONSTRAINT_MAX       96U

/* Status / error codes */
#define KIRA_SEMVER_OK                 0
#define KIRA_SEMVER_ERR_ARGS          -1
#define KIRA_SEMVER_ERR_SYNTAX        -2
#define KIRA_SEMVER_ERR_OVERFLOW      -3
#define KIRA_SEMVER_ERR_BUF_SMALL     -4
#define KIRA_SEMVER_ERR_FULL          -5
#define KIRA_SEMVER_ERR_DUPLICATE     -6
#define KIRA_SEMVER_ERR_NOT_FOUND     -7
#define KIRA_SEMVER_ERR_MISSING_DEP   -8
#define KIRA_SEMVER_ERR_CONFLICT      -9
#define KIRA_SEMVER_ERR_CYCLE         -10

/* Parsed SemVer 2.0.0 version */
typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
    char     prerelease[KIRA_SEMVER_IDENT_MAX];
    char     build[KIRA_SEMVER_IDENT_MAX];
} kira_semver_t;

/* Single constraint comparator operator */
typedef enum {
    KIRA_SEMVER_OP_EQ     = 0,  /* =, ==, or bare version */
    KIRA_SEMVER_OP_NEQ    = 1,  /* != */
    KIRA_SEMVER_OP_GTE    = 2,  /* >= */
    KIRA_SEMVER_OP_GT     = 3,  /* >  */
    KIRA_SEMVER_OP_LTE    = 4,  /* <= */
    KIRA_SEMVER_OP_LT     = 5,  /* <  */
    KIRA_SEMVER_OP_CARET  = 6,  /* ^  */
    KIRA_SEMVER_OP_TILDE  = 7,  /* ~  */
    KIRA_SEMVER_OP_ANY    = 8   /* *  */
} kira_semver_op_t;

typedef struct {
    kira_semver_op_t op;
    kira_semver_t    version;
} kira_semver_comparator_t;

/* Compound AND constraint (all comparators must be satisfied) */
typedef struct {
    kira_semver_comparator_t comparators[KIRA_SEMVER_MAX_COMPARATORS];
    size_t                   count;
} kira_semver_constraint_t;

/* Package dependency entry */
typedef struct {
    char name[KIRA_PKG_NAME_MAX];
    char constraint[KIRA_PKG_CONSTRAINT_MAX];
} kira_pkg_dep_t;

/* Package node in dependency graph */
typedef struct {
    char           name[KIRA_PKG_NAME_MAX];
    kira_semver_t  version;
    kira_pkg_dep_t deps[KIRA_PKG_MAX_DEPS];
    size_t         dep_count;
} kira_pkg_node_t;

/* Bounded static package dependency graph */
typedef struct {
    kira_pkg_node_t packages[KIRA_PKG_MAX_PACKAGES];
    size_t          count;
} kira_pkg_graph_t;

/* Output plan from topological resolution (or diagnostic on error) */
typedef struct {
    /* Ordered package indices into graph->packages (dependencies first) */
    size_t order_indices[KIRA_PKG_MAX_PACKAGES];
    char   order_names[KIRA_PKG_MAX_PACKAGES][KIRA_PKG_NAME_MAX];
    size_t count;

    /* Deterministic cycle path when KIRA_SEMVER_ERR_CYCLE is returned
     * (e.g. ["a", "b", "c", "a"] where cycle_len == 4) */
    char   cycle[KIRA_PKG_MAX_PACKAGES + 1U][KIRA_PKG_NAME_MAX];
    size_t cycle_len;

    /* Diagnostic fields for MISSING_DEP or CONFLICT */
    char   failed_pkg[KIRA_PKG_NAME_MAX];
    char   failed_dep[KIRA_PKG_NAME_MAX];
    char   failed_constraint[KIRA_PKG_CONSTRAINT_MAX];
} kira_pkg_plan_t;

/* ---- SemVer 2.0.0 API ---- */

/* Parse a strict SemVer 2.0.0 string into out_ver. */
int kira_semver_parse(const char *str, kira_semver_t *out_ver);

/* Format a SemVer 2.0.0 struct back to canonical string representation. */
int kira_semver_format(const kira_semver_t *ver, char *buf, size_t buf_size);

/* Compare two SemVer 2.0.0 versions per SemVer precedence rules.
 * Returns < 0 if a < b, 0 if a == b (ignoring build metadata), > 0 if a > b. */
int kira_semver_compare(const kira_semver_t *a, const kira_semver_t *b);

/* Exact equality including build metadata. */
bool kira_semver_equals_exact(const kira_semver_t *a, const kira_semver_t *b);

/* ---- Constraint API ---- */

/* Parse one or more space/comma-separated constraint comparators. */
int kira_semver_constraint_parse(const char *expr,
                                 kira_semver_constraint_t *out_constraint);

/* Evaluate whether ver satisfies all comparators in constraint. */
bool kira_semver_constraint_matches(const kira_semver_t *ver,
                                    const kira_semver_constraint_t *constraint);

/* Convenience: parse version and constraint strings and evaluate. */
int kira_semver_satisfies(const char *ver_str,
                          const char *constraint_str,
                          bool *out_matches);

/* ---- Package Dependency Topological Solver API ---- */

/* Initialize an empty package dependency graph. */
void kira_pkg_graph_init(kira_pkg_graph_t *graph);

/* Register a package with its SemVer 2.0.0 version string. */
int kira_pkg_add(kira_pkg_graph_t *graph,
                 const char *name,
                 const char *version_str);

/* Add a dependency constraint from pkg_name onto dep_name.
 * constraint_str is validated immediately; dep_name may be registered later. */
int kira_pkg_add_dep(kira_pkg_graph_t *graph,
                     const char *pkg_name,
                     const char *dep_name,
                     const char *constraint_str);

/* Find package index by name, or -1 if not found. */
int kira_pkg_find(const kira_pkg_graph_t *graph, const char *name);

/* Resolve install order for ALL packages in graph using Kahn's algorithm
 * with deterministic lexicographical tie-breaking and cycle detection. */
int kira_pkg_resolve(const kira_pkg_graph_t *graph, kira_pkg_plan_t *out_plan);

/* Resolve install order for a specific target package and its transitive
 * dependencies using Kahn's algorithm. */
int kira_pkg_resolve_for(const kira_pkg_graph_t *graph,
                         const char *target_pkg,
                         kira_pkg_plan_t *out_plan);

/* Human-readable error string for KIRA_SEMVER_* status codes. */
const char *kira_semver_strerror(int err);

#endif /* KIRA_SEMVER_H */
