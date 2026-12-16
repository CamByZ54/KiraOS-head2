#ifndef KIRA_ELF_LDSO_H
#define KIRA_ELF_LDSO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.0.0 Dynamic Linker (ld-kira.so)
 * Shared-Library Search Path, SONAME DAG & Symbol Interposition Resolver.
 *
 * Pure C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_ldso_ / KIRA_LDSO_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity & string limits */
#define KIRA_LDSO_MAX_DSOS            64U
#define KIRA_LDSO_MAX_NEEDED          32U
#define KIRA_LDSO_MAX_SYMBOLS         64U
#define KIRA_LDSO_MAX_SEARCH_DIRS     64U
#define KIRA_LDSO_MAX_NAME_LEN        128U
#define KIRA_LDSO_MAX_PATH_LEN        512U
#define KIRA_LDSO_DEFAULT_SEARCH_PATH "/lib64:/usr/lib64"

/* ELF dynamic tags for bitmap-packed relative relocations (DT_RELR) */
#define KIRA_LDSO_DT_RELRSZ           35U
#define KIRA_LDSO_DT_RELR             36U
#define KIRA_LDSO_DT_RELRENT          37U

/* Status / error codes */
#define KIRA_LDSO_OK                   0
#define KIRA_LDSO_ERR_ARGS            -1
#define KIRA_LDSO_ERR_OVERFLOW        -2
#define KIRA_LDSO_ERR_NOT_FOUND       -3
#define KIRA_LDSO_ERR_TOO_MANY        -4
#define KIRA_LDSO_ERR_DUP_DSO         -5
#define KIRA_LDSO_ERR_CYCLE           -6
#define KIRA_LDSO_ERR_MISSING_DEP     -7
#define KIRA_LDSO_ERR_BAD_INDEX       -8

/* Symbol binding strength */
typedef enum {
    KIRA_LDSO_BIND_LOCAL  = 0,
    KIRA_LDSO_BIND_STRONG = 1,
    KIRA_LDSO_BIND_WEAK   = 2
} kira_ldso_sym_bind_t;

/* Origin tier where a shared object was located during path search */
typedef enum {
    KIRA_LDSO_SRC_NONE            = 0,
    KIRA_LDSO_SRC_DIRECT          = 1,
    KIRA_LDSO_SRC_RUNPATH         = 2,
    KIRA_LDSO_SRC_LD_LIBRARY_PATH = 3,
    KIRA_LDSO_SRC_DEFAULT         = 4
} kira_ldso_search_src_t;

/* Single directory entry in an expanded search path list */
typedef struct {
    char                   dir[KIRA_LDSO_MAX_PATH_LEN];
    kira_ldso_search_src_t source;
} kira_ldso_search_dir_t;

/* Ordered list of search directories (DT_RUNPATH -> LD_LIBRARY_PATH -> /lib64:/usr/lib64) */
typedef struct {
    kira_ldso_search_dir_t entries[KIRA_LDSO_MAX_SEARCH_DIRS];
    size_t                 count;
} kira_ldso_search_list_t;

/* Result of resolving a SONAME against the search path list */
typedef struct {
    char                   resolved_path[KIRA_LDSO_MAX_PATH_LEN];
    kira_ldso_search_src_t source;
    size_t                 dir_index;
} kira_ldso_path_result_t;

/* Result of auditing DT_RUNPATH / DT_RPATH entries for hijack risks */
typedef struct {
    bool safe;
    bool has_rpath;
    bool has_empty_segment;
    bool has_relative_path;
    bool has_untrusted_origin;
} kira_ldso_runpath_audit_t;

/* Callback used to check whether a candidate shared-library path exists */
typedef bool (*kira_ldso_probe_fn)(const char *candidate_path, void *ctx);

/* Exported symbol entry belonging to a loaded DSO */
typedef struct {
    char                 name[KIRA_LDSO_MAX_NAME_LEN];
    uint64_t             value;
    uint64_t             size;
    kira_ldso_sym_bind_t bind;
    bool                 is_defined;
} kira_ldso_symbol_t;

/* Loaded Dynamic Shared Object (DSO) node in the dependency graph */
typedef struct {
    char               soname[KIRA_LDSO_MAX_NAME_LEN];
    char               resolved_path[KIRA_LDSO_MAX_PATH_LEN];
    uint64_t           base_addr;
    bool               is_root;
    char               needed[KIRA_LDSO_MAX_NEEDED][KIRA_LDSO_MAX_NAME_LEN];
    size_t             needed_count;
    kira_ldso_symbol_t symbols[KIRA_LDSO_MAX_SYMBOLS];
    size_t             symbol_count;
} kira_ldso_dso_t;

/* Shared-object dependency graph */
typedef struct {
    kira_ldso_dso_t dsos[KIRA_LDSO_MAX_DSOS];
    size_t          dso_count;
    int             root_index;
} kira_ldso_graph_t;

/* Result of global ELF symbol resolution */
typedef struct {
    int                  dso_index;
    size_t               bfs_rank;
    char                 soname[KIRA_LDSO_MAX_NAME_LEN];
    char                 symbol_name[KIRA_LDSO_MAX_NAME_LEN];
    uint64_t             sym_value;
    uint64_t             resolved_addr;
    uint64_t             size;
    kira_ldso_sym_bind_t bind;
} kira_ldso_sym_result_t;

/*
 * Extract directory component from an executable or library path
 * (e.g., "/opt/kira/bin/app" -> "/opt/kira/bin", "app" -> ".").
 */
int kira_ldso_dirname(const char *path, char *out_buf, size_t out_cap);

/*
 * Expand $ORIGIN and ${ORIGIN} tokens inside `pattern` using `origin_dir`.
 * Tokens followed by identifier characters [A-Za-z0-9_] (e.g., $ORIGIN_FOO)
 * are preserved verbatim.
 */
int kira_ldso_expand_origin(const char *pattern,
                            const char *origin_dir,
                            char *out_buf,
                            size_t out_cap);

/*
 * Audit DT_RUNPATH and DT_RPATH strings for library-hijacking risks:
 *   - deprecated DT_RPATH presence
 *   - empty colon-delimited segments ("", leading ':', trailing ':', "::")
 *   - relative paths ('.', '..', non-'/' entries not rooted at $ORIGIN)
 *   - $ORIGIN / ${ORIGIN} usage under AT_SECURE (is_secure == true)
 */
int kira_ldso_audit_runpath(const char *dt_runpath,
                            const char *dt_rpath,
                            bool is_secure,
                            kira_ldso_runpath_audit_t *out);

/*
 * Build the ordered shared-library search directory list:
 *   1. DT_RUNPATH (with $ORIGIN / ${ORIGIN} expanded against origin_dir,
 *      except in AT_SECURE mode when origin_dir is NULL or non-absolute)
 *   2. LD_LIBRARY_PATH (omitted when is_secure == true)
 *   3. Default system paths (/lib64:/usr/lib64)
 */
int kira_ldso_build_search_paths(const char *dt_runpath,
                                 const char *ld_library_path,
                                 const char *origin_dir,
                                 bool is_secure,
                                 kira_ldso_search_list_t *out_list);

/*
 * Resolve `soname` using the search path order:
 *   DT_RUNPATH -> LD_LIBRARY_PATH -> /lib64:/usr/lib64.
 * If `soname` contains '/', it is probed directly (after $ORIGIN expansion).
 */
int kira_ldso_resolve_soname(const char *soname,
                             const char *dt_runpath,
                             const char *ld_library_path,
                             const char *origin_dir,
                             bool is_secure,
                             kira_ldso_probe_fn probe,
                             void *probe_ctx,
                             kira_ldso_path_result_t *out_res);

/* Initialize an empty DSO dependency graph. */
void kira_ldso_graph_init(kira_ldso_graph_t *graph);

/* Find a DSO index by SONAME, or -1 if not present. */
int kira_ldso_graph_find_dso(const kira_ldso_graph_t *graph, const char *soname);

/* Add a DSO node to the graph; returns KIRA_LDSO_ERR_DUP_DSO on duplicate SONAME. */
int kira_ldso_graph_add_dso(kira_ldso_graph_t *graph,
                            const char *soname,
                            const char *resolved_path,
                            uint64_t base_addr,
                            bool is_root,
                            int *out_index);

/* Append a DT_NEEDED dependency SONAME to an existing DSO node. */
int kira_ldso_graph_add_needed(kira_ldso_graph_t *graph,
                               int dso_idx,
                               const char *needed_soname);

/* Export a defined symbol (strong or weak) from a DSO node. */
int kira_ldso_graph_add_symbol(kira_ldso_graph_t *graph,
                               int dso_idx,
                               const char *name,
                               uint64_t value,
                               uint64_t size,
                               kira_ldso_sym_bind_t bind);

/*
 * Detect circular dependencies across the DSO graph using 3-color DFS.
 * Returns true if a cycle exists (optionally writing the cycle node indices),
 * false if the dependency graph is acyclic.
 */
bool kira_ldso_graph_detect_cycle(const kira_ldso_graph_t *graph,
                                  int *out_cycle_nodes,
                                  size_t max_cycle_nodes,
                                  size_t *out_cycle_len);

/*
 * Compute ELF global scope BFS load order starting from the root object
 * (followed by any remaining unvisited DSOs in registration order).
 */
int kira_ldso_graph_compute_bfs_order(const kira_ldso_graph_t *graph,
                                      int *out_order,
                                      size_t max_out,
                                      size_t *out_count);

/*
 * Compute topological DT_INIT_ARRAY initialization order:
 * dependencies strictly precede dependents (leaves first, root last).
 * Returns KIRA_LDSO_ERR_CYCLE on cycles or KIRA_LDSO_ERR_MISSING_DEP if
 * any DT_NEEDED target is not loaded in the graph.
 */
int kira_ldso_graph_compute_init_order(const kira_ldso_graph_t *graph,
                                       int *out_order,
                                       size_t max_out,
                                       size_t *out_count);

/*
 * Compute DT_FINI_ARRAY teardown order: exact reverse of DT_INIT_ARRAY order
 * (dependents torn down before their dependencies).
 */
int kira_ldso_graph_compute_fini_order(const kira_ldso_graph_t *graph,
                                       int *out_order,
                                       size_t max_out,
                                       size_t *out_count);

/*
 * Global ELF symbol lookup:
 * Walks DSOs in BFS load order, enforcing interposition (earliest match wins)
 * while preferring strong definitions over weak definitions across the entire
 * global scope.
 */
int kira_ldso_resolve_symbol(const kira_ldso_graph_t *graph,
                             const char *sym_name,
                             kira_ldso_sym_result_t *out_res);

/*
 * RTLD_NEXT-style symbol lookup starting strictly after `caller_dso_idx`
 * in BFS load order, still preferring strong definitions over weak definitions.
 */
int kira_ldso_resolve_symbol_next(const kira_ldso_graph_t *graph,
                                  int caller_dso_idx,
                                  const char *sym_name,
                                  kira_ldso_sym_result_t *out_res);

/* Callback invoked for each decoded DT_RELR relative relocation offset. */
typedef int (*kira_ldso_relr_emit_fn)(uint64_t reloc_offset, void *ctx);

/*
 * Validate DT_RELR / DT_RELRSZ / DT_RELRENT dynamic table metadata.
 * Returns KIRA_LDSO_OK if empty (relrsz == 0) or well-formed (relrent is 4 or 8,
 * relr_vaddr != 0, and relrsz is an exact multiple of relrent).
 */
int kira_ldso_validate_relr_dynamic(uint64_t dt_relr,
                                    uint64_t dt_relrsz,
                                    uint64_t dt_relrent);

/*
 * Decode an ELF DT_RELR bitmap-packed relative relocation table and invoke
 * `emit(offset, emit_ctx)` for each decoded relocation offset.
 * Enforces overflow-safe 64-bit cursor arithmetic and optional image_size bounds.
 */
int kira_ldso_decode_relr(const void *relr_table,
                          size_t relrsz,
                          size_t relrent,
                          uint64_t image_size,
                          kira_ldso_relr_emit_fn emit,
                          void *emit_ctx,
                          size_t *out_count);

/*
 * Decode an ELF DT_RELR table into a caller-supplied offset array.
 * Returns KIRA_LDSO_ERR_OVERFLOW if the decoded count exceeds max_out.
 */
int kira_ldso_decode_relr_offsets(const void *relr_table,
                                  size_t relrsz,
                                  size_t relrent,
                                  uint64_t image_size,
                                  uint64_t *out_offsets,
                                  size_t max_out,
                                  size_t *out_count);

/*
 * Apply DT_RELR relative relocations to a writable ELF image buffer by adding
 * `load_bias` to each decoded 32-bit or 64-bit slot in [0, image_size).
 */
int kira_ldso_apply_relr(uint8_t *image_buf,
                         size_t image_size,
                         uint64_t load_bias,
                         const void *relr_table,
                         size_t relrsz,
                         size_t relrent,
                         size_t *out_applied);

/* Human-readable string for a KIRA_LDSO_* status code. */
const char *kira_ldso_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_LDSO_H */
