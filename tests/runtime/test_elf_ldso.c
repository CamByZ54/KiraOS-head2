#include "kira_elf_ldso.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *const *files;
    size_t count;
} mock_vfs_t;

static bool mock_vfs_probe(const char *candidate_path, void *ctx) {
    const mock_vfs_t *vfs = (const mock_vfs_t *)ctx;
    for (size_t i = 0; i < vfs->count; i++) {
        if (strcmp(candidate_path, vfs->files[i]) == 0) {
            return true;
        }
    }
    return false;
}

static size_t find_pos_in_order(const int *order, size_t count, int target) {
    for (size_t i = 0; i < count; i++) {
        if (order[i] == target) {
            return i;
        }
    }
    return count;
}

static void test_dirname_and_origin_expansion(void) {
    char buf[256];

    assert(kira_ldso_dirname("/opt/kira/bin/ksh", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "/opt/kira/bin") == 0);

    assert(kira_ldso_dirname("/init", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "/") == 0);

    assert(kira_ldso_dirname("ksh", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, ".") == 0);

    assert(kira_ldso_dirname("/opt/kira/bin/", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "/opt/kira") == 0);

    /* Basic $ORIGIN expansion */
    assert(kira_ldso_expand_origin("$ORIGIN/../lib", "/opt/kira/bin",
                                   buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "/opt/kira/bin/../lib") == 0);

    /* Mixed ${ORIGIN} and $ORIGIN with multiple tokens */
    assert(kira_ldso_expand_origin("${ORIGIN}/lib64:$ORIGIN/plugins",
                                   "/srv/app/bin", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "/srv/app/bin/lib64:/srv/app/bin/plugins") == 0);

    /* Non-matching identifier suffix $ORIGIN_EXTRA must be preserved verbatim */
    assert(kira_ldso_expand_origin("$ORIGIN_EXTRA/lib:${ORIGIN}/ok",
                                   "/app", buf, sizeof(buf)) == KIRA_LDSO_OK);
    assert(strcmp(buf, "$ORIGIN_EXTRA/lib:/app/ok") == 0);

    /* Overflow detection */
    char tiny[8];
    assert(kira_ldso_expand_origin("$ORIGIN/lib", "/opt/kira/bin",
                                   tiny, sizeof(tiny)) == KIRA_LDSO_ERR_OVERFLOW);
}

static void test_search_path_precedence(void) {
    static const char *const k_vfs_files[] = {
        "/opt/kira/lib/libfoo.so.1",
        "/custom/ldpath/libfoo.so.1",
        "/custom/ldpath/libbar.so.2",
        "/lib64/libbar.so.2",
        "/lib64/libc.so.6",
        "/usr/lib64/libm.so.6",
        "/opt/kira/bin/plugins/mod.so"
    };
    mock_vfs_t vfs = {
        .files = k_vfs_files,
        .count = sizeof(k_vfs_files) / sizeof(k_vfs_files[0])
    };

    const char *origin = "/opt/kira/bin";
    const char *runpath = "$ORIGIN/../lib:${ORIGIN}/private";
    const char *ld_path = "/custom/ldpath:/nonexistent";

    /* Verify built search list order: DT_RUNPATH -> LD_LIBRARY_PATH -> /lib64:/usr/lib64 */
    kira_ldso_search_list_t list;
    assert(kira_ldso_build_search_paths(runpath, ld_path, origin, false, &list) == KIRA_LDSO_OK);
    assert(list.count == 6U);
    assert(list.entries[0].source == KIRA_LDSO_SRC_RUNPATH);
    assert(strcmp(list.entries[0].dir, "/opt/kira/bin/../lib") == 0);
    assert(list.entries[1].source == KIRA_LDSO_SRC_RUNPATH);
    assert(strcmp(list.entries[1].dir, "/opt/kira/bin/private") == 0);
    assert(list.entries[2].source == KIRA_LDSO_SRC_LD_LIBRARY_PATH);
    assert(strcmp(list.entries[2].dir, "/custom/ldpath") == 0);
    assert(list.entries[3].source == KIRA_LDSO_SRC_LD_LIBRARY_PATH);
    assert(strcmp(list.entries[3].dir, "/nonexistent") == 0);
    assert(list.entries[4].source == KIRA_LDSO_SRC_DEFAULT);
    assert(strcmp(list.entries[4].dir, "/lib64") == 0);
    assert(list.entries[5].source == KIRA_LDSO_SRC_DEFAULT);
    assert(strcmp(list.entries[5].dir, "/usr/lib64") == 0);

    /* 1. DT_RUNPATH wins over LD_LIBRARY_PATH */
    kira_ldso_path_result_t res;
    assert(kira_ldso_resolve_soname("libfoo.so.1", "/opt/kira/lib", ld_path,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_RUNPATH);
    assert(strcmp(res.resolved_path, "/opt/kira/lib/libfoo.so.1") == 0);

    /* 2. LD_LIBRARY_PATH wins over /lib64 when absent from DT_RUNPATH */
    assert(kira_ldso_resolve_soname("libbar.so.2", "/opt/kira/lib", ld_path,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_LD_LIBRARY_PATH);
    assert(strcmp(res.resolved_path, "/custom/ldpath/libbar.so.2") == 0);

    /* 3. AT_SECURE ignores LD_LIBRARY_PATH and falls back to /lib64 */
    assert(kira_ldso_resolve_soname("libbar.so.2", "/opt/kira/lib", ld_path,
                                    origin, true, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_DEFAULT);
    assert(strcmp(res.resolved_path, "/lib64/libbar.so.2") == 0);

    /* 4. Default /lib64 then /usr/lib64 fallback */
    assert(kira_ldso_resolve_soname("libc.so.6", NULL, NULL,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_DEFAULT);
    assert(strcmp(res.resolved_path, "/lib64/libc.so.6") == 0);

    assert(kira_ldso_resolve_soname("libm.so.6", NULL, NULL,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_DEFAULT);
    assert(strcmp(res.resolved_path, "/usr/lib64/libm.so.6") == 0);

    /* 5. Direct path with '/' and $ORIGIN bypasses search list */
    assert(kira_ldso_resolve_soname("$ORIGIN/plugins/mod.so", NULL, NULL,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_OK);
    assert(res.source == KIRA_LDSO_SRC_DIRECT);
    assert(strcmp(res.resolved_path, "/opt/kira/bin/plugins/mod.so") == 0);

    /* 6. Missing library returns NOT_FOUND */
    assert(kira_ldso_resolve_soname("libghost.so.0", runpath, ld_path,
                                    origin, false, mock_vfs_probe, &vfs, &res) == KIRA_LDSO_ERR_NOT_FOUND);
}

static void test_runpath_hijack_audit_and_secure_origin(void) {
    kira_ldso_runpath_audit_t audit;

    /* Invalid args */
    assert(kira_ldso_audit_runpath("/usr/lib/kiraos", NULL, false, NULL) == KIRA_LDSO_ERR_ARGS);

    /* Clean absolute DT_RUNPATH */
    assert(kira_ldso_audit_runpath("/usr/lib/kiraos", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(audit.safe);
    assert(!audit.has_rpath);
    assert(!audit.has_empty_segment);
    assert(!audit.has_relative_path);
    assert(!audit.has_untrusted_origin);

    assert(kira_ldso_audit_runpath("/usr/lib/kiraos:/opt/kira/lib", NULL, true, &audit) == KIRA_LDSO_OK);
    assert(audit.safe);
    assert(!audit.has_rpath);
    assert(!audit.has_empty_segment);
    assert(!audit.has_relative_path);
    assert(!audit.has_untrusted_origin);

    /* Absent DT_RUNPATH and DT_RPATH is safe */
    assert(kira_ldso_audit_runpath(NULL, NULL, true, &audit) == KIRA_LDSO_OK);
    assert(audit.safe);

    /* Empty colon segments: "", leading ':', trailing ':', "::" -> CWD hijack */
    assert(kira_ldso_audit_runpath("", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_empty_segment);
    assert(!audit.has_rpath);

    assert(kira_ldso_audit_runpath(":/usr/lib/kiraos", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_empty_segment);
    assert(!audit.has_relative_path);

    assert(kira_ldso_audit_runpath("/usr/lib/kiraos:", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_empty_segment);

    assert(kira_ldso_audit_runpath("/usr/lib/kiraos::/opt/lib", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_empty_segment);

    /* Deprecated DT_RPATH */
    assert(kira_ldso_audit_runpath(NULL, "/usr/lib/kiraos", false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_rpath);
    assert(!audit.has_empty_segment);
    assert(!audit.has_relative_path);
    assert(!audit.has_untrusted_origin);

    /* Relative paths: '.', '..', non-'/' entries without $ORIGIN */
    assert(kira_ldso_audit_runpath(".", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_relative_path);

    assert(kira_ldso_audit_runpath("/usr/lib/kiraos:..", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_relative_path);

    assert(kira_ldso_audit_runpath("lib/private", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_relative_path);

    assert(kira_ldso_audit_runpath("$ORIGIN_EXTRA/lib", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_relative_path);
    assert(!audit.has_untrusted_origin);

    /* $ORIGIN is allowed when is_secure == false, flagged when is_secure == true */
    assert(kira_ldso_audit_runpath("$ORIGIN/../lib:${ORIGIN}/plugins", NULL, false, &audit) == KIRA_LDSO_OK);
    assert(audit.safe);
    assert(!audit.has_relative_path);
    assert(!audit.has_untrusted_origin);

    assert(kira_ldso_audit_runpath("$ORIGIN/../lib", NULL, true, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(!audit.has_relative_path);
    assert(audit.has_untrusted_origin);

    assert(kira_ldso_audit_runpath("${ORIGIN}/lib", NULL, true, &audit) == KIRA_LDSO_OK);
    assert(!audit.safe);
    assert(audit.has_untrusted_origin);

    /* AT_SECURE in kira_ldso_build_search_paths(): refuse $ORIGIN expansion if origin_dir is NULL or relative */
    kira_ldso_search_list_t list;
    assert(kira_ldso_build_search_paths("$ORIGIN/../lib", NULL, "relative/bin", true, &list) == KIRA_LDSO_OK);
    assert(list.count == 3U);
    assert(list.entries[0].source == KIRA_LDSO_SRC_RUNPATH);
    assert(strcmp(list.entries[0].dir, "$ORIGIN/../lib") == 0);

    assert(kira_ldso_build_search_paths("${ORIGIN}/lib", NULL, NULL, true, &list) == KIRA_LDSO_OK);
    assert(list.count == 3U);
    assert(strcmp(list.entries[0].dir, "${ORIGIN}/lib") == 0);

    assert(kira_ldso_build_search_paths("$ORIGIN/../lib", NULL, "/opt/kira/bin", true, &list) == KIRA_LDSO_OK);
    assert(list.count == 3U);
    assert(strcmp(list.entries[0].dir, "/opt/kira/bin/../lib") == 0);
}

static void test_diamond_dag_init_fini_and_bfs(void) {
    kira_ldso_graph_t *g = calloc(1, sizeof(*g));
    assert(g != NULL);
    kira_ldso_graph_init(g);

    int idx_app = -1, idx_ui = -1, idx_net = -1, idx_core = -1, idx_libc = -1;
    assert(kira_ldso_graph_add_dso(g, "app", "/bin/app", 0x400000ULL, true, &idx_app) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libui.so.1", "/lib64/libui.so.1", 0x7f0001000000ULL, false, &idx_ui) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libnet.so.1", "/lib64/libnet.so.1", 0x7f0002000000ULL, false, &idx_net) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libcore.so.1", "/lib64/libcore.so.1", 0x7f0003000000ULL, false, &idx_core) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libc.so.6", "/lib64/libc.so.6", 0x7f0004000000ULL, false, &idx_libc) == KIRA_LDSO_OK);

    /* Duplicate SONAME must fail */
    assert(kira_ldso_graph_add_dso(g, "libc.so.6", "/usr/lib64/libc.so.6", 0, false, NULL) == KIRA_LDSO_ERR_DUP_DSO);

    /* Diamond: app -> {libui, libnet}, libui -> libcore, libnet -> libcore, libcore -> libc */
    assert(kira_ldso_graph_add_needed(g, idx_app, "libui.so.1") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_app, "libnet.so.1") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_ui, "libcore.so.1") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_net, "libcore.so.1") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_core, "libc.so.6") == KIRA_LDSO_OK);

    /* Diamond is acyclic */
    size_t cycle_len = 99;
    assert(!kira_ldso_graph_detect_cycle(g, NULL, 0, &cycle_len));
    assert(cycle_len == 0U);

    /* BFS load order: app, libui, libnet, libcore, libc */
    int bfs[16];
    size_t bfs_n = 0;
    assert(kira_ldso_graph_compute_bfs_order(g, bfs, 16, &bfs_n) == KIRA_LDSO_OK);
    assert(bfs_n == 5U);
    assert(bfs[0] == idx_app);
    assert(bfs[1] == idx_ui);
    assert(bfs[2] == idx_net);
    assert(bfs[3] == idx_core);
    assert(bfs[4] == idx_libc);

    /* DT_INIT_ARRAY topological order: dependencies strictly before dependents */
    int init_ord[16];
    size_t init_n = 0;
    assert(kira_ldso_graph_compute_init_order(g, init_ord, 16, &init_n) == KIRA_LDSO_OK);
    assert(init_n == 5U);
    assert(find_pos_in_order(init_ord, init_n, idx_libc) < find_pos_in_order(init_ord, init_n, idx_core));
    assert(find_pos_in_order(init_ord, init_n, idx_core) < find_pos_in_order(init_ord, init_n, idx_ui));
    assert(find_pos_in_order(init_ord, init_n, idx_core) < find_pos_in_order(init_ord, init_n, idx_net));
    assert(find_pos_in_order(init_ord, init_n, idx_ui) < find_pos_in_order(init_ord, init_n, idx_app));
    assert(find_pos_in_order(init_ord, init_n, idx_net) < find_pos_in_order(init_ord, init_n, idx_app));
    assert(init_ord[0] == idx_libc);
    assert(init_ord[init_n - 1U] == idx_app);

    /* DT_FINI_ARRAY teardown order: exact reverse of DT_INIT_ARRAY */
    int fini_ord[16];
    size_t fini_n = 0;
    assert(kira_ldso_graph_compute_fini_order(g, fini_ord, 16, &fini_n) == KIRA_LDSO_OK);
    assert(fini_n == init_n);
    for (size_t i = 0; i < init_n; i++) {
        assert(fini_ord[i] == init_ord[init_n - 1U - i]);
    }
    assert(fini_ord[0] == idx_app);
    assert(fini_ord[fini_n - 1U] == idx_libc);
    free(g);
}

static void test_cycle_and_missing_dep_detection(void) {
    /* 3-node cycle: app -> libA -> libB -> libC -> libA */
    kira_ldso_graph_t *g = calloc(1, sizeof(*g));
    assert(g != NULL);
    kira_ldso_graph_init(g);

    int idx_app = -1, idx_a = -1, idx_b = -1, idx_c = -1;
    assert(kira_ldso_graph_add_dso(g, "app", "/bin/app", 0x400000ULL, true, &idx_app) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libA.so", "/lib64/libA.so", 0x1000000ULL, false, &idx_a) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libB.so", "/lib64/libB.so", 0x2000000ULL, false, &idx_b) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libC.so", "/lib64/libC.so", 0x3000000ULL, false, &idx_c) == KIRA_LDSO_OK);

    assert(kira_ldso_graph_add_needed(g, idx_app, "libA.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_a, "libB.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_b, "libC.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_c, "libA.so") == KIRA_LDSO_OK);

    int cycle_nodes[8];
    size_t cycle_len = 0;
    assert(kira_ldso_graph_detect_cycle(g, cycle_nodes, 8, &cycle_len));
    assert(cycle_len == 3U);
    assert(cycle_nodes[0] == idx_a);
    assert(cycle_nodes[1] == idx_b);
    assert(cycle_nodes[2] == idx_c);

    int ord[8];
    size_t ord_n = 0;
    assert(kira_ldso_graph_compute_init_order(g, ord, 8, &ord_n) == KIRA_LDSO_ERR_CYCLE);
    assert(kira_ldso_graph_compute_fini_order(g, ord, 8, &ord_n) == KIRA_LDSO_ERR_CYCLE);
    free(g);

    /* Self-cycle: libself -> libself */
    kira_ldso_graph_t *g_self = calloc(1, sizeof(*g_self));
    assert(g_self != NULL);
    kira_ldso_graph_init(g_self);
    int idx_self = -1;
    assert(kira_ldso_graph_add_dso(g_self, "libself.so", "/lib64/libself.so", 0x1000ULL, true, &idx_self) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g_self, idx_self, "libself.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_detect_cycle(g_self, cycle_nodes, 8, &cycle_len));
    assert(cycle_len == 1U && cycle_nodes[0] == idx_self);
    assert(kira_ldso_graph_compute_init_order(g_self, ord, 8, &ord_n) == KIRA_LDSO_ERR_CYCLE);
    free(g_self);

    /* Missing dependency error */
    kira_ldso_graph_t *g_miss = calloc(1, sizeof(*g_miss));
    assert(g_miss != NULL);
    kira_ldso_graph_init(g_miss);
    int idx_m = -1;
    assert(kira_ldso_graph_add_dso(g_miss, "app", "/bin/app", 0x400000ULL, true, &idx_m) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g_miss, idx_m, "libmissing.so.1") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_compute_init_order(g_miss, ord, 8, &ord_n) == KIRA_LDSO_ERR_MISSING_DEP);
    free(g_miss);
}

static void test_symbol_interposition_and_strong_weak(void) {
    /*
     * Graph topology:
     *   app (BFS 0) -> libA.so (BFS 1), libB.so (BFS 2)
     *   libA.so -> libC.so (BFS 3)
     *   libB.so -> libc.so.6 (BFS 4)
     */
    kira_ldso_graph_t *g = calloc(1, sizeof(*g));
    assert(g != NULL);
    kira_ldso_graph_init(g);

    int idx_app = -1, idx_a = -1, idx_b = -1, idx_c = -1, idx_libc = -1;
    assert(kira_ldso_graph_add_dso(g, "app", "/bin/app", 0x400000ULL, true, &idx_app) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libA.so", "/lib64/libA.so", 0x7f0001000000ULL, false, &idx_a) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libB.so", "/lib64/libB.so", 0x7f0002000000ULL, false, &idx_b) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libC.so", "/lib64/libC.so", 0x7f0003000000ULL, false, &idx_c) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_dso(g, "libc.so.6", "/lib64/libc.so.6", 0x7f0004000000ULL, false, &idx_libc) == KIRA_LDSO_OK);

    assert(kira_ldso_graph_add_needed(g, idx_app, "libA.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_app, "libB.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_a, "libC.so") == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_needed(g, idx_b, "libc.so.6") == KIRA_LDSO_OK);

    /* 1. Strong interposition: app (BFS 0) interposes libc.so.6 (BFS 4) for malloc */
    assert(kira_ldso_graph_add_symbol(g, idx_app, "malloc", 0x1200ULL, 64, KIRA_LDSO_BIND_STRONG) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_symbol(g, idx_libc, "malloc", 0x8800ULL, 128, KIRA_LDSO_BIND_STRONG) == KIRA_LDSO_OK);

    /* 2. BFS order beats DFS order: libB (BFS 2) beats libC (BFS 3) even though libC is under libA */
    assert(kira_ldso_graph_add_symbol(g, idx_b, "bfs_sym", 0x200ULL, 32, KIRA_LDSO_BIND_STRONG) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_symbol(g, idx_c, "bfs_sym", 0x300ULL, 32, KIRA_LDSO_BIND_STRONG) == KIRA_LDSO_OK);

    /* 3. Strong beats weak even when weak is earlier in BFS order */
    assert(kira_ldso_graph_add_symbol(g, idx_app, "hook_fn", 0x100ULL, 16, KIRA_LDSO_BIND_WEAK) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_symbol(g, idx_a, "hook_fn", 0x200ULL, 16, KIRA_LDSO_BIND_WEAK) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_symbol(g, idx_c, "hook_fn", 0x450ULL, 48, KIRA_LDSO_BIND_STRONG) == KIRA_LDSO_OK);

    /* 4. Weak vs weak: earliest weak in BFS order wins */
    assert(kira_ldso_graph_add_symbol(g, idx_a, "weak_only", 0x500ULL, 24, KIRA_LDSO_BIND_WEAK) == KIRA_LDSO_OK);
    assert(kira_ldso_graph_add_symbol(g, idx_libc, "weak_only", 0x900ULL, 24, KIRA_LDSO_BIND_WEAK) == KIRA_LDSO_OK);

    /* 5. Local symbol must not be visible in global lookup */
    assert(kira_ldso_graph_add_symbol(g, idx_app, "internal_helper", 0x600ULL, 16, KIRA_LDSO_BIND_LOCAL) == KIRA_LDSO_OK);

    kira_ldso_sym_result_t res;

    /* Check strong interposition */
    assert(kira_ldso_resolve_symbol(g, "malloc", &res) == KIRA_LDSO_OK);
    assert(res.dso_index == idx_app);
    assert(res.bfs_rank == 0U);
    assert(res.bind == KIRA_LDSO_BIND_STRONG);
    assert(res.resolved_addr == 0x401200ULL);

    /* Check RTLD_NEXT from app finds libc.so.6's malloc */
    assert(kira_ldso_resolve_symbol_next(g, idx_app, "malloc", &res) == KIRA_LDSO_OK);
    assert(res.dso_index == idx_libc);
    assert(res.bfs_rank == 4U);
    assert(res.resolved_addr == 0x7f0004008800ULL);

    /* Check BFS precedence over DFS (libB at BFS 2 beats libC at BFS 3) */
    assert(kira_ldso_resolve_symbol(g, "bfs_sym", &res) == KIRA_LDSO_OK);
    assert(res.dso_index == idx_b);
    assert(res.bfs_rank == 2U);
    assert(res.resolved_addr == 0x7f0002000200ULL);

    /* Check strong overrides earlier weak */
    assert(kira_ldso_resolve_symbol(g, "hook_fn", &res) == KIRA_LDSO_OK);
    assert(res.dso_index == idx_c);
    assert(res.bfs_rank == 3U);
    assert(res.bind == KIRA_LDSO_BIND_STRONG);
    assert(res.resolved_addr == 0x7f0003000450ULL);

    /* Check earliest weak wins when no strong exists */
    assert(kira_ldso_resolve_symbol(g, "weak_only", &res) == KIRA_LDSO_OK);
    assert(res.dso_index == idx_a);
    assert(res.bfs_rank == 1U);
    assert(res.bind == KIRA_LDSO_BIND_WEAK);
    assert(res.resolved_addr == 0x7f0001000500ULL);

    /* Check local and undefined symbols are not found */
    assert(kira_ldso_resolve_symbol(g, "internal_helper", &res) == KIRA_LDSO_ERR_NOT_FOUND);
    assert(kira_ldso_resolve_symbol(g, "no_such_symbol", &res) == KIRA_LDSO_ERR_NOT_FOUND);

    /* Check strerror coverage */
    assert(strcmp(kira_ldso_strerror(KIRA_LDSO_OK), "ok") == 0);
    assert(strcmp(kira_ldso_strerror(KIRA_LDSO_ERR_CYCLE), "circular dependency detected") == 0);
    free(g);
}

int main(void) {
    test_dirname_and_origin_expansion();
    test_search_path_precedence();
    test_runpath_hijack_audit_and_secure_origin();
    test_diamond_dag_init_fini_and_bfs();
    test_cycle_and_missing_dep_detection();
    test_symbol_interposition_and_strong_weak();

    printf("PASS: test_elf_ldso (6/6 suites: $ORIGIN, search-path precedence, DT_RUNPATH/DT_RPATH hijack audit & AT_SECURE $ORIGIN, SONAME DAG init/fini, cycle detection, BFS strong/weak interposition)\n");
    return 0;
}
