#include "kira_semver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void test_semver_parse_and_format(void) {
    kira_semver_t v;
    char buf[KIRA_SEMVER_STR_MAX];

    /* Valid SemVer 2.0.0 strings */
    CHECK(kira_semver_parse("0.0.0", &v) == KIRA_SEMVER_OK, "parse 0.0.0");
    CHECK(v.major == 0U && v.minor == 0U && v.patch == 0U &&
          v.prerelease[0] == '\0' && v.build[0] == '\0', "0.0.0 fields");

    CHECK(kira_semver_parse("1.2.3", &v) == KIRA_SEMVER_OK, "parse 1.2.3");
    CHECK(v.major == 1U && v.minor == 2U && v.patch == 3U, "1.2.3 fields");
    CHECK(kira_semver_format(&v, buf, sizeof(buf)) == KIRA_SEMVER_OK &&
          strcmp(buf, "1.2.3") == 0, "format 1.2.3");

    CHECK(kira_semver_parse("1.2.0-rc.1+20261206.sha5114f85", &v) == KIRA_SEMVER_OK,
          "parse full prerelease+build");
    CHECK(v.major == 1U && v.minor == 2U && v.patch == 0U &&
          strcmp(v.prerelease, "rc.1") == 0 &&
          strcmp(v.build, "20261206.sha5114f85") == 0, "full fields");
    CHECK(kira_semver_format(&v, buf, sizeof(buf)) == KIRA_SEMVER_OK &&
          strcmp(buf, "1.2.0-rc.1+20261206.sha5114f85") == 0, "format roundtrip");

    /* Build metadata allows leading zeroes in numeric identifiers */
    CHECK(kira_semver_parse("1.0.0+001.20130313", &v) == KIRA_SEMVER_OK,
          "build metadata leading zero allowed");
    CHECK(strcmp(v.build, "001.20130313") == 0, "build metadata preserved");

    /* Alphanumeric prerelease identifier starting with 0 is valid */
    CHECK(kira_semver_parse("1.0.0-0a.0.beta-1", &v) == KIRA_SEMVER_OK,
          "alphanumeric prerelease with leading 0 valid");

    /* Max uint32 core components */
    CHECK(kira_semver_parse("4294967295.0.1", &v) == KIRA_SEMVER_OK,
          "UINT32_MAX major valid");
    CHECK(v.major == 4294967295U, "UINT32_MAX value");

    /* Invalid SemVer 2.0.0 strings */
    CHECK(kira_semver_parse("", &v) == KIRA_SEMVER_ERR_SYNTAX, "empty invalid");
    CHECK(kira_semver_parse("1", &v) == KIRA_SEMVER_ERR_SYNTAX, "major-only invalid");
    CHECK(kira_semver_parse("1.2", &v) == KIRA_SEMVER_ERR_SYNTAX, "major.minor invalid");
    CHECK(kira_semver_parse("1.2.3.4", &v) == KIRA_SEMVER_ERR_SYNTAX, "4-part invalid");
    CHECK(kira_semver_parse("v1.2.3", &v) == KIRA_SEMVER_ERR_SYNTAX, "leading v invalid");
    CHECK(kira_semver_parse("01.2.3", &v) == KIRA_SEMVER_ERR_SYNTAX, "leading zero major");
    CHECK(kira_semver_parse("1.02.3", &v) == KIRA_SEMVER_ERR_SYNTAX, "leading zero minor");
    CHECK(kira_semver_parse("1.2.03", &v) == KIRA_SEMVER_ERR_SYNTAX, "leading zero patch");
    CHECK(kira_semver_parse("1.2.3-", &v) == KIRA_SEMVER_ERR_SYNTAX, "empty prerelease");
    CHECK(kira_semver_parse("1.2.3+", &v) == KIRA_SEMVER_ERR_SYNTAX, "empty build");
    CHECK(kira_semver_parse("1.2.3-01", &v) == KIRA_SEMVER_ERR_SYNTAX,
          "leading zero numeric prerelease rejected");
    CHECK(kira_semver_parse("1.2.3-alpha..1", &v) == KIRA_SEMVER_ERR_SYNTAX,
          "empty prerelease segment rejected");
    CHECK(kira_semver_parse("1.2.3+build..1", &v) == KIRA_SEMVER_ERR_SYNTAX,
          "empty build segment rejected");
    CHECK(kira_semver_parse("1.2.3-alpha_1", &v) == KIRA_SEMVER_ERR_SYNTAX,
          "underscore in prerelease rejected");
    CHECK(kira_semver_parse("4294967296.0.0", &v) == KIRA_SEMVER_ERR_OVERFLOW,
          "uint32 overflow rejected");
    CHECK(kira_semver_parse(NULL, &v) == KIRA_SEMVER_ERR_ARGS, "NULL str rejected");
    CHECK(kira_semver_format(&v, buf, 2U) == KIRA_SEMVER_ERR_BUF_SMALL,
          "small format buffer rejected");
}

static void test_semver_precedence(void) {
    /* Official SemVer 2.0.0 section 11 precedence chain */
    const char *chain[] = {
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0-0",
        "1.1.0-alpha",
        "1.1.0",
        "2.0.0-1",
        "2.0.0-2",
        "2.0.0-10",
        "2.0.0"
    };
    size_t n = sizeof(chain) / sizeof(chain[0]);

    for (size_t i = 0U; i < n; i++) {
        kira_semver_t vi;
        CHECK(kira_semver_parse(chain[i], &vi) == KIRA_SEMVER_OK, "chain parse i");
        CHECK(kira_semver_compare(&vi, &vi) == 0, "reflexive compare == 0");
        for (size_t j = i + 1U; j < n; j++) {
            kira_semver_t vj;
            CHECK(kira_semver_parse(chain[j], &vj) == KIRA_SEMVER_OK, "chain parse j");
            CHECK(kira_semver_compare(&vi, &vj) < 0, "strict ascending precedence");
            CHECK(kira_semver_compare(&vj, &vi) > 0, "strict descending antisymmetry");
        }
    }

    /* Build metadata ignored for precedence, respected for exact equality */
    kira_semver_t a, b;
    CHECK(kira_semver_parse("1.2.3+build.1", &a) == KIRA_SEMVER_OK, "parse build.1");
    CHECK(kira_semver_parse("1.2.3+build.2", &b) == KIRA_SEMVER_OK, "parse build.2");
    CHECK(kira_semver_compare(&a, &b) == 0, "build metadata ignored in compare");
    CHECK(!kira_semver_equals_exact(&a, &b), "equals_exact distinguishes build");
    CHECK(kira_semver_equals_exact(&a, &a), "equals_exact true for identical");
}

static void check_satisfies(const char *ver, const char *con, bool expected,
                            const char *msg) {
    bool matches = !expected;
    int rc = kira_semver_satisfies(ver, con, &matches);
    CHECK(rc == KIRA_SEMVER_OK && matches == expected, msg);
}

static void test_constraints(void) {
    /* Exact (=), >=, <, <=, >, !=, * */
    check_satisfies("1.2.3", "=1.2.3", true, "= exact match");
    check_satisfies("1.2.3+meta", "=1.2.3", true, "= ignores build metadata");
    check_satisfies("1.2.4", "=1.2.3", false, "= mismatch");
    check_satisfies("1.2.3", "1.2.3", true, "bare version == =");
    check_satisfies("1.2.4", "!=1.2.3", true, "!= match");
    check_satisfies("1.2.3", "!=1.2.3", false, "!= mismatch");

    check_satisfies("1.2.3", ">=1.2.3", true, ">= equal");
    check_satisfies("2.0.0", ">=1.2.3", true, ">= greater");
    check_satisfies("1.2.2", ">=1.2.3", false, ">= less");
    check_satisfies("1.2.3-rc.1", ">=1.2.3", false, ">= prerelease lower");

    check_satisfies("1.9.9", "<2.0.0", true, "< lower");
    check_satisfies("2.0.0", "<2.0.0", false, "< equal false");
    check_satisfies("2.0.0-alpha", "<2.0.0", true, "< prerelease of 2.0.0");

    check_satisfies("1.2.3", "*", true, "* wildcard matches");

    /* Caret (^) */
    check_satisfies("1.2.3", "^1.2.3", true, "^1.2.3 lower bound");
    check_satisfies("1.9.0", "^1.2.3", true, "^1.2.3 minor bump");
    check_satisfies("1.2.2", "^1.2.3", false, "^1.2.3 below lower bound");
    check_satisfies("2.0.0", "^1.2.3", false, "^1.2.3 excludes 2.0.0");
    check_satisfies("2.0.0-alpha.1", "^1.2.3", false, "^1.2.3 excludes 2.0.0-alpha");

    check_satisfies("0.2.3", "^0.2.3", true, "^0.2.3 exact");
    check_satisfies("0.2.9", "^0.2.3", true, "^0.2.3 patch bump");
    check_satisfies("0.3.0", "^0.2.3", false, "^0.2.3 excludes 0.3.0");
    check_satisfies("0.3.0-rc.1", "^0.2.3", false, "^0.2.3 excludes 0.3.0-rc.1");

    check_satisfies("0.0.3", "^0.0.3", true, "^0.0.3 exact");
    check_satisfies("0.0.4", "^0.0.3", false, "^0.0.3 excludes 0.0.4");
    check_satisfies("0.0.2", "^0.0.3", false, "^0.0.3 excludes 0.0.2");

    /* Tilde (~) */
    check_satisfies("1.2.3", "~1.2.3", true, "~1.2.3 exact");
    check_satisfies("1.2.99", "~1.2.3", true, "~1.2.3 patch bump");
    check_satisfies("1.2.2", "~1.2.3", false, "~1.2.3 below");
    check_satisfies("1.3.0", "~1.2.3", false, "~1.2.3 excludes 1.3.0");
    check_satisfies("1.3.0-alpha", "~1.2.3", false, "~1.2.3 excludes 1.3.0-alpha");
    check_satisfies("0.2.5", "~0.2.3", true, "~0.2.3 patch bump");
    check_satisfies("0.3.0", "~0.2.3", false, "~0.2.3 excludes 0.3.0");

    /* Compound AND ranges */
    check_satisfies("1.5.0", ">=1.2.0 <2.0.0", true, "space-separated range match");
    check_satisfies("2.0.0", ">=1.2.0 <2.0.0", false, "space-separated range upper fail");
    check_satisfies("1.1.9", ">=1.2.0, <2.0.0", false, "comma-separated range lower fail");
    check_satisfies("1.4.0", ">=1.2.0, <2.0.0, !=1.4.0", false, "compound with != fail");
    check_satisfies("1.4.1", ">=1.2.0, <2.0.0, !=1.4.0", true, "compound with != pass");

    /* Invalid constraint syntax */
    kira_semver_constraint_t c;
    CHECK(kira_semver_constraint_parse("", &c) == KIRA_SEMVER_ERR_SYNTAX, "empty constraint");
    CHECK(kira_semver_constraint_parse(">=1.2.0,", &c) == KIRA_SEMVER_ERR_SYNTAX,
          "trailing comma rejected");
    CHECK(kira_semver_constraint_parse("?1.2.3", &c) == KIRA_SEMVER_ERR_SYNTAX,
          "unknown operator rejected");
    CHECK(kira_semver_constraint_parse("^1.2", &c) == KIRA_SEMVER_ERR_SYNTAX,
          "malformed version in constraint rejected");
}

static void test_topological_sort_deterministic(void) {
    /* Build a diamond + multi-root KiraOS package graph in scrambled order */
    kira_pkg_graph_t g;
    kira_pkg_graph_init(&g);

    CHECK(kira_pkg_add(&g, "kira-shell", "1.2.0") == KIRA_SEMVER_OK, "add kira-shell");
    CHECK(kira_pkg_add(&g, "kira-ui", "1.2.0") == KIRA_SEMVER_OK, "add kira-ui");
    CHECK(kira_pkg_add(&g, "kira-net", "1.1.4") == KIRA_SEMVER_OK, "add kira-net");
    CHECK(kira_pkg_add(&g, "kira-libc", "1.0.5") == KIRA_SEMVER_OK, "add kira-libc");
    CHECK(kira_pkg_add(&g, "kira-crypto", "0.9.2") == KIRA_SEMVER_OK, "add kira-crypto");
    CHECK(kira_pkg_add(&g, "kira-kernel", "1.2.0") == KIRA_SEMVER_OK, "add kira-kernel");

    /* Duplicate package rejected */
    CHECK(kira_pkg_add(&g, "kira-libc", "1.0.6") == KIRA_SEMVER_ERR_DUPLICATE,
          "duplicate package rejected");

    /* Dependencies:
     * kira-shell  -> kira-ui (^1.2.0), kira-net (~1.1.0)
     * kira-ui     -> kira-libc (>=1.0.0 <2.0.0)
     * kira-net    -> kira-libc (^1.0.0), kira-crypto (^0.9.0)
     * kira-crypto -> kira-libc (=1.0.5)
     * kira-libc   -> kira-kernel (>=1.2.0)
     */
    CHECK(kira_pkg_add_dep(&g, "kira-shell", "kira-ui", "^1.2.0") == KIRA_SEMVER_OK, "dep1");
    CHECK(kira_pkg_add_dep(&g, "kira-shell", "kira-net", "~1.1.0") == KIRA_SEMVER_OK, "dep2");
    CHECK(kira_pkg_add_dep(&g, "kira-ui", "kira-libc", ">=1.0.0 <2.0.0") == KIRA_SEMVER_OK, "dep3");
    CHECK(kira_pkg_add_dep(&g, "kira-net", "kira-libc", "^1.0.0") == KIRA_SEMVER_OK, "dep4");
    CHECK(kira_pkg_add_dep(&g, "kira-net", "kira-crypto", "^0.9.0") == KIRA_SEMVER_OK, "dep5");
    CHECK(kira_pkg_add_dep(&g, "kira-crypto", "kira-libc", "=1.0.5") == KIRA_SEMVER_OK, "dep6");
    CHECK(kira_pkg_add_dep(&g, "kira-libc", "kira-kernel", ">=1.2.0") == KIRA_SEMVER_OK, "dep7");

    kira_pkg_plan_t plan;
    CHECK(kira_pkg_resolve(&g, &plan) == KIRA_SEMVER_OK, "resolve valid DAG");
    CHECK(plan.count == 6U, "all 6 packages scheduled");

    /* Deterministic expected order with lexicographical tie-breaking:
     * 0: kira-kernel (only root)
     * 1: kira-libc   (unlocked)
     * 2: kira-crypto (ready: kira-crypto, kira-ui -> kira-crypto < kira-ui)
     * 3: kira-net    (ready: kira-net, kira-ui -> kira-net < kira-ui)
     * 4: kira-ui     (ready: kira-ui)
     * 5: kira-shell  (unlocked)
     */
    CHECK(strcmp(plan.order_names[0], "kira-kernel") == 0, "order[0] kira-kernel");
    CHECK(strcmp(plan.order_names[1], "kira-libc") == 0, "order[1] kira-libc");
    CHECK(strcmp(plan.order_names[2], "kira-crypto") == 0, "order[2] kira-crypto");
    CHECK(strcmp(plan.order_names[3], "kira-net") == 0, "order[3] kira-net");
    CHECK(strcmp(plan.order_names[4], "kira-ui") == 0, "order[4] kira-ui");
    CHECK(strcmp(plan.order_names[5], "kira-shell") == 0, "order[5] kira-shell");

    /* Partial target resolution: kira-net only needs kernel, libc, crypto, net */
    kira_pkg_plan_t sub_plan;
    CHECK(kira_pkg_resolve_for(&g, "kira-net", &sub_plan) == KIRA_SEMVER_OK,
          "resolve_for kira-net");
    CHECK(sub_plan.count == 4U, "kira-net closure has 4 packages");
    CHECK(strcmp(sub_plan.order_names[0], "kira-kernel") == 0 &&
          strcmp(sub_plan.order_names[1], "kira-libc") == 0 &&
          strcmp(sub_plan.order_names[2], "kira-crypto") == 0 &&
          strcmp(sub_plan.order_names[3], "kira-net") == 0,
          "kira-net transitive order exact");
}

static void test_cycle_detection_and_errors(void) {
    /* 1. 3-node cycle registered in two different orders must yield identical cycle */
    kira_pkg_graph_t g1, g2;
    kira_pkg_graph_init(&g1);
    kira_pkg_graph_init(&g2);

    /* Order 1: alpha, beta, gamma + independent pkg zeta */
    kira_pkg_add(&g1, "zeta", "1.0.0");
    kira_pkg_add(&g1, "gamma", "1.0.0");
    kira_pkg_add(&g1, "alpha", "1.0.0");
    kira_pkg_add(&g1, "beta", "1.0.0");
    kira_pkg_add_dep(&g1, "alpha", "beta", "^1.0.0");
    kira_pkg_add_dep(&g1, "beta", "gamma", "^1.0.0");
    kira_pkg_add_dep(&g1, "gamma", "alpha", "^1.0.0");

    /* Order 2: reversed registration order */
    kira_pkg_add(&g2, "beta", "1.0.0");
    kira_pkg_add(&g2, "alpha", "1.0.0");
    kira_pkg_add(&g2, "gamma", "1.0.0");
    kira_pkg_add(&g2, "zeta", "1.0.0");
    kira_pkg_add_dep(&g2, "gamma", "alpha", "^1.0.0");
    kira_pkg_add_dep(&g2, "beta", "gamma", "^1.0.0");
    kira_pkg_add_dep(&g2, "alpha", "beta", "^1.0.0");

    kira_pkg_plan_t p1, p2;
    CHECK(kira_pkg_resolve(&g1, &p1) == KIRA_SEMVER_ERR_CYCLE, "g1 detects cycle");
    CHECK(kira_pkg_resolve(&g2, &p2) == KIRA_SEMVER_ERR_CYCLE, "g2 detects cycle");
    CHECK(p1.cycle_len == 4U && p2.cycle_len == 4U, "cycle length is 4 (a->b->c->a)");
    CHECK(strcmp(p1.cycle[0], "alpha") == 0 &&
          strcmp(p1.cycle[1], "beta") == 0 &&
          strcmp(p1.cycle[2], "gamma") == 0 &&
          strcmp(p1.cycle[3], "alpha") == 0, "canonical cycle alpha->beta->gamma->alpha");
    CHECK(strcmp(p1.cycle[0], p2.cycle[0]) == 0 &&
          strcmp(p1.cycle[1], p2.cycle[1]) == 0 &&
          strcmp(p1.cycle[2], p2.cycle[2]) == 0 &&
          strcmp(p1.cycle[3], p2.cycle[3]) == 0,
          "cycle detection is 100% deterministic across insertion orders");

    /* 2. Self-dependency cycle */
    kira_pkg_graph_t gself;
    kira_pkg_graph_init(&gself);
    kira_pkg_add(&gself, "selfpkg", "1.0.0");
    kira_pkg_add_dep(&gself, "selfpkg", "selfpkg", ">=1.0.0");
    kira_pkg_plan_t pself;
    CHECK(kira_pkg_resolve(&gself, &pself) == KIRA_SEMVER_ERR_CYCLE, "self-loop cycle");
    CHECK(pself.cycle_len == 2U &&
          strcmp(pself.cycle[0], "selfpkg") == 0 &&
          strcmp(pself.cycle[1], "selfpkg") == 0, "self-loop path exact");

    /* 3. Missing dependency */
    kira_pkg_graph_t gmiss;
    kira_pkg_graph_init(&gmiss);
    kira_pkg_add(&gmiss, "app", "1.0.0");
    kira_pkg_add_dep(&gmiss, "app", "ghost-lib", "^2.0.0");
    kira_pkg_plan_t pmiss;
    CHECK(kira_pkg_resolve(&gmiss, &pmiss) == KIRA_SEMVER_ERR_MISSING_DEP,
          "missing dep detected");
    CHECK(strcmp(pmiss.failed_pkg, "app") == 0 &&
          strcmp(pmiss.failed_dep, "ghost-lib") == 0, "missing dep diagnostics");

    /* 4. Version constraint conflict */
    kira_pkg_graph_t gconf;
    kira_pkg_graph_init(&gconf);
    kira_pkg_add(&gconf, "app", "1.0.0");
    kira_pkg_add(&gconf, "libfoo", "2.1.0");
    kira_pkg_add_dep(&gconf, "app", "libfoo", "^1.0.0");
    kira_pkg_plan_t pconf;
    CHECK(kira_pkg_resolve(&gconf, &pconf) == KIRA_SEMVER_ERR_CONFLICT,
          "version conflict detected");
    CHECK(strcmp(pconf.failed_pkg, "app") == 0 &&
          strcmp(pconf.failed_dep, "libfoo") == 0 &&
          strcmp(pconf.failed_constraint, "^1.0.0") == 0,
          "conflict diagnostics exact");

    /* 5. strerror sanity */
    CHECK(strcmp(kira_semver_strerror(KIRA_SEMVER_OK), "ok") == 0, "strerror OK");
    CHECK(strcmp(kira_semver_strerror(KIRA_SEMVER_ERR_CYCLE),
                 "dependency cycle detected") == 0, "strerror CYCLE");
}

int main(void) {
    test_semver_parse_and_format();
    test_semver_precedence();
    test_constraints();
    test_topological_sort_deterministic();
    test_cycle_detection_and_errors();

    printf("test_semver: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
