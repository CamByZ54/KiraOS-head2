#include "kira_search.h"

#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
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

/* ------------------------------------------------------------------------- */
/* 1. Lifecycle, CRUD, and error handling                                    */
/* ------------------------------------------------------------------------- */

static void test_lifecycle_and_crud(void) {
    kira_search_index_t idx;
    CHECK(kira_search_init(NULL, 16U) == KIRA_SEARCH_ERR_ARGS, "init NULL");
    CHECK(kira_search_init(&idx, 2U) == KIRA_SEARCH_OK, "init small capacity");
    CHECK(kira_search_count(&idx) == 0U, "initial count is 0");

    /* Invalid adds */
    CHECK(kira_search_add(NULL, "a", KIRA_SEARCH_KIND_APP, "App", NULL, NULL, 0U) ==
              KIRA_SEARCH_ERR_ARGS,
          "add NULL index");
    CHECK(kira_search_add(&idx, "", KIRA_SEARCH_KIND_APP, "App", NULL, NULL, 0U) ==
              KIRA_SEARCH_ERR_ARGS,
          "add empty id");
    CHECK(kira_search_add(&idx, "a", KIRA_SEARCH_KIND_APP, "", NULL, NULL, 0U) ==
              KIRA_SEARCH_ERR_ARGS,
          "add empty title");
    CHECK(kira_search_add(&idx, "a", (kira_search_kind_t)99, "App", NULL, NULL, 0U) ==
              KIRA_SEARCH_ERR_ARGS,
          "add invalid kind");

    /* Add heterogeneous items & force dynamic growth beyond initial cap=2 */
    CHECK(kira_search_add(&idx, "app:term", KIRA_SEARCH_KIND_APP, "Terminal",
                          "/usr/bin/kira-terminal", "shell bash console cli", 5U) ==
              KIRA_SEARCH_OK,
          "add APP");
    CHECK(kira_search_add(&idx, "file:notes", KIRA_SEARCH_KIND_FILE, "Roadmap Notes",
                          "/home/kira/docs/roadmap_2026.md", "markdown plan", 2U) ==
              KIRA_SEARCH_OK,
          "add FILE");
    CHECK(kira_search_add(&idx, "set:wifi", KIRA_SEARCH_KIND_SETTING, "Wi-Fi & Network",
                          "kira://settings/network", "internet wireless ssid", 3U) ==
              KIRA_SEARCH_OK,
          "add SETTING (triggers grow)");
    CHECK(kira_search_add(&idx, "cmd:lock", KIRA_SEARCH_KIND_COMMAND, "Lock Screen",
                          "kira-compositor --lock", "sleep security screen", 1U) ==
              KIRA_SEARCH_OK,
          "add COMMAND");

    CHECK(kira_search_count(&idx) == 4U, "count is 4");
    CHECK(kira_search_count_kind(&idx, KIRA_SEARCH_KIND_APP) == 1U, "1 APP");
    CHECK(kira_search_count_kind(&idx, KIRA_SEARCH_KIND_FILE) == 1U, "1 FILE");
    CHECK(kira_search_count_kind(&idx, KIRA_SEARCH_KIND_SETTING) == 1U, "1 SETTING");
    CHECK(kira_search_count_kind(&idx, KIRA_SEARCH_KIND_COMMAND) == 1U, "1 COMMAND");

    /* Duplicate add rejected, upsert succeeds */
    CHECK(kira_search_add(&idx, "app:term", KIRA_SEARCH_KIND_APP, "Terminal 2",
                          NULL, NULL, 0U) == KIRA_SEARCH_ERR_EXISTS,
          "duplicate add rejected");
    CHECK(kira_search_upsert(&idx, "app:term", KIRA_SEARCH_KIND_APP, "Kira Terminal",
                             "/usr/bin/kira-terminal", "shell bash tty", 8U) ==
              KIRA_SEARCH_OK,
          "upsert updates existing item");

    const kira_search_item_t *it = kira_search_get(&idx, "app:term");
    CHECK(it != NULL && strcmp(it->title, "Kira Terminal") == 0 && it->frequency == 8U,
          "get reflects upserted values");

    /* Remove */
    CHECK(kira_search_remove(&idx, "missing") == KIRA_SEARCH_ERR_NOT_FOUND,
          "remove missing");
    CHECK(kira_search_remove(&idx, "file:notes") == KIRA_SEARCH_OK,
          "remove existing");
    CHECK(kira_search_count(&idx) == 3U, "count after remove is 3");
    CHECK(kira_search_get(&idx, "file:notes") == NULL, "removed item not found");

    /* Clear & free */
    kira_search_clear(&idx);
    CHECK(kira_search_count(&idx) == 0U, "count after clear is 0");
    kira_search_free(&idx);
    CHECK(idx.items == NULL && idx.capacity == 0U, "freed cleanly");
}

/* ------------------------------------------------------------------------- */
/* 2. Ranking hierarchy: Exact > Prefix > Word Prefix > Substring > Fuzzy    */
/* ------------------------------------------------------------------------- */

static void test_ranking_hierarchy(void) {
    kira_search_index_t idx;
    CHECK(kira_search_init(&idx, 16U) == KIRA_SEARCH_OK, "init ranking index");

    /* All same kind & frequency=0 to isolate pure text scoring */
    CHECK(kira_search_add(&idx, "1", KIRA_SEARCH_KIND_APP, "Term",
                          "app://1", "", 0U) == KIRA_SEARCH_OK, "add exact");
    CHECK(kira_search_add(&idx, "2", KIRA_SEARCH_KIND_APP, "Terminal",
                          "app://2", "", 0U) == KIRA_SEARCH_OK, "add prefix");
    CHECK(kira_search_add(&idx, "3", KIRA_SEARCH_KIND_APP, "Terminal Emulator Pro",
                          "app://3", "", 0U) == KIRA_SEARCH_OK, "add longer prefix");
    CHECK(kira_search_add(&idx, "4", KIRA_SEARCH_KIND_APP, "Kira Terminal",
                          "app://4", "", 0U) == KIRA_SEARCH_OK, "add word prefix");
    CHECK(kira_search_add(&idx, "5", KIRA_SEARCH_KIND_APP, "Determine",
                          "app://5", "", 0U) == KIRA_SEARCH_OK, "add substring");
    CHECK(kira_search_add(&idx, "6", KIRA_SEARCH_KIND_APP, "Task Engine Resource Monitor",
                          "app://6", "", 0U) == KIRA_SEARCH_OK, "add fuzzy acronym");
    CHECK(kira_search_add(&idx, "7", KIRA_SEARCH_KIND_APP, "Calculator",
                          "app://7", "", 0U) == KIRA_SEARCH_OK, "add non-match");

    kira_search_result_t res[10];
    size_t n = kira_search_query(&idx, "  TeRm  ", 10U, res);

    CHECK(n == 6U, "6 matching items (Calculator excluded)");
    CHECK(strcmp(res[0].item->id, "1") == 0 &&
              res[0].match_type == KIRA_SEARCH_MATCH_EXACT,
          "#1 is exact match 'Term'");
    CHECK(strcmp(res[1].item->id, "2") == 0 &&
              res[1].match_type == KIRA_SEARCH_MATCH_PREFIX,
          "#2 is shorter prefix 'Terminal'");
    CHECK(strcmp(res[2].item->id, "3") == 0 &&
              res[2].match_type == KIRA_SEARCH_MATCH_PREFIX,
          "#3 is longer prefix 'Terminal Emulator Pro'");
    CHECK(strcmp(res[3].item->id, "4") == 0 &&
              res[3].match_type == KIRA_SEARCH_MATCH_WORD_PREFIX,
          "#4 is word prefix 'Kira Terminal'");
    CHECK(strcmp(res[4].item->id, "5") == 0 &&
              res[4].match_type == KIRA_SEARCH_MATCH_SUBSTRING,
          "#5 is mid-word substring 'Determine'");
    CHECK(strcmp(res[5].item->id, "6") == 0 &&
              res[5].match_type == KIRA_SEARCH_MATCH_FUZZY,
          "#6 is fuzzy subsequence 'Task Engine Resource Monitor'");

    /* Monotonic descending scores */
    for (size_t i = 1U; i < n; i++) {
        CHECK(res[i - 1U].score > res[i].score, "strictly descending scores");
    }

    /* Disable fuzzy matching -> item 6 excluded */
    kira_search_query_opts_t opts;
    kira_search_query_opts_default(&opts);
    opts.enable_fuzzy = false;
    size_t n_nofuzzy = kira_search_query_ex(&idx, "term", &opts, 10U, res);
    CHECK(n_nofuzzy == 5U, "fuzzy disabled excludes fuzzy-only match");

    kira_search_free(&idx);
}

/* ------------------------------------------------------------------------- */
/* 3. Fuzzy subsequence DP alignment & highlight positions                   */
/* ------------------------------------------------------------------------- */

static void test_fuzzy_alignment(void) {
    uint16_t pos[KIRA_SEARCH_MAX_HIGHLIGHTS];
    size_t count = 0U;

    /* "ss" should align to word boundaries S(0) and S(7) in "System Settings" */
    int32_t s1 = kira_search_score_fuzzy("ss", "System Settings", pos,
                                         KIRA_SEARCH_MAX_HIGHLIGHTS, &count);
    CHECK(s1 > 0, "fuzzy 'ss' matches 'System Settings'");
    CHECK(count == 2U && pos[0] == 0U && pos[1] == 7U,
          "fuzzy 'ss' highlights word boundaries [0, 7]");

    /* "kterm" in "Kira Terminal" should align to K(0), T(5), e(6), r(7), m(8) */
    int32_t s2 = kira_search_score_fuzzy("kterm", "Kira Terminal", pos,
                                         KIRA_SEARCH_MAX_HIGHLIGHTS, &count);
    CHECK(s2 > 0, "fuzzy 'kterm' matches 'Kira Terminal'");
    CHECK(count == 5U && pos[0] == 0U && pos[1] == 5U && pos[2] == 6U &&
              pos[3] == 7U && pos[4] == 8U,
          "fuzzy 'kterm' aligns to [0, 5, 6, 7, 8]");

    /* CamelCase boundary preference: "fb" in "fooBar" -> [0, 3] */
    int32_t s3 = kira_search_score_fuzzy("fb", "fooBar", pos,
                                         KIRA_SEARCH_MAX_HIGHLIGHTS, &count);
    CHECK(s3 > 0 && count == 2U && pos[0] == 0U && pos[1] == 3U,
          "fuzzy CamelCase aligns [0, 3]");

    /* Non-subsequence returns 0 */
    int32_t s4 = kira_search_score_fuzzy("xyz", "Kira Terminal", pos,
                                         KIRA_SEARCH_MAX_HIGHLIGHTS, &count);
    CHECK(s4 == 0 && count == 0U, "non-subsequence returns 0");

    /* Tighter consecutive match beats widely scattered match */
    int32_t s_tight = kira_search_score_fuzzy("net", "Network", NULL, 0U, NULL);
    int32_t s_wide  = kira_search_score_fuzzy("net", "New External Tool", NULL, 0U, NULL);
    CHECK(s_tight > s_wide, "tighter match outscores scattered match");
}

/* ------------------------------------------------------------------------- */
/* 4. Keywords, path/action matching, and kind filtering                     */
/* ------------------------------------------------------------------------- */

static void test_fields_and_filters(void) {
    kira_search_index_t idx;
    CHECK(kira_search_init(&idx, 16U) == KIRA_SEARCH_OK, "init fields index");

    CHECK(kira_search_add(&idx, "app:files", KIRA_SEARCH_KIND_APP, "KiraFiles",
                          "/usr/bin/kira-files", "explorer finder directory", 0U) ==
              KIRA_SEARCH_OK,
          "add KiraFiles");
    CHECK(kira_search_add(&idx, "file:budget", KIRA_SEARCH_KIND_FILE, "Q4 Summary",
                          "/home/kira/finance/budget_2026.csv", "spreadsheet", 0U) ==
              KIRA_SEARCH_OK,
          "add budget file");
    CHECK(kira_search_add(&idx, "set:dark", KIRA_SEARCH_KIND_SETTING, "Appearance",
                          "kira://settings/theme", "dark mode theme wallpaper", 0U) ==
              KIRA_SEARCH_OK,
          "add appearance setting");
    CHECK(kira_search_add(&idx, "cmd:reboot", KIRA_SEARCH_KIND_COMMAND, "Restart System",
                          "systemctl reboot", "poweroff cycle", 0U) ==
              KIRA_SEARCH_OK,
          "add reboot command");

    kira_search_result_t res[4];

    /* Match via keywords */
    size_t n1 = kira_search_query(&idx, "dark mode", 4U, res);
    CHECK(n1 == 1U && strcmp(res[0].item->id, "set:dark") == 0 &&
              res[0].matched_field == KIRA_SEARCH_FIELD_KEYWORDS,
          "keyword match finds Appearance setting");

    /* Match via file path basename */
    size_t n2 = kira_search_query(&idx, "budget_2026", 4U, res);
    CHECK(n2 == 1U && strcmp(res[0].item->id, "file:budget") == 0 &&
              res[0].matched_field == KIRA_SEARCH_FIELD_ACTION,
          "path match finds budget file");

    /* Match via command action */
    size_t n3 = kira_search_query(&idx, "systemctl", 4U, res);
    CHECK(n3 == 1U && strcmp(res[0].item->id, "cmd:reboot") == 0 &&
              res[0].matched_field == KIRA_SEARCH_FIELD_ACTION,
          "action match finds Restart System command");

    /* Kind filter: only COMMAND + SETTING */
    kira_search_query_opts_t opts;
    kira_search_query_opts_default(&opts);
    opts.kind_mask = KIRA_SEARCH_MASK_SETTING | KIRA_SEARCH_MASK_COMMAND;
    size_t n4 = kira_search_query_ex(&idx, "", &opts, 4U, res);
    CHECK(n4 == 2U, "kind_mask filters to 2 items");
    for (size_t i = 0U; i < n4; i++) {
        CHECK(res[i].item->kind == KIRA_SEARCH_KIND_SETTING ||
                  res[i].item->kind == KIRA_SEARCH_KIND_COMMAND,
              "filtered result matches kind_mask");
    }

    kira_search_free(&idx);
}

/* ------------------------------------------------------------------------- */
/* 5. Frequency boost, usage recording, empty-query frecency, and top-K      */
/* ------------------------------------------------------------------------- */

static void test_frequency_and_topk(void) {
    kira_search_index_t idx;
    CHECK(kira_search_init(&idx, 16U) == KIRA_SEARCH_OK, "init freq index");

    CHECK(kira_search_add(&idx, "app:alpha", KIRA_SEARCH_KIND_APP, "Kira Notes",
                          "app://notes", "editor", 0U) == KIRA_SEARCH_OK,
          "add Kira Notes");
    CHECK(kira_search_add(&idx, "app:beta", KIRA_SEARCH_KIND_APP, "Kira Music",
                          "app://music", "audio", 0U) == KIRA_SEARCH_OK,
          "add Kira Music");
    CHECK(kira_search_add(&idx, "app:gamma", KIRA_SEARCH_KIND_APP, "Kira Maps",
                          "app://maps", "geo", 0U) == KIRA_SEARCH_OK,
          "add Kira Maps");

    /* Without frequency, alphabetical tie-breaker puts Kira Maps first for "kira" */
    kira_search_result_t res[3];
    size_t n = kira_search_query(&idx, "kira", 3U, res);
    CHECK(n == 3U && strcmp(res[0].item->id, "app:gamma") == 0,
          "equal prefix scores break ties alphabetically (Kira Maps)");

    /* Record 5 usages of Kira Notes -> frequency boost promotes it to #1 */
    for (int i = 0; i < 5; i++) {
        CHECK(kira_search_record_usage(&idx, "app:alpha") == KIRA_SEARCH_OK,
              "record usage Kira Notes");
    }
    CHECK(kira_search_record_usage(&idx, "app:beta") == KIRA_SEARCH_OK,
          "record usage Kira Music");

    n = kira_search_query(&idx, "kira", 2U, res);
    CHECK(n == 2U, "top_k=2 returns exactly 2 results");
    CHECK(strcmp(res[0].item->id, "app:alpha") == 0,
          "frequency boost promotes Kira Notes to #1");
    CHECK(strcmp(res[1].item->id, "app:beta") == 0,
          "frequency boost puts Kira Music at #2");

    /* Disable frequency boost -> reverts to alphabetical order */
    kira_search_query_opts_t opts;
    kira_search_query_opts_default(&opts);
    opts.enable_frequency_boost = false;
    n = kira_search_query_ex(&idx, "kira", &opts, 3U, res);
    CHECK(n == 3U && strcmp(res[0].item->id, "app:gamma") == 0,
          "disabled frequency boost restores alphabetical order");

    /* Empty query returns top-K by frequency */
    n = kira_search_query(&idx, "", 2U, res);
    CHECK(n == 2U && strcmp(res[0].item->id, "app:alpha") == 0 &&
              strcmp(res[1].item->id, "app:beta") == 0,
          "empty query returns top-K by frequency");

    /* Static boost override & saturation safety on UINT32_MAX */
    CHECK(kira_search_set_frequency(&idx, "app:alpha", UINT32_MAX) == KIRA_SEARCH_OK,
          "set frequency UINT32_MAX");
    CHECK(kira_search_record_usage(&idx, "app:alpha") == KIRA_SEARCH_OK,
          "saturating increment on UINT32_MAX");
    CHECK(kira_search_get(&idx, "app:alpha")->frequency == UINT32_MAX,
          "frequency saturated cleanly at UINT32_MAX");

    CHECK(kira_search_set_static_boost(&idx, "app:gamma", 4000) == KIRA_SEARCH_OK,
          "set static boost on Kira Maps");
    n = kira_search_query(&idx, "kira", 1U, res);
    CHECK(n == 1U && strcmp(res[0].item->id, "app:gamma") == 0,
          "static boost elevates Kira Maps to #1");

    kira_search_free(&idx);
}

/* ------------------------------------------------------------------------- */
/* 6. Stress test: 2,000 heterogeneous items + utilities                     */
/* ------------------------------------------------------------------------- */

static void test_scale_and_utilities(void) {
    CHECK(strcmp(kira_search_kind_name(KIRA_SEARCH_KIND_APP), "APP") == 0, "kind APP");
    CHECK(strcmp(kira_search_kind_name(KIRA_SEARCH_KIND_FILE), "FILE") == 0, "kind FILE");
    CHECK(strcmp(kira_search_kind_name(KIRA_SEARCH_KIND_SETTING), "SETTING") == 0, "kind SETTING");
    CHECK(strcmp(kira_search_kind_name(KIRA_SEARCH_KIND_COMMAND), "COMMAND") == 0, "kind COMMAND");
    CHECK(strcmp(kira_search_match_type_name(KIRA_SEARCH_MATCH_FUZZY), "FUZZY") == 0, "match FUZZY");

    kira_search_index_t idx;
    CHECK(kira_search_init(&idx, 64U) == KIRA_SEARCH_OK, "init scale index");

    const size_t total = 2000U;
    for (size_t i = 0U; i < total; i++) {
        char id[KIRA_SEARCH_ID_MAX];
        char title[KIRA_SEARCH_TITLE_MAX];
        char action[KIRA_SEARCH_ACTION_MAX];
        char kw[KIRA_SEARCH_KEYWORDS_MAX];
        kira_search_kind_t kind = (kira_search_kind_t)(i % 4U);

        snprintf(id, sizeof(id), "item:%zu", i);
        snprintf(title, sizeof(title), "Module Item %04zu", i);
        snprintf(action, sizeof(action), "/kira/items/entry_%04zu", i);
        snprintf(kw, sizeof(kw), "bulk tag%zu", i % 50U);

        int rc = kira_search_add(&idx, id, kind, title, action, kw, (uint32_t)(i % 7U));
        if (rc != KIRA_SEARCH_OK) {
            CHECK(false, "bulk add failed");
            break;
        }
    }

    CHECK(kira_search_add(&idx, "needle:spotlight", KIRA_SEARCH_KIND_COMMAND,
                          "Spotlight Index Rebuild", "kira-search --reindex",
                          "spotlight fast index", 12U) == KIRA_SEARCH_OK,
          "add spotlight needle");
    CHECK(kira_search_count(&idx) == total + 1U, "2001 items indexed");

    kira_search_result_t top[5];
    size_t n = kira_search_query(&idx, "spotidx", 5U, top);
    CHECK(n >= 1U && strcmp(top[0].item->id, "needle:spotlight") == 0 &&
              top[0].match_type == KIRA_SEARCH_MATCH_FUZZY,
          "fuzzy query 'spotidx' finds needle in 2001 items");

    size_t n_exact = kira_search_query(&idx, "Module Item 1337", 5U, top);
    CHECK(n_exact >= 1U && strcmp(top[0].item->id, "item:1337") == 0 &&
              top[0].match_type == KIRA_SEARCH_MATCH_EXACT,
          "exact query finds item:1337 at #1");

    kira_search_free(&idx);
}

/* ------------------------------------------------------------------------- */
/* 7. Bounds, overflow, NULL/zero-output, and control-char hardening         */
/* ------------------------------------------------------------------------- */

static void test_hardening_bounds_and_guards(void) {
    kira_search_index_t idx;
    CHECK(kira_search_init(&idx, 8U) == KIRA_SEARCH_OK, "init hardening index");

    char long_kw[200];
    memset(long_kw, 'a', sizeof(long_kw) - 1U);
    long_kw[sizeof(long_kw) - 1U] = '\0';

    CHECK(kira_search_add(&idx, "app:term", KIRA_SEARCH_KIND_APP, "Terminal",
                          "/usr/bin/kira-terminal", long_kw, 5U) == KIRA_SEARCH_OK,
          "add Terminal with long keyword");
    CHECK(kira_search_add(&idx, "set:dark", KIRA_SEARCH_KIND_SETTING, "Appearance",
                          "kira://settings/theme", "dark mode", 2U) == KIRA_SEARCH_OK,
          "add Appearance");

    /* max_results (top_k) == 0 must not write out_results */
    kira_search_result_t sentinel;
    memset(&sentinel, 0xA5, sizeof(sentinel));
    kira_search_result_t expected_sentinel = sentinel;

    CHECK(kira_search_query(&idx, "term", 0U, &sentinel) == 0U,
          "top_k == 0 returns 0 for non-empty query");
    CHECK(memcmp(&sentinel, &expected_sentinel, sizeof(sentinel)) == 0,
          "top_k == 0 does not touch out_results");
    CHECK(kira_search_query(&idx, "", 0U, &sentinel) == 0U,
          "top_k == 0 returns 0 for empty query");
    CHECK(memcmp(&sentinel, &expected_sentinel, sizeof(sentinel)) == 0,
          "top_k == 0 empty query does not touch out_results");

    /* NULL output pointers / NULL index / corrupt items==NULL */
    kira_search_result_t res[4];
    CHECK(kira_search_query(&idx, "term", 4U, NULL) == 0U,
          "NULL out_results returns 0");
    CHECK(kira_search_query_ex(&idx, "", NULL, 4U, NULL) == 0U,
          "NULL out_results on empty query returns 0");
    CHECK(kira_search_query_ex(NULL, "term", NULL, 4U, res) == 0U,
          "NULL index returns 0");

    kira_search_index_t corrupt_idx;
    memset(&corrupt_idx, 0, sizeof(corrupt_idx));
    corrupt_idx.count = 3U;
    corrupt_idx.items = NULL;
    CHECK(kira_search_query(&corrupt_idx, "term", 4U, res) == 0U,
          "corrupt items==NULL index returns 0 safely");
    CHECK(kira_search_count_kind(&corrupt_idx, KIRA_SEARCH_KIND_APP) == 0U,
          "count_kind guards items==NULL");

    /* Oversized query safety: > KIRA_SEARCH_QUERY_MAX rejected cleanly (no truncation match) */
    char huge_query[4096];
    memset(huge_query, 'a', sizeof(huge_query) - 1U);
    huge_query[sizeof(huge_query) - 1U] = '\0';
    CHECK(kira_search_query(&idx, huge_query, 4U, res) == 0U,
          "4096-byte oversized query rejected cleanly");

    char prefix_huge[512];
    memcpy(prefix_huge, "Terminal", 8U);
    memset(prefix_huge + 8U, 'x', sizeof(prefix_huge) - 9U);
    prefix_huge[sizeof(prefix_huge) - 1U] = '\0';
    CHECK(kira_search_query(&idx, prefix_huge, 4U, res) == 0U,
          "oversized query with valid prefix rejected cleanly");

    /* Oversized fuzzy query/target + NULL/zero position guards */
    uint16_t pos_sentinel[4] = { 0xBEEFU, 0xBEEFU, 0xBEEFU, 0xBEEFU };
    size_t pos_count = 99U;
    CHECK(kira_search_score_fuzzy(huge_query, long_kw, pos_sentinel, 4U, &pos_count) == 0 &&
              pos_count == 0U,
          "fuzzy rejects oversized query without truncation false positive");

    char huge_target[1024];
    memset(huge_target, 'a', sizeof(huge_target) - 1U);
    huge_target[sizeof(huge_target) - 1U] = '\0';
    CHECK(kira_search_score_fuzzy("aaa", huge_target, pos_sentinel, 4U, &pos_count) == 0 &&
              pos_count == 0U,
          "fuzzy rejects oversized target cleanly");

    /* Greedy fallback path (q_len > KIRA_SEARCH_MAX_HIGHLIGHTS, <= KIRA_SEARCH_QUERY_MAX-1) */
    char long_q[48];
    memset(long_q, 'a', sizeof(long_q) - 1U);
    long_q[sizeof(long_q) - 1U] = '\0';
    int32_t greedy_score = kira_search_score_fuzzy(long_q, long_kw, NULL, 16U, &pos_count);
    CHECK(greedy_score >= 100 && pos_count == 0U,
          "greedy fuzzy path handles NULL out_positions safely");
    int32_t greedy_zero = kira_search_score_fuzzy(long_q, long_kw, pos_sentinel, 0U, &pos_count);
    CHECK(greedy_zero >= 100 && pos_count == 0U && pos_sentinel[0] == 0xBEEFU,
          "greedy fuzzy path handles max_positions == 0 without writing buffer");

    /* DP path NULL/zero position guards */
    int32_t dp_null = kira_search_score_fuzzy("term", "Terminal", NULL, 4U, &pos_count);
    CHECK(dp_null > 0 && pos_count == 0U,
          "DP fuzzy handles NULL out_positions safely");
    int32_t dp_zero = kira_search_score_fuzzy("term", "Terminal", pos_sentinel, 0U, &pos_count);
    CHECK(dp_zero > 0 && pos_count == 0U && pos_sentinel[0] == 0xBEEFU,
          "DP fuzzy handles max_positions == 0 without writing buffer");
    CHECK(kira_search_score_fuzzy(NULL, "Terminal", pos_sentinel, 4U, &pos_count) == 0 &&
              pos_count == 0U,
          "fuzzy NULL query returns 0");
    CHECK(kira_search_score_fuzzy("term", NULL, pos_sentinel, 4U, &pos_count) == 0 &&
              pos_count == 0U,
          "fuzzy NULL target returns 0");

    /* Embedded control characters & empty/whitespace-only queries */
    CHECK(kira_search_query(&idx, "\x01\x02\x03", 4U, res) == 0U,
          "control-only query returns 0");
    CHECK(kira_search_query(&idx, "term\x07", 4U, res) == 0U,
          "embedded BEL control char rejected");
    CHECK(kira_search_query(&idx, "te\x1b[31mrm", 4U, res) == 0U,
          "embedded ESC control char rejected");
    CHECK(kira_search_query(&idx, "term\x7f", 4U, res) == 0U,
          "embedded DEL control char rejected");
    CHECK(kira_search_query(&idx, "dark\nmode", 4U, res) == 0U,
          "embedded newline rejected");
    CHECK(kira_search_query(&idx, "dark\tmode", 4U, res) == 0U,
          "embedded tab rejected");
    CHECK(kira_search_score_fuzzy("te\x07rm", "Terminal", NULL, 0U, NULL) == 0,
          "fuzzy rejects embedded control char");

    /* Leading/trailing whitespace trims cleanly; whitespace-only/NULL acts as empty query */
    CHECK(kira_search_query(&idx, "  \t\r\nTerm\r\n  ", 4U, res) == 1U &&
              strcmp(res[0].item->id, "app:term") == 0,
          "leading/trailing whitespace trims cleanly");
    CHECK(kira_search_query(&idx, "   \t\r\n  ", 4U, res) == 2U,
          "whitespace-only query falls back to empty-query frecency listing");
    CHECK(kira_search_query(&idx, NULL, 4U, res) == 2U,
          "NULL query falls back to empty-query frecency listing");

    kira_search_free(&idx);
}

/* ------------------------------------------------------------------------- */
/* 8. B9 MiniLM reranker budget guard & NaN-safe score normalization         */
/* ------------------------------------------------------------------------- */

static void test_reranker_budget_and_sanitize(void) {
    /* Valid boundary and nominal configurations */
    CHECK(kira_search_validate_reranker_budget(1ULL, 1U, 1U) == KIRA_SEARCH_OK,
          "reranker budget accepts minimum valid bounds (1, 1, 1)");
    CHECK(kira_search_validate_reranker_budget(KIRA_RERANK_MAX_TIER1_BYTES,
                                               KIRA_RERANK_MAX_CANDIDATES,
                                               KIRA_RERANK_MAX_TIMEOUT_MS) == KIRA_SEARCH_OK,
          "reranker budget accepts exact tier-1 maximums");
    CHECK(kira_search_validate_reranker_budget(22ULL * 1024ULL * 1024ULL, 16U, 50U) ==
              KIRA_SEARCH_OK,
          "reranker budget accepts typical MiniLM INT8 profile");

    /* Zero values rejected */
    CHECK(kira_search_validate_reranker_budget(0ULL, 16U, 50U) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects 0 model_bytes");
    CHECK(kira_search_validate_reranker_budget(1024ULL, 0U, 50U) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects 0 cand_count");
    CHECK(kira_search_validate_reranker_budget(1024ULL, 16U, 0U) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects 0 timeout_ms");

    /* Over-limit values rejected */
    CHECK(kira_search_validate_reranker_budget(KIRA_RERANK_MAX_TIER1_BYTES + 1ULL, 16U, 50U) ==
              KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects model_bytes > 64 MiB");
    CHECK(kira_search_validate_reranker_budget(UINT64_MAX, 16U, 50U) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects UINT64_MAX model_bytes");
    CHECK(kira_search_validate_reranker_budget(1024ULL, KIRA_RERANK_MAX_CANDIDATES + 1U, 50U) ==
              KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects cand_count > 32");
    CHECK(kira_search_validate_reranker_budget(1024ULL, SIZE_MAX, 50U) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects SIZE_MAX cand_count");
    CHECK(kira_search_validate_reranker_budget(1024ULL, 16U, KIRA_RERANK_MAX_TIMEOUT_MS + 1U) ==
              KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects timeout_ms > 200");
    CHECK(kira_search_validate_reranker_budget(1024ULL, 16U, UINT32_MAX) == KIRA_SEARCH_ERR_ARGS,
          "reranker budget rejects UINT32_MAX timeout_ms");

    /* NaN and +/-Inf sanitized to 0.0f */
    float s_nan = kira_search_sanitize_score((float)NAN);
    float s_neg_nan = kira_search_sanitize_score(-(float)NAN);
    float s_inf = kira_search_sanitize_score((float)INFINITY);
    float s_neg_inf = kira_search_sanitize_score(-(float)INFINITY);
    CHECK(isfinite(s_nan) && s_nan == 0.0f, "sanitize NaN -> 0.0f");
    CHECK(isfinite(s_neg_nan) && s_neg_nan == 0.0f, "sanitize -NaN -> 0.0f");
    CHECK(isfinite(s_inf) && s_inf == 0.0f, "sanitize +Inf -> 0.0f");
    CHECK(isfinite(s_neg_inf) && s_neg_inf == 0.0f, "sanitize -Inf -> 0.0f");

    /* Clamping finite out-of-range scores to [-1e6f, 1e6f] */
    CHECK(kira_search_sanitize_score(1e6f + 1.0f) == 1e6f, "sanitize > 1e6f clamps to 1e6f");
    CHECK(kira_search_sanitize_score(FLT_MAX) == 1e6f, "sanitize FLT_MAX clamps to 1e6f");
    CHECK(kira_search_sanitize_score(-1e6f - 1.0f) == -1e6f, "sanitize < -1e6f clamps to -1e6f");
    CHECK(kira_search_sanitize_score(-FLT_MAX) == -1e6f, "sanitize -FLT_MAX clamps to -1e6f");

    /* In-range finite values preserved cleanly */
    CHECK(kira_search_sanitize_score(1e6f) == 1e6f, "sanitize exact +1e6f preserved");
    CHECK(kira_search_sanitize_score(-1e6f) == -1e6f, "sanitize exact -1e6f preserved");
    CHECK(kira_search_sanitize_score(0.75f) == 0.75f, "sanitize positive finite preserved");
    CHECK(kira_search_sanitize_score(-42.5f) == -42.5f, "sanitize negative finite preserved");
    float s_neg_zero = kira_search_sanitize_score(-0.0f);
    CHECK(s_neg_zero == 0.0f && !signbit(s_neg_zero), "sanitize -0.0f canonicalized to +0.0f");
}

/* ------------------------------------------------------------------------- */
/* 9. D10 Lazy Delta RAG Record & CRC32C Verification                        */
/* ------------------------------------------------------------------------- */

static void test_delta_record_and_crc32c(void) {
    /* Standard Castagnoli CRC32C check value and edge cases */
    CHECK(kira_search_crc32c(NULL, 16U) == 0U, "crc32c NULL returns 0");
    CHECK(kira_search_crc32c("abc", 0U) == 0U, "crc32c zero-length returns 0");
    const char check_vec[] = "123456789";
    CHECK(kira_search_crc32c(check_vec, 9U) == 0xE3069283U,
          "crc32c('123456789') matches Castagnoli check value 0xE3069283");
    const char check_vec_mod[] = "123456788";
    CHECK(kira_search_crc32c(check_vec_mod, 9U) != 0xE3069283U,
          "crc32c detects single-bit payload change");

    /* NULL guards on seal/validate/needs_reindex */
    kira_delta_seal_record(NULL);
    CHECK(kira_delta_validate_record(NULL) == -1,
          "validate NULL record returns -1");
    CHECK(kira_delta_needs_reindex(NULL, 1ULL, 2ULL, 3ULL, 4ULL) == 1,
          "needs_reindex NULL record returns 1");

    /* Valid seal and verify */
    kira_delta_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.st_dev      = 2049ULL;
    rec.st_ino      = 987654321ULL;
    rec.mtime_ns    = 1735689600123456789ULL;
    rec.file_size   = 40960ULL;
    rec.chunk_count = 12U;
    rec.crc32c      = 0U;

    kira_delta_seal_record(&rec);
    CHECK(rec.crc32c != 0U, "sealed crc32c is populated");
    CHECK(kira_delta_validate_record(&rec) == 0,
          "sealed delta record validates cleanly");
    CHECK(kira_delta_needs_reindex(&rec, rec.st_dev, rec.st_ino,
                                   rec.mtime_ns, rec.file_size) == 0,
          "unchanged metadata with valid CRC does not need reindex");

    /* Corrupt-CRC rejection */
    kira_delta_rec_t bad_crc = rec;
    bad_crc.crc32c ^= 0x00000001U;
    CHECK(kira_delta_validate_record(&bad_crc) == -1,
          "corrupt CRC bit flip rejected by validate");
    CHECK(kira_delta_needs_reindex(&bad_crc, bad_crc.st_dev, bad_crc.st_ino,
                                   bad_crc.mtime_ns, bad_crc.file_size) == 1,
          "corrupt CRC triggers reindex even when metadata matches");

    /* Payload tamper without reseal rejected */
    kira_delta_rec_t tampered = rec;
    tampered.chunk_count = 13U;
    CHECK(kira_delta_validate_record(&tampered) == -1,
          "mutated chunk_count without reseal fails CRC validation");
    CHECK(kira_delta_needs_reindex(&tampered, tampered.st_dev, tampered.st_ino,
                                   tampered.mtime_ns, tampered.file_size) == 1,
          "tampered record triggers reindex");
    kira_delta_seal_record(&tampered);
    CHECK(kira_delta_validate_record(&tampered) == 0,
          "resealed record validates cleanly");
    CHECK(kira_delta_needs_reindex(&tampered, tampered.st_dev, tampered.st_ino,
                                   tampered.mtime_ns, tampered.file_size) == 0,
          "resealed record with matching metadata does not need reindex");

    /* Stale metadata detection: mtime, size, inode, device */
    CHECK(kira_delta_needs_reindex(&rec, rec.st_dev, rec.st_ino,
                                   rec.mtime_ns + 1ULL, rec.file_size) == 1,
          "stale mtime_ns triggers reindex");
    CHECK(kira_delta_needs_reindex(&rec, rec.st_dev, rec.st_ino,
                                   rec.mtime_ns, rec.file_size + 1ULL) == 1,
          "stale file_size triggers reindex");
    CHECK(kira_delta_needs_reindex(&rec, rec.st_dev, rec.st_ino + 1ULL,
                                   rec.mtime_ns, rec.file_size) == 1,
          "stale st_ino triggers reindex");
    CHECK(kira_delta_needs_reindex(&rec, rec.st_dev + 1ULL, rec.st_ino,
                                   rec.mtime_ns, rec.file_size) == 1,
          "stale st_dev triggers reindex");
}

int main(void) {
    test_lifecycle_and_crud();
    test_ranking_hierarchy();
    test_fuzzy_alignment();
    test_fields_and_filters();
    test_frequency_and_topk();
    test_scale_and_utilities();
    test_hardening_bounds_and_guards();
    test_reranker_budget_and_sanitize();
    test_delta_record_and_crc32c();

    printf("test_search: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
