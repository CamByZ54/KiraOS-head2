/*
 * KiraOS v1.6.0 Steam / Valve VDF & AppManifest (.acf) Library Parser Test Suite
 */

#include "kira_vdf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* 1. Realistic Steam AppManifest (.acf) parsing */
static void test_appmanifest_basic(void) {
    const char *acf =
        "\"AppState\"\n"
        "{\n"
        "\t\"appid\"\t\t\"730\"\n"
        "\t\"Universe\"\t\t\"1\"\n"
        "\t\"name\"\t\t\"Counter-Strike 2\"\n"
        "\t\"StateFlags\"\t\t\"4\"\n"
        "\t\"installdir\"\t\t\"Counter-Strike Global Offensive\"\n"
        "\t\"LastUpdated\"\t\t\"1733500000\"\n"
        "\t\"SizeOnDisk\"\t\t\"38492817408\"\n"
        "\t\"buildid\"\t\t\"16420123\"\n"
        "\t\"MountedDepots\"\n"
        "\t{\n"
        "\t\t\"731\"\t\t\"1234567890123456789\"\n"
        "\t}\n"
        "}\n";

    kira_vdf_appmanifest_t app;
    int rc = kira_vdf_parse_appmanifest(acf, strlen(acf), &app);

    check_cond("AppManifest basic parse returns OK", rc == KIRA_VDF_OK);
    check_cond("AppManifest appid == 730", app.appid == 730U);
    check_cond("AppManifest name == 'Counter-Strike 2'",
               strcmp(app.name, "Counter-Strike 2") == 0);
    check_cond("AppManifest installdir matches",
               strcmp(app.installdir, "Counter-Strike Global Offensive") == 0);
    check_cond("AppManifest SizeOnDisk == 38492817408 (64-bit)",
               app.size_on_disk == 38492817408ULL);
    check_cond("AppManifest StateFlags == 4",
               app.state_flags == KIRA_STEAM_STATE_FULLY_INSTALLED);
    check_cond("AppManifest is_installed == 1",
               kira_vdf_app_is_installed(&app) == 1);
    check_cond("AppManifest LastUpdated == 1733500000",
               app.last_updated == 1733500000ULL);
    check_cond("AppManifest buildid == 16420123",
               app.buildid == 16420123U);
}

/* 2. Escaped quotes, backslashes, UTF-8 BOM, comments, and case-insensitivity */
static void test_escapes_bom_comments(void) {
    const char *acf =
        "\xEF\xBB\xBF"
        "// Steam AppManifest generated on KiraOS\n"
        "\"appstate\" // case-insensitive root key\n"
        "{\n"
        "    \"AppID\"       \"1091500\"\n"
        "    \"NAME\"        \"Cyberpunk 2077: \\\"Phantom Liberty\\\" Edition\"\n"
        "    \"InstallDir\"  \"Cyberpunk\\\\2077\"\n"
        "    \"sizeondisk\"  \"70123456789\"\n"
        "    \"stateflags\"  \"6\"\n" /* UpdateRequired (2) | FullyInstalled (4) */
        "}\n";

    kira_vdf_appmanifest_t app;
    int rc = kira_vdf_parse_appmanifest(acf, strlen(acf), &app);

    check_cond("Escaped/BOM/comment AppManifest returns OK", rc == KIRA_VDF_OK);
    check_cond("Escaped appid == 1091500", app.appid == 1091500U);
    check_cond("Escaped quotes decoded in game name",
               strcmp(app.name, "Cyberpunk 2077: \"Phantom Liberty\" Edition") == 0);
    check_cond("Escaped backslash decoded in installdir",
               strcmp(app.installdir, "Cyberpunk\\2077") == 0);
    check_cond("Case-insensitive SizeOnDisk == 70123456789",
               app.size_on_disk == 70123456789ULL);
    check_cond("StateFlags == 6 (installed + update required)",
               app.state_flags == 6U && kira_vdf_app_is_installed(&app) == 1);
}

/* 3. Modern Steam libraryfolders.vdf parsing */
static void test_libraryfolders_modern(void) {
    const char *vdf =
        "\"libraryfolders\"\n"
        "{\n"
        "\t\"0\"\n"
        "\t{\n"
        "\t\t\"path\"\t\t\"/home/kira/.local/share/Steam\"\n"
        "\t\t\"label\"\t\t\"Internal \\\"NVMe\\\"\"\n"
        "\t\t\"contentid\"\t\"8899001122\"\n"
        "\t\t\"totalsize\"\t\"512110190592\"\n"
        "\t\t\"apps\"\n"
        "\t\t{\n"
        "\t\t\t\"730\"\t\"38492817408\"\n"
        "\t\t\t\"440\"\t\"25123456789\"\n"
        "\t\t}\n"
        "\t}\n"
        "\t\"1\"\n"
        "\t{\n"
        "\t\t\"path\"\t\t\"C:\\\\Program Files (x86)\\\\Steam\\\\Library\"\n"
        "\t\t\"label\"\t\t\"Games Drive\"\n"
        "\t\t\"totalsize\"\t\"2000398934016\"\n"
        "\t\t\"apps\"\n"
        "\t\t{\n"
        "\t\t\t\"1091500\"\t\"70123456789\"\n"
        "\t\t}\n"
        "\t}\n"
        "}\n";

    kira_vdf_library_list_t libs;
    int rc = kira_vdf_parse_libraryfolders(vdf, strlen(vdf), &libs);

    check_cond("Modern libraryfolders.vdf returns OK", rc == KIRA_VDF_OK);
    check_cond("Modern libraryfolders count == 2", libs.count == 2U);
    check_cond("Library 0 index == 0", libs.folders[0].index == 0U);
    check_cond("Library 0 POSIX path matches",
               strcmp(libs.folders[0].path, "/home/kira/.local/share/Steam") == 0);
    check_cond("Library 0 escaped label matches",
               strcmp(libs.folders[0].label, "Internal \"NVMe\"") == 0);
    check_cond("Library 0 totalsize matches",
               libs.folders[0].total_size == 512110190592ULL);
    check_cond("Library 0 app_count == 2", libs.folders[0].app_count == 2U);

    check_cond("Library 1 index == 1", libs.folders[1].index == 1U);
    check_cond("Library 1 Windows escaped path matches",
               strcmp(libs.folders[1].path, "C:\\Program Files (x86)\\Steam\\Library") == 0);
    check_cond("Library 1 label matches",
               strcmp(libs.folders[1].label, "Games Drive") == 0);
    check_cond("Library 1 totalsize matches",
               libs.folders[1].total_size == 2000398934016ULL);
    check_cond("Library 1 app_count == 1", libs.folders[1].app_count == 1U);
}

/* 4. Legacy Steam libraryfolders.vdf parsing */
static void test_libraryfolders_legacy(void) {
    const char *vdf =
        "\"LibraryFolders\"\n"
        "{\n"
        "\t\"TimeNextStatsReport\"\t\"1600000000\"\n"
        "\t\"ContentStatsID\"\t\t\"-1234567890\"\n"
        "\t\"1\"\t\t\"/mnt/hdd/SteamLibrary\"\n"
        "\t\"2\"\t\t\"D:\\\\SteamLibrary\"\n"
        "}\n";

    kira_vdf_library_list_t libs;
    int rc = kira_vdf_parse_libraryfolders(vdf, strlen(vdf), &libs);

    check_cond("Legacy libraryfolders.vdf returns OK", rc == KIRA_VDF_OK);
    check_cond("Legacy libraryfolders count == 2 (skips non-numeric metadata)",
               libs.count == 2U);
    check_cond("Legacy slot 1 index and path",
               libs.folders[0].index == 1U &&
               strcmp(libs.folders[0].path, "/mnt/hdd/SteamLibrary") == 0);
    check_cond("Legacy slot 2 index and unescaped path",
               libs.folders[1].index == 2U &&
               strcmp(libs.folders[1].path, "D:\\SteamLibrary") == 0);
}

/* 5. Generic DOM parser, unquoted tokens, and non-NUL-terminated buffer slices */
static void test_dom_and_buffer_slices(void) {
    /* Buffer with trailing garbage after length boundary */
    const char raw[] =
        "RootSection { key1 \"val\\nline2\" key2 unquoted_val } GARBAGE_UNCLOSED \"";
    size_t valid_len = (size_t)(strstr(raw, " GARBAGE") - raw);

    kira_vdf_node_t *root = NULL;
    int rc = kira_vdf_parse(raw, valid_len, &root);

    check_cond("Slice parse respects explicit len without reading past end",
               rc == KIRA_VDF_OK && root != NULL);

    const kira_vdf_node_t *sec = kira_vdf_find(root, "rootsection");
    check_cond("DOM finds unquoted section case-insensitively",
               sec != NULL && sec->type == KIRA_VDF_NODE_OBJECT);

    const char *v1 = kira_vdf_get_string(sec, "KEY1");
    const char *v2 = kira_vdf_get_string(sec, "key2");
    check_cond("DOM decodes \\n escape in string value",
               v1 != NULL && strcmp(v1, "val\nline2") == 0);
    check_cond("DOM parses unquoted token value",
               v2 != NULL && strcmp(v2, "unquoted_val") == 0);

    kira_vdf_free(root);
}

/* 6. Malformed syntax, depth limit, and bounds checks */
static void test_errors_and_bounds(void) {
    kira_vdf_node_t *root = NULL;
    kira_vdf_appmanifest_t app;
    kira_vdf_library_list_t libs;

    /* NULL / empty args */
    check_cond("Reject NULL out_root", kira_vdf_parse("a b", 3U, NULL) == KIRA_VDF_ERR_ARGS);
    check_cond("Reject NULL data with len > 0", kira_vdf_parse(NULL, 4U, &root) == KIRA_VDF_ERR_ARGS);
    check_cond("Reject empty appmanifest", kira_vdf_parse_appmanifest("", 0U, &app) == KIRA_VDF_ERR_ARGS);
    check_cond("Reject NULL libraryfolders", kira_vdf_parse_libraryfolders("x", 1U, NULL) == KIRA_VDF_ERR_ARGS);

    /* Unterminated quote */
    const char *bad_quote = "\"AppState\" { \"name\" \"unterminated }";
    check_cond("Reject unterminated quote",
               kira_vdf_parse(bad_quote, strlen(bad_quote), &root) == KIRA_VDF_ERR_SYNTAX);

    /* Trailing escape at EOF inside quote */
    const char *bad_esc = "\"k\" \"abc\\";
    check_cond("Reject trailing backslash escape at EOF",
               kira_vdf_parse(bad_esc, strlen(bad_esc), &root) == KIRA_VDF_ERR_SYNTAX);

    /* Unclosed brace */
    const char *unclosed = "\"AppState\" { \"appid\" \"10\"";
    check_cond("Reject unclosed brace",
               kira_vdf_parse(unclosed, strlen(unclosed), &root) == KIRA_VDF_ERR_SYNTAX);

    /* Extra closing brace */
    const char *extra_brace = "\"AppState\" { \"appid\" \"10\" } }";
    check_cond("Reject stray closing brace",
               kira_vdf_parse(extra_brace, strlen(extra_brace), &root) == KIRA_VDF_ERR_SYNTAX);

    /* Dangling key without value */
    const char *dangling = "\"AppState\" { \"appid\" }";
    check_cond("Reject key without value",
               kira_vdf_parse(dangling, strlen(dangling), &root) == KIRA_VDF_ERR_SYNTAX);

    /* Nesting depth limit */
    char deep[512];
    size_t pos = 0U;
    for (unsigned int i = 0U; i < KIRA_VDF_MAX_DEPTH + 3U; i++) {
        deep[pos++] = 'a';
        deep[pos++] = ' ';
        deep[pos++] = '{';
        deep[pos++] = ' ';
    }
    for (unsigned int i = 0U; i < KIRA_VDF_MAX_DEPTH + 3U; i++) {
        deep[pos++] = '}';
    }
    check_cond("Reject excessive nesting depth",
               kira_vdf_parse(deep, pos, &root) == KIRA_VDF_ERR_DEPTH);

    /* Overflowing app name buffer (> KIRA_VDF_MAX_NAME - 1) */
    char long_acf[600];
    char long_name[300];
    memset(long_name, 'X', sizeof(long_name) - 1U);
    long_name[sizeof(long_name) - 1U] = '\0';
    int n = snprintf(long_acf, sizeof(long_acf),
                     "\"AppState\" { \"appid\" \"42\" \"name\" \"%s\" }", long_name);
    check_cond("Reject game name exceeding KIRA_VDF_MAX_NAME",
               n > 0 && kira_vdf_parse_appmanifest(long_acf, (size_t)n, &app) == KIRA_VDF_ERR_BUFSIZE);
    check_cond("Truncated name buffer remains safely NUL-terminated",
               app.name[KIRA_VDF_MAX_NAME - 1U] == '\0');

    /* Invalid numeric SizeOnDisk */
    const char *bad_size = "\"AppState\" { \"appid\" \"42\" \"SizeOnDisk\" \"-500\" }";
    check_cond("Reject negative SizeOnDisk",
               kira_vdf_parse_appmanifest(bad_size, strlen(bad_size), &app) == KIRA_VDF_ERR_FORMAT);

    /* Missing AppState section */
    const char *no_appstate = "\"OtherRoot\" { \"appid\" \"42\" }";
    check_cond("Reject missing AppState root",
               kira_vdf_parse_appmanifest(no_appstate, strlen(no_appstate), &app) == KIRA_VDF_ERR_NOT_FOUND);

    /* Missing path inside modern libraryfolders object */
    const char *no_path = "\"libraryfolders\" { \"0\" { \"label\" \"Empty\" } }";
    check_cond("Reject library folder missing path",
               kira_vdf_parse_libraryfolders(no_path, strlen(no_path), &libs) == KIRA_VDF_ERR_FORMAT);

    /* Exceeding KIRA_VDF_MAX_LIBRARIES */
    char many_libs[4096];
    size_t mp = 0U;
    mp += (size_t)snprintf(many_libs + mp, sizeof(many_libs) - mp, "\"libraryfolders\" {\n");
    for (unsigned int i = 0U; i <= KIRA_VDF_MAX_LIBRARIES; i++) {
        mp += (size_t)snprintf(many_libs + mp, sizeof(many_libs) - mp,
                               "  \"%u\" \"/mnt/lib%u\"\n", i, i);
    }
    mp += (size_t)snprintf(many_libs + mp, sizeof(many_libs) - mp, "}\n");
    check_cond("Reject libraryfolders exceeding KIRA_VDF_MAX_LIBRARIES",
               kira_vdf_parse_libraryfolders(many_libs, mp, &libs) == KIRA_VDF_ERR_LIMIT);

    /* Error string helper */
    check_cond("kira_vdf_strerror returns non-empty strings",
               strcmp(kira_vdf_strerror(KIRA_VDF_OK), "ok") == 0 &&
               strlen(kira_vdf_strerror(KIRA_VDF_ERR_SYNTAX)) > 0U);
}

/* 7. Adversarial hardening regressions: deep nesting DoS, raw braces, embedded NUL */
static void test_adversarial_hardening(void) {
    kira_vdf_node_t *root = NULL;

    /* 128-level nested objects must fail cleanly with ERR_DEPTH (no stack overflow) */
    char deep128[1024];
    size_t pos = 0U;
    for (unsigned int i = 0U; i < 128U; i++) {
        deep128[pos++] = 'k';
        deep128[pos++] = ' ';
        deep128[pos++] = '{';
        deep128[pos++] = ' ';
    }
    for (unsigned int i = 0U; i < 128U; i++) {
        deep128[pos++] = '}';
    }
    check_cond("Reject 128-level deep nesting DoS cleanly",
               kira_vdf_parse(deep128, pos, &root) == KIRA_VDF_ERR_DEPTH && root == NULL);

    /* Raw keyless {{{... flood rejected cleanly */
    char braces[256];
    memset(braces, '{', sizeof(braces));
    check_cond("Reject raw {{{... brace flood cleanly",
               kira_vdf_parse(braces, sizeof(braces), &root) == KIRA_VDF_ERR_SYNTAX && root == NULL);

    /* Unterminated quote after escaped quote */
    const char *esc_unterm = "\"k\" \"hello\\\"";
    check_cond("Reject unterminated quote ending in escaped quote",
               kira_vdf_parse(esc_unterm, strlen(esc_unterm), &root) == KIRA_VDF_ERR_SYNTAX && root == NULL);

    /* Embedded NUL byte inside quoted value rejected */
    const char nul_vdf[] = "\"k\" \"ab\0cd\"";
    check_cond("Reject embedded NUL byte in quoted value",
               kira_vdf_parse(nul_vdf, sizeof(nul_vdf) - 1U, &root) == KIRA_VDF_ERR_SYNTAX && root == NULL);
}

int main(void) {
    printf("=== KiraOS v1.6.0 Valve VDF & AppManifest Parser Tests ===\n");
    test_appmanifest_basic();
    test_escapes_bom_comments();
    test_libraryfolders_modern();
    test_libraryfolders_legacy();
    test_dom_and_buffer_slices();
    test_errors_and_bounds();
    test_adversarial_hardening();

    printf("\nSummary: %d/%d tests passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
