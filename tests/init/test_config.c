#include "kira_config.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_passed++;                                                        \
        } else {                                                               \
            g_failed++;                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static bool file_exists(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    fclose(fp);
    return true;
}

static void test_basic_crud(void) {
    kira_config_t cfg;
    kira_config_init(&cfg);

    CHECK(kira_config_count(&cfg) == 0U, "initial count is 0");
    CHECK(!kira_config_has_key(&cfg, "missing"), "missing key returns false");

    /* Strings */
    CHECK(kira_config_set_str(&cfg, "hostname", "kira-desktop") == KIRA_CONFIG_OK, "set_str hostname");
    CHECK(kira_config_set_str(&cfg, "display.theme", "midnight") == KIRA_CONFIG_OK, "set_str display.theme");
    CHECK(kira_config_set_str(&cfg, "empty_val", "") == KIRA_CONFIG_OK, "set_str empty value");

    char buf[64];
    CHECK(kira_config_get_str(&cfg, "hostname", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get_str hostname");
    CHECK(strcmp(buf, "kira-desktop") == 0, "hostname matches");
    CHECK(strcmp(kira_config_get_str_or(&cfg, "display.theme", "light"), "midnight") == 0, "get_str_or existing");
    CHECK(strcmp(kira_config_get_str_or(&cfg, "nope", "fallback"), "fallback") == 0, "get_str_or default");
    CHECK(kira_config_get_str(&cfg, "hostname", buf, 4U) == KIRA_CONFIG_ERR_OVERFLOW, "get_str small buf overflow");

    /* Overwrite existing key */
    CHECK(kira_config_set_str(&cfg, "hostname", "kira-v060") == KIRA_CONFIG_OK, "overwrite hostname");
    CHECK(kira_config_get_str(&cfg, "hostname", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get overwritten hostname");
    CHECK(strcmp(buf, "kira-v060") == 0, "overwritten hostname matches");

    /* Integers */
    CHECK(kira_config_set_int(&cfg, "display.dpi", 144) == KIRA_CONFIG_OK, "set_int positive");
    CHECK(kira_config_set_int(&cfg, "audio.offset", -42) == KIRA_CONFIG_OK, "set_int negative");
    CHECK(kira_config_set_int(&cfg, "limits.max64", INT64_MAX) == KIRA_CONFIG_OK, "set_int INT64_MAX");
    CHECK(kira_config_set_int(&cfg, "limits.min64", INT64_MIN) == KIRA_CONFIG_OK, "set_int INT64_MIN");

    int64_t iv = 0;
    CHECK(kira_config_get_int(&cfg, "display.dpi", &iv) == KIRA_CONFIG_OK && iv == 144, "get_int 144");
    CHECK(kira_config_get_int(&cfg, "audio.offset", &iv) == KIRA_CONFIG_OK && iv == -42, "get_int -42");
    CHECK(kira_config_get_int(&cfg, "limits.max64", &iv) == KIRA_CONFIG_OK && iv == INT64_MAX, "get_int INT64_MAX");
    CHECK(kira_config_get_int(&cfg, "limits.min64", &iv) == KIRA_CONFIG_OK && iv == INT64_MIN, "get_int INT64_MIN");
    CHECK(kira_config_get_int(&cfg, "hostname", &iv) == KIRA_CONFIG_ERR_TYPE, "get_int on non-numeric fails");
    CHECK(kira_config_get_int_or(&cfg, "missing.int", 99) == 99, "get_int_or default");

    /* Booleans */
    CHECK(kira_config_set_bool(&cfg, "gpu.vulkan", true) == KIRA_CONFIG_OK, "set_bool true");
    CHECK(kira_config_set_bool(&cfg, "gpu.software", false) == KIRA_CONFIG_OK, "set_bool false");

    bool bv = false;
    CHECK(kira_config_get_bool(&cfg, "gpu.vulkan", &bv) == KIRA_CONFIG_OK && bv == true, "get_bool true");
    CHECK(kira_config_get_bool(&cfg, "gpu.software", &bv) == KIRA_CONFIG_OK && bv == false, "get_bool false");
    CHECK(kira_config_get_bool(&cfg, "hostname", &bv) == KIRA_CONFIG_ERR_TYPE, "get_bool on invalid string fails");
    CHECK(kira_config_get_bool_or(&cfg, "missing.bool", true) == true, "get_bool_or default");

    /* Delete key */
    size_t before = kira_config_count(&cfg);
    CHECK(kira_config_delete_key(&cfg, "audio.offset") == KIRA_CONFIG_OK, "delete existing key");
    CHECK(kira_config_count(&cfg) == before - 1U, "count decremented after delete");
    CHECK(!kira_config_has_key(&cfg, "audio.offset"), "deleted key no longer exists");
    CHECK(kira_config_delete_key(&cfg, "audio.offset") == KIRA_CONFIG_ERR_NOT_FOUND, "double delete returns NOT_FOUND");

    /* Invalid keys */
    CHECK(kira_config_set_str(&cfg, "", "x") == KIRA_CONFIG_ERR_ARGS, "empty key rejected");
    CHECK(kira_config_set_str(&cfg, "bad key", "x") == KIRA_CONFIG_ERR_ARGS, "space in key rejected");
    CHECK(kira_config_set_str(&cfg, ".leading", "x") == KIRA_CONFIG_ERR_ARGS, "leading dot rejected");
    CHECK(kira_config_set_str(&cfg, "trailing.", "x") == KIRA_CONFIG_ERR_ARGS, "trailing dot rejected");

    kira_config_free(&cfg);
}

static void test_parser_comments_whitespace_and_quotes(void) {
    const char *ini =
        "\xEF\xBB\xBF"
        "   # Leading hash comment\r\n"
        "; Semicolon comment\n"
        "\n"
        "   global_key   =   hello world   # inline comment\r\n"
        "flag_yes = YES ; inline semicolon\n"
        "flag_off = Off\n"
        "flag_one = 1\n"
        "flag_zero = 0\n"
        "\n"
        "  [  compositor  ]  # section comment\n"
        "  refresh_hz = 120\n"
        "  title = \"  KiraOS #0.6; \\\"Atomic\\\"  \"  # trailing comment\n"
        "  single = 'raw # value ; kept'\n"
        "  multiline = \"line1\\nline2\\tindented\"\n"
        "  refresh_hz = 144 # duplicate key last-one-wins\n";

    kira_config_t cfg;
    kira_config_init(&cfg);
    CHECK(kira_config_parse_string(&cfg, ini) == KIRA_CONFIG_OK, "parse tolerant INI");

    char buf[128];
    CHECK(kira_config_get_str(&cfg, "global_key", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get global_key");
    CHECK(strcmp(buf, "hello world") == 0, "global_key trimmed & inline comment stripped");

    bool b = false;
    CHECK(kira_config_get_bool(&cfg, "flag_yes", &b) == KIRA_CONFIG_OK && b == true, "YES -> true");
    CHECK(kira_config_get_bool(&cfg, "flag_off", &b) == KIRA_CONFIG_OK && b == false, "Off -> false");
    CHECK(kira_config_get_bool(&cfg, "flag_one", &b) == KIRA_CONFIG_OK && b == true, "1 -> true");
    CHECK(kira_config_get_bool(&cfg, "flag_zero", &b) == KIRA_CONFIG_OK && b == false, "0 -> false");

    int64_t hz = 0;
    CHECK(kira_config_get_int(&cfg, "compositor.refresh_hz", &hz) == KIRA_CONFIG_OK && hz == 144,
          "duplicate key last-one-wins");

    CHECK(kira_config_get_str(&cfg, "compositor.title", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get quoted title");
    CHECK(strcmp(buf, "  KiraOS #0.6; \"Atomic\"  ") == 0, "quoted title preserved spaces, # ; and quotes");

    CHECK(kira_config_get_str(&cfg, "compositor.single", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get single-quoted");
    CHECK(strcmp(buf, "raw # value ; kept") == 0, "single-quoted value preserved");

    CHECK(kira_config_get_str(&cfg, "compositor.multiline", buf, sizeof(buf)) == KIRA_CONFIG_OK, "get multiline");
    CHECK(strcmp(buf, "line1\nline2\tindented") == 0, "escaped newline and tab decoded");

    /* Malformed lines should fail cleanly */
    kira_config_t bad;
    kira_config_init(&bad);
    CHECK(kira_config_parse_string(&bad, "no_equals_sign\n") == KIRA_CONFIG_ERR_PARSE, "missing = rejected");
    CHECK(kira_config_parse_string(&bad, "[unterminated\n") == KIRA_CONFIG_ERR_PARSE, "unterminated section rejected");
    CHECK(kira_config_parse_string(&bad, "a = \"unterminated\n") == KIRA_CONFIG_ERR_PARSE, "unterminated quote rejected");
    kira_config_free(&bad);

    kira_config_free(&cfg);
}

static void test_roundtrip_and_atomic_overwrite(void) {
    const char *path     = "/tmp/kira_config_test_v060.ini";
    const char *tmp_path = "/tmp/kira_config_test_v060.ini.tmp";

    remove(path);
    remove(tmp_path);

    /* Phase 1: Create, populate, and save */
    kira_config_t wcfg;
    kira_config_init(&wcfg);
    CHECK(kira_config_set_str(&wcfg, "os_name", "KiraOS") == KIRA_CONFIG_OK, "set os_name");
    CHECK(kira_config_set_str(&wcfg, "version", "0.6.0") == KIRA_CONFIG_OK, "set version");
    CHECK(kira_config_set_str(&wcfg, "ui.banner", "  Welcome #1; \"Kira\"\nLine2  ") == KIRA_CONFIG_OK,
          "set special-char value");
    CHECK(kira_config_set_int(&wcfg, "wm.workspaces", 8) == KIRA_CONFIG_OK, "set wm.workspaces");
    CHECK(kira_config_set_int(&wcfg, "power.thermal_offset", -15) == KIRA_CONFIG_OK, "set negative int");
    CHECK(kira_config_set_bool(&wcfg, "net.ipv6", true) == KIRA_CONFIG_OK, "set net.ipv6");
    CHECK(kira_config_set_bool(&wcfg, "net.proxy", false) == KIRA_CONFIG_OK, "set net.proxy");
    CHECK(kira_config_set_str(&wcfg, "net.dns.primary", "1.1.1.1") == KIRA_CONFIG_OK, "set nested dot key");

    CHECK(kira_config_save(&wcfg, path) == KIRA_CONFIG_OK, "atomic save phase 1");
    CHECK(file_exists(path), "target config file exists after save");
    CHECK(!file_exists(tmp_path), ".tmp file cleaned up by atomic rename");

    /* Phase 2: Reload into fresh store and verify exact round-trip */
    kira_config_t rcfg;
    kira_config_init(&rcfg);
    CHECK(kira_config_load(&rcfg, path) == KIRA_CONFIG_OK, "load phase 1 config");
    CHECK(kira_config_count(&rcfg) == kira_config_count(&wcfg), "round-trip key count matches");

    char buf[256];
    int64_t iv = 0;
    bool bv = false;

    CHECK(kira_config_get_str(&rcfg, "os_name", buf, sizeof(buf)) == KIRA_CONFIG_OK &&
          strcmp(buf, "KiraOS") == 0, "round-trip os_name");
    CHECK(kira_config_get_str(&rcfg, "version", buf, sizeof(buf)) == KIRA_CONFIG_OK &&
          strcmp(buf, "0.6.0") == 0, "round-trip version");
    CHECK(kira_config_get_str(&rcfg, "ui.banner", buf, sizeof(buf)) == KIRA_CONFIG_OK &&
          strcmp(buf, "  Welcome #1; \"Kira\"\nLine2  ") == 0, "round-trip special chars");
    CHECK(kira_config_get_int(&rcfg, "wm.workspaces", &iv) == KIRA_CONFIG_OK && iv == 8,
          "round-trip wm.workspaces");
    CHECK(kira_config_get_int(&rcfg, "power.thermal_offset", &iv) == KIRA_CONFIG_OK && iv == -15,
          "round-trip power.thermal_offset");
    CHECK(kira_config_get_bool(&rcfg, "net.ipv6", &bv) == KIRA_CONFIG_OK && bv == true,
          "round-trip net.ipv6");
    CHECK(kira_config_get_bool(&rcfg, "net.proxy", &bv) == KIRA_CONFIG_OK && bv == false,
          "round-trip net.proxy");
    CHECK(kira_config_get_str(&rcfg, "net.dns.primary", buf, sizeof(buf)) == KIRA_CONFIG_OK &&
          strcmp(buf, "1.1.1.1") == 0, "round-trip nested dot key");

    /* Phase 3: Modify, delete a key, and atomically overwrite the existing file */
    CHECK(kira_config_set_int(&rcfg, "wm.workspaces", 12) == KIRA_CONFIG_OK, "update wm.workspaces");
    CHECK(kira_config_delete_key(&rcfg, "net.proxy") == KIRA_CONFIG_OK, "delete net.proxy");
    CHECK(kira_config_set_bool(&rcfg, "audio.pipewire", true) == KIRA_CONFIG_OK, "add audio.pipewire");
    CHECK(kira_config_save(&rcfg, path) == KIRA_CONFIG_OK, "atomic overwrite save phase 2");
    CHECK(!file_exists(tmp_path), ".tmp file absent after atomic overwrite");

    /* Phase 4: Verify overwritten file */
    kira_config_t rcfg2;
    kira_config_init(&rcfg2);
    CHECK(kira_config_load(&rcfg2, path) == KIRA_CONFIG_OK, "load overwritten config");
    CHECK(kira_config_get_int(&rcfg2, "wm.workspaces", &iv) == KIRA_CONFIG_OK && iv == 12,
          "overwritten wm.workspaces == 12");
    CHECK(!kira_config_has_key(&rcfg2, "net.proxy"), "deleted key absent after overwrite");
    CHECK(kira_config_get_bool(&rcfg2, "audio.pipewire", &bv) == KIRA_CONFIG_OK && bv == true,
          "added audio.pipewire persisted");

    /* Phase 5: Load failure preserves existing in-memory state */
    CHECK(kira_config_load(&rcfg2, "/tmp/kira_config_does_not_exist_99999.ini") == KIRA_CONFIG_ERR_IO,
          "loading missing file returns ERR_IO");
    CHECK(kira_config_get_int(&rcfg2, "wm.workspaces", &iv) == KIRA_CONFIG_OK && iv == 12,
          "in-memory config intact after failed load");

    /* Cleanup /tmp test artifacts */
    CHECK(remove(path) == 0, "cleaned up /tmp test file");
    remove(tmp_path);
    CHECK(!file_exists(path), "/tmp test file removed");

    kira_config_free(&wcfg);
    kira_config_free(&rcfg);
    kira_config_free(&rcfg2);
}

int main(void) {
    test_basic_crud();
    test_parser_comments_whitespace_and_quotes();
    test_roundtrip_and_atomic_overwrite();

    printf("kira_config tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
