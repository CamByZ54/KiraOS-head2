#define _POSIX_C_SOURCE 200809L

#include "kira_steam_compat.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
        g_checks++;                                                          \
    } while (0)

static void test_parse_acf_full(void) {
    /* Realistic Steam ACF with UTF-8 BOM, comments, nested objects, and escapes */
    const char *acf =
        "\xEF\xBB\xBF"
        "// Steam AppManifest\n"
        "\"AppState\"\n"
        "{\n"
        "\t\"appid\"\t\t\"1245620\"\n"
        "\t\"Universe\"\t\t\"1\"\n"
        "\t\"name\"\t\t\"ELDEN RING \\\"Shadow\\\"\"\n"
        "\t\"StateFlags\"\t\t\"4\"\n"
        "\t\"installdir\"\t\t\"ELDEN RING\"\n"
        "\t\"LastUpdated\"\t\t\"1721000000\"\n"
        "\t\"LastPlayed\"\t\t\"1733500123\"\n"
        "\t\"SizeOnDisk\"\t\t\"68719476736\"\n"
        "\t\"InstalledDepots\"\n"
        "\t{\n"
        "\t\t\"1245621\"\n"
        "\t\t{\n"
        "\t\t\t\"manifest\"\t\t\"999999999\"\n"
        "\t\t\t\"name\"\t\t\"SHOULD_NOT_OVERWRITE\"\n"
        "\t\t\t\"appid\"\t\t\"999\"\n"
        "\t\t}\n"
        "\t}\n"
        "\t\"UserConfig\"\n"
        "\t{\n"
        "\t\t\"language\"\t\t\"english\"\n"
        "\t}\n"
        "}\n";

    kira_steam_game_t g;
    CHECK(kira_steam_parse_acf(acf, &g) == KIRA_STEAM_OK);
    CHECK(g.appid == 1245620U);
    CHECK(strcmp(g.name, "ELDEN RING \"Shadow\"") == 0);
    CHECK(strcmp(g.installdir, "ELDEN RING") == 0);
    CHECK(g.state_flags == 4U);
    CHECK(g.is_fully_installed == true);
    CHECK(kira_steam_is_fully_installed(&g) == true);
    CHECK(g.size_on_disk == 68719476736ULL);
    CHECK(g.last_played == 1733500123ULL);
}

static void test_parse_acf_state_flags(void) {
    /* Downloading / update required without STATE_FULLY_INSTALLED (4) */
    const char *acf_dl =
        "\"AppState\" {\n"
        "  \"appid\" \"413150\"\n"
        "  \"name\" \"Stardew Valley\"\n"
        "  \"installdir\" \"Stardew Valley\"\n"
        "  \"StateFlags\" \"1048578\"\n"
        "  \"SizeOnDisk\" \"536870912\"\n"
        "  \"LastPlayed\" \"0\"\n"
        "}\n";

    kira_steam_game_t g;
    CHECK(kira_steam_parse_acf(acf_dl, &g) == KIRA_STEAM_OK);
    CHECK(g.appid == 413150U);
    CHECK(g.state_flags == 1048578U);
    CHECK(g.is_fully_installed == false);
    CHECK(kira_steam_is_fully_installed(&g) == false);
    CHECK(g.last_played == 0ULL);

    /* Combined flags: UPDATE_REQUIRED (2) | FULLY_INSTALLED (4) = 6 */
    const char *acf_upd =
        "\"AppState\" {\n"
        "  \"appid\" \"620\"\n"
        "  \"name\" \"Portal 2\"\n"
        "  \"installdir\" \"Portal 2\"\n"
        "  \"StateFlags\" \"6\"\n"
        "}\n";
    CHECK(kira_steam_parse_acf(acf_upd, &g) == KIRA_STEAM_OK);
    CHECK(g.state_flags == 6U);
    CHECK(g.is_fully_installed == true);
    CHECK(kira_steam_is_fully_installed(&g) == true);
}

static void test_parse_acf_errors(void) {
    kira_steam_game_t g;
    CHECK(kira_steam_parse_acf(NULL, &g) == KIRA_STEAM_ERR_ARGS);
    CHECK(kira_steam_parse_acf("", NULL) == KIRA_STEAM_ERR_ARGS);
    CHECK(kira_steam_parse_acf("", &g) == KIRA_STEAM_ERR_SYNTAX);
    CHECK(kira_steam_parse_acf("\"libraryfolders\" { }", &g) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" ", &g) == KIRA_STEAM_ERR_SYNTAX);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"unterminated }", &g) == KIRA_STEAM_ERR_SYNTAX);
    /* Missing installdir */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" }", &g) == KIRA_STEAM_ERR_FORMAT);
    /* Non-numeric appid */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"abc\" \"name\" \"X\" \"installdir\" \"X\" }", &g) == KIRA_STEAM_ERR_FORMAT);
    /* Zero appid rejected */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"0\" \"name\" \"X\" \"installdir\" \"X\" }", &g) == KIRA_STEAM_ERR_FORMAT);
    /* Invalid SizeOnDisk */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"X\" \"SizeOnDisk\" \"-5\" }", &g) == KIRA_STEAM_ERR_FORMAT);
    /* Path traversal and control chars in installdir rejected during ACF parse */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"../escape\" }", &g) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"foo/../bar\" }", &g) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"bad\\ndir\" }", &g) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"bad\x7f" "dir\" }", &g) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"bad\x80" "dir\" }", &g) == KIRA_STEAM_ERR_UNSAFE);

    /* RFC-W18-T3-B: unterminated trailing escape and truncated quoted ACF tokens rejected */
    CHECK(kira_steam_parse_acf("\"AppState\" { \"appid\" \"10\\", &g) == KIRA_STEAM_ERR_SYNTAX);

    char oversized_val[KIRA_STEAM_MAX_PATH + 64U];
    memset(oversized_val, 'A', sizeof(oversized_val) - 1U);
    oversized_val[sizeof(oversized_val) - 1U] = '\0';

    char long_acf[KIRA_STEAM_MAX_PATH + 256U];
    int n = snprintf(long_acf, sizeof(long_acf),
                     "\"AppState\" { \"appid\" \"10\" \"name\" \"X\" \"installdir\" \"%s\" }",
                     oversized_val);
    CHECK(n > 0 && (size_t)n < sizeof(long_acf));
    CHECK(kira_steam_parse_acf(long_acf, &g) == KIRA_STEAM_ERR_BUFSIZE);

    /* Oversized name token (> KIRA_STEAM_MAX_NAME) also rejected cleanly */
    char oversized_name[KIRA_STEAM_MAX_NAME + 16U];
    memset(oversized_name, 'N', sizeof(oversized_name) - 1U);
    oversized_name[sizeof(oversized_name) - 1U] = '\0';
    n = snprintf(long_acf, sizeof(long_acf),
                 "\"AppState\" { \"appid\" \"10\" \"name\" \"%s\" \"installdir\" \"Game\" }",
                 oversized_name);
    CHECK(n > 0 && (size_t)n < sizeof(long_acf));
    CHECK(kira_steam_parse_acf(long_acf, &g) == KIRA_STEAM_ERR_BUFSIZE);
}

static void write_file_str(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    size_t len = strlen(content);
    CHECK(fwrite(content, 1U, len, fp) == len);
    fclose(fp);
}

static void test_scan_steamapps(void) {
    char tmpl[] = "/tmp/kira_steam_test_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);

    char steamapps[128];
    CHECK(snprintf(steamapps, sizeof(steamapps), "%s/steamapps", root) < (int)sizeof(steamapps));
    CHECK(mkdir(steamapps, 0755) == 0);

    char common_dir[256];
    CHECK(snprintf(common_dir, sizeof(common_dir), "%s/common", steamapps) < (int)sizeof(common_dir));
    CHECK(mkdir(common_dir, 0755) == 0);

    char p1[256], p2[256], p3[256], p_bad[256], p_vdf[256];
    CHECK(snprintf(p1, sizeof(p1), "%s/appmanifest_1245620.acf", steamapps) < (int)sizeof(p1));
    CHECK(snprintf(p2, sizeof(p2), "%s/appmanifest_1091500.acf", steamapps) < (int)sizeof(p2));
    CHECK(snprintf(p3, sizeof(p3), "%s/appmanifest_413150.acf", steamapps) < (int)sizeof(p3));
    CHECK(snprintf(p_bad, sizeof(p_bad), "%s/appmanifest_999.acf", steamapps) < (int)sizeof(p_bad));
    CHECK(snprintf(p_vdf, sizeof(p_vdf), "%s/libraryfolders.vdf", steamapps) < (int)sizeof(p_vdf));

    write_file_str(p1,
        "\"AppState\" {\n"
        "  \"appid\" \"1245620\"\n"
        "  \"name\" \"ELDEN RING\"\n"
        "  \"installdir\" \"ELDEN RING\"\n"
        "  \"StateFlags\" \"4\"\n"
        "  \"SizeOnDisk\" \"68719476736\"\n"
        "  \"LastPlayed\" \"1733500123\"\n"
        "}\n");

    write_file_str(p2,
        "\"AppState\" {\n"
        "  \"appid\" \"1091500\"\n"
        "  \"name\" \"Cyberpunk 2077\"\n"
        "  \"installdir\" \"Cyberpunk 2077\"\n"
        "  \"StateFlags\" \"4\"\n"
        "  \"SizeOnDisk\" \"75161927680\"\n"
        "  \"LastPlayed\" \"1733400000\"\n"
        "}\n");

    write_file_str(p3,
        "\"AppState\" {\n"
        "  \"appid\" \"413150\"\n"
        "  \"name\" \"Stardew Valley\"\n"
        "  \"installdir\" \"Stardew Valley\"\n"
        "  \"StateFlags\" \"2\"\n"
        "  \"SizeOnDisk\" \"536870912\"\n"
        "  \"LastPlayed\" \"1700000000\"\n"
        "}\n");

    /* Corrupt manifest should be skipped cleanly */
    write_file_str(p_bad, "\"AppState\" { \"appid\" \"broken\" ");
    /* Non-manifest VDF should be ignored */
    write_file_str(p_vdf, "\"libraryfolders\" { }\n");

    /* Symlink appmanifest must be ignored (O_NOFOLLOW + S_ISREG) */
    char p_sym[256];
    CHECK(snprintf(p_sym, sizeof(p_sym), "%s/appmanifest_777.acf", steamapps) < (int)sizeof(p_sym));
    CHECK(symlink("appmanifest_413150.acf", p_sym) == 0);

    kira_steam_game_t games[8];
    int count = kira_steam_scan_steamapps(steamapps, games, 8U);
    CHECK(count == 3);

    /* Sorted by appid ascending */
    CHECK(games[0].appid == 413150U);
    CHECK(strcmp(games[0].name, "Stardew Valley") == 0);
    CHECK(games[0].is_fully_installed == false);
    CHECK(strcmp(games[0].steamapps_dir, steamapps) == 0);

    CHECK(games[1].appid == 1091500U);
    CHECK(strcmp(games[1].name, "Cyberpunk 2077") == 0);
    CHECK(games[1].is_fully_installed == true);

    CHECK(games[2].appid == 1245620U);
    CHECK(strcmp(games[2].name, "ELDEN RING") == 0);
    CHECK(games[2].is_fully_installed == true);
    CHECK(games[2].size_on_disk == 68719476736ULL);

    /* Respect max_games cap */
    kira_steam_game_t capped[2];
    int cap_count = kira_steam_scan_steamapps(steamapps, capped, 2U);
    CHECK(cap_count == 2);

    /* Launch command built from scanned game derives client install path */
    char compat_root[256];
    CHECK(snprintf(compat_root, sizeof(compat_root), "%s/compatdata", steamapps) < (int)sizeof(compat_root));
    char cmd[1024];
    int rc = kira_steam_build_launch_cmd(
        &games[2],
        "/home/kira/.steam/root/compatibilitytools.d/Proton - Experimental/",
        compat_root,
        cmd,
        sizeof(cmd));
    CHECK(rc == KIRA_STEAM_OK);

    char expected[1024];
    CHECK(snprintf(expected, sizeof(expected),
                   "STEAM_COMPAT_DATA_PATH=\"%s/1245620\" "
                   "STEAM_COMPAT_CLIENT_INSTALL_PATH=\"%s\" "
                   "\"/home/kira/.steam/root/compatibilitytools.d/Proton - Experimental/proton\" "
                   "run \"%s/common/ELDEN RING\"",
                   compat_root, root, steamapps) < (int)sizeof(expected));
    CHECK(strcmp(cmd, expected) == 0);

    /* Error cases */
    CHECK(kira_steam_scan_steamapps("/nonexistent/kira/steamapps/dir", games, 8U) == KIRA_STEAM_ERR_IO);
    CHECK(kira_steam_scan_steamapps(NULL, games, 8U) == KIRA_STEAM_ERR_ARGS);
    /* Traversal and control-char rejection on library path */
    CHECK(kira_steam_scan_steamapps("/tmp/../etc", games, 8U) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_scan_steamapps("../steamapps", games, 8U) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_scan_steamapps("/tmp/steamapps\n", games, 8U) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_scan_steamapps("/tmp/steamapps\x7f", games, 8U) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_scan_steamapps("/tmp/steamapps\x80", games, 8U) == KIRA_STEAM_ERR_UNSAFE);

    /* Cleanup temp files */
    unlink(p1);
    unlink(p2);
    unlink(p3);
    unlink(p_bad);
    unlink(p_vdf);
    unlink(p_sym);
    rmdir(common_dir);
    rmdir(steamapps);
    rmdir(root);
}

static void test_build_launch_cmd_safety(void) {
    kira_steam_game_t g;
    memset(&g, 0, sizeof(g));
    g.appid = 1091500U;
    snprintf(g.name, sizeof(g.name), "Cyberpunk 2077");
    snprintf(g.installdir, sizeof(g.installdir), "Cyberpunk $2077 `test`");
    g.state_flags = KIRA_STEAM_STATE_FULLY_INSTALLED;
    g.is_fully_installed = true;

    char cmd[1024];
    /* Proton path already ending in /proton + shell metacharacters escaped */
    int rc = kira_steam_build_launch_cmd(
        &g,
        "/opt/proton-9.0/proton",
        "/home/kira/.local/share/Steam/steamapps/compatdata",
        cmd,
        sizeof(cmd));
    CHECK(rc == KIRA_STEAM_OK);
    CHECK(strstr(cmd, "STEAM_COMPAT_DATA_PATH=\"/home/kira/.local/share/Steam/steamapps/compatdata/1091500\"") != NULL);
    CHECK(strstr(cmd, "STEAM_COMPAT_CLIENT_INSTALL_PATH=\"/home/kira/.local/share/Steam\"") != NULL);
    CHECK(strstr(cmd, "\"/opt/proton-9.0/proton\" run \"/home/kira/.local/share/Steam/steamapps/common/Cyberpunk \\$2077 \\`test\\`\"") != NULL);

    /* Reject app_id == 0 */
    g.appid = 0U;
    CHECK(kira_steam_is_fully_installed(&g) == false);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_ARGS);
    g.appid = 1091500U;

    /* Reject path traversal in installdir */
    snprintf(g.installdir, sizeof(g.installdir), "../../etc/passwd");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    snprintf(g.installdir, sizeof(g.installdir), "foo/..");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);

    /* Reject absolute installdir */
    snprintf(g.installdir, sizeof(g.installdir), "/usr/bin/sh");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);

    /* Reject path traversal in proton_path (tool), compatdata_root, and steamapps_dir (library) */
    snprintf(g.installdir, sizeof(g.installdir), "ValidGame");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton/../../bin/sh", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton/..", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/../etc/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "../compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);

    snprintf(g.steamapps_dir, sizeof(g.steamapps_dir), "/home/kira/.steam/../evil/steamapps");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    g.steamapps_dir[0] = '\0';

    /* Reject control-char injection (< 0x20 || >= 0x7F) across all path helpers */
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton\nrm -rf /", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton\x1f", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton\x7f", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton\x80", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat\tbad", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat\x7f", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat\xff", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);

    snprintf(g.steamapps_dir, sizeof(g.steamapps_dir), "/home/kira/steamapps\r");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    snprintf(g.steamapps_dir, sizeof(g.steamapps_dir), "/home/kira/steamapps\x80");
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_UNSAFE);
    g.steamapps_dir[0] = '\0';

    /* Shell escape control-char rejection (< 0x20 || >= 0x7F) */
    char esc[64];
    CHECK(kira_steam_shell_escape("ok_path", esc, sizeof(esc)) == KIRA_STEAM_OK);
    CHECK(kira_steam_shell_escape("bad\x01path", esc, sizeof(esc)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_shell_escape("bad\x1fpath", esc, sizeof(esc)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_shell_escape("bad\x7fpath", esc, sizeof(esc)) == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_shell_escape("bad\x80path", esc, sizeof(esc)) == KIRA_STEAM_ERR_UNSAFE);

    /* Oversized path truncation guard */
    char long_path[KIRA_STEAM_MAX_PATH + 32U];
    memset(long_path, 'a', sizeof(long_path) - 1U);
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1U] = '\0';
    CHECK(kira_steam_build_launch_cmd(&g, long_path, "/tmp/compat", cmd, sizeof(cmd)) == KIRA_STEAM_ERR_BUFSIZE);
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", long_path, cmd, sizeof(cmd)) == KIRA_STEAM_ERR_BUFSIZE);
    kira_steam_game_t dummy[1];
    CHECK(kira_steam_scan_steamapps(long_path, dummy, 1U) == KIRA_STEAM_ERR_BUFSIZE);

    /* Buffer too small */
    char tiny[32];
    CHECK(kira_steam_build_launch_cmd(&g, "/opt/proton", "/tmp/compat", tiny, sizeof(tiny)) == KIRA_STEAM_ERR_BUFSIZE);
}

static void test_prefix_validation_and_hardening(void) {
    /* 1. AppID string validation: reject 0, non-numeric, whitespace, signs, overflow */
    uint32_t appid = 0U;
    CHECK(kira_steam_compat_validate_appid_str("1245620", &appid) == KIRA_STEAM_OK);
    CHECK(appid == 1245620U);
    CHECK(kira_steam_compat_validate_appid_str("1", &appid) == KIRA_STEAM_OK);
    CHECK(appid == 1U);
    CHECK(kira_steam_compat_validate_appid_str("4294967295", &appid) == KIRA_STEAM_OK);
    CHECK(appid == 4294967295U);
    CHECK(kira_steam_compat_validate_appid_str("620", NULL) == KIRA_STEAM_OK);

    CHECK(kira_steam_compat_validate_appid_str(NULL, &appid) == KIRA_STEAM_ERR_ARGS);
    CHECK(kira_steam_compat_validate_appid_str("", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("0", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("0000", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("abc", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("123abc", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("-1", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("+42", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str(" 42", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("42\n", &appid) == KIRA_STEAM_ERR_FORMAT);
    CHECK(kira_steam_compat_validate_appid_str("4294967296", &appid) == KIRA_STEAM_ERR_FORMAT);

    /* 2. Prefix path validation: reject .., control chars, backslashes, oversized */
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/.local/share/Steam/steamapps/compatdata/1245620") == KIRA_STEAM_OK);
    CHECK(kira_steam_compat_validate_prefix_path(NULL) == KIRA_STEAM_ERR_ARGS);
    CHECK(kira_steam_compat_validate_prefix_path("") == KIRA_STEAM_ERR_ARGS);
    CHECK(kira_steam_compat_validate_prefix_path("../escape") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/../etc") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx/..") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\n") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\tbad") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\x1f") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\x7f") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\x80") == KIRA_STEAM_ERR_UNSAFE);
    CHECK(kira_steam_compat_validate_prefix_path("/home/kira/pfx\\evil") == KIRA_STEAM_ERR_UNSAFE);

    char long_pfx[KIRA_STEAM_MAX_PATH + 16U];
    memset(long_pfx, 'p', sizeof(long_pfx) - 1U);
    long_pfx[0] = '/';
    long_pfx[sizeof(long_pfx) - 1U] = '\0';
    CHECK(kira_steam_compat_validate_prefix_path(long_pfx) == KIRA_STEAM_ERR_BUFSIZE);

    /* 3. kira_steam_compat_prefix_hardened_ok() filesystem checks */
    CHECK(kira_steam_compat_prefix_hardened_ok(NULL) == false);
    CHECK(kira_steam_compat_prefix_hardened_ok("") == false);
    CHECK(kira_steam_compat_prefix_hardened_ok("/") == false);
    CHECK(kira_steam_compat_prefix_hardened_ok("../escape") == false);
    CHECK(kira_steam_compat_prefix_hardened_ok("/nonexistent/kira/pfx") == false);

    char tmpl_build[] = "./build/kira_pfx_test_XXXXXX";
    char tmpl_tmp[] = "/tmp/kira_pfx_test_XXXXXX";
    char *base = mkdtemp(tmpl_build);
    if (base == NULL) {
        base = mkdtemp(tmpl_tmp);
    }
    CHECK(base != NULL);

    char pfx_root[256];
    char pfx_sub[256];
    char pfx_dos[256];
    char direct_dos[256];
    char z_link[256];
    char Z_link[256];
    char c_link[256];
    char pfx_z_link[256];
    char sym_pfx[256];

    CHECK(snprintf(pfx_root, sizeof(pfx_root), "%s/1245620", base) < (int)sizeof(pfx_root));
    CHECK(snprintf(pfx_sub, sizeof(pfx_sub), "%s/pfx", pfx_root) < (int)sizeof(pfx_sub));
    CHECK(snprintf(pfx_dos, sizeof(pfx_dos), "%s/dosdevices", pfx_sub) < (int)sizeof(pfx_dos));
    CHECK(snprintf(direct_dos, sizeof(direct_dos), "%s/dosdevices", pfx_root) < (int)sizeof(direct_dos));
    CHECK(snprintf(z_link, sizeof(z_link), "%s/z:", direct_dos) < (int)sizeof(z_link));
    CHECK(snprintf(Z_link, sizeof(Z_link), "%s/Z:", direct_dos) < (int)sizeof(Z_link));
    CHECK(snprintf(c_link, sizeof(c_link), "%s/c:", direct_dos) < (int)sizeof(c_link));
    CHECK(snprintf(pfx_z_link, sizeof(pfx_z_link), "%s/z:", pfx_dos) < (int)sizeof(pfx_z_link));
    CHECK(snprintf(sym_pfx, sizeof(sym_pfx), "%s/symlink_pfx", base) < (int)sizeof(sym_pfx));

    /* Mode 0755 must fail hardening check */
    CHECK(mkdir(pfx_root, 0755) == 0);
    CHECK(chmod(pfx_root, 0755) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == false);

    /* Mode 0700 without dosdevices/z: must pass */
    CHECK(chmod(pfx_root, 0700) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    /* Symlink to a 0700 prefix must fail */
    CHECK(symlink(pfx_root, sym_pfx) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(sym_pfx) == false);
    CHECK(unlink(sym_pfx) == 0);

    /* Direct dosdevices with only c: passes; z: or Z: fails */
    CHECK(mkdir(direct_dos, 0700) == 0);
    CHECK(symlink("../drive_c", c_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    CHECK(symlink("/", z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == false);
    CHECK(unlink(z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    CHECK(symlink("/", Z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == false);
    CHECK(unlink(Z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    /* Proton layout pfx/dosdevices/z: must fail until removed */
    CHECK(mkdir(pfx_sub, 0700) == 0);
    CHECK(mkdir(pfx_dos, 0700) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    CHECK(symlink("/", pfx_z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == false);
    CHECK(unlink(pfx_z_link) == 0);
    CHECK(kira_steam_compat_prefix_hardened_ok(pfx_root) == true);

    /* Cleanup */
    CHECK(unlink(c_link) == 0);
    CHECK(rmdir(pfx_dos) == 0);
    CHECK(rmdir(pfx_sub) == 0);
    CHECK(rmdir(direct_dos) == 0);
    CHECK(rmdir(pfx_root) == 0);
    CHECK(rmdir(base) == 0);
}


static void test_resolve_compat_verdict(void) {
    kira_compat_verdict_t v;

    /* NULL out rejected */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_NONE, 0, 0, NULL) == KIRA_STEAM_ERR_ARGS);

    /* Invalid enum values rejected and leave struct zeroed/unlaunchable */
    memset(&v, 0xAA, sizeof(v));
    CHECK(kira_steam_resolve_compat_verdict((kira_anticheat_t)-1, 1, 1, &v) == KIRA_STEAM_ERR_ARGS);
    CHECK(v.launchable == 0);
    CHECK(v.needs_ntsync == 0);
    CHECK(v.eevdf_slice_ns == 0ULL);
    CHECK(v.runtime_note[0] == '\0');

    CHECK(kira_steam_resolve_compat_verdict((kira_anticheat_t)99, 1, 1, &v) == KIRA_STEAM_ERR_ARGS);
    CHECK(v.launchable == 0);

    /* KIRA_AC_NONE: always launchable regardless of has_linux_ac_so */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_NONE, 0, 0, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 1);
    CHECK(v.needs_ntsync == 0);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(v.runtime_note[0] != '\0');

    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_NONE, 1, 1, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 1);
    CHECK(v.needs_ntsync == 1);
    CHECK(v.eevdf_slice_ns == 2000000ULL);

    /* Non-boolean non-zero values normalize to 1 */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_NONE, 0, 42, &v) == KIRA_STEAM_OK);
    CHECK(v.needs_ntsync == 1);

    /* KIRA_AC_EAC: launchable iff has_linux_ac_so != 0 */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_EAC, 0, 1, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 0);
    CHECK(v.needs_ntsync == 1);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "EAC") != NULL);

    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_EAC, 1, 1, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 1);
    CHECK(v.needs_ntsync == 1);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "EAC") != NULL);

    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_EAC, -5, 0, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 1);
    CHECK(v.needs_ntsync == 0);
    CHECK(v.eevdf_slice_ns == 2000000ULL);

    /* KIRA_AC_BATTLEYE: launchable iff has_linux_ac_so != 0 */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_BATTLEYE, 0, 0, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 0);
    CHECK(v.needs_ntsync == 0);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "BattlEye") != NULL);

    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_BATTLEYE, 1, 1, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 1);
    CHECK(v.needs_ntsync == 1);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "BattlEye") != NULL);

    /* KIRA_AC_KERNEL_ONLY: honest fail (launchable == 0) even if has_linux_ac_so != 0 */
    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_KERNEL_ONLY, 0, 0, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 0);
    CHECK(v.needs_ntsync == 0);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "kernel-only") != NULL);

    CHECK(kira_steam_resolve_compat_verdict(KIRA_AC_KERNEL_ONLY, 1, 1, &v) == KIRA_STEAM_OK);
    CHECK(v.launchable == 0);
    CHECK(v.needs_ntsync == 1);
    CHECK(v.eevdf_slice_ns == 2000000ULL);
    CHECK(strstr(v.runtime_note, "unsupported") != NULL);
}

int main(void) {
    test_parse_acf_full();
    test_parse_acf_state_flags();
    test_parse_acf_errors();
    test_scan_steamapps();
    test_build_launch_cmd_safety();
    test_prefix_validation_and_hardening();
    test_resolve_compat_verdict();

    printf("PASS: test_steam_compat (%d checks passed)\n", g_checks);
    return 0;
}
