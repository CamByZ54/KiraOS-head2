#define _POSIX_C_SOURCE 200809L

#include "kira_wine.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failed = 0;

static void expect_true(const char *label, bool cond) {
    g_checks++;
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", label);
        g_failed++;
    }
}

static int remove_tree_recursive(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }

    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        if (!dir) {
            return -1;
        }
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            char child[KIRA_WINE_PATH_MAX];
            int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            if (n < 0 || (size_t)n >= sizeof(child)) {
                closedir(dir);
                return -1;
            }
            if (remove_tree_recursive(child) != 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }

    return unlink(path);
}

static void test_prefix_lifecycle(void) {
    char tmpl[] = "/tmp/kira_wine_test_XXXXXX";
    char *tmp_root = mkdtemp(tmpl);
    expect_true("mkdtemp creates temp prefix root", tmp_root != NULL);
    if (!tmp_root) {
        return;
    }

    char prefix_dir[KIRA_WINE_PATH_MAX];
    snprintf(prefix_dir, sizeof(prefix_dir), "%s/aaa_prefix", tmp_root);

    /* Validate before init -> must report incomplete */
    kira_wine_health_t health;
    kira_wine_status_t st = kira_wine_prefix_validate(prefix_dir, &health);
    expect_true("validate missing prefix returns PREFIX_INVALID",
                st == KIRA_WINE_ERR_PREFIX_INVALID);
    expect_true("missing prefix is not ready", !health.ready);
    expect_true("missing_mask reports missing root",
                (health.missing_mask & KIRA_WINE_MISS_ROOT) != 0U);

    /* Init real prefix */
    kira_wine_prefix_t prefix;
    st = kira_wine_prefix_init(prefix_dir, &prefix);
    expect_true("prefix_init succeeds", st == KIRA_WINE_OK);
    expect_true("prefix_init marks initialized", prefix.initialized);
    expect_true("prefix_init sets win64 default", prefix.arch == KIRA_WINE_ARCH_WIN64);

    /* Verify strict 0700 directory permissions and 0600 meta permissions */
    struct stat st_dir;
    expect_true("lstat prefix_root succeeds", lstat(prefix.prefix_root, &st_dir) == 0);
    expect_true("prefix_root mode is 0700", (st_dir.st_mode & 0777) == 0700);
    expect_true("lstat drive_c succeeds", lstat(prefix.drive_c_path, &st_dir) == 0);
    expect_true("drive_c mode is 0700", (st_dir.st_mode & 0777) == 0700);
    expect_true("lstat dosdevices succeeds", lstat(prefix.dosdevices_path, &st_dir) == 0);
    expect_true("dosdevices mode is 0700", (st_dir.st_mode & 0777) == 0700);

    struct stat st_meta;
    expect_true("lstat kira_prefix.meta succeeds", lstat(prefix.meta_path, &st_meta) == 0);
    expect_true("kira_prefix.meta is regular file", S_ISREG(st_meta.st_mode));
    expect_true("kira_prefix.meta mode is 0600", (st_meta.st_mode & 0777) == 0600);

    /* Verify kira_prefix.meta contents */
    FILE *fp = fopen(prefix.meta_path, "rb");
    expect_true("kira_prefix.meta exists and is readable", fp != NULL);
    if (fp) {
        char meta_buf[512];
        size_t rd = fread(meta_buf, 1U, sizeof(meta_buf) - 1U, fp);
        meta_buf[rd] = '\0';
        fclose(fp);
        expect_true("meta contains kira_version=2.1.0",
                    strstr(meta_buf, "kira_version=2.1.0") != NULL);
        expect_true("meta contains arch=win64",
                    strstr(meta_buf, "arch=win64") != NULL);
    }

    /* Validate initialized prefix */
    st = kira_wine_prefix_validate(prefix_dir, &health);
    expect_true("validate initialized prefix returns OK", st == KIRA_WINE_OK);
    expect_true("health.ready is true", health.ready);
    expect_true("health.has_system32 is true", health.has_system32);
    expect_true("health.has_user_dir is true", health.has_user_dir);
    expect_true("health.has_dosdevices is true", health.has_dosdevices);
    expect_true("health.has_meta is true", health.has_meta);
    expect_true("health.has_c_drive_link is true", health.has_c_drive_link);
    expect_true("health.missing_mask is 0", health.missing_mask == 0U);

    /* RFC-W17-T3-A: Reject dosdevices/c: -> / host escape */
    char c_link[KIRA_WINE_PATH_MAX + 16U];
    snprintf(c_link, sizeof(c_link), "%s/c:", prefix.dosdevices_path);
    expect_true("unlink valid c: link", unlink(c_link) == 0);
    expect_true("plant host-escape dosdevices/c: -> /", symlink("/", c_link) == 0);

    st = kira_wine_prefix_validate(prefix_dir, &health);
    expect_true("validate rejects dosdevices/c: -> / escape",
                st == KIRA_WINE_ERR_PREFIX_INVALID);
    expect_true("escape prefix is not ready", !health.ready);
    expect_true("escape prefix reports invalid c: link", !health.has_c_drive_link);

    st = kira_wine_prefix_init(prefix_dir, &prefix);
    expect_true("prefix_init rejects pre-existing dosdevices/c: -> / escape",
                st == KIRA_WINE_ERR_PREFIX_INVALID);

    /* Restore valid c: link before degraded system32 check */
    expect_true("unlink escape c: link", unlink(c_link) == 0);
    expect_true("restore valid dosdevices/c: -> ../drive_c",
                symlink("../drive_c", c_link) == 0);
    st = kira_wine_prefix_validate(prefix_dir, &health);
    expect_true("validate succeeds after restoring c: link", st == KIRA_WINE_OK);

    /* Reject symlinked drive_c during prefix_init (wine_mkdir_p lstat check) */
    char sym_prefix[KIRA_WINE_PATH_MAX];
    char sym_drive_c[KIRA_WINE_PATH_MAX + 16U];
    snprintf(sym_prefix, sizeof(sym_prefix), "%s/sym_prefix", tmp_root);
    snprintf(sym_drive_c, sizeof(sym_drive_c), "%s/drive_c", sym_prefix);
    expect_true("mkdir sym_prefix", mkdir(sym_prefix, 0700) == 0);
    expect_true("plant symlink drive_c -> /tmp", symlink("/tmp", sym_drive_c) == 0);
    st = kira_wine_prefix_init(sym_prefix, NULL);
    expect_true("prefix_init rejects symlinked drive_c directory", st == KIRA_WINE_ERR_IO);

    /* Corrupt prefix by removing system32 and re-validating */
    expect_true("remove system32 for negative validation test",
                rmdir(prefix.system32_path) == 0);
    st = kira_wine_prefix_validate(prefix_dir, &health);
    expect_true("validate degraded prefix returns PREFIX_INVALID",
                st == KIRA_WINE_ERR_PREFIX_INVALID);
    expect_true("degraded prefix is not ready", !health.ready);
    expect_true("degraded prefix flags system32 missing",
                (health.missing_mask & KIRA_WINE_MISS_SYSTEM32) != 0U);

    /* Cleanup temp directory */
    expect_true("cleanup temp prefix directory succeeds",
                remove_tree_recursive(tmp_root) == 0);
}

static void test_dll_override_roundtrip(void) {
    const char *input = "d3d11=n,b;dxgi=n;mscoree=d;winemenubuilder.exe=b,n;d3d9=b";
    kira_wine_dll_rule_t rules[16];

    int count = kira_wine_dll_parse(input, rules, 16U);
    expect_true("dll_parse returns 5 rules", count == 5);
    if (count == 5) {
        expect_true("rule[0] d3d11=n,b",
                    strcmp(rules[0].dll_name, "d3d11") == 0 &&
                    rules[0].mode == KIRA_WINE_DLL_NATIVE_BUILTIN);
        expect_true("rule[1] dxgi=n",
                    strcmp(rules[1].dll_name, "dxgi") == 0 &&
                    rules[1].mode == KIRA_WINE_DLL_NATIVE);
        expect_true("rule[2] mscoree=d",
                    strcmp(rules[2].dll_name, "mscoree") == 0 &&
                    rules[2].mode == KIRA_WINE_DLL_DISABLED);
        expect_true("rule[3] winemenubuilder.exe=b,n",
                    strcmp(rules[3].dll_name, "winemenubuilder.exe") == 0 &&
                    rules[3].mode == KIRA_WINE_DLL_BUILTIN_NATIVE);
        expect_true("rule[4] d3d9=b",
                    strcmp(rules[4].dll_name, "d3d9") == 0 &&
                    rules[4].mode == KIRA_WINE_DLL_BUILTIN);
    }

    char formatted[256];
    int flen = kira_wine_dll_format(rules, (size_t)count, formatted, sizeof(formatted));
    expect_true("dll_format succeeds", flen > 0);
    expect_true("dll round-trip matches canonical input", strcmp(formatted, input) == 0);

    /* Multi-DLL shorthand + verbose mode names + empty disabled mode */
    const char *verbose = " d3d10, d3d10_1 = native,builtin ; mscoree= ; nvapi64=native ; ";
    int vcount = kira_wine_dll_parse(verbose, rules, 16U);
    expect_true("dll_parse handles multi-DLL and verbose modes", vcount == 4);
    flen = kira_wine_dll_format(rules, (size_t)vcount, formatted, sizeof(formatted));
    expect_true("verbose dll_format canonicalizes cleanly",
                flen > 0 && strcmp(formatted, "d3d10=n,b;d3d10_1=n,b;mscoree=d;nvapi64=n") == 0);

    /* Negative cases */
    expect_true("dll_parse rejects missing '='",
                kira_wine_dll_parse("d3d11", rules, 16U) == KIRA_WINE_ERR_PARSE);
    expect_true("dll_parse rejects unknown mode",
                kira_wine_dll_parse("d3d11=x", rules, 16U) == KIRA_WINE_ERR_PARSE);
    expect_true("dll_parse rejects overflow max_rules",
                kira_wine_dll_parse("a=n;b=b;c=d", rules, 2U) == KIRA_WINE_ERR_TOO_MANY_RULES);
    expect_true("dll_format rejects tiny buffer",
                kira_wine_dll_format(rules, 4U, formatted, 8U) == KIRA_WINE_ERR_BUFFER_TOO_SMALL);
}

static void test_env_generation(void) {
    kira_wine_config_t cfg;
    kira_wine_status_t st = kira_wine_config_init_defaults(&cfg, "/home/kira/.kira/prefixes/cyberpunk");
    expect_true("config_init_defaults succeeds", st == KIRA_WINE_OK);
    expect_true("config_init_defaults sets sync_mode to AUTO",
                cfg.sync_mode == KIRA_WINE_SYNC_AUTO);

    char env_buf[1024];
    int len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
    expect_true("build_env returns positive length", len > 0);

    expect_true("env contains WINEPREFIX",
                strstr(env_buf, "WINEPREFIX=/home/kira/.kira/prefixes/cyberpunk\n") != NULL);
    expect_true("env contains PROTON_ENABLE_NVAPI=1",
                strstr(env_buf, "PROTON_ENABLE_NVAPI=1\n") != NULL);
    expect_true("env contains DXVK_HUD=fps,frametimes",
                strstr(env_buf, "DXVK_HUD=fps,frametimes\n") != NULL);
    expect_true("env contains VKD3D_CONFIG=dxr11,dxr",
                strstr(env_buf, "VKD3D_CONFIG=dxr11,dxr\n") != NULL);
    expect_true("env contains WINEDLLOVERRIDES=d3d11=n,b;dxgi=n;mscoree=d",
                strstr(env_buf, "WINEDLLOVERRIDES=d3d11=n,b;dxgi=n;mscoree=d\n") != NULL);
    if (kira_wine_probe_ntsync(NULL)) {
        expect_true("AUTO with /dev/ntsync emits WINENTSYNC=1",
                    strstr(env_buf, "WINENTSYNC=1\n") != NULL);
        expect_true("AUTO with /dev/ntsync omits WINEESYNC=1",
                    strstr(env_buf, "WINEESYNC=1\n") == NULL);
        expect_true("AUTO with /dev/ntsync omits WINEFSYNC=1",
                    strstr(env_buf, "WINEFSYNC=1\n") == NULL);
    } else {
        expect_true("env contains WINEESYNC=1",
                    strstr(env_buf, "WINEESYNC=1\n") != NULL);
        expect_true("env contains WINEFSYNC=1",
                    strstr(env_buf, "WINEFSYNC=1\n") != NULL);
        expect_true("AUTO fallback omits WINENTSYNC=1",
                    strstr(env_buf, "WINENTSYNC=1\n") == NULL);
    }

    /* Reject buffer too small & newline injection */
    expect_true("build_env rejects small buffer",
                kira_wine_build_env(&cfg, env_buf, 16U) == KIRA_WINE_ERR_BUFFER_TOO_SMALL);
    snprintf(cfg.dxvk_hud, sizeof(cfg.dxvk_hud), "fps\nBAD=1");
    expect_true("build_env rejects newline injection in values",
                kira_wine_build_env(&cfg, env_buf, sizeof(env_buf)) == KIRA_WINE_ERR_INVALID_ARG);

    /* RFC-W17-T3-A: kira_wine_validate_env_token() and shell metachar rejection */
    expect_true("validate_env_token accepts safe dxvk_hud",
                kira_wine_validate_env_token("fps,frametimes,scale=1.5"));
    expect_true("validate_env_token accepts safe prefix path",
                kira_wine_validate_env_token("/home/kira/.kira/prefixes/game_01"));
    expect_true("validate_env_token rejects NULL",
                !kira_wine_validate_env_token(NULL));
    expect_true("validate_env_token rejects empty string",
                !kira_wine_validate_env_token(""));
    expect_true("validate_env_token rejects newline",
                !kira_wine_validate_env_token("fps\nEVIL=1"));
    expect_true("validate_env_token rejects CR",
                !kira_wine_validate_env_token("fps\rEVIL=1"));
    expect_true("validate_env_token rejects control char",
                !kira_wine_validate_env_token("fps\x1b[31m"));
    expect_true("validate_env_token rejects semicolon",
                !kira_wine_validate_env_token("fps;id"));
    expect_true("validate_env_token rejects pipe",
                !kira_wine_validate_env_token("fps|cat"));
    expect_true("validate_env_token rejects ampersand",
                !kira_wine_validate_env_token("fps&id"));
    expect_true("validate_env_token rejects dollar",
                !kira_wine_validate_env_token("$(id)"));
    expect_true("validate_env_token rejects backtick",
                !kira_wine_validate_env_token("`id`"));

    snprintf(cfg.dxvk_hud, sizeof(cfg.dxvk_hud), "fps;rm -rf /");
    expect_true("build_env rejects semicolon metachar in dxvk_hud",
                kira_wine_build_env(&cfg, env_buf, sizeof(env_buf)) == KIRA_WINE_ERR_INVALID_ARG);

    snprintf(cfg.dxvk_hud, sizeof(cfg.dxvk_hud), "fps,frametimes");
    snprintf(cfg.vkd3d_config, sizeof(cfg.vkd3d_config), "dxr|id");
    expect_true("build_env rejects pipe metachar in vkd3d_config",
                kira_wine_build_env(&cfg, env_buf, sizeof(env_buf)) == KIRA_WINE_ERR_INVALID_ARG);

    expect_true("config_init_defaults rejects metachar in prefix_root",
                kira_wine_config_init_defaults(&cfg, "/tmp/prefix$(id)") == KIRA_WINE_ERR_INVALID_ARG);
}

static void test_ntsync_negotiation(void) {
    /* RFC-W20-T3-B: kira_wine_probe_ntsync() char-device & O_NOFOLLOW checks */
    char tmpl[] = "/tmp/kira_wine_ntsync_XXXXXX";
    char *tmp_root = mkdtemp(tmpl);
    expect_true("mkdtemp creates temp dir for ntsync probe tests", tmp_root != NULL);
    if (tmp_root) {
        char reg_path[KIRA_WINE_PATH_MAX];
        char sym_chr_path[KIRA_WINE_PATH_MAX];
        char missing_path[KIRA_WINE_PATH_MAX];
        snprintf(reg_path, sizeof(reg_path), "%s/fake_ntsync_reg", tmp_root);
        snprintf(sym_chr_path, sizeof(sym_chr_path), "%s/symlink_to_dev_null", tmp_root);
        snprintf(missing_path, sizeof(missing_path), "%s/does_not_exist", tmp_root);

        int fd = open(reg_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        expect_true("create fake regular file for ntsync test", fd >= 0);
        if (fd >= 0) {
            close(fd);
        }
        expect_true("create symlink to /dev/null for O_NOFOLLOW test",
                    symlink("/dev/null", sym_chr_path) == 0);

        expect_true("probe_ntsync accepts real char device /dev/null",
                    kira_wine_probe_ntsync("/dev/null"));
        expect_true("probe_ntsync rejects symlink to char device (O_NOFOLLOW)",
                    !kira_wine_probe_ntsync(sym_chr_path));
        expect_true("probe_ntsync rejects regular non-char file",
                    !kira_wine_probe_ntsync(reg_path));
        expect_true("probe_ntsync rejects directory",
                    !kira_wine_probe_ntsync(tmp_root));
        expect_true("probe_ntsync rejects nonexistent path",
                    !kira_wine_probe_ntsync(missing_path));
        expect_true("probe_ntsync rejects empty path",
                    !kira_wine_probe_ntsync(""));

        expect_true("cleanup ntsync probe temp dir",
                    remove_tree_recursive(tmp_root) == 0);
    }

    /* RFC-W20-T3-B: Explicit KIRA_WINE_SYNC_NTSYNC emits WINENTSYNC=1 only */
    kira_wine_config_t cfg;
    expect_true("init defaults for ntsync env test",
                kira_wine_config_init_defaults(&cfg, "/home/kira/.kira/prefixes/elden") == KIRA_WINE_OK);
    cfg.enable_esync = true;
    cfg.enable_fsync = true;
    cfg.sync_mode = KIRA_WINE_SYNC_NTSYNC;

    char env_buf[1024];
    int len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
    expect_true("build_env succeeds for KIRA_WINE_SYNC_NTSYNC", len > 0);
    expect_true("NTSYNC emits WINENTSYNC=1",
                strstr(env_buf, "WINENTSYNC=1\n") != NULL);
    expect_true("NTSYNC does not emit conflicting WINEFSYNC=1",
                strstr(env_buf, "WINEFSYNC=1\n") == NULL);
    expect_true("NTSYNC does not emit conflicting WINEESYNC=1",
                strstr(env_buf, "WINEESYNC=1\n") == NULL);

    /* Explicit FSYNC, ESYNC, NONE modes */
    cfg.sync_mode = KIRA_WINE_SYNC_FSYNC;
    len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
    expect_true("build_env succeeds for KIRA_WINE_SYNC_FSYNC", len > 0);
    expect_true("FSYNC emits WINEFSYNC=1",
                strstr(env_buf, "WINEFSYNC=1\n") != NULL);
    expect_true("FSYNC omits WINENTSYNC=1 and WINEESYNC=1",
                strstr(env_buf, "WINENTSYNC=1\n") == NULL &&
                strstr(env_buf, "WINEESYNC=1\n") == NULL);

    cfg.sync_mode = KIRA_WINE_SYNC_ESYNC;
    len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
    expect_true("build_env succeeds for KIRA_WINE_SYNC_ESYNC", len > 0);
    expect_true("ESYNC emits WINEESYNC=1",
                strstr(env_buf, "WINEESYNC=1\n") != NULL);
    expect_true("ESYNC omits WINENTSYNC=1 and WINEFSYNC=1",
                strstr(env_buf, "WINENTSYNC=1\n") == NULL &&
                strstr(env_buf, "WINEFSYNC=1\n") == NULL);

    cfg.sync_mode = KIRA_WINE_SYNC_NONE;
    len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
    expect_true("build_env succeeds for KIRA_WINE_SYNC_NONE", len > 0);
    expect_true("NONE omits all sync env vars",
                strstr(env_buf, "WINENTSYNC=1\n") == NULL &&
                strstr(env_buf, "WINEFSYNC=1\n") == NULL &&
                strstr(env_buf, "WINEESYNC=1\n") == NULL);

    /* AUTO fallback & zero-initialized struct backward compatibility */
    kira_wine_config_t zero_cfg;
    memset(&zero_cfg, 0, sizeof(zero_cfg));
    snprintf(zero_cfg.prefix_root, sizeof(zero_cfg.prefix_root), "/home/kira/.kira/prefixes/compat");
    zero_cfg.enable_fsync = true;
    zero_cfg.enable_esync = false;
    expect_true("zero-initialized sync_mode defaults to AUTO (0)",
                zero_cfg.sync_mode == KIRA_WINE_SYNC_AUTO);
    len = kira_wine_build_env(&zero_cfg, env_buf, sizeof(env_buf));
    expect_true("build_env succeeds for zero-initialized AUTO config", len > 0);
    if (kira_wine_probe_ntsync(NULL)) {
        expect_true("zero-init AUTO with /dev/ntsync emits WINENTSYNC=1 only",
                    strstr(env_buf, "WINENTSYNC=1\n") != NULL &&
                    strstr(env_buf, "WINEFSYNC=1\n") == NULL &&
                    strstr(env_buf, "WINEESYNC=1\n") == NULL);
    } else {
        expect_true("zero-init AUTO fallback emits WINEFSYNC=1 without WINENTSYNC/WINEESYNC",
                    strstr(env_buf, "WINEFSYNC=1\n") != NULL &&
                    strstr(env_buf, "WINENTSYNC=1\n") == NULL &&
                    strstr(env_buf, "WINEESYNC=1\n") == NULL);
    }

    /* Reject out-of-range sync_mode */
    cfg.sync_mode = (kira_wine_sync_mode_t)99;
    expect_true("build_env rejects invalid sync_mode",
                kira_wine_build_env(&cfg, env_buf, sizeof(env_buf)) == KIRA_WINE_ERR_INVALID_ARG);
}

static void test_prefix_containment_and_dll_allowlist(void) {
    /* Valid prefix paths under /home/, /var/, /tmp/ */
    expect_true("validate_prefix_path accepts /home/ subpath",
                kira_wine_validate_prefix_path("/home/kira/.kira/prefixes/cyberpunk") == KIRA_WINE_OK);
    expect_true("validate_prefix_path accepts /var/ subpath",
                kira_wine_validate_prefix_path("/var/lib/kira/prefixes/default") == KIRA_WINE_OK);
    expect_true("validate_prefix_path accepts /tmp/ subpath",
                kira_wine_validate_prefix_path("/tmp/kira_wine_test/pfx") == KIRA_WINE_OK);

    /* Rejected prefix paths: NULL, empty, root, base dirs, outside allowlist, traversal, metachars, control, overlong */
    expect_true("validate_prefix_path rejects NULL",
                kira_wine_validate_prefix_path(NULL) < 0);
    expect_true("validate_prefix_path rejects empty string",
                kira_wine_validate_prefix_path("") < 0);
    expect_true("validate_prefix_path rejects root '/'",
                kira_wine_validate_prefix_path("/") < 0);
    expect_true("validate_prefix_path rejects bare '/home'",
                kira_wine_validate_prefix_path("/home") < 0);
    expect_true("validate_prefix_path rejects bare '/home/'",
                kira_wine_validate_prefix_path("/home/") < 0);
    expect_true("validate_prefix_path rejects bare '/home///'",
                kira_wine_validate_prefix_path("/home///") < 0);
    expect_true("validate_prefix_path rejects bare '/var/'",
                kira_wine_validate_prefix_path("/var/") < 0);
    expect_true("validate_prefix_path rejects bare '/tmp/'",
                kira_wine_validate_prefix_path("/tmp/") < 0);
    expect_true("validate_prefix_path rejects relative path",
                kira_wine_validate_prefix_path("home/kira/pfx") < 0);
    expect_true("validate_prefix_path rejects /etc/ path",
                kira_wine_validate_prefix_path("/etc/wine/pfx") < 0);
    expect_true("validate_prefix_path rejects /root/ path",
                kira_wine_validate_prefix_path("/root/.wine") < 0);
    expect_true("validate_prefix_path rejects /home2/ prefix confusion",
                kira_wine_validate_prefix_path("/home2/kira/pfx") < 0);
    expect_true("validate_prefix_path rejects '..' traversal",
                kira_wine_validate_prefix_path("/home/kira/../etc/shadow") < 0);
    expect_true("validate_prefix_path rejects trailing '..'",
                kira_wine_validate_prefix_path("/tmp/..")== KIRA_WINE_ERR_INVALID_ARG);
    expect_true("validate_prefix_path rejects control char",
                kira_wine_validate_prefix_path("/tmp/pfx\nEVIL=1") < 0);
    expect_true("validate_prefix_path rejects DEL control char",
                kira_wine_validate_prefix_path("/tmp/pfx\x7f") < 0);
    expect_true("validate_prefix_path rejects shell metachar ';'",
                kira_wine_validate_prefix_path("/tmp/pfx;id") < 0);
    expect_true("validate_prefix_path rejects shell metachar '$()'",
                kira_wine_validate_prefix_path("/home/kira/$(id)") < 0);
    expect_true("validate_prefix_path rejects shell metachar backtick",
                kira_wine_validate_prefix_path("/var/lib/`id`") < 0);

    char overlong_path[KIRA_WINE_PATH_MAX + 32U];
    memcpy(overlong_path, "/tmp/", 5U);
    memset(overlong_path + 5U, 'a', sizeof(overlong_path) - 6U);
    overlong_path[sizeof(overlong_path) - 1U] = '\0';
    expect_true("validate_prefix_path rejects overlong path",
                kira_wine_validate_prefix_path(overlong_path) == KIRA_WINE_ERR_PATH_TOO_LONG);

    /* prefix_init enforces prefix containment */
    expect_true("prefix_init rejects /etc/evil_pfx",
                kira_wine_prefix_init("/etc/evil_pfx", NULL) == KIRA_WINE_ERR_INVALID_ARG);
    expect_true("prefix_init rejects root '/'",
                kira_wine_prefix_init("/", NULL) == KIRA_WINE_ERR_INVALID_ARG);
    expect_true("prefix_init rejects '..' traversal",
                kira_wine_prefix_init("/tmp/safe/../escape", NULL) == KIRA_WINE_ERR_INVALID_ARG);

    /* Valid WINEDLLOVERRIDES specifications */
    expect_true("validate_dll_override accepts d3d11=n,b",
                kira_wine_validate_dll_override("d3d11=n,b") == KIRA_WINE_OK);
    expect_true("validate_dll_override accepts n / b / d / b,n chain",
                kira_wine_validate_dll_override("d3d11=n,b;dxgi=n;mscoree=d;winemenubuilder.exe=b,n;d3d9=b") == KIRA_WINE_OK);
    expect_true("validate_dll_override accepts multi-DLL LHS and hyphens/underscores",
                kira_wine_validate_dll_override("d3d10,d3d10_1=n,b;api-ms-win-crt-runtime-l1-1-0=n") == KIRA_WINE_OK);
    expect_true("validate_dll_override accepts verbose native/builtin/disabled",
                kira_wine_validate_dll_override("d3d11=native,builtin;dxgi=native;mscoree=disabled") == KIRA_WINE_OK);

    /* Rejected WINEDLLOVERRIDES specifications */
    expect_true("validate_dll_override rejects NULL",
                kira_wine_validate_dll_override(NULL) < 0);
    expect_true("validate_dll_override rejects empty string",
                kira_wine_validate_dll_override("") < 0);
    expect_true("validate_dll_override rejects missing '='",
                kira_wine_validate_dll_override("d3d11") < 0);
    expect_true("validate_dll_override rejects empty mode",
                kira_wine_validate_dll_override("d3d11=") < 0);
    expect_true("validate_dll_override rejects empty name",
                kira_wine_validate_dll_override("=n") < 0);
    expect_true("validate_dll_override rejects unknown mode",
                kira_wine_validate_dll_override("d3d11=x") < 0);
    expect_true("validate_dll_override rejects duplicate '='",
                kira_wine_validate_dll_override("d3d11=n=b") < 0);
    expect_true("validate_dll_override rejects trailing ';'",
                kira_wine_validate_dll_override("d3d11=n;") < 0);
    expect_true("validate_dll_override rejects leading ';'",
                kira_wine_validate_dll_override(";d3d11=n") < 0);
    expect_true("validate_dll_override rejects empty segment ';;'",
                kira_wine_validate_dll_override("d3d11=n;;dxgi=b") < 0);
    expect_true("validate_dll_override rejects trailing comma in LHS",
                kira_wine_validate_dll_override("d3d11,=n") < 0);
    expect_true("validate_dll_override rejects '..' DLL name",
                kira_wine_validate_dll_override("..=n") < 0);
    expect_true("validate_dll_override rejects space injection",
                kira_wine_validate_dll_override("d3d11=n ") < 0);
    expect_true("validate_dll_override rejects newline injection",
                kira_wine_validate_dll_override("d3d11=n\nLD_PRELOAD=/evil.so") < 0);
    expect_true("validate_dll_override rejects shell metachar '$()'",
                kira_wine_validate_dll_override("d3d11=n$(id)") < 0);
    expect_true("validate_dll_override rejects pipe '|'",
                kira_wine_validate_dll_override("d3d11=n|cat") < 0);
    expect_true("validate_dll_override rejects ampersand '&'",
                kira_wine_validate_dll_override("d3d11=n&id") < 0);
    expect_true("validate_dll_override rejects wildcard '*'",
                kira_wine_validate_dll_override("*=n") < 0);
    expect_true("validate_dll_override rejects slash '/'",
                kira_wine_validate_dll_override("/etc/passwd=n") < 0);

    char overlong_override[KIRA_WINE_DLL_OVERRIDE_MAX + 32U];
    memset(overlong_override, 'a', sizeof(overlong_override) - 3U);
    overlong_override[sizeof(overlong_override) - 3U] = '=';
    overlong_override[sizeof(overlong_override) - 2U] = 'n';
    overlong_override[sizeof(overlong_override) - 1U] = '\0';
    expect_true("validate_dll_override rejects overlong string",
                kira_wine_validate_dll_override(overlong_override) < 0);
}

int main(void) {
    test_prefix_lifecycle();
    test_dll_override_roundtrip();
    test_env_generation();
    test_ntsync_negotiation();
    test_prefix_containment_and_dll_allowlist();

    if (g_failed != 0) {
        fprintf(stderr, "FAIL: test_wine (%d/%d checks failed)\n", g_failed, g_checks);
        return 1;
    }

    printf("PASS: test_wine (%d/%d checks)\n", g_checks, g_checks);
    return 0;
}
