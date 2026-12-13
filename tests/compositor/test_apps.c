#define _POSIX_C_SOURCE 200809L

#include "kira_apps.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_file_bytes(const char *path, const char *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    size_t n = fwrite(data, 1, len, fp);
    assert(n == len);
    fclose(fp);
}

static void write_text_file(const char *dir, const char *filename, const char *content) {
    char path[KIRA_APPS_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    assert(n > 0 && (size_t)n < sizeof(path));
    write_file_bytes(path, content, strlen(content));
}

static void remove_test_file(const char *dir, const char *filename) {
    char path[KIRA_APPS_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    assert(n > 0 && (size_t)n < sizeof(path));
    (void)unlink(path);
}

static void test_parse_buffer_and_exec_format(void) {
    const char *sample =
        "# Sample FreeDesktop entry\n"
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Code\n"
        "Name[fr]=Editeur de Code\n"
        "Exec=/usr/bin/code --new-window %F --title=100%% %u\n"
        "Icon=vscode\n"
        "Categories=Development;IDE;\n"
        "Comment=Lightweight code editor\n"
        "NoDisplay=false\n"
        "\n"
        "[Desktop Action new-empty-window]\n"
        "Name=New Empty Window\n"
        "Exec=/usr/bin/code --new-window\n";

    kira_app_entry_t entry;
    int rc = kira_apps_parse_desktop_buffer(sample, strlen(sample), "code", &entry);
    assert(rc == KIRA_APPS_OK);
    assert(strcmp(entry.id, "code") == 0);
    assert(strcmp(entry.name, "Code") == 0);
    assert(strcmp(entry.exec_cmd, "/usr/bin/code --new-window %F --title=100%% %u") == 0);
    assert(strcmp(entry.icon, "vscode") == 0);
    assert(strcmp(entry.categories, "Development;IDE;") == 0);
    assert(strcmp(entry.comment, "Lightweight code editor") == 0);
    assert(!entry.no_display);
    assert(entry.source == KIRA_APP_SOURCE_DESKTOP);

    char cmd[256];
    rc = kira_apps_format_exec(entry.exec_cmd, cmd, sizeof(cmd));
    assert(rc == KIRA_APPS_OK);
    assert(strcmp(cmd, "/usr/bin/code --new-window --title=100%") == 0);

    char tiny[8];
    assert(kira_apps_format_exec(entry.exec_cmd, tiny, sizeof(tiny)) == KIRA_APPS_ERR_OVERFLOW);

    /* Non-Application Type should be rejected. */
    const char *link_entry =
        "[Desktop Entry]\n"
        "Type=Link\n"
        "Name=Kira Docs\n"
        "Exec=xdg-open https://kiraos.dev\n";
    assert(kira_apps_parse_desktop_buffer(link_entry, strlen(link_entry), "docs", &entry) ==
           KIRA_APPS_ERR_PARSE);

    printf("  [PASS] test_parse_buffer_and_exec_format\n");
}

static void test_scan_tmp_dir_and_spotlight_search(void) {
    char tmp_dir[128];
    int dn = snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/kira_apps_test_%ld", (long)getpid());
    assert(dn > 0 && (size_t)dn < sizeof(tmp_dir));

    assert(mkdir(tmp_dir, 0700) == 0);

    const char *files[] = {
        "firefox.desktop",
        "vscode.desktop",
        "gimp.desktop",
        "steam.desktop",
        "helper.desktop",
        "invalid_link.desktop",
        "missing_exec.desktop",
        "notes.kira",
        "README.txt"
    };

    write_text_file(tmp_dir, "firefox.desktop",
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Firefox\n"
        "Name[es]=Navegador Firefox\n"
        "Exec=firefox %u\n"
        "Icon=firefox\n"
        "Categories=Network;WebBrowser;\n"
        "Comment=Browse the World Wide Web\n"
        "NoDisplay=false\n"
        "[Desktop Action new-private-window]\n"
        "Name=New Private Window\n"
        "Exec=firefox --private-window\n");

    write_text_file(tmp_dir, "vscode.desktop",
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Visual Studio Code\n"
        "Exec=/usr/bin/code --unity-launch %F\n"
        "Icon=vscode\n"
        "Categories=Utility;TextEditor;Development;IDE;\n"
        "Comment=Code Editing. Redefined.\n");

    /* Write gimp.desktop with UTF-8 BOM and CRLF endings. */
    {
        const char *gimp_body =
            "\xEF\xBB\xBF"
            "[Desktop Entry]\r\n"
            "Type=Application\r\n"
            "Name=GNU Image Manipulation Program\r\n"
            "Exec=gimp-2.10 %U\r\n"
            "Icon=gimp\r\n"
            "Categories=Graphics;2DGraphics;RasterGraphics;\r\n"
            "Comment=Create images and edit photographs\r\n";
        char gimp_path[KIRA_APPS_PATH_MAX];
        snprintf(gimp_path, sizeof(gimp_path), "%s/gimp.desktop", tmp_dir);
        write_file_bytes(gimp_path, gimp_body, strlen(gimp_body));
    }

    write_text_file(tmp_dir, "steam.desktop",
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Steam\n"
        "Exec=/usr/bin/steam %U\n"
        "Icon=steam\n"
        "Categories=Network;FileTransfer;Game;\n"
        "Comment=Application for managing and playing games on Steam\n");

    write_text_file(tmp_dir, "helper.desktop",
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Firefox Auth Helper\n"
        "Exec=/usr/libexec/firefox-auth-helper\n"
        "Icon=dialog-password\n"
        "Categories=System;\n"
        "NoDisplay=true\n");

    write_text_file(tmp_dir, "invalid_link.desktop",
        "[Desktop Entry]\n"
        "Type=Link\n"
        "Name=Homepage\n"
        "URL=https://example.com\n");

    write_text_file(tmp_dir, "missing_exec.desktop",
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Broken Entry\n");

    write_text_file(tmp_dir, "notes.kira",
        "[Kira App]\n"
        "Name=Kira Notes\n"
        "Exec=/usr/bin/kira-notes\n"
        "Icon=accessories-text-editor\n"
        "Categories=Utility;Office;\n"
        "Comment=Fast markdown notes and scratchpad\n");

    write_text_file(tmp_dir, "README.txt", "Not a desktop file\n");

    kira_app_registry_t reg;
    kira_apps_registry_init(&reg);

    assert(kira_apps_register_defaults(&reg) == KIRA_APPS_OK);
    size_t default_count = reg.count;
    assert(default_count >= 7);

    /* Register an additional custom built-in .kira app. */
    assert(kira_apps_register_builtin(&reg,
                                      "kira-code",
                                      "Code",
                                      "/usr/bin/kira-code",
                                      "kira-code",
                                      "Development;IDE;",
                                      "Built-in KiraOS code scratchpad",
                                      false) == KIRA_APPS_OK);
    assert(reg.count == default_count + 1);

    size_t loaded = 0;
    int rc = kira_apps_scan_dir(&reg, tmp_dir, &loaded);

    /* Clean up /tmp synthetic files immediately after scanning. */
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        remove_test_file(tmp_dir, files[i]);
    }
    assert(rmdir(tmp_dir) == 0);

    assert(rc == KIRA_APPS_OK);
    /* Expect 6 valid entries: firefox, vscode, gimp, steam, helper, notes.kira */
    assert(loaded == 6);

    const kira_app_entry_t *ff = kira_apps_find_by_id(&reg, "firefox");
    assert(ff != NULL);
    assert(strcmp(ff->name, "Firefox") == 0);
    assert(ff->source == KIRA_APP_SOURCE_DESKTOP);

    const kira_app_entry_t *notes = kira_apps_find_by_id(&reg, "notes");
    assert(notes != NULL);
    assert(strcmp(notes->name, "Kira Notes") == 0);
    assert(notes->source == KIRA_APP_SOURCE_KIRA);

    /* 1. Exact match ("code") must rank above word-boundary match ("Visual Studio Code"). */
    kira_app_search_hit_t hits[32];
    int n = kira_apps_search(&reg, "code", NULL, hits, 32);
    assert(n >= 2);
    assert(strcmp(hits[0].entry->id, "kira-code") == 0);
    assert(strcmp(hits[1].entry->id, "vscode") == 0);
    assert(hits[0].score > hits[1].score);

    /* 2. Case-insensitive query + NoDisplay exclusion check. */
    n = kira_apps_search(&reg, "FIREFOX", NULL, hits, 32);
    assert(n == 1);
    assert(strcmp(hits[0].entry->id, "firefox") == 0);

    kira_app_search_opts_t show_hidden = { .include_no_display = true };
    n = kira_apps_search(&reg, "firefox", &show_hidden, hits, 32);
    assert(n == 2);
    assert(strcmp(hits[0].entry->id, "firefox") == 0);
    assert(strcmp(hits[1].entry->id, "helper") == 0);

    /* 3. Fuzzy acronym search: "vsc" -> "Visual Studio Code", "gimp" -> "GNU Image Manipulation Program". */
    n = kira_apps_search(&reg, "vsc", NULL, hits, 32);
    assert(n >= 1);
    assert(strcmp(hits[0].entry->id, "vscode") == 0);

    n = kira_apps_search(&reg, "gimp", NULL, hits, 32);
    assert(n >= 1);
    assert(strcmp(hits[0].entry->id, "gimp") == 0);

    /* 4. Word-boundary substring search: "term" -> "Kira Terminal". */
    n = kira_apps_search(&reg, "term", NULL, hits, 32);
    assert(n >= 1);
    assert(strcmp(hits[0].entry->id, "kira-terminal") == 0);

    /* 5. Comment / metadata fallback search: "markdown" -> "Kira Notes". */
    n = kira_apps_search(&reg, "markdown", NULL, hits, 32);
    assert(n == 1);
    assert(strcmp(hits[0].entry->id, "notes") == 0);

    /* 6. Category filtering. */
    n = kira_apps_filter_category(&reg, "game", hits, 32);
    assert(n == 1);
    assert(strcmp(hits[0].entry->id, "steam") == 0);

    n = kira_apps_filter_category(&reg, "WebBrowser", hits, 32);
    assert(n == 2);

    /* 7. Launch frecency boost on empty query. */
    assert(kira_apps_record_launch(&reg, "kira-terminal") == KIRA_APPS_OK);
    assert(kira_apps_record_launch(&reg, "kira-terminal") == KIRA_APPS_OK);
    assert(kira_apps_record_launch(&reg, "kira-terminal") == KIRA_APPS_OK);
    assert(kira_apps_record_launch(&reg, "nonexistent-id") == KIRA_APPS_ERR_NOT_FOUND);

    n = kira_apps_search(&reg, "", NULL, hits, 32);
    assert(n == (int)(reg.count - 1)); /* Excludes NoDisplay=true helper */
    assert(strcmp(hits[0].entry->id, "kira-terminal") == 0);

    printf("  [PASS] test_scan_tmp_dir_and_spotlight_search (loaded=%zu, total=%zu)\n",
           loaded, reg.count);
}

static void test_override_and_error_paths(void) {
    kira_app_registry_t reg;
    kira_apps_registry_init(&reg);

    assert(kira_apps_register_builtin(&reg, "app1", "Alpha", "/bin/a", "a", "Utility;", "", false) ==
           KIRA_APPS_OK);
    assert(kira_apps_record_launch(&reg, "app1") == KIRA_APPS_OK);

    /* Updating same ID replaces metadata while preserving launch_count if 0. */
    assert(kira_apps_register_builtin(&reg, "app1", "Alpha Updated", "/bin/a2", "a2", "Utility;", "", false) ==
           KIRA_APPS_OK);
    assert(reg.count == 1);
    const kira_app_entry_t *e = kira_apps_find_by_id(&reg, "app1");
    assert(e != NULL);
    assert(strcmp(e->name, "Alpha Updated") == 0);
    assert(e->launch_count == 1);

    /* Invalid args and nonexistent dir. */
    assert(kira_apps_scan_dir(&reg, "/tmp/kira_nonexistent_dir_xyz_999", NULL) == KIRA_APPS_ERR_IO);
    assert(kira_apps_search(NULL, "a", NULL, NULL, 0) == KIRA_APPS_ERR_INVALID_ARG);
    assert(kira_apps_filter_category(&reg, "", NULL, 0) == KIRA_APPS_ERR_INVALID_ARG);
    assert(strcmp(kira_apps_strerror(KIRA_APPS_OK), "OK") == 0);
    assert(kira_apps_strerror(KIRA_APPS_ERR_PARSE) != NULL);

    printf("  [PASS] test_override_and_error_paths\n");
}

int main(void) {
    printf("Running KiraOS v0.6.0 App Launcher & .desktop/.kira Registry tests...\n");
    test_parse_buffer_and_exec_format();
    test_scan_tmp_dir_and_spotlight_search();
    test_override_and_error_paths();
    printf("All KiraOS App Registry tests passed (100%%).\n");
    return 0;
}
