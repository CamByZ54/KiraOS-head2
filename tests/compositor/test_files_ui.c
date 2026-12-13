#define _POSIX_C_SOURCE 200809L

#include "kira_files_ui.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (cond) {                                                      \
        ++g_pass;                                                    \
    } else {                                                         \
        ++g_fail;                                                    \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    }                                                                \
} while (0)

/* -------------------------------------------------------------------------- */
/* Temp directory fixture helpers                                             */
/* -------------------------------------------------------------------------- */

static bool write_fixture_file(const char *path, size_t size, time_t mtime, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        return false;
    }
    if (size > 0U) {
        char buf[256];
        memset(buf, 'K', sizeof(buf));
        size_t rem = size;
        while (rem > 0U) {
            size_t chunk = (rem < sizeof(buf)) ? rem : sizeof(buf);
            ssize_t w = write(fd, buf, chunk);
            if (w <= 0) {
                close(fd);
                return false;
            }
            rem -= (size_t)w;
        }
    }
    close(fd);

    if (chmod(path, mode) != 0) {
        return false;
    }
    struct timespec ts[2];
    ts[0].tv_sec = mtime;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = mtime;
    ts[1].tv_nsec = 0;
    return (utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static bool set_dir_mtime(const char *path, time_t mtime) {
    struct timespec ts[2];
    ts[0].tv_sec = mtime;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = mtime;
    ts[1].tv_nsec = 0;
    return (utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dp = opendir(path);
        if (dp) {
            struct dirent *de = NULL;
            while ((de = readdir(dp)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                    continue;
                }
                char child[KIRA_FILES_UI_PATH_MAX];
                int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) {
                    rm_rf(child);
                }
            }
            closedir(dp);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* -------------------------------------------------------------------------- */
/* Test suite                                                                 */
/* -------------------------------------------------------------------------- */

static void test_path_normalization_and_breadcrumbs(void) {
    char out[KIRA_FILES_UI_PATH_MAX];
    CHECK(kira_files_ui_normalize_path("/home//kira/./Docs/../Notes/", out, sizeof(out)) == KIRA_FILES_UI_OK,
          "normalize complex absolute path");
    CHECK(strcmp(out, "/home/kira/Notes") == 0, "normalized path matches /home/kira/Notes");

    CHECK(kira_files_ui_normalize_path("///", out, sizeof(out)) == KIRA_FILES_UI_OK,
          "normalize root slashes");
    CHECK(strcmp(out, "/") == 0, "root slashes collapse to /");

    CHECK(kira_files_ui_normalize_path("/../..", out, sizeof(out)) == KIRA_FILES_UI_OK,
          "normalize root dotdot clamp");
    CHECK(strcmp(out, "/") == 0, "root dotdot stays at /");

    kira_files_breadcrumb_t crumbs[KIRA_FILES_UI_MAX_BREADCRUMBS];
    size_t n = kira_files_ui_split_breadcrumbs("/tmp/kira_demo/sub/leaf/", crumbs, KIRA_FILES_UI_MAX_BREADCRUMBS);
    CHECK(n == 5U, "breadcrumb count for 4-segment path + root is 5");
    CHECK(strcmp(crumbs[0].label, "/") == 0 && strcmp(crumbs[0].full_path, "/") == 0,
          "crumb 0 is root");
    CHECK(strcmp(crumbs[1].label, "tmp") == 0 && strcmp(crumbs[1].full_path, "/tmp") == 0,
          "crumb 1 is /tmp");
    CHECK(strcmp(crumbs[2].label, "kira_demo") == 0 && strcmp(crumbs[2].full_path, "/tmp/kira_demo") == 0,
          "crumb 2 is /tmp/kira_demo");
    CHECK(strcmp(crumbs[3].label, "sub") == 0 && strcmp(crumbs[3].full_path, "/tmp/kira_demo/sub") == 0,
          "crumb 3 is /tmp/kira_demo/sub");
    CHECK(strcmp(crumbs[4].label, "leaf") == 0 && strcmp(crumbs[4].full_path, "/tmp/kira_demo/sub/leaf") == 0,
          "crumb 4 is /tmp/kira_demo/sub/leaf");

    size_t root_n = kira_files_ui_split_breadcrumbs("/", crumbs, KIRA_FILES_UI_MAX_BREADCRUMBS);
    CHECK(root_n == 1U && strcmp(crumbs[0].label, "/") == 0, "root path yields single / breadcrumb");
}

static void test_format_and_strings(void) {
    char buf[32];
    kira_files_ui_format_size(0U, buf, sizeof(buf));
    CHECK(strcmp(buf, "0 B") == 0, "format 0 B");
    kira_files_ui_format_size(512U, buf, sizeof(buf));
    CHECK(strcmp(buf, "512 B") == 0, "format 512 B");
    kira_files_ui_format_size(1536U, buf, sizeof(buf));
    CHECK(strcmp(buf, "1.5 KB") == 0, "format 1.5 KB");
    kira_files_ui_format_size(2U * 1024U * 1024U, buf, sizeof(buf));
    CHECK(strcmp(buf, "2.0 MB") == 0, "format 2.0 MB");

    CHECK(strcmp(kira_files_ui_sort_name(KIRA_FILES_SORT_NAME), "NAME") == 0, "sort name NAME");
    CHECK(strcmp(kira_files_ui_sort_name(KIRA_FILES_SORT_SIZE), "SIZE") == 0, "sort name SIZE");
    CHECK(strcmp(kira_files_ui_sort_name(KIRA_FILES_SORT_MTIME), "MTIME") == 0, "sort name MTIME");
    CHECK(kira_files_ui_strerror(KIRA_FILES_UI_OK) != NULL, "strerror non-null");
}

static void test_live_browser_workflow(const char *root_dir) {
    kira_files_ui_t ui;
    CHECK(kira_files_ui_init(&ui, root_dir) == KIRA_FILES_UI_OK, "init with live temp dir");
    CHECK(strcmp(ui.current_path, root_dir) == 0, "current_path matches root_dir");

    /* Default: show_hidden = false, sort = NAME asc, dirs_first = true */
    /* Visible entries: dirs (alpha_dir, Zeta_dir, empty_dir), files (beta.txt, delta.sh, gamma.bin) */
    CHECK(ui.entry_count == 6U, "6 visible entries when hidden files filtered out");
    CHECK(ui.dir_count == 3U, "3 visible directories");
    CHECK(ui.file_count == 3U, "3 visible files");
    CHECK(ui.hidden_skipped == 2U, "2 hidden items skipped (.secret_file, .hidden_dir)");
    CHECK(ui.total_bytes == 100U + 500U + 2048U, "total_bytes sums visible files");

    /* Verify dirs-first + case-insensitive NAME ascending order */
    CHECK(strcmp(ui.entries[0].name, "alpha_dir") == 0 && ui.entries[0].is_dir, "entry 0 is alpha_dir");
    CHECK(strcmp(ui.entries[1].name, "empty_dir") == 0 && ui.entries[1].is_dir, "entry 1 is empty_dir");
    CHECK(strcmp(ui.entries[2].name, "Zeta_dir") == 0 && ui.entries[2].is_dir, "entry 2 is Zeta_dir");
    CHECK(strcmp(ui.entries[3].name, "beta.txt") == 0 && !ui.entries[3].is_dir, "entry 3 is beta.txt");
    CHECK(strcmp(ui.entries[4].name, "delta.sh") == 0 && ui.entries[4].is_executable, "entry 4 is executable delta.sh");
    CHECK(strcmp(ui.entries[5].name, "gamma.bin") == 0, "entry 5 is gamma.bin");

    /* Breadcrumbs populated from live current_path */
    CHECK(ui.breadcrumb_count >= 3U, "breadcrumbs populated for /tmp/kira_files_ui_XXXXXX");
    CHECK(strcmp(ui.breadcrumbs[0].full_path, "/") == 0, "first breadcrumb is /");
    CHECK(strcmp(ui.breadcrumbs[1].label, "tmp") == 0, "second breadcrumb is tmp");
    CHECK(strcmp(ui.breadcrumbs[ui.breadcrumb_count - 1U].full_path, root_dir) == 0,
          "last breadcrumb matches root_dir");

    /* Hidden-file toggle */
    CHECK(kira_files_ui_toggle_hidden(&ui) == KIRA_FILES_UI_OK, "toggle_hidden on");
    CHECK(ui.show_hidden == true, "show_hidden is now true");
    CHECK(ui.entry_count == 8U, "8 entries with hidden files shown");
    CHECK(ui.hidden_skipped == 0U, "0 hidden items skipped when show_hidden=true");
    CHECK(kira_files_ui_select_name(&ui, ".secret_file") == KIRA_FILES_UI_OK, "can select .secret_file");
    CHECK(kira_files_ui_selected(&ui)->is_hidden == true, "selected .secret_file has is_hidden=true");
    CHECK(kira_files_ui_set_show_hidden(&ui, false) == KIRA_FILES_UI_OK, "hide hidden files again");
    CHECK(ui.entry_count == 6U, "back to 6 visible entries");

    /* Sort by SIZE descending, dirs_first = true */
    CHECK(kira_files_ui_set_sort(&ui, KIRA_FILES_SORT_SIZE, true, true) == KIRA_FILES_UI_OK,
          "sort SIZE desc dirs_first=true");
    CHECK(ui.entries[0].is_dir && ui.entries[1].is_dir && ui.entries[2].is_dir,
          "dirs remain first in SIZE desc");
    CHECK(strcmp(ui.entries[3].name, "gamma.bin") == 0, "largest file gamma.bin (2048) first among files");
    CHECK(strcmp(ui.entries[4].name, "delta.sh") == 0, "second largest file delta.sh (500)");
    CHECK(strcmp(ui.entries[5].name, "beta.txt") == 0, "smallest file beta.txt (100)");

    /* Sort by MTIME ascending, dirs_first = true */
    /* mtimes: beta.txt=1700000300, delta.sh=1700000100, gamma.bin=1700000200 */
    CHECK(kira_files_ui_set_sort(&ui, KIRA_FILES_SORT_MTIME, false, true) == KIRA_FILES_UI_OK,
          "sort MTIME asc dirs_first=true");
    CHECK(strcmp(ui.entries[3].name, "delta.sh") == 0, "oldest file delta.sh first in MTIME asc");
    CHECK(strcmp(ui.entries[4].name, "gamma.bin") == 0, "middle mtime gamma.bin second");
    CHECK(strcmp(ui.entries[5].name, "beta.txt") == 0, "newest file beta.txt third");

    /* Sort by NAME ascending, dirs_first = false (mixed dirs and files) */
    CHECK(kira_files_ui_set_sort(&ui, KIRA_FILES_SORT_NAME, false, false) == KIRA_FILES_UI_OK,
          "sort NAME asc dirs_first=false");
    CHECK(strcmp(ui.entries[0].name, "alpha_dir") == 0, "mixed 0: alpha_dir");
    CHECK(strcmp(ui.entries[1].name, "beta.txt") == 0, "mixed 1: beta.txt");
    CHECK(strcmp(ui.entries[2].name, "delta.sh") == 0, "mixed 2: delta.sh");
    CHECK(strcmp(ui.entries[3].name, "empty_dir") == 0, "mixed 3: empty_dir");
    CHECK(strcmp(ui.entries[4].name, "gamma.bin") == 0, "mixed 4: gamma.bin");
    CHECK(strcmp(ui.entries[5].name, "Zeta_dir") == 0, "mixed 5: Zeta_dir");

    /* Restore dirs_first = true, NAME asc */
    CHECK(kira_files_ui_set_sort(&ui, KIRA_FILES_SORT_NAME, false, true) == KIRA_FILES_UI_OK,
          "restore NAME asc dirs_first=true");

    /* Cursor & viewport clamping */
    CHECK(kira_files_ui_set_viewport(&ui, 3U) == KIRA_FILES_UI_OK, "set viewport to 3 rows");
    CHECK(kira_files_ui_cursor_top(&ui) == KIRA_FILES_UI_OK, "cursor_top");
    CHECK(ui.cursor == 0U && ui.scroll_offset == 0U, "at top cursor=0 scroll=0");
    CHECK(kira_files_ui_cursor_up(&ui) == KIRA_FILES_UI_OK && ui.cursor == 0U, "cursor_up clamps at 0");

    CHECK(kira_files_ui_cursor_down(&ui) == KIRA_FILES_UI_OK && ui.cursor == 1U, "cursor_down -> 1");
    CHECK(kira_files_ui_cursor_down(&ui) == KIRA_FILES_UI_OK && ui.cursor == 2U, "cursor_down -> 2");
    CHECK(ui.scroll_offset == 0U, "scroll_offset still 0 at cursor=2 with viewport=3");
    CHECK(kira_files_ui_cursor_down(&ui) == KIRA_FILES_UI_OK && ui.cursor == 3U, "cursor_down -> 3");
    CHECK(ui.scroll_offset == 1U, "scroll_offset advances to 1 at cursor=3");
    CHECK(kira_files_ui_cursor_bottom(&ui) == KIRA_FILES_UI_OK && ui.cursor == 5U, "cursor_bottom -> 5");
    CHECK(ui.scroll_offset == 3U, "scroll_offset clamps to 3 at bottom");
    CHECK(kira_files_ui_cursor_down(&ui) == KIRA_FILES_UI_OK && ui.cursor == 5U, "cursor_down clamps at end");

    /* Enter on a file returns NOT_DIR and populates activated path */
    char activated[KIRA_FILES_UI_PATH_MAX];
    CHECK(kira_files_ui_select_name(&ui, "beta.txt") == KIRA_FILES_UI_OK, "select beta.txt");
    CHECK(kira_files_ui_enter(&ui, activated, sizeof(activated)) == KIRA_FILES_UI_ERR_NOT_DIR,
          "enter on file returns NOT_DIR");
    CHECK(strstr(activated, "/beta.txt") != NULL, "activated file path populated");
    CHECK(strcmp(ui.current_path, root_dir) == 0, "current_path unchanged after file activation");

    /* Enter into alpha_dir -> nested_dir -> parent back -> remembers selection! */
    CHECK(kira_files_ui_select_name(&ui, "alpha_dir") == KIRA_FILES_UI_OK, "select alpha_dir");
    CHECK(kira_files_ui_enter(&ui, activated, sizeof(activated)) == KIRA_FILES_UI_OK, "enter alpha_dir");
    CHECK(activated[0] == '\0', "activated cleared when entering dir");
    CHECK(ui.entry_count == 2U, "alpha_dir has 2 visible entries (nested_dir, inside.txt)");
    CHECK(strcmp(ui.entries[0].name, "nested_dir") == 0, "first entry in alpha_dir is nested_dir");

    CHECK(kira_files_ui_enter(&ui, NULL, 0U) == KIRA_FILES_UI_OK, "enter nested_dir");
    CHECK(ui.entry_count == 1U && strcmp(ui.entries[0].name, "leaf.md") == 0, "nested_dir contains leaf.md");

    /* Jump directly back to root_dir via breadcrumb */
    size_t root_crumb_idx = ui.breadcrumb_count - 3U; /* root_dir / alpha_dir / nested_dir */
    CHECK(strcmp(ui.breadcrumbs[root_crumb_idx].full_path, root_dir) == 0, "breadcrumb matches root_dir");
    CHECK(kira_files_ui_open_breadcrumb(&ui, root_crumb_idx) == KIRA_FILES_UI_OK, "open_breadcrumb to root_dir");
    CHECK(strcmp(ui.current_path, root_dir) == 0, "returned to root_dir via breadcrumb");

    /* Enter empty_dir and test cursor on empty dir + parent selection memory */
    CHECK(kira_files_ui_select_name(&ui, "empty_dir") == KIRA_FILES_UI_OK, "select empty_dir");
    CHECK(kira_files_ui_enter(&ui, NULL, 0U) == KIRA_FILES_UI_OK, "enter empty_dir");
    CHECK(ui.entry_count == 0U, "empty_dir has 0 entries");
    CHECK(kira_files_ui_selected(&ui) == NULL, "selected is NULL in empty_dir");
    CHECK(kira_files_ui_cursor_down(&ui) == KIRA_FILES_UI_ERR_EMPTY, "cursor_down returns EMPTY");
    CHECK(kira_files_ui_parent(&ui) == KIRA_FILES_UI_OK, "parent from empty_dir");
    CHECK(strcmp(ui.current_path, root_dir) == 0, "parent returned to root_dir");
    CHECK(kira_files_ui_selected(&ui) != NULL &&
          strcmp(kira_files_ui_selected(&ui)->name, "empty_dir") == 0,
          "parent remembers previously exited directory (empty_dir)");

    /* Substring filter */
    CHECK(kira_files_ui_set_filter(&ui, "DIR") == KIRA_FILES_UI_OK, "set case-insensitive filter 'DIR'");
    CHECK(ui.entry_count == 3U, "filter 'DIR' matches 3 dirs");
    CHECK(kira_files_ui_set_filter(&ui, "") == KIRA_FILES_UI_OK, "clear filter");
    CHECK(ui.entry_count == 6U, "clearing filter restores 6 entries");

    /* Error handling */
    CHECK(kira_files_ui_open(&ui, "/tmp/kira_files_ui_definitely_missing_999999") == KIRA_FILES_UI_ERR_NOT_FOUND,
          "missing path returns NOT_FOUND");
    CHECK(kira_files_ui_open(&ui, "/") == KIRA_FILES_UI_OK, "open filesystem root /");
    CHECK(kira_files_ui_parent(&ui) == KIRA_FILES_UI_ERR_AT_ROOT, "parent at / returns AT_ROOT");

    kira_files_ui_destroy(&ui);
    CHECK(ui.entries == NULL && ui.entry_count == 0U, "destroy releases entries cleanly");
}

int main(void) {
    char tmpl[] = "/tmp/kira_files_ui_test_XXXXXX";
    char *root_dir = mkdtemp(tmpl);
    if (!root_dir) {
        fprintf(stderr, "FATAL: mkdtemp failed\n");
        return 1;
    }

    /* Populate fixture hierarchy */
    char p[KIRA_FILES_UI_PATH_MAX];
    bool ok = true;

    snprintf(p, sizeof(p), "%s/alpha_dir", root_dir);
    ok = ok && (mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/alpha_dir/nested_dir", root_dir);
    ok = ok && (mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/alpha_dir/nested_dir/leaf.md", root_dir);
    ok = ok && write_fixture_file(p, 42U, 1700000400, 0644);
    snprintf(p, sizeof(p), "%s/alpha_dir/inside.txt", root_dir);
    ok = ok && write_fixture_file(p, 16U, 1700000401, 0644);

    snprintf(p, sizeof(p), "%s/Zeta_dir", root_dir);
    ok = ok && (mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/empty_dir", root_dir);
    ok = ok && (mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.hidden_dir", root_dir);
    ok = ok && (mkdir(p, 0755) == 0);

    snprintf(p, sizeof(p), "%s/beta.txt", root_dir);
    ok = ok && write_fixture_file(p, 100U, 1700000300, 0644);
    snprintf(p, sizeof(p), "%s/delta.sh", root_dir);
    ok = ok && write_fixture_file(p, 500U, 1700000100, 0755);
    snprintf(p, sizeof(p), "%s/gamma.bin", root_dir);
    ok = ok && write_fixture_file(p, 2048U, 1700000200, 0644);
    snprintf(p, sizeof(p), "%s/.secret_file", root_dir);
    ok = ok && write_fixture_file(p, 64U, 1700000500, 0600);

    /* Stabilize directory mtimes for deterministic MTIME tests */
    snprintf(p, sizeof(p), "%s/alpha_dir", root_dir);
    ok = ok && set_dir_mtime(p, 1700000150);
    snprintf(p, sizeof(p), "%s/empty_dir", root_dir);
    ok = ok && set_dir_mtime(p, 1700000250);
    snprintf(p, sizeof(p), "%s/Zeta_dir", root_dir);
    ok = ok && set_dir_mtime(p, 1700000350);

    CHECK(ok, "temp fixture setup succeeded");

    test_path_normalization_and_breadcrumbs();
    test_format_and_strings();
    if (ok) {
        test_live_browser_workflow(root_dir);
    }

    /* Always clean up temp directory */
    rm_rf(root_dir);
    struct stat st;
    CHECK(stat(root_dir, &st) != 0, "temp directory cleaned up after tests");

    printf("test_files_ui: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
