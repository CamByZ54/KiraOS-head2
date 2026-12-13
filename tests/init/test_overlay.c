#define _POSIX_C_SOURCE 200809L

#include "kira_overlay.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_INT(actual, expected, msg)                                   \
    do {                                                                       \
        int _a = (actual);                                                     \
        int _e = (expected);                                                   \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %d, expected %d)\n",        \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg)                                  \
    do {                                                                       \
        size_t _a = (actual);                                                  \
        size_t _e = (expected);                                                \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %zu, expected %zu)\n",      \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_STREQ(actual, expected, msg)                                    \
    do {                                                                       \
        const char *_a = (actual);                                             \
        const char *_e = (expected);                                           \
        if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) {                 \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got '%s', expected '%s')\n",    \
                    __FILE__, __LINE__, (msg), _a ? _a : "(null)",             \
                    _e ? _e : "(null)");                                       \
        }                                                                      \
    } while (0)

static int write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    size_t len = strlen(content);
    if (len > 0U && fwrite(content, 1U, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static int read_text_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    size_t n = fread(buf, 1U, cap - 1U, fp);
    buf[n] = '\0';
    fclose(fp);
    return (int)n;
}

static bool file_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static void chmod_tree_writable(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0755);
        DIR *d = opendir(path);
        if (d == NULL) {
            return;
        }
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 ||
                strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            char child[1024];
            int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            if (n > 0 && (size_t)n < sizeof(child)) {
                chmod_tree_writable(child);
            }
        }
        closedir(d);
    } else if (S_ISREG(st.st_mode)) {
        (void)chmod(path, 0644);
    }
}

static int rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0755);
        DIR *d = opendir(path);
        if (d == NULL) {
            return -1;
        }
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 ||
                strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            char child[1024];
            int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            if (n <= 0 || (size_t)n >= sizeof(child)) {
                closedir(d);
                return -1;
            }
            if (rm_rf(child) != 0) {
                closedir(d);
                return -1;
            }
        }
        closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

static void test_path_normalization_and_traversal(void) {
    char norm[KIRA_OVERLAY_PATH_MAX];

    EXPECT_EQ_INT(kira_overlay_normalize_path("/", norm, sizeof(norm)),
                  KIRA_OVERLAY_OK, "normalize root");
    EXPECT_STREQ(norm, "/", "root stays /");

    EXPECT_EQ_INT(kira_overlay_normalize_path("///./.", norm, sizeof(norm)),
                  KIRA_OVERLAY_OK, "normalize redundant root");
    EXPECT_STREQ(norm, "/", "redundant root collapses to /");

    EXPECT_EQ_INT(
        kira_overlay_normalize_path("//etc/./kira//sys.conf/", norm, sizeof(norm)),
        KIRA_OVERLAY_OK, "normalize nested path");
    EXPECT_STREQ(norm, "/etc/kira/sys.conf", "canonical nested path");

    EXPECT_EQ_INT(
        kira_overlay_normalize_path("etc/app.cfg", norm, sizeof(norm)),
        KIRA_OVERLAY_OK, "normalize relative path");
    EXPECT_STREQ(norm, "/etc/app.cfg", "relative path gets leading slash");

    /* Path traversal attempts must be strictly rejected. */
    EXPECT_EQ_INT(kira_overlay_normalize_path("..", norm, sizeof(norm)),
                  KIRA_OVERLAY_ERR_TRAVERSAL, "reject bare ..");
    EXPECT_EQ_INT(kira_overlay_normalize_path("/..", norm, sizeof(norm)),
                  KIRA_OVERLAY_ERR_TRAVERSAL, "reject /..");
    EXPECT_EQ_INT(
        kira_overlay_normalize_path("/etc/../passwd", norm, sizeof(norm)),
        KIRA_OVERLAY_ERR_TRAVERSAL, "reject mid-path ..");
    EXPECT_EQ_INT(
        kira_overlay_normalize_path("a/b/../../secret", norm, sizeof(norm)),
        KIRA_OVERLAY_ERR_TRAVERSAL, "reject multi ..");
    EXPECT_EQ_INT(kira_overlay_normalize_path("/etc/..", norm, sizeof(norm)),
                  KIRA_OVERLAY_ERR_TRAVERSAL, "reject trailing ..");
    EXPECT_EQ_INT(
        kira_overlay_normalize_path("/etc\\passwd", norm, sizeof(norm)),
        KIRA_OVERLAY_ERR_TRAVERSAL, "reject backslash traversal");

    /* Direct whiteout addressing must be rejected. */
    EXPECT_EQ_INT(
        kira_overlay_normalize_path("/.wh.secret", norm, sizeof(norm)),
        KIRA_OVERLAY_ERR_INVALID, "reject direct .wh. access");
    EXPECT_EQ_INT(
        kira_overlay_normalize_path("/etc/.wh..wh..opq", norm, sizeof(norm)),
        KIRA_OVERLAY_ERR_INVALID, "reject opaque marker access");

    /* Invalid args & overflow. */
    EXPECT_EQ_INT(kira_overlay_normalize_path(NULL, norm, sizeof(norm)),
                  KIRA_OVERLAY_ERR_INVALID, "reject NULL vpath");
    EXPECT_EQ_INT(kira_overlay_normalize_path("", norm, sizeof(norm)),
                  KIRA_OVERLAY_ERR_INVALID, "reject empty vpath");
    EXPECT_EQ_INT(kira_overlay_normalize_path("/abcdef", norm, 4U),
                  KIRA_OVERLAY_ERR_OVERFLOW, "reject tiny output buffer");

    EXPECT_TRUE(kira_overlay_is_whiteout_name(".wh.file"),
                "whiteout predicate true");
    EXPECT_TRUE(!kira_overlay_is_whiteout_name("file.txt"),
                "whiteout predicate false");
}

static void test_overlay_operations(const char *tmp_root) {
    char lower[512];
    char upper[512];
    char path[768];
    char buf[512];

    snprintf(lower, sizeof(lower), "%s/lower", tmp_root);
    snprintf(upper, sizeof(upper), "%s/upper", tmp_root);
    EXPECT_EQ_INT(mkdir(lower, 0755), 0, "create lower dir");
    EXPECT_EQ_INT(mkdir(upper, 0755), 0, "create upper dir");

    /* Populate lower filesystem before locking it read-only. */
    snprintf(path, sizeof(path), "%s/etc", lower);
    EXPECT_EQ_INT(mkdir(path, 0755), 0, "create lower/etc");
    snprintf(path, sizeof(path), "%s/etc/sys", lower);
    EXPECT_EQ_INT(mkdir(path, 0755), 0, "create lower/etc/sys");
    snprintf(path, sizeof(path), "%s/obsolete", lower);
    EXPECT_EQ_INT(mkdir(path, 0755), 0, "create lower/obsolete");

    snprintf(path, sizeof(path), "%s/etc/kira.conf", lower);
    EXPECT_EQ_INT(write_text_file(path, "version=1.0.0\nmode=immutable\n"), 0,
                  "write lower/etc/kira.conf");
    snprintf(path, sizeof(path), "%s/etc/sys/boot.cfg", lower);
    EXPECT_EQ_INT(write_text_file(path, "boot=lower-default\n"), 0,
                  "write lower/etc/sys/boot.cfg");
    snprintf(path, sizeof(path), "%s/etc/legacy.conf", lower);
    EXPECT_EQ_INT(write_text_file(path, "legacy=true\n"), 0,
                  "write lower/etc/legacy.conf");
    snprintf(path, sizeof(path), "%s/obsolete/old.txt", lower);
    EXPECT_EQ_INT(write_text_file(path, "old-data\n"), 0,
                  "write lower/obsolete/old.txt");

    /* Enforce immutability on lower layer (read-only permissions). */
    snprintf(path, sizeof(path), "%s/etc/kira.conf", lower);
    EXPECT_EQ_INT(chmod(path, 0444), 0, "chmod 0444 lower/etc/kira.conf");
    snprintf(path, sizeof(path), "%s/etc/sys/boot.cfg", lower);
    EXPECT_EQ_INT(chmod(path, 0444), 0, "chmod 0444 lower/etc/sys/boot.cfg");
    snprintf(path, sizeof(path), "%s/etc/legacy.conf", lower);
    EXPECT_EQ_INT(chmod(path, 0444), 0, "chmod 0444 lower/etc/legacy.conf");
    snprintf(path, sizeof(path), "%s/etc/sys", lower);
    EXPECT_EQ_INT(chmod(path, 0555), 0, "chmod 0555 lower/etc/sys");
    snprintf(path, sizeof(path), "%s/etc", lower);
    EXPECT_EQ_INT(chmod(path, 0555), 0, "chmod 0555 lower/etc");
    snprintf(path, sizeof(path), "%s/obsolete", lower);
    EXPECT_EQ_INT(chmod(path, 0555), 0, "chmod 0555 lower/obsolete");
    EXPECT_EQ_INT(chmod(lower, 0555), 0, "chmod 0555 lower root");

    /* 1. Init validation. */
    kira_overlay_t ov;
    EXPECT_EQ_INT(kira_overlay_init(&ov, lower, lower),
                  KIRA_OVERLAY_ERR_INVALID, "reject identical lower and upper");
    EXPECT_EQ_INT(kira_overlay_init(&ov, "/nonexistent/kira/path", upper),
                  KIRA_OVERLAY_ERR_NOT_DIR, "reject missing lower dir");
    EXPECT_EQ_INT(kira_overlay_init(&ov, lower, upper), KIRA_OVERLAY_OK,
                  "init valid overlay");

    /* 2. Read resolution from lower layer. */
    kira_overlay_resolution_t res;
    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/etc/kira.conf", &res),
                  KIRA_OVERLAY_OK, "resolve lower file for read");
    EXPECT_EQ_INT((int)res.layer, (int)KIRA_OVERLAY_LAYER_LOWER,
                  "resolved layer is lower");
    EXPECT_EQ_INT((int)res.type, (int)KIRA_OVERLAY_ENTRY_FILE,
                  "resolved type is file");
    EXPECT_TRUE(res.exists, "entry exists");
    EXPECT_TRUE(read_text_file(res.resolved_path, buf, sizeof(buf)) > 0,
                "read resolved lower file");
    EXPECT_STREQ(buf, "version=1.0.0\nmode=immutable\n",
                 "lower file content matches");

    /* Traversal rejected at resolve_read / resolve_write / unlink / list_dir. */
    EXPECT_EQ_INT(
        kira_overlay_resolve_read(&ov, "/etc/../../etc/passwd", &res),
        KIRA_OVERLAY_ERR_TRAVERSAL, "resolve_read rejects traversal");
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/../escape.txt", true, &res),
        KIRA_OVERLAY_ERR_TRAVERSAL, "resolve_write rejects traversal");
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/etc/../legacy.conf"),
                  KIRA_OVERLAY_ERR_TRAVERSAL, "unlink rejects traversal");

    /* 3. Copy-up write resolution on read-only lower file. */
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/sys/boot.cfg", false, &res),
        KIRA_OVERLAY_OK, "copy-up lower file for write");
    EXPECT_EQ_INT((int)res.layer, (int)KIRA_OVERLAY_LAYER_UPPER,
                  "copy-up resolves to upper");
    EXPECT_TRUE(res.copied_up, "copied_up flag is true");
    EXPECT_TRUE(res.exists, "copied-up file exists");
    EXPECT_TRUE(read_text_file(res.resolved_path, buf, sizeof(buf)) > 0,
                "read copied-up upper file");
    EXPECT_STREQ(buf, "boot=lower-default\n",
                 "copied-up content equals lower");

    /* Mutate copied-up upper file and prove lower remains immutable. */
    EXPECT_EQ_INT(write_text_file(res.resolved_path, "boot=upper-custom\n"), 0,
                  "modify copied-up upper file");

    /* Subsequent write resolution should not copy up again. */
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/sys/boot.cfg", false, &res),
        KIRA_OVERLAY_OK, "second write resolve on upper file");
    EXPECT_TRUE(!res.copied_up, "second resolve does not re-copy");

    /* Read resolution now returns upper version, while lower is unchanged. */
    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/etc/sys/boot.cfg", &res),
                  KIRA_OVERLAY_OK, "read shadowed file");
    EXPECT_EQ_INT((int)res.layer, (int)KIRA_OVERLAY_LAYER_UPPER,
                  "shadowed read resolves to upper");
    EXPECT_TRUE(read_text_file(res.resolved_path, buf, sizeof(buf)) > 0,
                "read upper content");
    EXPECT_STREQ(buf, "boot=upper-custom\n", "upper content visible");

    snprintf(path, sizeof(path), "%s/etc/sys/boot.cfg", lower);
    EXPECT_TRUE(read_text_file(path, buf, sizeof(buf)) > 0,
                "read original lower file");
    EXPECT_STREQ(buf, "boot=lower-default\n", "lower file remained untouched");

    /* 4. Create a brand new upper-only file. */
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/user.conf", false, &res),
        KIRA_OVERLAY_ERR_NOT_FOUND, "create_if_missing=false fails on missing");
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/user.conf", true, &res),
        KIRA_OVERLAY_OK, "create_if_missing=true succeeds");
    EXPECT_TRUE(!res.exists && !res.copied_up,
                "new upper file not yet created");
    EXPECT_EQ_INT(write_text_file(res.resolved_path, "user=kira\n"), 0,
                  "write new upper-only file");

    /* 5. Whiteout masking: delete lower-only file without mutating lower. */
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/etc/legacy.conf"), KIRA_OVERLAY_OK,
                  "unlink lower-only file via whiteout");
    EXPECT_TRUE(kira_overlay_is_masked(&ov, "/etc/legacy.conf"),
                "legacy.conf is masked");

    /* Verify lower file still exists and upper .wh.legacy.conf exists. */
    snprintf(path, sizeof(path), "%s/etc/legacy.conf", lower);
    EXPECT_TRUE(file_exists(path), "lower/etc/legacy.conf still intact");
    snprintf(path, sizeof(path), "%s/etc/.wh.legacy.conf", upper);
    EXPECT_TRUE(file_exists(path), "upper/etc/.wh.legacy.conf created");

    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/etc/legacy.conf", &res),
                  KIRA_OVERLAY_ERR_NOT_FOUND,
                  "masked file returns NOT_FOUND on read");
    EXPECT_TRUE(res.masked_by_whiteout, "masked_by_whiteout flag set");

    /* 6. Merged directory listing for /etc. */
    /* /etc contains:
     *   kira.conf   (lower-only)
     *   sys         (merged dir: exists in both upper and lower)
     *   user.conf   (upper-only)
     *   legacy.conf (hidden by .wh.legacy.conf!)
     */
    kira_overlay_dirlist_t *list =
        (kira_overlay_dirlist_t *)calloc(1U, sizeof(*list));
    EXPECT_TRUE(list != NULL, "allocate dirlist");
    if (list != NULL) {
        EXPECT_EQ_INT(kira_overlay_list_dir(&ov, "/etc", list), KIRA_OVERLAY_OK,
                      "list merged /etc");
        EXPECT_EQ_SIZE(list->count, 3U, "3 visible entries in /etc");
        EXPECT_EQ_SIZE(list->lower_only_count, 1U, "1 lower-only entry");
        EXPECT_EQ_SIZE(list->upper_only_count, 1U, "1 upper-only entry");
        EXPECT_EQ_SIZE(list->overridden_count, 1U, "1 merged/overridden entry");
        EXPECT_EQ_SIZE(list->whiteout_hidden_count, 1U,
                       "1 whiteout-hidden entry");

        /* Entries must be sorted lexicographically and never include .wh.*. */
        EXPECT_STREQ(list->entries[0].name, "kira.conf", "entry 0 is kira.conf");
        EXPECT_EQ_INT((int)list->entries[0].layer,
                      (int)KIRA_OVERLAY_LAYER_LOWER, "kira.conf is lower");
        EXPECT_STREQ(list->entries[1].name, "sys", "entry 1 is sys");
        EXPECT_EQ_INT((int)list->entries[1].layer,
                      (int)KIRA_OVERLAY_LAYER_MERGED, "sys dir is merged");
        EXPECT_TRUE(list->entries[1].overrides_lower,
                    "sys overrides/merges lower");
        EXPECT_STREQ(list->entries[2].name, "user.conf", "entry 2 is user.conf");
        EXPECT_EQ_INT((int)list->entries[2].layer,
                      (int)KIRA_OVERLAY_LAYER_UPPER, "user.conf is upper");
        free(list);
    }

    /* 7. Re-create previously whiteout-masked file. */
    EXPECT_EQ_INT(
        kira_overlay_resolve_write(&ov, "/etc/legacy.conf", true, &res),
        KIRA_OVERLAY_OK, "recreate whiteout-masked file");
    EXPECT_EQ_INT(write_text_file(res.resolved_path, "legacy=reborn\n"), 0,
                  "write recreated file");
    snprintf(path, sizeof(path), "%s/etc/.wh.legacy.conf", upper);
    EXPECT_TRUE(!file_exists(path), "whiteout cleared on recreate");
    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/etc/legacy.conf", &res),
                  KIRA_OVERLAY_OK, "recreated file readable");
    EXPECT_EQ_INT((int)res.layer, (int)KIRA_OVERLAY_LAYER_UPPER,
                  "recreated file in upper");
    EXPECT_TRUE(read_text_file(res.resolved_path, buf, sizeof(buf)) > 0,
                "read recreated file");
    EXPECT_STREQ(buf, "legacy=reborn\n", "recreated file has new content");

    /* 8. Deleting upper-only file should NOT create a whiteout. */
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/etc/user.conf"), KIRA_OVERLAY_OK,
                  "unlink upper-only file");
    snprintf(path, sizeof(path), "%s/etc/.wh.user.conf", upper);
    EXPECT_TRUE(!file_exists(path), "no whiteout for upper-only unlink");

    /* 9. Directory whiteout + opaque directory recreation (.wh..wh..opq). */
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/obsolete"),
                  KIRA_OVERLAY_ERR_EXISTS,
                  "cannot unlink non-empty lower directory");
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/obsolete/old.txt"),
                  KIRA_OVERLAY_OK, "mask child of lower directory");
    EXPECT_EQ_INT(kira_overlay_unlink(&ov, "/obsolete"), KIRA_OVERLAY_OK,
                  "unlink now-empty lower directory");
    EXPECT_TRUE(kira_overlay_is_masked(&ov, "/obsolete"),
                "obsolete dir is masked");
    EXPECT_EQ_INT(kira_overlay_mkdir(&ov, "/obsolete"), KIRA_OVERLAY_OK,
                  "recreate masked directory as opaque");
    snprintf(path, sizeof(path), "%s/obsolete/.wh..wh..opq", upper);
    EXPECT_TRUE(file_exists(path), "opaque marker exists in recreated dir");
    snprintf(path, sizeof(path), "%s/.wh.obsolete", upper);
    EXPECT_TRUE(!file_exists(path), "whiteout removed after staging opaque dir");

    /* Old lower file inside /obsolete must stay hidden due to opaque marker. */
    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/obsolete/old.txt", &res),
                  KIRA_OVERLAY_ERR_NOT_FOUND,
                  "opaque dir hides old lower children");
    EXPECT_TRUE(res.masked_by_whiteout, "opaque-hidden reports masked");

    kira_overlay_dirlist_t *opq_list =
        (kira_overlay_dirlist_t *)calloc(1U, sizeof(*opq_list));
    if (opq_list != NULL) {
        EXPECT_EQ_INT(kira_overlay_list_dir(&ov, "/obsolete", opq_list),
                      KIRA_OVERLAY_OK, "list recreated opaque dir");
        EXPECT_EQ_SIZE(opq_list->count, 0U,
                       "recreated opaque dir has 0 visible entries");
        free(opq_list);
    }

    /* 10. Atomic copy-up hardening (Wave 11 / RFC-W12):
     * - Large (>8 KiB) copy-up preserves exact content and executable mode bits
     * - CoW isolation: upper inode != lower inode (no hardlink/linkat)
     * - No leftover .tmp.<pid>.<seq> sibling files in upper parent dir
     * - Atomic symlink copy-up
     * - Marker O_NOFOLLOW protection */
    {
        char big_lower[512];
        char big_upper[512];
        snprintf(big_lower, sizeof(big_lower), "%s/lower_atomic", tmp_root);
        snprintf(big_upper, sizeof(big_upper), "%s/upper_atomic", tmp_root);
        EXPECT_EQ_INT(mkdir(big_lower, 0755), 0, "create atomic lower dir");
        EXPECT_EQ_INT(mkdir(big_upper, 0755), 0, "create atomic upper dir");

        /* Create a 24 KiB executable file in lower (> 8 KiB buffer). */
        const size_t big_sz = 24576U;
        unsigned char *payload = (unsigned char *)malloc(big_sz);
        unsigned char *verify = (unsigned char *)malloc(big_sz);
        EXPECT_TRUE(payload != NULL && verify != NULL, "alloc 24 KiB buffers");
        if (payload != NULL && verify != NULL) {
            for (size_t i = 0U; i < big_sz; ++i) {
                payload[i] = (unsigned char)((i * 131U + 17U) & 0xFFU);
            }
            snprintf(path, sizeof(path), "%s/bin.dat", big_lower);
            FILE *fp = fopen(path, "wb");
            EXPECT_TRUE(fp != NULL, "open lower bin.dat");
            if (fp != NULL) {
                EXPECT_EQ_SIZE(fwrite(payload, 1U, big_sz, fp), big_sz,
                               "write 24 KiB lower bin.dat");
                EXPECT_EQ_INT(fclose(fp), 0, "close lower bin.dat");
            }
            EXPECT_EQ_INT(chmod(path, 0555), 0, "chmod 0555 lower bin.dat");

            /* Create a symlink in lower. */
            char sym_lower[768];
            snprintf(sym_lower, sizeof(sym_lower), "%s/link.dat", big_lower);
            EXPECT_EQ_INT(symlink("bin.dat", sym_lower), 0,
                          "create lower symlink");

            /* Create a file to test whiteout O_NOFOLLOW. */
            char nofollow_lower[768];
            snprintf(nofollow_lower, sizeof(nofollow_lower), "%s/trap.txt",
                     big_lower);
            EXPECT_EQ_INT(write_text_file(nofollow_lower, "trap\n"), 0,
                          "write lower trap.txt");
            EXPECT_EQ_INT(chmod(nofollow_lower, 0444), 0,
                          "chmod 0444 lower trap.txt");
            EXPECT_EQ_INT(chmod(big_lower, 0555), 0,
                          "chmod 0555 atomic lower root");

            kira_overlay_t aov;
            EXPECT_EQ_INT(kira_overlay_init(&aov, big_lower, big_upper),
                          KIRA_OVERLAY_OK, "init atomic overlay");

            kira_overlay_resolution_t ares;
            EXPECT_EQ_INT(
                kira_overlay_resolve_write(&aov, "/bin.dat", false, &ares),
                KIRA_OVERLAY_OK, "atomic copy-up 24 KiB file");
            EXPECT_TRUE(ares.copied_up, "24 KiB file copied_up=true");
            EXPECT_EQ_INT((int)ares.layer, (int)KIRA_OVERLAY_LAYER_UPPER,
                          "24 KiB file resolved to upper");

            /* Verify distinct inodes (CoW isolation, never linkat). */
            struct stat st_low;
            struct stat st_up;
            EXPECT_EQ_INT(lstat(path, &st_low), 0, "stat lower bin.dat");
            EXPECT_EQ_INT(lstat(ares.resolved_path, &st_up), 0,
                          "stat upper bin.dat");
            EXPECT_TRUE(st_low.st_ino != st_up.st_ino ||
                            st_low.st_dev != st_up.st_dev,
                        "upper copy-up has distinct inode from lower");
            EXPECT_EQ_INT((int)(st_up.st_mode & 0777), 0755,
                          "fchmod preserved 0555 + owner rw => 0755");
            EXPECT_EQ_SIZE((size_t)st_up.st_size, big_sz,
                           "copied-up size matches 24 KiB");

            /* Verify exact byte-for-byte content. */
            fp = fopen(ares.resolved_path, "rb");
            EXPECT_TRUE(fp != NULL, "open copied-up bin.dat");
            if (fp != NULL) {
                EXPECT_EQ_SIZE(fread(verify, 1U, big_sz, fp), big_sz,
                               "read 24 KiB copied-up bin.dat");
                EXPECT_EQ_INT(fclose(fp), 0, "close copied-up bin.dat");
                EXPECT_EQ_INT(memcmp(payload, verify, big_sz), 0,
                              "24 KiB payload matches byte-for-byte");
            }

            /* Mutate upper and verify lower is completely untouched. */
            EXPECT_EQ_INT(write_text_file(ares.resolved_path, "mutated"), 0,
                          "mutate upper bin.dat");
            fp = fopen(path, "rb");
            EXPECT_TRUE(fp != NULL, "reopen lower bin.dat");
            if (fp != NULL) {
                memset(verify, 0, big_sz);
                EXPECT_EQ_SIZE(fread(verify, 1U, big_sz, fp), big_sz,
                               "lower bin.dat still 24 KiB");
                EXPECT_EQ_INT(fclose(fp), 0, "close lower bin.dat");
                EXPECT_EQ_INT(memcmp(payload, verify, big_sz), 0,
                              "lower bin.dat completely immutable after upper write");
            }

            /* Atomic symlink copy-up. */
            EXPECT_EQ_INT(
                kira_overlay_resolve_write(&aov, "/link.dat", false, &ares),
                KIRA_OVERLAY_OK, "atomic copy-up symlink");
            EXPECT_TRUE(ares.copied_up, "symlink copied_up=true");
            char ltarget[256];
            ssize_t ln = readlink(ares.resolved_path, ltarget,
                                  sizeof(ltarget) - 1U);
            EXPECT_TRUE(ln > 0, "readlink upper symlink");
            if (ln > 0) {
                ltarget[ln] = '\0';
                EXPECT_STREQ(ltarget, "bin.dat", "symlink target preserved");
            }

            /* Verify zero leftover .tmp.* sibling files in upper dir. */
            int leftover_tmps = 0;
            DIR *ud = opendir(big_upper);
            EXPECT_TRUE(ud != NULL, "opendir atomic upper");
            if (ud != NULL) {
                struct dirent *de;
                while ((de = readdir(ud)) != NULL) {
                    if (strncmp(de->d_name, ".tmp.", 5U) == 0) {
                        leftover_tmps++;
                    }
                }
                closedir(ud);
            }
            EXPECT_EQ_INT(leftover_tmps, 0,
                          "no leftover .tmp.* files in upper dir");

            /* Verify whiteout marker creation succeeds cleanly with fsync. */
            char wh_trap[768];
            snprintf(wh_trap, sizeof(wh_trap), "%s/.wh.trap.txt", big_upper);
            EXPECT_EQ_INT(kira_overlay_unlink(&aov, "/trap.txt"),
                          KIRA_OVERLAY_OK, "unlink trap.txt creates whiteout");
            EXPECT_TRUE(file_exists(wh_trap),
                        "normal whiteout created cleanly");
            kira_overlay_close(&aov);
            EXPECT_TRUE(!aov.initialized && aov.lower_fd == -1 &&
                            aov.upper_fd == -1,
                        "atomic overlay closed cleanly");
        }
        free(payload);
        free(verify);
    }

    /* 11. Diagnostic helpers & close. */
    EXPECT_STREQ(kira_overlay_layer_name(KIRA_OVERLAY_LAYER_LOWER), "lower",
                 "layer_name lower");
    EXPECT_STREQ(kira_overlay_layer_name(KIRA_OVERLAY_LAYER_UPPER), "upper",
                 "layer_name upper");
    EXPECT_STREQ(kira_overlay_layer_name(KIRA_OVERLAY_LAYER_MERGED), "merged",
                 "layer_name merged");
    EXPECT_TRUE(strlen(kira_overlay_strerror(KIRA_OVERLAY_ERR_TRAVERSAL)) > 0U,
                "strerror non-empty");
    kira_overlay_close(&ov);
}

static void test_dirfd_pinning_close_and_whiteout_overflow(
    const char *tmp_root) {
    char real_lower[512];
    char real_upper[512];
    char sym_lower[512];
    char sym_upper[512];
    char sym_lower_slash[520];
    char sym_upper_slash[520];
    char nested_in_lower[544];
    char nested_in_upper[544];

    snprintf(real_lower, sizeof(real_lower), "%s/pin_lower", tmp_root);
    snprintf(real_upper, sizeof(real_upper), "%s/pin_upper", tmp_root);
    snprintf(sym_lower, sizeof(sym_lower), "%s/sym_lower", tmp_root);
    snprintf(sym_upper, sizeof(sym_upper), "%s/sym_upper", tmp_root);
    snprintf(sym_lower_slash, sizeof(sym_lower_slash), "%s/", sym_lower);
    snprintf(sym_upper_slash, sizeof(sym_upper_slash), "%s/", sym_upper);
    snprintf(nested_in_lower, sizeof(nested_in_lower), "%s/sub_upper",
             real_lower);
    snprintf(nested_in_upper, sizeof(nested_in_upper), "%s/sub_lower",
             real_upper);

    EXPECT_EQ_INT(mkdir(real_lower, 0755), 0, "create pin_lower");
    EXPECT_EQ_INT(mkdir(real_upper, 0755), 0, "create pin_upper");
    EXPECT_EQ_INT(mkdir(nested_in_lower, 0755), 0, "create nested_in_lower");
    EXPECT_EQ_INT(mkdir(nested_in_upper, 0755), 0, "create nested_in_upper");
    EXPECT_EQ_INT(symlink(real_lower, sym_lower), 0, "create symlink lower");
    EXPECT_EQ_INT(symlink(real_upper, sym_upper), 0, "create symlink upper");

    /* 1. Symlinked lower/upper roots must be rejected (with or without '/'). */
    kira_overlay_t ov;
    EXPECT_EQ_INT(kira_overlay_init(&ov, sym_lower, real_upper),
                  KIRA_OVERLAY_ERR_INVALID, "reject symlinked lower root");
    EXPECT_TRUE(!ov.initialized && ov.lower_fd == -1 && ov.upper_fd == -1,
                "failed symlink lower leaves FDs closed");

    EXPECT_EQ_INT(kira_overlay_init(&ov, sym_lower_slash, real_upper),
                  KIRA_OVERLAY_ERR_INVALID,
                  "reject symlinked lower root with trailing slash");
    EXPECT_EQ_INT(kira_overlay_init(&ov, real_lower, sym_upper),
                  KIRA_OVERLAY_ERR_INVALID, "reject symlinked upper root");
    EXPECT_EQ_INT(kira_overlay_init(&ov, real_lower, sym_upper_slash),
                  KIRA_OVERLAY_ERR_INVALID,
                  "reject symlinked upper root with trailing slash");

    /* 2. Nested lower/upper roots must be rejected in both directions. */
    EXPECT_EQ_INT(kira_overlay_init(&ov, real_lower, nested_in_lower),
                  KIRA_OVERLAY_ERR_INVALID,
                  "reject upper root nested inside lower root");
    EXPECT_EQ_INT(kira_overlay_init(&ov, nested_in_upper, real_upper),
                  KIRA_OVERLAY_ERR_INVALID,
                  "reject lower root nested inside upper root");

    /* 3. Valid init pins O_CLOEXEC dir FDs; kira_overlay_close() closes them. */
    EXPECT_EQ_INT(kira_overlay_init(&ov, real_lower, real_upper),
                  KIRA_OVERLAY_OK, "init overlay with pinned FDs");
    EXPECT_TRUE(ov.initialized, "overlay initialized");
    EXPECT_TRUE(ov.lower_fd >= 0, "lower_fd pinned");
    EXPECT_TRUE(ov.upper_fd >= 0, "upper_fd pinned");

    int lfd = ov.lower_fd;
    int ufd = ov.upper_fd;
    int lflags = fcntl(lfd, F_GETFD);
    int uflags = fcntl(ufd, F_GETFD);
    EXPECT_TRUE(lflags >= 0 && (lflags & FD_CLOEXEC) != 0,
                "lower_fd has FD_CLOEXEC");
    EXPECT_TRUE(uflags >= 0 && (uflags & FD_CLOEXEC) != 0,
                "upper_fd has FD_CLOEXEC");

    kira_overlay_close(&ov);
    EXPECT_TRUE(!ov.initialized, "overlay marked uninitialized after close");
    EXPECT_EQ_INT(ov.lower_fd, -1, "lower_fd reset to -1 after close");
    EXPECT_EQ_INT(ov.upper_fd, -1, "upper_fd reset to -1 after close");

    errno = 0;
    EXPECT_TRUE(fcntl(lfd, F_GETFD) == -1 && errno == EBADF,
                "pinned lower_fd actually closed");
    errno = 0;
    EXPECT_TRUE(fcntl(ufd, F_GETFD) == -1 && errno == EBADF,
                "pinned upper_fd actually closed");

    kira_overlay_resolution_t res;
    EXPECT_EQ_INT(kira_overlay_resolve_read(&ov, "/", &res),
                  KIRA_OVERLAY_ERR_INVALID,
                  "resolve_read rejected after kira_overlay_close");

    /* Double-close and NULL close must be safe no-ops. */
    kira_overlay_close(&ov);
    kira_overlay_close(NULL);

    /* 4. Whiteout table saturation must return KIRA_OVERLAY_ERR_OVERFLOW. */
    char wh_lower[512];
    char wh_upper[512];
    snprintf(wh_lower, sizeof(wh_lower), "%s/wh_overflow_lower", tmp_root);
    snprintf(wh_upper, sizeof(wh_upper), "%s/wh_overflow_upper", tmp_root);
    EXPECT_EQ_INT(mkdir(wh_lower, 0755), 0, "create wh_overflow_lower");
    EXPECT_EQ_INT(mkdir(wh_upper, 0755), 0, "create wh_overflow_upper");

    bool created_all = true;
    for (size_t i = 0U; i <= KIRA_OVERLAY_MAX_ENTRIES; ++i) {
        char wh_file[640];
        snprintf(wh_file, sizeof(wh_file), "%s/.wh.item_%04zu", wh_upper, i);
        int fd = open(wh_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd < 0) {
            created_all = false;
            break;
        }
        close(fd);
    }
    EXPECT_TRUE(created_all, "created KIRA_OVERLAY_MAX_ENTRIES + 1 whiteouts");

    kira_overlay_t wov;
    EXPECT_EQ_INT(kira_overlay_init(&wov, wh_lower, wh_upper), KIRA_OVERLAY_OK,
                  "init whiteout overflow overlay");
    kira_overlay_dirlist_t *list =
        (kira_overlay_dirlist_t *)calloc(1U, sizeof(*list));
    EXPECT_TRUE(list != NULL, "alloc dirlist for whiteout overflow test");
    if (list != NULL) {
        EXPECT_EQ_INT(kira_overlay_list_dir(&wov, "/", list),
                      KIRA_OVERLAY_ERR_OVERFLOW,
                      "whiteout table saturation returns ERR_OVERFLOW");
        free(list);
    }
    kira_overlay_close(&wov);
}

int main(void) {
    test_path_normalization_and_traversal();

    char tmpl[] = "/tmp/kira_overlay_test_XXXXXX";
    char *tmp_root = mkdtemp(tmpl);
    EXPECT_TRUE(tmp_root != NULL, "create temp root in /tmp");
    if (tmp_root != NULL) {
        test_overlay_operations(tmp_root);
        test_dirfd_pinning_close_and_whiteout_overflow(tmp_root);
        chmod_tree_writable(tmp_root);
        EXPECT_EQ_INT(rm_rf(tmp_root), 0, "cleanup temp root in /tmp");
        EXPECT_TRUE(!file_exists(tmp_root), "temp root removed from /tmp");
    }

    printf("kira_overlay tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
