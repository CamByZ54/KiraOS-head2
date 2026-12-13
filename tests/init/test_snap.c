#define _POSIX_C_SOURCE 200809L

#include "kira_snap.h"

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
/* Temp directory helpers (pure POSIX, cleaned up completely)                */
/* ------------------------------------------------------------------------- */

static bool path_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static bool write_file_bytes(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }
    bool ok = (len == 0U) || (fwrite(data, 1U, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

static bool write_file_str(const char *path, const char *text) {
    return write_file_bytes(path, text, strlen(text));
}

static int rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) {
        return -1;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            closedir(dir);
            return -1;
        }
        if (rm_rf(child) != 0) {
            closedir(dir);
            return -1;
        }
    }
    closedir(dir);
    return rmdir(path);
}

static const kira_snap_diff_entry_t *find_diff_entry(const kira_snap_diff_t *diff,
                                                     const char *rel_path) {
    for (size_t i = 0U; i < diff->count; ++i) {
        if (strcmp(diff->entries[i].rel_path, rel_path) == 0) {
            return &diff->entries[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Test suites                                                               */
/* ------------------------------------------------------------------------- */

static void test_fnv1a_vectors(void) {
    /* Standard 64-bit FNV-1a reference vectors */
    CHECK(kira_snap_fnv1a_buffer("", 0U) == 0xcbf29ce484222325ULL,
          "FNV-1a empty buffer vector");
    CHECK(kira_snap_fnv1a_buffer("a", 1U) == 0xaf63dc4c8601ec8cULL,
          "FNV-1a 'a' vector");
    CHECK(kira_snap_fnv1a_buffer("foobar", 6U) == 0x85944171f73967e8ULL,
          "FNV-1a 'foobar' vector");

    /* Incremental update matches single-shot buffer hash */
    uint64_t h = kira_snap_fnv1a_init();
    h = kira_snap_fnv1a_update(h, "foo", 3U);
    h = kira_snap_fnv1a_update(h, "bar", 3U);
    CHECK(h == 0x85944171f73967e8ULL, "FNV-1a incremental update matches single-shot");
}

static void test_argument_validation(void) {
    kira_snap_manifest_t m;
    kira_snap_diff_t d;
    uint64_t h = 0U;

    CHECK(kira_snap_scan(NULL, &m) == KIRA_SNAP_ERR_ARGS, "scan NULL dir rejected");
    CHECK(kira_snap_scan("", &m) == KIRA_SNAP_ERR_ARGS, "scan empty dir rejected");
    CHECK(kira_snap_scan("/tmp", NULL) == KIRA_SNAP_ERR_ARGS, "scan NULL manifest rejected");
    CHECK(kira_snap_scan("/tmp/kira_snap_nonexistent_dir_999999", &m) == KIRA_SNAP_ERR_IO,
          "scan nonexistent dir returns IO error");

    CHECK(kira_snap_hash_file(NULL, &h, NULL) == KIRA_SNAP_ERR_ARGS,
          "hash_file NULL path rejected");
    CHECK(kira_snap_hash_file("/tmp/kira_snap_missing_file", NULL, NULL) == KIRA_SNAP_ERR_ARGS,
          "hash_file NULL out_hash rejected");

    CHECK(kira_snap_diff(NULL, &m, &d) == KIRA_SNAP_ERR_ARGS, "diff NULL old rejected");
    CHECK(kira_snap_diff(&m, NULL, &d) == KIRA_SNAP_ERR_ARGS, "diff NULL new rejected");
    CHECK(kira_snap_diff(&m, &m, NULL) == KIRA_SNAP_ERR_ARGS, "diff NULL out rejected");

    CHECK(kira_snap_save(NULL, "/tmp/x") == KIRA_SNAP_ERR_ARGS, "save NULL manifest rejected");
    CHECK(kira_snap_save(&m, NULL) == KIRA_SNAP_ERR_ARGS, "save NULL path rejected");
    CHECK(kira_snap_load(NULL, &m) == KIRA_SNAP_ERR_ARGS, "load NULL path rejected");
    CHECK(kira_snap_load("/tmp/x", NULL) == KIRA_SNAP_ERR_ARGS, "load NULL manifest rejected");

    CHECK(strcmp(kira_snap_status_name(KIRA_SNAP_ADDED), "ADDED") == 0, "status name ADDED");
    CHECK(strcmp(kira_snap_status_name(KIRA_SNAP_MODIFIED), "MODIFIED") == 0, "status name MODIFIED");
    CHECK(strcmp(kira_snap_status_name(KIRA_SNAP_DELETED), "DELETED") == 0, "status name DELETED");
    CHECK(strcmp(kira_snap_status_name(KIRA_SNAP_UNCHANGED), "UNCHANGED") == 0, "status name UNCHANGED");
    CHECK(kira_snap_strerror(KIRA_SNAP_OK) != NULL, "strerror OK non-NULL");
    CHECK(kira_snap_strerror(KIRA_SNAP_ERR_CORRUPT) != NULL, "strerror CORRUPT non-NULL");
}

static void test_end_to_end_snapshot_diff_and_serialization(void) {
    char root_tpl[] = "/tmp/kira_snap_test_XXXXXX";
    char *root = mkdtemp(root_tpl);
    CHECK(root != NULL, "created real temp directory in /tmp");
    if (!root) {
        return;
    }

    char data_dir[512];
    char empty_dir[512];
    char manifest_v1_path[512];
    char manifest_v1_tmp[512];
    char corrupt_path[512];
    char p[1024];

    snprintf(data_dir, sizeof(data_dir), "%s/tree", root);
    snprintf(empty_dir, sizeof(empty_dir), "%s/empty", root);
    snprintf(manifest_v1_path, sizeof(manifest_v1_path), "%s/snap_v1.manifest", root);
    snprintf(manifest_v1_tmp, sizeof(manifest_v1_tmp), "%s/snap_v1.manifest.tmp", root);
    snprintf(corrupt_path, sizeof(corrupt_path), "%s/corrupt.manifest", root);

    CHECK(mkdir(data_dir, 0700) == 0, "mkdir data_dir");
    CHECK(mkdir(empty_dir, 0700) == 0, "mkdir empty_dir");

    /* 1. Empty directory scan */
    kira_snap_manifest_t empty_snap;
    CHECK(kira_snap_scan(empty_dir, &empty_snap) == KIRA_SNAP_OK, "scan empty dir succeeds");
    CHECK(empty_snap.count == 0U, "empty dir has 0 entries");
    CHECK(empty_snap.total_bytes == 0U, "empty dir has 0 total bytes");

    /* 2. Populate directory tree with nested dirs, binary data, empty file, and spaces */
    snprintf(p, sizeof(p), "%s/sub", data_dir);
    CHECK(mkdir(p, 0700) == 0, "mkdir sub");
    snprintf(p, sizeof(p), "%s/sub/deep", data_dir);
    CHECK(mkdir(p, 0700) == 0, "mkdir sub/deep");

    snprintf(p, sizeof(p), "%s/alpha.txt", data_dir);
    CHECK(write_file_str(p, "foobar"), "write alpha.txt");

    snprintf(p, sizeof(p), "%s/delete_me.txt", data_dir);
    CHECK(write_file_str(p, "temporary payload to delete"), "write delete_me.txt");

    snprintf(p, sizeof(p), "%s/same_size.txt", data_dir);
    CHECK(write_file_str(p, "hello"), "write same_size.txt");

    snprintf(p, sizeof(p), "%s/sub/empty.dat", data_dir);
    CHECK(write_file_bytes(p, "", 0U), "write sub/empty.dat");

    const uint8_t bin_payload[6] = {0x00U, 0x01U, 0x02U, 0xffU, 0xfeU, 0x42U};
    snprintf(p, sizeof(p), "%s/sub/deep/bin file.bin", data_dir);
    CHECK(write_file_bytes(p, bin_payload, sizeof(bin_payload)),
          "write sub/deep/bin file.bin (with space & NUL byte)");

    /* Symlink should be skipped safely (no loop, not counted as regular file) */
    snprintf(p, sizeof(p), "%s/loop_link", data_dir);
    CHECK(symlink(data_dir, p) == 0, "create directory symlink to verify safe skip");

    /* Verify scanning a regular file returns NOT_DIR */
    snprintf(p, sizeof(p), "%s/alpha.txt", data_dir);
    kira_snap_manifest_t bad_snap;
    CHECK(kira_snap_scan(p, &bad_snap) == KIRA_SNAP_ERR_NOT_DIR,
          "scan on regular file returns NOT_DIR");

    /* 3. Scan snapshot v1 */
    kira_snap_manifest_t snap1;
    CHECK(kira_snap_scan(data_dir, &snap1) == KIRA_SNAP_OK, "scan tree v1 succeeds");
    CHECK(snap1.count == 5U, "v1 manifest has 5 regular files (symlink skipped)");

    /* Verify lexicographical sorting */
    bool sorted = true;
    for (size_t i = 1U; i < snap1.count; ++i) {
        if (strcmp(snap1.entries[i - 1U].rel_path, snap1.entries[i].rel_path) >= 0) {
            sorted = false;
            break;
        }
    }
    CHECK(sorted, "v1 manifest entries are strictly lexicographically sorted");

    const kira_snap_entry_t *e_alpha = kira_snap_find(&snap1, "alpha.txt");
    CHECK(e_alpha != NULL, "binary search finds alpha.txt");
    if (e_alpha) {
        CHECK(e_alpha->size == 6U, "alpha.txt size == 6");
        CHECK(e_alpha->hash == 0x85944171f73967e8ULL, "alpha.txt FNV-1a hash matches 'foobar'");
        CHECK(e_alpha->mtime > 0, "alpha.txt mtime is populated");
    }

    const kira_snap_entry_t *e_bin = kira_snap_find(&snap1, "sub/deep/bin file.bin");
    CHECK(e_bin != NULL, "binary search finds nested file with space");
    if (e_bin) {
        CHECK(e_bin->size == sizeof(bin_payload), "binary file size == 6");
        CHECK(e_bin->hash == kira_snap_fnv1a_buffer(bin_payload, sizeof(bin_payload)),
              "binary file FNV-1a hash matches buffer");
    }

    const kira_snap_entry_t *e_empty = kira_snap_find(&snap1, "sub/empty.dat");
    CHECK(e_empty != NULL && e_empty->size == 0U && e_empty->hash == KIRA_SNAP_FNV1A_OFFSET,
          "empty file has size 0 and FNV-1a offset basis");
    CHECK(kira_snap_find(&snap1, "does/not/exist") == NULL, "missing path returns NULL");

    /* 4. Serialize v1 manifest and reload */
    CHECK(kira_snap_save(&snap1, manifest_v1_path) == KIRA_SNAP_OK, "save v1 manifest");
    CHECK(path_exists(manifest_v1_path), "manifest file exists on disk");
    CHECK(!path_exists(manifest_v1_tmp), "no leftover .tmp file after atomic save");

    kira_snap_manifest_t snap1_loaded;
    CHECK(kira_snap_load(manifest_v1_path, &snap1_loaded) == KIRA_SNAP_OK, "load v1 manifest");
    CHECK(snap1_loaded.count == snap1.count, "loaded count matches");
    CHECK(snap1_loaded.total_bytes == snap1.total_bytes, "loaded total_bytes matches");
    CHECK(snap1_loaded.created_at == snap1.created_at, "loaded created_at matches");
    CHECK(strcmp(snap1_loaded.root_path, snap1.root_path) == 0, "loaded root_path matches");
    CHECK(kira_snap_manifest_checksum(&snap1_loaded) == kira_snap_manifest_checksum(&snap1),
          "loaded manifest checksum matches original");

    bool exact_match = (snap1_loaded.count == snap1.count);
    for (size_t i = 0U; exact_match && i < snap1.count; ++i) {
        if (strcmp(snap1_loaded.entries[i].rel_path, snap1.entries[i].rel_path) != 0 ||
            snap1_loaded.entries[i].size != snap1.entries[i].size ||
            snap1_loaded.entries[i].mtime != snap1.entries[i].mtime ||
            snap1_loaded.entries[i].hash != snap1.entries[i].hash) {
            exact_match = false;
        }
    }
    CHECK(exact_match, "all loaded manifest entries match original field-for-field");

    /* 5. Corrupt manifest detection */
    CHECK(write_file_str(corrupt_path,
                         "KIRA_SNAP_V1\n"
                         "VERSION 1\n"
                         "CREATED 1700000000\n"
                         "ROOT /tmp/fake\n"
                         "COUNT 1\n"
                         "ENTRY\t5\t1700000000\tdeadbeefdeadbeef\tfoo.txt\n"
                         "CHECKSUM 0000000000000000\n"),
          "write corrupted manifest");
    kira_snap_manifest_t corrupt_snap;
    CHECK(kira_snap_load(corrupt_path, &corrupt_snap) == KIRA_SNAP_ERR_CORRUPT,
          "corrupted checksum manifest rejected");

    /* 6. Diff identical snapshots -> 100% UNCHANGED */
    kira_snap_diff_t diff_same;
    CHECK(kira_snap_diff(&snap1, &snap1_loaded, &diff_same) == KIRA_SNAP_OK,
          "diff identical snapshots succeeds");
    CHECK(diff_same.count == 5U && diff_same.unchanged_count == 5U &&
              diff_same.added_count == 0U && diff_same.modified_count == 0U &&
              diff_same.deleted_count == 0U,
          "identical snapshots produce 5 UNCHANGED and 0 changes");
    kira_snap_diff_free(&diff_same);

    /* 7. Mutate directory tree for snapshot v2:
     *    - DELETE:    delete_me.txt
     *    - MODIFY:    alpha.txt (different size)
     *    - MODIFY:    same_size.txt (same size "hello" -> "world", hash catches it!)
     *    - ADD:       added_root.txt and sub/new_dir/added_nested.txt
     *    - UNCHANGED: sub/empty.dat, sub/deep/bin file.bin
     */
    snprintf(p, sizeof(p), "%s/delete_me.txt", data_dir);
    CHECK(unlink(p) == 0, "delete delete_me.txt");

    snprintf(p, sizeof(p), "%s/alpha.txt", data_dir);
    CHECK(write_file_str(p, "foobar_updated_v2"), "modify alpha.txt (size + hash)");

    snprintf(p, sizeof(p), "%s/same_size.txt", data_dir);
    CHECK(write_file_str(p, "world"), "modify same_size.txt (same size, different content)");

    snprintf(p, sizeof(p), "%s/added_root.txt", data_dir);
    CHECK(write_file_str(p, "brand new root file"), "add added_root.txt");

    snprintf(p, sizeof(p), "%s/sub/new_dir", data_dir);
    CHECK(mkdir(p, 0700) == 0, "mkdir sub/new_dir");
    snprintf(p, sizeof(p), "%s/sub/new_dir/added_nested.txt", data_dir);
    CHECK(write_file_str(p, "nested addition"), "add sub/new_dir/added_nested.txt");

    /* 8. Scan snapshot v2 and diff against loaded v1 manifest */
    kira_snap_manifest_t snap2;
    CHECK(kira_snap_scan(data_dir, &snap2) == KIRA_SNAP_OK, "scan tree v2 succeeds");
    CHECK(snap2.count == 6U, "v2 manifest has 6 regular files");

    kira_snap_diff_t diff;
    CHECK(kira_snap_diff(&snap1_loaded, &snap2, &diff) == KIRA_SNAP_OK,
          "diff v1 -> v2 succeeds");
    CHECK(diff.count == 7U, "diff contains 7 total records");
    CHECK(diff.added_count == 2U, "diff added_count == 2");
    CHECK(diff.modified_count == 2U, "diff modified_count == 2");
    CHECK(diff.deleted_count == 1U, "diff deleted_count == 1");
    CHECK(diff.unchanged_count == 2U, "diff unchanged_count == 2");
    CHECK(diff.bytes_added == (19U + 15U), "diff bytes_added matches");
    CHECK(diff.bytes_modified == (17U + 5U), "diff bytes_modified matches");
    CHECK(diff.bytes_deleted == 27U, "diff bytes_deleted matches");

    const kira_snap_diff_entry_t *d_add1 = find_diff_entry(&diff, "added_root.txt");
    CHECK(d_add1 && d_add1->status == KIRA_SNAP_ADDED && d_add1->new_size == 19U,
          "added_root.txt reported as ADDED");

    const kira_snap_diff_entry_t *d_add2 = find_diff_entry(&diff, "sub/new_dir/added_nested.txt");
    CHECK(d_add2 && d_add2->status == KIRA_SNAP_ADDED && d_add2->new_size == 15U,
          "sub/new_dir/added_nested.txt reported as ADDED");

    const kira_snap_diff_entry_t *d_mod1 = find_diff_entry(&diff, "alpha.txt");
    CHECK(d_mod1 && d_mod1->status == KIRA_SNAP_MODIFIED &&
              d_mod1->old_size == 6U && d_mod1->new_size == 17U &&
              (d_mod1->change_flags & KIRA_SNAP_CHG_SIZE) != 0U &&
              (d_mod1->change_flags & KIRA_SNAP_CHG_HASH) != 0U,
          "alpha.txt reported as MODIFIED (size + hash)");

    const kira_snap_diff_entry_t *d_mod2 = find_diff_entry(&diff, "same_size.txt");
    CHECK(d_mod2 && d_mod2->status == KIRA_SNAP_MODIFIED &&
              d_mod2->old_size == 5U && d_mod2->new_size == 5U &&
              (d_mod2->change_flags & KIRA_SNAP_CHG_SIZE) == 0U &&
              (d_mod2->change_flags & KIRA_SNAP_CHG_HASH) != 0U &&
              d_mod2->old_hash != d_mod2->new_hash,
          "same_size.txt reported as MODIFIED via FNV-1a hash despite identical size");

    const kira_snap_diff_entry_t *d_del = find_diff_entry(&diff, "delete_me.txt");
    CHECK(d_del && d_del->status == KIRA_SNAP_DELETED && d_del->old_size == 27U,
          "delete_me.txt reported as DELETED");

    const kira_snap_diff_entry_t *d_unc1 = find_diff_entry(&diff, "sub/empty.dat");
    CHECK(d_unc1 && d_unc1->status == KIRA_SNAP_UNCHANGED,
          "sub/empty.dat reported as UNCHANGED");

    const kira_snap_diff_entry_t *d_unc2 = find_diff_entry(&diff, "sub/deep/bin file.bin");
    CHECK(d_unc2 && d_unc2->status == KIRA_SNAP_UNCHANGED,
          "sub/deep/bin file.bin reported as UNCHANGED");

    /* 9. Empty -> non-empty and non-empty -> empty diffs */
    kira_snap_diff_t diff_from_empty;
    CHECK(kira_snap_diff(&empty_snap, &snap2, &diff_from_empty) == KIRA_SNAP_OK,
          "diff empty -> v2 succeeds");
    CHECK(diff_from_empty.added_count == snap2.count && diff_from_empty.deleted_count == 0U,
          "empty -> v2 marks all files ADDED");
    kira_snap_diff_free(&diff_from_empty);

    kira_snap_diff_t diff_to_empty;
    CHECK(kira_snap_diff(&snap2, &empty_snap, &diff_to_empty) == KIRA_SNAP_OK,
          "diff v2 -> empty succeeds");
    CHECK(diff_to_empty.deleted_count == snap2.count && diff_to_empty.added_count == 0U,
          "v2 -> empty marks all files DELETED");
    kira_snap_diff_free(&diff_to_empty);

    /* Cleanup memory */
    kira_snap_diff_free(&diff);
    kira_snap_manifest_free(&snap2);
    kira_snap_manifest_free(&snap1_loaded);
    kira_snap_manifest_free(&snap1);
    kira_snap_manifest_free(&empty_snap);

    /* Cleanup /tmp directory and verify removal */
    CHECK(rm_rf(root) == 0, "cleaned up temp directory in /tmp");
    CHECK(!path_exists(root), "temp directory completely removed");
}

int main(void) {
    test_fnv1a_vectors();
    test_argument_validation();
    test_end_to_end_snapshot_diff_and_serialization();

    printf("test_snap: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
