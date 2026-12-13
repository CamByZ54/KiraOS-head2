#define _XOPEN_SOURCE 700

#include "kira_fs.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

static void write_file_bytes(const char *path, const char *data) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    size_t len = strlen(data);
    if (len > 0) {
        assert(fwrite(data, 1, len, fp) == len);
    }
    fclose(fp);
}

static void test_live_host_volumes(void) {
    kira_fs_volume_list_t vols;
    int rc = kira_fs_scan_volumes(&vols, false);
    assert(rc == KIRA_FS_OK);
    assert(vols.count >= 1);
    assert(vols.real_count == vols.count);

    bool found_root = false;
    for (size_t i = 0; i < vols.count; i++) {
        const kira_fs_volume_t *v = &vols.volumes[i];
        assert(v->mountpoint[0] == '/');
        assert(v->fstype[0] != '\0');
        assert(!v->is_pseudo);

        if (v->stat_ok) {
            assert(v->used_bytes <= v->total_bytes);
            assert(v->free_bytes <= v->total_bytes);
            assert(v->used_percent >= 0.0 && v->used_percent <= 100.0);
        }

        if (strcmp(v->mountpoint, "/") == 0) {
            found_root = true;
            assert(v->stat_ok);
            assert(v->total_bytes > 0);
        }

        char total_str[32], used_str[32], free_str[32];
        assert(kira_fs_format_bytes(v->total_bytes, total_str, sizeof(total_str)) > 0);
        assert(kira_fs_format_bytes(v->used_bytes, used_str, sizeof(used_str)) > 0);
        assert(kira_fs_format_bytes(v->free_bytes, free_str, sizeof(free_str)) > 0);

        printf("  [vol] %-24s fstype=%-8s total=%-9s used=%-9s free=%-9s (%.1f%%)%s\n",
               v->mountpoint,
               v->fstype,
               total_str,
               used_str,
               free_str,
               v->used_percent,
               v->is_readonly ? " [RO]" : "");
    }
    assert(found_root);

    /* Verify include_pseudo=true discovers additional virtual mounts such as /proc. */
    kira_fs_volume_list_t all_vols;
    rc = kira_fs_scan_volumes(&all_vols, true);
    assert(rc == KIRA_FS_OK);
    assert(all_vols.count >= vols.count);

    bool found_proc = false;
    for (size_t i = 0; i < all_vols.count; i++) {
        if (strcmp(all_vols.volumes[i].mountpoint, "/proc") == 0) {
            found_proc = true;
            assert(all_vols.volumes[i].is_pseudo);
            assert(strcmp(all_vols.volumes[i].fstype, "proc") == 0);
        }
    }
    assert(found_proc);
}

static void test_synthetic_mounts_and_escaping(void) {
    char tmpl[] = "/tmp/kira_fs_mnt_XXXXXX";
    char *tmp_dir = mkdtemp(tmpl);
    assert(tmp_dir != NULL);

    char mounts_file[KIRA_FS_PATH_MAX];
    snprintf(mounts_file, sizeof(mounts_file), "%s/mounts", tmp_dir);

    char spaced_dir[KIRA_FS_PATH_MAX];
    snprintf(spaced_dir, sizeof(spaced_dir), "%s/my drive", tmp_dir);
    assert(mkdir(spaced_dir, 0755) == 0);

    FILE *fp = fopen(mounts_file, "w");
    assert(fp != NULL);
    fprintf(fp, "proc /proc proc rw,nosuid,nodev,noexec 0 0\n");
    fprintf(fp, "/dev/sda1 %s/my\\040drive ext4 ro,relatime 0 0\n", tmp_dir);
    fprintf(fp, "/dev/nvme0n1p1 / xfs rw,noatime 0 0\n");
    fclose(fp);

    kira_fs_volume_list_t vols;
    int rc = kira_fs_scan_volumes_from(mounts_file, &vols, false);
    assert(rc == KIRA_FS_OK);
    assert(vols.count == 2);
    assert(strcmp(vols.volumes[0].mountpoint, spaced_dir) == 0);
    assert(strcmp(vols.volumes[0].fstype, "ext4") == 0);
    assert(vols.volumes[0].is_readonly);
    assert(vols.volumes[0].stat_ok);
    assert(vols.volumes[0].total_bytes > 0);
    assert(strcmp(vols.volumes[1].mountpoint, "/") == 0);
    assert(!vols.volumes[1].is_readonly);

    assert(remove(mounts_file) == 0);
    assert(rmdir(spaced_dir) == 0);
    assert(rmdir(tmp_dir) == 0);
}

static void test_path_normalization_and_traversal_guard(void) {
    char out[KIRA_FS_PATH_MAX];

    /* Valid relative and absolute paths inside root. */
    assert(kira_fs_normalize_path("/sandbox/home", "", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home") == 0);

    assert(kira_fs_normalize_path("/sandbox/home/", ".", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home") == 0);

    assert(kira_fs_normalize_path("/sandbox//home/", "docs/./sub/../notes.txt", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home/docs/notes.txt") == 0);

    assert(kira_fs_normalize_path("/sandbox/home", "a/b/c/../../d", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home/a/d") == 0);

    assert(kira_fs_normalize_path("/sandbox/home", "/sandbox/home/music/../videos", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home/videos") == 0);

    /* Filenames containing dots that are NOT '..' segments must be allowed. */
    assert(kira_fs_normalize_path("/sandbox/home", "archive..2026/...hidden", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/sandbox/home/archive..2026/...hidden") == 0);

    /* Root '/' handling. */
    assert(kira_fs_normalize_path("/", "var//log/./syslog", out, sizeof(out)) == KIRA_FS_OK);
    assert(strcmp(out, "/var/log/syslog") == 0);

    /* Traversal attempts MUST be rejected with KIRA_FS_ERR_TRAVERSAL. */
    assert(kira_fs_normalize_path("/sandbox/home", "..", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(out[0] == '\0');

    assert(kira_fs_normalize_path("/sandbox/home", "../etc/passwd", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(kira_fs_normalize_path("/sandbox/home", "docs/../../secret", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(kira_fs_normalize_path("/sandbox/home", "/etc/passwd", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(kira_fs_normalize_path("/sandbox/home", "/sandbox/home_evil/file", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(kira_fs_normalize_path("/sandbox/home", "/sandbox/home/../home/sneaky", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);
    assert(kira_fs_normalize_path("/", "../escape", out, sizeof(out)) == KIRA_FS_ERR_TRAVERSAL);

    /* Invalid inputs and small buffer checks. */
    assert(kira_fs_normalize_path("relative/root", "a", out, sizeof(out)) == KIRA_FS_ERR_INVALID);
    assert(kira_fs_normalize_path(NULL, "a", out, sizeof(out)) == KIRA_FS_ERR_INVALID);
    assert(kira_fs_normalize_path("/sandbox/home", "longfilename", out, 8) == KIRA_FS_ERR_OVERFLOW);

    printf("  [path] All path normalization & traversal defense checks passed.\n");
}

static void test_temp_dir_listing_and_sorting(void) {
    char tmpl[] = "/tmp/kira_fs_dir_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char p_dir_z[KIRA_FS_PATH_MAX];
    char p_dir_a[KIRA_FS_PATH_MAX];
    char p_dir_m[KIRA_FS_PATH_MAX];
    char p_file_b[KIRA_FS_PATH_MAX];
    char p_file_a[KIRA_FS_PATH_MAX];
    char p_hidden[KIRA_FS_PATH_MAX];
    char p_link_dir[KIRA_FS_PATH_MAX];
    char p_nested[KIRA_FS_PATH_MAX];

    snprintf(p_dir_z, sizeof(p_dir_z), "%s/zebra_dir", root);
    snprintf(p_dir_a, sizeof(p_dir_a), "%s/Alpha_dir", root);
    snprintf(p_dir_m, sizeof(p_dir_m), "%s/media", root);
    snprintf(p_file_b, sizeof(p_file_b), "%s/beta.txt", root);
    snprintf(p_file_a, sizeof(p_file_a), "%s/aardvark.bin", root);
    snprintf(p_hidden, sizeof(p_hidden), "%s/.secret_rc", root);
    snprintf(p_link_dir, sizeof(p_link_dir), "%s/link_to_media", root);
    snprintf(p_nested, sizeof(p_nested), "%s/Alpha_dir/readme.md", root);

    assert(mkdir(p_dir_z, 0755) == 0);
    assert(mkdir(p_dir_a, 0755) == 0);
    assert(mkdir(p_dir_m, 0755) == 0);
    write_file_bytes(p_file_b, "hello kiraos");
    write_file_bytes(p_file_a, "1234567890");
    write_file_bytes(p_hidden, "hidden=1");
    write_file_bytes(p_nested, "# Alpha");
    assert(symlink(p_dir_m, p_link_dir) == 0);

    /* List excluding hidden entries. */
    kira_fs_dir_list_t list;
    int rc = kira_fs_list_dir_rooted(root, ".", false, &list);
    assert(rc == KIRA_FS_OK);
    assert(list.count == 6);
    assert(list.dir_count == 4);  /* Alpha_dir, link_to_media, media, zebra_dir */
    assert(list.file_count == 2); /* aardvark.bin, beta.txt */
    assert(list.total_size_bytes == 10u + 12u);

    /* Directories must come first, sorted case-insensitively. */
    assert(list.entries[0].is_dir && strcmp(list.entries[0].name, "Alpha_dir") == 0);
    assert(list.entries[1].is_dir && list.entries[1].is_symlink &&
           strcmp(list.entries[1].name, "link_to_media") == 0);
    assert(list.entries[2].is_dir && strcmp(list.entries[2].name, "media") == 0);
    assert(list.entries[3].is_dir && strcmp(list.entries[3].name, "zebra_dir") == 0);

    /* Files must follow directories, sorted case-insensitively. */
    assert(!list.entries[4].is_dir && strcmp(list.entries[4].name, "aardvark.bin") == 0);
    assert(list.entries[4].size_bytes == 10u);
    assert(!list.entries[5].is_dir && strcmp(list.entries[5].name, "beta.txt") == 0);
    assert(list.entries[5].size_bytes == 12u);

    for (size_t i = 0; i < list.count; i++) {
        char perm[16];
        assert(kira_fs_format_mode(list.entries[i].mode, perm, sizeof(perm)) == 9);
        printf("  [dir]  %-4s %s %6" PRIu64 " B  %s\n",
               kira_fs_type_name(list.entries[i].type),
               perm,
               list.entries[i].size_bytes,
               list.entries[i].name);
    }
    kira_fs_dir_list_free(&list);
    assert(list.entries == NULL && list.count == 0);

    /* List including hidden entries. */
    rc = kira_fs_list_dir_rooted(root, "", true, &list);
    assert(rc == KIRA_FS_OK);
    assert(list.count == 7);
    assert(list.dir_count == 4);
    assert(list.file_count == 3);
    assert(!list.entries[4].is_dir && list.entries[4].is_hidden &&
           strcmp(list.entries[4].name, ".secret_rc") == 0);
    kira_fs_dir_list_free(&list);

    /* Rooted listing into a valid subdirectory via normalized path. */
    rc = kira_fs_list_dir_rooted(root, "media/../Alpha_dir/.", false, &list);
    assert(rc == KIRA_FS_OK);
    assert(list.count == 1);
    assert(strcmp(list.entries[0].name, "readme.md") == 0);
    kira_fs_dir_list_free(&list);

    /* Rooted listing MUST block traversal outside root. */
    rc = kira_fs_list_dir_rooted(root, "../../etc", false, &list);
    assert(rc == KIRA_FS_ERR_TRAVERSAL);
    assert(list.count == 0);

    /* Cleanup temp directory. */
    assert(unlink(p_link_dir) == 0);
    assert(unlink(p_nested) == 0);
    assert(unlink(p_hidden) == 0);
    assert(unlink(p_file_a) == 0);
    assert(unlink(p_file_b) == 0);
    assert(rmdir(p_dir_m) == 0);
    assert(rmdir(p_dir_a) == 0);
    assert(rmdir(p_dir_z) == 0);
    assert(rmdir(root) == 0);
}

static void test_formatting_helpers(void) {
    char buf[32];
    assert(kira_fs_format_bytes(0, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "0 B") == 0);

    assert(kira_fs_format_bytes(2048, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "2.0 KB") == 0);

    assert(kira_fs_format_bytes(1073741824ULL, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "1.0 GB") == 0);

    assert(kira_fs_format_mode(0755, buf, sizeof(buf)) == 9);
    assert(strcmp(buf, "rwxr-xr-x") == 0);

    assert(kira_fs_format_mode(0640, buf, sizeof(buf)) == 9);
    assert(strcmp(buf, "rw-r-----") == 0);
}

static void test_quota_cap_and_projinherit(void) {
    char opts[128];
    int root_ok = -1;

    /* 1. Format without noswap (kernel < 6.4) and no root_path. */
    kira_quota_cfg_t cfg = {
        .max_mb = 256u,
        .max_inodes = 4096u,
        .kernel_ge_6_4 = 0u,
        .min_root_free_pct = 0u
    };
    assert(kira_fs_enforce_quota(&cfg, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_OK);
    assert(strcmp(opts, "size=256M,nr_inodes=4096,mode=0700") == 0);
    assert(root_ok == 0);

    /* 2. Format with noswap (kernel >= 6.4) at exact boundary values. */
    kira_quota_cfg_t cfg_min = {
        .max_mb = 1u,
        .max_inodes = 64u,
        .kernel_ge_6_4 = 1u,
        .min_root_free_pct = 5u
    };
    assert(kira_fs_enforce_quota(&cfg_min, NULL, opts, sizeof(opts), NULL) == KIRA_FS_OK);
    assert(strcmp(opts, "size=1M,nr_inodes=64,mode=0700,noswap") == 0);

    kira_quota_cfg_t cfg_max = {
        .max_mb = 65536u,
        .max_inodes = 1048576u,
        .kernel_ge_6_4 = 1u,
        .min_root_free_pct = 5u
    };
    assert(kira_fs_enforce_quota(&cfg_max, NULL, opts, sizeof(opts), NULL) == KIRA_FS_OK);
    assert(strcmp(opts, "size=65536M,nr_inodes=1048576,mode=0700,noswap") == 0);

    /* 3. Live statvfs('/') check: default 5% threshold vs impossible 100% threshold. */
    struct statvfs sv;
    assert(statvfs("/", &sv) == 0);
    int expected_5pct = (sv.f_blocks > 0 && ((uint64_t)sv.f_bavail * 100ULL) >= ((uint64_t)sv.f_blocks * 5ULL)) ? 1 : 0;

    cfg.kernel_ge_6_4 = 1u;
    cfg.min_root_free_pct = 0u; /* defaults to 5% */
    root_ok = -1;
    assert(kira_fs_enforce_quota(&cfg, "/", opts, sizeof(opts), &root_ok) == KIRA_FS_OK);
    assert(strcmp(opts, "size=256M,nr_inodes=4096,mode=0700,noswap") == 0);
    assert(root_ok == expected_5pct);

    /* 100% free requirement must evaluate to 0 on a live non-empty root fs. */
    if (sv.f_bavail < sv.f_blocks) {
        cfg.min_root_free_pct = 100u;
        root_ok = -1;
        assert(kira_fs_enforce_quota(&cfg, "/", opts, sizeof(opts), &root_ok) == KIRA_FS_OK);
        assert(root_ok == 0);
    }

    /* Non-existent root_path must fail with KIRA_FS_ERR_IO and root_ok == 0. */
    cfg.min_root_free_pct = 5u;
    root_ok = 1;
    assert(kira_fs_enforce_quota(&cfg, "/nonexistent_kira_quota_guard_path", opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_IO);
    assert(root_ok == 0);

    /* 4. Validation errors and buffer overflow checks. */
    assert(kira_fs_enforce_quota(NULL, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);
    assert(kira_fs_enforce_quota(&cfg, NULL, NULL, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);
    assert(kira_fs_enforce_quota(&cfg, NULL, opts, 0, &root_ok) == KIRA_FS_ERR_INVALID);

    kira_quota_cfg_t bad = cfg;
    bad.max_mb = 0u;
    assert(kira_fs_enforce_quota(&bad, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);
    bad = cfg;
    bad.max_mb = 65537u;
    assert(kira_fs_enforce_quota(&bad, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);
    bad = cfg;
    bad.max_inodes = 63u;
    assert(kira_fs_enforce_quota(&bad, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);
    bad = cfg;
    bad.max_inodes = 1048577u;
    assert(kira_fs_enforce_quota(&bad, NULL, opts, sizeof(opts), &root_ok) == KIRA_FS_ERR_INVALID);

    /* Buffer too small for formatted options string. */
    char tiny[16];
    assert(kira_fs_enforce_quota(&cfg, NULL, tiny, sizeof(tiny), &root_ok) == KIRA_FS_ERR_OVERFLOW);
    assert(tiny[0] == '\0');

    /* 5. FS_XFLAG_PROJINHERIT eligibility truth table. */
    assert(kira_fs_check_projinherit_eligible(1, 1) == 1);
    assert(kira_fs_check_projinherit_eligible(1, 0) == 0);
    assert(kira_fs_check_projinherit_eligible(0, 1) == 0);
    assert(kira_fs_check_projinherit_eligible(0, 0) == 0);
    assert(kira_fs_check_projinherit_eligible(2, 1) == 0);
    assert(kira_fs_check_projinherit_eligible(1, -1) == 0);

    printf("  [quota] KiraQuotaCap tmpfs options, statvfs guard (root_ok=%d), and projinherit checks passed.\n",
           expected_5pct);
}

int main(void) {
    printf("Running KiraOS v0.6.0 Linux File Manager & Storage Volume Scanner tests...\n");
    test_live_host_volumes();
    test_synthetic_mounts_and_escaping();
    test_path_normalization_and_traversal_guard();
    test_temp_dir_listing_and_sorting();
    test_formatting_helpers();
    test_quota_cap_and_projinherit();
    printf("ALL KIRA_FS TESTS PASSED.\n");
    return 0;
}
