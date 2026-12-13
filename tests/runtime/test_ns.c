#define _POSIX_C_SOURCE 200809L

#include "kira_ns.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_JAIL_BASE "/tmp/kira_jail_test"

static void write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void test_parse_target_inode(void) {
    uint64_t ino = 0;

    assert(kira_ns_parse_target_inode("mnt:[4026532219]", "mnt", &ino) == 0);
    assert(ino == 4026532219ULL);

    assert(kira_ns_parse_target_inode("user:[4026531837]", NULL, &ino) == 0);
    assert(ino == 4026531837ULL);

    /* Mismatched prefix or malformed inputs must fail */
    assert(kira_ns_parse_target_inode("mnt:[4026532219]", "pid", &ino) == -1);
    assert(kira_ns_parse_target_inode("mnt:4026532219", "mnt", &ino) == -1);
    assert(kira_ns_parse_target_inode("mnt:[]", "mnt", &ino) == -1);
    assert(kira_ns_parse_target_inode("mnt:[123]extra", "mnt", &ino) == -1);
    assert(kira_ns_parse_target_inode("mnt:[-1]", "mnt", &ino) == -1);
    assert(kira_ns_parse_target_inode(NULL, "mnt", &ino) == -1);
    assert(kira_ns_parse_target_inode("mnt:[123]", "mnt", NULL) == -1);

    printf("[PASS] Namespace target inode parser edge cases\n");
}

static void test_live_self_namespaces(void) {
    kira_ns_snapshot_t snap;
    assert(kira_ns_inspect_self(&snap) == 0);
    assert(snap.pid == (int32_t)getpid());

    uint32_t expected_all =
        KIRA_NS_FLAG_MNT | KIRA_NS_FLAG_PID | KIRA_NS_FLAG_NET |
        KIRA_NS_FLAG_UTS | KIRA_NS_FLAG_IPC | KIRA_NS_FLAG_USER;
    assert(snap.present_mask == expected_all);

    for (int i = 0; i < KIRA_NS_COUNT; i++) {
        const kira_ns_entry_t *e = &snap.entries[i];
        assert(e->type == (kira_ns_type_t)i);
        assert(e->present);
        assert(e->inode > 0ULL);
        assert(strstr(e->target, kira_ns_type_name(e->type)) == e->target);
    }

    /* Diff against identical snapshot is 0; diff against mutated snapshot flags exact bits */
    assert(kira_ns_diff(&snap, &snap) == 0U);
    kira_ns_snapshot_t other = snap;
    other.entries[KIRA_NS_NET].inode += 1ULL;
    other.entries[KIRA_NS_USER].inode += 1ULL;
    assert(kira_ns_diff(&snap, &other) == (KIRA_NS_FLAG_NET | KIRA_NS_FLAG_USER));

    char summary[256];
    int len = kira_ns_format_summary(&snap, summary, sizeof(summary));
    assert(len > 0);
    assert(strstr(summary, "mnt=") != NULL);
    assert(strstr(summary, "user=") != NULL);

    printf("[PASS] Live /proc/self/ns/* inspection:\n");
    printf("       %s\n", summary);
}

static void test_userns_availability(void) {
    kira_ns_snapshot_t before;
    assert(kira_ns_inspect_self(&before) == 0);

    kira_ns_userns_status_t live;
    assert(kira_ns_check_userns(&live, true) == 0);
    assert(live.live_probe_attempted);

    /* Parent's own user namespace must remain untouched by the forked probe */
    kira_ns_snapshot_t after;
    assert(kira_ns_inspect_self(&after) == 0);
    assert(kira_ns_diff(&before, &after) == 0U);

    if (live.live_probe_succeeded) {
        assert(live.available);
        assert(live.live_probe_errno == 0);
        assert(live.live_probe_new_inode != 0ULL);
        assert(live.live_probe_new_inode != before.entries[KIRA_NS_USER].inode);
    } else {
        assert(!live.available);
        assert(live.live_probe_errno != 0);
    }

    /* Deterministic synthetic sysctl tests */
    const char *sys_root = TEST_JAIL_BASE "/_sys_test";
    assert(mkdir(TEST_JAIL_BASE, 0755) == 0 || errno == EEXIST);
    assert(mkdir(sys_root, 0755) == 0 || errno == EEXIST);
    assert(mkdir(TEST_JAIL_BASE "/_sys_test/kernel", 0755) == 0 || errno == EEXIST);
    assert(mkdir(TEST_JAIL_BASE "/_sys_test/user", 0755) == 0 || errno == EEXIST);

    write_text_file(TEST_JAIL_BASE "/_sys_test/kernel/unprivileged_userns_clone", "1\n");
    write_text_file(TEST_JAIL_BASE "/_sys_test/user/max_user_namespaces", "15000\n");
    write_text_file(TEST_JAIL_BASE "/_sys_test/kernel/apparmor_restrict_unprivileged_userns", "0\n");

    kira_ns_userns_status_t st;
    assert(kira_ns_check_userns_from(sys_root, &st) == 0);
    assert(st.has_unpriv_clone_sysctl && st.unpriv_clone_val == 1);
    assert(st.has_max_user_ns_sysctl && st.max_user_namespaces == 15000);
    assert(st.has_apparmor_restrict && st.apparmor_restrict_val == 0);
    assert(st.sysctl_allows_unpriv && st.available);

    /* Case: unprivileged_userns_clone = 0 */
    write_text_file(TEST_JAIL_BASE "/_sys_test/kernel/unprivileged_userns_clone", "0\n");
    assert(kira_ns_check_userns_from(sys_root, &st) == 0);
    assert(!st.sysctl_allows_unpriv && !st.available);

    /* Case: max_user_namespaces = 0 */
    write_text_file(TEST_JAIL_BASE "/_sys_test/kernel/unprivileged_userns_clone", "1\n");
    write_text_file(TEST_JAIL_BASE "/_sys_test/user/max_user_namespaces", "0\n");
    assert(kira_ns_check_userns_from(sys_root, &st) == 0);
    assert(!st.sysctl_allows_unpriv && !st.available);

    /* Case: AppArmor restriction enabled */
    write_text_file(TEST_JAIL_BASE "/_sys_test/user/max_user_namespaces", "15000\n");
    write_text_file(TEST_JAIL_BASE "/_sys_test/kernel/apparmor_restrict_unprivileged_userns", "1\n");
    assert(kira_ns_check_userns_from(sys_root, &st) == 0);
    assert(!st.sysctl_allows_unpriv && !st.available);

    /* Cleanup synthetic sysctl fixtures */
    assert(unlink(TEST_JAIL_BASE "/_sys_test/kernel/unprivileged_userns_clone") == 0);
    assert(unlink(TEST_JAIL_BASE "/_sys_test/kernel/apparmor_restrict_unprivileged_userns") == 0);
    assert(unlink(TEST_JAIL_BASE "/_sys_test/user/max_user_namespaces") == 0);
    assert(rmdir(TEST_JAIL_BASE "/_sys_test/kernel") == 0);
    assert(rmdir(TEST_JAIL_BASE "/_sys_test/user") == 0);
    assert(rmdir(sys_root) == 0);

    printf("[PASS] Unprivileged userns check (sysctl=%s, live_probe=%s, errno=%d, max_user_ns=%lld)\n",
           live.sysctl_allows_unpriv ? "allow" : "deny",
           live.live_probe_succeeded ? "ok" : "restricted",
           (int)live.live_probe_errno,
           (long long)live.max_user_namespaces);
}

static void test_app_id_validation(void) {
    assert(kira_ns_validate_app_id("com.kira.browser"));
    assert(kira_ns_validate_app_id("app_01-beta"));
    assert(kira_ns_validate_app_id("a"));

    assert(!kira_ns_validate_app_id(NULL));
    assert(!kira_ns_validate_app_id(""));
    assert(!kira_ns_validate_app_id("."));
    assert(!kira_ns_validate_app_id(".."));
    assert(!kira_ns_validate_app_id(".hidden"));
    assert(!kira_ns_validate_app_id("-leading-dash"));
    assert(!kira_ns_validate_app_id("../escape"));
    assert(!kira_ns_validate_app_id("com/kira/app"));
    assert(!kira_ns_validate_app_id("com..kira"));
    assert(!kira_ns_validate_app_id("bad app"));

    char too_long[KIRA_NS_APP_ID_MAX + 8];
    memset(too_long, 'a', sizeof(too_long) - 1U);
    too_long[sizeof(too_long) - 1U] = '\0';
    assert(!kira_ns_validate_app_id(too_long));

    printf("[PASS] App ID validation\n");
}

static void test_sandbox_jail_and_confinement(void) {
    kira_ns_jail_t browser_jail;
    kira_ns_jail_t term_jail;

    assert(kira_ns_jail_create(TEST_JAIL_BASE, "com.kira.browser",
                               KIRA_NS_POLICY_STRICT, &browser_jail) == 0);
    assert(kira_ns_jail_create(TEST_JAIL_BASE, "com.kira.terminal",
                               KIRA_NS_POLICY_STANDARD, &term_jail) == 0);

    assert(kira_ns_jail_verify(&browser_jail) == 0);
    assert(kira_ns_jail_verify(&term_jail) == 0);

    /* RFC-W18-T3-A: manifest.env must have 0600 permissions */
    char manifest_path[KIRA_NS_PATH_MAX + 32];
    struct stat mst;
    assert(snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.env",
                    browser_jail.jail_dir) > 0);
    assert(lstat(manifest_path, &mst) == 0);
    assert(S_ISREG(mst.st_mode));
    assert((mst.st_mode & 0777) == 0600);

    /* RFC-W18-T3-A: pre-planted symlink manifest.env must be rejected via O_NOFOLLOW */
    char sym_jail_dir[KIRA_NS_PATH_MAX];
    char sym_manifest[KIRA_NS_PATH_MAX + 32];
    char canary_path[KIRA_NS_PATH_MAX];
    assert(snprintf(sym_jail_dir, sizeof(sym_jail_dir), "%s/com.kira.symtest",
                    TEST_JAIL_BASE) > 0);
    assert(snprintf(sym_manifest, sizeof(sym_manifest), "%s/manifest.env",
                    sym_jail_dir) > 0);
    assert(snprintf(canary_path, sizeof(canary_path), "%s/canary.txt",
                    TEST_JAIL_BASE) > 0);
    write_text_file(canary_path, "UNTOUCHED");
    assert(mkdir(sym_jail_dir, 0750) == 0);
    assert(symlink(canary_path, sym_manifest) == 0);
    kira_ns_jail_t sym_jail;
    assert(kira_ns_jail_create(TEST_JAIL_BASE, "com.kira.symtest",
                               KIRA_NS_POLICY_STRICT, &sym_jail) == -1);
    assert(!sym_jail.initialized);
    /* Verify canary file was not overwritten */
    FILE *cfp = fopen(canary_path, "r");
    assert(cfp != NULL);
    char cbuf[32] = {0};
    assert(fread(cbuf, 1, sizeof(cbuf) - 1U, cfp) == 9U);
    fclose(cfp);
    assert(strcmp(cbuf, "UNTOUCHED") == 0);
    /* Cleanup symlink test directory */
    assert(kira_ns_jail_destroy(&(kira_ns_jail_t){ .jail_dir = TEST_JAIL_BASE "/com.kira.symtest" }) == 0);
    assert(unlink(canary_path) == 0);

    /* Reject invalid jail creation inputs */
    kira_ns_jail_t bad_jail;
    assert(kira_ns_jail_create(TEST_JAIL_BASE, "../evil", KIRA_NS_POLICY_STRICT, &bad_jail) == -1);
    assert(kira_ns_jail_create("/", "com.kira.app", KIRA_NS_POLICY_STRICT, &bad_jail) == -1);
    assert(kira_ns_jail_create("relative/path", "com.kira.app", KIRA_NS_POLICY_STRICT, &bad_jail) == -1);

    /* Valid confined paths */
    char resolved[KIRA_NS_PATH_MAX];
    assert(kira_ns_resolve_confined(&browser_jail, "data/prefs.cfg",
                                    resolved, sizeof(resolved)) == 0);
    assert(strcmp(resolved, TEST_JAIL_BASE "/com.kira.browser/root/data/prefs.cfg") == 0);

    assert(kira_ns_resolve_confined(&browser_jail, "/cache/v1/tile.bin",
                                    resolved, sizeof(resolved)) == 0);
    assert(strcmp(resolved, TEST_JAIL_BASE "/com.kira.browser/root/cache/v1/tile.bin") == 0);

    assert(kira_ns_resolve_confined(&browser_jail, "data/../cache/ok.txt",
                                    resolved, sizeof(resolved)) == 0);
    assert(strcmp(resolved, TEST_JAIL_BASE "/com.kira.browser/root/cache/ok.txt") == 0);

    assert(kira_ns_resolve_confined(&browser_jail, "/", resolved, sizeof(resolved)) == 0);
    assert(strcmp(resolved, browser_jail.root_dir) == 0);

    /* Traversal escape attempts must be denied */
    assert(kira_ns_resolve_confined(&browser_jail, "../manifest.env",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "/data/../../etc/passwd",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "a/b/../../../escape",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "data/\nnewline",
                                    resolved, sizeof(resolved)) == -1);

    /* Prefix boundary & cross-app confinement checks */
    assert(kira_ns_is_path_confined(browser_jail.root_dir, browser_jail.data_dir));
    assert(!kira_ns_is_path_confined(browser_jail.root_dir,
                                     TEST_JAIL_BASE "/com.kira.browser/root_evil/x"));
    assert(!kira_ns_is_path_confined(browser_jail.root_dir, term_jail.data_dir));
    assert(!kira_ns_is_path_confined(browser_jail.root_dir, "/etc/passwd"));

    /* Symlink escape tests: absolute, relative, dangling, and loop */
    char abs_link[KIRA_NS_PATH_MAX + 32];
    char rel_link[KIRA_NS_PATH_MAX + 32];
    char dang_link[KIRA_NS_PATH_MAX + 32];
    char ok_link[KIRA_NS_PATH_MAX + 32];
    char loop_a[KIRA_NS_PATH_MAX + 32];
    char loop_b[KIRA_NS_PATH_MAX + 32];

    assert(snprintf(abs_link, sizeof(abs_link), "%s/escape_abs", browser_jail.data_dir) > 0);
    assert(snprintf(rel_link, sizeof(rel_link), "%s/escape_rel", browser_jail.data_dir) > 0);
    assert(snprintf(dang_link, sizeof(dang_link), "%s/escape_dangling", browser_jail.data_dir) > 0);
    assert(snprintf(ok_link, sizeof(ok_link), "%s/internal_link", browser_jail.data_dir) > 0);
    assert(snprintf(loop_a, sizeof(loop_a), "%s/loop_a", browser_jail.data_dir) > 0);
    assert(snprintf(loop_b, sizeof(loop_b), "%s/loop_b", browser_jail.data_dir) > 0);

    assert(symlink("/etc/passwd", abs_link) == 0);
    assert(symlink("../../../etc/passwd", rel_link) == 0);
    assert(symlink("/tmp/kira_nonexistent_outside_target", dang_link) == 0);
    assert(symlink("../cache/ok.txt", ok_link) == 0);
    assert(symlink("loop_b", loop_a) == 0);
    assert(symlink("loop_a", loop_b) == 0);

    assert(kira_ns_resolve_confined(&browser_jail, "data/escape_abs",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "data/escape_rel",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "data/escape_dangling",
                                    resolved, sizeof(resolved)) == -1);
    assert(kira_ns_resolve_confined(&browser_jail, "data/loop_a",
                                    resolved, sizeof(resolved)) == -1);

    /* Internal symlink staying within root_dir must succeed */
    assert(kira_ns_resolve_confined(&browser_jail, "data/internal_link",
                                    resolved, sizeof(resolved)) == 0);
    assert(strcmp(resolved, TEST_JAIL_BASE "/com.kira.browser/root/cache/ok.txt") == 0);

    /* UID/GID map formatting */
    char idmap[64];
    int mlen = kira_ns_format_id_map(0U, browser_jail.mapped_uid, 1U, idmap, sizeof(idmap));
    assert(mlen > 0);
    assert(kira_ns_format_id_map(0U, 1000U, 0U, idmap, sizeof(idmap)) == -1);

    /* Destroy both jails cleanly (verifies symlinks are unlinked, not followed!) */
    assert(kira_ns_jail_destroy(&browser_jail) == 0);
    assert(!browser_jail.initialized);
    assert(kira_ns_jail_destroy(&term_jail) == 0);
    assert(!term_jail.initialized);

    /* Remove base test directory and verify complete cleanup */
    assert(rmdir(TEST_JAIL_BASE) == 0);
    struct stat st;
    assert(stat(TEST_JAIL_BASE, &st) != 0 && errno == ENOENT);

    /* Verify /etc/passwd was obviously untouched */
    assert(stat("/etc/passwd", &st) == 0);

    printf("[PASS] Per-app sandbox jail layout, path confinement, symlink defense & cleanup\n");
}

static void test_clone3_cgroup(void) {
    int probe = kira_ns_probe_clone3_cgroup();
    assert(probe == 0 || probe == 1);

    /* Reject negative cg_fd < -1 */
    int pidfd = 123;
    pid_t rc = kira_ns_clone_into_cgroup(-2, 0ULL, &pidfd);
    assert(rc == (pid_t)(-EINVAL));
    assert(pidfd == -1);

    /* Reject unopened/bad cg_fd */
    pidfd = 123;
    rc = kira_ns_clone_into_cgroup(99999, 0ULL, &pidfd);
    assert(rc == (pid_t)(-EBADF));
    assert(pidfd == -1);

    /* Reject non-directory cg_fd (/dev/null) */
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(devnull >= 0);
    pidfd = 123;
    rc = kira_ns_clone_into_cgroup(devnull, 0ULL, &pidfd);
    assert(rc == (pid_t)(-EINVAL));
    assert(pidfd == -1);
    assert(close(devnull) == 0);

    /* Reject non-cgroup directory cg_fd (kernel returns EBADF/EINVAL or blocked) */
    int dirfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dirfd >= 0);
    pidfd = 123;
    rc = kira_ns_clone_into_cgroup(dirfd, 0ULL, &pidfd);
    assert(rc < 0);
    assert(rc == (pid_t)(-EBADF) || rc == (pid_t)(-EINVAL) ||
           rc == (pid_t)(-ENOSYS) || rc == (pid_t)(-EPERM) ||
           rc == (pid_t)(-EACCES));
    assert(pidfd == -1);
    assert(close(dirfd) == 0);

    /* Reject CSIGNAL bits in extra_flags */
    pidfd = 123;
    rc = kira_ns_clone_into_cgroup(-1, (uint64_t)SIGCHLD, &pidfd);
    assert(rc == (pid_t)(-EINVAL));
    assert(pidfd == -1);

    /* Safe clone3 fork/reap without CLONE_INTO_CGROUP (cg_fd == -1) */
    pidfd = -1;
    pid_t child = kira_ns_clone_into_cgroup(-1, 0ULL, &pidfd);
    if (child == 0) {
        if (pidfd != -1) {
            _exit(99);
        }
        _exit(42);
    } else if (child > 0) {
        assert(pidfd >= 0);
        int wstatus = 0;
        pid_t waited = -1;
        while ((waited = waitpid(child, &wstatus, 0)) < 0 && errno == EINTR) {
            /* retry */
        }
        assert(waited == child);
        assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 42);
        assert(close(pidfd) == 0);
        assert(waitpid(child, &wstatus, WNOHANG) == -1 && errno == ECHILD);
    } else {
        assert(pidfd == -1);
        assert(child == (pid_t)(-ENOSYS) || child == (pid_t)(-EPERM) ||
               child == (pid_t)(-EACCES));
    }

    printf("[PASS] Z7 clone3 atomic cgroup probe (%d), invalid cg_fd rejection & safe fork/reap\n",
           probe);
}


static void test_w29_idmap_and_tmpfs_noswap(void) {
    assert(kira_ns_w29_selftest() == 0);

    /* Explicit fail-closed rejections */
    bool idmapped = true;
    assert(kira_ns_mount_idmap_beneath(NULL, &idmapped) == -EINVAL);
    assert(!idmapped);

    kira_ns_idmap_req_t bad_req = {
        .src_parent_dirfd = -1,
        .src_relpath = "data",
        .dst_dirfd = 0,
        .target_pidfd = 0,
        .read_only = true
    };
    assert(kira_ns_mount_idmap_beneath(&bad_req, &idmapped) == -EINVAL);
    assert(!idmapped);

    bad_req.src_parent_dirfd = 0;
    bad_req.src_relpath = "/etc/passwd";
    assert(kira_ns_mount_idmap_beneath(&bad_req, &idmapped) == -EXDEV);
    assert(!idmapped);

    bad_req.src_relpath = "../escape";
    assert(kira_ns_mount_idmap_beneath(&bad_req, &idmapped) == -EXDEV);
    assert(!idmapped);

    bad_req.src_relpath = "sub/../escape";
    assert(kira_ns_mount_idmap_beneath(&bad_req, &idmapped) == -EXDEV);
    assert(!idmapped);

    /* Live unprivileged degradation check with real directory fds */
    int dirfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dirfd >= 0);
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(devnull >= 0);

    kira_ns_idmap_req_t live_req = {
        .src_parent_dirfd = dirfd,
        .src_relpath = ".",
        .dst_dirfd = dirfd,
        .target_pidfd = devnull,
        .read_only = true
    };
    idmapped = true;
    int rc = kira_ns_mount_idmap_beneath(&live_req, &idmapped);
    assert(rc < 0);
    assert(!idmapped);
    assert(rc == -EPERM || rc == -ENOSYS || rc == -EACCES ||
           rc == -ENOTTY || rc == -EINVAL || rc == -EBADF);
    assert(close(devnull) == 0);
    assert(close(dirfd) == 0);

    /* tmpfs noswap formatting verification */
    char opts[128];
    assert(kira_ns_format_tmpfs_noswap_opts(256U, opts, sizeof(opts)) == 0);
    assert(strcmp(opts, "size=256M,mode=0700,nodev,nosuid,noexec,noswap") == 0);
    assert(kira_ns_format_tmpfs_noswap_opts(0U, opts, sizeof(opts)) == -EINVAL);
    assert(kira_ns_format_tmpfs_noswap_opts(4097U, opts, sizeof(opts)) == -EINVAL);
    assert(kira_ns_format_tmpfs_noswap_opts(128U, opts, 16U) == -ENOSPC);

    printf("[PASS] W29 M1 fail-closed MOUNT_ATTR_IDMAP & tmpfs noswap salvage (rc=%d)\n", rc);
}

int main(void) {
    printf("=== KiraOS v0.7.0 Linux Namespace & Sandbox Jail Test Suite ===\n");
    test_parse_target_inode();
    test_live_self_namespaces();
    test_userns_availability();
    test_app_id_validation();
    test_sandbox_jail_and_confinement();
    test_clone3_cgroup();
    test_w29_idmap_and_tmpfs_noswap();
    printf("=== ALL TESTS PASSED (7/7 suites, 0 failures) ===\n");
    return 0;
}
