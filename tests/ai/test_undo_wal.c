#define _POSIX_C_SOURCE 200809L

#include "kira_undo_wal.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_exact(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    size_t len = strlen(content);
    ssize_t n = write(fd, content, len);
    assert(n == (ssize_t)len);
    assert(close(fd) == 0);
}

static void read_exact(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1U);
    assert(n >= 0);
    buf[(size_t)n] = '\0';
    assert(close(fd) == 0);
}

static void test_file_move_record_and_rollback(const char *tmpdir) {
    kira_undo_journal_t *j = (kira_undo_journal_t *)calloc(1, sizeof(*j));
    assert(j != NULL);
    kira_undo_journal_init(j);
    assert(j->count == 0U);
    assert(j->next_seq == 1U);

    char orig_src[256];
    char new_dst[256];
    snprintf(orig_src, sizeof(orig_src), "%s/report.txt", tmpdir);
    snprintf(new_dst, sizeof(new_dst), "%s/report_moved.txt", tmpdir);

    const char *payload = "KiraOS undo WAL rollback verification payload";
    write_exact(orig_src, payload);
    assert(rename(orig_src, new_dst) == 0);

    uint64_t seq = 0U;
    assert(kira_undo_record_file_move(j, orig_src, new_dst, &seq) == 0);
    assert(seq == 1U);
    assert(j->count == 1U);
    assert(j->entries[0].seq == seq);
    assert(j->entries[0].op == (uint32_t)KIRA_UNDO_FILE_MOVE);
    assert(strcmp(j->entries[0].src_path, orig_src) == 0);
    assert(strcmp(j->entries[0].dst_path, new_dst) == 0);
    assert(j->entries[0].rolled_back == false);

    assert(kira_undo_rollback_file_move(j, seq) == 0);
    assert(j->entries[0].rolled_back == true);

    struct stat st;
    assert(stat(orig_src, &st) == 0);
    assert(stat(new_dst, &st) != 0 && errno == ENOENT);

    char restored[128];
    read_exact(orig_src, restored, sizeof(restored));
    assert(strcmp(restored, payload) == 0);

    /* Idempotency guard: second rollback must fail */
    assert(kira_undo_rollback_file_move(j, seq) == -EALREADY);

    /* RENAME_NOREPLACE guard: refuse rollback if orig_src already exists */
    char nr_src[256];
    char nr_dst[256];
    snprintf(nr_src, sizeof(nr_src), "%s/nr_orig.txt", tmpdir);
    snprintf(nr_dst, sizeof(nr_dst), "%s/nr_moved.txt", tmpdir);
    write_exact(nr_dst, "moved-version");
    uint64_t nr_seq = 0U;
    assert(kira_undo_record_file_move(j, nr_src, nr_dst, &nr_seq) == 0);
    write_exact(nr_src, "existing-blocker");
    assert(kira_undo_rollback_file_move(j, nr_seq) != 0);

    unlink(orig_src);
    unlink(nr_src);
    unlink(nr_dst);
    free(j);
}

static void test_sha256_drift_and_safety(const char *tmpdir) {
    kira_undo_journal_t *j = (kira_undo_journal_t *)calloc(1, sizeof(*j));
    assert(j != NULL);
    kira_undo_journal_init(j);

    char orig_src[256];
    char new_dst[256];
    snprintf(orig_src, sizeof(orig_src), "%s/drift_orig.txt", tmpdir);
    snprintf(new_dst, sizeof(new_dst), "%s/drift_moved.txt", tmpdir);

    write_exact(new_dst, "original-immutable-bytes");
    uint64_t seq = 0U;
    assert(kira_undo_record_file_move(j, orig_src, new_dst, &seq) == 0);

    /* Mutate file in-place (same inode, different SHA-256 content) */
    write_exact(new_dst, "tampered-mutated-bytes!!");
    int rc = kira_undo_rollback_file_move(j, seq);
    assert(rc != 0);
    assert(rc == -EAGAIN);

    /* Original path must not have been restored and moved file remains */
    struct stat st;
    assert(stat(orig_src, &st) != 0 && errno == ENOENT);
    assert(stat(new_dst, &st) == 0);

    /* World-writable parent directory must be refused */
    char ww_dir[256];
    char ww_src[256];
    char ww_dst[256];
    snprintf(ww_dir, sizeof(ww_dir), "%s/world_writable", tmpdir);
    snprintf(ww_src, sizeof(ww_dir), "%s/world_writable/a.txt", tmpdir);
    snprintf(ww_dst, sizeof(ww_dst), "%s/world_writable/b.txt", tmpdir);
    assert(mkdir(ww_dir, 0777) == 0);
    assert(chmod(ww_dir, 0777) == 0);
    write_exact(ww_dst, "unsafe-dir-file");
    assert(kira_undo_record_file_move(j, ww_src, ww_dst, NULL) == -EPERM);

    unlink(new_dst);
    unlink(ww_dst);
    rmdir(ww_dir);
    free(j);
}

static void test_pkg_tx_delegation_record(void) {
    kira_undo_journal_t *j = (kira_undo_journal_t *)calloc(1, sizeof(*j));
    assert(j != NULL);
    kira_undo_journal_init(j);

    uint64_t seq = 0U;
    const uint64_t expected_gen = 0xCAFEBABE12345678ULL;
    assert(kira_undo_record_pkg_tx(j, expected_gen, &seq) == 0);
    assert(seq == 1U);
    assert(j->count == 1U);
    assert(j->entries[0].seq == seq);
    assert(j->entries[0].op == (uint32_t)KIRA_UNDO_PKG_TX);
    assert(j->entries[0].txpkg_gen_id == expected_gen);
    assert(j->entries[0].rolled_back == false);

    /* File-move rollback must reject PKG_TX delegation records */
    assert(kira_undo_rollback_file_move(j, seq) == -EINVAL);

    free(j);
}

static void test_zero_screenshot_recall_policy(void) {
    kira_recall_policy_t pol;
    kira_recall_policy_init(&pol);

    /* Defaults: disabled and taint_quarantined */
    assert(pol.enabled == false);
    assert(pol.taint_quarantined == true);
    assert(pol.dir_count == 0U);
    assert(pol.watch_count == 0U);

    /* Disabled policy rejects even clean user doc path */
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/notes.md", 1U, false) != 0);

    /* Enable policy */
    pol.enabled = true;

    /* Reject sensitive paths, hardlinks, FUSE, and traversal even when enabled */
    assert(kira_recall_allow_path(&pol, "/home/alice/project/.env", 1U, false) != 0);
    assert(kira_recall_allow_path(&pol, "~/.ssh/id_ed25519", 1U, false) != 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/.ssh/id_ed25519", 1U, false) != 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/.ssh/id_rsa", 1U, false) != 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/notes.md", 2U, false) != 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/notes.md", 1U, true) != 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/../.bashrc", 1U, false) != 0);

    /* Allow clean user doc path when enabled */
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/notes.md", 1U, false) == 0);

    /* Allowlist directory scoping */
    pol.dir_count = 1U;
    snprintf(pol.dirs[0], sizeof(pol.dirs[0]), "/home/alice/Documents");
    assert(kira_recall_allow_path(&pol, "/home/alice/Documents/design.md", 1U, false) == 0);
    assert(kira_recall_allow_path(&pol, "/home/alice/Downloads/other.md", 1U, false) != 0);
}

static void test_m8_secret_redactor(void) {
    const char *input =
        "AWS=AKIA1234567890ABCDEF\n"
        "GH=ghp_abcdefghijklmnopqrstuvwxyz012345\n"
        "OAI=sk-live-9876543210\n"
        "JWT=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.signature123\n"
        "HDR=Authorization: Bearer my.secret.bearer-token\n"
        "PEM=-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAA=\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
        "SAFE=disk-0 task-1";
    char out[512];
    uint32_t count = 0U;

    assert(kira_m8_redact_secrets(input, strlen(input), out, sizeof(out), &count) == 0);
    assert(count == 6U);
    assert(strstr(out, "AKIA") == NULL);
    assert(strstr(out, "ghp_") == NULL);
    assert(strstr(out, "sk-live") == NULL);
    assert(strstr(out, "eyJhbG") == NULL);
    assert(strstr(out, "Bearer ") == NULL);
    assert(strstr(out, "my.secret.bearer") == NULL);
    assert(strstr(out, "-----BEGIN") == NULL);
    assert(strstr(out, "b3BlbnNzaC") == NULL);
    assert(strstr(out, "SAFE=disk-0 task-1") != NULL);

    /* Buffer too small returns -ENOSPC */
    char tiny[8];
    assert(kira_m8_redact_secrets("AKIA123456", 10U, tiny, sizeof(tiny), &count) == -ENOSPC);
    assert(kira_m8_redact_secrets(NULL, 0U, tiny, sizeof(tiny), &count) == -EINVAL);
}

static void test_m8_stage_and_apply_diff_wal(const char *tmpdir) {
    char m8_dir[256];
    char target_path[256];
    char wal_path[256];
    char link_path[256];
    snprintf(m8_dir, sizeof(m8_dir), "%s/m8_stage", tmpdir);
    snprintf(target_path, sizeof(target_path), "%s/m8_stage/config.ini", tmpdir);
    snprintf(wal_path, sizeof(wal_path), "%s/m8_stage/.kira_m8.wal", tmpdir);
    snprintf(link_path, sizeof(link_path), "%s/m8_stage/sym.ini", tmpdir);

    assert(mkdir(m8_dir, 0700) == 0);
    const char *orig_content = "mode=safe\nversion=1\n";
    write_exact(target_path, orig_content);
    assert(symlink("config.ini", link_path) == 0);

    int dirfd = open(m8_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    assert(dirfd >= 0);

    kira_m8_diff_stage_t stage;

    /* Reject bad dirfd and forbidden rel_name patterns */
    assert(kira_m8_stage_diff_preview(-1, "config.ini", "x", &stage) == -EINVAL);
    assert(kira_m8_stage_diff_preview(dirfd, "..", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, "sub/config.ini", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, ".ssh_cfg", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, ".env.local", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, "etc_hosts", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, "shadow.bak", "x", &stage) == -EACCES);
    assert(kira_m8_stage_diff_preview(dirfd, "passwd.txt", "x", &stage) == -EACCES);

    /* Reject symlink via O_NOFOLLOW */
    assert(kira_m8_stage_diff_preview(dirfd, "sym.ini", "x", &stage) == -ELOOP);

    /* Strip ANSI CSI, ANSI OSC (BEL and ST), and all BiDi overrides U+202A..202E, U+2066..2069 */
    const char *dirty =
        "\x1b[32;1mmode=fast\x1b[0m\n"
        "\x1b]0;spoof-bel\x07"
        "\x1b]2;spoof-st\x1b\\"
        "\xE2\x80\xAA\xE2\x80\xAB\xE2\x80\xAC\xE2\x80\xAD\xE2\x80\xAE"
        "version=2\n"
        "\xE2\x81\xA6\xE2\x81\xA7\xE2\x81\xA8\xE2\x81\xA9";
    assert(kira_m8_stage_diff_preview(dirfd, "config.ini", dirty, &stage) == 0);
    assert(strcmp(stage.clean_diff, "mode=fast\nversion=2\n") == 0);
    assert(stage.diff_len == strlen("mode=fast\nversion=2\n"));

    uint8_t expected_sha[32];
    kira_sha256((const uint8_t *)orig_content, strlen(orig_content), expected_sha);
    assert(memcmp(stage.base_sha256, expected_sha, 32U) == 0);

    /* Verify 4095 B + NUL cap on oversized diff */
    char huge[5000];
    memset(huge, 'A', sizeof(huge) - 1U);
    huge[sizeof(huge) - 1U] = '\0';
    kira_m8_diff_stage_t capped;
    assert(kira_m8_stage_diff_preview(dirfd, "config.ini", huge, &capped) == 0);
    assert(capped.diff_len == KIRA_M8_DIFF_CAP - 1U);
    assert(capped.clean_diff[KIRA_M8_DIFF_CAP - 1U] == '\0');

    /* Prepare IntentGate approval */
    uint8_t k_comp_ai[32];
    for (size_t i = 0U; i < sizeof(k_comp_ai); i++) {
        k_comp_ai[i] = (uint8_t)(0x33U + i);
    }

    kira_intent_approval_t appr;
    memset(&appr, 0, sizeof(appr));
    memcpy(appr.capsule_sha256, stage.base_sha256, 32U);
    appr.tool_id = 8U;
    appr.session_epoch = 100ULL;
    appr.shown_mono_ns = 2000000000ULL;
    appr.approve_mono_ns = 2349999999ULL; /* < 350 ms arming delay */
    appr.exp_mono_ns = 9000000000ULL;
    appr.input_serial = 7ULL;
    kira_sha256((const uint8_t *)stage.clean_diff, stage.diff_len, appr.args_sha256);

    assert(kira_intent_gate_sign(k_comp_ai, &appr) == -EAGAIN);
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 100ULL, 2500000000ULL) == -EAGAIN);

    /* Valid 350 ms arming delay */
    appr.approve_mono_ns = 2350000000ULL;
    assert(kira_intent_gate_sign(k_comp_ai, &appr) == 0);

    /* Wrong epoch & expired timestamp rejected */
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 101ULL, 2500000000ULL) == -EACCES);
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 100ULL, 9000000001ULL) == -ETIMEDOUT);

    /* Tampered HMAC rejected */
    appr.hmac_tag[0] ^= 0xFFU;
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 100ULL, 2500000000ULL) == -EACCES);
    appr.hmac_tag[0] ^= 0xFFU;

    /* TOCTOU drift rejected */
    write_exact(target_path, "mode=drifted\n");
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 100ULL, 2500000000ULL) == -EAGAIN);

    /* Restore original file and apply cleanly */
    write_exact(target_path, orig_content);
    assert(kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 100ULL, 2500000000ULL) == 0);

    char readbuf[128];
    read_exact(wal_path, readbuf, sizeof(readbuf));
    assert(strcmp(readbuf, orig_content) == 0);

    read_exact(target_path, readbuf, sizeof(readbuf));
    assert(strcmp(readbuf, "mode=fast\nversion=2\n") == 0);

    close(dirfd);
    unlink(target_path);
    unlink(wal_path);
    unlink(link_path);
    rmdir(m8_dir);
}

int main(void) {
    char tmpdir[] = "/tmp/kira_test_undo_wal_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);

    test_file_move_record_and_rollback(tmpdir);
    test_sha256_drift_and_safety(tmpdir);
    test_pkg_tx_delegation_record();
    test_zero_screenshot_recall_policy();

    assert(kira_undo_wal_selftest() == 0);

    test_m8_secret_redactor();
    test_m8_stage_and_apply_diff_wal(tmpdir);
    assert(kira_m8_ai_w29_selftest() == 0);

    assert(rmdir(tmpdir) == 0);
    printf("PASS: test_undo_wal (all L8 undo WAL, recall policy & M8 kira-ai diff-WAL assertions passed)\n");
    return 0;
}
