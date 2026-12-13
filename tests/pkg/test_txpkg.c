#define _GNU_SOURCE

#include "kira_txpkg.h"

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

static void read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    assert(n >= 0);
    buf[n] = '\0';
}

static void cleanup_dir(const char *path) {
    char cmd[512];
    int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    assert(n > 0 && (size_t)n < sizeof(cmd));
    int rc = system(cmd);
    assert(rc == 0);
}

static void test_sha256_and_cas_dedup(const char *root) {
    kira_txpkg_store_t s;
    assert(kira_txpkg_init(&s, root) == 0);
    assert(s.current_gen == 0U);
    assert(s.previous_gen == 0U);
    assert(s.cas_objects == 0U);

    /* NIST FIPS 180-4 empty string */
    char h_empty[65];
    assert(kira_txpkg_cas_put(&s, "", 0U, h_empty) == 0);
    assert(strcmp(h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    assert(s.cas_objects == 1U);

    /* NIST FIPS 180-4 "abc" */
    char h_abc[65];
    assert(kira_txpkg_cas_put(&s, "abc", 3U, h_abc) == 0);
    assert(strcmp(h_abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    assert(s.cas_objects == 2U);

    /* Duplicate put must not increment cas_objects */
    char h_abc_dup[65];
    assert(kira_txpkg_cas_put(&s, "abc", 3U, h_abc_dup) == 0);
    assert(strcmp(h_abc, h_abc_dup) == 0);
    assert(s.cas_objects == 2U);

    /* NIST FIPS 180-4 448-bit two-block message */
    const char *msg448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    char h_448[65];
    assert(kira_txpkg_cas_put(&s, msg448, strlen(msg448), h_448) == 0);
    assert(strcmp(h_448, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    assert(s.cas_objects == 3U);

    /* Invalid arguments */
    assert(kira_txpkg_cas_put(NULL, "x", 1U, h_abc) < 0);
    assert(kira_txpkg_cas_put(&s, NULL, 1U, h_abc) < 0);
    assert(kira_txpkg_cas_put(&s, "x", 1U, NULL) < 0);
}

static void test_path_validation_and_transactions(const char *root) {
    kira_txpkg_store_t s;
    assert(kira_txpkg_init(&s, root) == 0);

    char h_v1[65], h_v2[65], h_v3[65], h_shared[65], h_orphan[65];
    assert(kira_txpkg_cas_put(&s, "binary-v1", 9U, h_v1) == 0);
    assert(kira_txpkg_cas_put(&s, "binary-v2", 9U, h_v2) == 0);
    assert(kira_txpkg_cas_put(&s, "binary-v3", 9U, h_v3) == 0);
    assert(kira_txpkg_cas_put(&s, "shared-lib", 10U, h_shared) == 0);
    assert(kira_txpkg_cas_put(&s, "unreferenced-orphan", 19U, h_orphan) == 0);
    assert(s.cas_objects == 5U);

    /* Reject traversal, absolute, malformed, and invalid digest inputs */
    assert(kira_txpkg_stage_gen(&s, 1U, "../evil", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "/etc/shadow", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/../evil", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/./evil", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin//evil", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 0U, "bin/app", h_v1) < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/app", "not-a-valid-sha256") < 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/app",
           "0000000000000000000000000000000000000000000000000000000000000000") < 0);

    /* Rollback before any previous gen must fail */
    assert(kira_txpkg_rollback(&s) < 0);

    /* Stage & commit Gen 1 */
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/kira", h_v1) == 0);
    assert(kira_txpkg_stage_gen(&s, 1U, "lib/libkira.so", h_shared) == 0);
    assert(kira_txpkg_commit_swap(&s, 1U) == 0);
    assert(s.current_gen == 1U);
    assert(s.previous_gen == 0U);
    assert(kira_txpkg_rollback(&s) < 0); /* still no previous gen */

    /* Stage & commit Gen 2 */
    assert(kira_txpkg_stage_gen(&s, 2U, "bin/kira", h_v2) == 0);
    assert(kira_txpkg_stage_gen(&s, 2U, "lib/libkira.so", h_shared) == 0);
    assert(kira_txpkg_commit_swap(&s, 2U) == 0);
    assert(s.current_gen == 2U);
    assert(s.previous_gen == 1U);

    char cur_bin[320], prev_bin[320], buf[64];
    snprintf(cur_bin, sizeof(cur_bin), "%s/current/bin/kira", root);
    snprintf(prev_bin, sizeof(prev_bin), "%s/previous/bin/kira", root);

    read_file_str(cur_bin, buf, sizeof(buf));
    assert(strcmp(buf, "binary-v2") == 0);
    read_file_str(prev_bin, buf, sizeof(buf));
    assert(strcmp(buf, "binary-v1") == 0);

    /* Atomic rollback: current <-> previous */
    assert(kira_txpkg_rollback(&s) == 0);
    assert(s.current_gen == 1U);
    assert(s.previous_gen == 2U);
    read_file_str(cur_bin, buf, sizeof(buf));
    assert(strcmp(buf, "binary-v1") == 0);
    read_file_str(prev_bin, buf, sizeof(buf));
    assert(strcmp(buf, "binary-v2") == 0);

    /* Roll forward again via atomic rollback */
    assert(kira_txpkg_rollback(&s) == 0);
    assert(s.current_gen == 2U);
    assert(s.previous_gen == 1U);
    read_file_str(cur_bin, buf, sizeof(buf));
    assert(strcmp(buf, "binary-v2") == 0);

    /* GC sweep: orphan + v3 are unreachable (2 removed); v1, v2, shared remain (3) */
    uint32_t removed = 0U;
    assert(kira_txpkg_gc_sweep(&s, &removed) == 0);
    assert(removed == 2U);
    assert(s.cas_objects == 3U);
    assert(s.gc_reclaimed == 2U);

    /* Re-put v3, commit Gen 3 -> current=3 (v3+shared), previous=2 (v2+shared); v1 becomes unreachable */
    assert(kira_txpkg_cas_put(&s, "binary-v3", 9U, h_v3) == 0);
    assert(s.cas_objects == 4U);
    assert(kira_txpkg_stage_gen(&s, 3U, "bin/kira", h_v3) == 0);
    assert(kira_txpkg_stage_gen(&s, 3U, "lib/libkira.so", h_shared) == 0);
    assert(kira_txpkg_commit_swap(&s, 3U) == 0);
    assert(s.current_gen == 3U);
    assert(s.previous_gen == 2U);

    removed = 0U;
    assert(kira_txpkg_gc_sweep(&s, &removed) == 0);
    assert(removed == 1U);
    assert(s.cas_objects == 3U);
    assert(s.gc_reclaimed == 3U);

    /* Verify persistence across re-init */
    kira_txpkg_store_t reopened;
    assert(kira_txpkg_init(&reopened, root) == 0);
    assert(reopened.current_gen == 3U);
    assert(reopened.previous_gen == 2U);
    assert(reopened.cas_objects == 3U);

    /* Probe fs-verity on active file and nonexistent file */
    bool verity_enabled = true;
    assert(kira_txpkg_probe_fsverity(cur_bin, &verity_enabled) == 0);
    assert(!verity_enabled);
    assert(kira_txpkg_probe_fsverity("/tmp/kira_txpkg_nonexistent_file_xyz", &verity_enabled) < 0);
}

static void test_cas_overwrite_no_double_count(const char *root) {
    kira_txpkg_store_t s;
    assert(kira_txpkg_init(&s, root) == 0);

    char h1[65], h1_rewrite[65];
    const char *payload = "payload-data";
    assert(kira_txpkg_cas_put(&s, payload, strlen(payload), h1) == 0);
    assert(s.cas_objects == 1U);

    /* Corrupt existing CAS object with a size mismatch (truncate to 3 bytes) */
    char cas_obj[384];
    int n = snprintf(cas_obj, sizeof(cas_obj), "%s/cas/%s", root, h1);
    assert(n > 0 && (size_t)n < sizeof(cas_obj));
    assert(chmod(cas_obj, 0644) == 0);
    assert(truncate(cas_obj, 3) == 0);

    /* Re-putting must heal the CAS object without double-counting cas_objects */
    assert(kira_txpkg_cas_put(&s, payload, strlen(payload), h1_rewrite) == 0);
    assert(strcmp(h1, h1_rewrite) == 0);
    assert(s.cas_objects == 1U);

    char buf[64];
    read_file_str(cas_obj, buf, sizeof(buf));
    assert(strcmp(buf, payload) == 0);

    kira_txpkg_store_t reopened;
    assert(kira_txpkg_init(&reopened, root) == 0);
    assert(reopened.cas_objects == 1U);
}

static void test_gc_preserves_active_staging(const char *root) {
    kira_txpkg_store_t s;
    assert(kira_txpkg_init(&s, root) == 0);

    char h_cur[65], h_staged[65], h_orphan[65];
    assert(kira_txpkg_cas_put(&s, "cur-blob", 8U, h_cur) == 0);
    assert(kira_txpkg_cas_put(&s, "staged-only-blob", 16U, h_staged) == 0);
    assert(kira_txpkg_cas_put(&s, "true-orphan-blob", 16U, h_orphan) == 0);
    assert(s.cas_objects == 3U);

    /* Commit Gen 1 with h_cur */
    assert(kira_txpkg_stage_gen(&s, 1U, "bin/app", h_cur) == 0);
    assert(kira_txpkg_commit_swap(&s, 1U) == 0);

    /* Stage Gen 2 with h_staged, leaving it active (uncommitted) in staging/ */
    assert(kira_txpkg_stage_gen(&s, 2U, "bin/app", h_staged) == 0);

    /* GC sweep must preserve h_staged (in staging/) and h_cur, removing only h_orphan */
    uint32_t removed = 0U;
    assert(kira_txpkg_gc_sweep(&s, &removed) == 0);
    assert(removed == 1U);
    assert(s.cas_objects == 2U);

    char staged_cas[384], orphan_cas[384];
    snprintf(staged_cas, sizeof(staged_cas), "%s/cas/%s", root, h_staged);
    snprintf(orphan_cas, sizeof(orphan_cas), "%s/cas/%s", root, h_orphan);
    assert(access(staged_cas, F_OK) == 0);
    assert(access(orphan_cas, F_OK) != 0);

    /* Active staged transaction must still commit cleanly */
    assert(kira_txpkg_commit_swap(&s, 2U) == 0);
    char cur_bin[384], buf[64];
    snprintf(cur_bin, sizeof(cur_bin), "%s/current/bin/app", root);
    read_file_str(cur_bin, buf, sizeof(buf));
    assert(strcmp(buf, "staged-only-blob") == 0);
}

static void test_save_state_error_propagation(const char *root) {
    kira_txpkg_store_t s;
    assert(kira_txpkg_init(&s, root) == 0);

    char h1[65], h2[65];
    assert(kira_txpkg_cas_put(&s, "gen1-bin", 8U, h1) == 0);
    assert(kira_txpkg_cas_put(&s, "gen2-bin", 8U, h2) == 0);

    assert(kira_txpkg_stage_gen(&s, 1U, "bin/app", h1) == 0);
    assert(kira_txpkg_commit_swap(&s, 1U) == 0);

    assert(kira_txpkg_stage_gen(&s, 2U, "bin/app", h2) == 0);

    /* Create a directory at .kira_state.tmp so tx_save_state() fails with -EEXIST */
    char state_tmp[384];
    int n = snprintf(state_tmp, sizeof(state_tmp), "%s/.kira_state.tmp", root);
    assert(n > 0 && (size_t)n < sizeof(state_tmp));
    assert(mkdir(state_tmp, 0755) == 0);

    /* commit_swap must propagate tx_save_state() failure */
    int rc = kira_txpkg_commit_swap(&s, 2U);
    assert(rc == -EEXIST);

    /* rollback must also propagate tx_save_state() failure */
    rc = kira_txpkg_rollback(&s);
    assert(rc == -EEXIST);

    /* Remove blocker and verify rollback succeeds and persists state */
    assert(rmdir(state_tmp) == 0);
    assert(kira_txpkg_rollback(&s) == 0);

    kira_txpkg_store_t reopened;
    assert(kira_txpkg_init(&reopened, root) == 0);
    assert(reopened.current_gen == 2U);
    assert(reopened.previous_gen == 1U);
}

static void test_train_guard_journal_and_denylist(const char *root) {
    /* 1. Verify exact 256-byte struct size and Castagnoli CRC32C test vector */
    assert(sizeof(kira_train_state_t) == 256U);
    assert(kira_txpkg_crc32c("123456789", 9U) == 0xE3069283U);
    assert(kira_txpkg_crc32c(NULL, 0U) == 0U);
    assert(kira_txpkg_crc32c("", 0U) == 0U);

    char state_path[384];
    int n = snprintf(state_path, sizeof(state_path), "%s/train_state.bin", root);
    assert(n > 0 && (size_t)n < sizeof(state_path));

    /* 2. Save & load round-trip */
    kira_train_state_t st;
    memset(&st, 0, sizeof(st));
    st.version = 1U;
    st.active_gen = 42U;
    st.prev_gen = 41U;
    st.security_epoch_floor = 100U;
    st.phase = KIRA_TRAIN_PENDING_HEALTH;
    st.boot_attempts = 1U;

    assert(kira_txpkg_denylist_add(&st, 13U) == 0);
    assert(kira_txpkg_denylist_add(&st, 13U) == 0); /* duplicate is idempotent */
    assert(st.denylist_count == 1U);
    assert(kira_txpkg_denylist_contains(&st, 13U));
    assert(!kira_txpkg_denylist_contains(&st, 42U));

    assert(kira_txpkg_train_save(state_path, &st) == 0);
    assert(st.magic == KIRA_TRAIN_STATE_MAGIC);

    struct stat fst;
    assert(stat(state_path, &fst) == 0);
    assert(fst.st_size == 256);
    assert((fst.st_mode & 0777) == 0600);

    kira_train_state_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    assert(kira_txpkg_train_load(state_path, &loaded) == 0);
    assert(memcmp(&st, &loaded, sizeof(st)) == 0);

    /* 3. Epoch floor and denylist rejection checks */
    assert(kira_txpkg_check_epoch_floor(&loaded, 100U, 43U) == 0);
    assert(kira_txpkg_check_epoch_floor(&loaded, 105U, 43U) == 0);
    assert(kira_txpkg_check_epoch_floor(&loaded, 99U, 43U) == -EACCES);  /* epoch downgrade */
    assert(kira_txpkg_check_epoch_floor(&loaded, 105U, 13U) == -EACCES); /* denylisted gen */
    assert(kira_txpkg_check_epoch_floor(NULL, 100U, 43U) == -EINVAL);

    /* 4. 16-entry ring wrap-around: adding 18 distinct entries evicts the first 2 */
    kira_train_state_t ring_st;
    memset(&ring_st, 0, sizeof(ring_st));
    ring_st.security_epoch_floor = 10U;
    for (uint64_t g = 1U; g <= 18U; g++) {
        assert(kira_txpkg_denylist_add(&ring_st, g) == 0);
    }
    assert(!kira_txpkg_denylist_contains(&ring_st, 1U));
    assert(!kira_txpkg_denylist_contains(&ring_st, 2U));
    for (uint64_t g = 3U; g <= 18U; g++) {
        assert(kira_txpkg_denylist_contains(&ring_st, g));
        assert(kira_txpkg_check_epoch_floor(&ring_st, 10U, g) == -EACCES);
    }
    assert(kira_txpkg_check_epoch_floor(&ring_st, 10U, 1U) == 0);

    /* 5. CRC32C tamper detection (single bit flip in payload) */
    int fd = open(state_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    assert(fd >= 0);
    uint8_t byte = 0U;
    assert(pread(fd, &byte, 1U, 16) == 1);
    byte ^= 0x01U;
    assert(pwrite(fd, &byte, 1U, 16) == 1);
    close(fd);
    assert(kira_txpkg_train_load(state_path, &loaded) == -EBADMSG);

    /* 6. Bad magic detection (even if CRC32C were recomputed) */
    kira_train_state_t bad_magic = st;
    bad_magic.magic = 0xDEADBEEFU;
    bad_magic.crc32c = kira_txpkg_crc32c(&bad_magic, offsetof(kira_train_state_t, crc32c));
    fd = open(state_path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    assert(fd >= 0);
    assert(write(fd, &bad_magic, sizeof(bad_magic)) == (ssize_t)sizeof(bad_magic));
    close(fd);
    assert(kira_txpkg_train_load(state_path, &loaded) == -EBADMSG);

    /* 7. Truncated file size detection */
    assert(truncate(state_path, 128) == 0);
    assert(kira_txpkg_train_load(state_path, &loaded) == -EBADMSG);
}

int main(void) {
    assert(kira_txpkg_selftest() == 0);

    char t1[] = "/tmp/kira_txpkg_t1_XXXXXX";
    char *r1 = mkdtemp(t1);
    assert(r1 != NULL);
    test_sha256_and_cas_dedup(r1);
    cleanup_dir(r1);

    char t2[] = "/tmp/kira_txpkg_t2_XXXXXX";
    char *r2 = mkdtemp(t2);
    assert(r2 != NULL);
    test_path_validation_and_transactions(r2);
    cleanup_dir(r2);

    char t3[] = "/tmp/kira_txpkg_t3_XXXXXX";
    char *r3 = mkdtemp(t3);
    assert(r3 != NULL);
    test_cas_overwrite_no_double_count(r3);
    cleanup_dir(r3);

    char t4[] = "/tmp/kira_txpkg_t4_XXXXXX";
    char *r4 = mkdtemp(t4);
    assert(r4 != NULL);
    test_gc_preserves_active_staging(r4);
    cleanup_dir(r4);

    char t5[] = "/tmp/kira_txpkg_t5_XXXXXX";
    char *r5 = mkdtemp(t5);
    assert(r5 != NULL);
    test_save_state_error_propagation(r5);
    cleanup_dir(r5);

    char t6[] = "/tmp/kira_txpkg_t6_XXXXXX";
    char *r6 = mkdtemp(t6);
    assert(r6 != NULL);
    test_train_guard_journal_and_denylist(r6);
    cleanup_dir(r6);

    printf("test_txpkg: ALL PASSED\n");
    return 0;
}
