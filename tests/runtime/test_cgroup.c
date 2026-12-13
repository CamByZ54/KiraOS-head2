#define _DEFAULT_SOURCE

#include "kira_cgroup.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void write_fixture(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void read_fixture(const char *path, char *buf, size_t buf_size) {
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);
    size_t n = fread(buf, 1, buf_size - 1, fp);
    buf[n] = '\0';
    fclose(fp);
}

static void test_controller_parser(void) {
    assert(kira_cgroup_parse_controllers(NULL) == KIRA_CGROUP_CTRL_NONE);
    assert(kira_cgroup_parse_controllers("") == KIRA_CGROUP_CTRL_NONE);

    uint32_t m = kira_cgroup_parse_controllers("cpuset cpu io memory hugetlb pids rdma misc");
    assert((m & KIRA_CGROUP_CTRL_CPUSET)  != 0U);
    assert((m & KIRA_CGROUP_CTRL_CPU)     != 0U);
    assert((m & KIRA_CGROUP_CTRL_IO)      != 0U);
    assert((m & KIRA_CGROUP_CTRL_MEMORY)  != 0U);
    assert((m & KIRA_CGROUP_CTRL_HUGETLB) != 0U);
    assert((m & KIRA_CGROUP_CTRL_PIDS)    != 0U);
    assert((m & KIRA_CGROUP_CTRL_RDMA)    != 0U);
    assert((m & KIRA_CGROUP_CTRL_MISC)    != 0U);

    /* Ensure substring "cpuset" does not falsely trigger "cpu" */
    uint32_t only_cpuset = kira_cgroup_parse_controllers("cpuset");
    assert(only_cpuset == KIRA_CGROUP_CTRL_CPUSET);

    printf("[PASS] Controller bitmask parser (exact token matching)\n");
}

static void test_live_host_cgroup_probe(void) {
    kira_cgroup_info_t info;
    int rc = kira_cgroup_probe(NULL, &info);
    assert(rc == 0);
    assert(info.available);
    assert(strcmp(info.root_path, KIRA_CGROUP_DEFAULT_ROOT) == 0);
    assert(info.raw_controllers[0] != '\0');
    assert((info.controllers & KIRA_CGROUP_CTRL_MEMORY) != 0U);
    assert((info.controllers & KIRA_CGROUP_CTRL_CPU) != 0U);
    assert((info.controllers & KIRA_CGROUP_CTRL_PIDS) != 0U);

    char summary[512];
    int n = kira_cgroup_format_summary(&info, summary, sizeof(summary));
    assert(n > 0);
    assert(strstr(summary, "CGROUPv2") != NULL);
    assert(strstr(summary, "/sys/fs/cgroup") != NULL);

    printf("[PASS] Live host cgroup v2 probe:\n");
    printf("       %s\n", summary);
}

static void test_synthetic_custom_root(void) {
    char root[128];
    snprintf(root, sizeof(root), "/tmp/kira_cgroup_test_%d", (int)getpid());
    assert(mkdir(root, 0755) == 0 || errno == EEXIST);

    char path[256];
    snprintf(path, sizeof(path), "%s/cgroup.controllers", root);
    write_fixture(path, "cpu memory pids io\n");

    snprintf(path, sizeof(path), "%s/cgroup.subtree_control", root);
    write_fixture(path, "cpu memory pids\n");

    snprintf(path, sizeof(path), "%s/memory.current", root);
    write_fixture(path, "134217728\n");

    snprintf(path, sizeof(path), "%s/memory.max", root);
    write_fixture(path, "536870912\n");

    snprintf(path, sizeof(path), "%s/pids.current", root);
    write_fixture(path, "12\n");

    snprintf(path, sizeof(path), "%s/pids.max", root);
    write_fixture(path, "64\n");

    snprintf(path, sizeof(path), "%s/cpu.stat", root);
    write_fixture(path, "usage_usec 987654\nuser_usec 500000\nsystem_usec 487654\n");

    snprintf(path, sizeof(path), "%s/cpu.max", root);
    write_fixture(path, "50000 100000\n");

    snprintf(path, sizeof(path), "%s/cpu.weight", root);
    write_fixture(path, "75\n");

    kira_cgroup_info_t info;
    assert(kira_cgroup_probe(root, &info) == 0);
    assert(info.available);
    assert(info.writable);
    assert(info.controllers == (KIRA_CGROUP_CTRL_CPU | KIRA_CGROUP_CTRL_MEMORY |
                                KIRA_CGROUP_CTRL_PIDS | KIRA_CGROUP_CTRL_IO));
    assert(info.subtree_controllers == (KIRA_CGROUP_CTRL_CPU | KIRA_CGROUP_CTRL_MEMORY |
                                        KIRA_CGROUP_CTRL_PIDS));
    assert(info.memory_current_bytes == 134217728ULL);
    assert(info.memory_max_bytes == 536870912ULL);
    assert(!info.memory_max_unlimited);
    assert(info.pids_current == 12ULL);
    assert(info.pids_max == 64ULL);
    assert(!info.pids_max_unlimited);
    assert(info.cpu_usage_usec == 987654ULL);
    assert(info.cpu_quota_usec == 50000ULL);
    assert(info.cpu_period_usec == 100000ULL);
    assert(!info.cpu_max_unlimited);
    assert(info.cpu_weight == 75U);

    /* Create a child cgroup for PROFILE_SANDBOX_APP and attach a PID */
    kira_quota_spec_t sandbox;
    assert(kira_cgroup_get_profile(PROFILE_SANDBOX_APP, &sandbox) == 0);
    assert(kira_cgroup_create_group(root, "app_sandbox_01", &sandbox) == 0);
    assert(kira_cgroup_attach_pid(root, "app_sandbox_01", (int32_t)getpid()) == 0);

    /* Verify written control files */
    char content[128];
    snprintf(path, sizeof(path), "%s/app_sandbox_01/memory.max", root);
    read_fixture(path, content, sizeof(content));
    assert(strcmp(content, "536870912\n") == 0);

    snprintf(path, sizeof(path), "%s/app_sandbox_01/pids.max", root);
    read_fixture(path, content, sizeof(content));
    assert(strcmp(content, "64\n") == 0);

    snprintf(path, sizeof(path), "%s/app_sandbox_01/cpu.weight", root);
    read_fixture(path, content, sizeof(content));
    assert(strcmp(content, "50\n") == 0);

    snprintf(path, sizeof(path), "%s/app_sandbox_01/cpu.max", root);
    read_fixture(path, content, sizeof(content));
    assert(strcmp(content, "50000 100000\n") == 0);

    snprintf(path, sizeof(path), "%s/app_sandbox_01/cgroup.procs", root);
    read_fixture(path, content, sizeof(content));
    char expected_pid[32];
    snprintf(expected_pid, sizeof(expected_pid), "%d\n", (int)getpid());
    assert(strcmp(content, expected_pid) == 0);

    /* RFC-W18-T3-A: cpu_quota_usec == 0 must be rejected cleanly */
    kira_quota_spec_t zero_quota = sandbox;
    zero_quota.cpu_quota_usec = 0ULL;
    assert(kira_cgroup_create_group(root, "app_zero_quota", &zero_quota) == -1);
    struct stat zst;
    snprintf(path, sizeof(path), "%s/app_zero_quota", root);
    assert(lstat(path, &zst) != 0 && errno == ENOENT);

    /* RFC-W18-T3-A: symlinked controller file must be rejected via O_NOFOLLOW */
    snprintf(path, sizeof(path), "%s/app_symlink_test", root);
    assert(mkdir(path, 0755) == 0);
    char sym_path[256];
    snprintf(sym_path, sizeof(sym_path), "%s/app_symlink_test/memory.max", root);
    assert(symlink("/dev/null", sym_path) == 0);
    assert(kira_cgroup_create_group(root, "app_symlink_test", &sandbox) == -1);
    (void)unlink(sym_path);
    (void)rmdir(path);

    /* Verify path traversal rejection */
    assert(kira_cgroup_create_group(root, "../escape", &sandbox) == -1);
    assert(kira_cgroup_create_group(root, "nested/sub", &sandbox) == -1);
    assert(kira_cgroup_create_group(root, ".hidden", &sandbox) == -1);
    assert(kira_cgroup_attach_pid(root, "../escape", 1234) == -1);
    assert(kira_cgroup_attach_pid(root, "app_sandbox_01", 0) == -1);

    /* Missing root must return -1 */
    assert(kira_cgroup_probe("/tmp/kira_cgroup_nonexistent_root_xyz", &info) == -1);

    /* Clean up synthetic files and directories */
    const char *child_files[] = {
        "memory.max", "pids.max", "cpu.weight", "cpu.max", "cgroup.procs"
    };
    for (size_t i = 0; i < sizeof(child_files) / sizeof(child_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/app_sandbox_01/%s", root, child_files[i]);
        (void)unlink(path);
    }
    snprintf(path, sizeof(path), "%s/app_sandbox_01", root);
    (void)rmdir(path);

    const char *root_files[] = {
        "cgroup.controllers", "cgroup.subtree_control",
        "memory.current", "memory.max",
        "pids.current", "pids.max",
        "cpu.stat", "cpu.max", "cpu.weight"
    };
    for (size_t i = 0; i < sizeof(root_files) / sizeof(root_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", root, root_files[i]);
        (void)unlink(path);
    }
    (void)rmdir(root);

    printf("[PASS] Synthetic custom cgroup v2 root, child group creation, PID attach & traversal guard\n");
}

static void test_quota_profiles_and_ordering(void) {
    kira_quota_spec_t sandbox, daemon, game;
    assert(kira_cgroup_get_profile(PROFILE_SANDBOX_APP, &sandbox) == 0);
    assert(kira_cgroup_get_profile(PROFILE_SYSTEM_DAEMON, &daemon) == 0);
    assert(kira_cgroup_get_profile(PROFILE_GAME_HIGH, &game) == 0);

    assert(strcmp(kira_cgroup_profile_name(PROFILE_SANDBOX_APP), "sandbox_app") == 0);
    assert(strcmp(kira_cgroup_profile_name(PROFILE_SYSTEM_DAEMON), "system_daemon") == 0);
    assert(strcmp(kira_cgroup_profile_name(PROFILE_GAME_HIGH), "game_high") == 0);
    assert(strcmp(kira_cgroup_profile_name(PROFILE_COUNT), "unknown") == 0);
    assert(kira_cgroup_get_profile(PROFILE_COUNT, &sandbox) == -1);

    /* Strict tier ordering: sandbox < daemon < game */
    assert(sandbox.memory_bytes < daemon.memory_bytes);
    assert(daemon.memory_bytes < game.memory_bytes);
    assert(sandbox.max_fds < daemon.max_fds);
    assert(daemon.max_fds < game.max_fds);
    assert(sandbox.max_procs < daemon.max_procs);
    assert(daemon.max_procs < game.max_procs);
    assert(sandbox.cpu_weight < daemon.cpu_weight);
    assert(daemon.cpu_weight < game.cpu_weight);

    printf("[PASS] Quota profile specifications & tier ordering (SANDBOX < DAEMON < GAME)\n");
}

static void test_forked_child_rlimit_enforcement(void) {
    kira_rlimit_snapshot_t parent_before, parent_after;
    assert(kira_cgroup_read_rlimits(&parent_before) == 0);

    const kira_quota_profile_id_t profiles[3] = {
        PROFILE_SANDBOX_APP,
        PROFILE_SYSTEM_DAEMON,
        PROFILE_GAME_HIGH
    };

    for (size_t i = 0; i < 3; i++) {
        kira_quota_spec_t spec;
        kira_quota_apply_result_t res;
        assert(kira_cgroup_get_profile(profiles[i], &spec) == 0);
        assert(kira_cgroup_verify_in_child(profiles[i], &res) == 0);
        assert(res.rlimit_as_rc == 0);
        assert(res.rlimit_nofile_rc == 0);
        assert(res.rlimit_nproc_rc == 0);
        assert(res.rlimit_fsize_rc == 0);
        assert(kira_cgroup_verify_rlimits(&spec, &res.after) == 0);

        printf("[PASS] Forked child enforced %-13s: AS=%llu MiB, NOFILE=%llu, NPROC=%llu, FSIZE=%llu MiB\n",
               spec.name,
               (unsigned long long)(res.after.as_soft / (1024ULL * 1024ULL)),
               (unsigned long long)res.after.nofile_soft,
               (unsigned long long)res.after.nproc_soft,
               (unsigned long long)(res.after.fsize_soft / (1024ULL * 1024ULL)));
    }

    /* Confirm parent rlimits were never mutated by forked child tests */
    assert(kira_cgroup_read_rlimits(&parent_after) == 0);
    assert(parent_before.as_soft     == parent_after.as_soft);
    assert(parent_before.as_hard     == parent_after.as_hard);
    assert(parent_before.nofile_soft == parent_after.nofile_soft);
    assert(parent_before.nofile_hard == parent_after.nofile_hard);
    assert(parent_before.nproc_soft  == parent_after.nproc_soft);
    assert(parent_before.nproc_hard  == parent_after.nproc_hard);

    /* Real kernel enforcement check in a forked child:
     * Apply PROFILE_SANDBOX_APP (max_fds=256), then verify dup2 to fd 300 fails. */
    fflush(NULL);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        kira_quota_apply_result_t res;
        if (kira_cgroup_apply_profile(PROFILE_SANDBOX_APP, &res) != 0) {
            _exit(2);
        }
        int dup_rc = dup2(STDOUT_FILENO, 300);
        if (dup_rc != -1 || (errno != EBADF && errno != EMFILE)) {
            _exit(3);
        }
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    printf("[PASS] Kernel RLIMIT_NOFILE enforcement verified in child (dup2->300 blocked) & parent untouched\n");
}

static void test_z4_app_freeze_kill_locks_reclaim(void) {
    char mock_dir[160];
    snprintf(mock_dir, sizeof(mock_dir), "./build/mock_cg_z4_%d", (int)getpid());
    assert(mkdir(mock_dir, 0755) == 0 || errno == EEXIST);

    char p_kill[256], p_freeze[256], p_events[256], p_procs[256], p_reclaim[256], p_lockfile[256];
    snprintf(p_kill,     sizeof(p_kill),     "%s/cgroup.kill",    mock_dir);
    snprintf(p_freeze,   sizeof(p_freeze),   "%s/cgroup.freeze",  mock_dir);
    snprintf(p_events,   sizeof(p_events),   "%s/cgroup.events",  mock_dir);
    snprintf(p_procs,    sizeof(p_procs),    "%s/cgroup.procs",   mock_dir);
    snprintf(p_reclaim,  sizeof(p_reclaim),  "%s/memory.reclaim", mock_dir);
    snprintf(p_lockfile, sizeof(p_lockfile), "%s/lock_target",    mock_dir);

    write_fixture(p_kill,    "");
    write_fixture(p_freeze,  "0");
    write_fixture(p_events,  "populated 1\nfrozen 0\n");
    write_fixture(p_procs,   "");
    write_fixture(p_reclaim, "");

    int dirfd = open(mock_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dirfd >= 0);

    char buf[128];

    /* 1) kira_cgroup_kill */
    assert(kira_cgroup_kill(-1) == -1);
    assert(kira_cgroup_kill(dirfd) == 0);
    read_fixture(p_kill, buf, sizeof(buf));
    assert(strcmp(buf, "1") == 0);

    /* Symlink rejection on cgroup.kill */
    assert(unlink(p_kill) == 0);
    assert(kira_cgroup_kill(dirfd) == -1);
    assert(symlink("/dev/null", p_kill) == 0);
    assert(kira_cgroup_kill(dirfd) == -1);
    assert(unlink(p_kill) == 0);
    write_fixture(p_kill, "");

    printf("[PASS] Z4 kira_cgroup_kill (writes \"1\", rejects invalid fd/missing/symlink)\n");

    /* 2) kira_cgroup_has_proc_locks & -EBUSY freeze abort */
    assert(kira_cgroup_has_proc_locks(-1) == -1);
    assert(kira_cgroup_has_proc_locks(dirfd) == 0); /* empty cgroup.procs */

    /* Spawn a child that acquires FLOCK, then switches to POSIX fcntl lock, then releases */
    int c2p[2], p2c[2];
    assert(pipe(c2p) == 0);
    assert(pipe(p2c) == 0);
    fflush(NULL);
    pid_t lock_child = fork();
    assert(lock_child >= 0);

    if (lock_child == 0) {
        close(c2p[0]);
        close(p2c[1]);
        int lfd = open(p_lockfile, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        if (lfd < 0) {
            _exit(10);
        }
        char tok = '0';
        /* Phase 0: no locks yet */
        if (write(c2p[1], &tok, 1) != 1 || read(p2c[0], &tok, 1) != 1) {
            _exit(11);
        }
        /* Phase 1: FLOCK exclusive lock */
        if (flock(lfd, LOCK_EX) != 0) {
            _exit(12);
        }
        tok = '1';
        if (write(c2p[1], &tok, 1) != 1 || read(p2c[0], &tok, 1) != 1) {
            _exit(13);
        }
        /* Phase 2: release FLOCK, acquire POSIX fcntl write lock */
        if (flock(lfd, LOCK_UN) != 0) {
            _exit(14);
        }
        struct flock fl;
        memset(&fl, 0, sizeof(fl));
        fl.l_type   = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start  = 0;
        fl.l_len    = 0;
        if (fcntl(lfd, F_SETLK, &fl) != 0) {
            _exit(15);
        }
        tok = '2';
        if (write(c2p[1], &tok, 1) != 1 || read(p2c[0], &tok, 1) != 1) {
            _exit(16);
        }
        /* Phase 3: release POSIX lock */
        fl.l_type = F_UNLCK;
        (void)fcntl(lfd, F_SETLK, &fl);
        close(lfd);
        tok = '3';
        ssize_t wr = write(c2p[1], &tok, 1);
        (void)wr;
        close(c2p[1]);
        close(p2c[0]);
        _exit(0);
    }

    close(c2p[1]);
    close(p2c[0]);

    char pid_str[64];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)lock_child);
    write_fixture(p_procs, pid_str);

    char ack = 0;
    /* Phase 0: child holds no lock */
    assert(read(c2p[0], &ack, 1) == 1 && ack == '0');
    assert(kira_cgroup_has_proc_locks(dirfd) == 0);
    assert(write(p2c[1], "g", 1) == 1);

    /* Phase 1: child holds FLOCK -> must detect lock & abort freeze with -EBUSY */
    assert(read(c2p[0], &ack, 1) == 1 && ack == '1');
    assert(kira_cgroup_has_proc_locks(dirfd) == 1);
    write_fixture(p_freeze, "0");
    write_fixture(p_events, "populated 1\nfrozen 0\n");
    assert(kira_cgroup_freeze(dirfd, true, 100) == -EBUSY);
    read_fixture(p_freeze, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0); /* cgroup.freeze must remain untouched */
    /* Thawing is still allowed even when a lock is held */
    assert(kira_cgroup_freeze(dirfd, false, 100) == 0);
    assert(write(p2c[1], "g", 1) == 1);

    /* Phase 2: child holds POSIX fcntl lock -> must detect lock & abort freeze with -EBUSY */
    assert(read(c2p[0], &ack, 1) == 1 && ack == '2');
    assert(kira_cgroup_has_proc_locks(dirfd) == 1);
    assert(kira_cgroup_freeze(dirfd, true, 100) == -EBUSY);
    assert(write(p2c[1], "g", 1) == 1);

    /* Phase 3: child released lock -> must report 0 */
    assert(read(c2p[0], &ack, 1) == 1 && ack == '3');
    assert(kira_cgroup_has_proc_locks(dirfd) == 0);

    close(c2p[0]);
    close(p2c[1]);
    int lstatus = 0;
    assert(waitpid(lock_child, &lstatus, 0) == lock_child);
    assert(WIFEXITED(lstatus) && WEXITSTATUS(lstatus) == 0);

    printf("[PASS] Z4 kira_cgroup_has_proc_locks (FLOCK & POSIX via /proc/locks) + freeze -EBUSY guard\n");

    /* 3) kira_cgroup_freeze: immediate match, async transition, thaw, and timeout */
    write_fixture(p_procs, "");
    assert(kira_cgroup_freeze(-1, true, 50) == -EINVAL);

    /* Immediate freeze match */
    write_fixture(p_freeze, "0");
    write_fixture(p_events, "populated 1\nfrozen 1\n");
    assert(kira_cgroup_freeze(dirfd, true, 100) == 0);
    read_fixture(p_freeze, buf, sizeof(buf));
    assert(strcmp(buf, "1") == 0);

    /* Async freeze transition (child updates cgroup.events after 30ms) */
    write_fixture(p_freeze, "0");
    write_fixture(p_events, "populated 1\nfrozen 0\n");
    fflush(NULL);
    pid_t ev_child = fork();
    assert(ev_child >= 0);
    if (ev_child == 0) {
        usleep(30000);
        write_fixture(p_events, "populated 1\nfrozen 1\n");
        _exit(0);
    }
    assert(kira_cgroup_freeze(dirfd, true, 500) == 0);
    read_fixture(p_freeze, buf, sizeof(buf));
    assert(strcmp(buf, "1") == 0);
    assert(waitpid(ev_child, &lstatus, 0) == ev_child);
    assert(WIFEXITED(lstatus) && WEXITSTATUS(lstatus) == 0);

    /* Async thaw transition (child updates cgroup.events after 30ms) */
    write_fixture(p_events, "populated 1\nfrozen 1\n");
    fflush(NULL);
    ev_child = fork();
    assert(ev_child >= 0);
    if (ev_child == 0) {
        usleep(30000);
        write_fixture(p_events, "populated 1\nfrozen 0\n");
        _exit(0);
    }
    assert(kira_cgroup_freeze(dirfd, false, 500) == 0);
    read_fixture(p_freeze, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    assert(waitpid(ev_child, &lstatus, 0) == ev_child);
    assert(WIFEXITED(lstatus) && WEXITSTATUS(lstatus) == 0);

    /* Timeout when frozen state never matches */
    write_fixture(p_events, "populated 1\nfrozen 0\n");
    assert(kira_cgroup_freeze(dirfd, true, 60) == -ETIMEDOUT);

    printf("[PASS] Z4 kira_cgroup_freeze (immediate, async freeze/thaw POLLPRI loop, timeout)\n");

    /* 4) kira_cgroup_reclaim */
    assert(kira_cgroup_reclaim(-1, 4096ULL) == -1);
    write_fixture(p_reclaim, "");
    assert(kira_cgroup_reclaim(dirfd, 67108864ULL) == 0);
    read_fixture(p_reclaim, buf, sizeof(buf));
    assert(strcmp(buf, "67108864") == 0);

    write_fixture(p_reclaim, "");
    assert(kira_cgroup_reclaim(dirfd, 0ULL) == 0);
    read_fixture(p_reclaim, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);

    assert(unlink(p_reclaim) == 0);
    assert(kira_cgroup_reclaim(dirfd, 1024ULL) == -1);

    printf("[PASS] Z4 kira_cgroup_reclaim (decimal bytes written to memory.reclaim)\n");

    close(dirfd);
    (void)unlink(p_kill);
    (void)unlink(p_freeze);
    (void)unlink(p_events);
    (void)unlink(p_procs);
    (void)unlink(p_reclaim);
    (void)unlink(p_lockfile);
    (void)rmdir(mock_dir);
}

int main(void) {
    printf("=== KiraOS v0.7.0 Cgroups v2 & Resource Quota Enforcer Tests ===\n");
    test_controller_parser();
    test_live_host_cgroup_probe();
    test_synthetic_custom_root();
    test_quota_profiles_and_ordering();
    test_forked_child_rlimit_enforcement();
    test_z4_app_freeze_kill_locks_reclaim();
    printf("=== ALL CGROUP & QUOTA TESTS PASSED (100%%) ===\n");
    return 0;
}
