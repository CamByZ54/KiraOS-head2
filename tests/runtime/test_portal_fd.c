#define _GNU_SOURCE

#include "kira_portal_fd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (cond) {                                                      \
        g_pass++;                                                    \
        printf("  [PASS] %s\n", (msg));                              \
    } else {                                                         \
        g_fail++;                                                    \
        fprintf(stderr, "  [FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                                \
} while (0)

static void test_path_validation_and_open_beneath(int dirfd) {
    /* Invalid paths and dirfd */
    CHECK(kira_portal_open_beneath(-1, "a.txt", 0) == -EBADF,
          "open_beneath rejects negative dirfd");
    CHECK(kira_portal_open_beneath(dirfd, NULL, 0) == -EINVAL,
          "open_beneath rejects NULL rel_path");
    CHECK(kira_portal_open_beneath(dirfd, "", 0) == -EINVAL,
          "open_beneath rejects empty rel_path");
    CHECK(kira_portal_open_beneath(dirfd, "/etc/passwd", 0) == -EINVAL,
          "open_beneath rejects leading slash");
    CHECK(kira_portal_open_beneath(dirfd, "..", 0) == -EINVAL,
          "open_beneath rejects bare '..'");
    CHECK(kira_portal_open_beneath(dirfd, "../escape.txt", 0) == -EINVAL,
          "open_beneath rejects leading '../'");
    CHECK(kira_portal_open_beneath(dirfd, "nested/../escape.txt", 0) == -EINVAL,
          "open_beneath rejects embedded '/..'");
    CHECK(kira_portal_open_beneath(dirfd, "nested/..", 0) == -EINVAL,
          "open_beneath rejects trailing '/..'");

    /* Create nested directory, regular file, symlink, and FIFO */
    CHECK(mkdirat(dirfd, "nested", 0700) == 0, "mkdir nested");
    int fd = openat(dirfd, "nested/data.txt",
                    O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "create nested/data.txt");
    if (fd >= 0) {
        const char *msg = "nested-payload";
        CHECK(write(fd, msg, strlen(msg)) == (ssize_t)strlen(msg),
              "write nested/data.txt");
        close(fd);
    }

    CHECK(symlinkat("nested/data.txt", dirfd, "sym_file") == 0,
          "create symlink sym_file");
    CHECK(symlinkat("nested", dirfd, "sym_dir") == 0,
          "create symlink sym_dir");
    CHECK(mkfifoat(dirfd, "pipe.fifo", 0600) == 0,
          "create FIFO pipe.fifo");

    /* Directory rejected with -EISDIR */
    int r_dir = kira_portal_open_beneath(dirfd, "nested", 0);
    CHECK(r_dir == -EISDIR, "open_beneath rejects directory with -EISDIR");

    /* Symlink rejected */
    int r_sym = kira_portal_open_beneath(dirfd, "sym_file", 0);
    CHECK(r_sym < 0, "open_beneath rejects direct symlink");
    int r_sym_thru = kira_portal_open_beneath(dirfd, "sym_dir/data.txt", 0);
    CHECK(r_sym_thru < 0, "open_beneath rejects intermediate symlink");

    /* Regular file read-only & read-write */
    int ro_fd = kira_portal_open_beneath(dirfd, "nested/data.txt", 0);
    CHECK(ro_fd >= 0, "open_beneath opens nested regular file read-only");
    if (ro_fd >= 0) {
        int fl = fcntl(ro_fd, F_GETFL);
        CHECK((fl & O_ACCMODE) == O_RDONLY, "ro_fd has O_RDONLY");
        int fd_fl = fcntl(ro_fd, F_GETFD);
        CHECK((fd_fl & FD_CLOEXEC) != 0, "ro_fd has FD_CLOEXEC");
        close(ro_fd);
    }

    int rw_fd = kira_portal_open_beneath(dirfd, "nested/data.txt", 1);
    CHECK(rw_fd >= 0, "open_beneath opens nested regular file read-write");
    if (rw_fd >= 0) {
        int fl = fcntl(rw_fd, F_GETFL);
        CHECK((fl & O_ACCMODE) == O_RDWR, "rw_fd has O_RDWR");
        close(rw_fd);
    }

    /* FIFO (non-regular) rejected with -EISDIR (using O_RDWR so open doesn't block) */
    int fifo_fd = kira_portal_open_beneath(dirfd, "pipe.fifo", 1);
    CHECK(fifo_fd == -EISDIR, "open_beneath rejects FIFO as non-regular");
}

static void test_grant_and_recv_fd(int dirfd) {
    int sp[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0,
          "create AF_UNIX SOCK_SEQPACKET pair");

    int rw_fd = kira_portal_open_beneath(dirfd, "nested/data.txt", 1);
    CHECK(rw_fd >= 0, "open rw_fd for grant test");

    /* Invalid arguments */
    CHECK(kira_portal_grant_fd(-1, rw_fd, 60U) == -EINVAL,
          "grant_fd rejects invalid socket");
    CHECK(kira_portal_grant_fd(sp[0], -1, 60U) == -EINVAL,
          "grant_fd rejects invalid fd_to_send");
    CHECK(kira_portal_grant_fd(sp[0], rw_fd, 0U) == -EINVAL,
          "grant_fd rejects ttl_sec == 0");

    kira_portal_grant_t g;
    CHECK(kira_portal_recv_fd(-1, &g) == -EINVAL,
          "recv_fd rejects invalid socket");
    CHECK(kira_portal_recv_fd(sp[1], NULL) == -EINVAL,
          "recv_fd rejects NULL out pointer");

    /* Writable roundtrip */
    CHECK(kira_portal_grant_fd(sp[0], rw_fd, 120U) == 0,
          "grant_fd succeeds for writable FD");
    memset(&g, 0, sizeof(g));
    CHECK(kira_portal_recv_fd(sp[1], &g) == 0,
          "recv_fd succeeds for writable FD");
    CHECK(g.fd >= 0 && g.fd != rw_fd, "received distinct valid FD");
    CHECK(g.grant_ttl_sec == 120U, "received TTL matches 120s");
    CHECK(g.writable == 1U, "received grant reports writable == 1");
    if (g.fd >= 0) {
        int fd_fl = fcntl(g.fd, F_GETFD);
        CHECK((fd_fl & FD_CLOEXEC) != 0, "received FD has FD_CLOEXEC");
        close(g.fd);
    }

    if (rw_fd >= 0) {
        close(rw_fd);
    }
    close(sp[0]);
    close(sp[1]);
}

static void test_commit_tmpfile_edge_cases(int dirfd) {
    CHECK(kira_portal_commit_tmpfile(-1, "x.bin", "abc", 3) == -EBADF,
          "commit_tmpfile rejects invalid dirfd");
    CHECK(kira_portal_commit_tmpfile(dirfd, NULL, "abc", 3) == -EINVAL,
          "commit_tmpfile rejects NULL dest_name");
    CHECK(kira_portal_commit_tmpfile(dirfd, "", "abc", 3) == -EINVAL,
          "commit_tmpfile rejects empty dest_name");
    CHECK(kira_portal_commit_tmpfile(dirfd, "a/b", "abc", 3) == -EINVAL,
          "commit_tmpfile rejects slash in dest_name");
    CHECK(kira_portal_commit_tmpfile(dirfd, "..", "abc", 3) == -EINVAL,
          "commit_tmpfile rejects '..' dest_name");
    CHECK(kira_portal_commit_tmpfile(dirfd, "z.bin", NULL, 5) == -EINVAL,
          "commit_tmpfile rejects NULL data with len > 0");

    /* Zero-length commit */
    CHECK(kira_portal_commit_tmpfile(dirfd, "empty.bin", NULL, 0) == 0,
          "commit_tmpfile succeeds for zero-length file");
    int efd = kira_portal_open_beneath(dirfd, "empty.bin", 0);
    CHECK(efd >= 0, "open zero-length committed file");
    if (efd >= 0) {
        struct stat st;
        CHECK(fstat(efd, &st) == 0 && st.st_size == 0,
              "zero-length committed file has size 0");
        close(efd);
    }

    /* Duplicate commit to existing dest_name must fail with -EEXIST */
    CHECK(kira_portal_commit_tmpfile(dirfd, "empty.bin", "dup", 3) == -EEXIST,
          "commit_tmpfile does not overwrite existing file (-EEXIST)");
}

static void test_secctx_scm_rights(void) {
    int sv[2] = { -1, -1 };
    int p_listen[2] = { -1, -1 };
    int p_close[2] = { -1, -1 };

    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0,
          "secctx: create AF_UNIX SOCK_SEQPACKET pair");
    CHECK(pipe(p_listen) == 0, "secctx: create listen pipe");
    CHECK(pipe(p_close) == 0, "secctx: create close pipe");

    kira_portal_secctx_req_t req;
    memset(&req, 0, sizeof(req));
    req.magic = KIRA_PORTAL_SECCTX_MAGIC;
    req.version = KIRA_PORTAL_SECCTX_VERSION;
    snprintf(req.app_id, sizeof(req.app_id), "org.kiraos.Browser");
    snprintf(req.sandbox_engine, sizeof(req.sandbox_engine), "bwrap");
    snprintf(req.instance_id, sizeof(req.instance_id), "inst-42");
    req.allow_screencopy = 1U;

    /* Invalid argument checks */
    CHECK(kira_portal_register_secctx(-1, p_listen[0], p_close[0], &req) == -EINVAL,
          "secctx: register rejects invalid sockfd");
    CHECK(kira_portal_register_secctx(sv[0], -1, p_close[0], &req) == -EINVAL,
          "secctx: register rejects invalid listen_fd");
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], -1, &req) == -EINVAL,
          "secctx: register rejects invalid close_fd");
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], NULL) == -EINVAL,
          "secctx: register rejects NULL req");

    /* Invalid app_id and sandbox_engine rejection */
    kira_portal_secctx_req_t bad_req = req;
    bad_req.app_id[0] = '\0';
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &bad_req) == -EINVAL,
          "secctx: register rejects empty app_id");

    bad_req = req;
    snprintf(bad_req.app_id, sizeof(bad_req.app_id), "org.kira\n.bad");
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &bad_req) == -EINVAL,
          "secctx: register rejects control char (< 0x20) in app_id");

    bad_req = req;
    snprintf(bad_req.app_id, sizeof(bad_req.app_id), "org.kira\x7f.bad");
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &bad_req) == -EINVAL,
          "secctx: register rejects 0x7F in app_id");

    bad_req = req;
    bad_req.sandbox_engine[0] = '\0';
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &bad_req) == -EINVAL,
          "secctx: register rejects empty sandbox_engine");

    bad_req = req;
    snprintf(bad_req.sandbox_engine, sizeof(bad_req.sandbox_engine), "bwrap\t");
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &bad_req) == -EINVAL,
          "secctx: register rejects control char in sandbox_engine");

    kira_portal_secctx_req_t out_req;
    int out_listen_fd = -1;
    int out_close_fd = -1;
    CHECK(kira_portal_recv_secctx(-1, &out_req, &out_listen_fd, &out_close_fd) == -EINVAL,
          "secctx: recv rejects invalid sockfd");
    CHECK(kira_portal_recv_secctx(sv[1], NULL, &out_listen_fd, &out_close_fd) == -EINVAL,
          "secctx: recv rejects NULL out_req");
    CHECK(kira_portal_recv_secctx(sv[1], &out_req, NULL, &out_close_fd) == -EINVAL,
          "secctx: recv rejects NULL out_listen_fd");
    CHECK(kira_portal_recv_secctx(sv[1], &out_req, &out_listen_fd, NULL) == -EINVAL,
          "secctx: recv rejects NULL out_close_fd");

    /* Valid 2-FD SCM_RIGHTS round-trip */
    CHECK(kira_portal_register_secctx(sv[0], p_listen[0], p_close[0], &req) == 0,
          "secctx: register_secctx sends 2 FDs + payload");
    CHECK(kira_portal_recv_secctx(sv[1], &out_req, &out_listen_fd, &out_close_fd) == 0,
          "secctx: recv_secctx receives 2 FDs + payload");

    CHECK(out_req.magic == KIRA_PORTAL_SECCTX_MAGIC,
          "secctx: received magic matches SCTX (0x53435458)");
    CHECK(out_req.version == KIRA_PORTAL_SECCTX_VERSION,
          "secctx: received version matches 1");
    CHECK(strcmp(out_req.app_id, "org.kiraos.Browser") == 0,
          "secctx: received app_id matches");
    CHECK(strcmp(out_req.sandbox_engine, "bwrap") == 0,
          "secctx: received sandbox_engine matches");
    CHECK(strcmp(out_req.instance_id, "inst-42") == 0,
          "secctx: received instance_id matches");
    CHECK(out_req.allow_screencopy == 1U,
          "secctx: received allow_screencopy matches");

    CHECK(out_listen_fd >= 0 && out_listen_fd != p_listen[0],
          "secctx: received distinct valid listen_fd");
    CHECK(out_close_fd >= 0 && out_close_fd != p_close[0] && out_close_fd != out_listen_fd,
          "secctx: received distinct valid close_fd");

    if (out_listen_fd >= 0) {
        int fl = fcntl(out_listen_fd, F_GETFD);
        CHECK((fl & FD_CLOEXEC) != 0, "secctx: received listen_fd has FD_CLOEXEC");
        char tx = 'L';
        char rx = 0;
        CHECK(write(p_listen[1], &tx, 1) == 1 && read(out_listen_fd, &rx, 1) == 1 && rx == 'L',
              "secctx: received listen_fd refers to listen pipe");
        close(out_listen_fd);
    }
    if (out_close_fd >= 0) {
        int fl = fcntl(out_close_fd, F_GETFD);
        CHECK((fl & FD_CLOEXEC) != 0, "secctx: received close_fd has FD_CLOEXEC");
        char tx = 'C';
        char rx = 0;
        CHECK(write(p_close[1], &tx, 1) == 1 && read(out_close_fd, &rx, 1) == 1 && rx == 'C',
              "secctx: received close_fd refers to close pipe");
        close(out_close_fd);
    }

    /* Partial FD count (only 1 FD) rejected with -EBADMSG */
    {
        struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } cmsg_u;
        memset(&cmsg_u, 0, sizeof(cmsg_u));
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &p_listen[0], sizeof(int));

        CHECK(sendmsg(sv[0], &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(req),
              "secctx: send synthetic 1-FD message");
        out_listen_fd = 99;
        out_close_fd = 99;
        CHECK(kira_portal_recv_secctx(sv[1], &out_req, &out_listen_fd, &out_close_fd) == -EBADMSG,
              "secctx: recv rejects partial (1) FD count with -EBADMSG");
        CHECK(out_listen_fd == -1 && out_close_fd == -1,
              "secctx: recv resets output FDs on -EBADMSG");
    }

    /* Wrong magic with 2 FDs rejected with -EBADMSG */
    {
        kira_portal_secctx_req_t bad_magic = req;
        bad_magic.magic = 0xDEADBEEFU;
        struct iovec iov = { .iov_base = &bad_magic, .iov_len = sizeof(bad_magic) };
        union {
            char buf[CMSG_SPACE(sizeof(int) * 2)];
            struct cmsghdr align;
        } cmsg_u;
        memset(&cmsg_u, 0, sizeof(cmsg_u));
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        int fds[2] = { p_listen[0], p_close[0] };
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
        memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

        CHECK(sendmsg(sv[0], &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(bad_magic),
              "secctx: send synthetic bad-magic 2-FD message");
        CHECK(kira_portal_recv_secctx(sv[1], &out_req, &out_listen_fd, &out_close_fd) == -EBADMSG,
              "secctx: recv rejects bad magic with -EBADMSG");
        CHECK(out_listen_fd == -1 && out_close_fd == -1,
              "secctx: recv resets output FDs on bad magic");
    }

    close(p_listen[0]);
    close(p_listen[1]);
    close(p_close[0]);
    close(p_close[1]);
    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    printf("=== KiraPortalFD (RFC-W23-T3 Y4 + RFC-W27-T3 K2) Test Suite ===\n");

    int st_rc = kira_portal_run_selftest();
    CHECK(st_rc == 0, "kira_portal_run_selftest() passes end-to-end");

    char tmpdir[PATH_MAX];
    snprintf(tmpdir, sizeof(tmpdir), "./build/kira_portal_ut_XXXXXX");
    char *created = mkdtemp(tmpdir);
    CHECK(created != NULL, "create unit-test temp dir under ./build/");
    if (created == NULL) {
        return 1;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "open unit-test temp dirfd");
    if (dirfd >= 0) {
        test_path_validation_and_open_beneath(dirfd);
        test_grant_and_recv_fd(dirfd);
        test_commit_tmpfile_edge_cases(dirfd);

        unlinkat(dirfd, "empty.bin", 0);
        unlinkat(dirfd, "pipe.fifo", 0);
        unlinkat(dirfd, "sym_dir", 0);
        unlinkat(dirfd, "sym_file", 0);
        unlinkat(dirfd, "nested/data.txt", 0);
        unlinkat(dirfd, "nested", AT_REMOVEDIR);
        close(dirfd);
    }
    rmdir(tmpdir);

    test_secctx_scm_rights();

    printf("=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
