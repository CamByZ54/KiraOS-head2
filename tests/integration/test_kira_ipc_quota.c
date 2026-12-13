#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "kira_ipc.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_round_trip_sealed_memfd(void) {
    int sv[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

    kira_ipc_peer_quota_t send_q;
    kira_ipc_peer_quota_t recv_q;
    kira_ipc_peer_quota_init(&send_q, (uint32_t)getuid(), (uint32_t)getpid(), 4, 65536);
    kira_ipc_peer_quota_init(&recv_q, (uint32_t)getuid(), (uint32_t)getpid(), 4, 65536);

    unsigned char payload[4096];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (unsigned char)((i * 37U + 13U) & 0xFFU);
    }

    int rc = kira_ipc_send_sealed_memfd(sv[0], payload, sizeof(payload), &send_q);
    assert(rc == 0);
    assert(send_q.cur_fds == 1);
    assert(send_q.cur_bytes == sizeof(payload));

    void *map = NULL;
    size_t len = 0;
    rc = kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &recv_q);
    assert(rc == 0);
    assert(map != NULL);
    assert(len == sizeof(payload));
    assert(memcmp(map, payload, sizeof(payload)) == 0);
    assert(recv_q.cur_fds == 1);
    assert(recv_q.cur_bytes == sizeof(payload));

    kira_ipc_unmap_sealed_memfd(map, len, &recv_q);
    assert(recv_q.cur_fds == 0);
    assert(recv_q.cur_bytes == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_reject_unsealed_memfd(void) {
    int sv[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

    kira_ipc_peer_quota_t recv_q;
    kira_ipc_peer_quota_init(&recv_q, (uint32_t)getuid(), (uint32_t)getpid(), 4, 65536);

    /* Case 1: completely unsealed memfd */
    int bad_fd = memfd_create("unsealed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(bad_fd >= 0);
    const char *msg = "mutable-payload";
    assert(write(bad_fd, msg, strlen(msg)) == (ssize_t)strlen(msg));
    assert(kira_ipc_send_fd(sv[0], bad_fd, "x", 1) == 0);
    close(bad_fd);

    void *map = NULL;
    size_t len = 0;
    int rc = kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &recv_q);
    assert(rc == -EPERM);
    assert(map == NULL);
    assert(len == 0);
    assert(recv_q.cur_fds == 0);
    assert(recv_q.cur_bytes == 0);

    /* Case 2: partially sealed memfd (missing F_SEAL_WRITE and F_SEAL_SEAL) */
    int partial_fd = memfd_create("partial", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(partial_fd >= 0);
    assert(write(partial_fd, msg, strlen(msg)) == (ssize_t)strlen(msg));
    assert(fcntl(partial_fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0);
    assert(kira_ipc_send_fd(sv[0], partial_fd, "x", 1) == 0);
    close(partial_fd);

    rc = kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &recv_q);
    assert(rc == -EPERM);
    assert(map == NULL);
    assert(len == 0);
    assert(recv_q.cur_fds == 0);
    assert(recv_q.cur_bytes == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_fd_quota_exhaustion(void) {
    int sv[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

    kira_ipc_peer_quota_t send_q;
    kira_ipc_peer_quota_t recv_q;
    kira_ipc_peer_quota_init(&send_q, (uint32_t)getuid(), (uint32_t)getpid(), 2, 16384);
    kira_ipc_peer_quota_init(&recv_q, (uint32_t)getuid(), (uint32_t)getpid(), 1, 16384);

    const char data[] = "kira-quota-fd";
    assert(kira_ipc_send_sealed_memfd(sv[0], data, sizeof(data), &send_q) == 0);
    assert(kira_ipc_send_sealed_memfd(sv[0], data, sizeof(data), &send_q) == 0);
    assert(send_q.cur_fds == 2);

    /* 3rd send exceeds sender FD quota */
    assert(kira_ipc_send_sealed_memfd(sv[0], data, sizeof(data), &send_q) == -EDQUOT);
    assert(send_q.cur_fds == 2);

    /* Receiver accepts 1st FD */
    void *map1 = NULL;
    size_t len1 = 0;
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map1, &len1, &recv_q) == 0);
    assert(recv_q.cur_fds == 1);
    assert(len1 == sizeof(data));

    /* Receiver rejects 2nd FD because max_fds == 1 */
    void *map2 = NULL;
    size_t len2 = 0;
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map2, &len2, &recv_q) == -EDQUOT);
    assert(map2 == NULL);
    assert(len2 == 0);
    assert(recv_q.cur_fds == 1);

    /* Unmapping 1st FD frees receiver quota */
    kira_ipc_unmap_sealed_memfd(map1, len1, &recv_q);
    assert(recv_q.cur_fds == 0);
    assert(recv_q.cur_bytes == 0);

    assert(kira_ipc_send_sealed_memfd(sv[0], data, sizeof(data), NULL) == 0);
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map2, &len2, &recv_q) == 0);
    assert(recv_q.cur_fds == 1);
    assert(memcmp(map2, data, sizeof(data)) == 0);
    kira_ipc_unmap_sealed_memfd(map2, len2, &recv_q);
    assert(recv_q.cur_fds == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_byte_quota_exhaustion(void) {
    int sv[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

    kira_ipc_peer_quota_t send_q;
    kira_ipc_peer_quota_t recv_q;
    kira_ipc_peer_quota_init(&send_q, (uint32_t)getuid(), (uint32_t)getpid(), 8, 1024);
    kira_ipc_peer_quota_init(&recv_q, (uint32_t)getuid(), (uint32_t)getpid(), 8, 512);

    unsigned char buf600[600];
    unsigned char buf500[500];
    memset(buf600, 0xA5, sizeof(buf600));
    memset(buf500, 0x5A, sizeof(buf500));

    assert(kira_ipc_send_sealed_memfd(sv[0], buf600, sizeof(buf600), &send_q) == 0);
    assert(send_q.cur_fds == 1);
    assert(send_q.cur_bytes == 600);

    /* 600 + 500 > 1024 -> sender byte quota exceeded */
    assert(kira_ipc_send_sealed_memfd(sv[0], buf500, sizeof(buf500), &send_q) == -EDQUOT);
    assert(send_q.cur_fds == 1);
    assert(send_q.cur_bytes == 600);

    /* Receiver max_bytes is 512 < 600 -> receiver byte quota exceeded */
    void *map = NULL;
    size_t len = 0;
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &recv_q) == -EDQUOT);
    assert(map == NULL);
    assert(len == 0);
    assert(recv_q.cur_fds == 0);
    assert(recv_q.cur_bytes == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_peercred_mismatch(void) {
    int sv[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);

    const char data[] = "peercred-check";
    assert(kira_ipc_send_sealed_memfd(sv[0], data, sizeof(data), NULL) == 0);

    kira_ipc_peer_quota_t bad_uid_q;
    kira_ipc_peer_quota_init(&bad_uid_q, (uint32_t)getuid() + 1U, (uint32_t)getpid(), 4, 4096);
    void *map = NULL;
    size_t len = 0;
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &bad_uid_q) == -EPERM);

    kira_ipc_peer_quota_t bad_pid_q;
    kira_ipc_peer_quota_init(&bad_pid_q, (uint32_t)getuid(), (uint32_t)getpid() + 1U, 4, 4096);
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &bad_pid_q) == -EPERM);

    /* Correct credentials still receive the queued sealed memfd */
    kira_ipc_peer_quota_t good_q;
    kira_ipc_peer_quota_init(&good_q, (uint32_t)getuid(), (uint32_t)getpid(), 4, 4096);
    assert(kira_ipc_recv_sealed_memfd(sv[1], &map, &len, &good_q) == 0);
    assert(len == sizeof(data));
    assert(memcmp(map, data, sizeof(data)) == 0);
    kira_ipc_unmap_sealed_memfd(map, len, &good_q);

    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    test_round_trip_sealed_memfd();
    test_reject_unsealed_memfd();
    test_fd_quota_exhaustion();
    test_byte_quota_exhaustion();
    test_peercred_mismatch();
    printf("PASS: test_kira_ipc_quota (5/5 tests)\n");
    return 0;
}
