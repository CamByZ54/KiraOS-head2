#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "kira_ipc.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void test_fastlpc_round_trip(void) {
    kira_fastlpc_ring_t ring;
    assert(kira_fastlpc_init(&ring, 8192u) == 0);
    assert(ring.memfd >= 0);
    assert(ring.evtfd >= 0);
    assert(ring.map != NULL);
    assert(ring.cap == 8192u);
    assert(ring.head == 0u);
    assert(ring.tail == 0u);

    /* Verify memfd seals: shrink, grow, and seal applied; write NOT sealed */
    int seals = fcntl(ring.memfd, F_GET_SEALS);
    assert(seals >= 0);
    assert((seals & (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) ==
           (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL));
    assert((seals & F_SEAL_WRITE) == 0);

    /* Empty ring returns -EAGAIN */
    uint8_t out[KIRA_FASTLPC_MAX_MSG];
    size_t out_len = 999u;
    assert(kira_fastlpc_recv(&ring, out, sizeof(out), &out_len) == -EAGAIN);
    assert(out_len == 0u);

    /* Send and receive a string payload */
    const char msg[] = "KiraOS N31 KiraFastLPC round-trip message";
    assert(kira_fastlpc_send(&ring, msg, sizeof(msg)) == 0);

    /* Verify eventfd is signalled */
    struct pollfd pfd;
    pfd.fd = ring.evtfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    assert(poll(&pfd, 1, 0) == 1);
    assert((pfd.revents & POLLIN) != 0);

    /* Too-small output buffer returns -EMSGSIZE without dropping message */
    uint8_t small_buf[8];
    assert(kira_fastlpc_recv(&ring, small_buf, sizeof(small_buf), &out_len) == -EMSGSIZE);
    assert(out_len == 0u);

    /* Full receive succeeds */
    memset(out, 0, sizeof(out));
    assert(kira_fastlpc_recv(&ring, out, sizeof(out), &out_len) == 0);
    assert(out_len == sizeof(msg));
    assert(memcmp(out, msg, sizeof(msg)) == 0);
    assert(ring.head == ring.tail);

    /* Max-size message round-trip (4096 bytes) */
    uint8_t max_payload[KIRA_FASTLPC_MAX_MSG];
    for (size_t i = 0; i < sizeof(max_payload); i++) {
        max_payload[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);
    }
    assert(kira_fastlpc_send(&ring, max_payload, sizeof(max_payload)) == 0);
    memset(out, 0, sizeof(out));
    assert(kira_fastlpc_recv(&ring, out, sizeof(out), &out_len) == 0);
    assert(out_len == sizeof(max_payload));
    assert(memcmp(out, max_payload, sizeof(max_payload)) == 0);

    /* Oversized message rejected with -EMSGSIZE */
    assert(kira_fastlpc_send(&ring, max_payload, KIRA_FASTLPC_MAX_MSG + 1u) == -EMSGSIZE);

    kira_fastlpc_close(&ring);
    assert(ring.memfd == -1);
    assert(ring.evtfd == -1);
    assert(ring.map == NULL);
    assert(ring.cap == 0u);
}

static void test_fastlpc_wraparound(void) {
    /* Small ring (100 bytes) to force frequent header and payload wraparounds */
    kira_fastlpc_ring_t ring;
    assert(kira_fastlpc_init(&ring, 100u) == 0);

    uint8_t tx[37];
    uint8_t rx[64];
    int wrapped_seen = 0;

    for (unsigned int iter = 0; iter < 64u; iter++) {
        size_t len = 1u + (iter % sizeof(tx));
        for (size_t i = 0; i < len; i++) {
            tx[i] = (uint8_t)((iter * 31u + i * 17u + 5u) & 0xFFu);
        }
        uint32_t prev_head = ring.head;
        assert(kira_fastlpc_send(&ring, tx, len) == 0);
        if (ring.head < prev_head) {
            wrapped_seen = 1;
        }

        size_t out_len = 0;
        memset(rx, 0, sizeof(rx));
        assert(kira_fastlpc_recv(&ring, rx, sizeof(rx), &out_len) == 0);
        assert(out_len == len);
        assert(memcmp(rx, tx, len) == 0);
    }
    assert(wrapped_seen == 1);

    /* Multi-message queue across wrap boundary + full-ring backpressure */
    const char *m1 = "wrap-msg-one-1234567890";
    const char *m2 = "wrap-msg-two-abcdefghij";
    const char *m3 = "wrap-msg-three-should-not-fit-when-full-0123456789abcdef";
    assert(kira_fastlpc_send(&ring, m1, strlen(m1)) == 0);
    assert(kira_fastlpc_send(&ring, m2, strlen(m2)) == 0);
    assert(kira_fastlpc_send(&ring, m3, strlen(m3)) == -EAGAIN);

    size_t out_len = 0;
    assert(kira_fastlpc_recv(&ring, rx, sizeof(rx), &out_len) == 0);
    assert(out_len == strlen(m1));
    assert(memcmp(rx, m1, out_len) == 0);

    assert(kira_fastlpc_recv(&ring, rx, sizeof(rx), &out_len) == 0);
    assert(out_len == strlen(m2));
    assert(memcmp(rx, m2, out_len) == 0);

    assert(kira_fastlpc_recv(&ring, rx, sizeof(rx), &out_len) == -EAGAIN);

    kira_fastlpc_close(&ring);
}

static void test_fastlpc_crc32c_tamper_rejection(void) {
    kira_fastlpc_ring_t ring;
    assert(kira_fastlpc_init(&ring, 256u) == 0);

    const char secret[] = "authentic-fastlpc-payload";
    assert(kira_fastlpc_send(&ring, secret, sizeof(secret)) == 0);

    /* Tamper 1 bit in the payload inside the shared ring mapping */
    uint8_t *raw = (uint8_t *)ring.map;
    size_t payload_offset = (ring.tail + 12u + 5u) % ring.cap;
    raw[payload_offset] ^= 0x01u;

    uint8_t out[128];
    memset(out, 0xCC, sizeof(out));
    size_t out_len = 42u;
    int rc = kira_fastlpc_recv(&ring, out, sizeof(out), &out_len);
    assert(rc == -EBADMSG);
    assert(out_len == 0u);

    /* Restore payload bit and instead corrupt the magic field */
    raw[payload_offset] ^= 0x01u;
    raw[ring.tail] ^= 0x80u;
    rc = kira_fastlpc_recv(&ring, out, sizeof(out), &out_len);
    assert(rc == -EBADMSG);
    assert(out_len == 0u);

    /* Restore magic field; message now validates and succeeds */
    raw[ring.tail] ^= 0x80u;
    rc = kira_fastlpc_recv(&ring, out, sizeof(out), &out_len);
    assert(rc == 0);
    assert(out_len == sizeof(secret));
    assert(memcmp(out, secret, sizeof(secret)) == 0);

    kira_fastlpc_close(&ring);
}

int main(void) {
    test_fastlpc_round_trip();
    test_fastlpc_wraparound();
    test_fastlpc_crc32c_tamper_rejection();
    printf("PASS: test_ipc (N31 KiraFastLPC: 3/3 tests)\n");
    return 0;
}
