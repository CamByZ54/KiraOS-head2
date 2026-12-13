#define _GNU_SOURCE

#include "kira_ai_sched_io.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_pcore_affinity(void) {
    cpu_set_t before;
    CPU_ZERO(&before);
    assert(sched_getaffinity(0, sizeof(before), &before) == 0);

    kira_ai_pcore_info_t info;
    memset(&info, 0xAA, sizeof(info));
    int rc = kira_ai_pin_pcores(&info);
    assert(rc == 0);
    assert(info.total_allowed_cpus >= 1U);
    assert(info.pcore_count >= 1U);
    assert(info.pcore_count <= info.total_allowed_cpus);

    cpu_set_t after;
    CPU_ZERO(&after);
    assert(sched_getaffinity(0, sizeof(after), &after) == 0);

    /* Ensure container cpuset was never violated: after must be a subset of before. */
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &after)) {
            assert(CPU_ISSET(cpu, &before));
        }
    }

    /* NULL out_info must also succeed cleanly. */
    assert(kira_ai_pin_pcores(NULL) == 0);

    printf("[PASS] test_pcore_affinity: total_allowed_cpus=%u pcore_count=%u pinned_ok=%s\n",
           info.total_allowed_cpus,
           info.pcore_count,
           info.pinned_ok ? "true" : "false");
}

static void test_gguf_stream_read(void) {
    const char *tmp_path = "./build/test_ai_sched_io_gguf.bin";
    const size_t payload_len = 65536U + 137U;

    uint8_t *expected = (uint8_t *)malloc(payload_len);
    uint8_t *actual = (uint8_t *)malloc(payload_len);
    assert(expected != NULL && actual != NULL);

    for (size_t i = 0; i < payload_len; ++i) {
        expected[i] = (uint8_t)(((i * 131U) ^ (i >> 3U) ^ 0x5AU) & 0xFFU);
    }

    int fd = open(tmp_path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
    assert(fd >= 0);

    size_t written = 0;
    while (written < payload_len) {
        ssize_t w = write(fd, expected + written, payload_len - written);
        if (w < 0 && errno == EINTR) {
            continue;
        }
        assert(w > 0);
        written += (size_t)w;
    }

    /* 1. Full read from offset 0 */
    memset(actual, 0, payload_len);
    bool used_dontcache = false;
    ssize_t n = kira_gguf_stream_read(fd, actual, payload_len, 0, &used_dontcache);
    assert(n == (ssize_t)payload_len);
    assert(memcmp(actual, expected, payload_len) == 0);

    /* 2. Unaligned sub-range read */
    const off_t sub_off = 4099;
    const size_t sub_len = 12345U;
    memset(actual, 0, payload_len);
    bool used_dontcache_sub = false;
    n = kira_gguf_stream_read(fd, actual, sub_len, sub_off, &used_dontcache_sub);
    assert(n == (ssize_t)sub_len);
    assert(memcmp(actual, expected + sub_off, sub_len) == 0);

    /* 3. Read extending past EOF */
    const off_t tail_off = (off_t)(payload_len - 100U);
    memset(actual, 0, payload_len);
    n = kira_gguf_stream_read(fd, actual, 512U, tail_off, NULL);
    assert(n == 100);
    assert(memcmp(actual, expected + tail_off, 100U) == 0);

    /* 4. Read starting at EOF */
    n = kira_gguf_stream_read(fd, actual, 64U, (off_t)payload_len, NULL);
    assert(n == 0);

    /* 5. Zero-length read */
    n = kira_gguf_stream_read(fd, actual, 0U, 0, NULL);
    assert(n == 0);

    /* 6. Invalid argument checks */
    bool err_dc = true;
    assert(kira_gguf_stream_read(-1, actual, 16U, 0, &err_dc) == -1);
    assert(errno == EINVAL);
    assert(!err_dc);

    err_dc = true;
    assert(kira_gguf_stream_read(fd, actual, 16U, -1, &err_dc) == -1);
    assert(errno == EINVAL);
    assert(!err_dc);

    err_dc = true;
    assert(kira_gguf_stream_read(fd, NULL, 16U, 0, &err_dc) == -1);
    assert(errno == EINVAL);
    assert(!err_dc);

    close(fd);
    assert(unlink(tmp_path) == 0);

    free(actual);
    free(expected);

    printf("[PASS] test_gguf_stream_read: bytes=%zu used_dontcache=%s\n",
           payload_len,
           used_dontcache ? "true" : "false");
}

int main(void) {
    assert(KIRA_RWF_DONTCACHE == 0x00000080);
    test_pcore_affinity();
    test_gguf_stream_read();
    printf("[PASS] all test_ai_sched_io checks passed\n");
    return 0;
}
