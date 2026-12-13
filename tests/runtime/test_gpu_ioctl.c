#include "kira_gpu_ioctl.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); g_fail++; } \
} while (0)

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_decode_and_init(void) {
    kira_gpu_filter_t f;
    kira_gpu_policy_t pol;
    kira_gpu_ioc_decoded_t d;

    CHECK(kira_gpu_filter_init(NULL, NULL) == KIRA_GPU_DENY_ARG, "init NULL filter");
    CHECK(kira_gpu_ioctl_decode(0u, NULL) == KIRA_GPU_DENY_ARG, "decode NULL out");
    CHECK(kira_gpu_ioctl_check(NULL, 0u, 0u) == KIRA_GPU_DENY_ARG, "check NULL filter");

    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_DRM_RENDER);
    pol.node_type = (kira_gpu_node_t)99;
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_DENY_ARG, "invalid node_type rejected");

    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_DRM_RENDER);
    pol.max_payload_bytes = KIRA_IOC_SIZEMASK + 1u;
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_DENY_ARG, "max_payload > 16383 rejected");

    uint32_t raw = KIRA_IOC_ENCODE(KIRA_IOC_RW, KIRA_GPU_IOC_TYPE_DRM, 0xCAu, 48u);
    CHECK(kira_gpu_ioctl_decode(raw, &d) == KIRA_GPU_ALLOW &&
          d.dir == KIRA_IOC_RW && d.type == KIRA_GPU_IOC_TYPE_DRM &&
          d.nr == 0xCAu && d.size == 48u, "decode bitfields exact");

    uint32_t max_raw = KIRA_IOC_ENCODE(3u, 0xFFu, 0xFFu, 0x3FFFu);
    CHECK(kira_gpu_ioctl_decode(max_raw, &d) == KIRA_GPU_ALLOW &&
          d.dir == 3u && d.type == 0xFFu && d.nr == 0xFFu && d.size == 0x3FFFu,
          "decode max bitfields");
}

static void test_drm_and_virtio_policy(void) {
    kira_gpu_filter_t f;
    kira_gpu_policy_t pol;
    const uint64_t valid_va = 0x00007F0012340000ULL;

    /* 1. Unprivileged DRM render node (Android app capsule) */
    CHECK(kira_gpu_filter_init(&f, NULL) == KIRA_GPU_ALLOW, "default DRM render init");

    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), valid_va) == KIRA_GPU_ALLOW,
          "allow DRM_IOCTL_VERSION");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_WRITE, 'd', 0x09u, 8u), valid_va) == KIRA_GPU_ALLOW,
          "allow DRM_IOCTL_GEM_CLOSE");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x2Du, 12u), valid_va) == KIRA_GPU_ALLOW,
          "allow DRM_IOCTL_PRIME_HANDLE_TO_FD");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0xCAu, 48u), valid_va) == KIRA_GPU_ALLOW,
          "allow DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT");

    /* Block privileged master / modesetting IOCTLs */
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_NONE, 'd', 0x1Eu, 0u), 0u) == KIRA_GPU_DENY_PRIVILEGED,
          "block SET_MASTER");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_NONE, 'd', 0x1Fu, 0u), 0u) == KIRA_GPU_DENY_PRIVILEGED,
          "block DROP_MASTER");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0xA2u, 104u), valid_va) == KIRA_GPU_DENY_PRIVILEGED,
          "block MODE_SETCRTC");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0xBCu, 56u), valid_va) == KIRA_GPU_DENY_PRIVILEGED,
          "block MODE_ATOMIC");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0xA5u, 32u), valid_va) == KIRA_GPU_DENY_PRIVILEGED,
          "block unmapped KMS range 0xA5");

    /* Block deprecated / insecure legacy DRM IOCTLs */
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x0Au, 8u), valid_va) == KIRA_GPU_DENY_DEBUG_DEPRECATED,
          "block deprecated GEM_FLINK");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x0Bu, 16u), valid_va) == KIRA_GPU_DENY_DEBUG_DEPRECATED,
          "block deprecated GEM_OPEN");

    /* Cross-node isolation: VirtIO-GPU & KGSL blocked on plain DRM render node */
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_WRITE, 'd', 0x41u, 64u), valid_va) == KIRA_GPU_DENY_UNKNOWN_VENDOR,
          "block VIRTGPU_EXECBUFFER on plain DRM node");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x3Du, 64u), valid_va) == KIRA_GPU_DENY_UNKNOWN_VENDOR,
          "block KGSL command on DRM node");

    /* Malformed bitfields & bad pointers */
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_NONE, 'd', 0x1Eu, 8u), 0u) == KIRA_GPU_DENY_MALFORMED_IOC,
          "reject DIR=NONE with size>0");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_WRITE, 'd', 0x09u, 0u), valid_va) == KIRA_GPU_DENY_MALFORMED_IOC,
          "reject DIR=WRITE with size==0");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_READ, 'd', 0x09u, 8u), valid_va) == KIRA_GPU_DENY_MALFORMED_IOC,
          "reject wrong direction on GEM_CLOSE");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 8192u), valid_va) == KIRA_GPU_DENY_OVERSIZED_PAYLOAD,
          "reject payload > max_payload_bytes");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 4u), valid_va) == KIRA_GPU_DENY_OVERSIZED_PAYLOAD,
          "reject undersized struct for DRM_IOCTL_VERSION");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 256u), valid_va) == KIRA_GPU_DENY_OVERSIZED_PAYLOAD,
          "reject oversized struct for DRM_IOCTL_VERSION");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), 0ULL) == KIRA_GPU_DENY_BAD_POINTER,
          "reject NULL arg_ptr");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), 0x800ULL) == KIRA_GPU_DENY_BAD_POINTER,
          "reject low-page arg_ptr < 0x1000");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), 0xFFFF888000001000ULL) == KIRA_GPU_DENY_BAD_POINTER,
          "reject kernel-space arg_ptr");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), KIRA_GPU_MAX_USER_ADDR - 16ULL) == KIRA_GPU_DENY_BAD_POINTER,
          "reject arg_ptr+size crossing canonical user boundary");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), UINT64_MAX - 8ULL) == KIRA_GPU_DENY_BAD_POINTER,
          "reject arg_ptr+size u64 wrap-around");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_NONE, 'd', 0x1Eu, 0u), valid_va) == KIRA_GPU_DENY_BAD_POINTER,
          "reject non-zero arg_ptr on DIR=NONE");

    CHECK(f.allowed_count == 4u && f.denied_count == 21u &&
          f.denied_privileged == 5u && f.denied_pointer == 6u,
          "audit counters match exact counts");

    /* 2. Privileged master DRM policy allows SET_MASTER and MODE_ATOMIC */
    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_DRM_RENDER);
    pol.privileged_master = true;
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_ALLOW, "privileged DRM init");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_NONE, 'd', 0x1Eu, 0u), 0u) == KIRA_GPU_ALLOW,
          "privileged master allows SET_MASTER");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0xBCu, 56u), valid_va) == KIRA_GPU_ALLOW,
          "privileged master allows MODE_ATOMIC");

    /* 3. VirtIO-GPU node allows VIRTGPU_EXECBUFFER + RESOURCE_CREATE_BLOB, blocks unknown vendor */
    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_VIRTIO_GPU);
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_ALLOW, "VirtIO-GPU init");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_WRITE, 'd', 0x41u, 64u), valid_va) == KIRA_GPU_ALLOW,
          "allow VIRTGPU_EXECBUFFER");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x49u, 56u), valid_va) == KIRA_GPU_ALLOW,
          "allow VIRTGPU_RESOURCE_CREATE_BLOB");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x5Fu, 32u), valid_va) == KIRA_GPU_DENY_UNKNOWN_VENDOR,
          "block unknown vendor DRM command 0x5F fail-closed");
}

static void test_kgsl_and_fuzz(void) {
    kira_gpu_filter_t f;
    kira_gpu_policy_t pol;
    const uint64_t valid_va = 0x0000007000100000ULL;

    /* Production KGSL capsule */
    kira_gpu_policy_default(&pol, KIRA_GPU_NODE_KGSL);
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_ALLOW, "KGSL prod init");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x02u, 24u), valid_va) == KIRA_GPU_ALLOW,
          "allow KGSL DEVICE_GETPROPERTY");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x3Du, 64u), valid_va) == KIRA_GPU_ALLOW,
          "allow KGSL GPU_COMMAND");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x3Au, 24u), valid_va) == KIRA_GPU_DENY_DEBUG_DEPRECATED,
          "block KGSL PERFCOUNTER_QUERY in production");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x06u, 16u), valid_va) == KIRA_GPU_DENY_DEBUG_DEPRECATED,
          "block deprecated KGSL WAITTIMESTAMP");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x99u, 16u), valid_va) == KIRA_GPU_DENY_UNKNOWN_VENDOR,
          "block unknown KGSL nr 0x99");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 'd', 0x00u, 64u), valid_va) == KIRA_GPU_DENY_UNKNOWN_VENDOR,
          "block DRM command on KGSL node");

    /* Debug-mode KGSL allows PERFCOUNTER_QUERY */
    pol.debug_mode = true;
    CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_ALLOW, "KGSL debug init");
    CHECK(kira_gpu_ioctl_check(&f, KIRA_IOC_ENCODE(KIRA_IOC_RW, 0x09u, 0x3Au, 24u), valid_va) == KIRA_GPU_ALLOW,
          "debug_mode allows KGSL PERFCOUNTER_QUERY");

    /* Deterministic PRNG adversarial fuzz sweep (4,096 random IOCTLs across all 3 nodes) */
    uint64_t rng = 0xD1B54A32D192ED03ULL;
    const kira_gpu_node_t nodes[3] = {
        KIRA_GPU_NODE_DRM_RENDER,
        KIRA_GPU_NODE_VIRTIO_GPU,
        KIRA_GPU_NODE_KGSL
    };
    int fuzz_ok = 1;
    uint32_t total_allowed = 0u;
    for (int n = 0; n < 3; n++) {
        kira_gpu_policy_default(&pol, nodes[n]);
        CHECK(kira_gpu_filter_init(&f, &pol) == KIRA_GPU_ALLOW, "fuzz node init");
        for (int i = 0; i < 1366; i++) {
            uint32_t cmd = (uint32_t)xorshift64(&rng);
            uint64_t ptr = xorshift64(&rng);
            /* Mix in valid user VAs 50% of the time to stress allowlist matching */
            if (i & 1) ptr = 0x10000ULL + (ptr & 0x00007FFFFFFF0000ULL);
            kira_gpu_verdict_t v = kira_gpu_ioctl_check(&f, cmd, ptr);
            if (v == KIRA_GPU_ALLOW) {
                total_allowed++;
                kira_gpu_ioc_decoded_t d;
                (void)kira_gpu_ioctl_decode(cmd, &d);
                if (d.dir == KIRA_IOC_NONE && (d.size != 0u || ptr != 0u)) fuzz_ok = 0;
                if (d.dir != KIRA_IOC_NONE && (d.size == 0u || d.size > pol.max_payload_bytes ||
                    ptr < KIRA_GPU_MIN_USER_ADDR || ptr >= KIRA_GPU_MAX_USER_ADDR)) fuzz_ok = 0;
                if (nodes[n] == KIRA_GPU_NODE_KGSL && d.type != KIRA_GPU_IOC_TYPE_KGSL) fuzz_ok = 0;
                if (nodes[n] != KIRA_GPU_NODE_KGSL && d.type != KIRA_GPU_IOC_TYPE_DRM) fuzz_ok = 0;
            }
        }
        if (f.allowed_count + f.denied_count != 1366u) fuzz_ok = 0;
    }
    CHECK(fuzz_ok == 1, "4098-iteration GPU IOCTL fuzz invariants (fail-closed)");
    (void)total_allowed;
}

int main(void) {
    CHECK(kira_gpu_ioctl_selftest() == 0, "built-in kira_gpu_ioctl_selftest");
    test_decode_and_init();
    test_drm_and_virtio_policy();
    test_kgsl_and_fuzz();

    printf("test_gpu_ioctl: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
