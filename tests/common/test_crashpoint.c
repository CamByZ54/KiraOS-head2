/*
 * Unit tests for N39 KiraCrashPoint (RFC-W26-T1)
 */

#include "kira_crashpoint.h"

#include <assert.h>
#include <stdio.h>

#define NS_PER_SEC 1000000000ULL

static void test_init_and_null_safety(void) {
    kira_kcp_ring_t r;
    r.head = 99u;
    r.count = 99u;
    r.rollbacks_this_boot = 5u;
    r.sealed_count = 4u;

    kira_kcp_init(&r);
    assert(r.head == 0u);
    assert(r.count == 0u);
    assert(r.rollbacks_this_boot == 0u);
    assert(r.sealed_count == 0u);

    /* Null pointer safety */
    kira_kcp_init(NULL);
    assert(kira_kcp_record(NULL, 1u, 3, 1u, 0u, 100u, 11u) == -1);
    assert(!kira_kcp_is_epoch_sealed(NULL, 1u));
    assert(!kira_kcp_should_rollback(NULL, 1u, 1u, 100u));
}

static void test_deterministic_ip_hashing(void) {
    const uintptr_t ips_a[4] = { 0x1000u, 0x2040u, 0x3080u, 0x40C0u };
    const uintptr_t ips_b[4] = { 0x1000u, 0x2040u, 0x3080u, 0x40C0u };
    const uintptr_t ips_diff[4] = { 0x1000u, 0x2040u, 0x3080u, 0x40C1u };
    const uintptr_t ips_order[4] = { 0x2040u, 0x1000u, 0x3080u, 0x40C0u };

    uint64_t h1 = kira_kcp_hash_ips(ips_a, 4u);
    uint64_t h2 = kira_kcp_hash_ips(ips_b, 4u);
    uint64_t h_diff = kira_kcp_hash_ips(ips_diff, 4u);
    uint64_t h_order = kira_kcp_hash_ips(ips_order, 4u);

    assert(h1 == h2);
    assert(h1 != h_diff);
    assert(h1 != h_order);

    /* Cap at KIRA_KCP_MAX_IPS (8): trailing IPs beyond 8 must not affect hash */
    const uintptr_t ips_10_a[10] = {
        0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu
    };
    const uintptr_t ips_10_b[10] = {
        0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0xFFu, 0xEEu
    };
    uint64_t h8 = kira_kcp_hash_ips(ips_10_a, KIRA_KCP_MAX_IPS);
    assert(h8 == kira_kcp_hash_ips(ips_10_a, 10u));
    assert(h8 == kira_kcp_hash_ips(ips_10_b, 10u));

    /* Empty/NULL inputs return deterministic offset basis */
    assert(kira_kcp_hash_ips(NULL, 0u) == kira_kcp_hash_ips(ips_a, 0u));
    assert(kira_kcp_hash_ips(NULL, 4u) == kira_kcp_hash_ips(ips_a, 0u));
}

static void test_three_crash_trigger_and_window(void) {
    kira_kcp_ring_t r;
    kira_kcp_init(&r);

    const uint32_t svc = 0xCAFEBABEu;
    const uint32_t other_svc = 0xDEADBEEFu;
    const uint64_t epoch = 42ULL;
    const uintptr_t ips[3] = { 0x401000u, 0x401120u, 0x401340u };
    const uint64_t ip_hash = kira_kcp_hash_ips(ips, 3u);

    /* Crash 1 at t=100s */
    assert(kira_kcp_record(&r, svc, 10, epoch, ip_hash, 100ULL * NS_PER_SEC, 11u) == 0);
    assert(!kira_kcp_should_rollback(&r, svc, epoch, 110ULL * NS_PER_SEC));

    /* Unrelated service & unrelated epoch crashes must not count */
    assert(kira_kcp_record(&r, other_svc, 11, epoch, ip_hash, 105ULL * NS_PER_SEC, 11u) == 0);
    assert(kira_kcp_record(&r, svc, 12, epoch + 1ULL, ip_hash, 106ULL * NS_PER_SEC, 11u) == 0);

    /* Crash 2 at t=120s — still only 2 crashes for (svc, epoch) */
    assert(kira_kcp_record(&r, svc, 13, epoch, ip_hash, 120ULL * NS_PER_SEC, 6u) == 0);
    assert(!kira_kcp_should_rollback(&r, svc, epoch, 130ULL * NS_PER_SEC));

    /* Crash 3 at t=165s — Crash 1 (100s) is now outside 60s window at t=165s (165-100=65 > 60) */
    assert(kira_kcp_record(&r, svc, 14, epoch, ip_hash, 165ULL * NS_PER_SEC, 11u) == 0);
    assert(!kira_kcp_should_rollback(&r, svc, epoch, 165ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 0u);
    assert(!kira_kcp_is_epoch_sealed(&r, epoch));

    /* Crash 4 at t=179s — Crashes at 120s, 165s, 179s are all within [119s, 179s] (60s window) */
    assert(kira_kcp_record(&r, svc, 15, epoch, ip_hash, 179ULL * NS_PER_SEC, 11u) == 0);
    assert(kira_kcp_should_rollback(&r, svc, epoch, 179ULL * NS_PER_SEC));

    /* Verify rollback counter incremented and epoch sealed */
    assert(r.rollbacks_this_boot == 1u);
    assert(r.sealed_count == 1u);
    assert(kira_kcp_is_epoch_sealed(&r, epoch));
    assert(!kira_kcp_is_epoch_sealed(&r, epoch + 1ULL));
}

static void test_max_one_rollback_per_boot_and_sealed_epoch(void) {
    kira_kcp_ring_t r;
    kira_kcp_init(&r);

    const uint32_t svc_a = 0x11111111u;
    const uint32_t svc_b = 0x22222222u;
    const uint64_t epoch_1 = 100ULL;
    const uint64_t epoch_2 = 101ULL;

    /* Trigger first rollback on (svc_a, epoch_1) */
    for (uint64_t i = 0; i < 3u; i++) {
        assert(kira_kcp_record(&r, svc_a, (int32_t)(20 + i), epoch_1, 0xABCDu, (10ULL + i) * NS_PER_SEC, 11u) == 0);
    }
    assert(kira_kcp_should_rollback(&r, svc_a, epoch_1, 15ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 1u);
    assert(kira_kcp_is_epoch_sealed(&r, epoch_1));

    /* Even with 3+ crashes on a DIFFERENT service and epoch, max-1 rollback per boot blocks it */
    for (uint64_t i = 0; i < 4u; i++) {
        assert(kira_kcp_record(&r, svc_b, (int32_t)(30 + i), epoch_2, 0x1234u, (20ULL + i) * NS_PER_SEC, 6u) == 0);
    }
    assert(!kira_kcp_should_rollback(&r, svc_b, epoch_2, 25ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 1u);
    assert(!kira_kcp_is_epoch_sealed(&r, epoch_2));

    /* Simulate a fresh boot where sealed_epoch_hashes persisted (rollbacks_this_boot reset to 0):
     * epoch_1 is already sealed and must NOT trigger rollback again. */
    r.rollbacks_this_boot = 0u;
    assert(!kira_kcp_should_rollback(&r, svc_a, epoch_1, 15ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 0u);

    /* Whereas unsealed epoch_2 can trigger once on the new boot */
    assert(kira_kcp_should_rollback(&r, svc_b, epoch_2, 25ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 1u);
    assert(r.sealed_count == 2u);
    assert(kira_kcp_is_epoch_sealed(&r, epoch_2));
}

static void test_ring_wraparound(void) {
    kira_kcp_ring_t r;
    kira_kcp_init(&r);

    const uint32_t filler_svc = 0xAAAA0001u;
    const uint32_t target_svc = 0xBBBB0002u;
    const uint64_t epoch = 7ULL;

    /* Insert 2 crashes of target_svc first (slots 0 and 1) */
    assert(kira_kcp_record(&r, target_svc, 1, epoch, 0x1u, 1000ULL * NS_PER_SEC, 11u) == 0);
    assert(kira_kcp_record(&r, target_svc, 2, epoch, 0x2u, 1001ULL * NS_PER_SEC, 11u) == 0);

    /* Fill 35 filler entries (> 32 slots), overwriting slots 0 and 1 */
    for (uint32_t i = 0u; i < 35u; i++) {
        assert(kira_kcp_record(&r, filler_svc, (int32_t)(100 + i), epoch, (uint64_t)i,
                               (1002ULL + i) * NS_PER_SEC, 15u) == 0);
    }

    assert(r.count == KIRA_KCP_SLOTS);
    assert(r.head == (37u % KIRA_KCP_SLOTS));

    /* Every slot must carry valid KIRA_KCP_MAGIC */
    for (uint32_t i = 0u; i < KIRA_KCP_SLOTS; i++) {
        assert(r.slots[i].magic == KIRA_KCP_MAGIC);
    }

    /* Adding 1 more target_svc crash should NOT trigger rollback because the first 2 were evicted */
    assert(kira_kcp_record(&r, target_svc, 3, epoch, 0x3u, 1040ULL * NS_PER_SEC, 11u) == 0);
    assert(!kira_kcp_should_rollback(&r, target_svc, epoch, 1040ULL * NS_PER_SEC));

    /* Adding 2 more target_svc crashes (total 3 live in wrapped ring) MUST trigger rollback */
    assert(kira_kcp_record(&r, target_svc, 4, epoch, 0x4u, 1041ULL * NS_PER_SEC, 11u) == 0);
    assert(kira_kcp_record(&r, target_svc, 5, epoch, 0x5u, 1042ULL * NS_PER_SEC, 11u) == 0);
    assert(kira_kcp_should_rollback(&r, target_svc, epoch, 1042ULL * NS_PER_SEC));
    assert(r.rollbacks_this_boot == 1u);
    assert(kira_kcp_is_epoch_sealed(&r, epoch));
}

int main(void) {
    test_init_and_null_safety();
    test_deterministic_ip_hashing();
    test_three_crash_trigger_and_window();
    test_max_one_rollback_per_boot_and_sealed_epoch();
    test_ring_wraparound();
    printf("PASS: test_crashpoint (5/5 suites: init, ip_hash, 3-crash/60s, max-1-boot/sealed, wraparound)\n");
    return 0;
}
