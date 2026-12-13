/*
 * KiraOS v0.1.0-alpha — N39 KiraCrashPoint (RFC-W26-T1)
 *
 * Fixed-capacity, zero-allocation crash ring buffer with FNV-1a IP bucket
 * hashing, 60-second 3-crash rollback trigger, once-per-boot oscillation
 * cap, and sealed-epoch tracking.
 */

#ifndef KIRA_CRASHPOINT_H
#define KIRA_CRASHPOINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_KCP_MAGIC      0x3150434Bu /* "KCP1" */
#define KIRA_KCP_SLOTS      32u
#define KIRA_KCP_MAX_SEALED 8u
#define KIRA_KCP_MAX_IPS    8u

#define KIRA_KCP_WINDOW_NS          (60ULL * 1000000000ULL)
#define KIRA_KCP_CRASH_THRESHOLD    3u
#define KIRA_KCP_MAX_BOOT_ROLLBACKS 1u

typedef struct {
    uint32_t magic;
    uint32_t svc_hash;
    int32_t  pidfd;
    uint64_t epoch;
    uint64_t ip_bucket_hash;
    uint64_t ts_ns;
    uint8_t  sig;
} kira_kcp_entry_t;

typedef struct {
    uint32_t         head;
    uint32_t         count;
    uint32_t         rollbacks_this_boot;
    uint32_t         sealed_count;
    uint64_t         sealed_epoch_hashes[KIRA_KCP_MAX_SEALED];
    kira_kcp_entry_t slots[KIRA_KCP_SLOTS];
} kira_kcp_ring_t;

/* Initialize/reset a KiraCrashPoint ring (zero heap allocations). */
void kira_kcp_init(kira_kcp_ring_t *r);

/* Compute deterministic FNV-1a 64-bit hash over up to KIRA_KCP_MAX_IPS IP offsets. */
uint64_t kira_kcp_hash_ips(const uintptr_t *ips, size_t n);

/* Record a crash event into the fixed 32-slot ring buffer. Returns 0 on success, -1 on error. */
int kira_kcp_record(kira_kcp_ring_t *r,
                    uint32_t svc_hash,
                    int32_t pidfd,
                    uint64_t epoch,
                    uint64_t ip_bucket_hash,
                    uint64_t ts_ns,
                    uint8_t sig);

/* Return true if the given epoch has been sealed against further rollbacks. */
bool kira_kcp_is_epoch_sealed(const kira_kcp_ring_t *r, uint64_t epoch);

/*
 * Evaluate rollback policy for (svc_hash, cur_epoch) at now_ns:
 * triggers when >=3 crashes for svc_hash in cur_epoch occurred within the
 * 60-second window ending at now_ns, strictly enforcing rollbacks_this_boot < 1.
 * On trigger, increments rollbacks_this_boot and seals cur_epoch.
 */
bool kira_kcp_should_rollback(kira_kcp_ring_t *r,
                              uint32_t svc_hash,
                              uint64_t cur_epoch,
                              uint64_t now_ns);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CRASHPOINT_H */
