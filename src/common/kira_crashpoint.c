/*
 * KiraOS v0.1.0-alpha — N39 KiraCrashPoint implementation (RFC-W26-T1)
 * Pure C11, zero heap allocations.
 */

#include "kira_crashpoint.h"

#include <string.h>

#define KIRA_KCP_FNV1A_OFFSET 14695981039346656037ULL
#define KIRA_KCP_FNV1A_PRIME  1099511628211ULL

static uint64_t kira_kcp_fnv1a_u64(uint64_t hash, uint64_t val) {
    for (unsigned int b = 0u; b < 8u; b++) {
        uint8_t octet = (uint8_t)((val >> (b * 8u)) & 0xFFu);
        hash ^= (uint64_t)octet;
        hash *= KIRA_KCP_FNV1A_PRIME;
    }
    return hash;
}

static uint64_t kira_kcp_hash_epoch(uint64_t epoch) {
    return kira_kcp_fnv1a_u64(KIRA_KCP_FNV1A_OFFSET, epoch);
}

void kira_kcp_init(kira_kcp_ring_t *r) {
    if (!r) {
        return;
    }
    memset(r, 0, sizeof(*r));
}

uint64_t kira_kcp_hash_ips(const uintptr_t *ips, size_t n) {
    uint64_t hash = KIRA_KCP_FNV1A_OFFSET;
    if (!ips || n == 0u) {
        return hash;
    }

    size_t limit = (n > KIRA_KCP_MAX_IPS) ? KIRA_KCP_MAX_IPS : n;
    for (size_t i = 0u; i < limit; i++) {
        hash = kira_kcp_fnv1a_u64(hash, (uint64_t)ips[i]);
    }
    return hash;
}

int kira_kcp_record(kira_kcp_ring_t *r,
                    uint32_t svc_hash,
                    int32_t pidfd,
                    uint64_t epoch,
                    uint64_t ip_bucket_hash,
                    uint64_t ts_ns,
                    uint8_t sig) {
    if (!r) {
        return -1;
    }

    uint32_t idx = r->head % KIRA_KCP_SLOTS;
    kira_kcp_entry_t *slot = &r->slots[idx];

    slot->magic          = KIRA_KCP_MAGIC;
    slot->svc_hash       = svc_hash;
    slot->pidfd          = pidfd;
    slot->epoch          = epoch;
    slot->ip_bucket_hash = ip_bucket_hash;
    slot->ts_ns          = ts_ns;
    slot->sig            = sig;

    r->head = (idx + 1u) % KIRA_KCP_SLOTS;
    if (r->count < KIRA_KCP_SLOTS) {
        r->count++;
    }
    return 0;
}

bool kira_kcp_is_epoch_sealed(const kira_kcp_ring_t *r, uint64_t epoch) {
    if (!r) {
        return false;
    }

    uint64_t target = kira_kcp_hash_epoch(epoch);
    uint32_t limit = (r->sealed_count < KIRA_KCP_MAX_SEALED)
                         ? r->sealed_count
                         : KIRA_KCP_MAX_SEALED;

    for (uint32_t i = 0u; i < limit; i++) {
        if (r->sealed_epoch_hashes[i] == target) {
            return true;
        }
    }
    return false;
}

bool kira_kcp_should_rollback(kira_kcp_ring_t *r,
                              uint32_t svc_hash,
                              uint64_t cur_epoch,
                              uint64_t now_ns) {
    if (!r) {
        return false;
    }

    /* Strictly enforce max 1 rollback per boot to prevent oscillation. */
    if (r->rollbacks_this_boot >= KIRA_KCP_MAX_BOOT_ROLLBACKS) {
        return false;
    }

    /* Never roll back an already-sealed epoch. */
    if (kira_kcp_is_epoch_sealed(r, cur_epoch)) {
        return false;
    }

    uint32_t used = (r->count < KIRA_KCP_SLOTS) ? r->count : KIRA_KCP_SLOTS;
    uint32_t matches = 0u;

    for (uint32_t i = 0u; i < used; i++) {
        const kira_kcp_entry_t *e = &r->slots[i];
        if (e->magic != KIRA_KCP_MAGIC) {
            continue;
        }
        if (e->svc_hash != svc_hash || e->epoch != cur_epoch) {
            continue;
        }
        if (e->ts_ns <= now_ns && (now_ns - e->ts_ns) <= KIRA_KCP_WINDOW_NS) {
            matches++;
        }
    }

    if (matches < KIRA_KCP_CRASH_THRESHOLD) {
        return false;
    }

    r->rollbacks_this_boot++;
    if (r->sealed_count < KIRA_KCP_MAX_SEALED) {
        r->sealed_epoch_hashes[r->sealed_count] = kira_kcp_hash_epoch(cur_epoch);
        r->sealed_count++;
    }
    return true;
}
