#include "kira_radix_sink_kv.h"

#include <string.h>

static void rkv_zero(void *ptr, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (n--) {
        *p++ = 0u;
    }
}

int kira_rkv_init(kira_rkv_cache_t *c, uint32_t max_blocks_per_ns) {
    if (!c || max_blocks_per_ns == 0u || max_blocks_per_ns > KIRA_RKV_MAX_BLOCKS) {
        return -1;
    }
    rkv_zero(c, sizeof(*c));
    c->max_blocks_per_ns = max_blocks_per_ns;
    return 0;
}

int kira_rkv_touch(kira_rkv_cache_t *c, uint32_t ns_id, uint64_t prefix_hash,
                   uint32_t token_count, bool pinned_sink) {
    if (!c || ns_id == 0u || prefix_hash == 0u || token_count == 0u) {
        return -1;
    }
    c->tick++;

    uint32_t ns_count = 0u;
    int free_idx = -1;
    int lru_ns_idx = -1;
    uint64_t lru_ns_tick = UINT64_MAX;
    int lru_any_idx = -1;
    uint64_t lru_any_tick = UINT64_MAX;

    for (uint32_t i = 0; i < KIRA_RKV_MAX_BLOCKS; i++) {
        kira_rkv_block_t *b = &c->blocks[i];
        if (!b->used) {
            if (free_idx < 0) free_idx = (int)i;
            continue;
        }
        if (b->ns_id == ns_id) {
            if (b->prefix_hash == prefix_hash) {
                b->last_tick = c->tick;
                b->token_count = token_count;
                if (pinned_sink) b->pinned_sink = true;
                return 0;
            }
            ns_count++;
            if (!b->pinned_sink && b->last_tick < lru_ns_tick) {
                lru_ns_tick = b->last_tick;
                lru_ns_idx = (int)i;
            }
        }
        if (!b->pinned_sink && b->last_tick < lru_any_tick) {
            lru_any_tick = b->last_tick;
            lru_any_idx = (int)i;
        }
    }

    int slot = -1;
    if (ns_count >= c->max_blocks_per_ns) {
        slot = lru_ns_idx; /* Enforce per-namespace quota without touching other namespaces */
    } else if (free_idx >= 0) {
        slot = free_idx;
    } else {
        slot = lru_any_idx;
    }

    if (slot < 0) {
        return -2; /* All candidate blocks are pinned attention sinks */
    }

    kira_rkv_block_t *dst = &c->blocks[slot];
    rkv_zero(dst, sizeof(*dst));
    dst->used = true;
    dst->pinned_sink = pinned_sink;
    dst->ns_id = ns_id;
    dst->prefix_hash = prefix_hash;
    dst->last_tick = c->tick;
    dst->token_count = token_count;
    return 0;
}

bool kira_rkv_lookup(kira_rkv_cache_t *c, uint32_t ns_id, uint64_t prefix_hash) {
    if (!c || ns_id == 0u || prefix_hash == 0u) return false;
    for (uint32_t i = 0; i < KIRA_RKV_MAX_BLOCKS; i++) {
        if (c->blocks[i].used &&
            c->blocks[i].ns_id == ns_id &&
            c->blocks[i].prefix_hash == prefix_hash) {
            c->blocks[i].last_tick = ++c->tick;
            return true;
        }
    }
    return false;
}

size_t kira_rkv_purge_ns(kira_rkv_cache_t *c, uint32_t ns_id) {
    if (!c || ns_id == 0u) return 0u;
    size_t purged = 0u;
    for (uint32_t i = 0; i < KIRA_RKV_MAX_BLOCKS; i++) {
        if (c->blocks[i].used && c->blocks[i].ns_id == ns_id) {
            rkv_zero(&c->blocks[i], sizeof(c->blocks[i]));
            purged++;
        }
    }
    return purged;
}

int kira_radix_sink_kv_selftest(void) {
    kira_rkv_cache_t c;
    if (kira_rkv_init(&c, 2u) != 0) return -1;

    /* Insert pinned attention sink + 1 regular prefix in NS 1 */
    if (kira_rkv_touch(&c, 1u, 0xAAAA1111ULL, 4u, true) != 0) return -2;
    if (kira_rkv_touch(&c, 1u, 0xBBBB2222ULL, 64u, false) != 0) return -3;

    /* 3rd block in NS 1 must evict unpinned 0xBBBB2222, NEVER pinned sink 0xAAAA1111 */
    if (kira_rkv_touch(&c, 1u, 0xCCCC3333ULL, 64u, false) != 0) return -4;
    if (!kira_rkv_lookup(&c, 1u, 0xAAAA1111ULL)) return -5;
    if (kira_rkv_lookup(&c, 1u, 0xBBBB2222ULL)) return -6;
    if (!kira_rkv_lookup(&c, 1u, 0xCCCC3333ULL)) return -7;

    /* Cross-namespace isolation: NS 2 must NEVER see NS 1's prefix */
    if (kira_rkv_lookup(&c, 2u, 0xAAAA1111ULL)) return -8;

    /* Purge NS 1 wipes all its blocks */
    if (kira_rkv_purge_ns(&c, 1u) != 2u) return -9;
    if (kira_rkv_lookup(&c, 1u, 0xAAAA1111ULL)) return -10;
    return 0;
}
