#include "kira_blk_cache.h"

#include <errno.h>
#include <string.h>

static bool kira_blk_is_power_of_two_u32(uint32_t v)
{
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static uint32_t kira_blk_hash_lba(uint64_t lba, uint32_t mask)
{
    uint64_t x = lba + 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31U);
    return (uint32_t)x & mask;
}

uint32_t kira_blk_crc32c(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;

    if (p == NULL && len > 0U) {
        return 0U;
    }

    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0x82F63B78U & mask);
        }
    }

    return ~crc;
}

static int kira_blk_frame_ptr(const kira_blk_cache_t *cache, uint32_t idx,
                              uint8_t **out_ptr)
{
    size_t offset = 0U;
    size_t end = 0U;

    if (cache == NULL || out_ptr == NULL || idx >= cache->slot_count) {
        return -EINVAL;
    }
    if (__builtin_mul_overflow((size_t)idx, cache->block_bytes, &offset)) {
        return -EOVERFLOW;
    }
    if (__builtin_add_overflow(offset, cache->block_bytes, &end)) {
        return -EOVERFLOW;
    }
    if (end > cache->frame_slab_bytes) {
        return -ERANGE;
    }

    *out_ptr = cache->frame_slab + offset;
    return 0;
}

static void kira_blk_queue_unlink(kira_blk_cache_t *cache, uint32_t idx)
{
    kira_blk_desc_t *d = &cache->descs[idx];
    uint32_t *head = NULL;
    uint32_t *tail = NULL;
    uint32_t *count = NULL;

    switch ((kira_blk_queue_t)d->queue) {
    case KIRA_BLK_Q_FREE:
        head = &cache->free_head;
        tail = &cache->free_tail;
        count = &cache->free_count;
        break;
    case KIRA_BLK_Q_PROBATION:
        head = &cache->prob_head;
        tail = &cache->prob_tail;
        count = &cache->prob_count;
        break;
    case KIRA_BLK_Q_HOT:
        head = &cache->hot_head;
        tail = &cache->hot_tail;
        count = &cache->hot_count;
        break;
    default:
        return;
    }

    if (d->prev_idx != KIRA_BLK_IDX_NONE) {
        cache->descs[d->prev_idx].next_idx = d->next_idx;
    } else if (*head == idx) {
        *head = d->next_idx;
    }

    if (d->next_idx != KIRA_BLK_IDX_NONE) {
        cache->descs[d->next_idx].prev_idx = d->prev_idx;
    } else if (*tail == idx) {
        *tail = d->prev_idx;
    }

    if (*count > 0U) {
        (*count)--;
    }

    d->prev_idx = KIRA_BLK_IDX_NONE;
    d->next_idx = KIRA_BLK_IDX_NONE;
}

static void kira_blk_queue_push_head(kira_blk_cache_t *cache, kira_blk_queue_t q,
                                     uint32_t idx)
{
    kira_blk_desc_t *d = &cache->descs[idx];
    uint32_t *head = NULL;
    uint32_t *tail = NULL;
    uint32_t *count = NULL;

    switch (q) {
    case KIRA_BLK_Q_FREE:
        head = &cache->free_head;
        tail = &cache->free_tail;
        count = &cache->free_count;
        break;
    case KIRA_BLK_Q_PROBATION:
        head = &cache->prob_head;
        tail = &cache->prob_tail;
        count = &cache->prob_count;
        break;
    case KIRA_BLK_Q_HOT:
        head = &cache->hot_head;
        tail = &cache->hot_tail;
        count = &cache->hot_count;
        break;
    default:
        return;
    }

    d->queue = (uint8_t)q;
    d->prev_idx = KIRA_BLK_IDX_NONE;
    d->next_idx = *head;

    if (*head != KIRA_BLK_IDX_NONE) {
        cache->descs[*head].prev_idx = idx;
    } else {
        *tail = idx;
    }
    *head = idx;
    (*count)++;
}

static void kira_blk_queue_push_tail(kira_blk_cache_t *cache, kira_blk_queue_t q,
                                     uint32_t idx)
{
    kira_blk_desc_t *d = &cache->descs[idx];
    uint32_t *head = NULL;
    uint32_t *tail = NULL;
    uint32_t *count = NULL;

    switch (q) {
    case KIRA_BLK_Q_FREE:
        head = &cache->free_head;
        tail = &cache->free_tail;
        count = &cache->free_count;
        break;
    case KIRA_BLK_Q_PROBATION:
        head = &cache->prob_head;
        tail = &cache->prob_tail;
        count = &cache->prob_count;
        break;
    case KIRA_BLK_Q_HOT:
        head = &cache->hot_head;
        tail = &cache->hot_tail;
        count = &cache->hot_count;
        break;
    default:
        return;
    }

    d->queue = (uint8_t)q;
    d->next_idx = KIRA_BLK_IDX_NONE;
    d->prev_idx = *tail;

    if (*tail != KIRA_BLK_IDX_NONE) {
        cache->descs[*tail].next_idx = idx;
    } else {
        *head = idx;
    }
    *tail = idx;
    (*count)++;
}

static uint32_t kira_blk_hash_find(const kira_blk_cache_t *cache, uint64_t lba)
{
    uint32_t pos = kira_blk_hash_lba(lba, cache->hash_mask);

    for (uint32_t step = 0U; step < cache->hash_cap; ++step) {
        const kira_blk_hash_slot_t *s = &cache->hash_table[pos];
        if (s->state == KIRA_BLK_HASH_EMPTY) {
            return KIRA_BLK_IDX_NONE;
        }
        if (s->state == KIRA_BLK_HASH_OCCUPIED && s->key_lba == lba) {
            return s->desc_idx;
        }
        pos = (pos + 1U) & cache->hash_mask;
    }

    return KIRA_BLK_IDX_NONE;
}

static int kira_blk_hash_insert_raw(kira_blk_cache_t *cache, uint64_t lba,
                                    uint32_t desc_idx)
{
    uint32_t pos = kira_blk_hash_lba(lba, cache->hash_mask);
    uint32_t first_tomb = KIRA_BLK_IDX_NONE;

    for (uint32_t step = 0U; step < cache->hash_cap; ++step) {
        kira_blk_hash_slot_t *s = &cache->hash_table[pos];
        if (s->state == KIRA_BLK_HASH_EMPTY) {
            uint32_t target = (first_tomb != KIRA_BLK_IDX_NONE) ? first_tomb : pos;
            if (first_tomb != KIRA_BLK_IDX_NONE && cache->hash_tombstones > 0U) {
                cache->hash_tombstones--;
            }
            cache->hash_table[target].key_lba = lba;
            cache->hash_table[target].desc_idx = desc_idx;
            cache->hash_table[target].state = KIRA_BLK_HASH_OCCUPIED;
            cache->hash_occupied++;
            cache->descs[desc_idx].hash_slot = target;
            return 0;
        }
        if (s->state == KIRA_BLK_HASH_OCCUPIED && s->key_lba == lba) {
            s->desc_idx = desc_idx;
            cache->descs[desc_idx].hash_slot = pos;
            return 0;
        }
        if (s->state == KIRA_BLK_HASH_TOMBSTONE && first_tomb == KIRA_BLK_IDX_NONE) {
            first_tomb = pos;
        }
        pos = (pos + 1U) & cache->hash_mask;
    }

    if (first_tomb != KIRA_BLK_IDX_NONE) {
        if (cache->hash_tombstones > 0U) {
            cache->hash_tombstones--;
        }
        cache->hash_table[first_tomb].key_lba = lba;
        cache->hash_table[first_tomb].desc_idx = desc_idx;
        cache->hash_table[first_tomb].state = KIRA_BLK_HASH_OCCUPIED;
        cache->hash_occupied++;
        cache->descs[desc_idx].hash_slot = first_tomb;
        return 0;
    }

    return -ENOSPC;
}

static void kira_blk_hash_rehash_inplace(kira_blk_cache_t *cache)
{
    for (uint32_t i = 0U; i < cache->hash_cap; ++i) {
        cache->hash_table[i].key_lba = 0U;
        cache->hash_table[i].desc_idx = KIRA_BLK_IDX_NONE;
        cache->hash_table[i].state = KIRA_BLK_HASH_EMPTY;
    }
    cache->hash_occupied = 0U;
    cache->hash_tombstones = 0U;

    for (uint32_t i = 0U; i < cache->slot_count; ++i) {
        if ((cache->descs[i].flags & KIRA_BLK_FLAG_VALID) != 0U) {
            (void)kira_blk_hash_insert_raw(cache, cache->descs[i].lba, i);
        }
    }

    cache->stats.rehash_count++;
}

static void kira_blk_hash_maybe_rehash(kira_blk_cache_t *cache)
{
    uint32_t tomb_limit = cache->hash_cap / 4U;
    uint32_t load_limit = (cache->hash_cap * 3U) / 4U;

    if (tomb_limit == 0U) {
        tomb_limit = 1U;
    }
    if (cache->hash_tombstones >= tomb_limit ||
        (cache->hash_occupied + cache->hash_tombstones) >= load_limit) {
        kira_blk_hash_rehash_inplace(cache);
    }
}

static void kira_blk_hash_remove(kira_blk_cache_t *cache, uint32_t desc_idx)
{
    uint32_t hslot = cache->descs[desc_idx].hash_slot;

    if (hslot < cache->hash_cap &&
        cache->hash_table[hslot].state == KIRA_BLK_HASH_OCCUPIED &&
        cache->hash_table[hslot].desc_idx == desc_idx) {
        cache->hash_table[hslot].desc_idx = KIRA_BLK_IDX_NONE;
        cache->hash_table[hslot].state = KIRA_BLK_HASH_TOMBSTONE;
        if (cache->hash_occupied > 0U) {
            cache->hash_occupied--;
        }
        cache->hash_tombstones++;
        cache->descs[desc_idx].hash_slot = KIRA_BLK_IDX_NONE;
        kira_blk_hash_maybe_rehash(cache);
    }
}

static int kira_blk_verify_crc(kira_blk_cache_t *cache, uint32_t idx)
{
    uint8_t *frame = NULL;
    int rc = kira_blk_frame_ptr(cache, idx, &frame);
    if (rc != 0) {
        return rc;
    }

    uint32_t computed = kira_blk_crc32c(frame, cache->block_bytes);
    if (computed != cache->descs[idx].crc32c) {
        cache->descs[idx].flags |= KIRA_BLK_FLAG_CORRUPT;
        cache->stats.crc_errors++;
        return -EBADMSG;
    }
    return 0;
}

static void kira_blk_slru_touch_promote(kira_blk_cache_t *cache, uint32_t idx)
{
    kira_blk_desc_t *d = &cache->descs[idx];

    if ((kira_blk_queue_t)d->queue == KIRA_BLK_Q_PROBATION) {
        kira_blk_queue_unlink(cache, idx);
        kira_blk_queue_push_head(cache, KIRA_BLK_Q_HOT, idx);
        cache->stats.promotions++;

        while (cache->hot_count > cache->hot_cap) {
            uint32_t cand = cache->hot_tail;
            while (cand != KIRA_BLK_IDX_NONE && cache->descs[cand].pin_count > 0U) {
                cand = cache->descs[cand].prev_idx;
            }
            if (cand == KIRA_BLK_IDX_NONE) {
                break;
            }
            kira_blk_queue_unlink(cache, cand);
            kira_blk_queue_push_head(cache, KIRA_BLK_Q_PROBATION, cand);
            cache->stats.demotions++;
        }
    } else if ((kira_blk_queue_t)d->queue == KIRA_BLK_Q_HOT) {
        if (cache->hot_head != idx) {
            kira_blk_queue_unlink(cache, idx);
            kira_blk_queue_push_head(cache, KIRA_BLK_Q_HOT, idx);
        }
    }
}

static int kira_blk_flush_desc(kira_blk_cache_t *cache, uint32_t idx,
                               uint32_t write_flags)
{
    kira_blk_desc_t *d = &cache->descs[idx];
    uint8_t *frame = NULL;
    int rc = 0;

    if ((d->flags & KIRA_BLK_FLAG_DIRTY) == 0U) {
        return 0;
    }

    rc = kira_blk_verify_crc(cache, idx);
    if (rc != 0) {
        /* Refuse to persist a corrupted dirty block; enter read-only quarantine */
        cache->read_only_quarantine = true;
        return rc;
    }

    rc = kira_blk_frame_ptr(cache, idx, &frame);
    if (rc != 0) {
        return rc;
    }

    uint32_t max_attempts = (cache->max_write_retries > 0U)
                                ? cache->max_write_retries
                                : 1U;
    int last_err = -EIO;
    for (uint32_t attempt = 0U; attempt < max_attempts; ++attempt) {
        last_err = cache->ops.write_block(cache->ops.ctx, d->lba, frame,
                                          cache->block_bytes, write_flags);
        if (last_err == 0) {
            d->flags &= ~(KIRA_BLK_FLAG_DIRTY | KIRA_BLK_FLAG_IO_ERR);
            d->dirty_epoch = 0U;
            d->write_retries = 0U;
            if (cache->dirty_count > 0U) {
                cache->dirty_count--;
            }
            cache->stats.writebacks++;
            return 0;
        }
        if (d->write_retries < UINT16_MAX) {
            d->write_retries++;
        }
    }

    /* Unrecoverable writeback error: never drop dirty data, quarantine cache */
    d->flags |= KIRA_BLK_FLAG_IO_ERR;
    cache->read_only_quarantine = true;
    cache->stats.io_errors++;
    return (last_err < 0) ? last_err : -EIO;
}

static int kira_blk_drain_up_to_epoch(kira_blk_cache_t *cache, uint64_t max_epoch,
                                      uint32_t write_flags)
{
    for (;;) {
        uint64_t min_epoch = UINT64_MAX;
        for (uint32_t i = 0U; i < cache->slot_count; ++i) {
            const kira_blk_desc_t *d = &cache->descs[i];
            if ((d->flags & KIRA_BLK_FLAG_VALID) != 0U &&
                (d->flags & KIRA_BLK_FLAG_DIRTY) != 0U &&
                d->dirty_epoch <= max_epoch &&
                d->dirty_epoch < min_epoch) {
                min_epoch = d->dirty_epoch;
            }
        }

        if (min_epoch == UINT64_MAX) {
            break;
        }

        for (uint32_t i = 0U; i < cache->slot_count; ++i) {
            const kira_blk_desc_t *d = &cache->descs[i];
            if ((d->flags & KIRA_BLK_FLAG_VALID) != 0U &&
                (d->flags & KIRA_BLK_FLAG_DIRTY) != 0U &&
                d->dirty_epoch == min_epoch) {
                int rc = kira_blk_flush_desc(cache, i, write_flags);
                if (rc != 0) {
                    return rc;
                }
            }
        }

        if (min_epoch > cache->flushed_epoch) {
            cache->flushed_epoch = min_epoch;
        }
    }

    return 0;
}

static int kira_blk_drain_oldest_for_wm(kira_blk_cache_t *cache)
{
    while (cache->dirty_count >= cache->dirty_high_wm) {
        uint64_t min_epoch = UINT64_MAX;
        for (uint32_t i = 0U; i < cache->slot_count; ++i) {
            const kira_blk_desc_t *d = &cache->descs[i];
            if ((d->flags & KIRA_BLK_FLAG_VALID) != 0U &&
                (d->flags & KIRA_BLK_FLAG_DIRTY) != 0U &&
                d->dirty_epoch < min_epoch) {
                min_epoch = d->dirty_epoch;
            }
        }
        if (min_epoch == UINT64_MAX) {
            break;
        }

        int rc = kira_blk_drain_up_to_epoch(cache, min_epoch, KIRA_BLK_WFLAG_NONE);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

static int kira_blk_evict_one(kira_blk_cache_t *cache)
{
    uint32_t victim = KIRA_BLK_IDX_NONE;

    /* Prefer clean unpinned probation tail, then any unpinned probation slot */
    for (uint32_t idx = cache->prob_tail; idx != KIRA_BLK_IDX_NONE;
         idx = cache->descs[idx].prev_idx) {
        const kira_blk_desc_t *d = &cache->descs[idx];
        if (d->pin_count == 0U && (d->flags & KIRA_BLK_FLAG_DIRTY) == 0U) {
            victim = idx;
            break;
        }
    }

    if (victim == KIRA_BLK_IDX_NONE) {
        for (uint32_t idx = cache->prob_tail; idx != KIRA_BLK_IDX_NONE;
             idx = cache->descs[idx].prev_idx) {
            if (cache->descs[idx].pin_count == 0U) {
                victim = idx;
                break;
            }
        }
    }

    /* Fall back to hot tail only if no unpinned probation candidate exists */
    if (victim == KIRA_BLK_IDX_NONE) {
        for (uint32_t idx = cache->hot_tail; idx != KIRA_BLK_IDX_NONE;
             idx = cache->descs[idx].prev_idx) {
            const kira_blk_desc_t *d = &cache->descs[idx];
            if (d->pin_count == 0U && (d->flags & KIRA_BLK_FLAG_DIRTY) == 0U) {
                victim = idx;
                break;
            }
        }
    }

    if (victim == KIRA_BLK_IDX_NONE) {
        for (uint32_t idx = cache->hot_tail; idx != KIRA_BLK_IDX_NONE;
             idx = cache->descs[idx].prev_idx) {
            if (cache->descs[idx].pin_count == 0U) {
                victim = idx;
                break;
            }
        }
    }

    if (victim == KIRA_BLK_IDX_NONE) {
        return -EBUSY;
    }

    if ((cache->descs[victim].flags & KIRA_BLK_FLAG_DIRTY) != 0U) {
        int rc = kira_blk_drain_up_to_epoch(cache, cache->descs[victim].dirty_epoch,
                                            KIRA_BLK_WFLAG_NONE);
        if (rc != 0) {
            return rc;
        }
    }

    kira_blk_hash_remove(cache, victim);
    kira_blk_queue_unlink(cache, victim);

    kira_blk_desc_t *d = &cache->descs[victim];
    d->lba = 0U;
    d->dirty_epoch = 0U;
    d->crc32c = 0U;
    d->flags = 0U;
    d->hash_slot = KIRA_BLK_IDX_NONE;
    d->access_count = 0U;
    d->pin_count = 0U;
    d->write_retries = 0U;

    kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, victim);
    cache->stats.evictions++;
    return 0;
}

static int kira_blk_alloc_slot(kira_blk_cache_t *cache, uint32_t *out_idx)
{
    if (cache->free_count == 0U) {
        int rc = kira_blk_evict_one(cache);
        if (rc != 0) {
            return rc;
        }
    }

    if (cache->free_head == KIRA_BLK_IDX_NONE) {
        return -EBUSY;
    }

    uint32_t idx = cache->free_head;
    kira_blk_queue_unlink(cache, idx);
    *out_idx = idx;
    return 0;
}

int kira_blk_cache_init(kira_blk_cache_t *cache, const kira_blk_cache_cfg_t *cfg)
{
    size_t required_slab = 0U;

    if (cache == NULL || cfg == NULL) {
        return -EINVAL;
    }
    if (cfg->descs == NULL || cfg->hash_table == NULL || cfg->frame_slab == NULL) {
        return -EINVAL;
    }
    if (cfg->slot_count < 2U || cfg->block_bytes == 0U) {
        return -EINVAL;
    }
    if (!kira_blk_is_power_of_two_u32(cfg->hash_cap) ||
        cfg->hash_cap < (cfg->slot_count * 2U)) {
        return -EINVAL;
    }
    if (cfg->ops.read_block == NULL || cfg->ops.write_block == NULL) {
        return -EINVAL;
    }
    if (__builtin_mul_overflow((size_t)cfg->slot_count, cfg->block_bytes,
                               &required_slab)) {
        return -EOVERFLOW;
    }
    if (cfg->frame_slab_bytes < required_slab) {
        return -EINVAL;
    }

    memset(cache, 0, sizeof(*cache));

    cache->descs = cfg->descs;
    cache->slot_count = cfg->slot_count;
    cache->hash_table = cfg->hash_table;
    cache->hash_cap = cfg->hash_cap;
    cache->hash_mask = cfg->hash_cap - 1U;
    cache->frame_slab = cfg->frame_slab;
    cache->frame_slab_bytes = cfg->frame_slab_bytes;
    cache->block_bytes = cfg->block_bytes;

    cache->free_head = KIRA_BLK_IDX_NONE;
    cache->free_tail = KIRA_BLK_IDX_NONE;
    cache->prob_head = KIRA_BLK_IDX_NONE;
    cache->prob_tail = KIRA_BLK_IDX_NONE;
    cache->hot_head = KIRA_BLK_IDX_NONE;
    cache->hot_tail = KIRA_BLK_IDX_NONE;

    uint32_t default_hot_cap = (cfg->slot_count * 3U) / 4U;
    if (default_hot_cap == 0U) {
        default_hot_cap = 1U;
    }
    if (default_hot_cap >= cfg->slot_count) {
        default_hot_cap = cfg->slot_count - 1U;
    }
    if (cfg->hot_cap > 0U && cfg->hot_cap < cfg->slot_count) {
        cache->hot_cap = cfg->hot_cap;
    } else {
        cache->hot_cap = default_hot_cap;
    }

    cache->dirty_high_wm = (cfg->slot_count * 3U) / 4U;
    if (cache->dirty_high_wm == 0U) {
        cache->dirty_high_wm = 1U;
    }

    cache->pin_cap = cfg->slot_count / 2U;
    if (cache->pin_cap == 0U) {
        cache->pin_cap = 1U;
    }

    cache->max_write_retries = (cfg->max_write_retries > 0U)
                                   ? cfg->max_write_retries
                                   : KIRA_BLK_DEFAULT_MAX_RETRIES;

    cache->current_epoch = 1U;
    cache->flushed_epoch = 0U;
    cache->durable_epoch = 0U;
    cache->ops = cfg->ops;

    if (cfg->requested_mode == KIRA_BLK_MODE_WRITE_BACK) {
        if (!cfg->ops.has_verified_flush || cfg->ops.flush_device == NULL) {
            cache->mode = KIRA_BLK_MODE_WRITE_THROUGH;
            cache->auto_downgraded_wt = true;
        } else {
            cache->mode = KIRA_BLK_MODE_WRITE_BACK;
            cache->auto_downgraded_wt = false;
        }
    } else {
        cache->mode = KIRA_BLK_MODE_WRITE_THROUGH;
        cache->auto_downgraded_wt = false;
    }

    for (uint32_t i = 0U; i < cache->hash_cap; ++i) {
        cache->hash_table[i].key_lba = 0U;
        cache->hash_table[i].desc_idx = KIRA_BLK_IDX_NONE;
        cache->hash_table[i].state = KIRA_BLK_HASH_EMPTY;
    }

    for (uint32_t i = 0U; i < cache->slot_count; ++i) {
        memset(&cache->descs[i], 0, sizeof(cache->descs[i]));
        cache->descs[i].prev_idx = KIRA_BLK_IDX_NONE;
        cache->descs[i].next_idx = KIRA_BLK_IDX_NONE;
        cache->descs[i].hash_slot = KIRA_BLK_IDX_NONE;
        kira_blk_queue_push_tail(cache, KIRA_BLK_Q_FREE, i);
    }

    cache->initialized = true;
    return 0;
}

int kira_blk_cache_read(kira_blk_cache_t *cache, uint64_t lba, void *out_buf,
                        uint32_t io_flags)
{
    if (cache == NULL || !cache->initialized || out_buf == NULL) {
        return -EINVAL;
    }

    uint32_t idx = kira_blk_hash_find(cache, lba);
    if (idx != KIRA_BLK_IDX_NONE) {
        uint8_t *frame = NULL;
        int rc = kira_blk_verify_crc(cache, idx);
        if (rc != 0) {
            return rc;
        }
        rc = kira_blk_frame_ptr(cache, idx, &frame);
        if (rc != 0) {
            return rc;
        }

        memcpy(out_buf, frame, cache->block_bytes);
        cache->stats.read_hits++;
        cache->descs[idx].access_count++;

        if ((io_flags & KIRA_BLK_IO_BYPASS) != 0U) {
            cache->stats.bypass_ops++;
        } else if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
            cache->stats.dropbehind_ops++;
            if ((kira_blk_queue_t)cache->descs[idx].queue == KIRA_BLK_Q_PROBATION &&
                cache->descs[idx].pin_count == 0U &&
                (cache->descs[idx].flags & KIRA_BLK_FLAG_DIRTY) == 0U) {
                kira_blk_queue_unlink(cache, idx);
                kira_blk_queue_push_tail(cache, KIRA_BLK_Q_PROBATION, idx);
            }
        } else {
            kira_blk_slru_touch_promote(cache, idx);
        }
        return 0;
    }

    cache->stats.read_misses++;

    if ((io_flags & KIRA_BLK_IO_BYPASS) != 0U) {
        cache->stats.bypass_ops++;
        return cache->ops.read_block(cache->ops.ctx, lba, out_buf,
                                     cache->block_bytes);
    }

    if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
        cache->stats.dropbehind_ops++;
        return cache->ops.read_block(cache->ops.ctx, lba, out_buf,
                                     cache->block_bytes);
    }

    uint32_t slot = KIRA_BLK_IDX_NONE;
    int rc = kira_blk_alloc_slot(cache, &slot);
    if (rc != 0) {
        return rc;
    }

    uint8_t *frame = NULL;
    rc = kira_blk_frame_ptr(cache, slot, &frame);
    if (rc != 0) {
        kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
        return rc;
    }

    rc = cache->ops.read_block(cache->ops.ctx, lba, frame, cache->block_bytes);
    if (rc != 0) {
        kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
        return rc;
    }

    kira_blk_desc_t *d = &cache->descs[slot];
    d->lba = lba;
    d->dirty_epoch = 0U;
    d->crc32c = kira_blk_crc32c(frame, cache->block_bytes);
    d->flags = KIRA_BLK_FLAG_VALID;
    d->access_count = 1U;
    d->pin_count = 0U;
    d->write_retries = 0U;

    rc = kira_blk_hash_insert_raw(cache, lba, slot);
    if (rc != 0) {
        d->flags = 0U;
        kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
        return rc;
    }

    kira_blk_queue_push_head(cache, KIRA_BLK_Q_PROBATION, slot);
    memcpy(out_buf, frame, cache->block_bytes);
    return 0;
}

int kira_blk_cache_write(kira_blk_cache_t *cache, uint64_t lba, const void *in_buf,
                         uint32_t io_flags)
{
    if (cache == NULL || !cache->initialized || in_buf == NULL) {
        return -EINVAL;
    }
    if (cache->read_only_quarantine) {
        return -EROFS;
    }

    uint32_t wflags = KIRA_BLK_WFLAG_NONE;
    if ((io_flags & KIRA_BLK_ATOMIC_REQ) != 0U) {
        wflags |= KIRA_BLK_WFLAG_ATOMIC;
        cache->stats.atomic_writes++;
    }

    uint32_t idx = kira_blk_hash_find(cache, lba);

    if ((io_flags & KIRA_BLK_IO_BYPASS) != 0U) {
        cache->stats.bypass_ops++;
        int rc = cache->ops.write_block(cache->ops.ctx, lba, in_buf,
                                        cache->block_bytes,
                                        wflags | KIRA_BLK_WFLAG_FUA);
        if (rc != 0) {
            cache->stats.io_errors++;
            return (rc < 0) ? rc : -EIO;
        }
        if (idx != KIRA_BLK_IDX_NONE) {
            uint8_t *frame = NULL;
            if (kira_blk_frame_ptr(cache, idx, &frame) == 0) {
                memcpy(frame, in_buf, cache->block_bytes);
                cache->descs[idx].crc32c = kira_blk_crc32c(frame, cache->block_bytes);
                if ((cache->descs[idx].flags & KIRA_BLK_FLAG_DIRTY) != 0U) {
                    cache->descs[idx].flags &= ~KIRA_BLK_FLAG_DIRTY;
                    cache->descs[idx].dirty_epoch = 0U;
                    if (cache->dirty_count > 0U) {
                        cache->dirty_count--;
                    }
                }
            }
        }
        return 0;
    }

    if (cache->mode == KIRA_BLK_MODE_WRITE_THROUGH) {
        int rc = cache->ops.write_block(cache->ops.ctx, lba, in_buf,
                                        cache->block_bytes,
                                        wflags | KIRA_BLK_WFLAG_FUA);
        if (rc != 0) {
            cache->stats.io_errors++;
            return (rc < 0) ? rc : -EIO;
        }

        if (idx != KIRA_BLK_IDX_NONE) {
            uint8_t *frame = NULL;
            rc = kira_blk_frame_ptr(cache, idx, &frame);
            if (rc != 0) {
                return rc;
            }
            memcpy(frame, in_buf, cache->block_bytes);
            cache->descs[idx].crc32c = kira_blk_crc32c(frame, cache->block_bytes);
            cache->descs[idx].flags &= ~(KIRA_BLK_FLAG_DIRTY | KIRA_BLK_FLAG_CORRUPT);
            cache->descs[idx].dirty_epoch = 0U;
            cache->descs[idx].access_count++;
            cache->stats.write_hits++;
            if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
                cache->stats.dropbehind_ops++;
            } else {
                kira_blk_slru_touch_promote(cache, idx);
            }
        } else {
            cache->stats.write_misses++;
            if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
                cache->stats.dropbehind_ops++;
                return 0;
            }
            uint32_t slot = KIRA_BLK_IDX_NONE;
            if (kira_blk_alloc_slot(cache, &slot) == 0) {
                uint8_t *frame = NULL;
                if (kira_blk_frame_ptr(cache, slot, &frame) == 0) {
                    memcpy(frame, in_buf, cache->block_bytes);
                    kira_blk_desc_t *d = &cache->descs[slot];
                    d->lba = lba;
                    d->dirty_epoch = 0U;
                    d->crc32c = kira_blk_crc32c(frame, cache->block_bytes);
                    d->flags = KIRA_BLK_FLAG_VALID;
                    d->access_count = 1U;
                    d->pin_count = 0U;
                    d->write_retries = 0U;
                    if (kira_blk_hash_insert_raw(cache, lba, slot) == 0) {
                        kira_blk_queue_push_head(cache, KIRA_BLK_Q_PROBATION, slot);
                    } else {
                        d->flags = 0U;
                        kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
                    }
                } else {
                    kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
                }
            }
        }
        return 0;
    }

    /* Write-back mode */
    if (idx != KIRA_BLK_IDX_NONE) {
        uint8_t *frame = NULL;
        int rc = kira_blk_frame_ptr(cache, idx, &frame);
        if (rc != 0) {
            return rc;
        }
        memcpy(frame, in_buf, cache->block_bytes);
        kira_blk_desc_t *d = &cache->descs[idx];
        d->crc32c = kira_blk_crc32c(frame, cache->block_bytes);
        d->flags &= ~KIRA_BLK_FLAG_CORRUPT;
        d->access_count++;
        if ((d->flags & KIRA_BLK_FLAG_DIRTY) == 0U) {
            d->flags |= KIRA_BLK_FLAG_DIRTY;
            d->dirty_epoch = cache->current_epoch;
            cache->dirty_count++;
        }
        cache->stats.write_hits++;
        if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
            cache->stats.dropbehind_ops++;
            d->flags |= KIRA_BLK_FLAG_DROPBEHIND;
        } else {
            kira_blk_slru_touch_promote(cache, idx);
        }
    } else {
        uint32_t slot = KIRA_BLK_IDX_NONE;
        int rc = kira_blk_alloc_slot(cache, &slot);
        if (rc != 0) {
            return rc;
        }
        uint8_t *frame = NULL;
        rc = kira_blk_frame_ptr(cache, slot, &frame);
        if (rc != 0) {
            kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
            return rc;
        }
        memcpy(frame, in_buf, cache->block_bytes);
        kira_blk_desc_t *d = &cache->descs[slot];
        d->lba = lba;
        d->dirty_epoch = cache->current_epoch;
        d->crc32c = kira_blk_crc32c(frame, cache->block_bytes);
        d->flags = KIRA_BLK_FLAG_VALID | KIRA_BLK_FLAG_DIRTY;
        d->access_count = 1U;
        d->pin_count = 0U;
        d->write_retries = 0U;

        rc = kira_blk_hash_insert_raw(cache, lba, slot);
        if (rc != 0) {
            d->flags = 0U;
            kira_blk_queue_push_head(cache, KIRA_BLK_Q_FREE, slot);
            return rc;
        }

        cache->dirty_count++;
        cache->stats.write_misses++;

        if ((io_flags & KIRA_BLK_IO_DROPBEHIND) != 0U) {
            cache->stats.dropbehind_ops++;
            d->flags |= KIRA_BLK_FLAG_DROPBEHIND;
            kira_blk_queue_push_tail(cache, KIRA_BLK_Q_PROBATION, slot);
        } else {
            kira_blk_queue_push_head(cache, KIRA_BLK_Q_PROBATION, slot);
        }
    }

    if (cache->dirty_count >= cache->dirty_high_wm) {
        return kira_blk_drain_oldest_for_wm(cache);
    }

    return 0;
}

int kira_blk_cache_write_atomic(kira_blk_cache_t *cache, uint64_t start_lba,
                                uint32_t block_count, const void *in_buf,
                                uint32_t io_flags)
{
    size_t total_bytes = 0U;
    uint64_t end_lba = 0U;

    if (cache == NULL || !cache->initialized || in_buf == NULL) {
        return -EINVAL;
    }
    if (cache->read_only_quarantine) {
        return -EROFS;
    }

    uint32_t effective_awupf = (cache->ops.awupf_blocks > 0U)
                                   ? cache->ops.awupf_blocks
                                   : 1U;
    if (!kira_blk_is_power_of_two_u32(block_count) ||
        block_count > effective_awupf ||
        (start_lba % (uint64_t)block_count) != 0ULL) {
        cache->stats.atomic_rejects++;
        return -EINVAL;
    }
    if (__builtin_mul_overflow((size_t)block_count, cache->block_bytes,
                               &total_bytes) ||
        __builtin_add_overflow(start_lba, (uint64_t)block_count, &end_lba)) {
        cache->stats.atomic_rejects++;
        return -EOVERFLOW;
    }

    (void)end_lba;
    (void)io_flags;

    int rc = cache->ops.write_block(cache->ops.ctx, start_lba, in_buf,
                                    total_bytes,
                                    KIRA_BLK_WFLAG_ATOMIC | KIRA_BLK_WFLAG_FUA);
    if (rc != 0) {
        cache->stats.io_errors++;
        return (rc < 0) ? rc : -EIO;
    }

    /* Keep any resident blocks in the atomic range coherent */
    const uint8_t *src = (const uint8_t *)in_buf;
    for (uint32_t b = 0U; b < block_count; ++b) {
        uint64_t lba = start_lba + (uint64_t)b;
        uint32_t idx = kira_blk_hash_find(cache, lba);
        if (idx != KIRA_BLK_IDX_NONE) {
            uint8_t *frame = NULL;
            if (kira_blk_frame_ptr(cache, idx, &frame) == 0) {
                memcpy(frame, src + ((size_t)b * cache->block_bytes),
                       cache->block_bytes);
                cache->descs[idx].crc32c =
                    kira_blk_crc32c(frame, cache->block_bytes);
                cache->descs[idx].flags &= ~KIRA_BLK_FLAG_CORRUPT;
                if ((cache->descs[idx].flags & KIRA_BLK_FLAG_DIRTY) != 0U) {
                    cache->descs[idx].flags &= ~KIRA_BLK_FLAG_DIRTY;
                    cache->descs[idx].dirty_epoch = 0U;
                    if (cache->dirty_count > 0U) {
                        cache->dirty_count--;
                    }
                }
            }
        }
    }

    cache->stats.atomic_writes++;
    return 0;
}

int kira_blk_cache_sync(kira_blk_cache_t *cache, kira_blk_sync_mode_t sync_mode)
{
    if (cache == NULL || !cache->initialized) {
        return -EINVAL;
    }

    uint64_t target_epoch = cache->current_epoch;
    int rc = kira_blk_drain_up_to_epoch(cache, target_epoch, KIRA_BLK_WFLAG_NONE);
    if (rc != 0) {
        return rc;
    }

    cache->current_epoch++;

    if (sync_mode == KIRA_SYNC_BARRIER) {
        cache->stats.barrier_syncs++;
        return 0;
    }

    if (sync_mode == KIRA_SYNC_FULL) {
        cache->stats.full_syncs++;
        if (cache->ops.flush_device != NULL) {
            rc = cache->ops.flush_device(cache->ops.ctx);
            if (rc != 0) {
                cache->read_only_quarantine = true;
                cache->stats.io_errors++;
                return (rc < 0) ? rc : -EIO;
            }
            cache->stats.device_flushes++;
        }
        cache->durable_epoch = target_epoch;
        return 0;
    }

    return -EINVAL;
}

int kira_blk_cache_pin(kira_blk_cache_t *cache, uint64_t lba, void **out_frame)
{
    if (cache == NULL || !cache->initialized) {
        return -EINVAL;
    }

    uint32_t idx = kira_blk_hash_find(cache, lba);
    if (idx == KIRA_BLK_IDX_NONE) {
        return -ENOENT;
    }

    int rc = kira_blk_verify_crc(cache, idx);
    if (rc != 0) {
        return rc;
    }

    kira_blk_desc_t *d = &cache->descs[idx];
    if (d->pin_count == 0U) {
        if (cache->pinned_slots >= cache->pin_cap) {
            return -EBUSY;
        }
        cache->pinned_slots++;
    }
    if (d->pin_count == UINT16_MAX) {
        return -EOVERFLOW;
    }
    d->pin_count++;

    if (out_frame != NULL) {
        uint8_t *frame = NULL;
        rc = kira_blk_frame_ptr(cache, idx, &frame);
        if (rc != 0) {
            d->pin_count--;
            if (d->pin_count == 0U && cache->pinned_slots > 0U) {
                cache->pinned_slots--;
            }
            return rc;
        }
        *out_frame = frame;
    }
    return 0;
}

int kira_blk_cache_unpin(kira_blk_cache_t *cache, uint64_t lba)
{
    if (cache == NULL || !cache->initialized) {
        return -EINVAL;
    }

    uint32_t idx = kira_blk_hash_find(cache, lba);
    if (idx == KIRA_BLK_IDX_NONE) {
        return -ENOENT;
    }

    kira_blk_desc_t *d = &cache->descs[idx];
    if (d->pin_count == 0U) {
        return -EINVAL;
    }

    d->pin_count--;
    if (d->pin_count == 0U && cache->pinned_slots > 0U) {
        cache->pinned_slots--;
    }
    return 0;
}

int kira_blk_cache_lookup_desc(const kira_blk_cache_t *cache, uint64_t lba,
                               kira_blk_desc_t *out_desc)
{
    if (cache == NULL || !cache->initialized || out_desc == NULL) {
        return -EINVAL;
    }

    uint32_t idx = kira_blk_hash_find(cache, lba);
    if (idx == KIRA_BLK_IDX_NONE) {
        return -ENOENT;
    }

    *out_desc = cache->descs[idx];
    return 0;
}

int kira_blk_cache_get_stats(const kira_blk_cache_t *cache,
                             kira_blk_cache_stats_t *out_stats)
{
    if (cache == NULL || !cache->initialized || out_stats == NULL) {
        return -EINVAL;
    }
    *out_stats = cache->stats;
    return 0;
}

/* Self-contained stack-allocated selftest context (zero static .bss) */
typedef struct kira_blk_selftest_dev {
    uint8_t blocks[16][64];
    uint32_t write_calls;
    uint32_t flush_calls;
    bool fail_writes;
} kira_blk_selftest_dev_t;

static int kira_blk_st_read(void *ctx, uint64_t lba, void *buf, size_t bytes)
{
    kira_blk_selftest_dev_t *dev = (kira_blk_selftest_dev_t *)ctx;
    if (lba >= 16U || bytes != 64U) {
        return -EINVAL;
    }
    memcpy(buf, dev->blocks[lba], 64U);
    return 0;
}

static int kira_blk_st_write(void *ctx, uint64_t lba, const void *buf,
                             size_t bytes, uint32_t write_flags)
{
    kira_blk_selftest_dev_t *dev = (kira_blk_selftest_dev_t *)ctx;
    (void)write_flags;
    if (dev->fail_writes) {
        return -EIO;
    }
    if (bytes == 0U || (bytes % 64U) != 0U) {
        return -EINVAL;
    }
    uint64_t count = bytes / 64U;
    if (lba + count > 16U) {
        return -EINVAL;
    }
    const uint8_t *src = (const uint8_t *)buf;
    for (uint64_t i = 0U; i < count; ++i) {
        memcpy(dev->blocks[lba + i], src + (i * 64U), 64U);
    }
    dev->write_calls++;
    return 0;
}

static int kira_blk_st_flush(void *ctx)
{
    kira_blk_selftest_dev_t *dev = (kira_blk_selftest_dev_t *)ctx;
    dev->flush_calls++;
    return 0;
}

int kira_blk_cache_selftest(void)
{
    /* Verify standard Castagnoli CRC32C check vector */
    static const char check_vec[9] = "123456789";
    if (kira_blk_crc32c(check_vec, 9U) != 0xE3069283U) {
        return -1;
    }

    kira_blk_selftest_dev_t dev;
    memset(&dev, 0, sizeof(dev));
    for (uint32_t i = 0U; i < 16U; ++i) {
        memset(dev.blocks[i], (int)(0xA0U + i), 64U);
    }

    kira_blk_desc_t descs[4];
    kira_blk_hash_slot_t htab[8];
    uint8_t slab[4U * 64U];
    kira_blk_cache_t cache;

    /* 1. Auto write-through downgrade when has_verified_flush == false */
    kira_blk_cache_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.descs = descs;
    cfg.slot_count = 4U;
    cfg.hash_table = htab;
    cfg.hash_cap = 8U;
    cfg.frame_slab = slab;
    cfg.frame_slab_bytes = sizeof(slab);
    cfg.block_bytes = 64U;
    cfg.requested_mode = KIRA_BLK_MODE_WRITE_BACK;
    cfg.ops.ctx = &dev;
    cfg.ops.read_block = kira_blk_st_read;
    cfg.ops.write_block = kira_blk_st_write;
    cfg.ops.flush_device = kira_blk_st_flush;
    cfg.ops.has_verified_flush = false;
    cfg.ops.awupf_blocks = 2U;

    if (kira_blk_cache_init(&cache, &cfg) != 0) {
        return -2;
    }
    if (cache.mode != KIRA_BLK_MODE_WRITE_THROUGH || !cache.auto_downgraded_wt) {
        return -3;
    }

    /* 2. Write-back mode, SLRU promotion, barrier vs full sync, pin cap */
    cfg.ops.has_verified_flush = true;
    if (kira_blk_cache_init(&cache, &cfg) != 0) {
        return -4;
    }
    if (cache.mode != KIRA_BLK_MODE_WRITE_BACK || cache.auto_downgraded_wt) {
        return -5;
    }

    uint8_t buf[64];
    if (kira_blk_cache_read(&cache, 0U, buf, KIRA_BLK_IO_NONE) != 0) {
        return -6;
    }
    if (kira_blk_cache_read(&cache, 0U, buf, KIRA_BLK_IO_NONE) != 0) {
        return -7;
    }
    kira_blk_desc_t d;
    if (kira_blk_cache_lookup_desc(&cache, 0U, &d) != 0 ||
        d.queue != KIRA_BLK_Q_HOT) {
        return -8;
    }

    /* Pin cap is slot_count / 2 = 2 */
    if (kira_blk_cache_read(&cache, 1U, buf, KIRA_BLK_IO_NONE) != 0 ||
        kira_blk_cache_read(&cache, 2U, buf, KIRA_BLK_IO_NONE) != 0) {
        return -9;
    }
    if (kira_blk_cache_pin(&cache, 0U, NULL) != 0 ||
        kira_blk_cache_pin(&cache, 1U, NULL) != 0 ||
        kira_blk_cache_pin(&cache, 2U, NULL) != -EBUSY) {
        return -10;
    }
    if (kira_blk_cache_unpin(&cache, 0U) != 0 ||
        kira_blk_cache_unpin(&cache, 1U) != 0) {
        return -11;
    }

    /* Barrier vs full flush */
    memset(buf, 0x55, sizeof(buf));
    if (kira_blk_cache_write(&cache, 3U, buf, KIRA_BLK_IO_NONE) != 0) {
        return -12;
    }
    uint32_t flushes_before = dev.flush_calls;
    if (kira_blk_cache_sync(&cache, KIRA_SYNC_BARRIER) != 0 ||
        dev.flush_calls != flushes_before) {
        return -13;
    }
    if (kira_blk_cache_sync(&cache, KIRA_SYNC_FULL) != 0 ||
        dev.flush_calls != flushes_before + 1U) {
        return -14;
    }

    /* 3. Unrecoverable writeback error -> read_only_quarantine, zero silent drop */
    memset(buf, 0x77, sizeof(buf));
    if (kira_blk_cache_write(&cache, 3U, buf, KIRA_BLK_IO_NONE) != 0) {
        return -15;
    }
    dev.fail_writes = true;
    if (kira_blk_cache_sync(&cache, KIRA_SYNC_FULL) != -EIO) {
        return -16;
    }
    if (!cache.read_only_quarantine || cache.dirty_count == 0U) {
        return -17;
    }
    if (kira_blk_cache_write(&cache, 4U, buf, KIRA_BLK_IO_NONE) != -EROFS) {
        return -18;
    }

    return 0;
}
