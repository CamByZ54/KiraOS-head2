#include "kira_timer_wheel.h"

#include <string.h>

#define KIRA_TW_NONE UINT32_MAX

#define KIRA_TW_L1_SHIFT 8U
#define KIRA_TW_L2_SHIFT 14U
#define KIRA_TW_L3_SHIFT 20U
#define KIRA_TW_TOTAL_BITS 26U

#define KIRA_TW_L0_SPAN (1ULL << KIRA_TW_L1_SHIFT)   /* 256 ms */
#define KIRA_TW_L1_SPAN (1ULL << KIRA_TW_L2_SHIFT)   /* 16,384 ms */
#define KIRA_TW_L2_SPAN (1ULL << KIRA_TW_L3_SHIFT)   /* 1,048,576 ms */
#define KIRA_TW_L3_SPAN (1ULL << KIRA_TW_TOTAL_BITS) /* 67,108,864 ms */

enum {
    KIRA_TW_STATE_FREE = 0U,
    KIRA_TW_STATE_SCHEDULED = 1U,
    KIRA_TW_STATE_EXPIRED = 2U,
    KIRA_TW_STATE_FIRING = 3U,
    KIRA_TW_STATE_CANCELLED = 4U
};

static inline uint32_t kira_tw_ctz64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(v);
#else
    uint32_t n = 0U;
    while ((v & 1ULL) == 0ULL) {
        v >>= 1U;
        n++;
    }
    return n;
#endif
}

static inline kira_tw_id_t kira_tw_make_id(uint32_t gen, uint32_t idx) {
    return (((uint64_t)gen) << 32U) | (uint64_t)idx;
}

static inline uint32_t kira_tw_id_index(kira_tw_id_t id) {
    return (uint32_t)(id & 0xFFFFFFFFULL);
}

static inline uint32_t kira_tw_id_gen(kira_tw_id_t id) {
    return (uint32_t)(id >> 32U);
}

static inline kira_tw_slot_t *kira_tw_get_slot(kira_tw_wheel_t *tw,
                                               uint8_t level,
                                               uint32_t slot) {
    switch (level) {
        case 0U: return &tw->l0[slot];
        case 1U: return &tw->l1[slot];
        case 2U: return &tw->l2[slot];
        default: return &tw->l3[slot];
    }
}

static inline const kira_tw_slot_t *kira_tw_get_slot_const(const kira_tw_wheel_t *tw,
                                                           uint8_t level,
                                                           uint32_t slot) {
    switch (level) {
        case 0U: return &tw->l0[slot];
        case 1U: return &tw->l1[slot];
        case 2U: return &tw->l2[slot];
        default: return &tw->l3[slot];
    }
}

static inline void kira_tw_bitmap_set(kira_tw_wheel_t *tw,
                                      uint8_t level,
                                      uint32_t slot) {
    switch (level) {
        case 0U:
            tw->l0_bitmap[slot >> 6U] |= (1ULL << (slot & 63U));
            break;
        case 1U:
            tw->l1_bitmap |= (1ULL << slot);
            break;
        case 2U:
            tw->l2_bitmap |= (1ULL << slot);
            break;
        default:
            tw->l3_bitmap |= (1ULL << slot);
            break;
    }
}

static inline void kira_tw_bitmap_clear(kira_tw_wheel_t *tw,
                                        uint8_t level,
                                        uint32_t slot) {
    switch (level) {
        case 0U:
            tw->l0_bitmap[slot >> 6U] &= ~(1ULL << (slot & 63U));
            break;
        case 1U:
            tw->l1_bitmap &= ~(1ULL << slot);
            break;
        case 2U:
            tw->l2_bitmap &= ~(1ULL << slot);
            break;
        default:
            tw->l3_bitmap &= ~(1ULL << slot);
            break;
    }
}

static inline bool kira_tw_l0_is_empty(const kira_tw_wheel_t *tw) {
    return (tw->l0_bitmap[0] | tw->l0_bitmap[1] |
            tw->l0_bitmap[2] | tw->l0_bitmap[3]) == 0ULL;
}

static void kira_tw_slot_push_back(kira_tw_wheel_t *tw,
                                   uint8_t level,
                                   uint32_t slot_idx,
                                   uint32_t node_idx) {
    kira_tw_slot_t *slot = kira_tw_get_slot(tw, level, slot_idx);
    kira_tw_node_t *node = &tw->pool[node_idx];

    node->level = level;
    node->slot = (uint16_t)slot_idx;
    node->state = KIRA_TW_STATE_SCHEDULED;
    node->next = KIRA_TW_NONE;
    node->prev = slot->tail;

    if (slot->tail != KIRA_TW_NONE) {
        tw->pool[slot->tail].next = node_idx;
    } else {
        slot->head = node_idx;
        kira_tw_bitmap_set(tw, level, slot_idx);
    }
    slot->tail = node_idx;
}

static void kira_tw_slot_unlink(kira_tw_wheel_t *tw, uint32_t node_idx) {
    kira_tw_node_t *node = &tw->pool[node_idx];
    kira_tw_slot_t *slot = kira_tw_get_slot(tw, node->level, node->slot);

    if (node->prev != KIRA_TW_NONE) {
        tw->pool[node->prev].next = node->next;
    } else {
        slot->head = node->next;
    }

    if (node->next != KIRA_TW_NONE) {
        tw->pool[node->next].prev = node->prev;
    } else {
        slot->tail = node->prev;
    }

    if (slot->head == KIRA_TW_NONE) {
        kira_tw_bitmap_clear(tw, node->level, node->slot);
    }

    node->prev = KIRA_TW_NONE;
    node->next = KIRA_TW_NONE;
}

static uint32_t kira_tw_pool_alloc(kira_tw_wheel_t *tw) {
    if (tw->free_head == KIRA_TW_NONE) {
        return KIRA_TW_NONE;
    }
    uint32_t idx = tw->free_head;
    tw->free_head = tw->pool[idx].next;
    tw->pool[idx].prev = KIRA_TW_NONE;
    tw->pool[idx].next = KIRA_TW_NONE;
    return idx;
}

static void kira_tw_pool_free(kira_tw_wheel_t *tw, uint32_t idx) {
    kira_tw_node_t *node = &tw->pool[idx];
    node->state = KIRA_TW_STATE_FREE;
    node->cb = NULL;
    node->user = NULL;
    node->expires_ms = 0ULL;
    node->repeat_ms = 0ULL;
    node->prev = KIRA_TW_NONE;
    node->generation++;
    if (node->generation == 0U) {
        node->generation = 1U;
    }
    node->next = tw->free_head;
    tw->free_head = idx;
}

static void kira_tw_insert_node(kira_tw_wheel_t *tw, uint32_t node_idx) {
    kira_tw_node_t *node = &tw->pool[node_idx];
    uint64_t now = tw->current_ms;
    uint64_t exp = node->expires_ms;
    uint64_t delta = (exp > now) ? (exp - now) : 0ULL;

    uint8_t level;
    uint32_t slot;

    if (delta < KIRA_TW_L0_SPAN) {
        level = 0U;
        slot = (uint32_t)(exp & KIRA_TW_L0_MASK);
    } else if (delta < KIRA_TW_L1_SPAN) {
        level = 1U;
        slot = (uint32_t)((exp >> KIRA_TW_L1_SHIFT) & KIRA_TW_LN_MASK);
    } else if (delta < KIRA_TW_L2_SPAN) {
        level = 2U;
        slot = (uint32_t)((exp >> KIRA_TW_L2_SHIFT) & KIRA_TW_LN_MASK);
    } else if (delta < KIRA_TW_L3_SPAN) {
        level = 3U;
        slot = (uint32_t)((exp >> KIRA_TW_L3_SHIFT) & KIRA_TW_LN_MASK);
    } else {
        /* Beyond 26-bit horizon: park in the farthest Level 3 slot. */
        level = 3U;
        slot = (uint32_t)(((now >> KIRA_TW_L3_SHIFT) + KIRA_TW_LN_MASK) & KIRA_TW_LN_MASK);
    }

    kira_tw_slot_push_back(tw, level, slot, node_idx);
}

static void kira_tw_cascade_level(kira_tw_wheel_t *tw,
                                  uint8_t level,
                                  uint32_t slot_idx) {
    kira_tw_slot_t *slot = kira_tw_get_slot(tw, level, slot_idx);
    uint32_t head = slot->head;
    if (head == KIRA_TW_NONE) {
        return;
    }

    slot->head = KIRA_TW_NONE;
    slot->tail = KIRA_TW_NONE;
    kira_tw_bitmap_clear(tw, level, slot_idx);

    uint32_t curr = head;
    while (curr != KIRA_TW_NONE) {
        uint32_t next = tw->pool[curr].next;
        tw->pool[curr].prev = KIRA_TW_NONE;
        tw->pool[curr].next = KIRA_TW_NONE;
        kira_tw_insert_node(tw, curr);
        curr = next;
    }
}

static size_t kira_tw_fire_l0_slot(kira_tw_wheel_t *tw, uint32_t slot_idx) {
    kira_tw_slot_t *slot = &tw->l0[slot_idx];
    uint32_t head = slot->head;
    if (head == KIRA_TW_NONE) {
        return 0U;
    }

    /* Detach slot before invoking callbacks so callbacks can schedule/cancel. */
    slot->head = KIRA_TW_NONE;
    slot->tail = KIRA_TW_NONE;
    kira_tw_bitmap_clear(tw, 0U, slot_idx);

    uint32_t mark = head;
    while (mark != KIRA_TW_NONE) {
        tw->pool[mark].state = KIRA_TW_STATE_EXPIRED;
        mark = tw->pool[mark].next;
    }

    size_t fired = 0U;
    uint32_t curr = head;
    while (curr != KIRA_TW_NONE) {
        kira_tw_node_t *node = &tw->pool[curr];
        uint32_t next = node->next;
        node->prev = KIRA_TW_NONE;
        node->next = KIRA_TW_NONE;

        if (node->state == KIRA_TW_STATE_CANCELLED) {
            kira_tw_pool_free(tw, curr);
            curr = next;
            continue;
        }

        /* Guard against any timer somehow expiring in the future. */
        if (node->expires_ms > tw->current_ms) {
            kira_tw_insert_node(tw, curr);
            curr = next;
            continue;
        }

        kira_tw_cb_t cb = node->cb;
        void *user = node->user;
        kira_tw_id_t id = kira_tw_make_id(node->generation, curr);

        node->state = KIRA_TW_STATE_FIRING;
        if (cb != NULL) {
            cb(id, user);
        }
        fired++;

        /* Re-check state in case callback cancelled itself. */
        if (node->state == KIRA_TW_STATE_FIRING && node->repeat_ms > 0ULL) {
            node->expires_ms = tw->current_ms + node->repeat_ms;
            kira_tw_insert_node(tw, curr);
        } else {
            if (node->state != KIRA_TW_STATE_CANCELLED) {
                tw->active_count--;
            }
            kira_tw_pool_free(tw, curr);
        }

        curr = next;
    }

    return fired;
}

void kira_tw_init(kira_tw_wheel_t *tw, uint64_t start_ms) {
    if (tw == NULL) {
        return;
    }

    memset(tw, 0, sizeof(*tw));
    tw->current_ms = start_ms;
    tw->active_count = 0U;

    for (uint32_t i = 0U; i < KIRA_TW_L0_SIZE; i++) {
        tw->l0[i].head = KIRA_TW_NONE;
        tw->l0[i].tail = KIRA_TW_NONE;
    }
    for (uint32_t i = 0U; i < KIRA_TW_LN_SIZE; i++) {
        tw->l1[i].head = KIRA_TW_NONE;
        tw->l1[i].tail = KIRA_TW_NONE;
        tw->l2[i].head = KIRA_TW_NONE;
        tw->l2[i].tail = KIRA_TW_NONE;
        tw->l3[i].head = KIRA_TW_NONE;
        tw->l3[i].tail = KIRA_TW_NONE;
    }

    tw->free_head = 0U;
    for (uint32_t i = 0U; i < KIRA_TW_MAX_TIMERS; i++) {
        tw->pool[i].prev = KIRA_TW_NONE;
        tw->pool[i].next = (i + 1U < KIRA_TW_MAX_TIMERS) ? (i + 1U) : KIRA_TW_NONE;
        tw->pool[i].generation = 1U;
        tw->pool[i].state = KIRA_TW_STATE_FREE;
    }
}

void kira_tw_reset(kira_tw_wheel_t *tw, uint64_t start_ms) {
    kira_tw_init(tw, start_ms);
}

kira_tw_id_t kira_tw_schedule(kira_tw_wheel_t *tw,
                              uint64_t delay_ms,
                              uint64_t repeat_ms,
                              kira_tw_cb_t cb,
                              void *user) {
    if (tw == NULL || cb == NULL) {
        return KIRA_TW_INVALID_ID;
    }

    uint32_t idx = kira_tw_pool_alloc(tw);
    if (idx == KIRA_TW_NONE) {
        return KIRA_TW_INVALID_ID;
    }

    kira_tw_node_t *node = &tw->pool[idx];
    uint64_t expires_ms = (delay_ms > UINT64_MAX - tw->current_ms)
                              ? UINT64_MAX
                              : (tw->current_ms + delay_ms);

    node->expires_ms = expires_ms;
    node->repeat_ms = repeat_ms;
    node->cb = cb;
    node->user = user;

    kira_tw_insert_node(tw, idx);
    tw->active_count++;

    return kira_tw_make_id(node->generation, idx);
}

bool kira_tw_cancel(kira_tw_wheel_t *tw, kira_tw_id_t timer_id) {
    if (tw == NULL || timer_id == KIRA_TW_INVALID_ID) {
        return false;
    }

    uint32_t idx = kira_tw_id_index(timer_id);
    uint32_t gen = kira_tw_id_gen(timer_id);
    if (idx >= KIRA_TW_MAX_TIMERS) {
        return false;
    }

    kira_tw_node_t *node = &tw->pool[idx];
    if (node->generation != gen) {
        return false;
    }

    if (node->state == KIRA_TW_STATE_SCHEDULED) {
        kira_tw_slot_unlink(tw, idx);
        tw->active_count--;
        kira_tw_pool_free(tw, idx);
        return true;
    }

    if (node->state == KIRA_TW_STATE_EXPIRED || node->state == KIRA_TW_STATE_FIRING) {
        node->state = KIRA_TW_STATE_CANCELLED;
        node->repeat_ms = 0ULL;
        tw->active_count--;
        return true;
    }

    return false;
}

size_t kira_tw_advance(kira_tw_wheel_t *tw, uint64_t now_ms) {
    if (tw == NULL || now_ms < tw->current_ms) {
        return 0U;
    }

    size_t total_fired = 0U;

    /* Fire any zero-delay timers already sitting in the current L0 slot. */
    uint32_t cur_l0 = (uint32_t)(tw->current_ms & KIRA_TW_L0_MASK);
    if (tw->l0[cur_l0].head != KIRA_TW_NONE) {
        total_fired += kira_tw_fire_l0_slot(tw, cur_l0);
    }

    while (tw->current_ms < now_ms) {
        if (tw->active_count == 0U) {
            tw->current_ms = now_ms;
            break;
        }

        /* Fast-skip empty L0 spans up to the next 256 ms cascade boundary. */
        if (kira_tw_l0_is_empty(tw)) {
            uint64_t next_cascade = (tw->current_ms & ~(uint64_t)KIRA_TW_L0_MASK) + KIRA_TW_L0_SPAN;
            if (now_ms < next_cascade) {
                tw->current_ms = now_ms;
                break;
            }
            tw->current_ms = next_cascade;
        } else {
            tw->current_ms++;
        }

        uint64_t t = tw->current_ms;
        uint32_t l0_idx = (uint32_t)(t & KIRA_TW_L0_MASK);

        if (l0_idx == 0U) {
            uint32_t l1_idx = (uint32_t)((t >> KIRA_TW_L1_SHIFT) & KIRA_TW_LN_MASK);
            if (l1_idx == 0U) {
                uint32_t l2_idx = (uint32_t)((t >> KIRA_TW_L2_SHIFT) & KIRA_TW_LN_MASK);
                if (l2_idx == 0U) {
                    uint32_t l3_idx = (uint32_t)((t >> KIRA_TW_L3_SHIFT) & KIRA_TW_LN_MASK);
                    kira_tw_cascade_level(tw, 3U, l3_idx);
                }
                kira_tw_cascade_level(tw, 2U, l2_idx);
            }
            kira_tw_cascade_level(tw, 1U, l1_idx);
        }

        if (tw->l0[l0_idx].head != KIRA_TW_NONE) {
            total_fired += kira_tw_fire_l0_slot(tw, l0_idx);
        }
    }

    return total_fired;
}

static bool kira_tw_find_first_l0(const kira_tw_wheel_t *tw,
                                  uint32_t start_slot,
                                  uint32_t *out_offset) {
    for (uint32_t step = 0U; step < 5U; step++) {
        uint32_t word_idx = ((start_slot >> 6U) + step) & 3U;
        uint64_t bits = tw->l0_bitmap[word_idx];
        if (step == 0U) {
            bits &= (~0ULL << (start_slot & 63U));
        } else if (step == 4U) {
            uint32_t rem = start_slot & 63U;
            if (rem == 0U) {
                break;
            }
            bits &= ((1ULL << rem) - 1ULL);
        }
        if (bits != 0ULL) {
            uint32_t bit = kira_tw_ctz64(bits);
            uint32_t found_slot = (word_idx << 6U) + bit;
            *out_offset = (found_slot - start_slot) & KIRA_TW_L0_MASK;
            return true;
        }
    }
    return false;
}

static bool kira_tw_find_first_ln(uint64_t bitmap,
                                  uint32_t start_slot,
                                  uint32_t *out_offset) {
    if (bitmap == 0ULL) {
        return false;
    }
    uint64_t upper = bitmap >> start_slot;
    if (upper != 0ULL) {
        *out_offset = kira_tw_ctz64(upper);
        return true;
    }
    uint32_t bit = kira_tw_ctz64(bitmap);
    *out_offset = (KIRA_TW_LN_SIZE - start_slot) + bit;
    return true;
}

static uint64_t kira_tw_slot_min_expiry(const kira_tw_wheel_t *tw,
                                        uint8_t level,
                                        uint32_t slot_idx,
                                        uint64_t current_best) {
    const kira_tw_slot_t *slot = kira_tw_get_slot_const(tw, level, slot_idx);
    uint64_t best = current_best;
    uint32_t curr = slot->head;
    while (curr != KIRA_TW_NONE) {
        uint64_t exp = tw->pool[curr].expires_ms;
        if (exp < best) {
            best = exp;
        }
        curr = tw->pool[curr].next;
    }
    return best;
}

uint64_t kira_tw_next_expiry_ms(const kira_tw_wheel_t *tw) {
    if (tw == NULL || tw->active_count == 0U) {
        return KIRA_TW_NO_EXPIRY;
    }

    uint64_t now = tw->current_ms;
    uint64_t best = KIRA_TW_NO_EXPIRY;

    /* Level 0: each slot maps to an exact millisecond in [now, now + 255]. */
    uint32_t l0_off = 0U;
    if (kira_tw_find_first_l0(tw, (uint32_t)(now & KIRA_TW_L0_MASK), &l0_off)) {
        best = now + (uint64_t)l0_off;
        if (l0_off == 0U) {
            return best;
        }
    }

    /* Level 1: inspect earliest non-empty bucket if its lower bound < best. */
    uint32_t l1_off = 0U;
    uint64_t next_l1 = (now & ~(KIRA_TW_L0_SPAN - 1ULL)) + KIRA_TW_L0_SPAN;
    uint32_t l1_start = (uint32_t)((next_l1 >> KIRA_TW_L1_SHIFT) & KIRA_TW_LN_MASK);
    if (kira_tw_find_first_ln(tw->l1_bitmap, l1_start, &l1_off)) {
        uint64_t lb = next_l1 + ((uint64_t)l1_off << KIRA_TW_L1_SHIFT);
        if (lb < best) {
            uint32_t slot = (l1_start + l1_off) & KIRA_TW_LN_MASK;
            best = kira_tw_slot_min_expiry(tw, 1U, slot, best);
        }
    }

    /* Level 2: inspect earliest non-empty bucket if its lower bound < best. */
    uint32_t l2_off = 0U;
    uint64_t next_l2 = (now & ~(KIRA_TW_L1_SPAN - 1ULL)) + KIRA_TW_L1_SPAN;
    uint32_t l2_start = (uint32_t)((next_l2 >> KIRA_TW_L2_SHIFT) & KIRA_TW_LN_MASK);
    if (kira_tw_find_first_ln(tw->l2_bitmap, l2_start, &l2_off)) {
        uint64_t lb = next_l2 + ((uint64_t)l2_off << KIRA_TW_L2_SHIFT);
        if (lb < best) {
            uint32_t slot = (l2_start + l2_off) & KIRA_TW_LN_MASK;
            best = kira_tw_slot_min_expiry(tw, 2U, slot, best);
        }
    }

    /* Level 3: inspect earliest non-empty bucket if its lower bound < best. */
    uint32_t l3_off = 0U;
    uint64_t next_l3 = (now & ~(KIRA_TW_L2_SPAN - 1ULL)) + KIRA_TW_L2_SPAN;
    uint32_t l3_start = (uint32_t)((next_l3 >> KIRA_TW_L3_SHIFT) & KIRA_TW_LN_MASK);
    if (kira_tw_find_first_ln(tw->l3_bitmap, l3_start, &l3_off)) {
        uint64_t lb = next_l3 + ((uint64_t)l3_off << KIRA_TW_L3_SHIFT);
        if (lb < best) {
            uint32_t slot = (l3_start + l3_off) & KIRA_TW_LN_MASK;
            best = kira_tw_slot_min_expiry(tw, 3U, slot, best);
        }
    }

    return best;
}

uint64_t kira_tw_now_ms(const kira_tw_wheel_t *tw) {
    return (tw != NULL) ? tw->current_ms : 0ULL;
}

size_t kira_tw_active_count(const kira_tw_wheel_t *tw) {
    return (tw != NULL) ? tw->active_count : 0U;
}

size_t kira_tw_capacity(const kira_tw_wheel_t *tw) {
    (void)tw;
    return KIRA_TW_MAX_TIMERS;
}
