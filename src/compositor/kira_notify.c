#include "kira_notify.h"

#include <string.h>

static void notify_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static bool notify_prio_valid(kira_notify_prio_t prio) {
    return prio == KIRA_NOTIFY_PRIO_LOW ||
           prio == KIRA_NOTIFY_PRIO_NORMAL ||
           prio == KIRA_NOTIFY_PRIO_CRITICAL;
}

static uint32_t notify_alloc_id(kira_notify_center_t *nc) {
    uint32_t id = nc->next_id;
    if (id == KIRA_NOTIFY_INVALID_ID) {
        id = 1U;
    }
    nc->next_id = (id == UINT32_MAX) ? 1U : (id + 1U);
    return id;
}

static kira_notification_t *notify_find_mut(kira_notify_center_t *nc, uint32_t id) {
    if (nc == NULL || id == KIRA_NOTIFY_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        if (nc->items[i].active && nc->items[i].id == id) {
            return &nc->items[i];
        }
    }
    return NULL;
}

/* Returns true if 'a' should be ordered ahead of 'b' (higher prio, then newer seq). */
static bool notify_higher_rank(const kira_notification_t *a,
                               const kira_notification_t *b) {
    if (a->prio != b->prio) {
        return a->prio > b->prio;
    }
    return a->seq > b->seq;
}

/*
 * Selects a slot for a new notification of priority `incoming_prio`.
 * Returns an inactive slot if available; otherwise finds the lowest-priority
 * (preferring read/expired, then oldest) slot whose priority <= incoming_prio.
 * Returns NULL if all slots are occupied by strictly higher-priority items.
 */
static kira_notification_t *notify_select_slot(kira_notify_center_t *nc,
                                               kira_notify_prio_t incoming_prio,
                                               bool *out_evicted) {
    *out_evicted = false;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        if (!nc->items[i].active) {
            return &nc->items[i];
        }
    }

    kira_notification_t *victim = NULL;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        kira_notification_t *cand = &nc->items[i];
        if (cand->prio > incoming_prio) {
            continue;
        }
        if (victim == NULL) {
            victim = cand;
            continue;
        }
        /* Evict lower priority first. */
        if (cand->prio != victim->prio) {
            if (cand->prio < victim->prio) {
                victim = cand;
            }
            continue;
        }
        /* Within same priority, prefer evicting already-read items first. */
        if (cand->unread != victim->unread) {
            if (!cand->unread) {
                victim = cand;
            }
            continue;
        }
        /* Next prefer evicting items whose toast is no longer visible. */
        if (cand->toast_visible != victim->toast_visible) {
            if (!cand->toast_visible) {
                victim = cand;
            }
            continue;
        }
        /* Finally, evict the oldest sequence number. */
        if (cand->seq < victim->seq) {
            victim = cand;
        }
    }

    if (victim != NULL) {
        *out_evicted = true;
    }
    return victim;
}

static size_t notify_collect_sorted(const kira_notify_center_t *nc,
                                    bool toasts_only,
                                    const kira_notification_t **out_list,
                                    size_t max_out) {
    if (nc == NULL || out_list == NULL || max_out == 0U) {
        return 0U;
    }

    const kira_notification_t *tmp[KIRA_NOTIFY_MAX_ITEMS];
    size_t n = 0U;

    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        const kira_notification_t *item = &nc->items[i];
        if (!item->active) {
            continue;
        }
        if (toasts_only && !item->toast_visible) {
            continue;
        }
        /* Insertion sort into tmp[] by priority descending, then seq descending. */
        size_t pos = n;
        while (pos > 0U && notify_higher_rank(item, tmp[pos - 1U])) {
            tmp[pos] = tmp[pos - 1U];
            pos--;
        }
        tmp[pos] = item;
        n++;
    }

    size_t limit = max_out;
    if (toasts_only && nc->max_visible_toasts < limit) {
        limit = nc->max_visible_toasts;
    }
    if (n > limit) {
        n = limit;
    }

    for (size_t i = 0U; i < n; i++) {
        out_list[i] = tmp[i];
    }
    return n;
}

void kira_notify_init(kira_notify_center_t *nc) {
    if (nc == NULL) {
        return;
    }
    memset(nc, 0, sizeof(*nc));
    nc->max_visible_toasts = KIRA_NOTIFY_DEFAULT_TOASTS;
    nc->next_id = 1U;
    nc->next_seq = 1ULL;
}

void kira_notify_set_max_toasts(kira_notify_center_t *nc, size_t max_toasts) {
    if (nc == NULL) {
        return;
    }
    if (max_toasts > KIRA_NOTIFY_MAX_ITEMS) {
        max_toasts = KIRA_NOTIFY_MAX_ITEMS;
    }
    nc->max_visible_toasts = max_toasts;
}

void kira_notify_set_dnd(kira_notify_center_t *nc, bool enabled) {
    if (nc == NULL) {
        return;
    }
    nc->dnd_enabled = enabled;
    if (enabled) {
        for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
            kira_notification_t *item = &nc->items[i];
            if (item->active &&
                item->toast_visible &&
                item->prio != KIRA_NOTIFY_PRIO_CRITICAL) {
                item->toast_visible = false;
                item->suppressed_dnd = true;
            }
        }
    }
}

bool kira_notify_is_dnd(const kira_notify_center_t *nc) {
    return (nc != NULL) && nc->dnd_enabled;
}

uint32_t kira_notify_post(kira_notify_center_t *nc,
                          const char *app,
                          const char *title,
                          const char *body,
                          kira_notify_prio_t prio,
                          uint64_t now_ms,
                          uint64_t ttl_ms) {
    if (nc == NULL || !notify_prio_valid(prio)) {
        return KIRA_NOTIFY_INVALID_ID;
    }

    bool evicted = false;
    kira_notification_t *slot = notify_select_slot(nc, prio, &evicted);
    if (slot == NULL) {
        return KIRA_NOTIFY_INVALID_ID;
    }

    if (evicted) {
        if (slot->unread && nc->unread_count > 0U) {
            nc->unread_count--;
        }
        if (nc->count > 0U) {
            nc->count--;
        }
    }

    memset(slot, 0, sizeof(*slot));
    slot->id = notify_alloc_id(nc);
    notify_copy_str(slot->app, sizeof(slot->app), (app != NULL) ? app : "system");
    notify_copy_str(slot->title, sizeof(slot->title), (title != NULL) ? title : "");
    notify_copy_str(slot->body, sizeof(slot->body), (body != NULL) ? body : "");
    slot->prio = prio;
    slot->created_ms = now_ms;
    slot->ttl_ms = ttl_ms;
    if (ttl_ms == KIRA_NOTIFY_TTL_STICKY_MS) {
        slot->expires_ms = 0ULL;
    } else if (UINT64_MAX - now_ms < ttl_ms) {
        slot->expires_ms = UINT64_MAX;
    } else {
        slot->expires_ms = now_ms + ttl_ms;
    }
    slot->seq = nc->next_seq++;
    slot->active = true;
    slot->unread = true;

    if (nc->dnd_enabled && prio != KIRA_NOTIFY_PRIO_CRITICAL) {
        slot->toast_visible = false;
        slot->suppressed_dnd = true;
    } else {
        slot->toast_visible = true;
        slot->suppressed_dnd = false;
    }

    nc->count++;
    nc->unread_count++;
    if (now_ms > nc->last_tick_ms) {
        nc->last_tick_ms = now_ms;
    }

    return slot->id;
}

size_t kira_notify_tick(kira_notify_center_t *nc, uint64_t now_ms) {
    if (nc == NULL) {
        return 0U;
    }
    nc->last_tick_ms = now_ms;

    size_t expired = 0U;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        kira_notification_t *item = &nc->items[i];
        if (!item->active || !item->toast_visible) {
            continue;
        }
        if (item->ttl_ms == KIRA_NOTIFY_TTL_STICKY_MS) {
            continue;
        }
        if (now_ms >= item->expires_ms) {
            item->toast_visible = false;
            item->toast_expired = true;
            expired++;
        }
    }
    return expired;
}

size_t kira_notify_unread_count(const kira_notify_center_t *nc) {
    if (nc == NULL) {
        return 0U;
    }
    return nc->unread_count;
}

size_t kira_notify_unread_count_by_prio(const kira_notify_center_t *nc,
                                        kira_notify_prio_t prio) {
    if (nc == NULL || !notify_prio_valid(prio)) {
        return 0U;
    }
    size_t total = 0U;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        if (nc->items[i].active &&
            nc->items[i].unread &&
            nc->items[i].prio == prio) {
            total++;
        }
    }
    return total;
}

bool kira_notify_mark_read(kira_notify_center_t *nc, uint32_t id) {
    kira_notification_t *item = notify_find_mut(nc, id);
    if (item == NULL) {
        return false;
    }
    if (item->unread) {
        item->unread = false;
        if (nc->unread_count > 0U) {
            nc->unread_count--;
        }
    }
    item->toast_visible = false;
    return true;
}

size_t kira_notify_mark_all_read(kira_notify_center_t *nc) {
    if (nc == NULL) {
        return 0U;
    }
    size_t changed = 0U;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        kira_notification_t *item = &nc->items[i];
        if (item->active) {
            if (item->unread) {
                item->unread = false;
                changed++;
            }
            item->toast_visible = false;
        }
    }
    nc->unread_count = 0U;
    return changed;
}

bool kira_notify_dismiss_toast(kira_notify_center_t *nc, uint32_t id) {
    kira_notification_t *item = notify_find_mut(nc, id);
    if (item == NULL || !item->toast_visible) {
        return false;
    }
    item->toast_visible = false;
    return true;
}

bool kira_notify_dismiss(kira_notify_center_t *nc, uint32_t id) {
    kira_notification_t *item = notify_find_mut(nc, id);
    if (item == NULL) {
        return false;
    }
    if (item->unread && nc->unread_count > 0U) {
        nc->unread_count--;
    }
    if (nc->count > 0U) {
        nc->count--;
    }
    memset(item, 0, sizeof(*item));
    return true;
}

size_t kira_notify_clear_all(kira_notify_center_t *nc, bool include_critical) {
    if (nc == NULL) {
        return 0U;
    }
    size_t removed = 0U;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        kira_notification_t *item = &nc->items[i];
        if (!item->active) {
            continue;
        }
        if (!include_critical && item->prio == KIRA_NOTIFY_PRIO_CRITICAL) {
            continue;
        }
        if (item->unread && nc->unread_count > 0U) {
            nc->unread_count--;
        }
        if (nc->count > 0U) {
            nc->count--;
        }
        memset(item, 0, sizeof(*item));
        removed++;
    }
    return removed;
}

size_t kira_notify_count(const kira_notify_center_t *nc) {
    if (nc == NULL) {
        return 0U;
    }
    return nc->count;
}

size_t kira_notify_visible_toast_count(const kira_notify_center_t *nc) {
    if (nc == NULL) {
        return 0U;
    }
    size_t total = 0U;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        if (nc->items[i].active && nc->items[i].toast_visible) {
            total++;
        }
    }
    if (total > nc->max_visible_toasts) {
        total = nc->max_visible_toasts;
    }
    return total;
}

const kira_notification_t *kira_notify_get(const kira_notify_center_t *nc, uint32_t id) {
    if (nc == NULL || id == KIRA_NOTIFY_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        if (nc->items[i].active && nc->items[i].id == id) {
            return &nc->items[i];
        }
    }
    return NULL;
}

const kira_notification_t *kira_notify_peek_toast(const kira_notify_center_t *nc) {
    if (nc == NULL || nc->max_visible_toasts == 0U) {
        return NULL;
    }
    const kira_notification_t *best = NULL;
    for (size_t i = 0U; i < KIRA_NOTIFY_MAX_ITEMS; i++) {
        const kira_notification_t *item = &nc->items[i];
        if (!item->active || !item->toast_visible) {
            continue;
        }
        if (best == NULL || notify_higher_rank(item, best)) {
            best = item;
        }
    }
    return best;
}

size_t kira_notify_get_toasts(const kira_notify_center_t *nc,
                              const kira_notification_t **out_list,
                              size_t max_out) {
    return notify_collect_sorted(nc, true, out_list, max_out);
}

size_t kira_notify_get_history(const kira_notify_center_t *nc,
                               const kira_notification_t **out_list,
                               size_t max_out) {
    return notify_collect_sorted(nc, false, out_list, max_out);
}

const char *kira_notify_prio_name(kira_notify_prio_t prio) {
    switch (prio) {
        case KIRA_NOTIFY_PRIO_LOW:
            return "LOW";
        case KIRA_NOTIFY_PRIO_NORMAL:
            return "NORMAL";
        case KIRA_NOTIFY_PRIO_CRITICAL:
            return "CRITICAL";
        default:
            return "UNKNOWN";
    }
}
