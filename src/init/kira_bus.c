#include "kira_bus.h"

#include <string.h>

static bool is_valid_topic_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

static bool validate_topic_or_pattern(const char *str, bool allow_wildcards) {
    if (str == NULL || str[0] == '\0') {
        return false;
    }

    size_t len = 0U;
    size_t seg_len = 0U;
    bool seg_is_wildcard = false;

    for (size_t i = 0U; str[i] != '\0'; i++) {
        char c = str[i];
        len++;
        if (len >= KIRA_BUS_MAX_TOPIC_LEN) {
            return false;
        }

        if (c == '.') {
            if (seg_len == 0U) {
                return false; /* Leading '.' or empty '..' segment */
            }
            seg_len = 0U;
            seg_is_wildcard = false;
        } else if (c == '*') {
            if (!allow_wildcards) {
                return false;
            }
            if (seg_len != 0U) {
                return false; /* Wildcard must occupy the entire segment */
            }
            seg_len = 1U;
            seg_is_wildcard = true;
        } else if (is_valid_topic_char(c)) {
            if (seg_is_wildcard) {
                return false; /* Cannot mix '*' with literal chars in a segment */
            }
            seg_len++;
        } else {
            return false;
        }
    }

    /* Trailing '.' produces an empty final segment */
    return seg_len > 0U;
}

bool kira_bus_topic_valid(const char *topic) {
    return validate_topic_or_pattern(topic, false);
}

bool kira_bus_pattern_valid(const char *pattern) {
    return validate_topic_or_pattern(pattern, true);
}

bool kira_bus_topic_match(const char *pattern, const char *topic) {
    if (!kira_bus_pattern_valid(pattern) || !kira_bus_topic_valid(topic)) {
        return false;
    }

    const char *p = pattern;
    const char *t = topic;

    while (*p != '\0' && *t != '\0') {
        const char *p_end = p;
        while (*p_end != '\0' && *p_end != '.') {
            p_end++;
        }
        size_t p_len = (size_t)(p_end - p);

        const char *t_end = t;
        while (*t_end != '\0' && *t_end != '.') {
            t_end++;
        }
        size_t t_len = (size_t)(t_end - t);

        if (p_len == 1U && p[0] == '*') {
            /* Final '*' segment acts as a prefix wildcard matching >= 1 segments */
            if (*p_end == '\0') {
                return true;
            }
            /* Interior '*' matches exactly this single segment */
        } else {
            if (p_len != t_len || memcmp(p, t, p_len) != 0) {
                return false;
            }
        }

        if (*p_end == '.' && *t_end == '.') {
            p = p_end + 1;
            t = t_end + 1;
        } else if (*p_end == '\0' && *t_end == '\0') {
            return true;
        } else {
            return false;
        }
    }

    return false;
}

static kira_bus_sub_slot_t *find_active_sub(kira_bus_t *bus, kira_bus_sub_id_t sub_id) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        kira_bus_sub_slot_t *slot = &bus->subs[i];
        if (slot->in_use && !slot->pending_remove && slot->id == sub_id) {
            return slot;
        }
    }
    return NULL;
}

static const kira_bus_sub_slot_t *find_active_sub_const(const kira_bus_t *bus,
                                                        kira_bus_sub_id_t sub_id) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        const kira_bus_sub_slot_t *slot = &bus->subs[i];
        if (slot->in_use && !slot->pending_remove && slot->id == sub_id) {
            return slot;
        }
    }
    return NULL;
}

static void sweep_pending_removals(kira_bus_t *bus) {
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        if (bus->subs[i].in_use && bus->subs[i].pending_remove) {
            memset(&bus->subs[i], 0, sizeof(bus->subs[i]));
        }
    }
}

kira_bus_status_t kira_bus_init(kira_bus_t *bus) {
    if (bus == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    memset(bus, 0, sizeof(*bus));
    bus->next_sub_id = 1U;
    bus->next_seq    = 1U;
    return KIRA_BUS_OK;
}

static bool sub_id_in_use(const kira_bus_t *bus, kira_bus_sub_id_t sub_id) {
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        if (bus->subs[i].in_use && bus->subs[i].id == sub_id) {
            return true;
        }
    }
    return false;
}

kira_bus_status_t kira_bus_reset(kira_bus_t *bus) {
    if (bus == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    if (bus->dispatch_depth > 0U) {
        return KIRA_BUS_ERR_RECURSION_LIMIT;
    }
    return kira_bus_init(bus);
}

kira_bus_status_t kira_bus_subscribe_ex(kira_bus_t *bus,
                                        const kira_bus_sub_config_t *cfg,
                                        kira_bus_sub_id_t *out_id) {
    if (bus == NULL || cfg == NULL || out_id == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    if (!kira_bus_pattern_valid(cfg->pattern)) {
        return KIRA_BUS_ERR_INVALID_TOPIC;
    }

    if (cfg->mode != KIRA_BUS_DELIVERY_CALLBACK &&
        cfg->mode != KIRA_BUS_DELIVERY_QUEUE &&
        cfg->mode != KIRA_BUS_DELIVERY_BOTH) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    if ((cfg->mode == KIRA_BUS_DELIVERY_CALLBACK ||
         cfg->mode == KIRA_BUS_DELIVERY_BOTH) &&
        cfg->callback == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    if (cfg->overflow_policy != KIRA_BUS_OVERFLOW_DROP_NEW &&
        cfg->overflow_policy != KIRA_BUS_OVERFLOW_DROP_OLD) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    size_t capacity = cfg->queue_capacity;
    if (cfg->mode == KIRA_BUS_DELIVERY_QUEUE || cfg->mode == KIRA_BUS_DELIVERY_BOTH) {
        if (capacity == 0U) {
            capacity = KIRA_BUS_MAX_QUEUE_DEPTH;
        } else if (capacity > KIRA_BUS_MAX_QUEUE_DEPTH) {
            return KIRA_BUS_ERR_INVALID_ARG;
        }
    } else {
        capacity = 0U;
    }

    kira_bus_sub_slot_t *free_slot = NULL;
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        if (!bus->subs[i].in_use) {
            free_slot = &bus->subs[i];
            break;
        }
    }
    if (free_slot == NULL) {
        return KIRA_BUS_ERR_FULL;
    }

    kira_bus_sub_id_t assigned_id = KIRA_BUS_INVALID_SUB_ID;
    kira_bus_sub_id_t candidate   = bus->next_sub_id;
    for (size_t attempts = 0U; attempts < KIRA_BUS_MAX_SUBSCRIBERS + 2U; attempts++) {
        if (candidate != KIRA_BUS_INVALID_SUB_ID && !sub_id_in_use(bus, candidate)) {
            assigned_id = candidate;
            break;
        }
        candidate++;
    }
    if (assigned_id == KIRA_BUS_INVALID_SUB_ID) {
        return KIRA_BUS_ERR_FULL;
    }

    bus->next_sub_id = assigned_id + 1U;
    if (bus->next_sub_id == KIRA_BUS_INVALID_SUB_ID) {
        bus->next_sub_id = 1U;
    }

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->in_use          = true;
    free_slot->pending_remove  = false;
    free_slot->id              = assigned_id;

    size_t pat_len = strlen(cfg->pattern);
    memcpy(free_slot->pattern, cfg->pattern, pat_len + 1U);
    free_slot->mode            = cfg->mode;
    free_slot->callback        = cfg->callback;
    free_slot->user_data       = cfg->user_data;
    free_slot->overflow_policy = cfg->overflow_policy;
    free_slot->queue_capacity  = capacity;

    bus->stats.active_subscribers++;
    bus->stats.total_subscriptions++;
    if (bus->stats.active_subscribers > bus->stats.peak_subscribers) {
        bus->stats.peak_subscribers = bus->stats.active_subscribers;
    }

    *out_id = free_slot->id;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_subscribe_callback(kira_bus_t *bus,
                                              const char *pattern,
                                              kira_bus_callback_t callback,
                                              void *user_data,
                                              kira_bus_sub_id_t *out_id) {
    kira_bus_sub_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pattern         = pattern;
    cfg.mode            = KIRA_BUS_DELIVERY_CALLBACK;
    cfg.callback        = callback;
    cfg.user_data       = user_data;
    cfg.queue_capacity  = 0U;
    cfg.overflow_policy = KIRA_BUS_OVERFLOW_DROP_NEW;
    return kira_bus_subscribe_ex(bus, &cfg, out_id);
}

kira_bus_status_t kira_bus_subscribe_queue(kira_bus_t *bus,
                                           const char *pattern,
                                           size_t queue_capacity,
                                           kira_bus_overflow_policy_t policy,
                                           kira_bus_sub_id_t *out_id) {
    kira_bus_sub_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pattern         = pattern;
    cfg.mode            = KIRA_BUS_DELIVERY_QUEUE;
    cfg.callback        = NULL;
    cfg.user_data       = NULL;
    cfg.queue_capacity  = queue_capacity;
    cfg.overflow_policy = policy;
    return kira_bus_subscribe_ex(bus, &cfg, out_id);
}

kira_bus_status_t kira_bus_unsubscribe(kira_bus_t *bus, kira_bus_sub_id_t sub_id) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    kira_bus_sub_slot_t *slot = find_active_sub(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }

    if (bus->stats.active_subscribers > 0U) {
        bus->stats.active_subscribers--;
    }
    bus->stats.total_unsubscriptions++;

    if (bus->dispatch_depth > 0U) {
        slot->pending_remove = true;
    } else {
        memset(slot, 0, sizeof(*slot));
    }

    return KIRA_BUS_OK;
}

static void enqueue_message(kira_bus_t *bus,
                            kira_bus_sub_slot_t *slot,
                            const kira_bus_message_t *msg) {
    if (slot->queue_count >= slot->queue_capacity) {
        if (slot->overflow_policy == KIRA_BUS_OVERFLOW_DROP_NEW) {
            slot->dropped_count++;
            bus->stats.dropped_count++;
            return;
        }
        /* KIRA_BUS_OVERFLOW_DROP_OLD: evict oldest entry */
        slot->queue_head = (slot->queue_head + 1U) % slot->queue_capacity;
        slot->queue_count--;
        slot->dropped_count++;
        bus->stats.dropped_count++;
    }

    slot->queue[slot->queue_tail] = *msg;
    slot->queue_tail = (slot->queue_tail + 1U) % slot->queue_capacity;
    slot->queue_count++;
    if (slot->queue_count > slot->peak_queue_depth) {
        slot->peak_queue_depth = slot->queue_count;
    }

    slot->delivered_count++;
    bus->stats.delivered_count++;
    bus->stats.queued_delivered_count++;
}

kira_bus_status_t kira_bus_publish_ex(kira_bus_t *bus,
                                      const char *topic,
                                      const void *payload,
                                      size_t payload_len,
                                      uint32_t sender_id,
                                      uint32_t flags,
                                      uint64_t timestamp_us,
                                      uint64_t *out_seq) {
    if (bus == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    if (!kira_bus_topic_valid(topic)) {
        return KIRA_BUS_ERR_INVALID_TOPIC;
    }
    if (payload_len > KIRA_BUS_MAX_PAYLOAD_LEN) {
        return KIRA_BUS_ERR_PAYLOAD_TOO_LARGE;
    }
    if (payload_len > 0U && payload == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    if (bus->dispatch_depth >= KIRA_BUS_MAX_DISPATCH_DEPTH) {
        bus->stats.dropped_count++;
        return KIRA_BUS_ERR_RECURSION_LIMIT;
    }

    kira_bus_message_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.seq          = bus->next_seq++;
    msg.timestamp_us = timestamp_us;
    msg.sender_id    = sender_id;
    msg.flags        = flags;

    size_t topic_len = strlen(topic);
    memcpy(msg.topic, topic, topic_len + 1U);
    if (payload_len > 0U) {
        memcpy(msg.payload, payload, payload_len);
    }
    msg.payload_len = payload_len;

    bus->stats.published_count++;
    if (out_seq != NULL) {
        *out_seq = msg.seq;
    }

    /* Snapshot currently active subscriber IDs so subscriptions added
     * mid-dispatch do not receive the in-flight message. */
    kira_bus_sub_id_t snapshot_ids[KIRA_BUS_MAX_SUBSCRIBERS];
    size_t snapshot_count = 0U;
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        if (bus->subs[i].in_use && !bus->subs[i].pending_remove) {
            snapshot_ids[snapshot_count++] = bus->subs[i].id;
        }
    }

    bus->dispatch_depth++;
    size_t matched = 0U;

    for (size_t i = 0U; i < snapshot_count; i++) {
        kira_bus_sub_slot_t *slot = find_active_sub(bus, snapshot_ids[i]);
        if (slot == NULL) {
            continue; /* Unsubscribed by an earlier callback in this dispatch */
        }
        if (!kira_bus_topic_match(slot->pattern, msg.topic)) {
            continue;
        }

        matched++;

        if (slot->mode == KIRA_BUS_DELIVERY_QUEUE ||
            slot->mode == KIRA_BUS_DELIVERY_BOTH) {
            enqueue_message(bus, slot, &msg);
        }

        if (slot->mode == KIRA_BUS_DELIVERY_CALLBACK ||
            slot->mode == KIRA_BUS_DELIVERY_BOTH) {
            kira_bus_callback_t cb = slot->callback;
            void *ud               = slot->user_data;
            slot->delivered_count++;
            bus->stats.delivered_count++;
            bus->stats.callback_delivered_count++;
            cb(&msg, ud);
        }
    }

    bus->dispatch_depth--;
    if (bus->dispatch_depth == 0U) {
        sweep_pending_removals(bus);
    }

    if (matched == 0U) {
        bus->stats.unmatched_count++;
    }

    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_publish(kira_bus_t *bus,
                                   const char *topic,
                                   const void *payload,
                                   size_t payload_len) {
    return kira_bus_publish_ex(bus, topic, payload, payload_len, 0U, 0U, 0ULL, NULL);
}

kira_bus_status_t kira_bus_poll(kira_bus_t *bus,
                                kira_bus_sub_id_t sub_id,
                                kira_bus_message_t *out_msg) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID || out_msg == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    kira_bus_sub_slot_t *slot = find_active_sub(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }
    if (slot->mode == KIRA_BUS_DELIVERY_CALLBACK || slot->queue_capacity == 0U) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    if (slot->queue_count == 0U) {
        return KIRA_BUS_ERR_EMPTY;
    }

    *out_msg         = slot->queue[slot->queue_head];
    slot->queue_head = (slot->queue_head + 1U) % slot->queue_capacity;
    slot->queue_count--;
    slot->polled_count++;
    bus->stats.polled_count++;

    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_poll_batch(kira_bus_t *bus,
                                      kira_bus_sub_id_t sub_id,
                                      kira_bus_message_t *out_msgs,
                                      size_t max_msgs,
                                      size_t *out_count) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID ||
        out_msgs == NULL || max_msgs == 0U || out_count == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    kira_bus_sub_slot_t *slot = find_active_sub(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }
    if (slot->mode == KIRA_BUS_DELIVERY_CALLBACK || slot->queue_capacity == 0U) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    size_t count = 0U;
    while (count < max_msgs && slot->queue_count > 0U) {
        out_msgs[count]  = slot->queue[slot->queue_head];
        slot->queue_head = (slot->queue_head + 1U) % slot->queue_capacity;
        slot->queue_count--;
        slot->polled_count++;
        bus->stats.polled_count++;
        count++;
    }

    *out_count = count;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_pending_count(const kira_bus_t *bus,
                                         kira_bus_sub_id_t sub_id,
                                         size_t *out_count) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID || out_count == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    const kira_bus_sub_slot_t *slot = find_active_sub_const(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }

    *out_count = slot->queue_count;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_drain_queue(kira_bus_t *bus, kira_bus_sub_id_t sub_id) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    kira_bus_sub_slot_t *slot = find_active_sub(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }

    slot->queue_head  = 0U;
    slot->queue_tail  = 0U;
    slot->queue_count = 0U;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_get_stats(const kira_bus_t *bus,
                                     kira_bus_stats_t *out_stats) {
    if (bus == NULL || out_stats == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }
    *out_stats = bus->stats;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_get_sub_stats(const kira_bus_t *bus,
                                         kira_bus_sub_id_t sub_id,
                                         kira_bus_sub_stats_t *out_stats) {
    if (bus == NULL || sub_id == KIRA_BUS_INVALID_SUB_ID || out_stats == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    const kira_bus_sub_slot_t *slot = find_active_sub_const(bus, sub_id);
    if (slot == NULL) {
        return KIRA_BUS_ERR_NOT_FOUND;
    }

    out_stats->id               = slot->id;
    out_stats->mode             = slot->mode;
    out_stats->delivered_count  = slot->delivered_count;
    out_stats->dropped_count    = slot->dropped_count;
    out_stats->polled_count     = slot->polled_count;
    out_stats->queued_count     = slot->queue_count;
    out_stats->queue_capacity   = slot->queue_capacity;
    out_stats->peak_queue_depth = slot->peak_queue_depth;
    return KIRA_BUS_OK;
}

kira_bus_status_t kira_bus_reset_stats(kira_bus_t *bus) {
    if (bus == NULL) {
        return KIRA_BUS_ERR_INVALID_ARG;
    }

    uint32_t active = bus->stats.active_subscribers;
    memset(&bus->stats, 0, sizeof(bus->stats));
    bus->stats.active_subscribers = active;
    bus->stats.peak_subscribers   = active;

    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        if (bus->subs[i].in_use) {
            bus->subs[i].delivered_count  = 0U;
            bus->subs[i].dropped_count    = 0U;
            bus->subs[i].polled_count     = 0U;
            bus->subs[i].peak_queue_depth = bus->subs[i].queue_count;
        }
    }

    return KIRA_BUS_OK;
}

const char *kira_bus_status_str(kira_bus_status_t status) {
    switch (status) {
        case KIRA_BUS_OK:                    return "OK";
        case KIRA_BUS_ERR_INVALID_ARG:       return "INVALID_ARG";
        case KIRA_BUS_ERR_INVALID_TOPIC:     return "INVALID_TOPIC";
        case KIRA_BUS_ERR_PAYLOAD_TOO_LARGE: return "PAYLOAD_TOO_LARGE";
        case KIRA_BUS_ERR_FULL:              return "FULL";
        case KIRA_BUS_ERR_NOT_FOUND:         return "NOT_FOUND";
        case KIRA_BUS_ERR_EMPTY:             return "EMPTY";
        case KIRA_BUS_ERR_RECURSION_LIMIT:   return "RECURSION_LIMIT";
        default:                             return "UNKNOWN";
    }
}
