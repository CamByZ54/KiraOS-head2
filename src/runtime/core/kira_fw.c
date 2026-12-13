#include "kira_fw.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* FNV-1a 32-bit hash for fast app_id slot comparison. */
static uint32_t fw_hash_str(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint32_t)(*p);
        h *= 16777619u;
    }
    return h;
}

static bool fw_is_global_id(const char *app_id) {
    return app_id != NULL && app_id[0] == '*' && app_id[1] == '\0';
}

static bool fw_valid_app_id(const char *app_id) {
    if (app_id == NULL || app_id[0] == '\0') {
        return false;
    }
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)app_id; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return false;
        }
        len++;
        if (len >= KIRA_FW_APP_ID_LEN) {
            return false;
        }
    }
    return len > 0;
}

static bool fw_valid_default_action(kira_fw_action_t action) {
    return action == KIRA_FW_ACTION_ALLOW || action == KIRA_FW_ACTION_DENY;
}

static bool fw_valid_rule_spec(const kira_fw_rule_spec_t *spec) {
    if (spec == NULL) {
        return false;
    }
    if (spec->direction != KIRA_FW_DIR_ANY &&
        spec->direction != KIRA_FW_DIR_IN &&
        spec->direction != KIRA_FW_DIR_OUT) {
        return false;
    }
    if (spec->proto != KIRA_FW_PROTO_ANY &&
        spec->proto != KIRA_FW_PROTO_TCP &&
        spec->proto != KIRA_FW_PROTO_UDP) {
        return false;
    }
    if (spec->action != KIRA_FW_ACTION_DENY &&
        spec->action != KIRA_FW_ACTION_ALLOW &&
        spec->action != KIRA_FW_ACTION_LOG) {
        return false;
    }
    if (spec->cidr.prefix_len > 32) {
        return false;
    }
    if (!(spec->port_min == 0 && spec->port_max == 0) &&
        spec->port_min > spec->port_max) {
        return false;
    }
    return true;
}

uint32_t kira_fw_cidr_mask(uint8_t prefix_len) {
    if (prefix_len == 0) {
        return 0u;
    }
    if (prefix_len >= 32) {
        return 0xFFFFFFFFu;
    }
    return 0xFFFFFFFFu << (32u - prefix_len);
}

static int parse_ipv4_span(const char *str, size_t len, uint32_t *out_ip) {
    if (str == NULL || out_ip == NULL || len == 0) {
        return -1;
    }

    uint32_t octets[4] = {0, 0, 0, 0};
    size_t pos = 0;

    for (int part = 0; part < 4; part++) {
        if (pos >= len) {
            return -1;
        }
        char first = str[pos];
        if (first < '0' || first > '9') {
            return -1;
        }
        uint32_t val = 0;
        size_t digits = 0;
        while (pos < len && str[pos] >= '0' && str[pos] <= '9') {
            if (digits == 1 && first == '0') {
                /* Reject leading zeros such as "01" or "00". */
                return -1;
            }
            val = val * 10u + (uint32_t)(str[pos] - '0');
            if (val > 255u) {
                return -1;
            }
            digits++;
            pos++;
        }
        if (digits == 0) {
            return -1;
        }
        octets[part] = val;

        if (part < 3) {
            if (pos >= len || str[pos] != '.') {
                return -1;
            }
            pos++;
        }
    }

    if (pos != len) {
        return -1;
    }

    *out_ip = (octets[0] << 24) |
              (octets[1] << 16) |
              (octets[2] << 8)  |
              octets[3];
    return 0;
}

int kira_fw_parse_ipv4(const char *str, uint32_t *out_ip) {
    if (str == NULL || out_ip == NULL) {
        return -1;
    }
    return parse_ipv4_span(str, strlen(str), out_ip);
}

int kira_fw_format_ipv4(uint32_t ip, char *buf, size_t cap) {
    if (buf == NULL || cap == 0) {
        return -1;
    }
    int n = snprintf(buf, cap, "%u.%u.%u.%u",
                     (unsigned)((ip >> 24) & 0xFFu),
                     (unsigned)((ip >> 16) & 0xFFu),
                     (unsigned)((ip >> 8) & 0xFFu),
                     (unsigned)(ip & 0xFFu));
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

int kira_fw_parse_cidr(const char *str, kira_fw_cidr_t *out_cidr) {
    if (str == NULL || out_cidr == NULL) {
        return -1;
    }

    const char *slash = strchr(str, '/');
    uint32_t ip = 0;
    uint8_t prefix_len = 32;

    if (slash == NULL) {
        if (parse_ipv4_span(str, strlen(str), &ip) != 0) {
            return -1;
        }
    } else {
        size_t ip_len = (size_t)(slash - str);
        if (parse_ipv4_span(str, ip_len, &ip) != 0) {
            return -1;
        }
        const char *p = slash + 1;
        if (*p == '\0') {
            return -1;
        }
        char first = *p;
        uint32_t plen = 0;
        size_t digits = 0;
        while (*p != '\0') {
            if (*p < '0' || *p > '9') {
                return -1;
            }
            if (digits == 1 && first == '0') {
                return -1;
            }
            plen = plen * 10u + (uint32_t)(*p - '0');
            if (plen > 32u) {
                return -1;
            }
            digits++;
            p++;
        }
        if (digits == 0) {
            return -1;
        }
        prefix_len = (uint8_t)plen;
    }

    uint32_t mask = kira_fw_cidr_mask(prefix_len);
    out_cidr->prefix_len = prefix_len;
    out_cidr->mask = mask;
    out_cidr->network = ip & mask;
    return 0;
}

int kira_fw_format_cidr(const kira_fw_cidr_t *cidr, char *buf, size_t cap) {
    if (cidr == NULL || buf == NULL || cap == 0 || cidr->prefix_len > 32) {
        return -1;
    }
    uint32_t net = cidr->network & kira_fw_cidr_mask(cidr->prefix_len);
    int n = snprintf(buf, cap, "%u.%u.%u.%u/%u",
                     (unsigned)((net >> 24) & 0xFFu),
                     (unsigned)((net >> 16) & 0xFFu),
                     (unsigned)((net >> 8) & 0xFFu),
                     (unsigned)(net & 0xFFu),
                     (unsigned)cidr->prefix_len);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

bool kira_fw_cidr_contains(const kira_fw_cidr_t *cidr, uint32_t ip) {
    if (cidr == NULL || cidr->prefix_len > 32) {
        return false;
    }
    uint32_t mask = kira_fw_cidr_mask(cidr->prefix_len);
    uint32_t net = cidr->network & mask;
    return (ip & mask) == net;
}

static kira_fw_app_policy_t *fw_find_app_mut(kira_fw_engine_t *eng,
                                             const char *app_id) {
    if (eng == NULL || !fw_valid_app_id(app_id) || fw_is_global_id(app_id)) {
        return NULL;
    }
    uint32_t h = fw_hash_str(app_id);
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        kira_fw_app_policy_t *slot = &eng->apps[i];
        if (slot->in_use && slot->app_hash == h &&
            strcmp(slot->app_id, app_id) == 0) {
            return slot;
        }
    }
    return NULL;
}

static const kira_fw_app_policy_t *fw_find_app_const(const kira_fw_engine_t *eng,
                                                     const char *app_id) {
    if (eng == NULL || !fw_valid_app_id(app_id) || fw_is_global_id(app_id)) {
        return NULL;
    }
    uint32_t h = fw_hash_str(app_id);
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        const kira_fw_app_policy_t *slot = &eng->apps[i];
        if (slot->in_use && slot->app_hash == h &&
            strcmp(slot->app_id, app_id) == 0) {
            return slot;
        }
    }
    return NULL;
}

int kira_fw_engine_init(kira_fw_engine_t *eng) {
    if (eng == NULL) {
        return -1;
    }
    memset(eng, 0, sizeof(*eng));
    eng->default_action = KIRA_FW_ACTION_DENY;
    eng->next_rule_id = 1;
    return 0;
}

int kira_fw_set_default_action(kira_fw_engine_t *eng, kira_fw_action_t action) {
    if (eng == NULL || !fw_valid_default_action(action)) {
        return -1;
    }
    eng->default_action = action;
    return 0;
}

void kira_fw_set_log_callback(kira_fw_engine_t *eng,
                              kira_fw_log_cb_t cb,
                              void *user_data) {
    if (eng == NULL) {
        return;
    }
    eng->log_cb = cb;
    eng->log_cb_user = user_data;
}

int kira_fw_register_app(kira_fw_engine_t *eng,
                         const char *app_id,
                         kira_fw_action_t default_action) {
    if (eng == NULL || !fw_valid_app_id(app_id) || fw_is_global_id(app_id) ||
        !fw_valid_default_action(default_action)) {
        return -1;
    }
    if (fw_find_app_mut(eng, app_id) != NULL) {
        return -1;
    }
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        if (!eng->apps[i].in_use) {
            kira_fw_app_policy_t *slot = &eng->apps[i];
            memset(slot, 0, sizeof(*slot));
            slot->in_use = true;
            slot->app_hash = fw_hash_str(app_id);
            snprintf(slot->app_id, sizeof(slot->app_id), "%s", app_id);
            slot->default_action = default_action;
            eng->app_count++;
            return 0;
        }
    }
    return -1;
}

int kira_fw_unregister_app(kira_fw_engine_t *eng, const char *app_id) {
    kira_fw_app_policy_t *slot = fw_find_app_mut(eng, app_id);
    if (slot == NULL) {
        return -1;
    }
    memset(slot, 0, sizeof(*slot));
    if (eng->app_count > 0) {
        eng->app_count--;
    }
    return 0;
}

int kira_fw_set_app_default_action(kira_fw_engine_t *eng,
                                   const char *app_id,
                                   kira_fw_action_t default_action) {
    if (!fw_valid_default_action(default_action)) {
        return -1;
    }
    kira_fw_app_policy_t *slot = fw_find_app_mut(eng, app_id);
    if (slot == NULL) {
        return -1;
    }
    slot->default_action = default_action;
    return 0;
}

static int fw_get_rule_array_mut(kira_fw_engine_t *eng,
                                 const char *app_id,
                                 bool auto_register,
                                 kira_fw_rule_t **out_rules,
                                 size_t **out_count) {
    if (eng == NULL || !fw_valid_app_id(app_id)) {
        return -1;
    }
    if (fw_is_global_id(app_id)) {
        *out_rules = eng->global_rules;
        *out_count = &eng->global_rule_count;
        return 0;
    }
    kira_fw_app_policy_t *slot = fw_find_app_mut(eng, app_id);
    if (slot == NULL) {
        if (!auto_register) {
            return -1;
        }
        if (kira_fw_register_app(eng, app_id, eng->default_action) != 0) {
            return -1;
        }
        slot = fw_find_app_mut(eng, app_id);
        if (slot == NULL) {
            return -1;
        }
    }
    *out_rules = slot->rules;
    *out_count = &slot->rule_count;
    return 0;
}

static int fw_get_rule_array_const(const kira_fw_engine_t *eng,
                                   const char *app_id,
                                   const kira_fw_rule_t **out_rules,
                                   size_t *out_count) {
    if (eng == NULL || !fw_valid_app_id(app_id)) {
        return -1;
    }
    if (fw_is_global_id(app_id)) {
        *out_rules = eng->global_rules;
        *out_count = eng->global_rule_count;
        return 0;
    }
    const kira_fw_app_policy_t *slot = fw_find_app_const(eng, app_id);
    if (slot == NULL) {
        return -1;
    }
    *out_rules = slot->rules;
    *out_count = slot->rule_count;
    return 0;
}

int kira_fw_insert_rule(kira_fw_engine_t *eng,
                        const char *app_id,
                        size_t index,
                        const kira_fw_rule_spec_t *spec,
                        uint32_t *out_rule_id) {
    if (!fw_valid_rule_spec(spec)) {
        return -1;
    }

    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, true, &rules, &count) != 0) {
        return -1;
    }
    if (*count >= KIRA_FW_MAX_RULES_PER_APP || index > *count) {
        return -1;
    }

    if (index < *count) {
        memmove(&rules[index + 1], &rules[index],
                (*count - index) * sizeof(kira_fw_rule_t));
    }

    kira_fw_rule_t *r = &rules[index];
    memset(r, 0, sizeof(*r));
    r->id = eng->next_rule_id++;
    if (eng->next_rule_id == 0) {
        eng->next_rule_id = 1;
    }
    r->enabled = spec->enabled;
    r->direction = spec->direction;
    r->proto = spec->proto;
    r->cidr.prefix_len = spec->cidr.prefix_len;
    r->cidr.mask = kira_fw_cidr_mask(spec->cidr.prefix_len);
    r->cidr.network = spec->cidr.network & r->cidr.mask;
    r->port_min = spec->port_min;
    r->port_max = spec->port_max;
    r->action = spec->action;
    if (spec->comment != NULL) {
        snprintf(r->comment, sizeof(r->comment), "%s", spec->comment);
    }

    (*count)++;
    if (out_rule_id != NULL) {
        *out_rule_id = r->id;
    }
    return 0;
}

int kira_fw_add_rule(kira_fw_engine_t *eng,
                     const char *app_id,
                     const kira_fw_rule_spec_t *spec,
                     uint32_t *out_rule_id) {
    if (!fw_valid_rule_spec(spec)) {
        return -1;
    }
    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, true, &rules, &count) != 0) {
        return -1;
    }
    return kira_fw_insert_rule(eng, app_id, *count, spec, out_rule_id);
}

int kira_fw_remove_rule(kira_fw_engine_t *eng,
                        const char *app_id,
                        uint32_t rule_id) {
    if (rule_id == 0) {
        return -1;
    }
    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, false, &rules, &count) != 0) {
        return -1;
    }
    for (size_t i = 0; i < *count; i++) {
        if (rules[i].id == rule_id) {
            if (i + 1 < *count) {
                memmove(&rules[i], &rules[i + 1],
                        (*count - i - 1) * sizeof(kira_fw_rule_t));
            }
            (*count)--;
            memset(&rules[*count], 0, sizeof(kira_fw_rule_t));
            return 0;
        }
    }
    return -1;
}

int kira_fw_set_rule_enabled(kira_fw_engine_t *eng,
                             const char *app_id,
                             uint32_t rule_id,
                             bool enabled) {
    if (rule_id == 0) {
        return -1;
    }
    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, false, &rules, &count) != 0) {
        return -1;
    }
    for (size_t i = 0; i < *count; i++) {
        if (rules[i].id == rule_id) {
            rules[i].enabled = enabled;
            return 0;
        }
    }
    return -1;
}

int kira_fw_move_rule(kira_fw_engine_t *eng,
                      const char *app_id,
                      uint32_t rule_id,
                      size_t new_index) {
    if (rule_id == 0) {
        return -1;
    }
    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, false, &rules, &count) != 0) {
        return -1;
    }
    if (new_index >= *count) {
        return -1;
    }
    size_t old_index = *count;
    for (size_t i = 0; i < *count; i++) {
        if (rules[i].id == rule_id) {
            old_index = i;
            break;
        }
    }
    if (old_index == *count) {
        return -1;
    }
    if (old_index == new_index) {
        return 0;
    }

    kira_fw_rule_t tmp = rules[old_index];
    if (old_index < new_index) {
        memmove(&rules[old_index], &rules[old_index + 1],
                (new_index - old_index) * sizeof(kira_fw_rule_t));
    } else {
        memmove(&rules[new_index + 1], &rules[new_index],
                (old_index - new_index) * sizeof(kira_fw_rule_t));
    }
    rules[new_index] = tmp;
    return 0;
}

int kira_fw_flush_app_rules(kira_fw_engine_t *eng, const char *app_id) {
    kira_fw_rule_t *rules = NULL;
    size_t *count = NULL;
    if (fw_get_rule_array_mut(eng, app_id, false, &rules, &count) != 0) {
        return -1;
    }
    memset(rules, 0, KIRA_FW_MAX_RULES_PER_APP * sizeof(kira_fw_rule_t));
    *count = 0;
    return 0;
}

const kira_fw_rule_t *kira_fw_get_rule(const kira_fw_engine_t *eng,
                                       const char *app_id,
                                       uint32_t rule_id) {
    if (rule_id == 0) {
        return NULL;
    }
    const kira_fw_rule_t *rules = NULL;
    size_t count = 0;
    if (fw_get_rule_array_const(eng, app_id, &rules, &count) != 0) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        if (rules[i].id == rule_id) {
            return &rules[i];
        }
    }
    return NULL;
}

static inline bool fw_rule_matches(const kira_fw_rule_t *r,
                                   const kira_fw_packet_t *pkt) {
    if (!r->enabled) {
        return false;
    }
    if (r->direction != KIRA_FW_DIR_ANY && r->direction != pkt->direction) {
        return false;
    }
    if (r->proto != KIRA_FW_PROTO_ANY && r->proto != pkt->proto) {
        return false;
    }
    if (!kira_fw_cidr_contains(&r->cidr, pkt->remote_ip)) {
        return false;
    }
    if (!(r->port_min == 0 && r->port_max == 0)) {
        if (pkt->remote_port < r->port_min || pkt->remote_port > r->port_max) {
            return false;
        }
    }
    return true;
}

static void fw_append_log(kira_fw_engine_t *eng,
                          const kira_fw_packet_t *pkt,
                          const kira_fw_rule_t *r) {
    size_t slot_idx;
    if (eng->log_count < KIRA_FW_LOG_CAP) {
        slot_idx = (eng->log_head + eng->log_count) % KIRA_FW_LOG_CAP;
        eng->log_count++;
    } else {
        slot_idx = eng->log_head;
        eng->log_head = (eng->log_head + 1) % KIRA_FW_LOG_CAP;
    }

    kira_fw_log_entry_t *e = &eng->logs[slot_idx];
    memset(e, 0, sizeof(*e));
    e->seq = ++eng->log_seq;
    snprintf(e->app_id, sizeof(e->app_id), "%s", pkt->app_id);
    e->rule_id = r->id;
    e->direction = pkt->direction;
    e->proto = pkt->proto;
    e->remote_ip = pkt->remote_ip;
    e->remote_port = pkt->remote_port;
    e->payload_bytes = pkt->payload_bytes;
    e->action = r->action;

    if (eng->log_cb != NULL) {
        eng->log_cb(e, eng->log_cb_user);
    }
}

static bool fw_eval_rule_list(kira_fw_engine_t *eng,
                              kira_fw_rule_t *rules,
                              size_t count,
                              bool is_global,
                              const kira_fw_packet_t *pkt,
                              kira_fw_verdict_t *verdict) {
    for (size_t i = 0; i < count; i++) {
        kira_fw_rule_t *r = &rules[i];
        if (!fw_rule_matches(r, pkt)) {
            continue;
        }
        r->hit_count++;
        r->byte_count += pkt->payload_bytes;

        if (r->action == KIRA_FW_ACTION_LOG) {
            verdict->logged = true;
            verdict->log_rule_id = r->id;
            fw_append_log(eng, pkt, r);
            continue;
        }

        verdict->action = r->action;
        verdict->is_default_policy = false;
        verdict->matched_global = is_global;
        verdict->matched_rule_id = r->id;
        return true;
    }
    return false;
}

static void fw_record_stats(kira_fw_stats_t *st,
                            const kira_fw_verdict_t *verdict,
                            uint32_t payload_bytes) {
    st->total_evals++;
    st->total_bytes += payload_bytes;
    if (verdict->logged) {
        st->logged_packets++;
    }
    if (verdict->action == KIRA_FW_ACTION_ALLOW) {
        st->allowed_packets++;
        if (verdict->is_default_policy) {
            st->default_allowed_packets++;
        }
    } else {
        st->denied_packets++;
        if (verdict->is_default_policy) {
            st->default_denied_packets++;
        }
    }
}

int kira_fw_evaluate(kira_fw_engine_t *eng,
                     const kira_fw_packet_t *pkt,
                     kira_fw_verdict_t *out_verdict) {
    if (eng == NULL || pkt == NULL || out_verdict == NULL) {
        return -1;
    }
    if (!fw_valid_app_id(pkt->app_id) || fw_is_global_id(pkt->app_id)) {
        return -1;
    }
    if (pkt->direction != KIRA_FW_DIR_IN && pkt->direction != KIRA_FW_DIR_OUT) {
        return -1;
    }
    if (pkt->proto != KIRA_FW_PROTO_TCP && pkt->proto != KIRA_FW_PROTO_UDP) {
        return -1;
    }

    kira_fw_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = eng->default_action;
    v.is_default_policy = true;

    kira_fw_app_policy_t *app = fw_find_app_mut(eng, pkt->app_id);
    bool decided = false;

    if (app != NULL) {
        v.action = app->default_action;
        decided = fw_eval_rule_list(eng, app->rules, app->rule_count,
                                    false, pkt, &v);
    }

    if (!decided && eng->global_rule_count > 0) {
        decided = fw_eval_rule_list(eng, eng->global_rules,
                                    eng->global_rule_count,
                                    true, pkt, &v);
    }

    if (app != NULL) {
        fw_record_stats(&app->stats, &v, pkt->payload_bytes);
    }
    fw_record_stats(&eng->global_stats, &v, pkt->payload_bytes);

    *out_verdict = v;
    return 0;
}

void kira_fw_reset_counters(kira_fw_engine_t *eng) {
    if (eng == NULL) {
        return;
    }
    memset(&eng->global_stats, 0, sizeof(eng->global_stats));
    for (size_t i = 0; i < eng->global_rule_count; i++) {
        eng->global_rules[i].hit_count = 0;
        eng->global_rules[i].byte_count = 0;
    }
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        if (!eng->apps[i].in_use) {
            continue;
        }
        memset(&eng->apps[i].stats, 0, sizeof(eng->apps[i].stats));
        for (size_t j = 0; j < eng->apps[i].rule_count; j++) {
            eng->apps[i].rules[j].hit_count = 0;
            eng->apps[i].rules[j].byte_count = 0;
        }
    }
}

int kira_fw_get_app_stats(const kira_fw_engine_t *eng,
                          const char *app_id,
                          kira_fw_stats_t *out_stats) {
    if (out_stats == NULL) {
        return -1;
    }
    const kira_fw_app_policy_t *app = fw_find_app_const(eng, app_id);
    if (app == NULL) {
        return -1;
    }
    *out_stats = app->stats;
    return 0;
}

int kira_fw_get_global_stats(const kira_fw_engine_t *eng,
                             kira_fw_stats_t *out_stats) {
    if (eng == NULL || out_stats == NULL) {
        return -1;
    }
    *out_stats = eng->global_stats;
    return 0;
}

size_t kira_fw_log_count(const kira_fw_engine_t *eng) {
    if (eng == NULL) {
        return 0;
    }
    return eng->log_count;
}

int kira_fw_log_get(const kira_fw_engine_t *eng,
                    size_t index,
                    kira_fw_log_entry_t *out_entry) {
    if (eng == NULL || out_entry == NULL || index >= eng->log_count) {
        return -1;
    }
    size_t slot = (eng->log_head + index) % KIRA_FW_LOG_CAP;
    *out_entry = eng->logs[slot];
    return 0;
}

void kira_fw_log_clear(kira_fw_engine_t *eng) {
    if (eng == NULL) {
        return;
    }
    eng->log_head = 0;
    eng->log_count = 0;
}

const char *kira_fw_dir_name(kira_fw_dir_t dir) {
    switch (dir) {
    case KIRA_FW_DIR_ANY: return "ANY";
    case KIRA_FW_DIR_IN:  return "IN";
    case KIRA_FW_DIR_OUT: return "OUT";
    default:              return "UNKNOWN";
    }
}

const char *kira_fw_proto_name(kira_fw_proto_t proto) {
    switch (proto) {
    case KIRA_FW_PROTO_ANY: return "ANY";
    case KIRA_FW_PROTO_TCP: return "TCP";
    case KIRA_FW_PROTO_UDP: return "UDP";
    default:                return "UNKNOWN";
    }
}

const char *kira_fw_action_name(kira_fw_action_t action) {
    switch (action) {
    case KIRA_FW_ACTION_DENY:  return "DENY";
    case KIRA_FW_ACTION_ALLOW: return "ALLOW";
    case KIRA_FW_ACTION_LOG:   return "LOG";
    default:                   return "UNKNOWN";
    }
}

int kira_fw_format_summary(const kira_fw_engine_t *eng, char *buf, size_t cap) {
    if (eng == NULL || buf == NULL || cap == 0) {
        return -1;
    }
    size_t total_rules = eng->global_rule_count;
    for (size_t i = 0; i < KIRA_FW_MAX_APPS; i++) {
        if (eng->apps[i].in_use) {
            total_rules += eng->apps[i].rule_count;
        }
    }
    int n = snprintf(buf, cap,
                     "FW[%s] apps=%zu rules=%zu eval=%" PRIu64
                     " allow=%" PRIu64 " deny=%" PRIu64 " log=%" PRIu64,
                     kira_fw_action_name(eng->default_action),
                     eng->app_count,
                     total_rules,
                     eng->global_stats.total_evals,
                     eng->global_stats.allowed_packets,
                     eng->global_stats.denied_packets,
                     eng->global_stats.logged_packets);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}
