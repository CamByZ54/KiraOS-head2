#include "kira_wireguard.h"

#include <string.h>

static bool wg_key_equal_ct(const uint8_t a[KIRA_WG_KEY_LEN],
                            const uint8_t b[KIRA_WG_KEY_LEN]) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < KIRA_WG_KEY_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static bool wg_key_is_zero_ct(const uint8_t key[KIRA_WG_KEY_LEN]) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < KIRA_WG_KEY_LEN; ++i) {
        acc |= key[i];
    }
    return acc == 0U;
}

static void wg_memzero_secure(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

static bool wg_valid_peer_idx(const kira_wg_table_t *tbl, int peer_idx) {
    if (tbl == NULL || peer_idx < 0 || (size_t)peer_idx >= KIRA_WG_MAX_PEERS) {
        return false;
    }
    return tbl->peers[peer_idx].active;
}

void kira_wg_table_init(kira_wg_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    for (size_t i = 0U; i < KIRA_WG_MAX_PEERS; ++i) {
        kira_wg_replay_init(&tbl->peers[i].replay);
        kira_wg_timer_init(&tbl->peers[i].timers, 0U);
    }
}

int kira_wg_find_peer_by_pubkey(const kira_wg_table_t *tbl,
                                const uint8_t public_key[KIRA_WG_KEY_LEN]) {
    if (tbl == NULL || public_key == NULL) {
        return KIRA_WG_ERR_INVALID;
    }
    for (size_t i = 0U; i < KIRA_WG_MAX_PEERS; ++i) {
        if (tbl->peers[i].active &&
            wg_key_equal_ct(tbl->peers[i].public_key, public_key)) {
            return (int)i;
        }
    }
    return KIRA_WG_ERR_NOT_FOUND;
}

int kira_wg_add_peer(kira_wg_table_t *tbl,
                     const uint8_t public_key[KIRA_WG_KEY_LEN],
                     uint32_t endpoint_ipv4,
                     uint16_t endpoint_port) {
    if (tbl == NULL || public_key == NULL) {
        return KIRA_WG_ERR_INVALID;
    }
    if (wg_key_is_zero_ct(public_key)) {
        return KIRA_WG_ERR_INVALID;
    }
    if (endpoint_ipv4 != 0U && endpoint_port == 0U) {
        return KIRA_WG_ERR_INVALID;
    }
    if (kira_wg_find_peer_by_pubkey(tbl, public_key) >= 0) {
        return KIRA_WG_ERR_EXISTS;
    }
    for (size_t i = 0U; i < KIRA_WG_MAX_PEERS; ++i) {
        if (!tbl->peers[i].active) {
            kira_wg_peer_t *peer = &tbl->peers[i];
            memset(peer, 0, sizeof(*peer));
            peer->active = true;
            memcpy(peer->public_key, public_key, KIRA_WG_KEY_LEN);
            peer->endpoint_ipv4 = endpoint_ipv4;
            peer->endpoint_port = endpoint_port;
            peer->allowed_ip_count = 0U;
            kira_wg_replay_init(&peer->replay);
            kira_wg_timer_init(&peer->timers, 0U);
            tbl->peer_count++;
            return (int)i;
        }
    }
    return KIRA_WG_ERR_FULL;
}

int kira_wg_remove_peer(kira_wg_table_t *tbl, int peer_idx) {
    if (!wg_valid_peer_idx(tbl, peer_idx)) {
        return KIRA_WG_ERR_INVALID;
    }
    kira_wg_peer_t *peer = &tbl->peers[peer_idx];
    wg_memzero_secure(peer->public_key, KIRA_WG_KEY_LEN);
    peer->active = false;
    peer->endpoint_ipv4 = 0U;
    peer->endpoint_port = 0U;
    peer->allowed_ip_count = 0U;
    kira_wg_replay_init(&peer->replay);
    kira_wg_timer_init(&peer->timers, 0U);
    if (tbl->peer_count > 0U) {
        tbl->peer_count--;
    }
    return KIRA_WG_OK;
}

int kira_wg_set_endpoint(kira_wg_table_t *tbl,
                         int peer_idx,
                         uint32_t endpoint_ipv4,
                         uint16_t endpoint_port) {
    if (!wg_valid_peer_idx(tbl, peer_idx)) {
        return KIRA_WG_ERR_INVALID;
    }
    if (endpoint_ipv4 != 0U && endpoint_port == 0U) {
        return KIRA_WG_ERR_INVALID;
    }
    tbl->peers[peer_idx].endpoint_ipv4 = endpoint_ipv4;
    tbl->peers[peer_idx].endpoint_port = endpoint_port;
    return KIRA_WG_OK;
}

static void wg_remove_cidr_from_peer(kira_wg_peer_t *peer,
                                     uint32_t network_ipv4,
                                     uint8_t prefix_len) {
    for (size_t j = 0U; j < peer->allowed_ip_count; ++j) {
        if (peer->allowed_ips[j].ipv4 == network_ipv4 &&
            peer->allowed_ips[j].prefix_len == prefix_len) {
            peer->allowed_ip_count--;
            if (j < peer->allowed_ip_count) {
                peer->allowed_ips[j] = peer->allowed_ips[peer->allowed_ip_count];
            }
            return;
        }
    }
}

int kira_wg_add_allowed_ip(kira_wg_table_t *tbl,
                           int peer_idx,
                           uint32_t ipv4,
                           uint8_t prefix_len) {
    if (!wg_valid_peer_idx(tbl, peer_idx) || prefix_len > 32U) {
        return KIRA_WG_ERR_INVALID;
    }

    uint32_t network_ipv4 = ipv4 & kira_wg_prefix_mask(prefix_len);
    kira_wg_peer_t *target = &tbl->peers[peer_idx];

    /* Idempotent if this peer already owns the exact CIDR */
    for (size_t j = 0U; j < target->allowed_ip_count; ++j) {
        if (target->allowed_ips[j].ipv4 == network_ipv4 &&
            target->allowed_ips[j].prefix_len == prefix_len) {
            return KIRA_WG_OK;
        }
    }

    if (target->allowed_ip_count >= KIRA_WG_MAX_ALLOWED_IPS) {
        return KIRA_WG_ERR_FULL;
    }

    /* Enforce WireGuard unique CIDR ownership across peers */
    for (size_t i = 0U; i < KIRA_WG_MAX_PEERS; ++i) {
        if (tbl->peers[i].active && (int)i != peer_idx) {
            wg_remove_cidr_from_peer(&tbl->peers[i], network_ipv4, prefix_len);
        }
    }

    target->allowed_ips[target->allowed_ip_count].ipv4 = network_ipv4;
    target->allowed_ips[target->allowed_ip_count].prefix_len = prefix_len;
    target->allowed_ip_count++;
    return KIRA_WG_OK;
}

int kira_wg_remove_allowed_ip(kira_wg_table_t *tbl,
                              int peer_idx,
                              uint32_t ipv4,
                              uint8_t prefix_len) {
    if (!wg_valid_peer_idx(tbl, peer_idx) || prefix_len > 32U) {
        return KIRA_WG_ERR_INVALID;
    }
    uint32_t network_ipv4 = ipv4 & kira_wg_prefix_mask(prefix_len);
    kira_wg_peer_t *peer = &tbl->peers[peer_idx];
    size_t before = peer->allowed_ip_count;
    wg_remove_cidr_from_peer(peer, network_ipv4, prefix_len);
    return (peer->allowed_ip_count < before) ? KIRA_WG_OK : KIRA_WG_ERR_NOT_FOUND;
}

int kira_wg_route_lookup(const kira_wg_table_t *tbl, uint32_t dst_ipv4) {
    if (tbl == NULL) {
        return -1;
    }

    int best_peer = -1;
    int best_prefix = -1;

    for (size_t i = 0U; i < KIRA_WG_MAX_PEERS; ++i) {
        const kira_wg_peer_t *peer = &tbl->peers[i];
        if (!peer->active) {
            continue;
        }
        for (size_t j = 0U; j < peer->allowed_ip_count; ++j) {
            const kira_wg_cidr_t *cidr = &peer->allowed_ips[j];
            uint32_t mask = kira_wg_prefix_mask(cidr->prefix_len);
            if ((dst_ipv4 & mask) == cidr->ipv4) {
                if ((int)cidr->prefix_len > best_prefix) {
                    best_prefix = (int)cidr->prefix_len;
                    best_peer = (int)i;
                    if (best_prefix == 32) {
                        return best_peer;
                    }
                }
            }
        }
    }

    return best_peer;
}

bool kira_wg_verify_source(const kira_wg_table_t *tbl,
                           int peer_idx,
                           uint32_t src_ipv4) {
    if (!wg_valid_peer_idx(tbl, peer_idx)) {
        return false;
    }
    return kira_wg_route_lookup(tbl, src_ipv4) == peer_idx;
}

void kira_wg_replay_init(kira_wg_replay_t *win) {
    if (win == NULL) {
        return;
    }
    atomic_flag_clear_explicit(&win->lock, memory_order_relaxed);
    win->highest = 0ULL;
    win->bitmap = 0ULL;
    win->initialized = false;
}

bool kira_wg_replay_check(kira_wg_replay_t *win, uint64_t counter) {
    if (win == NULL) {
        return false;
    }

    while (atomic_flag_test_and_set_explicit(&win->lock, memory_order_acquire)) {
        /* Spin until lock acquired */
    }

    bool accepted = false;

    if (!win->initialized) {
        win->highest = counter;
        win->bitmap = 1ULL;
        win->initialized = true;
        accepted = true;
    } else if (counter > win->highest) {
        uint64_t diff = counter - win->highest;
        if (diff >= KIRA_WG_REPLAY_WINDOW) {
            win->bitmap = 1ULL;
        } else {
            win->bitmap = (win->bitmap << diff) | 1ULL;
        }
        win->highest = counter;
        accepted = true;
    } else {
        /* counter <= win->highest: reject if counter + 64 <= highest */
        uint64_t diff = win->highest - counter;
        if (diff < KIRA_WG_REPLAY_WINDOW) {
            uint64_t mask = 1ULL << diff;
            if ((win->bitmap & mask) == 0ULL) {
                win->bitmap |= mask;
                accepted = true;
            }
        }
    }

    atomic_flag_clear_explicit(&win->lock, memory_order_release);
    return accepted;
}

void kira_wg_timer_init(kira_wg_timer_state_t *state,
                        uint16_t persistent_keepalive_sec) {
    if (state == NULL) {
        return;
    }
    memset(state, 0, sizeof(*state));
    state->persistent_keepalive_sec = persistent_keepalive_sec;
}

uint32_t kira_wg_eval_timers(const kira_wg_timer_state_t *state,
                             uint64_t now_sec) {
    if (state == NULL) {
        return KIRA_WG_ACTION_NONE;
    }

    uint32_t actions = KIRA_WG_ACTION_NONE;

    if (state->has_session) {
        uint64_t session_age = (now_sec >= state->handshake_time_sec)
                                   ? (now_sec - state->handshake_time_sec)
                                   : 0ULL;

        if (session_age >= KIRA_WG_REJECT_AFTER_TIME ||
            state->tx_messages >= KIRA_WG_REJECT_AFTER_MESSAGES) {
            actions |= KIRA_WG_ACTION_REJECT_SESSION | KIRA_WG_ACTION_REKEY;
        } else if (session_age >= KIRA_WG_REKEY_AFTER_TIME ||
                   state->tx_messages >= KIRA_WG_REKEY_AFTER_MESSAGES) {
            actions |= KIRA_WG_ACTION_REKEY;
        }

        if (state->persistent_keepalive_sec > 0U) {
            uint64_t since_sent = (now_sec >= state->last_sent_sec)
                                      ? (now_sec - state->last_sent_sec)
                                      : 0ULL;
            if (since_sent >= (uint64_t)state->persistent_keepalive_sec) {
                actions |= KIRA_WG_ACTION_SEND_KEEPALIVE;
            }
        }
    } else if (state->persistent_keepalive_sec > 0U) {
        uint64_t since_attempt = (now_sec >= state->last_rekey_attempt_sec)
                                     ? (now_sec - state->last_rekey_attempt_sec)
                                     : 0ULL;
        if (state->last_rekey_attempt_sec == 0ULL ||
            since_attempt >= KIRA_WG_REKEY_TIMEOUT) {
            actions |= KIRA_WG_ACTION_HANDSHAKE_RETRY;
        }
    }

    return actions;
}
