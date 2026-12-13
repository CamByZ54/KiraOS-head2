#ifndef KIRA_WIREGUARD_H
#define KIRA_WIREGUARD_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_WG_OK             0
#define KIRA_WG_ERR_INVALID   -1
#define KIRA_WG_ERR_FULL      -2
#define KIRA_WG_ERR_NOT_FOUND -3
#define KIRA_WG_ERR_EXISTS    -4

/* Protocol & table sizing constants (static/stack-friendly, zero heap) */
#define KIRA_WG_KEY_LEN          32U
#define KIRA_WG_MAX_PEERS        64U
#define KIRA_WG_MAX_ALLOWED_IPS  16U
#define KIRA_WG_REPLAY_WINDOW    64U

/* WireGuard protocol timer & counter constants (RFC / whitepaper Section 6.1) */
#define KIRA_WG_REKEY_AFTER_TIME      120ULL
#define KIRA_WG_REJECT_AFTER_TIME     180ULL
#define KIRA_WG_REKEY_TIMEOUT           5ULL
#define KIRA_WG_REKEY_ATTEMPT_TIME     90ULL
#define KIRA_WG_KEEPALIVE_TIMEOUT      10ULL
#define KIRA_WG_REKEY_AFTER_MESSAGES  (1ULL << 60)
#define KIRA_WG_REJECT_AFTER_MESSAGES (UINT64_MAX - (1ULL << 13))

/* Timer evaluation action bitmask flags returned by kira_wg_eval_timers() */
#define KIRA_WG_ACTION_NONE            0U
#define KIRA_WG_ACTION_REKEY           (1U << 0)
#define KIRA_WG_ACTION_REJECT_SESSION  (1U << 1)
#define KIRA_WG_ACTION_SEND_KEEPALIVE  (1U << 2)
#define KIRA_WG_ACTION_HANDSHAKE_RETRY (1U << 3)

/*
 * Canonical IPv4 representation (matches kira_route):
 * Host-order uint32_t where a.b.c.d == ((a << 24) | (b << 16) | (c << 8) | d).
 */
static inline uint32_t kira_wg_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static inline uint32_t kira_wg_prefix_mask(uint8_t prefix_len) {
    if (prefix_len == 0U) {
        return 0U;
    }
    if (prefix_len >= 32U) {
        return 0xFFFFFFFFU;
    }
    return (~0U) << (32U - prefix_len);
}

/* CIDR AllowedIPs entry (ipv4 stored normalized with host bits masked to 0) */
typedef struct {
    uint32_t ipv4;
    uint8_t  prefix_len; /* 0..32 */
} kira_wg_cidr_t;

/* RFC 6479 / WireGuard 64-bit anti-replay sliding window */
typedef struct {
    atomic_flag lock;
    uint64_t    highest;
    uint64_t    bitmap;
    bool        initialized;
} kira_wg_replay_t;

/* Per-peer handshake, rekey & persistent keepalive timer state */
typedef struct {
    bool     has_session;
    uint64_t handshake_time_sec;
    uint64_t last_sent_sec;
    uint64_t last_recv_sec;
    uint64_t last_rekey_attempt_sec;
    uint64_t tx_messages;
    uint16_t persistent_keepalive_sec; /* 0 = disabled */
} kira_wg_timer_state_t;

/* WireGuard peer entry */
typedef struct {
    bool                  active;
    uint8_t               public_key[KIRA_WG_KEY_LEN];
    uint32_t              endpoint_ipv4;
    uint16_t              endpoint_port;
    kira_wg_cidr_t        allowed_ips[KIRA_WG_MAX_ALLOWED_IPS];
    size_t                allowed_ip_count;
    kira_wg_replay_t      replay;
    kira_wg_timer_state_t timers;
} kira_wg_peer_t;

/* WireGuard cryptokey routing table */
typedef struct {
    kira_wg_peer_t peers[KIRA_WG_MAX_PEERS];
    size_t         peer_count;
} kira_wg_table_t;

/* Routing table & peer management */
void kira_wg_table_init(kira_wg_table_t *tbl);

int kira_wg_add_peer(kira_wg_table_t *tbl,
                     const uint8_t public_key[KIRA_WG_KEY_LEN],
                     uint32_t endpoint_ipv4,
                     uint16_t endpoint_port);

int kira_wg_remove_peer(kira_wg_table_t *tbl, int peer_idx);

int kira_wg_find_peer_by_pubkey(const kira_wg_table_t *tbl,
                                const uint8_t public_key[KIRA_WG_KEY_LEN]);

int kira_wg_set_endpoint(kira_wg_table_t *tbl,
                         int peer_idx,
                         uint32_t endpoint_ipv4,
                         uint16_t endpoint_port);

/*
 * Adds a CIDR AllowedIPs prefix to peer_idx.
 * Normalizes host bits to 0 and enforces WireGuard's cryptokey routing invariant:
 * if another peer already owned the exact same (network, prefix_len), ownership
 * is transferred to peer_idx.
 */
int kira_wg_add_allowed_ip(kira_wg_table_t *tbl,
                           int peer_idx,
                           uint32_t ipv4,
                           uint8_t prefix_len);

int kira_wg_remove_allowed_ip(kira_wg_table_t *tbl,
                              int peer_idx,
                              uint32_t ipv4,
                              uint8_t prefix_len);

/*
 * True longest-prefix-match lookup over all active peers' AllowedIPs.
 * Returns the matching peer index (0..KIRA_WG_MAX_PEERS-1), or -1 if no match.
 */
int kira_wg_route_lookup(const kira_wg_table_t *tbl, uint32_t dst_ipv4);

/*
 * Inbound cryptokey routing check: returns true iff src_ipv4's longest-prefix
 * match in tbl is peer_idx.
 */
bool kira_wg_verify_source(const kira_wg_table_t *tbl,
                           int peer_idx,
                           uint32_t src_ipv4);

/* RFC 6479 / WireGuard 64-bit anti-replay sliding window */
void kira_wg_replay_init(kira_wg_replay_t *win);

/*
 * Atomically checks and updates the 64-bit sliding window for `counter`.
 * Returns true if the packet is accepted (new highest or unseen within window),
 * or false if it is a duplicate or too old (counter + 64 <= highest).
 */
bool kira_wg_replay_check(kira_wg_replay_t *win, uint64_t counter);

/* Handshake / rekey / persistent keepalive timer evaluator */
void kira_wg_timer_init(kira_wg_timer_state_t *state,
                        uint16_t persistent_keepalive_sec);

uint32_t kira_wg_eval_timers(const kira_wg_timer_state_t *state,
                             uint64_t now_sec);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WIREGUARD_H */
