#include "kira_wireguard.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void make_key(uint8_t out[KIRA_WG_KEY_LEN], uint8_t seed) {
    for (size_t i = 0U; i < KIRA_WG_KEY_LEN; ++i) {
        out[i] = (uint8_t)(seed + i * 7U);
    }
}

static void test_peer_table_and_lpm(void) {
    kira_wg_table_t tbl;
    kira_wg_table_init(&tbl);

    /* Empty table lookup returns -1 */
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 0, 0, 1)) == -1);
    assert(kira_wg_route_lookup(NULL, kira_wg_ipv4(10, 0, 0, 1)) == -1);

    uint8_t k0[KIRA_WG_KEY_LEN], k1[KIRA_WG_KEY_LEN], k2[KIRA_WG_KEY_LEN];
    uint8_t k3[KIRA_WG_KEY_LEN], k4[KIRA_WG_KEY_LEN];
    make_key(k0, 0x10U);
    make_key(k1, 0x20U);
    make_key(k2, 0x30U);
    make_key(k3, 0x40U);
    make_key(k4, 0x50U);

    int p0 = kira_wg_add_peer(&tbl, k0, kira_wg_ipv4(198, 51, 100, 1), 51820U);
    int p1 = kira_wg_add_peer(&tbl, k1, kira_wg_ipv4(198, 51, 100, 2), 51821U);
    int p2 = kira_wg_add_peer(&tbl, k2, kira_wg_ipv4(198, 51, 100, 3), 51822U);
    int p3 = kira_wg_add_peer(&tbl, k3, kira_wg_ipv4(198, 51, 100, 4), 51823U);
    int p4 = kira_wg_add_peer(&tbl, k4, kira_wg_ipv4(198, 51, 100, 5), 51824U);

    assert(p0 == 0 && p1 == 1 && p2 == 2 && p3 == 3 && p4 == 4);
    assert(tbl.peer_count == 5U);

    /* Duplicate public key rejected */
    assert(kira_wg_add_peer(&tbl, k1, kira_wg_ipv4(1, 2, 3, 4), 51820U) == KIRA_WG_ERR_EXISTS);
    assert(kira_wg_find_peer_by_pubkey(&tbl, k3) == p3);

    /* Endpoint update */
    assert(kira_wg_set_endpoint(&tbl, p2, kira_wg_ipv4(203, 0, 113, 9), 40000U) == KIRA_WG_OK);
    assert(tbl.peers[p2].endpoint_ipv4 == kira_wg_ipv4(203, 0, 113, 9));
    assert(tbl.peers[p2].endpoint_port == 40000U);

    /* Nested CIDR hierarchy: /0, /8, /16, /24, /32 */
    assert(kira_wg_add_allowed_ip(&tbl, p0, kira_wg_ipv4(0, 0, 0, 0), 0U) == KIRA_WG_OK);
    assert(kira_wg_add_allowed_ip(&tbl, p1, kira_wg_ipv4(10, 99, 88, 77), 8U) == KIRA_WG_OK);
    assert(kira_wg_add_allowed_ip(&tbl, p2, kira_wg_ipv4(10, 20, 255, 1), 16U) == KIRA_WG_OK);
    assert(kira_wg_add_allowed_ip(&tbl, p3, kira_wg_ipv4(10, 20, 30, 199), 24U) == KIRA_WG_OK);
    assert(kira_wg_add_allowed_ip(&tbl, p4, kira_wg_ipv4(10, 20, 30, 42), 32U) == KIRA_WG_OK);

    /* Invalid prefix length rejected */
    assert(kira_wg_add_allowed_ip(&tbl, p4, kira_wg_ipv4(10, 0, 0, 1), 33U) == KIRA_WG_ERR_INVALID);

    /* Verify host-bit normalization */
    assert(tbl.peers[p1].allowed_ips[0].ipv4 == kira_wg_ipv4(10, 0, 0, 0));
    assert(tbl.peers[p2].allowed_ips[0].ipv4 == kira_wg_ipv4(10, 20, 0, 0));
    assert(tbl.peers[p3].allowed_ips[0].ipv4 == kira_wg_ipv4(10, 20, 30, 0));

    /* True longest-prefix-match checks */
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(8, 8, 8, 8)) == p0);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 1, 2, 3)) == p1);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 99, 1)) == p2);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 30, 1)) == p3);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 30, 42)) == p4);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 30, 43)) == p3);

    /* Inbound cryptokey routing source verification */
    assert(kira_wg_verify_source(&tbl, p4, kira_wg_ipv4(10, 20, 30, 42)) == true);
    assert(kira_wg_verify_source(&tbl, p3, kira_wg_ipv4(10, 20, 30, 42)) == false);
    assert(kira_wg_verify_source(&tbl, p3, kira_wg_ipv4(10, 20, 30, 43)) == true);

    /* CIDR ownership transfer: reassign 10.20.30.42/32 from p4 to p1 */
    assert(kira_wg_add_allowed_ip(&tbl, p1, kira_wg_ipv4(10, 20, 30, 42), 32U) == KIRA_WG_OK);
    assert(tbl.peers[p4].allowed_ip_count == 0U);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 30, 42)) == p1);

    /* Removing /32 falls back to /24 (p3) */
    assert(kira_wg_remove_allowed_ip(&tbl, p1, kira_wg_ipv4(10, 20, 30, 42), 32U) == KIRA_WG_OK);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(10, 20, 30, 42)) == p3);

    /* Removing peer p0 removes 0.0.0.0/0 default route */
    assert(kira_wg_remove_peer(&tbl, p0) == KIRA_WG_OK);
    assert(tbl.peer_count == 4U);
    assert(kira_wg_route_lookup(&tbl, kira_wg_ipv4(8, 8, 8, 8)) == -1);
    assert(kira_wg_find_peer_by_pubkey(&tbl, k0) == KIRA_WG_ERR_NOT_FOUND);
}

static void test_rfc_w13_validation(void) {
    kira_wg_table_t tbl;
    kira_wg_table_init(&tbl);

    uint8_t zero_key[KIRA_WG_KEY_LEN];
    memset(zero_key, 0, sizeof(zero_key));

    /* All-zero 32-byte public key must be rejected */
    assert(kira_wg_add_peer(&tbl, zero_key, kira_wg_ipv4(198, 51, 100, 10), 51820U) ==
           KIRA_WG_ERR_INVALID);
    assert(kira_wg_add_peer(&tbl, zero_key, 0U, 0U) == KIRA_WG_ERR_INVALID);
    assert(tbl.peer_count == 0U);

    /* Non-zero key with only the last byte set must be accepted */
    uint8_t tail_key[KIRA_WG_KEY_LEN];
    memset(tail_key, 0, sizeof(tail_key));
    tail_key[KIRA_WG_KEY_LEN - 1U] = 0x01U;

    /* Specified endpoint IPv4 with port 0 must be rejected on add */
    assert(kira_wg_add_peer(&tbl, tail_key, kira_wg_ipv4(198, 51, 100, 11), 0U) ==
           KIRA_WG_ERR_INVALID);
    assert(tbl.peer_count == 0U);

    /* Passive/roaming peer (endpoint_ipv4 == 0, endpoint_port == 0) is allowed */
    int p_roam = kira_wg_add_peer(&tbl, tail_key, 0U, 0U);
    assert(p_roam == 0);
    assert(tbl.peer_count == 1U);

    /* Specified endpoint IPv4 with port 0 must be rejected on set_endpoint */
    assert(kira_wg_set_endpoint(&tbl, p_roam, kira_wg_ipv4(203, 0, 113, 55), 0U) ==
           KIRA_WG_ERR_INVALID);
    assert(tbl.peers[p_roam].endpoint_ipv4 == 0U);
    assert(tbl.peers[p_roam].endpoint_port == 0U);

    /* Valid endpoint update succeeds, and subsequent port==0 update leaves it intact */
    assert(kira_wg_set_endpoint(&tbl, p_roam, kira_wg_ipv4(203, 0, 113, 55), 51820U) ==
           KIRA_WG_OK);
    assert(kira_wg_set_endpoint(&tbl, p_roam, kira_wg_ipv4(203, 0, 113, 56), 0U) ==
           KIRA_WG_ERR_INVALID);
    assert(tbl.peers[p_roam].endpoint_ipv4 == kira_wg_ipv4(203, 0, 113, 55));
    assert(tbl.peers[p_roam].endpoint_port == 51820U);

    /* Clearing endpoint back to (0, 0) remains valid */
    assert(kira_wg_set_endpoint(&tbl, p_roam, 0U, 0U) == KIRA_WG_OK);
    assert(tbl.peers[p_roam].endpoint_ipv4 == 0U);
    assert(tbl.peers[p_roam].endpoint_port == 0U);
}

static void test_replay_window(void) {
    kira_wg_replay_t win;
    kira_wg_replay_init(&win);

    assert(kira_wg_replay_check(NULL, 0ULL) == false);

    /* First packet counter 0 accepted; immediate duplicate rejected */
    assert(kira_wg_replay_check(&win, 0ULL) == true);
    assert(kira_wg_replay_check(&win, 0ULL) == false);

    /* In-order packets 1..10 */
    for (uint64_t c = 1ULL; c <= 10ULL; ++c) {
        assert(kira_wg_replay_check(&win, c) == true);
    }
    /* Duplicate inside window */
    assert(kira_wg_replay_check(&win, 5ULL) == false);

    /* Jump to 63: counter 0 is already seen; counter 11..62 unseen */
    assert(kira_wg_replay_check(&win, 63ULL) == true);
    assert(kira_wg_replay_check(&win, 63ULL) == false);
    assert(kira_wg_replay_check(&win, 11ULL) == true);
    assert(kira_wg_replay_check(&win, 11ULL) == false);
    assert(kira_wg_replay_check(&win, 0ULL) == false);

    /* Reset and test exact window edge: highest = 63, counter = 0 accepted */
    kira_wg_replay_init(&win);
    assert(kira_wg_replay_check(&win, 63ULL) == true);
    assert(kira_wg_replay_check(&win, 0ULL) == true);  /* 0 + 64 > 63 */
    assert(kira_wg_replay_check(&win, 0ULL) == false); /* duplicate */

    /* Advance highest to 64: counter 0 is too old (0 + 64 <= 64), counter 1 is valid */
    kira_wg_replay_init(&win);
    assert(kira_wg_replay_check(&win, 64ULL) == true);
    assert(kira_wg_replay_check(&win, 0ULL) == false); /* too old: 0 + 64 <= 64 */
    assert(kira_wg_replay_check(&win, 1ULL) == true);  /* exact oldest valid: 1 + 64 > 64 */
    assert(kira_wg_replay_check(&win, 1ULL) == false); /* duplicate */

    /* Out-of-order burst within window after jumping to 200 */
    assert(kira_wg_replay_check(&win, 200ULL) == true);
    assert(kira_wg_replay_check(&win, 136ULL) == false); /* 136 + 64 <= 200 */
    assert(kira_wg_replay_check(&win, 137ULL) == true);  /* 137 + 64 > 200 */
    assert(kira_wg_replay_check(&win, 199ULL) == true);
    assert(kira_wg_replay_check(&win, 150ULL) == true);
    assert(kira_wg_replay_check(&win, 150ULL) == false);
    assert(kira_wg_replay_check(&win, 137ULL) == false);

    /* Large jump >= 64 resets old bitmap cleanly */
    assert(kira_wg_replay_check(&win, 5000ULL) == true);
    assert(kira_wg_replay_check(&win, 4936ULL) == false);
    assert(kira_wg_replay_check(&win, 4937ULL) == true);
    assert(kira_wg_replay_check(&win, 200ULL) == false);

    /* High 64-bit boundary without unsigned overflow */
    kira_wg_replay_init(&win);
    assert(kira_wg_replay_check(&win, UINT64_MAX - 10ULL) == true);
    assert(kira_wg_replay_check(&win, UINT64_MAX) == true);
    assert(kira_wg_replay_check(&win, UINT64_MAX) == false);
    assert(kira_wg_replay_check(&win, UINT64_MAX - 64ULL) == false);
    assert(kira_wg_replay_check(&win, UINT64_MAX - 63ULL) == true);
    assert(kira_wg_replay_check(&win, UINT64_MAX - 10ULL) == false);
}

static void test_handshake_timers(void) {
    kira_wg_timer_state_t st;
    kira_wg_timer_init(&st, 0U);

    assert(kira_wg_eval_timers(NULL, 1000ULL) == KIRA_WG_ACTION_NONE);

    /* No session, keepalive disabled -> no action */
    assert(kira_wg_eval_timers(&st, 1000ULL) == KIRA_WG_ACTION_NONE);

    /* Active session established at t=1000 */
    st.has_session = true;
    st.handshake_time_sec = 1000ULL;
    st.last_sent_sec = 1000ULL;
    st.last_recv_sec = 1000ULL;

    /* Before REKEY_AFTER_TIME (120s) */
    assert(kira_wg_eval_timers(&st, 1119ULL) == KIRA_WG_ACTION_NONE);

    /* Clock backwards guard */
    assert(kira_wg_eval_timers(&st, 900ULL) == KIRA_WG_ACTION_NONE);

    /* At REKEY_AFTER_TIME (120s) */
    uint32_t act = kira_wg_eval_timers(&st, 1120ULL);
    assert((act & KIRA_WG_ACTION_REKEY) != 0U);
    assert((act & KIRA_WG_ACTION_REJECT_SESSION) == 0U);

    /* Just before REJECT_AFTER_TIME (180s) */
    act = kira_wg_eval_timers(&st, 1179ULL);
    assert((act & KIRA_WG_ACTION_REKEY) != 0U);
    assert((act & KIRA_WG_ACTION_REJECT_SESSION) == 0U);

    /* At REJECT_AFTER_TIME (180s) */
    act = kira_wg_eval_timers(&st, 1180ULL);
    assert((act & KIRA_WG_ACTION_REJECT_SESSION) != 0U);
    assert((act & KIRA_WG_ACTION_REKEY) != 0U);

    /* Persistent keepalive (25s) */
    st.persistent_keepalive_sec = 25U;
    st.last_sent_sec = 1000ULL;
    assert(kira_wg_eval_timers(&st, 1024ULL) == KIRA_WG_ACTION_NONE);
    assert(kira_wg_eval_timers(&st, 1025ULL) == KIRA_WG_ACTION_SEND_KEEPALIVE);

    /* Combined REKEY + SEND_KEEPALIVE */
    act = kira_wg_eval_timers(&st, 1120ULL);
    assert(act == (KIRA_WG_ACTION_REKEY | KIRA_WG_ACTION_SEND_KEEPALIVE));

    /* Message counter thresholds */
    st.persistent_keepalive_sec = 0U;
    st.tx_messages = KIRA_WG_REKEY_AFTER_MESSAGES;
    assert(kira_wg_eval_timers(&st, 1010ULL) == KIRA_WG_ACTION_REKEY);

    st.tx_messages = KIRA_WG_REJECT_AFTER_MESSAGES;
    assert(kira_wg_eval_timers(&st, 1010ULL) ==
           (KIRA_WG_ACTION_REJECT_SESSION | KIRA_WG_ACTION_REKEY));

    /* No active session with persistent keepalive -> handshake retry */
    kira_wg_timer_init(&st, 25U);
    assert(kira_wg_eval_timers(&st, 1000ULL) == KIRA_WG_ACTION_HANDSHAKE_RETRY);
    st.last_rekey_attempt_sec = 1000ULL;
    assert(kira_wg_eval_timers(&st, 1004ULL) == KIRA_WG_ACTION_NONE);
    assert(kira_wg_eval_timers(&st, 1005ULL) == KIRA_WG_ACTION_HANDSHAKE_RETRY);
}

int main(void) {
    test_peer_table_and_lpm();
    test_rfc_w13_validation();
    test_replay_window();
    test_handshake_timers();
    printf("PASS: test_wireguard (peer table, RFC-W13 validation, CIDR LPM, 64-bit anti-replay window, handshake/rekey/keepalive timers)\n");
    return 0;
}
